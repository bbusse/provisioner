// Package client calls the API that provisioner api serves
package client

import (
	"bytes"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/bbusse/provisioner/internal/mtls"
)

type Response struct {
	Log   []string `json:"log"`
	Error string   `json:"error,omitempty"`
}

type Client struct {
	URL  string
	HTTP *http.Client
	// Name is the CN of the client certificate, who the API takes the
	// caller as and what it has the nodes the caller makes as
	Name string
	// Find looks the API up while URL is empty, and again after a call
	// that did not get through to it. Discover is one
	Find func() (string, error)
	mu   sync.Mutex
}

// base is where the API is, found first when nobody said
func (c *Client) base() (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.URL == "" && c.Find != nil {
		url, err := c.Find()
		if err != nil {
			return "", err
		}
		c.URL = strings.TrimRight(url, "/")
	}
	return c.URL, nil
}

// lost forgets an API that was found and did not answer, the next call
// looks again
func (c *Client) lost(base string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.Find != nil && c.URL == base {
		c.URL = ""
	}
}

func NewClient(url, certFile, keyFile, serverCAFile string) (*Client, error) {
	cfg, err := mtls.ClientConfig(certFile, keyFile, serverCAFile)
	if err != nil {
		return nil, err
	}
	c := &Client{
		URL:  strings.TrimRight(url, "/"),
		HTTP: &http.Client{Transport: &http.Transport{TLSClientConfig: cfg}, Timeout: 5 * time.Minute},
	}
	if len(cfg.Certificates) > 0 {
		leaf, err := x509.ParseCertificate(cfg.Certificates[0].Certificate[0])
		if err != nil {
			return nil, fmt.Errorf("client certificate: %w", err)
		}
		c.Name = leaf.Subject.CommonName
	}
	return c, nil
}

func (c *Client) Do(method, path string, body any, out any) error {
	_, err := c.do(method, path, body, out)
	return err
}

func (c *Client) do(method, path string, body any, out any) (int, error) {
	var reader io.Reader
	if body != nil {
		data, err := json.Marshal(body)
		if err != nil {
			return 0, err
		}
		reader = bytes.NewReader(data)
	}
	base, err := c.base()
	if err != nil {
		return 0, err
	}
	req, err := http.NewRequest(method, base+path, reader)
	if err != nil {
		return 0, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		c.lost(base)
		return 0, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		return 0, err
	}
	if err := json.Unmarshal(data, out); err != nil {
		return 0, fmt.Errorf("%s: %s", resp.Status, strings.TrimSpace(string(data)))
	}
	return resp.StatusCode, nil
}
