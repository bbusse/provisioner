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
	req, err := http.NewRequest(method, c.URL+path, reader)
	if err != nil {
		return 0, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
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
