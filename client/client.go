// Package client calls the API of provisioner serve
package client

import (
	"bytes"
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
}

func NewClient(url, certFile, keyFile, serverCAFile string) (*Client, error) {
	cfg, err := mtls.ClientConfig(certFile, keyFile, serverCAFile)
	if err != nil {
		return nil, err
	}
	return &Client{
		URL:  strings.TrimRight(url, "/"),
		HTTP: &http.Client{Transport: &http.Transport{TLSClientConfig: cfg}, Timeout: 5 * time.Minute},
	}, nil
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
