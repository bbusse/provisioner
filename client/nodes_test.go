package client

import (
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestNodeErrors(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/nodes/gone":
			w.WriteHeader(http.StatusNotFound)
			io.WriteString(w, `{"error":"node gone: not found"}`)
		case "/v1/nodes/owned":
			if r.URL.Query().Get("owner") != "owner.example" {
				w.WriteHeader(http.StatusUnprocessableEntity)
				io.WriteString(w, `{"error":"node owned is owner.example's"}`)
				return
			}
			io.WriteString(w, `{}`)
		case "/v1/nodes/failed":
			w.WriteHeader(http.StatusUnprocessableEntity)
			io.WriteString(w, `{"error":"no answer"}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer ts.Close()
	c := &Client{URL: ts.URL, HTTP: ts.Client()}
	if err := c.DeleteNode("gone", ""); !errors.Is(err, ErrNotFound) {
		t.Errorf("a node that is gone: %v", err)
	}
	if err := c.DeleteNode("failed", ""); err == nil || err.Error() != "no answer" {
		t.Errorf("a failed delete: %v", err)
	}
	if err := c.DeleteNode("node-0", ""); err == nil || errors.Is(err, ErrNotFound) {
		t.Errorf("a server without the nodes API makes a node look gone: %v", err)
	}
	if err := c.DeleteNode("owned", ""); err == nil {
		t.Error("deleted a node without naming its owner")
	}
	if err := c.DeleteNode("owned", "owner.example"); err != nil {
		t.Errorf("the owner's delete: %v", err)
	}
	if _, err := c.Nodes(""); err == nil || errors.Is(err, ErrNotFound) {
		t.Errorf("a server without the nodes API lists nodes: %v", err)
	}
}
