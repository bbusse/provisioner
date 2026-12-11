package client

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"time"
)

var ErrNotFound = errors.New("not found")

// NodeSpec is what a node is made from: The cluster it joins, the hypervisor
// it runs on, its domain template and its disk image. Owner is whoever made
// it and the only one who removes it: Over the API the caller, by the CN of
// its certificate, so a request need not name it and cannot name another
type NodeSpec struct {
	Cluster    string `json:"cluster"`
	Hypervisor string `json:"hypervisor"`
	Template   string `json:"template"`
	Image      string `json:"image"`
	Owner      string `json:"owner,omitempty"`
}

// NodeRequest adds what only the join takes, the taints the node registers
// with as KEY[=VALUE]:EFFECT
type NodeRequest struct {
	NodeSpec
	Taints []string `json:"taints,omitempty"`
}

// Node is a VM the provisioner made to join a cluster
type Node struct {
	Name string `json:"name"`
	NodeSpec
	State   string    `json:"state"`
	Created time.Time `json:"created"`
}

// ProviderID is what the node's kubelet registers as its provider ID
func (n Node) ProviderID() string {
	return "provisioner://" + n.Hypervisor + "/" + n.Name
}

const (
	NodeRunning = "running"
	NodeStopped = "stopped"
)

// call is Do for the nodes API, where a failure is a status with a Response
// A 404 without one is a server that has no nodes API, never ErrNotFound
func (c *Client) call(method, path string, body, out any) error {
	var raw json.RawMessage
	status, err := c.do(method, path, body, &raw)
	if err != nil {
		return err
	}
	if status == http.StatusOK {
		if out == nil {
			return nil
		}
		return json.Unmarshal(raw, out)
	}
	if status == http.StatusNotFound {
		return fmt.Errorf("%s %s: %w", method, path, ErrNotFound)
	}
	var resp Response
	if json.Unmarshal(raw, &resp); resp.Error == "" {
		resp.Error = http.StatusText(status)
	}
	return errors.New(resp.Error)
}

// CreateNode makes the node name and starts its VM, a node that is there
// already with the same request is no error
func (c *Client) CreateNode(name string, req NodeRequest) error {
	return c.call("POST", "/v1/nodes/"+url.PathEscape(name), req, nil)
}

// DeleteNode removes the node name, its VM, machine file and certificate, and
// answers ErrNotFound once nothing of it is left. A node the caller does not
// own is refused
func (c *Client) DeleteNode(name string) error {
	return c.call("DELETE", "/v1/nodes/"+url.PathEscape(name), nil, nil)
}

func (c *Client) Node(name string) (*Node, error) {
	var n Node
	if err := c.call("GET", "/v1/nodes/"+url.PathEscape(name), nil, &n); err != nil {
		return nil, err
	}
	return &n, nil
}

// Nodes lists the nodes of cluster, of every cluster when it is empty
// It fails when a hypervisor does not answer, as a short list would make
// that host's nodes look deleted
func (c *Client) Nodes(cluster string) ([]Node, error) {
	var nodes []Node
	err := c.call("GET", "/v1/nodes?"+url.Values{"cluster": {cluster}}.Encode(), nil, &nodes)
	return nodes, err
}
