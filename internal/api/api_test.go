package api

import (
	"crypto/x509"
	"errors"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/bbusse/provisioner/client"
	"github.com/bbusse/provisioner/internal/ca"
	"github.com/bbusse/provisioner/internal/ca/catest"
	"github.com/bbusse/provisioner/internal/jobs"
	"github.com/bbusse/provisioner/internal/libvirt"
	"github.com/bbusse/provisioner/internal/settings"
	"github.com/bbusse/provisioner/internal/store"
)

// hypervisor has a node that is nobody's, one of the admin's own, and
// nothing else
type hypervisor struct{ jobs.Hypervisor }

var removed []string

func (hypervisor) Domains() ([]libvirt.Domain, error) {
	return []libvirt.Domain{
		{Name: "node-0", Running: true, Meta: map[string]string{"cluster": "example", "created": "2026-01-02T03:04:05Z"}},
		{Name: "node-9", Meta: map[string]string{"cluster": "mine", "owner": "admin-test"}},
	}, nil
}
func (hypervisor) Remove(domain, volume string) error {
	removed = append(removed, domain)
	return nil
}
func (hypervisor) Exists(domain, volume string) (bool, error) { return false, nil }
func (hypervisor) Close() error                               { return nil }

func leaf(t *testing.T, c *catest.CA, cn string, usage x509.ExtKeyUsage, dir string) (string, string) {
	t.Helper()
	certPath, keyPath, err := c.Issue(cn, usage, dir)
	if err != nil {
		t.Fatal(err)
	}
	return certPath, keyPath
}

func TestAPI(t *testing.T) {
	dir := t.TempDir()
	fake := catest.New()
	issuer := fake.Named("example-ca")
	caPath := filepath.Join(dir, "ca.pem")
	os.WriteFile(caPath, []byte(issuer.PEM()), 0o600)
	serverCert, serverKey := leaf(t, issuer, "provisioner", x509.ExtKeyUsageServerAuth, dir)
	adminCert, adminKey := leaf(t, issuer, "admin-test", x509.ExtKeyUsageClientAuth, dir)
	nodesCert, nodesKey := leaf(t, issuer, "nodes-test", x509.ExtKeyUsageClientAuth, dir)
	devCert, devKey := leaf(t, issuer, "dev9", x509.ExtKeyUsageClientAuth, dir)
	strangerCert, strangerKey := leaf(t, catest.NewCA("other", time.Now().Add(time.Hour)), "admin-test2", x509.ExtKeyUsageClientAuth, dir)

	s := &settings.Settings{
		CAName: "example-ca", CertDays: 397, KeyType: "ec",
		WGInstance: "example", WGKeepalive: 25, K8sParentCA: "example-root", K8sCADays: 3650,
		CertsDir: filepath.Join(dir, "data", "certs"), PlainDir: filepath.Join(dir, "data", "plain"),
		MachinesDir: filepath.Join(dir, "data", "machines"),
		TLSCert:     serverCert, TLSKey: serverKey, ClientCA: caPath, Admins: []string{"admin-test"},
		NodeClients: map[string]string{"nodes-test": "mine"},
		Hypervisors: map[string]settings.Hypervisor{"host-a": {Addr: "a.example:16514", Driver: "bhyve"}},
	}
	newJobs := func(s *settings.Settings, log func(string, ...any)) *jobs.Jobs {
		j := jobs.New(s, log)
		j.Backend = func() (ca.Backend, error) { return fake, nil }
		j.Hypervisor = func(addr, uri string) (jobs.Hypervisor, error) { return hypervisor{}, nil }
		return j
	}
	server := &Server{Settings: s, NewJobs: newJobs, Logger: log.New(io.Discard, "", 0)}
	tlsConfig, err := server.TLSConfig()
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewUnstartedServer(server.Handler())
	ts.TLS = tlsConfig
	ts.StartTLS()
	defer ts.Close()

	admin, err := client.NewClient(ts.URL, adminCert, adminKey, caPath)
	if err != nil {
		t.Fatal(err)
	}
	var resp Response
	if err := admin.Do("POST", "/v1/signer", nil, &resp); err != nil || resp.Error != "" {
		t.Fatalf("signer: %v %v", err, resp)
	}
	resp = Response{}
	if err := admin.Do("POST", "/v1/machines/dev/config", map[string]any{"user": "bob", "no_wg": true}, &resp); err != nil || resp.Error != "" {
		t.Fatalf("config: %v %+v", err, resp)
	}
	if !strings.Contains(strings.Join(resp.Log, "\n"), "provision-add-trust DISK dev") {
		t.Errorf("log %v", resp.Log)
	}
	if strings.Contains(strings.Join(resp.Log, "\n"), "PRIVATE KEY") || strings.Contains(strings.Join(resp.Log, "\n"), "hostname") {
		t.Errorf("the response carries file contents: %v", resp.Log)
	}
	var machines []Machine
	if err := admin.Do("GET", "/v1/machines", nil, &machines); err != nil {
		t.Fatal(err)
	}
	if len(machines) != 1 || machines[0] != (Machine{Name: "dev", Plain: true, Sealed: true, Cert: true}) {
		t.Errorf("machines %+v", machines)
	}
	st := &store.Store{Certs: s.CertsDir, Plain: s.PlainDir, Machines: s.MachinesDir}
	if _, err := os.Stat(st.SealedPath("dev")); err != nil {
		t.Error(err)
	}

	resp = Response{}
	admin.Do("POST", "/v1/machines/dev/config", map[string]any{"no_wg": true}, &resp)
	if !strings.Contains(resp.Error, "exists") {
		t.Errorf("a second config: %+v", resp)
	}
	raw, err := admin.HTTP.Post(ts.URL+"/v1/machines/dev2/config", "application/json", strings.NewReader(`{"frobnicate": 1}`))
	if err != nil || raw.StatusCode != http.StatusBadRequest {
		t.Errorf("an unknown field: %v %v", err, raw.Status)
	}
	raw, err = admin.HTTP.Get(ts.URL + "/v1/machines/dev")
	if err != nil || raw.StatusCode != http.StatusMethodNotAllowed {
		t.Errorf("GET on a job: %v %v", err, raw.Status)
	}

	nodes, err := admin.Nodes("example")
	if err != nil || len(nodes) != 1 || nodes[0].Name != "node-0" || nodes[0].Hypervisor != "host-a" ||
		nodes[0].State != client.NodeRunning || nodes[0].Created.Year() != 2026 {
		t.Errorf("nodes %+v: %v", nodes, err)
	}
	if nodes, err := admin.Nodes("other"); err != nil || nodes == nil || len(nodes) != 0 {
		t.Errorf("nodes of another cluster %+v: %v", nodes, err)
	}
	if n, err := admin.Node("node-0"); err != nil || n.Cluster != "example" {
		t.Errorf("node-0 %+v: %v", n, err)
	}
	if _, err := admin.Node("node-1"); !errors.Is(err, client.ErrNotFound) {
		t.Errorf("node-1: %v", err)
	}
	if err := admin.DeleteNode("node-1"); !errors.Is(err, client.ErrNotFound) {
		t.Errorf("deleted node-1: %v", err)
	}

	// The owner is the caller's certificate: It removes what is its own and
	// cannot name another owner
	if admin.Name != "admin-test" {
		t.Errorf("the client's name is %q", admin.Name)
	}
	if err := admin.DeleteNode("node-0"); err == nil || !strings.Contains(err.Error(), "has no owner") {
		t.Errorf("deleted nobody's node-0: %v", err)
	}
	resp = Response{}
	admin.Do("DELETE", "/v1/nodes/node-0?owner=", nil, &resp)
	if !strings.Contains(resp.Error, "has no owner") {
		t.Errorf("deleted nobody's node-0 as nobody: %+v", resp)
	}
	resp = Response{}
	admin.Do("DELETE", "/v1/nodes/node-9?owner=someone", nil, &resp)
	if !strings.Contains(resp.Error, "the owner is the caller") {
		t.Errorf("deleted node-9 as someone: %+v", resp)
	}
	other := client.NodeRequest{NodeSpec: client.NodeSpec{Cluster: "example", Hypervisor: "host-a", Template: "small", Image: "test", Owner: "someone"}}
	if err := admin.CreateNode("node-2", other); err == nil || !strings.Contains(err.Error(), "the owner is the caller") {
		t.Errorf("made node-2 as someone: %v", err)
	}
	if len(removed) != 0 {
		t.Fatalf("removed %v", removed)
	}
	if err := admin.DeleteNode("node-9"); err != nil || len(removed) != 1 || removed[0] != "node-9" {
		t.Errorf("deleted the admin's own node-9: %v, removed %v", err, removed)
	}
	if err := admin.CreateNode("node-1", client.NodeRequest{NodeSpec: client.NodeSpec{Cluster: "example", Hypervisor: "host-b", Template: "small", Image: "test"}}); err == nil || !strings.Contains(err.Error(), "host-b") {
		t.Errorf("made node-1 on a hypervisor that is not there: %v", err)
	}

	// A node client has the nodes API for its cluster and nothing else, and
	// removes only what is its own
	nodeClient, _ := client.NewClient(ts.URL, nodesCert, nodesKey, caPath)
	if nodes, err := nodeClient.Nodes(""); err != nil || len(nodes) != 1 || nodes[0].Name != "node-9" {
		t.Errorf("a node client's nodes %+v: %v", nodes, err)
	}
	if nodes, err := nodeClient.Nodes("mine"); err != nil || len(nodes) != 1 {
		t.Errorf("a node client's nodes of its cluster %+v: %v", nodes, err)
	}
	if _, err := nodeClient.Nodes("example"); err == nil || !strings.Contains(err.Error(), "only has the nodes of cluster mine") {
		t.Errorf("a node client listed another cluster: %v", err)
	}
	if n, err := nodeClient.Node("node-9"); err != nil || n.Cluster != "mine" {
		t.Errorf("a node client's node-9 %+v: %v", n, err)
	}
	if _, err := nodeClient.Node("node-0"); !errors.Is(err, client.ErrNotFound) {
		t.Errorf("a node client saw another cluster's node-0: %v", err)
	}
	theirs := client.NodeRequest{NodeSpec: client.NodeSpec{Cluster: "example", Hypervisor: "host-a", Template: "small", Image: "test"}}
	if err := nodeClient.CreateNode("node-3", theirs); err == nil || !strings.Contains(err.Error(), "only has the nodes of cluster mine") {
		t.Errorf("a node client made a node of another cluster: %v", err)
	}
	theirs.Cluster = "mine"
	if err := nodeClient.CreateNode("node-3", theirs); err == nil || strings.Contains(err.Error(), "only has the nodes") {
		t.Errorf("a node client's node of its own cluster, which is not there: %v", err)
	}
	for _, name := range []string{"node-0", "node-9"} {
		if err := nodeClient.DeleteNode(name); err == nil || errors.Is(err, client.ErrNotFound) {
			t.Errorf("a node client deleted %s, which it did not make: %v", name, err)
		}
	}
	if len(removed) != 1 {
		t.Fatalf("a node client's deletes removed something: %v", removed)
	}
	for _, call := range [][2]string{{"POST", "/v1/signer"}, {"GET", "/v1/machines"}, {"POST", "/v1/seal"}, {"POST", "/v1/machines/dev/open"}} {
		resp = Response{}
		if err := nodeClient.Do(call[0], call[1], nil, &resp); err != nil || resp.Error != "not an admin" {
			t.Errorf("a node client's %s %s: %v %+v", call[0], call[1], err, resp)
		}
	}

	dev, _ := client.NewClient(ts.URL, devCert, devKey, caPath)
	resp = Response{}
	if err := dev.Do("POST", "/v1/signer", nil, &resp); err != nil || resp.Error != "not an admin" {
		t.Errorf("a machine certificate: %v %+v", err, resp)
	}
	if _, err := dev.Nodes(""); err == nil || err.Error() != "neither an admin nor a node client" {
		t.Errorf("a machine certificate lists nodes: %v", err)
	}
	// A job that panics answers for it and lets the next one run
	server.NewJobs = func(*settings.Settings, func(string, ...any)) *jobs.Jobs { panic("no jobs") }
	resp = Response{}
	if err := admin.Do("POST", "/v1/seal", nil, &resp); err != nil || !strings.Contains(resp.Error, "no jobs") {
		t.Errorf("a job that panics: %v %+v", err, resp)
	}
	server.NewJobs = newJobs
	resp = Response{}
	if err := admin.Do("POST", "/v1/seal", nil, &resp); err != nil || strings.Contains(resp.Error, "no jobs") {
		t.Errorf("the job after one that panicked: %v %+v", err, resp)
	}

	stranger, _ := client.NewClient(ts.URL, strangerCert, strangerKey, caPath)
	if err := stranger.Do("GET", "/v1/machines", nil, &machines); err == nil {
		t.Error("a certificate from another CA gets through")
	}
	anonymous, _ := client.NewClient(ts.URL, "", "", caPath)
	if err := anonymous.Do("GET", "/healthz", nil, &machines); err == nil {
		t.Error("no client certificate gets through")
	}
}
