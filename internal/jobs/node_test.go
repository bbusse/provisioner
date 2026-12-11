package jobs

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/bbusse/provisioner/client"
	"github.com/bbusse/provisioner/internal/machinefile"
	"github.com/bbusse/provisioner/internal/settings"
	"github.com/bbusse/provisioner/internal/store"
)

var nodeRequest = client.NodeRequest{
	NodeSpec: client.NodeSpec{Cluster: "example", Hypervisor: "host-a", Template: "small", Image: "test-amd64"},
	Taints:   []string{"example.org/unregistered:NoExecute"},
}

func nodeSetup(t *testing.T) (*env, *fakeHypervisor, *fakeImages) {
	e, h, images := vmSetup(t)
	e.signer()
	e.must(e.j.Cluster(ClusterOptions{Name: "example"}))
	e.j.S.Hypervisors = map[string]settings.Hypervisor{"host-a": {Addr: "a.example:16514", Driver: "bhyve"}}
	e.must(os.WriteFile(filepath.Join(e.j.S.LibvirtDir, "small.xml"), []byte(domainTemplate), 0o600))
	return e, h, images
}

func TestNode(t *testing.T) {
	e, h, images := nodeSetup(t)
	if nodes, err := e.j.Nodes(""); err != nil || nodes == nil || len(nodes) != 0 {
		t.Fatalf("nodes before any: %v %v", nodes, err)
	}
	e.must(e.j.NodeCreate("node-0", nodeRequest))
	if h.addr != "a.example:16514" || h.uri != "bhyve:///system" {
		t.Errorf("connected to %s %s", h.addr, h.uri)
	}
	text := e.opens("node-0", "node-0")
	for _, want := range []string{`cluster = "example"`, "k8s-client", `provider_id = "provisioner://host-a/node-0"`, `taints = ["example.org/unregistered:NoExecute"]`} {
		if !strings.Contains(text, want) {
			t.Errorf("no %s in the machine file of node-0: %s", want, text)
		}
	}
	cfg, err := machinefile.Parse([]byte(text))
	if err != nil || !slices.Contains(cfg.K8s.Conf, "K8S_PROVIDER_ID=provisioner://host-a/node-0") || !slices.Contains(cfg.K8s.Conf, "K8S_TAINTS=example.org/unregistered:NoExecute") {
		t.Errorf("the machine file of node-0 does not apply: %v", err)
	}
	if h.volumes["node-0.raw"] == "" || h.started != "node-0" {
		t.Errorf("volumes %v, started %q", h.volumes, h.started)
	}
	n, err := e.j.Node("node-0")
	if err != nil || n.Name != "node-0" || n.NodeSpec != nodeRequest.NodeSpec || n.State != client.NodeRunning || n.Created.IsZero() {
		t.Fatalf("node-0: %+v %v", n, err)
	}
	if nodes, _ := e.j.Nodes("other"); len(nodes) != 0 {
		t.Errorf("nodes of another cluster: %v", nodes)
	}

	e.must(e.j.NodeCreate("node-0", nodeRequest))
	if len(images.fetched) != 1 {
		t.Errorf("fetched %v for a node that was there", images.fetched)
	}
	other := nodeRequest
	other.Image = "other-amd64"
	if err := e.j.NodeCreate("node-0", other); err == nil || !strings.Contains(err.Error(), "exists") {
		t.Errorf("made node-0 again from another image: %v", err)
	}

	e.must(e.j.NodeDelete("node-0", ""))
	// The image's base stays for the next node
	if _, ok := h.volumes["node-0.raw"]; ok || len(h.volumes) != 1 || h.defined != "" {
		t.Errorf("left volumes %v, domain %q", h.volumes, h.defined)
	}
	for _, p := range []string{e.j.Store.CertDir("node-0"), e.j.Store.PlainPath("node-0"), e.j.Store.SealedPath("node-0")} {
		if _, err := os.Stat(p); err == nil {
			t.Errorf("left %s", p)
		}
	}
	if err := e.j.NodeDelete("node-0", ""); !errors.Is(err, ErrNotFound) {
		t.Errorf("deleted node-0 twice: %v", err)
	}
	if _, err := e.j.Node("node-0"); !errors.Is(err, ErrNotFound) {
		t.Errorf("node-0 after its delete: %v", err)
	}
}

func TestNodeChecks(t *testing.T) {
	e, _, images := nodeSetup(t)
	for field, set := range map[string]func(*client.NodeRequest){
		"cluster":    func(r *client.NodeRequest) { r.Cluster = "../example" },
		"hypervisor": func(r *client.NodeRequest) { r.Hypervisor = "host-b" },
		"template":   func(r *client.NodeRequest) { r.Template = "" },
		"image":      func(r *client.NodeRequest) { r.Image = "a b" },
		"taints":     func(r *client.NodeRequest) { r.Taints = []string{"a=b:NoSchedule;reboot"} },
		"owner":      func(r *client.NodeRequest) { r.Owner = "a b" },
	} {
		req := nodeRequest
		set(&req)
		if err := e.j.NodeCreate("node-0", req); err == nil || !strings.Contains(err.Error(), field) {
			t.Errorf("a bad %s: %v", field, err)
		}
	}
	if _, err := os.Stat(e.j.Store.CertDir("node-0")); err == nil {
		t.Error("a refused request left files")
	}
	if len(images.fetched) != 0 {
		t.Errorf("fetched %v", images.fetched)
	}
}

func TestNodeLeavesMachinesAlone(t *testing.T) {
	e, h, _ := nodeSetup(t)
	e.machine("dev-0")
	if err := e.j.NodeCreate("dev-0", nodeRequest); err == nil || !strings.Contains(err.Error(), "is a machine already") {
		t.Errorf("made a node over dev-0: %v", err)
	}
	if err := e.j.NodeDelete("dev-0", ""); !errors.Is(err, ErrNotFound) {
		t.Errorf("deleted dev-0: %v", err)
	}
	e.must(e.j.VM("vm-0", "test-amd64"))
	if err := e.j.NodeDelete("vm-0", ""); err == nil || !strings.Contains(err.Error(), "not a node") {
		t.Errorf("deleted vm-0: %v", err)
	}
	if h.volumes["vm-0.raw"] == "" || !store.Exists(e.j.Store.CertPath("vm-0")) || !store.Exists(e.j.Store.CertPath("dev-0")) {
		t.Error("a machine lost its VM or certificate")
	}
	if nodes, err := e.j.Nodes(""); err != nil || len(nodes) != 0 {
		t.Errorf("vm-0 is listed as a node: %v %v", nodes, err)
	}
}

func TestNodeTakesUpAFailedTry(t *testing.T) {
	e, h, _ := nodeSetup(t)
	h.failStage = "define"
	if err := e.j.NodeCreate("node-0", nodeRequest); err == nil {
		t.Fatal("no error")
	}
	sealed, err := os.ReadFile(e.j.Store.SealedPath("node-0"))
	e.must(err)
	h.failStage = ""
	e.must(e.j.NodeCreate("node-0", nodeRequest))
	if again, _ := os.ReadFile(e.j.Store.SealedPath("node-0")); string(again) != string(sealed) {
		t.Error("the second try sealed a new machine file")
	}

	h.failStage = "define"
	if err := e.j.NodeCreate("node-1", nodeRequest); err == nil {
		t.Fatal("no error")
	}
	e.must(e.j.NodeDelete("node-1", ""))
	if _, err := os.Stat(e.j.Store.SealedPath("node-1")); err == nil {
		t.Error("the delete left the machine file of a node without a VM")
	}
}

func TestNodeNeedsEveryHypervisor(t *testing.T) {
	e, h, _ := nodeSetup(t)
	e.must(e.j.NodeCreate("node-0", nodeRequest))
	e.j.S.Hypervisors["host-b"] = settings.Hypervisor{Addr: "b.example:16514", Driver: "qemu"}
	e.j.Hypervisor = func(addr, uri string) (Hypervisor, error) {
		if addr == "b.example:16514" {
			return nil, errors.New("no answer")
		}
		return h, nil
	}
	if _, err := e.j.Nodes(""); err == nil || !strings.Contains(err.Error(), "host-b") {
		t.Errorf("listed nodes without host-b: %v", err)
	}
	if err := e.j.NodeDelete("node-0", ""); err == nil || errors.Is(err, ErrNotFound) {
		t.Errorf("deleted node-0 without host-b: %v", err)
	}
	if err := e.j.NodeCreate("node-1", nodeRequest); err == nil {
		t.Error("made node-1 without host-b")
	}
}

// A node goes only for the owner it was made for, and a VM that is not a
// node's never goes
func TestNodeOwner(t *testing.T) {
	e, h, _ := nodeSetup(t)
	owned := nodeRequest
	owned.Owner = "owner.example"
	e.must(e.j.NodeCreate("node-0", owned))
	if n, err := e.j.Node("node-0"); err != nil || n.Owner != "owner.example" {
		t.Fatalf("node-0: %+v %v", n, err)
	}
	if err := e.j.NodeCreate("node-0", nodeRequest); err == nil || !strings.Contains(err.Error(), "exists") {
		t.Errorf("made owner.example's node-0 again for nobody: %v", err)
	}
	for _, other := range []string{"", "other.example"} {
		if err := e.j.NodeDelete("node-0", other); err == nil || !strings.Contains(err.Error(), "is owner.example's") {
			t.Errorf("deleted node-0 as %q: %v", other, err)
		}
	}
	if h.volumes["node-0.raw"] == "" || h.defined == "" || !store.Exists(e.j.Store.SealedPath("node-0")) {
		t.Fatal("a refused delete removed something")
	}
	e.must(e.j.NodeDelete("node-0", "owner.example"))

	e.must(e.j.NodeCreate("node-1", nodeRequest))
	if err := e.j.NodeDelete("node-1", "owner.example"); err == nil || !strings.Contains(err.Error(), "has no owner") {
		t.Errorf("deleted nobody's node-1 as owner.example: %v", err)
	}
	if h.volumes["node-1.raw"] == "" || !store.Exists(e.j.Store.SealedPath("node-1")) {
		t.Fatal("a refused delete removed something")
	}
	e.must(e.j.NodeDelete("node-1", ""))

	// What a failed try left is its owner's as well
	h.failStage = "define"
	if err := e.j.NodeCreate("node-2", owned); err == nil {
		t.Fatal("no error")
	}
	h.failStage = ""
	if err := e.j.NodeCreate("node-2", nodeRequest); err == nil || !strings.Contains(err.Error(), "is owner.example's") {
		t.Errorf("took up owner.example's node-2 for nobody: %v", err)
	}
	if err := e.j.NodeDelete("node-2", ""); err == nil || !strings.Contains(err.Error(), "is owner.example's") {
		t.Errorf("deleted the files of node-2 for nobody: %v", err)
	}

	// A VM of the node's name that this did not make stays, the node's files go
	h.defined, h.volumes["node-2.raw"] = "<domain type='bhyve'><name>node-2</name></domain>", "disk"
	e.must(e.j.NodeDelete("node-2", "owner.example"))
	if h.defined == "" || h.volumes["node-2.raw"] == "" {
		t.Error("removed a VM that carries no node's metadata")
	}
	if store.Exists(e.j.Store.SealedPath("node-2")) {
		t.Error("left the machine file of node-2")
	}
}
