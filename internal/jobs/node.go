package jobs

import (
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/bbusse/provisioner/client"
	"github.com/bbusse/provisioner/internal/libvirt"
	"github.com/bbusse/provisioner/internal/machinefile"
	"github.com/bbusse/provisioner/internal/store"
)

var ErrNotFound = client.ErrNotFound

// A node is a machine with a VM that this made: Its domain carries metadata
// and certs/NAME/node marks its files. Only what carries one of the two is
// ever removed, and only for the owner both name
func (j *Jobs) nodeMarker(name string) string {
	return filepath.Join(j.Store.CertDir(name), "node")
}

// nodeOwner is who the marker says the node's files belong to
func (j *Jobs) nodeOwner(name string) (owner string, marked bool, err error) {
	data, err := os.ReadFile(j.nodeMarker(name))
	if errors.Is(err, fs.ErrNotExist) {
		return "", false, nil
	}
	return strings.TrimSpace(string(data)), err == nil, err
}

func notOwners(name, owner string) error {
	if owner == "" {
		return fmt.Errorf("node %s has no owner", name)
	}
	return fmt.Errorf("node %s is %s's", name, owner)
}

// eachHypervisor calls do with every hypervisor and fails when one does not
// answer: Without it a node there looks deleted, or a name looks free
func (j *Jobs) eachHypervisor(do func(name string, h Hypervisor) error) error {
	if len(j.S.Hypervisors) == 0 {
		return errors.New("no hypervisors, set PROVISIONER_HYPERVISORS")
	}
	for _, name := range slices.Sorted(maps.Keys(j.S.Hypervisors)) {
		hv := j.S.Hypervisors[name]
		h, err := j.Hypervisor(hv.Addr, libvirt.URI(hv.Driver))
		if err != nil {
			return fmt.Errorf("hypervisor %s: %w", name, err)
		}
		err = do(name, h)
		h.Close()
		if err != nil {
			return fmt.Errorf("hypervisor %s: %w", name, err)
		}
	}
	return nil
}

// Nodes lists the nodes of cluster, of every cluster when it is empty
func (j *Jobs) Nodes(cluster string) ([]client.Node, error) {
	nodes := []client.Node{}
	err := j.eachHypervisor(func(on string, h Hypervisor) error {
		domains, err := h.Domains()
		if err != nil {
			return err
		}
		for _, d := range domains {
			if cluster != "" && d.Meta["cluster"] != cluster {
				continue
			}
			n := client.Node{Name: d.Name, State: client.NodeStopped}
			n.Cluster, n.Hypervisor, n.Template, n.Image = d.Meta["cluster"], on, d.Meta["template"], d.Meta["image"]
			n.Owner = d.Meta["owner"]
			n.Created, _ = time.Parse(time.RFC3339, d.Meta["created"])
			if d.Running {
				n.State = client.NodeRunning
			}
			nodes = append(nodes, n)
		}
		return nil
	})
	sort.Slice(nodes, func(a, b int) bool { return nodes[a].Name < nodes[b].Name })
	return nodes, err
}

func (j *Jobs) Node(name string) (*client.Node, error) {
	nodes, err := j.Nodes("")
	if err != nil {
		return nil, err
	}
	for _, n := range nodes {
		if n.Name == name {
			return &n, nil
		}
	}
	return nil, fmt.Errorf("node %s: %w", name, ErrNotFound)
}

// NodeCreate makes the machine name as a client of the cluster that registers
// with its provider ID and the taints, seals its machine file where it is
// served from, and then makes and starts its VM
// A node that is there already with the same request is left alone, what an
// earlier try of the same owner left behind is taken up again
func (j *Jobs) NodeCreate(name string, req client.NodeRequest) error {
	if err := checkMachine(name); err != nil {
		return err
	}
	for what, v := range map[string]string{"cluster": req.Cluster, "template": req.Template, "image": req.Image} {
		if store.CheckName(v) != nil {
			return fmt.Errorf("not a %s name: %q", what, v)
		}
	}
	if req.Owner != "" && store.CheckName(req.Owner) != nil {
		return fmt.Errorf("not an owner name: %q", req.Owner)
	}
	hv, ok := j.S.Hypervisors[req.Hypervisor]
	if !ok {
		return fmt.Errorf("no hypervisor %q in PROVISIONER_HYPERVISORS", req.Hypervisor)
	}
	providerID := client.Node{Name: name, NodeSpec: req.NodeSpec}.ProviderID()
	if err := machinefile.CheckRegistration(providerID, req.Taints); err != nil {
		return err
	}
	switch n, err := j.Node(name); {
	case err == nil:
		if n.NodeSpec != req.NodeSpec {
			return fmt.Errorf("node %s exists on %s with cluster %s, template %s, image %s and owner %q", name, n.Hypervisor, n.Cluster, n.Template, n.Image, n.Owner)
		}
		j.Log("node %s is on %s already", name, n.Hypervisor)
		return nil
	case !errors.Is(err, ErrNotFound):
		return err
	}

	owner, marked, err := j.nodeOwner(name)
	if err != nil {
		return err
	}
	if marked && owner != req.Owner {
		return notOwners(name, owner)
	}
	if !marked {
		for _, p := range []string{j.Store.CertDir(name), j.Store.PlainPath(name), j.Store.SealedPath(name)} {
			if _, err := os.Stat(p); err == nil {
				return fmt.Errorf("%s is a machine already, %s exists", name, p)
			}
		}
		if err := store.PrivateDir(j.S.CertsDir, j.Store.CertDir(name)); err != nil {
			return err
		}
		if err := store.WriteFile(j.nodeMarker(name), []byte(req.Owner+"\n"), 0o600); err != nil {
			return err
		}
	}
	if !store.Exists(j.Store.SealedPath(name)) {
		if err := os.Remove(j.Store.PlainPath(name)); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		more := "provider_id = " + tomlString(providerID) + "\n"
		if len(req.Taints) > 0 {
			more += "taints = " + tomlList(req.Taints) + "\n"
		}
		if err := j.Config(ConfigOptions{Name: name, K8s: req.Cluster + ":client", NoWG: true, k8s: more}); err != nil {
			return err
		}
	}
	if err := j.publish(name); err != nil {
		return err
	}
	return j.vm(name, req.Image, req.Template, hv.Addr, map[string]string{
		"cluster": req.Cluster, "template": req.Template, "image": req.Image, "owner": req.Owner,
		"created": time.Now().UTC().Format(time.RFC3339),
	})
}

// NodeDelete removes owner's node: Its VM and disk from whichever hypervisor
// has them, then its machine file and certificate. It answers ErrNotFound
// once nothing of the node is left
// A VM only goes with a node's metadata that names owner. One of that name
// without metadata is somebody else's, and a disk without a VM may be, so
// both stay
func (j *Jobs) NodeDelete(name, owner string) error {
	if err := checkMachine(name); err != nil {
		return err
	}
	have, marked, err := j.nodeOwner(name)
	if err != nil {
		return err
	}
	if marked && have != owner {
		return notOwners(name, have)
	}
	volume := name + ".raw"
	found := marked
	err = j.eachHypervisor(func(on string, h Hypervisor) error {
		domains, err := h.Domains()
		if err != nil {
			return err
		}
		i := slices.IndexFunc(domains, func(d libvirt.Domain) bool { return d.Name == name })
		if i < 0 {
			exists, err := h.Exists(name, volume)
			if err != nil || !exists {
				return err
			}
			if !marked {
				return fmt.Errorf("%s is not a node", name)
			}
			j.Log("left %s on %s, a domain or volume without a node's metadata", name, on)
			return nil
		}
		if have := domains[i].Meta["owner"]; have != owner {
			return notOwners(name, have)
		}
		if err := h.Remove(name, volume); err != nil {
			return err
		}
		j.Log("removed %s from %s", name, on)
		found = true
		return nil
	})
	if err != nil {
		return err
	}
	if !found {
		return fmt.Errorf("node %s: %w", name, ErrNotFound)
	}
	if !marked {
		return nil
	}
	for _, p := range []string{j.Store.SealedPath(name), j.Store.PlainPath(name)} {
		if err := os.Remove(p); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
	}
	if err := os.RemoveAll(j.Store.CertDir(name)); err != nil {
		return err
	}
	j.Log("removed the machine file and certificate of %s", name)
	if err := j.publish(name); err != nil {
		j.Log("did not push the removal of machines/%s.cms: %v", name, err)
	}
	return nil
}
