package jobs

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/bbusse/provisioner/internal/artifact"
	"github.com/bbusse/provisioner/internal/esp/esptest"
	"github.com/bbusse/provisioner/internal/libvirt"
	"github.com/diskfs/go-diskfs/partition/gpt"
)

type fakeHypervisor struct {
	t         *testing.T
	exists    bool
	failStage string
	volumes   map[string]string
	defined   string
	started   string
	uri       string
	addr      string
}

func (h *fakeHypervisor) Exists(domain, volume string) (bool, error) {
	return h.exists || h.volumes[volume] != "", nil
}

func (h *fakeHypervisor) Upload(volume string, r io.Reader, size int64) (string, error) {
	if h.failStage == "upload" {
		return "", errors.New("upload failed")
	}
	p := filepath.Join(h.t.TempDir(), volume)
	data, err := io.ReadAll(r)
	if err != nil || int64(len(data)) != size {
		h.t.Fatalf("uploaded %d of %d bytes: %v", len(data), size, err)
	}
	if err := os.WriteFile(p, data, 0o600); err != nil {
		h.t.Fatal(err)
	}
	h.volumes[volume] = p
	return "/var/lib/libvirt/images/" + volume, nil
}

func (h *fakeHypervisor) DeleteVolume(volume string) error {
	delete(h.volumes, volume)
	return nil
}

func (h *fakeHypervisor) Define(xml string) error {
	if h.failStage == "define" {
		return errors.New("define failed")
	}
	h.defined = xml
	return nil
}

func (h *fakeHypervisor) Start(domain string) error {
	if h.failStage == "start" {
		return errors.New("start failed")
	}
	h.started = domain
	return nil
}

func (h *fakeHypervisor) Domains() ([]libvirt.Domain, error) {
	if h.defined == "" {
		return nil, nil
	}
	d, err := libvirt.ParseDomain(h.defined)
	if d == nil {
		return nil, err
	}
	d.Running = h.started == d.Name
	return []libvirt.Domain{*d}, nil
}

func (h *fakeHypervisor) Remove(domain, volume string) error {
	h.defined, h.started = "", ""
	return h.DeleteVolume(volume)
}

func (h *fakeHypervisor) Close() error   { return nil }
func (h *fakeHypervisor) String() string { return "the fake hypervisor" }

type fakeImages struct {
	t       *testing.T
	fetched []string
}

func (f *fakeImages) Latest(name string) (*artifact.Artifact, error) {
	if name != "disk-image-test-amd64" {
		return nil, errors.New("no artifact " + name)
	}
	a := &artifact.Artifact{ID: 2, Name: name, Created: time.Date(2026, 10, 28, 6, 9, 23, 0, time.UTC)}
	a.Run.ID = 12
	return a, nil
}

func (f *fakeImages) Fetch(a *artifact.Artifact, dir string) (string, error) {
	f.fetched = append(f.fetched, a.Name)
	return esptest.Image(f.t, dir, gpt.EFISystemPartition), nil
}

const domainTemplate = `<domain type='bhyve'><name>{{.Name}}</name><devices><disk type='file' device='disk'><source file='{{.Disk}}'/></disk></devices></domain>
`

func vmSetup(t *testing.T) (*env, *fakeHypervisor, *fakeImages) {
	e := setup(t)
	e.j.S.LibvirtDir = filepath.Join(e.dir, "libvirt")
	e.j.S.Tmp = t.TempDir()
	h := &fakeHypervisor{t: t, volumes: map[string]string{}}
	images := &fakeImages{t: t}
	e.j.Hypervisor = func(addr, uri string) (Hypervisor, error) {
		h.addr, h.uri = addr, uri
		return h, nil
	}
	e.j.Images = func() (Images, error) { return images, nil }
	dir := e.j.Store.CertDir("vm-0")
	e.must(os.MkdirAll(dir, 0o700))
	e.must(os.WriteFile(filepath.Join(dir, "ca.pem"), []byte("ca\n"), 0o600))
	e.must(os.WriteFile(e.j.Store.CertPath("vm-0"), []byte("cert\n"), 0o600))
	e.must(os.WriteFile(e.j.Store.KeyPath("vm-0"), []byte("key\n"), 0o600))
	e.must(os.MkdirAll(e.j.S.LibvirtDir, 0o700))
	e.must(os.WriteFile(filepath.Join(e.j.S.LibvirtDir, "vm-0.xml"), []byte(domainTemplate), 0o600))
	return e, h, images
}

func TestVM(t *testing.T) {
	e, h, _ := vmSetup(t)
	e.must(e.j.VM("vm-0", "test-amd64"))
	disk := h.volumes["vm-0.raw"]
	if disk == "" {
		t.Fatal("no volume vm-0.raw")
	}
	for name, want := range map[string]string{
		"/provision/ca.pem":       "ca\n",
		"/provision/client.pem":   "cert\n",
		"/provision/client.key":   "key\n",
		"/provision/pinnedpubkey": "sha256//pin\n",
	} {
		if got := esptest.Read(t, disk, name); got != want {
			t.Errorf("%s: %q, want %q", name, got, want)
		}
	}
	if !strings.Contains(h.defined, "<name>vm-0</name>") || !strings.Contains(h.defined, "<source file='/var/lib/libvirt/images/vm-0.raw'/>") {
		t.Errorf("defined %s", h.defined)
	}
	if h.started != "vm-0" {
		t.Errorf("started %q", h.started)
	}
	if h.uri != "bhyve:///system" {
		t.Errorf("connected to %q for a bhyve domain", h.uri)
	}
	if !e.logged(`^fetching disk-image-test-amd64 of run 12 from 2026-10-28T06:09:23Z$`) || !e.logged(`^vm-0 runs on the fake hypervisor$`) {
		t.Errorf("log %q", e.log)
	}
	if left, _ := os.ReadDir(e.j.S.Tmp); len(left) != 0 {
		t.Errorf("left %d files in %s", len(left), e.j.S.Tmp)
	}
	if err := e.j.VM("vm-0", "test-amd64"); err == nil || !strings.Contains(err.Error(), "already") {
		t.Errorf("made vm-0 twice: %v", err)
	}
}

func TestVMChecksBeforeFetching(t *testing.T) {
	e, h, images := vmSetup(t)
	h.exists = true
	if err := e.j.VM("vm-0", "test-amd64"); err == nil || !strings.Contains(err.Error(), "already") {
		t.Errorf("made vm-0 over an existing domain: %v", err)
	}
	h.exists = false
	if err := e.j.VM("vm-1", "test-amd64"); err == nil || !strings.Contains(err.Error(), "no certificate") {
		t.Errorf("made vm-1 without a certificate: %v", err)
	}
	e.must(os.Remove(filepath.Join(e.j.S.LibvirtDir, "vm-0.xml")))
	if err := e.j.VM("vm-0", "test-amd64"); err == nil || !strings.Contains(err.Error(), "no domain template") {
		t.Errorf("made vm-0 without a template: %v", err)
	}
	if err := e.j.VM("../vm-0", "test-amd64"); err == nil {
		t.Error("took ../vm-0 as a name")
	}
	e.must(os.WriteFile(filepath.Join(e.j.S.LibvirtDir, "vm-0.xml"), []byte("<domain><name>{{.Name}}</name></domain>"), 0o600))
	if err := e.j.VM("vm-0", "test-amd64"); err == nil || !strings.Contains(err.Error(), "no <domain type>") {
		t.Errorf("made vm-0 from a template without a domain type: %v", err)
	}
	if len(images.fetched) != 0 {
		t.Errorf("fetched %v", images.fetched)
	}
}

func TestVMCleansUp(t *testing.T) {
	for _, stage := range []string{"upload", "define"} {
		e, h, _ := vmSetup(t)
		h.failStage = stage
		if err := e.j.VM("vm-0", "test-amd64"); err == nil {
			t.Errorf("%s: no error", stage)
		}
		if len(h.volumes) != 0 {
			t.Errorf("%s: left %v", stage, h.volumes)
		}
	}
	e, h, _ := vmSetup(t)
	h.failStage = "start"
	if err := e.j.VM("vm-0", "test-amd64"); err == nil || !strings.Contains(err.Error(), "defined vm-0") {
		t.Errorf("start: %v", err)
	}
	if h.volumes["vm-0.raw"] == "" || h.defined == "" {
		t.Error("start: removed what it defined")
	}
}
