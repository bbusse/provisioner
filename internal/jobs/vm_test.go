package jobs

import (
	"archive/zip"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/bbusse/provisioner/internal/artifact"
	"github.com/bbusse/provisioner/internal/esp/esptest"
	"github.com/bbusse/provisioner/internal/libvirt"
	"github.com/bbusse/provisioner/internal/settings"
	"github.com/diskfs/go-diskfs/backend/file"
	"github.com/diskfs/go-diskfs/filesystem/fat32"
	"github.com/diskfs/go-diskfs/partition/gpt"
)

type fakeHypervisor struct {
	t         *testing.T
	exists    bool
	failStage string
	// The file each volume is, and how many bytes of them came and went
	volumes  map[string]string
	up, down int64
	defined  string
	started  string
	uri      string
	addr     string
	// Where its pool is a directory
	dir string
}

func (h *fakeHypervisor) Dir() (string, error) {
	if h.dir == "" {
		return "", errors.New("the storage pool is no directory")
	}
	return h.dir, nil
}

func (h *fakeHypervisor) Refresh() error {
	entries, err := os.ReadDir(h.dir)
	for _, e := range entries {
		h.volumes[e.Name()] = filepath.Join(h.dir, e.Name())
	}
	return err
}

func (h *fakeHypervisor) Exists(domain, volume string) (bool, error) {
	return h.exists || h.volumes[volume] != "", nil
}

func (h *fakeHypervisor) Volume(name string) (bool, error) { return h.volumes[name] != "", nil }

func (h *fakeHypervisor) Volumes() ([]string, error) {
	return slices.Collect(maps.Keys(h.volumes)), nil
}

func (h *fakeHypervisor) Clone(from, to string) (string, error) {
	if h.failStage == "clone "+to {
		return "", errors.New("clone failed")
	}
	data, err := os.ReadFile(h.volumes[from])
	if err != nil {
		return "", err
	}
	return h.put(to, data), nil
}

func (h *fakeHypervisor) put(volume string, data []byte) string {
	p := filepath.Join(h.t.TempDir(), volume)
	if err := os.WriteFile(p, data, 0o600); err != nil {
		h.t.Fatal(err)
	}
	h.volumes[volume] = p
	return "/var/lib/libvirt/images/" + volume
}

func (h *fakeHypervisor) ReadVolume(volume string, w io.Writer, offset, length int64) error {
	f, err := os.Open(h.volumes[volume])
	if err != nil {
		return err
	}
	defer f.Close()
	n, err := io.Copy(w, io.NewSectionReader(f, offset, length))
	h.down += n
	return err
}

func (h *fakeHypervisor) WriteVolume(volume string, r io.Reader, offset, length int64) error {
	if h.failStage == "esp" {
		return errors.New("write failed")
	}
	f, err := os.OpenFile(h.volumes[volume], os.O_WRONLY, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	n, err := io.Copy(io.NewOffsetWriter(f, offset), io.LimitReader(r, length))
	h.up += n
	if err == nil && n != length {
		err = fmt.Errorf("wrote %d of %d bytes", n, length)
	}
	return err
}

func (h *fakeHypervisor) Upload(volume string, r io.Reader, size int64) (string, error) {
	if h.failStage == "upload" {
		return "", errors.New("upload failed")
	}
	data, err := io.ReadAll(r)
	if err != nil || int64(len(data)) != size {
		h.t.Fatalf("uploaded %d of %d bytes: %v", len(data), size, err)
	}
	h.up += size
	return h.put(volume, data), nil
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
	// A later build of the image has a higher one
	build int64
	// The files in the zip that Link is of, and how often it was asked for
	files, linked int
}

func (f *fakeImages) Link(a *artifact.Artifact) (string, error) {
	f.linked++
	dir := f.t.TempDir()
	raw, err := os.ReadFile(esptest.Image(f.t, dir, gpt.EFISystemPartition))
	if err != nil {
		return "", err
	}
	p := filepath.Join(dir, a.Name+".zip")
	out, err := os.Create(p)
	if err != nil {
		return "", err
	}
	defer out.Close()
	z := zip.NewWriter(out)
	for i := range f.files {
		w, err := z.Create(fmt.Sprintf("test-amd64.%d.raw", i))
		if err != nil {
			return "", err
		}
		w.Write(raw)
	}
	return (&url.URL{Scheme: "file", Path: p}).String(), z.Close()
}

func (f *fakeImages) Latest(name string) (*artifact.Artifact, error) {
	if name != "disk-image-test-amd64" {
		return nil, errors.New("no artifact " + name)
	}
	a := &artifact.Artifact{ID: 2 + f.build, Name: name, Created: time.Date(2026, 10, 28, 6, 9, 23, 0, time.UTC)}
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
	images := &fakeImages{t: t, files: 1}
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

func vmCert(e *env, name string) {
	dir := e.j.Store.CertDir(name)
	e.must(os.MkdirAll(dir, 0o700))
	e.must(os.WriteFile(filepath.Join(dir, "ca.pem"), []byte("ca\n"), 0o600))
	e.must(os.WriteFile(e.j.Store.CertPath(name), []byte("cert of "+name+"\n"), 0o600))
	e.must(os.WriteFile(e.j.Store.KeyPath(name), []byte("key\n"), 0o600))
	e.must(os.WriteFile(filepath.Join(e.j.S.LibvirtDir, name+".xml"), []byte(domainTemplate), 0o600))
}

// The image goes to the hypervisor once, as a base that stays as it was
// built. A VM's disk is the hypervisor's copy of it, and all that comes and
// goes for one is its partition table and its ESP
func TestVMBase(t *testing.T) {
	e, h, images := vmSetup(t)
	const base, esp = "disk-image-test-amd64.2.base", 80 << 20
	e.must(e.j.VM("vm-0", "test-amd64"))
	if _, ok := h.volumes[base]; !ok || len(h.volumes) != 2 {
		t.Fatalf("volumes %v", h.volumes)
	}
	st, err := os.Stat(h.volumes[base])
	e.must(err)
	if h.up != st.Size()+esp || h.down != 1<<20+esp {
		t.Errorf("the first VM: %d up and %d down for an image of %d", h.up, h.down, st.Size())
	}

	vmCert(e, "vm-1")
	h.up, h.down = 0, 0
	e.must(e.j.VM("vm-1", "test-amd64"))
	if len(images.fetched) != 1 {
		t.Errorf("fetched %v for two VMs of one build", images.fetched)
	}
	if h.up != esp || h.down != 1<<20+esp {
		t.Errorf("the second VM: %d up and %d down", h.up, h.down)
	}
	if got := esptest.Read(t, h.volumes["vm-1.raw"], "/provision/client.pem"); got != "cert of vm-1\n" {
		t.Errorf("vm-1 has %q", got)
	}
	if got := esptest.Read(t, h.volumes["vm-0.raw"], "/provision/client.pem"); got != "cert\n" {
		t.Errorf("vm-0 has %q after vm-1 was made", got)
	}
	f, err := os.Open(h.volumes[base])
	e.must(err)
	defer f.Close()
	fs, err := fat32.Read(file.New(f, true), esp, 1<<20, 512)
	e.must(err)
	if _, err := fs.ReadFile("/provision/client.pem"); err == nil {
		t.Error("the base has a certificate")
	}

	// A later build takes the earlier one's place, and nothing else's
	for _, other := range []string{"disk-image-test-amd64.1.base.part", "disk-image-test-amd64.old.base", "disk-image-test-amd64.1.raw", "disk-image-test-arm64.1.base", "disk-image-test-amd64.1.1.base", "disk-image-test-amd64..base"} {
		h.put(other, nil)
	}
	h.put("disk-image-test-amd64.3.base.part", []byte("half an upload"))
	images.build = 1
	vmCert(e, "vm-2")
	e.must(e.j.VM("vm-2", "test-amd64"))
	if len(images.fetched) != 2 || h.volumes["disk-image-test-amd64.3.base"] == "" {
		t.Errorf("fetched %v, volumes %v", images.fetched, h.volumes)
	}
	if got := esptest.Read(t, h.volumes["vm-2.raw"], "/provision/client.pem"); got != "cert of vm-2\n" {
		t.Errorf("vm-2 has %q", got)
	}
	for _, gone := range []string{base, "disk-image-test-amd64.3.base.part"} {
		if _, ok := h.volumes[gone]; ok {
			t.Errorf("%s is still there", gone)
		}
	}
	if len(h.volumes) != 10 || !e.logged(`^removed disk-image-test-amd64\.2\.base from the fake hypervisor$`) {
		t.Errorf("volumes %v, log %q", slices.Sorted(maps.Keys(h.volumes)), e.log)
	}
}

// Where ssh reaches the hypervisor, it fetches and unpacks the image by
// itself. All that goes there from here is a link, and a VM's ESP
func TestVMFetchesOnTheHypervisor(t *testing.T) {
	for _, tool := range []string{"sh", "unzip", "awk", "dd"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skip(err)
		}
	}
	const base, esp = "disk-image-test-amd64.2.base", 80 << 20
	e, h, images := vmSetup(t)
	h.dir = filepath.Join(t.TempDir(), "it's a pool")
	e.must(os.Mkdir(h.dir, 0o700))
	e.j.S.Libvirt = "hypervisor.example:16514"
	e.j.S.LibvirtSSH = map[string]string{e.j.S.Libvirt: "ssh://hypervisor.example:2222"}
	var dests []string
	e.j.SSH = func(dest, script string) error {
		dests = append(dests, dest)
		cmd := exec.Command("sh", "-s")
		cmd.Stdin = strings.NewReader(script)
		if out, err := cmd.CombinedOutput(); err != nil {
			return fmt.Errorf("%w: %s", err, out)
		}
		return nil
	}

	images.files = 2
	if err := e.j.VM("vm-0", "test-amd64"); err == nil || !strings.Contains(err.Error(), "2 files") {
		t.Errorf("made a VM of a zip with two files: %v", err)
	}
	if left, _ := os.ReadDir(h.dir); len(left) != 0 || len(h.volumes) != 0 {
		t.Errorf("a try that failed left %d files, volumes %v", len(left), h.volumes)
	}

	images.files = 1
	e.must(e.j.VM("vm-0", "test-amd64"))
	if h.volumes[base] != filepath.Join(h.dir, base) || len(h.volumes) != 2 {
		t.Errorf("volumes %v", h.volumes)
	}
	if left, _ := os.ReadDir(h.dir); len(left) != 1 {
		t.Errorf("left %d files in the pool, want only the base", len(left))
	}
	if len(images.fetched) != 0 || images.linked != 2 || h.up != esp {
		t.Errorf("fetched %v, %d links, %d bytes up", images.fetched, images.linked, h.up)
	}
	if !slices.Equal(dests, []string{"ssh://hypervisor.example:2222", "ssh://hypervisor.example:2222"}) {
		t.Errorf("ran on %v", dests)
	}
	if got := esptest.Read(t, h.volumes["vm-0.raw"], "/provision/client.pem"); got != "cert\n" {
		t.Errorf("vm-0 has %q", got)
	}
	if !e.logged(`^the fake hypervisor fetched disk-image-test-amd64\.2\.base by itself$`) {
		t.Errorf("log %q", e.log)
	}

	// A pool that is no directory has no place to fetch to
	e, h, _ = vmSetup(t)
	e.j.S.LibvirtSSH = map[string]string{"": "ssh://hypervisor.example"}
	e.j.SSH = func(string, string) error { t.Error("ran a script"); return nil }
	if err := e.j.VM("vm-0", "test-amd64"); err == nil || !strings.Contains(err.Error(), "no directory") {
		t.Errorf("fetched into a pool that is no directory: %v", err)
	}
}

// A base that was put on a hypervisor ahead of time is the one its VMs are
// copies of, so none of them fetches the image
func TestBase(t *testing.T) {
	e, h, images := vmSetup(t)
	e.j.S.Hypervisors = map[string]settings.Hypervisor{"host-a": {Addr: "a.example:16514", Driver: "bhyve"}}
	e.j.S.Libvirt = "a.example:16514"
	for range 2 {
		e.must(e.j.Base("test-amd64", "host-a"))
	}
	if h.volumes["disk-image-test-amd64.2.base"] == "" || len(h.volumes) != 1 || len(images.fetched) != 1 {
		t.Errorf("volumes %v, fetched %v", h.volumes, images.fetched)
	}
	if h.addr != "a.example:16514" || h.uri != "bhyve:///system" || !e.logged(`^the fake hypervisor has disk-image-test-amd64\.2\.base$`) {
		t.Errorf("connected to %s %s, log %q", h.addr, h.uri, e.log)
	}
	e.must(e.j.VM("vm-0", "test-amd64"))
	if len(images.fetched) != 1 || h.volumes["vm-0.raw"] == "" {
		t.Errorf("a VM after its base: fetched %v, volumes %v", images.fetched, h.volumes)
	}
	for image, on := range map[string]string{"test-amd64": "host-b", "../test": "host-a", "missing": "host-a"} {
		if err := e.j.Base(image, on); err == nil {
			t.Errorf("put %q on %q", image, on)
		}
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
	// What breaks before the base is whole leaves nothing, what breaks after
	// leaves the base and no disk
	const base = "disk-image-test-amd64.2.base"
	for stage, left := range map[string]int{"upload": 0, "clone " + base: 0, "clone vm-0.raw": 1, "esp": 1, "define": 1} {
		e, h, _ := vmSetup(t)
		h.failStage = stage
		if err := e.j.VM("vm-0", "test-amd64"); err == nil {
			t.Errorf("%s: no error", stage)
		}
		if _, ok := h.volumes[base]; len(h.volumes) != left || ok != (left == 1) {
			t.Errorf("%s: left %v", stage, h.volumes)
		}
		if tmp, _ := os.ReadDir(e.j.S.Tmp); len(tmp) != 0 {
			t.Errorf("%s: left %d files in %s", stage, len(tmp), e.j.S.Tmp)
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
