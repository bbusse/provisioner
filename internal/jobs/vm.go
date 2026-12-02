package jobs

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"text/template"
	"time"

	"github.com/bbusse/provisioner/internal/artifact"
	"github.com/bbusse/provisioner/internal/esp"
	"github.com/bbusse/provisioner/internal/libvirt"
	"github.com/bbusse/provisioner/internal/mtls"
)

// Hypervisor is where vm defines and starts a device's VM
type Hypervisor interface {
	Exists(domain, volume string) (bool, error)
	Upload(volume string, r io.Reader, size int64) (string, error)
	DeleteVolume(volume string) error
	Define(xml string) error
	Start(domain string) error
	Domains() ([]libvirt.Domain, error)
	Remove(domain, volume string) error
	Close() error
	String() string
}

// Images is where vm gets a device's disk image
type Images interface {
	Latest(name string) (*artifact.Artifact, error)
	Fetch(a *artifact.Artifact, dir string) (string, error)
}

func (j *Jobs) openHypervisor(addr, uri string) (Hypervisor, error) {
	if filepath.IsAbs(addr) {
		return libvirt.Open(addr, uri, j.S.LibvirtPool, nil)
	}
	cfg, err := mtls.ClientConfig(j.S.LibvirtCert, j.S.LibvirtKey, j.S.LibvirtCA)
	if err != nil {
		return nil, fmt.Errorf("libvirt: %w", err)
	}
	return libvirt.Open(addr, uri, j.S.LibvirtPool, cfg)
}

var reDomainType = regexp.MustCompile(`<domain\s[^>]*type=['"]([a-z]+)['"]`)

func (j *Jobs) openImages() (Images, error) {
	token, err := os.ReadFile(j.S.GitHubToken)
	if err != nil {
		return nil, fmt.Errorf("GitHub token: %w", err)
	}
	return artifact.Parse(j.S.VMSource, strings.TrimSpace(string(token)))
}

// VM puts the disk image artifact disk-image-IMAGE with name's certificate
// on its ESP into the hypervisor's pool as NAME.raw, defines the domain
// from the template libvirt/NAME.xml and starts it
func (j *Jobs) VM(name, image string) error {
	return j.vm(name, image, name, j.S.Libvirt, nil)
}

// vm makes name's VM on the libvirtd at addr from the template
// libvirt/FROM.xml, a node's carries meta
func (j *Jobs) vm(name, image, from, addr string, meta map[string]string) error {
	if err := checkDevice(name); err != nil {
		return err
	}
	if image == "" {
		return errors.New("no image, e.g. gentoo-k8s-amd64")
	}
	files := map[string][]byte{}
	for dest, src := range map[string]string{
		"/provision/ca.pem":     filepath.Join(j.Store.CertDir(name), "ca.pem"),
		"/provision/client.pem": j.Store.CertPath(name),
		"/provision/client.key": j.Store.KeyPath(name),
	} {
		data, err := os.ReadFile(src)
		if err != nil {
			return fmt.Errorf("%s has no certificate, run device or config first: %w", name, err)
		}
		files[dest] = data
	}
	text, err := os.ReadFile(filepath.Join(j.S.LibvirtDir, from+".xml"))
	if err != nil {
		return fmt.Errorf("no domain template for %s: %w", from, err)
	}
	def := string(text)
	if meta != nil {
		if def, err = libvirt.WithMetadata(def, meta); err != nil {
			return fmt.Errorf("the domain template for %s: %w", from, err)
		}
	}
	tmpl, err := template.New(from).Option("missingkey=error").Parse(def)
	if err != nil {
		return err
	}
	// The domain type picks the libvirt driver, bhyve on FreeBSD, kvm on Linux
	m := reDomainType.FindSubmatch(text)
	if m == nil {
		return fmt.Errorf("the domain template for %s has no <domain type>", from)
	}

	h, err := j.Hypervisor(addr, libvirt.URI(string(m[1])))
	if err != nil {
		return err
	}
	defer h.Close()
	volume := name + ".raw"
	if exists, err := h.Exists(name, volume); err != nil {
		return err
	} else if exists {
		return fmt.Errorf("%s has a domain %s or a volume %s already", h, name, volume)
	}

	images, err := j.Images()
	if err != nil {
		return err
	}
	a, err := images.Latest("disk-image-" + image)
	if err != nil {
		return err
	}
	j.Log("fetching %s of run %d from %s", a.Name, a.Run.ID, a.Created.Format(time.RFC3339))
	dir, err := os.MkdirTemp(j.S.Tmp, "provisioner-vm-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	raw, err := images.Fetch(a, dir)
	if err != nil {
		return err
	}
	if err := esp.Write(raw, files); err != nil {
		return err
	}
	j.Log("put the certificate of %s on the ESP of %s", name, filepath.Base(raw))

	f, err := os.Open(raw)
	if err != nil {
		return err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return err
	}
	disk, err := h.Upload(volume, f, st.Size())
	if err == nil {
		j.Log("uploaded %s to %s as %s", filepath.Base(raw), h, disk)
		var xml strings.Builder
		if err = tmpl.Execute(&xml, struct{ Name, Disk string }{name, disk}); err == nil {
			err = h.Define(xml.String())
		}
	}
	if err != nil {
		if derr := h.DeleteVolume(volume); derr != nil {
			j.Log("could not remove %s from %s: %v", volume, h, derr)
		}
		return err
	}
	if err := h.Start(name); err != nil {
		return fmt.Errorf("defined %s on %s, but could not start it: %w", name, h, err)
	}
	j.Log("%s runs on %s", name, h)
	return nil
}
