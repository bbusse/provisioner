package jobs

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"text/template"
	"time"

	"github.com/bbusse/provisioner/internal/artifact"
	"github.com/bbusse/provisioner/internal/esp"
	"github.com/bbusse/provisioner/internal/libvirt"
	"github.com/bbusse/provisioner/internal/mtls"
	"github.com/bbusse/provisioner/internal/store"
)

// Hypervisor is where vm defines and starts a machine's VM
type Hypervisor interface {
	Exists(domain, volume string) (bool, error)
	Volume(name string) (bool, error)
	Volumes() ([]string, error)
	Upload(volume string, r io.Reader, size int64) (string, error)
	Dir() (string, error)
	Refresh() error
	Clone(from, to string) (string, error)
	ReadVolume(volume string, w io.Writer, offset, length int64) error
	WriteVolume(volume string, r io.Reader, offset, length int64) error
	DeleteVolume(volume string) error
	Define(xml string) error
	Start(domain string) error
	Domains() ([]libvirt.Domain, error)
	Remove(domain, volume string) error
	Close() error
	String() string
}

// Images is where vm gets a machine's disk image
type Images interface {
	Latest(name string) (*artifact.Artifact, error)
	Fetch(a *artifact.Artifact, dir string) (string, error)
	Link(a *artifact.Artifact) (string, error)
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

// VM has the hypervisor copy the disk image artifact disk-image-IMAGE to
// NAME.raw in its pool, puts name's certificate on its ESP, defines the
// domain from the template libvirt/NAME.xml and starts it
func (j *Jobs) VM(name, image string) error {
	return j.vm(name, image, name, j.S.Libvirt, nil)
}

// vm makes name's VM on the libvirtd at addr from the template
// libvirt/FROM.xml, a node's carries meta
func (j *Jobs) vm(name, image, from, addr string, meta map[string]string) error {
	if err := checkMachine(name); err != nil {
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
			return fmt.Errorf("%s has no certificate, run machine or config first: %w", name, err)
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
	base, err := j.base(h, images, a, j.S.LibvirtSSH[addr])
	if err != nil {
		return err
	}
	disk, err := h.Clone(base, volume)
	if err == nil {
		j.Log("%s copied %s to %s", h, base, disk)
		if err = j.writeESP(h, volume, files); err == nil {
			j.Log("put the certificate of %s on the ESP of %s", name, volume)
			var xml strings.Builder
			if err = tmpl.Execute(&xml, struct{ Name, Disk string }{name, disk}); err == nil {
				err = h.Define(xml.String())
			}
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

// Base puts the latest build of a disk image on a hypervisor ahead of the
// first VM of it, which then does not wait for the image to get there
func (j *Jobs) Base(image, hypervisor string) error {
	if store.CheckName(image) != nil {
		return fmt.Errorf("not an image name: %q", image)
	}
	hv, ok := j.S.Hypervisors[hypervisor]
	if !ok {
		return fmt.Errorf("no hypervisor %q in PROVISIONER_HYPERVISORS", hypervisor)
	}
	h, err := j.Hypervisor(hv.Addr, libvirt.URI(hv.Driver))
	if err != nil {
		return err
	}
	defer h.Close()
	images, err := j.Images()
	if err != nil {
		return err
	}
	a, err := images.Latest("disk-image-" + image)
	if err != nil {
		return err
	}
	base, err := j.base(h, images, a, j.S.LibvirtSSH[hv.Addr])
	if err != nil {
		return err
	}
	j.Log("%s has %s", h, base)
	return nil
}

// base is the volume of h that holds the disk image a as it was built. It
// goes there once, every disk made of it is a copy that h makes by itself.
// Where ssh reaches h at dest, h fetches it too, else it comes through here.
// The bases of the image's earlier builds go, no disk needs them
func (j *Jobs) base(h Hypervisor, images Images, a *artifact.Artifact, dest string) (string, error) {
	base := fmt.Sprintf("%s.%d.base", a.Name, a.ID)
	if ok, err := h.Volume(base); err != nil || ok {
		return base, err
	}
	j.Log("fetching %s of run %d from %s", a.Name, a.Run.ID, a.Created.Format(time.RFC3339))
	var err error
	if dest != "" {
		err = j.fetchOn(h, images, a, base, dest)
	} else {
		err = j.upload(h, images, a, base)
	}
	if err != nil {
		return "", err
	}

	// The base is there, so what goes wrong from here on is only logged
	volumes, err := h.Volumes()
	if err != nil {
		j.Log("could not list the volumes of %s: %v", h, err)
	}
	for _, v := range volumes {
		rest, ours := strings.CutPrefix(v, a.Name+".")
		id, isBase := strings.CutSuffix(rest, ".base")
		if v == base || !ours || !isBase || id == "" || strings.Trim(id, "0123456789") != "" {
			continue
		}
		if err := h.DeleteVolume(v); err != nil {
			j.Log("could not remove %s from %s: %v", v, h, err)
			continue
		}
		j.Log("removed %s from %s", v, h)
	}
	return base, nil
}

// fetchBase runs in a pool's directory $1 and unpacks the zip at $3 to $2.
// $2 is whole or not there, and what a try leaves behind goes
const fetchBase = `set -euo pipefail
cd "$1"
trap 'rm -f "$2.zip" "$2.part"' EXIT
if command -v fetch >/dev/null; then
    fetch -qo "$2.zip" "$3"
else
    curl -fsSLo "$2.zip" "$3"
fi
unzip -Z1 "$2.zip" | awk 'END { if (NR != 1) { print "the zip holds " NR " files, not one"; exit 1 } }'
unzip -p "$2.zip" | dd of="$2.part" bs=1048576 conv=sparse status=none
rm "$2.zip"
mv "$2.part" "$2"
`

// quote makes s one word of a sh command
func quote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// runSSH runs script with sh on dest. The login shell there may be any, so
// the script goes to sh's standard input and not onto the command line
func runSSH(dest, script string) error {
	cmd := exec.Command("ssh", "-o", "BatchMode=yes", "--", dest, "sh", "-s")
	cmd.Stdin = strings.NewReader(script)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("ssh %s: %w: %s", dest, err, bytes.TrimSpace(out))
	}
	return nil
}

// fetchOn has the hypervisor, where ssh reaches it at dest, download a and
// unpack it into its pool's directory. Nothing of the image comes through
// here, and of GitHub's token only the link it signs for a minute goes there
func (j *Jobs) fetchOn(h Hypervisor, images Images, a *artifact.Artifact, base, dest string) error {
	dir, err := h.Dir()
	if err != nil {
		return fmt.Errorf("%s can not fetch %s by itself: %w", h, a.Name, err)
	}
	link, err := images.Link(a)
	if err != nil {
		return err
	}
	if err := j.SSH(dest, fmt.Sprintf("set -- %s %s %s\n%s", quote(dir), quote(base), quote(link), fetchBase)); err != nil {
		return err
	}
	if err := h.Refresh(); err != nil {
		return err
	}
	if ok, err := h.Volume(base); err != nil || !ok {
		return fmt.Errorf("%s put %s into %s, but %s has no such volume: %v", dest, base, dir, h, err)
	}
	j.Log("%s fetched %s by itself", h, base)
	return nil
}

// upload fetches a to here and uploads it to h as base
func (j *Jobs) upload(h Hypervisor, images Images, a *artifact.Artifact, base string) error {
	dir, err := os.MkdirTemp(j.S.Tmp, "provisioner-vm-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	raw, err := images.Fetch(a, dir)
	if err != nil {
		return err
	}
	f, err := os.Open(raw)
	if err != nil {
		return err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return err
	}
	// An upload that broke off looks like any other volume, so it goes to a
	// name of its own and base is only ever a copy of a whole one
	part := base + ".part"
	if err := h.DeleteVolume(part); err != nil {
		return err
	}
	_, err = h.Upload(part, f, st.Size())
	if err == nil {
		_, err = h.Clone(part, base)
	}
	// base was not there before, so what is there of it now is this try's
	for _, v := range map[bool][]string{true: {part}, false: {part, base}}[err == nil] {
		if derr := h.DeleteVolume(v); derr != nil {
			j.Log("could not remove %s from %s: %v", v, h, derr)
		}
	}
	if err != nil {
		return err
	}
	j.Log("uploaded %s to %s as %s", filepath.Base(raw), h, base)
	return nil
}

// writeESP puts files on the EFI system partition of volume. Of the volume
// only its partition table and that partition come here, and only the
// partition goes back
func (j *Jobs) writeESP(h Hypervisor, volume string, files map[string][]byte) error {
	f, err := os.CreateTemp(j.S.Tmp, "provisioner-esp-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	defer f.Close()
	if err := h.ReadVolume(volume, f, 0, esp.Head); err != nil {
		return err
	}
	start, size, err := esp.Extent(f.Name())
	if err != nil {
		return err
	}
	if err := h.ReadVolume(volume, io.NewOffsetWriter(f, start), start, size); err != nil {
		return err
	}
	if err := esp.Write(f.Name(), files); err != nil {
		return err
	}
	return h.WriteVolume(volume, io.NewSectionReader(f, start, size), start, size)
}
