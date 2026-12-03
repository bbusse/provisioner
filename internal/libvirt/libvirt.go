package libvirt

import (
	"crypto/tls"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"path/filepath"
	"slices"
	"strings"
	"time"

	golibvirt "github.com/digitalocean/go-libvirt"
	"github.com/digitalocean/go-libvirt/socket"
	"github.com/digitalocean/go-libvirt/socket/dialers"
)

const timeout = 15 * time.Second

type Client struct {
	l    *golibvirt.Libvirt
	pool golibvirt.StoragePool
	name string
}

type dialer struct {
	addr string
	cfg  *tls.Config
}

// Dial connects and reads the byte libvirtd sends after the handshake, 1 if
// it accepted the client certificate
func (d dialer) Dial() (net.Conn, error) {
	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: timeout}, "tcp", d.addr, d.cfg)
	if err != nil {
		return nil, err
	}
	b := make([]byte, 1)
	conn.SetReadDeadline(time.Now().Add(timeout))
	if _, err := io.ReadFull(conn, b); err != nil {
		conn.Close()
		return nil, err
	}
	if b[0] != 1 {
		conn.Close()
		return nil, errors.New("libvirtd refused the client certificate")
	}
	conn.SetReadDeadline(time.Time{})
	return conn, nil
}

// URI is the libvirt connection for a domain type, kvm domains run on qemu
func URI(domainType string) string {
	if domainType == "kvm" {
		domainType = "qemu"
	}
	return domainType + ":///system"
}

// Open connects to libvirtd, to its TLS port at addr or to its local socket
// when addr is a path, with the driver of uri and to its storage pool
func Open(addr, uri, pool string, cfg *tls.Config) (*Client, error) {
	var d socket.Dialer = dialer{addr, cfg}
	if filepath.IsAbs(addr) {
		d = dialers.NewLocal(dialers.WithSocket(addr))
	}
	l := golibvirt.NewWithDialer(d)
	if err := l.ConnectToURI(golibvirt.ConnectURI(uri)); err != nil {
		return nil, fmt.Errorf("libvirt %s: %w", addr, err)
	}
	p, err := l.StoragePoolLookupByName(pool)
	if err != nil {
		l.Disconnect()
		return nil, fmt.Errorf("libvirt %s: storage pool %s: %w", addr, pool, err)
	}
	return &Client{l: l, pool: p, name: addr}, nil
}

func (c *Client) String() string { return c.name }

func (c *Client) Close() error { return c.l.Disconnect() }

func is(err error, code golibvirt.ErrorNumber) bool {
	var e golibvirt.Error
	return errors.As(err, &e) && e.Code == uint32(code)
}

// Exists tells whether a domain or a volume of the pool is called name
func (c *Client) Exists(domain, volume string) (bool, error) {
	if _, err := c.l.DomainLookupByName(domain); err == nil {
		return true, nil
	} else if !is(err, golibvirt.ErrNoDomain) {
		return false, err
	}
	return c.Volume(volume)
}

// Volume tells whether the pool has a volume called name
func (c *Client) Volume(name string) (bool, error) {
	if _, err := c.l.StorageVolLookupByName(c.pool, name); err == nil {
		return true, nil
	} else if !is(err, golibvirt.ErrNoStorageVol) {
		return false, err
	}
	return false, nil
}

// Volumes lists the pool's volumes by name
func (c *Client) Volumes() ([]string, error) {
	vols, _, err := c.l.StoragePoolListAllVolumes(c.pool, 1, 0)
	if err != nil {
		return nil, err
	}
	names := make([]string, len(vols))
	for i, v := range vols {
		names[i] = v.Name
	}
	return names, nil
}

// poolDir is the directory of a pool whose volumes are files in one
func poolDir(desc string) (string, error) {
	var p struct {
		Type string `xml:"type,attr"`
		Path string `xml:"target>path"`
	}
	if err := xml.Unmarshal([]byte(desc), &p); err != nil {
		return "", err
	}
	if p.Type != "dir" || !filepath.IsAbs(p.Path) {
		return "", fmt.Errorf("the storage pool is of type %q at %q, not a directory", p.Type, p.Path)
	}
	return p.Path, nil
}

// Dir is the directory the pool's volumes are files in
func (c *Client) Dir() (string, error) {
	desc, err := c.l.StoragePoolGetXMLDesc(c.pool, 0)
	if err != nil {
		return "", err
	}
	return poolDir(desc)
}

// Refresh has the pool find the files that were put into its directory
func (c *Client) Refresh() error {
	return c.l.StoragePoolRefresh(c.pool, 0)
}

// volumeXML is a raw volume of size bytes with nothing of it allocated.
// Without the allocation libvirt takes it to be the capacity and zeroes the
// whole file first. Where the filesystem has no fallocate, ZFS, it does that
// through one mapping of the file's length, which takes as much memory as
// the volume is big and has taken a host down
func volumeXML(name string, size uint64) string {
	return fmt.Sprintf("<volume><name>%s</name><capacity unit='bytes'>%d</capacity><allocation unit='bytes'>0</allocation><target><format type='raw'/></target></volume>", name, size)
}

// Upload creates the raw volume name of size bytes from r and returns its
// path on the host
func (c *Client) Upload(name string, r io.Reader, size int64) (string, error) {
	vol, err := c.l.StorageVolCreateXML(c.pool, volumeXML(name, uint64(size)), 0)
	if err != nil {
		return "", err
	}
	if err := c.l.StorageVolUpload(vol, r, 0, uint64(size), 0); err != nil {
		return "", err
	}
	return c.l.StorageVolGetPath(vol)
}

// Clone creates the raw volume to as a copy of the volume from and returns
// its path on the host, which copies by itself, nothing of it comes here
func (c *Client) Clone(from, to string) (string, error) {
	src, err := c.l.StorageVolLookupByName(c.pool, from)
	if err != nil {
		return "", err
	}
	_, size, _, err := c.l.StorageVolGetInfo(src)
	if err != nil {
		return "", err
	}
	vol, err := c.l.StorageVolCreateXMLFrom(c.pool, volumeXML(to, size), src, 0)
	if err != nil {
		return "", err
	}
	return c.l.StorageVolGetPath(vol)
}

// ReadVolume writes length bytes of the volume name, from offset on, to w
func (c *Client) ReadVolume(name string, w io.Writer, offset, length int64) error {
	vol, err := c.l.StorageVolLookupByName(c.pool, name)
	if err != nil {
		return err
	}
	return c.l.StorageVolDownload(vol, w, uint64(offset), uint64(length), 0)
}

// WriteVolume replaces length bytes of the volume name, from offset on, with
// what r has
func (c *Client) WriteVolume(name string, r io.Reader, offset, length int64) error {
	vol, err := c.l.StorageVolLookupByName(c.pool, name)
	if err != nil {
		return err
	}
	return c.l.StorageVolUpload(vol, r, uint64(offset), uint64(length), 0)
}

// DeleteVolume removes the volume name, if there is one
func (c *Client) DeleteVolume(name string) error {
	vol, err := c.l.StorageVolLookupByName(c.pool, name)
	if is(err, golibvirt.ErrNoStorageVol) {
		return nil
	}
	if err != nil {
		return err
	}
	return c.l.StorageVolDelete(vol, 0)
}

// Define defines a persistent domain
func (c *Client) Define(xml string) error {
	_, err := c.l.DomainDefineXML(xml)
	return err
}

// Start starts domain and has it start with the host
func (c *Client) Start(domain string) error {
	dom, err := c.l.DomainLookupByName(domain)
	if err != nil {
		return err
	}
	if err := c.l.DomainSetAutostart(dom, 1); err != nil {
		return err
	}
	return c.l.DomainCreate(dom)
}

const namespace = "https://github.com/bbusse/provisioner"

// Domain is a domain that carries provisioner metadata
type Domain struct {
	Name    string
	Running bool
	Meta    map[string]string
}

// WithMetadata puts meta into a domain definition, as the attributes of one
// element in the provisioner's namespace
func WithMetadata(def string, meta map[string]string) (string, error) {
	i := strings.LastIndex(def, "</domain>")
	if i < 0 || strings.Contains(def, "<metadata") {
		return "", errors.New("no </domain> to put the metadata before, or <metadata> is there already")
	}
	var b strings.Builder
	b.WriteString(def[:i])
	fmt.Fprintf(&b, "<metadata><provisioner:node xmlns:provisioner='%s'", namespace)
	for _, k := range slices.Sorted(maps.Keys(meta)) {
		fmt.Fprintf(&b, " %s=\"", k)
		xml.EscapeText(&b, []byte(meta[k]))
		b.WriteString("\"")
	}
	b.WriteString("/></metadata>\n")
	b.WriteString(def[i:])
	return b.String(), nil
}

// ParseDomain reads a domain's XML, nil when it carries no provisioner metadata
func ParseDomain(desc string) (*Domain, error) {
	var d struct {
		Name string `xml:"name"`
		Node *struct {
			XMLName xml.Name
			Attrs   []xml.Attr `xml:",any,attr"`
		} `xml:"metadata>node"`
	}
	if err := xml.Unmarshal([]byte(desc), &d); err != nil {
		return nil, err
	}
	if d.Node == nil || d.Node.XMLName.Space != namespace {
		return nil, nil
	}
	meta := map[string]string{}
	for _, a := range d.Node.Attrs {
		if a.Name.Space == "" {
			meta[a.Name.Local] = a.Value
		}
	}
	return &Domain{Name: d.Name, Meta: meta}, nil
}

// Domains lists the domains that carry provisioner metadata, running or not
func (c *Client) Domains() ([]Domain, error) {
	doms, _, err := c.l.ConnectListAllDomains(1, 0)
	if err != nil {
		return nil, err
	}
	var out []Domain
	for _, dom := range doms {
		desc, err := c.l.DomainGetXMLDesc(dom, 0)
		if is(err, golibvirt.ErrNoDomain) {
			continue
		}
		if err != nil {
			return nil, err
		}
		d, err := ParseDomain(desc)
		if err != nil {
			return nil, fmt.Errorf("domain %s: %w", dom.Name, err)
		}
		if d != nil {
			d.Running = dom.ID >= 0
			out = append(out, *d)
		}
	}
	return out, nil
}

// Remove stops and undefines domain and deletes volume, whatever of them is there
func (c *Client) Remove(domain, volume string) error {
	dom, err := c.l.DomainLookupByName(domain)
	if err == nil {
		if err := c.l.DomainDestroy(dom); err != nil && !is(err, golibvirt.ErrOperationInvalid) {
			return err
		}
		// A domain with UEFI variables is only undefined with the flag, and
		// not every driver takes it
		if c.l.DomainUndefineFlags(dom, golibvirt.DomainUndefineNvram) != nil {
			if err := c.l.DomainUndefine(dom); err != nil {
				return err
			}
		}
	} else if !is(err, golibvirt.ErrNoDomain) {
		return err
	}
	return c.DeleteVolume(volume)
}
