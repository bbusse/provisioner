package libvirt

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/xml"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/bbusse/provisioner/internal/ca/catest"
	"github.com/bbusse/provisioner/internal/mtls"
)

func TestPoolDir(t *testing.T) {
	got, err := poolDir("<pool type='dir'><name>default</name><target><path>/var/lib/libvirt/images</path></target></pool>")
	if err != nil || got != "/var/lib/libvirt/images" {
		t.Errorf("%q: %v", got, err)
	}
	for _, bad := range []string{"<pool type='zfs'><target><path>/dev/zvol/tank</path></target></pool>", "<pool type='dir'><target/></pool>", "no pool"} {
		if got, err := poolDir(bad); err == nil {
			t.Errorf("took %s as %q", bad, got)
		}
	}
}

func TestURI(t *testing.T) {
	for typ, want := range map[string]string{"bhyve": "bhyve:///system", "kvm": "qemu:///system", "qemu": "qemu:///system"} {
		if got := URI(typ); got != want {
			t.Errorf("URI(%q) = %q, want %q", typ, got, want)
		}
	}
}

func TestDialer(t *testing.T) {
	dir := t.TempDir()
	c := catest.NewCA("e2m-0", time.Now().Add(time.Hour))
	caFile := filepath.Join(dir, "ca.pem")
	if err := os.WriteFile(caFile, []byte(c.PEM()), 0o600); err != nil {
		t.Fatal(err)
	}
	srvCert, srvKey, err := c.Issue("hq", x509.ExtKeyUsageServerAuth, dir)
	if err != nil {
		t.Fatal(err)
	}
	cliCert, cliKey, err := c.Issue("provisioner", x509.ExtKeyUsageClientAuth, dir)
	if err != nil {
		t.Fatal(err)
	}
	srvCfg, err := mtls.ServerConfig(srvCert, srvKey, caFile)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", srvCfg)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	cn := make(chan string, 2)
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			tc := conn.(*tls.Conn)
			if err := tc.Handshake(); err != nil {
				cn <- err.Error()
			} else {
				cn <- tc.ConnectionState().PeerCertificates[0].Subject.CommonName
				tc.Write([]byte{1})
			}
			conn.Close()
		}
	}()
	cfg, err := mtls.ClientConfig(cliCert, cliKey, caFile)
	if err != nil {
		t.Fatal(err)
	}
	conn, err := dialer{ln.Addr().String(), cfg}.Dial()
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
	if got := <-cn; got != "provisioner" {
		t.Errorf("libvirtd saw %q, want CN provisioner", got)
	}
	_, port, _ := net.SplitHostPort(ln.Addr().String())
	if conn, err := (dialer{"localhost:" + port, cfg}).Dial(); err == nil {
		conn.Close()
		t.Error("dialed a server whose certificate is for another name")
	}
}

func TestMetadata(t *testing.T) {
	def := "<domain type='bhyve'>\n  <name>vm-0</name>\n</domain>\n"
	meta := map[string]string{"cluster": "example", "image": `a<"b">&'c'`}
	out, err := WithMetadata(def, meta)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(out, "</metadata>\n</domain>\n") {
		t.Errorf("defined %s", out)
	}
	d, err := ParseDomain(out)
	if err != nil || d == nil || d.Name != "vm-0" || !reflect.DeepEqual(d.Meta, meta) {
		t.Errorf("parsed %+v: %v", d, err)
	}
	if _, err := WithMetadata(out, meta); err == nil {
		t.Error("put metadata into a definition that has it")
	}
	for _, other := range []string{
		def,
		"<domain><name>vm-0</name><metadata><other:node xmlns:other='https://example.com' cluster='example'/></metadata></domain>",
		"<domain><name>vm-0</name><metadata><node cluster='example'/></metadata></domain>",
	} {
		if d, err := ParseDomain(other); err != nil || d != nil {
			t.Errorf("%s parsed to %+v: %v", other, d, err)
		}
	}
}

func TestVolumeXML(t *testing.T) {
	var v struct {
		Name       string  `xml:"name"`
		Capacity   uint64  `xml:"capacity"`
		Allocation *uint64 `xml:"allocation"`
	}
	if err := xml.Unmarshal([]byte(volumeXML("disk.raw", 1<<30)), &v); err != nil {
		t.Fatal(err)
	}
	if v.Name != "disk.raw" || v.Capacity != 1<<30 || v.Allocation == nil || *v.Allocation != 0 {
		t.Errorf("%+v: a volume has to say that nothing of it is allocated", v)
	}
}
