package libvirt

import (
	"crypto/tls"
	"crypto/x509"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/bbusse/provisioner/internal/ca/catest"
	"github.com/bbusse/provisioner/internal/mtls"
)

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
