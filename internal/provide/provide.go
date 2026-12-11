package provide

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"strconv"
	"sync"
	"syscall"
	"time"
)

type options struct {
	listen  string
	cert    string
	key     string
	ca      string
	dir     string
	request string
}

// FetchNowFile asks `provisioner fetch-profiles -requested` to update the
// files now. provide runs unprivileged and may not update them itself
const FetchNowFile = "/tmp/provision-fetch-now"

// fetchNowEvery spaces the requests that are passed on, as each costs the
// router a download of the repository. One that comes sooner waits
const fetchNowEvery = 2 * time.Minute

var validCN = regexp.MustCompile(`^[A-Za-z0-9_-][A-Za-z0-9._-]*$`)

var machineFiles = []struct{ ext, contentType string }{
	{".cms", "application/cms"},
	{".toml", "application/toml"},
}

// PROVISIONER_ROUTER_* are the deprecated names
func env(name, def string) string {
	for _, prefix := range []string{"PROVISIONER_PROVIDE_", "PROVISIONER_ROUTER_"} {
		if v := os.Getenv(prefix + name); v != "" {
			return v
		}
	}
	return def
}

func Run(args []string) {
	var o options
	fs := flag.NewFlagSet("provisioner provide", flag.ExitOnError)
	fs.StringVar(&o.listen, "listen", env("LISTEN", ":8443"), "address to listen on")
	fs.StringVar(&o.cert, "cert", env("CERT", "/etc/lighttpd/server.pem"), "server certificate (PEM)")
	fs.StringVar(&o.key, "key", env("KEY", "/etc/lighttpd/server.key"), "server key (PEM)")
	fs.StringVar(&o.ca, "ca", env("CA", "/etc/provision/ca.pem"), "CA that issues the client certificates (PEM)")
	fs.StringVar(&o.dir, "dir", env("DIR", "/etc/provision"), "directory with <CN>.cms and <CN>.toml")
	fs.Parse(args)
	o.request = FetchNowFile
	log.SetFlags(0)

	srv, c, err := newServer(o)
	if err != nil {
		log.Fatal(err)
	}
	ln, err := net.Listen("tcp", o.listen)
	if err != nil {
		log.Fatal(err)
	}

	done := make(chan struct{})
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGHUP, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		defer close(done)
		for s := range sig {
			if s == syscall.SIGHUP {
				c.reload()
				continue
			}
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			srv.Shutdown(ctx)
			cancel()
			return
		}
	}()

	log.Printf("listening on %s", ln.Addr())
	if err := srv.ServeTLS(ln, "", ""); !errors.Is(err, http.ErrServerClosed) {
		log.Fatal(err)
	}
	<-done
}

func newServer(o options) (*http.Server, *certs, error) {
	c := &certs{certFile: o.cert, keyFile: o.key, caFile: o.ca}
	if err := c.reload(); err != nil {
		return nil, nil, err
	}
	now := &fetchNow{file: o.request, after: func(d time.Duration, f func()) { time.AfterFunc(d, f) }}
	srv := &http.Server{
		Handler:           handler(o.dir, now),
		TLSConfig:         &tls.Config{GetConfigForClient: c.config},
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    16 << 10,
	}
	return srv, c, nil
}

type certs struct {
	certFile, keyFile, caFile string

	mu    sync.Mutex
	stamp []os.FileInfo
	cfg   *tls.Config
}

func (c *certs) stat() []os.FileInfo {
	s := make([]os.FileInfo, 3)
	for i, name := range []string{c.certFile, c.keyFile, c.caFile} {
		s[i], _ = os.Stat(name)
	}
	return s
}

func sameStamp(a, b []os.FileInfo) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		switch {
		case a[i] == nil && b[i] == nil:
		case a[i] == nil || b[i] == nil:
			return false
		case !os.SameFile(a[i], b[i]) || a[i].Size() != b[i].Size() || !a[i].ModTime().Equal(b[i].ModTime()):
			return false
		}
	}
	return true
}

func (c *certs) reload() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.load(c.stat())
}

func (c *certs) load(stamp []os.FileInfo) error {
	c.stamp = stamp
	cfg, err := loadConfig(c.certFile, c.keyFile, c.caFile)
	if err != nil {
		if c.cfg != nil {
			log.Printf("keeping current certificates: %v", err)
		}
		return err
	}
	if c.cfg != nil {
		log.Printf("reloaded certificates")
	}
	c.cfg = cfg
	return nil
}

func (c *certs) config(*tls.ClientHelloInfo) (*tls.Config, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if s := c.stat(); !sameStamp(s, c.stamp) {
		c.load(s)
	}
	return c.cfg, nil
}

func loadConfig(certFile, keyFile, caFile string) (*tls.Config, error) {
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, err
	}
	caPEM, err := os.ReadFile(caFile)
	if err != nil {
		return nil, err
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(caPEM) {
		return nil, fmt.Errorf("%s: no certificates", caFile)
	}
	return &tls.Config{
		MinVersion:            tls.VersionTLS12,
		Certificates:          []tls.Certificate{cert},
		NextProtos:            []string{"http/1.1"},
		ClientAuth:            tls.RequireAnyClientCert,
		VerifyPeerCertificate: verifyClient(roots),
	}, nil
}

func verifyClient(roots *x509.CertPool) func([][]byte, [][]*x509.Certificate) error {
	return func(raw [][]byte, _ [][]*x509.Certificate) error {
		if len(raw) == 0 {
			return errors.New("no client certificate")
		}
		leaf, err := x509.ParseCertificate(raw[0])
		if err != nil {
			return err
		}
		chains, err := leaf.Verify(x509.VerifyOptions{
			Roots:     roots,
			KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		})
		if err != nil {
			return err
		}
		for _, chain := range chains {
			if len(chain) == 2 {
				return nil
			}
		}
		return fmt.Errorf("client certificate %q is not issued by the CA itself", leaf.Subject.CommonName)
	}
}

type fetchNow struct {
	file  string
	after func(time.Duration, func())

	mu      sync.Mutex
	last    time.Time
	waiting bool
}

// ask leaves the request file. A request within fetchNowEvery of the last
// one that was passed on waits for the rest of it, and the requests that
// wait meanwhile go with it
func (f *fetchNow) ask(now time.Time) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.waiting {
		return nil
	}
	if wait := fetchNowEvery - now.Sub(f.last); !f.last.IsZero() && wait > 0 {
		f.waiting = true
		f.after(wait, func() {
			f.mu.Lock()
			defer f.mu.Unlock()
			f.waiting = false
			f.last = f.last.Add(fetchNowEvery)
			if err := f.leave(); err != nil {
				log.Printf("fetch now: %v", err)
			}
		})
		return nil
	}
	if err := f.leave(); err != nil {
		return err
	}
	f.last = now
	return nil
}

// leave makes the request file. One that is there already is a request too
func (f *fetchNow) leave() error {
	file, err := os.OpenFile(f.file, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o644)
	if errors.Is(err, fs.ErrExist) {
		return nil
	}
	if err != nil {
		return err
	}
	return file.Close()
}

func clientCN(r *http.Request) string {
	if r.TLS != nil && len(r.TLS.PeerCertificates) > 0 {
		return r.TLS.PeerCertificates[0].Subject.CommonName
	}
	return ""
}

func handler(dir string, now *fetchNow) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /cgi-bin/fetch-now", func(w http.ResponseWriter, r *http.Request) {
		cn := clientCN(r)
		if !validCN.MatchString(cn) {
			log.Printf("%s: refused CN %q", r.RemoteAddr, cn)
			w.WriteHeader(http.StatusForbidden)
			return
		}
		if err := now.ask(time.Now()); err != nil {
			log.Printf("%s: %s asked to fetch now: %v", r.RemoteAddr, cn, err)
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		log.Printf("%s: %s asked to fetch now", r.RemoteAddr, cn)
		w.WriteHeader(http.StatusAccepted)
	})
	mux.HandleFunc("GET /cgi-bin/provision", func(w http.ResponseWriter, r *http.Request) {
		cn := clientCN(r)
		if !validCN.MatchString(cn) {
			log.Printf("%s: refused CN %q", r.RemoteAddr, cn)
			w.WriteHeader(http.StatusForbidden)
			return
		}
		for _, f := range machineFiles {
			name := filepath.Join(dir, cn+f.ext)
			ok, err := serveFile(w, name, f.contentType)
			if err != nil {
				log.Printf("%s: %s: %v", r.RemoteAddr, cn, err)
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			if ok {
				log.Printf("%s: served %s", r.RemoteAddr, filepath.Base(name))
				return
			}
		}
		log.Printf("%s: no file for %s", r.RemoteAddr, cn)
		w.Header().Set("Content-Type", "application/toml")
	})
	return mux
}

func serveFile(w http.ResponseWriter, name, contentType string) (bool, error) {
	f, err := os.Open(name)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return false, err
	}
	if !fi.Mode().IsRegular() {
		return false, nil
	}
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Content-Length", strconv.FormatInt(fi.Size(), 10))
	if _, err := io.CopyN(w, f, fi.Size()); err != nil {
		log.Printf("%s: %v", name, err)
	}
	return true, nil
}
