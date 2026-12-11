package jobs

import (
	"crypto/tls"
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
)

// gitRepo makes the test's data a clone of a bare repository and answers a
// function that runs git in another clone of it
func gitRepo(t *testing.T, e *env) func(args ...string) string {
	t.Helper()
	t.Setenv("GIT_CONFIG_GLOBAL", os.DevNull)
	t.Setenv("GIT_CONFIG_NOSYSTEM", "1")
	remote := filepath.Join(t.TempDir(), "remote.git")
	other := filepath.Join(t.TempDir(), "other")
	run := func(dir string, args ...string) string {
		t.Helper()
		out, err := exec.Command("git", append([]string{"-C", dir}, args...)...).CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %v: %s", args, err, out)
		}
		return strings.TrimSpace(string(out))
	}
	run(e.dir, "init", "-q", "--bare", "-b", "main", remote)
	for _, dir := range []string{e.dir, other} {
		e.must(os.MkdirAll(dir, 0o755))
		run(dir, "init", "-q", "-b", "main")
		run(dir, "config", "user.name", "test")
		run(dir, "config", "user.email", "test@example.org")
		run(dir, "remote", "add", "origin", remote)
	}
	run(e.dir, "commit", "-q", "--allow-empty", "-m", "init")
	run(e.dir, "push", "-q", "-u", "origin", "main")
	run(other, "pull", "-q", "origin", "main")
	run(other, "branch", "-q", "--set-upstream-to=origin/main")
	return func(args ...string) string { return run(other, args...) }
}

// router serves fetch-now with a certificate of the CA the nodes trust and
// keeps the CN of each client that asks
func router(t *testing.T, e *env) (string, func() []string) {
	t.Helper()
	certPath, keyPath, err := e.fake.Named("example-ca").Issue("router", x509.ExtKeyUsageServerAuth, t.TempDir())
	e.must(err)
	cert, err := tls.LoadX509KeyPair(certPath, keyPath)
	e.must(err)
	var mu sync.Mutex
	var asked []string
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/cgi-bin/fetch-now" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		mu.Lock()
		asked = append(asked, r.TLS.PeerCertificates[0].Subject.CommonName)
		mu.Unlock()
		w.WriteHeader(http.StatusAccepted)
	}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{cert}, ClientAuth: tls.RequireAnyClientCert}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return strings.TrimPrefix(srv.URL, "https://"), func() []string {
		mu.Lock()
		defer mu.Unlock()
		return slices.Clone(asked)
	}
}

func TestPublish(t *testing.T) {
	e, _, _ := nodeSetup(t)
	other := gitRepo(t, e)
	addr, asked := router(t, e)
	e.j.S.Push = true
	e.j.ProvideHosts = func() ([][]string, error) { return [][]string{{"127.0.0.1:1", addr}}, nil }
	e.must(os.WriteFile(filepath.Join(e.dir, "staged"), []byte("not for the node"), 0o600))
	e.must(exec.Command("git", "-C", e.dir, "add", "staged").Run())

	e.must(e.j.NodeCreate("node-0", nodeRequest))
	other("pull", "-q")
	if got := other("log", "-1", "--format=%s"); got != "machines: Add node-0" {
		t.Errorf("last commit %q", got)
	}
	if got := other("show", "--name-only", "--format=", "HEAD"); got != "machines/node-0.cms" {
		t.Errorf("the commit holds %q, not just the machine file", got)
	}
	if got := asked(); !slices.Equal(got, []string{"node-0"}) {
		t.Errorf("fetch-now asked by %v", got)
	}

	other("commit", "-q", "--allow-empty", "-m", "somebody else's")
	other("push", "-q")
	e.must(e.j.NodeCreate("node-1", nodeRequest))
	other("pull", "-q")
	if got := other("log", "-2", "--format=%s"); got != "machines: Add node-1\nsomebody else's" {
		t.Errorf("after a push from elsewhere: %q", got)
	}
	if got := other("show", "--name-only", "--format=", "HEAD"); got != "machines/node-1.cms" {
		t.Errorf("the commit holds %q, not just the machine file", got)
	}

	e.must(e.j.NodeDelete("node-0", ""))
	other("pull", "-q")
	if got := other("log", "-1", "--format=%s"); got != "machines: Remove node-0" {
		t.Errorf("last commit %q", got)
	}
	if _, err := os.Stat(filepath.Join(e.dir, "machines", "node-1.cms")); err != nil {
		t.Error(err)
	}
	if got := asked(); len(got) != 2 {
		t.Errorf("fetch-now asked %d times, want once per new node", len(got))
	}
}

func TestPublishOff(t *testing.T) {
	e, _, _ := nodeSetup(t)
	e.j.Git = func(string, ...string) error { t.Fatal("ran git"); return nil }
	e.j.ProvideHosts = func() ([][]string, error) { t.Fatal("asked for fetch-now"); return nil, nil }
	e.must(e.j.NodeCreate("node-0", nodeRequest))
	e.must(e.j.NodeDelete("node-0", ""))
}

func TestPublishFailedPushStopsTheNode(t *testing.T) {
	e, h, _ := nodeSetup(t)
	gitRepo(t, e)
	e.j.S.Push = true
	e.must(exec.Command("git", "-C", e.dir, "remote", "set-url", "origin", filepath.Join(t.TempDir(), "gone.git")).Run())
	if err := e.j.NodeCreate("node-0", nodeRequest); err == nil {
		t.Fatal("made a node whose machine file was not pushed")
	}
	if h.started != "" {
		t.Errorf("started %s", h.started)
	}
}

func TestProvideHosts(t *testing.T) {
	out := `[
		{"instance":"b","address":"2001:db8::2","port":8443},
		{"instance":"b","address":"192.0.2.2","port":8443},
		{"instance":"a","address":"2001:db8::1","port":8443},
		{"instance":"a","address":"fe80::1","port":8443},
		{"instance":"a","address":"2001:db8::1","port":8443},
		{"instance":"c","address":"192.0.2.3","port":0}
	]`
	got, err := provideHosts([]byte(out))
	if err != nil {
		t.Fatal(err)
	}
	want := [][]string{{"[2001:db8::1]:8443"}, {"192.0.2.2:8443", "[2001:db8::2]:8443"}}
	if !slices.EqualFunc(got, want, slices.Equal) {
		t.Errorf("%v, want %v", got, want)
	}
	if _, err := provideHosts([]byte("no json")); err == nil {
		t.Error("took output that is not JSON")
	}
}
