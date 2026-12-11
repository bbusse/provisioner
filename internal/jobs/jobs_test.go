package jobs

import (
	"crypto/x509"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/BurntSushi/toml"

	"github.com/bbusse/provisioner/internal/ca"
	"github.com/bbusse/provisioner/internal/ca/catest"
	"github.com/bbusse/provisioner/internal/cms"
	"github.com/bbusse/provisioner/internal/machinefile"
	"github.com/bbusse/provisioner/internal/pki"
	"github.com/bbusse/provisioner/internal/settings"
	"github.com/bbusse/provisioner/internal/store"
)

type env struct {
	t    *testing.T
	dir  string
	fake *catest.Fake
	j    *Jobs
	log  []string
}

func setup(t *testing.T) *env {
	t.Helper()
	dir := t.TempDir()
	fake := catest.New()
	s := &settings.Settings{
		CAName:      "example-ca",
		CertDays:    397,
		KeyType:     "ec",
		WGInstance:  "example",
		WGKeepalive: 25,
		K8sParentCA: "example-root",
		K8sCADays:   3650,
		CertsDir:    filepath.Join(dir, "certs"),
		PlainDir:    filepath.Join(dir, "plain"),
		MachinesDir: filepath.Join(dir, "machines"),
	}
	e := &env{t: t, dir: dir, fake: fake}
	e.j = New(s, func(format string, args ...any) { e.log = append(e.log, fmt.Sprintf(format, args...)) })
	e.j.Backend = func() (ca.Backend, error) { return fake, nil }
	return e
}

func (e *env) must(err error) {
	e.t.Helper()
	if err != nil {
		e.t.Fatal(err)
	}
}

func (e *env) logged(re string) bool {
	for _, l := range e.log {
		if regexp.MustCompile(re).MatchString(l) {
			return true
		}
	}
	return false
}

func (e *env) plain(name string) map[string]any {
	e.t.Helper()
	var cfg map[string]any
	if _, err := toml.DecodeFile(e.j.Store.PlainPath(name), &cfg); err != nil {
		e.t.Fatal(err)
	}
	return cfg
}

func (e *env) opens(name, as string) string {
	e.t.Helper()
	cert, err := pki.ReadCert(e.j.Store.CertPath(as))
	e.must(err)
	key, err := pki.ReadKey(e.j.Store.KeyPath(as))
	e.must(err)
	data, err := os.ReadFile(e.j.Store.SealedPath(name))
	e.must(err)
	roots := x509.NewCertPool()
	roots.AddCert(e.fake.Named("example-ca").Cert)
	content, _, err := cms.Open(data, cert, key, roots, time.Now())
	e.must(err)
	return string(content)
}

func (e *env) signer() {
	e.t.Helper()
	e.must(e.j.Signer())
}

func (e *env) machine(name string) {
	e.t.Helper()
	e.must(e.j.machineCert(name))
	e.must(store.WriteFile(e.j.Store.PlainPath(name), []byte(fmt.Sprintf("[system]\nhostname = \"%s\"\n", name)), 0o600))
}

func TestSignerServerAndMachine(t *testing.T) {
	e := setup(t)
	e.signer()
	if err := e.j.Signer(); err == nil {
		t.Error("a second signer")
	}
	signer, err := pki.ReadCert(e.j.Store.CertPath(store.SignerName))
	e.must(err)
	if signer.Subject.CommonName != store.SignerName || signer.ExtKeyUsage[0] != x509.ExtKeyUsageClientAuth {
		t.Errorf("signer %v", signer.Subject)
	}

	e.must(e.j.Server("provisioner.example", []string{"10.0.0.7", "alt.example"}))
	server, err := pki.ReadCert(e.j.Store.CertPath("provisioner.example"))
	e.must(err)
	if strings.Join(server.DNSNames, ",") != "provisioner.example,alt.example" || server.IPAddresses[0].String() != "10.0.0.7" {
		t.Errorf("server SANs %v %v", server.DNSNames, server.IPAddresses)
	}
	if err := e.j.Server("bad", []string{"not a name"}); err == nil {
		t.Error("a bad SAN")
	}

	e.must(e.j.Machine("dev"))
	cfg := e.plain("dev")
	system := cfg["system"].(map[string]any)
	wg := cfg["wg"].(map[string]any)
	if system["hostname"] != "dev" || fmt.Sprint(system["roles"]) != "[wg]" {
		t.Errorf("system %v", system)
	}
	peer := wg["peer"].([]map[string]any)[0]
	if fmt.Sprint(wg["address"]) != "[10.99.0.4/32]" || peer["endpoint"] != "vpn.example.org:51820" ||
		fmt.Sprint(peer["allowed_ips"]) != "[10.99.0.0/24 fd99::/64]" || peer["public_key"] != "serverpub=" {
		t.Errorf("wg %v", wg)
	}
	if len(e.fake.Peers) != 1 || e.fake.Peers[0].Name != "dev" || e.fake.Peers[0].PresharedKey != peer["preshared_key"] {
		t.Errorf("peers %v", e.fake.Peers)
	}
	plain, _ := os.ReadFile(e.j.Store.PlainPath("dev"))
	if e.opens("dev", "dev") != string(plain) || e.opens("dev", store.SignerName) != string(plain) {
		t.Error("the sealed file does not open to the plain one")
	}
	if !e.logged(`provision-add-trust DISK dev`) {
		t.Error(e.log)
	}

	e.log = nil
	e.must(e.j.Machine("dev"))
	if !e.logged("has a client certificate, keeping it") || !e.logged(`has a \[wg\] section, keeping it`) || !e.logged("sealed already") {
		t.Error(e.log)
	}
	if len(e.fake.Peers) != 1 {
		t.Error("a second peer")
	}
	if err := e.j.Machine(store.SignerName); err == nil {
		t.Error("the signer as a machine")
	}
}

func TestMachineRefusesASecondPeerOfTheSameName(t *testing.T) {
	e := setup(t)
	e.signer()
	e.fake.Peers = append(e.fake.Peers, catest.Peer{Instance: "example", Name: "dev"})
	if err := e.j.Machine("dev"); err == nil || !strings.Contains(err.Error(), "already has a peer named dev") {
		t.Errorf("%v", err)
	}
}

func TestClusterThroughTheCA(t *testing.T) {
	e := setup(t)
	e.must(e.j.Cluster(ClusterOptions{Name: "example"}))
	d := filepath.Join(e.j.S.CertsDir, "k8s-example")
	ca, err := pki.ReadCert(filepath.Join(d, "ca.crt"))
	e.must(err)
	parent, err := pki.ReadCert(filepath.Join(d, "parent.pem"))
	e.must(err)
	if !ca.IsCA || ca.Subject.CommonName != "k8s-example" || !parent.Equal(e.fake.Named("example-root").Cert) {
		t.Errorf("cluster CA %v under %v", ca.Subject, parent.Subject)
	}
	roots := x509.NewCertPool()
	roots.AddCert(parent)
	if _, err := ca.Verify(x509.VerifyOptions{Roots: roots}); err != nil {
		t.Error(err)
	}
	var k8s struct {
		K8s map[string]string `toml:"k8s"`
	}
	_, err = toml.DecodeFile(filepath.Join(d, "k8s.toml"), &k8s)
	e.must(err)
	if k8s.K8s["ca_cert_hash"] != pki.CACertHash(ca) || k8s.K8s["endpoint"] != "example.k8s.internal:6443" ||
		k8s.K8s["endpoint_method"] != "mdns" || !regexp.MustCompile(`^[a-z0-9]{6}\.[a-z0-9]{16}$`).MatchString(k8s.K8s["token"]) {
		t.Errorf("k8s.toml %v", k8s.K8s)
	}
	info, _ := os.Stat(d)
	if info.Mode().Perm() != 0o700 {
		t.Errorf("mode %v", info.Mode())
	}
	if err := e.j.Cluster(ClusterOptions{Name: "example"}); err == nil {
		t.Error("a cluster made twice")
	}
	os.RemoveAll(d)
	if err := e.j.Cluster(ClusterOptions{Name: "example"}); err == nil || !strings.Contains(err.Error(), "has a certificate named k8s-example already") {
		t.Errorf("%v", err)
	}
	if _, err := os.Stat(d); err == nil {
		t.Error("left a cluster behind")
	}
}

func TestClusterWithALocalParentLivesNoLongerThanIt(t *testing.T) {
	e := setup(t)
	parent := catest.NewCA("parent", time.Now().Add(30*24*time.Hour+time.Hour))
	pdir := filepath.Join(e.dir, "parent")
	keyPEM, _ := pki.KeyPEM(parent.Key)
	e.must(store.WriteFile(filepath.Join(pdir, "ca.pem"), pki.CertPEM(parent.Cert), 0o600))
	e.must(store.WriteFile(filepath.Join(pdir, "ca.key"), keyPEM, 0o600))
	e.j.S.K8sParentDir = pdir
	e.must(e.j.Cluster(ClusterOptions{Name: "lab", Endpoint: "api.lab:7443", Method: "dns", PodCIDR: "10.32.0.0/16"}))
	ca, err := pki.ReadCert(filepath.Join(e.j.S.CertsDir, "k8s-lab", "ca.crt"))
	e.must(err)
	if ca.NotAfter.After(parent.Cert.NotAfter) {
		t.Errorf("the cluster CA outlives its parent: %v > %v", ca.NotAfter, parent.Cert.NotAfter)
	}
	if len(e.fake.Requests) != 0 {
		t.Errorf("asked the CA: %v", e.fake.Requests)
	}
	for _, o := range []ClusterOptions{{Name: "b", Endpoint: "no port"}, {Name: "b", Method: "m d"}, {Name: "b", PodCIDR: "x"}, {Name: "../b"}} {
		if err := e.j.Cluster(o); err == nil {
			t.Errorf("%+v", o)
		}
	}
}

func TestIPv6ClusterBehindAProxy(t *testing.T) {
	e := setup(t)
	e.signer()
	e.must(e.j.Cluster(ClusterOptions{Name: "example"}))
	e.must(e.j.Cluster(ClusterOptions{Name: "v6", PodCIDR: "fd00:0:0:100::/56", ServiceCIDR: "fd00:0:0:2::/112",
		Proxy: "http://proxy.example.org:3128", NoProxy: []string{"fd00:0:0:1::/64", ".example.org"}}))
	e.machine("c1")
	e.machine("c2")
	e.must(e.j.K8s("c1", "v6", "client"))
	e.must(e.j.K8s("c2", "example", "client"))
	c1, err := machinefile.Parse([]byte(e.opens("c1", "c1")))
	e.must(err)
	conf := strings.Join(c1.K8s.Conf, "\n") + "\n"
	for _, want := range []string{"K8S_POD_CIDR=fd00:0:0:100::/56", "K8S_SERVICE_CIDR=fd00:0:0:2::/112",
		"K8S_PROXY=http://proxy.example.org:3128", "K8S_NO_PROXY=fd00:0:0:1::/64,.example.org"} {
		if !strings.Contains(conf, want+"\n") {
			t.Errorf("no %s in\n%s", want, conf)
		}
	}
	c2, err := machinefile.Parse([]byte(e.opens("c2", "c2")))
	e.must(err)
	conf = strings.Join(c2.K8s.Conf, "\n")
	if !strings.Contains(conf, "K8S_POD_CIDR=10.244.0.0/16\nK8S_SERVICE_CIDR=10.96.0.0/12\n") || strings.Contains(conf, "PROXY") {
		t.Errorf("default cluster\n%s", conf)
	}
	for _, o := range []ClusterOptions{{Name: "b", ServiceCIDR: "fd00:0:0:2::/64"}, {Name: "b", Proxy: "socks5://proxy.example.org:1080"},
		{Name: "b", Proxy: "http://proxy.example.org:3128 reboot"}, {Name: "b", NoProxy: []string{"example.org;reboot"}}} {
		if err := e.j.Cluster(o); err == nil {
			t.Errorf("%+v", o)
		}
	}
}

func TestMastersAndClients(t *testing.T) {
	e := setup(t)
	e.signer()
	e.must(e.j.Cluster(ClusterOptions{Name: "example"}))
	e.must(e.j.Cluster(ClusterOptions{Name: "other"}))
	for _, name := range []string{"m1", "m2", "c1", "o1"} {
		e.machine(name)
	}
	e.must(e.j.K8s("m1", "example", "master"))
	e.must(e.j.K8s("c1", "example", "client"))
	e.must(e.j.K8s("o1", "other", "master"))
	os.Remove(e.j.Store.PlainPath("m1"))
	e.must(e.j.K8s("m2", "example", "master"))

	k8s := func(name string) map[string]any {
		cfg := e.plain(name)
		return cfg["k8s"].(map[string]any)
	}
	e.must(e.j.Open("m1"))
	if k8s("m1")["bootstrap"] != true || k8s("o1")["bootstrap"] != true {
		t.Error("the first master of each cluster bootstraps")
	}
	if _, ok := k8s("m2")["bootstrap"]; ok {
		t.Error("the second master, whose peer is only sealed, bootstraps too")
	}
	if _, ok := k8s("c1")["pki"]; ok {
		t.Error("a client got the PKI")
	}
	pki := k8s("m2")["pki"].(map[string]any)
	key, _ := os.ReadFile(filepath.Join(e.j.S.CertsDir, "k8s-example", "ca.key"))
	if len(pki) != 8 || strings.TrimSpace(pki["ca_key"].(string)) != strings.TrimSpace(string(key)) {
		t.Errorf("master pki %d", len(pki))
	}
	if fmt.Sprint(e.plain("c1")["system"].(map[string]any)["roles"]) != "[k8s-client]" {
		t.Error(e.plain("c1"))
	}
	plain, _ := os.ReadFile(e.j.Store.PlainPath("m2"))
	if e.opens("m2", "m2") != string(plain) {
		t.Error("m2 is not sealed")
	}
	if err := e.j.K8s("c1", "example", "master"); err == nil || !strings.Contains(err.Error(), "has a [k8s] section already") {
		t.Errorf("%v", err)
	}
	if err := e.j.K8s("m2", "nocluster", "master"); err == nil {
		t.Error("no cluster")
	}
	entries, _ := os.ReadDir(e.j.Store.Plain)
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), ".") {
			t.Errorf("left %s in plain/", entry.Name())
		}
	}
}

func TestConfig(t *testing.T) {
	e := setup(t)
	e.signer()
	e.must(e.j.Cluster(ClusterOptions{Name: "example"}))
	key := `ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFake "bob" \laptop`
	e.must(e.j.Config(ConfigOptions{Name: "dev", User: "bob", Roles: []string{"tv"}, Timezone: "Europe/Berlin",
		SSHKeys: []string{key}, K8s: "example:master"}))
	cfg := e.plain("dev")
	system := cfg["system"].(map[string]any)
	if system["user"] != "bob" || system["timezone"] != "Europe/Berlin" || fmt.Sprint(system["roles"]) != "[tv wg k8s-master]" {
		t.Errorf("system %v", system)
	}
	if cfg["ssh"].(map[string]any)["authorized_keys"].([]any)[0] != key {
		t.Errorf("ssh %v", cfg["ssh"])
	}
	if cfg["k8s"].(map[string]any)["bootstrap"] != true || cfg["wg"] == nil {
		t.Errorf("k8s or wg missing")
	}
	plain, _ := os.ReadFile(e.j.Store.PlainPath("dev"))
	if e.opens("dev", "dev") != string(plain) {
		t.Error("not sealed")
	}

	e.must(e.j.Config(ConfigOptions{Name: "bare", NoWG: true}))
	if got, _ := os.ReadFile(e.j.Store.PlainPath("bare")); string(got) != "[system]\nhostname = \"bare\"\n" {
		t.Errorf("%q", got)
	}

	if err := e.j.Config(ConfigOptions{Name: "dev", NoWG: true}); err == nil || !strings.Contains(err.Error(), "run machine dev") {
		t.Errorf("%v", err)
	}
	requests := len(e.fake.Requests)
	for _, o := range []ConfigOptions{
		{Name: "x", User: "Bob"}, {Name: "x", Roles: []string{"../x"}}, {Name: "x", Timezone: "Europe/../x"},
		{Name: "x", SSHKeys: []string{"not-a-key"}}, {Name: "x", K8s: "nocluster:master"}, {Name: "x", K8s: "example:worker"},
		{Name: "../x"}, {Name: store.SignerName},
	} {
		if err := e.j.Config(o); err == nil {
			t.Errorf("%+v", o)
		}
		if _, err := os.Stat(e.j.Store.PlainPath(o.Name)); err == nil {
			t.Errorf("%+v wrote a file", o)
		}
	}
	if len(e.fake.Requests) != requests {
		t.Error("bad options reached the CA")
	}

	e.j.S.RootHash = filepath.Join(t.TempDir(), "root.hash")
	e.must(os.WriteFile(e.j.S.RootHash, []byte("$y$j9T$salt$hash\n"), 0o600))
	e.must(e.j.Config(ConfigOptions{Name: "rooted", NoWG: true}))
	if root, _ := e.plain("rooted")["users"].(map[string]any)["root"].(map[string]any); root["password_hash"] != "$y$j9T$salt$hash" {
		t.Errorf("users.root %v", root)
	}
	requests = len(e.fake.Requests)
	e.must(os.WriteFile(e.j.S.RootHash, []byte("hunter2\n"), 0o600))
	if err := e.j.Config(ConfigOptions{Name: "plainpw", NoWG: true}); err == nil || !strings.Contains(err.Error(), "root.hash") {
		t.Errorf("a password, not a hash: %v", err)
	}
	if _, err := os.Stat(e.j.Store.PlainPath("plainpw")); err == nil || len(e.fake.Requests) != requests {
		t.Error("a bad hash file wrote a machine or reached the CA")
	}

	e.j.S.RootHash = ""
	e.j.S.NTP = []string{"2001:db8::123", "time.example.org"}
	e.must(e.j.Config(ConfigOptions{Name: "timed", NoWG: true}))
	if ntp, _ := e.plain("timed")["ntp"].(map[string]any); fmt.Sprint(ntp["servers"]) != "[2001:db8::123 time.example.org]" {
		t.Errorf("ntp %v", ntp)
	}
	requests = len(e.fake.Requests)
	e.j.S.NTP = []string{"time.example.org x"}
	if err := e.j.Config(ConfigOptions{Name: "untimed", NoWG: true}); err == nil || !strings.Contains(err.Error(), "PROVISIONER_NTP_SERVERS") {
		t.Errorf("not a host: %v", err)
	}
	if _, err := os.Stat(e.j.Store.PlainPath("untimed")); err == nil || len(e.fake.Requests) != requests {
		t.Error("a bad time server wrote a machine or reached the CA")
	}
}

func TestWithoutACA(t *testing.T) {
	e := setup(t)
	e.j = New(e.j.S, e.j.Log)
	if err := e.j.Signer(); err == nil || !strings.Contains(err.Error(), "set PROVISIONER_CA to the CA backend") {
		t.Errorf("%v", err)
	}
}

func TestAddRole(t *testing.T) {
	for _, c := range []struct{ in, want string }{
		{"[ssh]\nx = 1\n", "[system]\nroles = [\"wg\"]\n\n[ssh]\nx = 1\n"},
		{"[system]\nhostname = \"a\"\n\n[ssh]\n", "[system]\nhostname = \"a\"\nroles = [\"wg\"]\n\n[ssh]\n"},
		{"[system]\nroles = [\"tv\", \"wg\"]\n", "[system]\nroles = [\"tv\", \"wg\"]\n"},
		{"[system]\nroles = [ \"tv\" ]\n", "[system]\nroles = [\"tv\", \"wg\"]\n"},
	} {
		got, err := addRole(c.in, "wg")
		if err != nil || got != c.want {
			t.Errorf("%q: %q, %v", c.in, got, err)
		}
	}
	if _, err := addRole("[system]\nroles = [\n\"tv\"]\n", "wg"); err == nil {
		t.Error("a multi-line roles list")
	}
}
