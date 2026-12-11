package jobs

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bbusse/provisioner/internal/machinefile"
)

func TestSecretGoesToTheMasters(t *testing.T) {
	e := setup(t)
	e.signer()
	e.must(e.j.Cluster(ClusterOptions{Name: "example"}))
	e.machine("m1")
	e.machine("c1")
	e.must(e.j.K8s("m1", "example", "master"))
	e.must(e.j.K8s("c1", "example", "client"))

	src := t.TempDir()
	write := func(name, text string) string {
		path := filepath.Join(src, name)
		e.must(os.WriteFile(path, []byte(text), 0o600))
		return path
	}
	const cert = "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n"
	const yaml = "issuer: https://auth.example.org\nmatch: \"\"\"\\d+\"\"\"\n[not a table]\n"
	conf, ca, token := write("conf", yaml), write("ca", cert), write("token", "0123abcd\n")
	e.must(e.j.Secret("example", "auth/dex", []string{"config.yaml=" + conf, "ca.crt=" + ca}, false))
	e.must(e.j.Secret("example", "ci/runner", []string{"secret=" + token}, false))

	dir := secretsDir(e.j.S.CertsDir, "example")
	if info, err := os.Stat(filepath.Join(dir, "auth", "dex", "config.yaml")); err != nil || info.Mode().Perm() != 0o600 {
		t.Errorf("config.yaml %v %v", info, err)
	}
	parse := func(text string) *machinefile.Config {
		t.Helper()
		cfg, err := machinefile.Parse([]byte(text))
		e.must(err)
		return cfg
	}
	m1 := parse(e.opens("m1", "m1"))
	if s := m1.K8s.Secrets; len(s) != 2 || s[0].Name != "dex" || s[0].Data[0] != (machinefile.SecretKey{Name: "ca.crt", Value: cert}) ||
		s[0].Data[1] != (machinefile.SecretKey{Name: "config.yaml", Value: yaml}) || s[1].Data[0].Value != "0123abcd\n" {
		t.Errorf("m1 secrets %+v", s)
	}
	if c1, _ := os.ReadFile(e.j.Store.PlainPath("c1")); strings.Contains(string(c1), "k8s.secrets") {
		t.Error("the client got the Secrets")
	}

	var out bytes.Buffer
	e.must(e.j.Export("m1", &out))
	files := untar(t, out.Bytes())
	for name, mode := range map[string]int64{"k8s-secrets/": 0o700, "k8s-secrets/auth/dex/": 0o700, "k8s-secrets/ci/runner/secret": 0o600} {
		if h, ok := files[name]; !ok || h.Mode != mode {
			t.Errorf("%s: %+v", name, h)
		}
	}

	e.must(e.j.Secret("example", "auth/dex", []string{"config.yaml=" + conf}, false))
	e.must(e.j.Secret("example", "ci/runner", nil, true))
	if _, err := os.Stat(filepath.Join(dir, "ci")); !os.IsNotExist(err) {
		t.Errorf("ci is still there: %v", err)
	}
	m1 = parse(e.opens("m1", "m1"))
	if s := m1.K8s.Secrets; len(s) != 1 || len(s[0].Data) != 1 || s[0].Data[0].Name != "config.yaml" {
		t.Errorf("m1 secrets after replacing and removing %+v", s)
	}
	text, _ := os.ReadFile(e.j.Store.PlainPath("m1"))
	if n := strings.Count(string(text), "[k8s.secrets."); n != 1 || !strings.Contains(string(text), "[k8s.pki]") {
		t.Errorf("m1 has %d Secret tables:\n%s", n, text)
	}

	e.machine("m2")
	e.must(e.j.K8s("m2", "example", "master"))
	if s := parse(e.opens("m2", "m2")).K8s.Secrets; len(s) != 1 || s[0].Data[0].Value != yaml {
		t.Errorf("a later master got %+v", s)
	}

	for _, bad := range []struct {
		ref   string
		files []string
	}{
		{"dex", []string{"config.yaml=" + conf}},
		{"auth/dex", nil},
		{"auth/dex", []string{"config.yaml"}},
		{"auth/dex", []string{"config.yaml=" + conf, "config.yaml=" + ca}},
		{"auth/dex", []string{"config.yaml=" + write("quotes", "a '''b''' c\n")}},
		{"auth/dex", []string{"config.yaml=" + write("cr", "a\r\n")}},
	} {
		if err := e.j.Secret("example", bad.ref, bad.files, false); err == nil {
			t.Errorf("took %s %v", bad.ref, bad.files)
		}
	}
	if err := e.j.Secret("example", "ci/runner", nil, true); err == nil {
		t.Error("removed a Secret that is not there")
	}
	if err := e.j.Secret("nocluster", "ci/runner", []string{"secret=" + token}, false); err == nil {
		t.Error("made a Secret for a cluster that does not exist")
	}
}

func TestDropTablesSkipsLiteralStrings(t *testing.T) {
	text := "[k8s]\ncluster = \"x\"\n\n[k8s.flux]\nidentity = \"\"\"\nKEY\n\"\"\"\n\n[k8s.secrets.\"a/b\"]\n\"c.yaml\" = '''\nx: \"\"\"\n[wg]\n'''\n\n[wg]\nprivate_key = \"k\"\n"
	if got, want := dropTables(text, reK8sSecrets), "[k8s]\ncluster = \"x\"\n\n[k8s.flux]\nidentity = \"\"\"\nKEY\n\"\"\"\n\n[wg]\nprivate_key = \"k\"\n"; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
	if got, want := dropTables(text, reK8sFlux), "[k8s]\ncluster = \"x\"\n\n[k8s.secrets.\"a/b\"]\n\"c.yaml\" = '''\nx: \"\"\"\n[wg]\n'''\n\n[wg]\nprivate_key = \"k\"\n"; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}
