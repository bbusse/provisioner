package bao

import (
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/bbusse/provisioner/internal/settings"
)

func server(t *testing.T) settings.Env {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Vault-Token") != "t0ken" {
			http.Error(w, `{"errors":["permission denied"]}`, http.StatusForbidden)
			return
		}
		if r.URL.Path != "/v1/secret/data/app" {
			http.NotFound(w, r)
			return
		}
		w.Write([]byte(`{"data":{"data":{"key":"k","secret":"s","n":1}}}`))
	}))
	t.Cleanup(srv.Close)
	ca := filepath.Join(t.TempDir(), "ca.pem")
	os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0o600)
	for _, k := range []string{"BAO_ADDR", "BAO_TOKEN", "BAO_CACERT", "VAULT_ADDR", "VAULT_TOKEN", "VAULT_CACERT"} {
		t.Setenv(k, "")
		os.Unsetenv(k)
	}
	return settings.Env{"BAO_ADDR": srv.URL, "BAO_TOKEN": "t0ken", "BAO_CACERT": ca}
}

func TestRead(t *testing.T) {
	env := server(t)
	got, err := Read(env, "secret/app")
	if err != nil || got["key"] != "k" || got["secret"] != "s" || len(got) != 2 {
		t.Errorf("%v: %v", got, err)
	}
	if _, err := Read(env, "secret/other"); err == nil {
		t.Error("read a missing secret")
	}
	for _, bad := range []string{"secret", "/app", "secret/"} {
		if _, err := Read(env, bad); err == nil {
			t.Errorf("took %s", bad)
		}
	}
	env["BAO_TOKEN"] = "wrong"
	if _, err := Read(env, "secret/app"); err == nil {
		t.Error("read with a wrong token")
	}
}

func TestVaultNames(t *testing.T) {
	env := server(t)
	env = settings.Env{"VAULT_ADDR": env["BAO_ADDR"], "VAULT_TOKEN": env["BAO_TOKEN"], "VAULT_CACERT": env["BAO_CACERT"]}
	if got, err := Read(env, "secret/app"); err != nil || got["key"] != "k" {
		t.Errorf("%v: %v", got, err)
	}
}
