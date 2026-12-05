package bao

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/bbusse/provisioner/internal/settings"
)

// Read returns the string fields of the KV version 2 secret ref, given as
// MOUNT/PATH. BAO_ADDR, BAO_TOKEN (else ~/.vault-token) and BAO_CACERT set up
// the client, the VAULT_ names work as well
func Read(env settings.Env, ref string) (map[string]string, error) {
	mount, path, ok := strings.Cut(ref, "/")
	if !ok || mount == "" || path == "" {
		return nil, fmt.Errorf("not MOUNT/PATH: %s", ref)
	}
	addr := first(env, "BAO_ADDR", "VAULT_ADDR")
	if addr == "" {
		return nil, errors.New("BAO_ADDR is not set")
	}
	token := first(env, "BAO_TOKEN", "VAULT_TOKEN")
	if token == "" {
		home, _ := os.UserHomeDir()
		data, err := os.ReadFile(filepath.Join(home, ".vault-token"))
		if err != nil {
			return nil, errors.New("no BAO_TOKEN and no ~/.vault-token")
		}
		token = strings.TrimSpace(string(data))
	}
	client := &http.Client{Timeout: 10 * time.Second}
	if file := first(env, "BAO_CACERT", "VAULT_CACERT"); file != "" {
		pem, err := os.ReadFile(file)
		if err != nil {
			return nil, err
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("no certificate in %s", file)
		}
		client.Transport = &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}}
	}
	req, err := http.NewRequest(http.MethodGet, strings.TrimRight(addr, "/")+"/v1/"+mount+"/data/"+path, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("X-Vault-Token", token)
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("openbao: %s: %s", ref, resp.Status)
	}
	var out struct {
		Data struct {
			Data map[string]any `json:"data"`
		} `json:"data"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return nil, fmt.Errorf("openbao: %s: %w", ref, err)
	}
	fields := map[string]string{}
	for k, v := range out.Data.Data {
		if s, ok := v.(string); ok {
			fields[k] = s
		}
	}
	return fields, nil
}

func first(env settings.Env, keys ...string) string {
	for _, k := range keys {
		if v := env.Get(k, ""); v != "" {
			return v
		}
	}
	return ""
}
