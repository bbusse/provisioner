package artifact

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

func zipOf(t *testing.T, files map[string][]byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	w := zip.NewWriter(&buf)
	for name, data := range files {
		f, err := w.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		f.Write(data)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func fake(t *testing.T, zips map[string][]byte) *Source {
	t.Helper()
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer token" {
			http.Error(w, "Requires authentication", http.StatusUnauthorized)
			return
		}
		if r.URL.Path == "/actions/artifacts" {
			name := r.URL.Query().Get("name")
			list := []map[string]any{
				{"id": 1, "name": name, "expired": false, "created_at": "2026-10-25T23:56:30Z", "archive_download_url": srv.URL + "/old", "workflow_run": map[string]any{"id": 11}},
				{"id": 3, "name": name, "expired": true, "created_at": "2026-10-30T06:00:00Z", "archive_download_url": srv.URL + "/gone", "workflow_run": map[string]any{"id": 13}},
				{"id": 2, "name": name, "expired": false, "created_at": "2026-10-28T06:09:23Z", "archive_download_url": srv.URL + "/zip/" + name, "workflow_run": map[string]any{"id": 12}},
			}
			if name == "missing" {
				list = nil
			}
			json.NewEncoder(w).Encode(map[string]any{"total_count": len(list), "artifacts": list})
			return
		}
		data, ok := zips[strings.TrimPrefix(r.URL.Path, "/zip/")]
		if !ok {
			http.NotFound(w, r)
			return
		}
		w.Write(data)
	}))
	t.Cleanup(srv.Close)
	return &Source{API: srv.URL, Token: "token", Client: srv.Client()}
}

func TestParse(t *testing.T) {
	s, err := Parse("https://github.com/bbusse/gentoo-build/actions", "token")
	if err != nil {
		t.Fatal(err)
	}
	if s.API != "https://api.github.com/repos/bbusse/gentoo-build" {
		t.Errorf("API %s", s.API)
	}
	for _, bad := range []string{
		"https://github.com/bbusse/gentoo-build",
		"http://github.com/bbusse/gentoo-build/actions",
		"https://example.org/bbusse/gentoo-build/actions",
		"https://github.com/bbusse/gentoo-build/actions/runs/1",
	} {
		if _, err := Parse(bad, "token"); err == nil {
			t.Errorf("parsed %s", bad)
		}
	}
	if _, err := Parse("https://github.com/bbusse/gentoo-build/actions", ""); err == nil {
		t.Error("parsed without a token")
	}
}

func TestLink(t *testing.T) {
	followed := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/signed":
			followed = true
		case r.Header.Get("Authorization") != "Bearer token":
			http.Error(w, "Requires authentication", http.StatusUnauthorized)
		case r.URL.Path == "/zip":
			http.Redirect(w, r, "/signed?sig=1", http.StatusFound)
		}
	}))
	t.Cleanup(srv.Close)
	s := &Source{API: srv.URL, Token: "token", Client: srv.Client()}
	got, err := s.Link(&Artifact{URL: srv.URL + "/zip"})
	if err != nil || got != srv.URL+"/signed?sig=1" || followed {
		t.Errorf("link %q, followed it: %v, %v", got, followed, err)
	}
	if _, err := s.Link(&Artifact{URL: srv.URL + "/plain"}); err == nil || !strings.Contains(err.Error(), "200") {
		t.Errorf("took an answer that is no redirect: %v", err)
	}
	s.Token = "wrong"
	if _, err := s.Link(&Artifact{URL: srv.URL + "/zip"}); err == nil || !strings.Contains(err.Error(), "401") {
		t.Errorf("linked with a wrong token: %v", err)
	}
}

func TestLatestAndFetch(t *testing.T) {
	disk := make([]byte, 3*block+100)
	copy(disk, "GPT head")
	copy(disk[2*block:], "data")
	disk[len(disk)-1] = 1
	s := fake(t, map[string][]byte{
		"disk-image-test-amd64": zipOf(t, map[string][]byte{"test-amd64.raw": disk}),
		"two":                   zipOf(t, map[string][]byte{"a.raw": disk, "b.raw": disk}),
	})
	a, err := s.Latest("disk-image-test-amd64")
	if err != nil {
		t.Fatal(err)
	}
	if a.ID != 2 || a.Run.ID != 12 {
		t.Fatalf("picked artifact %d of run %d, want 2 of run 12", a.ID, a.Run.ID)
	}
	dir := t.TempDir()
	p, err := s.Fetch(a, dir)
	if err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, disk) || !strings.HasSuffix(p, "/test-amd64.raw") {
		t.Errorf("unpacked %s, %d bytes, differs", p, len(got))
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 1 {
		t.Errorf("left %d files in %s, want only the image", len(entries), dir)
	}
	if _, err := s.Latest("missing"); err == nil {
		t.Error("found a missing artifact")
	}
	two, _ := s.Latest("two")
	if _, err := s.Fetch(two, t.TempDir()); err == nil || !strings.Contains(err.Error(), "2 files") {
		t.Errorf("fetched a zip with two files: %v", err)
	}
	s.Token = "wrong"
	if _, err := s.Latest("disk-image-test-amd64"); err == nil || !strings.Contains(err.Error(), "401") {
		t.Errorf("listed with a wrong token: %v", err)
	}
}
