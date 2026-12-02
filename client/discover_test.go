package client

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
)

func TestAddresses(t *testing.T) {
	one := `[
		{"instance":"host-a","hostname":"host-a.local.","address":"fe80::1","port":8444},
		{"instance":"host-a","hostname":"host-a.local.","address":"2001:db8::10","port":8444},
		{"instance":"host-a","hostname":"host-a.local.","address":"192.0.2.10","port":8444},
		{"instance":"host-a","hostname":"host-a.local.","address":"2001:db8::10","port":8444},
		{"instance":"host-a","hostname":"host-a.local.","address":"not an address","port":8444},
		{"instance":"host-z","hostname":"host-z.local.","address":"2001:db8::99","port":0}
	]`
	got, err := addresses([]byte(one))
	if want := []string{"192.0.2.10:8444", "[2001:db8::10]:8444"}; err != nil || !slices.Equal(got, want) {
		t.Errorf("%v: %v", got, err)
	}
	two := `[{"instance":"host-b","address":"2001:db8::11","port":8444},{"instance":"host-a","address":"2001:db8::10","port":8444}]`
	if _, err := addresses([]byte(two)); err == nil || !strings.Contains(err.Error(), "host-a, host-b") {
		t.Errorf("two hosts: %v", err)
	}
	for _, none := range []string{`[]`, `null`, `[{"instance":"host-a","address":"fe80::1","port":8444}]`} {
		if _, err := addresses([]byte(none)); err == nil || !strings.Contains(err.Error(), "nobody announces") {
			t.Errorf("%s: %v", none, err)
		}
	}
	if _, err := addresses([]byte(`nonsense`)); err == nil {
		t.Error("took nonsense")
	}
}

// A client without a URL finds the API, keeps it while it answers and looks
// again once it does not
func TestFind(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(`[]`)) }))
	url, found := ts.URL, 0
	c := &Client{HTTP: ts.Client(), Find: func() (string, error) {
		found++
		if url == "" {
			return "", errors.New("nobody announces it")
		}
		return url + "/", nil
	}}
	for range 2 {
		if _, err := c.Nodes(""); err != nil {
			t.Fatal(err)
		}
	}
	if found != 1 || c.URL != ts.URL {
		t.Errorf("looked %d times, has %q", found, c.URL)
	}
	ts.Close()
	if _, err := c.Nodes(""); err == nil || c.URL != "" {
		t.Errorf("an API that is gone: %v, still has %q", err, c.URL)
	}
	url = ""
	if _, err := c.Nodes(""); err == nil || !strings.Contains(err.Error(), "nobody announces it") || found != 2 {
		t.Errorf("no API to find: %v, looked %d times", err, found)
	}

	// One that was told where the API is never looks
	fixed := &Client{URL: "http://127.0.0.1:1", HTTP: http.DefaultClient}
	if _, err := fixed.Nodes(""); err == nil || fixed.URL == "" {
		t.Errorf("a fixed URL that does not answer: %v, has %q", err, fixed.URL)
	}
}
