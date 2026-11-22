package esp

import (
	"testing"

	"github.com/bbusse/provisioner/internal/esp/esptest"
	"github.com/diskfs/go-diskfs/partition/gpt"
)

func TestWrite(t *testing.T) {
	p := esptest.Image(t, t.TempDir(), gpt.EFISystemPartition)
	files := map[string][]byte{
		"/provision/ca.pem":     []byte("ca\n"),
		"/provision/client.pem": []byte("cert\n"),
		"/provision/client.key": []byte("key\n"),
	}
	if err := Write(p, files); err != nil {
		t.Fatal(err)
	}
	files["/provision/client.key"] = []byte("new key\n")
	if err := Write(p, files); err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]string{
		"/provision/ca.pem":       "ca\n",
		"/provision/client.pem":   "cert\n",
		"/provision/client.key":   "new key\n",
		"/provision/pinnedpubkey": "sha256//pin\n",
	} {
		if got := esptest.Read(t, p, name); got != want {
			t.Errorf("%s: %q, want %q", name, got, want)
		}
	}
}

func TestNoESP(t *testing.T) {
	p := esptest.Image(t, t.TempDir(), gpt.LinuxFilesystem)
	if err := Write(p, map[string][]byte{"/provision/ca.pem": nil}); err == nil {
		t.Fatal("wrote without an EFI system partition")
	}
}
