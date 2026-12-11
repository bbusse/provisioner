package apply

import (
	"io"
	"os"
	"os/user"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bbusse/provisioner/internal/machinefile"
)

func TestUserPasswordHashGoesToChpasswdOnStdin(t *testing.T) {
	me, err := user.Current()
	if err != nil {
		t.Skip(err)
	}
	bin := t.TempDir()
	calls := filepath.Join(bin, "calls")
	os.WriteFile(filepath.Join(bin, "chpasswd"), []byte("#!/bin/sh\necho chpasswd \"$@\" >>"+calls+"\ncat >>"+calls+"\n"), 0o755)
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))

	a := &Applier{Root: t.TempDir(), Stdout: io.Discard, Stderr: io.Discard}
	a.users([]machinefile.User{{Name: me.Username, PasswordHash: "$y$j9T$salt$hash"}})
	if a.failed {
		t.Error("apply failed")
	}
	if data, _ := os.ReadFile(calls); string(data) != "chpasswd -e\n"+me.Username+":$y$j9T$salt$hash\n" {
		t.Errorf("calls %q", data)
	}
}

func TestNetworkdFilesInstallWithWireGuardAndReloadOnce(t *testing.T) {
	bin := t.TempDir()
	calls := filepath.Join(bin, "calls")
	for _, name := range []string{"networkctl", "systemctl"} {
		os.WriteFile(filepath.Join(bin, name), []byte("#!/bin/sh\necho "+name+" \"$@\" >>"+calls+"\n"), 0o755)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	owners := map[string][2]int{}
	chown = func(path string, uid, gid int) error {
		owners[strings.TrimSuffix(path, ".provision")] = [2]int{uid, gid}
		return nil
	}
	lookupGroup = func(string) (*user.Group, error) { return &user.Group{Gid: "101"}, nil }
	t.Cleanup(func() { chown, lookupGroup = os.Chown, user.LookupGroup })

	cfg, err := machinefile.Parse([]byte(`
[wg]
private_key = "priv="

[systemd-system."br0.netdev"]
content = """
[NetDev]
Name=br0
Kind=bridge
"""

[systemd-system."br0.network.d/10-dns.conf"]
content = """
[Network]
DNS=192.0.2.53
"""
`))
	if err != nil {
		t.Fatal(err)
	}
	a := &Applier{Root: t.TempDir(), Stdout: io.Discard, Stderr: io.Discard}
	if !a.Apply(cfg, "") {
		t.Fatal("apply failed")
	}
	for _, name := range []string{"wg0.netdev", "wg0.network", "br0.netdev", "br0.network.d/10-dns.conf"} {
		path := a.path("/etc/systemd/network/" + name)
		info, err := os.Stat(path)
		if err != nil || info.Mode().Perm() != 0o640 || owners[path] != [2]int{0, 101} {
			t.Errorf("%s: %v %v %v", name, info, err, owners[path])
		}
	}
	if data, _ := os.ReadFile(a.path("/etc/systemd/network/br0.netdev")); string(data) != "[NetDev]\nName=br0\nKind=bridge\n" {
		t.Errorf("br0.netdev %q", data)
	}
	if _, err := os.Stat(a.path("/etc/systemd/system/br0.netdev")); err == nil {
		t.Error("br0.netdev installed as a unit")
	}
	if data, _ := os.ReadFile(calls); string(data) != "networkctl reload\n" {
		t.Errorf("calls %q", data)
	}
}

func TestNTPServersGoToTimesyncd(t *testing.T) {
	bin := t.TempDir()
	calls := filepath.Join(bin, "calls")
	os.WriteFile(filepath.Join(bin, "systemctl"), []byte("#!/bin/sh\necho systemctl \"$@\" >>"+calls+"\n"), 0o755)
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	chown = func(string, int, int) error { return nil }
	t.Cleanup(func() { chown = os.Chown })

	a := &Applier{Root: t.TempDir(), Stdout: io.Discard, Stderr: io.Discard}
	if !a.Apply(&machinefile.Config{NTP: []string{"2001:db8::123", "time.example.org"}}, "") {
		t.Fatal("apply failed")
	}
	path := a.path("/etc/systemd/timesyncd.conf.d/provision.conf")
	if data, _ := os.ReadFile(path); string(data) != "[Time]\nNTP=2001:db8::123 time.example.org\n" {
		t.Errorf("drop-in %q", data)
	}
	if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0o644 {
		t.Errorf("%v %v", info, err)
	}
	if data, _ := os.ReadFile(calls); string(data) != "systemctl try-restart systemd-timesyncd\n" {
		t.Errorf("calls %q", data)
	}

	a = &Applier{Root: t.TempDir(), Stdout: io.Discard, Stderr: io.Discard}
	if !a.Apply(&machinefile.Config{}, "") {
		t.Fatal("apply failed")
	}
	if _, err := os.Stat(a.path("/etc/systemd/timesyncd.conf.d")); err == nil {
		t.Error("a file without servers wrote a drop-in")
	}
}
