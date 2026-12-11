package apply

import (
	"io"
	"os"
	"os/user"
	"path/filepath"
	"testing"

	"github.com/bbusse/provisioner/internal/machinefile"
)

func fakeFreeBSD(t *testing.T, scripts map[string]string) string {
	t.Helper()
	bin := t.TempDir()
	calls := filepath.Join(bin, "calls")
	for name, body := range scripts {
		os.WriteFile(filepath.Join(bin, name), []byte("#!/bin/sh\necho "+name+" \"$@\" >>"+calls+"\n"+body), 0o755)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	freeBSD = true
	t.Cleanup(func() { freeBSD = false })
	return calls
}

func TestFreeBSDAppliesWithoutSystemd(t *testing.T) {
	me, err := user.Current()
	if err != nil {
		t.Skip(err)
	}
	calls := fakeFreeBSD(t, map[string]string{
		"pw": "cat >>" + "\"$0.in\"\n", "sysrc": "", "hostname": "", "tzsetup": "",
		"service": "[ \"$2\" != status ]\n",
	})
	root := t.TempDir()
	os.MkdirAll(filepath.Join(root, "usr/share/zoneinfo/Europe"), 0o755)
	os.WriteFile(filepath.Join(root, "usr/share/zoneinfo/Europe/Berlin"), []byte("TZif"), 0o644)
	cfg := &machinefile.Config{Hostname: "cp-1", Timezone: "Europe/Berlin", NTP: []string{"192.0.2.123"}, Roles: []string{"k8s-master"},
		Users: []machinefile.User{{Name: me.Username, PasswordHash: "$6$salt$hash"}}}
	a := &Applier{Root: root, Stdout: io.Discard, Stderr: io.Discard}
	if !a.Apply(cfg, me.Username) {
		t.Error("apply failed")
	}
	want := "sysrc hostname=cp-1\nhostname cp-1\ntzsetup Europe/Berlin\npw usermod -n " + me.Username + " -H 0\n" +
		"sysrc bsd8_enable=YES\nservice bsd8 status\nservice bsd8 start\n"
	if data, _ := os.ReadFile(calls); string(data) != want {
		t.Errorf("calls\n%s\nwant\n%s", data, want)
	}
	if data, _ := os.ReadFile(filepath.Join(filepath.Dir(calls), "pw.in")); string(data) != "$6$salt$hash\n" {
		t.Errorf("pw read %q", data)
	}
}

func TestFreeBSDRefusesWhatNeedsSystemd(t *testing.T) {
	calls := fakeFreeBSD(t, map[string]string{"sysrc": "", "hostname": ""})
	for _, cfg := range []*machinefile.Config{
		{Hostname: "cp-1", SystemUnits: machinefile.Units{Enable: []string{"x.service"}}},
		{Hostname: "cp-1", WGNetdev: []string{"[NetDev]"}},
		{Hostname: "cp-1", User: "other"},
		{Hostname: "cp-1", Users: []machinefile.User{{Name: "zed", Env: []string{"A=1"}}}},
	} {
		a := &Applier{Root: t.TempDir(), Stdout: io.Discard, Stderr: io.Discard}
		if a.Apply(cfg, "image") {
			t.Errorf("applied %+v", cfg)
		}
	}
	if _, err := os.Stat(calls); !os.IsNotExist(err) {
		t.Error("ran commands for a file it refused")
	}
	a := &Applier{Stdout: io.Discard, Stderr: io.Discard}
	a.roles([]string{"tv"})
	if !a.failed {
		t.Error("took a role FreeBSD has no service for")
	}
}
