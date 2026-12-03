package settings

import (
	"reflect"
	"testing"
)

func TestHypervisors(t *testing.T) {
	got, err := hypervisors([]string{"a=bhyve+tls://a.example:16514/system", "b=qemu+tls://[2001:db8::1]:16514/system"})
	want := map[string]Hypervisor{"a": {"a.example:16514", "bhyve"}, "b": {"[2001:db8::1]:16514", "qemu"}}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Errorf("%+v: %v", got, err)
	}
	for _, bad := range []string{"a", "=bhyve+tls://a.example:16514/system", "a=bhyve+tls://a.example/system", "a=bhyve://a.example:16514/system", "a=bhyve+ssh://a.example:22/system"} {
		if _, err := hypervisors([]string{bad}); err == nil {
			t.Errorf("took %s", bad)
		}
	}
}

func TestLibvirtSSH(t *testing.T) {
	got, err := libvirtSSH([]string{"a.example:16514=ssh://root@a.example:2222", "[2001:db8::1]:16514=b"})
	want := map[string]string{"a.example:16514": "ssh://root@a.example:2222", "[2001:db8::1]:16514": "b"}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Errorf("%+v: %v", got, err)
	}
	for _, bad := range []string{"a.example:16514", "=a", "a.example:16514="} {
		if _, err := libvirtSSH([]string{bad}); err == nil {
			t.Errorf("took %s", bad)
		}
	}
}

func TestNodeClients(t *testing.T) {
	got, err := nodeClients([]string{"nodes-a=a", "nodes-b=b"}, []string{"admin"})
	if want := map[string]string{"nodes-a": "a", "nodes-b": "b"}; err != nil || !reflect.DeepEqual(got, want) {
		t.Errorf("%+v: %v", got, err)
	}
	for _, bad := range [][]string{{"nodes-a"}, {"=a"}, {"nodes-a="}, {"nodes-a=a", "nodes-a=b"}, {"admin=a"}} {
		if _, err := nodeClients(bad, []string{"admin"}); err == nil {
			t.Errorf("took %v", bad)
		}
	}
}
