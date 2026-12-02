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
