//go:build darwin

package zeekruntime

import "testing"

func TestResolve_DarwinKeepsOptZeek(t *testing.T) {
	rt, err := Resolve()
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	if rt.Bin != "/opt/zeek/bin/zeek" || rt.Root != "/opt/zeek" {
		t.Errorf("got %+v, want /opt/zeek/bin/zeek under /opt/zeek", rt)
	}
	if rt.Env != nil {
		t.Errorf("Env should be nil (inherit), got %v", rt.Env)
	}
}
