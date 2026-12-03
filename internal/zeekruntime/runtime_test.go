package zeekruntime

import (
	"path/filepath"
	"strings"
	"testing"
)

func envValue(env []string, name string) (string, int) {
	var val string
	n := 0
	for _, kv := range env {
		k, v, _ := strings.Cut(kv, "=")
		if k == name {
			val = v
			n++
		}
	}
	return val, n
}

func TestEnvFor_SetsBundlePaths(t *testing.T) {
	root := filepath.Join(string(filepath.Separator)+"usr", "local", "lib", "enigma-sensor", "zeek")
	env := envFor(root, []string{"PATH=/usr/bin", "HOME=/root"})

	sep := string(filepath.ListSeparator)
	share := filepath.Join(root, "share", "zeek")
	want := map[string]string{
		"ZEEKPATH": strings.Join([]string{".", share,
			filepath.Join(share, "policy"),
			filepath.Join(share, "site"),
			filepath.Join(share, "builtin-plugins"),
			filepath.Join(share, "builtin-plugins", "Zeek_AF_Packet")}, sep),
		"ZEEK_PLUGIN_PATH":       filepath.Join(root, "lib", "zeek", "plugins"),
		"ZEEK_SPICY_MODULE_PATH": filepath.Join(root, "lib", "zeek", "spicy"),
		"PATH":                   "/usr/bin",
		"HOME":                   "/root",
	}
	for name, w := range want {
		got, n := envValue(env, name)
		if n != 1 || got != w {
			t.Errorf("%s: got %q (%d entries), want %q once", name, got, n, w)
		}
	}
	if _, n := envValue(env, "ZEEK_PLUGIN_ACTIVATE"); n != 0 {
		t.Errorf("ZEEK_PLUGIN_ACTIVATE should not be set, env: %v", env)
	}
}

func TestEnvFor_StripsInheritedZeekVars(t *testing.T) {
	base := []string{
		"ZEEKPATH=.:/opt/zeek/share/zeek:/opt/zeek/share/zeek/policy",
		"ZEEK_PLUGIN_PATH=/opt/zeek/lib/zeek/plugins",
		"ZEEK_PLUGIN_ACTIVATE=Corelight::CommunityID",
		"ZEEK_SPICY_MODULE_PATH=/opt/zeek/lib/zeek/spicy",
		"ZEEK_DNS_FAKE=1",
		"PATH=/usr/bin",
	}
	env := envFor("/usr/local/lib/enigma-sensor/zeek", base)

	for _, kv := range env {
		if strings.Contains(kv, "/opt/zeek") {
			t.Errorf("env still references /opt/zeek: %q", kv)
		}
	}
	for _, name := range managedVars {
		if _, n := envValue(env, name); n > 1 {
			t.Errorf("%s appears %d times", name, n)
		}
	}
	if _, n := envValue(env, "ZEEK_PLUGIN_ACTIVATE"); n != 0 {
		t.Errorf("inherited ZEEK_PLUGIN_ACTIVATE was kept: %v", env)
	}
	// Zeek variables the sensor does not manage pass through.
	if v, n := envValue(env, "ZEEK_DNS_FAKE"); n != 1 || v != "1" {
		t.Errorf("ZEEK_DNS_FAKE not passed through: %v", env)
	}
	// A variable whose name only starts with a managed name is not managed.
	env = envFor("/r", []string{"ZEEKPATHX=keep"})
	if _, n := envValue(env, "ZEEKPATHX"); n != 1 {
		t.Errorf("ZEEKPATHX was dropped: %v", env)
	}
}

func TestEnvFor_DoesNotModifyBase(t *testing.T) {
	base := []string{"ZEEKPATH=/opt/zeek/share/zeek", "PATH=/usr/bin"}
	_ = envFor("/r", base)
	if base[0] != "ZEEKPATH=/opt/zeek/share/zeek" || base[1] != "PATH=/usr/bin" {
		t.Fatalf("base was modified: %v", base)
	}
}
