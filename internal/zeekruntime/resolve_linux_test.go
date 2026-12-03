//go:build linux

package zeekruntime

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// layout builds <prefix>/bin/enigma-sensor and, when withZeek is set,
// <prefix>/lib/enigma-sensor/zeek/bin/zeek, and returns the prefix.
func layout(t *testing.T, withZeek bool) string {
	t.Helper()
	prefix := t.TempDir()
	if err := os.MkdirAll(filepath.Join(prefix, "bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(prefix, "bin", "enigma-sensor"), []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if withZeek {
		zbin := filepath.Join(prefix, "lib", "enigma-sensor", "zeek", "bin")
		if err := os.MkdirAll(zbin, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(zbin, "zeek"), []byte("#!/bin/sh\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	return prefix
}

func TestResolveFrom_MapsBinaryToBundle(t *testing.T) {
	prefix := layout(t, true)
	rt, err := resolveFrom(filepath.Join(prefix, "bin", "enigma-sensor"), []string{"ZEEKPATH=/opt/zeek/share/zeek"})
	if err != nil {
		t.Fatalf("resolveFrom: %v", err)
	}
	wantRoot := filepath.Join(prefix, "lib", "enigma-sensor", "zeek")
	if rt.Root != wantRoot {
		t.Errorf("Root = %q, want %q", rt.Root, wantRoot)
	}
	if rt.Bin != filepath.Join(wantRoot, "bin", "zeek") {
		t.Errorf("Bin = %q", rt.Bin)
	}
	if v, n := envValue(rt.Env, "ZEEKPATH"); n != 1 || !strings.Contains(v, filepath.Join(wantRoot, "share", "zeek")) {
		t.Errorf("ZEEKPATH = %q (%d entries)", v, n)
	}
	for _, kv := range rt.Env {
		if strings.Contains(kv, "/opt/zeek") {
			t.Errorf("env references /opt/zeek: %q", kv)
		}
	}
}

// The deb and Docker install /usr/local/bin/enigma-sensor, so the bundle is
// /usr/local/lib/enigma-sensor/zeek.
func TestBundleRel_UsrLocal(t *testing.T) {
	if got := filepath.Clean(filepath.Join("/usr/local/bin", bundleRel)); got != "/usr/local/lib/enigma-sensor/zeek" {
		t.Errorf("bundle for /usr/local/bin = %q", got)
	}
}

func TestResolveFrom_FollowsSymlinkedExecutable(t *testing.T) {
	prefix := layout(t, true)
	linkDir := t.TempDir()
	link := filepath.Join(linkDir, "enigma-sensor")
	if err := os.Symlink(filepath.Join(prefix, "bin", "enigma-sensor"), link); err != nil {
		t.Fatal(err)
	}
	rt, err := resolveFrom(link, nil)
	if err != nil {
		t.Fatalf("resolveFrom: %v", err)
	}
	if want := filepath.Join(prefix, "lib", "enigma-sensor", "zeek", "bin", "zeek"); rt.Bin != want {
		t.Errorf("Bin = %q, want %q (bundle beside the real binary, not the link)", rt.Bin, want)
	}
}

func TestResolveFrom_MissingBundle(t *testing.T) {
	prefix := layout(t, false)
	_, err := resolveFrom(filepath.Join(prefix, "bin", "enigma-sensor"), nil)
	if err == nil {
		t.Fatal("expected an error for a missing bundle")
	}
	want := filepath.Join(prefix, "lib", "enigma-sensor", "zeek", "bin", "zeek")
	if !strings.Contains(err.Error(), want) {
		t.Errorf("error %q does not name the expected path %q", err, want)
	}
	if !errors.Is(err, os.ErrNotExist) {
		t.Errorf("error should wrap os.ErrNotExist: %v", err)
	}
}

func TestResolveFrom_NotExecutable(t *testing.T) {
	prefix := layout(t, true)
	bin := filepath.Join(prefix, "lib", "enigma-sensor", "zeek", "bin", "zeek")
	if err := os.Chmod(bin, 0o644); err != nil {
		t.Fatal(err)
	}
	_, err := resolveFrom(filepath.Join(prefix, "bin", "enigma-sensor"), nil)
	if err == nil || !strings.Contains(err.Error(), "not an executable") || !strings.Contains(err.Error(), bin) {
		t.Fatalf("expected a not-executable error naming %s, got %v", bin, err)
	}
}

func TestResolveFrom_ExecutableMissing(t *testing.T) {
	_, err := resolveFrom(filepath.Join(t.TempDir(), "gone"), nil)
	if err == nil {
		t.Fatal("expected an error when the executable path does not resolve")
	}
}

func TestResolve_UsesRunningBinary(t *testing.T) {
	// The test binary has no bundle beside it, so Resolve must error and name
	// a path under ../lib/enigma-sensor/zeek, never fall back to /opt/zeek.
	_, err := Resolve()
	if err == nil {
		t.Skip("a Zeek bundle exists beside the test binary")
	}
	if !strings.Contains(err.Error(), filepath.Join("lib", "enigma-sensor", "zeek", "bin", "zeek")) {
		t.Errorf("unexpected error: %v", err)
	}
}

func TestResolveFrom_DirectoryIsNotZeek(t *testing.T) {
	prefix := layout(t, false)
	bin := filepath.Join(prefix, "lib", "enigma-sensor", "zeek", "bin", "zeek")
	if err := os.MkdirAll(bin, 0o755); err != nil {
		t.Fatal(err)
	}
	_, err := resolveFrom(filepath.Join(prefix, "bin", "enigma-sensor"), nil)
	if err == nil || !strings.Contains(err.Error(), "not an executable") {
		t.Fatalf("expected a not-executable error when bin/zeek is a directory, got %v", err)
	}
}
