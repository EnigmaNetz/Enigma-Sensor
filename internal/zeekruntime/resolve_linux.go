//go:build linux

package zeekruntime

import (
	"fmt"
	"os"
	"path/filepath"
)

// bundleRel is the bundle's location relative to the directory that holds the
// sensor binary: /usr/local/bin/enigma-sensor uses /usr/local/lib/enigma-sensor/zeek.
var bundleRel = filepath.Join("..", "lib", "enigma-sensor", "zeek")

// Resolve returns the Zeek bundled with this sensor binary. It errors, naming
// the expected path, when the bundle is missing; there is no fallback to a
// system Zeek.
func Resolve() (Runtime, error) {
	exe, err := os.Executable()
	if err != nil {
		return Runtime{}, fmt.Errorf("locate the sensor executable to find bundled Zeek: %w", err)
	}
	return resolveFrom(exe, os.Environ())
}

// resolveFrom is Resolve with its inputs injected for tests. exe is resolved
// through symlinks first, so a symlink to the binary finds the real bundle.
func resolveFrom(exe string, base []string) (Runtime, error) {
	resolved, err := filepath.EvalSymlinks(exe)
	if err != nil {
		return Runtime{}, fmt.Errorf("resolve sensor executable %s to find bundled Zeek: %w", exe, err)
	}
	root := filepath.Clean(filepath.Join(filepath.Dir(resolved), bundleRel))
	bin := filepath.Join(root, "bin", "zeek")

	info, err := os.Stat(bin)
	if err != nil {
		return Runtime{}, fmt.Errorf("bundled Zeek not found at %s (reinstall the enigma-sensor package, or re-extract the Linux archive keeping bin/ and lib/ together): %w", bin, err)
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0o111 == 0 {
		return Runtime{}, fmt.Errorf("bundled Zeek at %s is not an executable file (mode %s); reinstall the enigma-sensor package, or re-extract the Linux archive keeping bin/ and lib/ together", bin, info.Mode())
	}
	return Runtime{Bin: bin, Root: root, Env: envFor(root, base)}, nil
}
