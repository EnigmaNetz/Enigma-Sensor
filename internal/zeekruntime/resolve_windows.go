//go:build windows

package zeekruntime

import "path/filepath"

// windowsRoot is the Zeek runtime the Windows sensor extracts, relative to its
// working directory.
var windowsRoot = filepath.Join("zeek-windows", "zeek-runtime-win64")

// Resolve returns the extracted Windows runtime with the inherited
// environment. The Windows processor does not use it; metadata does, to report
// the Zeek version.
func Resolve() (Runtime, error) {
	return Runtime{Bin: filepath.Join(windowsRoot, "bin", "zeek.exe"), Root: windowsRoot}, nil
}
