// Package zeekruntime finds the Zeek binary the sensor runs and the environment
// it runs with.
//
// On Linux the sensor runs the Zeek bundled with it (B1CF-2334), never a system
// Zeek such as /opt/zeek: a customer's own Zeek can be a different version, hold
// scripts or plugins built for another release, or be held back by apt. The
// bundle lives next to the binary, at <dir(sensor)>/../lib/enigma-sensor/zeek,
// which is /usr/local/lib/enigma-sensor/zeek for the Debian package and Docker.
// macOS keeps /opt/zeek with the inherited environment. Windows keeps its
// extracted runtime, relative to the working directory.
package zeekruntime

import (
	"path/filepath"
	"strings"
)

// Runtime is the Zeek installation the sensor runs.
type Runtime struct {
	// Bin is the absolute path of the zeek executable (relative on Windows).
	Bin string
	// Root is the installation prefix that holds bin/, lib/ and share/.
	Root string
	// Env is the full environment to run Bin with. Nil means inherit the
	// sensor's environment unchanged (macOS and Windows).
	Env []string
}

// managedVars are the Zeek variables envFor owns. Any inherited value is
// dropped so a host setting cannot point the bundled Zeek at another install's
// scripts, plugins or Spicy modules. ZEEK_PLUGIN_ACTIVATE is dropped and not
// set again: the bundle needs no extra plugins forced on.
var managedVars = []string{"ZEEKPATH", "ZEEK_PLUGIN_PATH", "ZEEK_PLUGIN_ACTIVATE", "ZEEK_SPICY_MODULE_PATH"}

// zeekPath is the Zeek 8.0.10 default script search path (zeek --help, with
// the build prefix /opt/zeek replaced by the bundle root).
func zeekPath(root string) string {
	share := filepath.Join(root, "share", "zeek")
	return strings.Join([]string{
		".",
		share,
		filepath.Join(share, "policy"),
		filepath.Join(share, "site"),
		filepath.Join(share, "builtin-plugins"),
		filepath.Join(share, "builtin-plugins", "Zeek_AF_Packet"),
	}, string(filepath.ListSeparator))
}

// envFor returns base without the managed Zeek variables, plus the variables
// that point Zeek at the installation under root. The Zeek binary has its
// build prefix compiled in, so a relocated bundle needs all three set.
func envFor(root string, base []string) []string {
	env := make([]string, 0, len(base)+3)
	for _, kv := range base {
		if !isManaged(kv) {
			env = append(env, kv)
		}
	}
	return append(env,
		"ZEEKPATH="+zeekPath(root),
		"ZEEK_PLUGIN_PATH="+filepath.Join(root, "lib", "zeek", "plugins"),
		"ZEEK_SPICY_MODULE_PATH="+filepath.Join(root, "lib", "zeek", "spicy"),
	)
}

func isManaged(kv string) bool {
	name, _, _ := strings.Cut(kv, "=")
	for _, v := range managedVars {
		if name == v {
			return true
		}
	}
	return false
}
