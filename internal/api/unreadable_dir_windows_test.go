//go:build windows

package api

import (
	"os"
	"os/exec"
	"testing"

	"github.com/stretchr/testify/require"
)

// makeUnreadableBufferDir puts a directory at path that cannot be listed or written to. Windows
// reports a file where a directory should be as "path not found", which reads as an empty
// buffer, so a deny entry for Everyone (S-1-1-0) on listing (RD) and adding files (WD) stands in
// for it. Writing needs its own deny: with no size cap, a buffer write never lists the directory.
func makeUnreadableBufferDir(t *testing.T, path string) {
	t.Helper()
	require.NoError(t, os.Mkdir(path, 0o750))
	out, err := exec.Command("icacls", path, "/deny", "*S-1-1-0:(RD,WD)").CombinedOutput()
	require.NoError(t, err, "icacls deny: %s", out)
	t.Cleanup(func() {
		// Let t.TempDir remove the directory.
		if out, err := exec.Command("icacls", path, "/remove:d", "*S-1-1-0").CombinedOutput(); err != nil {
			t.Errorf("icacls remove: %v: %s", err, out)
		}
	})
}
