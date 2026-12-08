//go:build !windows

package api

import (
	"os"
	"testing"

	"github.com/stretchr/testify/require"
)

// makeUnreadableBufferDir puts a file at path, so it cannot be listed, created as a directory or
// written into, and the error is "not a directory" rather than "does not exist".
func makeUnreadableBufferDir(t *testing.T, path string) {
	t.Helper()
	require.NoError(t, os.WriteFile(path, []byte("x"), 0o600))
}
