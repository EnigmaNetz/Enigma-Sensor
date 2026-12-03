//go:build windows

package windows

import (
	"bytes"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	types "EnigmaNetz/Enigma-Go-Sensor/internal/processor/common"
)

const fakeZeekEnv = "ENIGMA_FAKE_ZEEK_FAIL"

const fakeZeekStderr = "error in main.zeek, line 59: &optional is only valid for record fields (&optional)"

// TestHelperFakeZeek is not a test: it is the fake zeek.exe. ProcessPCAP runs the test
// binary itself with fakeZeekEnv set, and this prints a Zeek-style error and exits 1.
func TestHelperFakeZeek(t *testing.T) {
	if os.Getenv(fakeZeekEnv) != "1" {
		t.Skip("helper process for TestProcessPCAP_ZeekFailureCarriesStderr")
	}
	fmt.Fprintln(os.Stderr, "warning: something earlier")
	fmt.Fprintln(os.Stderr, fakeZeekStderr)
	os.Exit(1)
}

// A failed Zeek run must log its exit status and stderr, and return an error that
// carries the last stderr line, so a support bundle shows why Zeek died (B1CF-2335).
func TestProcessPCAP_ZeekFailureCarriesStderr(t *testing.T) {
	t.Chdir(t.TempDir())
	zeekBaseDir := filepath.Join("zeek-windows", "zeek-runtime-win64")
	if err := os.MkdirAll(zeekBaseDir, 0o755); err != nil {
		t.Fatal(err)
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	// ProcessPCAP replaces cmd.Env with os.Environ() plus ZEEKPATH, so the helper
	// switch has to be in this process's environment.
	t.Setenv(fakeZeekEnv, "1")
	fakeZeek := func(name string, arg ...string) *exec.Cmd {
		return exec.Command(self, "-test.run=^TestHelperFakeZeek$")
	}
	fs := &mockFS{
		existing:  map[string]bool{filepath.Clean(filepath.Join(zeekBaseDir, "bin", "zeek.exe")): true},
		renameErr: map[string]error{},
	}

	var logs bytes.Buffer
	log.SetOutput(&logs)
	defer log.SetOutput(os.Stderr)

	_, err = NewTestProcessor(fakeZeek, fs).ProcessPCAP(filepath.Join(t.TempDir(), "test.pcap"), types.ProcessOptions{SamplingPercentage: 100})
	if err == nil {
		t.Fatal("expected ProcessPCAP to fail when Zeek exits 1")
	}
	if want := "zeek failed: exit status 1: " + fakeZeekStderr; err.Error() != want {
		t.Errorf("error = %q, want %q", err.Error(), want)
	}
	logged := logs.String()
	for _, want := range []string{"Zeek execution failed", "exit code 1", "warning: something earlier", fakeZeekStderr} {
		if !strings.Contains(logged, want) {
			t.Errorf("log does not contain %q:\n%s", want, logged)
		}
	}
}
