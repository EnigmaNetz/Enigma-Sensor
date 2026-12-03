//go:build linux || darwin

package linux

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	types "EnigmaNetz/Enigma-Go-Sensor/internal/processor/common"
	"EnigmaNetz/Enigma-Go-Sensor/internal/zeekruntime"
)

// testRuntime stands in for the resolved bundle; no real Zeek runs.
var testRuntime = zeekruntime.Runtime{
	Bin:  "/usr/local/lib/enigma-sensor/zeek/bin/zeek",
	Root: "/usr/local/lib/enigma-sensor/zeek",
	Env:  []string{"PATH=/usr/bin", "ZEEKPATH=.:/usr/local/lib/enigma-sensor/zeek/share/zeek"},
}

// skipWithoutBundledZeek skips an integration test when no Zeek bundle sits next
// to the test binary, which is always the case under go test.
func skipWithoutBundledZeek(t *testing.T) {
	t.Helper()
	if _, err := zeekruntime.Resolve(); err != nil {
		t.Skipf("bundled Zeek not available: %v", err)
	}
}

// TestProcessPCAP verifies that ProcessPCAP processes a valid PCAP file and produces non-empty XLSX log paths. Skips if the test PCAP file is not found.
func TestProcessPCAP(t *testing.T) {
	skipWithoutBundledZeek(t)
	p := NewProcessor()

	// This test assumes Zeek is installed and a valid PCAP is available.
	// For CI, mock exec.Command or use a test fixture.
	pcapPath := "/tmp/test.pcap" // TODO: Provide a real or mock PCAP file
	if _, err := os.Stat(pcapPath); os.IsNotExist(err) {
		t.Skip("Test PCAP file not found; skipping integration test.")
	}

	result, err := p.ProcessPCAP(pcapPath, types.ProcessOptions{SamplingPercentage: 100})
	if err != nil {
		t.Fatalf("ProcessPCAP failed: %v", err)
	}
	if result.ConnPath == "" || result.DNSPath == "" {
		t.Errorf("Expected non-empty XLSX paths, got: %+v", result)
	}
}

// TestZeekNotInstalled: when the Zeek bundle could not be resolved, ProcessPCAP
// returns that error before doing any work, and Zeek is never run.
func TestZeekNotInstalled(t *testing.T) {
	resolveErr := fmt.Errorf("bundled Zeek not found at /usr/local/lib/enigma-sensor/zeek/bin/zeek: %w", os.ErrNotExist)
	runner := &capturingCmdRunner{}
	p := &Processor{fs: fakeFS{}, cmdRunner: runner, zeekErr: resolveErr}
	runDir := t.TempDir()

	_, err := p.ProcessPCAP(filepath.Join(runDir, "test.pcap"), types.ProcessOptions{SamplingPercentage: 100})
	if !errors.Is(err, os.ErrNotExist) || !strings.Contains(err.Error(), "/usr/local/lib/enigma-sensor/zeek/bin/zeek") {
		t.Fatalf("expected the resolve error, got %v", err)
	}
	if runner.called {
		t.Fatal("Zeek was run although it could not be resolved")
	}
	if entries, _ := os.ReadDir(runDir); len(entries) != 0 {
		t.Fatalf("expected no files written to the run directory, got %d", len(entries))
	}
}

// The resolved bundle binary and its environment are what Zeek runs with.
func TestProcessPCAP_RunsBundledZeekWithEnv(t *testing.T) {
	runner := &capturingCmdRunner{}
	p := NewProcessorWithDeps(fakeFS{}, runner, testRuntime)
	_, _ = p.ProcessPCAP(filepath.Join(t.TempDir(), "test.pcap"), types.ProcessOptions{SamplingPercentage: 100})

	if runner.name != testRuntime.Bin {
		t.Errorf("ran %q, want %q", runner.name, testRuntime.Bin)
	}
	if strings.Join(runner.env, "\n") != strings.Join(testRuntime.Env, "\n") {
		t.Errorf("env = %v, want %v", runner.env, testRuntime.Env)
	}
}

func TestRealCmdRunner_Env(t *testing.T) {
	env := []string{"ZEEKPATH=/x"}
	c, ok := realCmdRunner{}.Command("zeek", env, "--version").(*realCmd)
	if !ok {
		t.Fatal("expected *realCmd")
	}
	if len(c.cmd.Env) != 1 || c.cmd.Env[0] != "ZEEKPATH=/x" {
		t.Errorf("cmd.Env = %v, want %v", c.cmd.Env, env)
	}
}

// TestMissingLogFiles is a placeholder for testing behavior when Zeek runs but does not produce expected log files. Requires mocking for full coverage.
func TestMissingLogFiles(t *testing.T) {
	_ = NewProcessor()
	// Simulate Zeek running but not producing conn.log/dns.log (requires mocking exec.Command and file system)
	// t.Skip("TODO: Mock exec.Command and file system for missing log files.")
}

// TestMetadataContent verifies that ProcessPCAP output includes expected metadata fields such as 'zeek_out_dir' and a valid 'timestamp'. Skips if the test PCAP file is not found.
func TestMetadataContent(t *testing.T) {
	skipWithoutBundledZeek(t)
	p := NewProcessor()
	pcapPath := "/tmp/test.pcap"
	if _, err := os.Stat(pcapPath); os.IsNotExist(err) {
		t.Skip("Test PCAP file not found; skipping integration test.")
	}
	result, err := p.ProcessPCAP(pcapPath, types.ProcessOptions{SamplingPercentage: 100})
	if err != nil {
		t.Fatalf("ProcessPCAP failed: %v", err)
	}
	if _, ok := result.Metadata["zeek_out_dir"]; !ok {
		t.Error("Expected metadata to contain 'zeek_out_dir'")
	}
	if ts, ok := result.Metadata["timestamp"]; !ok || !strings.Contains(ts.(string), "T") {
		t.Error("Expected metadata to contain valid 'timestamp'")
	}
}

// --- Unit test for embedded JA3/JA4 script materialization ---------------------
// Uses the injected FS + CmdRunner seams (no real Zeek) to assert that the
// embedded JA3/JA4 fingerprint script is written into the run directory and passed
// to the Zeek invocation — guarding the materialization path in ProcessPCAP.

// fakeFS is a no-op filesystem; ProcessPCAP short-circuits (via the stubbed Run
// error) before any of its methods are exercised. Scripts are materialized with
// os.WriteFile directly, not through this FS.
type fakeFS struct{}

func (fakeFS) MkdirAll(string, os.FileMode) error { return nil }
func (fakeFS) Stat(string) (os.FileInfo, error)   { return nil, os.ErrNotExist }
func (fakeFS) Open(string) (*os.File, error)      { return nil, os.ErrNotExist }
func (fakeFS) Create(string) (*os.File, error)    { return nil, os.ErrNotExist }
func (fakeFS) Rename(string, string) error        { return nil }

// capturingCmdRunner records the args handed to Command. The fingerprint scripts
// are appended before Command is called, so Run can abort immediately (returning
// an error) without affecting what was captured.
type capturingCmdRunner struct {
	called bool
	name   string
	env    []string
	args   []string
}

func (r *capturingCmdRunner) Command(name string, env []string, arg ...string) Cmd {
	r.called = true
	r.name = name
	r.env = env
	r.args = arg
	return stubCmd{}
}

type stubCmd struct{}

func (stubCmd) Run() error { return fmt.Errorf("stub: skipping real zeek execution") }

func argsContain(args []string, substr string) bool {
	for _, a := range args {
		if strings.Contains(a, substr) {
			return true
		}
	}
	return false
}

func TestProcessPCAP_JA3JA4ScriptMaterialized(t *testing.T) {
	const script = "ja3-ja4-fingerprinting.zeek"
	runDir := t.TempDir()
	pcapPath := filepath.Join(runDir, "test.pcap")

	runner := &capturingCmdRunner{}
	p := NewProcessorWithDeps(fakeFS{}, runner, testRuntime)

	// Run() errors to skip real Zeek; args were already captured at Command().
	_, _ = p.ProcessPCAP(pcapPath, types.ProcessOptions{SamplingPercentage: 100})

	// The embedded script must be passed to Zeek...
	if !argsContain(runner.args, script) {
		t.Fatalf("expected zeek args to include %q, got: %v", script, runner.args)
	}
	// ...and written to the run directory as a real file (embed → disk).
	if _, err := os.Stat(filepath.Join(runDir, script)); err != nil {
		t.Fatalf("expected %q to be materialized into runDir: %v", script, err)
	}
}

// Zeek must write JSON logs: the uploader reads nothing else (B1CF-2108).
func TestProcessPCAP_ZeekWritesJSONLogs(t *testing.T) {
	runner := &capturingCmdRunner{}
	p := NewProcessorWithDeps(fakeFS{}, runner, testRuntime)
	_, _ = p.ProcessPCAP(filepath.Join(t.TempDir(), "test.pcap"), types.ProcessOptions{SamplingPercentage: 100})

	found := false
	for _, a := range runner.args {
		if a == types.ZeekJSONLogsArg {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected zeek args to include %q, got: %v", types.ZeekJSONLogsArg, runner.args)
	}
}

// TODO: Add more granular unit tests with mocks for Zeek and file conversion.
