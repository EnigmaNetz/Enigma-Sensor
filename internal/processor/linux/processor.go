//go:build linux || darwin

package linux

import (
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"time"

	types "EnigmaNetz/Enigma-Go-Sensor/internal/processor/common"
	"EnigmaNetz/Enigma-Go-Sensor/internal/processor/common/zeekscripts"
	"EnigmaNetz/Enigma-Go-Sensor/internal/zeekruntime"
)

// Dependency interfaces for testability
// FS abstracts file system operations
//go:generate mockgen -destination=fs_mock.go -package=linux . FS
//go:generate mockgen -destination=exec_mock.go -package=linux . CmdRunner

type FS interface {
	MkdirAll(path string, perm os.FileMode) error
	Stat(name string) (os.FileInfo, error)
	Open(name string) (*os.File, error)
	Create(name string) (*os.File, error)
	Rename(oldpath, newpath string) error
}

type Cmd interface {
	Run() error
	SetStdout(w io.Writer)
	SetStderr(w io.Writer)
}

// CmdRunner builds commands. A nil env runs the command with the sensor's
// environment; a non-nil env replaces it.
type CmdRunner interface {
	Command(name string, env []string, arg ...string) Cmd
}

// Real implementations

type realFS struct{}

func (realFS) MkdirAll(path string, perm os.FileMode) error { return os.MkdirAll(path, perm) }
func (realFS) Stat(name string) (os.FileInfo, error)        { return os.Stat(name) }
func (realFS) Open(name string) (*os.File, error)           { return os.Open(filepath.Clean(name)) }
func (realFS) Create(name string) (*os.File, error)         { return os.Create(filepath.Clean(name)) }
func (realFS) Rename(oldpath, newpath string) error         { return os.Rename(oldpath, newpath) }

type realCmd struct{ cmd *exec.Cmd }

func (r *realCmd) Run() error            { return r.cmd.Run() }
func (r *realCmd) SetStdout(w io.Writer) { r.cmd.Stdout = w }
func (r *realCmd) SetStderr(w io.Writer) { r.cmd.Stderr = w }

type realCmdRunner struct{}

func (realCmdRunner) Command(name string, env []string, arg ...string) Cmd {
	cmd := exec.Command(name, arg...) //nolint:gosec // G204: callers pass the resolved Zeek path and built arguments
	cmd.Env = env
	cmd.WaitDelay = types.ZeekWaitDelay
	return &realCmd{cmd: cmd}
}

// Processor implements the Processor interface for Linux
// Now supports dependency injection for testability

type Processor struct {
	fs        FS
	cmdRunner CmdRunner
	zeek      zeekruntime.Runtime
	// zeekErr is why Zeek could not be resolved; ProcessPCAP returns it.
	zeekErr error
}

// NewProcessor resolves the Zeek to run (zeekruntime.Resolve). A missing Zeek
// does not stop the sensor starting; each ProcessPCAP returns the error.
func NewProcessor() *Processor {
	rt, err := zeekruntime.Resolve()
	if err != nil {
		log.Printf("[processor] ERROR: %v; captures cannot be processed", err)
	} else {
		log.Printf("[processor] Using Zeek %s (Zeek root %s)", rt.Bin, rt.Root)
	}
	return &Processor{fs: realFS{}, cmdRunner: realCmdRunner{}, zeek: rt, zeekErr: err}
}

// NewProcessorWithDeps is NewProcessor with its dependencies injected, for tests.
func NewProcessorWithDeps(fs FS, cmdRunner CmdRunner, rt zeekruntime.Runtime) *Processor {
	return &Processor{fs: fs, cmdRunner: cmdRunner, zeek: rt}
}

// ProcessPCAP runs Zeek on the given PCAP, converts logs to XLSX, and returns their paths
func (p *Processor) ProcessPCAP(pcapPath string, opts types.ProcessOptions) (types.ProcessedData, error) {
	if p.zeekErr != nil {
		return types.ProcessedData{}, fmt.Errorf("zeek unavailable: %w", p.zeekErr)
	}

	// Use the directory containing the PCAP as the run directory
	runDir := filepath.Dir(pcapPath)
	log.Printf("[processor] Run directory: %s", runDir)

	// Prepare Zeek command with sampling if needed
	baseArgs := []string{"-r", pcapPath, fmt.Sprintf("Log::default_logdir=%s", runDir), "-C", types.ZeekJSONLogsArg}
	zeekArgs := types.PrepareZeekArgsWithSampling(runDir, opts.SamplingPercentage, baseArgs)

	// Add DHCP fingerprint script so param_req_list appears in dhcp.log. Scripts are
	// embedded in the binary and materialized into runDir, so this no longer depends
	// on the process's working directory (which broke packaged systemd installs).
	var err error
	if zeekArgs, err = types.AppendZeekScript(zeekArgs, runDir, zeekscripts.DHCP); err != nil {
		log.Printf("[processor] Warning: could not add DHCP fingerprint script: %v", err)
	}

	// Add JA3/JA4 fingerprint script so ja3_ja4.log / ja4s.log are produced (mirrors
	// the Windows custom-scripts/main.zeek path). Without it the Linux sensor uploads
	// empty JA3/JA4 payloads and TLS device-role classification never runs on
	// Linux-sensor data. Warn loudly on failure: the upload path tolerates the
	// missing logs, which would otherwise hide it entirely.
	if zeekArgs, err = types.AppendZeekScript(zeekArgs, runDir, zeekscripts.JA3JA4); err != nil {
		log.Printf("[processor] WARNING: could not add JA3/JA4 fingerprint script: %v; ja3_ja4.log/ja4s.log will be empty and TLS device-role classification cannot run", err)
	}

	log.Printf("[processor] Running Zeek: %s %v", p.zeek.Bin, zeekArgs)
	cmd := p.cmdRunner.Command(p.zeek.Bin, p.zeek.Env, zeekArgs...)
	stderrTail := types.NewTailBuffer(types.ZeekStderrTailBytes)
	cmd.SetStdout(os.Stdout)
	cmd.SetStderr(io.MultiWriter(os.Stderr, stderrTail))
	if err := cmd.Run(); err != nil {
		log.Printf("[processor] Zeek execution failed: %s", types.FormatZeekFailure(err, stderrTail))
		return types.ProcessedData{}, types.ZeekFailureError(err, stderrTail)
	}
	log.Printf("[processor] Zeek execution completed successfully.")

	dhcpLogPath := filepath.Join(runDir, "dhcp.log")
	if err := types.EnrichDHCPLog(pcapPath, dhcpLogPath); err != nil {
		log.Printf("[processor] Warning: DHCP enrichment failed: %v", err)
	}

	// Drop any flows/records in an excluded subnet before the logs are renamed
	// and uploaded. Fatal on failure: uploading unfiltered data would violate
	// the "do not upload it" guarantee.
	if err := types.FilterExcludedSubnets(runDir, types.ZeekLogFiles, opts.ExcludedSubnets); err != nil {
		log.Printf("[processor] Subnet exclusion filtering failed: %v", err)
		return types.ProcessedData{}, fmt.Errorf("subnet exclusion filtering failed: %w", err)
	}

	paths, err := types.RenameZeekLogsToXLSX(p.fs, runDir, types.ZeekLogFiles)
	if err != nil {
		log.Printf("[processor] Failed to rename Zeek logs: %v", err)
		return types.ProcessedData{}, err
	}

	metadata := map[string]interface{}{
		"zeek_out_dir":        runDir,
		"timestamp":           time.Now().UTC().Format("20060102T150405Z"),
		"pcap_path":           pcapPath,
		"sampling_percentage": opts.SamplingPercentage,
	}
	log.Printf("[processor] Returning results: conn.xlsx=%s, dns.xlsx=%s, dhcp.xlsx=%s, ja3_ja4.xlsx=%s, ja4s.xlsx=%s, metadata=%v", paths["conn.log"], paths["dns.log"], paths["dhcp.log"], paths["ja3_ja4.log"], paths["ja4s.log"], metadata)

	return types.ProcessedData{
		ConnPath:   paths["conn.log"],
		DNSPath:    paths["dns.log"],
		DHCPPath:   paths["dhcp.log"],
		JA3JA4Path: paths["ja3_ja4.log"],
		JA4SPath:   paths["ja4s.log"],
		Metadata:   metadata,
	}, nil
}
