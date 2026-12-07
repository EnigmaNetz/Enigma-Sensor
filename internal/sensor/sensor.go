package sensor

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"EnigmaNetz/Enigma-Go-Sensor/config"
	"EnigmaNetz/Enigma-Go-Sensor/internal/api"
	"EnigmaNetz/Enigma-Go-Sensor/internal/capture/common"
	"EnigmaNetz/Enigma-Go-Sensor/internal/diagnostics"
	"EnigmaNetz/Enigma-Go-Sensor/internal/flowlogs"
	"EnigmaNetz/Enigma-Go-Sensor/internal/flowlogs/lbrules"
	"EnigmaNetz/Enigma-Go-Sensor/internal/healthcount"
	"EnigmaNetz/Enigma-Go-Sensor/internal/heartbeat"
	"EnigmaNetz/Enigma-Go-Sensor/internal/pcapingest"
	types "EnigmaNetz/Enigma-Go-Sensor/internal/processor/common"
	"EnigmaNetz/Enigma-Go-Sensor/internal/processor/common/zeekscripts"
	"archive/zip"
	"net/netip"
	"runtime"
)

var ErrAPIGone = errors.New("sensor received 410 Gone from API and should stop")

// Capturer abstracts the capture logic
// (You can use mockgen for tests)
//
//go:generate mockgen -destination=mock_capturer.go -package=sensor . Capturer
type Capturer interface {
	Capture(ctx context.Context, cfg common.CaptureConfig) (string, error)
}

type Processor interface {
	ProcessPCAP(pcapPath string, opts types.ProcessOptions) (types.ProcessedData, error)
}

type Uploader interface {
	UploadLogs(ctx context.Context, files api.LogFiles) error
}

// flowLogRunner runs the Azure flow log poller until its context ends.
type flowLogRunner interface {
	Run(ctx context.Context) error
}

// heartbeatRunner sends heartbeats until its context ends.
type heartbeatRunner interface {
	Run(ctx context.Context) error
}

// newHeartbeat builds the heartbeat sender; tests replace it. It returns nil when the API server
// or key is not set. Heartbeats do not need enigma_api.upload. onDiagnosticsRequest receives
// the ID of each diagnostics bundle a heartbeat response asks for; it does not block.
var newHeartbeat = func(cfg *config.Config, onDiagnosticsRequest func(requestID string)) (heartbeatRunner, error) {
	if !heartbeat.Enabled(cfg) {
		return nil, nil
	}
	s, err := heartbeat.New(cfg, heartbeat.Options{OnDiagnosticsRequest: onDiagnosticsRequest})
	if err != nil {
		return nil, err
	}
	return s, nil
}

// idleInterval is how often a sensor with capture off wakes to clean up old output.
const idleInterval = time.Minute

// newFlowLogPoller builds the Azure flow log poller; tests replace it. It shares the sensor's
// single uploader, so the buffer has one flusher.
var newFlowLogPoller = func(cfg *config.Config, uploader Uploader) (flowLogRunner, error) {
	a := cfg.AzureFlowLogs
	cred, err := flowlogs.NewManagedIdentityCredential(a.ManagedIdentityClientID)
	if err != nil {
		return nil, err
	}
	var accounts []flowlogs.Account
	for _, acct := range cfg.FlowLogAccounts() {
		store, err := flowlogs.NewStore(acct.Endpoint, a.Container, cred)
		if err != nil {
			return nil, fmt.Errorf("storage account %s: %w", acct.Name, err)
		}
		accounts = append(accounts, flowlogs.Account{Name: acct.Name, Store: store})
	}
	var cidrs []netip.Prefix
	for _, c := range cfg.FlowLogVNetCIDRs() {
		p, err := netip.ParsePrefix(c)
		if err != nil {
			return nil, fmt.Errorf("azure_flow_logs.vnet_cidrs: %w", err)
		}
		cidrs = append(cidrs, p.Masked())
	}
	rules, err := lbrules.Parse(a.LBRules)
	if err != nil {
		return nil, fmt.Errorf("azure_flow_logs.lb_rules: %w", err)
	}
	poller := flowlogs.NewPoller(flowlogs.PollerConfig{
		Accounts: accounts,
		Uploader: uploader,
		Converter: flowlogs.Options{
			VNetCIDRs: cidrs,
			Rules:     rules,
			MaxAge:    time.Duration(a.MaxFlowAgeMinutes) * time.Minute,
		},
		OutputDir:         cfg.Capture.OutputDir,
		StatePath:         a.StateFile,
		Interval:          time.Duration(a.PollIntervalSeconds) * time.Second,
		ExcludedSubnets:   cfg.ExcludedSubnetList(),
		DeleteAfterUpload: cfg.Capture.RetentionHours != nil && *cfg.Capture.RetentionHours == 0,
	})
	// Load the state now, so a state file that cannot be read stops the sensor at startup
	// instead of leaving a flow-log-only sensor running and uploading nothing
	if err := poller.Open(); err != nil {
		return nil, err
	}
	return poller, nil
}

// validateZipPath checks if a zip entry path is safe from directory traversal attacks
func validateZipPath(path string) error {
	// Check for ".." path traversal elements
	if strings.Contains(path, "..") {
		return fmt.Errorf("path contains '..' element: %s", path)
	}
	// Check for absolute paths (should be relative)
	// This needs to check for both OS-specific absolute paths and Unix-style paths
	// since zip files can contain Unix paths even on Windows
	if filepath.IsAbs(path) {
		return fmt.Errorf("path is absolute: %s", path)
	}
	// Also check for Unix-style absolute paths (starting with /)
	// which filepath.IsAbs may not catch on Windows
	if len(path) > 0 && path[0] == '/' {
		return fmt.Errorf("path is absolute: %s", path)
	}
	return nil
}

// ensureZeekWindows extracts Zeek for Windows, always overwriting the directory to ensure the latest version is used
func ensureZeekWindows() error {
	zeekDir := "zeek-windows"
	zipPaths := []string{"zeek-runtime-win64.zip", "installer/windows/zeek-runtime-win64.zip"}
	var zipFile *os.File
	var err error
	for _, path := range zipPaths {
		zipFile, err = os.Open(filepath.Clean(path))
		if err == nil {
			break
		}
	}
	if zipFile == nil {
		return err
	}
	defer func() { _ = zipFile.Close() }()
	stat, err := zipFile.Stat()
	if err != nil {
		return err
	}
	zr, err := zip.NewReader(zipFile, stat.Size())
	if err != nil {
		return err
	}
	for _, f := range zr.File {
		// Prevent zip slip vulnerability: validate file path
		if err := validateZipPath(f.Name); err != nil {
			return fmt.Errorf("invalid file path in zip archive: %w", err)
		}

		fpath := filepath.Join(zeekDir, f.Name) //nolint:gosec // G305: checked by validateZipPath above and the prefix check below

		// Additional security check: ensure the resolved path is within zeekDir
		cleanPath := filepath.Clean(fpath)
		absZeekDir, err := filepath.Abs(zeekDir)
		if err != nil {
			return fmt.Errorf("failed to resolve zeek directory: %w", err)
		}
		absPath, err := filepath.Abs(cleanPath)
		if err != nil {
			return fmt.Errorf("failed to resolve file path: %w", err)
		}
		if !strings.HasPrefix(absPath, absZeekDir+string(filepath.Separator)) && absPath != absZeekDir {
			return fmt.Errorf("zip slip attempt detected: %s", f.Name)
		}

		if f.FileInfo().IsDir() {
			if err := os.MkdirAll(fpath, f.Mode()); err != nil {
				return err
			}
			continue
		}
		if err := os.MkdirAll(filepath.Dir(fpath), 0o750); err != nil {
			return err
		}
		if err := extractZipFile(f, cleanPath); err != nil {
			return err
		}
	}

	// Write the embedded sampling and DHCP fingerprint scripts into the Windows
	// Zeek runtime's custom-scripts directory and load them from main.zeek. The
	// scripts are embedded in the binary (see the zeekscripts package), so this no
	// longer depends on a repo-relative zeek-scripts/ directory shipped alongside
	// the executable.
	customScriptsDir := filepath.Join(zeekDir, "zeek-runtime-win64", "share", "zeek", "site", "custom-scripts")
	mainZeekPath := filepath.Join(customScriptsDir, "main.zeek")

	if _, err := zeekscripts.Materialize(customScriptsDir, zeekscripts.Sampling); err != nil {
		log.Printf("[sensor] Warning: Failed to write sampling script to Windows Zeek runtime: %v", err)
	} else {
		log.Printf("[sensor] Successfully wrote sampling script to Windows Zeek runtime")
		if err := addSamplingScriptToMainZeek(mainZeekPath); err != nil {
			log.Printf("[sensor] Warning: Failed to update main.zeek: %v", err)
		}
	}

	if _, err := zeekscripts.Materialize(customScriptsDir, zeekscripts.DHCP); err != nil {
		log.Printf("[sensor] Warning: Failed to write DHCP fingerprint script to Windows Zeek runtime: %v", err)
	} else {
		log.Printf("[sensor] Successfully wrote DHCP fingerprint script to Windows Zeek runtime")
		if err := addFingerprintScriptToMainZeek(mainZeekPath); err != nil {
			log.Printf("[sensor] Warning: Failed to update main.zeek for DHCP fingerprint: %v", err)
		}
	}

	return nil
}

// extractZipFile writes one archive entry to path, reporting a failed write or close.
func extractZipFile(f *zip.File, path string) (retErr error) {
	rc, err := f.Open()
	if err != nil {
		return err
	}
	defer func() { _ = rc.Close() }()
	out, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, f.Mode()) //nolint:gosec // G304: path checked against zip slip by the caller
	if err != nil {
		return err
	}
	defer func() {
		if closeErr := out.Close(); closeErr != nil && retErr == nil {
			retErr = closeErr
		}
	}()
	// The archive is the Zeek runtime shipped by the installer, not user input.
	_, err = io.Copy(out, rc) //nolint:gosec // G110: trusted archive from the installer
	return err
}

// addSamplingScriptToMainZeek adds the sampling script load directive to main.zeek if not already present
func addSamplingScriptToMainZeek(mainZeekPath string) error {
	// Read the current main.zeek file
	content, err := os.ReadFile(filepath.Clean(mainZeekPath))
	if err != nil {
		return fmt.Errorf("failed to read main.zeek: %w", err)
	}

	contentStr := string(content)
	samplingLoadDirective := "@load ./sampling.zeek"

	// Check if the sampling script is already loaded
	if strings.Contains(contentStr, samplingLoadDirective) {
		log.Printf("[sensor] Sampling script already loaded in main.zeek")
		return nil
	}

	// Add the sampling script load directive
	updatedContent := contentStr + "\n" + samplingLoadDirective + "\n"

	// Write the updated content back
	if err := os.WriteFile(mainZeekPath, []byte(updatedContent), 0o600); err != nil { //nolint:gosec // G703: fixed path in the Zeek runtime
		return fmt.Errorf("failed to write updated main.zeek: %w", err)
	}

	log.Printf("[sensor] Added sampling script load directive to main.zeek")
	return nil
}

// addFingerprintScriptToMainZeek adds the DHCP fingerprint script load directive to main.zeek if not already present
func addFingerprintScriptToMainZeek(mainZeekPath string) error {
	content, err := os.ReadFile(filepath.Clean(mainZeekPath))
	if err != nil {
		return fmt.Errorf("failed to read main.zeek: %w", err)
	}

	contentStr := string(content)
	fingerprintLoadDirective := "@load ./dhcp-fingerprint.zeek"

	if strings.Contains(contentStr, fingerprintLoadDirective) {
		log.Printf("[sensor] DHCP fingerprint script already loaded in main.zeek")
		return nil
	}

	updatedContent := contentStr + "\n" + fingerprintLoadDirective + "\n"

	if err := os.WriteFile(mainZeekPath, []byte(updatedContent), 0o600); err != nil { //nolint:gosec // G703: fixed path in the Zeek runtime
		return fmt.Errorf("failed to write updated main.zeek: %w", err)
	}

	log.Printf("[sensor] Added DHCP fingerprint script load directive to main.zeek")
	return nil
}

// deletePCAPFile deletes the given PCAP file and logs the result.
func deletePCAPFile(pcapPath string, logPrefix string) {
	if err := os.Remove(pcapPath); err != nil {
		log.Printf("%s Failed to delete processed PCAP file %s: %v", logPrefix, pcapPath, err)
	} else {
		log.Printf("%s Deleted processed PCAP file: %s", logPrefix, pcapPath)
	}

	// Also try to delete a corresponding .etl file if it exists (Windows)
	etlPath := pcapPath[:len(pcapPath)-len(filepath.Ext(pcapPath))] + ".etl"
	if _, err := os.Stat(etlPath); err == nil {
		if err := os.Remove(etlPath); err != nil {
			log.Printf("%s Failed to delete corresponding ETL file %s: %v", logPrefix, etlPath, err)
		} else {
			log.Printf("%s Deleted corresponding ETL file: %s", logPrefix, etlPath)
		}
	}
}

// pruneRotatedServiceLogs deletes rotated service logs older than retention.
// NSSM rotates enigma-sensor.log to enigma-sensor-<timestamp>.log but never
// deletes the old files, so without this they grow without limit.
func pruneRotatedServiceLogs(dir string, retention time.Duration) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	cutoff := time.Now().Add(-retention)
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		if matched, _ := filepath.Match("enigma-sensor-*.log", entry.Name()); !matched {
			continue
		}
		info, err := entry.Info()
		if err != nil || !info.ModTime().Before(cutoff) {
			continue
		}
		path := filepath.Join(dir, entry.Name())
		if err := os.Remove(path); err != nil {
			log.Printf("[cleanup] Failed to delete rotated service log %s: %v", path, err)
		}
	}
}

// deleteZeekOutDir removes the zeek output directory containing the given PCAP file.
func deleteZeekOutDir(pcapPath string, logPrefix string) {
	zeekDir := filepath.Dir(pcapPath)
	if !strings.HasPrefix(filepath.Base(zeekDir), "zeek_out_") {
		log.Printf("%s Refusing to delete directory %s: not a zeek_out_* folder", logPrefix, zeekDir)
		return
	}
	if err := os.RemoveAll(zeekDir); err != nil {
		log.Printf("%s Failed to delete zeek output directory %s: %v", logPrefix, zeekDir, err)
	} else {
		log.Printf("%s Deleted zeek output directory: %s", logPrefix, zeekDir)
	}
}

// RunSensor orchestrates capture, processing, and upload with graceful shutdown
// If disableSignals is true, signal handling is skipped (for tests)
// If skipEnsureZeek is true, ensureZeekWindows is not called (for tests)
func RunSensor(ctx context.Context, cfg *config.Config, capturer Capturer, processor Processor, uploader Uploader, disableSignalsAndSkipZeek ...bool) (retErr error) {
	skipEnsureZeek := false
	disableSignals := false
	if len(disableSignalsAndSkipZeek) > 0 {
		disableSignals = disableSignalsAndSkipZeek[0]
	}
	if len(disableSignalsAndSkipZeek) > 1 {
		skipEnsureZeek = disableSignalsAndSkipZeek[1]
	}
	// Ensure Zeek for Windows is available, unless nothing will run it
	captureEnabled := cfg.CaptureEnabled()
	if !captureEnabled {
		log.Printf("Live capture is off (capture.enabled is false)")
	}
	if !skipEnsureZeek && runtime.GOOS == "windows" && (captureEnabled || cfg.PcapIngest.Enabled) {
		if err := ensureZeekWindows(); err != nil {
			return err
		}
	}

	// Count Zeek failures for the heartbeat, for capture windows and ingested files alike
	if processor != nil {
		processor = countingProcessor{inner: processor}
	}

	// Build the flow log poller before anything starts, so a failure here leaves nothing running
	var poller flowLogRunner
	if cfg.AzureFlowLogs.Enabled {
		var err error
		if poller, err = newFlowLogPoller(cfg, uploader); err != nil {
			return fmt.Errorf("azure flow logs: %w", err)
		}
	}

	outputDir := cfg.Capture.OutputDir
	window := time.Duration(cfg.Capture.WindowSeconds) * time.Second
	loop := cfg.Capture.Loop

	maxWorkers := cfg.Capture.MaxProcessingWorkers
	if maxWorkers < 1 {
		maxWorkers = 10
	}
	pcapQueue := make(chan string, maxWorkers)
	var wg sync.WaitGroup

	// Shutdown signaling: close the channel so all workers can detect it
	shutdownCh := make(chan struct{})
	var shutdownOnce sync.Once
	triggerShutdown := func() {
		shutdownOnce.Do(func() { close(shutdownCh) })
	}

	// Processing worker function
	worker := func(id int) {
		defer wg.Done()
		prefix := fmt.Sprintf("[worker-%d]", id)
		for pcapPath := range pcapQueue {
			absPCAPPath, err := filepath.Abs(pcapPath)
			if err != nil {
				log.Printf("%s Failed to get absolute path for PCAP: %v", prefix, err)
				continue
			}
			if _, err := os.Stat(absPCAPPath); err != nil {
				log.Printf("%s PCAP file does not exist or is not accessible: %v", prefix, err)
				continue
			}
			log.Printf("%s Processing PCAP file at absolute path: %s", prefix, absPCAPPath)

			result, err := processor.ProcessPCAP(absPCAPPath, types.ProcessOptions{
				SamplingPercentage: cfg.Zeek.SamplingPercentage,
				ExcludedSubnets:    cfg.ExcludedSubnetList(),
			})
			if err != nil {
				log.Printf("%s Processing failed: %v", prefix, err)
				deletePCAPFile(absPCAPPath, prefix)
				if cfg.Capture.RetentionHours != nil && *cfg.Capture.RetentionHours == 0 {
					deleteZeekOutDir(absPCAPPath, prefix)
				}
				continue
			}
			log.Printf("%s Processing complete. Conn XLSX: %s, DNS XLSX: %s, DHCP XLSX: %s, JA3JA4 XLSX: %s, JA4S XLSX: %s, Metadata: %+v", prefix, result.ConnPath, result.DNSPath, result.DHCPPath, result.JA3JA4Path, result.JA4SPath, result.Metadata)

			if uploader != nil {
				uploadErr := uploader.UploadLogs(ctx, api.LogFiles{
					DNSPath:    result.DNSPath,
					ConnPath:   result.ConnPath,
					DHCPPath:   result.DHCPPath,
					JA3JA4Path: result.JA3JA4Path,
					JA4SPath:   result.JA4SPath,
				})
				if uploadErr != nil {
					if errors.Is(uploadErr, api.ErrAPIGone) {
						log.Printf("[sensor] Received 410 Gone from API: the API key is invalid or revoked. Stopping the sensor; update enigma_api.api_key and start the service again.")
						// The service stays stopped after a 410, so nothing else would clean this capture up
						deletePCAPFile(absPCAPPath, prefix)
						if cfg.Capture.RetentionHours != nil && *cfg.Capture.RetentionHours == 0 {
							deleteZeekOutDir(absPCAPPath, prefix)
						}
						triggerShutdown()
						return
					}
					log.Printf("%s Log upload failed: %v", prefix, uploadErr)
				} else {
					log.Printf("%s Log upload successful.", prefix)
				}
			}
			// Only delete the capture file after successful processing and upload attempt
			deletePCAPFile(absPCAPPath, prefix)
			if cfg.Capture.RetentionHours != nil && *cfg.Capture.RetentionHours == 0 {
				deleteZeekOutDir(absPCAPPath, prefix)
			}
		}
		log.Printf("[worker-%d] Exiting worker goroutine", id)
	}

	for i := 0; i < maxWorkers; i++ {
		wg.Add(1)
		go worker(i)
	}

	// The watcher gets its own context so RunSensor can stop it on any return
	// (410, signal, capture error); otherwise wg.Wait below would block forever
	watchCtx, cancelWatch := context.WithCancel(ctx)
	defer cancelWatch()

	// Start PCAP ingest watcher if enabled
	if cfg.PcapIngest.Enabled {
		watcher := pcapingest.NewWatcher(pcapingest.WatcherConfig{
			WatchDir:          cfg.PcapIngest.WatchDir,
			PollInterval:      time.Duration(cfg.PcapIngest.PollIntervalSeconds) * time.Second,
			FileStableSeconds: cfg.PcapIngest.FileStableSeconds,
			SamplingPct:       cfg.Zeek.SamplingPercentage,
			ExcludedSubnets:   cfg.ExcludedSubnetList(),
		}, processor, uploader)

		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := watcher.Run(watchCtx); err != nil {
				if errors.Is(err, api.ErrAPIGone) {
					triggerShutdown()
				}
				log.Printf("[pcap-ingest] Watcher exited: %v", err)
			}
		}()
	}

	// Start the Azure flow log poller if enabled
	if poller != nil {
		if uploader == nil {
			log.Printf("[flowlogs] Upload is off: converted flow logs are kept in %s and not uploaded", cfg.Capture.OutputDir)
		}
		for _, acct := range cfg.FlowLogAccounts() {
			log.Printf("[flowlogs] Reading %s/%s every %d seconds", acct.Endpoint, cfg.AzureFlowLogs.Container, cfg.AzureFlowLogs.PollIntervalSeconds)
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := poller.Run(watchCtx); err != nil {
				if errors.Is(err, api.ErrAPIGone) {
					triggerShutdown()
				}
				log.Printf("[flowlogs] Poller exited: %v", err)
			}
		}()
	}

	// Diagnostics requests arrive through the heartbeat; the handler has its own connection, and
	// a 410 to its upload stops the sensor as the heartbeat's does (B1CF-2344)
	var diag *diagnostics.Handler
	if heartbeat.Enabled(cfg) {
		d, err := diagnostics.New(cfg, diagnostics.Options{OnAPIGone: func(error) {
			log.Printf("[diagnostics] Received 410 Gone from API: the API key is invalid or revoked. Stopping the sensor; update enigma_api.api_key and start the service again.")
			triggerShutdown()
		}})
		if err != nil {
			log.Printf("[diagnostics] Remote diagnostics requests are off: %v", err)
		} else {
			diag = d
		}
	}
	onDiagnosticsRequest := func(requestID string) {
		if diag != nil {
			diag.Handle(watchCtx, requestID)
		}
	}

	// A heartbeat that cannot be set up (an unreadable CA certificate) does not stop the sensor
	hb, err := newHeartbeat(cfg, onDiagnosticsRequest)
	if err != nil {
		log.Printf("[heartbeat] Heartbeats are off: %v", err)
		hb = nil
	}

	if hb == nil && diag != nil {
		// No heartbeat, so no request can arrive
		_ = diag.Close()
		diag = nil
	}

	// Send heartbeats on their own goroutine; a 410 stops the sensor as an upload 410 does
	if hb != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			// Diagnostics requests come only from hb.Run, so once it returns none can start; the
			// one in progress stops when watchCtx is cancelled at shutdown
			defer func() {
				if diag != nil {
					diag.Wait()
					_ = diag.Close()
				}
			}()
			if err := hb.Run(watchCtx); err != nil {
				if errors.Is(err, api.ErrAPIGone) {
					log.Printf("[heartbeat] Received 410 Gone from API: the API key is invalid or revoked. Stopping the sensor; update enigma_api.api_key and start the service again.")
					triggerShutdown()
				}
				log.Printf("[heartbeat] Heartbeat stopped: %v", err)
			}
		}()
	}

	// Optionally handle Ctrl+C for graceful shutdown
	doSignals := !disableSignals
	var sigCh chan os.Signal
	if doSignals {
		sigCh = make(chan os.Signal, 1)
		signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	}

	var once sync.Once
	closeQueue := func() { once.Do(func() { close(pcapQueue) }) }

	defer func() {
		closeQueue()
		cancelWatch()
		wg.Wait()
		// Workers return after a 410 and the service stays stopped, so delete
		// any capture still queued rather than leaving it on disk
		for pcapPath := range pcapQueue {
			absPCAPPath, err := filepath.Abs(pcapPath)
			if err != nil {
				continue
			}
			deletePCAPFile(absPCAPPath, "[shutdown-cleanup]")
			if cfg.Capture.RetentionHours != nil && *cfg.Capture.RetentionHours == 0 {
				deleteZeekOutDir(absPCAPPath, "[shutdown-cleanup]")
			}
		}
		// Check if any worker signaled API Gone during processing
		select {
		case <-shutdownCh:
			retErr = ErrAPIGone
		default:
		}
	}()

	// cleanOldZeekOutFolders deletes zeek_out_* folders older than retentionHours in the given outputDir.
	cleanOldZeekOutFolders := func(outputDir string, retentionHours int) {
		if outputDir == "" {
			return
		}
		entries, err := os.ReadDir(outputDir)
		if err == nil {
			cutoff := time.Now().Add(-time.Duration(retentionHours) * time.Hour)
			for _, entry := range entries {
				if entry.IsDir() && len(entry.Name()) > 9 && entry.Name()[:9] == "zeek_out_" {
					fullPath := filepath.Join(outputDir, entry.Name())
					info, err := os.Stat(fullPath)
					if err == nil && info.ModTime().Before(cutoff) {
						_ = os.RemoveAll(fullPath)
					}
				}
			}
		}
	}

	// cleanup deletes old output, as each capture iteration starts
	cleanup := func() {
		// Clean up old zeek_out_* folders (skip when 0; worker handles immediate cleanup)
		if cfg.Capture.RetentionHours != nil && *cfg.Capture.RetentionHours > 0 {
			cleanOldZeekOutFolders(cfg.Capture.OutputDir, *cfg.Capture.RetentionHours)
		} else if cfg.Capture.RetentionHours == nil {
			cleanOldZeekOutFolders(cfg.Capture.OutputDir, cfg.Logging.LogRetentionDays*24)
		}
		if runtime.GOOS == "windows" {
			pruneRotatedServiceLogs(config.WindowsServiceLogDir, time.Duration(cfg.Logging.LogRetentionDays)*24*time.Hour)
		}
	}

	if !captureEnabled {
		// Nothing to capture: the poller and watcher do the work, and this cleans up after them
		// until told to stop. sigCh is nil without signal handling, and a nil channel never
		// delivers.
		tick := time.NewTicker(idleInterval)
		defer tick.Stop()
		for {
			cleanup()
			select {
			case <-ctx.Done():
				closeQueue()
				return nil
			case <-shutdownCh:
				return ErrAPIGone
			case sig := <-sigCh:
				log.Printf("Received signal %v, shutting down...", sig)
				closeQueue()
				return nil
			case <-tick.C:
			}
		}
	}

	for {
		cleanup()
		select {
		case <-ctx.Done():
			log.Printf("Context canceled, shutting down after current capture...")
			closeQueue()
			return nil
		case <-shutdownCh:
			// Received shutdown signal from worker
			return ErrAPIGone
		default:
			if doSignals {
				select {
				case sig := <-sigCh:
					log.Printf("Received signal %v, shutting down after current capture...", sig)
					closeQueue()
					return nil
				default:
				}
			}
		}
		timestamp := time.Now().UTC().Format("20060102T150405.000000000Z")
		zeekOutDir := filepath.Join(outputDir, "zeek_out_"+timestamp)
		if err := os.MkdirAll(zeekOutDir, 0o750); err != nil {
			closeQueue()
			return err
		}
		capCfg := common.CaptureConfig{
			CaptureWindow: window,
			OutputDir:     zeekOutDir,
			Interface:     cfg.Capture.Interface,
		}
		log.Printf("Starting capture iteration at %s", timestamp)
		pcapPath, err := capturer.Capture(ctx, capCfg)
		if err != nil {
			if ctx.Err() == nil {
				healthcount.Inc(healthcount.Capture)
			}
			closeQueue()
			return err
		}
		log.Printf("Captured file: %s", pcapPath)
		if pcapHasPacket(pcapPath) {
			healthcount.MarkTraffic()
		}
		select {
		case pcapQueue <- pcapPath:
			log.Printf("Enqueued PCAP for processing: %s", pcapPath)
		case <-ctx.Done():
			log.Printf("Context canceled while enqueueing, exiting loop")
			closeQueue()
			return nil
		default:
			log.Printf("[warning] PCAP queue full, dropping capture: %s", pcapPath)
			deletePCAPFile(pcapPath, "[drop-cleanup]")
			if err := os.RemoveAll(zeekOutDir); err != nil {
				log.Printf("[drop-cleanup] Failed to delete zeek output directory %s: %v", zeekOutDir, err)
			} else {
				log.Printf("[drop-cleanup] Deleted zeek output directory: %s", zeekOutDir)
			}
		}
		if !loop {
			break
		}
	}
	log.Printf("Waiting for processing worker to finish...")
	// Wait handled by defer
	log.Printf("Shutdown complete.")
	return nil
}
