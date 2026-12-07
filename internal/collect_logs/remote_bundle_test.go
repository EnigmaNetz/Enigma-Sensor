package collect_logs

import (
	"archive/zip"
	"bytes"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// readZipMembers reads every member of a zip archive, whatever the platform's collect-logs format.
func readZipMembers(t *testing.T, path string) map[string][]byte {
	t.Helper()
	zr, err := zip.OpenReader(path)
	if err != nil {
		t.Fatalf("remote bundle %s is not a zip archive: %v", path, err)
	}
	defer func() { _ = zr.Close() }()
	members := map[string][]byte{}
	for _, f := range zr.File {
		rc, err := f.Open()
		if err != nil {
			t.Fatalf("failed to open %s in %s: %v", f.Name, path, err)
		}
		data, err := io.ReadAll(rc)
		_ = rc.Close()
		if err != nil {
			t.Fatalf("failed to read %s in %s: %v", f.Name, path, err)
		}
		members[f.Name] = data
	}
	return members
}

// remoteBundleTree lays out an installed sensor: a config holding the API key, a log and a
// rotated .gz backup with the key in them, a service-log dir, and a captures dir holding a PCAP
// and a Zeek run dir.
func remoteBundleTree(t *testing.T) sources {
	t.Helper()
	root := t.TempDir()
	etc := filepath.Join(root, "etc", "enigma-sensor")
	logDir := filepath.Join(root, "var", "log", "enigma-sensor")
	captureDir := filepath.Join(root, "var", "lib", "enigma-sensor", "captures")
	serviceLogDir := filepath.Join(root, "ProgramData", "logs")

	configPath := filepath.Join(etc, "config.json")
	writeTestFile(t, configPath, testConfigJSON(t, filepath.Join(logDir, "enigma-sensor.log"), captureDir))
	writeTestFile(t, filepath.Join(logDir, "enigma-sensor.log"), oldSensorLog())
	writeGzipFile(t, filepath.Join(logDir, "enigma-sensor-2026-09-01T00-00-00.000.log.gz"), oldSensorLog())
	writeTestFile(t, filepath.Join(serviceLogDir, "enigma-sensor.log"), oldSensorLog())
	writeTestFile(t, filepath.Join(captureDir, "capture_20260901.pcap"), strings.Repeat("p", 512))
	writeTestFile(t, filepath.Join(captureDir, "zeek_out_20260901", "conn.log"), "conn record\n")
	writeTestFile(t, filepath.Join(captureDir, "zeek_out_20260901", "dns.log"), "dns record\n")

	t.Chdir(t.TempDir())
	wd, _ := os.Getwd()
	return sources{
		configPaths:   []string{configPath, "config.json"},
		baseDirs:      []string{wd},
		serviceLogDir: serviceLogDir,
	}
}

func assertNoCaptureContent(t *testing.T, members map[string][]byte) {
	t.Helper()
	for name := range members {
		base := filepath.Base(name)
		if strings.HasPrefix(name, "captures/") || base == "conn.log" || base == "dns.log" || strings.HasSuffix(name, ".pcap") {
			t.Errorf("remote bundle holds capture or Zeek output %s", name)
		}
	}
}

func TestRemoteBundle_ZipWithoutCapturesOrZeekOutput(t *testing.T) {
	src := remoteBundleTree(t)
	outName := "remote" + RemoteBundleExt
	size, err := collectWith(outName, src, options{skipCaptures: true, zip: true})
	if err != nil {
		t.Fatalf("collect remote bundle: %v", err)
	}
	if info, err := os.Stat(outName); err != nil || info.Size() != size {
		t.Fatalf("returned size %d does not match the file (%v, %v)", size, info, err)
	}

	members := readZipMembers(t, outName)
	for _, want := range []string{
		"config.json",
		"logs/enigma-sensor.log",
		"logs/enigma-sensor-2026-09-01T00-00-00.000.log",
		"service-logs/enigma-sensor.log",
		"version.txt",
		"system-info.txt",
		"collect-logs.txt",
	} {
		if _, ok := members[want]; !ok {
			t.Errorf("expected %s in the remote bundle (members: %v)", want, memberNames(members))
		}
	}
	assertNoCaptureContent(t, members)
	assertNoAPIKey(t, members)
	if !bytes.Contains(members["config.json"], []byte("*****")) {
		t.Errorf("config.json does not hold the masked key:\n%s", members["config.json"])
	}
	if !bytes.Contains(members["logs/enigma-sensor-2026-09-01T00-00-00.000.log"], []byte("capture window complete")) {
		t.Error("rotated log was not decompressed into the remote bundle")
	}
	if !strings.Contains(string(members["collect-logs.txt"]), "captures: not included") {
		t.Errorf("collect-logs.txt does not say captures were left out:\n%s", members["collect-logs.txt"])
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(outName)
		if err != nil {
			t.Fatal(err)
		}
		if perm := info.Mode().Perm(); perm != 0o600 {
			t.Errorf("remote bundle mode = %o, want 600", perm)
		}
	}
}

// The install-dir capture fallback is skipped too: with no config, collect-logs falls back to
// the Linux install captures dir, the remote bundle does not.
func TestRemoteBundle_SkipsInstallCaptureFallback(t *testing.T) {
	root := t.TempDir()
	installLogDir := filepath.Join(root, "log")
	installCaptureDir := filepath.Join(root, "captures")
	writeTestFile(t, filepath.Join(installLogDir, "enigma-sensor.log"), oldSensorLog())
	writeTestFile(t, filepath.Join(installCaptureDir, "zeek_out_1", "conn.log"), "conn record\n")
	writeTestFile(t, filepath.Join(installCaptureDir, "capture.pcap"), strings.Repeat("p", 512))
	t.Chdir(t.TempDir())
	wd, _ := os.Getwd()
	src := sources{
		configPaths:       []string{"config.json"},
		baseDirs:          []string{wd},
		installLogDir:     installLogDir,
		installCaptureDir: installCaptureDir,
	}

	if _, err := collectWith("remote.zip", src, options{skipCaptures: true, zip: true}); err != nil {
		t.Fatalf("collect remote bundle: %v", err)
	}
	members := readZipMembers(t, "remote.zip")
	if _, ok := members["logs/enigma-sensor.log"]; !ok {
		t.Errorf("install log dir fallback not used (members: %v)", memberNames(members))
	}
	assertNoCaptureContent(t, members)

	if _, err := collect("default"+ArchiveExt, src); err != nil {
		t.Fatalf("collect-logs: %v", err)
	}
	if _, ok := readArchiveMembers(t, "default"+ArchiveExt)["captures/zeek_out_1/conn.log"]; !ok {
		t.Error("collect-logs no longer falls back to the install captures dir")
	}
}

// With only captures on disk, the remote bundle has nothing to send and fails.
func TestRemoteBundle_CapturesOnly_ReturnsError(t *testing.T) {
	root := t.TempDir()
	installCaptureDir := filepath.Join(root, "captures")
	writeTestFile(t, filepath.Join(installCaptureDir, "capture.pcap"), strings.Repeat("p", 512))
	t.Chdir(t.TempDir())
	wd, _ := os.Getwd()
	src := sources{configPaths: []string{"config.json"}, baseDirs: []string{wd}, installCaptureDir: installCaptureDir}

	if _, err := collectWith("remote.zip", src, options{skipCaptures: true, zip: true}); err == nil {
		t.Fatal("remote bundle of captures only succeeded, want an error")
	}
	if _, err := os.Stat("remote.zip"); !os.IsNotExist(err) {
		t.Errorf("failed remote bundle left a file behind: %v", err)
	}
}

// The sibling path: collect-logs on the same tree still archives captures and Zeek output, in
// the platform's format.
func TestRemoteBundle_CollectLogsStillIncludesCaptures(t *testing.T) {
	src := remoteBundleTree(t)
	outName := "default" + ArchiveExt
	if _, err := collect(outName, src); err != nil {
		t.Fatalf("collect-logs: %v", err)
	}
	members := readArchiveMembers(t, outName)
	for _, want := range []string{
		"captures/capture_20260901.pcap",
		"captures/zeek_out_20260901/conn.log",
		"captures/zeek_out_20260901/dns.log",
		"config.json",
	} {
		if _, ok := members[want]; !ok {
			t.Errorf("expected %s in the collect-logs archive (members: %v)", want, memberNames(members))
		}
	}
	if strings.Contains(string(members["collect-logs.txt"]), "not included") {
		t.Error("collect-logs.txt says captures were left out of collect-logs")
	}
}
