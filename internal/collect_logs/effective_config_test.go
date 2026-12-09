package collect_logs

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"EnigmaNetz/Enigma-Go-Sensor/config"
)

const envOnlyKey = "env-only-secret-key-4f9a1c7e"

// remoteBundleMembers collects a remote bundle for a tree holding a config file and returns its members.
func remoteBundleMembers(t *testing.T, src sources) map[string][]byte {
	t.Helper()
	out := "bundle" + RemoteBundleExt
	if _, err := collectWith(out, src, options{skipCaptures: true, zip: true}); err != nil {
		t.Fatalf("collect: %v", err)
	}
	return readZipMembers(t, out)
}

func TestEffectiveConfig_FileOnlyIsMaskedFileUnchanged(t *testing.T) {
	src := remoteBundleTree(t)
	members := remoteBundleMembers(t, src)

	data, err := os.ReadFile(src.configPaths[0])
	if err != nil {
		t.Fatal(err)
	}
	want, ok := redactConfig(data)
	if !ok {
		t.Fatal("test config should be valid JSON")
	}
	if !bytes.Equal(members["config.json"], want) {
		t.Errorf("file-only config.json changed:\n got %s\nwant %s", members["config.json"], want)
	}
	if strings.Contains(string(members["collect-logs.txt"]), "environment") {
		t.Errorf("collect-logs.txt mentions the environment with none set:\n%s", members["collect-logs.txt"])
	}
}

func TestEffectiveConfig_EnvOverridesShownInConfigJSON(t *testing.T) {
	src := remoteBundleTree(t)
	t.Setenv("SENSOR_NETWORK_ID", "b1cf-2337-verify-vm")
	t.Setenv("SENSOR_ENIGMA_API_SERVER", "api.staging.getenigma.ai:443")
	t.Setenv("SENSOR_DIAGNOSTICS_ALLOW_REMOTE_REQUEST", "true")
	t.Setenv("SENSOR_ENIGMA_API_API_KEY", envOnlyKey)

	members := remoteBundleMembers(t, src)
	var got config.Config
	if err := json.Unmarshal(members["config.json"], &got); err != nil {
		t.Fatalf("config.json is not valid JSON: %v\n%s", err, members["config.json"])
	}
	if got.NetworkID != "b1cf-2337-verify-vm" {
		t.Errorf("network_id = %q", got.NetworkID)
	}
	if got.EnigmaAPI.Server != "api.staging.getenigma.ai:443" {
		t.Errorf("server = %q", got.EnigmaAPI.Server)
	}
	if !got.Diagnostics.AllowRemoteRequest {
		t.Error("diagnostics.allow_remote_request should be true")
	}
	if !strings.Contains(string(members["collect-logs.txt"]), "environment overrides") {
		t.Errorf("collect-logs.txt does not say overrides were applied:\n%s", members["collect-logs.txt"])
	}
	for name, content := range members {
		if bytes.Contains(content, []byte(envOnlyKey)) || bytes.Contains(content, []byte(testAPIKey)) {
			t.Errorf("archive member %s contains an API key", name)
		}
	}
}

func TestEffectiveConfig_LegacyEnvKeyMaskedInLogs(t *testing.T) {
	src := remoteBundleTree(t)
	t.Setenv("ENIGMA_API_KEY", envOnlyKey)
	logPath := filepath.Join(filepath.Dir(src.configPaths[0]), "..", "..", "var", "log", "enigma-sensor", "enigma-sensor.log")
	writeTestFile(t, logPath, "debug "+envOnlyKey+"\n")

	for name, content := range remoteBundleMembers(t, src) {
		if bytes.Contains(content, []byte(envOnlyKey)) {
			t.Errorf("archive member %s contains the env-only key", name)
		}
	}
}

func TestEffectiveConfig_NoFileEnvSuppliesConfig(t *testing.T) {
	root := t.TempDir()
	logDir := filepath.Join(root, "log")
	writeTestFile(t, filepath.Join(logDir, "enigma-sensor.log"), "debug "+envOnlyKey+"\n")
	t.Chdir(t.TempDir())
	t.Setenv("SENSOR_NETWORK_ID", "docker-net")
	t.Setenv("SENSOR_ENIGMA_API_API_KEY", envOnlyKey)
	src := sources{configPaths: []string{filepath.Join(root, "missing", "config.json")}, installLogDir: logDir}

	members := remoteBundleMembers(t, src)
	var got config.Config
	if err := json.Unmarshal(members["config.json"], &got); err != nil {
		t.Fatalf("config.json missing or invalid: %v\n%v", err, memberNames(members))
	}
	if got.NetworkID != "docker-net" {
		t.Errorf("network_id = %q", got.NetworkID)
	}
	if !strings.Contains(string(members["collect-logs.txt"]), "no config file was used") {
		t.Errorf("collect-logs.txt does not say the config came from the environment:\n%s", members["collect-logs.txt"])
	}
	for name, content := range members {
		if bytes.Contains(content, []byte(envOnlyKey)) {
			t.Errorf("archive member %s contains the env-only key", name)
		}
	}
}

func TestEffectiveConfig_UnparseableConfigStillNotArchived(t *testing.T) {
	src := remoteBundleTree(t)
	writeTestFile(t, src.configPaths[0], `{"network_id": "x", `)
	t.Setenv("SENSOR_NETWORK_ID", "from-env")

	members := remoteBundleMembers(t, src)
	if _, ok := members["config.json"]; ok {
		t.Error("an unparseable config was archived")
	}
	if !strings.Contains(string(members["collect-logs.txt"]), "config not archived") {
		t.Errorf("collect-logs.txt does not note the config was left out:\n%s", members["collect-logs.txt"])
	}
}
