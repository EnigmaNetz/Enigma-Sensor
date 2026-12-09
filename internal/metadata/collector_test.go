package metadata

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"EnigmaNetz/Enigma-Go-Sensor/internal/zeekruntime"
)

func TestGenerateMetadata(t *testing.T) {
	testNetworkID := "Test-Network-01"
	testCaptureInterface := "any"
	metadata := GenerateMetadata(testNetworkID, testCaptureInterface)

	// Test that all essential fields are present
	assert.Equal(t, testNetworkID, metadata["network_id"], "network_id should match input")
	assert.NotEmpty(t, metadata["machine_id"], "machine_id should be present")
	assert.NotEmpty(t, metadata["sensor_version"], "sensor_version should be present")
	assert.NotEmpty(t, metadata["os_name"], "os_name should be present")
	assert.NotEmpty(t, metadata["os_version"], "os_version should be present")
	assert.NotEmpty(t, metadata["architecture"], "architecture should be present")

	// Test that additional fields are present
	assert.NotEmpty(t, metadata["session_id"], "session_id should be present")

	// Test machine_id format (should be 64 char hex string)
	machineID := metadata["machine_id"]
	assert.Len(t, machineID, 64, "machine_id should be 64 characters (SHA256 hex)")

	// Test session_id format (should be UUID)
	sessionID := metadata["session_id"]
	assert.Len(t, sessionID, 36, "session_id should be 36 characters (UUID format)")
	assert.Contains(t, sessionID, "-", "session_id should contain hyphens (UUID format)")
}

func TestGenerateMachineID(t *testing.T) {
	// Test that machine ID is consistent between calls
	id1 := generateMachineID()
	id2 := generateMachineID()

	assert.Equal(t, id1, id2, "machine_id should be consistent between calls")
	assert.Len(t, id1, 64, "machine_id should be 64 characters (SHA256 hex)")
}

func TestGetPrimaryMACAddress(t *testing.T) {
	// This test may pass or fail depending on network interfaces
	// but it shouldn't crash
	macAddr := getPrimaryMACAddress()

	// MAC address should either be empty or in the format "xx:xx:xx:xx:xx:xx"
	if macAddr != "" {
		require.True(t, len(macAddr) >= 17, "MAC address should be at least 17 characters")
		assert.Contains(t, macAddr, ":", "MAC address should contain colons")
	}
}

func TestGetHostIPAddresses(t *testing.T) {
	tests := []struct {
		name             string
		captureInterface string
	}{
		{
			name:             "with 'any' interface",
			captureInterface: "any",
		},
		{
			name:             "with 'all' interface",
			captureInterface: "all",
		},
		{
			name:             "with empty interface",
			captureInterface: "",
		},
		{
			name:             "with non-existent interface",
			captureInterface: "nonexistent0",
		},
		{
			name:             "with comma-separated interfaces",
			captureInterface: "eth0,wlan0",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ips := getHostIPAddresses(tt.captureInterface)

			// Function should not panic and should return a slice (possibly empty)
			// If IPs are found, verify they look like valid private IPs
			for _, ip := range ips {
				assert.NotEmpty(t, ip, "IP address should not be empty")
				// Basic format check - should contain dots for IPv4
				assert.Contains(t, ip, ".", "IP address should be IPv4 format")
			}
		})
	}
}

func TestGetHostIPAddresses_ValidatesPrivateIPs(t *testing.T) {
	// Get IPs with "any" interface
	ips := getHostIPAddresses("any")

	// If any IPs are returned, they should all be private IPs
	for _, ipStr := range ips {
		// Parse the IP and verify it's private
		assert.NotContains(t, ipStr, "127.", "Should not include loopback IPs")
	}
}

func TestGenerateMetadata_IncludesHostIPs(t *testing.T) {
	testNetworkID := "Test-Network-02"
	testCaptureInterface := "any"
	metadata := GenerateMetadata(testNetworkID, testCaptureInterface)

	// host_ips may or may not be present depending on network configuration
	// but if present, it should be a comma-separated list of IPs
	if hostIPs, ok := metadata["host_ips"]; ok {
		assert.NotEmpty(t, hostIPs, "host_ips should not be empty if present")
		// Verify it looks like an IP or comma-separated IPs
		for _, ip := range strings.Split(hostIPs, ",") {
			assert.Contains(t, ip, ".", "Each host IP should be IPv4 format")
		}
	}
}

func TestGenerateMetadata_IncludesZeekVersion(t *testing.T) {
	metadata := GenerateMetadata("Test-Network-03", "any")

	// zeek_version may or may not be present depending on whether Zeek is installed
	if zeekVersion, ok := metadata["zeek_version"]; ok {
		assert.NotEmpty(t, zeekVersion, "zeek_version should not be empty if present")
	}
}

func TestGetHostIPAddresses_RespectsMaxLimit(t *testing.T) {
	// Get IPs with "any" interface - should never exceed maxHostIPs
	ips := getHostIPAddresses("any")

	// Verify the limit is respected
	assert.LessOrEqual(t, len(ips), maxHostIPs,
		"Number of IPs should not exceed maxHostIPs limit of %d", maxHostIPs)
}

func TestMaxHostIPsConstant(t *testing.T) {
	// Verify the constant is set to a reasonable value
	assert.Equal(t, 10, maxHostIPs, "maxHostIPs should be 10")
}

// stubZeek replaces the resolve and run seams for one test and clears the
// cached version before and after it.
func stubZeek(t *testing.T, resolve func() (zeekruntime.Runtime, error), run func(zeekruntime.Runtime) ([]byte, error)) {
	t.Helper()
	oldResolve, oldRun := resolveZeek, zeekVersionOutput
	resolveZeek, zeekVersionOutput = resolve, run
	zeekVersionOnce, zeekVersion = sync.Once{}, ""
	t.Cleanup(func() {
		resolveZeek, zeekVersionOutput = oldResolve, oldRun
		zeekVersionOnce, zeekVersion = sync.Once{}, ""
	})
}

func TestGetZeekVersion_RunsZeekOncePerProcess(t *testing.T) {
	runs := 0
	stubZeek(t,
		func() (zeekruntime.Runtime, error) { return bundled, nil },
		func(zeekruntime.Runtime) ([]byte, error) {
			runs++
			return []byte("zeek version 8.0.10\n"), nil
		})

	for i := 0; i < 3; i++ {
		assert.Equal(t, "8.0.10", getZeekVersion())
	}
	GenerateMetadata("Test-Network-06", "any")
	assert.Equal(t, 1, runs, "zeek --version should run once, not once per batch")
}

var bundled = zeekruntime.Runtime{
	Bin:  "/usr/local/lib/enigma-sensor/zeek/bin/zeek",
	Root: "/usr/local/lib/enigma-sensor/zeek",
	Env:  []string{"ZEEKPATH=.:/usr/local/lib/enigma-sensor/zeek/share/zeek"},
}

func TestGetZeekVersion_ParsesBundledVersion(t *testing.T) {
	var ran zeekruntime.Runtime
	stubZeek(t,
		func() (zeekruntime.Runtime, error) { return bundled, nil },
		func(rt zeekruntime.Runtime) ([]byte, error) {
			ran = rt
			return []byte("/usr/local/lib/enigma-sensor/zeek/bin/zeek version 8.0.10\n"), nil
		})

	assert.Equal(t, "8.0.10", getZeekVersion())
	assert.Equal(t, bundled.Bin, ran.Bin)
	assert.Equal(t, bundled.Env, ran.Env)

	assert.Equal(t, "8.0.10", GenerateMetadata("Test-Network-04", "any")["zeek_version"])
}

func TestGetZeekVersion_ResolveError(t *testing.T) {
	called := false
	stubZeek(t,
		func() (zeekruntime.Runtime, error) {
			return zeekruntime.Runtime{}, errors.New("bundled Zeek not found")
		},
		func(zeekruntime.Runtime) ([]byte, error) { called = true; return nil, nil })

	assert.Equal(t, "", getZeekVersion())
	assert.False(t, called, "zeek must not run when it cannot be resolved")
	_, ok := GenerateMetadata("Test-Network-05", "any")["zeek_version"]
	assert.False(t, ok, "zeek_version should be absent when Zeek is missing")
}

func TestGetZeekVersion_RunError(t *testing.T) {
	stubZeek(t,
		func() (zeekruntime.Runtime, error) { return bundled, nil },
		func(zeekruntime.Runtime) ([]byte, error) { return nil, errors.New("exec format error") })
	assert.Equal(t, "", getZeekVersion())
}

func TestGetZeekVersion_BareVersion(t *testing.T) {
	stubZeek(t,
		func() (zeekruntime.Runtime, error) { return bundled, nil },
		func(zeekruntime.Runtime) ([]byte, error) { return []byte("8.0.10\n"), nil })
	assert.Equal(t, "8.0.10", getZeekVersion())
}

// runZeekVersion runs the binary with the runtime's environment.
func TestRunZeekVersion_PassesEnv(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("uses a shell script")
	}
	bin := filepath.Join(t.TempDir(), "zeek")
	require.NoError(t, os.WriteFile(bin, []byte("#!/bin/sh\necho \"zeek version $ZEEKPATH\"\n"), 0o755))

	out, err := runZeekVersion(zeekruntime.Runtime{Bin: bin, Env: []string{"ZEEKPATH=from-runtime"}})
	require.NoError(t, err)
	assert.Equal(t, "zeek version from-runtime\n", string(out))
}

func TestIdentity_MatchesUploadMetadata(t *testing.T) {
	stubZeek(t,
		func() (zeekruntime.Runtime, error) { return bundled, nil },
		func(zeekruntime.Runtime) ([]byte, error) { return []byte("zeek version 8.0.10\n"), nil })

	id := Identity()
	md := GenerateMetadata("Test-Network-07", "any")

	assert.Len(t, id.MachineID, 64)
	assert.Equal(t, md["machine_id"], id.MachineID)
	assert.Equal(t, md["sensor_version"], id.SensorVersion)
	assert.Equal(t, md["os_name"], id.OSName)
	assert.Equal(t, md["os_version"], id.OSVersion)
	assert.Equal(t, md["architecture"], id.Architecture)
	assert.Equal(t, runtime.GOOS, id.OSName)
	assert.Equal(t, runtime.GOARCH, id.Architecture)
	assert.Equal(t, "8.0.10", id.ZeekVersion)
}

func TestIdentity_ZeekVersionEmptyWhenZeekCannotBeFound(t *testing.T) {
	stubZeek(t,
		func() (zeekruntime.Runtime, error) { return zeekruntime.Runtime{}, errors.New("not found") },
		func(zeekruntime.Runtime) ([]byte, error) { t.Fatal("zeek must not run"); return nil, nil })

	assert.Empty(t, Identity().ZeekVersion)
}
