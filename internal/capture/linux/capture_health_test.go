//go:build linux || darwin

package linux

import (
	"context"
	"os/exec"
	"slices"
	"testing"
	"time"

	"EnigmaNetz/Enigma-Go-Sensor/internal/capture/common"
	"EnigmaNetz/Enigma-Go-Sensor/internal/healthcount"
)

// failInterfaces makes tcpdump fail on the named interfaces and succeed on the rest.
func failInterfaces(t *testing.T, failing ...string) {
	t.Helper()
	orig := commandContext
	commandContext = func(name string, arg ...string) *exec.Cmd {
		if i := slices.Index(arg, "-i"); i >= 0 && i+1 < len(arg) && slices.Contains(failing, arg[i+1]) {
			return exec.Command("false")
		}
		return exec.Command("echo")
	}
	t.Cleanup(func() { commandContext = orig })
}

func captureOn(t *testing.T, ifaces string) error {
	t.Helper()
	_, err := NewLinuxCapturer().Capture(context.Background(), common.CaptureConfig{
		Interface:     ifaces,
		CaptureWindow: time.Second,
		OutputDir:     t.TempDir(),
	})
	return err
}

// Not parallel: the health counters are process-wide.
func TestLinuxCapturer_ErrorCountFailedInterfaces(t *testing.T) {
	healthcount.Subtract(healthcount.Take())
	failInterfaces(t, "eth1", "eth2")

	if err := captureOn(t, "eth0,eth1,eth2"); err != nil {
		t.Fatalf("Capture = %v, want the capture to go on with eth0", err)
	}
	if got := healthcount.Take().Count(healthcount.Capture); got != 2 {
		t.Errorf("capture errors = %d, want 2 (one per failed interface)", got)
	}
}

func TestLinuxCapturer_ErrorCountAllInterfacesFailedLeftToCaller(t *testing.T) {
	healthcount.Subtract(healthcount.Take())
	failInterfaces(t, "eth0", "eth1")

	if err := captureOn(t, "eth0,eth1"); err == nil {
		t.Fatal("Capture succeeded with every interface failing")
	}
	if got := healthcount.Take().Count(healthcount.Capture); got != 0 {
		t.Errorf("capture errors = %d, want 0: RunSensor counts the returned error once", got)
	}
}
