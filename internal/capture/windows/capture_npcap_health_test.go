//go:build windows

package windows

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"

	"github.com/gopacket/gopacket/layers"
	"github.com/gopacket/gopacket/pcap"
	"github.com/gopacket/gopacket/pcapgo"

	"EnigmaNetz/Enigma-Go-Sensor/internal/healthcount"
)

// Each interface that fails to open during a multi-interface capture counts as a capture error
// for the heartbeat, because the capture goes on and RunSensor never sees the failure.
func TestNpcapCapturer_ErrorCountFailedInterfaces(t *testing.T) {
	prev := openLive
	openLive = func(device string) (*pcap.Handle, error) { return nil, errors.New("open " + device + ": denied") }
	t.Cleanup(func() { openLive = prev })
	healthcount.Subtract(healthcount.Take())

	var buf bytes.Buffer
	w := pcapgo.NewWriter(&buf)
	if err := w.WriteFileHeader(65536, layers.LinkTypeEthernet); err != nil {
		t.Fatal(err)
	}
	devices := []deviceInfo{{Name: "dev1"}, {Name: "dev2"}, {Name: "dev3"}}
	if _, err := NewNpcapCapturer().captureMultipleInterfaces(context.Background(), devices, w, 300*time.Millisecond, "out.pcap"); err != nil {
		t.Fatalf("captureMultipleInterfaces: %v", err)
	}
	if got := healthcount.Take().Count(healthcount.Capture); got != 3 {
		t.Errorf("capture errors = %d, want 3 (one per failed interface)", got)
	}
}
