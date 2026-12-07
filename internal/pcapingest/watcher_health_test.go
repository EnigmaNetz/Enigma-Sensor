package pcapingest

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"EnigmaNetz/Enigma-Go-Sensor/internal/healthcount"
	types "EnigmaNetz/Enigma-Go-Sensor/internal/processor/common"
)

// runWatcherBriefly runs w for a few polls and stops it.
func runWatcherBriefly(t *testing.T, w *Watcher) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- w.Run(ctx) }()
	time.Sleep(200 * time.Millisecond)
	cancel()
	if err := <-done; err != nil {
		t.Fatalf("Run returned %v", err)
	}
}

// Not parallel: the health counters are process-wide.
func TestWatcher_TrafficSeenWhenAFileIsPickedUp(t *testing.T) {
	healthcount.Subtract(healthcount.Take())
	proc := &mockProcessor{result: types.ProcessedData{ConnPath: "/tmp/conn.xlsx"}}
	w, dir := newTestWatcher(t, proc, &mockUploader{})
	incoming := filepath.Join(dir, "incoming")
	if err := os.MkdirAll(incoming, 0o755); err != nil {
		t.Fatal(err)
	}
	createTestPCAP(t, incoming, "test.pcap")

	runWatcherBriefly(t, w)

	if proc.calls != 1 {
		t.Fatalf("processor calls = %d, want 1", proc.calls)
	}
	if !healthcount.Take().TrafficSeen() {
		t.Error("traffic not marked for an ingested file")
	}
}

func TestWatcher_TrafficSeenNotMarkedWithNothingToIngest(t *testing.T) {
	healthcount.Subtract(healthcount.Take())
	w, _ := newTestWatcher(t, &mockProcessor{}, &mockUploader{})

	runWatcherBriefly(t, w)

	if healthcount.Take().TrafficSeen() {
		t.Error("traffic marked with no file to ingest")
	}
}
