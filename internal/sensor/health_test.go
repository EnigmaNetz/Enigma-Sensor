package sensor

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/gopacket/gopacket/pcapgo"

	"EnigmaNetz/Enigma-Go-Sensor/config"
	"EnigmaNetz/Enigma-Go-Sensor/internal/capture/common"
	"EnigmaNetz/Enigma-Go-Sensor/internal/healthcount"
	"EnigmaNetz/Enigma-Go-Sensor/internal/heartbeat"
	"EnigmaNetz/Enigma-Go-Sensor/internal/heartbeat/heartbeattest"
	types "EnigmaNetz/Enigma-Go-Sensor/internal/processor/common"
)

// These tests read the process-wide health counters, so none of them runs in parallel.

func resetHealthCounts() { healthcount.Subtract(healthcount.Take()) }

// syntheticPCAP is a capture with packets in it.
const syntheticPCAP = "../../internal/records/testdata/synthetic.pcap"

// headerOnlyPCAP writes a valid pcap file that holds no packets.
func headerOnlyPCAP(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "empty.pcap")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	if err := pcapgo.NewWriter(f).WriteFileHeader(65535, layers.LinkTypeEthernet); err != nil {
		t.Fatal(err)
	}
	return path
}

// fileCapturer "captures" a copy of src into the window's output directory after delay.
type fileCapturer struct {
	src   string
	delay time.Duration
	calls atomic.Int32
}

func (c *fileCapturer) Capture(ctx context.Context, cfg common.CaptureConfig) (string, error) {
	c.calls.Add(1)
	if c.delay > 0 {
		select {
		case <-time.After(c.delay):
		case <-ctx.Done(): // a capture cut short by shutdown still returns what it has
		}
	}
	data, err := os.ReadFile(c.src)
	if err != nil {
		return "", err
	}
	path := filepath.Join(cfg.OutputDir, "capture.pcap")
	return path, os.WriteFile(path, data, 0o600)
}

// logsProcessor returns logs that exist and hold data, or (empty) no logs at all.
type logsProcessor struct {
	empty bool
}

func (p logsProcessor) ProcessPCAP(pcapPath string, _ types.ProcessOptions) (types.ProcessedData, error) {
	if p.empty {
		return types.ProcessedData{}, nil
	}
	conn := filepath.Join(filepath.Dir(pcapPath), "conn.xlsx")
	if err := os.WriteFile(conn, []byte(`{"uid":"C1"}`+"\n"), 0o600); err != nil {
		return types.ProcessedData{}, err
	}
	return types.ProcessedData{ConnPath: conn}, nil
}

func healthConfig(t *testing.T, loop bool) *config.Config {
	t.Helper()
	cfg := minimalConfig(loop)
	cfg.Capture.OutputDir = t.TempDir()
	return cfg
}

func runOnce(t *testing.T, cfg *config.Config, c Capturer, p Processor, u Uploader) error {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return RunSensor(ctx, cfg, c, p, u, true, true)
}

func TestRunSensor_ErrorCountCaptureError(t *testing.T) {
	resetHealthCounts()
	err := runOnce(t, healthConfig(t, false), &mockCapturer{calls: new(int32), fail: true}, logsProcessor{}, &mockUploader{calls: new(int32)})
	if err == nil {
		t.Fatal("expected the capture error")
	}
	if got := healthcount.Take().Count(healthcount.Capture); got != 1 {
		t.Errorf("capture errors = %d, want 1", got)
	}
}

// cancelledCapturer fails the way a capture stopped by shutdown does.
type cancelledCapturer struct{ cancel context.CancelFunc }

func (c cancelledCapturer) Capture(ctx context.Context, _ common.CaptureConfig) (string, error) {
	c.cancel()
	<-ctx.Done()
	return "", ctx.Err()
}

func TestRunSensor_ErrorCountCaptureCancelledNotCounted(t *testing.T) {
	resetHealthCounts()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := RunSensor(ctx, healthConfig(t, false), cancelledCapturer{cancel: cancel}, logsProcessor{}, &mockUploader{calls: new(int32)}, true, true); err == nil {
		t.Fatal("expected the cancelled capture's error")
	}
	if got := healthcount.Take().Count(healthcount.Capture); got != 0 {
		t.Errorf("capture errors = %d, want 0 for a capture stopped by shutdown", got)
	}
}

func TestRunSensor_ErrorCountZeekFailure(t *testing.T) {
	resetHealthCounts()
	if err := runOnce(t, healthConfig(t, false), &fileCapturer{src: syntheticPCAP}, &mockProcessor{calls: new(int32), fail: true}, &mockUploader{calls: new(int32)}); err != nil {
		t.Fatal(err)
	}
	if got := healthcount.Take().Count(healthcount.Zeek); got != 1 {
		t.Errorf("zeek errors = %d, want 1", got)
	}
}

func TestRunSensor_ErrorCountZeekNoLogs(t *testing.T) {
	cases := []struct {
		name string
		pcap func(*testing.T) string
		proc logsProcessor
		want uint64
	}{
		{"no logs for packets", func(*testing.T) string { return syntheticPCAP }, logsProcessor{empty: true}, 1},
		{"logs for packets", func(*testing.T) string { return syntheticPCAP }, logsProcessor{}, 0},
		{"no logs for an empty capture", headerOnlyPCAP, logsProcessor{empty: true}, 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			resetHealthCounts()
			if err := runOnce(t, healthConfig(t, false), &fileCapturer{src: tc.pcap(t)}, tc.proc, &mockUploader{calls: new(int32)}); err != nil {
				t.Fatal(err)
			}
			if got := healthcount.Take().Count(healthcount.Zeek); got != tc.want {
				t.Errorf("zeek errors = %d, want %d", got, tc.want)
			}
		})
	}
}

func TestRunSensor_TrafficSeen(t *testing.T) {
	cases := []struct {
		name string
		pcap func(*testing.T) string
		want bool
	}{
		{"capture with packets", func(*testing.T) string { return syntheticPCAP }, true},
		{"capture with no packets", headerOnlyPCAP, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			resetHealthCounts()
			if err := runOnce(t, healthConfig(t, false), &fileCapturer{src: tc.pcap(t)}, logsProcessor{}, &mockUploader{calls: new(int32)}); err != nil {
				t.Fatal(err)
			}
			if got := healthcount.Take().TrafficSeen(); got != tc.want {
				t.Errorf("traffic seen = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestPcapHasPacket_Pcapng(t *testing.T) {
	path := filepath.Join(t.TempDir(), "one.pcapng")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	w, err := pcapgo.NewNgWriter(f, layers.LinkTypeEthernet)
	if err != nil {
		t.Fatal(err)
	}
	if err := w.Flush(); err != nil {
		t.Fatal(err)
	}
	if pcapHasPacket(path) {
		t.Error("pcapng with no packets reported as holding one")
	}
	if err := w.WritePacket(gopacket.CaptureInfo{Timestamp: time.Now(), CaptureLength: 60, Length: 60}, make([]byte, 60)); err != nil {
		t.Fatal(err)
	}
	if err := w.Flush(); err != nil {
		t.Fatal(err)
	}
	_ = f.Close()
	if !pcapHasPacket(path) {
		t.Error("pcapng with a packet reported as empty")
	}
}

// stubHeartbeat makes RunSensor send heartbeats to srv every few milliseconds.
func stubHeartbeat(t *testing.T, srv *heartbeattest.Server) {
	t.Helper()
	prev := newHeartbeat
	conn := srv.Conn(t)
	newHeartbeat = func(cfg *config.Config, onDiagnosticsRequest func(string)) (heartbeatRunner, error) {
		return heartbeat.NewWithConn(cfg, conn, heartbeat.Options{FirstDelay: time.Millisecond, Interval: 20 * time.Millisecond, OnDiagnosticsRequest: onDiagnosticsRequest}), nil
	}
	t.Cleanup(func() { newHeartbeat = prev })
}

func TestRunSensor_HeartbeatFailureKeepsUploading(t *testing.T) {
	resetHealthCounts()
	srv := heartbeattest.Start(t)
	for i := 0; i < 1000; i++ {
		srv.Queue(heartbeattest.Reply{StatusCode: 500, Message: "busy"})
	}
	stubHeartbeat(t, srv)
	var uploads int32
	ctx, cancel := context.WithTimeout(context.Background(), 400*time.Millisecond)
	defer cancel()

	err := RunSensor(ctx, healthConfig(t, true), &fileCapturer{src: syntheticPCAP, delay: 20 * time.Millisecond},
		logsProcessor{}, &mockUploader{calls: &uploads}, true, true)

	if err != nil {
		t.Fatalf("RunSensor = %v, want nil: a failing heartbeat must not stop the sensor", err)
	}
	if n := len(srv.Requests()); n < 2 {
		t.Errorf("got %d heartbeats, want several", n)
	}
	if atomic.LoadInt32(&uploads) < 2 {
		t.Errorf("got %d uploads, want uploads to go on while heartbeats fail", uploads)
	}
}

func TestRunSensor_HeartbeatAPIGoneStopsTheSensor(t *testing.T) {
	resetHealthCounts()
	srv := heartbeattest.Start(t)
	srv.Queue(heartbeattest.Reply{StatusCode: 410, Message: "invalid key"})
	stubHeartbeat(t, srv)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	start := time.Now()
	err := RunSensor(ctx, healthConfig(t, true), &fileCapturer{src: syntheticPCAP, delay: 5 * time.Millisecond},
		logsProcessor{}, &mockUploader{calls: new(int32)}, true, true)

	if !errors.Is(err, ErrAPIGone) {
		t.Fatalf("RunSensor = %v, want ErrAPIGone", err)
	}
	if time.Since(start) > 5*time.Second {
		t.Error("RunSensor ran on to its deadline after the heartbeat's 410")
	}
}

// Heartbeats need the API server and key, not enigma_api.upload: a sensor that only reports
// health (upload off) still sends them.
func TestNewHeartbeat_SentWithUploadOff(t *testing.T) {
	cfg := healthConfig(t, false)
	cfg.EnigmaAPI.Server = "api.example.test:443"
	cfg.EnigmaAPI.APIKey = "test-key"
	cfg.EnigmaAPI.Upload = false
	hb, err := newHeartbeat(cfg, nil)
	if err != nil {
		t.Fatalf("newHeartbeat: %v", err)
	}
	if hb == nil {
		t.Fatal("newHeartbeat = nil with upload off, want a heartbeat sender")
	}
	if s, ok := hb.(*heartbeat.Sender); ok {
		// Run closes the connection; cancelled before the first send, it sends nothing.
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		_ = s.Run(ctx)
	}

	cfg.EnigmaAPI.APIKey = ""
	if hb, err := newHeartbeat(cfg, nil); err != nil || hb != nil {
		t.Errorf("newHeartbeat without an API key = %v, %v; want nil, nil", hb, err)
	}
}
