package sensor

import (
	"bytes"
	"context"
	"errors"
	"log"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"EnigmaNetz/Enigma-Go-Sensor/config"
	"EnigmaNetz/Enigma-Go-Sensor/internal/heartbeat/heartbeattest"
)

// lockedLog is a log destination safe to read while RunSensor's goroutines log.
type lockedLog struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedLog) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedLog) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

func captureSensorLog(t *testing.T) *lockedLog {
	t.Helper()
	buf := &lockedLog{}
	prev := log.Writer()
	log.SetOutput(buf)
	t.Cleanup(func() { log.SetOutput(prev) })
	return buf
}

// diagConfig turns on heartbeats (server and key set). The server is never reached: the
// diagnostics connection dials lazily and these tests never upload.
func diagConfig(t *testing.T) *config.Config {
	t.Helper()
	cfg := healthConfig(t, true)
	cfg.EnigmaAPI.Server = "api.example.test:443"
	cfg.EnigmaAPI.APIKey = "test-key"
	cfg.Diagnostics.AllowRemoteRequest = false
	return cfg
}

func runFor(t *testing.T, cfg *config.Config, d time.Duration) error {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), d)
	defer cancel()
	return RunSensor(ctx, cfg, &fileCapturer{src: syntheticPCAP, delay: 20 * time.Millisecond},
		logsProcessor{}, &mockUploader{calls: new(int32)}, true, true)
}

// A heartbeat reply asking for a bundle reaches the diagnostics handler, which declines it
// when remote requests are off; the sensor keeps running.
func TestRunSensor_HeartbeatDiagnosticsRequestReachesTheHandler(t *testing.T) {
	resetHealthCounts()
	logs := captureSensorLog(t)
	srv := heartbeattest.Start(t)
	srv.Queue(heartbeattest.Reply{StatusCode: 200, Message: "ok", DiagnosticsRequestID: "req-wired"})
	stubHeartbeat(t, srv)

	if err := runFor(t, diagConfig(t), 300*time.Millisecond); err != nil {
		t.Fatalf("RunSensor = %v, want nil", err)
	}
	if n := len(srv.Requests()); n < 1 {
		t.Fatalf("got %d heartbeats, want at least 1", n)
	}
	out := logs.String()
	if !strings.Contains(out, "request req-wired") || !strings.Contains(out, "allow_remote_request is false") {
		t.Errorf("the diagnostics handler did not see req-wired:\n%s", out)
	}
}

// A diagnostics handler that cannot be set up (an unreadable CA certificate) turns remote
// requests off but does not stop the sensor; heartbeats still go out.
func TestRunSensor_DiagnosticsSetupFailureKeepsRunning(t *testing.T) {
	resetHealthCounts()
	logs := captureSensorLog(t)
	srv := heartbeattest.Start(t)
	srv.Queue(heartbeattest.Reply{StatusCode: 200, Message: "ok", DiagnosticsRequestID: "req-unserved"})
	stubHeartbeat(t, srv)
	cfg := diagConfig(t)
	cfg.EnigmaAPI.CACertFile = filepath.Join(t.TempDir(), "missing-ca.pem")

	if err := runFor(t, cfg, 300*time.Millisecond); err != nil {
		t.Fatalf("RunSensor = %v, want nil", err)
	}
	out := logs.String()
	if !strings.Contains(out, "Remote diagnostics requests are off") {
		t.Errorf("no diagnostics-off log:\n%s", out)
	}
	if strings.Contains(out, "req-unserved") {
		t.Errorf("a request reached a handler that was never set up:\n%s", out)
	}
	if n := len(srv.Requests()); n < 1 {
		t.Errorf("got %d heartbeats, want heartbeats to go on", n)
	}
}

// With no heartbeat sender no request can arrive, so the handler is closed at once and the
// sensor runs on.
func TestRunSensor_HeartbeatSetupFailureClosesDiagnostics(t *testing.T) {
	resetHealthCounts()
	logs := captureSensorLog(t)
	prev := newHeartbeat
	newHeartbeat = func(*config.Config, func(string)) (heartbeatRunner, error) {
		return nil, errors.New("unreadable CA certificate")
	}
	t.Cleanup(func() { newHeartbeat = prev })

	if err := runFor(t, diagConfig(t), 200*time.Millisecond); err != nil {
		t.Fatalf("RunSensor = %v, want nil", err)
	}
	out := logs.String()
	if !strings.Contains(out, "Heartbeats are off") {
		t.Errorf("no heartbeats-off log:\n%s", out)
	}
	if strings.Contains(out, "Remote diagnostics requests are off") {
		t.Errorf("diagnostics setup failed, want it set up then closed:\n%s", out)
	}
}
