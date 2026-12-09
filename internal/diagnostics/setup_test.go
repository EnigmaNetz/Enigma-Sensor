package diagnostics

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"

	"EnigmaNetz/Enigma-Go-Sensor/internal/api/health"
)

// New dials lazily, so it needs no reachable server; it fills every unset option and Close
// closes the connection it opened.
func TestNew_FillsDefaultsAndClosesItsConnection(t *testing.T) {
	h, err := New(testConfig(true), Options{})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if h.conn == nil {
		t.Fatal("New did not keep its connection")
	}
	if h.opts.Build == nil || h.opts.Sleep == nil {
		t.Error("New left Build or Sleep unset")
	}
	if !reflect.DeepEqual(h.opts.RetryWaits, DefaultRetryWaits) {
		t.Errorf("RetryWaits = %v, want %v", h.opts.RetryWaits, DefaultRetryWaits)
	}
	if h.opts.AttemptTimeout != DefaultAttemptTimeout {
		t.Errorf("AttemptTimeout = %v, want %v", h.opts.AttemptTimeout, DefaultAttemptTimeout)
	}
	if err := h.Close(); err != nil {
		t.Errorf("Close: %v", err)
	}
	if err := h.Close(); err == nil {
		t.Error("second Close = nil, want an error: the connection was already closed")
	}
}

func TestNew_UnreadableCACertificateIsAnError(t *testing.T) {
	cfg := testConfig(true)
	cfg.EnigmaAPI.CACertFile = filepath.Join(t.TempDir(), "missing-ca.pem")

	h, err := New(cfg, Options{})

	if err == nil || !strings.Contains(err.Error(), "diagnostics:") || !strings.Contains(err.Error(), "CA certificate") {
		t.Fatalf("New with a missing CA file = %v, %v; want a diagnostics CA error", h, err)
	}
}

func TestNewWithClient_CloseWithoutConnectionIsANoOp(t *testing.T) {
	r := newRig(t, true, 10)
	if err := r.h.Close(); err != nil {
		t.Errorf("Close = %v, want nil", err)
	}
}

func TestSleep_WaitsOrStopsWhenTheContextEnds(t *testing.T) {
	start := time.Now()
	if err := sleep(context.Background(), 5*time.Millisecond); err != nil {
		t.Fatalf("sleep = %v, want nil", err)
	}
	if time.Since(start) < 5*time.Millisecond {
		t.Error("sleep returned before its duration")
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	start = time.Now()
	if err := sleep(ctx, time.Hour); err != context.Canceled {
		t.Fatalf("sleep after cancel = %v, want context.Canceled", err)
	}
	if time.Since(start) > time.Second {
		t.Error("sleep kept waiting after the context ended")
	}
}

func TestServe_BundlePathThatDoesNotExistIsCountedNotSent(t *testing.T) {
	logs := captureLog(t)
	r := newRig(t, true, 10)
	r.h.opts.Build = func(dir string) (string, error) { return filepath.Join(dir, "never-written.zip"), nil }
	before := diagCount()

	r.handle(context.Background(), "req-missing")

	if n := len(r.srv.Uploads()); n != 0 {
		t.Errorf("got %d uploads of a missing bundle, want 0", n)
	}
	if d := diagCount() - before; d != 1 {
		t.Errorf("diagnostics count +%d, want 1", d)
	}
	if !strings.Contains(logs.String(), "not readable") {
		t.Errorf("no not-readable log:\n%s", logs.String())
	}
}

// A bundle path that cannot be read as a file fails each attempt with a read error, which is
// retried and then given up.
func TestSend_BundleReadErrorIsRetriedThenGivenUp(t *testing.T) {
	logs := captureLog(t)
	r := newRig(t, true, 10)
	r.h.opts.Build = func(dir string) (string, error) {
		sub := filepath.Join(dir, "a-directory")
		return sub, os.Mkdir(sub, 0o700)
	}
	before := diagCount()

	r.handle(context.Background(), "req-dir")

	attempts := len(DefaultRetryWaits) + 1
	if d := diagCount() - before; d != uint64(attempts) {
		t.Errorf("diagnostics count +%d, want %d (one per failed attempt)", d, attempts)
	}
	if got := len(r.sleep.Waits()); got != attempts-1 {
		t.Errorf("waited %d times, want %d", got, attempts-1)
	}
	out := logs.String()
	if !strings.Contains(out, "read bundle") || !strings.Contains(out, "giving up") {
		t.Errorf("want read-bundle failures and a give-up log:\n%s", out)
	}
}

// An upload over a closed connection fails the attempt; the failure is retried.
func TestSend_ClosedConnectionIsRetried(t *testing.T) {
	logs := captureLog(t)
	r := newRig(t, true, 10)
	conn, err := grpc.NewClient("passthrough:///closed", grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	_ = conn.Close()
	r.h.client = health.NewSensorHealthClient(conn)
	before := diagCount()

	r.handle(context.Background(), "req-closed")

	attempts := len(DefaultRetryWaits) + 1
	if d := diagCount() - before; d != uint64(attempts) {
		t.Errorf("diagnostics count +%d, want %d", d, attempts)
	}
	if !strings.Contains(logs.String(), "gRPC call failed") {
		t.Errorf("no gRPC call failure log:\n%s", logs.String())
	}
}

// Shutdown that begins while the bundle is being built stops the upload without counting a
// failure or retrying.
func TestSend_ShutdownDuringSendIsNotAFailure(t *testing.T) {
	logs := captureLog(t)
	r := newRig(t, true, 10)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	r.h.opts.Build = func(dir string) (string, error) {
		path, err := r.build.build(dir)
		cancel() // shutdown starts once the bundle is ready, before it is sent
		return path, err
	}
	before := diagCount()

	r.handle(ctx, "req-shutdown-send")

	if d := diagCount() - before; d != 0 {
		t.Errorf("diagnostics count +%d, want 0", d)
	}
	if n := len(r.sleep.Waits()); n != 0 {
		t.Errorf("waited %d times after shutdown, want 0", n)
	}
	if !strings.Contains(logs.String(), "shutting down") {
		t.Errorf("no shutdown log:\n%s", logs.String())
	}
}
