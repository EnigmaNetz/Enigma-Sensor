package diagnostics

import (
	"bytes"
	"context"
	"errors"
	"log"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"EnigmaNetz/Enigma-Go-Sensor/config"
	"EnigmaNetz/Enigma-Go-Sensor/internal/api"
	"EnigmaNetz/Enigma-Go-Sensor/internal/api/health"
	"EnigmaNetz/Enigma-Go-Sensor/internal/healthcount"
	"EnigmaNetz/Enigma-Go-Sensor/internal/heartbeat/heartbeattest"
)

// The fake server replays the answers of Enigma-Publisher src/services/sensor-diagnostics.ts
// (B1CF-2343): 200 "Diagnostics bundle stored"; status_code 503 when the key cannot be verified
// and 410 when it is invalid; gRPC FAILED_PRECONDITION "No matching diagnostics request",
// RESOURCE_EXHAUSTED over 100 MiB and INVALID_ARGUMENT for a malformed stream.
// These tests use the process-wide counters, so none of them runs in parallel.

const testKey = "diag-key-5e1f"

// syncBuffer is a log destination safe to read while the upload goroutine logs.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

func captureLog(t *testing.T) *syncBuffer {
	t.Helper()
	buf := &syncBuffer{}
	prev, flags := log.Writer(), log.Flags()
	log.SetOutput(buf)
	t.Cleanup(func() { log.SetOutput(prev); log.SetFlags(flags) })
	return buf
}

func testConfig(allow bool) *config.Config {
	cfg := &config.Config{NetworkID: "net-1"}
	cfg.EnigmaAPI.Server = "publisher.example:443"
	cfg.EnigmaAPI.APIKey = testKey
	cfg.Diagnostics.AllowRemoteRequest = allow
	return cfg
}

// fakeBuild writes a bundle of size bytes into the given dir and records each call.
type fakeBuild struct {
	mu    sync.Mutex
	size  int64
	err   error
	gate  chan struct{} // when set, Build waits for it to close
	calls int
	dirs  []string
	paths []string
	data  []byte
}

func (b *fakeBuild) build(dir string) (string, error) {
	if b.gate != nil {
		<-b.gate
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.calls++
	b.dirs = append(b.dirs, dir)
	if b.err != nil {
		return "", b.err
	}
	path := filepath.Join(dir, "bundle.zip")
	if b.size > MaxBundleBytes {
		// A sparse file: over the limit without writing 100 MiB.
		f, err := os.Create(path)
		if err != nil {
			return "", err
		}
		defer func() { _ = f.Close() }()
		b.paths = append(b.paths, path)
		return path, f.Truncate(b.size)
	}
	data := make([]byte, b.size)
	for i := range data {
		data[i] = byte(i*7 + i/1024)
	}
	b.data = data
	b.paths = append(b.paths, path)
	return path, os.WriteFile(path, data, 0o600)
}

func (b *fakeBuild) Calls() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.calls
}

// fakeSleep records the waits asked for; cancel, when set, ends the context instead.
type fakeSleep struct {
	mu     sync.Mutex
	waits  []time.Duration
	cancel context.CancelFunc
}

func (s *fakeSleep) sleep(ctx context.Context, d time.Duration) error {
	s.mu.Lock()
	s.waits = append(s.waits, d)
	cancel := s.cancel
	s.mu.Unlock()
	if cancel != nil {
		cancel()
		return ctx.Err()
	}
	return nil
}

func (s *fakeSleep) Waits() []time.Duration {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]time.Duration(nil), s.waits...)
}

type rig struct {
	h     *Handler
	srv   *heartbeattest.Server
	build *fakeBuild
	sleep *fakeSleep
	gone  []error
	mu    sync.Mutex
}

func newRig(t *testing.T, allow bool, size int64) *rig {
	t.Helper()
	r := &rig{srv: heartbeattest.Start(t), build: &fakeBuild{size: size}, sleep: &fakeSleep{}}
	r.h = NewWithClient(testConfig(allow), health.NewSensorHealthClient(r.srv.Conn(t)), Options{
		Build: r.build.build,
		Sleep: r.sleep.sleep,
		OnAPIGone: func(err error) {
			r.mu.Lock()
			defer r.mu.Unlock()
			r.gone = append(r.gone, err)
		},
	})
	return r
}

// handle serves id and waits for it to finish.
func (r *rig) handle(ctx context.Context, id string) {
	r.h.Handle(ctx, id)
	r.h.Wait()
}

func diagCount() uint64 { return healthcount.Take().Count(healthcount.Diagnostics) }

func TestDisallowed_LogsOnceAndSendsNothing(t *testing.T) {
	logs := captureLog(t)
	r := newRig(t, false, 1000)
	before := diagCount()

	r.handle(context.Background(), "req-off")
	r.handle(context.Background(), "req-off")

	if n := r.build.Calls(); n != 0 {
		t.Errorf("Build called %d times with diagnostics off", n)
	}
	if n := len(r.srv.Uploads()); n != 0 {
		t.Errorf("server got %d uploads with diagnostics off", n)
	}
	want := "[diagnostics] Diagnostics bundle requested (request req-off) but diagnostics.allow_remote_request is false; not sending it"
	if n := strings.Count(logs.String(), want); n != 1 {
		t.Errorf("logged the refusal %d times, want once:\n%s", n, logs.String())
	}
	if d := diagCount() - before; d != 0 {
		t.Errorf("diagnostics count +%d, want 0", d)
	}
}

// streamCountingClient is the real generated client with a count of upload streams opened.
type streamCountingClient struct {
	health.SensorHealthClient
	mu      sync.Mutex
	streams int
}

func (c *streamCountingClient) UploadDiagnostics(ctx context.Context, opts ...grpc.CallOption) (grpc.ClientStreamingClient[health.DiagnosticsChunk, health.UploadDiagnosticsResponse], error) {
	c.mu.Lock()
	c.streams++
	c.mu.Unlock()
	return c.SensorHealthClient.UploadDiagnostics(ctx, opts...)
}

func (c *streamCountingClient) Streams() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.streams
}

// With diagnostics off, neither a repeated nor a new request ID builds a bundle, opens an upload
// stream or leaves anything in the temp directory.
func TestDisallowed_BuildsNothingAndOpensNoStream(t *testing.T) {
	captureLog(t)
	tmp := t.TempDir()
	// os.MkdirTemp("") reads TMPDIR on Unix and TMP/TEMP on Windows.
	t.Setenv("TMPDIR", tmp)
	t.Setenv("TMP", tmp)
	t.Setenv("TEMP", tmp)
	srv := heartbeattest.Start(t)
	client := &streamCountingClient{SensorHealthClient: health.NewSensorHealthClient(srv.Conn(t))}
	build := &fakeBuild{size: 1000}
	h := NewWithClient(testConfig(false), client, Options{Build: build.build, Sleep: (&fakeSleep{}).sleep})

	for _, id := range []string{"req-off", "req-off", "req-other"} {
		h.Handle(context.Background(), id)
		h.Wait()

		if n := build.Calls(); n != 0 {
			t.Errorf("after %s: Build called %d times with diagnostics off", id, n)
		}
		if n := client.Streams(); n != 0 {
			t.Errorf("after %s: %d upload streams opened with diagnostics off", id, n)
		}
		if n := len(srv.Uploads()); n != 0 {
			t.Errorf("after %s: server got %d uploads with diagnostics off", id, n)
		}
		entries, err := os.ReadDir(tmp)
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range entries {
			t.Errorf("after %s: temp dir holds %s with diagnostics off", id, e.Name())
		}
	}
}

// Empty IDs are ignored.
func TestDisallowed_EmptyIDIgnored(t *testing.T) {
	logs := captureLog(t)
	r := newRig(t, true, 1000)
	r.handle(context.Background(), "")
	if r.build.Calls() != 0 || len(r.srv.Uploads()) != 0 || logs.String() != "" {
		t.Errorf("empty request ID was acted on: builds %d, uploads %d, log %q", r.build.Calls(), len(r.srv.Uploads()), logs.String())
	}
}

func TestOneBundlePerRequestID_UploadsOnceInMiBChunks(t *testing.T) {
	logs := captureLog(t)
	size := int64(2*ChunkBytes + 12345)
	r := newRig(t, true, size)
	before := diagCount()

	r.handle(context.Background(), "req-1")
	r.handle(context.Background(), "req-1")

	ups := r.srv.Uploads()
	if len(ups) != 1 {
		t.Fatalf("got %d uploads for one request ID handled twice, want 1", len(ups))
	}
	up := ups[0]
	if up.RequestID != "req-1" || up.APIKey != testKey {
		t.Errorf("header = (%q, %q), want (req-1, the API key)", up.RequestID, up.APIKey)
	}
	if want := []int{ChunkBytes, ChunkBytes, 12345}; !reflect.DeepEqual(up.ChunkSizes, want) {
		t.Errorf("chunk sizes = %v, want %v", up.ChunkSizes, want)
	}
	if !bytes.Equal(up.Data, r.build.data) {
		t.Error("assembled upload differs from the bundle")
	}

	r.handle(context.Background(), "req-2")
	ups = r.srv.Uploads()
	if len(ups) != 2 || ups[1].RequestID != "req-2" {
		t.Fatalf("a second request ID was not uploaded: %d uploads", len(ups))
	}
	if r.build.Calls() != 2 {
		t.Errorf("Build called %d times, want 2", r.build.Calls())
	}
	if d := diagCount() - before; d != 0 {
		t.Errorf("diagnostics count +%d after successful uploads, want 0", d)
	}
	if strings.Contains(logs.String(), testKey) {
		t.Error("the API key was logged")
	}
}

// While one bundle is in progress a different ID is ignored and not remembered, so it is
// uploaded when the Publisher repeats it after the first finishes.
func TestOneBundlePerRequestID_BusyIgnoresWithoutMarking(t *testing.T) {
	captureLog(t)
	r := newRig(t, true, 2000)
	r.build.gate = make(chan struct{})

	r.h.Handle(context.Background(), "req-a")
	r.h.Handle(context.Background(), "req-b") // busy: ignored
	close(r.build.gate)
	r.h.Wait()

	ups := r.srv.Uploads()
	if len(ups) != 1 || ups[0].RequestID != "req-a" {
		t.Fatalf("uploads while busy = %+v, want only req-a", ups)
	}
	r.handle(context.Background(), "req-b")
	ups = r.srv.Uploads()
	if len(ups) != 2 || ups[1].RequestID != "req-b" {
		t.Fatalf("req-b was not uploaded once handled again after the first finished: %d uploads", len(ups))
	}
}

func TestRetry_UnavailableThenSuccess(t *testing.T) {
	captureLog(t)
	r := newRig(t, true, 3000)
	unavailable := status.Error(codes.Unavailable, "down")
	r.srv.QueueUpload(heartbeattest.Reply{Err: unavailable}, heartbeattest.Reply{Err: unavailable}, heartbeattest.Reply{Err: unavailable})
	before := diagCount()

	r.handle(context.Background(), "req-retry")

	if n := len(r.srv.Uploads()); n != 4 {
		t.Errorf("got %d attempts, want 4", n)
	}
	if want := []time.Duration{30 * time.Second, 60 * time.Second, 120 * time.Second}; !reflect.DeepEqual(r.sleep.Waits(), want) {
		t.Errorf("waits = %v, want %v", r.sleep.Waits(), want)
	}
	if d := diagCount() - before; d != 3 {
		t.Errorf("diagnostics count +%d, want 3", d)
	}
}

func TestRetry_GivesUpAfterFourAttempts(t *testing.T) {
	logs := captureLog(t)
	r := newRig(t, true, 3000)
	for i := 0; i < 5; i++ {
		r.srv.QueueUpload(heartbeattest.Reply{Err: status.Error(codes.Internal, "boom")})
	}
	before := diagCount()

	r.handle(context.Background(), "req-fail")

	if n := len(r.srv.Uploads()); n != 4 {
		t.Errorf("got %d attempts, want 4", n)
	}
	if d := diagCount() - before; d != 4 {
		t.Errorf("diagnostics count +%d, want 4", d)
	}
	if !strings.Contains(logs.String(), "after 4 attempts; giving up") {
		t.Errorf("no give-up log:\n%s", logs.String())
	}
}

// A 503 (key unverifiable) answer is retried.
func TestRetry_503StatusIsRetried(t *testing.T) {
	captureLog(t)
	r := newRig(t, true, 3000)
	r.srv.QueueUpload(heartbeattest.Reply{StatusCode: 503, Message: "Unable to verify API key"})
	before := diagCount()

	r.handle(context.Background(), "req-503")

	if n := len(r.srv.Uploads()); n != 2 {
		t.Errorf("got %d attempts, want 2", n)
	}
	if want := []time.Duration{30 * time.Second}; !reflect.DeepEqual(r.sleep.Waits(), want) {
		t.Errorf("waits = %v, want %v", r.sleep.Waits(), want)
	}
	if d := diagCount() - before; d != 1 {
		t.Errorf("diagnostics count +%d, want 1", d)
	}
}

func TestFinal_FailedPreconditionNotRetriedAndStaysHandled(t *testing.T) {
	logs := captureLog(t)
	r := newRig(t, true, 3000)
	r.srv.QueueUpload(heartbeattest.Reply{Err: status.Error(codes.FailedPrecondition, "No matching diagnostics request")})
	before := diagCount()

	r.handle(context.Background(), "req-done")
	r.handle(context.Background(), "req-done")

	if n := len(r.srv.Uploads()); n != 1 {
		t.Errorf("got %d attempts, want 1", n)
	}
	if w := r.sleep.Waits(); len(w) != 0 {
		t.Errorf("slept %v before a final answer", w)
	}
	if d := diagCount() - before; d != 1 {
		t.Errorf("diagnostics count +%d, want 1", d)
	}
	if !strings.Contains(logs.String(), "the Publisher has no matching request (already fulfilled or withdrawn); not retrying") {
		t.Errorf("no FAILED_PRECONDITION log:\n%s", logs.String())
	}
}

func TestFinal_GRPCRefusalsNotRetried(t *testing.T) {
	for _, tc := range []struct {
		code codes.Code
		log  string
	}{
		{codes.ResourceExhausted, "over the Publisher's size limit"},
		{codes.InvalidArgument, "rejected the upload as invalid"},
		{codes.Unimplemented, "the Publisher does not support diagnostics uploads"},
	} {
		t.Run(tc.code.String(), func(t *testing.T) {
			logs := captureLog(t)
			r := newRig(t, true, 3000)
			r.srv.QueueUpload(heartbeattest.Reply{Err: status.Error(tc.code, "no")})
			before := diagCount()

			r.handle(context.Background(), "req-x")

			if n := len(r.srv.Uploads()); n != 1 {
				t.Errorf("got %d attempts, want 1", n)
			}
			if w := r.sleep.Waits(); len(w) != 0 {
				t.Errorf("slept %v before a final answer", w)
			}
			if d := diagCount() - before; d != 1 {
				t.Errorf("diagnostics count +%d, want 1", d)
			}
			if !strings.Contains(logs.String(), tc.log) {
				t.Errorf("log lacks %q:\n%s", tc.log, logs.String())
			}
		})
	}
}

func TestFinal_400NotRetried(t *testing.T) {
	captureLog(t)
	r := newRig(t, true, 3000)
	r.srv.QueueUpload(heartbeattest.Reply{StatusCode: 400, Message: "bad"})
	before := diagCount()
	r.handle(context.Background(), "req-400")
	if n := len(r.srv.Uploads()); n != 1 {
		t.Errorf("got %d attempts, want 1", n)
	}
	if d := diagCount() - before; d != 1 {
		t.Errorf("diagnostics count +%d, want 1", d)
	}
}

func TestFinal_410CallsOnAPIGone(t *testing.T) {
	captureLog(t)
	r := newRig(t, true, 3000)
	r.srv.QueueUpload(heartbeattest.Reply{StatusCode: 410, Message: "Invalid API key"})
	before := diagCount()

	r.handle(context.Background(), "req-410")

	if n := len(r.srv.Uploads()); n != 1 {
		t.Errorf("got %d attempts, want 1", n)
	}
	if d := diagCount() - before; d != 1 {
		t.Errorf("diagnostics count +%d, want 1", d)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.gone) != 1 || !errors.Is(r.gone[0], api.ErrAPIGone) {
		t.Errorf("OnAPIGone got %v, want one error wrapping api.ErrAPIGone", r.gone)
	}
}

// The Publisher answers 410/400/503 right after the header without reading the data chunks
// (B1CF-2343). With a bundle larger than the HTTP/2 flow-control window the client's Send
// fails with io.EOF or the stream ends first; either way the body must be classified.
const earlyBundleBytes = 8 << 20

func TestFinal_Early410AfterHeaderCallsOnAPIGone(t *testing.T) {
	captureLog(t)
	r := newRig(t, true, earlyBundleBytes)
	r.srv.QueueUpload(heartbeattest.Reply{StatusCode: 410, Message: "Invalid API key", AnswerAfterHeader: true})
	before := diagCount()

	r.handle(context.Background(), "req-early-410")

	if n := len(r.srv.Uploads()); n != 1 {
		t.Errorf("got %d attempts, want 1", n)
	}
	if w := r.sleep.Waits(); len(w) != 0 {
		t.Errorf("slept %v before a final answer", w)
	}
	if d := diagCount() - before; d != 1 {
		t.Errorf("diagnostics count +%d, want 1", d)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.gone) != 1 || !errors.Is(r.gone[0], api.ErrAPIGone) {
		t.Errorf("OnAPIGone got %v, want one error wrapping api.ErrAPIGone", r.gone)
	}
}

func TestFinal_Early400AfterHeaderNotRetried(t *testing.T) {
	captureLog(t)
	r := newRig(t, true, earlyBundleBytes)
	r.srv.QueueUpload(heartbeattest.Reply{StatusCode: 400, Message: "Invalid request", AnswerAfterHeader: true})
	before := diagCount()

	r.handle(context.Background(), "req-early-400")

	if n := len(r.srv.Uploads()); n != 1 {
		t.Errorf("got %d attempts, want 1", n)
	}
	if w := r.sleep.Waits(); len(w) != 0 {
		t.Errorf("slept %v before a final answer", w)
	}
	if d := diagCount() - before; d != 1 {
		t.Errorf("diagnostics count +%d, want 1", d)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.gone) != 0 {
		t.Errorf("OnAPIGone called for a 400: %v", r.gone)
	}
}

func TestRetry_Early503IsRetried(t *testing.T) {
	captureLog(t)
	r := newRig(t, true, earlyBundleBytes)
	r.srv.QueueUpload(heartbeattest.Reply{StatusCode: 503, Message: "Unable to verify API key", AnswerAfterHeader: true})
	before := diagCount()

	r.handle(context.Background(), "req-early-503")

	if n := len(r.srv.Uploads()); n != 2 {
		t.Errorf("got %d attempts, want 2", n)
	}
	if want := []time.Duration{30 * time.Second}; !reflect.DeepEqual(r.sleep.Waits(), want) {
		t.Errorf("waits = %v, want %v", r.sleep.Waits(), want)
	}
	if d := diagCount() - before; d != 1 {
		t.Errorf("diagnostics count +%d, want 1", d)
	}
}

// Liveness: a 200 on the first attempt is neither retried nor counted.
func TestFinal_SuccessFirstAttempt(t *testing.T) {
	captureLog(t)
	r := newRig(t, true, 3000)
	before := diagCount()
	r.handle(context.Background(), "req-ok")
	if n := len(r.srv.Uploads()); n != 1 {
		t.Errorf("got %d attempts, want 1", n)
	}
	if w := r.sleep.Waits(); len(w) != 0 {
		t.Errorf("slept %v after a success", w)
	}
	if d := diagCount() - before; d != 0 {
		t.Errorf("diagnostics count +%d, want 0", d)
	}
}

func TestFailureCounts_BuildFailure(t *testing.T) {
	captureLog(t)
	r := newRig(t, true, 3000)
	r.build.err = errors.New("no diagnostic content found")
	before := diagCount()
	r.handle(context.Background(), "req-build")
	if n := len(r.srv.Uploads()); n != 0 {
		t.Errorf("got %d uploads after a build failure, want 0", n)
	}
	if d := diagCount() - before; d != 1 {
		t.Errorf("diagnostics count +%d, want 1", d)
	}
}

func TestFailureCounts_OversizeNotSent(t *testing.T) {
	logs := captureLog(t)
	r := newRig(t, true, MaxBundleBytes+1)
	before := diagCount()
	r.handle(context.Background(), "req-big")
	if n := len(r.srv.Uploads()); n != 0 {
		t.Errorf("got %d uploads of an oversize bundle, want 0", n)
	}
	if d := diagCount() - before; d != 1 {
		t.Errorf("diagnostics count +%d, want 1", d)
	}
	if !strings.Contains(logs.String(), "too large to send") {
		t.Errorf("no oversize log:\n%s", logs.String())
	}
}

// A context cancelled during the wait (shutdown) stops the upload without counting it.
func TestFailureCounts_CancelDuringWaitNotCounted(t *testing.T) {
	captureLog(t)
	r := newRig(t, true, 3000)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	r.sleep.cancel = cancel
	r.srv.QueueUpload(heartbeattest.Reply{Err: status.Error(codes.Unavailable, "down")})
	before := diagCount()

	r.handle(ctx, "req-shutdown")

	if n := len(r.srv.Uploads()); n != 1 {
		t.Errorf("got %d attempts, want 1", n)
	}
	if d := diagCount() - before; d != 1 {
		t.Errorf("diagnostics count +%d, want 1 (the failed attempt, not the cancellation)", d)
	}
}

func TestBundleDeleted_EveryOutcome(t *testing.T) {
	for _, tc := range []struct {
		name  string
		size  int64
		err   error
		reply []heartbeattest.Reply
	}{
		{name: "success", size: 3000},
		{name: "gave up", size: 3000, reply: []heartbeattest.Reply{
			{StatusCode: 500}, {StatusCode: 500}, {StatusCode: 500}, {StatusCode: 500},
		}},
		{name: "final refusal", size: 3000, reply: []heartbeattest.Reply{{Err: status.Error(codes.FailedPrecondition, "No matching diagnostics request")}}},
		{name: "build failure", size: 3000, err: errors.New("build failed")},
		{name: "oversize", size: MaxBundleBytes + 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			captureLog(t)
			r := newRig(t, true, tc.size)
			r.build.err = tc.err
			r.srv.QueueUpload(tc.reply...)

			r.handle(context.Background(), "req-del")

			if len(r.build.dirs) != 1 {
				t.Fatalf("Build called %d times, want 1", len(r.build.dirs))
			}
			if !strings.HasPrefix(filepath.Base(r.build.dirs[0]), "enigma-diagnostics-") {
				t.Errorf("bundle dir %s lacks the enigma-diagnostics- prefix", r.build.dirs[0])
			}
			if _, err := os.Stat(r.build.dirs[0]); !os.IsNotExist(err) {
				t.Errorf("bundle dir %s still exists (%v)", r.build.dirs[0], err)
			}
			for _, p := range r.build.paths {
				if _, err := os.Stat(p); !os.IsNotExist(err) {
					t.Errorf("bundle %s still exists (%v)", p, err)
				}
			}
		})
	}
}
