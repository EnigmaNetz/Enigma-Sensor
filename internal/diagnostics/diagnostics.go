// Package diagnostics serves a remote diagnostics request (B1CF-2344). When a heartbeat response
// asks for a bundle and diagnostics.allow_remote_request is on, Handler builds the collect-logs
// bundle without captures or Zeek output (always a .zip) on its own goroutine and streams it
// through SensorHealth.UploadDiagnostics in 1 MiB chunks, retrying a failed upload up to 3 times.
// Each request ID is served once per process, one bundle at a time, and the bundle is deleted
// whatever the outcome. Every failure counts in the heartbeat's diagnostics error count.
package diagnostics

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"sync"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"EnigmaNetz/Enigma-Go-Sensor/config"
	"EnigmaNetz/Enigma-Go-Sensor/internal/api"
	"EnigmaNetz/Enigma-Go-Sensor/internal/api/health"
	collect_logs "EnigmaNetz/Enigma-Go-Sensor/internal/collect_logs"
	"EnigmaNetz/Enigma-Go-Sensor/internal/healthcount"
)

const (
	// MaxBundleBytes is the largest bundle the Publisher accepts; a larger one is not sent.
	MaxBundleBytes = 100 * 1024 * 1024
	// ChunkBytes is the size of each data chunk; the last one may be shorter.
	ChunkBytes = 1024 * 1024
	// DefaultAttemptTimeout bounds one upload attempt. Like the records upload, it is under
	// Cloud Run's 300 s request timeout so the client's deadline, not the server's, fires.
	DefaultAttemptTimeout = 4*time.Minute + 30*time.Second
)

// DefaultRetryWaits are the waits before each retry of a failed upload: 4 attempts at most.
var DefaultRetryWaits = []time.Duration{30 * time.Second, 60 * time.Second, 120 * time.Second}

// Options sets the handler's seams; a zero field takes its default.
type Options struct {
	// Build writes the bundle into dir and returns its path. Default: the collect-logs remote
	// bundle.
	Build func(dir string) (path string, err error)
	// Sleep waits d or until ctx ends, returning ctx's error then. Default: a real timer.
	Sleep func(ctx context.Context, d time.Duration) error
	// RetryWaits are the waits before each retry. Default: DefaultRetryWaits.
	RetryWaits []time.Duration
	// AttemptTimeout bounds one upload attempt. Default: DefaultAttemptTimeout.
	AttemptTimeout time.Duration
	// OnAPIGone is called when the Publisher answers 410 (the API key is invalid), with an
	// error wrapping api.ErrAPIGone.
	OnAPIGone func(error)
}

// Handler serves diagnostics requests. Its methods are safe for concurrent use.
type Handler struct {
	cfg    *config.Config
	client health.SensorHealthClient
	conn   *grpc.ClientConn // owned when built by New; closed by Close
	opts   Options

	mu      sync.Mutex
	handled map[string]bool
	busy    bool
	wg      sync.WaitGroup
}

// New connects to the configured API server with the same TLS settings as uploads.
func New(cfg *config.Config, opts Options) (*Handler, error) {
	conn, err := api.Dial(cfg.EnigmaAPI.Server, cfg.EnigmaAPI.CACertFile)
	if err != nil {
		return nil, fmt.Errorf("diagnostics: %w", err)
	}
	h := NewWithClient(cfg, health.NewSensorHealthClient(conn), opts)
	h.conn = conn
	return h, nil
}

// NewWithClient serves requests through client.
func NewWithClient(cfg *config.Config, client health.SensorHealthClient, opts Options) *Handler {
	if opts.Build == nil {
		opts.Build = buildRemoteBundle
	}
	if opts.Sleep == nil {
		opts.Sleep = sleep
	}
	if opts.RetryWaits == nil {
		opts.RetryWaits = DefaultRetryWaits
	}
	if opts.AttemptTimeout <= 0 {
		opts.AttemptTimeout = DefaultAttemptTimeout
	}
	return &Handler{cfg: cfg, client: client, opts: opts, handled: map[string]bool{}}
}

// Close closes the connection New opened. Call it after Wait.
func (h *Handler) Close() error {
	if h.conn == nil {
		return nil
	}
	return h.conn.Close()
}

// Handle serves the diagnostics request requestID without blocking: the bundle is built and
// uploaded on a background goroutine that stops when ctx ends. An ID already handled is ignored.
// With diagnostics.allow_remote_request off it logs the request once and does nothing else.
// While a bundle is in progress a new ID is ignored but not remembered, so the Publisher's
// next heartbeat answer, which repeats it, picks it up.
func (h *Handler) Handle(ctx context.Context, requestID string) {
	if requestID == "" || ctx.Err() != nil {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.handled[requestID] {
		return
	}
	if !h.cfg.Diagnostics.AllowRemoteRequest {
		h.handled[requestID] = true
		log.Printf("[diagnostics] Diagnostics bundle requested (request %s) but diagnostics.allow_remote_request is false; not sending it", requestID)
		return
	}
	if h.busy {
		return
	}
	h.handled[requestID] = true
	h.busy = true
	h.wg.Add(1)
	go h.serve(ctx, requestID)
}

// Wait waits for the bundle in progress, if any. Call it once no more Handle calls can start
// one (the WaitGroup rule); after ctx ends the upload stops promptly.
func (h *Handler) Wait() {
	h.wg.Wait()
}

func (h *Handler) serve(ctx context.Context, requestID string) {
	defer func() {
		h.mu.Lock()
		h.busy = false
		h.mu.Unlock()
		h.wg.Done()
	}()
	log.Printf("[diagnostics] Diagnostics bundle requested (request %s); building it", requestID)

	dir, err := os.MkdirTemp("", "enigma-diagnostics-")
	if err != nil {
		healthcount.Inc(healthcount.Diagnostics)
		log.Printf("[diagnostics] Diagnostics bundle not built (request %s): %v", requestID, err)
		return
	}
	defer func() { _ = os.RemoveAll(dir) }()

	path, err := h.opts.Build(dir)
	if err != nil {
		healthcount.Inc(healthcount.Diagnostics)
		log.Printf("[diagnostics] Diagnostics bundle not built (request %s): %v", requestID, err)
		return
	}
	info, err := os.Stat(path)
	if err != nil {
		healthcount.Inc(healthcount.Diagnostics)
		log.Printf("[diagnostics] Diagnostics bundle not readable (request %s): %v", requestID, err)
		return
	}
	if info.Size() > MaxBundleBytes {
		healthcount.Inc(healthcount.Diagnostics)
		log.Printf("[diagnostics] Diagnostics bundle too large to send (request %s): %d bytes, limit %d bytes", requestID, info.Size(), MaxBundleBytes)
		return
	}
	h.upload(ctx, requestID, path, info.Size())
}

// upload sends the bundle, retrying a retryable failure after each of RetryWaits.
func (h *Handler) upload(ctx context.Context, requestID, path string, size int64) {
	attempts := len(h.opts.RetryWaits) + 1
	for attempt := 1; ; attempt++ {
		if attempt > 1 {
			if err := h.opts.Sleep(ctx, h.opts.RetryWaits[attempt-2]); err != nil {
				log.Printf("[diagnostics] Diagnostics upload stopped (request %s): the sensor is shutting down", requestID)
				return
			}
		}
		err := h.send(ctx, requestID, path)
		if err == nil {
			log.Printf("[diagnostics] Diagnostics bundle sent (request %s, %d bytes)", requestID, size)
			return
		}
		if ctx.Err() != nil {
			// Cut short by shutdown: not a failure
			log.Printf("[diagnostics] Diagnostics upload stopped (request %s): the sensor is shutting down", requestID)
			return
		}
		healthcount.Inc(healthcount.Diagnostics)
		if reason, final := finalReason(err); final {
			log.Printf("[diagnostics] Diagnostics upload failed (request %s): %s; not retrying: %v", requestID, reason, err)
			if errors.Is(err, api.ErrAPIGone) && h.opts.OnAPIGone != nil {
				h.opts.OnAPIGone(err)
			}
			return
		}
		if attempt >= attempts {
			log.Printf("[diagnostics] Diagnostics upload failed (request %s) after %d attempts; giving up: %v", requestID, attempt, err)
			return
		}
		log.Printf("[diagnostics] Diagnostics upload attempt %d of %d failed (request %s), trying again in %v: %v",
			attempt, attempts, requestID, h.opts.RetryWaits[attempt-1], err)
	}
}

// errRefused is a 400 answer: the Publisher refused the request itself.
var errRefused = errors.New("diagnostics upload refused")

// finalReason reports whether err must not be retried, with why. The answers mirror
// Enigma-Publisher src/services/sensor-diagnostics.ts (B1CF-2343).
func finalReason(err error) (string, bool) {
	switch {
	case errors.Is(err, api.ErrAPIGone):
		return "the API key is invalid or revoked", true
	case errors.Is(err, errRefused):
		return "the Publisher refused the request", true
	}
	switch status.Code(err) {
	case codes.FailedPrecondition:
		return "the Publisher has no matching request (already fulfilled or withdrawn)", true
	case codes.ResourceExhausted:
		return "the bundle is over the Publisher's size limit", true
	case codes.InvalidArgument:
		return "the Publisher rejected the upload as invalid", true
	case codes.Unimplemented:
		return "the Publisher does not support diagnostics uploads; it needs the B1CF-2343 upgrade", true
	}
	return "", false
}

// send makes one upload attempt: the header, then the bundle in ChunkBytes chunks.
func (h *Handler) send(ctx context.Context, requestID, path string) error {
	f, err := os.Open(filepath.Clean(path))
	if err != nil {
		return fmt.Errorf("open bundle: %w", err)
	}
	defer func() { _ = f.Close() }()

	rpcCtx, cancel := context.WithTimeout(ctx, h.opts.AttemptTimeout)
	defer cancel()
	stream, err := h.client.UploadDiagnostics(rpcCtx)
	if err != nil {
		return fmt.Errorf("gRPC call failed: %w", err)
	}
	header := &health.DiagnosticsChunk{Chunk: &health.DiagnosticsChunk_Header{Header: &health.DiagnosticsHeader{
		RequestId: requestID,
		ApiKey:    h.cfg.EnigmaAPI.APIKey,
	}}}
	if err := stream.Send(header); err != nil {
		return streamError(stream, err)
	}
	// Send serializes the message before it returns, so the buffer can be reused.
	buf := make([]byte, ChunkBytes)
	for {
		n, readErr := io.ReadFull(f, buf)
		if n > 0 {
			if err := stream.Send(&health.DiagnosticsChunk{Chunk: &health.DiagnosticsChunk_Data{Data: buf[:n]}}); err != nil {
				return streamError(stream, err)
			}
		}
		if errors.Is(readErr, io.EOF) || errors.Is(readErr, io.ErrUnexpectedEOF) {
			break
		}
		if readErr != nil {
			return fmt.Errorf("read bundle: %w", readErr)
		}
	}
	resp, err := stream.CloseAndRecv()
	if err != nil {
		return fmt.Errorf("gRPC call failed: %w", err)
	}
	return responseError(resp)
}

// responseError classifies the Publisher's answer body: nil on 200, otherwise an error
// finalReason can tell apart. The Publisher answers 410/503/400 right after the header
// without reading the data chunks (Enigma-Publisher src/services/sensor-diagnostics.ts,
// B1CF-2343), so this runs on both the CloseAndRecv path and the early-EOF path.
func responseError(resp *health.UploadDiagnosticsResponse) error {
	switch code := resp.GetStatusCode(); code {
	case 200:
		return nil
	case 410:
		return fmt.Errorf("diagnostics upload returned 410 Gone: %s: %w", resp.GetMessage(), api.ErrAPIGone)
	case 400:
		return fmt.Errorf("%w: %s (code: 400)", errRefused, resp.GetMessage())
	default:
		return fmt.Errorf("diagnostics upload failed: %s (code: %d)", resp.GetMessage(), code)
	}
}

// streamError returns the server's answer when Send failed because the stream ended (io.EOF):
// the server may have replied early, so the body or status is recovered with CloseAndRecv.
func streamError(stream grpc.ClientStreamingClient[health.DiagnosticsChunk, health.UploadDiagnosticsResponse], sendErr error) error {
	if errors.Is(sendErr, io.EOF) {
		resp, err := stream.CloseAndRecv()
		if err != nil {
			return fmt.Errorf("gRPC call failed: %w", err)
		}
		return responseError(resp)
	}
	return fmt.Errorf("gRPC send failed: %w", sendErr)
}

// buildRemoteBundle writes the collect-logs remote bundle into dir.
func buildRemoteBundle(dir string) (string, error) {
	path := filepath.Join(dir, "enigma-diagnostics"+collect_logs.RemoteBundleExt)
	if _, err := collect_logs.CollectRemoteBundle(path); err != nil {
		return "", err
	}
	return path, nil
}

// sleep waits d or until ctx ends.
func sleep(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}
