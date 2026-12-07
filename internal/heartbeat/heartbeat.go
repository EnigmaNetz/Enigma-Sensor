// Package heartbeat sends the sensor's health to the Publisher every minute (B1CF-2339) through
// SensorHealth.heartbeat (internal/api/health/sensor_health.proto): identity, input mode,
// whether the input saw traffic, error counts by category, the upload buffer's size, and the
// allowlisted config. It runs on its own goroutine and connection, so a slow or failing
// heartbeat never holds up capture, Zeek or uploads.
package heartbeat

import (
	"context"
	"errors"
	"fmt"
	"log"
	"math"
	"time"

	"google.golang.org/grpc"

	"EnigmaNetz/Enigma-Go-Sensor/config"
	"EnigmaNetz/Enigma-Go-Sensor/internal/api"
	"EnigmaNetz/Enigma-Go-Sensor/internal/api/health"
	"EnigmaNetz/Enigma-Go-Sensor/internal/healthcount"
	"EnigmaNetz/Enigma-Go-Sensor/internal/metadata"
)

const (
	// DefaultFirstDelay is how long after start the first heartbeat is sent.
	DefaultFirstDelay = 10 * time.Second
	// DefaultInterval is the time between heartbeats.
	DefaultInterval = 60 * time.Second
	// DefaultTimeout bounds one heartbeat RPC.
	DefaultTimeout = 15 * time.Second
)

// Input modes, as the proto names them.
const (
	InputCapture       = "capture"
	InputPcapIngest    = "pcap_ingest"
	InputAzureFlowLogs = "azure_flow_logs"
)

// processStart approximates the process start time for uptime_seconds.
var processStart = time.Now()

// Options sets the timings; a zero field takes its default.
type Options struct {
	FirstDelay time.Duration
	Interval   time.Duration
	Timeout    time.Duration
	// OnDiagnosticsRequest, when set, is called with the request ID of an accepted (200)
	// heartbeat whose response asks for a diagnostics bundle (B1CF-2344). The Publisher repeats
	// the request until it is served, so it can be called with the same ID on many heartbeats.
	// It must not block: it runs on the heartbeat goroutine.
	OnDiagnosticsRequest func(requestID string)
}

// Sender sends heartbeats until its context ends.
type Sender struct {
	cfg      *config.Config
	client   health.SensorHealthClient
	conn     *grpc.ClientConn
	identity metadata.SensorIdentity
	start    time.Time
	opts     Options
	accepted bool // a heartbeat has been accepted; logged once
}

// Enabled reports whether cfg can send heartbeats: they need the API server and key, as uploads
// do, but not enigma_api.upload.
func Enabled(cfg *config.Config) bool {
	return cfg.EnigmaAPI.Server != "" && cfg.EnigmaAPI.APIKey != ""
}

// New connects to the configured API server with the same TLS settings as uploads.
func New(cfg *config.Config, opts Options) (*Sender, error) {
	conn, err := api.Dial(cfg.EnigmaAPI.Server, cfg.EnigmaAPI.CACertFile)
	if err != nil {
		return nil, fmt.Errorf("heartbeat: %w", err)
	}
	return NewWithConn(cfg, conn, opts), nil
}

// NewWithConn sends heartbeats over conn, which the Sender closes when Run returns.
func NewWithConn(cfg *config.Config, conn *grpc.ClientConn, opts Options) *Sender {
	if opts.FirstDelay <= 0 {
		opts.FirstDelay = DefaultFirstDelay
	}
	if opts.Interval <= 0 {
		opts.Interval = DefaultInterval
	}
	if opts.Timeout <= 0 {
		opts.Timeout = DefaultTimeout
	}
	return &Sender{
		cfg:      cfg,
		client:   health.NewSensorHealthClient(conn),
		conn:     conn,
		identity: metadata.Identity(),
		start:    processStart,
		opts:     opts,
	}
}

// Run sends the first heartbeat after FirstDelay and then one every Interval until ctx ends.
// A failed heartbeat is logged and not retried; the next tick sends a new one. It returns an
// error wrapping api.ErrAPIGone when the Publisher answers 410 (the API key is invalid), which
// stops the sensor as an upload 410 does, and nil when ctx ends.
func (s *Sender) Run(ctx context.Context) error {
	defer func() { _ = s.conn.Close() }()
	timer := time.NewTimer(s.opts.FirstDelay)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-timer.C:
		}
		if err := s.Send(ctx); err != nil {
			if errors.Is(err, api.ErrAPIGone) {
				return err
			}
			if ctx.Err() != nil {
				return nil
			}
			log.Printf("[heartbeat] Heartbeat not sent, trying again in %v: %v", s.opts.Interval, err)
		}
		timer.Reset(s.opts.Interval)
	}
}

// Send sends one heartbeat. The counters are reset by subtracting what this heartbeat carried,
// and only once the Publisher accepted it, so a failed heartbeat loses nothing and anything
// counted while it was in flight goes in the next one.
func (s *Sender) Send(ctx context.Context) error {
	snap := healthcount.Take()
	req, err := s.request(snap)
	if err != nil {
		return err
	}
	rpcCtx, cancel := context.WithTimeout(ctx, s.opts.Timeout)
	defer cancel()
	resp, err := s.client.Heartbeat(rpcCtx, req)
	if err != nil {
		return fmt.Errorf("heartbeat RPC failed: %w", err)
	}
	switch resp.GetStatusCode() {
	case 200:
		healthcount.Subtract(snap)
		if !s.accepted {
			s.accepted = true
			log.Printf("[heartbeat] Heartbeat accepted; sending one every %v", s.opts.Interval)
		}
		if id := resp.GetDiagnosticsRequest().GetRequestId(); id != "" && s.opts.OnDiagnosticsRequest != nil {
			s.opts.OnDiagnosticsRequest(id)
		}
		return nil
	case 410:
		return fmt.Errorf("heartbeat returned 410 Gone: %s: %w", resp.GetMessage(), api.ErrAPIGone)
	default:
		return fmt.Errorf("heartbeat refused: %s (code: %d)", resp.GetMessage(), resp.GetStatusCode())
	}
}

// request builds the HeartbeatRequest for snap.
func (s *Sender) request(snap healthcount.Snapshot) (*health.HeartbeatRequest, error) {
	cfgJSON, err := ConfigJSON(s.cfg)
	if err != nil {
		return nil, err
	}
	files, bytes, err := api.BufferStats(s.cfg.Buffering.Dir)
	if err != nil {
		log.Printf("[heartbeat] Could not read the upload buffer, reporting it empty: %v", err)
	}
	uptime := time.Since(s.start)
	if uptime < 0 {
		uptime = 0
	}
	return &health.HeartbeatRequest{
		ApiKey:             s.cfg.EnigmaAPI.APIKey,
		MachineUuid:        s.identity.MachineID,
		NetworkId:          s.cfg.NetworkID,
		SensorVersion:      s.identity.SensorVersion,
		ZeekVersion:        s.identity.ZeekVersion,
		OsName:             s.identity.OSName,
		OsVersion:          s.identity.OSVersion,
		Architecture:       s.identity.Architecture,
		UptimeSeconds:      uint64(uptime / time.Second),
		InputMode:          InputMode(s.cfg),
		TrafficSeen:        snap.TrafficSeen(),
		ErrorCounts:        snap.ErrorCounts(),
		BufferedFiles:      uint32(min(int64(files), math.MaxUint32)), //nolint:gosec // G115: clamped to the uint32 range
		BufferedBytes:      uint64(max(bytes, 0)),                     //nolint:gosec // G115: not negative
		DiagnosticsAllowed: s.cfg.Diagnostics.AllowRemoteRequest,
		Config:             cfgJSON,
	}, nil
}

// InputMode names the sensor's input: live capture when it is on, otherwise PCAP ingest when
// enabled, otherwise Azure flow logs (config validation requires one of the three).
func InputMode(cfg *config.Config) string {
	switch {
	case cfg.CaptureEnabled():
		return InputCapture
	case cfg.PcapIngest.Enabled:
		return InputPcapIngest
	default:
		return InputAzureFlowLogs
	}
}
