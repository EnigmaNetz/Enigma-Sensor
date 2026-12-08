package heartbeat

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"EnigmaNetz/Enigma-Go-Sensor/config"
	"EnigmaNetz/Enigma-Go-Sensor/internal/api"
	"EnigmaNetz/Enigma-Go-Sensor/internal/healthcount"
	"EnigmaNetz/Enigma-Go-Sensor/internal/heartbeat/heartbeattest"
	"EnigmaNetz/Enigma-Go-Sensor/internal/metadata"
)

// These tests use the process-wide counters, so none of them runs in parallel.

func resetCounters() { healthcount.Subtract(healthcount.Take()) }

func testConfig(t *testing.T) *config.Config {
	t.Helper()
	cfg := &config.Config{NetworkID: "net-1"}
	cfg.EnigmaAPI.Server = "publisher.example:443"
	cfg.EnigmaAPI.APIKey = "key-for-test"
	cfg.EnigmaAPI.Upload = true
	cfg.Buffering.Dir = t.TempDir()
	cfg.Capture.WindowSeconds = 60
	return cfg
}

func newSender(t *testing.T, cfg *config.Config, opts Options) (*Sender, *heartbeattest.Server) {
	t.Helper()
	srv := heartbeattest.Start(t)
	return NewWithConn(cfg, srv.Conn(t), opts), srv
}

// syncBuffer is a log destination safe to read while Run logs from another goroutine.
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
	prev := log.Writer()
	log.SetOutput(buf)
	t.Cleanup(func() { log.SetOutput(prev) })
	return buf
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestHeartbeat_Fields(t *testing.T) {
	off := false
	cases := []struct {
		name  string
		setup func(*config.Config)
		mode  string
	}{
		{"capture", func(*config.Config) {}, InputCapture},
		{"pcap_ingest", func(c *config.Config) { c.Capture.Enabled = &off; c.PcapIngest.Enabled = true }, InputPcapIngest},
		{"azure_flow_logs", func(c *config.Config) { c.Capture.Enabled = &off; c.AzureFlowLogs.Enabled = true }, InputAzureFlowLogs},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			resetCounters()
			cfg := testConfig(t)
			cfg.Diagnostics.AllowRemoteRequest = true
			tc.setup(cfg)
			// Two buffered payloads (one typed, one legacy) and a partial write that is not counted.
			for name, size := range map[string]int{"buf_1_1.rec": 100, "buf_2_2.bin": 50, "buf_3_3.rec.tmp": 999} {
				if err := os.WriteFile(filepath.Join(cfg.Buffering.Dir, name), make([]byte, size), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			s, srv := newSender(t, cfg, Options{})
			s.start = time.Now().Add(-90 * time.Second)

			if err := s.Send(context.Background()); err != nil {
				t.Fatalf("Send: %v", err)
			}
			reqs := srv.Requests()
			if len(reqs) != 1 {
				t.Fatalf("got %d heartbeats, want 1", len(reqs))
			}
			req := reqs[0]
			id := metadata.Identity()
			wantCfg, err := ConfigJSON(cfg)
			if err != nil {
				t.Fatal(err)
			}
			checks := []struct {
				field     string
				got, want any
			}{
				{"api_key", req.GetApiKey(), "key-for-test"},
				{"machine_uuid", req.GetMachineUuid(), metadata.GenerateMetadata("x", "")["machine_id"]},
				{"network_id", req.GetNetworkId(), "net-1"},
				{"sensor_version", req.GetSensorVersion(), id.SensorVersion},
				{"zeek_version", req.GetZeekVersion(), id.ZeekVersion},
				{"os_name", req.GetOsName(), id.OSName},
				{"os_version", req.GetOsVersion(), id.OSVersion},
				{"architecture", req.GetArchitecture(), id.Architecture},
				{"input_mode", req.GetInputMode(), tc.mode},
				{"traffic_seen", req.GetTrafficSeen(), false},
				{"buffered_files", req.GetBufferedFiles(), uint32(2)},
				{"buffered_bytes", req.GetBufferedBytes(), uint64(150)},
				{"diagnostics_allowed", req.GetDiagnosticsAllowed(), true},
				{"config", req.GetConfig(), wantCfg},
			}
			for _, c := range checks {
				if c.got != c.want {
					t.Errorf("%s = %v, want %v", c.field, c.got, c.want)
				}
			}
			if req.GetMachineUuid() == "" || req.GetSensorVersion() == "" {
				t.Error("machine_uuid and sensor_version must be set")
			}
			if up := req.GetUptimeSeconds(); up < 90 || up > 95 {
				t.Errorf("uptime_seconds = %d, want about 90", up)
			}
			wantCounts := map[string]uint32{"capture": 0, "zeek": 0, "upload": 0, "buffer": 0, "diagnostics": 0}
			if !reflect.DeepEqual(req.GetErrorCounts(), wantCounts) {
				t.Errorf("error_counts = %v, want %v", req.GetErrorCounts(), wantCounts)
			}
			if strings.Contains(req.GetConfig(), "key-for-test") || strings.Contains(req.GetConfig(), "publisher.example") {
				t.Errorf("config carries the API key or server: %s", req.GetConfig())
			}
		})
	}
}

func TestHeartbeat_BufferDirMissingReportsEmpty(t *testing.T) {
	resetCounters()
	cfg := testConfig(t)
	cfg.Buffering.Dir = filepath.Join(cfg.Buffering.Dir, "not-created")
	s, srv := newSender(t, cfg, Options{})
	if err := s.Send(context.Background()); err != nil {
		t.Fatalf("Send: %v", err)
	}
	req := srv.Requests()[0]
	if req.GetBufferedFiles() != 0 || req.GetBufferedBytes() != 0 {
		t.Errorf("buffered = %d files, %d bytes; want 0, 0", req.GetBufferedFiles(), req.GetBufferedBytes())
	}
}

// leaf is one settable config field, named by its JSON path.
type leaf struct {
	key string
	v   reflect.Value
}

func configLeaves(v reflect.Value, prefix string) []leaf {
	var out []leaf
	t := v.Type()
	for i := 0; i < t.NumField(); i++ {
		f := t.Field(i)
		tag := strings.Split(f.Tag.Get("json"), ",")[0]
		if tag == "" || tag == "-" {
			continue
		}
		key := tag
		if prefix != "" {
			key = prefix + "." + tag
		}
		fv := v.Field(i)
		if f.Type.Kind() == reflect.Struct {
			out = append(out, configLeaves(fv, key)...)
			continue
		}
		out = append(out, leaf{key: key, v: fv})
	}
	return out
}

// markedConfig sets every config field to a value unique to it, and returns the JSON value each
// field should have if it were sent.
func markedConfig(t *testing.T) (*config.Config, map[string]any) {
	t.Helper()
	cfg := &config.Config{}
	want := map[string]any{}
	for i, l := range configLeaves(reflect.ValueOf(cfg).Elem(), "") {
		n := i + 1
		target := l.v
		if target.Kind() == reflect.Pointer {
			target.Set(reflect.New(target.Type().Elem()))
			target = target.Elem()
		}
		switch target.Kind() {
		case reflect.String:
			target.SetString("marker-" + l.key)
			want[l.key] = "marker-" + l.key
		case reflect.Int, reflect.Int64:
			target.SetInt(int64(1000 + n))
			want[l.key] = float64(1000 + n)
		case reflect.Float64:
			target.SetFloat(float64(n) + 0.5)
			want[l.key] = float64(n) + 0.5
		case reflect.Bool:
			target.SetBool(true)
			want[l.key] = true
		default:
			t.Fatalf("config field %s has unsupported kind %s", l.key, target.Kind())
		}
	}
	return cfg, want
}

func flatten(m map[string]any, prefix string, out map[string]any) {
	for k, v := range m {
		key := k
		if prefix != "" {
			key = prefix + "." + k
		}
		if sub, ok := v.(map[string]any); ok {
			flatten(sub, key, out)
			continue
		}
		out[key] = v
	}
}

func TestConfigJSON_Allowlist(t *testing.T) {
	cfg, all := markedConfig(t)
	js, err := ConfigJSON(cfg)
	if err != nil {
		t.Fatal(err)
	}
	var decoded map[string]any
	if err := json.Unmarshal([]byte(js), &decoded); err != nil {
		t.Fatalf("config is not JSON: %v", err)
	}
	got := map[string]any{}
	flatten(decoded, "", got)

	// The Epic's allowlist is pinned here, not read from sentConfigKeys, so sending any other
	// key fails until this list is edited too.
	want := map[string]any{}
	for _, k := range epicAllowlist {
		want[k] = all[k]
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("config JSON =\n%v\nwant exactly the Epic's allowlist\n%v", got, want)
	}
	if a, b := sortedCopy(sentConfigKeys), sortedCopy(epicAllowlist); !reflect.DeepEqual(a, b) {
		t.Errorf("sentConfigKeys = %v, want the Epic's allowlist %v", a, b)
	}

	// No never-sent value may appear under any name: strings anywhere in the JSON, numbers as
	// any sent value. (Bools have no unique marker; the exact key check above covers them.)
	for _, k := range neverSentConfigKeys {
		switch v := all[k].(type) {
		case string:
			if strings.Contains(js, v) {
				t.Errorf("config JSON carries %s", k)
			}
		case float64:
			for sk, sv := range got {
				if sv == v {
					t.Errorf("config JSON carries %s as %s", k, sk)
				}
			}
		}
	}

	// Unset retention_hours is sent as null, so the Publisher can tell it from 0.
	cfg.Capture.RetentionHours = nil
	js, err = ConfigJSON(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(js, `"retention_hours":null`) {
		t.Errorf("unset retention_hours not sent as null: %s", js)
	}
}

// epicAllowlist is the Epic B1CF-2337 list of config settings a heartbeat may carry.
var epicAllowlist = []string{
	"network_id",
	"logging.max_size_mb",
	"logging.log_retention_days",
	"logging.max_backups",
	"capture.window_seconds",
	"capture.loop",
	"capture.interface",
	"capture.retention_hours",
	"enigma_api.upload",
	"buffering.max_age_hours",
	"zeek.sampling_percentage",
	"pcap_ingest.enabled",
	"pcap_ingest.poll_interval_seconds",
	"pcap_ingest.file_stable_seconds",
	"azure_flow_logs.enabled",
	"azure_flow_logs.poll_interval_seconds",
	"diagnostics.allow_remote_request",
}

func sortedCopy(s []string) []string {
	c := append([]string(nil), s...)
	sort.Strings(c)
	return c
}

// TestConfigJSON_RealisticSecretsNeverSent sets the sensitive settings to realistic values and
// checks none of them reaches the config JSON.
func TestConfigJSON_RealisticSecretsNeverSent(t *testing.T) {
	cfg := &config.Config{}
	cfg.EnigmaAPI.APIKey = "ek_live_3f9a7c21d84b"
	cfg.EnigmaAPI.Server = "api.example.test:443"
	cfg.EnigmaAPI.CACertFile = "/etc/enigma/ca.pem"
	cfg.Logging.File = "/var/log/enigma/sensor.log"
	cfg.Capture.OutputDir = "/var/lib/enigma/captures"
	cfg.Buffering.Dir = "/var/lib/enigma/buffer"
	cfg.Zeek.Path = "/opt/zeek/bin/zeek"
	cfg.Zeek.ExcludedSubnets = "10.20.0.0/16,192.168.77.0/24"
	cfg.PcapIngest.WatchDir = "/srv/pcap-drop"
	cfg.AzureFlowLogs.StorageAccount = "contosoflowlogs"
	cfg.AzureFlowLogs.Container = "insights-logs-flowlogflowevent"
	cfg.AzureFlowLogs.BlobEndpoint = "https://contosoflowlogs.blob.core.windows.net"
	cfg.AzureFlowLogs.ManagedIdentityClientID = "6c1d2e3f-0000-4a5b-9c8d-112233445566"
	cfg.AzureFlowLogs.VNetCIDRs = "172.31.0.0/16"
	cfg.AzureFlowLogs.StateFile = "/var/lib/enigma/flowlogs.state"
	js, err := ConfigJSON(cfg)
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range []string{"ek_live_3f9a7c21d84b", "api.example.test", "/etc/enigma", "/var/log/enigma",
		"/var/lib/enigma", "/opt/zeek", "10.20.0.0", "192.168.77.0", "/srv/pcap-drop", "contosoflowlogs",
		"insights-logs", "6c1d2e3f", "172.31.0.0"} {
		if strings.Contains(js, v) {
			t.Errorf("config JSON carries %q: %s", v, js)
		}
	}
}

func TestConfigJSON_EveryFieldClassified(t *testing.T) {
	seen := map[string]int{}
	for _, k := range sentConfigKeys {
		seen[k]++
	}
	for _, k := range neverSentConfigKeys {
		seen[k]++
	}
	fields := map[string]bool{}
	for _, l := range configLeaves(reflect.ValueOf(config.Config{}), "") {
		fields[l.key] = true
		switch seen[l.key] {
		case 0:
			t.Errorf("config field %s is in neither sentConfigKeys nor neverSentConfigKeys", l.key)
		case 1:
		default:
			t.Errorf("config field %s is listed %d times", l.key, seen[l.key])
		}
	}
	var stale []string
	for k := range seen {
		if !fields[k] {
			stale = append(stale, k)
		}
	}
	sort.Strings(stale)
	if len(stale) > 0 {
		t.Errorf("listed keys that are not config fields: %v", stale)
	}
}

func TestHeartbeat_ErrorCountResetOnlyAfterAccepted(t *testing.T) {
	resetCounters()
	s, srv := newSender(t, testConfig(t), Options{})
	healthcount.Inc(healthcount.Zeek)
	healthcount.Inc(healthcount.Zeek)
	healthcount.Inc(healthcount.Upload)

	srv.Queue(heartbeattest.Reply{StatusCode: 500, Message: "busy"})
	if err := s.Send(context.Background()); err == nil {
		t.Fatal("Send succeeded on a 500")
	}
	healthcount.Inc(healthcount.Zeek)
	if err := s.Send(context.Background()); err != nil {
		t.Fatalf("Send: %v", err)
	}
	reqs := srv.Requests()
	first, second := reqs[0].GetErrorCounts(), reqs[1].GetErrorCounts()
	if first["zeek"] != 2 || first["upload"] != 1 {
		t.Errorf("first heartbeat counts = %v, want zeek 2, upload 1", first)
	}
	if second["zeek"] != 3 || second["upload"] != 1 || second["capture"] != 0 || second["diagnostics"] != 0 {
		t.Errorf("second heartbeat counts = %v, want zeek 3, upload 1 (kept after the refused heartbeat)", second)
	}
	snap := healthcount.Take()
	if snap.Count(healthcount.Zeek) != 0 || snap.Count(healthcount.Upload) != 0 {
		t.Errorf("counters not reset after an accepted heartbeat: %v", snap.ErrorCounts())
	}
}

func TestHeartbeat_TrafficSeenResetAfterAccepted(t *testing.T) {
	resetCounters()
	s, srv := newSender(t, testConfig(t), Options{})
	healthcount.MarkTraffic()
	srv.Queue(heartbeattest.Reply{Err: status.Error(codes.Unavailable, "down")})
	if err := s.Send(context.Background()); err == nil {
		t.Fatal("Send succeeded on an RPC error")
	}
	for i := 0; i < 2; i++ {
		if err := s.Send(context.Background()); err != nil {
			t.Fatalf("Send: %v", err)
		}
	}
	reqs := srv.Requests()
	got := []bool{reqs[0].GetTrafficSeen(), reqs[1].GetTrafficSeen(), reqs[2].GetTrafficSeen()}
	if want := []bool{true, true, false}; !reflect.DeepEqual(got, want) {
		t.Errorf("traffic_seen per heartbeat = %v, want %v", got, want)
	}
}

func TestHeartbeat_HeartbeatAPIGoneStopsRun(t *testing.T) {
	resetCounters()
	s, srv := newSender(t, testConfig(t), Options{FirstDelay: time.Millisecond, Interval: 20 * time.Millisecond})
	srv.Queue(heartbeattest.Reply{StatusCode: 410, Message: "invalid key"})
	done := make(chan error, 1)
	go func() { done <- s.Run(context.Background()) }()
	select {
	case err := <-done:
		if !errors.Is(err, api.ErrAPIGone) {
			t.Fatalf("Run = %v, want an error wrapping api.ErrAPIGone", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not return after a 410")
	}
	time.Sleep(60 * time.Millisecond)
	if n := len(srv.Requests()); n != 1 {
		t.Errorf("got %d heartbeats, want 1 (none after the 410)", n)
	}
}

func TestHeartbeat_HeartbeatFailureLoggedNotRetried(t *testing.T) {
	resetCounters()
	logs := captureLog(t)
	const interval = 150 * time.Millisecond
	s, srv := newSender(t, testConfig(t), Options{FirstDelay: time.Millisecond, Interval: interval})
	srv.Queue(
		heartbeattest.Reply{Err: status.Error(codes.Unavailable, "down")},
		heartbeattest.Reply{StatusCode: 500, Message: "busy"},
	)
	healthcount.Inc(healthcount.Buffer)

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- s.Run(ctx) }()
	waitFor(t, "three heartbeats", func() bool { return len(srv.Requests()) >= 3 })
	// The server records the third heartbeat before the sender reads the answer and logs it, so
	// cancelling now could end Run before "Heartbeat accepted" is written.
	waitFor(t, `"Heartbeat accepted" in the log after the third heartbeat`, func() bool {
		return strings.Contains(logs.String(), "Heartbeat accepted")
	})
	cancel()
	if err := <-done; err != nil {
		t.Fatalf("Run = %v, want nil when the context ends", err)
	}

	times := srv.Times()
	for i := 1; i < 3; i++ {
		if gap := times[i].Sub(times[i-1]); gap < interval-10*time.Millisecond {
			t.Errorf("heartbeat %d came %v after the failed one, want a full interval (%v): failures are not retried", i+1, gap, interval)
		}
	}
	out := logs.String()
	if n := strings.Count(out, "[heartbeat] Heartbeat not sent"); n != 2 {
		t.Errorf("logged %d failures, want 2:\n%s", n, out)
	}
	if strings.Contains(out, "key-for-test") {
		t.Error("log carries the API key")
	}
	if !strings.Contains(out, "Heartbeat accepted") {
		t.Errorf("accepted heartbeat not logged:\n%s", out)
	}
	if got := srv.Requests()[2].GetErrorCounts()["buffer"]; got != 1 {
		t.Errorf("third heartbeat buffer count = %d, want 1 (kept through the failures)", got)
	}
}
