package heartbeat

import (
	"context"
	"reflect"
	"testing"

	"EnigmaNetz/Enigma-Go-Sensor/internal/heartbeat/heartbeattest"
)

// An accepted heartbeat whose response carries a diagnostics request hands its ID to
// OnDiagnosticsRequest; a response without one, or a refused heartbeat, does not call it.
func TestHeartbeatDiagnosticsRequest_ReachesCallback(t *testing.T) {
	resetCounters()
	var got []string
	s, srv := newSender(t, testConfig(t), Options{OnDiagnosticsRequest: func(id string) { got = append(got, id) }})
	srv.Queue(
		heartbeattest.Reply{StatusCode: 200, Message: "ok", DiagnosticsRequestID: "req-1"},
		heartbeattest.Reply{StatusCode: 200, Message: "ok"},
		heartbeattest.Reply{StatusCode: 503, Message: "unverifiable", DiagnosticsRequestID: "req-2"},
		heartbeattest.Reply{StatusCode: 200, Message: "ok", DiagnosticsRequestID: "req-3"},
	)

	for i := 0; i < 4; i++ {
		_ = s.Send(context.Background())
	}

	if want := []string{"req-1", "req-3"}; !reflect.DeepEqual(got, want) {
		t.Errorf("OnDiagnosticsRequest got %v, want %v", got, want)
	}
}

// Without a callback, a diagnostics request in the response is ignored.
func TestHeartbeatDiagnosticsRequest_NoCallback(t *testing.T) {
	resetCounters()
	s, srv := newSender(t, testConfig(t), Options{})
	srv.Queue(heartbeattest.Reply{StatusCode: 200, Message: "ok", DiagnosticsRequestID: "req-1"})
	if err := s.Send(context.Background()); err != nil {
		t.Fatalf("Send = %v, want nil", err)
	}
}
