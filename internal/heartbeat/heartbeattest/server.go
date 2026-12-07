// Package heartbeattest runs an in-process SensorHealth server for tests: it records every
// heartbeat and answers with the responses a test queues.
package heartbeattest

import (
	"context"
	"net"
	"sync"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/test/bufconn"

	"EnigmaNetz/Enigma-Go-Sensor/internal/api/health"
)

// Reply is one queued answer: an RPC error, or a response with StatusCode.
type Reply struct {
	StatusCode int32
	Message    string
	Err        error
}

// Server records heartbeats. With no reply queued it answers 200.
type Server struct {
	health.UnimplementedSensorHealthServer
	mu       sync.Mutex
	requests []*health.HeartbeatRequest
	times    []time.Time
	replies  []Reply
	lis      *bufconn.Listener
}

// Start runs a Server until the test ends.
func Start(t *testing.T) *Server {
	t.Helper()
	s := &Server{lis: bufconn.Listen(1 << 20)}
	gs := grpc.NewServer()
	health.RegisterSensorHealthServer(gs, s)
	go func() { _ = gs.Serve(s.lis) }()
	t.Cleanup(gs.Stop)
	return s
}

// Conn returns a new client connection to the server.
func (s *Server) Conn(t *testing.T) *grpc.ClientConn {
	t.Helper()
	conn, err := grpc.NewClient("passthrough:///heartbeat",
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) { return s.lis.DialContext(ctx) }),
		grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatalf("heartbeat test client: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return conn
}

// Queue adds replies, answered in order.
func (s *Server) Queue(replies ...Reply) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.replies = append(s.replies, replies...)
}

// Requests returns the heartbeats received so far.
func (s *Server) Requests() []*health.HeartbeatRequest {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]*health.HeartbeatRequest(nil), s.requests...)
}

// Times returns when each heartbeat arrived.
func (s *Server) Times() []time.Time {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]time.Time(nil), s.times...)
}

// Heartbeat implements health.SensorHealthServer.
func (s *Server) Heartbeat(_ context.Context, req *health.HeartbeatRequest) (*health.HeartbeatResponse, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.requests = append(s.requests, req)
	s.times = append(s.times, time.Now())
	reply := Reply{StatusCode: 200, Message: "ok"}
	if len(s.replies) > 0 {
		reply = s.replies[0]
		s.replies = s.replies[1:]
	}
	if reply.Err != nil {
		return nil, reply.Err
	}
	return &health.HeartbeatResponse{Status: "status", StatusCode: reply.StatusCode, Message: reply.Message}, nil
}
