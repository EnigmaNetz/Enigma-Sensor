// Package heartbeattest runs an in-process SensorHealth server for tests: it records every
// heartbeat and diagnostics upload and answers with the responses a test queues.
package heartbeattest

import (
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/test/bufconn"

	"EnigmaNetz/Enigma-Go-Sensor/internal/api/health"
)

// Reply is one queued answer: an RPC error, or a response with StatusCode. A heartbeat reply
// with DiagnosticsRequestID asks for a diagnostics bundle.
type Reply struct {
	StatusCode           int32
	Message              string
	Err                  error
	DiagnosticsRequestID string
	// AnswerAfterHeader (upload replies only) answers as soon as the header arrives, without
	// reading the data chunks, as the real Publisher does for 410/503/400
	// (Enigma-Publisher src/services/sensor-diagnostics.ts receiveUpload, B1CF-2343).
	AnswerAfterHeader bool
}

// Upload is one UploadDiagnostics stream as the server received it.
type Upload struct {
	RequestID  string
	APIKey     string
	ChunkSizes []int // size of each data chunk, in order
	Data       []byte
}

// Server records heartbeats and diagnostics uploads. With no reply queued it answers 200.
type Server struct {
	health.UnimplementedSensorHealthServer
	mu            sync.Mutex
	requests      []*health.HeartbeatRequest
	times         []time.Time
	replies       []Reply
	uploads       []Upload
	uploadReplies []Reply
	lis           *bufconn.Listener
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

// QueueUpload adds diagnostics upload replies, answered in order.
func (s *Server) QueueUpload(replies ...Reply) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.uploadReplies = append(s.uploadReplies, replies...)
}

// Uploads returns the diagnostics uploads received so far, failed ones included.
func (s *Server) Uploads() []Upload {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]Upload(nil), s.uploads...)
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
	resp := &health.HeartbeatResponse{Status: "status", StatusCode: reply.StatusCode, Message: reply.Message}
	if reply.DiagnosticsRequestID != "" {
		resp.DiagnosticsRequest = &health.DiagnosticsRequest{RequestId: reply.DiagnosticsRequestID}
	}
	return resp, nil
}

// UploadDiagnostics implements health.SensorHealthServer: it reads the whole stream, records it,
// then answers with the next queued upload reply.
func (s *Server) UploadDiagnostics(stream health.SensorHealth_UploadDiagnosticsServer) error {
	var up Upload
	for {
		chunk, err := stream.Recv()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return err
		}
		if h := chunk.GetHeader(); h != nil {
			up.RequestID, up.APIKey = h.GetRequestId(), h.GetApiKey()
			s.mu.Lock()
			early := len(s.uploadReplies) > 0 && s.uploadReplies[0].AnswerAfterHeader
			var reply Reply
			if early {
				reply = s.uploadReplies[0]
				s.uploadReplies = s.uploadReplies[1:]
				s.uploads = append(s.uploads, up)
			}
			s.mu.Unlock()
			if early {
				return answer(stream, reply)
			}
			continue
		}
		up.ChunkSizes = append(up.ChunkSizes, len(chunk.GetData()))
		up.Data = append(up.Data, chunk.GetData()...)
	}
	s.mu.Lock()
	s.uploads = append(s.uploads, up)
	reply := Reply{StatusCode: 200, Message: "Diagnostics bundle stored"}
	if len(s.uploadReplies) > 0 {
		reply = s.uploadReplies[0]
		s.uploadReplies = s.uploadReplies[1:]
	}
	s.mu.Unlock()
	return answer(stream, reply)
}

func answer(stream health.SensorHealth_UploadDiagnosticsServer, reply Reply) error {
	if reply.Err != nil {
		return reply.Err
	}
	status := "success"
	if reply.StatusCode != 200 {
		status = "error"
	}
	return stream.SendAndClose(&health.UploadDiagnosticsResponse{Status: status, StatusCode: reply.StatusCode, Message: reply.Message})
}
