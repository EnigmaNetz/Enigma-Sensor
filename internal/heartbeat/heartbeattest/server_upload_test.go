package heartbeattest

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"EnigmaNetz/Enigma-Go-Sensor/internal/api/health"
)

// upload streams a header and the given data chunks, then returns the server's answer.
func upload(t *testing.T, c health.SensorHealthClient, requestID string, chunks ...[]byte) (*health.UploadDiagnosticsResponse, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	stream, err := c.UploadDiagnostics(ctx)
	require.NoError(t, err)
	header := &health.DiagnosticsHeader{RequestId: requestID, ApiKey: "key-" + requestID}
	require.NoError(t, stream.Send(&health.DiagnosticsChunk{Chunk: &health.DiagnosticsChunk_Header{Header: header}}))
	for _, data := range chunks {
		// After an early answer the server stops reading, so a send may fail; the answer
		// comes from CloseAndRecv.
		if err := stream.Send(&health.DiagnosticsChunk{Chunk: &health.DiagnosticsChunk_Data{Data: data}}); err != nil {
			break
		}
	}
	return stream.CloseAndRecv()
}

func TestServer_HeartbeatReplyCanAskForDiagnostics(t *testing.T) {
	srv := Start(t)
	c := health.NewSensorHealthClient(srv.Conn(t))
	srv.Queue(Reply{StatusCode: 200, Message: "ok", DiagnosticsRequestID: "req-1"})

	resp, err := send(t, c, "m1")
	require.NoError(t, err)
	assert.Equal(t, "req-1", resp.GetDiagnosticsRequest().GetRequestId())

	resp, err = send(t, c, "m1")
	require.NoError(t, err)
	assert.Nil(t, resp.GetDiagnosticsRequest(), "only the queued reply asks for a bundle")
}

func TestServer_StoresAWholeUploadAndAnswersOK(t *testing.T) {
	srv := Start(t)
	c := health.NewSensorHealthClient(srv.Conn(t))

	resp, err := upload(t, c, "req-1", []byte("abc"), []byte("de"))
	require.NoError(t, err)
	assert.Equal(t, int32(200), resp.GetStatusCode())
	assert.Equal(t, "success", resp.GetStatus())
	assert.Equal(t, "Diagnostics bundle stored", resp.GetMessage())

	ups := srv.Uploads()
	require.Len(t, ups, 1)
	assert.Equal(t, "req-1", ups[0].RequestID)
	assert.Equal(t, "key-req-1", ups[0].APIKey)
	assert.Equal(t, []int{3, 2}, ups[0].ChunkSizes)
	assert.Equal(t, []byte("abcde"), ups[0].Data)

	// The returned slice is a copy.
	ups[0].RequestID = "changed"
	assert.Equal(t, "req-1", srv.Uploads()[0].RequestID)
}

// rawUpload streams one header on a raw wire path and returns the server's answer.
func rawUpload(t *testing.T, srv *Server, method string) (*health.UploadDiagnosticsResponse, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	stream, err := srv.Conn(t).NewStream(ctx, &health.SensorHealth_ServiceDesc.Streams[0], method)
	require.NoError(t, err)
	header := &health.DiagnosticsHeader{RequestId: "req-1", ApiKey: "key-req-1"}
	if err := stream.SendMsg(&health.DiagnosticsChunk{Chunk: &health.DiagnosticsChunk_Header{Header: header}}); err != nil {
		return nil, err
	}
	require.NoError(t, stream.CloseSend())
	resp := &health.UploadDiagnosticsResponse{}
	return resp, stream.RecvMsg(resp)
}

// The Publisher serves the upload as "uploadDiagnostics" (camelCase, like uploadRecords); the Go
// method is still UploadDiagnostics. A raw stream on the wire path proves which path is served.
func TestServer_ServesTheLowercaseUploadWirePath(t *testing.T) {
	srv := Start(t)

	resp, err := rawUpload(t, srv, "/enigma.health.v1.SensorHealth/uploadDiagnostics")
	require.NoError(t, err)
	assert.Equal(t, int32(200), resp.GetStatusCode())
	require.Len(t, srv.Uploads(), 1)

	_, err = rawUpload(t, srv, "/enigma.health.v1.SensorHealth/UploadDiagnostics")
	assert.Equal(t, codes.Unimplemented, status.Code(err), "the old capitalized path is not served")
	assert.Len(t, srv.Uploads(), 1)
}

func TestServer_AnswersQueuedUploadRepliesInOrder(t *testing.T) {
	srv := Start(t)
	c := health.NewSensorHealthClient(srv.Conn(t))
	srv.QueueUpload(
		Reply{StatusCode: 413, Message: "too large"},
		Reply{Err: status.Error(codes.Unavailable, "down")},
	)

	resp, err := upload(t, c, "req-1", []byte("x"))
	require.NoError(t, err)
	assert.Equal(t, int32(413), resp.GetStatusCode())
	assert.Equal(t, "error", resp.GetStatus(), "a non-200 answer is an error status")
	assert.Equal(t, "too large", resp.GetMessage())

	_, err = upload(t, c, "req-2", []byte("y"))
	require.Error(t, err)
	assert.Equal(t, codes.Unavailable, status.Code(err))

	resp, err = upload(t, c, "req-3", []byte("z"))
	require.NoError(t, err)
	assert.Equal(t, int32(200), resp.GetStatusCode(), "the queue is empty again")

	ups := srv.Uploads()
	require.Len(t, ups, 3, "failed uploads are recorded too")
	assert.Equal(t, []string{"req-1", "req-2", "req-3"}, []string{ups[0].RequestID, ups[1].RequestID, ups[2].RequestID})
}

func TestServer_AnswerAfterHeaderSkipsTheData(t *testing.T) {
	srv := Start(t)
	c := health.NewSensorHealthClient(srv.Conn(t))
	srv.QueueUpload(Reply{StatusCode: 410, Message: "request gone", AnswerAfterHeader: true})

	resp, err := upload(t, c, "req-1", []byte("never read"))
	require.NoError(t, err)
	assert.Equal(t, int32(410), resp.GetStatusCode())
	assert.Equal(t, "request gone", resp.GetMessage())

	ups := srv.Uploads()
	require.Len(t, ups, 1)
	assert.Equal(t, "req-1", ups[0].RequestID)
	assert.Empty(t, ups[0].Data, "the server answered before reading any data")

	// A later upload with nothing queued is read in full again.
	resp, err = upload(t, c, "req-2", []byte("all"))
	require.NoError(t, err)
	assert.Equal(t, int32(200), resp.GetStatusCode())
	assert.Equal(t, []byte("all"), srv.Uploads()[1].Data)
}

func TestServer_AnswerAfterHeaderCanBeAnRPCError(t *testing.T) {
	srv := Start(t)
	c := health.NewSensorHealthClient(srv.Conn(t))
	srv.QueueUpload(Reply{Err: status.Error(codes.ResourceExhausted, "slow down"), AnswerAfterHeader: true})

	_, err := upload(t, c, "req-1")
	require.Error(t, err)
	assert.Equal(t, codes.ResourceExhausted, status.Code(err))
}
