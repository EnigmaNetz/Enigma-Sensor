package api

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"EnigmaNetz/Enigma-Go-Sensor/internal/api/ingest"
	"EnigmaNetz/Enigma-Go-Sensor/internal/healthcount"
)

// These tests read the process-wide health counters, so none of them runs in parallel.

func resetHealthCounts() { healthcount.Subtract(healthcount.Take()) }

func healthCount(c healthcount.Category) uint64 { return healthcount.Take().Count(c) }

func TestUploadLogs_ErrorCountEachFailedAttempt(t *testing.T) {
	resetHealthCounts()
	mock := &mockPublishClient{uploadResponses: []uploadResponse{
		{err: status.Error(codes.Unavailable, "down")},
		{status: "fail", statusCode: 500, message: "server error"},
		{status: "success", statusCode: 200},
	}}
	uploader := &LogUploader{client: mock, apiKey: "k", networkID: "n", retryCount: 3, retryDelay: time.Millisecond}

	require.NoError(t, uploader.UploadLogs(context.Background(), writeJSONLogs(t)))

	assert.Equal(t, uint64(2), healthCount(healthcount.Upload), "an RPC error and a 500, not the 200")
}

func TestUploadLogs_ErrorCountRefusedAndGone(t *testing.T) {
	for _, code := range []int32{400, 410} {
		resetHealthCounts()
		mock := &mockPublishClient{uploadResponses: []uploadResponse{{status: "error", statusCode: code}}}
		uploader := &LogUploader{client: mock, apiKey: "k", networkID: "n", retryCount: 3, retryDelay: time.Millisecond}

		require.Error(t, uploader.UploadLogs(context.Background(), writeJSONLogs(t)))

		assert.Equal(t, uint64(1), healthCount(healthcount.Upload), "status %d", code)
	}
}

// cancellingClient cancels the upload's context during the RPC, as a sensor shutting down does.
type cancellingClient struct {
	mockPublishClient
	cancel context.CancelFunc
}

func (c *cancellingClient) uploadRecords(ctx context.Context, _ *ingest.UploadRecordsRequest) (string, int32, string, error) {
	c.cancel()
	return "", 0, "", status.FromContextError(ctx.Err()).Err()
}

func TestUploadLogs_ErrorCountNotOnCancel(t *testing.T) {
	resetHealthCounts()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	client := &cancellingClient{cancel: cancel}
	uploader := &LogUploader{client: client, apiKey: "k", networkID: "n", retryCount: 3, retryDelay: time.Millisecond,
		bufferDir: filepath.Join(t.TempDir(), "buffer")}

	require.Error(t, uploader.UploadLogs(ctx, writeJSONLogs(t)))

	assert.Equal(t, uint64(0), healthCount(healthcount.Upload), "a cancelled upload is not a failure")
	assert.Equal(t, uint64(0), healthCount(healthcount.Buffer), "the cancelled batch is buffered")
}

func TestUploadLogs_ErrorCountBufferWriteFailure(t *testing.T) {
	resetHealthCounts()
	// The buffer directory is a file, so it cannot be created and the batch cannot be written.
	bufDir := filepath.Join(t.TempDir(), "buffer")
	require.NoError(t, os.WriteFile(bufDir, []byte("x"), 0o600))
	mock := &mockPublishClient{uploadResponses: []uploadResponse{{err: status.Error(codes.Unavailable, "down")}}}
	uploader := &LogUploader{client: mock, apiKey: "k", networkID: "n", retryCount: 1, retryDelay: time.Millisecond, bufferDir: bufDir}

	require.Error(t, uploader.UploadLogs(context.Background(), writeJSONLogs(t)))

	// One count for the failed flush (the directory cannot be listed), one for the failed write.
	assert.Equal(t, uint64(2), healthCount(healthcount.Buffer))
	assert.Equal(t, uint64(1), healthCount(healthcount.Upload))
}

func TestUploadLogs_ErrorCountBufferReadFailure(t *testing.T) {
	resetHealthCounts()
	bufDir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(bufDir, "buf_20250101T000000Z_1.rec"), []byte{0xff}, 0o600))
	mock := &mockPublishClient{uploadResponses: []uploadResponse{{status: "success", statusCode: 200}}}
	uploader := &LogUploader{client: mock, apiKey: "k", networkID: "n", retryCount: 1, retryDelay: time.Millisecond, bufferDir: bufDir}

	require.NoError(t, uploader.UploadLogs(context.Background(), writeJSONLogs(t)))

	assert.Equal(t, uint64(1), healthCount(healthcount.Buffer), "the unreadable buffered request")
	assert.Equal(t, uint64(0), healthCount(healthcount.Upload))
	assert.NoFileExists(t, filepath.Join(bufDir, "buf_20250101T000000Z_1.rec"), "an unreadable payload is dropped")
}

func TestUploadLogs_ErrorCountNoneOnSuccess(t *testing.T) {
	resetHealthCounts()
	mock := &mockPublishClient{uploadResponses: []uploadResponse{{status: "success", statusCode: 200}}}
	uploader := &LogUploader{client: mock, apiKey: "k", networkID: "n", retryCount: 1, bufferDir: t.TempDir()}

	require.NoError(t, uploader.UploadLogs(context.Background(), writeJSONLogs(t)))

	snap := healthcount.Take()
	for _, c := range []healthcount.Category{healthcount.Upload, healthcount.Buffer} {
		assert.Equal(t, uint64(0), snap.Count(c), c.String())
	}
}
