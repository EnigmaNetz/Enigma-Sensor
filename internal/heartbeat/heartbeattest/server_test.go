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

func send(t *testing.T, c health.SensorHealthClient, machine string) (*health.HeartbeatResponse, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return c.Heartbeat(ctx, &health.HeartbeatRequest{MachineUuid: machine})
}

func TestServer_AnswersOKWithNothingQueued(t *testing.T) {
	srv := Start(t)
	c := health.NewSensorHealthClient(srv.Conn(t))

	resp, err := send(t, c, "m1")
	require.NoError(t, err)
	assert.Equal(t, int32(200), resp.GetStatusCode())
	assert.Equal(t, "ok", resp.GetMessage())
}

// The Publisher serves the RPC as "heartbeat" (camelCase, like uploadRecords); the Go method is
// still Heartbeat. A raw call on the wire path proves which path the generated code serves.
func TestServer_ServesTheLowercaseWirePath(t *testing.T) {
	srv := Start(t)
	conn := srv.Conn(t)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	resp := &health.HeartbeatResponse{}
	require.NoError(t, conn.Invoke(ctx, "/enigma.health.v1.SensorHealth/heartbeat", &health.HeartbeatRequest{MachineUuid: "m1"}, resp))
	assert.Equal(t, int32(200), resp.GetStatusCode())

	err := conn.Invoke(ctx, "/enigma.health.v1.SensorHealth/Heartbeat", &health.HeartbeatRequest{MachineUuid: "m1"}, &health.HeartbeatResponse{})
	assert.Equal(t, codes.Unimplemented, status.Code(err), "the old capitalized path is not served")
	assert.Len(t, srv.Requests(), 1)
}

func TestServer_AnswersQueuedRepliesInOrderThenOK(t *testing.T) {
	srv := Start(t)
	c := health.NewSensorHealthClient(srv.Conn(t))
	srv.Queue(
		Reply{StatusCode: 500, Message: "busy"},
		Reply{Err: status.Error(codes.Unavailable, "down")},
	)

	resp, err := send(t, c, "m1")
	require.NoError(t, err)
	assert.Equal(t, int32(500), resp.GetStatusCode())
	assert.Equal(t, "busy", resp.GetMessage())

	_, err = send(t, c, "m2")
	require.Error(t, err)
	assert.Equal(t, codes.Unavailable, status.Code(err))

	resp, err = send(t, c, "m3")
	require.NoError(t, err)
	assert.Equal(t, int32(200), resp.GetStatusCode(), "the queue is empty again")
}

func TestServer_RecordsEveryHeartbeatAndWhenItArrived(t *testing.T) {
	srv := Start(t)
	c := health.NewSensorHealthClient(srv.Conn(t))
	srv.Queue(Reply{Err: status.Error(codes.Internal, "boom")})
	before := time.Now()

	_, _ = send(t, c, "m1")
	_, err := send(t, c, "m2")
	require.NoError(t, err)

	reqs := srv.Requests()
	require.Len(t, reqs, 2, "a heartbeat answered with an error is recorded too")
	assert.Equal(t, "m1", reqs[0].GetMachineUuid())
	assert.Equal(t, "m2", reqs[1].GetMachineUuid())

	times := srv.Times()
	require.Len(t, times, 2)
	assert.False(t, times[0].Before(before))
	assert.False(t, times[1].Before(times[0]))

	// The returned slices are copies: changing one leaves the server's record alone.
	reqs[0] = nil
	times[0] = time.Time{}
	assert.Equal(t, "m1", srv.Requests()[0].GetMachineUuid())
	assert.False(t, srv.Times()[0].IsZero())
}
