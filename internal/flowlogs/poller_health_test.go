package flowlogs

import (
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"EnigmaNetz/Enigma-Go-Sensor/internal/healthcount"
)

// Not parallel: the health counters are process-wide.
func TestPollerTrafficSeenWhenRecordsAreRead(t *testing.T) {
	healthcount.Subtract(healthcount.Take())
	h := newPollerHarness(t)
	h.store.append(blobName(pollNow, macA), pollNow, flowRecord(macA, fmt.Sprintf("%d,%s,%s,50001,443,6,O,E,NX,3,300,3,3000", ms(pollNow), vmA, client)))
	p := NewPoller(h.cfg)

	h.poll(p)
	require.True(t, healthcount.Take().TrafficSeen(), "a flow-log record was read")

	healthcount.Subtract(healthcount.Take())
	h.now = h.now.Add(time.Minute)
	h.poll(p)
	require.False(t, healthcount.Take().TrafficSeen(), "no new records, no traffic")
}

func TestPollerTrafficSeenNotMarkedWithNoBlobs(t *testing.T) {
	healthcount.Subtract(healthcount.Take())
	h := newPollerHarness(t)
	h.poll(NewPoller(h.cfg))
	require.False(t, healthcount.Take().TrafficSeen())
}
