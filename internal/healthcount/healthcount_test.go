package healthcount

import (
	"sync"
	"testing"

	"github.com/stretchr/testify/require"
)

// reset clears the counters through the package API.
func reset() { Subtract(Take()) }

func TestErrorCount_SnapshotThenSubtractKeepsLaterCounts(t *testing.T) {
	reset()
	Inc(Upload)
	Inc(Upload)
	Inc(Zeek)
	MarkTraffic()

	snap := Take()
	require.Equal(t, map[string]uint32{"capture": 0, "zeek": 1, "upload": 2, "buffer": 0, "diagnostics": 0}, snap.ErrorCounts())
	require.True(t, snap.TrafficSeen())

	// Counted while the heartbeat was in flight
	Inc(Upload)
	Inc(Buffer)

	Subtract(snap)
	after := Take()
	require.Equal(t, map[string]uint32{"capture": 0, "zeek": 0, "upload": 1, "buffer": 1, "diagnostics": 0}, after.ErrorCounts())
	require.False(t, after.TrafficSeen())

	// Traffic marked after the snapshot survives the subtraction
	snap = Take()
	MarkTraffic()
	Subtract(snap)
	require.True(t, Take().TrafficSeen())
	reset()
}

func TestErrorCount_NoSubtractKeepsEverything(t *testing.T) {
	reset()
	Inc(Capture)
	first := Take()
	Inc(Capture)
	require.Equal(t, uint64(1), first.Count(Capture))
	require.Equal(t, uint64(2), Take().Count(Capture), "a heartbeat that was not accepted subtracts nothing")
	reset()
	require.Equal(t, uint64(0), Take().Count(Capture))
}

func TestErrorCount_UnknownCategoryIgnored(t *testing.T) {
	reset()
	Inc(Category(99))
	Inc(Category(-1))
	for _, n := range Take().ErrorCounts() {
		require.Zero(t, n)
	}
	require.Equal(t, "unknown", Category(99).String())
	require.Equal(t, "diagnostics", Diagnostics.String())
}

func TestErrorCount_ConcurrentIncrements(t *testing.T) {
	reset()
	const goroutines, each = 16, 1000
	var wg sync.WaitGroup
	var acked uint64
	var mu sync.Mutex
	for g := 0; g < goroutines; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < each; i++ {
				Inc(Buffer)
				MarkTraffic()
			}
		}()
	}
	// A heartbeat loop acking concurrently with the increments
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < 50; i++ {
			s := Take()
			Subtract(s)
			mu.Lock()
			acked += s.Count(Buffer)
			mu.Unlock()
		}
	}()
	wg.Wait()
	require.Equal(t, uint64(goroutines*each), acked+Take().Count(Buffer), "every increment is either acked or still counted")
	reset()
}
