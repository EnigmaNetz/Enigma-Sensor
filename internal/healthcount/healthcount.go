// Package healthcount holds the process-wide health counters the heartbeat reports (B1CF-2339):
// errors by category and whether the input produced traffic. Failure points call Inc or
// MarkTraffic; the heartbeat takes a Snapshot before it sends and Subtracts it only once the
// Publisher accepted the heartbeat, so nothing counted during or after a failed send is lost.
// It imports nothing from this module, so every package can use it.
package healthcount

import (
	"math"
	"sync/atomic"
)

// Category is one error category in the heartbeat's error_counts.
type Category int

const (
	Capture     Category = iota // a capture failed, or one interface of several did
	Zeek                        // Zeek failed, or wrote no logs for a capture with packets
	Upload                      // an upload attempt failed (not a shutdown cancellation)
	Buffer                      // writing or reading the upload buffer failed
	Diagnostics                 // reserved for the diagnostics upload (B1CF-2344)
	numCategories
)

var names = [numCategories]string{"capture", "zeek", "upload", "buffer", "diagnostics"}

// String returns the category's name in error_counts.
func (c Category) String() string {
	if c < 0 || c >= numCategories {
		return "unknown"
	}
	return names[c]
}

var (
	errorCounts [numCategories]atomic.Uint64
	// trafficMarks counts MarkTraffic calls; only whether it is above zero is reported.
	trafficMarks atomic.Uint64
)

// Inc counts one error in category c. An unknown category is ignored.
func Inc(c Category) {
	if c < 0 || c >= numCategories {
		return
	}
	errorCounts[c].Add(1)
}

// MarkTraffic records that the input produced something: a capture window with packets, an
// ingested PCAP file, or a flow-log record.
func MarkTraffic() {
	trafficMarks.Add(1)
}

// Snapshot is the counters at one moment.
type Snapshot struct {
	errors  [numCategories]uint64
	traffic uint64
}

// Take reads the counters.
func Take() Snapshot {
	var s Snapshot
	for i := range errorCounts {
		s.errors[i] = errorCounts[i].Load()
	}
	s.traffic = trafficMarks.Load()
	return s
}

// ErrorCounts returns every category with its count, zeros included, so a heartbeat always
// carries all five. A count past the uint32 range is reported as the maximum.
func (s Snapshot) ErrorCounts() map[string]uint32 {
	out := make(map[string]uint32, numCategories)
	for i, n := range s.errors {
		out[names[i]] = uint32(min(n, math.MaxUint32)) //nolint:gosec // G115: clamped to the uint32 range
	}
	return out
}

// Count returns the count for category c.
func (s Snapshot) Count(c Category) uint64 {
	if c < 0 || c >= numCategories {
		return 0
	}
	return s.errors[c]
}

// TrafficSeen reports whether traffic was marked.
func (s Snapshot) TrafficSeen() bool {
	return s.traffic > 0
}

// Subtract removes a snapshot's counts from the counters, after the heartbeat that carried it
// was accepted. Anything counted since the snapshot stays for the next heartbeat.
func Subtract(s Snapshot) {
	for i, n := range s.errors {
		errorCounts[i].Add(^(n - 1)) // two's complement: subtracts n
	}
	trafficMarks.Add(^(s.traffic - 1))
}
