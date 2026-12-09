package sensor

import (
	"bufio"
	"bytes"
	"os"
	"path/filepath"

	"github.com/gopacket/gopacket/pcapgo"

	"EnigmaNetz/Enigma-Go-Sensor/internal/healthcount"
	types "EnigmaNetz/Enigma-Go-Sensor/internal/processor/common"
)

// countingProcessor counts Zeek failures for the heartbeat: Zeek failing, or writing no logs at
// all for a PCAP that holds packets.
type countingProcessor struct {
	inner Processor
}

func (p countingProcessor) ProcessPCAP(pcapPath string, opts types.ProcessOptions) (types.ProcessedData, error) {
	result, err := p.inner.ProcessPCAP(pcapPath, opts)
	if err != nil {
		healthcount.Inc(healthcount.Zeek)
		return result, err
	}
	if noLogs(result) && pcapHasPacket(pcapPath) {
		healthcount.Inc(healthcount.Zeek)
	}
	return result, nil
}

// noLogs reports whether every log in result is missing or empty.
func noLogs(result types.ProcessedData) bool {
	for _, path := range []string{result.ConnPath, result.DNSPath, result.DHCPPath, result.JA3JA4Path, result.JA4SPath} {
		if path == "" {
			continue
		}
		if info, err := os.Stat(path); err == nil && info.Size() > 0 {
			return false
		}
	}
	return true
}

// pcapngMagic starts a pcapng file (its Section Header Block type).
var pcapngMagic = []byte{0x0a, 0x0d, 0x0d, 0x0a}

// pcapHasPacket reports whether the pcap or pcapng file at path holds at least one packet. It
// reads only the file header and the first packet header.
func pcapHasPacket(path string) bool {
	f, err := os.Open(filepath.Clean(path))
	if err != nil {
		return false
	}
	defer func() { _ = f.Close() }()
	r := bufio.NewReader(f)
	magic, err := r.Peek(4)
	if err != nil {
		return false
	}
	if bytes.Equal(magic, pcapngMagic) {
		ng, err := pcapgo.NewNgReader(r, pcapgo.DefaultNgReaderOptions)
		if err != nil {
			return false
		}
		_, _, err = ng.ReadPacketData()
		return err == nil
	}
	pr, err := pcapgo.NewReader(r)
	if err != nil {
		return false
	}
	_, _, err = pr.ReadPacketData()
	return err == nil
}
