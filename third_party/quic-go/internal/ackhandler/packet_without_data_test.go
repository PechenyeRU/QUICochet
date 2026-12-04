package ackhandler

import (
	"testing"
	"time"

	"github.com/quic-go/quic-go/internal/congestion"
	"github.com/quic-go/quic-go/internal/monotime"
	"github.com/quic-go/quic-go/internal/protocol"
	"github.com/quic-go/quic-go/internal/utils"
	"github.com/quic-go/quic-go/internal/wire"
)

type noDataRecorder struct {
	congestion.SendAlgorithmWithDebugInfos
	calls int
}

func (r *noDataRecorder) OnPacketWithoutData() { r.calls++ }

// Only ack-eliciting packets without STREAM or DATAGRAM frames are reported:
// their delivery rate does not measure the path.
func TestSentPacketReportsPacketsWithoutData(t *testing.T) {
	rttStats := utils.NewRTTStats()
	rttStats.UpdateRTT(100*time.Millisecond, 0)
	rec := &noDataRecorder{SendAlgorithmWithDebugInfos: newBBR3TestAlgorithm()}
	sph := newBBR3TestHandler(rttStats, &utils.ConnectionStats{}, nil, rec)
	now := monotime.Now()
	pn := protocol.PacketNumber(0)
	send := func(streamFrames []StreamFrame, frames []Frame) {
		sph.SentPacket(now, pn, protocol.InvalidPacketNumber, streamFrames, frames, protocol.Encryption1RTT, protocol.ECNNon, 100, false, false)
		pn++
	}

	send(nil, []Frame{{Frame: &wire.PingFrame{}}})
	if rec.calls != 1 {
		t.Fatalf("PING-only packet: %d reports, want 1", rec.calls)
	}
	send([]StreamFrame{{Frame: &wire.StreamFrame{StreamID: 4, Data: []byte("x")}}}, []Frame{{Frame: &wire.PingFrame{}}})
	send(nil, []Frame{{Frame: &wire.DatagramFrame{Data: []byte("x")}}})
	send(nil, nil) // ACK-only: not ack-eliciting
	if rec.calls != 1 {
		t.Fatalf("data and ACK-only packets were reported: %d reports, want 1", rec.calls)
	}
}
