package congestion

import (
	"testing"
	"time"

	"github.com/quic-go/quic-go/internal/monotime"
	"github.com/quic-go/quic-go/internal/protocol"
	"github.com/quic-go/quic-go/internal/utils"
)

type b3TestPacket struct {
	pn   protocol.PacketNumber
	sent monotime.Time
}

// b3TestLink acks every packet one RTT after it was sent. It has no rate limit.
type b3TestLink struct {
	t        *testing.T
	s        *bbr3Sender
	clock    mockClock
	rttStats *utils.RTTStats
	rtt      time.Duration
	size     protocol.ByteCount
	inflight protocol.ByteCount
	nextPN   protocol.PacketNumber
	queue    []b3TestPacket
}

func newB3TestLink(t *testing.T, rtt time.Duration, size protocol.ByteCount) *b3TestLink {
	l := &b3TestLink{t: t, clock: mockClock(monotime.Time(1e9)), rttStats: &utils.RTTStats{}, rtt: rtt, size: size}
	const mss = protocol.ByteCount(1252)
	l.s = NewBBR3Sender(&l.clock, l.rttStats, nil, mss, 32*mss, 10000*mss)
	return l
}

func (l *b3TestLink) advance(d time.Duration) monotime.Time {
	now := monotime.Time(l.clock).Add(d)
	l.clock = mockClock(now)
	for len(l.queue) > 0 && l.queue[0].sent.Add(l.rtt) <= now {
		p := l.queue[0]
		l.queue = l.queue[1:]
		l.rttStats.UpdateRTT(l.rtt, 0)
		l.s.OnPacketAcked(p.pn, l.size, l.inflight, now)
		l.inflight -= l.size
	}
	return now
}

func (l *b3TestLink) canSend(now monotime.Time) bool {
	return l.s.CanSend(l.inflight) && l.s.HasPacingBudget(now)
}

func (l *b3TestLink) send(now monotime.Time) {
	l.nextPN++
	l.inflight += l.size
	l.s.OnPacketSent(now, l.inflight, l.nextPN, l.size, true)
	l.queue = append(l.queue, b3TestPacket{pn: l.nextPN, sent: now})
}

// A receiver of a bulk transfer sends about one small ack-eliciting packet per
// millisecond (ACK + PING). Its packets in flight never drop to zero. These
// samples must not end startup: the next flow on the connection would start
// from a bandwidth estimate of a few kilobytes per second.
func TestBBR3ControlOnlyFlowStaysInStartup(t *testing.T) {
	l := newB3TestLink(t, 100*time.Millisecond, 33)
	for range 8000 {
		now := l.advance(time.Millisecond)
		if !l.canSend(now) {
			t.Fatalf("control-only flow blocked: cwnd=%d inflight=%d pacing=%d B/s", l.s.cwnd, l.inflight, l.s.pacingRate)
		}
		l.s.OnPacketWithoutData()
		l.send(now)
	}
	l.advance(0)
	if l.s.fullBwReached {
		t.Fatalf("control-only flow left startup: mode=%d bw=%d B/s pacing=%d B/s", l.s.mode, l.s.bw(), l.s.pacingRate)
	}
}

// The same flow with data in its packets is a real path sample and ends startup.
func TestBBR3SparseDataFlowLeavesStartup(t *testing.T) {
	l := newB3TestLink(t, 100*time.Millisecond, 33)
	for range 8000 {
		l.send(l.advance(time.Millisecond))
	}
	l.advance(0)
	if !l.s.fullBwReached {
		t.Fatal("sparse data flow never left startup")
	}
}

func TestBBR3AckOnlyPacketsTakeNoPacingBudget(t *testing.T) {
	l := newB3TestLink(t, 100*time.Millisecond, 1252)
	now := l.advance(time.Millisecond)
	l.send(now)
	before := l.s.pacer.Budget(now)
	l.s.OnPacketSent(now, l.inflight, 1000, 50, false)
	if got := l.s.pacer.Budget(now); got != before {
		t.Fatalf("ACK-only packet changed the pacing budget: %d -> %d", before, got)
	}
}
