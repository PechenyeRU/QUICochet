package congestion

import (
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/quic-go/quic-go/internal/monotime"
	"github.com/quic-go/quic-go/internal/protocol"
	"github.com/quic-go/quic-go/internal/utils"
)

type simEv struct {
	t    monotime.Time
	pn   protocol.PacketNumber
	lost bool
	sent monotime.Time
}

type simConfig struct {
	rate     float64 // bottleneck rate, bytes/s
	rtt      time.Duration
	buf      int
	randLoss float64
	dur      time.Duration
	warmup   time.Duration // metrics count only after this
	appRate  float64       // offered load, bytes/s; 0 means always backlogged
}

type simResult struct {
	goodput     float64 // bytes/s acked after warmup
	appDropRate float64 // share of app packets dropped by a full send queue
	cwnd        float64 // mean cwnd after warmup, bytes
	inflight    float64 // mean bytes in flight after warmup
	lowerBound  bool    // inflight_lo was finite at some point after warmup
	s           *bbr3Sender
}

// simulate runs the sender against one FIFO bottleneck. rate in bytes/s.
func simulate(t *testing.T, rate float64, rtt time.Duration, bufBytes int, randLoss float64, dur time.Duration) (delivered float64, s *bbr3Sender) {
	r := simRun(simConfig{rate: rate, rtt: rtt, buf: bufBytes, randLoss: randLoss, dur: dur})
	return r.goodput, r.s
}

func simRun(c simConfig) simResult {
	const step = 50 * time.Microsecond
	// quic-go drops a DATAGRAM frame when its send queue holds this many.
	const appQueueLen = 32
	rs := &utils.RTTStats{}
	mss := protocol.ByteCount(1252)
	start := monotime.Time(1e9)
	clock := mockClock(start)
	s := NewBBR3Sender(&clock, rs, nil, mss, 32*mss, 10000*mss)
	var events []simEv
	var queueFree monotime.Time = start
	inflight := protocol.ByteCount(0)
	pn := protocol.PacketNumber(0)
	var totalAcked float64
	var drops int
	var appCredit float64
	var appQueued, appSent, appDropped int
	var samples int
	var res simResult
	rngState := uint64(12345)
	rnd := func() float64 {
		rngState = rngState*6364136223846793005 + 1442695040888963407
		return float64(rngState>>11) / float64(1<<53)
	}
	measureFrom := start.Add(c.warmup)
	end := start.Add(c.dur)
	for now := start; now < end; now = now.Add(step) {
		clock = mockClock(now)
		measuring := now >= measureFrom
		for len(events) > 0 && events[0].t <= now {
			e := events[0]
			events = events[1:]
			if e.lost {
				inflight -= mss
				s.OnCongestionEvent(e.pn, mss, inflight+mss)
			} else {
				rs.UpdateRTT(e.t.Sub(e.sent), 0)
				prior := inflight
				inflight -= mss
				s.OnPacketAcked(e.pn, mss, prior, e.t)
				if measuring {
					totalAcked += float64(mss)
				}
			}
		}
		if c.appRate > 0 {
			appCredit += c.appRate * step.Seconds()
			for ; appCredit >= float64(mss); appCredit -= float64(mss) {
				if appQueued < appQueueLen {
					appQueued++
				} else if measuring {
					appDropped++
				}
				if measuring {
					appSent++
				}
			}
		}
		for (c.appRate == 0 || appQueued > 0) && s.CanSend(inflight) && s.HasPacingBudget(now) {
			appQueued = max(appQueued-1, 0)
			pn++
			s.OnPacketSent(now, inflight, pn, mss, true)
			inflight += mss
			arrive := now.Add(c.rtt / 2)
			qdelay := queueFree.Sub(arrive)
			dropped := false
			if qdelay < 0 {
				qdelay = 0
			}
			if int(float64(qdelay)/1e9*c.rate) > c.buf || rnd() < c.randLoss {
				dropped = true
			}
			if dropped {
				drops++
				events = insert(events, simEv{t: now.Add(c.rtt + c.rtt/2), pn: pn, lost: true})
				continue
			}
			dep := arrive
			if queueFree > dep {
				dep = queueFree
			}
			dep = dep.Add(time.Duration(float64(mss) / c.rate * 1e9))
			queueFree = dep
			events = insert(events, simEv{t: dep.Add(c.rtt / 2), pn: pn, sent: now})
		}
		if measuring {
			samples++
			res.cwnd += float64(s.cwnd)
			res.inflight += float64(inflight)
			res.lowerBound = res.lowerBound || s.inflightLo != b3Inf
		}
	}
	measured := (c.dur - c.warmup).Seconds()
	res.goodput = totalAcked / measured
	res.cwnd /= float64(max(samples, 1))
	res.inflight /= float64(max(samples, 1))
	if appSent > 0 {
		res.appDropRate = float64(appDropped) / float64(appSent)
	}
	res.s = s
	fmt.Fprintf(os.Stderr, "sim rate=%.1fMB/s rtt=%v buf=%dK loss=%.4f app=%.1fMB/s -> goodput %.2f MB/s, drops=%d appdrop=%.3f cwnd=%.0fK inflight=%.0fK lo=%v mode=%d cyc=%d bw=%.1f\n",
		c.rate/1e6, c.rtt, c.buf/1000, c.randLoss, c.appRate/1e6, res.goodput/1e6, drops, res.appDropRate,
		res.cwnd/1000, res.inflight/1000, res.lowerBound, s.mode, s.cycleIdx, float64(s.bw())/1e6)
	return res
}

func insert(evs []simEv, e simEv) []simEv {
	i := len(evs)
	for i > 0 && evs[i-1].t > e.t {
		i--
	}
	evs = append(evs, simEv{})
	copy(evs[i+1:], evs[i:])
	evs[i] = e
	return evs
}

func TestBBR3Sim(t *testing.T) {
	for _, c := range []struct {
		rate float64
		rtt  time.Duration
		buf  int
		loss float64
	}{
		{50e6, 40 * time.Millisecond, 2000000, 0},
		{50e6, 40 * time.Millisecond, 500000, 0},
		{50e6, 40 * time.Millisecond, 2000000, 0.001},
		{10e6, 20 * time.Millisecond, 100000, 0},
	} {
		got, s := simulate(t, c.rate, c.rtt, c.buf, c.loss, 20*time.Second)
		if got < 0.5*c.rate && c.loss == 0 {
			t.Errorf("goodput %.1f MB/s is below half of %.1f", got/1e6, c.rate/1e6)
		}
		_ = s
	}
}

// Records of packets quic-go drops without a callback are pruned, and the
// records of recent packets stay.
func TestBBR3PrunesStaleRecords(t *testing.T) {
	rs := &utils.RTTStats{}
	mss := protocol.ByteCount(1252)
	s := NewBBR3Sender(DefaultClock{}, rs, nil, mss, 32*mss, 10000*mss)
	now := monotime.Time(1e9)
	for pn := protocol.PacketNumber(0); pn < b3PruneEvery; pn++ {
		s.OnPacketSent(now, mss, pn, mss, true)
	}
	if got := len(s.pkts); got != b3PruneEvery {
		t.Fatalf("recent records pruned: %d left of %d", got, b3PruneEvery)
	}
	now = now.Add(b3PruneAge + time.Second)
	for pn := protocol.PacketNumber(b3PruneEvery); pn < 2*b3PruneEvery; pn++ {
		s.OnPacketSent(now, mss, pn, mss, true)
	}
	if got := len(s.pkts); got != b3PruneEvery {
		t.Fatalf("stale records kept: %d records, want %d", got, b3PruneEvery)
	}
}

// lowLossPath is 400 Mbit/s, 100 ms RTT, a one-BDP buffer and random loss
// ten times below the 2% loss threshold.
func lowLossPath() simConfig {
	return simConfig{rate: 50e6, rtt: 100 * time.Millisecond, buf: 5000000, randLoss: 0.002, dur: 40 * time.Second, warmup: 10 * time.Second}
}

// Random loss far below the loss threshold must not pull bw_lo and
// inflight_lo onto the delivered data, or cwnd loses its headroom.
func TestBBR3SimLowRandomLossKeepsHeadroom(t *testing.T) {
	c := lowLossPath()
	r := simRun(c)
	if r.goodput < 0.93*c.rate {
		t.Errorf("goodput %.2f MB/s is below 93%% of %.2f MB/s", r.goodput/1e6, c.rate/1e6)
	}
	if r.cwnd < 1.5*r.inflight {
		t.Errorf("mean cwnd %.0fK has no headroom over mean inflight %.0fK", r.cwnd/1000, r.inflight/1000)
	}
	if r.lowerBound {
		t.Error("inflight_lo was set by loss below the threshold")
	}
}

// Loss above the threshold still lowers the bounds and the sending rate.
func TestBBR3SimHighRandomLossLowersBounds(t *testing.T) {
	low := simRun(lowLossPath())
	c := lowLossPath()
	c.randLoss = 0.05
	high := simRun(c)
	if !high.lowerBound {
		t.Error("inflight_lo never set at 5% loss")
	}
	if high.goodput > 0.5*low.goodput {
		t.Errorf("goodput at 5%% loss %.2f MB/s is not clearly below %.2f MB/s at 0.2%%", high.goodput/1e6, low.goodput/1e6)
	}
}

// A constant-rate sender at half the capacity (a QUIC DATAGRAM flow) keeps a
// cwnd well above its own BDP.
func TestBBR3SimAppLimitedLowLossKeepsCwndAboveBDP(t *testing.T) {
	c := lowLossPath()
	c.appRate = c.rate / 2
	r := simRun(c)
	if bdp := c.appRate * c.rtt.Seconds(); r.cwnd < 1.5*bdp {
		t.Errorf("mean cwnd %.0fK is not above 1.5x the offered BDP %.0fK", r.cwnd/1000, bdp/1000)
	}
}
