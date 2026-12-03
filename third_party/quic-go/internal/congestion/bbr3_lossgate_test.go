package congestion

import (
	"math"
	"testing"
	"time"

	"github.com/quic-go/quic-go/internal/monotime"
	"github.com/quic-go/quic-go/internal/protocol"
	"github.com/quic-go/quic-go/internal/utils"
)

const (
	revMSS   = protocol.ByteCount(1252)
	revStart = monotime.Time(1e9)
)

type revCfg struct {
	rate float64 // bottleneck rate, bytes/s
	rtt  time.Duration
	buf  int
	dur  time.Duration
	// lose runs when the ACK of pn is due. A true result reports the packet lost instead.
	lose func(s *bbr3Sender, pn protocol.PacketNumber, now monotime.Time) bool
	// after runs after each ACK or loss report, with the sender flushed. True stops the run.
	after func(s *bbr3Sender, now monotime.Time) bool
}

// revRun is simRun with the loss decision moved to the time the ACK is due, so
// a test picks which packets are lost from the state of the sender.
func revRun(c revCfg) *bbr3Sender {
	const step = 50 * time.Microsecond
	rs := &utils.RTTStats{}
	clock := mockClock(revStart)
	s := NewBBR3Sender(&clock, rs, nil, revMSS, 32*revMSS, 10000*revMSS)
	var events []simEv
	queueFree := revStart
	inflight := protocol.ByteCount(0)
	pn := protocol.PacketNumber(0)
	end := revStart.Add(c.dur)
	for now := revStart; now < end; now = now.Add(step) {
		clock = mockClock(now)
		for len(events) > 0 && events[0].t <= now {
			e := events[0]
			events = events[1:]
			if e.lost || (c.lose != nil && c.lose(s, e.pn, e.t)) {
				inflight -= revMSS
				s.OnCongestionEvent(e.pn, revMSS, inflight+revMSS)
			} else {
				rs.UpdateRTT(e.t.Sub(e.sent), 0)
				prior := inflight
				inflight -= revMSS
				s.OnPacketAcked(e.pn, revMSS, prior, e.t)
			}
			s.GetCongestionWindow()
			if c.after != nil && c.after(s, e.t) {
				return s
			}
		}
		for s.CanSend(inflight) && s.HasPacingBudget(now) {
			pn++
			s.OnPacketSent(now, inflight, pn, revMSS, true)
			inflight += revMSS
			arrive := now.Add(c.rtt / 2)
			qdelay := max(queueFree.Sub(arrive), 0)
			if int(float64(qdelay)/1e9*c.rate) > c.buf {
				events = insert(events, simEv{t: now.Add(c.rtt + c.rtt/2), pn: pn, lost: true})
				continue
			}
			dep := arrive
			if queueFree > dep {
				dep = queueFree
			}
			dep = dep.Add(time.Duration(float64(revMSS) / c.rate * 1e9))
			queueFree = dep
			events = insert(events, simEv{t: dep.Add(c.rtt / 2), pn: pn, sent: now})
		}
	}
	return s
}

// revCleanPath has a buffer deep enough that the path itself never drops.
func revCleanPath() revCfg {
	return revCfg{rate: 50e6, rtt: 100 * time.Millisecond, buf: 50000000, dur: 60 * time.Second}
}

type revBurstResult struct {
	armed    bool
	lowered  bool
	lostPkts int
	perRound uint64 // bytes delivered in the loss round before the burst
	lostPNs  []protocol.PacketNumber
}

// revBurst waits for ProbeBW cruise with no lower bounds. Then it reports
// frac of one round of delivered bytes as lost, in one run of packets. The
// first loss comes phase round trips after a loss round boundary. onBurstDone
// runs once, after the last loss of the burst.
func revBurst(t *testing.T, frac, phase float64, onBurstDone func(s *bbr3Sender, r *revBurstResult)) revBurstResult {
	t.Helper()
	c := revCleanPath()
	var r revBurstResult
	var t0 monotime.Time
	var lastLRD, prevDelivered uint64
	toLose := 0
	done := false
	c.after = func(s *bbr3Sender, now monotime.Time) bool {
		boundary := s.lossRoundDelivered != lastLRD && !s.lossInRound
		lastLRD = s.lossRoundDelivered
		if !r.armed {
			if !boundary {
				return false
			}
			quiet := now.Sub(revStart) > 8*time.Second && s.mode == b3ProbeBW && s.cycleIdx == b3ProbeCruise &&
				s.bwLo == b3Inf && s.inflightLo == b3Inf && s.caState == b3CAOpen &&
				s.nowUS()-s.cycleMstamp < 1000*1000
			if quiet && prevDelivered != 0 {
				r.perRound = s.delivered - prevDelivered
				toLose = int(math.Ceil(frac * float64(r.perRound) / float64(revMSS)))
				t0 = now
				r.armed = true
			}
			prevDelivered = s.delivered
			return false
		}
		if r.lostPkts == toLose && !done {
			done = true
			if onBurstDone != nil {
				onBurstDone(s, &r)
			}
		}
		if s.bwLo != b3Inf || s.inflightLo != b3Inf {
			r.lowered = true
		}
		if s.isProbingBandwidth() {
			t.Fatalf("sender left the non-probing phases %v after the round boundary", now.Sub(t0))
		}
		return now.Sub(t0) > 4*c.rtt
	}
	c.lose = func(s *bbr3Sender, pn protocol.PacketNumber, now monotime.Time) bool {
		if !r.armed || r.lostPkts >= toLose || float64(now.Sub(t0)) < phase*float64(c.rtt) {
			return false
		}
		r.lostPkts++
		r.lostPNs = append(r.lostPNs, pn)
		return true
	}
	revRun(c)
	if !r.armed {
		t.Fatal("the sender never reached a quiet ProbeBW cruise")
	}
	return r
}

// A loss burst of 3% of one round is above the 2% threshold. It must lower
// the bounds wherever in the loss round the first loss is detected.
func TestBBR3LossGateBurstAboveThresholdAtAnyRoundPhase(t *testing.T) {
	for _, phase := range []float64{0.02, 0.5, 0.95} {
		r := revBurst(t, 0.03, phase, nil)
		rate := float64(r.lostPkts) * float64(revMSS) / float64(r.perRound)
		t.Logf("phase %.2f: lost %d packets, %.2f%% of the %d bytes delivered per round, lowered=%v",
			phase, r.lostPkts, 100*rate, r.perRound, r.lowered)
		if !r.lowered {
			t.Errorf("phase %.2f: a burst of %.2f%% of one round did not lower bw_lo or inflight_lo", phase, 100*rate)
		}
	}
}

// A burst below the threshold never lowers the bounds.
func TestBBR3LossGateBurstBelowThresholdKeepsBounds(t *testing.T) {
	for _, phase := range []float64{0.02, 0.5, 0.95} {
		if r := revBurst(t, 0.015, phase, nil); r.lowered {
			t.Errorf("phase %.2f: a burst of 1.5%% of one round lowered the bounds", phase)
		}
	}
}

// Spurious losses that are undone before the loss round ends must not count
// in the loss rate of that round.
func TestBBR3LossGateUndoBeforeRoundEndDropsTheLosses(t *testing.T) {
	r := revBurst(t, 0.05, 0.1, func(s *bbr3Sender, r *revBurstResult) {
		for _, pn := range r.lostPNs {
			s.OnSpuriousLoss(pn)
		}
		if s.epValid {
			t.Fatal("the undo did not run")
		}
	})
	if r.lowered {
		t.Error("losses that were undone lowered the bounds at the end of the round")
	}
}

// Losses above the threshold lower the bounds, and the undo restores them.
func TestBBR3LossGateUndoAfterRoundEndRestoresBounds(t *testing.T) {
	c := revCleanPath()
	var s0 *bbr3Sender
	var lostPNs []protocol.PacketNumber
	armed, lowered, undone := false, false, false
	c.after = func(s *bbr3Sender, now monotime.Time) bool {
		s0 = s
		if !armed {
			armed = now.Sub(revStart) > 8*time.Second && s.mode == b3ProbeBW && s.cycleIdx == b3ProbeCruise &&
				s.bwLo == b3Inf && s.inflightLo == b3Inf && s.caState == b3CAOpen && s.nowUS()-s.cycleMstamp < 1000*1000
			return false
		}
		if !lowered && s.bwLo != b3Inf && s.inflightLo != b3Inf {
			lowered = true
			for _, pn := range lostPNs {
				s.OnSpuriousLoss(pn)
			}
			undone = true
			return true
		}
		return false
	}
	c.lose = func(s *bbr3Sender, pn protocol.PacketNumber, now monotime.Time) bool {
		if !armed || len(lostPNs) >= 400 {
			return false
		}
		lostPNs = append(lostPNs, pn)
		return true
	}
	revRun(c)
	if !lowered || !undone {
		t.Fatalf("a burst of 400 packets did not lower the bounds (armed=%v)", armed)
	}
	if s0.bwLo != b3Inf || s0.inflightLo != b3Inf {
		t.Errorf("undo left bw_lo=%d inflight_lo=%d, want both unset", s0.bwLo, s0.inflightLo)
	}
}

// periodicLoss reports every nth packet lost between from and to.
func periodicLoss(n int, from, to time.Duration) func(*bbr3Sender, protocol.PacketNumber, monotime.Time) bool {
	i := 0
	return func(_ *bbr3Sender, _ protocol.PacketNumber, now monotime.Time) bool {
		if d := now.Sub(revStart); d < from || d > to {
			return false
		}
		i++
		return i%n == 0
	}
}

// Many rounds with a loss rate just below the threshold never lower the
// bounds. A loss rate just above it does.
func TestBBR3LossGateSteadyLossAroundThreshold(t *testing.T) {
	run := func(n int) (lowered bool, rounds int) {
		c := revCleanPath()
		c.dur = 20 * time.Second
		c.lose = periodicLoss(n, 8*time.Second, 20*time.Second)
		var lastLRD uint64
		c.after = func(s *bbr3Sender, now monotime.Time) bool {
			if now.Sub(revStart) < 8*time.Second {
				return false
			}
			if s.lossRoundDelivered != lastLRD {
				lastLRD = s.lossRoundDelivered
				if !s.lossInRound {
					rounds++
				}
			}
			lowered = lowered || s.bwLo != b3Inf || s.inflightLo != b3Inf
			return false
		}
		revRun(c)
		return
	}
	if lowered, rounds := run(60); lowered {
		t.Errorf("1.67%% loss lowered the bounds (%d loss rounds)", rounds)
	} else {
		t.Logf("1.67%% loss over %d loss rounds: bounds unset", rounds)
	}
	if lowered, _ := run(40); !lowered {
		t.Error("2.5% loss never lowered the bounds")
	}
}

// Loss never lowers a bound in Startup, ProbeBW refill and ProbeBW up. Loss
// below the threshold lowers none in any state. Loss above it lowers them in
// ProbeBW down, ProbeBW cruise and ProbeRTT.
func TestBBR3LossGateLoweringPerState(t *testing.T) {
	names := map[[2]int]string{
		{int(b3Startup), 0}: "startup", {int(b3Drain), 0}: "drain", {int(b3ProbeRTT), 0}: "probe_rtt",
		{int(b3ProbeBW), b3ProbeUp}: "up", {int(b3ProbeBW), b3ProbeDown}: "down",
		{int(b3ProbeBW), b3ProbeCruise}: "cruise", {int(b3ProbeBW), b3ProbeRefill}: "refill",
	}
	for _, n := range []int{500, 67, 40, 20} {
		c := revCleanPath()
		c.buf = 5000000
		c.dur = 40 * time.Second
		c.lose = periodicLoss(n, 0, c.dur)
		lowerings := map[string]int{}
		events := map[string]int{}
		prevBw, prevInfl := uint64(b3Inf), uint64(b3Inf)
		c.after = func(s *bbr3Sender, now monotime.Time) bool {
			k := [2]int{int(s.mode), s.cycleIdx}
			if s.mode != b3ProbeBW {
				k[1] = 0
			}
			events[names[k]]++
			if s.bwLo < prevBw || s.inflightLo < prevInfl {
				lowerings[names[k]]++
			}
			prevBw, prevInfl = s.bwLo, s.inflightLo
			return false
		}
		revRun(c)
		t.Logf("loss 1/%d: lowerings=%v events=%v", n, lowerings, events)
		for _, st := range []string{"startup", "up", "refill"} {
			if lowerings[st] != 0 {
				t.Errorf("loss 1/%d lowered a bound in %s", n, st)
			}
		}
		if n > 52 && len(lowerings) != 0 {
			t.Errorf("loss 1/%d is below the threshold and lowered a bound: %v", n, lowerings)
		}
		if n < 51 {
			for _, st := range []string{"down", "cruise", "probe_rtt"} {
				if lowerings[st] == 0 {
					t.Errorf("loss 1/%d is above the threshold and lowered no bound in %s", n, st)
				}
			}
		}
	}
}

// revProbeBurst reports frac of one round trip of the path capacity as lost, in one run of
// packets that starts while the sender probes for bandwidth in ProbeBW up.
func revProbeBurst(t *testing.T, frac float64) (probeEnded, lowered bool) {
	t.Helper()
	c := revCleanPath()
	toLose := int(math.Ceil(frac * c.rate * c.rtt.Seconds() / float64(revMSS)))
	armed := false
	lostPkts := 0
	var t0 monotime.Time
	c.after = func(s *bbr3Sender, now monotime.Time) bool {
		if !armed {
			if now.Sub(revStart) > 8*time.Second && s.mode == b3ProbeBW && s.cycleIdx == b3ProbeUp &&
				s.bwProbeSamples && s.caState == b3CAOpen && s.nowUS()-s.cycleMstamp > 200*1000 {
				armed = true
				t0 = now
			}
			return false
		}
		probeEnded = probeEnded || s.cycleIdx != b3ProbeUp
		lowered = lowered || s.bwLo != b3Inf || s.inflightLo != b3Inf
		return now.Sub(t0) > 4*c.rtt
	}
	c.lose = func(s *bbr3Sender, pn protocol.PacketNumber, now monotime.Time) bool {
		if !armed || lostPkts >= toLose {
			return false
		}
		lostPkts++
		return true
	}
	revRun(c)
	if !armed {
		t.Fatal("the sender never probed for bandwidth")
	}
	return
}

// A burst that ends a bandwidth probe is absorbed by inflight_hi, as in the
// reference: resetCongestionSignals restarts the loss round at probe down.
// Only a much larger burst also lowers bw_lo and inflight_lo.
func TestBBR3LossGateProbeEndingBurst(t *testing.T) {
	if ended, lowered := revProbeBurst(t, 0.03); !ended || lowered {
		t.Errorf("3%% burst in ProbeBW up: probe_ended=%v lower_bounds_set=%v, want true false", ended, lowered)
	}
	if ended, lowered := revProbeBurst(t, 0.10); !ended || !lowered {
		t.Errorf("10%% burst in ProbeBW up: probe_ended=%v lower_bounds_set=%v, want true true", ended, lowered)
	}
}
