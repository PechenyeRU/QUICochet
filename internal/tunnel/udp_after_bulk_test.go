package tunnel

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"net"
	"os"
	"sort"
	"sync/atomic"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
)

// delayPacketConn delays every outgoing packet by a fixed time. Two of them,
// one per peer, give a loopback path a round-trip time of 2*delay.
type delayPacketConn struct {
	net.PacketConn
	delay time.Duration
	q     chan delayedPacket
}

type delayedPacket struct {
	at   time.Time
	data []byte
	addr net.Addr
}

func newDelayPacketConn(t *testing.T, delay time.Duration) *delayPacketConn {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_ = pc.(*net.UDPConn).SetReadBuffer(4 << 20)
	_ = pc.(*net.UDPConn).SetWriteBuffer(4 << 20)
	c := &delayPacketConn{PacketConn: pc, delay: delay, q: make(chan delayedPacket, 1<<17)}
	go func() {
		for p := range c.q {
			if d := time.Until(p.at); d > 0 {
				time.Sleep(d)
			}
			_, _ = c.PacketConn.WriteTo(p.data, p.addr)
		}
	}()
	return c
}

func (c *delayPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	pkt := delayedPacket{at: time.Now().Add(c.delay), data: append([]byte(nil), p...), addr: addr}
	select {
	case c.q <- pkt:
	default:
	}
	return len(p), nil
}

type delayedPair struct {
	client, server *quic.Conn
}

// setupDelayedPair connects a client and a server over loopback with the
// tunnel's QUIC settings and the default congestion control.
func setupDelayedPair(t *testing.T, oneWay time.Duration) *delayedPair {
	t.Helper()
	sPC := newDelayPacketConn(t, oneWay)
	cPC := newDelayPacketConn(t, oneWay)
	newConf := func(component string) *quic.Config {
		conf := &quic.Config{
			KeepAlivePeriod:                5 * time.Second,
			MaxIdleTimeout:                 10 * time.Second,
			InitialStreamReceiveWindow:     initialStreamReceiveWindow,
			MaxStreamReceiveWindow:         32 << 20,
			InitialConnectionReceiveWindow: initialConnectionReceiveWindow,
			MaxConnectionReceiveWindow:     128 << 20,
			EnableDatagrams:                true,
			DisablePathMTUDiscovery:        true,
			InitialPacketSize:              initialPacketSize(1400),
		}
		applyCongestionControl(conf, "auto", component)
		return conf
	}
	ln, err := quic.Listen(sPC, generateTestTLSConfig(t), newConf("server"))
	if err != nil {
		t.Fatal(err)
	}
	accepted := make(chan *quic.Conn, 1)
	go func() {
		sess, err := ln.Accept(context.Background())
		if err == nil {
			accepted <- sess
		}
	}()
	tr := &quic.Transport{Conn: cPC}
	client, err := tr.Dial(context.Background(), sPC.LocalAddr(),
		&tls.Config{InsecureSkipVerify: true, NextProtos: []string{"quiccochet-test"}}, newConf("client"))
	if err != nil {
		t.Fatal(err)
	}
	server := <-accepted
	t.Cleanup(func() {
		client.CloseWithError(0, "done")
		server.CloseWithError(0, "done")
		ln.Close()
		tr.Close()
		sPC.Close()
		cPC.Close()
	})
	return &delayedPair{client: client, server: server}
}

// bulkStream sends on one stream from "from" to "to" for dur and returns the
// number of bytes the receiver read.
func bulkStream(t *testing.T, from, to *quic.Conn, dur time.Duration) uint64 {
	t.Helper()
	var got atomic.Uint64
	done := make(chan struct{})
	go func() {
		defer close(done)
		s, err := to.AcceptStream(context.Background())
		if err != nil {
			return
		}
		buf := make([]byte, 256<<10)
		for {
			n, err := s.Read(buf)
			got.Add(uint64(n))
			if err != nil {
				return
			}
		}
	}()
	s, err := from.OpenStreamSync(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 32<<10) // the proxy copy buffer size
	deadline := time.Now().Add(dur)
	for time.Now().Before(deadline) {
		if _, err := s.Write(buf); err != nil {
			t.Fatal(err)
		}
	}
	// Reset instead of a clean close: the flight still queued is not part of the measurement.
	s.CancelWrite(0)
	select {
	case <-done:
	case <-time.After(5 * time.Second):
	}
	return got.Load()
}

type echoRun struct {
	offered, queueDrops, received int
	p50, p99                      time.Duration
	perSecond                     []int
}

func (r echoRun) lossPct() float64 {
	if r.offered == 0 {
		return 0
	}
	return 100 * float64(r.offered-r.received) / float64(r.offered)
}

// datagramEcho offers pps datagrams from the client for dur. The server echoes
// each one back. A bounded queue sits in front of both SendDatagram calls, like
// the kernel receive buffers of the SOCKS5 relay socket and of the server route
// socket: SendDatagram blocks, so these queues hold the backlog. The latency is
// the echo round trip seen by the client.
func datagramEcho(t *testing.T, p *delayedPair, pps, size, queueLen int, dur, wait time.Duration) echoRun {
	t.Helper()
	run := echoRun{perSecond: make([]int, int((dur+wait)/time.Second)+1)}
	start := time.Now()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	pump := func(conn *quic.Conn, queue chan []byte) {
		for {
			select {
			case pkt := <-queue:
				if conn.SendDatagram(pkt) != nil {
					return
				}
			case <-ctx.Done():
				return
			}
		}
	}
	clientQueue := make(chan []byte, queueLen)
	serverQueue := make(chan []byte, queueLen)
	go pump(p.client, clientQueue)
	go pump(p.server, serverQueue)
	var serverDrops atomic.Int64
	go func() {
		for {
			msg, err := p.server.ReceiveDatagram(ctx)
			if err != nil {
				return
			}
			select {
			case serverQueue <- msg:
			default:
				serverDrops.Add(1)
			}
		}
	}()

	var lat []time.Duration
	recvDone := make(chan struct{})
	go func() {
		defer close(recvDone)
		for {
			msg, err := p.client.ReceiveDatagram(ctx)
			if err != nil {
				return
			}
			sentAt := start.Add(time.Duration(binary.BigEndian.Uint64(msg)))
			lat = append(lat, time.Since(sentAt))
			if s := int(time.Since(start) / time.Second); s < len(run.perSecond) {
				run.perSecond[s]++
			}
		}
	}()

	const tick = time.Millisecond
	perTick := pps / int(time.Second/tick)
	ticker := time.NewTicker(tick)
	defer ticker.Stop()
	for time.Since(start) < dur {
		<-ticker.C
		for range perTick {
			pkt := make([]byte, size)
			binary.BigEndian.PutUint64(pkt, uint64(time.Since(start)))
			run.offered++
			select {
			case clientQueue <- pkt:
			default:
				run.queueDrops++
			}
		}
	}
	time.Sleep(wait)
	cancel()
	<-recvDone
	run.queueDrops += int(serverDrops.Load())
	run.received = len(lat)
	if len(lat) > 0 {
		sort.Slice(lat, func(i, j int) bool { return lat[i] < lat[j] })
		run.p50 = lat[len(lat)/2]
		run.p99 = lat[len(lat)*99/100]
	}
	return run
}

// A connection that carried a bulk upload must relay a datagram flow as well
// as a fresh connection does. During the upload the server sends only small
// ack-eliciting packets. If its congestion controller takes them for a
// measurement of the path, the echo direction starts at a few packets per
// second and the relay queues hold seconds of datagrams.
func TestDatagramEchoAfterBulkUpload(t *testing.T) {
	p := setupDelayedPair(t, 50*time.Millisecond)
	bulkStream(t, p.client, p.server, 3*time.Second)
	r := datagramEcho(t, p, 20000, 1000, 2000, 3*time.Second, time.Second)
	t.Logf("offered=%d received=%d loss=%.1f%% p50=%v p99=%v per_second=%v", r.offered, r.received, r.lossPct(), r.p50, r.p99, r.perSecond)
	if r.received < r.offered/2 {
		t.Fatalf("echo collapsed after a bulk upload: %d of %d datagrams came back", r.received, r.offered)
	}
}

// TestReproUDPAfterBulk replays the e2e sequence on one connection with a
// 100 ms round-trip time: 12 s upload, 9 s idle, then 8 s of 20k pps echo.
// It only reports numbers. Run it with QUICCOCHET_REPRO=1, and QG_BBR_DEBUG=1
// to see the state of both BBR senders.
func TestReproUDPAfterBulk(t *testing.T) {
	if os.Getenv("QUICCOCHET_REPRO") == "" {
		t.Skip("set QUICCOCHET_REPRO=1 to run")
	}
	for _, tc := range []struct {
		name string
		prep func(p *delayedPair)
	}{
		{"fresh", func(*delayedPair) {}},
		{"after_client_upload", func(p *delayedPair) {
			n := bulkStream(t, p.client, p.server, 12*time.Second)
			t.Logf("upload: %.1f Mbit/s", float64(n)*8/12/1e6)
			time.Sleep(9 * time.Second)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := setupDelayedPair(t, 50*time.Millisecond)
			tc.prep(p)
			r := datagramEcho(t, p, 20000, 1000, 2000, 8*time.Second, 20*time.Second)
			t.Logf("echo replies per second: %v", r.perSecond)
			t.Logf("offered=%d queue_drops=%d received=%d loss=%.1f%% p50=%v p99=%v",
				r.offered, r.queueDrops, r.received, r.lossPct(), r.p50, r.p99)
		})
	}
}
