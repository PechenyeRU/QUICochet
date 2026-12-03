package tunnel

import (
	"context"
	"io"
	"net"
	"runtime"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
)

// spliceHarness accepts one stream on the server side of a loopback
// tunnel, dials target and splices the two. done closes when splice
// returns.
func spliceHarness(t *testing.T, tt *testTunnel, target net.Listener, idle time.Duration) (done chan struct{}) {
	t.Helper()
	done = make(chan struct{})
	go func() {
		defer close(done)
		st, err := tt.serverSess.AcceptStream(context.Background())
		if err != nil {
			return
		}
		tc, err := net.Dial("tcp", target.Addr().String())
		if err != nil {
			return
		}
		defer tc.Close()
		splice(st, tc, idle, "test", nil, nil)
	}()
	return done
}

func openPeerStream(t *testing.T, tt *testTunnel) *quic.Stream {
	t.Helper()
	st, err := tt.clientQUIC.OpenStreamSync(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return st
}

func waitDone(t *testing.T, done chan struct{}, within time.Duration, what string) {
	t.Helper()
	select {
	case <-done:
	case <-time.After(within):
		t.Fatalf("splice did not return within %v: %s", within, what)
	}
}

// A stream FIN must reach the target as a TCP half-close, so a target
// that answers only after EOF still gets its answer back.
func TestSpliceStreamFINBecomesTCPHalfClose(t *testing.T) {
	tt := setupTestTunnel(t)
	defer tt.cleanup()
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		n, _ := io.Copy(io.Discard, c)
		c.Write([]byte("len=" + strconv.Itoa(int(n))))
	}()
	done := spliceHarness(t, tt, ln, 10*time.Second)

	st := openPeerStream(t, tt)
	st.Write([]byte("hello"))
	st.Close()
	st.SetReadDeadline(time.Now().Add(3 * time.Second))
	resp, err := io.ReadAll(st)
	if err != nil || string(resp) != "len=5" {
		t.Fatalf("got %q, %v; want \"len=5\", nil", resp, err)
	}
	waitDone(t, done, 3*time.Second, "both directions finished")
}

// A TCP EOF from the target must reach the peer as a stream FIN while
// the peer can still send in the other direction.
func TestSpliceTCPEOFBecomesStreamFIN(t *testing.T) {
	tt := setupTestTunnel(t)
	defer tt.cleanup()
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	defer ln.Close()
	gotByTarget := make(chan string, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		c.Write([]byte("hi"))
		c.(*net.TCPConn).CloseWrite()
		b, _ := io.ReadAll(c)
		gotByTarget <- string(b)
	}()
	done := spliceHarness(t, tt, ln, 10*time.Second)

	st := openPeerStream(t, tt)
	st.Write([]byte("x"))
	st.SetReadDeadline(time.Now().Add(3 * time.Second))
	resp, err := io.ReadAll(st)
	if err != nil || string(resp) != "hi" {
		t.Fatalf("got %q, %v; want \"hi\", nil", resp, err)
	}
	st.Write([]byte("ack"))
	st.Close()
	select {
	case got := <-gotByTarget:
		if got != "xack" {
			t.Fatalf("target got %q, want \"xack\"", got)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("target never saw EOF")
	}
	waitDone(t, done, 3*time.Second, "both directions finished")
}

// After a half-close, a remaining direction that stays idle is aborted
// after the idle timeout instead of hanging forever.
func TestSpliceIdleAfterHalfCloseAborts(t *testing.T) {
	tt := setupTestTunnel(t)
	defer tt.cleanup()
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	defer ln.Close()
	targetClosed := make(chan struct{})
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		io.Copy(io.Discard, c) // sees the half-close, then never answers
		c.SetReadDeadline(time.Now().Add(5 * time.Second))
		c.Read(make([]byte, 1)) // returns once the tunnel side is closed
		close(targetClosed)
	}()
	done := spliceHarness(t, tt, ln, 200*time.Millisecond)

	st := openPeerStream(t, tt)
	st.Write([]byte("hello"))
	st.Close()
	waitDone(t, done, 3*time.Second, "idle timeout after half-close")
	select {
	case <-targetClosed:
	case <-time.After(3 * time.Second):
		t.Fatal("target conn still open after splice returned")
	}
}

// A peer reset must abort the copy towards an idle target at once. The
// old code cancelled only the stream and stayed blocked in the target
// Read forever, leaking the goroutines and the target socket.
func TestSplicePeerResetUnblocksIdleTarget(t *testing.T) {
	tt := setupTestTunnel(t)
	defer tt.cleanup()
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		c.SetReadDeadline(time.Now().Add(10 * time.Second))
		io.Copy(io.Discard, c) // idle target: never writes
	}()
	done := spliceHarness(t, tt, ln, 10*time.Second)

	st := openPeerStream(t, tt)
	st.Write([]byte("x"))
	time.Sleep(100 * time.Millisecond)
	st.CancelWrite(0)
	st.CancelRead(0)
	waitDone(t, done, 2*time.Second, "peer reset with idle target")
}

// copyHalf must use the pooled buffer: with a *net.TCPConn source,
// io.CopyBuffer would go through TCPConn.WriteTo and allocate a fresh
// 32 KB buffer per call.
func TestCopyHalfUsesPooledBuffer(t *testing.T) {
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Write(make([]byte, 4096))
			c.Close()
		}
	}()
	var halfClosed atomic.Bool
	run := func() {
		c, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		copyHalf(discardWriter{}, c.(*net.TCPConn), &halfClosed, time.Second)
		c.Close()
	}
	run() // warm the pool
	const n = 50
	var m0, m1 runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&m0)
	for range n {
		run()
	}
	runtime.ReadMemStats(&m1)
	// Dial + close cost a few KB per run; a per-call copy buffer adds 32 KB.
	if perRun := (m1.TotalAlloc - m0.TotalAlloc) / n; perRun > 16<<10 {
		t.Fatalf("copyHalf path allocated %d B per run, want < 16 KiB", perRun)
	}
}

type discardWriter struct{}

func (discardWriter) Write(p []byte) (int, error)      { return len(p), nil }
func (discardWriter) SetWriteDeadline(time.Time) error { return nil }

// After a half-close, a write blocked because the peer stopped reading
// must also be aborted after the idle timeout.
func TestSpliceBlockedWriteAfterHalfCloseAborts(t *testing.T) {
	tt := setupTestTunnel(t)
	defer tt.cleanup()
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		io.Copy(io.Discard, c) // wait for the half-close
		chunk := make([]byte, 64<<10)
		c.SetWriteDeadline(time.Now().Add(10 * time.Second))
		for {
			if _, err := c.Write(chunk); err != nil {
				return
			}
		}
	}()
	done := spliceHarness(t, tt, ln, 200*time.Millisecond)

	st := openPeerStream(t, tt)
	st.Write([]byte("req"))
	st.Close() // half-close, then never read: QUIC flow control stalls the target->stream write
	waitDone(t, done, 5*time.Second, "blocked write after half-close")
}
