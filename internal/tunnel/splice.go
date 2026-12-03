package tunnel

import (
	"io"
	"log/slog"
	"net"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go"
)

// deadlineReader and deadlineWriter are the halves shared by *quic.Stream
// and net.Conn.
type deadlineReader interface {
	io.Reader
	SetReadDeadline(time.Time) error
}

type deadlineWriter interface {
	io.Writer
	SetWriteDeadline(time.Time) error
}

// splice copies data both ways between a QUIC stream and a plain conn
// until both directions have finished. It is the single copy path for
// SOCKS, port-forward and reverse-forward streams on both ends.
//
// A clean EOF on one side is forwarded as a half-close (stream FIN or
// TCP CloseWrite), so protocols that answer only after the peer's EOF
// keep working. After one direction has finished, a read or a write in
// the other one may block for at most idleAfterHalfClose before both
// sides are aborted. Any copy error aborts both sides at once:
// cancelling the stream alone does not unblock a Read on the plain conn.
//
// onRecv reports bytes copied stream->other and onSent bytes copied
// other->stream; either may be nil.
func splice(stream *quic.Stream, other net.Conn, idleAfterHalfClose time.Duration, logTarget string, onRecv, onSent func(n int64)) {
	const (
		dirRecv = iota // stream -> other
		dirSent        // other -> stream
	)
	type result struct {
		dir int
		n   int64
		err error
	}

	var halfClosed atomic.Bool
	done := make(chan result, 2)

	go func() {
		n, err := copyHalf(other, stream, &halfClosed, idleAfterHalfClose)
		if err == nil {
			if cw, ok := other.(interface{ CloseWrite() error }); ok {
				_ = cw.CloseWrite()
			}
		}
		done <- result{dirRecv, n, err}
	}()
	go func() {
		n, err := copyHalf(stream, other, &halfClosed, idleAfterHalfClose)
		if err == nil {
			_ = stream.Close()
		}
		done <- result{dirSent, n, err}
	}()

	abort := func() {
		stream.CancelRead(0)
		stream.CancelWrite(0)
		_ = other.SetDeadline(time.Now())
	}

	for i := range 2 {
		r := <-done
		switch r.dir {
		case dirRecv:
			if onRecv != nil {
				onRecv(r.n)
			}
		case dirSent:
			if onSent != nil {
				onSent(r.n)
			}
		}
		slog.Debug("splice: direction finished", "component", "quic", "target", logTarget,
			"direction", r.dir, "bytes", r.n, "error", r.err)
		if r.err != nil {
			abort()
			continue
		}
		if i == 0 {
			halfClosed.Store(true)
			// The remaining direction may already be blocked in Read or
			// Write, so arm its deadlines here; copyHalf re-arms them.
			deadline := time.Now().Add(idleAfterHalfClose)
			if r.dir == dirRecv {
				_ = other.SetReadDeadline(deadline)
				_ = stream.SetWriteDeadline(deadline)
			} else {
				_ = stream.SetReadDeadline(deadline)
				_ = other.SetWriteDeadline(deadline)
			}
		}
	}
}

// copyHalf copies src to dst with a pooled buffer. Plain Read/Write calls
// are used on purpose: io.CopyBuffer would hand the copy to
// TCPConn.ReadFrom/WriteTo, which ignore the buffer and allocate 32 KB
// per call. A clean EOF returns a nil error.
func copyHalf(dst deadlineWriter, src deadlineReader, halfClosed *atomic.Bool, idle time.Duration) (int64, error) {
	bufPtr := proxyCopyPool.Get().(*[]byte)
	defer proxyCopyPool.Put(bufPtr)
	buf := *bufPtr

	var total int64
	for {
		if halfClosed.Load() {
			_ = src.SetReadDeadline(time.Now().Add(idle))
		}
		n, rerr := src.Read(buf)
		if n > 0 {
			if halfClosed.Load() {
				_ = dst.SetWriteDeadline(time.Now().Add(idle))
			}
			w, werr := dst.Write(buf[:n])
			total += int64(w)
			if werr != nil {
				return total, werr
			}
			if w != n {
				return total, io.ErrShortWrite
			}
		}
		if rerr == io.EOF {
			return total, nil
		}
		if rerr != nil {
			return total, rerr
		}
	}
}
