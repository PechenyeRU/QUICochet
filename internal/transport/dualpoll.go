package transport

import (
	"errors"
	"fmt"
	"net/netip"
	"sync/atomic"
	"syscall"

	"golang.org/x/sys/unix"
)

// dualReceiver is one non-blocking recv per IP family. Used by
// dualPollRecv to dispatch v4 vs v6 work.
//
//   - retry=true means "no usable packet this time, keep polling"
//     (EAGAIN, EINTR, malformed packet, source not in peer-spoof set,
//     wrong type/id/etc). Caller continues to the next ready fd or
//     re-polls.
//   - retry=false + err=nil means a real packet was delivered; return
//     n / src to the caller of dualPollRecv.
//   - err != nil means a fatal recv error; abort the entire Receive.
//
// The methods must be safe to call only when their respective fd is open
// (the helper does not pass any state: the transport holds the fd +
// peer-spoof set + parsing logic).
type dualReceiver interface {
	tryRecvIPv4(dst, buf []byte) (n int, src netip.AddrPort, retry bool, err error)
	tryRecvIPv6(dst, buf []byte) (n int, src netip.AddrPort, retry bool, err error)
}

// waitReadable blocks until one of fd4 / fd6 (either may be -1) or
// shutPipeRd is readable. It returns which data fds are ready, or
// ErrConnectionClosed when the shutdown pipe fires or an fd is gone.
func waitReadable(fd4, fd6, shutPipeRd int) (ready4, ready6 bool, err error) {
	var fds [3]unix.PollFd
	n := 0
	v4Idx, v6Idx := -1, -1
	if fd4 >= 0 {
		v4Idx = n
		fds[n] = unix.PollFd{Fd: int32(fd4), Events: unix.POLLIN}
		n++
	}
	if fd6 >= 0 {
		v6Idx = n
		fds[n] = unix.PollFd{Fd: int32(fd6), Events: unix.POLLIN}
		n++
	}
	pipeIdx := n
	fds[n] = unix.PollFd{Fd: int32(shutPipeRd), Events: unix.POLLIN}
	n++

	for {
		_, perr := unix.Poll(fds[:n], -1)
		if perr != nil {
			if perr == syscall.EINTR {
				continue
			}
			if errors.Is(perr, syscall.EBADF) {
				return false, false, ErrConnectionClosed
			}
			return false, false, fmt.Errorf("poll: %w", perr)
		}
		if fds[pipeIdx].Revents&unix.POLLIN != 0 {
			return false, false, ErrConnectionClosed
		}
		// POLLERR without POLLIN means a pending socket error (e.g. after an
		// ICMP unreachable). Only recvfrom clears it, so treat it as ready;
		// otherwise poll returns at once forever and the loop spins.
		const ready = unix.POLLIN | unix.POLLERR | unix.POLLHUP | unix.POLLNVAL
		ready4 = v4Idx >= 0 && fds[v4Idx].Revents&ready != 0
		ready6 = v6Idx >= 0 && fds[v6Idx].Revents&ready != 0
		return ready4, ready6, nil
	}
}

// dualPollRecv runs the icmp / raw transports' "recv on v4 + v6, wait on
// both + shutPipe when idle" loop. Centralises a pattern that was
// duplicated nearly line-for-line across the two transports.
//
// Either or both of recvFd4 / recvFd6 may be -1 (single-stack); the
// matching tryRecv is then never called. shutPipeRd must always be a
// valid read end. shut is set together with every write to the shutdown
// pipe: it is checked before each recv, so the loop stops at once even
// when a busy socket never reaches the poll.
//
// Each round tries a non-blocking recv first and polls only when every
// socket is empty: a busy link costs one syscall per packet.
func dualPollRecv(r dualReceiver, recvFd4, recvFd6, shutPipeRd int, shut *atomic.Bool, dst, buf []byte) (int, netip.AddrPort, error) {
	if recvFd4 == -1 && recvFd6 == -1 {
		return 0, netip.AddrPort{}, errors.New("no receive socket available")
	}

	try4, try6 := recvFd4 >= 0, recvFd6 >= 0
	for {
		if shut.Load() {
			return 0, netip.AddrPort{}, ErrConnectionClosed
		}
		if try4 {
			n, src, retry, rerr := r.tryRecvIPv4(dst, buf)
			if rerr != nil {
				return 0, netip.AddrPort{}, rerr
			}
			if !retry {
				return n, src, nil
			}
		}
		if try6 {
			n, src, retry, rerr := r.tryRecvIPv6(dst, buf)
			if rerr != nil {
				return 0, netip.AddrPort{}, rerr
			}
			if !retry {
				return n, src, nil
			}
		}

		var err error
		try4, try6, err = waitReadable(recvFd4, recvFd6, shutPipeRd)
		if err != nil {
			return 0, netip.AddrPort{}, err
		}
		// Spurious wake or every ready fd produced retry: loop and poll again.
	}
}
