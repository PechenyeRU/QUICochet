package transport

import (
	"bytes"
	"errors"
	"net"
	"net/netip"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func udpConnFd(t *testing.T, conn *net.UDPConn) int {
	t.Helper()
	rc, err := conn.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	var fd int
	if err := rc.Control(func(f uintptr) { fd = int(f) }); err != nil {
		t.Fatal(err)
	}
	return fd
}

func listenUDPOrSkip(t *testing.T, network, addr string) *net.UDPConn {
	t.Helper()
	conn, err := net.ListenUDP(network, net.UDPAddrFromAddrPort(netip.MustParseAddrPort(addr)))
	if err != nil {
		t.Skipf("cannot listen on %s: %v", addr, err)
	}
	t.Cleanup(func() { conn.Close() })
	return conn
}

func readDatagram(t *testing.T, conn *net.UDPConn) []byte {
	t.Helper()
	buf := make([]byte, 2048)
	conn.SetReadDeadline(time.Now().Add(time.Second))
	n, _, err := conn.ReadFromUDPAddrPort(buf)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	return buf[:n]
}

func TestSendmsgToDelivers(t *testing.T) {
	payload := bytes.Repeat([]byte{0xab}, 700)

	t.Run("IPv4 with pktinfo", func(t *testing.T) {
		rx := listenUDPOrSkip(t, "udp4", "127.0.0.1:0")
		tx := listenUDPOrSkip(t, "udp4", "127.0.0.1:0")
		oob := make([]byte, unix.CmsgSpace(pktinfo4Size))
		buildPktinfo4(oob, &[4]byte{127, 0, 0, 1})
		dst := rx.LocalAddr().(*net.UDPAddr).AddrPort()

		if err := sendmsgTo(udpConnFd(t, tx), payload, oob, dst, 0); err != nil {
			t.Fatalf("sendmsgTo: %v", err)
		}
		if got := readDatagram(t, rx); !bytes.Equal(got, payload) {
			t.Fatalf("payload mismatch: got %d bytes", len(got))
		}
	})

	t.Run("IPv6 with pktinfo", func(t *testing.T) {
		rx := listenUDPOrSkip(t, "udp6", "[::1]:0")
		tx := listenUDPOrSkip(t, "udp6", "[::1]:0")
		oob := make([]byte, unix.CmsgSpace(pktinfo6Size))
		buildPktinfo6(oob, &[16]byte{15: 1})
		dst := rx.LocalAddr().(*net.UDPAddr).AddrPort()

		if err := sendmsgTo(udpConnFd(t, tx), payload, oob, dst, 0); err != nil {
			t.Fatalf("sendmsgTo: %v", err)
		}
		if got := readDatagram(t, rx); !bytes.Equal(got, payload) {
			t.Fatalf("payload mismatch: got %d bytes", len(got))
		}
	})

	t.Run("IPv4 mapped on a dual-stack socket", func(t *testing.T) {
		rx := listenUDPOrSkip(t, "udp4", "127.0.0.1:0")
		tx := listenUDPOrSkip(t, "udp", "[::]:0")
		dst4 := rx.LocalAddr().(*net.UDPAddr).AddrPort()
		dst := netip.AddrPortFrom(netip.AddrFrom16(dst4.Addr().As16()), dst4.Port())

		if err := sendmsgTo(udpConnFd(t, tx), payload, nil, dst, 0); err != nil {
			t.Fatalf("sendmsgTo: %v", err)
		}
		if got := readDatagram(t, rx); !bytes.Equal(got, payload) {
			t.Fatalf("payload mismatch: got %d bytes", len(got))
		}
	})
}

func TestSendmsgToErrnoMatches(t *testing.T) {
	// A closed fd gives EBADF: the bare Errno must survive errors.Is.
	err := sendmsgTo(-1, []byte("x"), nil, netip.MustParseAddrPort("127.0.0.1:9"), 0)
	if !errors.Is(err, syscall.EBADF) {
		t.Fatalf("err = %v, want EBADF", err)
	}
}

func TestSendmsgToZeroAlloc(t *testing.T) {
	rx := listenUDPOrSkip(t, "udp4", "127.0.0.1:0")
	tx := listenUDPOrSkip(t, "udp4", "127.0.0.1:0")
	fd := udpConnFd(t, tx)
	oob := make([]byte, unix.CmsgSpace(pktinfo4Size))
	buildPktinfo4(oob, &[4]byte{127, 0, 0, 1})
	dst := rx.LocalAddr().(*net.UDPAddr).AddrPort()
	payload := make([]byte, 1200)

	allocs := testing.AllocsPerRun(200, func() {
		if err := sendmsgTo(fd, payload, oob, dst, 0); err != nil && !errors.Is(err, syscall.EAGAIN) && !errors.Is(err, syscall.ENOBUFS) {
			t.Fatal(err)
		}
	})
	if allocs != 0 {
		t.Errorf("sendmsgTo allocs/op = %v, want 0", allocs)
	}
}

func TestRecvfromInet(t *testing.T) {
	t.Run("IPv4", func(t *testing.T) {
		rx := listenUDPOrSkip(t, "udp4", "127.0.0.1:0")
		tx := listenUDPOrSkip(t, "udp4", "127.0.0.1:0")
		fd := udpConnFd(t, rx)
		buf := make([]byte, 64)

		if _, _, err := recvfromInet4(fd, buf, syscall.MSG_DONTWAIT); err != syscall.EAGAIN {
			t.Fatalf("empty socket: err = %v, want EAGAIN", err)
		}
		if _, err := tx.WriteToUDPAddrPort([]byte("hello"), rx.LocalAddr().(*net.UDPAddr).AddrPort()); err != nil {
			t.Fatal(err)
		}
		waitReadableT(t, fd)
		n, src, err := recvfromInet4(fd, buf, syscall.MSG_DONTWAIT)
		if err != nil || string(buf[:n]) != "hello" || src != [4]byte{127, 0, 0, 1} {
			t.Fatalf("got n=%d src=%v err=%v", n, src, err)
		}
		allocs := testing.AllocsPerRun(100, func() { recvfromInet4(fd, buf, syscall.MSG_DONTWAIT) })
		if allocs != 0 {
			t.Errorf("recvfromInet4 allocs/op = %v, want 0", allocs)
		}
	})

	t.Run("IPv6", func(t *testing.T) {
		rx := listenUDPOrSkip(t, "udp6", "[::1]:0")
		tx := listenUDPOrSkip(t, "udp6", "[::1]:0")
		fd := udpConnFd(t, rx)
		buf := make([]byte, 64)

		if _, _, err := recvfromInet6(fd, buf, syscall.MSG_DONTWAIT); err != syscall.EAGAIN {
			t.Fatalf("empty socket: err = %v, want EAGAIN", err)
		}
		if _, err := tx.WriteToUDPAddrPort([]byte("hello"), rx.LocalAddr().(*net.UDPAddr).AddrPort()); err != nil {
			t.Fatal(err)
		}
		waitReadableT(t, fd)
		n, src, err := recvfromInet6(fd, buf, syscall.MSG_DONTWAIT)
		if err != nil || string(buf[:n]) != "hello" || src != [16]byte{15: 1} {
			t.Fatalf("got n=%d src=%v err=%v", n, src, err)
		}
	})
}

func waitReadableT(t *testing.T, fd int) {
	t.Helper()
	fds := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
	if n, err := unix.Poll(fds, 1000); err != nil || n != 1 {
		t.Fatalf("poll: n=%d err=%v", n, err)
	}
}

// udpFakeReceiver reads datagrams from one UDP socket per family.
type udpFakeReceiver struct {
	fd4, fd6 int
}

func (r *udpFakeReceiver) tryRecvIPv4(dst, buf []byte) (int, netip.AddrPort, bool, error) {
	rn, from, err := recvfromInet4(r.fd4, buf, syscall.MSG_DONTWAIT)
	if err == syscall.EAGAIN {
		return 0, netip.AddrPort{}, true, nil
	}
	if err != nil {
		return 0, netip.AddrPort{}, false, err
	}
	return copy(dst, buf[:rn]), netip.AddrPortFrom(netip.AddrFrom4(from), 4), false, nil
}

func (r *udpFakeReceiver) tryRecvIPv6(dst, buf []byte) (int, netip.AddrPort, bool, error) {
	rn, from, err := recvfromInet6(r.fd6, buf, syscall.MSG_DONTWAIT)
	if err == syscall.EAGAIN {
		return 0, netip.AddrPort{}, true, nil
	}
	if err != nil {
		return 0, netip.AddrPort{}, false, err
	}
	return copy(dst, buf[:rn]), netip.AddrPortFrom(netip.AddrFrom16(from), 6), false, nil
}

func TestDualPollRecv(t *testing.T) {
	rx4 := listenUDPOrSkip(t, "udp4", "127.0.0.1:0")
	rx6 := listenUDPOrSkip(t, "udp6", "[::1]:0")
	tx4 := listenUDPOrSkip(t, "udp4", "127.0.0.1:0")
	tx6 := listenUDPOrSkip(t, "udp6", "[::1]:0")
	r := &udpFakeReceiver{fd4: udpConnFd(t, rx4), fd6: udpConnFd(t, rx6)}

	var pipe [2]int
	if err := syscall.Pipe(pipe[:]); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { syscall.Close(pipe[0]); syscall.Close(pipe[1]) })
	var shut atomic.Bool
	dst := make([]byte, 64)
	buf := make([]byte, 64)

	type result struct {
		n   int
		src netip.AddrPort
		err error
	}
	recv := func() <-chan result {
		ch := make(chan result, 1)
		go func() {
			n, src, err := dualPollRecv(r, r.fd4, r.fd6, pipe[0], &shut, dst, buf)
			ch <- result{n, src, err}
		}()
		return ch
	}
	wait := func(ch <-chan result) result {
		select {
		case res := <-ch:
			return res
		case <-time.After(2 * time.Second):
			t.Fatal("dualPollRecv did not return")
			return result{}
		}
	}

	// Blocked on an empty socket, then woken by a v6 packet.
	ch := recv()
	time.Sleep(50 * time.Millisecond)
	if _, err := tx6.WriteToUDPAddrPort([]byte("six"), rx6.LocalAddr().(*net.UDPAddr).AddrPort()); err != nil {
		t.Fatal(err)
	}
	if res := wait(ch); res.err != nil || string(dst[:res.n]) != "six" || res.src.Port() != 6 {
		t.Fatalf("v6 wake: %+v", res)
	}

	// Packet already queued: returned without waiting.
	if _, err := tx4.WriteToUDPAddrPort([]byte("four"), rx4.LocalAddr().(*net.UDPAddr).AddrPort()); err != nil {
		t.Fatal(err)
	}
	waitReadableT(t, r.fd4)
	if res := wait(recv()); res.err != nil || string(dst[:res.n]) != "four" || res.src.Port() != 4 {
		t.Fatalf("queued v4: %+v", res)
	}

	// Shutdown pipe wakes a blocked receive.
	ch = recv()
	time.Sleep(50 * time.Millisecond)
	syscall.Write(pipe[1], []byte{0})
	if res := wait(ch); !errors.Is(res.err, ErrConnectionClosed) {
		t.Fatalf("pipe shutdown: err = %v, want ErrConnectionClosed", res.err)
	}

	// The shut flag stops the loop even when a socket has data queued.
	shut.Store(true)
	if _, err := tx4.WriteToUDPAddrPort([]byte("late"), rx4.LocalAddr().(*net.UDPAddr).AddrPort()); err != nil {
		t.Fatal(err)
	}
	if res := wait(recv()); !errors.Is(res.err, ErrConnectionClosed) {
		t.Fatalf("shut flag: err = %v, want ErrConnectionClosed", res.err)
	}
}

func TestUDPTransportReceiveUnmapsAndFilters(t *testing.T) {
	conn := listenUDPOrSkip(t, "udp", "[::]:0")
	tr := &UDPTransport{
		recvConn:      conn,
		peerSpoofSet4: map[[4]byte]struct{}{{127, 0, 0, 1}: {}},
	}
	dst := conn.LocalAddr().(*net.UDPAddr).AddrPort()
	dst = netip.AddrPortFrom(netip.AddrFrom4([4]byte{127, 0, 0, 1}), dst.Port())

	tx := listenUDPOrSkip(t, "udp4", "127.0.0.1:0")
	if _, err := tx.WriteToUDPAddrPort([]byte("hi"), dst); err != nil {
		t.Fatal(err)
	}
	conn.SetReadDeadline(time.Now().Add(time.Second))
	buf := make([]byte, 64)
	n, src, err := tr.Receive(buf)
	if err != nil || string(buf[:n]) != "hi" {
		t.Fatalf("Receive: n=%d err=%v", n, err)
	}
	if want := tx.LocalAddr().(*net.UDPAddr).AddrPort(); src != want {
		t.Fatalf("src = %v, want unmapped %v", src, want)
	}

	// A source outside the peer-spoof set is dropped.
	tr.peerSpoofSet4 = map[[4]byte]struct{}{{10, 9, 9, 9}: {}}
	if _, err := tx.WriteToUDPAddrPort([]byte("no"), dst); err != nil {
		t.Fatal(err)
	}
	conn.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
	if _, _, err := tr.Receive(buf); err == nil {
		t.Fatal("Receive accepted a source outside peerSpoofSet4")
	}
}

func TestUDPTransportAcceptSrc(t *testing.T) {
	tr := &UDPTransport{
		peerSpoofSet4: map[[4]byte]struct{}{{192, 0, 2, 1}: {}},
		peerSpoofSet6: map[[16]byte]struct{}{netip.MustParseAddr("2001:db8::1").As16(): {}},
	}
	for _, tc := range []struct {
		addr string
		want bool
	}{
		{"192.0.2.1", true},
		{"::ffff:192.0.2.1", true},
		{"192.0.2.2", false},
		{"2001:db8::1", true},
		{"2001:db8::2", false},
	} {
		if got := tr.acceptSrc(netip.MustParseAddr(tc.addr)); got != tc.want {
			t.Errorf("acceptSrc(%s) = %v, want %v", tc.addr, got, tc.want)
		}
	}

	open := &UDPTransport{}
	if !open.acceptSrc(netip.MustParseAddr("203.0.113.9")) || !open.acceptSrc(netip.MustParseAddr("2001:db8::9")) {
		t.Error("empty peer-spoof sets must accept every source")
	}
	if allocs := testing.AllocsPerRun(100, func() { tr.acceptSrc(netip.MustParseAddr("::ffff:192.0.2.1")) }); allocs != 0 {
		t.Errorf("acceptSrc allocs/op = %v, want 0", allocs)
	}
}

// A pending socket error shows up as POLLERR without POLLIN. waitReadable
// must report the fd as ready so the caller's recvfrom clears the error,
// instead of polling again forever.
func TestWaitReadableReportsPendingSocketError(t *testing.T) {
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_NONBLOCK, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)
	// A closed loopback port: the send triggers an ICMP port unreachable,
	// which sets a pending ECONNREFUSED on the connected socket.
	closed, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := closed.LocalAddr().(*net.UDPAddr).Port
	closed.Close()
	if err := unix.Connect(fd, &unix.SockaddrInet4{Port: port, Addr: [4]byte{127, 0, 0, 1}}); err != nil {
		t.Fatal(err)
	}
	if _, err := unix.Write(fd, []byte("x")); err != nil {
		t.Fatal(err)
	}
	var pipe [2]int
	if err := unix.Pipe(pipe[:]); err != nil {
		t.Fatal(err)
	}
	defer unix.Close(pipe[0])
	defer unix.Close(pipe[1])

	type result struct {
		ready bool
		err   error
	}
	done := make(chan result, 1)
	go func() {
		r4, _, err := waitReadable(fd, -1, pipe[0])
		done <- result{r4, err}
	}()
	select {
	case r := <-done:
		if r.err != nil || !r.ready {
			t.Fatalf("waitReadable = ready %v, err %v; want ready, nil", r.ready, r.err)
		}
	case <-time.After(2 * time.Second):
		unix.Write(pipe[1], []byte{1}) // release the spinning goroutine
		t.Fatal("waitReadable spun on POLLERR instead of reporting the fd ready")
	}
}

// The oob pools also reserve room for UDP_SEGMENT. Passing the whole
// pooled buffer gives the kernel a zero-length cmsg and sendmsg fails
// with EINVAL, so callers must send the slice that buildPktinfo returns.
func TestBuildPktinfoReturnsSendableSlice(t *testing.T) {
	payload := []byte("pktinfo")

	t.Run("IPv4", func(t *testing.T) {
		rx := listenUDPOrSkip(t, "udp4", "127.0.0.1:0")
		tx := listenUDPOrSkip(t, "udp4", "127.0.0.1:0")
		dst := rx.LocalAddr().(*net.UDPAddr).AddrPort()
		oobPtr := oobPool4.Get().(*[]byte)
		defer oobPool4.Put(oobPtr)

		oob := buildPktinfo4(*oobPtr, &[4]byte{127, 0, 0, 1})
		if err := sendmsgTo(udpConnFd(t, tx), payload, *oobPtr, dst, 0); err != unix.EINVAL {
			t.Fatalf("full pooled buffer: got %v, want EINVAL", err)
		}
		if err := sendmsgTo(udpConnFd(t, tx), payload, oob, dst, 0); err != nil {
			t.Fatalf("returned slice: %v", err)
		}
		if got := readDatagram(t, rx); !bytes.Equal(got, payload) {
			t.Fatalf("payload mismatch: got %q", got)
		}
	})

	t.Run("IPv6", func(t *testing.T) {
		rx := listenUDPOrSkip(t, "udp6", "[::1]:0")
		tx := listenUDPOrSkip(t, "udp6", "[::1]:0")
		dst := rx.LocalAddr().(*net.UDPAddr).AddrPort()
		oobPtr := oobPool6.Get().(*[]byte)
		defer oobPool6.Put(oobPtr)

		oob := buildPktinfo6(*oobPtr, &[16]byte{15: 1})
		if err := sendmsgTo(udpConnFd(t, tx), payload, *oobPtr, dst, 0); err != unix.EINVAL {
			t.Fatalf("full pooled buffer: got %v, want EINVAL", err)
		}
		if err := sendmsgTo(udpConnFd(t, tx), payload, oob, dst, 0); err != nil {
			t.Fatalf("returned slice: %v", err)
		}
		if got := readDatagram(t, rx); !bytes.Equal(got, payload) {
			t.Fatalf("payload mismatch: got %q", got)
		}
	})
}
