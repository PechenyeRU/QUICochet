package transport

import (
	"net/netip"
	"unsafe"

	"golang.org/x/sys/unix"
)

// The helpers in this file call sendmsg, sendto and recvfrom with the
// message structures on the stack. The syscall and x/sys wrappers take a
// Sockaddr interface, which forces one heap allocation per packet. Errors
// are returned as the bare unix.Errno so errors.Is keeps matching
// EAGAIN, EINTR and ENOBUFS in isTransientSendErr.

// setSockaddrPort stores port in network byte order.
func setSockaddrPort(field *uint16, port uint16) {
	b := (*[2]byte)(unsafe.Pointer(field))
	b[0] = byte(port >> 8)
	b[1] = byte(port)
}

// sendmsgTo sends p with the control messages in oob to dst. An IPv4 dst
// builds a sockaddr_in, anything else a sockaddr_in6, so a v4-mapped dst
// goes out through an AF_INET6 socket.
func sendmsgTo(fd int, p, oob []byte, dst netip.AddrPort, flags int) error {
	var iov unix.Iovec
	var msg unix.Msghdr
	if len(p) > 0 {
		iov.Base = &p[0]
		iov.SetLen(len(p))
	}
	msg.Iov = &iov
	msg.SetIovlen(1)
	if len(oob) > 0 {
		msg.Control = &oob[0]
		msg.SetControllen(len(oob))
	}

	if addr := dst.Addr(); addr.Is4() {
		sa := unix.RawSockaddrInet4{Family: unix.AF_INET, Addr: addr.As4()}
		setSockaddrPort(&sa.Port, dst.Port())
		msg.Name = (*byte)(unsafe.Pointer(&sa))
		msg.Namelen = unix.SizeofSockaddrInet4
		return sendmsgRaw(fd, &msg, flags)
	}
	sa := unix.RawSockaddrInet6{Family: unix.AF_INET6, Addr: dst.Addr().As16()}
	setSockaddrPort(&sa.Port, dst.Port())
	msg.Name = (*byte)(unsafe.Pointer(&sa))
	msg.Namelen = unix.SizeofSockaddrInet6
	return sendmsgRaw(fd, &msg, flags)
}

func sendmsgRaw(fd int, msg *unix.Msghdr, flags int) error {
	_, _, e := unix.Syscall(unix.SYS_SENDMSG, uintptr(fd), uintptr(unsafe.Pointer(msg)), uintptr(flags))
	if e != 0 {
		return e
	}
	return nil
}

// sendtoIP sends p on a raw socket to dst with port 0.
func sendtoIP(fd int, p []byte, dst netip.Addr) error {
	var base unsafe.Pointer
	if len(p) > 0 {
		base = unsafe.Pointer(&p[0])
	}
	if dst.Is4() {
		sa := unix.RawSockaddrInet4{Family: unix.AF_INET, Addr: dst.As4()}
		return sendtoRaw(fd, base, len(p), unsafe.Pointer(&sa), unix.SizeofSockaddrInet4)
	}
	sa := unix.RawSockaddrInet6{Family: unix.AF_INET6, Addr: dst.As16()}
	return sendtoRaw(fd, base, len(p), unsafe.Pointer(&sa), unix.SizeofSockaddrInet6)
}

func sendtoRaw(fd int, p unsafe.Pointer, n int, sa unsafe.Pointer, salen uintptr) error {
	_, _, e := unix.Syscall6(unix.SYS_SENDTO, uintptr(fd), uintptr(p), uintptr(n), 0, uintptr(sa), salen)
	if e != 0 {
		return e
	}
	return nil
}

// recvfromInet4 reads one datagram from an AF_INET socket and returns the
// sender address.
func recvfromInet4(fd int, p []byte, flags int) (int, [4]byte, error) {
	var sa unix.RawSockaddrInet4
	salen := uint32(unix.SizeofSockaddrInet4)
	n, err := recvfromRaw(fd, p, flags, unsafe.Pointer(&sa), &salen)
	return n, sa.Addr, err
}

// recvfromInet6 reads one datagram from an AF_INET6 socket and returns the
// sender address.
func recvfromInet6(fd int, p []byte, flags int) (int, [16]byte, error) {
	var sa unix.RawSockaddrInet6
	salen := uint32(unix.SizeofSockaddrInet6)
	n, err := recvfromRaw(fd, p, flags, unsafe.Pointer(&sa), &salen)
	return n, sa.Addr, err
}

func recvfromRaw(fd int, p []byte, flags int, sa unsafe.Pointer, salen *uint32) (int, error) {
	var base unsafe.Pointer
	if len(p) > 0 {
		base = unsafe.Pointer(&p[0])
	}
	r, _, e := unix.Syscall6(unix.SYS_RECVFROM, uintptr(fd), uintptr(base), uintptr(len(p)), uintptr(flags), uintptr(sa), uintptr(unsafe.Pointer(salen)))
	if e != 0 {
		return 0, e
	}
	return int(r), nil
}
