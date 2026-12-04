package socks

import (
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

// SOCKS5 constants
const (
	Version5 = 0x05

	// Auth methods
	AuthNone     = 0x00
	AuthPassword = 0x02
	AuthNoAccept = 0xFF

	// Commands
	CmdConnect = 0x01
	CmdBind    = 0x02
	CmdUDP     = 0x03

	// Address types
	AddrIPv4   = 0x01
	AddrDomain = 0x03
	AddrIPv6   = 0x04

	// Reply codes
	ReplySuccess          = 0x00
	ReplyGeneralFailure   = 0x01
	ReplyNotAllowed       = 0x02
	ReplyNetUnreachable   = 0x03
	ReplyHostUnreachable  = 0x04
	ReplyConnRefused      = 0x05
	ReplyTTLExpired       = 0x06
	ReplyCmdNotSupported  = 0x07
	ReplyAddrNotSupported = 0x08
)

var (
	ErrUnsupportedVersion = errors.New("unsupported SOCKS version")
	ErrNoAcceptableAuth   = errors.New("no acceptable auth method")
	ErrUnsupportedCommand = errors.New("unsupported command")
	ErrInvalidAddress     = errors.New("invalid address")
	ErrAuthFailed         = errors.New("authentication failed")
)

// AuthCreds holds optional inbound SOCKS5 username/password
// credentials. Pass nil to NewStreamServer to keep the legacy
// no-auth behaviour. Credentials are matched in constant time.
type AuthCreds struct {
	Username string
	Password string
}

// StreamHandler is called when a CONNECT request is received.
// It receives the actual TCP connection and handles all forwarding internally.
// This allows for direct writes to the TCP socket for maximum throughput.
// Returns an error if the connection fails, or nil when the session ends.
type StreamHandler func(target string, tcpConn net.Conn) error

// UDPAssociateHandler is called when a UDP ASSOCIATE request is received.
// It receives the requested client endpoint, the TCP control connection and the local UDP socket.
// The handler owns the lifecycle of both connections.
type UDPAssociateHandler func(target string, tcpConn net.Conn, udpConn *net.UDPConn) error

// ParseUDPAssociateTarget parses the client endpoint of a UDP ASSOCIATE
// request. The handler pins the IP from the TCP control connection, so an
// unspecified IP is valid. Port 0 means the client does not know its UDP
// port (RFC 1928): the handler takes the port of the first valid datagram
// from the control IP.
func ParseUDPAssociateTarget(target string) (*net.UDPAddr, error) {
	endpoint, err := netip.ParseAddrPort(target)
	if err != nil {
		return nil, ErrInvalidAddress
	}
	return &net.UDPAddr{IP: endpoint.Addr().AsSlice(), Port: int(endpoint.Port()), Zone: endpoint.Addr().Zone()}, nil
}

// Server is a SOCKS5 proxy server
type Server struct {
	listener      net.Listener
	streamHandler StreamHandler
	udpHandler    UDPAssociateHandler

	// auth holds credentials when RFC 1929 username/password auth is
	// required. nil means no-auth mode (legacy / explicit opt-out).
	auth *AuthCreds

	// Configuration
	readTimeout time.Duration

	// State
	closed bool
	mu     sync.Mutex
	wg     sync.WaitGroup
}

// NewStreamServer creates a new SOCKS5 server. Pass auth=nil to keep the
// legacy AuthNone behaviour, or non-nil to require RFC 1929
// username/password from every client.
func NewStreamServer(listenAddr string, streamHandler StreamHandler, udpHandler UDPAssociateHandler, auth *AuthCreds) (*Server, error) {
	ln, err := net.Listen("tcp", listenAddr)
	if err != nil {
		return nil, fmt.Errorf("listen: %w", err)
	}

	return &Server{
		listener:      ln,
		streamHandler: streamHandler,
		udpHandler:    udpHandler,
		auth:          auth,
		readTimeout:   10 * time.Second,
	}, nil
}

// Addr returns the server's listen address
func (s *Server) Addr() net.Addr {
	return s.listener.Addr()
}

// Serve starts accepting connections
func (s *Server) Serve() error {
	var tempDelay time.Duration
	for {
		conn, err := s.listener.Accept()
		if err != nil {
			s.mu.Lock()
			closed := s.closed
			s.mu.Unlock()
			if closed {
				return nil
			}
			// Backoff on transient errors (EMFILE, etc.) to avoid busy loop
			if tempDelay == 0 {
				tempDelay = 5 * time.Millisecond
			} else {
				tempDelay *= 2
			}
			if tempDelay > time.Second {
				tempDelay = time.Second
			}
			time.Sleep(tempDelay)
			continue
		}
		tempDelay = 0

		s.wg.Go(func() {
			s.handleConnection(conn)
		})
	}
}

// Close closes the server
func (s *Server) Close() error {
	s.mu.Lock()
	s.closed = true
	s.mu.Unlock()

	err := s.listener.Close()
	s.wg.Wait()
	return err
}

func (s *Server) handleConnection(conn net.Conn) {
	// Set initial timeout for handshake
	_ = conn.SetDeadline(time.Now().Add(s.readTimeout))

	// Handle auth negotiation
	if err := s.handleAuth(conn); err != nil {
		conn.Close()
		return
	}

	cmd, target, err := s.handleRequest(conn)
	if err != nil {
		conn.Close()
		return
	}

	_ = conn.SetDeadline(time.Time{})

	if cmd == CmdUDP {
		if s.udpHandler == nil {
			s.sendReply(conn, ReplyCmdNotSupported, nil)
			conn.Close()
			return
		}

		// Bind the UDP relay socket to the same IP the client used to reach
		// this server via TCP. This ensures the BND.ADDR returned in the
		// SOCKS5 reply is reachable by the client — even when the listener
		// is on a non-loopback interface. Using port 0 lets the kernel pick
		// an ephemeral port. If LocalAddr is not a *net.TCPAddr (should not
		// happen in practice), fall back to all-interfaces, matching prior
		// behaviour with no regression.
		var udpBindIP net.IP
		if tcpAddr, ok := conn.LocalAddr().(*net.TCPAddr); ok {
			udpBindIP = tcpAddr.IP
		}
		udpConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: udpBindIP})
		if err != nil {
			s.sendReply(conn, ReplyGeneralFailure, nil)
			conn.Close()
			return
		}

		SetUDPRecvBuffer(udpConn, udpRelayRecvBuffer)

		if _, err := ParseUDPAssociateTarget(target); err != nil {
			_ = udpConn.Close()
			s.sendReply(conn, ReplyAddrNotSupported, nil)
			_ = conn.Close()
			return
		}

		s.sendReply(conn, ReplySuccess, udpConn.LocalAddr())
		_ = s.udpHandler(target, conn, udpConn)
		return
	}

	// CmdConnect
	s.sendReply(conn, ReplySuccess, nil)
	_ = s.streamHandler(target, conn)
}

func (s *Server) handleAuth(conn net.Conn) error {
	// Read version + num methods
	buf := make([]byte, 2)
	if _, err := io.ReadFull(conn, buf); err != nil {
		return err
	}

	if buf[0] != Version5 {
		return ErrUnsupportedVersion
	}

	// Read methods
	numMethods := int(buf[1])
	methods := make([]byte, numMethods)
	if _, err := io.ReadFull(conn, methods); err != nil {
		return err
	}

	// When auth is configured, only username/password is acceptable.
	// We never fall back to AuthNone in that case, so a client that
	// does not advertise AuthPassword gets rejected.
	if s.auth != nil {
		if !slices.Contains(methods, AuthPassword) {
			_, _ = conn.Write([]byte{Version5, AuthNoAccept})
			return ErrNoAcceptableAuth
		}
		if _, err := conn.Write([]byte{Version5, AuthPassword}); err != nil {
			return err
		}
		return s.handleAuthPassword(conn)
	}

	// Legacy path: accept no-auth.
	if !slices.Contains(methods, AuthNone) {
		_, _ = conn.Write([]byte{Version5, AuthNoAccept})
		return ErrNoAcceptableAuth
	}
	_, err := conn.Write([]byte{Version5, AuthNone})
	return err
}

// handleAuthPassword performs the RFC 1929 sub-negotiation. The caller
// must have already selected AuthPassword in the method response. On
// success, returns nil and the connection proceeds to handleRequest.
// On failure, writes a non-zero STATUS so the client sees the rejection
// and returns ErrAuthFailed.
func (s *Server) handleAuthPassword(conn net.Conn) error {
	// VER (1) + ULEN (1) — read the fixed prefix first
	header := make([]byte, 2)
	if _, err := io.ReadFull(conn, header); err != nil {
		return err
	}
	if header[0] != 0x01 {
		return ErrUnsupportedVersion
	}
	uLen := int(header[1])
	uname := make([]byte, uLen)
	if _, err := io.ReadFull(conn, uname); err != nil {
		return err
	}
	pLenBuf := make([]byte, 1)
	if _, err := io.ReadFull(conn, pLenBuf); err != nil {
		return err
	}
	pLen := int(pLenBuf[0])
	passwd := make([]byte, pLen)
	if _, err := io.ReadFull(conn, passwd); err != nil {
		return err
	}

	// Constant-time compare so a long-running attacker cannot probe the
	// expected username/password by timing the failure path.
	uOK := subtle.ConstantTimeCompare(uname, []byte(s.auth.Username)) == 1
	pOK := subtle.ConstantTimeCompare(passwd, []byte(s.auth.Password)) == 1
	if !uOK || !pOK {
		_, _ = conn.Write([]byte{0x01, 0x01}) // STATUS != 0 => failure
		return ErrAuthFailed
	}
	if _, err := conn.Write([]byte{0x01, 0x00}); err != nil {
		return err
	}
	return nil
}

func (s *Server) handleRequest(conn net.Conn) (byte, string, error) {
	buf := make([]byte, 4)
	if _, err := io.ReadFull(conn, buf); err != nil {
		return 0, "", err
	}

	if buf[0] != Version5 {
		return 0, "", ErrUnsupportedVersion
	}

	cmd := buf[1]
	atyp := buf[3]

	if cmd != CmdConnect && cmd != CmdUDP {
		s.sendReply(conn, ReplyCmdNotSupported, nil)
		return cmd, "", ErrUnsupportedCommand
	}

	var host string
	switch atyp {
	case AddrIPv4:
		ipBuf := make([]byte, 4)
		if _, err := io.ReadFull(conn, ipBuf); err != nil {
			return cmd, "", err
		}
		host = net.IP(ipBuf).String()

	case AddrIPv6:
		ipBuf := make([]byte, 16)
		if _, err := io.ReadFull(conn, ipBuf); err != nil {
			return cmd, "", err
		}
		host = net.IP(ipBuf).String()

	case AddrDomain:
		lenBuf := make([]byte, 1)
		if _, err := io.ReadFull(conn, lenBuf); err != nil {
			return cmd, "", err
		}
		domainLen := int(lenBuf[0])
		domainBuf := make([]byte, domainLen)
		if _, err := io.ReadFull(conn, domainBuf); err != nil {
			return cmd, "", err
		}
		host = string(domainBuf)

	default:
		s.sendReply(conn, ReplyAddrNotSupported, nil)
		return cmd, "", ErrInvalidAddress
	}

	portBuf := make([]byte, 2)
	if _, err := io.ReadFull(conn, portBuf); err != nil {
		return cmd, "", err
	}
	port := binary.BigEndian.Uint16(portBuf)

	return cmd, net.JoinHostPort(host, strconv.Itoa(int(port))), nil
}

func (s *Server) sendReply(conn net.Conn, code byte, bindAddr net.Addr) {
	// Build reply: VER, REP, RSV, ATYP, BND.ADDR, BND.PORT.
	reply := []byte{Version5, code, 0x00}
	var ip net.IP
	var port int
	if bindAddr != nil {
		switch addr := bindAddr.(type) {
		case *net.TCPAddr:
			ip, port = addr.IP, addr.Port
		case *net.UDPAddr:
			ip, port = addr.IP, addr.Port
		}
	}
	if ip == nil {
		ip = net.IPv4zero
	}
	if ipv4 := ip.To4(); ipv4 != nil {
		reply = append(reply, AddrIPv4)
		reply = append(reply, ipv4...)
	} else {
		reply = append(reply, AddrIPv6)
		reply = append(reply, ip.To16()...)
	}
	reply = binary.BigEndian.AppendUint16(reply, uint16(port))
	_, _ = conn.Write(reply)
}

// ParseAddress parses a SOCKS5 address from bytes
func ParseAddress(data []byte) (host string, port uint16, bytesRead int, err error) {
	if len(data) < 2 {
		return "", 0, 0, ErrInvalidAddress
	}

	atyp := data[0]
	switch atyp {
	case AddrIPv4:
		if len(data) < 7 {
			return "", 0, 0, ErrInvalidAddress
		}
		host = net.IP(data[1:5]).String()
		port = binary.BigEndian.Uint16(data[5:7])
		bytesRead = 7

	case AddrIPv6:
		if len(data) < 19 {
			return "", 0, 0, ErrInvalidAddress
		}
		host = net.IP(data[1:17]).String()
		port = binary.BigEndian.Uint16(data[17:19])
		bytesRead = 19

	case AddrDomain:
		if len(data) < 2 {
			return "", 0, 0, ErrInvalidAddress
		}
		domainLen := int(data[1])
		if len(data) < 2+domainLen+2 {
			return "", 0, 0, ErrInvalidAddress
		}
		host = string(data[2 : 2+domainLen])
		port = binary.BigEndian.Uint16(data[2+domainLen : 2+domainLen+2])
		bytesRead = 2 + domainLen + 2

	default:
		return "", 0, 0, ErrInvalidAddress
	}

	return host, port, bytesRead, nil
}

// BuildAddress builds a SOCKS5 address from host and port
func BuildAddress(host string, port uint16) []byte {
	ip := net.ParseIP(host)

	var data []byte
	if ip != nil {
		ip4 := ip.To4()
		if ip4 != nil {
			// IPv4
			data = make([]byte, 7)
			data[0] = AddrIPv4
			copy(data[1:5], ip4)
			binary.BigEndian.PutUint16(data[5:7], port)
		} else {
			// IPv6
			data = make([]byte, 19)
			data[0] = AddrIPv6
			copy(data[1:17], ip.To16())
			binary.BigEndian.PutUint16(data[17:19], port)
		}
	} else {
		// Domain
		data = make([]byte, 2+len(host)+2)
		data[0] = AddrDomain
		data[1] = byte(len(host))
		copy(data[2:], host)
		binary.BigEndian.PutUint16(data[2+len(host):], port)
	}

	return data
}

// udpRelayRecvBuffer sizes the relay socket queue. The relay loop can block
// on a full QUIC datagram queue, and the default 208 KB queue then drops
// packets in the kernel.
const udpRelayRecvBuffer = 2 << 20

// SetUDPRecvBuffer raises the receive buffer of conn to size bytes, or to the
// largest value the kernel grants. A failure leaves the default buffer.
func SetUDPRecvBuffer(conn *net.UDPConn, size int) {
	rc, err := conn.SyscallConn()
	if err != nil {
		return
	}
	// Set the option directly: transport.SetSocketBufferSmart logs every
	// call, which floods the log with one line per UDP association.
	_ = rc.Control(func(fd uintptr) {
		if unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_RCVBUFFORCE, size) != nil {
			_ = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_RCVBUF, size)
		}
	})
}
