package tunnel

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	mrand "math/rand/v2"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/qlog"

	"github.com/pechenyeru/quiccochet/internal/admin"
	"github.com/pechenyeru/quiccochet/internal/config"
	"github.com/pechenyeru/quiccochet/internal/crypto"
	"github.com/pechenyeru/quiccochet/internal/socks"
	"github.com/pechenyeru/quiccochet/internal/transport"
	"golang.org/x/net/proxy"
)

const (
	udpRouteRecvPayloadSize = 2048
	maxDirectDatagramHeader = 4 + 19
	maxProxyDatagramHeader  = 4 + 2 + 255 + 2
)

// The receive buffers reserve space before a 2 KB payload for the relay
// header. The payload capacity stays unchanged and replies need no second
// buffer or payload copy.
var udpRouteRecvPool = sync.Pool{
	New: func() any {
		buf := make([]byte, maxProxyDatagramHeader+udpRouteRecvPayloadSize)
		return &buf
	},
}

type datagramSession interface {
	ReceiveDatagram(context.Context) ([]byte, error)
	SendDatagram([]byte) error
	RemoteAddr() net.Addr
}

type datagramSender interface {
	SendDatagram([]byte) error
}

type directDatagramReader interface {
	ReadFromUDPAddrPort([]byte) (int, netip.AddrPort, error)
}

// Server is the tunnel server
type Server struct {
	config *config.Config
	trans  transport.Transport

	listener *quic.Listener
	rawConn  *transportPacketConn
	obfConn  *ObfuscatedConn // nil when obfuscation.mode="none" (fast path)

	dialer proxy.ContextDialer

	lookupIPAddr func(context.Context, string) ([]net.IPAddr, error)

	running atomic.Bool
	stopCh  chan struct{}

	bytesSent      atomic.Uint64
	bytesReceived  atomic.Uint64
	activeSessions atomic.Int32

	// UDP relay telemetry — aggregated across all sessions for server stats.
	udpRoutes       atomic.Int64  // current live UDP relay routes
	udpEvictions    atomic.Uint64 // total LRU evictions (cap hit)
	udpIdleClosed   atomic.Uint64 // total closed due to idle timeout
	udpInboundDrops atomic.Uint64 // inbound replies rejected by inboundFilter

	startedAt time.Time

	pprof *admin.PprofServer

	// peerCerts maps each wire spoof IP (from peers[].peer_spoof_ips)
	// to the deterministic shared-secret-derived certificate THAT peer
	// expects to see. The TLS layer uses tls.Config.GetCertificate to
	// dispatch the right cert based on the QUIC ClientHello's source IP.
	// Read-only after NewServer; plain map = concurrent-safe.
	//
	// This is the multi-peer fix: the cert is derived from each peer's
	// shared secret (server_priv ⊕ peer_pub), so peer A and peer B see
	// different certs — each verifying its own expected hash. Without
	// per-peer dispatch, the server could only present one peer's cert
	// and the others would fail TLS pinning.
	peerCerts map[netip.Addr]*tls.Certificate

	// fallbackCert is presented when GetCertificate cannot resolve the
	// remote address (unknown wire source IP, or zero RemoteAddr in
	// error paths). The handshake will fail at peer-cert pinning on the
	// client side anyway, but TLS needs a non-nil cert to even start.
	//
	// SECURITY NOTE: this MUST NOT be one of the real peer certs. A
	// network scanner that completes a ClientHello from any random IP
	// would otherwise observe the deterministic hash of "peer 0" and
	// trivially fingerprint the deployment's first peer (Sec-H3 in the
	// v2.0.0 audit). We generate a fresh random ed25519 cert at server
	// startup that maps to no shared secret and reveals nothing about
	// any peer.
	fallbackCert *tls.Certificate

	// verifyPeerCert is the VerifyPeerCertificate callback used in the
	// TLS config. In multi-peer mode it is built from the set of all
	// peer cert hashes (MakeVerifyPeerCertificateMulti) so any known
	// peer cert passes the gate, regardless of which peer is connecting.
	verifyPeerCert func([][]byte, [][]*x509.Certificate) error

	// peerCiphers maps each wire source IP (from peers[].peer_spoof_ips)
	// to the cipher derived for that peer. This map is built once in
	// NewServer and is read-only thereafter — plain map, no lock needed.
	peerCiphers map[netip.Addr]*crypto.Cipher

	// spoofToRoute maps each wire source IP to the peerRoute holding the
	// real client IP for that peer. Also read-only after init.
	spoofToRoute map[netip.Addr]*peerRoute

	// peerByAddr maps each wire source IP (from peers[].peer_spoof_ips
	// and peer_spoof_ipv6s) to the peer's configured name. Used to
	// attribute server-side counters to the originating peer; built
	// once in NewServer and read-only thereafter.
	peerByAddr map[netip.Addr]string

	// peerCounters holds per-peer atomic counters keyed by peer name.
	// The map is built once in NewServer with one entry per configured
	// peer, so it's read-only at runtime — only the values inside are
	// mutated, atomically. A peerName that resolves to "" (unknown
	// wire IP, e.g. an attacker before TLS rejects them) skips per-peer
	// attribution but is still counted in the aggregated globals.
	peerCounters map[string]*peerCounters

	// peerOrder is the deterministic peer-name ordering used when
	// emitting Snapshot.Peers and Prometheus per-peer metrics. Mirrors
	// cfg.Peers order at NewServer time.
	peerOrder []string

	// revSessions tracks live QUIC sessions per peer name for reverse
	// port forwarding (ssh -R). A single peer may have several live
	// sessions (the client keeps a pool), so the value is a set of
	// *quic.Conn. Populated in handleSession only when
	// len(config.ReverseForwards) > 0, so the lock and map cost nothing
	// when the feature is unused. Guarded by revMu.
	revSessions map[string]map[*quic.Conn]struct{}
	revMu       sync.Mutex
	// revRR is the round-robin cursor pickReverseSession advances across
	// a peer's live sessions.
	revRR atomic.Uint64
}

// peerCounters holds the per-peer subset of the same atomic counters
// the Server keeps globally. Bumped alongside the globals at each
// instrumentation site so the aggregated and the per-peer views stay
// consistent (sum across peers == global, modulo packets attributed
// to "" — i.e. unknown wire IPs that never resolved to a configured
// peer, e.g. scanner traffic before TLS rejects).
type peerCounters struct {
	bytesSent        atomic.Uint64
	bytesReceived    atomic.Uint64
	activeSessions   atomic.Int32
	udpRoutes        atomic.Int64
	udpEvictions     atomic.Uint64
	udpIdleClosed    atomic.Uint64
	udpInboundDrops  atomic.Uint64
	streamsOpened    atomic.Uint64
	lastActivityNano atomic.Int64
}

// touchPeerActivity stamps the peer's last-activity timestamp. Cheap
// (one atomic store), called from every per-peer counter bump path.
func (pc *peerCounters) touch() {
	pc.lastActivityNano.Store(time.Now().UnixNano())
}

// PeerState bundles the per-peer crypto + routing state computed by
// NewServer and passed to the transport/obfuscator layers.
type PeerState struct {
	Name   string
	Cipher *crypto.Cipher
	Route  *peerRoute
}

// NewServer creates a new tunnel server for multi-peer mode.
//
// serverKeyPair is the server's own X25519 key pair (used to derive
// each ECDH shared secret with each peer's public key — the same
// secret each peer derives from server_pub + their own private key).
// peerHashes is the set of sha256 hashes of all peer certs for the TLS
// client-cert gate.
//
// The per-peer state (ciphers, routes, server-side certs) is built
// here from cfg.Peers and is immutable for the server's lifetime. In
// particular, each peer gets its OWN server-cert derived from the
// shared secret it has with the server; tls.Config.GetCertificate
// dispatches the right cert at handshake time based on the QUIC
// ClientHello's source IP, which is the wire spoof IP of the peer.
func NewServer(cfg *config.Config, serverKeyPair *crypto.KeyPair, peerHashes map[[32]byte]struct{}) (*Server, error) {
	if len(peerHashes) == 0 {
		return nil, fmt.Errorf("NewServer requires at least one peer hash")
	}
	if len(cfg.Peers) == 0 {
		return nil, fmt.Errorf("server mode requires at least one peer in peers[]")
	}

	// Build per-peer state: ECDH → cipher + routing + per-peer TLS cert.
	peerCiphers := make(map[netip.Addr]*crypto.Cipher)
	spoofToRoute := make(map[netip.Addr]*peerRoute)
	peerCerts := make(map[netip.Addr]*tls.Certificate)
	peerByAddr := make(map[netip.Addr]string)
	peerCountersMap := make(map[string]*peerCounters, len(cfg.Peers))
	peerOrder := make([]string, 0, len(cfg.Peers))

	// fallbackCert is generated fresh and is NOT tied to any peer's
	// shared secret — see the field doc on Server. Presenting one of
	// the real peer certs to an unknown source IP would let scanners
	// fingerprint the first peer in the deployment.
	fallbackCert, err := crypto.GenerateEphemeralTLSCertificate()
	if err != nil {
		return nil, fmt.Errorf("generate fallback tls cert: %w", err)
	}

	for i, p := range cfg.Peers {
		peerPub, err := crypto.ParsePublicKey(p.PeerPublicKey)
		if err != nil {
			return nil, fmt.Errorf("peers[%d] (%s): parse peer_public_key: %w", i, p.Name, err)
		}

		sharedSecret, err := crypto.ComputeSharedSecret(serverKeyPair.PrivateKey, peerPub)
		if err != nil {
			return nil, fmt.Errorf("peers[%d] (%s): compute shared secret: %w", i, p.Name, err)
		}

		// Server is always the non-initiator in the key derivation.
		sendKey, recvKey, err := crypto.DeriveSessionKeys(sharedSecret, false)
		if err != nil {
			return nil, fmt.Errorf("peers[%d] (%s): derive session keys: %w", i, p.Name, err)
		}

		cipher, err := crypto.NewCipher(sendKey, recvKey)
		if err != nil {
			return nil, fmt.Errorf("peers[%d] (%s): create cipher: %w", i, p.Name, err)
		}

		// Per-peer TLS cert derived from this peer's shared secret. The
		// peer derives the SAME cert hash on its side (it knows server_pub
		// + its own private key → same shared secret). At handshake time
		// the server presents this cert when it sees the peer's wire IP.
		peerCert, err := crypto.DeriveTLSCertificate(sharedSecret)
		if err != nil {
			return nil, fmt.Errorf("peers[%d] (%s): derive tls cert: %w", i, p.Name, err)
		}

		// Build a peerRoute seeded with the real client IPs.
		route := &peerRoute{}
		if p.ClientRealIP != "" {
			if ip := net.ParseIP(p.ClientRealIP); ip != nil {
				route.storeRealPeer(&net.UDPAddr{IP: ip})
			}
		}
		if p.ClientRealIPv6 != "" {
			if ip := net.ParseIP(p.ClientRealIPv6); ip != nil {
				route.storeRealPeer(&net.UDPAddr{IP: ip})
			}
		}

		// Register every wire spoof IP from this peer's peer_spoof_ips.
		for _, ipStr := range append(p.PeerSpoofIPs, p.PeerSpoofIPv6s...) {
			ip := net.ParseIP(ipStr)
			if ip == nil {
				continue
			}
			addr, ok := netip.AddrFromSlice(ip)
			if !ok {
				continue
			}
			addr = addr.Unmap()
			peerCiphers[addr] = cipher
			spoofToRoute[addr] = route
			peerCerts[addr] = peerCert
			peerByAddr[addr] = p.Name
		}

		// One peerCounters bag per configured peer. Even if a peer
		// never connects, its bag exists so Snapshot/Prometheus emit
		// a zero-valued series for it (useful for alerts that watch
		// for "peer X went silent").
		if _, exists := peerCountersMap[p.Name]; !exists {
			peerCountersMap[p.Name] = &peerCounters{}
			peerOrder = append(peerOrder, p.Name)
		}
	}

	// Build the transport using the aggregate of all peers' source IPs
	// and spoof IPs so the transport filter accepts packets from all peers.
	var allSpoofIPs4, allSpoofIPs6 []net.IP
	for _, p := range cfg.Peers {
		allSpoofIPs4 = append(allSpoofIPs4, config.ParseIPs(p.PeerSpoofIPs)...)
		allSpoofIPs6 = append(allSpoofIPs6, config.ParseIPs(p.PeerSpoofIPv6s)...)
	}

	// Aggregate server-side source IPs from top-level Spoof (server sends
	// from these IPs). Singular fields are gone in v2 — only arrays.
	srcIPs4 := config.ParseIPs(cfg.Spoof.SourceIPs)
	srcIPs6 := config.ParseIPs(cfg.Spoof.SourceIPv6s)

	var srcIP4, srcIP6 net.IP
	if len(srcIPs4) > 0 {
		srcIP4 = srcIPs4[0]
	}
	if len(srcIPs6) > 0 {
		srcIP6 = srcIPs6[0]
	}
	var peerSpoofIP4, peerSpoofIP6 net.IP
	if len(allSpoofIPs4) > 0 {
		peerSpoofIP4 = allSpoofIPs4[0]
	}
	if len(allSpoofIPs6) > 0 {
		peerSpoofIP6 = allSpoofIPs6[0]
	}

	transportCfg := &transport.Config{
		SourceIP:       srcIP4,
		SourceIPv6:     srcIP6,
		SourceIPs:      srcIPs4,
		SourceIPv6s:    srcIPs6,
		ListenPort:     uint16(cfg.ListenPort),
		PeerSpoofIP:    peerSpoofIP4,
		PeerSpoofIPv6:  peerSpoofIP6,
		PeerSpoofIPs:   allSpoofIPs4,
		PeerSpoofIPv6s: allSpoofIPs6,
		BufferSize:     cfg.Performance.BufferSize,
		ReadBuffer:     cfg.Performance.ReadBuffer,
		WriteBuffer:    cfg.Performance.WriteBuffer,
		MTU:            cfg.Performance.MTU,
		ProtocolNumber: cfg.Transport.ProtocolNumber,
		ICMPEchoID:     cfg.Transport.ICMPEchoID,
		PacingRateMbps: cfg.Performance.PacingRateMbps,
	}

	var trans transport.Transport
	var transErr error

	switch cfg.Transport.Type {
	case config.TransportICMP:
		mode := transport.ICMPModeReply
		if cfg.Transport.ICMPMode == config.ICMPModeEcho {
			mode = transport.ICMPModeEcho
		}
		trans, transErr = transport.NewICMPTransport(transportCfg, mode)
	case config.TransportICMPv6:
		mode := transport.ICMPModeReply
		if cfg.Transport.ICMPMode == config.ICMPModeEcho {
			mode = transport.ICMPModeEcho
		}
		trans, transErr = transport.NewICMPv6OverIPv4Transport(transportCfg, mode)
	case config.TransportRAW:
		trans, transErr = transport.NewRawTransport(transportCfg)
	case config.TransportSynUDP:
		trans, transErr = transport.NewSynUDPTransport(transportCfg, transport.RoleServer)
	default:
		trans, transErr = transport.NewUDPTransport(transportCfg)
	}

	if transErr != nil {
		return nil, fmt.Errorf("create transport: %w", transErr)
	}

	verifyFn := crypto.MakeVerifyPeerCertificateMulti(peerHashes)

	s := &Server{
		config:         cfg,
		trans:          trans,
		lookupIPAddr:   net.DefaultResolver.LookupIPAddr,
		stopCh:         make(chan struct{}),
		startedAt:      time.Now(),
		pprof:          admin.NewPprofServer(),
		peerCerts:      peerCerts,
		fallbackCert:   fallbackCert,
		verifyPeerCert: verifyFn,
		peerCiphers:    peerCiphers,
		spoofToRoute:   spoofToRoute,
		peerByAddr:     peerByAddr,
		peerCounters:   peerCountersMap,
		peerOrder:      peerOrder,
	}

	if cfg.OutboundProxy.Enabled {
		var auth *proxy.Auth
		if cfg.OutboundProxy.Username != "" {
			auth = &proxy.Auth{User: cfg.OutboundProxy.Username, Password: cfg.OutboundProxy.Password}
		}
		proxyDialer, err := proxy.SOCKS5("tcp", cfg.OutboundProxy.Address, auth, proxy.Direct)
		if err != nil {
			return nil, fmt.Errorf("create outbound proxy dialer: %w", err)
		}
		ctxDialer, ok := proxyDialer.(proxy.ContextDialer)
		if !ok {
			return nil, fmt.Errorf("outbound proxy dialer does not support ContextDialer")
		}
		s.dialer = ctxDialer
	} else {
		s.dialer = &net.Dialer{}
	}

	return s, nil
}

// Start starts the server
func (s *Server) Start() error {
	s.running.Store(true)

	slog.Info("server listening", "port", s.config.ListenPort, "peers", len(s.config.Peers))

	// Build the per-peer route map for the transport conn.
	rawConn := newServerTransportConn(s.trans, s.spoofToRoute)
	s.rawConn = rawConn

	// Optional receive-side jitter-smoothing shim; zero-overhead when
	// performance.jitter_buffer_ms == 0 (returns the input verbatim).
	netConn := maybeWrapJitterBuffer(rawConn, s.config.Performance.JitterBufferMs, "server")

	// Obfuscator fast-path: see client.go for rationale. In mode="none" we
	// hand the bare (optionally jitter-wrapped) rawConn straight to quic-go
	// and skip the per-packet encrypt+framing+pool dance entirely.
	var quicConn net.PacketConn = netConn
	if s.config.Obfuscation.Mode != string(config.ObfuscationNone) {
		obfConn := NewObfuscatedConnMulti(netConn, s.peerCiphers, s.config)
		s.obfConn = obfConn
		quicConn = obfConn
	} else {
		slog.Info("obfuscator bypassed — fast path", "component", "quic", "reason", "obfuscation.mode=none")
	}

	tlsConf, err := s.generateTLSConfig()
	if err != nil {
		return err
	}

	// QUIC performance tuning (server side):
	quicConf := &quic.Config{
		KeepAlivePeriod:                time.Duration(s.config.QUIC.KeepAlivePeriodSec) * time.Second,
		MaxIdleTimeout:                 time.Duration(s.config.QUIC.MaxIdleTimeoutSec) * time.Second,
		InitialStreamReceiveWindow:     initialStreamReceiveWindow,
		MaxStreamReceiveWindow:         uint64(s.config.QUIC.MaxStreamReceiveWindow),
		InitialConnectionReceiveWindow: initialConnectionReceiveWindow,
		MaxConnectionReceiveWindow:     uint64(s.config.QUIC.MaxConnectionReceiveWindow),
		MaxIncomingStreams:             int64(s.config.QUIC.MaxIncomingStreams),
		MaxIncomingUniStreams:          int64(s.config.QUIC.MaxIncomingUniStreams),
		EnableDatagrams:                true,
		DisablePathMTUDiscovery:        !s.config.QUIC.EnablePathMTUDiscovery,
		InitialPacketSize:              initialPacketSize(s.config.Performance.MTU),
		// 0-RTT would let a replayed first stream open a duplicate SOCKS5
		// CONNECT (non-idempotent). Tickets-for-1-RTT-resume stay on — we
		// only want to forbid early-data replay, not resumption itself.
		Allow0RTT: false,
		// qlog tracer — see client.go for details.
		Tracer: qlog.DefaultConnectionTracer,
	}
	applyCongestionControl(quicConf, s.config.QUIC.CongestionControl, "server")
	quic.SetPacketThreshold(int64(s.config.QUIC.PacketThreshold))
	logQUICConfig(quicConf, "server", s.config.QUIC.PacketThreshold)

	ln, err := quic.Listen(quicConn, tlsConf, quicConf)
	if err != nil {
		return fmt.Errorf("quic listen: %w", err)
	}
	s.listener = ln

	go s.acceptLoop()

	// Start the active defense chaff ticker (paranoid mode only).
	// When obfuscation.mode="none" we bypass the obfuscator entirely so
	// obfConn is nil; chaffTicker is paranoid-only anyway, so skip.
	if s.obfConn != nil {
		go s.chaffTicker(s.obfConn, rawConn)
	}

	// Periodic stats for diagnostics
	go s.statsTicker()

	// Reverse port forwarding (ssh -R): open a server-side TCP listener
	// per rule, each tunnelling accepted connections back to its peer.
	for _, rule := range s.config.ReverseForwards {
		go s.startReverseListener(rule)
	}

	<-s.stopCh
	return nil
}

func (s *Server) acceptLoop() {
	for s.running.Load() {
		sess, err := s.listener.Accept(context.Background())
		if err != nil {
			if s.running.Load() {
				slog.Error("accept error", "component", "quic", "error", err)
			}
			return
		}

		// Cap concurrent sessions: increment up front so we don't have a
		// race window between acceptLoop and handleSession's increment.
		// Over-cap rejection still has to read the session to call
		// CloseWithError, but this drains the QUIC state immediately
		// rather than letting it pile up.
		sessionCap := s.config.QUIC.MaxConcurrentSessions
		now := s.activeSessions.Add(1)
		if sessionCap > 0 && int(now) > sessionCap {
			s.activeSessions.Add(-1)
			slog.Warn("session cap reached, rejecting",
				"component", "quic", "remote", sess.RemoteAddr(), "cap", sessionCap)
			_ = sess.CloseWithError(0x2, "max concurrent sessions exceeded")
			continue
		}
		go s.handleSession(sess)
	}
}

// handleSession assumes activeSessions has already been incremented by
// acceptLoop. It only handles the decrement on exit.
func (s *Server) handleSession(sess *quic.Conn) {
	defer s.activeSessions.Add(-1)

	if err := s.validatePeerConnection(sess.RemoteAddr(), sess.ConnectionState()); err != nil {
		slog.Warn("rejecting session with mismatched peer identity", "component", "quic", "remote", sess.RemoteAddr(), "error", err)
		_ = sess.CloseWithError(0x3, "peer identity mismatch")
		return
	}

	start := time.Now()
	remote := sess.RemoteAddr()
	peerName := s.peerNameByConn(sess)
	pc := s.peerCountersByName(peerName)
	if pc != nil {
		pc.activeSessions.Add(1)
		pc.touch()
		defer pc.activeSessions.Add(-1)
	}
	slog.Info("new session",
		"component", "quic",
		"remote", remote,
		"peer", peerName,
		"active", s.activeSessions.Load(),
		"tls_resumed", sess.ConnectionState().TLS.DidResume)
	var streamCount atomic.Uint64
	defer func() {
		sess.CloseWithError(0, "session closed")
		slog.Debug("session ended", "component", "quic", "remote", remote, "peer", peerName, "duration", time.Since(start).Round(time.Millisecond), "streams", streamCount.Load(), "exit_reason", context.Cause(sess.Context()))
	}()

	// Register this session for reverse port forwarding so the reverse
	// listeners can pick it to open server->client streams. Only when
	// reverse forwarding is configured and the peer identity resolved
	// (an unresolved "" name is never a valid ReverseForwardConfig.Peer).
	if len(s.config.ReverseForwards) > 0 && peerName != "" {
		s.registerReverseSession(peerName, sess)
		defer s.unregisterReverseSession(peerName, sess)
	}

	go s.handleDatagrams(sess, peerName)

	for {
		stream, err := sess.AcceptStream(context.Background())
		if err != nil {
			slog.Debug("accept stream exit", "component", "quic", "remote", remote, "peer", peerName, "error", err)
			return
		}
		streamCount.Add(1)
		if pc != nil {
			pc.streamsOpened.Add(1)
		}
		go s.handleStream(stream, peerName)
	}
}

const (
	datagramDNSPositiveTTL     = 60 * time.Second
	datagramDNSNegativeTTL     = 10 * time.Second
	datagramDNSCacheMaxEntries = 4096
	datagramRecvBufferSize     = 2 << 20
)

// datagramDNSEntry is a cached resolve verdict for one hostname: the IP
// that passed targetBlocked, or the lookup error, or the block reason.
// Failures and blocked names are cached so a bad name cannot stall the
// session loop for the lookup timeout on every datagram.
type datagramDNSEntry struct {
	addr    netip.Addr
	err     error
	reason  string // non-empty when targetBlocked rejected addr
	expires time.Time
}

// datagramDNSCache is owned by the single handleDatagrams goroutine of one
// session, so it needs no lock.
type datagramDNSCache struct {
	entries map[string]datagramDNSEntry
}

// datagramRoute is the per-assoc UDP relay state. A single unconnected
// UDP socket (or single outbound-proxy UDP ASSOCIATE) is reused for
// every target the client wants to reach within the same SOCKS5 UDP
// association. This gives WebRTC peers an endpoint-independent NAT
// mapping (full cone): the external IP:port the server presents stays
// stable across targets, so STUN-discovered candidates remain valid
// when the peer connects from a different IP than the one the client
// originally sent to.
//
// lastActivity is touched on every datagram flowing in either direction
// (client→target send in handleDatagrams, target→client recv in the
// receive loop). The janitor uses lastActivity to close idle routes;
// closing the route connection unblocks its receive loop.
//
// closed is a one-shot CAS guard so that a race between the receive
// loop and the background janitor (both of which can close the route)
// only results in a single conn.Close() and a single totalRoutes
// decrement.
type datagramRoute struct {
	directConn   *net.UDPConn          // unconnected, used for ALL targets in this assoc
	proxyConn    *socks.UDPProxyClient // single outbound-proxy ASSOCIATE shared across targets
	lastActivity atomic.Int64          // unix nanos; monotonic-ish, only compared with itself
	closed       atomic.Bool
}

func (r *datagramRoute) touch() {
	r.lastActivity.Store(time.Now().UnixNano())
}

// shutdown closes the underlying connection(s) exactly once. Returns
// true if this call performed the close, false if another goroutine
// already closed it. Callers decrement the server's route counter only
// on a true return to avoid double-counting.
func (r *datagramRoute) shutdown() bool {
	if !r.closed.CompareAndSwap(false, true) {
		return false
	}
	if r.directConn != nil {
		_ = r.directConn.Close()
	}
	if r.proxyConn != nil {
		_ = r.proxyConn.Close()
	}
	return true
}

func (s *Server) lookupDatagramHost(host string) (netip.Addr, error) {
	resolver := s.lookupIPAddr
	if resolver == nil {
		resolver = net.DefaultResolver.LookupIPAddr
	}
	lookupCtx, lookupCancel := context.WithTimeout(context.Background(), 3*time.Second)
	ips, err := resolver(lookupCtx, host)
	lookupCancel()
	if err != nil {
		return netip.Addr{}, err
	}
	if len(ips) == 0 {
		return netip.Addr{}, errors.New("dns lookup returned no addresses")
	}
	addr, ok := netip.AddrFromSlice(ips[0].IP)
	if !ok {
		return netip.Addr{}, errors.New("dns lookup returned no addresses")
	}
	return addr.Unmap(), nil
}

// datagramTarget is the verdict for one datagram destination. fresh is
// false when it came from the DNS cache, so callers log a rejection once
// per cache fill and not once per datagram.
type datagramTarget struct {
	addr    netip.Addr // zero in outbound-proxy mode, where the proxy resolves
	blocked bool
	reason  string
	err     error
	fresh   bool
}

// checkDatagramTarget resolves host (direct mode only) and applies
// targetBlocked to the resolved IP. The cached IP is the one that passed
// targetBlocked, so the DNS-rebinding protection holds for the TTL.
func (s *Server) checkDatagramTarget(cache *datagramDNSCache, host string) datagramTarget {
	if s.config.OutboundProxy.Enabled {
		blocked, reason := s.targetBlocked(host, "")
		return datagramTarget{blocked: blocked, reason: reason, fresh: true}
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		blocked, reason := s.targetBlocked(host, host)
		return datagramTarget{addr: addr.WithZone(""), blocked: blocked, reason: reason, fresh: true}
	}

	now := time.Now()
	if e, ok := cache.entries[host]; ok {
		if now.Before(e.expires) {
			return datagramTarget{addr: e.addr, blocked: e.reason != "", reason: e.reason, err: e.err}
		}
		delete(cache.entries, host)
	}

	e := datagramDNSEntry{}
	addr, err := s.lookupDatagramHost(host)
	if err != nil {
		e.err = err
		e.expires = now.Add(datagramDNSNegativeTTL)
	} else if blocked, reason := s.targetBlocked(host, addr.String()); blocked {
		e.reason = reason
		e.expires = now.Add(datagramDNSNegativeTTL)
	} else {
		e.addr = addr
		e.expires = now.Add(datagramDNSPositiveTTL)
	}
	if cache.entries == nil || len(cache.entries) >= datagramDNSCacheMaxEntries {
		cache.entries = make(map[string]datagramDNSEntry)
	}
	cache.entries[host] = e
	return datagramTarget{addr: e.addr, blocked: e.reason != "", reason: e.reason, err: e.err, fresh: true}
}

// handleDatagrams relays UDP traffic between client and targets via QUIC datagrams.
// Format: [AssocID:4][ATYP+ADDR+PORT][PAYLOAD]
//
// One *datagramRoute exists per assocID, owning a single unconnected
// UDP socket (or a single outbound-proxy ASSOCIATE) that is reused
// for every target the client addresses within that assoc. This is
// the endpoint-independent (full cone) NAT design WebRTC requires —
// see the doc on datagramRoute.
func datagramTargetAddr(host string, port uint16) string {
	return net.JoinHostPort(host, strconv.Itoa(int(port)))
}

func (s *Server) handleDatagrams(sess datagramSession, peerName string) {
	routes := make(map[uint32]*datagramRoute)
	var mu sync.Mutex
	var dnsCache datagramDNSCache
	remote := sess.RemoteAddr()
	pc := s.peerCountersByName(peerName)
	slog.Debug("datagrams: enter", "component", "udp", "remote", remote, "peer", peerName)

	// The janitor owns idle eviction. Closing a route connection wakes
	// its blocking receive loop.
	janitorCtx, janitorCancel := context.WithCancel(context.Background())
	defer janitorCancel()
	go s.routeJanitor(janitorCtx, routes, &mu, remote, peerName)

	defer func() {
		mu.Lock()
		closed := 0
		for _, r := range routes {
			if r.shutdown() {
				closed++
				s.udpRoutes.Add(-1)
				if pc != nil {
					pc.udpRoutes.Add(-1)
				}
			}
		}
		mu.Unlock()
		slog.Debug("datagrams: exit", "component", "udp", "remote", remote, "peer", peerName, "routes_closed", closed)
	}()

	for s.running.Load() {
		msg, err := sess.ReceiveDatagram(context.Background())
		if err != nil {
			slog.Debug("datagrams: receive error", "component", "udp", "remote", remote, "error", err)
			return
		}
		if len(msg) < 7 {
			continue
		}

		assocIDBytes := msg[0:4]
		assocID := binary.BigEndian.Uint32(assocIDBytes)
		host, port, addrLen, err := socks.ParseAddress(msg[4:])
		if err != nil {
			continue
		}

		// Fast path: route already exists — check under lock then release.
		mu.Lock()
		route, exists := routes[assocID]
		mu.Unlock()

		// For outbound proxy mode, skip resolve — the proxy handles DNS.
		target := s.checkDatagramTarget(&dnsCache, host)
		if target.err != nil {
			if target.fresh {
				slog.Warn("dns lookup failed", "component", "udp", "target", datagramTargetAddr(host, port), "error", target.err)
			}
			continue
		}
		if target.blocked {
			if target.fresh {
				slog.Warn("blocked udp target", "component", "udp", "target", datagramTargetAddr(host, port), "reason", target.reason)
			}
			continue
		}

		payload := msg[4+addrLen:]

		if !exists {
			// Slow path: build the new route entirely OUTSIDE the lock so
			// that socks.NewUDPProxyClient (TCP dial, up to seconds) and
			// net.ListenUDP do not block every other datagram on this
			// session from finding their existing route at the map lookup
			// above.
			var newRoute *datagramRoute
			if s.config.OutboundProxy.Enabled {
				var auth *socks.ProxyAuth
				if s.config.OutboundProxy.Username != "" {
					auth = &socks.ProxyAuth{
						Username: s.config.OutboundProxy.Username,
						Password: s.config.OutboundProxy.Password,
					}
				}
				proxyClient, err := socks.NewUDPProxyClient(s.config.OutboundProxy.Address, auth)
				if err != nil {
					slog.Error("proxy associate failed", "component", "udp", "target", datagramTargetAddr(host, port), "error", err)
					continue
				}
				newRoute = &datagramRoute{}
				newRoute.proxyConn = proxyClient
				newRoute.touch()
			} else {
				// Unconnected listener — accepts replies from any target the
				// client sends to within this assoc. The kernel-assigned
				// ephemeral port is the external NAT mapping and stays
				// stable for the assoc's lifetime, satisfying ICE.
				conn, err := net.ListenUDP("udp", &net.UDPAddr{})
				if err != nil {
					slog.Error("assoc listen failed", "component", "udp", "assoc_id", assocID, "error", err)
					continue
				}
				// SendDatagram can block the reader goroutine; a default
				// 208 KB queue then drops replies in the kernel.
				socks.SetUDPRecvBuffer(conn, datagramRecvBufferSize)
				newRoute = &datagramRoute{}
				newRoute.directConn = conn
				newRoute.touch()
			}

			// CAS-install: re-acquire lock and check again. If another
			// goroutine won the race and already installed a route for
			// this assocID, discard our candidate (it was never counted
			// in udpRoutes) and use the winner's route instead.
			mu.Lock()
			if existing, ok := routes[assocID]; ok {
				mu.Unlock()
				// We lost the race. Close our candidate without touching
				// the counter — we never incremented it.
				newRoute.shutdown()
				route = existing
			} else {
				// Enforce hard cap before inserting. Evict first so we
				// never exceed the cap by 1.
				var evicted *datagramRoute
				if routeCap := s.config.QUIC.UDPRouteMax; routeCap > 0 && len(routes) >= routeCap {
					evicted = s.evictOldestRouteLocked(routes)
				}
				routes[assocID] = newRoute
				s.udpRoutes.Add(1)
				if pc != nil {
					pc.udpRoutes.Add(1)
				}
				mu.Unlock()
				// Shutdown the evicted route outside the lock: kernel-level
				// Close calls (directConn/proxyConn) can briefly block under
				// pressure and must not stall other goroutines waiting on mu.
				if evicted != nil {
					if evicted.shutdown() {
						s.udpRoutes.Add(-1)
						s.udpEvictions.Add(1)
						if pc != nil {
							pc.udpRoutes.Add(-1)
							pc.udpEvictions.Add(1)
						}
					}
				}

				// Start the per-route receive goroutine now that the route
				// is visible to the janitor and to future fast-path lookups.
				if newRoute.proxyConn != nil {
					slog.Debug("assoc route created (proxy)", "component", "udp", "remote", remote, "peer", peerName, "assoc_id", assocID, "first_target", datagramTargetAddr(host, port))
					go s.receiveProxyDatagrams(sess, newRoute, newRoute.proxyConn, assocIDBytes, assocID, routes, &mu, peerName)
				} else {
					slog.Debug("assoc route created (direct)", "component", "udp", "remote", remote, "peer", peerName, "assoc_id", assocID, "first_target", datagramTargetAddr(host, port), "local", newRoute.directConn.LocalAddr())
					go s.receiveDirectDatagrams(sess, newRoute, newRoute.directConn, assocIDBytes, assocID, routes, &mu, peerName)
				}
				route = newRoute
			}
		}

		// Touch on the send path too: a route that only ever sends
		// (e.g. a one-way fire-and-forget flow) must not be closed by
		// the idle janitor while actively in use.
		route.touch()
		if route.proxyConn != nil {
			_ = route.proxyConn.SendTo(payload, host, port)
		} else if route.directConn != nil && target.addr.IsValid() {
			_, _ = route.directConn.WriteToUDPAddrPort(payload, netip.AddrPortFrom(target.addr, port))
		}
		s.bytesReceived.Add(uint64(len(payload)))
		if pc != nil && len(payload) > 0 {
			pc.bytesReceived.Add(uint64(len(payload)))
			pc.touch()
		}
	}
}

// evictSampleSize controls how many random routes evictOldestRouteLocked
// inspects to pick a victim. Redis defaults its allkeys-lru policy to 5
// and recommends 10 as the high-quality setting since 6.0. With 50k
// routes and a 1% "young" tail the probability of evicting one of those
// young routes is ~10% at K=5 and ~2% at K=10 — well worth the extra
// 50 ns when this path runs (which is rare, only on cap breach).
const evictSampleSize = 10

// evictOldestRouteLocked picks the route with the oldest lastActivity
// from a random sample of evictSampleSize entries and removes it from
// the map. It returns the victim so the caller can shut it down after
// releasing mu — kernel-level Close calls must not run while holding the
// lock (they can block briefly under pressure). Sampled-LRU is O(1) per
// call regardless of map size, so a flood of new routes can no longer
// drive the server into a linear-scan CPU stall (Q-25). Caller must hold mu.
func (s *Server) evictOldestRouteLocked(routes map[uint32]*datagramRoute) *datagramRoute {
	if len(routes) == 0 {
		return nil
	}
	var oldestKey uint32
	var found bool
	var oldestNanos int64 = math.MaxInt64
	seen := 0
	// map iteration order is randomized in Go, so sampling the first
	// evictSampleSize entries is statistically equivalent to taking
	// evictSampleSize independent random draws.
	for k, r := range routes {
		if seen >= evictSampleSize {
			break
		}
		la := r.lastActivity.Load()
		if la < oldestNanos {
			oldestNanos = la
			oldestKey = k
			found = true
		}
		seen++
	}
	if !found {
		return nil
	}
	victim := routes[oldestKey]
	delete(routes, oldestKey)
	return victim
}

// routeJanitor periodically sweeps the route map for routes that have
// been idle longer than UDPRouteIdleSec and evicts them. This is a
// closing each victim wakes its blocking receive loop.
func (s *Server) routeJanitor(ctx context.Context, routes map[uint32]*datagramRoute, mu *sync.Mutex, remote net.Addr, peerName string) {
	tick := 30 * time.Second
	idle := time.Duration(s.config.QUIC.UDPRouteIdleSec) * time.Second
	if idle <= 0 {
		return
	}
	if tick > idle/2 {
		tick = max(idle/2, 5*time.Second)
	}
	t := time.NewTicker(tick)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			swept := s.sweepIdleRoutes(routes, mu, peerName, time.Now().Add(-idle).UnixNano())
			if swept > 0 {
				slog.Debug("route janitor swept", "component", "udp", "remote", remote, "peer", peerName, "evicted", swept)
			}
		}
	}
}

func (s *Server) sweepIdleRoutes(routes map[uint32]*datagramRoute, mu *sync.Mutex, peerName string, cutoff int64) int {
	var victims []*datagramRoute
	mu.Lock()
	for k, r := range routes {
		if r.lastActivity.Load() < cutoff {
			victims = append(victims, r)
			delete(routes, k)
		}
	}
	mu.Unlock()
	pc := s.peerCountersByName(peerName)
	for _, r := range victims {
		if r.shutdown() {
			s.udpRoutes.Add(-1)
			s.udpIdleClosed.Add(1)
			if pc != nil {
				pc.udpRoutes.Add(-1)
				pc.udpIdleClosed.Add(1)
			}
		}
	}
	return len(victims)
}

// inboundFilter screens the source address of an incoming UDP reply on
// the per-assoc unconnected socket. The cone-NAT relay no longer benefits
// from the kernel-level peer filtering a connected socket gives, so an
// attacker who guesses the ephemeral port could otherwise inject bytes
// from a metadata / wrap / private source and have them relayed to the
// client tagged as a legitimate peer reply. checkIP already encodes the
// canonical "never-legitimate" source set (loopback, multicast, broadcast,
// unspecified, RFC 1918 / ULA, link-local, CGNAT, 0.0.0.0/8, plus the v6
// wrap/tunnel ranges 6to4 / Teredo / NAT64 / v4-compat / site-local /
// discard) so we reuse it verbatim. block_private_targets is intentionally
// NOT consulted here: the flag lets operators reach internal targets on
// purpose, but it does not justify accepting unsolicited inbound bytes
// from those ranges.
func (s *Server) inboundFilter(srcIP net.IP) (bool, string) {
	return checkIP(srcIP)
}

func marshalDatagramIP(dst []byte, ip netip.Addr, port uint16) int {
	ip = ip.Unmap()
	if ip.Is4() {
		dst[0] = socks.AddrIPv4
		ip4 := ip.As4()
		copy(dst[1:5], ip4[:])
		binary.BigEndian.PutUint16(dst[5:7], port)
		return 7
	}
	dst[0] = socks.AddrIPv6
	ip16 := ip.As16()
	copy(dst[1:17], ip16[:])
	binary.BigEndian.PutUint16(dst[17:19], port)
	return 19
}

// receiveDirectDatagrams reads replies from the per-assoc unconnected
// UDP socket and forwards each one to the client tagged with the
// actual peer source IP/port (from ReadFromUDP). This is what makes the
// server appear as cone NAT to ICE: the client sees responses
// from the peer's real endpoint, not a per-target translated one,
// so STUN-discovered candidates remain valid for the peer to reach.

func (s *Server) receiveDirectDatagrams(sess datagramSender, route *datagramRoute, conn directDatagramReader, assocIDBytes []byte, assocID uint32, routes map[uint32]*datagramRoute, mu *sync.Mutex, peerName string) {
	pc := s.peerCountersByName(peerName)
	bufPtr := udpRouteRecvPool.Get().(*[]byte)
	defer udpRouteRecvPool.Put(bufPtr)
	buf := *bufPtr

	for {
		n, srcAddr, err := conn.ReadFromUDPAddrPort(buf[maxDirectDatagramHeader : maxDirectDatagramHeader+udpRouteRecvPayloadSize])
		if err != nil {
			mu.Lock()
			delete(routes, assocID)
			mu.Unlock()
			if route.shutdown() {
				s.udpRoutes.Add(-1)
				if pc != nil {
					pc.udpRoutes.Add(-1)
				}
			}
			slog.Debug("direct route closed", "component", "udp", "assoc_id", assocID, "peer", peerName, "error", err)
			return
		}
		route.touch()

		// Drop unsolicited bytes from never-legitimate source ranges
		// (cone-NAT inbound guard). Counter is exposed via admin so
		// operators can spot a probe wave without grepping logs.
		src16 := srcAddr.Addr().As16()
		if blocked, reason := s.inboundFilter(net.IP(src16[:])); blocked {
			drops := s.udpInboundDrops.Add(1)
			if pc != nil {
				pc.udpInboundDrops.Add(1)
			}
			if drops == 1 || drops%1000 == 0 {
				slog.Warn("dropped inbound from blocked source",
					"component", "udp", "assoc_id", assocID, "peer", peerName,
					"src", srcAddr, "reason", reason, "drops", drops)
			}
			continue
		}

		// Tag replies with the actual source to preserve the cone-NAT
		// endpoint learned during connectivity checks.
		srcIP := srcAddr.Addr().Unmap()
		addrLen := 19
		if srcIP.Is4() {
			addrLen = 7
		}
		headerLen := 4 + addrLen
		reply := buf[maxDirectDatagramHeader-headerLen : maxDirectDatagramHeader+n]
		copy(reply[:4], assocIDBytes)
		marshalDatagramIP(reply[4:headerLen], srcIP, srcAddr.Port())

		_ = sess.SendDatagram(reply)
		s.bytesSent.Add(uint64(n))
		if pc != nil && n > 0 {
			pc.bytesSent.Add(uint64(n))
			pc.touch()
		}
	}
}

func (s *Server) receiveProxyDatagrams(sess datagramSender, route *datagramRoute, proxy *socks.UDPProxyClient, assocIDBytes []byte, assocID uint32, routes map[uint32]*datagramRoute, mu *sync.Mutex, peerName string) {
	pc := s.peerCountersByName(peerName)
	bufPtr := udpRouteRecvPool.Get().(*[]byte)
	defer udpRouteRecvPool.Put(bufPtr)
	buf := *bufPtr

	for {
		n, srcHost, srcPort, err := proxy.ReceiveFrom(buf[maxProxyDatagramHeader : maxProxyDatagramHeader+udpRouteRecvPayloadSize])
		if err != nil {
			mu.Lock()
			delete(routes, assocID)
			mu.Unlock()
			if route.shutdown() {
				s.udpRoutes.Add(-1)
				if pc != nil {
					pc.udpRoutes.Add(-1)
				}
			}
			slog.Debug("proxy route closed", "component", "udp", "assoc_id", assocID, "peer", peerName, "error", err)
			return
		}
		route.touch()

		// Cone-NAT inbound guard: same screening as the direct path.
		// The proxy reports srcHost as either an IP literal (typical
		// for SOCKS5 UDP replies, ATYP=1/4) or a domain name (rare).
		// We only run checkIP when srcHost parses as an IP — domains
		// would require a resolve-on-hot-path and the realistic case
		// is the v4/v6 ATYP, where the upstream proxy has already
		// resolved the peer endpoint.
		parsedSrc, parseErr := netip.ParseAddr(srcHost)
		if parseErr == nil {
			src16 := parsedSrc.As16()
			if blocked, reason := s.inboundFilter(net.IP(src16[:])); blocked {
				drops := s.udpInboundDrops.Add(1)
				if pc != nil {
					pc.udpInboundDrops.Add(1)
				}
				if drops == 1 || drops%1000 == 0 {
					slog.Warn("dropped inbound from blocked source (proxy)",
						"component", "udp", "assoc_id", assocID, "peer", peerName,
						"src", net.JoinHostPort(srcHost, strconv.Itoa(int(srcPort))),
						"reason", reason, "drops", drops)
				}
				continue
			}
		}

		addrLen := 4 + len(srcHost)
		if parseErr == nil {
			addrLen = 19
			if parsedSrc.Unmap().Is4() {
				addrLen = 7
			}
		}
		headerLen := 4 + addrLen
		reply := buf[maxProxyDatagramHeader-headerLen : maxProxyDatagramHeader+n]
		copy(reply[:4], assocIDBytes)
		if parseErr == nil {
			marshalDatagramIP(reply[4:headerLen], parsedSrc, srcPort)
		} else {
			reply[4] = socks.AddrDomain
			reply[5] = byte(len(srcHost))
			copy(reply[6:6+len(srcHost)], srcHost)
			binary.BigEndian.PutUint16(reply[6+len(srcHost):headerLen], srcPort)
		}

		_ = sess.SendDatagram(reply)
		s.bytesSent.Add(uint64(n))
		if pc != nil && n > 0 {
			pc.bytesSent.Add(uint64(n))
			pc.touch()
		}
	}
}

func (s *Server) handleStream(stream *quic.Stream, peerName string) {
	defer stream.Close()
	pc := s.peerCountersByName(peerName)

	// Bound the time spent waiting for the framing header. A malicious
	// client could otherwise open MaxIncomingStreams * pool_size streams
	// and never send a byte, pinning a goroutine each. The deadline is
	// cleared after the framing is parsed so the rest of the stream can
	// run for as long as the tunnelled connection lives.
	_ = stream.SetReadDeadline(time.Now().Add(10 * time.Second))

	header := make([]byte, 1)
	_, err := stream.Read(header)
	if err != nil {
		return
	}
	// A leading zero byte identifies a bench session (target length 0
	// is never valid for real traffic); dispatch and return so the
	// normal SOCKS-like path doesn't try to parse a target address.
	if header[0] == benchMarker {
		_ = stream.SetReadDeadline(time.Time{})
		handleBenchStream(stream)
		return
	}
	targetLen := int(header[0])
	targetBuf := make([]byte, targetLen)
	_, err = io.ReadFull(stream, targetBuf)
	if err != nil {
		return
	}
	_ = stream.SetReadDeadline(time.Time{})
	target := string(targetBuf)

	host, port, err := net.SplitHostPort(target)
	if err != nil {
		// strconv.Quote sanitizes any control or escape characters in
		// the peer-supplied bytes so an operator tailing the log file
		// in a terminal cannot be hit by ANSI escapes embedded in a
		// crafted target string.
		slog.Warn("invalid target", "component", "quic", "target", strconv.Quote(target), "error", err)
		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	// When using outbound proxy, pass the hostname directly — the proxy handles
	// DNS resolution (important for IPv4/IPv6 selection and anonymity).
	// When dialing directly, resolve once and validate to prevent DNS rebinding.
	dialTarget := target
	resolvedHost := ""
	if s.config.OutboundProxy.Enabled {
		// Proxy path: leave resolvedHost empty so targetBlocked
		// applies the proxy-mode policy (its own DNS resolve under
		// the same Security.BlockPrivateTargets guard as direct).
	} else if net.ParseIP(host) == nil {
		lookupCtx, lookupCancel := context.WithTimeout(ctx, 3*time.Second)
		ips, lookupErr := net.DefaultResolver.LookupIPAddr(lookupCtx, host)
		lookupCancel()
		if lookupErr != nil || len(ips) == 0 {
			slog.Warn("dns lookup failed", "component", "quic", "target", target, "error", lookupErr)
			return
		}
		resolvedHost = ips[0].IP.String()
		dialTarget = net.JoinHostPort(resolvedHost, port)
	} else {
		// Direct dial of an IP literal — host is already the IP.
		resolvedHost = host
	}

	if blocked, reason := s.targetBlocked(host, resolvedHost); blocked {
		slog.Warn("blocked target", "component", "quic", "target", target, "reason", reason)
		return
	}

	targetConn, err := s.dialer.DialContext(ctx, "tcp", dialTarget)
	if err != nil {
		slog.Warn("dial target failed", "component", "quic", "target", target, "error", err)
		return
	}
	defer targetConn.Close()

	splice(stream, targetConn, time.Duration(s.config.QUIC.StreamCloseTimeoutSec)*time.Second, target,
		func(n int64) {
			s.bytesReceived.Add(uint64(n))
			if pc != nil && n > 0 {
				pc.bytesReceived.Add(uint64(n))
				pc.touch()
			}
		},
		func(n int64) {
			s.bytesSent.Add(uint64(n))
			if pc != nil && n > 0 {
				pc.bytesSent.Add(uint64(n))
				pc.touch()
			}
		})
}

// statsTicker logs active session and byte counters every 30s for diagnostics.
func (s *Server) statsTicker() {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-s.stopCh:
			return
		case <-ticker.C:
			fds := countFDs()
			slog.Log(context.Background(), s.config.StatsLogLevel(),
				"server stats",
				"component", "stats",
				"active_sessions", s.activeSessions.Load(),
				"bytes_sent", s.bytesSent.Load(),
				"bytes_received", s.bytesReceived.Load(),
				"open_fds", fds,
				"udp_routes", s.udpRoutes.Load(),
				"udp_evictions", s.udpEvictions.Load(),
				"udp_idle_closed", s.udpIdleClosed.Load(),
			)
		}
	}
}

func countFDs() int {
	entries, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		return -1
	}
	return len(entries)
}

// chaffTicker sends dummy packets at jittered intervals in paranoid
// mode to fill idle gaps. NB: this is a rate floor, not strict CBR —
// chaff is suppressed while real traffic is flowing, see the
// ObfuscatedConn.lastSendTime godoc for the limitations of this mode
// against a determined traffic-analysis adversary.
// On the server side, chaff is sent to all peers that have a learned
// port so every active peer sees constant bitrate on their own path.
func (s *Server) chaffTicker(obfConn *ObfuscatedConn, rawConn *transportPacketConn) {
	if s.config.Obfuscation.Mode != string(config.ObfuscationParanoid) {
		return
	}

	base := time.Duration(s.config.Obfuscation.ChaffingIntervalMs) * time.Millisecond
	if base <= 0 {
		base = 50 * time.Millisecond
	}

	for {
		jitter := time.Duration(mrand.Int64N(int64(base/2))) - base/4 // ±25%
		select {
		case <-s.stopCh:
			return
		case <-time.After(base + jitter):
			lastSend := time.Unix(0, obfConn.lastSendTime.Load())
			if time.Since(lastSend) < base {
				continue
			}
			// Emit chaff to each peer that has a learned port.
			// routes is read-only after init — no lock needed.
			for _, route := range rawConn.routes {
				if peer := route.realPeer4.Load(); peer != nil && peer.Port != 0 {
					obfConn.SendChaff(peer)
				}
				if peer := route.realPeer6.Load(); peer != nil && peer.Port != 0 {
					obfConn.SendChaff(peer)
				}
			}
		}
	}
}

func (s *Server) Stop() error {
	if !s.running.Swap(false) {
		return nil
	}
	close(s.stopCh)

	// Mark rawConn closed so ReadFrom propagates the pending read error
	// to quic-go for a clean shutdown (instead of absorbing it).
	if s.rawConn != nil {
		s.rawConn.closed.Store(true)
	}

	// Set immediate read deadline to unblock any pending transport reads
	type deadliner interface {
		SetReadDeadline(time.Time) error
	}
	if d, ok := s.trans.(deadliner); ok {
		d.SetReadDeadline(time.Now())
	}

	if s.listener != nil {
		s.listener.Close()
	}
	return s.trans.Close()
}

// generateTLSConfig builds the TLS 1.3 config used for the QUIC
// listener. The certificate is the deterministic shared-secret-derived
// one (passed via NewServer) and the client cert is required and pinned
// via MakeVerifyPeerCertificateMulti (built from all peers' cert hashes),
// so an attacker without any peer's shared secret cannot complete the
// handshake — even when obfuscation.mode is "none" (the AEAD app layer
// is disabled in that mode and the TLS layer is the only remaining peer
// authentication; see Q-02 / Q-03).
func (s *Server) generateTLSConfig() (*tls.Config, error) {
	// Explicit SessionTicketKey rotated at every boot. Session tickets
	// are on by default in crypto/tls, but the derived default key is
	// shared across tls.Config copies in weird ways; an explicit 32-byte
	// random key is cleaner and boot-fresh (tickets issued by a prior
	// run are unusable, which is what we want given the shared-secret
	// auth already tied to this server instance).
	var sessionKey [32]byte
	if _, err := rand.Read(sessionKey[:]); err != nil {
		return nil, fmt.Errorf("session ticket key: %w", err)
	}
	return &tls.Config{
		// Per-peer cert dispatch: each peer expects a cert derived from
		// the shared secret it has with this server, which differs per
		// peer. quic-go calls GetCertificate during the QUIC ClientHello
		// with hi.Conn.RemoteAddr() set to the wire source IP — that's
		// the peer's spoof IP and the key into peerCerts. If the lookup
		// fails (unknown IP, edge case), we present fallbackCert so the
		// handshake still proceeds; pinning at the peer side will reject
		// it. Certificates is intentionally empty so quic-go always
		// goes through GetCertificate.
		GetCertificate:   s.pickPeerCert,
		NextProtos:       []string{"quiccochet-v2"},
		MinVersion:       tls.VersionTLS13,
		SessionTicketKey: sessionKey,
		// Require the peer's cert and pin it to the shared-secret
		// derived hash set. ClientAuth=RequireAnyClientCert ensures Go's
		// TLS stack actually invokes VerifyPeerCertificate even
		// though the cert is self-signed and would otherwise skip
		// chain validation entirely.
		ClientAuth: tls.RequireAnyClientCert,
		VerifyPeerCertificate: func(rawCerts [][]byte, chains [][]*x509.Certificate) error {
			if err := s.verifyPeerCert(rawCerts, chains); err != nil {
				slog.Warn("rejected QUIC peer with mismatched certificate",
					"component", "quic", "error", err)
				return err
			}
			return nil
		},
	}, nil
}

// peerNameByConn resolves the configured peer name from a QUIC
// session's wire source IP. Returns "" if the address can't be
// extracted or no configured peer claims it (e.g. a scanner that
// reached the listener but TLS pinning will reject). Callers MUST
// treat "" as "skip per-peer attribution" without erroring.
func (s *Server) validatePeerConnection(remote net.Addr, state quic.ConnectionState) error {
	udp, ok := remote.(*net.UDPAddr)
	if !ok || udp == nil || udp.IP == nil {
		return errors.New("session has no valid UDP peer address")
	}
	addr, ok := netip.AddrFromSlice(udp.IP)
	if !ok {
		return errors.New("session has no valid peer IP")
	}
	expectedCert, ok := s.peerCerts[addr.Unmap()]
	if !ok || len(expectedCert.Certificate) == 0 || len(expectedCert.Certificate[0]) == 0 {
		return errors.New("no certificate configured for peer IP")
	}
	if len(state.TLS.PeerCertificates) == 0 {
		return errors.New("peer presented no certificate")
	}
	got := sha256.Sum256(state.TLS.PeerCertificates[0].Raw)
	expected := sha256.Sum256(expectedCert.Certificate[0])
	if subtle.ConstantTimeCompare(got[:], expected[:]) != 1 {
		return errors.New("peer certificate does not match peer IP")
	}
	return nil
}

func (s *Server) peerNameByConn(sess *quic.Conn) string {
	if sess == nil {
		return ""
	}
	udp, ok := sess.RemoteAddr().(*net.UDPAddr)
	if !ok || udp == nil || udp.IP == nil {
		return ""
	}
	a, ok := netip.AddrFromSlice(udp.IP)
	if !ok {
		return ""
	}
	return s.peerByAddr[a.Unmap()]
}

// peerCountersByName returns the atomic counter bag for the named
// peer, or nil if the name is unknown (including the "" sentinel
// returned by peerNameByConn for unrecognised wire IPs). Hot-path
// callers do `if pc := s.peerCountersByName(name); pc != nil { ... }`.
func (s *Server) peerCountersByName(name string) *peerCounters {
	if name == "" {
		return nil
	}
	return s.peerCounters[name]
}

// pickPeerCert is the GetCertificate callback that dispatches per-peer
// server certs by the QUIC ClientHello's wire source IP. Looks up the
// matching cert from peerCerts (built at NewServer); falls back to the
// first peer's cert if the IP isn't recognised — peer-side pinning
// will reject the handshake in that case.
func (s *Server) pickPeerCert(hi *tls.ClientHelloInfo) (*tls.Certificate, error) {
	if hi != nil && hi.Conn != nil {
		if udp, ok := hi.Conn.RemoteAddr().(*net.UDPAddr); ok && udp != nil && udp.IP != nil {
			if a, ok := netip.AddrFromSlice(udp.IP); ok {
				a = a.Unmap()
				if cert, hit := s.peerCerts[a]; hit {
					return cert, nil
				}
			}
		}
	}
	// No match: present fallback so the TLS stack starts; the peer's
	// cert hash gate will reject the session shortly after.
	if s.fallbackCert != nil {
		return s.fallbackCert, nil
	}
	return nil, fmt.Errorf("no peer cert available")
}

// isPrivateTarget checks if a host (must be an IP literal, not a domain)
// is a private/internal address. Returns (blocked, reason).
func isPrivateTarget(host string) (bool, string) {
	ip := net.ParseIP(host)
	if ip == nil {
		return false, ""
	}
	return checkIP(ip)
}

// cloudMetadataHosts collects hostname / IP literals known to expose
// instance metadata (cloud credentials, user-data, IAM tokens) on
// public clouds. These are blocked unconditionally — even in
// outbound_proxy mode and even when block_private_targets is off —
// because they only ever serve secrets and have no legitimate proxy
// use case.
//
// Sources: AWS / GCP / Azure / Alibaba / Oracle / DigitalOcean docs.
var cloudMetadataHosts = map[string]struct{}{
	// IPv4 link-local metadata endpoint shared by AWS, GCP, Azure,
	// DigitalOcean, Oracle. Already covered by IsLinkLocalUnicast()
	// for direct dials, but included here so the hostname check in
	// proxy mode catches it without resolving.
	"169.254.169.254": {},
	// Alibaba Cloud metadata
	"100.100.100.200": {},
	// AWS IPv6 IMDSv2 endpoint
	"fd00:ec2::254": {},
	// Oracle Cloud Infrastructure IPv6 metadata
	"fd00:c1:c0:1::1": {},
	// GCP friendly DNS for the v4 endpoint
	"metadata.google.internal": {},
	"metadata":                 {},
	// EC2 friendly hostname (resolves to 169.254.169.254 inside VPC)
	"instance-data":              {},
	"instance-data.ec2.internal": {},
}

// isCloudMetadataTarget reports whether host (an IP literal or a
// hostname, case-insensitive) matches a known cloud metadata
// endpoint. Strips any trailing FQDN dot — every resolver accepts
// "metadata.google.internal." and would otherwise bypass the map.
func isCloudMetadataTarget(host string) bool {
	h := strings.TrimSuffix(strings.ToLower(host), ".")
	_, ok := cloudMetadataHosts[h]
	return ok
}

// targetBlocked centralises the SSRF-prevention checks applied
// before any direct dial or proxy hop. It enforces:
//
//  1. cloud metadata endpoints — always blocked by hostname or
//     literal, regardless of proxy mode or block_private_targets,
//     because they only ever serve secrets;
//  2. block_private_targets — when on (default), rejects RFC 1918 /
//     ULA / link-local destinations supplied as IP literals on both
//     direct and proxy paths. Hostnames in proxy mode are forwarded
//     verbatim: DNS resolution is delegated to the upstream proxy
//     so the server never queries its own resolver (which would
//     leak client lookups to the host's local DNS).
//
// host is the original hostname or IP literal as it came from the
// client. resolvedHost is the resolved IP literal when DNS was
// performed locally (direct path), or empty in proxy mode.
// Returns (blocked, reason).
func (s *Server) targetBlocked(host, resolvedHost string) (bool, string) {
	// net.ParseIP returns nil for a zoned literal ("::1%x"), which would skip
	// every IP check below, while the dial or send ignores the zone.
	for _, h := range []string{host, resolvedHost} {
		if a, err := netip.ParseAddr(h); err == nil && a.Zone() != "" {
			return true, "zoned IPv6 literal"
		}
	}
	// Cloud metadata endpoints first — these are always blocked.
	if isCloudMetadataTarget(host) {
		return true, "cloud metadata endpoint"
	}
	if resolvedHost != "" && isCloudMetadataTarget(resolvedHost) {
		return true, "cloud metadata endpoint (resolved)"
	}

	if !s.config.Security.BlocksPrivateTargets() {
		return false, ""
	}

	// Direct path: resolvedHost is the IP literal we will dial.
	if resolvedHost != "" {
		if blocked, reason := isPrivateTarget(resolvedHost); blocked {
			return true, reason
		}
		return false, ""
	}

	// Proxy path: only an IP literal can be checked locally.
	// Hostnames are passed through to the proxy unchanged — its
	// resolver decides where they land, and resolving here would
	// leak every client lookup to the server's local DNS.
	if ip := net.ParseIP(host); ip != nil {
		if blocked, reason := checkIP(ip); blocked {
			return true, reason
		}
	}
	return false, ""
}

// cgnatNet is RFC 6598 Carrier-Grade NAT range, used by Tailscale et al.
var cgnatNet = &net.IPNet{
	IP:   net.IPv4(100, 64, 0, 0),
	Mask: net.CIDRMask(10, 32),
}

// thisNetwork is RFC 1122 "this network" 0.0.0.0/8. ip.IsUnspecified()
// only matches the exact 0.0.0.0; the rest of the /8 must be blocked
// explicitly to prevent crafted source-address abuse.
var thisNetwork = &net.IPNet{
	IP:   net.IPv4(0, 0, 0, 0),
	Mask: net.CIDRMask(8, 32),
}

// IPv6-only ranges blocked as defence in depth on top of Go stdlib's
// IsPrivate/IsLinkLocalUnicast/IsMulticast/IsUnspecified. Each of
// these can wrap or tunnel a v4 destination in a way that bypasses
// naive v4-only blocklists, so we reject the whole range outright.
var (
	// teredoNet is RFC 4380 Teredo (2001::/32) — encapsulates v4
	// over UDP/IPv6 for NAT traversal; trivially carries arbitrary
	// v4 destinations, including our own internal network.
	teredoNet = &net.IPNet{
		IP:   net.IP{0x20, 0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0},
		Mask: net.CIDRMask(32, 128),
	}
	// sixto4Net is RFC 3056 6to4 (2002::/16) — embeds a v4 address
	// in bits 16..47, so 2002:7f00:0001:: is 127.0.0.1 wrapped in
	// v6. Reject the whole prefix to defang DNS-rebinding via 6to4.
	sixto4Net = &net.IPNet{
		IP:   net.IP{0x20, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0},
		Mask: net.CIDRMask(16, 128),
	}
	// siteLocalNet is the RFC 3879 deprecated site-local prefix
	// (fec0::/10). Replaced by ULA but still routed by some legacy
	// stacks; treat as private.
	siteLocalNet = &net.IPNet{
		IP:   net.IP{0xfe, 0xc0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0},
		Mask: net.CIDRMask(10, 128),
	}
	// v4CompatNet is RFC 4291 §2.5.5.1 deprecated IPv4-compatible
	// IPv6 (::/96 minus the v4-mapped ::ffff:/96 region). Carries
	// a v4 destination in the low 32 bits without going through
	// the well-known v4-mapped path, so without this an attacker
	// could craft ::1.2.3.4 to route to 1.2.3.4 through code that
	// only runs the v4-private check on ip.To4().
	v4CompatNet = &net.IPNet{
		IP:   net.IPv6zero,
		Mask: net.CIDRMask(96, 128),
	}
	// discardNet is RFC 6666 (100::/64) — destination-only sink for
	// blackholing; never a legitimate target.
	discardNet = &net.IPNet{
		IP:   net.IP{0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0},
		Mask: net.CIDRMask(64, 128),
	}
	// nat64WKN is the RFC 6052 well-known NAT64 prefix
	// (64:ff9b::/96). It embeds an IPv4 destination in the low 32
	// bits — `64:ff9b::7f00:1` routes to 127.0.0.1 on a host with a
	// NAT64 gateway in its route table (rare on bare metal, common
	// on v6-only k8s nodes / modern datacenter fabrics). To4() on a
	// `64:ff9b::*` address returns nil so the v4-only blocklist
	// never sees the embedded IP; reject the whole prefix.
	nat64WKN = &net.IPNet{
		IP:   net.IP{0x00, 0x64, 0xff, 0x9b, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0},
		Mask: net.CIDRMask(96, 128),
	}
	// nat64Local is the RFC 8215 "local-use" NAT64 prefix
	// (64:ff9b:1::/48). Same wrap-and-tunnel risk class as the
	// well-known prefix.
	nat64Local = &net.IPNet{
		IP:   net.IP{0x00, 0x64, 0xff, 0x9b, 0x00, 0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0},
		Mask: net.CIDRMask(48, 128),
	}
)

func checkIP(ip net.IP) (bool, string) {
	// Normalise v4-mapped IPv6 (::ffff:1.2.3.4) to plain v4 so all
	// subsequent v4 checks see the canonical form and an attacker
	// who controls the address representation cannot use the v6
	// wrapper to skip a v4-only blocklist (cgnatNet, thisNetwork).
	if v4 := ip.To4(); v4 != nil {
		ip = v4
	}

	switch {
	case ip.IsLoopback():
		return true, "loopback"
	case ip.IsPrivate():
		return true, "private (RFC 1918 / ULA)"
	case ip.IsLinkLocalUnicast():
		return true, "link-local"
	case ip.IsMulticast():
		return true, "multicast"
	case ip.IsUnspecified():
		return true, "unspecified"
	case ip.Equal(net.IPv4bcast):
		return true, "broadcast"
	}

	// v4 ranges (To4 already collapsed v4-mapped above).
	if len(ip) == net.IPv4len {
		switch {
		case cgnatNet.Contains(ip):
			return true, "CGNAT (RFC 6598)"
		case thisNetwork.Contains(ip):
			return true, "this network (RFC 1122 0.0.0.0/8)"
		}
		return false, ""
	}

	// v6-only defensive ranges that wrap or tunnel a v4 destination.
	switch {
	case teredoNet.Contains(ip):
		return true, "Teredo (RFC 4380)"
	case sixto4Net.Contains(ip):
		return true, "6to4 (RFC 3056)"
	case nat64WKN.Contains(ip):
		return true, "NAT64 well-known (RFC 6052)"
	case nat64Local.Contains(ip):
		return true, "NAT64 local-use (RFC 8215)"
	case siteLocalNet.Contains(ip):
		return true, "deprecated site-local (RFC 3879)"
	case discardNet.Contains(ip):
		return true, "discard (RFC 6666)"
	case v4CompatNet.Contains(ip):
		return true, "deprecated IPv4-compatible IPv6 (RFC 4291)"
	}
	return false, ""
}

func (s *Server) Stats() (sent, received uint64, sessions int) {
	return s.bytesSent.Load(), s.bytesReceived.Load(), int(s.activeSessions.Load())
}

// Config satisfies admin.ConfigBackend by returning the running
// server-side configuration. Read-only by contract.
func (s *Server) Config() *config.Config { return s.config }

// StartPprof/StopPprof/PprofStatus delegate to the embedded
// admin.PprofServer so the Server satisfies admin.PprofBackend.
func (s *Server) StartPprof(addr string) (admin.PprofStatus, error) {
	return s.pprof.Start(addr)
}
func (s *Server) StopPprof() error               { return s.pprof.Stop() }
func (s *Server) PprofStatus() admin.PprofStatus { return s.pprof.Status() }

// Snapshot returns a point-in-time view of server state for the
// admin `stats` command. Counters are loaded atomically so the
// view is lock-free.
func (s *Server) Snapshot() admin.Snapshot {
	type poolProvider interface {
		SrcPool() *transport.SrcPool
	}
	var pool *transport.SrcPool
	if pp, ok := s.trans.(poolProvider); ok {
		pool = pp.SrcPool()
	}
	return admin.Snapshot{
		Role:            "server",
		ActiveSessions:  s.activeSessions.Load(),
		UDPRoutes:       s.udpRoutes.Load(),
		UDPEvictions:    s.udpEvictions.Load(),
		UDPIdleClosed:   s.udpIdleClosed.Load(),
		UDPInboundDrops: s.udpInboundDrops.Load(),
		BytesSent:       s.bytesSent.Load(),
		BytesReceived:   s.bytesReceived.Load(),
		OpenFDs:         countFDs(),
		StartedAt:       s.startedAt,
		UptimeSec:       time.Since(s.startedAt).Seconds(),
		SpoofIPs:        snapshotSpoofIPs(pool),
		Peers:           s.snapshotPeers(),
	}
}

// snapshotPeers materialises the per-peer counter view in the order
// peers were declared in the config (peerOrder). Returns nil — not an
// empty slice — when no peers are configured so JSON omitempty drops
// the field for clients (which never reach this code anyway).
func (s *Server) snapshotPeers() []admin.PeerStats {
	if len(s.peerOrder) == 0 {
		return nil
	}
	out := make([]admin.PeerStats, 0, len(s.peerOrder))
	for _, name := range s.peerOrder {
		pc := s.peerCounters[name]
		if pc == nil {
			continue
		}
		out = append(out, admin.PeerStats{
			Name:                 name,
			BytesSent:            pc.bytesSent.Load(),
			BytesReceived:        pc.bytesReceived.Load(),
			ActiveSessions:       pc.activeSessions.Load(),
			UDPRoutes:            pc.udpRoutes.Load(),
			UDPEvictions:         pc.udpEvictions.Load(),
			UDPIdleClosed:        pc.udpIdleClosed.Load(),
			UDPInboundDrops:      pc.udpInboundDrops.Load(),
			StreamsOpened:        pc.streamsOpened.Load(),
			LastActivityUnixNano: pc.lastActivityNano.Load(),
		})
	}
	return out
}
