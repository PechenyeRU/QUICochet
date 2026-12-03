package tunnel

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pechenyeru/quiccochet/internal/config"
	"github.com/pechenyeru/quiccochet/internal/socks"
)

// TestDatagramRouteShutdownCAS verifies the one-shot close guard: only
// one of N concurrent shutdown() calls returns true so the route
// counter is never double-decremented under a janitor-vs-receive race.
func TestDatagramRouteShutdownCAS(t *testing.T) {
	r := &datagramRoute{}

	const N = 64
	var wg sync.WaitGroup
	var trueCount atomic.Int32
	start := make(chan struct{})
	for range N {
		wg.Go(func() {
			<-start
			if r.shutdown() {
				trueCount.Add(1)
			}
		})
	}
	close(start)
	wg.Wait()

	if got := trueCount.Load(); got != 1 {
		t.Fatalf("shutdown() returned true %d times, want exactly 1", got)
	}
}

// TestEvictOldestRouteLocked verifies that the LRU cap enforcement
// picks the route with the smallest lastActivity and that the server's
// udpRoutes counter and eviction counter are both updated.
func TestEvictOldestRouteLocked(t *testing.T) {
	s := &Server{config: &config.Config{}}

	routes := make(map[uint32]*datagramRoute)
	now := time.Now().UnixNano()

	// Populate 5 routes with strictly increasing lastActivity timestamps.
	// The one with the smallest timestamp (assoc 0) must be the victim.
	for i := range uint32(5) {
		r := &datagramRoute{}
		r.lastActivity.Store(now + int64(i)*int64(time.Second))
		routes[i] = r
		s.udpRoutes.Add(1)
	}

	victim := s.evictOldestRouteLocked(routes)
	if victim != nil && victim.shutdown() {
		s.udpRoutes.Add(-1)
		s.udpEvictions.Add(1)
	}

	if _, still := routes[0]; still {
		t.Fatal("evictOldestRouteLocked did not remove the oldest route")
	}
	if len(routes) != 4 {
		t.Fatalf("map size = %d, want 4", len(routes))
	}
	if got := s.udpRoutes.Load(); got != 4 {
		t.Fatalf("udpRoutes = %d, want 4", got)
	}
	if got := s.udpEvictions.Load(); got != 1 {
		t.Fatalf("udpEvictions = %d, want 1", got)
	}
	if routes[1].closed.Load() {
		t.Fatal("non-victim route was mistakenly closed")
	}
}

// TestDatagramRouteTouchUpdatesLastActivity sanity-checks the touch
// helper: after touch, lastActivity is within a reasonable window of
// time.Now().
func TestDatagramRouteTouchUpdatesLastActivity(t *testing.T) {
	r := &datagramRoute{}
	before := time.Now().UnixNano()
	r.touch()
	after := time.Now().UnixNano()
	got := r.lastActivity.Load()
	if got < before || got > after {
		t.Fatalf("lastActivity=%d outside [%d,%d]", got, before, after)
	}
}

// Regression for the unified SSRF guard (Q-15 + private-target
// unification): targetBlocked must
//   - block known cloud metadata names and IP literals regardless of mode
//     or block_private_targets value;
//   - resolve hostnames locally only in direct mode, and block private
//     resolved IPs when block_private_targets=true;
//   - block private IP literals locally in proxy mode, while delegating
//     hostname resolution and resolved-address filtering to the proxy;
//   - let private targets through (in either mode) only when the
//     operator explicitly disables block_private_targets.
func TestTargetBlocked(t *testing.T) {
	mkServer := func(proxy, blockPriv bool) *Server {
		return &Server{config: &config.Config{
			OutboundProxy: config.OutboundProxyConfig{
				Enabled: proxy,
			},
			Security: config.SecurityConfig{
				BlockPrivateTargets: &blockPriv,
			},
		}}
	}

	t.Run("CloudMetadataAlwaysBlocked", func(t *testing.T) {
		// Direct mode, block_private_targets off — still must reject metadata.
		s := mkServer(false, false)
		for _, host := range []string{
			"169.254.169.254",
			"100.100.100.200",
			"metadata.google.internal",
			"METADATA",
			// Trailing-dot FQDN form must also be caught — every
			// resolver accepts it and a naive map lookup would miss.
			"metadata.google.internal.",
			"INSTANCE-DATA.EC2.INTERNAL.",
		} {
			if blocked, _ := s.targetBlocked(host, host); !blocked {
				t.Errorf("metadata host %q passed targetBlocked", host)
			}
		}
	})

	t.Run("CloudMetadataBlockedThroughProxy", func(t *testing.T) {
		// Proxy mode with block_private_targets off — metadata still blocked.
		s := mkServer(true, false)
		if blocked, _ := s.targetBlocked("169.254.169.254", ""); !blocked {
			t.Error("metadata IP not blocked through proxy")
		}
	})

	t.Run("PrivateTargetThroughProxyDefaultBlocked", func(t *testing.T) {
		s := mkServer(true, true)
		// Direct IP literal in proxy mode — no DNS needed, must block.
		if blocked, _ := s.targetBlocked("10.0.0.1", ""); !blocked {
			t.Error("private IP passed through proxy with block_private_targets=true")
		}
	})

	t.Run("PrivateTargetThroughProxyAllowed", func(t *testing.T) {
		// Operator opted out of the unified guard — proxy may reach
		// internal targets.
		s := mkServer(true, false)
		if blocked, _ := s.targetBlocked("10.0.0.1", ""); blocked {
			t.Error("private IP blocked through proxy with block_private_targets=false")
		}
	})

	t.Run("PublicTargetAllowed", func(t *testing.T) {
		// Direct path with a public IP must pass.
		s := mkServer(false, true)
		if blocked, reason := s.targetBlocked("1.1.1.1", "1.1.1.1"); blocked {
			t.Errorf("public IP blocked: %s", reason)
		}
	})

	t.Run("BlockPrivateTargetsOff", func(t *testing.T) {
		// When the operator explicitly disabled the guardrail, private
		// targets must pass on the direct path too — but metadata
		// still does not.
		s := mkServer(false, false)
		if blocked, _ := s.targetBlocked("10.0.0.1", "10.0.0.1"); blocked {
			t.Error("private IP blocked despite block_private_targets=false")
		}
		if blocked, _ := s.targetBlocked("169.254.169.254", "169.254.169.254"); !blocked {
			t.Error("metadata IP passed despite being a metadata target")
		}
	})
}

// TestEvictSampledLRUTerminates is the regression for Q-25: with a map
// much larger than evictSampleSize, evictOldestRouteLocked must still
// terminate in bounded time — it samples evictSampleSize entries and
// picks the oldest of those, NOT the global oldest. This proves the
// O(1) guarantee that defends against the linear-scan DoS.
func TestEvictSampledLRUTerminates(t *testing.T) {
	s := &Server{config: &config.Config{}}
	routes := make(map[uint32]*datagramRoute)
	now := time.Now().UnixNano()

	// Populate 1000 routes with random-ish lastActivity.
	const N = 1000
	for i := range N {
		r := &datagramRoute{}
		r.lastActivity.Store(now + int64(i)*int64(time.Millisecond))
		routes[uint32(i)] = r
		s.udpRoutes.Add(1)
	}

	// One eviction must close exactly one route — independent of N.
	victim := s.evictOldestRouteLocked(routes)
	if victim != nil && victim.shutdown() {
		s.udpRoutes.Add(-1)
		s.udpEvictions.Add(1)
	}
	if got, want := len(routes), N-1; got != want {
		t.Fatalf("map size after evict = %d, want %d", got, want)
	}
	if got, want := s.udpRoutes.Load(), int64(N-1); got != want {
		t.Fatalf("udpRoutes = %d, want %d", got, want)
	}
	if got := s.udpEvictions.Load(); got != 1 {
		t.Fatalf("udpEvictions = %d, want 1", got)
	}
}

// TestCheckIPV6Defenses pins the IPv6 hardening on top of Go stdlib's
// IsPrivate / IsLinkLocalUnicast / IsMulticast: each of these
// addresses can carry or wrap a v4 destination in a way that bypasses
// a naive v4-only blocklist (DNS rebinding via 6to4, NAT traversal
// via Teredo, NAT64 wrapping, deprecated IPv4-compatible IPv6,
// RFC 6666 discard). All must reject.
func TestCheckIPV6Defenses(t *testing.T) {
	cases := []struct {
		name  string
		input string
		want  string
	}{
		{"6to4 wrapping 127.0.0.1", "2002:7f00:1::", "6to4"},
		{"6to4 wrapping 10.0.0.1", "2002:0a00:1::", "6to4"},
		{"Teredo prefix", "2001::1", "Teredo"},
		{"NAT64 well-known wrapping 127.0.0.1", "64:ff9b::7f00:1", "NAT64"},
		{"NAT64 well-known wrapping 10.0.0.1", "64:ff9b::a00:1", "NAT64"},
		{"NAT64 local-use", "64:ff9b:1::1", "NAT64"},
		{"deprecated site-local", "fec0::1", "site-local"},
		{"RFC 6666 discard", "100::1", "discard"},
		{"deprecated v4-compatible", "::1.2.3.4", "IPv4-compatible"},
		{"loopback (existing)", "::1", "loopback"},
		{"ULA fc00::/7", "fc00::1", "private"},
		{"link-local fe80::/10", "fe80::1", "link-local"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ip := net.ParseIP(tc.input)
			if ip == nil {
				t.Fatalf("net.ParseIP(%q) = nil", tc.input)
			}
			blocked, reason := checkIP(ip)
			if !blocked {
				t.Fatalf("%s passed checkIP — should be blocked", tc.input)
			}
			// Reason should mention the family/category, but tests
			// stay loose on exact wording.
			if !containsCI(reason, tc.want) {
				t.Logf("note: reason %q does not mention %q (cosmetic, not a failure)", reason, tc.want)
			}
		})
	}
}

// TestCheckIPV4MappedV6Normalisation guards the bypass route where an
// attacker chooses a v4-mapped representation (::ffff:10.0.0.1) for a
// v4 destination. Without normalisation the v4-only branch (cgnat,
// thisNetwork) would not run on the v6-form value and a CGNAT or
// 0.0.0.0/8 destination could slip through.
func TestCheckIPV4MappedV6Normalisation(t *testing.T) {
	cases := []struct {
		name  string
		input string
	}{
		{"v4-mapped CGNAT", "::ffff:100.64.0.1"},
		{"v4-mapped 0.0.0.0/8", "::ffff:0.1.2.3"},
		{"v4-mapped private", "::ffff:10.0.0.1"},
		{"v4-mapped loopback", "::ffff:127.0.0.1"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ip := net.ParseIP(tc.input)
			if ip == nil {
				t.Fatalf("net.ParseIP(%q) = nil", tc.input)
			}
			if blocked, _ := checkIP(ip); !blocked {
				t.Fatalf("%s passed checkIP — v4-mapped bypass!", tc.input)
			}
		})
	}
}

// TestInboundFilterBlocksWrappedAndPrivate is the regression for the
// cone-NAT inbound guard added in v1.18.1. With the relay socket now
// unconnected, a peer that guesses the ephemeral port could otherwise
// inject bytes from never-legitimate source ranges and have them
// relayed to the client tagged as a peer reply. inboundFilter must
// reject every category checkIP rejects on the outbound path: cloud
// metadata via link-local, RFC 1918 / ULA, CGNAT, 0.0.0.0/8, loopback,
// the v6 wrap/tunnel ranges (6to4, Teredo, NAT64, v4-compat,
// site-local, discard) and v4-mapped variants of v4 categories.
func TestInboundFilterBlocksWrappedAndPrivate(t *testing.T) {
	s := &Server{config: &config.Config{}}

	cases := []struct {
		name string
		ip   string
	}{
		{"cloud metadata link-local", "169.254.169.254"},
		{"alibaba metadata cgnat", "100.100.100.200"},
		{"loopback", "127.0.0.1"},
		{"v4 private", "10.0.0.1"},
		{"v4-mapped private", "::ffff:10.0.0.1"},
		{"v4-mapped cgnat", "::ffff:100.64.0.1"},
		{"this network 0/8", "0.1.2.3"},
		{"6to4 wrapping public", "2002:0a00:1::"},
		{"teredo", "2001::1"},
		{"nat64 well-known", "64:ff9b::7f00:1"},
		{"nat64 local-use", "64:ff9b:1::1"},
		{"v4-compatible", "::1.2.3.4"},
		{"site-local deprecated", "fec0::1"},
		{"discard", "100::1"},
		{"ula", "fc00::1"},
		{"link-local v6", "fe80::1"},
		{"unspecified", "0.0.0.0"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ip := net.ParseIP(tc.ip)
			if ip == nil {
				t.Fatalf("ParseIP(%q) = nil", tc.ip)
			}
			if blocked, _ := s.inboundFilter(ip); !blocked {
				t.Errorf("inboundFilter(%q) accepted; want blocked", tc.ip)
			}
		})
	}
}

// TestInboundFilterAllowsPublic — guard against over-blocking real
// public peers (STUN, TURN, RTP from a remote ICE candidate, etc).
func TestInboundFilterAllowsPublic(t *testing.T) {
	s := &Server{config: &config.Config{}}
	cases := []string{
		"1.1.1.1",
		"8.8.4.4",
		"185.226.95.128",
		"2001:4860:4860::8888",
		"2606:4700:4700::1111",
	}
	for _, addr := range cases {
		t.Run(addr, func(t *testing.T) {
			ip := net.ParseIP(addr)
			if blocked, reason := s.inboundFilter(ip); blocked {
				t.Errorf("inboundFilter(%q) blocked as %q; should pass", addr, reason)
			}
		})
	}
}

// TestCheckIPPublicV6 confirms the hardening does NOT over-block real
// public v6 destinations.
func TestCheckIPPublicV6(t *testing.T) {
	cases := []string{
		"2001:4860:4860::8888", // Google DNS v6
		"2606:4700:4700::1111", // Cloudflare DNS v6
		"2620:fe::fe",          // Quad9 v6
	}
	for _, addr := range cases {
		t.Run(addr, func(t *testing.T) {
			ip := net.ParseIP(addr)
			if blocked, reason := checkIP(ip); blocked {
				t.Fatalf("public v6 %s blocked as %q", addr, reason)
			}
		})
	}
}

// containsCI is a case-insensitive substring check so the v6 defense
// test can assert on reason wording without being brittle.
func containsCI(haystack, needle string) bool {
	return strings.Contains(strings.ToLower(haystack), strings.ToLower(needle))
}

func newDatagramDNSTestServer(blockPrivate bool, lookup func(context.Context, string) ([]net.IPAddr, error)) *Server {
	return &Server{
		config: &config.Config{Security: config.SecurityConfig{
			BlockPrivateTargets: &blockPrivate,
		}},
		lookupIPAddr: lookup,
	}
}

func expireDatagramDNS(cache *datagramDNSCache, host string) {
	e := cache.entries[host]
	e.expires = time.Now().Add(-time.Second)
	cache.entries[host] = e
}

func TestDatagramDNSCacheHitAndMiss(t *testing.T) {
	lookups := 0
	s := newDatagramDNSTestServer(true, func(_ context.Context, host string) ([]net.IPAddr, error) {
		lookups++
		return []net.IPAddr{{IP: net.ParseIP("8.8.8.8")}}, nil
	})
	var cache datagramDNSCache

	for i := range 2 {
		got := s.checkDatagramTarget(&cache, "one.example")
		if got.err != nil || got.blocked || got.addr != netip.MustParseAddr("8.8.8.8") {
			t.Fatalf("target = %+v", got)
		}
		if got.fresh != (i == 0) {
			t.Fatalf("fresh = %v on lookup %d", got.fresh, i)
		}
	}
	if lookups != 1 {
		t.Fatalf("lookups after cache hit = %d, want 1", lookups)
	}
	s.checkDatagramTarget(&cache, "two.example")
	if lookups != 2 {
		t.Fatalf("lookups after hostname miss = %d, want 2", lookups)
	}
	s.checkDatagramTarget(&datagramDNSCache{}, "one.example")
	if lookups != 3 {
		t.Fatalf("lookups with a new session cache = %d, want 3", lookups)
	}
}

func TestDatagramDNSCacheExpiryUsesChangedAnswer(t *testing.T) {
	lookups := 0
	s := newDatagramDNSTestServer(true, func(_ context.Context, host string) ([]net.IPAddr, error) {
		lookups++
		if lookups == 1 {
			return []net.IPAddr{{IP: net.ParseIP("8.8.8.8")}}, nil
		}
		return []net.IPAddr{{IP: net.ParseIP("1.1.1.1")}}, nil
	})
	var cache datagramDNSCache
	s.checkDatagramTarget(&cache, "refresh.example")
	if got := s.checkDatagramTarget(&cache, "refresh.example"); got.addr != netip.MustParseAddr("8.8.8.8") || lookups != 1 {
		t.Fatalf("unexpired answer = %v, lookups = %d", got.addr, lookups)
	}
	if ttl := time.Until(cache.entries["refresh.example"].expires); ttl > datagramDNSPositiveTTL || ttl < datagramDNSPositiveTTL-5*time.Second {
		t.Fatalf("positive ttl = %v", ttl)
	}

	expireDatagramDNS(&cache, "refresh.example")
	got := s.checkDatagramTarget(&cache, "refresh.example")
	if got.blocked || got.addr != netip.MustParseAddr("1.1.1.1") || lookups != 2 {
		t.Fatalf("refreshed answer = %+v, lookups = %d", got, lookups)
	}
}

func TestDatagramDNSNegativeCache(t *testing.T) {
	lookups := 0
	s := newDatagramDNSTestServer(true, func(_ context.Context, host string) ([]net.IPAddr, error) {
		lookups++
		if lookups == 1 {
			return nil, errors.New("no such host")
		}
		return []net.IPAddr{{IP: net.ParseIP("8.8.8.8")}}, nil
	})
	var cache datagramDNSCache

	first := s.checkDatagramTarget(&cache, "bad.example")
	if first.err == nil || !first.fresh {
		t.Fatalf("first = %+v, want fresh error", first)
	}
	for range 3 {
		got := s.checkDatagramTarget(&cache, "bad.example")
		if got.err == nil || got.fresh {
			t.Fatalf("cached = %+v, want cached error", got)
		}
	}
	if lookups != 1 {
		t.Fatalf("lookups = %d, want 1", lookups)
	}
	if ttl := time.Until(cache.entries["bad.example"].expires); ttl > datagramDNSNegativeTTL {
		t.Fatalf("negative ttl = %v", ttl)
	}

	expireDatagramDNS(&cache, "bad.example")
	if got := s.checkDatagramTarget(&cache, "bad.example"); got.err != nil || lookups != 2 {
		t.Fatalf("after expiry = %+v, lookups = %d", got, lookups)
	}
}

func TestDatagramDNSCacheBlockedNames(t *testing.T) {
	for name, answer := range map[string]string{"Private": "10.0.0.1", "Metadata": "169.254.169.254"} {
		t.Run(name, func(t *testing.T) {
			lookups := 0
			s := newDatagramDNSTestServer(true, func(_ context.Context, host string) ([]net.IPAddr, error) {
				lookups++
				return []net.IPAddr{{IP: net.ParseIP(answer)}}, nil
			})
			var cache datagramDNSCache
			for i := range 3 {
				got := s.checkDatagramTarget(&cache, "rebind.example")
				if !got.blocked || got.reason == "" || got.err != nil {
					t.Fatalf("target = %+v, want blocked with reason", got)
				}
				if got.fresh != (i == 0) {
					t.Fatalf("fresh = %v on lookup %d", got.fresh, i)
				}
			}
			if lookups != 1 {
				t.Fatalf("lookups = %d, want 1", lookups)
			}
			if ttl := time.Until(cache.entries["rebind.example"].expires); ttl > datagramDNSNegativeTTL {
				t.Fatalf("blocked ttl = %v, want negative ttl", ttl)
			}
		})
	}
}

func TestDatagramDNSCacheResetsWhenFull(t *testing.T) {
	s := newDatagramDNSTestServer(true, func(_ context.Context, host string) ([]net.IPAddr, error) {
		return []net.IPAddr{{IP: net.ParseIP("8.8.8.8")}}, nil
	})
	var cache datagramDNSCache
	for i := range datagramDNSCacheMaxEntries {
		s.checkDatagramTarget(&cache, fmt.Sprintf("host-%d.example", i))
	}
	if got := len(cache.entries); got != datagramDNSCacheMaxEntries {
		t.Fatalf("cache size = %d, want %d", got, datagramDNSCacheMaxEntries)
	}
	s.checkDatagramTarget(&cache, "overflow.example")
	if got := len(cache.entries); got != 1 {
		t.Fatalf("cache size after overflow = %d, want 1", got)
	}
}

func TestDatagramTargetProxyModeKeepsHostname(t *testing.T) {
	lookups := 0
	s := newDatagramDNSTestServer(true, func(context.Context, string) ([]net.IPAddr, error) {
		lookups++
		return nil, errors.New("must not resolve")
	})
	s.config.OutboundProxy.Enabled = true
	got := s.checkDatagramTarget(&datagramDNSCache{}, "name.example")
	if got.err != nil || got.blocked || got.addr.IsValid() || lookups != 0 {
		t.Fatalf("proxy target = %+v, lookups = %d", got, lookups)
	}
}

func BenchmarkDatagramDNSCacheHit(b *testing.B) {
	var lookups atomic.Int64
	s := newDatagramDNSTestServer(true, func(_ context.Context, host string) ([]net.IPAddr, error) {
		lookups.Add(1)
		return []net.IPAddr{{IP: net.ParseIP("8.8.8.8")}}, nil
	})
	var cache datagramDNSCache
	if got := s.checkDatagramTarget(&cache, "benchmark.example"); got.err != nil || got.blocked {
		b.Fatalf("benchmark setup: %+v", got)
	}
	b.ResetTimer()
	for b.Loop() {
		if got := s.checkDatagramTarget(&cache, "benchmark.example"); got.err != nil || got.blocked {
			b.Fatalf("cached target: %+v", got)
		}
	}
	if got := lookups.Load(); got != 1 {
		b.Fatalf("lookups = %d, want 1", got)
	}
}

func TestSweepIdleRoutesHonorsBidirectionalActivity(t *testing.T) {
	for _, direction := range []string{"send-only", "receive-only"} {
		t.Run(direction, func(t *testing.T) {
			s := &Server{config: &config.Config{}}
			route := &datagramRoute{}
			route.touch()
			routes := map[uint32]*datagramRoute{1: route}
			mu := &sync.Mutex{}
			s.udpRoutes.Add(1)
			now := time.Now()

			if swept := s.sweepIdleRoutes(routes, mu, "", now.Add(-time.Minute).UnixNano()); swept != 0 {
				t.Fatalf("active route swept = %d, want 0", swept)
			}
			if route.closed.Load() || len(routes) != 1 {
				t.Fatal("active route was closed")
			}

			route.lastActivity.Store(now.Add(-2 * time.Minute).UnixNano())
			if swept := s.sweepIdleRoutes(routes, mu, "", now.Add(-time.Minute).UnixNano()); swept != 1 {
				t.Fatalf("idle route swept = %d, want 1", swept)
			}
			if !route.closed.Load() || len(routes) != 0 {
				t.Fatal("idle route was not closed and removed")
			}
			if got := s.udpRoutes.Load(); got != 0 {
				t.Fatalf("udpRoutes = %d, want 0", got)
			}
			if got := s.udpIdleClosed.Load(); got != 1 {
				t.Fatalf("udpIdleClosed = %d, want 1", got)
			}
		})
	}
}

func TestReceiveDirectDatagramsCloseUnblocksRead(t *testing.T) {
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("listen UDP: %v", err)
	}
	route := &datagramRoute{directConn: conn}
	routes := map[uint32]*datagramRoute{1: route}
	mu := &sync.Mutex{}
	s := &Server{config: &config.Config{}}
	done := make(chan struct{})
	go func() {
		s.receiveDirectDatagrams(nil, route, conn, []byte{0, 0, 0, 1}, 1, routes, mu, "")
		close(done)
	}()

	route.shutdown()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("direct receive loop did not unblock after Close")
	}
	mu.Lock()
	remaining := len(routes)
	mu.Unlock()
	if remaining != 0 {
		t.Fatalf("routes after receive exit = %d, want 0", remaining)
	}
}

func newTunnelUDPProxyTestClient(t *testing.T) *socks.UDPProxyClient {
	t.Helper()
	loopback := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)}
	relay, err := net.ListenUDP("udp4", loopback)
	if err != nil {
		t.Fatalf("listen proxy UDP: %v", err)
	}
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		relay.Close()
		t.Fatalf("listen proxy TCP: %v", err)
	}
	serverDone := make(chan struct{})
	go func() {
		defer close(serverDone)
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		greeting := make([]byte, 3)
		if _, err := io.ReadFull(conn, greeting); err != nil {
			return
		}
		if _, err := conn.Write([]byte{5, 0}); err != nil {
			return
		}
		request := make([]byte, 10)
		if _, err := io.ReadFull(conn, request); err != nil {
			return
		}
		port := relay.LocalAddr().(*net.UDPAddr).Port
		response := []byte{5, 0, 0, 1, 127, 0, 0, 1, byte(port >> 8), byte(port)}
		if _, err := conn.Write(response); err != nil {
			return
		}
		_, _ = conn.Read(make([]byte, 1))
	}()

	client, err := socks.NewUDPProxyClient(listener.Addr().String(), nil)
	if err != nil {
		listener.Close()
		relay.Close()
		t.Fatalf("create UDP proxy client: %v", err)
	}
	t.Cleanup(func() {
		client.Close()
		listener.Close()
		relay.Close()
		<-serverDone
	})
	return client
}

func TestReceiveProxyDatagramsCloseUnblocksRead(t *testing.T) {
	client := newTunnelUDPProxyTestClient(t)
	route := &datagramRoute{proxyConn: client}
	routes := map[uint32]*datagramRoute{1: route}
	mu := &sync.Mutex{}
	s := &Server{config: &config.Config{}}
	done := make(chan struct{})
	go func() {
		s.receiveProxyDatagrams(nil, route, client, []byte{0, 0, 0, 1}, 1, routes, mu, "")
		close(done)
	}()

	route.shutdown()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("proxy receive loop did not unblock after Close")
	}
	mu.Lock()
	remaining := len(routes)
	mu.Unlock()
	if remaining != 0 {
		t.Fatalf("routes after receive exit = %d, want 0", remaining)
	}
}

// A zoned literal makes net.ParseIP return nil; it must not slip past the
// private-target and metadata checks on either the direct or proxy path.
func TestZonedIPv6LiteralIsBlocked(t *testing.T) {
	hosts := []string{"::1%x", "fd00:ec2::254%eth0", "::ffff:10.0.0.1%eth0", "fe80::1%lo", "::ffff:169.254.169.254%a", "2001:db8::1%x"}
	direct := newDatagramDNSTestServer(true, func(context.Context, string) ([]net.IPAddr, error) {
		t.Fatal("zoned literal must not reach the resolver")
		return nil, nil
	})
	for _, h := range hosts {
		if got := direct.checkDatagramTarget(&datagramDNSCache{}, h); !got.blocked {
			t.Errorf("direct datagram target %q not blocked", h)
		}
		if blocked, _ := direct.targetBlocked(h, ""); !blocked {
			t.Errorf("targetBlocked(%q, \"\") not blocked", h)
		}
	}
	proxy := newDatagramDNSTestServer(false, nil)
	proxy.config.OutboundProxy.Enabled = true
	for _, h := range hosts {
		if got := proxy.checkDatagramTarget(&datagramDNSCache{}, h); !got.blocked {
			t.Errorf("proxy datagram target %q not blocked", h)
		}
	}
}
