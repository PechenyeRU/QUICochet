package tunnel

import (
	"net"
	"net/netip"
	"sync"
	"testing"
)

// recvFakeTransport returns the same packet from srcs in turn.
type recvFakeTransport struct {
	srcs []netip.AddrPort
	next int
}

func (f *recvFakeTransport) Send([]byte, net.IP, uint16) error { return nil }
func (f *recvFakeTransport) Receive(buf []byte) (int, netip.AddrPort, error) {
	src := f.srcs[f.next%len(f.srcs)]
	f.next++
	return copy(buf, "payload"), src, nil
}
func (f *recvFakeTransport) Close() error             { return nil }
func (f *recvFakeTransport) LocalPort() uint16        { return 0 }
func (f *recvFakeTransport) SetReadBuffer(int) error  { return nil }
func (f *recvFakeTransport) SetWriteBuffer(int) error { return nil }

func TestTransportPacketConnReadFromCachesAddr(t *testing.T) {
	a := netip.MustParseAddrPort("203.0.113.7:4433")
	b := netip.MustParseAddrPort("203.0.113.7:4434")
	c := netip.MustParseAddrPort("[2001:db8::7]:4433")
	conn := &transportPacketConn{trans: &recvFakeTransport{srcs: []netip.AddrPort{a, b, c, a}}}
	buf := make([]byte, 64)

	var got [4]*net.UDPAddr
	for i := range got {
		_, addr, err := conn.ReadFrom(buf)
		if err != nil {
			t.Fatal(err)
		}
		got[i] = addr.(*net.UDPAddr)
	}

	if got[0] != got[3] {
		t.Error("same source returned two different *net.UDPAddr")
	}
	if got[0] == got[1] {
		t.Error("different ports share one *net.UDPAddr")
	}
	for i, want := range []netip.AddrPort{a, b, c, a} {
		if got[i].AddrPort() != want {
			t.Errorf("addr[%d] = %v, want %v", i, got[i].AddrPort(), want)
		}
	}
	if got[0].IP.To4() == nil || len(got[2].IP) != net.IPv6len {
		t.Errorf("IP forms: v4 %v (%d bytes), v6 %v (%d bytes)", got[0].IP, len(got[0].IP), got[2].IP, len(got[2].IP))
	}
}

func TestUDPAddrCacheResetsAtCap(t *testing.T) {
	var cache udpAddrCache
	first := netip.AddrPortFrom(netip.MustParseAddr("198.51.100.1"), 1)
	firstAddr := cache.get(first)

	for i := 2; i <= udpAddrCacheMax+10; i++ {
		cache.get(netip.AddrPortFrom(netip.MustParseAddr("198.51.100.1"), uint16(i)))
		if n := len(cache.m); n > udpAddrCacheMax {
			t.Fatalf("cache size %d exceeds cap %d", n, udpAddrCacheMax)
		}
	}

	again := cache.get(first)
	if again == firstAddr {
		t.Error("cache was not reset after reaching the cap")
	}
	if again.AddrPort() != first {
		t.Errorf("address after reset = %v, want %v", again.AddrPort(), first)
	}
}

func TestUDPAddrCacheConcurrent(t *testing.T) {
	var cache udpAddrCache
	var wg sync.WaitGroup
	for g := range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range 5000 {
				ap := netip.AddrPortFrom(netip.MustParseAddr("192.0.2.1"), uint16((i*7+g)%3000))
				if got := cache.get(ap).AddrPort(); got != ap {
					t.Errorf("got %v, want %v", got, ap)
					return
				}
			}
		}()
	}
	wg.Wait()
}

func TestTransportPacketConnReadFromZeroAlloc(t *testing.T) {
	conn := &transportPacketConn{trans: &recvFakeTransport{srcs: []netip.AddrPort{
		netip.MustParseAddrPort("203.0.113.7:4433"),
		netip.MustParseAddrPort("[2001:db8::7]:4433"),
	}}}
	buf := make([]byte, 64)
	conn.ReadFrom(buf) // fill the cache
	conn.ReadFrom(buf)

	if allocs := testing.AllocsPerRun(1000, func() { conn.ReadFrom(buf) }); allocs != 0 {
		t.Errorf("ReadFrom allocs/op = %v, want 0", allocs)
	}
}

func BenchmarkTransportPacketConnReadFrom(b *testing.B) {
	conn := &transportPacketConn{trans: &recvFakeTransport{srcs: []netip.AddrPort{
		netip.MustParseAddrPort("203.0.113.7:4433"),
		netip.MustParseAddrPort("[2001:db8::7]:4433"),
	}}}
	buf := make([]byte, 1500)
	conn.ReadFrom(buf)
	conn.ReadFrom(buf)

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		conn.ReadFrom(buf)
	}
}
