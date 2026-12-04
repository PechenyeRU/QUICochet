package tunnel

import (
	"context"
	"fmt"
	"net"

	"golang.org/x/net/proxy"
)

// socksHalfCloseDialer dials through a SOCKS5 proxy and keeps CloseWrite.
// The x/net SOCKS conn wraps the TCP conn without CloseWrite, so splice
// could not forward a half-close to the target.
type socksHalfCloseDialer struct {
	addr string
	auth *proxy.Auth
}

// captureDialer records the TCP conn to the proxy that one dial opens.
type captureDialer struct {
	d    net.Dialer
	conn net.Conn
}

func (c *captureDialer) Dial(network, addr string) (net.Conn, error) {
	return c.DialContext(context.Background(), network, addr)
}

func (c *captureDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	conn, err := c.d.DialContext(ctx, network, addr)
	c.conn = conn
	return conn, err
}

// halfCloseConn is a SOCKS conn whose CloseWrite half-closes the TCP conn to
// the proxy. After the CONNECT reply the proxy relays the stream unchanged.
type halfCloseConn struct {
	net.Conn
	tcp *net.TCPConn
}

func (c *halfCloseConn) CloseWrite() error { return c.tcp.CloseWrite() }

func (d *socksHalfCloseDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	fwd := &captureDialer{}
	pd, err := proxy.SOCKS5("tcp", d.addr, d.auth, fwd)
	if err != nil {
		return nil, fmt.Errorf("create outbound proxy dialer: %w", err)
	}
	cd, ok := pd.(proxy.ContextDialer)
	if !ok {
		return nil, fmt.Errorf("outbound proxy dialer does not support ContextDialer")
	}
	conn, err := cd.DialContext(ctx, network, addr)
	if err != nil {
		return nil, err
	}
	if tcp, ok := fwd.conn.(*net.TCPConn); ok {
		return &halfCloseConn{Conn: conn, tcp: tcp}, nil
	}
	return conn, nil
}
