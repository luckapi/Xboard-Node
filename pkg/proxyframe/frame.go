// Package proxyframe accepts optional relay framing. The reported device IP
// is an unauthenticated claim, never a destination for replies.
package proxyframe

import (
	"bytes"
	"context"
	"encoding/binary"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"

	"github.com/pires/go-proxyproto"
)

// Keep address lookups nonblocking: some servers call RemoteAddr in Accept.
type stream struct {
	net.Conn
	reader *proxyproto.Conn
	source atomic.Pointer[netip.Addr]
}

func Stream(c net.Conn) *stream {
	s := &stream{Conn: c}
	s.reader = proxyproto.NewConn(c, proxyproto.WithPolicy(proxyproto.USE), proxyproto.SetReadHeaderTimeout(0),
		proxyproto.ValidateHeader(func(h *proxyproto.Header) error {
			if ip := TCPSource(h); ip.IsValid() {
				s.source.Store(&ip)
			}
			return nil
		}))
	return s
}

func (s *stream) Read(b []byte) (int, error) { return s.reader.Read(b) }

func validSource(ip netip.Addr) netip.Addr {
	ip = ip.Unmap().WithZone("")
	if ip.IsUnspecified() || ip.IsMulticast() {
		return netip.Addr{}
	}
	return ip
}

func TCPSource(h *proxyproto.Header) netip.Addr {
	if h != nil && !h.Command.IsLocal() {
		if src, _, ok := h.TCPAddrs(); ok {
			return validSource(src.AddrPort().Addr())
		}
	}
	return netip.Addr{}
}

type sourceKey struct{}

// A handshake may read the header after the inbound creates its context.
func WithStream(ctx context.Context, c net.Conn) (context.Context, net.Conn) {
	s := Stream(c)
	return context.WithValue(ctx, sourceKey{}, &s.source), s
}

func WithIP(ctx context.Context, ip netip.Addr) context.Context {
	if ip = validSource(ip); !ip.IsValid() {
		return ctx
	}
	return context.WithValue(ctx, sourceKey{}, ip)
}

func DeviceIP(ctx context.Context, peer netip.Addr) string {
	switch source := ctx.Value(sourceKey{}).(type) {
	case netip.Addr:
		return source.String()
	case *atomic.Pointer[netip.Addr]:
		if ip := source.Load(); ip != nil {
			return ip.String()
		}
	}
	return peer.Unmap().WithZone("").String()
}

// Mieru and QUIC carry net.Addr rather than a context across the handshake.
// Attach the IP to that specific peer, not a global map keyed by relay IP.
type reportedPeer struct {
	net.Addr
	ip netip.Addr
}

func WithPeer(ctx context.Context, peer net.Addr) (context.Context, net.Addr) {
	if p, ok := peer.(*reportedPeer); ok {
		return WithIP(ctx, p.ip), p.Addr
	}
	return ctx, peer
}

func (s *stream) RemoteAddr() net.Addr {
	peer := s.Conn.RemoteAddr()
	if ip := s.source.Load(); ip != nil {
		return &reportedPeer{peer, *ip}
	}
	return peer
}

// DatagramSource takes the validated offset returned by DatagramOffset.
func DatagramSource(p []byte, offset int) netip.Addr {
	if offset < 28 || offset > len(p) || p[12] != 0x21 {
		return netip.Addr{}
	}
	if p[13] == 0x12 {
		return validSource(netip.AddrFrom4([4]byte(p[16:20])))
	}
	if offset >= 52 && p[13] == 0x22 {
		return validSource(netip.AddrFrom16([16]byte(p[16:32])))
	}
	return netip.Addr{}
}

// DatagramOffset returns the payload offset, or -1 for a malformed envelope.
// Each datagram is independent; never redirect replies to the claimed source.
func DatagramOffset(p []byte) int {
	if !bytes.HasPrefix(p, proxyproto.SIGV2) {
		return 0
	}
	if len(p) < 16 {
		return -1
	}
	n := int(binary.BigEndian.Uint16(p[14:16]))
	if n+16 > len(p) {
		return -1
	}
	switch p[12] {
	case 0x20: // LOCAL
	case 0x21:
		if !(p[13] == 0x12 && n >= 12 || p[13] == 0x22 && n >= 36) {
			return -1
		}
	default:
		return -1
	}
	return 16 + n
}

type Packets struct{ net.PacketConn }

// Read the envelope separately so the caller's MTU still fits after stripping.
var buffers = sync.Pool{New: func() any { return new([65536]byte) }}

func (p Packets) ReadFrom(b []byte) (int, net.Addr, error) {
	buf := buffers.Get().(*[65536]byte)
	defer buffers.Put(buf)
	for {
		n, peer, err := p.PacketConn.ReadFrom(buf[:])
		if err != nil {
			return 0, peer, err
		}
		if offset := DatagramOffset(buf[:n]); offset >= 0 {
			if ip := DatagramSource(buf[:n], offset); ip.IsValid() {
				peer = &reportedPeer{peer, ip}
			}
			return copy(b, buf[offset:n]), peer, nil
		}
	}
}

func (p Packets) WriteTo(b []byte, peer net.Addr) (int, error) {
	if addr, ok := peer.(*reportedPeer); ok {
		peer = addr.Addr
	}
	return p.PacketConn.WriteTo(b, peer)
}

type listener struct{ net.Listener }

// Xray/REALITY needs the native proxyproto.Conn for transport unwrapping.
// Never take the local destination or an invalid address from the header.
func OptionalTCP(l net.Listener) net.Listener {
	return &proxyproto.Listener{
		Listener:   l,
		ConnPolicy: func(proxyproto.ConnPolicyOptions) (proxyproto.Policy, error) { return proxyproto.USE, nil },
		ValidateHeader: func(h *proxyproto.Header) error {
			if !TCPSource(h).IsValid() {
				h.SourceAddr = nil
			}
			h.DestinationAddr = nil
			return nil
		},
	}
}

func (l listener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return Stream(c), nil
}

// Factory adapts Mieru's two listener factories while preserving socket controls.
type Factory struct{ net.ListenConfig }

func (f *Factory) Listen(ctx context.Context, network, address string) (net.Listener, error) {
	l, err := f.ListenConfig.Listen(ctx, network, address)
	if err != nil {
		return nil, err
	}
	return listener{l}, nil
}

func (f *Factory) ListenPacket(ctx context.Context, network, address string) (net.PacketConn, error) {
	c, err := f.ListenConfig.ListenPacket(ctx, network, address)
	if err != nil {
		return nil, err
	}
	return Packets{c}, nil
}
