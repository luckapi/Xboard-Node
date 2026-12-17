package sudoku

import (
	"io"
	"net"
	"net/netip"
	"testing"
	"time"
)

type testProxyPeer struct{ net.Conn }

func (testProxyPeer) RemoteAddr() net.Addr {
	return &net.TCPAddr{IP: net.ParseIP("192.0.2.2"), Port: 3333}
}

func TestProxyObserve(t *testing.T) {
	h := &Inbound{}
	h.options.ProxyObserve = true
	for _, header := range []string{"", "PROXY TCP4 192.0.2.11 127.0.0.1 12345 443\r\n", "\r\n\r\n\x00\r\nQUIT\n\x21\x11\x00\x0c\xc0\x00\x02\x0c\x7f\x00\x00\x01\x30\x39\x01\xbb"} {
		a, b := net.Pipe()
		defer a.Close()
		defer b.Close()
		raw := testProxyPeer{a}
		_ = a.SetDeadline(time.Now().Add(time.Second))
		go func() { _, _ = io.WriteString(b, header+"hello") }()
		transport := h.transport(raw)
		buf := make([]byte, 5)
		if _, err := io.ReadFull(transport, buf); err != nil || string(buf) != "hello" {
			t.Fatalf("payload: %q %v", buf, err)
		}
		h.observations.record(raw, transport)
	}
	if got := h.observations.counts; got != (proxyCounts{plain: 1, v1: 1, v2: 1, different: 2}) {
		t.Fatal(got)
	}
}

func TestProxyTrust(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	raw := testProxyPeer{a}
	h := &Inbound{}
	if h.transport(raw).RemoteAddr().String() != raw.RemoteAddr().String() {
		t.Fatal("default must retain the peer address")
	}
	h.trustedProxies = map[netip.Addr]bool{netip.MustParseAddr("192.0.2.3"): true}
	if h.transport(raw) != raw {
		t.Fatal("untrusted peer was wrapped")
	}
	h.trustedProxies[netip.MustParseAddr("192.0.2.2")] = true
	_ = a.SetDeadline(time.Now().Add(time.Second))
	go func() { _, _ = io.WriteString(b, "PROXY TCP4 invalid 192.0.2.1 123 456\r\nhello") }()
	if _, err := h.transport(raw).Read(make([]byte, 5)); err == nil {
		t.Fatal("malformed header accepted")
	}
}
