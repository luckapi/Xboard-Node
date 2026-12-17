package proxyframe

import (
	"io"
	"net"
	"net/netip"
	"testing"
	"time"
)

func TestStreamKeepsPeer(t *testing.T) {
	for _, header := range []string{"", "PROXY TCP4 192.0.2.12 127.0.0.1 12345 443\r\n", "\r\n\r\n\x00\r\nQUIT\n\x21\x11\x00\x0c\xc0\x00\x02\x0c\x7f\x00\x00\x01\x30\x39\x01\xbb"} {
		a, b := net.Pipe()
		a.SetDeadline(time.Now().Add(time.Second))
		c := Stream(a)
		go func() {
			defer b.Close()
			if len(header) > 0 && header[0] == 'P' {
				io.WriteString(b, header+"payload")
				return
			}
			for _, v := range []byte(header + "payload") {
				if _, err := b.Write([]byte{v}); err != nil {
					return
				}
			}
		}()
		data, err := io.ReadAll(c)
		c.Close()
		ctx, peer := WithPeer(t.Context(), c.RemoteAddr())
		if err != nil || string(data) != "payload" || peer != a.RemoteAddr() {
			t.Fatalf("%q: %v", data, err)
		}
		want := "127.0.0.1"
		if header != "" {
			want = "192.0.2.12"
		}
		if got := DeviceIP(ctx, netip.MustParseAddr("127.0.0.1")); got != want {
			t.Fatalf("got %s want %s", got, want)
		}
	}
}

func TestDatagramSourceIPv6(t *testing.T) {
	b := make([]byte, 52)
	copy(b, "\r\n\r\n\x00\r\nQUIT\n\x21\x22\x00\x24")
	ip := netip.MustParseAddr("2001:db8::15")
	copy(b[16:], ip.AsSlice())
	if got := DatagramSource(b, DatagramOffset(b)); got != ip {
		t.Fatal(got)
	}
	b[12] = 0x20
	if DatagramSource(b, DatagramOffset(b)).IsValid() {
		t.Fatal("LOCAL must retain socket peer")
	}
}

func TestIncompleteV1Rejected(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	a.SetDeadline(time.Now().Add(time.Second))
	go io.WriteString(b, "PROXY TCP4 ")
	if _, err := Stream(a).Read(make([]byte, 32)); err == nil || err == io.EOF {
		t.Fatal("incomplete v1 header passed through")
	}
}

func TestDatagramOffset(t *testing.T) {
	const sig = "\r\n\r\n\x00\r\nQUIT\n"
	for p, want := range map[string]int{
		"plain": 0, sig: -1, sig + "\x21\x12\x00\x0cshort": -1,
		sig + "\x21\x11\x00\x0c" + string(make([]byte, 12)): -1,
		sig + "\x21\x12\x00\x0c" + string(make([]byte, 12)): 28,
		sig + "\x21\x22\x00\x24" + string(make([]byte, 36)): 52,
		sig + "\x20\x00\x00\x00":                            16,
	} {
		if got := DatagramOffset([]byte(p)); got != want {
			t.Errorf("offset=%d want %d", got, want)
		}
	}
}
