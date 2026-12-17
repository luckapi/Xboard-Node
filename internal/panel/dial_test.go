package panel

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"reflect"
	"testing"
	"time"
)

func TestPanelDialAddressOrder(t *testing.T) {
	for _, tc := range []struct {
		name string
		ips  []string
		fail int
		want []string
	}{
		{"IPv4 first despite resolver order", []string{"2001:db8::1", "192.0.2.1"}, 0, []string{"tcp4 192.0.2.1:443"}},
		{"fall back to IPv6", []string{"2001:db8::1", "192.0.2.1"}, 1, []string{"tcp4 192.0.2.1:443", "tcp6 [2001:db8::1]:443"}},
		{"try second IPv4 first", []string{"2001:db8::1", "192.0.2.1", "192.0.2.2"}, 1, []string{"tcp4 192.0.2.1:443", "tcp4 192.0.2.2:443"}},
		{"IPv6 only", []string{"2001:db8::1"}, 0, []string{"tcp6 [2001:db8::1]:443"}},
		{"IPv4 only", []string{"192.0.2.1"}, 0, []string{"tcp4 192.0.2.1:443"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls []string
			d := panelDialer{
				lookup: func(_ context.Context, network, host string) ([]netip.Addr, error) {
					if network != "ip" || host != "panel.example.test" {
						t.Fatalf("lookup %s %s", network, host)
					}
					var ips []netip.Addr
					for _, ip := range tc.ips {
						ips = append(ips, netip.MustParseAddr(ip))
					}
					return ips, nil
				},
				dial: func(ctx context.Context, network, addr string) (net.Conn, error) {
					calls = append(calls, network+" "+addr)
					_, deadline := ctx.Deadline()
					if deadline != (network == "tcp4" && len(tc.ips) > 1) {
						t.Errorf("unexpected IPv4 preference deadline: %v", deadline)
					}
					if len(calls) <= tc.fail {
						return nil, errors.New("connection refused")
					}
					a, b := net.Pipe()
					t.Cleanup(func() { b.Close() })
					return a, nil
				},
				v4Wait: time.Second,
			}
			conn, err := d.dialContext(context.Background(), "tcp", "panel.example.test:443")
			if err != nil {
				t.Fatal(err)
			}
			conn.Close()
			if !reflect.DeepEqual(calls, tc.want) {
				t.Fatalf("attempts = %v, want %v", calls, tc.want)
			}
		})
	}
}

func TestPanelDialFallsBackAfterIPv4Timeout(t *testing.T) {
	d := panelDialer{
		lookup: func(context.Context, string, string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("2001:db8::1")}, nil
		},
		dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			if network == "tcp4" {
				<-ctx.Done()
				return nil, ctx.Err()
			}
			if err := ctx.Err(); err != nil {
				t.Fatalf("IPv6 fallback inherited IPv4 timeout: %v", err)
			}
			a, b := net.Pipe()
			t.Cleanup(func() { b.Close() })
			return a, nil
		},
		v4Wait: time.Millisecond,
	}
	conn, err := d.dialContext(context.Background(), "tcp", "panel.example.test:443")
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
}

func TestPanelDialKeepsLiteralAddresses(t *testing.T) {
	wantErr := errors.New("test dial")
	d := panelDialer{
		lookup: func(context.Context, string, string) ([]netip.Addr, error) {
			t.Fatal("literal IP should not use DNS")
			return nil, nil
		},
		dial: func(_ context.Context, network, address string) (net.Conn, error) {
			if network != "tcp" || address != "[fe80::1%eth0]:443" {
				t.Fatalf("unexpected dial: %s %s", network, address)
			}
			return nil, wantErr
		},
	}
	if _, err := d.dialContext(context.Background(), "tcp", "[fe80::1%eth0]:443"); !errors.Is(err, wantErr) {
		t.Fatal(err)
	}
}
