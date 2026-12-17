//go:build with_quic && with_utls

package singbox

import (
	"context"
	"io"
	"net"
	"strconv"
	"testing"
	"time"

	"github.com/cedar2025/xboard-node/internal/config"
	"github.com/cedar2025/xboard-node/internal/kernel/singbox/nw3"
	"github.com/cedar2025/xboard-node/internal/model"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/protocol/anytls"
	"github.com/sagernet/sing-box/protocol/mieru"
	"github.com/sagernet/sing-box/protocol/shadowsocks"
	singM "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/sing/service"
)

const tcpV2 = "\r\n\r\n\x00\r\nQUIT\n\x21\x11\x00\x0c\xc0\x00\x02\x0c\x7f\x00\x00\x01\x30\x39\x01\xbb"

var udpV2 = "\r\n\r\n\x00\r\nQUIT\n\x21\x12" + tcpV2[14:]

func localRelay(t *testing.T, port int, header string) int {
	t.Helper()
	dest := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
	if header == udpV2 {
		l, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { l.Close() })
		server, err := net.ResolveUDPAddr("udp", dest)
		if err != nil {
			t.Fatal(err)
		}
		go func() {
			buf := make([]byte, 65536)
			copy(buf, header)
			var peer net.Addr
			for {
				n, src, err := l.ReadFrom(buf[len(header):])
				if err != nil {
					return
				}
				if src.String() == dest {
					if peer != nil {
						l.WriteTo(buf[len(header):len(header)+n], peer)
					}
				} else {
					peer = src
					l.WriteTo(buf[:len(header)+n], server)
				}
			}
		}()
		return l.LocalAddr().(*net.UDPAddr).Port
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			client, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer client.Close()
				up, err := net.DialTimeout("tcp", dest, time.Second)
				if err != nil {
					return
				}
				defer up.Close()
				if _, err = io.WriteString(up, header); err != nil {
					return
				}
				go func() { io.Copy(up, client); up.Close() }()
				io.Copy(client, up)
			}()
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port
}

func TestAutomaticProxyRelay(t *testing.T) {
	for _, tc := range []struct{ proto, transport string }{
		{"anytls", "tcp"}, {"shadowsocks", "tcp"}, {"shadowsocks", "udp"}, {"mieru", "TCP"}, {"mieru", "UDP"}, {"nw3", "tcp"}, {"nw3", "udp"},
	} {
		run := func(t *testing.T, modern bool) {
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			port := ln.Addr().(*net.TCPAddr).Port
			ln.Close()
			user := model.UserSpec{ID: 1, UUID: "aaaaaaaa-1111-2222-3333-444444444444"}
			node := &model.NodeSpec{Protocol: tc.proto, ServerPort: port, Cipher: "aes-128-gcm", TLS: 1,
				CustomRouteRules: []model.CustomRouteRule{{Match: model.RouteMatch{IPCIDRs: []string{"127.0.0.1/32"}}, Action: model.RouteAction{Type: "direct"}}}}
			if tc.proto == "nw3" {
				node.Network = tc.transport
				if modern {
					node.NetworkSettings = map[string]any{"nw3_version": "3.6.1"}
				}
			}
			if tc.proto == "mieru" {
				node.Transport = tc.transport
			}
			cert := runtimeCertificate(t)
			s := New(config.KernelConfig{LogLevel: "error", ConfigDir: t.TempDir()})
			if err := s.Start(node, []model.UserSpec{user}, cert); err != nil {
				t.Fatal(err)
			}
			defer s.Stop()
			headers := map[string]string{"direct": "", "v1": "PROXY TCP4 192.0.2.11 127.0.0.1 12345 443\r\n", "v2": tcpV2}
			if tc.transport == "udp" || tc.transport == "UDP" {
				headers = map[string]string{"direct": "", "v2": udpV2}
			}
			for name, header := range headers {
				t.Run(name, func(t *testing.T) {
					checkIP := func() {
						t.Helper()
						want := map[string]string{"direct": "127.0.0.1", "v1": "192.0.2.11", "v2": "192.0.2.12"}[name]
						_, ips, _, err := s.GetUserTraffic(t.Context())
						if err != nil || !ips[1][want] {
							t.Fatalf("device IP: want %s got %v (%v)", want, ips, err)
						}
					}
					proxyPort := port
					if header != "" {
						proxyPort = localRelay(t, port, header)
					}
					var err error
					ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
					defer cancel()
					if tc.proto == "nw3" {
						key, err := nw3.SharedKey(user.UUID)
						if err != nil {
							t.Fatal(err)
						}
						client := nw3ProfileClient(t, net.JoinHostPort("127.0.0.1", strconv.Itoa(proxyPort)), key, tc.transport, true, modern)
						conn, err := client.OpenTCP(ctx, nw3Echo(t, "tcp"))
						if err != nil {
							t.Fatal(err)
						}
						defer conn.Close()
						sudokuRoundTrip(t, conn, []byte("hello"))
						checkIP()
						return
					}
					router := service.FromContext[adapter.Router](s.ctx)
					logger := log.NewNOPFactory().NewLogger("relay-test")
					server := option.ServerOptions{Server: "127.0.0.1", ServerPort: uint16(proxyPort)}
					var out adapter.Outbound
					switch tc.proto {
					case "mieru":
						out, err = mieru.NewOutbound(s.ctx, router, logger, "test", option.MieruOutboundOptions{ServerOptions: server, Transport: tc.transport, UserName: user.UUID, Password: user.UUID})
					case "shadowsocks":
						out, err = shadowsocks.NewOutbound(s.ctx, router, logger, "test", option.ShadowsocksOutboundOptions{ServerOptions: server, Method: node.Cipher, Password: user.UUID})
					case "anytls":
						out, err = anytls.NewOutbound(s.ctx, router, logger, "test", option.AnyTLSOutboundOptions{ServerOptions: server, Password: user.UUID, OutboundTLSOptionsContainer: option.OutboundTLSOptionsContainer{TLS: &option.OutboundTLSOptions{Enabled: true, ServerName: "localhost", Certificate: []string{string(cert.CertPEM)}}}})
					}
					if err != nil {
						t.Fatal(err)
					}
					if closer, ok := out.(io.Closer); ok {
						defer closer.Close()
					}
					scope := adapter.NewScope(s.ctx, logger)
					defer scope.Close()
					if starter, ok := out.(adapter.Lifecycle); ok {
						for _, stage := range adapter.ListStartStages {
							if err := starter.Start(stage, scope); err != nil {
								t.Fatal(err)
							}
						}
					}
					network := "tcp"
					if tc.proto == "shadowsocks" {
						network = tc.transport
					}
					conn, err := out.DialContext(ctx, network, singM.ParseSocksaddr(sudokuEcho(t, network)))
					if err != nil {
						t.Fatal(err)
					}
					defer conn.Close()
					if network == "udp" {
						conn.SetDeadline(time.Now().Add(3 * time.Second))
						if _, err := conn.Write([]byte("hello")); err != nil {
							t.Fatal(err)
						}
						var buf [2048]byte
						n, err := conn.Read(buf[:])
						if err != nil || string(buf[:n]) != "hello" {
							t.Fatalf("UDP echo length=%d: %v", n, err)
						}
						checkIP()
						return
					}
					sudokuRoundTrip(t, conn, []byte("hello"))
					checkIP()
				})
			}
		}
		t.Run(tc.proto+"/"+tc.transport, func(t *testing.T) { run(t, false) })
		if tc.proto == "nw3" {
			t.Run("nw3/"+tc.transport+"/3.6.1", func(t *testing.T) { run(t, true) })
		}
	}
}
