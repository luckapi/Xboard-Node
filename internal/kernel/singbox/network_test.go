package singbox

import (
	"context"
	"encoding/json"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cedar2025/xboard-node/internal/config"
	"github.com/miekg/dns"
	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/include"
	"github.com/sagernet/sing-box/option"
	singJSON "github.com/sagernet/sing/common/json"
	"github.com/sagernet/sing/service"
)

func TestOutboundNetworkResolverFallbackAndOrdering(t *testing.T) {
	dead, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer dead.Close()

	packet, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer packet.Close()
	var requests atomic.Int32
	server := &dns.Server{PacketConn: packet, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, req *dns.Msg) {
		requests.Add(1)
		q := req.Question[0]
		reply := new(dns.Msg).SetReply(req)
		hdr := dns.RR_Header{Name: q.Name, Rrtype: q.Qtype, Class: dns.ClassINET, Ttl: 10}
		switch q.Qtype {
		case dns.TypeA:
			if q.Name != "ipv6-only.example." {
				reply.Answer = []dns.RR{&dns.A{Hdr: hdr, A: net.ParseIP("192.0.2.81")}}
			}
		case dns.TypeAAAA:
			reply.Answer = []dns.RR{&dns.AAAA{Hdr: hdr, AAAA: net.ParseIP("2001:db8::81")}}
		}
		_ = w.WriteMsg(reply)
	})}
	go server.ActivateAndServe()
	defer server.Shutdown()

	for _, tc := range []struct {
		policy string
		want   netip.Addr
	}{
		{"v4", netip.MustParseAddr("192.0.2.81")},
		{"v6", netip.MustParseAddr("2001:db8::81")},
	} {
		t.Run(tc.policy, func(t *testing.T) {
			cfg := M{"log": M{"level": "error"}}
			applyOutboundNetwork(cfg, config.OutboundNetwork{IP: tc.policy, DNS: []string{"127.0.0.1", "127.0.0.1"}})
			servers := cfg["dns"].(M)["servers"].([]M)
			servers[0]["server_port"] = dead.LocalAddr().(*net.UDPAddr).Port
			servers[1]["server_port"] = packet.LocalAddr().(*net.UDPAddr).Port
			data, err := json.Marshal(cfg)
			if err != nil {
				t.Fatal(err)
			}
			ctx := include.Context(context.Background())
			opts, err := singJSON.UnmarshalExtendedContext[option.Options](ctx, data)
			if err != nil {
				t.Fatal(err)
			}
			instance, err := box.New(box.Options{Context: ctx, Options: opts})
			if err != nil {
				t.Fatal(err)
			}
			defer instance.Close()
			if err := instance.Start(); err != nil {
				t.Fatal(err)
			}
			router := service.FromContext[adapter.DNSRouter](ctx)
			lookup, cancel := context.WithTimeout(context.Background(), 4*time.Second)
			defer cancel()
			addresses, err := router.Lookup(lookup, "dual-stack.example", adapter.DNSQueryOptions{})
			if err != nil || len(addresses) != 2 || addresses[0] != tc.want {
				t.Fatalf("dual-stack lookup = %v, %v", addresses, err)
			}
			addresses, err = router.Lookup(lookup, "ipv6-only.example", adapter.DNSQueryOptions{})
			if err != nil || len(addresses) != 1 || addresses[0] != netip.MustParseAddr("2001:db8::81") {
				t.Fatalf("IPv6-only lookup = %v, %v", addresses, err)
			}
		})
	}
	if requests.Load() < 2 {
		t.Fatal("working DNS resolver was not queried")
	}
}
