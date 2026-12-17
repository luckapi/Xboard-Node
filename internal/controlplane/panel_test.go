package controlplane

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/cedar2025/xboard-node/internal/config"
	panelapi "github.com/cedar2025/xboard-node/internal/panel"
)

func TestVNodeLegacyNW3Bootstrap(t *testing.T) {
	const uuid = "aaaaaaaa-1111-2222-3333-444444444444"
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer instance" || r.URL.Query().Has("token") {
			t.Error("unexpected authentication")
		}
		if r.Method == "GET" {
			if r.URL.Query().Get("node_id") != "19" || r.URL.Query().Get("node_type") != "nw3" {
				t.Error("wrong main node")
			}
		} else {
			var body map[string]json.RawMessage
			if r.Method != "POST" || json.NewDecoder(r.Body).Decode(&body) != nil ||
				string(body["node_id"]) != "19" || string(body["node_type"]) != `"nw3"` || body["token"] != nil {
				t.Error("wrong node identity")
			}
			if r.URL.Path == "/api/v2/server/report" && (string(body["traffic"]) != `{"7367":[123,456]}` || string(body["online"]) != `{"7367":1}` || string(body["traffic_batch_id"]) != `"batch-1"`) {
				t.Error("service ID, bytes, online count or batch changed")
			}
		}
		switch r.URL.Path {
		case "/api/v2/server/handshake":
			w.Write([]byte(`{"websocket":{"enabled":false},"traffic_batch_dedup":true,"settings":{"push_interval":20,"pull_interval":40}}`))
		case "/api/v1/server/UniProxy/config":
			w.Write([]byte(`{"protocol":"nw3","listen_ip":"127.0.0.1","server_port":36206,"base_config":{"push_interval":20,"pull_interval":40},"kernel_type":"singbox","network":"both","networkSettings":{"morph":true},"tls":1,"tls_settings":{"server_name":"node.test"},"cert_config":{"cert_mode":"self","domain":"node.test"}}`))
		case "/api/v1/server/UniProxy/user":
			w.Write([]byte(`{"users":[{"id":7367,"uuid":"` + uuid + `","speed_limit":10,"device_limit":2}]}`))
		case "/api/v2/server/report":
			w.Write([]byte(`{"ok":true}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	cp := NewPanelControlPlane(config.PanelConfig{URL: server.URL, NodeID: 19, NodeType: "nw3", Token: "instance", BearerToken: true}, config.WSConfig{}, config.KernelConfig{Type: "singbox"})
	b, err := cp.Initial(t.Context(), nil, nil, nil)
	if err != nil || b.Push != nil || b.PushInterval != 20 || b.PullInterval != 40 || !cp.SupportsTrafficBatchDedup() || b.Config == nil || b.Config.NetworkSettings["morph"] != true || b.Config.ServerPort != 36206 {
		t.Fatalf("legacy bootstrap: %+v %v", b, err)
	}
	if len(b.Users) != 1 || b.Users[0].ID != 7367 || b.Users[0].UUID != uuid || b.Users[0].DeviceLimit != 2 || b.Users[0].SpeedLimit != 10 {
		t.Fatal("service mapping changed")
	}
	id := b.Users[0].ID
	if err := cp.Report(ReportPayload{TrafficBatchID: "batch-1", Traffic: map[int][2]int64{id: {123, 456}}, Online: map[int]int{id: 1}}); err != nil {
		t.Fatal(err)
	}
}

func TestPanelControlPlaneInitialRejectsInvalidCustomOutbounds(t *testing.T) {
	server := newPanelTestServer(`{"protocol":"shadowsocks","server_port":8388,"custom_outbounds":[{"tag":"proxy","protocol":"socks","proxy_tag":"missing","settings":{"server":"2.2.2.2","server_port":1080}}]}`)
	defer server.Close()

	cp := NewPanelControlPlane(config.PanelConfig{URL: server.URL, Token: "token", NodeID: 1}, config.WSConfig{}, config.KernelConfig{Type: "singbox"})
	_, err := cp.Initial(context.Background(), nil, nil, nil)
	if err == nil {
		t.Fatal("expected error, got nil")
	}
	if !strings.Contains(err.Error(), `initial config normalize: validate custom outbounds: custom_outbounds[0].proxy_tag references unknown outbound "missing"`) {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestPanelControlPlanePollRejectsInvalidCustomOutbounds(t *testing.T) {
	server := newPanelTestServer(`{"protocol":"shadowsocks","server_port":8388,"custom_outbounds":[{"tag":"proxy","protocol":"socks","proxy_tag":"missing","settings":{"server":"2.2.2.2","server_port":1080}}]}`)
	defer server.Close()

	cp := NewPanelControlPlane(config.PanelConfig{URL: server.URL, Token: "token", NodeID: 1}, config.WSConfig{}, config.KernelConfig{Type: "singbox"})
	_, err := cp.Poll(context.Background())
	if err == nil {
		t.Fatal("expected error, got nil")
	}
	if !strings.Contains(err.Error(), `poll config normalize: validate custom outbounds: custom_outbounds[0].proxy_tag references unknown outbound "missing"`) {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestTranslateWSEventRejectsInvalidCustomOutbounds(t *testing.T) {
	_, err := TranslateWSEvent(panelapi.WSEvent{
		Type: panelapi.WSEventSyncConfig,
		Config: &panelapi.NodeConfig{
			Protocol:   "shadowsocks",
			ServerPort: 8388,
			CustomOutbounds: []panelapi.OutboundConfig{
				{Tag: "proxy", Protocol: "socks", ProxyTag: "missing", Settings: map[string]any{"server": "2.2.2.2", "server_port": 1080}},
			},
		},
	}, config.KernelConfig{Type: "singbox"})
	if err == nil {
		t.Fatal("expected error, got nil")
	}
	if !strings.Contains(err.Error(), `translate node config: validate custom outbounds: custom_outbounds[0].proxy_tag references unknown outbound "missing"`) {
		t.Fatalf("unexpected error: %v", err)
	}
}

func newPanelTestServer(configBody string) *httptest.Server {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/v2/server/handshake", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"websocket":{"enabled":false},"settings":{"push_interval":60,"pull_interval":60}}`))
	})
	mux.HandleFunc("/api/v1/server/UniProxy/config", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(configBody))
	})
	mux.HandleFunc("/api/v1/server/UniProxy/user", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"users":[{"id":1,"uuid":"11111111-1111-1111-1111-111111111111"}]}`))
	})
	return httptest.NewServer(mux)
}

func TestTranslateWSEventRejectsUnsupportedProtocolForKernel(t *testing.T) {
	_, err := TranslateWSEvent(panelapi.WSEvent{
		Type: panelapi.WSEventSyncConfig,
		Config: &panelapi.NodeConfig{
			Protocol:   "shadowsocks",
			ServerPort: 8388,
			CustomOutbounds: []panelapi.OutboundConfig{
				{Tag: "hy2", Protocol: "hysteria2", Settings: map[string]any{"server": "2.2.2.2", "server_port": 8443}},
			},
		},
	}, config.KernelConfig{Type: "xray"})
	if err == nil {
		t.Fatal("expected error, got nil")
	}
	if !strings.Contains(err.Error(), `translate node config: validate custom outbounds: custom_outbounds[0].protocol "hysteria2" is not supported by kernel "xray"`) {
		t.Fatalf("unexpected error: %v", err)
	}
}
