package panel

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/cedar2025/xboard-node/internal/config"
)

func TestVNodeSameNodeIndependentReports(t *testing.T) {
	reports := make(chan string, 2)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth := r.Header.Get("Authorization")
		if r.URL.Query().Has("token") || (auth != "Bearer first" && auth != "Bearer second") {
			t.Error("invalid instance authentication")
		}
		switch r.URL.Path {
		case "/api/v2/server/handshake":
			w.Write([]byte(`{"traffic_batch_dedup":true,"websocket":{"enabled":true}}`))
		case "/api/v1/server/UniProxy/config":
			w.Write([]byte(`{"protocol":"nw3","server_port":36206,"networkSettings":{"cipher":"aes","grade":"core","udp_mode":"socket","morph":true}}`))
		case "/api/v1/server/UniProxy/user":
			if r.Header.Get("If-None-Match") == auth {
				w.WriteHeader(http.StatusNotModified)
				return
			}
			w.Header().Set("ETag", auth)
			w.Write([]byte(`{"users":[{"id":7,"device_limit":2,"speed_limit":0,"uuid":"aaaaaaaa-1111-2222-3333-444444444444"}]}`))
		case "/api/v2/server/report":
			var body map[string]json.RawMessage
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body["token"] != nil ||
				string(body["traffic_batch_id"]) != `"same-batch"` || string(body["node_id"]) != "206" || string(body["traffic"]) != `{"7":[17,23]}` {
				t.Errorf("incorrect report: %v", err)
			}
			reports <- auth
			w.Write([]byte(`{}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	for _, token := range []string{"first", "second"} {
		c := NewClient(config.PanelConfig{URL: server.URL, Token: token, NodeID: 206, NodeType: "nw3", BearerToken: true})
		if hs, err := c.Handshake(); err != nil || hs.WebSocket.Enabled || !c.SupportsTrafficBatchDedup() {
			t.Fatalf("expected REST and batch support: %v", err)
		}
		cfg, err := c.GetConfig()
		if err != nil || cfg.NetworkSettings["udp_mode"] != "socket" || cfg.NetworkSettings["cipher"] != "aes" || cfg.NetworkSettings["grade"] != "core" || cfg.NetworkSettings["morph"] != true {
			t.Fatalf("config: %v %v", cfg, err)
		}
		if u, err := c.GetUsers(); err != nil || len(u) != 1 || u[0].DeviceLimit != 2 {
			t.Fatalf("users: %v %v", u, err)
		}
		if u, err := c.GetUsers(); err != nil || u != nil {
			t.Fatalf("unchanged users: %v %v", u, err)
		}
		if err := c.ReportBatch("same-batch", map[int][2]int64{7: {17, 23}}, nil, nil, 0, [2]uint64{}, [2]uint64{}, [2]uint64{}, nil); err != nil {
			t.Fatal(err)
		}
	}
	if len(reports) != 2 || <-reports == <-reports {
		t.Fatal("reports must retain per-VPS identity")
	}
}

func TestBearerTokenIsNotInQueryOrJSON(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer instance-secret" || r.URL.Query().Has("token") {
			t.Errorf("unexpected authorization fields for %s", r.Method)
		}
		if r.Method == "POST" {
			var payload map[string]interface{}
			if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
				t.Errorf("decode payload: %v", err)
			}
			if _, exists := payload["token"]; exists || payload["node_id"] != float64(1) {
				t.Errorf("wrong report identity fields")
			}
		}
		w.Write([]byte(`{"protocol":"vless"}`))
	}))
	defer server.Close()
	client := NewClient(config.PanelConfig{URL: server.URL, Token: "instance-secret", BearerToken: true, NodeID: 1, NodeType: "vless"})
	if _, err := client.Handshake(); err != nil {
		t.Fatal(err)
	}
	if _, err := client.GetConfig(); err != nil {
		t.Fatal(err)
	}
}

func newTestServer(handler http.HandlerFunc) (*httptest.Server, *Client) {
	ts := httptest.NewServer(handler)
	client := NewClient(config.PanelConfig{
		URL:    ts.URL,
		Token:  "test-token",
		NodeID: 1,
	})
	return ts, client
}

func TestGetConfig_Success(t *testing.T) {
	ts, client := newTestServer(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/server/UniProxy/config" {
			t.Errorf("unexpected path: %s", r.URL.Path)
		}
		if r.URL.Query().Get("token") != "test-token" {
			t.Errorf("missing token in query")
		}
		if r.URL.Query().Get("node_id") != "1" {
			t.Errorf("missing node_id in query")
		}
		w.Header().Set("ETag", `"etag-1"`)
		json.NewEncoder(w).Encode(NodeConfig{
			Protocol:   "shadowsocks",
			ServerPort: 111,
			Cipher:     "aes-128-gcm",
		})
	})
	defer ts.Close()

	cfg, err := client.GetConfig()
	if err != nil {
		t.Fatalf("GetConfig: %v", err)
	}
	if cfg == nil {
		t.Fatal("expected non-nil config")
	}
	if cfg.Protocol != "shadowsocks" {
		t.Errorf("protocol: got %q", cfg.Protocol)
	}
	if cfg.ServerPort != 111 {
		t.Errorf("server_port: got %d", cfg.ServerPort)
	}
}

func TestGetConfig_NotModified(t *testing.T) {
	callCount := 0
	ts, client := newTestServer(func(w http.ResponseWriter, r *http.Request) {
		callCount++
		if callCount == 1 {
			w.Header().Set("ETag", `"etag-1"`)
			json.NewEncoder(w).Encode(NodeConfig{Protocol: "shadowsocks"})
			return
		}
		if r.Header.Get("If-None-Match") != `"etag-1"` {
			t.Errorf("expected If-None-Match header, got %q", r.Header.Get("If-None-Match"))
		}
		w.WriteHeader(http.StatusNotModified)
	})
	defer ts.Close()

	// First call — get config
	cfg, err := client.GetConfig()
	if err != nil || cfg == nil {
		t.Fatalf("first GetConfig: err=%v cfg=%v", err, cfg)
	}

	// Second call — should be 304
	cfg, err = client.GetConfig()
	if err != nil {
		t.Fatalf("second GetConfig: %v", err)
	}
	if cfg != nil {
		t.Error("expected nil config for 304")
	}
}

func TestGetConfig_ServerError(t *testing.T) {
	ts, client := newTestServer(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		w.Write([]byte("internal error"))
	})
	defer ts.Close()

	_, err := client.GetConfig()
	if err == nil {
		t.Fatal("expected error for 500 response")
	}
}

func TestGetUsers_Success(t *testing.T) {
	ts, client := newTestServer(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/server/UniProxy/user" {
			t.Errorf("unexpected path: %s", r.URL.Path)
		}
		w.Header().Set("ETag", `"users-etag-1"`)
		json.NewEncoder(w).Encode(UsersResponse{
			Users: []User{
				{ID: 1, UUID: "uuid-1", SpeedLimit: 3, DeviceLimit: 2},
				{ID: 2, UUID: "uuid-2", SpeedLimit: 0, DeviceLimit: 0},
			},
		})
	})
	defer ts.Close()

	users, err := client.GetUsers()
	if err != nil {
		t.Fatalf("GetUsers: %v", err)
	}
	if len(users) != 2 {
		t.Fatalf("users count: got %d", len(users))
	}
	if users[0].UUID != "uuid-1" {
		t.Errorf("user[0].uuid: got %q", users[0].UUID)
	}
}

func TestGetUsers_NotModified(t *testing.T) {
	callCount := 0
	ts, client := newTestServer(func(w http.ResponseWriter, r *http.Request) {
		callCount++
		if callCount == 1 {
			w.Header().Set("ETag", `"u-etag"`)
			json.NewEncoder(w).Encode(UsersResponse{Users: []User{{ID: 1, UUID: "u1"}}})
			return
		}
		if r.Header.Get("If-None-Match") != `"u-etag"` {
			t.Errorf("expected the last user version")
		}
		if callCount == 2 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		if callCount == 3 {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set("ETag", `"u-empty"`)
		json.NewEncoder(w).Encode(UsersResponse{Users: []User{}})
	})
	defer ts.Close()

	users, _ := client.GetUsers()
	if len(users) != 1 {
		t.Fatalf("first call: got %d users", len(users))
	}
	if users, err := client.GetUsers(); err == nil || users != nil {
		t.Fatalf("failed pull must return an error and no list, got %#v (%v)", users, err)
	}
	users, err := client.GetUsers()
	if err != nil {
		t.Fatalf("GetUsers after recovery: %v", err)
	}
	if users != nil {
		t.Error("expected nil for 304")
	}
	users, err = client.GetUsers()
	if err != nil || users == nil || len(users) != 0 {
		t.Fatalf("empty 200 must clear users, got %#v (%v)", users, err)
	}
}

func TestPushTraffic_Success(t *testing.T) {
	var received map[string]interface{}
	ts, client := newTestServer(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" {
			t.Errorf("expected POST, got %s", r.Method)
		}
		if r.URL.Path != "/api/v1/server/UniProxy/push" {
			t.Errorf("unexpected path: %s", r.URL.Path)
		}
		json.NewDecoder(r.Body).Decode(&received)
		w.WriteHeader(http.StatusOK)
	})
	defer ts.Close()

	data := map[int][2]int64{
		1: {1024, 2048},
		2: {512, 256},
	}
	if err := client.PushTraffic(data); err != nil {
		t.Fatalf("PushTraffic: %v", err)
	}
	if received == nil {
		t.Fatal("server received nil payload")
	}
	// Verify token was injected
	if received["token"] != "test-token" {
		t.Errorf("token: got %v", received["token"])
	}
}

func TestPushTraffic_Empty(t *testing.T) {
	called := false
	ts, client := newTestServer(func(w http.ResponseWriter, r *http.Request) {
		called = true
		w.WriteHeader(http.StatusOK)
	})
	defer ts.Close()

	if err := client.PushTraffic(nil); err != nil {
		t.Fatalf("PushTraffic nil: %v", err)
	}
	if called {
		t.Error("should not call server for empty traffic")
	}
}

func TestPushAlive_Success(t *testing.T) {
	var received map[string]interface{}
	ts, client := newTestServer(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/server/UniProxy/alive" {
			t.Errorf("unexpected path: %s", r.URL.Path)
		}
		json.NewDecoder(r.Body).Decode(&received)
		w.WriteHeader(http.StatusOK)
	})
	defer ts.Close()

	data := map[int][]string{
		1: {"1.2.3.4", "5.6.7.8"},
	}
	if err := client.PushAlive(data); err != nil {
		t.Fatalf("PushAlive: %v", err)
	}
	if received == nil {
		t.Fatal("server received nil")
	}
}

func TestPushAlive_EmptySendsClearPayload(t *testing.T) {
	var received map[string]interface{}
	client := NewClient(config.PanelConfig{URL: "http://panel.example", Token: "test-token", NodeID: 1})
	client.httpClient = &http.Client{
		Transport: roundTripperFunc(func(req *http.Request) (*http.Response, error) {
			if req.URL.Path != "/api/v1/server/UniProxy/alive" {
				t.Errorf("unexpected path: %s", req.URL.Path)
			}
			if err := json.NewDecoder(req.Body).Decode(&received); err != nil {
				t.Fatalf("decode request: %v", err)
			}
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       http.NoBody,
				Header:     make(http.Header),
			}, nil
		}),
	}

	if err := client.PushAlive(nil); err != nil {
		t.Fatalf("PushAlive nil: %v", err)
	}
	if received["token"] != "test-token" {
		t.Fatalf("expected auth token in payload, got %v", received["token"])
	}
	if received["node_id"] != float64(1) {
		t.Fatalf("expected node_id in payload, got %v", received["node_id"])
	}
}

func TestReport_IncludesEmptyAliveAndOnline(t *testing.T) {
	var received map[string]interface{}
	client := NewClient(config.PanelConfig{URL: "http://panel.example", Token: "test-token", NodeID: 1})
	client.httpClient = &http.Client{
		Transport: roundTripperFunc(func(req *http.Request) (*http.Response, error) {
			if req.URL.Path != "/api/v2/server/report" {
				t.Errorf("unexpected path: %s", req.URL.Path)
			}
			if err := json.NewDecoder(req.Body).Decode(&received); err != nil {
				t.Fatalf("decode request: %v", err)
			}
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       http.NoBody,
				Header:     make(http.Header),
			}, nil
		}),
	}

	if err := client.Report(nil, nil, nil, 12.5, [2]uint64{8, 4}, [2]uint64{2, 1}, [2]uint64{100, 50}, nil); err != nil {
		t.Fatalf("Report: %v", err)
	}
	if _, ok := received["alive"]; !ok {
		t.Fatal("expected alive field in report payload")
	}
	if _, ok := received["online"]; !ok {
		t.Fatal("expected online field in report payload")
	}
	if alive, ok := received["alive"].(map[string]interface{}); !ok || len(alive) != 0 {
		t.Fatalf("expected empty alive payload, got %#v", received["alive"])
	}
	if online, ok := received["online"].(map[string]interface{}); !ok || len(online) != 0 {
		t.Fatalf("expected empty online payload, got %#v", received["online"])
	}
	if received["token"] != "test-token" {
		t.Fatalf("expected auth token in report payload, got %v", received["token"])
	}
}

type roundTripperFunc func(*http.Request) (*http.Response, error)

func (f roundTripperFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

func TestPushStatus_Success(t *testing.T) {
	var received map[string]interface{}
	ts, client := newTestServer(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/server/UniProxy/status" {
			t.Errorf("unexpected path: %s", r.URL.Path)
		}
		json.NewDecoder(r.Body).Decode(&received)
		w.WriteHeader(http.StatusOK)
	})
	defer ts.Close()

	err := client.PushStatus(50.0, [2]uint64{8192, 4096}, [2]uint64{2048, 1024}, [2]uint64{100000, 50000})
	if err != nil {
		t.Fatalf("PushStatus: %v", err)
	}
	if received["cpu"].(float64) != 50.0 {
		t.Errorf("cpu: got %v", received["cpu"])
	}
}

func TestResetETags(t *testing.T) {
	callCount := 0
	ts, client := newTestServer(func(w http.ResponseWriter, r *http.Request) {
		callCount++
		if callCount <= 2 {
			w.Header().Set("ETag", `"e1"`)
			json.NewEncoder(w).Encode(NodeConfig{Protocol: "ss"})
			return
		}
		// After reset, should NOT send If-None-Match
		if r.Header.Get("If-None-Match") != "" {
			t.Errorf("expected no If-None-Match after reset, got %q", r.Header.Get("If-None-Match"))
		}
		json.NewEncoder(w).Encode(NodeConfig{Protocol: "ss"})
	})
	defer ts.Close()

	client.GetConfig()
	client.ResetETags()
	client.GetConfig()
}

func TestPushTraffic_ServerError(t *testing.T) {
	ts, client := newTestServer(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
		w.Write([]byte("unavailable"))
	})
	defer ts.Close()

	data := map[int][2]int64{1: {100, 200}}
	err := client.PushTraffic(data)
	if err == nil {
		t.Fatal("expected error for 503")
	}
}

func TestClient_NodeTypeInQuery(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("node_type") != "vmess" {
			t.Errorf("node_type: got %q, want vmess", r.URL.Query().Get("node_type"))
		}
		json.NewEncoder(w).Encode(NodeConfig{Protocol: "vmess"})
	}))
	defer ts.Close()

	client := NewClient(config.PanelConfig{
		URL:      ts.URL,
		Token:    "tok",
		NodeID:   1,
		NodeType: "vmess",
	})
	client.GetConfig()
}

func TestStringOrArrayDecodeHook(t *testing.T) {
	// Test case: []interface{} -> StringOrArray
	input := map[string]interface{}{
		"padding_scheme": []interface{}{"stop=8", "0=30-30", "1=100-400"},
	}

	type TestConfig struct {
		PaddingScheme StringOrArray `json:"padding_scheme"`
	}

	var cfg TestConfig
	if err := decodeWeakRaw(input, &cfg); err != nil {
		t.Fatalf("decodeWeakRaw failed: %v", err)
	}

	want := "stop=8\n0=30-30\n1=100-400"
	if string(cfg.PaddingScheme) != want {
		t.Errorf("got %q, want %q", cfg.PaddingScheme, want)
	}
}

func TestStringOrArrayDecodeHook_String(t *testing.T) {
	// Test case: string -> StringOrArray
	input := map[string]interface{}{
		"padding_scheme": "stop=8\n0=30-30",
	}

	type TestConfig struct {
		PaddingScheme StringOrArray `json:"padding_scheme"`
	}

	var cfg TestConfig
	if err := decodeWeakRaw(input, &cfg); err != nil {
		t.Fatalf("decodeWeakRaw failed: %v", err)
	}

	want := "stop=8\n0=30-30"
	if string(cfg.PaddingScheme) != want {
		t.Errorf("got %q, want %q", cfg.PaddingScheme, want)
	}
}
