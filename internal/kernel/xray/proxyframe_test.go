package xray

import (
	"bytes"
	"io"
	"net"
	"os"
	"testing"
	"time"

	"github.com/cedar2025/xboard-node/internal/config"
	"github.com/cedar2025/xboard-node/internal/device"
	"github.com/cedar2025/xboard-node/internal/kernel"
	"github.com/cedar2025/xboard-node/internal/model"
	"github.com/redis/go-redis/v9"
)

func TestVLESSOptionalProxy(t *testing.T) {
	const key = "vxxpn:devices:90000003"
	var db *redis.Client
	var shared *device.Gate
	if url := os.Getenv("VXXPN_TEST_REDIS_URL"); url != "" {
		opts, err := redis.ParseURL(url)
		if err != nil {
			t.Fatal(err)
		}
		db = redis.NewClient(opts)
		defer db.Close()
		if n, err := db.Exists(t.Context(), key).Result(); err != nil || n != 0 {
			t.Fatal("expected isolated Redis", err)
		}
		defer db.Del(t.Context(), key)
		gate, err := device.New(url)
		if err != nil {
			t.Fatal(err)
		}
		shared = gate
		go gate.Run(t.Context())
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().(*net.TCPAddr)
	l.Close()
	// Return a deterministic in-process HTTP response; no outbound dial.
	server := New(config.KernelConfig{DeviceGate: shared, LogLevel: "error", ConfigDir: t.TempDir(),
		CustomOutbound: []map[string]any{{"protocol": "blackhole", "tag": "block",
			"settings": M{"response": M{"type": "http"}}}},
	})
	node := &model.NodeSpec{Protocol: "vless", Network: "tcp", ServerPort: addr.Port}
	if err := server.Start(node, []model.UserSpec{{ID: 90000003, UUID: "11111111-1111-1111-1111-111111111111"}}, kernel.TLSCert{}); err != nil {
		t.Fatal(err)
	}
	defer server.Stop()
	port := 80
	// VLESS version, UUID, no addons, TCP, target port, IPv4 loopback.
	req := append([]byte{0}, bytes.Repeat([]byte{0x11}, 16)...)
	req = append(req, 0, 1, byte(port>>8), byte(port), 1, 127, 0, 0, 1)
	for name, header := range map[string]string{
		"plain": "",
		"v1":    "PROXY TCP4 192.0.2.11 127.0.0.1 12345 443\r\n",
		"v2":    "\r\n\r\n\x00\r\nQUIT\n\x21\x11\x00\x0c\xc0\x00\x02\x0c\x7f\x00\x00\x01\x30\x39\x01\xbb",
	} {
		t.Run(name, func(t *testing.T) {
			c, err := net.DialTimeout("tcp", addr.String(), time.Second)
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			c.SetDeadline(time.Now().Add(3 * time.Second))
			if _, err = io.WriteString(c, header+string(req)+"hello"); err != nil {
				t.Fatal(err)
			}
			got := make([]byte, 10)
			if _, err = io.ReadFull(c, got); err != nil || string(got) != "\x00\x00HTTP/1.1" {
				t.Fatalf("response %q: %v", got, err)
			}
			if db != nil {
				want := map[string]string{"plain": "127.0.0.1", "v1": "192.0.2.11", "v2": "192.0.2.12"}[name]
				if err := db.ZScore(t.Context(), key, want).Err(); err != nil {
					t.Fatalf("missing device %s: %v", want, err)
				}
			}
		})
	}
}
