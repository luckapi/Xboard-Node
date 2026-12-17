package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestInstallerModes(t *testing.T) {
	const code = "test-registration-169"
	registrations := make(chan string, 6)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			NodeID      int `json:"node_id"`
			Code, Token string
		}
		if r.Method != "POST" || r.URL.RequestURI() != "/api/v2/server/enroll" ||
			json.NewDecoder(r.Body).Decode(&req) != nil || req.NodeID != 169 ||
			req.Code != code || !vnodeToken.MatchString(req.Token) {
			http.Error(w, "invalid registration", 400)
			return
		}
		registrations <- req.Token
		fmt.Fprint(w, `{"node_type":"vless","kernel":"xray"}`)
	}))
	defer server.Close()
	binary := filepath.Join(t.TempDir(), "xbctl")
	if out, err := exec.Command("go", "build", "-o", binary, ".").CombinedOutput(); err != nil {
		t.Fatalf("build: %v %s", err, out)
	}
	// Run the real installer up to config staging, without root or service changes.
	data, err := os.ReadFile("../../install.sh")
	if err != nil {
		t.Fatal(err)
	}
	functions, ok := strings.CutSuffix(strings.TrimSpace(string(data)), `main "$@"`)
	if !ok {
		t.Fatal("unexpected installer entry point")
	}
	script := functions + `
INSTALL_ROOT=$1
CLI_BINARY_SOURCE=$2
CONFIG_FILE="$INSTALL_ROOT/config.yml"
CREDENTIALS_FILE="$INSTALL_ROOT/credentials.env"
shift 2
parse_args "$@"
validate_install_request
TMP_DIR=$(mktemp -d)
stage_xbctl
render_config
cp "$TMP_DIR/config.yml" "$TMP_DIR/credentials.env" "$TMP_DIR/install-meta.json" "$INSTALL_ROOT/"
`
	run := func(dir, mode, flag string) string {
		t.Helper()
		cmd := exec.Command("bash", "-c", script, "test", dir, binary, "--mode", mode, "--panel", server.URL, "--token", code, flag, "169")
		out, err := cmd.CombinedOutput()
		if err != nil || strings.Contains(string(out), code) {
			t.Fatalf("installer %s: %v %s", mode, err, out)
		}
		read := func(name string) string {
			data, err := os.ReadFile(filepath.Join(dir, name))
			if err != nil {
				t.Fatal(err)
			}
			return string(data)
		}
		cfg, creds, meta := read("config.yml"), read("credentials.env"), read("install-meta.json")
		if mode != "vnode" {
			if !strings.Contains(creds, "="+code) || strings.Contains(cfg, "bearer_token: true") {
				t.Fatal("XB credential mismatch")
			}
			return ""
		}
		if strings.Contains(cfg+creds+meta, code) || strings.Count(cfg, "bearer_token: true") != 1 ||
			!strings.Contains(cfg, "node_type: vless") || !strings.Contains(cfg, "type: xray") || len(registrations) != 1 {
			t.Fatal("unexpected vnode configuration")
		}
		token := <-registrations
		if !strings.Contains(creds, "="+token) || strings.Contains(cfg+meta, token) {
			t.Fatal("invalid instance credential storage")
		}
		return token
	}
	a, b := t.TempDir(), t.TempDir()
	first := run(a, "vnode", "--node-id")
	second := run(b, "vnode", "--node-id")
	if first == second || run(a, "vnode", "--node-id") != first {
		t.Fatal("instance identity not unique and stable")
	}
	run(t.TempDir(), "node", "--node-id")
	run(t.TempDir(), "machine", "--machine-id")
}
