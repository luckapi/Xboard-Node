package main

import (
	"bytes"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/cedar2025/xboard-node/internal/config"
)

func TestNetworkCommandsKeepMainConfigAndTargetOneInstance(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yml")
	original := []byte(`# Preserve this file byte for byte.
kernel:
  type: singbox
instances:
  - panel: {url: 'https://panel-one.example', node_id: 1, token: fixture}
  - panel: {url: 'https://panel-two.example', node_id: 2, token: fixture}
`)
	if err := os.WriteFile(path, original, 0600); err != nil {
		t.Fatal(err)
	}
	initial, err := config.LoadRoot(path)
	if err != nil {
		t.Fatal(err)
	}
	second := initial.Instances[1].InstanceID
	var out bytes.Buffer
	run := func(command string, args ...string) error {
		out.Reset()
		return runNetwork(command, append(args, "--config", path), &out)
	}
	if err := run("ip", "v4"); err == nil {
		t.Fatal("setting two instances implicitly was allowed")
	}
	if err := run("ip", "v4", "--id", second); err != nil {
		t.Fatal(err)
	}
	if err := run("dns", "1.1.1.1", "1.0.0.1", "--id", second); err != nil {
		t.Fatal(err)
	}
	if err := run("dns", "system", "1.1.1.1", "--id", second); err == nil {
		t.Fatal("invalid DNS settings were allowed")
	}
	root, err := config.LoadRoot(path)
	if err != nil {
		t.Fatal(err)
	}
	if !root.Instances[0].Kernel.OutboundNetwork.IsDefault() {
		t.Fatal("other instance was changed")
	}
	want := config.OutboundNetwork{IP: "v4", DNS: []string{"1.1.1.1", "1.0.0.1"}}
	if got := root.Instances[1].Kernel.OutboundNetwork; !reflect.DeepEqual(got, want) {
		t.Fatalf("saved policy = %#v, want %#v", got, want)
	}
	if err := run("dns", "--id", second); err != nil || strings.TrimSpace(out.String()) != "1.1.1.1 1.0.0.1" {
		t.Fatalf("show DNS: %q, %v", out.String(), err)
	}
	if err := run("dns", "system", "--id", second); err != nil {
		t.Fatal(err)
	}
	if err := run("ip", "auto", "--id", second); err != nil {
		t.Fatal(err)
	}
	settings, err := config.ReadNetworkSettings(path)
	if err != nil || len(settings) != 0 {
		t.Fatalf("reset failed: %#v, %v", settings, err)
	}
	contents, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(original, contents) {
		t.Fatalf("main configuration was changed: %v", err)
	}
	info, err := os.Stat(config.NetworkSettingsPath(path))
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("incorrect network settings permissions: %v", err)
	}
}

func TestNetworkCommandsSupportLegacyConfigAndProtectCustomKernel(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yml")
	content := []byte("panel: {url: 'https://panel.example', node_id: 42, token: fixture}\n")
	if err := os.WriteFile(path, content, 0600); err != nil {
		t.Fatal(err)
	}
	if err := runNetwork("ip", []string{"v6", "--config", path}, &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	root, err := config.LoadRoot(path)
	if err != nil || root.Kernel.OutboundNetwork.IP != "v6" {
		t.Fatalf("legacy policy not loaded: %v", err)
	}
	for _, extra := range []string{"kernel: {type: xray}\n", "kernel: {custom_config: '/example.json'}\n"} {
		if err := os.WriteFile(path, append(content, extra...), 0600); err != nil {
			t.Fatal(err)
		}
		if err := runNetwork("dns", []string{"1.1.1.1", "--config", path}, &bytes.Buffer{}); err == nil {
			t.Fatalf("overrode unsupported config: %s", extra)
		}
	}
}
