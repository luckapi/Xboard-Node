package main

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/cedar2025/xboard-node/internal/config"
)

func validateOrigin(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" || u.User != nil || u.Path != "" || strings.ContainsAny(raw, "?#") {
		return errors.New("vnode requires an API origin without credentials, path or query")
	}
	local := u.Hostname() == "localhost" || u.Hostname() == "127.0.0.1" || u.Hostname() == "::1"
	if u.Scheme != "https" && !(local && u.Scheme == "http") {
		return errors.New("vnode requires HTTPS except on loopback")
	}
	return nil
}

var vnodeToken = regexp.MustCompile("^vxxi_[a-f0-9]{32}_[a-f0-9]{64}$")

func vnodeIdentity(inst *config.Config, root, credentials string, existing bool) (string, error) {
	if credentials != "" {
		data, err := os.ReadFile(credentials)
		if err != nil {
			return "", err
		}
		for _, line := range strings.Split(string(data), "\n") {
			key, value, _ := strings.Cut(line, "=")
			if key == inst.Panel.TokenEnv {
				if !vnodeToken.MatchString(value) {
					return "", errors.New("invalid existing vnode credential")
				}
				return value, nil
			}
		}
	}
	if existing {
		return "", errors.New("existing vnode credential missing; restore credentials.env")
	}
	// Keep the identity across lost responses and installer rollbacks.
	binding := fmt.Sprintf("%s|%d", inst.Panel.URL, inst.Panel.NodeID)
	path := filepath.Join(root, fmt.Sprintf(".vnode-%x", sha256.Sum256([]byte(binding))))
	if _, err := os.Stat(path); os.IsNotExist(err) {
		var b [48]byte
		if _, err := rand.Read(b[:]); err != nil {
			return "", err
		}
		f, err := os.CreateTemp(root, ".enroll-*")
		if err != nil {
			return "", err
		}
		defer os.Remove(f.Name())
		_, err = fmt.Fprintf(f, "vxxi_%x_%x", b[:16], b[16:])
		if err == nil {
			err = f.Sync()
		}
		closeErr := f.Close()
		if err != nil {
			return "", err
		}
		if closeErr != nil {
			return "", closeErr
		}
		if err := os.Link(f.Name(), path); err != nil && !os.IsExist(err) {
			return "", err
		}
	}
	data, err := os.ReadFile(path)
	if err != nil || !vnodeToken.Match(data) {
		return "", errors.New("cannot read valid vnode identity")
	}
	return string(data), nil
}

func enrollVNode(inst *config.Config, input io.Reader, root, credentials string, existing bool) (string, error) {
	code, err := io.ReadAll(io.LimitReader(input, 129))
	if err != nil || !regexp.MustCompile("^[!-~]{16,128}$").Match(code) {
		return "", errors.New("expected a 16-128 character WHMCS registration code without spaces")
	}
	token, err := vnodeIdentity(inst, root, credentials, existing)
	if err != nil {
		return "", err
	}
	body, err := json.Marshal(map[string]any{"node_id": inst.Panel.NodeID, "code": string(code), "token": token})
	if err != nil {
		return "", err
	}
	client := http.Client{Timeout: 15 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
	resp, err := client.Post(inst.Panel.URL+"/api/v2/server/enroll", "application/json", bytes.NewReader(body))
	if err != nil {
		return "", fmt.Errorf("vnode registration: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("vnode registration rejected (HTTP %d)", resp.StatusCode)
	}
	var profile struct {
		NodeType string `json:"node_type"`
		Kernel   string `json:"kernel"`
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, 4097))
	if err != nil || len(data) > 4096 || json.Unmarshal(data, &profile) != nil {
		return "", errors.New("invalid vnode registration response")
	}
	switch profile.NodeType {
	case "vless", "anytls", "shadowsocks", "nw3", "sudoku", "mieru":
	default:
		return "", errors.New("unsupported vnode protocol")
	}
	if profile.Kernel != "xray" && profile.Kernel != "singbox" {
		return "", errors.New("unsupported vnode kernel")
	}
	inst.Panel.BearerToken = true
	inst.Panel.NodeType = profile.NodeType
	inst.Kernel.Type = profile.Kernel
	return token, nil
}
