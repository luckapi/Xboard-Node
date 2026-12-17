package config

import (
	"fmt"
	"net/netip"
	"os"
	"path/filepath"

	"gopkg.in/yaml.v3"
)

// OutboundNetwork configures only the sing-box user-traffic resolver.
type OutboundNetwork struct {
	IP  string   `yaml:"ip,omitempty"`
	DNS []string `yaml:"dns,omitempty"`
}

func (n OutboundNetwork) IsDefault() bool {
	return (n.IP == "" || n.IP == "auto") && len(n.DNS) == 0
}

func (n OutboundNetwork) Validate() error {
	switch n.IP {
	case "", "auto", "v4", "v6":
	default:
		return fmt.Errorf("IP policy must be auto, v4 or v6")
	}
	if len(n.DNS) > 4 {
		return fmt.Errorf("at most four DNS addresses are supported")
	}
	seen := map[netip.Addr]bool{}
	for _, value := range n.DNS {
		addr, err := netip.ParseAddr(value)
		if err != nil || addr.IsUnspecified() || addr.IsMulticast() || addr.Zone() != "" {
			return fmt.Errorf("invalid DNS address %q (expected a unicast IP)", value)
		}
		addr = addr.Unmap()
		if seen[addr] {
			return fmt.Errorf("duplicate DNS address %q", value)
		}
		seen[addr] = true
	}
	return nil
}

func NetworkSettingsPath(configPath string) string { return configPath + ".network.yml" }

func ReadNetworkSettings(configPath string) (map[string]OutboundNetwork, error) {
	settings := make(map[string]OutboundNetwork)
	data, err := os.ReadFile(NetworkSettingsPath(configPath))
	if os.IsNotExist(err) {
		return settings, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read network settings: %w", err)
	}
	if err := yaml.Unmarshal(data, &settings); err != nil {
		return nil, fmt.Errorf("parse network settings: %w", err)
	}
	if settings == nil {
		settings = make(map[string]OutboundNetwork)
	}
	return settings, nil
}

func WriteNetworkSettings(configPath string, settings map[string]OutboundNetwork) error {
	path := NetworkSettingsPath(configPath)
	data, err := yaml.Marshal(settings)
	if err != nil {
		return err
	}
	file, err := os.CreateTemp(filepath.Dir(path), ".xbnode-network-*")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	if _, err = file.Write(data); err != nil {
		file.Close()
		return err
	}
	if err = file.Close(); err != nil {
		return err
	}
	return os.Rename(file.Name(), path)
}

func (c *Config) ApplyOutboundNetwork(n OutboundNetwork) error {
	if err := n.Validate(); err != nil {
		return err
	}
	if !n.IsDefault() {
		if c.IsMachineMode() || len(c.Nodes) > 1 {
			return fmt.Errorf("outbound IP and DNS settings require a single node per instance")
		}
		if c.Kernel.Type != "" && c.Kernel.Type != "singbox" {
			return fmt.Errorf("outbound IP and DNS settings currently support only sing-box")
		}
		if c.Kernel.CustomConfig != "" {
			return fmt.Errorf("edit DNS in kernel.custom_config instead, or clear it before using xbctl ip/dns")
		}
		for _, node := range c.Nodes {
			if node.Kernel != nil && node.Kernel.CustomConfig != "" {
				return fmt.Errorf("node %d uses kernel.custom_config; edit its DNS there", node.NodeID)
			}
		}
	}
	c.Kernel.OutboundNetwork = n
	return nil
}

func (rc *RootConfig) loadOutboundNetwork(path string) error {
	settings, err := ReadNetworkSettings(path)
	if err != nil {
		return err
	}
	if len(rc.Instances) == 0 {
		if len(settings) == 0 {
			return nil
		}
		id, err := rc.Config.AutoInstanceID()
		if err != nil {
			return err
		}
		return rc.Config.ApplyOutboundNetwork(settings[id])
	}
	for i := range rc.Instances {
		instance := &rc.Instances[i]
		if err := instance.ApplyOutboundNetwork(settings[instance.InstanceID]); err != nil {
			return fmt.Errorf("instance %s: %w", instance.InstanceID, err)
		}
	}
	return nil
}
