package main

import (
	"fmt"
	"io"
	"strings"

	"github.com/cedar2025/xboard-node/internal/config"
)

func runNetwork(command string, args []string, out io.Writer) error {
	path, id := defaultConfigPath, ""
	var values []string
	for i := 0; i < len(args); i++ {
		key := args[i]
		switch key {
		case "--config", "--id":
			if i+1 == len(args) || strings.HasPrefix(args[i+1], "--") || args[i+1] == "" {
				return fmt.Errorf("%s requires a value", key)
			}
			i++
			if key == "--config" {
				path = args[i]
			} else {
				id = args[i]
			}
		default:
			if strings.HasPrefix(key, "-") {
				return fmt.Errorf("unknown option %s", key)
			}
			values = append(values, key)
		}
	}

	root, err := loadWritableRootConfig(path)
	if err != nil {
		return err
	}
	target, err := networkInstance(root, id)
	if err != nil {
		return err
	}
	settings, err := config.ReadNetworkSettings(path)
	if err != nil {
		return err
	}
	policy := settings[target.InstanceID]
	if len(values) > 0 {
		switch command {
		case "ip":
			if len(values) != 1 {
				return fmt.Errorf("usage: xbctl ip [auto|v4|v6] [--id INSTANCE]")
			}
			policy.IP = values[0]
		case "dns":
			policy.DNS = values
			if len(values) == 1 && values[0] == "system" {
				policy.DNS = nil
			}
		}
		if err := target.ApplyOutboundNetwork(policy); err != nil {
			return err
		}
		if policy.IsDefault() {
			delete(settings, target.InstanceID)
		} else {
			settings[target.InstanceID] = policy
		}
		if err := config.WriteNetworkSettings(path, settings); err != nil {
			return fmt.Errorf("save network settings: %w", err)
		}
	}
	switch {
	case command == "ip" && policy.IP != "":
		fmt.Fprintln(out, policy.IP)
	case command == "ip":
		fmt.Fprintln(out, "auto")
	case len(policy.DNS) > 0:
		fmt.Fprintln(out, strings.Join(policy.DNS, " "))
	case target.Kernel.CustomConfig != "":
		fmt.Fprintln(out, "kernel.custom_config")
	default:
		fmt.Fprintln(out, "system")
	}
	if len(values) > 0 {
		fmt.Fprintln(out, "Saved; applies on next node start or config reload. No restart was performed.")
	}
	return nil
}

func networkInstance(root *config.RootConfig, id string) (*config.Config, error) {
	instances, err := root.NormalizeInstances()
	if err != nil {
		return nil, err
	}
	if len(instances) > 1 && id == "" {
		return nil, fmt.Errorf("multiple instances: run xbctl list, then specify --id INSTANCE")
	}
	for _, target := range instances {
		if id != "" && target.InstanceID != id {
			continue
		}
		if target.Kernel.Type == "" {
			target.Kernel.Type = root.Kernel.Type
		}
		if target.Kernel.CustomConfig == "" {
			target.Kernel.CustomConfig = root.Kernel.CustomConfig
		}
		return target, nil
	}
	return nil, fmt.Errorf("instance %q not found", id)
}
