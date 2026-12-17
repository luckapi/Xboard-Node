package main

import (
	"fmt"
	"os"
)

func ensureCLIAlias(alias, target string) error {
	if current, err := os.Readlink(alias); err == nil && current == target {
		return nil
	}
	err := os.Symlink(target, alias)
	if os.IsExist(err) {
		return fmt.Errorf("%s already exists; left unchanged", alias)
	}
	return err
}

func removeCLIAlias(alias, target string) error {
	info, err := os.Lstat(alias)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink == 0 {
		return nil
	}
	current, err := os.Readlink(alias)
	if err != nil || current != target {
		return err
	}
	return os.Remove(alias)
}
