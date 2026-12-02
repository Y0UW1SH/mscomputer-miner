// Copyright (c) 2026 Ms. Computer. All rights reserved.
// SPDX-License-Identifier: LicenseRef-MsComputer-Miner

package sandboxhost

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
)

// systemToolDirs are the only directories a privileged network-policy tool
// is taken from. PATH is not consulted: the unit's environment file could
// name a directory that a less trusted account writes.
var systemToolDirs = []string{"/usr/sbin", "/sbin", "/usr/bin", "/bin"}

// systemTool returns the absolute path of name in the first system
// directory that holds it as a regular, root-owned file that neither it nor
// any ancestor directory lets group or other write.
func systemTool(name string) (string, error) {
	for _, dir := range systemToolDirs {
		candidate := filepath.Join(dir, name)
		resolved, err := filepath.EvalSymlinks(candidate)
		if err != nil {
			continue
		}
		if err := rootOnly(resolved, true); err != nil {
			return "", fmt.Errorf("%s: %w", candidate, err)
		}
		for parent := filepath.Dir(resolved); ; parent = filepath.Dir(parent) {
			if err := rootOnly(parent, false); err != nil {
				return "", fmt.Errorf("%s: %w", candidate, err)
			}
			if parent == "/" {
				break
			}
		}
		return resolved, nil
	}
	return "", fmt.Errorf("%s is not installed in %v", name, systemToolDirs)
}

func rootOnly(path string, file bool) error {
	info, err := os.Stat(path)
	if err != nil {
		return err
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat.Uid != 0 {
		return fmt.Errorf("%s is not root-owned", path)
	}
	if info.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("%s is group- or other-writable", path)
	}
	if file && !info.Mode().IsRegular() {
		return fmt.Errorf("%s is not a regular file", path)
	}
	return nil
}

// toolCommand is exec.Command for a system tool resolved by systemTool. A
// tool that cannot be resolved yields a command that fails when run with
// that error, so every caller keeps its own failure handling.
func toolCommand(name string, args ...string) *exec.Cmd {
	path, err := systemTool(name)
	cmd := exec.Command(name, args...)
	if err != nil {
		cmd.Err = err
		return cmd
	}
	cmd.Path, cmd.Err = path, nil
	return cmd
}
