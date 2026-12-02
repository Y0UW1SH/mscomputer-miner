// Copyright (c) 2026 Ms. Computer. All rights reserved.
// SPDX-License-Identifier: LicenseRef-MsComputer-Miner

package sandboxhost

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A tool is taken only from the fixed system directories, never from PATH,
// and only when it and its directories are root-owned and not writable by
// group or other.
func TestSystemToolIgnoresPathAndRefusesWritableLocations(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root to own the fixture")
	}
	shadow := t.TempDir()
	if err := os.WriteFile(filepath.Join(shadow, "nft"), []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", shadow+":"+os.Getenv("PATH"))
	saved := systemToolDirs
	t.Cleanup(func() { systemToolDirs = saved })

	trusted := filepath.Join(t.TempDir(), "sbin")
	if err := os.Mkdir(trusted, 0o755); err != nil {
		t.Fatal(err)
	}
	tool := filepath.Join(trusted, "nft")
	if err := os.WriteFile(tool, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	// t.TempDir parents are 0700/0755 root-owned under a root test run, but
	// /tmp itself is sticky world-writable: the ancestor walk must refuse it.
	systemToolDirs = []string{trusted}
	if _, err := systemTool("nft"); err == nil || !strings.Contains(err.Error(), "writable") {
		t.Fatalf("tool below world-writable /tmp: %v", err)
	}
	if got := toolCommand("nft", "list", "ruleset"); got.Err == nil {
		t.Fatal("unresolvable tool yielded a runnable command")
	}

	systemToolDirs = []string{"/nonexistent-dir", "/usr/sbin", "/usr/bin", "/bin"}
	path, err := systemTool("sh")
	if err != nil || strings.HasPrefix(path, shadow) || !filepath.IsAbs(path) {
		t.Fatalf("system sh: %q %v", path, err)
	}
	if got := toolCommand("sh", "-c", "true"); got.Err != nil || got.Path != path || got.Run() != nil {
		t.Fatalf("resolved command: %+v", got)
	}
	if _, err := systemTool("nft-not-a-tool"); err == nil {
		t.Fatal("missing tool resolved")
	}
}
