//go:build !windows

package admission

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func TestRootInvocationRejectsReplaceableExecutable(t *testing.T) {
	binary := filepath.Join(t.TempDir(), "nginx")
	if err := os.WriteFile(binary, []byte("#!/bin/sh\nexit 0\n"), 0777); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(binary, 0777); err != nil {
		t.Fatal(err)
	}
	if err := trustedRootExecutable(binary); err == nil {
		t.Fatal("root agent accepted another user's replaceable executable")
	}
	shell, err := exec.LookPath("sh")
	if err != nil {
		t.Fatal(err)
	}
	canonical, err := filepath.EvalSymlinks(shell)
	if err != nil {
		t.Fatal(err)
	}
	if err = trustedRootExecutable(canonical); err != nil {
		t.Fatalf("system-owned executable rejected: %v", err)
	}
}
