package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestStartScriptReapsSidecarsAfterBackendCrash(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("start.sh 仅用于 Unix 平台")
	}
	if _, err := exec.LookPath("setsid"); err != nil {
		t.Skip("setsid 不可用")
	}

	dir := t.TempDir()
	root := filepath.Clean(filepath.Join("..", ".."))
	source, err := os.ReadFile(filepath.Join(root, "start.sh"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "start.sh"), source, 0o755); err != nil {
		t.Fatal(err)
	}
	pidFile := filepath.Join(dir, "sidecar.pid")
	backend := fmt.Sprintf("#!/bin/sh\n(sleep 30) &\necho $! > %q\nexit 1\n", pidFile)
	if err := os.WriteFile(filepath.Join(dir, "disposition"), []byte(backend), 0o755); err != nil {
		t.Fatal(err)
	}

	cmd := exec.Command("/bin/sh", "start.sh")
	cmd.Dir = dir
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if cmd.Process != nil {
			_ = cmd.Process.Signal(os.Interrupt)
		}
		_ = cmd.Wait()
	})

	var pid int
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		contents, err := os.ReadFile(pidFile)
		if err == nil {
			pid, err = strconv.Atoi(strings.TrimSpace(string(contents)))
			if err == nil {
				break
			}
		}
		time.Sleep(25 * time.Millisecond)
	}
	if pid == 0 {
		t.Fatal("未记录 sidecar 进程 ID")
	}

	deadline = time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if !sidecarAlive(pid) {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("后端崩溃后 sidecar 进程 %d 仍在运行", pid)
}
