//go:build linux

package main

import (
	"os/exec"
	"syscall"
)

// prepareZAPCommand ties the direct ZAP JVM to the Disposition process lifetime. The
// ZAP launcher execs Java, so this also covers an abrupt Disposition death where Go
// defers cannot run and start.sh has no child PID to reap.
func prepareZAPCommand(cmd *exec.Cmd) {
	if cmd == nil {
		return
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
}

func stopZAPCommand(cmd *exec.Cmd) error {
	if cmd == nil || cmd.Process == nil {
		return nil
	}
	return cmd.Process.Signal(syscall.SIGTERM)
}
