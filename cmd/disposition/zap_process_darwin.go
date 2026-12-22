//go:build darwin

package main

import (
	"os/exec"
	"syscall"
)

func prepareZAPCommand(*exec.Cmd) {}

func stopZAPCommand(cmd *exec.Cmd) error {
	if cmd == nil || cmd.Process == nil {
		return nil
	}
	return cmd.Process.Signal(syscall.SIGTERM)
}
