//go:build !linux && !darwin

package main

import (
	"os"
	"os/exec"
)

func prepareZAPCommand(*exec.Cmd) {}

func stopZAPCommand(cmd *exec.Cmd) error {
	if cmd == nil || cmd.Process == nil {
		return nil
	}
	return cmd.Process.Signal(os.Interrupt)
}
