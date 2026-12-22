//go:build !windows && !linux

package main

import "syscall"

func sidecarAlive(pid int) bool {
	err := syscall.Kill(pid, 0)
	return err == nil || err == syscall.EPERM
}
