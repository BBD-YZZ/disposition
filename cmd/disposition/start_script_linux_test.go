//go:build linux

package main

import (
	"os"
	"strconv"
	"strings"
	"syscall"
)

func sidecarAlive(pid int) bool {
	err := syscall.Kill(pid, 0)
	if err != nil && err != syscall.EPERM {
		return false
	}

	stat, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
	if err != nil {
		return true
	}
	// Field two is enclosed in parentheses and can contain spaces; the byte
	// immediately following ") " is the process state. A zombie cannot hold a
	// listener or execute work, so test it as reaped for sidecar purposes.
	closeName := strings.LastIndexByte(string(stat), ')')
	return closeName < 0 || len(stat) <= closeName+2 || stat[closeName+2] != 'Z'
}
