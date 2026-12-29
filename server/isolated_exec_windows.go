//go:build windows

package server

import (
	"os"
	"os/exec"
	"strconv"
	"syscall"
)

// createNewProcessGroup 让子进程拥有独立进程组，与当前控制台解耦，便于按进程树终止。
const createNewProcessGroup = 0x00000200

func configureProcessGroup(cmd *exec.Cmd) {
	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{}
	}
	cmd.SysProcAttr.CreationFlags |= createNewProcessGroup
}

func runTaskkill(args ...string) {
	cmd := exec.Command("taskkill", args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	_ = cmd.Run()
}

// signalProcessTree 先请求温和终止整个进程树（taskkill 不带 /F），宽限期后再强杀。
func signalProcessTree(p *os.Process) {
	if p == nil {
		return
	}
	runTaskkill("/T", "/PID", strconv.Itoa(p.Pid))
}

// forceKillProcessTree 强杀整个进程树，并兜底 Kill 当前进程。
func forceKillProcessTree(p *os.Process) {
	if p == nil {
		return
	}
	runTaskkill("/T", "/F", "/PID", strconv.Itoa(p.Pid))
	_ = p.Kill()
}
