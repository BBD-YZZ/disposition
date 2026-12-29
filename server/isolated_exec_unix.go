//go:build !windows

package server

import (
	"os"
	"os/exec"
	"syscall"
)

// configureProcessGroup 让子进程成为独立进程组组长，便于按组整体终止。
func configureProcessGroup(cmd *exec.Cmd) {
	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{}
	}
	cmd.SysProcAttr.Setpgid = true
}

// signalProcessTree 先向整个进程组发送 SIGTERM，等待宽限期后再强杀。
func signalProcessTree(p *os.Process) {
	if p == nil {
		return
	}
	_ = syscall.Kill(-p.Pid, syscall.SIGTERM)
}

// forceKillProcessTree 强杀整个进程组；失败时回退到单进程 Kill。
func forceKillProcessTree(p *os.Process) {
	if p == nil {
		return
	}
	if err := syscall.Kill(-p.Pid, syscall.SIGKILL); err != nil {
		_ = p.Kill()
	}
}
