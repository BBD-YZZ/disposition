package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
	"github.com/BBD-YZZ/disposition/agent"
)

// 自定义工具/试运行的进程隔离执行：
//   - 子进程放进独立进程组（Unix setpgid / Windows CREATE_NEW_PROCESS_GROUP），
//     超时或取消时先温和终止（SIGTERM / taskkill 不带 /F），宽限期后再强杀整个进程树；
//   - stdout/stderr 合并写入有界缓冲，超过上限只保留前 N 字节并追加截断提示，避免超长输出占满内存；
//   - command 仍复用 agent.WrapBash 的 Windows PowerShell 语法翻译与 UTF-8 适配，保持既有语义。

const (
	isolatedOutputMaxBytes = 256 * 1024
	isolatedKillGrace      = 2 * time.Second
	isolatedForceWait      = 3 * time.Second
	isolatedDefaultTimeout = 120 * time.Second
	isolatedMaxTimeout     = 600 * time.Second
)

// limitedOutputBuffer 是并发安全的有界输出缓冲：只保留前 limit 字节，其余丢弃并标记截断。
type limitedOutputBuffer struct {
	mu        sync.Mutex
	buf       bytes.Buffer
	limit     int
	truncated bool
}

func newLimitedOutputBuffer(limit int) *limitedOutputBuffer {
	if limit <= 0 {
		limit = isolatedOutputMaxBytes
	}
	return &limitedOutputBuffer{limit: limit}
}

func (b *limitedOutputBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.buf.Len() >= b.limit {
		b.truncated = true
		return len(p), nil
	}
	if remain := b.limit - b.buf.Len(); len(p) > remain {
		b.buf.Write(p[:remain])
		b.truncated = true
		return len(p), nil
	}
	b.buf.Write(p)
	return len(p), nil
}

func (b *limitedOutputBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	s := b.buf.String()
	if b.truncated {
		s += "\n... [输出超过 " + formatByteLimit(b.limit) + " 上限，已截断] ..."
	}
	return s
}

func formatByteLimit(n int) string {
	if n%1024 == 0 {
		return itoa(n/1024) + " KiB"
	}
	return itoa(n) + " 字节"
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}

// isolatedRunResult 是一次隔离命令执行的结果。
type isolatedRunResult struct {
	Output    string
	TimedOut  bool
	Cancelled bool
	Err       error
	ExitCode  int
	HasExit   bool
}

// runIsolatedProcess 在独立进程组中执行外部命令，带超时、温和终止→强杀与有界输出。
func runIsolatedProcess(ctx context.Context, workDir string, extraEnv []string, stdin []byte, timeout time.Duration, name string, args ...string) isolatedRunResult {
	if timeout <= 0 {
		timeout = isolatedDefaultTimeout
	}
	if err := ctx.Err(); err != nil {
		return isolatedRunResult{Err: err, Cancelled: errors.Is(err, context.Canceled)}
	}
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	cmd := exec.Command(name, args...)
	if workDir != "" {
		cmd.Dir = workDir
	}
	if len(extraEnv) > 0 {
		cmd.Env = append(os.Environ(), extraEnv...)
	}
	if stdin != nil {
		cmd.Stdin = bytes.NewReader(stdin)
	}
	out := newLimitedOutputBuffer(isolatedOutputMaxBytes)
	cmd.Stdout = out
	cmd.Stderr = out
	configureProcessGroup(cmd)

	if err := cmd.Start(); err != nil {
		return isolatedRunResult{Err: err}
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()

	var waitErr error
	res := isolatedRunResult{}
	select {
	case waitErr = <-done:
	case <-cctx.Done():
		res.TimedOut = errors.Is(cctx.Err(), context.DeadlineExceeded)
		res.Cancelled = errors.Is(cctx.Err(), context.Canceled) || (!res.TimedOut && ctx.Err() != nil)
		// 先温和终止进程组，宽限期后再强杀整个进程树。
		signalProcessTree(cmd.Process)
		select {
		case waitErr = <-done:
		case <-time.After(isolatedKillGrace):
			forceKillProcessTree(cmd.Process)
			select {
			case waitErr = <-done:
			case <-time.After(isolatedForceWait):
			}
		}
	}
	res.Output = out.String()
	if waitErr != nil {
		res.Err = waitErr
		var ee *exec.ExitError
		if errors.As(waitErr, &ee) {
			res.HasExit = true
			res.ExitCode = ee.ExitCode()
		}
	}
	return res
}

// isolatedShellCommand 返回当前平台的 shell 调用形式（与 norma Bash 保持一致）。
func isolatedShellCommand() (string, []string) {
	if runtime.GOOS == "windows" {
		return "powershell", []string{"-NoProfile", "-NonInteractive", "-Command"}
	}
	return "bash", []string{"-c"}
}

// newIsolatedBashTool 构造与内置 Bash 同语义、但使用进程组隔离与有界输出的 Bash CoreTool。
// 外层再套 agent.WrapBash，保留 Windows 下 POSIX 语法翻译与 UTF-8 输出适配。
func newIsolatedBashTool() actool.CoreTool {
	schema := map[string]any{
		"type": "object",
		"properties": map[string]any{
			"command":    map[string]any{"type": "string", "description": "The shell command to execute."},
			"timeout_ms": map[string]any{"type": "integer", "description": "Timeout in ms (default 120000, max 600000)."},
		},
		"required": []any{"command"},
	}
	tool := actool.Build(actool.Spec{
		Name:        "Bash",
		Description: "Executes a shell command in an isolated process group and returns combined stdout and stderr.",
		Schema:      schema,
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Allowed()
		},
		Run: func(ctx context.Context, in json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
			var args struct {
				Command   string `json:"command"`
				TimeoutMS int    `json:"timeout_ms"`
			}
			if err := json.Unmarshal(in, &args); err != nil {
				return actool.Errorf("Error: " + err.Error()), nil
			}
			if strings.TrimSpace(args.Command) == "" {
				return actool.Errorf("Error: command is required"), nil
			}
			timeout := isolatedDefaultTimeout
			if args.TimeoutMS > 0 {
				timeout = time.Duration(args.TimeoutMS) * time.Millisecond
				if timeout > isolatedMaxTimeout {
					timeout = isolatedMaxTimeout
				}
			}
			workDir := ""
			var env []string
			if tc != nil {
				workDir = tc.WorkingDir
				env = tc.Env
			}
			shell, flags := isolatedShellCommand()
			cmdArgs := append(append([]string{}, flags...), args.Command)
			res := runIsolatedProcess(ctx, workDir, env, nil, timeout, shell, cmdArgs...)
			out := res.Output
			switch {
			case res.TimedOut:
				return actool.Errorf(actool.Capture(tc, out) + "\n\n[command timed out after " + timeout.String() + "]"), nil
			case res.Cancelled:
				return actool.Errorf(actool.Capture(tc, out) + "\n\n[command canceled]"), nil
			case res.Err != nil && res.HasExit:
				if out == "" {
					out = "(no output)"
				}
				return actool.Errorf(actool.Capture(tc, out) + "\n\n[exit code " + itoa(res.ExitCode) + "]"), nil
			case res.Err != nil:
				return actool.Errorf(actool.Capture(tc, out) + "\n\n[failed to run: " + res.Err.Error() + "]"), nil
			}
			if strings.TrimSpace(out) == "" {
				out = "(command produced no output)"
			}
			return actool.Text(actool.Capture(tc, out)), nil
		},
	})
	return agent.WrapBash(tool)
}
