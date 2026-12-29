package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"runtime"
	"strings"
	"testing"
	"time"

	actool "github.com/Autumn-27/norma/tool"
)

func isolatedSleepCommand(seconds int) string {
	if runtime.GOOS == "windows" {
		return fmt.Sprintf("Start-Sleep -Seconds %d", seconds)
	}
	return fmt.Sprintf("sleep %d", seconds)
}

func isolatedLargeOutputCommand() string {
	if runtime.GOOS == "windows" {
		return "Write-Output ('a' * 400000)"
	}
	return "head -c 400000 /dev/zero | tr '\\0' 'a'"
}

func TestLimitedOutputBufferTruncates(t *testing.T) {
	b := newLimitedOutputBuffer(64)
	if _, err := b.Write(bytes.Repeat([]byte("x"), 4096)); err != nil {
		t.Fatal(err)
	}
	out := b.String()
	if !strings.HasPrefix(out, strings.Repeat("x", 64)) {
		t.Fatalf("应保留前 64 字节: %q", out[:20])
	}
	if !strings.Contains(out, "已截断") {
		t.Fatalf("应追加截断提示: %q", out)
	}
	if len(out) > 64+128 {
		t.Fatalf("截断后仍过大: %d", len(out))
	}
}

func TestRunIsolatedProcessTimeoutKillsAndCaps(t *testing.T) {
	shell, flags := isolatedShellCommand()
	start := time.Now()
	res := runIsolatedProcess(context.Background(), t.TempDir(), nil, nil, 400*time.Millisecond, shell, append(flags, isolatedSleepCommand(30))...)
	elapsed := time.Since(start)
	if !res.TimedOut {
		t.Fatalf("应标记超时: %+v", res)
	}
	if elapsed > 8*time.Second {
		t.Fatalf("超时终止耗时过长: %s", elapsed)
	}

	big := runIsolatedProcess(context.Background(), t.TempDir(), nil, nil, 30*time.Second, shell, append(flags, isolatedLargeOutputCommand())...)
	if big.TimedOut {
		t.Fatalf("大输出命令不应超时: %+v", big)
	}
	if !strings.Contains(big.Output, "已截断") {
		t.Fatalf("超大输出应触发字节上限截断（len=%d）", len(big.Output))
	}
	if len(big.Output) > isolatedOutputMaxBytes+128 {
		t.Fatalf("输出超过上限过多: %d", len(big.Output))
	}
}

func TestRunCommandToolIsolated(t *testing.T) {
	tc := &actool.ToolContext{WorkingDir: t.TempDir(), MaxOutputChars: 20000}
	execOK, _ := json.Marshal(commandExec{Command: "echo hello-isolated"})
	res, err := (&Server{}).runCommandTool(context.Background(), execOK, map[string]any{}, tc)
	if err != nil {
		t.Fatal(err)
	}
	if res.IsError || !strings.Contains(res.Flatten(), "hello-isolated") {
		t.Fatalf("隔离命令执行失败: %+v / %s", res.IsError, res.Flatten())
	}

	execSlow, _ := json.Marshal(commandExec{Command: isolatedSleepCommand(30), TimeoutMs: 400})
	start := time.Now()
	res, err = (&Server{}).runCommandTool(context.Background(), execSlow, map[string]any{}, tc)
	if err != nil {
		t.Fatal(err)
	}
	if elapsed := time.Since(start); elapsed > 8*time.Second {
		t.Fatalf("命令超时未及时终止: %s", elapsed)
	}
	if !res.IsError || !strings.Contains(res.Flatten(), "timed out") {
		t.Fatalf("超时应返回错误结果: isError=%v out=%s", res.IsError, res.Flatten())
	}
}

func TestExecPythonTimeoutKills(t *testing.T) {
	interp := detectPython()
	if interp == "" {
		t.Skip("python interpreter unavailable")
	}
	start := time.Now()
	out, err := execPython(context.Background(), interp, "slow", "import time\ntime.sleep(30)\n", map[string]any{}, t.TempDir(), nil, 400*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	if elapsed := time.Since(start); elapsed > 8*time.Second {
		t.Fatalf("脚本超时未及时终止: %s", elapsed)
	}
	if !strings.Contains(out, "超时终止") {
		t.Fatalf("脚本超时应带终止提示: %q", out)
	}
}

func TestTestCustomToolRunsInIsolatedDirAndInterceptChain(t *testing.T) {
	s, h, token, pg := workflowTestServer(t)
	var maxPending int64
	if err := pg.QueryRow(`SELECT COALESCE(MAX(id),0) FROM intercept_pending`).Scan(&maxPending); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = pg.Exec(`DELETE FROM intercept_pending WHERE id > $1`, maxPending)
	})

	call := func(body map[string]any) (int, map[string]any) {
		t.Helper()
		code, raw := workflowHTTP(t, h, token, http.MethodPost, "/api/tools/custom/test", body)
		var out map[string]any
		if err := json.Unmarshal(raw, &out); err != nil {
			t.Fatalf("decode response failed: %v (%s)", err, raw)
		}
		return code, out
	}

	// 正常试运行：命令在隔离临时目录里执行，结束后临时目录被清理。
	cwdCmd := "pwd"
	if runtime.GOOS == "windows" {
		cwdCmd = "(Get-Location).Path"
	}
	code, resp := call(map[string]any{
		"kind": "command",
		"exec": map[string]any{"command": cwdCmd},
		"params": map[string]any{},
	})
	if code != 200 || resp["is_error"] == true {
		t.Fatalf("试运行应成功: code=%d resp=%v", code, resp)
	}
	out, _ := resp["output"].(string)
	if !strings.Contains(out, "tool-test-") || strings.TrimSpace(out) == strings.TrimSpace(s.m.dir) {
		t.Fatalf("试运行应在隔离临时目录执行，实际输出: %q（s.m.dir=%q）", out, s.m.dir)
	}
	entries, err := os.ReadDir(s.m.dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), "tool-test-") {
			t.Fatalf("试运行隔离目录未清理: %s", e.Name())
		}
	}

	// 内置政府域名规则：试运行同样被 deny 拦截，不执行命令。
	code, resp = call(map[string]any{
		"kind":   "command",
		"exec":   map[string]any{"command": "echo https://www.gov.cn/"},
		"params": map[string]any{},
	})
	if code != 200 || resp["is_error"] != true || resp["blocked"] != true {
		t.Fatalf("政府域名试运行应被拦截: code=%d resp=%v", code, resp)
	}
	if msg, _ := resp["output"].(string); !strings.Contains(msg, "平台拦截") {
		t.Fatalf("拦截提示不明确: %q", msg)
	}

	// 自定义 ask 规则：试运行不进入审批队列，直接按未通过返回。
	const sentinel = "ASK_TEST_SENTINEL_P1_3"
	rule, err := pg.CreateInterceptRule("[test] ask sentinel", "tool_input", "string", sentinel, "ask", "试运行需审批", 50, true, false, 0, "deny")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = pg.Exec(`DELETE FROM intercept_rules WHERE id=$1`, rule.ID)
		s.m.interceptor.Invalidate()
	})
	s.m.interceptor.Invalidate()
	start := time.Now()
	code, resp = call(map[string]any{
		"kind": "command",
		"exec": map[string]any{"command": "echo " + sentinel},
		"params": map[string]any{},
	})
	if code != 200 || resp["is_error"] != true || resp["blocked"] != true {
		t.Fatalf("ask 规则试运行应被拦截: code=%d resp=%v", code, resp)
	}
	if time.Since(start) > 5*time.Second {
		t.Fatalf("ask 试运行不应阻塞等待审批")
	}
	msg, _ := resp["output"].(string)
	if !strings.Contains(msg, "人工审批") {
		t.Fatalf("ask 拦截提示不明确: %q", msg)
	}
	if strings.Contains(msg, "ASK_TEST_SENTINEL_P1_3\n") {
		t.Fatalf("被拦截的试运行不应真正执行命令: %v", resp)
	}
}
