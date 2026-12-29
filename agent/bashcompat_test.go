package agent

import (
	"context"
	"encoding/json"
	"runtime"
	"strings"
	"testing"

	actool "github.com/Autumn-27/norma/tool"
)

func TestTranslateShellCommand(t *testing.T) {
	cases := []struct {
		name string
		in   string
		want string
	}{
		{"与链", `cd "D:\工作\a" && echo hi`, `cd "D:\工作\a"; if ($?) { echo hi }`},
		{"或链", `nmap -V || echo missing`, `nmap -V; if (-not $?) { echo missing }`},
		{"混合链", `a && b || c`, `a; if ($?) { b }; if (-not $?) { c }`},
		{"引号内不切分", `echo "a && b" && echo c`, `echo "a && b"; if ($?) { echo c }`},
		{"dev null", `curl -s http://x 2>/dev/null`, `curl -s http://x 2>$null`},
		{"输出重定向到 dev null", `ls /nope >/dev/null 2>&1`, `ls /nope >$null 2>&1`},
		{"合并重定向", `make &>/dev/null`, `make *>$null`},
		{"引号内 dev null 不动", `echo "/dev/null"`, `echo "/dev/null"`},
		{"环境变量前缀", `FOO=bar TAIL='a b' echo hi`, `$env:FOO='bar'; $env:TAIL='a b'; echo hi`},
		{"export", `export PATH=/a:/b && python3 -V`, `$env:PATH='/a:/b'; if ($?) { python3 -V }`},
		{"unset", `unset FOO`, `Remove-Item Env:FOO -ErrorAction SilentlyContinue`},
		{"命令替换内不切分", `echo $(date && uname)`, `echo $(date && uname)`},
		{"反引号替换", "echo `hostname`", `echo $(hostname)`},
		{"test -f", `test -f /etc/passwd`, `Test-Path /etc/passwd`},
		{"方括号 test -d", `[ -d /tmp ]`, `Test-Path -PathType Container /tmp`},
		{"test 与链", `test -f a && echo ok`, `Test-Path a; if ($?) { echo ok }`},
		{"管道 head", `nmap -p- 10.0.0.1 | head -20`, `nmap -p- 10.0.0.1 | Select-Object -First 20`},
		{"管道 tail -n", `cat a.log | tail -n 5`, `cat a.log | Select-Object -Last 5`},
		{"管道非 head 原样", `cat a.log | grep x`, `cat a.log | grep x`},
		{"单引号原样", `echo 'a b'`, `echo 'a b'`},
	}
	for _, c := range cases {
		if got := translateShellCommand(c.in); got != c.want {
			t.Errorf("%s: translateShellCommand(%q) = %q, want %q", c.name, c.in, got, c.want)
		}
	}
}

// TestWrapBashRunsRealCommand 在 Windows 上跑一次真实的 Bash 工具调用，确认
// && 翻译与 UTF-8 编码在 PowerShell 下都可用（输出里不应出现 U+FFFD 乱码）。
func TestWrapBashRunsRealCommand(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("仅 Windows 需要翻译/编码适配")
	}
	tool := WrapBash(actool.NewBash())
	in, err := json.Marshal(map[string]any{
		"command": `cd "` + t.TempDir() + `" && echo 中文回归 && echo 第二行 && echo $null 2>/dev/null`,
	})
	if err != nil {
		t.Fatal(err)
	}
	res, err := tool.Call(context.Background(), in, nil)
	if err != nil {
		t.Fatalf("Call 返回错误: %v", err)
	}
	out := res.Flatten()
	if res.IsError {
		t.Fatalf("Bash 执行失败（翻译/编码未生效）: %s", out)
	}
	for _, want := range []string{"中文回归", "第二行"} {
		if !strings.Contains(out, want) {
			t.Errorf("输出缺少 %q，实际输出: %s", want, out)
		}
	}
	if strings.ContainsRune(out, '\uFFFD') {
		t.Errorf("输出含乱码替换符，编码未修正: %s", out)
	}
}
