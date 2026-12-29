package server

import (
	"os"
	"strings"
	"testing"
)

func TestTruncateWorkflowToolOutput(t *testing.T) {
	dir := t.TempDir()
	full := "HEAD-" + strings.Repeat("中间内容", 4000) + "-TAIL"
	out := truncateWorkflowToolOutput(dir, "../evil/node", full)
	if !strings.Contains(out, "工具输出过长已截断") || !strings.Contains(out, "中间省略") {
		t.Fatalf("missing truncation markers: %s", out[:120])
	}
	if !strings.Contains(out, "HEAD-") || !strings.Contains(out, "-TAIL") {
		t.Fatal("truncated output should keep head and tail")
	}
	if n := len([]rune(out)); n > workflowToolOutputMaxRunes+200 {
		t.Fatalf("truncated output too long: %d runes", n)
	}
	// 完整输出应落盘在 cmd-output 下，文件名不能因节点 ID 中的 ../ 越界。
	entries, err := os.ReadDir(dir + "/cmd-output")
	if err != nil || len(entries) != 1 {
		t.Fatalf("expected one persisted output file, entries=%v err=%v", entries, err)
	}
	name := entries[0].Name()
	if strings.ContainsAny(name, `/\`) || strings.HasPrefix(name, ".") {
		t.Fatalf("unsafe persisted filename: %q", name)
	}
	saved, err := os.ReadFile(dir + "/cmd-output/" + name)
	if err != nil {
		t.Fatal(err)
	}
	if string(saved) != full {
		t.Fatal("persisted file should contain the full output")
	}

	// 短输出原样返回且不落盘。
	shortDir := t.TempDir()
	if got := truncateWorkflowToolOutput(shortDir, "n1", "short output"); got != "short output" {
		t.Fatalf("short output changed: %q", got)
	}
	if _, err := os.Stat(shortDir + "/cmd-output"); !os.IsNotExist(err) {
		t.Fatalf("short output should not create cmd-output, err=%v", err)
	}
}

func TestSanitizeWorkflowFileSegment(t *testing.T) {
	cases := map[string]string{
		"node-1":  "node-1",
		"../evil": "_evil",
		`a\b/c`:   "a_b_c",
		"":        "node",
		".":       "node",
		"中文节点":    "____",
	}
	for in, want := range cases {
		if got := sanitizeWorkflowFileSegment(in); got != want {
			t.Errorf("sanitize(%q)=%q, want %q", in, got, want)
		}
	}
}
