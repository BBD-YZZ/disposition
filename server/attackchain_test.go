package server

import "testing"

// TestClassifyAttackAction 覆盖攻击阶段归类：扫描/服务识别/未授权/影响深化/漏洞确认。
func TestClassifyAttackAction(t *testing.T) {
	cases := []struct {
		tool, text, want string
	}{
		{"Bash", `{"command":"nmap -sV 192.168.80.128"}`, "recon"},
		{"Bash", `{"command":"curl http://192.168.80.128:8983/solr/"}`, "enumeration"},
		{"Bash", `{"command":"python redis_probe.py"}`, "enumeration"},
		{"Bash", `{"command":"redis-cli CONFIG GET dir"}`, "exploit"},
		{"Bash", `{"command":"echo 未授权验证"}`, "exploit"},
		{"Bash", `{"command":"python write_persistence.py"}`, "impact"},
		{"report_finding", `Redis 未授权访问`, "finding"},
	}
	for _, tc := range cases {
		got, label := classifyAttackAction(tc.tool, tc.text)
		if got != tc.want || label == "" {
			t.Fatalf("tool=%s text=%s => phase=%s label=%q，期望 %s", tc.tool, tc.text, got, label, tc.want)
		}
	}
}

// TestAttackCommandText 从工具入参 JSON 提取可读命令/关键词。
func TestAttackCommandText(t *testing.T) {
	if got := attackCommandText("Bash", `{"command":"nmap -p 6379 192.168.80.128","timeout_ms":1000}`); got != "nmap -p 6379 192.168.80.128" {
		t.Fatalf("command 提取不符: %q", got)
	}
	if got := attackCommandText("traffic_search", `{"query":"redis"}`); got != "redis" {
		t.Fatalf("query 提取不符: %q", got)
	}
	if got := attackCommandText("Bash", `纯文本命令`); got != "纯文本命令" {
		t.Fatalf("非 JSON 应原文返回: %q", got)
	}
}

// TestAttackChainSignalTool 校验只读杂项与任务写入工具不会刷进攻击链节点。
func TestAttackChainSignalTool(t *testing.T) {
	if !attackChainSignalTool("Bash", `{"command":"nmap 192.168.80.128"}`) {
		t.Fatal("Bash 应保留")
	}
	if !attackChainSignalTool("report_finding", `Redis 未授权`) {
		t.Fatal("report_finding 应保留")
	}
	for _, skip := range []string{"Read", "LS", "Grep", "list_findings", "record_fact", "upsert_project_fact", "TodoWrite"} {
		if attackChainSignalTool(skip, "x") {
			t.Fatalf("%s 不应进入攻击链", skip)
		}
	}
}

// TestAttackTitleCommand 复合命令取最后一个有信号的段，纯环境准备命令返回空串。
func TestAttackTitleCommand(t *testing.T) {
	cases := []struct{ in, want string }{
		{`cd "D:\work"; $env:PYTHONIOENCODING="utf-8"; python redis_probe.py`, "python redis_probe.py"},
		{`where.exe redis-cli 2>$null; python --version 2>$null; Test-NetConnection -ComputerName 192.168.80.128 -Port 6379 -InformationLevel Quiet`, "Test-NetConnection -ComputerName 192.168.80.128 -Port 6379 -InformationLevel Quiet"},
		{`Test-NetConnection -ComputerName 192.168.80.128 -Port 6379 | Format-List; Get-Date -Format 'yyyy-MM-dd HH:mm:ss'`, "Test-NetConnection -ComputerName 192.168.80.128 -Port 6379 | Format-List"},
		{`python --version; where.exe python`, ""},
		{`python -c "p='verify4_output.txt'; print(len(open(p).read()))"`, `python -c "p='verify4_output.txt'; print(len(open(p).read()))"`},
	}
	for _, tc := range cases {
		if got := attackTitleCommand(tc.in); got != tc.want {
			t.Fatalf("in=%s => %q，期望 %q", tc.in, got, tc.want)
		}
	}
}

// TestAttackChainNoiseFilter 纯环境准备命令不进入攻击链，update_finding_report 标题可读。
func TestAttackChainNoiseFilter(t *testing.T) {
	if attackChainSignalTool("Bash", "python --version; where.exe python") {
		t.Fatal("纯环境准备命令不应进入攻击链")
	}
	if !attackChainSignalTool("Bash", `cd "D:\x"; $env:A="1"; python redis_probe.py`) {
		t.Fatal("含真实动作的复合命令应保留")
	}
	if got := attackNodeTitle("update_finding_report", `{"counterevidence":"x","finding_id":78}`, "finding"); got != "更新漏洞报告 #78" {
		t.Fatalf("update_finding_report 标题=%q", got)
	}
}
