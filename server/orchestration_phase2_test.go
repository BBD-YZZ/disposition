package server

import (
	"strings"
	"testing"
)

// TestBuildSupervisorSubAgentMessage 校验交接包与用户原文被注入子角色输入，且事实黑板前缀被剥离。
func TestBuildSupervisorSubAgentMessage(t *testing.T) {
	task := supervisorTask{
		Role:             "verify",
		Task:             "确认 6379 是否未授权",
		Target:           "192.168.80.128:6379",
		Scope:            "仅只读",
		SuccessCriteria:  "PING 返回 +PONG",
		KnownFacts:       "端口已开放",
		Forbidden:        "不要写入",
		EvidenceRequired: true,
	}
	userCtx := "【会话事实黑板（长期记忆，已确认；与它的冲突要以它为准，需要推翻请先说明依据）】\n- 事实：redis 已探测\n\n目标 192.168.80.128：只做只读确认"
	msg := buildSupervisorSubAgentMessage(task, userCtx)
	for _, want := range []string{
		"目标标识：192.168.80.128:6379",
		"范围边界：仅只读",
		"成功标准：PING 返回 +PONG",
		"已知事实：端口已开放",
		"禁止事项：不要写入",
		"证据要求：必须给出可复现命令/请求与真实输出",
		"本轮唯一任务\n确认 6379 是否未授权",
		"目标 192.168.80.128：只做只读确认",
	} {
		if !strings.Contains(msg, want) {
			t.Fatalf("子角色输入缺少 %q：\n%s", want, msg)
		}
	}
	if strings.Contains(msg, "【会话事实黑板") {
		t.Fatalf("子角色输入不应重复注入黑板前缀：\n%s", msg)
	}
}

// TestStripFactBoardPrefix 校验会话/项目事实黑板前缀都能被剥掉，只留下用户原始目标。
func TestStripFactBoardPrefix(t *testing.T) {
	msg := "【会话事实黑板（长期记忆，已确认；与它的冲突要以它为准，需要推翻请先说明依据）】\n- 事实：a\n\n\n" +
		"【项目事实黑板（project: 192.168.80.128；跨会话共享的已确认事实索引）】\n- [target] target/ip — b (confirmed)\n\n\n" +
		"目标 192.168.80.128：确认 6379"
	got := stripFactBoardPrefix(msg)
	if got != "目标 192.168.80.128：确认 6379" {
		t.Fatalf("剥离后 = %q", got)
	}
}

// TestRoleKeyValidation 校验自定义角色 key 规范。
func TestRoleKeyValidation(t *testing.T) {
	for _, ok := range []string{"osint", "web-verify", "role_1"} {
		if !validRoleKey(ok) {
			t.Fatalf("%q 应合法", ok)
		}
	}
	for _, bad := range []string{"", " ", "A B", "中文", "a/b"} {
		if validRoleKey(bad) {
			t.Fatalf("%q 应非法", bad)
		}
	}
}

// TestFinalizeDecisionMissingText 校验 Finalization Gate 缺项拼接可读。
func TestFinalizeDecisionMissingText(t *testing.T) {
	d := finalizationDecision{MissingChecks: []string{"缺少证据", "仍有子任务在运行"}}
	if got := d.missingText(); got != "缺少证据；仍有子任务在运行" {
		t.Fatalf("缺项拼接不符：%q", got)
	}
}
