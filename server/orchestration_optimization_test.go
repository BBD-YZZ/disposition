package server

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/BBD-YZZ/disposition/db"
)

// TestPlanStepTimeoutConfig 覆盖计划执行单步时间预算：默认值、环境变量/设置优先级、钳制与总时长/整轮 deadline 取小。
func TestPlanStepTimeoutConfig(t *testing.T) {
	t.Setenv("DISPOSITION_PLAN_STEP_TIMEOUT_MINUTES", "")
	if got := (&Server{}).planStepTimeoutMinutes(); got != planDefaultStepTimeoutMinutes {
		t.Fatalf("默认单步预算应为 %d 分钟，实际 %d", planDefaultStepTimeoutMinutes, got)
	}
	t.Setenv("DISPOSITION_PLAN_STEP_TIMEOUT_MINUTES", "99")
	if got := (&Server{}).planStepTimeoutMinutes(); got != planStepTimeoutHardMaxMinutes {
		t.Fatalf("环境变量超上限应钳制为 %d，实际 %d", planStepTimeoutHardMaxMinutes, got)
	}
	t.Setenv("DISPOSITION_PLAN_STEP_TIMEOUT_MINUTES", "3")
	if got := (&Server{}).planStepTimeoutMinutes(); got != 3 {
		t.Fatalf("环境变量 3 应生效，实际 %d", got)
	}
	t.Setenv("DISPOSITION_PLAN_STEP_TIMEOUT_MINUTES", "")

	s, _, _, pg := workflowTestServer(t)
	if err := pg.SetSetting(settingPlanStepTimeout, "12"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = pg.Exec(`DELETE FROM settings WHERE key=$1`, settingPlanStepTimeout) })
	if got := s.planStepTimeoutMinutes(); got != 12 {
		t.Fatalf("settings 单步预算应生效为 12，实际 %d", got)
	}
	if got := s.planStepBudget(5*time.Minute, time.Time{}); got != 5*time.Minute {
		t.Fatalf("agent 单次时长更小时应取小为 5 分钟，实际 %v", got)
	}
	if got := s.planStepBudget(time.Hour, time.Now().Add(90*time.Second)); got > 91*time.Second {
		t.Fatalf("整轮剩余时间更小时应取小，实际 %v", got)
	}
	if got := s.planStepBudget(0, time.Time{}); got != 12*time.Minute {
		t.Fatalf("无其它限制时应使用配置单步预算，实际 %v", got)
	}
}

// TestPlanDeepVerificationPrompt 覆盖深度验证约束已注入规划/步骤/复盘提示（仅计划执行）。
func TestPlanDeepVerificationPrompt(t *testing.T) {
	plan := planPrompt("对 192.0.2.10 全面渗透")
	step := planStepPrompt("对 192.0.2.10 全面渗透", db.ConversationPlanStep{Idx: 1, Title: "验证", Task: "验证 Actuator"}, 3, "")
	rep := replannerPromptForTest()
	for name, text := range map[string]string{"planPrompt": plan, "planStepPrompt": step, "replannerPrompt": rep} {
		for _, want := range []string{"深度验证与阴性判定", "连接重置", "nacosconfig", "分号路径"} {
			if !strings.Contains(text, want) {
				t.Fatalf("%s 缺少深度验证约束 %q", name, want)
			}
		}
	}
}

// replannerPromptForTest 用最小上下文构造复盘提示，避免测试依赖真实数据库/会话。
func replannerPromptForTest() string {
	s := &Server{}
	return s.replannerPrompt(&db.Conversation{ID: 1}, &db.ConversationPlan{Goal: "验证"}, "", "conv-test", 1, 3)
}

// TestParseSupervisorActionLenient 覆盖主管决策解析加固：围栏/前后说明/多对象、尾逗号与裸换行、BOM、乱码、非 JSON。
func TestParseSupervisorActionLenient(t *testing.T) {
	cases := []struct {
		name string
		text string
		want string
	}{
		{"前置说明+围栏+尾随说明", "好的，我的决定如下：\n```json\n{\"action\":\"final\",\"answer\":\"完成\"}\n```\n以上。", "final"},
		{"多对象取可用的动作", `示例 {"foo":1} 然后 {"action":"final","answer":"ok"} 结束`, "final"},
		{"尾逗号", `{"action":"direct","task":"验证","target":"t","scope":"s","success_criteria":"c",}`, "direct"},
		{"字符串内裸换行", "{\"action\":\"final\",\"answer\":\"第一行\n第二行\"}", "final"},
		{"BOM与零宽字符", "\ufeff\u200b{\"action\":\"final\",\"answer\":\"完成\"}", "final"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			act, err := parseSupervisorAction(tc.text)
			if err != nil {
				t.Fatalf("解析失败: %v", err)
			}
			if act.Action != tc.want {
				t.Fatalf("action = %q，期望 %q", act.Action, tc.want)
			}
		})
	}

	// UTF-8 被按 Latin-1 解读的乱码输出应恢复后解析。
	orig := `{"action":"final","answer":"完成"}`
	var mb strings.Builder
	for _, b := range []byte(orig) {
		mb.WriteRune(rune(b))
	}
	act, err := parseSupervisorAction(mb.String())
	if err != nil {
		t.Fatalf("乱码 JSON 应恢复解析: %v", err)
	}
	if act.Action != "final" || act.Answer != "完成" {
		t.Fatalf("乱码恢复内容不符: %+v", act)
	}

	// 非 JSON 输出应给出明确错误，而不是把整段中文丢给 json.Unmarshal 报 invalid character。
	if _, err := parseSupervisorAction("我建议先验证 Actuator，再决定下一步。"); err == nil || strings.Contains(err.Error(), "invalid character") {
		t.Fatalf("非 JSON 错误信息应明确且不暴露编码乱码: %v", err)
	}
}

// TestSupervisorFreshContextIsolation 覆盖专家协作从零模式：字段持久化、隔离项目 key/工作区、幂等性与禁用工具清单。
func TestSupervisorFreshContextIsolation(t *testing.T) {
	s, _, _, pg := workflowTestServer(t)
	conv, err := pg.CreateConversation("auto", "fresh-context", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = pg.Exec(`DELETE FROM conversation_project_keys WHERE conversation_id=$1`, conv.ID)
		_, _ = pg.Exec(`DELETE FROM conversations WHERE id=$1`, conv.ID)
	})
	mode := db.ConversationModeSupervisor
	fresh := true
	updated, err := pg.UpdateConversation(conv.ID, db.ConversationPatch{Mode: &mode, FreshContext: &fresh})
	if err != nil || updated == nil || !updated.FreshContext {
		t.Fatalf("fresh_context 应持久化为 true: %+v err=%v", updated, err)
	}
	if !supervisorFreshContext(updated) {
		t.Fatal("supervisor + fresh_context 应识别为从零模式")
	}
	key := s.ensureOrchestrationProject(updated, "针对目标IP：192.0.2.55进行全面渗透测试")
	wantKey := fmt.Sprintf("192.0.2.55#fresh-%d", conv.ID)
	if key != wantKey {
		t.Fatalf("从零模式项目 key = %q，期望 %q", key, wantKey)
	}
	if again := s.ensureOrchestrationProject(updated, "针对目标IP：192.0.2.55进行全面渗透测试"); again != wantKey {
		t.Fatalf("从零模式项目 key 应幂等，实际 %q", again)
	}

	// 非从零模式仍共享目标项目 key。
	conv2, err := pg.CreateConversation("auto", "shared-context", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = pg.Exec(`DELETE FROM conversation_project_keys WHERE conversation_id=$1`, conv2.ID)
		_, _ = pg.Exec(`DELETE FROM conversations WHERE id=$1`, conv2.ID)
	})
	finite := false
	updated2, err := pg.UpdateConversation(conv2.ID, db.ConversationPatch{Mode: &mode, FreshContext: &finite})
	if err != nil || updated2 == nil || updated2.FreshContext {
		t.Fatalf("fresh_context=false 应保持关闭: %+v err=%v", updated2, err)
	}
	if got := s.ensureOrchestrationProject(updated2, "针对目标IP：192.0.2.55进行全面渗透测试"); got != "192.0.2.55" {
		t.Fatalf("普通模式项目 key = %q，期望共享 192.0.2.55", got)
	}
	for _, tool := range []string{"list_project_workspace", "list_project_facts"} {
		for _, denied := range supervisorFreshDeniedTools {
			if denied == tool {
				t.Fatalf("从零模式只隔离项目 key/工作区，不应禁用 %s", tool)
			}
		}
	}
	for _, want := range []string{"list_tasks", "list_task_findings", "search_findings", "get_task_worker_trace"} {
		found := false
		for _, denied := range supervisorFreshDeniedTools {
			if denied == want {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("从零模式应禁用跨任务历史工具 %s", want)
		}
	}
}
