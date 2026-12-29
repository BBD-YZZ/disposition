package server

import (
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/BBD-YZZ/disposition/db"
)

// TestBuiltinRoleMinimalPermissions 覆盖内置角色最小权限（denied_tools）与自定义角色 denied_tools 持久化/回显。
func TestBuiltinRoleMinimalPermissions(t *testing.T) {
	hasTool := func(list []string, name string) bool {
		for _, it := range list {
			if it == name {
				return true
			}
		}
		return false
	}
	roles := builtinOrchestrationRoles()
	checks := []struct {
		role   string
		denied []string
	}{
		{"recon", []string{"Write", "Edit", "report_finding", "record_fact", "insert_assets"}},
		{"verify", []string{"Write", "Edit", "record_fact", "insert_assets"}},
		{"exploit", []string{"update_finding_report", "insert_assets"}},
		{"summary", []string{"update_finding_report", "Write", "Edit", "Bash", "report_finding"}},
	}
	for _, c := range checks {
		r := roles[c.role]
		for _, tool := range c.denied {
			if !hasTool(r.DeniedTools, tool) {
				t.Fatalf("内置角色 %s 应禁止 %s，实际 denied=%v", c.role, tool, r.DeniedTools)
			}
		}
	}

	s, h, token, pg := workflowTestServer(t)
	key := "p1audit"
	t.Cleanup(func() { _, _ = pg.Exec(`DELETE FROM orchestration_roles WHERE key=$1`, key) })
	code, body := workflowHTTP(t, h, token, http.MethodPost, "/api/orchestration/roles", map[string]any{
		"key": key, "label": "审计", "prompt": "只读审计", "allowed_tools": []string{"Read", "Bash"},
		"denied_tools": []string{"Write", "Bash"}, "enabled": true,
	})
	if code != http.StatusOK {
		t.Fatalf("创建自定义角色失败：code=%d body=%s", code, body)
	}
	role, ok := s.orchestrationRole(key)
	if !ok {
		t.Fatal("自定义角色应可读取")
	}
	if !hasTool(role.DeniedTools, "Write") || !hasTool(role.DeniedTools, "Bash") {
		t.Fatalf("自定义角色 denied_tools 未持久化：%+v", role.DeniedTools)
	}
	code, body = workflowHTTP(t, h, token, http.MethodGet, "/api/orchestration/roles", nil)
	if code != http.StatusOK || !strings.Contains(string(body), `"denied_tools":["Write","Bash"]`) {
		t.Fatalf("角色列表应回显 denied_tools：code=%d body=%s", code, body)
	}
}

// TestSupervisorTurnSeqDB 覆盖 turn_seq 分配、按轮读取与续派前收口 running 记录。
func TestSupervisorTurnSeqDB(t *testing.T) {
	_, _, _, pg := workflowTestServer(t)
	conv, err := pg.CreateConversation("mainagent", "p1-turnseq", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = pg.Exec(`DELETE FROM conversations WHERE id=$1`, conv.ID) })

	if n, err := pg.NextSubAgentTurnSeq(conv.ID); err != nil || n != 1 {
		t.Fatalf("首轮 turn_seq 应为 1：n=%d err=%v", n, err)
	}
	if n, err := pg.LatestSubAgentTurnSeq(conv.ID); err != nil || n != 0 {
		t.Fatalf("无派发记录时 LatestSubAgentTurnSeq 应为 0：n=%d err=%v", n, err)
	}
	doneID, err := pg.CreateSubAgentTurn(conv.ID, 1, "recon", "扫描 10.0.0.5")
	if err != nil {
		t.Fatal(err)
	}
	if err := pg.FinishSubAgent(doneID, "completed", "结果 OK", ""); err != nil {
		t.Fatal(err)
	}
	runID, err := pg.CreateSubAgentTurn(conv.ID, 1, "verify", "复核 6379")
	if err != nil {
		t.Fatal(err)
	}
	if n, err := pg.NextSubAgentTurnSeq(conv.ID); err != nil || n != 2 {
		t.Fatalf("下一轮 turn_seq 应为 2：n=%d err=%v", n, err)
	}
	if n, err := pg.LatestSubAgentTurnSeq(conv.ID); err != nil || n != 1 {
		t.Fatalf("LatestSubAgentTurnSeq 应为 1：n=%d err=%v", n, err)
	}
	rows, err := pg.ListSubAgentsByTurn(conv.ID, 1)
	if err != nil || len(rows) != 2 {
		t.Fatalf("按轮读取派发记录失败：len=%d err=%v", len(rows), err)
	}
	// 续派前把遗留 running 收口为 stopped；已完成记录不受影响。
	if err := pg.StopRunningSubAgents(conv.ID, 1); err != nil {
		t.Fatal(err)
	}
	rows, err = pg.ListSubAgentsByTurn(conv.ID, 1)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range rows {
		if r.ID == runID && r.Status != "stopped" {
			t.Fatalf("遗留 running 应收口为 stopped：%+v", r)
		}
		if r.ID == doneID && r.Status != "completed" {
			t.Fatalf("已完成记录不应被改写：%+v", r)
		}
	}

	// 续派状态重建：只有 completed 进入去重集合与工作记录已完成条目。
	history, delegated, completedTasks, checkpointDone := rebuildSupervisorResumeState(rows)
	if delegated != 2 {
		t.Fatalf("已用派发次数应为 2，实际 %d", delegated)
	}
	if !strings.Contains(history.String(), "（历史派发）") || !strings.Contains(history.String(), "结果 OK") {
		t.Fatalf("历史文本应包含历史派发结果：%s", history.String())
	}
	if !completedTasks[supervisorTaskFingerprint("recon", "扫描 10.0.0.5")] {
		t.Fatalf("已完成任务应进入去重集合：%+v", completedTasks)
	}
	if completedTasks[supervisorTaskFingerprint("verify", "复核 6379")] {
		t.Fatalf("未完成派发不应进入去重集合：%+v", completedTasks)
	}
	if len(checkpointDone) != 1 || !strings.Contains(checkpointDone[0], "recon") {
		t.Fatalf("工作记录应只包含已完成派发：%+v", checkpointDone)
	}
}

// TestSupervisorFingerprintDeadlineAndDedup 覆盖派发指纹归一化、去重集合与协作总时长上下限。
func TestSupervisorFingerprintDeadlineAndDedup(t *testing.T) {
	a := supervisorTaskFingerprint("Recon", " 列目录 \n 并 输出 ")
	b := supervisorTaskFingerprint("recon", "列目录 并 输出")
	if a != b {
		t.Fatalf("指纹应折叠空白并归一化大小写：%q != %q", a, b)
	}
	if a == supervisorTaskFingerprint("verify", "列目录 并 输出") {
		t.Fatal("不同角色指纹不应相同")
	}
	completed := map[string]bool{}
	results := []supervisorSubResult{
		{Role: "recon", Task: "列出目录", N: 1},
		{Role: "verify", Task: "复核", N: 2, Err: fmt.Errorf("超时")},
	}
	recordCompletedSubTasks(completed, results)
	if !completed[supervisorTaskFingerprint("recon", "列出目录")] {
		t.Fatal("成功结果应加入去重集合")
	}
	if completed[supervisorTaskFingerprint("verify", "复核")] {
		t.Fatal("失败结果不应加入去重集合")
	}
	if !supervisorRunDeadline(0).IsZero() {
		t.Fatal("未设置单次时长时不应有额外 deadline")
	}
	dl := supervisorRunDeadline(2 * time.Second)
	if d := time.Until(dl); d < 9*time.Minute || d > 11*time.Minute {
		t.Fatalf("极短单次时长应触发 10 分钟下限，实际剩余 %v", d)
	}
	dl = supervisorRunDeadline(2 * time.Hour)
	if d := time.Until(dl); d > 3*time.Hour+time.Minute {
		t.Fatalf("总时长应按 3 小时封顶，实际剩余 %v", d)
	}
}

// TestOrchestrationCheckpoint 覆盖分步工作记录：范围过滤、来源区分、长度上限与废弃写保护。
func TestOrchestrationCheckpoint(t *testing.T) {
	s, _, _, pg := workflowTestServer(t)
	conv, err := pg.CreateConversation("mainagent", "p1-checkpoint", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = pg.Exec(`DELETE FROM conversations WHERE id=$1`, conv.ID) })
	mode := db.ConversationModePlanExecute
	if _, err := pg.UpdateConversation(conv.ID, db.ConversationPatch{Mode: &mode}); err != nil {
		t.Fatal(err)
	}
	conv, err = pg.GetConversation(conv.ID)
	if err != nil || conv == nil {
		t.Fatalf("刷新会话失败：%v", err)
	}
	proj := "p1-checkpoint-proj"
	t.Cleanup(func() { _, _ = pg.Exec(`DELETE FROM project_facts WHERE project_key=$1`, proj) })
	t.Cleanup(func() { _, _ = pg.Exec(`DELETE FROM conversation_project_keys WHERE conversation_id=$1`, conv.ID) })

	// 未绑定项目 key 时不写（范围过滤）。
	s.recordOrchestrationCheckpoint(conv, orchestrationCheckpoint{Goal: "g", Completed: []string{"a"}})
	if f, err := pg.GetProjectFact(proj, checkpointKey(conv.ID)); err != nil || f != nil {
		t.Fatalf("未绑定项目不应写入：fact=%+v err=%v", f, err)
	}
	if err := pg.SetConversationProjectKey(conv.ID, proj); err != nil {
		t.Fatal(err)
	}
	s.recordOrchestrationCheckpoint(conv, orchestrationCheckpoint{
		Goal:      "对 10.0.0.5 做只读检查",
		Completed: []string{"第 1 步 侦察（completed）"},
		Evidence:  []string{"activity:12"},
		Pending:   []string{"第 2 步 验证（pending）"},
	})
	f, err := pg.GetProjectFact(proj, checkpointKey(conv.ID))
	if err != nil || f == nil {
		t.Fatalf("工作记录写入失败：fact=%+v err=%v", f, err)
	}
	for _, want := range []string{"自动整理", "非独立验证事实", "不构成用户授权", "对 10.0.0.5 做只读检查", "第 1 步 侦察", "activity:12", "第 2 步 验证"} {
		if !strings.Contains(f.Body, want) {
			t.Fatalf("工作记录正文缺少 %q：%s", want, f.Body)
		}
	}
	if f.Confidence != "tentative" || f.SourceConversation != conv.ID || f.Category != "note" {
		t.Fatalf("工作记录来源/置信度异常：%+v", f)
	}

	// 超长内容必须被限制在正文上限内。
	long := strings.Repeat("长", 3000)
	s.recordOrchestrationCheckpoint(conv, orchestrationCheckpoint{Goal: long, Completed: []string{long}, Pending: []string{long}})
	f, err = pg.GetProjectFact(proj, checkpointKey(conv.ID))
	if err != nil || f == nil {
		t.Fatal(err)
	}
	if n := len([]rune(f.Body)); n > checkpointBodyRunes {
		t.Fatalf("工作记录正文应限制在 %d 字内，实际 %d", checkpointBodyRunes, n)
	}

	// 已废弃记录不自动复活。
	if ok, err := pg.DeprecateProjectFact(proj, checkpointKey(conv.ID)); err != nil || !ok {
		t.Fatalf("废弃工作记录失败：ok=%v err=%v", ok, err)
	}
	deprecatedBody := f.Body
	s.recordOrchestrationCheckpoint(conv, orchestrationCheckpoint{Goal: "不应写入的新目标", Completed: []string{"x"}})
	f, err = pg.GetProjectFact(proj, checkpointKey(conv.ID))
	if err != nil || f == nil {
		t.Fatal(err)
	}
	if !strings.EqualFold(f.Confidence, "deprecated") || f.Body != deprecatedBody {
		t.Fatalf("已废弃工作记录不应被自动改写：%+v", f)
	}

	// 单兵会话即使绑定了项目也不写工作记录（单兵零污染）。
	single, err := pg.CreateConversation("mainagent", "p1-checkpoint-single", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = pg.Exec(`DELETE FROM conversations WHERE id=$1`, single.ID) })
	t.Cleanup(func() { _, _ = pg.Exec(`DELETE FROM conversation_project_keys WHERE conversation_id=$1`, single.ID) })
	_ = pg.SetConversationProjectKey(single.ID, proj)
	s.recordOrchestrationCheckpoint(single, orchestrationCheckpoint{Goal: "x", Completed: []string{"y"}})
	if f, err := pg.GetProjectFact(proj, checkpointKey(single.ID)); err != nil || f != nil {
		t.Fatalf("single 会话不应写工作记录：fact=%+v err=%v", f, err)
	}
}

// TestFinalizationCitationValidation 覆盖结论→证据引用校验、未验证标注与候选结果缓冲落地。
func TestFinalizationCitationValidation(t *testing.T) {
	s, _, _, pg := workflowTestServer(t)
	conv, err := pg.CreateConversation("mainagent", "p1-citation", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = pg.Exec(`DELETE FROM conversations WHERE id=$1`, conv.ID) })

	since := time.Now()
	toolID, err := pg.AppendConvActivity(conv.ID, db.Activity{Worker: "mainagent", Kind: "tool_use", Tool: "Bash", ToolUseID: "toolu_real_1", Summary: "真实调用"})
	if err != nil {
		t.Fatal(err)
	}
	okAnswer := fmt.Sprintf("结论：activity:%d，依据 tool_use_id: toolu_real_1", toolID)
	d := s.decideSupervisorFinalization(conv, okAnswer, since, true)
	if !d.Finalizable || !d.CitationChecked || len(d.InvalidCitations) != 0 {
		t.Fatalf("真实引用不应被判无效：%+v", d)
	}
	badAnswer := "结论：activity:99999999，依据 tool_use_id: toolu_fake_1"
	d = s.decideSupervisorFinalization(conv, badAnswer, since, true)
	if !d.Finalizable || !d.CitationChecked || len(d.InvalidCitations) != 2 {
		t.Fatalf("编造引用应被检出（不阻断但标注）：%+v", d)
	}
	// 时间边界：本轮之前存在的工具调用引用同样无效。
	oldID, err := pg.AppendConvActivity(conv.ID, db.Activity{Worker: "mainagent", Kind: "tool_result", ToolUseID: "toolu_old_1", Summary: "旧调用"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pg.Exec(`UPDATE conversation_activities SET created_at = now() - interval '1 hour' WHERE id=$1`, oldID); err != nil {
		t.Fatal(err)
	}
	oldDecision := s.decideSupervisorFinalization(conv, "tool_use_id: toolu_old_1", since, true)
	if len(oldDecision.InvalidCitations) != 1 || oldDecision.InvalidCitations[0] != "tool_use_id:toolu_old_1" {
		t.Fatalf("边界外的工具引用应判无效：%+v", oldDecision.InvalidCitations)
	}
	annotated := annotateInvalidCitations(badAnswer, d.InvalidCitations)
	if !strings.Contains(annotated, "【未验证】") || !strings.Contains(annotated, "activity:99999999") ||
		!strings.Contains(annotated, "tool_use_id:toolu_fake_1") {
		t.Fatalf("未验证标注内容异常：%s", annotated)
	}

	// 候选结果先暂存，校验标注后再落地，token 字段不丢。
	pt := func(n int) *int { return &n }
	var got []db.Activity
	buf := newBufferedResultEmit(func(a db.Activity) { got = append(got, a) })
	buf.Emit(db.Activity{Kind: "text", Summary: "思考"})
	buf.Emit(db.Activity{Kind: "result", Summary: "原候选", Detail: badAnswer, InputTokens: pt(11), OutputTokens: pt(3)})
	if len(got) != 1 || got[0].Kind != "text" {
		t.Fatalf("非 result 活动应原样透传：%+v", got)
	}
	buf.Flush(func(s string) string { return annotateInvalidCitations(s, d.InvalidCitations) })
	if len(got) != 2 || got[1].Kind != "result" {
		t.Fatalf("Flush 应落地暂存的 result：%+v", got)
	}
	if !strings.Contains(got[1].Detail, "【未验证】") || got[1].Summary == "" {
		t.Fatalf("落地结果应带上未验证标注：%+v", got[1])
	}
	if got[1].InputTokens == nil || *got[1].InputTokens != 11 || got[1].OutputTokens == nil || *got[1].OutputTokens != 3 {
		t.Fatalf("落地结果应保留 token 字段：%+v", got[1])
	}
}

// TestRetrySubAgentsEndpointValidation 覆盖续派接口的边界校验（单兵拒绝 / 无记录 / 无用户目标）。
func TestRetrySubAgentsEndpointValidation(t *testing.T) {
	_, h, token, pg := workflowTestServer(t)
	single, err := pg.CreateConversation("mainagent", "p1-retry-single", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = pg.Exec(`DELETE FROM conversations WHERE id=$1`, single.ID) })
	code, body := workflowHTTP(t, h, token, http.MethodPost, "/api/conversations/"+strconv.FormatInt(single.ID, 10)+"/subagents/retry", nil)
	if code != http.StatusConflict || !strings.Contains(string(body), "仅专家协作") {
		t.Fatalf("单兵会话应拒绝续派：code=%d body=%s", code, body)
	}

	sup, err := pg.CreateConversation("mainagent", "p1-retry-sup", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = pg.Exec(`DELETE FROM conversations WHERE id=$1`, sup.ID) })
	mode := db.ConversationModeSupervisor
	if _, err := pg.UpdateConversation(sup.ID, db.ConversationPatch{Mode: &mode}); err != nil {
		t.Fatal(err)
	}
	code, body = workflowHTTP(t, h, token, http.MethodPost, "/api/conversations/"+strconv.FormatInt(sup.ID, 10)+"/subagents/retry", nil)
	if code != http.StatusNotFound || !strings.Contains(string(body), "可续派") {
		t.Fatalf("无派发记录应 404：code=%d body=%s", code, body)
	}
	subID, err := pg.CreateSubAgentTurn(sup.ID, 1, "recon", "扫描 10.0.0.5")
	if err != nil {
		t.Fatal(err)
	}
	if err := pg.FinishSubAgent(subID, "completed", "ok", ""); err != nil {
		t.Fatal(err)
	}
	code, body = workflowHTTP(t, h, token, http.MethodPost, "/api/conversations/"+strconv.FormatInt(sup.ID, 10)+"/subagents/retry", nil)
	if code != http.StatusConflict || !strings.Contains(string(body), "用户目标") {
		t.Fatalf("无用户消息应 409：code=%d body=%s", code, body)
	}
}
