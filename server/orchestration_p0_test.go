package server

import (
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/BBD-YZZ/disposition/db"
)

// TestDecisionUsageEmitAndBudget 覆盖决策类调用只落 decision_usage 计量行、且计入编排预算。
func TestDecisionUsageEmitAndBudget(t *testing.T) {
	pt := func(n int) *int { return &n }
	var got []db.Activity
	emit := decisionUsageEmit(func(a db.Activity) { got = append(got, a) }, "mainagent", "规划计划")
	if emit == nil {
		t.Fatal("决策 emit 不应为 nil")
	}
	emit(db.Activity{Kind: "text", Summary: "中间思考"})
	emit(db.Activity{Kind: "tool_use", Tool: "Read"})
	emit(db.Activity{Kind: "result", InputTokens: pt(60), OutputTokens: pt(10), CacheReadTokens: pt(20)})
	if len(got) != 1 {
		t.Fatalf("只应落一条 decision_usage，实际 %+v", got)
	}
	if got[0].Kind != activityKindDecisionUsage || got[0].Worker != "mainagent" || got[0].Detail != "" {
		t.Fatalf("decision_usage 字段异常: %+v", got[0])
	}
	if activityTokens(got[0]) != 50 {
		t.Fatalf("预算 token 应扣除缓存读取为 50，实际 %d", activityTokens(got[0]))
	}

	var budgeted []db.Activity
	cancelled := 0
	wrap, usage := budgetedEmitWithUsage(func(a db.Activity) { budgeted = append(budgeted, a) }, 100, func(error) { cancelled++ })
	wrap(db.Activity{Kind: activityKindDecisionUsage, InputTokens: pt(60), OutputTokens: pt(10)})
	if usage() != 70 || cancelled != 0 {
		t.Fatalf("decision_usage 应计入预算：usage=%d cancelled=%d", usage(), cancelled)
	}
	wrap(db.Activity{Kind: activityKindDecisionUsage, InputTokens: pt(50)})
	if usage() != 120 || cancelled != 1 {
		t.Fatalf("决策调用超预算应触发取消：usage=%d cancelled=%d", usage(), cancelled)
	}
	if isTokenAccountedActivity(activityKindFinalization) {
		t.Fatal("finalization 审计行不应计入 token 预算")
	}
}

// TestPlanNoRunOutcome 覆盖计划无步骤可执行时的收敛判断（防止重跑/无 pending 永久卡 running）。
func TestPlanNoRunOutcome(t *testing.T) {
	cases := []struct {
		name      string
		plan      *db.ConversationPlan
		summarize bool
		reason    string
	}{
		{"nil", nil, false, "计划没有可执行步骤"},
		{"empty", &db.ConversationPlan{}, false, "计划没有可执行步骤"},
		{"only_pending", &db.ConversationPlan{Steps: []db.ConversationPlanStep{{Status: "pending"}}}, false, "计划没有可执行步骤"},
		{"all_completed", &db.ConversationPlan{Steps: []db.ConversationPlanStep{{Status: "completed"}}}, true, ""},
		{"completed_with_pending", &db.ConversationPlan{Steps: []db.ConversationPlanStep{{Status: "completed"}, {Status: "pending"}}}, true, ""},
	}
	for _, tc := range cases {
		summarize, reason := planNoRunOutcome(tc.plan)
		if summarize != tc.summarize || reason != tc.reason {
			t.Fatalf("%s: got (%v,%q) want (%v,%q)", tc.name, summarize, reason, tc.summarize, tc.reason)
		}
	}
}

// TestFinalizationGateEvidenceBoundary 覆盖统一 Finalization Gate 的时间边界与 plan/supervisor 共用。
func TestFinalizationGateEvidenceBoundary(t *testing.T) {
	s, h, token, pg := workflowTestServer(t)
	conv, err := pg.CreateConversation("mainagent", "p0-finalization", nil)
	if err != nil {
		t.Fatalf("create conversation: %v", err)
	}
	t.Cleanup(func() { _, _ = pg.Exec(`DELETE FROM conversations WHERE id=$1`, conv.ID) })

	since := time.Now()
	oldID, err := pg.AppendConvActivity(conv.ID, db.Activity{Worker: "mainagent", Kind: "tool_use", ToolUseID: "old", Summary: "旧工具"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pg.Exec(`UPDATE conversation_activities SET created_at = now() - interval '1 hour' WHERE id=$1`, oldID); err != nil {
		t.Fatal(err)
	}
	// 上一轮工具记录不能当本轮证据。
	oldDecision := s.decideSupervisorFinalization(conv, "已完成结论", since, true)
	if oldDecision.Finalizable || oldDecision.CompletionReason != finalizeReasonMissingEvidence {
		t.Fatalf("旧证据不应通过：%+v", oldDecision)
	}
	newID, err := pg.AppendConvActivity(conv.ID, db.Activity{Worker: "mainagent", Kind: "tool_result", ToolUseID: "new", Summary: "新工具结果"})
	if err != nil {
		t.Fatal(err)
	}
	okDecision := s.decideSupervisorFinalization(conv, "已完成结论", since, true)
	if !okDecision.Finalizable || !okDecision.Finalized || !okDecision.EvidenceVerified {
		t.Fatalf("本轮新证据应通过：%+v", okDecision)
	}
	foundRef := false
	for _, ref := range okDecision.EvidenceRefs {
		if strings.Contains(ref, "activity:") {
			foundRef = true
		}
	}
	if !foundRef {
		t.Fatalf("应返回证据引用（新活动 id=%d）：%+v", newID, okDecision.EvidenceRefs)
	}
	// 上一轮遗留 running 子 Agent 不应卡住本轮；本轮新 running 才阻断。
	oldSub, err := pg.CreateSubAgent(conv.ID, "verify", "旧子任务")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pg.Exec(`UPDATE conversation_subagents SET started_at = now() - interval '1 hour' WHERE id=$1`, oldSub); err != nil {
		t.Fatal(err)
	}
	if d := s.decideSupervisorFinalization(conv, "已完成结论", since, true); !d.Finalizable {
		t.Fatalf("旧 running 子 Agent 不应阻断本轮：%+v", d)
	}
	curSub, err := pg.CreateSubAgent(conv.ID, "verify", "本轮子任务")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.FinishSubAgent(curSub, "completed", "", "") })
	pendingDecision := s.decideSupervisorFinalization(conv, "已完成结论", since, true)
	if pendingDecision.Finalizable || pendingDecision.CompletionReason != finalizeReasonSubagents ||
		len(pendingDecision.PendingSubagentIDs) != 1 || pendingDecision.PendingSubagentIDs[0] != curSub {
		t.Fatalf("本轮 running 子 Agent 应阻断：%+v", pendingDecision)
	}
	_ = pg.FinishSubAgent(curSub, "completed", "ok", "")

	// plan_execute：旧活动不能作为新计划的证据；pending 步骤按 allowPartial 决定是否阻断。
	plan, err := pg.ReplacePlan(conv.ID, "目标", []db.PlanStepInput{{Title: "s1", Task: "t1"}})
	if err != nil {
		t.Fatal(err)
	}
	if err := pg.SetPlanStepStatus(plan.Steps[0].ID, "completed", "ok", ""); err != nil {
		t.Fatal(err)
	}
	plan, _ = pg.GetPlan(conv.ID)
	if d := s.decidePlanFinalization(conv, plan, "结论", false); d.Finalizable || d.CompletionReason != finalizeReasonMissingEvidence {
		// 上述活动都创建在 plan 之前，按计划时间边界应被排除。
		t.Fatalf("旧活动不应满足新计划证据：%+v", d)
	}
	_ = newID
	afterPlanID, err := pg.AppendConvActivity(conv.ID, db.Activity{Worker: "mainagent", Kind: "tool_result", ToolUseID: "plan-new", Summary: "计划内工具结果"})
	if err != nil {
		t.Fatal(err)
	}
	_ = afterPlanID
	if d := s.decidePlanFinalization(conv, plan, "结论", false); !d.Finalizable || d.CompletionReason != finalizeReasonVerified {
		t.Fatalf("计划内新证据应通过：%+v", d)
	}

	// 新建一个已完成一步 + 仍 pending 一步的计划：非 partial 阻断；partial 允许但证据仍需在本计划内。
	plan2, err := pg.ReplacePlan(conv.ID, "目标2", []db.PlanStepInput{{Title: "s2", Task: "t2"}, {Title: "s3", Task: "t3"}})
	if err != nil {
		t.Fatal(err)
	}
	if err := pg.SetPlanStepStatus(plan2.Steps[0].ID, "completed", "ok", ""); err != nil {
		t.Fatal(err)
	}
	plan2, err = pg.GetPlan(conv.ID)
	if err != nil {
		t.Fatal(err)
	}
	blocked := s.decidePlanFinalization(conv, plan2, "结论", false)
	if blocked.Finalizable || blocked.CompletionReason != finalizeReasonPlanSteps || len(blocked.PendingStepIDs) != 1 {
		t.Fatalf("pending 步骤应阻断非 partial 汇总：%+v", blocked)
	}
	// plan2 没有本轮证据（旧活动都在 plan2 之前），即使 partial 也缺证据。
	partialBlocked := s.decidePlanFinalization(conv, plan2, "结论", true)
	if partialBlocked.Finalizable || partialBlocked.CompletionReason != finalizeReasonMissingEvidence {
		t.Fatalf("partial 汇总仍要求本计划内证据：%+v", partialBlocked)
	}
	if _, err := pg.AppendConvActivity(conv.ID, db.Activity{Worker: "mainagent", Kind: "tool_use", ToolUseID: "plan2-new", Summary: "计划2工具"}); err != nil {
		t.Fatal(err)
	}
	partialOK := s.decidePlanFinalization(conv, plan2, "结论", true)
	if !partialOK.Finalizable || partialOK.CompletionReason != finalizeReasonVerifiedPart {
		t.Fatalf("partial 汇总有本轮证据应通过：%+v", partialOK)
	}

	// 决策用量进入会话 token 汇总。
	pt := func(n int) *int { return &n }
	if _, err := pg.AppendConvActivity(conv.ID, db.Activity{Worker: "mainagent", Kind: "result", InputTokens: pt(137), OutputTokens: pt(17)}); err != nil {
		t.Fatal(err)
	}
	if _, err := pg.AppendConvActivity(conv.ID, db.Activity{Worker: "mainagent", Kind: activityKindDecisionUsage, InputTokens: pt(43), OutputTokens: pt(7)}); err != nil {
		t.Fatal(err)
	}
	sums, err := pg.ConversationTokenSummaries()
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, sum := range sums {
		if sum.LLMProfileID == nil && sum.InputTokens == 180 && sum.OutputTokens == 24 {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("会话 token 汇总应包含 decision_usage（期望 180/24）：%+v", sums)
	}

	// 空计划重跑必须明确拒绝，不能置 running 后悬空。
	emptyConv, err := pg.CreateConversation("mainagent", "p0-empty-plan", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = pg.Exec(`DELETE FROM conversations WHERE id=$1`, emptyConv.ID) })
	if _, err := pg.ReplacePlan(emptyConv.ID, "空计划", nil); err != nil {
		t.Fatal(err)
	}
	code, body := workflowHTTP(t, h, token, http.MethodPost, "/api/conversations/"+strconv.FormatInt(emptyConv.ID, 10)+"/plan/retry", nil)
	if code != http.StatusConflict || !strings.Contains(string(body), "没有可执行步骤") {
		t.Fatalf("空计划重跑应 409：code=%d body=%s", code, body)
	}
}
