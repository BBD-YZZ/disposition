package server

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/BBD-YZZ/disposition/db"
	"github.com/BBD-YZZ/disposition/intercept"
)

// TestPlanStepRetryPolicyAndBlocked 覆盖步骤级失败重试配置、blocked 状态收敛与整体重跑保留。
func TestPlanStepRetryPolicyAndBlocked(t *testing.T) {
	t.Setenv("DISPOSITION_PLAN_STEP_RETRY", "")
	if got := (&Server{}).planStepRetryCount(); got != planDefaultStepRetry {
		t.Fatalf("默认重试次数应为 %d，实际 %d", planDefaultStepRetry, got)
	}
	t.Setenv("DISPOSITION_PLAN_STEP_RETRY", "9")
	if got := (&Server{}).planStepRetryCount(); got != planStepRetryHardMax {
		t.Fatalf("环境变量超上限应钳制为 %d，实际 %d", planStepRetryHardMax, got)
	}
	t.Setenv("DISPOSITION_PLAN_STEP_RETRY", "0")
	if got := (&Server{}).planStepRetryCount(); got != 0 {
		t.Fatalf("环境变量 0 应表示不重试，实际 %d", got)
	}
	t.Setenv("DISPOSITION_PLAN_STEP_RETRY", "")

	plan := &db.ConversationPlan{Steps: []db.ConversationPlanStep{
		{Idx: 1, Title: "侦察", Status: "completed"},
		{Idx: 2, Title: "验证", Status: "blocked", Error: "模型超时"},
		{Idx: 3, Title: "利用", Status: "pending"},
	}}
	if got := planBlockedStepSummary(plan); !strings.Contains(got, "第 2 步 验证") || !strings.Contains(got, "模型超时") {
		t.Fatalf("blocked 摘要不符: %q", got)
	}

	s, _, _, pg := workflowTestServer(t)
	conv, err := pg.CreateConversation("mainagent", "p2-blocked", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = pg.Exec(`DELETE FROM conversations WHERE id=$1`, conv.ID) })
	if err := pg.SetSetting("plan_execute_step_retry", "2"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = pg.Exec(`DELETE FROM settings WHERE key='plan_execute_step_retry'`) })
	if got := s.planStepRetryCount(); got != 2 {
		t.Fatalf("settings 重试次数应生效为 2，实际 %d", got)
	}
	p, err := pg.ReplacePlan(conv.ID, "目标", []db.PlanStepInput{
		{Title: "s1", Task: "t1"}, {Title: "s2", Task: "t2"}, {Title: "s3", Task: "t3"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := pg.SetPlanStepStatus(p.Steps[0].ID, "completed", "ok", ""); err != nil {
		t.Fatal(err)
	}
	if err := pg.SetPlanStepStatus(p.Steps[1].ID, "blocked", "半成品", "重试失败"); err != nil {
		t.Fatal(err)
	}
	if err := pg.DropPendingPlanSteps(p.ID); err != nil {
		t.Fatal(err)
	}
	p, err = pg.GetPlan(conv.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Steps) != 2 {
		t.Fatalf("提前收尾应保留 completed + blocked、删除 pending，实际 %+v", p.Steps)
	}
	var blocked *db.ConversationPlanStep
	for i := range p.Steps {
		if p.Steps[i].Status == "blocked" {
			blocked = &p.Steps[i]
		}
	}
	if blocked == nil || blocked.Error != "重试失败" || blocked.FinishedAt == nil {
		t.Fatalf("blocked 步骤记录不完整: %+v", blocked)
	}

	// blocked 步骤视为未完成：非 partial 阻断；partial 允许，但证据仍必须在本计划内。
	if _, err := pg.AppendConvActivity(conv.ID, db.Activity{Worker: "mainagent", Kind: "tool_result", ToolUseID: "p2-tool", Summary: "计划内证据"}); err != nil {
		t.Fatal(err)
	}
	if d := s.decidePlanFinalization(conv, p, "结论", false); d.Finalizable || d.CompletionReason != finalizeReasonPlanSteps {
		t.Fatalf("存在 blocked 步骤时非 partial 应阻断：%+v", d)
	}
	if d := s.decidePlanFinalization(conv, p, "结论", true); !d.Finalizable || d.CompletionReason != finalizeReasonVerifiedPart {
		t.Fatalf("partial 汇总应允许 blocked 步骤并标 verified_partial：%+v", d)
	}
}

// TestAttackChainEvidenceVerification 覆盖攻击链节点证据校验与共享引用解析逻辑。
func TestAttackChainEvidenceVerification(t *testing.T) {
	refs, toolIDs := parseEvidenceCitations("依据 activity:12、finding:7 与 tool_use_id: toolu_ok；另见 badaction:99")
	if len(refs) != 2 || refs[0].Kind != "activity" || refs[0].ID != 12 || refs[1].Kind != "finding" || refs[1].ID != 7 {
		t.Fatalf("显式引用解析不符: %+v", refs)
	}
	if len(toolIDs) != 1 || toolIDs[0] != "toolu_ok" {
		t.Fatalf("tool_use_id 解析不符: %+v", toolIDs)
	}
	resolver := evidenceCitationResolver{
		Activity: func(id int64) bool { return id == 12 },
		Finding:  func(id int64) bool { return id == 7 },
		ToolUse:  func(id string) bool { return id == "toolu_ok" },
	}
	if invalid := resolveInvalidEvidenceCitations("activity:12 finding:7 tool_use_id: toolu_ok", resolver); len(invalid) != 0 {
		t.Fatalf("真实引用不应判无效: %+v", invalid)
	}
	invalid := resolveInvalidEvidenceCitations("activity:13 finding:8 tool_use_id: toolu_fake", resolver)
	if len(invalid) != 3 {
		t.Fatalf("编造引用应全部检出: %+v", invalid)
	}

	synthetic := &attackChainReport{Nodes: []attackChainNode{
		{ID: "n1", Tool: "Bash", ToolUseID: "toolu_ok", ActivityIDs: []int64{1, 2}, Status: "verified",
			Summary: "输出正常", Evidence: "activity:12"},
		{ID: "n2", Tool: "Bash", ToolUseID: "toolu_fake", ActivityIDs: []int64{3, 4}, Status: "verified",
			Summary: "编造节点"},
		{ID: "n3", Tool: "report_finding", ToolUseID: "toolu_ok", ActivityIDs: []int64{5, 6}, Status: "verified",
			Summary: "漏洞结论", FindingID: 7, Evidence: "见 activity:99"},
		{ID: "n4", Tool: "finding_record", Status: "verified", FindingID: 7, Summary: "findings#7"},
	}}
	realActivity := map[int64]bool{1: true, 2: true, 3: true, 4: true, 5: true, 6: true}
	realTool := map[string]bool{"toolu_ok": true}
	realFinding := map[int64]bool{7: true}
	if got := verifyAttackChainEvidence(synthetic, resolver, realActivity, realTool, realFinding); got != 2 {
		t.Fatalf("应检出 2 个无效节点，实际 %d", got)
	}
	for _, n := range synthetic.Nodes {
		switch n.ID {
		case "n1", "n4":
			if !n.EvidenceVerified || n.Status != "verified" {
				t.Fatalf("真实节点 %s 应校验通过: %+v", n.ID, n)
			}
		case "n2", "n3":
			if n.EvidenceVerified || n.Status != "unverified" {
				t.Fatalf("无效节点 %s 应标 unverified: %+v", n.ID, n)
			}
		}
	}

	// 真实链路构建：真实 tool_use + tool_result 节点应通过证据校验。
	sv, _, _, pg := workflowTestServer(t)
	task, err := pg.CreateTaskWithOptions("p2 attackchain", "目标 192.0.2.10", db.TaskCreateOptions{Name: "p2 attackchain"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = pg.Exec(`DELETE FROM tasks WHERE id=$1`, task.ID) })
	exp := pg.Exploration(task.ExplorationID)
	if _, err := exp.AppendActivity(db.Activity{Worker: "worker", Kind: "tool_use", Tool: "Bash", ToolUseID: "toolu_p2_real",
		Summary: "nmap -sV 192.0.2.10", Detail: `{"command":"nmap -sV 192.0.2.10"}`}); err != nil {
		t.Fatal(err)
	}
	if _, err := exp.AppendActivity(db.Activity{Worker: "worker", Kind: "tool_result", Tool: "Bash", ToolUseID: "toolu_p2_real",
		Summary: "PORT 6379 open", Detail: "PORT 6379 open"}); err != nil {
		t.Fatal(err)
	}
	report, err := sv.buildAttackChain(task.ID, task.Name, task.Goal, 0, task.ExplorationID)
	if err != nil {
		t.Fatal(err)
	}
	if len(report.Nodes) != 1 || !report.Nodes[0].EvidenceVerified || report.Nodes[0].Status != "verified" {
		t.Fatalf("真实节点应通过证据校验: %+v", report.Nodes)
	}
	if !report.Summary.TraceValidated || report.Summary.VerifiedNodes != 1 || report.Summary.UnverifiedNodes != 0 {
		t.Fatalf("链路汇总校验计数不符: %+v", report.Summary)
	}
}

// TestHITLFallbackWithoutTaskBinding 覆盖无任务绑定时的会话级审批回退与显著告警。
func TestHITLFallbackWithoutTaskBinding(t *testing.T) {
	s, _, _, pg := workflowTestServer(t)
	conv, err := pg.CreateConversation("mainagent", "p2-hitl-fallback", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = pg.Exec(`DELETE FROM intercept_pending WHERE conversation_id=$1`, conv.ID)
		_, _ = pg.Exec(`DELETE FROM conversations WHERE id=$1`, conv.ID)
	})

	// 自动建任务失败/缺少目标时写显著告警，不静默。
	s.warnOrchestrationTaskFallback(conv, "测试原因")
	var warnCount int
	if err := pg.QueryRow(`SELECT COUNT(*) FROM conversation_activities
WHERE conversation_id=$1 AND kind='text' AND is_error=true AND summary LIKE '%回退到会话级归属%测试原因%'`, conv.ID).Scan(&warnCount); err != nil {
		t.Fatal(err)
	}
	if warnCount != 1 {
		t.Fatalf("应写入一条回退告警活动，实际 %d", warnCount)
	}
	mode := db.ConversationModePlanExecute
	if _, err := pg.UpdateConversation(conv.ID, db.ConversationPatch{Mode: &mode}); err != nil {
		t.Fatal(err)
	}

	// 未绑定任务时仍注入执行方与活动接收器（task_id 为空 = 会话级归属）。
	ic := intercept.New(pg)
	emitCh := make(chan db.Activity, 4)
	base, cancel := context.WithCancel(context.Background())
	defer cancel()
	ctx := intercept.WithConvID(base, conv.ID)
	ctx = s.orchestrationInterceptContext(ctx, conv, "主管执行 #1", func(a db.Activity) { emitCh <- a })
	if taskID, actor := intercept.TaskInfoFromContext(ctx); taskID != "" || actor != "主管执行 #1" {
		t.Fatalf("无任务回退上下文不符: taskID=%q actor=%q", taskID, actor)
	}
	done := make(chan bool, 1)
	go func() {
		done <- ic.HandleAsk(ctx, conv.ID, intercept.Decision{Action: "ask", Message: "无任务归属审批"}, "Bash", []byte(`{"command":"echo P2_HITL"}`))
	}()
	var act db.Activity
	select {
	case act = <-emitCh:
	case <-time.After(5 * time.Second):
		t.Fatal("等待审批活动超时")
	}
	var payload struct {
		PendingID int64 `json:"pending_id"`
	}
	if err := json.Unmarshal([]byte(act.Detail), &payload); err != nil || payload.PendingID == 0 {
		t.Fatalf("审批活动未携带 pending_id: %s err=%v", act.Detail, err)
	}
	var convID int64
	var taskID, agentName, status string
	if err := pg.QueryRow(`SELECT COALESCE(conversation_id,0), COALESCE(task_id,''), COALESCE(agent_name,''), status
FROM intercept_pending WHERE id=$1`, payload.PendingID).Scan(&convID, &taskID, &agentName, &status); err != nil {
		t.Fatal(err)
	}
	if convID != conv.ID || taskID != "" || agentName != "主管执行 #1" || status != "pending" {
		t.Fatalf("无任务审批应回退会话级归属: conv=%d task=%q agent=%q status=%q", convID, taskID, agentName, status)
	}
	if err := ic.Decide(payload.PendingID, true); err != nil {
		t.Fatal(err)
	}
	select {
	case allowed := <-done:
		if !allowed {
			t.Fatal("人工放行后 HandleAsk 应返回 true")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("人工放行后阻塞方未恢复")
	}
}
