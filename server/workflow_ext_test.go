package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	actool "github.com/Autumn-27/norma/tool"
	"github.com/BBD-YZZ/disposition/agent"
	"github.com/BBD-YZZ/disposition/db"
	"github.com/BBD-YZZ/disposition/notify"
	"github.com/BBD-YZZ/disposition/workflow"
)

func cleanupWorkflowRows(t *testing.T, d *db.DB, wfID int64) {
	t.Helper()
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM intercept_pending WHERE workflow_run_id IN (SELECT id FROM workflow_runs WHERE workflow_id=$1)`, wfID)
		_, _ = d.Exec(`DELETE FROM notification_events WHERE snapshot->>'workflow_run_id' IN (SELECT id FROM workflow_runs WHERE workflow_id=$1)`, wfID)
		_, _ = d.Exec(`DELETE FROM workflows WHERE id=$1`, wfID)
	})
}

// TestWorkflowHitlGlobalApprovalAndNotification 校验工作流 HITL 已对接全局审批中心与通知事件：
// 待审批记录可按 workflow_run_id 查到、通知事件带工作流信息、从全局审批入口裁决后运行继续完成。
func TestWorkflowHitlGlobalApprovalAndNotification(t *testing.T) {
	_, h, token, d := workflowTestServer(t)

	code, body := workflowHTTP(t, h, token, http.MethodPost, "/api/workflows", map[string]any{
		"name": "全局审批测试", "graph": workflowHitlGraph(),
	})
	if code != 200 {
		t.Fatalf("创建工作流失败: %d %s", code, body)
	}
	var wf db.Workflow
	if err := json.Unmarshal(body, &wf); err != nil {
		t.Fatal(err)
	}
	cleanupWorkflowRows(t, d, wf.ID)

	code, body = workflowHTTP(t, h, token, http.MethodPost, fmt.Sprintf("/api/workflows/%d/runs", wf.ID), map[string]any{"message": "等待全局审批"})
	if code != 202 {
		t.Fatalf("启动运行失败: %d %s", code, body)
	}
	var started struct {
		RunID string `json:"run_id"`
	}
	if err := json.Unmarshal(body, &started); err != nil || started.RunID == "" {
		t.Fatalf("缺少 run_id: %s", body)
	}
	run := waitWorkflowRun(t, h, token, started.RunID, 15*time.Second, func(r *db.WorkflowRun) bool {
		return r.Status == "awaiting_hitl"
	})
	var pending workflow.PendingHitl
	if err := json.Unmarshal(run.PendingHitl, &pending); err != nil || pending.PendingID <= 0 {
		t.Fatalf("pending_hitl 缺少 pending_id: %s (%v)", run.PendingHitl, err)
	}

	var toolName, status, wfRunID string
	if err := d.QueryRow(`SELECT tool_name, status, COALESCE(workflow_run_id,'') FROM intercept_pending WHERE id=$1`, pending.PendingID).
		Scan(&toolName, &status, &wfRunID); err != nil {
		t.Fatalf("未在全局审批中心找到工作流审批记录: %v", err)
	}
	if toolName != "workflow_hitl" || status != "pending" || wfRunID != started.RunID {
		t.Fatalf("审批记录归属不符: tool=%q status=%q run=%q", toolName, status, wfRunID)
	}

	var snapRaw []byte
	if err := d.QueryRow(`SELECT snapshot FROM notification_events WHERE kind=$1 AND snapshot->>'workflow_run_id'=$2 ORDER BY id DESC LIMIT 1`,
		notify.EventWorkflowHitl, started.RunID).Scan(&snapRaw); err != nil {
		t.Fatalf("未写入工作流待审批通知事件: %v", err)
	}
	if !strings.Contains(string(snapRaw), "全局审批测试") || !strings.Contains(string(snapRaw), "workflow_pending_id") {
		t.Fatalf("通知事件快照缺少工作流信息: %s", snapRaw)
	}

	// 全局待审批列表应包含该记录。
	code, body = workflowHTTP(t, h, token, http.MethodGet, "/api/intercept/pending", nil)
	if code != 200 || !strings.Contains(string(body), fmt.Sprintf(`"id":%d`, pending.PendingID)) {
		t.Fatalf("全局待审批列表未包含工作流审批: %d %s", code, body)
	}

	// 从全局审批入口放行，工作流运行应被唤醒并完成。
	code, body = workflowHTTP(t, h, token, http.MethodPost, fmt.Sprintf("/api/intercept/pending/%d/decide", pending.PendingID), map[string]any{"decision": "allowed"})
	if code != 200 {
		t.Fatalf("全局审批放行失败: %d %s", code, body)
	}
	run = waitWorkflowRun(t, h, token, started.RunID, 20*time.Second, func(r *db.WorkflowRun) bool {
		return r.Status != "running" && r.Status != "awaiting_hitl"
	})
	if run.Status != "completed" {
		t.Fatalf("全局审批放行后应完成，实际 %s（%s）", run.Status, run.Error)
	}
	if err := d.QueryRow(`SELECT status FROM intercept_pending WHERE id=$1`, pending.PendingID).Scan(&status); err != nil || status != "allowed" {
		t.Fatalf("审批记录状态应为 allowed，实际 %q (%v)", status, err)
	}
}

// TestWorkflowToolOptionsAndCustomTool 校验工具节点支持自定义工具：选项清单按智能体列出工具，
// 运行工具节点时经统一工具装配调用自定义工具并把输出写入变量池。
func TestWorkflowToolOptionsAndCustomTool(t *testing.T) {
	s, h, token, d := workflowTestServer(t)

	oldAugment := agent.ToolAugment
	agent.ToolAugment = func(_ context.Context, _ string) ([]actool.CoreTool, agent.DeferredInfo, func()) {
		custom, _ := s.customTools()
		return custom, agent.DeferredInfo{}, nil
	}
	t.Cleanup(func() { agent.ToolAugment = oldAugment })

	const key = "wf_custom_echo_test"
	code, body := workflowHTTP(t, h, token, http.MethodPost, "/api/tools/custom", map[string]any{
		"key":         key,
		"description": "工作流测试用自定义工具：echo 参数",
		"agents":      []string{"auto"},
		"enabled":     true,
		"kind":        "command",
		"exec":        map[string]any{"command": "echo {args}"},
	})
	if code != 200 {
		t.Fatalf("创建自定义工具失败: %d %s", code, body)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM tools WHERE key=$1`, key) })

	code, body = workflowHTTP(t, h, token, http.MethodGet, "/api/workflows/tool-options?agent_key=auto", nil)
	if code != 200 {
		t.Fatalf("工具选项接口失败: %d %s", code, body)
	}
	var opts struct {
		Tools []workflowToolOption `json:"tools"`
	}
	if err := json.Unmarshal(body, &opts); err != nil {
		t.Fatal(err)
	}
	foundCustom, foundBash := false, false
	for _, o := range opts.Tools {
		if o.Name == key && o.Source == "自定义" {
			foundCustom = true
		}
		if o.Name == "Bash" && o.Source == "内置" {
			foundBash = true
		}
	}
	if !foundCustom || !foundBash {
		t.Fatalf("工具选项应同时包含自定义工具与内置工具: %+v", opts.Tools)
	}

	graph := workflow.Graph{
		Nodes: []workflow.Node{
			{ID: "start_1", Type: workflow.NodeStart, Label: "开始", Position: workflow.Position{X: 80, Y: 200}},
			{ID: "tool_2", Type: workflow.NodeTool, Label: "自定义工具", Position: workflow.Position{X: 280, Y: 200}, Config: map[string]any{
				"agent_key": "auto", "tool_name": key, "arguments": `{"args":"{{inputs.message}}"}`, "output_key": "custom_out",
			}},
			{ID: "output_3", Type: workflow.NodeOutput, Label: "输出", Position: workflow.Position{X: 480, Y: 200}, Config: map[string]any{
				"output_key": "result", "source_binding": map[string]any{"from": "outputs", "field": "custom_out"},
			}},
		},
		Edges: []workflow.Edge{
			{ID: "e1", Source: "start_1", Target: "tool_2"},
			{ID: "e2", Source: "tool_2", Target: "output_3"},
		},
	}
	code, body = workflowHTTP(t, h, token, http.MethodPost, "/api/workflows", map[string]any{
		"name": "自定义工具节点测试", "graph": graph,
	})
	if code != 200 {
		t.Fatalf("创建工作流失败: %d %s", code, body)
	}
	var wf db.Workflow
	if err := json.Unmarshal(body, &wf); err != nil {
		t.Fatal(err)
	}
	cleanupWorkflowRows(t, d, wf.ID)

	code, body = workflowHTTP(t, h, token, http.MethodPost, fmt.Sprintf("/api/workflows/%d/runs", wf.ID), map[string]any{"message": "custom-hello"})
	if code != 202 {
		t.Fatalf("启动运行失败: %d %s", code, body)
	}
	var started struct {
		RunID string `json:"run_id"`
	}
	if err := json.Unmarshal(body, &started); err != nil || started.RunID == "" {
		t.Fatal("缺少 run_id")
	}
	run := waitWorkflowRun(t, h, token, started.RunID, 20*time.Second, func(r *db.WorkflowRun) bool {
		return r.Status != "running" && r.Status != "awaiting_hitl"
	})
	if run.Status != "completed" {
		t.Fatalf("自定义工具节点运行应完成，实际 %s（%s）", run.Status, run.Error)
	}
	var outputs map[string]any
	if err := json.Unmarshal(run.Outputs, &outputs); err != nil {
		t.Fatal(err)
	}
	if got, _ := outputs["result"].(string); !strings.Contains(got, "custom-hello") {
		t.Fatalf("自定义工具输出未写入输出变量: %v", outputs)
	}
}

// TestWorkflowTriggersHTTPAndScheduler 覆盖触发器 CRUD、校验与调度器到期触发一次真实运行。
func TestWorkflowTriggersHTTPAndScheduler(t *testing.T) {
	s, h, token, d := workflowTestServer(t)

	code, body := workflowHTTP(t, h, token, http.MethodPost, "/api/workflows", map[string]any{
		"name": "触发器测试", "graph": workflowTriggerEchoGraph(),
	})
	if code != 200 {
		t.Fatalf("创建工作流失败: %d %s", code, body)
	}
	var wf db.Workflow
	if err := json.Unmarshal(body, &wf); err != nil {
		t.Fatal(err)
	}
	cleanupWorkflowRows(t, d, wf.ID)

	// 未选择任何触发条件 → 400
	code, body = workflowHTTP(t, h, token, http.MethodPost, fmt.Sprintf("/api/workflows/%d/triggers", wf.ID), map[string]any{"enabled": true})
	if code != 400 {
		t.Fatalf("空触发条件应 400，实际 %d %s", code, body)
	}
	// 定时间隔 < 5 秒 → 400
	code, body = workflowHTTP(t, h, token, http.MethodPost, fmt.Sprintf("/api/workflows/%d/triggers", wf.ID), map[string]any{
		"enabled": true, "interval_sec": 2, "interval_message": "太快",
	})
	if code != 400 {
		t.Fatalf("过短间隔应 400，实际 %d %s", code, body)
	}
	// 创建合法定时 + 事件触发器
	code, body = workflowHTTP(t, h, token, http.MethodPost, fmt.Sprintf("/api/workflows/%d/triggers", wf.ID), map[string]any{
		"enabled": true, "interval_sec": 5, "interval_message": "定时检查消息", "on_finding": true, "finding_message": "漏洞联动消息",
	})
	if code != 200 {
		t.Fatalf("创建触发器失败: %d %s", code, body)
	}
	var tr db.WorkflowTrigger
	if err := json.Unmarshal(body, &tr); err != nil {
		t.Fatal(err)
	}
	if tr.ID <= 0 || tr.IntervalSec != 5 || !tr.OnFinding || tr.IntervalMessage != "定时检查消息" {
		t.Fatalf("触发器创建返回不符: %+v", tr)
	}
	code, body = workflowHTTP(t, h, token, http.MethodGet, fmt.Sprintf("/api/workflows/%d/triggers", wf.ID), nil)
	if code != 200 || !strings.Contains(string(body), "定时检查消息") {
		t.Fatalf("触发器列表缺失: %d %s", code, body)
	}
	// 更新为仅事件触发
	code, body = workflowHTTP(t, h, token, http.MethodPut, fmt.Sprintf("/api/workflows/%d/triggers/%d", wf.ID, tr.ID), map[string]any{
		"enabled": true, "on_finding": true, "finding_message": "更新后的漏洞联动",
	})
	if code != 200 {
		t.Fatalf("更新触发器失败: %d %s", code, body)
	}
	// 再建一个定时触发器交给调度器到期触发
	code, body = workflowHTTP(t, h, token, http.MethodPost, fmt.Sprintf("/api/workflows/%d/triggers", wf.ID), map[string]any{
		"enabled": true, "interval_sec": 5, "interval_message": "调度器触发消息",
	})
	if code != 200 {
		t.Fatalf("创建定时触发器失败: %d %s", code, body)
	}
	var intervalTr db.WorkflowTrigger
	if err := json.Unmarshal(body, &intervalTr); err != nil {
		t.Fatal(err)
	}

	// 调度器到期触发：fireWorkflowIntervals 只处理定时间隔触发器。
	sc := newScheduler(s)
	sc.fireWorkflowIntervals([]*db.WorkflowTrigger{&intervalTr})

	// 等待新运行创建并完成。
	var runs []db.WorkflowRun
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		code, body = workflowHTTP(t, h, token, http.MethodGet, fmt.Sprintf("/api/workflows/%d/runs", wf.ID), nil)
		if code == 200 {
			var resp struct {
				Runs []db.WorkflowRun `json:"runs"`
			}
			if json.Unmarshal(body, &resp) == nil && len(resp.Runs) > 0 && resp.Runs[0].Status != "running" && resp.Runs[0].Status != "awaiting_hitl" {
				runs = resp.Runs
				break
			}
		}
		time.Sleep(200 * time.Millisecond)
	}
	if len(runs) == 0 {
		t.Fatalf("调度器未按定时触发器创建工作流运行")
	}
	if runs[0].Status != "completed" {
		t.Fatalf("触发器运行应完成，实际 %s（%s）", runs[0].Status, runs[0].Error)
	}
	var outputs map[string]any
	if err := json.Unmarshal(runs[0].Outputs, &outputs); err != nil {
		t.Fatal(err)
	}
	if got, _ := outputs["result"].(string); !strings.Contains(got, "调度器触发消息") || !strings.Contains(got, "定时触发") {
		t.Fatalf("触发器输入未传给工具节点: %v", outputs)
	}
	// 清理触发器（删除工作流会级联，这里顺便验证 DELETE 接口）
	code, body = workflowHTTP(t, h, token, http.MethodDelete, fmt.Sprintf("/api/workflows/%d/triggers/%d", wf.ID, tr.ID), nil)
	if code != 200 || !strings.Contains(string(body), `"deleted":true`) {
		t.Fatalf("删除触发器失败: %d %s", code, body)
	}
}

// TestParseLLMWorkflowDraft 校验模型 JSON 的解析、校验、坐标兜底与异常报错。
func TestParseLLMWorkflowDraft(t *testing.T) {
	valid := "```json\n" + `{"name":"AI 检查流程","description":"AI 生成","graph":{
"nodes":[
 {"id":"s","type":"start","label":"开始","config":{}},
 {"id":"a","type":"agent","label":"执行","config":{"instruction":"检查 {{inputs.message}}","output_key":"agent_result"}},
 {"id":"o","type":"output","label":"输出","config":{"output_key":"result","source_binding":{"from":"outputs","field":"agent_result"}}}
],
"edges":[{"id":"e1","source":"s","target":"a"},{"id":"e2","source":"a","target":"o"}]}}` + "\n```"
	d, err := parseLLMWorkflowDraft(valid, "检查端口")
	if err != nil {
		t.Fatalf("合法模型草案应解析成功: %v", err)
	}
	if d.Generator != "llm" || d.Name != "AI 检查流程" {
		t.Fatalf("草稿元数据不符: %+v", d)
	}
	if err := workflow.ValidateGraph(&d.Graph); err != nil {
		t.Fatalf("解析后的草稿应合法: %v", err)
	}
	seen := map[string]bool{}
	for _, n := range d.Graph.Nodes {
		key := fmt.Sprintf("%.0f,%.0f", n.Position.X, n.Position.Y)
		if n.Position.X == 0 && n.Position.Y == 0 {
			t.Fatalf("缺失坐标应被自动排布: %+v", n.Position)
		}
		if seen[key] {
			t.Fatalf("自动排布后坐标仍重叠: %s", key)
		}
		seen[key] = true
	}

	badGraph := `{"name":"坏图","graph":{"nodes":[{"id":"s","type":"start"}],"edges":[]}}`
	if _, err := parseLLMWorkflowDraft(badGraph, "x"); err == nil {
		t.Fatal("缺少输出节点的图应被校验拒绝")
	}
	if _, err := parseLLMWorkflowDraft("这里没有 JSON", "x"); err == nil {
		t.Fatal("无 JSON 输出应报错")
	}
}

// TestWorkflowDraftUseLLMFallback 无可用 LLM 时 use_llm=true 应回退规则草稿并标明原因。
func TestWorkflowDraftUseLLMFallback(t *testing.T) {
	s, h, token, _ := workflowTestServer(t)
	// 模拟未配置模型：断开数据库与全局 ChatAgent，确保回退路径稳定可测（不依赖当前环境是否已配置 LLM）。
	savedPg, savedAgent := s.m.pg, s.chatAgent
	s.m.pg, s.chatAgent = nil, nil
	t.Cleanup(func() { s.m.pg, s.chatAgent = savedPg, savedAgent })
	code, body := workflowHTTP(t, h, token, http.MethodPost, "/api/workflows/draft", map[string]any{
		"prompt": "统计日志数量", "use_llm": true,
	})
	if code != 200 {
		t.Fatalf("草稿接口失败: %d %s", code, body)
	}
	var d workflow.Draft
	if err := json.Unmarshal(body, &d); err != nil {
		t.Fatal(err)
	}
	if d.Generator != "rule_fallback" {
		t.Fatalf("无 LLM 时应回退规则草稿，实际 generator=%q", d.Generator)
	}
	if err := workflow.ValidateGraph(&d.Graph); err != nil {
		t.Fatalf("回退草稿应合法: %v", err)
	}
	if len(d.Notes) == 0 || !strings.Contains(d.Notes[0], "回退") {
		t.Fatalf("回退说明缺失: %v", d.Notes)
	}
}
