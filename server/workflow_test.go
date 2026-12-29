package server

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/BBD-YZZ/disposition/agent"
	"github.com/BBD-YZZ/disposition/db"
	"github.com/BBD-YZZ/disposition/intercept"
	"github.com/BBD-YZZ/disposition/workflow"
)

func workflowTestServer(t *testing.T) (*Server, http.Handler, string, *db.DB) {
	t.Helper()
	dsn, _, err := db.DSN()
	if err != nil {
		t.Skip("no test database configured")
	}
	d, err := db.Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.Close() })
	m := &Manager{pg: d, interceptor: intercept.New(d), dir: t.TempDir()}
	s := &Server{
		m:              m,
		jwtKey:         []byte("workflow-http-test-signing-key"),
		profChatAgents: map[int64]*agent.ChatAgent{},
		provByProfile:  map[int64]*provEntry{},
	}
	s.wireWorkflowApprovalHook()
	h := s.Handler()
	token, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	return s, h, token, d
}

func workflowHTTP(t *testing.T, h http.Handler, token, method, path string, body any) (int, []byte) {
	t.Helper()
	var rdr *bytes.Reader
	if body == nil {
		rdr = bytes.NewReader(nil)
	} else {
		b, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		rdr = bytes.NewReader(b)
	}
	req := httptest.NewRequest(method, path, rdr)
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec.Code, rec.Body.Bytes()
}

func waitWorkflowRun(t *testing.T, h http.Handler, token, runID string, timeout time.Duration, done func(*db.WorkflowRun) bool) *db.WorkflowRun {
	t.Helper()
	deadline := time.Now().Add(timeout)
	var last *db.WorkflowRun
	for time.Now().Before(deadline) {
		code, body := workflowHTTP(t, h, token, http.MethodGet, "/api/workflow-runs/"+runID, nil)
		if code != 200 {
			t.Fatalf("读取运行失败: %d %s", code, body)
		}
		var run db.WorkflowRun
		if err := json.Unmarshal(body, &run); err != nil {
			t.Fatalf("解析运行失败: %v", err)
		}
		last = &run
		if done(&run) {
			return &run
		}
		time.Sleep(120 * time.Millisecond)
	}
	if last == nil {
		t.Fatalf("等待运行状态超时（无记录）")
	}
	t.Fatalf("等待运行状态超时，最后状态=%s error=%s", last.Status, last.Error)
	return nil
}

func workflowJSON(t *testing.T, v any) json.RawMessage {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func workflowToolGraph() workflow.Graph {
	return workflow.Graph{
		Nodes: []workflow.Node{
			{ID: "start_1", Type: workflow.NodeStart, Label: "开始", Position: workflow.Position{X: 80, Y: 200}},
			{ID: "tool_2", Type: workflow.NodeTool, Label: "执行命令", Position: workflow.Position{X: 280, Y: 200}, Config: map[string]any{
				"tool_name": "Bash", "arguments": `{"command":"echo {{inputs.message}}"}`, "output_key": "tool_out",
			}},
			{ID: "output_3", Type: workflow.NodeOutput, Label: "输出", Position: workflow.Position{X: 480, Y: 200}, Config: map[string]any{
				"output_key": "result", "source_binding": map[string]any{"from": "outputs", "field": "tool_out"},
			}},
		},
		Edges: []workflow.Edge{
			{ID: "e1", Source: "start_1", Target: "tool_2"},
			{ID: "e2", Source: "tool_2", Target: "output_3"},
		},
	}
}

// workflowTriggerEchoGraph 与 workflowToolGraph 相同，但把消息放进双引号，兼容多行触发消息。
func workflowTriggerEchoGraph() workflow.Graph {
	g := workflowToolGraph()
	g.Nodes[1].Config["arguments"] = "{\"command\":\"echo \\\"{{inputs.message}}\\\"\"}"
	return g
}

func workflowHitlGraph() workflow.Graph {
	return workflow.Graph{
		Nodes: []workflow.Node{
			{ID: "start_1", Type: workflow.NodeStart, Label: "开始", Position: workflow.Position{X: 80, Y: 200}},
			{ID: "hitl_2", Type: workflow.NodeHITL, Label: "人工确认", Position: workflow.Position{X: 280, Y: 200}, Config: map[string]any{
				"prompt": "确认执行：{{inputs.message}}",
			}},
			{ID: "tool_3", Type: workflow.NodeTool, Label: "执行命令", Position: workflow.Position{X: 480, Y: 200}, Config: map[string]any{
				"tool_name": "Bash", "arguments": `{"command":"echo hitl-approved"}`, "output_key": "tool_out",
			}},
			{ID: "output_4", Type: workflow.NodeOutput, Label: "输出", Position: workflow.Position{X: 680, Y: 200}, Config: map[string]any{
				"output_key": "result", "source_binding": map[string]any{"from": "outputs", "field": "tool_out"},
			}},
		},
		Edges: []workflow.Edge{
			{ID: "e1", Source: "start_1", Target: "hitl_2"},
			{ID: "e2", Source: "hitl_2", Target: "tool_3"},
			{ID: "e3", Source: "tool_3", Target: "output_4"},
		},
	}
}

// TestWorkflowCRUDValidateDraft 覆盖草稿 → 保存 → 列表/读取 → 校验 → 更新 → 删除 全链路 HTTP。
func TestWorkflowCRUDValidateDraft(t *testing.T) {
	_, h, token, d := workflowTestServer(t)

	code, body := workflowHTTP(t, h, token, http.MethodPost, "/api/workflows/draft", map[string]any{"prompt": "执行端口探测并回传摘要"})
	if code != 200 {
		t.Fatalf("草稿接口失败: %d %s", code, body)
	}
	var draft workflow.Draft
	if err := json.Unmarshal(body, &draft); err != nil {
		t.Fatalf("解析草稿失败: %v", err)
	}
	if err := workflow.ValidateGraph(&draft.Graph); err != nil {
		t.Fatalf("草稿图不合法: %v", err)
	}

	code, body = workflowHTTP(t, h, token, http.MethodPost, "/api/workflows/validate", map[string]any{"graph": map[string]any{"nodes": []any{}, "edges": []any{}}})
	if code != 200 || !strings.Contains(string(body), `"valid":false`) {
		t.Fatalf("空图校验应返回 valid=false: %d %s", code, body)
	}

	code, body = workflowHTTP(t, h, token, http.MethodPost, "/api/workflows", map[string]any{
		"name": "测试工作流", "description": "单元测试", "graph": draft.Graph,
	})
	if code != 200 {
		t.Fatalf("创建工作流失败: %d %s", code, body)
	}
	var created db.Workflow
	if err := json.Unmarshal(body, &created); err != nil {
		t.Fatalf("解析创建工作流失败: %v", err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM workflows WHERE id=$1`, created.ID) })
	if created.ID <= 0 || created.Version != 1 || !created.Enabled {
		t.Fatalf("创建工作流返回不符: %+v", created)
	}

	code, body = workflowHTTP(t, h, token, http.MethodGet, "/api/workflows", nil)
	if code != 200 || !strings.Contains(string(body), "测试工作流") {
		t.Fatalf("列表应包含新工作流: %d %s", code, body)
	}

	code, body = workflowHTTP(t, h, token, http.MethodPut, fmt.Sprintf("/api/workflows/%d", created.ID), map[string]any{
		"name": "测试工作流 v2", "description": "更新", "graph": workflowToolGraph(),
	})
	if code != 200 {
		t.Fatalf("更新工作流失败: %d %s", code, body)
	}
	var updated db.Workflow
	if err := json.Unmarshal(body, &updated); err != nil {
		t.Fatal(err)
	}
	if updated.Version != 2 || updated.Name != "测试工作流 v2" {
		t.Fatalf("更新结果不符: %+v", updated)
	}

	code, body = workflowHTTP(t, h, token, http.MethodPost, fmt.Sprintf("/api/workflows/%d/toggle", created.ID), map[string]any{"enabled": false})
	if code != 200 || !strings.Contains(string(body), `"enabled":false`) {
		t.Fatalf("启停失败: %d %s", code, body)
	}

	code, body = workflowHTTP(t, h, token, http.MethodDelete, fmt.Sprintf("/api/workflows/%d", created.ID), nil)
	if code != 200 || !strings.Contains(string(body), `"deleted":true`) {
		t.Fatalf("删除失败: %d %s", code, body)
	}
	code, _ = workflowHTTP(t, h, token, http.MethodGet, fmt.Sprintf("/api/workflows/%d", created.ID), nil)
	if code != 404 {
		t.Fatalf("删除后再查应 404，实际 %d", code)
	}
}

// TestWorkflowRunToolAndHITL 覆盖真实运行：工具节点执行、HITL 放行、HITL 拒绝、取消。
func TestWorkflowRunToolAndHITL(t *testing.T) {
	_, h, token, d := workflowTestServer(t)

	// 1) 工具节点工作流：start → Bash echo → output
	code, body := workflowHTTP(t, h, token, http.MethodPost, "/api/workflows", map[string]any{
		"name": "工具节点测试", "graph": workflowToolGraph(),
	})
	if code != 200 {
		t.Fatalf("创建工具工作流失败: %d %s", code, body)
	}
	var toolWF db.Workflow
	if err := json.Unmarshal(body, &toolWF); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM workflows WHERE id=$1`, toolWF.ID) })

	code, body = workflowHTTP(t, h, token, http.MethodPost, fmt.Sprintf("/api/workflows/%d/runs", toolWF.ID), map[string]any{"message": "hello-wf"})
	if code != 202 {
		t.Fatalf("启动工具工作流失败: %d %s", code, body)
	}
	var started struct {
		RunID string `json:"run_id"`
	}
	if err := json.Unmarshal(body, &started); err != nil || started.RunID == "" {
		t.Fatalf("启动返回缺少 run_id: %s", body)
	}
	run := waitWorkflowRun(t, h, token, started.RunID, 20*time.Second, func(r *db.WorkflowRun) bool {
		return r.Status != "running" && r.Status != "awaiting_hitl"
	})
	if run.Status != "completed" {
		t.Fatalf("工具工作流应完成，实际 %s（%s）", run.Status, run.Error)
	}
	var outputs map[string]any
	if err := json.Unmarshal(run.Outputs, &outputs); err != nil {
		t.Fatal(err)
	}
	if got, _ := outputs["result"].(string); !strings.Contains(got, "hello-wf") {
		t.Fatalf("工具输出变量不符: %v", outputs)
	}
	var nodeRuns []workflow.NodeRun
	if err := json.Unmarshal(run.NodeRuns, &nodeRuns); err != nil {
		t.Fatal(err)
	}
	if len(nodeRuns) != 3 || nodeRuns[0].Status != "completed" || nodeRuns[1].Type != workflow.NodeTool || nodeRuns[2].Status != "completed" {
		t.Fatalf("节点执行记录不符: %+v", nodeRuns)
	}

	// 2) HITL 工作流：放行、拒绝、取消
	code, body = workflowHTTP(t, h, token, http.MethodPost, "/api/workflows", map[string]any{
		"name": "HITL 测试", "graph": workflowHitlGraph(),
	})
	if code != 200 {
		t.Fatalf("创建 HITL 工作流失败: %d %s", code, body)
	}
	var hitlWF db.Workflow
	if err := json.Unmarshal(body, &hitlWF); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM intercept_pending WHERE workflow_run_id IN (SELECT id FROM workflow_runs WHERE workflow_id=$1)`, hitlWF.ID)
		_, _ = d.Exec(`DELETE FROM notification_events WHERE snapshot->>'workflow_run_id' IN (SELECT id FROM workflow_runs WHERE workflow_id=$1)`, hitlWF.ID)
		_, _ = d.Exec(`DELETE FROM workflows WHERE id=$1`, hitlWF.ID)
	})

	startHitl := func(msg string) string {
		code, body := workflowHTTP(t, h, token, http.MethodPost, fmt.Sprintf("/api/workflows/%d/runs", hitlWF.ID), map[string]any{"message": msg})
		if code != 202 {
			t.Fatalf("启动 HITL 工作流失败: %d %s", code, body)
		}
		var s struct {
			RunID string `json:"run_id"`
		}
		if err := json.Unmarshal(body, &s); err != nil || s.RunID == "" {
			t.Fatalf("启动返回缺少 run_id: %s", body)
		}
		return s.RunID
	}
	awaitHitl := func(runID string) *db.WorkflowRun {
		return waitWorkflowRun(t, h, token, runID, 15*time.Second, func(r *db.WorkflowRun) bool {
			return r.Status == "awaiting_hitl"
		})
	}

	// 2a) 放行
	runID := startHitl("允许执行")
	run = awaitHitl(runID)
	if !strings.Contains(string(run.PendingHitl), `"node_id":"hitl_2"`) || !strings.Contains(string(run.PendingHitl), "允许执行") {
		t.Fatalf("pending_hitl 内容不符: %s", run.PendingHitl)
	}
	code, body = workflowHTTP(t, h, token, http.MethodPost, "/api/workflow-runs/"+runID+"/hitl", map[string]any{"approved": true, "comment": "同意"})
	if code != 200 {
		t.Fatalf("审批放行失败: %d %s", code, body)
	}
	run = waitWorkflowRun(t, h, token, runID, 20*time.Second, func(r *db.WorkflowRun) bool {
		return r.Status != "running" && r.Status != "awaiting_hitl"
	})
	if run.Status != "completed" {
		t.Fatalf("HITL 放行后应完成，实际 %s（%s）", run.Status, run.Error)
	}
	outputs = nil
	if err := json.Unmarshal(run.Outputs, &outputs); err != nil {
		t.Fatal(err)
	}
	if got, _ := outputs["result"].(string); !strings.Contains(got, "hitl-approved") {
		t.Fatalf("放行后工具输出不符: %v", outputs)
	}

	// 2b) 拒绝
	runID = startHitl("拒绝执行")
	awaitHitl(runID)
	code, body = workflowHTTP(t, h, token, http.MethodPost, "/api/workflow-runs/"+runID+"/hitl", map[string]any{"approved": false, "comment": "不允许执行该动作"})
	if code != 200 {
		t.Fatalf("审批拒绝失败: %d %s", code, body)
	}
	run = waitWorkflowRun(t, h, token, runID, 15*time.Second, func(r *db.WorkflowRun) bool {
		return r.Status != "running" && r.Status != "awaiting_hitl"
	})
	if run.Status != "rejected" || !strings.Contains(run.Error, "不允许执行该动作") {
		t.Fatalf("拒绝应返回 rejected: %s / %s", run.Status, run.Error)
	}

	// 2c) 取消（等待审批时）
	runID = startHitl("等待取消")
	awaitHitl(runID)
	code, body = workflowHTTP(t, h, token, http.MethodPost, "/api/workflow-runs/"+runID+"/cancel", map[string]any{})
	if code != 200 {
		t.Fatalf("取消运行失败: %d %s", code, body)
	}
	run = waitWorkflowRun(t, h, token, runID, 15*time.Second, func(r *db.WorkflowRun) bool {
		return r.Status != "running" && r.Status != "awaiting_hitl"
	})
	if run.Status != "cancelled" {
		t.Fatalf("取消后状态应为 cancelled，实际 %s（%s）", run.Status, run.Error)
	}

	// 2d) 运行列表能看到以上记录
	code, body = workflowHTTP(t, h, token, http.MethodGet, fmt.Sprintf("/api/workflows/%d/runs", hitlWF.ID), nil)
	if code != 200 {
		t.Fatalf("运行列表失败: %d %s", code, body)
	}
	var runsResp struct {
		Runs []db.WorkflowRun `json:"runs"`
	}
	if err := json.Unmarshal(body, &runsResp); err != nil {
		t.Fatal(err)
	}
	if len(runsResp.Runs) != 3 {
		t.Fatalf("期望 3 条运行记录，实际 %d", len(runsResp.Runs))
	}
}
