package server

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/BBD-YZZ/disposition/workflow"
)

func TestWorkflowDryRunSimulatesTemplatesAndBranches(t *testing.T) {
	_, h, token, _ := workflowTestServer(t)
	graph := workflow.Graph{
		Nodes: []workflow.Node{
			{ID: "s", Type: workflow.NodeStart, Label: "开始"},
			{ID: "t", Type: workflow.NodeTool, Label: "回显", Config: map[string]any{
				"tool_name": "Bash", "arguments": `{"command":"echo {{inputs.message}}"}`, "output_key": "tool_out",
			}},
			{ID: "c", Type: workflow.NodeCondition, Label: "判断", Config: map[string]any{
				"expression": `{{outputs.tool_out}} contains "E2E-DRY"`,
			}},
			{ID: "o1", Type: workflow.NodeOutput, Label: "命中输出", Config: map[string]any{
				"output_key": "result", "source_binding": map[string]any{"from": "outputs", "field": "tool_out"},
			}},
			{ID: "o2", Type: workflow.NodeOutput, Label: "未命中输出", Config: map[string]any{
				"output_key": "fallback", "static_value": "未命中",
			}},
		},
		Edges: []workflow.Edge{
			{ID: "e1", Source: "s", Target: "t"},
			{ID: "e2", Source: "t", Target: "c"},
			{ID: "e3", Source: "c", Target: "o1", Label: "是", Config: map[string]any{"branch": "true"}},
			{ID: "e4", Source: "c", Target: "o2", Label: "否", Config: map[string]any{"branch": "false"}},
		},
	}
	code, raw := workflowHTTP(t, h, token, http.MethodPost, "/api/workflows/dry-run", map[string]any{
		"graph":   graph,
		"message": "E2E-DRY",
	})
	if code != 200 {
		t.Fatalf("dry-run failed: %d %s", code, raw)
	}
	var res struct {
		DryRun   bool             `json:"dry_run"`
		Status   string           `json:"status"`
		Error    string           `json:"error"`
		Outputs  map[string]any   `json:"outputs"`
		NodeRuns []workflow.NodeRun `json:"node_runs"`
		Executed []string         `json:"executed"`
		Skipped  []string         `json:"skipped"`
	}
	if err := json.Unmarshal(raw, &res); err != nil {
		t.Fatalf("decode: %v (%s)", err, raw)
	}
	if !res.DryRun || res.Status != workflow.StatusCompleted || res.Error != "" {
		t.Fatalf("试运行应完成: %+v", res)
	}
	for _, id := range []string{"s", "t", "c", "o1"} {
		if !contains(res.Executed, id) {
			t.Fatalf("节点 %s 应已执行: %v", id, res.Executed)
		}
	}
	if !contains(res.Skipped, "o2") {
		t.Fatalf("假分支 o2 应被跳过: %v", res.Skipped)
	}
	result, _ := res.Outputs["result"].(string)
	if !strings.Contains(result, "【试运行】工具节点「回显」未真实执行") || !strings.Contains(result, "echo E2E-DRY") {
		t.Fatalf("工具节点应返回占位输出并展示解析后的参数: %q", result)
	}
	if _, ok := res.Outputs["fallback"]; ok {
		t.Fatalf("未命中分支不应写入输出: %v", res.Outputs)
	}
	foundToolRun := false
	for _, nr := range res.NodeRuns {
		if nr.NodeID == "t" {
			foundToolRun = true
			if nr.Status != workflow.StatusCompleted || !strings.Contains(nr.Output, "echo E2E-DRY") {
				t.Fatalf("工具节点运行记录不符: %+v", nr)
			}
		}
	}
	if !foundToolRun {
		t.Fatal("缺少工具节点运行记录")
	}

	// 非法图（缺少输出节点）试运行应返回 failed，而不是 500 或真实执行。
	bad := workflow.Graph{Nodes: []workflow.Node{{ID: "s", Type: workflow.NodeStart}}}
	code, raw = workflowHTTP(t, h, token, http.MethodPost, "/api/workflows/dry-run", map[string]any{"graph": bad})
	if code != 200 {
		t.Fatalf("非法图 dry-run 应 200: %d %s", code, raw)
	}
	var badRes struct {
		Status string `json:"status"`
		Error  string `json:"error"`
	}
	_ = json.Unmarshal(raw, &badRes)
	if badRes.Status != workflow.StatusFailed || badRes.Error == "" {
		t.Fatalf("非法图应返回 failed 与错误信息: %+v", badRes)
	}
}

func TestWorkflowValidateRejectsOversizedGraph(t *testing.T) {
	_, h, token, _ := workflowTestServer(t)
	nodes := make([]map[string]any, 0, workflow.MaxGraphNodes+1)
	for i := 0; i <= workflow.MaxGraphNodes; i++ {
		nodes = append(nodes, map[string]any{"id": "n" + itoa(i), "type": "agent"})
	}
	code, raw := workflowHTTP(t, h, token, http.MethodPost, "/api/workflows/validate", map[string]any{
		"graph": map[string]any{"nodes": nodes, "edges": []any{}},
	})
	if code != 200 {
		t.Fatalf("validate failed: %d %s", code, raw)
	}
	if !strings.Contains(string(raw), `"valid":false`) || !strings.Contains(string(raw), "节点数超过上限") {
		t.Fatalf("超限节点图应校验失败: %s", raw)
	}
}
