package workflow

import (
	"context"
	"strings"
	"testing"
)

func sampleLinearGraph() Graph {
	return Graph{
		Nodes: []Node{
			{ID: "start_1", Type: NodeStart, Label: "开始", Position: Position{X: 80, Y: 200}},
			{ID: "agent_2", Type: NodeAgent, Label: "执行", Position: Position{X: 280, Y: 200}, Config: map[string]any{
				"agent_key": "auto", "instruction": "处理：{{inputs.message}}", "output_key": "agent_result",
			}},
			{ID: "output_3", Type: NodeOutput, Label: "输出", Position: Position{X: 480, Y: 200}, Config: map[string]any{
				"output_key": "result", "source_binding": map[string]any{"from": "outputs", "field": "agent_result"},
			}},
		},
		Edges: []Edge{
			{ID: "e1", Source: "start_1", Target: "agent_2"},
			{ID: "e2", Source: "agent_2", Target: "output_3"},
		},
	}
}

// TestValidateGraph 校验语法/拓扑/配置/DAG/可达性门禁。
func TestValidateGraph(t *testing.T) {
	ok := sampleLinearGraph()
	if err := ValidateGraph(&ok); err != nil {
		t.Fatalf("合法线性图被拒绝: %v", err)
	}

	cases := []struct {
		name string
		edit func(g *Graph)
		want string
	}{
		{"缺少开始节点", func(g *Graph) {
			g.Nodes[0].Type = NodeAgent
			g.Nodes[0].Config = map[string]any{"instruction": "x", "output_key": "k"}
		}, "至少需要一个开始节点"},
		{"缺少输出节点", func(g *Graph) {
			g.Nodes[2].Type = NodeEnd
			g.Nodes[2].Config = nil
		}, "至少需要一个输出节点"},
		{"未知节点类型", func(g *Graph) { g.Nodes[1].Type = "magic" }, "未知节点类型"},
		{"重复节点 ID", func(g *Graph) { g.Nodes[1].ID = g.Nodes[0].ID }, "重复节点 ID"},
		{"连线引用不存在节点", func(g *Graph) { g.Edges[1].Target = "nope" }, "不存在的目标节点"},
		{"存在环路", func(g *Graph) {
			g.Nodes = append(g.Nodes, Node{ID: "cond_4", Type: NodeCondition, Label: "条件", Config: map[string]any{"expression": "{{inputs.message}} != \"\""}})
			g.Edges = append(g.Edges, Edge{ID: "e3", Source: "agent_2", Target: "cond_4"})
			g.Edges = append(g.Edges, Edge{ID: "e4", Source: "cond_4", Target: "agent_2", Label: "是", Config: map[string]any{"branch": "true"}})
		}, "环路"},
		{"条件节点缺少分支标记", func(g *Graph) {
			g.Nodes = append(g.Nodes, Node{ID: "cond_4", Type: NodeCondition, Label: "条件", Position: Position{X: 400, Y: 200}, Config: map[string]any{"expression": "{{outputs.agent_result}} != \"\""}})
			g.Nodes = append(g.Nodes, Node{ID: "output_5", Type: NodeOutput, Label: "补充", Position: Position{X: 600, Y: 260}, Config: map[string]any{"output_key": "extra"}})
			g.Edges = append(g.Edges, Edge{ID: "e3", Source: "agent_2", Target: "cond_4"})
			g.Edges = append(g.Edges, Edge{ID: "e4", Source: "cond_4", Target: "output_3", Label: "是", Config: map[string]any{"branch": "true"}})
			g.Edges = append(g.Edges, Edge{ID: "e5", Source: "cond_4", Target: "output_5"})
		}, "出边必须标记为是/否"},
		{"条件表达式非法", func(g *Graph) {
			g.Nodes = append(g.Nodes, Node{ID: "cond_4", Type: NodeCondition, Label: "条件", Position: Position{X: 400, Y: 200}, Config: map[string]any{"expression": "{{outputs.agent_result}} matches \"[\""}})
			g.Edges = append(g.Edges, Edge{ID: "e3", Source: "agent_2", Target: "cond_4"})
			g.Edges = append(g.Edges, Edge{ID: "e4", Source: "cond_4", Target: "output_3", Label: "是", Config: map[string]any{"branch": "true"}})
		}, "正则非法"},
		{"Agent 缺少输出变量", func(g *Graph) { delete(g.Nodes[1].Config, "output_key") }, "输出变量名"},
		{"工具参数非法 JSON", func(g *Graph) {
			g.Nodes[1].Type = NodeTool
			g.Nodes[1].Config = map[string]any{"tool_name": "Bash", "arguments": "{bad"}
		}, "不是合法 JSON"},
		{"孤立输出节点缺少入边", func(g *Graph) {
			g.Nodes = append(g.Nodes, Node{ID: "output_4", Type: NodeOutput, Label: "孤立", Position: Position{X: 600, Y: 300}, Config: map[string]any{"output_key": "x"}})
		}, "至少需要一条入边"},
		{"输出节点有出边", func(g *Graph) {
			g.Nodes = append(g.Nodes, Node{ID: "end_4", Type: NodeEnd, Label: "结束", Position: Position{X: 600, Y: 200}})
			g.Edges = append(g.Edges, Edge{ID: "e3", Source: "output_3", Target: "end_4"})
		}, "不能有出边"},
		{"开始节点有入边", func(g *Graph) {
			g.Edges = append(g.Edges, Edge{ID: "e3", Source: "agent_2", Target: "start_1"})
		}, "不能有入边"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			g := sampleLinearGraph()
			tc.edit(&g)
			err := ValidateGraph(&g)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("期望包含 %q，实际 %v", tc.want, err)
			}
		})
	}
}

// TestRunLinearAgentOutput 校验 start → agent → output 的执行、变量池与输出绑定。
func TestRunLinearAgentOutput(t *testing.T) {
	var gotMsg string
	res := Run(context.Background(), RunOptions{
		RunID:  "run-1",
		Graph:  sampleLinearGraph(),
		Inputs: map[string]any{"message": "检查 6379 端口"},
		Agent: func(_ context.Context, req AgentRequest) (string, error) {
			gotMsg = req.Message
			return "端口 6379 开放（证据：Test-NetConnection=True）", nil
		},
	})
	if res.Status != StatusCompleted {
		t.Fatalf("期望 completed，实际 %s：%s", res.Status, res.Error)
	}
	if !strings.Contains(gotMsg, "检查 6379 端口") || !strings.Contains(gotMsg, "处理：检查 6379 端口") {
		t.Fatalf("Agent 节点输入未按模板组装: %q", gotMsg)
	}
	if got := res.Outputs["result"]; got != "端口 6379 开放（证据：Test-NetConnection=True）" {
		t.Fatalf("输出变量 result 不符: %v", got)
	}
	if len(res.Executed) != 3 || len(res.NodeRuns) != 3 {
		t.Fatalf("执行记录不符: executed=%v runs=%d", res.Executed, len(res.NodeRuns))
	}
}

// TestRunAgentFailureStops 校验节点失败会中止后续节点并带出错误。
func TestRunAgentFailureStops(t *testing.T) {
	res := Run(context.Background(), RunOptions{
		RunID:  "run-fail",
		Graph:  sampleLinearGraph(),
		Inputs: map[string]any{"message": "x"},
		Agent:  func(context.Context, AgentRequest) (string, error) { return "", context.DeadlineExceeded },
	})
	if res.Status != StatusFailed || !strings.Contains(res.Error, "deadline") {
		t.Fatalf("期望 failed(deadline)，实际 %s / %s", res.Status, res.Error)
	}
	if len(res.Executed) != 1 || res.Executed[0] != "start_1" {
		t.Fatalf("失败后不应继续执行后续节点: %v", res.Executed)
	}
	if len(res.NodeRuns) != 2 || res.NodeRuns[1].Status != StatusFailed {
		t.Fatalf("应记录失败的 agent 节点: %+v", res.NodeRuns)
	}
}

// TestRunConditionBranches 校验条件节点按表达式走对应分支，另一分支节点记为 skipped。
func TestRunConditionBranches(t *testing.T) {
	graph := Graph{
		Nodes: []Node{
			{ID: "start_1", Type: NodeStart, Label: "开始", Position: Position{X: 80, Y: 200}},
			{ID: "agent_2", Type: NodeAgent, Label: "执行", Position: Position{X: 260, Y: 200}, Config: map[string]any{
				"instruction": "检查", "output_key": "agent_result",
			}},
			{ID: "cond_3", Type: NodeCondition, Label: "包含 OK?", Position: Position{X: 440, Y: 200}, Config: map[string]any{
				"expression": `{{outputs.agent_result}} contains "OK"`,
			}},
			{ID: "output_ok", Type: NodeOutput, Label: "正常输出", Position: Position{X: 640, Y: 120}, Config: map[string]any{
				"output_key": "result", "source_binding": map[string]any{"from": "outputs", "field": "agent_result"},
			}},
			{ID: "output_bad", Type: NodeOutput, Label: "异常提示", Position: Position{X: 640, Y: 280}, Config: map[string]any{
				"output_key": "error", "static_value": "未通过检查",
			}},
		},
		Edges: []Edge{
			{ID: "e1", Source: "start_1", Target: "agent_2"},
			{ID: "e2", Source: "agent_2", Target: "cond_3"},
			{ID: "e3", Source: "cond_3", Target: "output_ok", Label: "是", Config: map[string]any{"branch": "true"}},
			{ID: "e4", Source: "cond_3", Target: "output_bad", Label: "否", Config: map[string]any{"branch": "false"}},
		},
	}

	run := func(agentOut string) *Result {
		return Run(context.Background(), RunOptions{
			RunID:  "run-cond",
			Graph:  graph,
			Inputs: map[string]any{"message": "go"},
			Agent:  func(context.Context, AgentRequest) (string, error) { return agentOut, nil },
		})
	}

	ok := run("OK: 服务正常")
	if ok.Status != StatusCompleted {
		t.Fatalf("条件分支运行失败: %s", ok.Error)
	}
	if ok.Outputs["result"] != "OK: 服务正常" {
		t.Fatalf("true 分支输出不符: %v", ok.Outputs)
	}
	if len(ok.Skipped) != 1 || ok.Skipped[0] != "output_bad" {
		t.Fatalf("期望 output_bad 被跳过，实际 skipped=%v", ok.Skipped)
	}
	if len(ok.Executed) != 4 {
		t.Fatalf("期望执行 4 个节点，实际 %v", ok.Executed)
	}

	bad := run("timeout")
	if bad.Status != StatusCompleted {
		t.Fatalf("false 分支运行失败: %s", bad.Error)
	}
	if bad.Outputs["error"] != "未通过检查" {
		t.Fatalf("false 分支输出不符: %v", bad.Outputs)
	}
	if _, exists := bad.Outputs["result"]; exists {
		t.Fatalf("false 分支不应写入 result: %v", bad.Outputs)
	}
	if len(bad.Skipped) != 1 || bad.Skipped[0] != "output_ok" {
		t.Fatalf("期望 output_ok 被跳过，实际 %v", bad.Skipped)
	}
}

// TestRunHITLApproveAndReject 校验人工审批节点：放行继续、拒绝终止。
func TestRunHITLApproveAndReject(t *testing.T) {
	graph := Graph{
		Nodes: []Node{
			{ID: "start_1", Type: NodeStart, Label: "开始", Position: Position{X: 80, Y: 200}},
			{ID: "hitl_2", Type: NodeHITL, Label: "人工确认", Position: Position{X: 260, Y: 200}, Config: map[string]any{
				"prompt": "确认执行：{{inputs.message}}", "reviewer": "human",
			}},
			{ID: "agent_3", Type: NodeAgent, Label: "执行", Position: Position{X: 440, Y: 200}, Config: map[string]any{
				"instruction": "执行任务", "output_key": "agent_result",
			}},
			{ID: "output_4", Type: NodeOutput, Label: "输出", Position: Position{X: 640, Y: 200}, Config: map[string]any{
				"output_key": "result", "source_binding": map[string]any{"from": "outputs", "field": "agent_result"},
			}},
		},
		Edges: []Edge{
			{ID: "e1", Source: "start_1", Target: "hitl_2"},
			{ID: "e2", Source: "hitl_2", Target: "agent_3"},
			{ID: "e3", Source: "agent_3", Target: "output_4"},
		},
	}
	agentCalled := 0
	run := func(approved bool) *Result {
		agentCalled = 0
		return Run(context.Background(), RunOptions{
			RunID:  "run-hitl",
			Graph:  graph,
			Inputs: map[string]any{"message": "删除临时文件"},
			Agent: func(context.Context, AgentRequest) (string, error) {
				agentCalled++
				return "done", nil
			},
			Approve: func(_ context.Context, req ApprovalRequest) (bool, string, error) {
				if req.Prompt != "确认执行：删除临时文件" {
					t.Fatalf("审批提示词模板未解析: %q", req.Prompt)
				}
				if req.Reviewer != "human" {
					t.Fatalf("reviwer 不符: %q", req.Reviewer)
				}
				if approved {
					return true, "同意", nil
				}
				return false, "不允许执行", nil
			},
		})
	}

	ok := run(true)
	if ok.Status != StatusCompleted || agentCalled != 1 {
		t.Fatalf("放行后应继续完成: status=%s agentCalled=%d err=%s", ok.Status, agentCalled, ok.Error)
	}
	if ok.Outputs["result"] != "done" {
		t.Fatalf("输出不符: %v", ok.Outputs)
	}

	rej := run(false)
	if rej.Status != StatusRejected || !strings.Contains(rej.Error, "不允许执行") {
		t.Fatalf("拒绝应返回 rejected: %s / %s", rej.Status, rej.Error)
	}
	if agentCalled != 0 {
		t.Fatalf("拒绝后不应调用 Agent，实际调用 %d 次", agentCalled)
	}
	if len(rej.NodeRuns) != 2 || rej.NodeRuns[1].Status != StatusRejected {
		t.Fatalf("应记录 rejected 的 hitl 节点: %+v", rej.NodeRuns)
	}
}

// TestRunToolNode 校验工具节点参数模板解析、输出变量登记与错误传播。
func TestRunToolNode(t *testing.T) {
	graph := Graph{
		Nodes: []Node{
			{ID: "start_1", Type: NodeStart, Label: "开始", Position: Position{X: 80, Y: 200}},
			{ID: "tool_2", Type: NodeTool, Label: "执行命令", Position: Position{X: 280, Y: 200}, Config: map[string]any{
				"tool_name": "Bash", "arguments": `{"command":"echo {{inputs.message}}"}`, "output_key": "scan_result",
			}},
			{ID: "output_3", Type: NodeOutput, Label: "输出", Position: Position{X: 480, Y: 200}, Config: map[string]any{
				"output_key": "result", "source_binding": map[string]any{"from": "outputs", "field": "scan_result"},
			}},
		},
		Edges: []Edge{
			{ID: "e1", Source: "start_1", Target: "tool_2"},
			{ID: "e2", Source: "tool_2", Target: "output_3"},
		},
	}
	var gotArgs map[string]any
	res := Run(context.Background(), RunOptions{
		RunID:  "run-tool",
		Graph:  graph,
		Inputs: map[string]any{"message": "hello-world"},
		Tool: func(_ context.Context, req ToolRequest) (string, bool, error) {
			gotArgs = req.Arguments
			return "hello-world", false, nil
		},
	})
	if res.Status != StatusCompleted {
		t.Fatalf("工具节点运行失败: %s", res.Error)
	}
	if gotArgs["command"] != "echo hello-world" {
		t.Fatalf("工具参数模板未解析: %v", gotArgs)
	}
	if res.Outputs["result"] != "hello-world" {
		t.Fatalf("输出变量不符: %v", res.Outputs)
	}

	errRes := Run(context.Background(), RunOptions{
		RunID:  "run-tool-err",
		Graph:  graph,
		Inputs: map[string]any{"message": "x"},
		Tool:   func(context.Context, ToolRequest) (string, bool, error) { return "permission denied", true, nil },
	})
	if errRes.Status != StatusFailed || !strings.Contains(errRes.Error, "permission denied") {
		t.Fatalf("工具返回错误应失败: %s / %s", errRes.Status, errRes.Error)
	}
}

// TestValidateGraphLimits 校验节点/连线数量上限。
func TestValidateGraphLimits(t *testing.T) {
	tooManyNodes := Graph{Nodes: make([]Node, MaxGraphNodes+1)}
	if err := ValidateGraph(&tooManyNodes); err == nil || !strings.Contains(err.Error(), "节点数超过上限") {
		t.Fatalf("超限节点数应被拒绝: %v", err)
	}
	tooManyEdges := Graph{
		Nodes: []Node{
			{ID: "s", Type: NodeStart},
			{ID: "o", Type: NodeOutput, Config: map[string]any{"output_key": "result"}},
		},
		Edges: make([]Edge, MaxGraphEdges+1),
	}
	if err := ValidateGraph(&tooManyEdges); err == nil || !strings.Contains(err.Error(), "连线数超过上限") {
		t.Fatalf("超限连线数应被拒绝: %v", err)
	}
}

// TestBuildDraft 校验自然语言草稿始终合法，并按关键词插入 hitl / condition。
func TestBuildDraft(t *testing.T) {
	cases := []struct {
		prompt     string
		wantHitl   bool
		wantCond   bool
		wantInNote string
	}{
		{"对 192.168.80.128 执行端口扫描并回传结果", true, false, "人工确认"},
		{"如果扫描结果包含漏洞关键字就输出报告", false, true, "条件节点"},
		{"统计日志文件里 ERROR 的数量", false, false, "变量引用格式"},
	}
	for _, tc := range cases {
		d := BuildDraft(tc.prompt)
		if err := ValidateGraph(&d.Graph); err != nil {
			t.Fatalf("草稿不合法 (%s): %v", tc.prompt, err)
		}
		hasHitl, hasCond := false, false
		for _, n := range d.Graph.Nodes {
			if n.Type == NodeHITL {
				hasHitl = true
			}
			if n.Type == NodeCondition {
				hasCond = true
			}
		}
		if hasHitl != tc.wantHitl || hasCond != tc.wantCond {
			t.Fatalf("草稿结构不符 (%s): hitl=%v cond=%v notes=%v", tc.prompt, hasHitl, hasCond, d.Notes)
		}
		if !strings.Contains(strings.Join(d.Notes, " "), tc.wantInNote) {
			t.Fatalf("草稿说明缺少 %q: %v", tc.wantInNote, d.Notes)
		}
		if d.Audit == nil || !d.Audit.Savable || d.Audit.HighRisk != tc.wantHitl || d.Audit.NeedsHITL != tc.wantHitl {
			t.Fatalf("草稿审计不符 (%s): %+v", tc.prompt, d.Audit)
		}
	}
}
