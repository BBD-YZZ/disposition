package server

import (
	"strings"
	"testing"

	"github.com/BBD-YZZ/disposition/workflow"
)

func TestParseLLMWorkflowDraftNormalizesAndAudits(t *testing.T) {
	raw := `{"name":"修复测试","graph":{
"nodes":[
 {"type":"start","config":{}},
 {"id":"scan","type":"tool","config":{"tool_name":"not_exist_tool","arguments":{"target":"{{inputs.message}}"}}},
 {"id":"cond","type":"condition","config":{}},
 {"id":"out","type":"output","config":{}}
],
"edges":[
 {"source":"start_1","target":"scan"},
 {"source":"scan","target":"cond"},
 {"source":"cond","target":"out"}
]}}`
	d, err := parseLLMWorkflowDraftWithTools(raw, "检查端口", []string{"bash", "read"})
	if err != nil {
		t.Fatalf("归一化后应通过校验: %v", err)
	}
	if d.Audit == nil || !d.Audit.Savable {
		t.Fatalf("应返回可保存的审计信息: %+v", d.Audit)
	}
	if d.Audit.HighRisk || d.Audit.NeedsHITL {
		t.Fatalf("普通目标不应被判为高风险: %+v", d.Audit)
	}
	if !strings.Contains(strings.Join(d.Audit.MissingFields, " "), "missing_tool_name: not_exist_tool") {
		t.Fatalf("缺失工具应记入 missing_fields: %v", d.Audit.MissingFields)
	}
	if len(d.Audit.Repaired) == 0 {
		t.Fatalf("应有自动修复记录: %+v", d.Audit)
	}

	byID := map[string]workflow.Node{}
	for _, n := range d.Graph.Nodes {
		byID[n.ID] = n
	}
	scan, ok := byID["scan"]
	if !ok {
		t.Fatalf("缺少 scan 节点: %+v", d.Graph.Nodes)
	}
	if scan.Type != workflow.NodeAgent {
		t.Fatalf("未知工具节点应降级为 agent，实际 %s", scan.Type)
	}
	if workflow.CfgString(scan.Config, "tool_name") != "" || workflow.CfgString(scan.Config, "arguments") != "" {
		t.Fatalf("降级后不应保留工具字段: %+v", scan.Config)
	}
	if workflow.CfgString(scan.Config, "instruction") == "" || workflow.CfgString(scan.Config, "output_key") == "" {
		t.Fatalf("降级 agent 应补默认指令与 output_key: %+v", scan.Config)
	}
	cond := byID["cond"]
	if expr := workflow.CfgString(cond.Config, "expression"); !strings.Contains(expr, "tool_result") {
		t.Fatalf("条件表达式应按上游输出自动补全，实际 %q", expr)
	}
	if cond.Label != "条件判断" {
		t.Fatalf("条件节点应补默认标签，实际 %q", cond.Label)
	}
	for _, e := range d.Graph.Edges {
		if e.Source == "cond" {
			if got := draftEdgeBranchHint(&e); got != "true" {
				t.Fatalf("条件出边应补 true 分支标记，实际 %q（%+v）", got, e)
			}
		}
	}
	if out := byID["out"]; !draftHasFieldBinding(out.Config, "source_binding") || workflow.CfgString(out.Config, "output_key") != "result" {
		t.Fatalf("输出节点应补默认 output_key 与取值绑定: %+v", out.Config)
	}
}

func TestParseLLMWorkflowDraftRepairsKeysArgsAndRisk(t *testing.T) {
	raw := `{"graph":{"nodes":[
 {"id":"s","type":"start","config":{}},
 {"id":"t","type":"tool","config":{"tool_name":"bash","arguments":"{bad","output_key":"dup"}},
 {"id":"a","type":"agent","config":{"instruction":"整理结果","output_key":"dup"}},
 {"id":"o1","type":"output","config":{"output_key":"result","source_binding":{"from":"outputs","field":"dup"}}},
 {"id":"o2","type":"output","config":{"output_key":"result","static_value":"固定"}}
],"edges":[
 {"id":"e1","source":"s","target":"t"},
 {"id":"e2","source":"t","target":"a"},
 {"id":"e3","source":"a","target":"o1"},
 {"id":"e4","source":"a","target":"o2"}
]}}`
	d, err := parseLLMWorkflowDraftWithTools(raw, "汇总日志", []string{"bash", "read", "write"})
	if err != nil {
		t.Fatalf("应修复重复 output_key 与非法 arguments: %v", err)
	}
	byID := map[string]workflow.Node{}
	for _, n := range d.Graph.Nodes {
		byID[n.ID] = n
	}
	if got := workflow.CfgString(byID["t"].Config, "arguments"); got != "{}" {
		t.Fatalf("非法 arguments 应置为 {}，实际 %q", got)
	}
	if got := workflow.CfgInt(byID["t"].Config, "timeout_seconds", 0); got != workflow.DefaultToolTimeoutSeconds {
		t.Fatalf("工具节点应补默认超时，实际 %d", got)
	}
	if got := workflow.CfgString(byID["t"].Config, "output_key"); got != "dup" {
		t.Fatalf("先出现的显式 output_key 应保留，实际 %q", got)
	}
	if got := workflow.CfgString(byID["a"].Config, "output_key"); got != "dup_2" {
		t.Fatalf("重复 output_key 应加后缀，实际 %q", got)
	}
	if got := workflow.CfgString(byID["o1"].Config, "output_key"); got != "result" {
		t.Fatalf("输出节点 1 output_key 应为 result，实际 %q", got)
	}
	if got := workflow.CfgString(byID["o2"].Config, "output_key"); got != "result_2" {
		t.Fatalf("重复输出 output_key 应加后缀，实际 %q", got)
	}
	if len(d.Audit.RiskWarnings) == 0 || !strings.Contains(strings.Join(d.Audit.RiskWarnings, " "), "不是合法 JSON 对象") {
		t.Fatalf("非法 arguments 应产生风险提示: %v", d.Audit.RiskWarnings)
	}

	// 对象形式 arguments 自动序列化；高风险语义且无 HITL → 预警。
	rawObj := `{"graph":{"nodes":[
 {"id":"s","type":"start","config":{}},
 {"id":"t","type":"tool","config":{"tool_name":"bash","arguments":{"command":"rm -rf /tmp/x"},"output_key":"t_out"}},
 {"id":"o","type":"output","config":{"output_key":"result","source_binding":{"from":"outputs","field":"t_out"}}}
],"edges":[{"source":"s","target":"t"},{"source":"t","target":"o"}]}}`
	d2, err := parseLLMWorkflowDraftWithTools(rawObj, "清理临时文件", []string{"bash"})
	if err != nil {
		t.Fatalf("对象 arguments 应被序列化修复: %v", err)
	}
	byID2 := map[string]workflow.Node{}
	for _, n := range d2.Graph.Nodes {
		byID2[n.ID] = n
	}
	if got := workflow.CfgString(byID2["t"].Config, "arguments"); got != `{"command":"rm -rf /tmp/x"}` {
		t.Fatalf("对象 arguments 应序列化为 JSON 字符串，实际 %q", got)
	}
	if !d2.Audit.HighRisk || d2.Audit.NeedsHITL || len(d2.Audit.RiskWarnings) == 0 {
		t.Fatalf("高风险且无 HITL 应标记 high_risk 并产生风险提示: %+v", d2.Audit)
	}
}

func TestParseLLMWorkflowDraftRiskNeedsHITL(t *testing.T) {
	noHitl := `{"graph":{"nodes":[
 {"id":"s","type":"start","config":{}},
 {"id":"a","type":"agent","config":{"instruction":"利用漏洞并删除目标数据","output_key":"agent_result"}},
 {"id":"o","type":"output","config":{"output_key":"result","source_binding":{"from":"outputs","field":"agent_result"}}}
],"edges":[{"source":"s","target":"a"},{"source":"a","target":"o"}]}}`
	d, err := parseLLMWorkflowDraft(noHitl, "利用漏洞")
	if err != nil {
		t.Fatalf("解析失败: %v", err)
	}
	if !d.Audit.HighRisk || d.Audit.NeedsHITL {
		t.Fatalf("高风险无审批应标记 high_risk=true、needs_hitl=false: %+v", d.Audit)
	}
	if len(d.Audit.RiskWarnings) == 0 || !strings.Contains(strings.Join(d.Audit.RiskWarnings, " "), "HITL") {
		t.Fatalf("应提示缺少 HITL 节点: %v", d.Audit.RiskWarnings)
	}

	withHitl := `{"graph":{"nodes":[
 {"id":"s","type":"start","config":{}},
 {"id":"h","type":"hitl","config":{"prompt":"确认删除？","reviewer":"human"}},
 {"id":"a","type":"agent","config":{"instruction":"利用漏洞并删除目标数据","output_key":"agent_result"}},
 {"id":"o","type":"output","config":{"output_key":"result","source_binding":{"from":"outputs","field":"agent_result"}}}
],"edges":[{"source":"s","target":"h"},{"source":"h","target":"a"},{"source":"a","target":"o"}]}}`
	d2, err := parseLLMWorkflowDraft(withHitl, "利用漏洞")
	if err != nil {
		t.Fatalf("解析失败: %v", err)
	}
	if !d2.Audit.HighRisk || !d2.Audit.NeedsHITL {
		t.Fatalf("高风险且有审批应标记 high_risk=true、needs_hitl=true: %+v", d2.Audit)
	}
}

func TestParseLLMWorkflowDraftMergesModelAudit(t *testing.T) {
	raw := `{"name":"模型审计","audit":{"missing_fields":["缺少 nuclei 工具"],"assumptions":["默认使用 auto 智能体"],"risk_warnings":["请人工复核"]},"graph":{"nodes":[
 {"id":"s","type":"start","config":{}},
 {"id":"a","type":"agent","config":{"instruction":"收集信息","output_key":"agent_result"}},
 {"id":"o","type":"output","config":{"output_key":"result","source_binding":{"from":"outputs","field":"agent_result"}}}
],"edges":[{"source":"s","target":"a"},{"source":"a","target":"o"}]}}`
	d, err := parseLLMWorkflowDraft(raw, "收集信息")
	if err != nil {
		t.Fatalf("解析失败: %v", err)
	}
	if !strings.Contains(strings.Join(d.Audit.MissingFields, " "), "缺少 nuclei 工具") ||
		!strings.Contains(strings.Join(d.Audit.Assumptions, " "), "默认使用 auto 智能体") ||
		!strings.Contains(strings.Join(d.Audit.RiskWarnings, " "), "请人工复核") {
		t.Fatalf("模型自报审计应合并进返回结果: %+v", d.Audit)
	}
}
