package server

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/BBD-YZZ/disposition/workflow"
)

// normalizeWorkflowDraftGraph 对模型生成的图做归一化自动修复，并产出风险审计。
// 只修复可确定的格式/缺省问题，不伪造业务语义；无法修复的问题仍交给 ValidateGraph 拒绝。
func normalizeWorkflowDraftGraph(g *workflow.Graph, knownTools map[string]bool, prompt string) *workflow.DraftAudit {
	audit := &workflow.DraftAudit{}
	rep := func(format string, args ...any) {
		audit.Repaired = appendUniqueStrings(audit.Repaired, fmt.Sprintf(format, args...))
	}
	assume := func(format string, args ...any) {
		audit.Assumptions = appendUniqueStrings(audit.Assumptions, fmt.Sprintf(format, args...))
	}
	warn := func(format string, args ...any) {
		audit.RiskWarnings = appendUniqueStrings(audit.RiskWarnings, fmt.Sprintf(format, args...))
	}

	usedIDs := make(map[string]bool, len(g.Nodes))
	labelFilled, posFilled := 0, 0
	for i := range g.Nodes {
		n := &g.Nodes[i]
		n.ID = strings.TrimSpace(n.ID)
		n.Type = strings.ToLower(strings.TrimSpace(n.Type))
		n.Label = strings.TrimSpace(n.Label)
		if n.Config == nil {
			n.Config = map[string]any{}
		}
		if n.ID == "" {
			base := n.Type
			if base == "" {
				base = "node"
			}
			for seq := i + 1; ; seq++ {
				cand := fmt.Sprintf("%s_%d", base, seq)
				if !usedIDs[cand] {
					n.ID = cand
					rep("节点 #%d 缺少 id，已自动生成 %s", i+1, n.ID)
					break
				}
			}
		}
		usedIDs[n.ID] = true
		if n.Type == "" {
			n.Type = inferDraftNodeType(n.Config)
			rep("节点「%s」缺少 type，已按配置推断为 %s", n.ID, n.Type)
		}
		if n.Label == "" {
			n.Label = draftDefaultLabel(n.Type)
			labelFilled++
		}
		if n.Position.X == 0 && n.Position.Y == 0 {
			posFilled++
		}
	}
	if labelFilled > 0 {
		rep("已为 %d 个节点补全默认标签", labelFilled)
	}

	// 先登记显式 output_key（重复则加后缀），再给缺失的节点分配默认值，避免默认值挤占显式名称。
	usedOutKeys := make(map[string]bool)
	var missingOutKey []*workflow.Node
	for i := range g.Nodes {
		n := &g.Nodes[i]
		if n.Type != workflow.NodeAgent && n.Type != workflow.NodeTool && n.Type != workflow.NodeOutput {
			continue
		}
		rawKey := strings.TrimSpace(workflow.CfgString(n.Config, "output_key"))
		if rawKey == "" {
			missingOutKey = append(missingOutKey, n)
			continue
		}
		unique := rawKey
		for seq := 2; usedOutKeys[unique]; seq++ {
			unique = fmt.Sprintf("%s_%d", rawKey, seq)
		}
		if unique != rawKey {
			rep("节点「%s」的 output_key %q 重复，已改为 %q", n.ID, rawKey, unique)
		}
		n.Config["output_key"] = unique
		usedOutKeys[unique] = true
	}
	for _, n := range missingOutKey {
		base := "result"
		switch n.Type {
		case workflow.NodeAgent:
			base = "agent_result"
		case workflow.NodeTool:
			base = "tool_result"
		}
		unique := base
		for seq := 2; usedOutKeys[unique]; seq++ {
			unique = fmt.Sprintf("%s_%d", base, seq)
		}
		n.Config["output_key"] = unique
		usedOutKeys[unique] = true
		rep("节点「%s」缺少 output_key，已自动补为 %q", n.ID, unique)
	}

	var (
		agentKeyDefaulted, agentParamDefaulted, agentInstructionDefaulted int
		toolArgsDefaulted, toolArgsConverted, toolArgsInvalid             int
		toolTimeoutDefaulted, toolTimeoutClamped                         int
		condBranchRepaired                                               int
		hitlPromptDefaulted, hitlReviewerDefaulted                       int
	)

	normalizeAgent := func(n *workflow.Node, defaultInstruction string) {
		cfg := n.Config
		if workflow.CfgString(cfg, "agent_key") == "" {
			cfg["agent_key"] = "auto"
			agentKeyDefaulted++
		}
		if workflow.CfgString(cfg, "instruction") == "" && !draftHasFieldBinding(cfg, "input_binding") {
			cfg["instruction"] = defaultInstruction
			agentInstructionDefaulted++
		}
		changed := false
		if workflow.CfgInt(cfg, "max_turns", 0) <= 0 {
			cfg["max_turns"] = 20
			changed = true
		}
		if workflow.CfgInt(cfg, "timeout_seconds", 0) <= 0 {
			cfg["timeout_seconds"] = 300
			changed = true
		}
		if changed {
			agentParamDefaulted++
		}
	}

	for i := range g.Nodes {
		n := &g.Nodes[i]
		cfg := n.Config
		switch n.Type {
		case workflow.NodeAgent:
			normalizeAgent(n, fmt.Sprintf("完成工作流步骤「%s」并输出可验证结论。\n目标：{{inputs.message}}", n.Label))
		case workflow.NodeTool:
			toolName := workflow.CfgString(cfg, "tool_name")
			unknown := toolName == ""
			if !unknown && knownTools != nil && !knownTools[strings.ToLower(toolName)] {
				unknown = true
			}
			if unknown {
				shown := toolName
				if shown == "" {
					shown = "(空)"
				}
				audit.MissingFields = appendUniqueStrings(audit.MissingFields,
					fmt.Sprintf("missing_tool_name: %s（节点「%s」引用的工具不可用，已降级为 Agent 节点）", shown, n.ID))
				n.Type = workflow.NodeAgent
				delete(cfg, "tool_name")
				delete(cfg, "arguments")
				normalizeAgent(n, fmt.Sprintf("原计划调用工具 %s，但当前不可用；请使用现有工具完成该步骤并给出可验证结论。\n目标：{{inputs.message}}", shown))
				continue
			}
			rawArgs, hasArgs := cfg["arguments"]
			switch {
			case !hasArgs || rawArgs == nil || strings.TrimSpace(fmt.Sprint(rawArgs)) == "":
				cfg["arguments"] = "{}"
				toolArgsDefaulted++
			default:
				switch v := rawArgs.(type) {
				case string:
					s := strings.TrimSpace(v)
					var parsed map[string]any
					if err := json.Unmarshal([]byte(s), &parsed); err != nil || parsed == nil {
						orig := s
						if r := []rune(orig); len(r) > 120 {
							orig = string(r[:120]) + "…"
						}
						cfg["arguments"] = "{}"
						toolArgsInvalid++
						warn("工具节点「%s」的 arguments 不是合法 JSON 对象，已置为 {}，请手动补充参数（原值：%s）", n.Label, orig)
					}
				default:
					b, err := json.Marshal(v)
					var parsed map[string]any
					if err != nil || json.Unmarshal(b, &parsed) != nil || parsed == nil {
						cfg["arguments"] = "{}"
						warn("工具节点「%s」的 arguments 不是合法 JSON 对象，已置为 {}，请手动补充参数", n.Label)
					} else {
						cfg["arguments"] = string(b)
						toolArgsConverted++
					}
				}
			}
			timeout := workflow.CfgInt(cfg, "timeout_seconds", 0)
			if timeout <= 0 {
				cfg["timeout_seconds"] = workflow.DefaultToolTimeoutSeconds
				toolTimeoutDefaulted++
			} else if timeout > workflow.MaxToolTimeoutSeconds {
				cfg["timeout_seconds"] = workflow.MaxToolTimeoutSeconds
				toolTimeoutClamped++
			}
		case workflow.NodeCondition:
			if workflow.CfgString(cfg, "expression") == "" {
				expr := defaultDraftConditionExpression(g, n.ID)
				cfg["expression"] = expr
				rep("条件节点「%s」缺少表达式，已补为 %s", n.Label, expr)
			}
		case workflow.NodeHITL:
			if workflow.CfgString(cfg, "prompt") == "" {
				cfg["prompt"] = fmt.Sprintf("请确认是否继续后续工作流步骤「%s」：\n{{inputs.message}}", n.Label)
				hitlPromptDefaulted++
			}
			if workflow.CfgString(cfg, "reviewer") == "" {
				cfg["reviewer"] = "human"
				hitlReviewerDefaulted++
			}
		case workflow.NodeOutput:
			if workflow.CfgString(cfg, "static_value") == "" && !draftHasFieldBinding(cfg, "source_binding") {
				cfg["source_binding"] = map[string]any{"from": "previous", "field": "output"}
				rep("输出节点「%s」未配置取值来源，已默认绑定上一步输出", n.Label)
			}
		}
	}

	// 条件节点出边缺分支标记时按顺序补 true/false（保留已有标记，重复标记交给校验拒绝）。
	nodeTypes := make(map[string]string, len(g.Nodes))
	for i := range g.Nodes {
		nodeTypes[g.Nodes[i].ID] = g.Nodes[i].Type
	}
	usedBranches := make(map[string]map[string]bool)
	for i := range g.Edges {
		e := &g.Edges[i]
		e.Source = strings.TrimSpace(e.Source)
		e.Target = strings.TrimSpace(e.Target)
		e.Label = strings.TrimSpace(e.Label)
		if e.Config == nil {
			e.Config = map[string]any{}
		}
		if nodeTypes[e.Source] != workflow.NodeCondition {
			continue
		}
		if hint := draftEdgeBranchHint(e); hint != "" {
			if usedBranches[e.Source] == nil {
				usedBranches[e.Source] = map[string]bool{}
			}
			usedBranches[e.Source][hint] = true
		}
	}
	for i := range g.Edges {
		e := &g.Edges[i]
		if nodeTypes[e.Source] != workflow.NodeCondition || draftEdgeBranchHint(e) != "" {
			continue
		}
		used := usedBranches[e.Source]
		if used == nil {
			used = map[string]bool{}
			usedBranches[e.Source] = used
		}
		branch := ""
		switch {
		case !used["true"]:
			branch = "true"
		case !used["false"]:
			branch = "false"
		default:
			continue // 超过两条分支，交给校验报错
		}
		used[branch] = true
		e.Config["branch"] = branch
		if strings.TrimSpace(e.Label) == "" {
			if branch == "true" {
				e.Label = "是"
			} else {
				e.Label = "否"
			}
		}
		condBranchRepaired++
	}

	if agentInstructionDefaulted > 0 {
		rep("已为 %d 个 Agent 节点补全默认指令", agentInstructionDefaulted)
	}
	if agentKeyDefaulted > 0 {
		assume("%d 个 Agent 节点未填写 agent_key，已默认使用 auto 智能体", agentKeyDefaulted)
	}
	if agentParamDefaulted > 0 {
		assume("Agent 节点缺失或非法的 max_turns / timeout_seconds 已使用默认值（20 轮 / 300 秒）")
	}
	if toolArgsDefaulted > 0 {
		assume("%d 个工具节点未填写 arguments，已默认置为 {}", toolArgsDefaulted)
	}
	if toolArgsConverted > 0 {
		rep("%d 个工具节点的 arguments 以对象形式给出，已序列化为 JSON 字符串", toolArgsConverted)
	}
	if toolTimeoutDefaulted > 0 {
		assume("%d 个工具节点未填写 timeout_seconds，已默认使用 %d 秒", toolTimeoutDefaulted, workflow.DefaultToolTimeoutSeconds)
	}
	if toolTimeoutClamped > 0 {
		rep("%d 个工具节点的 timeout_seconds 超过上限，已截断为 %d 秒", toolTimeoutClamped, workflow.MaxToolTimeoutSeconds)
	}
	if condBranchRepaired > 0 {
		rep("已为条件节点出边补全 %d 条分支标记（是/否）", condBranchRepaired)
	}
	if hitlPromptDefaulted > 0 {
		assume("%d 个 HITL 节点未填写 prompt，已使用默认审批提示", hitlPromptDefaulted)
	}
	if hitlReviewerDefaulted > 0 {
		assume("%d 个 HITL 节点未填写 reviewer，已默认 human", hitlReviewerDefaulted)
	}

	audit.HighRisk = workflow.HighRiskText(prompt) || workflow.GraphHasHighRisk(g)
	audit.NeedsHITL = workflow.GraphHasHITL(g)
	if audit.HighRisk && !audit.NeedsHITL {
		warn("检测到高风险动作语义，但流程中没有 HITL 人工审批节点；运行前请补充审批节点或确认风险可接受。")
	} else if audit.HighRisk {
		warn("检测到高风险动作语义；流程已包含 HITL 人工审批节点，请确认它位于高风险步骤之前。")
	}
	return audit
}

func inferDraftNodeType(cfg map[string]any) string {
	switch {
	case workflow.CfgString(cfg, "tool_name") != "":
		return workflow.NodeTool
	case workflow.CfgString(cfg, "expression") != "":
		return workflow.NodeCondition
	case workflow.CfgString(cfg, "instruction") != "":
		return workflow.NodeAgent
	case draftHasFieldBinding(cfg, "source_binding") || workflow.CfgString(cfg, "static_value") != "":
		return workflow.NodeOutput
	case workflow.CfgString(cfg, "prompt") != "":
		return workflow.NodeHITL
	default:
		return workflow.NodeAgent
	}
}

func draftDefaultLabel(nodeType string) string {
	switch nodeType {
	case workflow.NodeStart:
		return "开始"
	case workflow.NodeTool:
		return "工具"
	case workflow.NodeCondition:
		return "条件判断"
	case workflow.NodeHITL:
		return "人工确认"
	case workflow.NodeOutput:
		return "输出"
	case workflow.NodeEnd:
		return "结束"
	case workflow.NodeAgent:
		return "Agent"
	default:
		return nodeType
	}
}

// draftHasFieldBinding 判断配置里是否存在非空的字段绑定对象（支持 map 与 JSON 字符串两种写法）。
func draftHasFieldBinding(cfg map[string]any, key string) bool {
	raw, ok := cfg[key]
	if !ok || raw == nil {
		return false
	}
	nonEmpty := func(m map[string]any) bool {
		return strings.TrimSpace(workflow.CfgString(m, "from")) != "" || strings.TrimSpace(workflow.CfgString(m, "field")) != ""
	}
	switch v := raw.(type) {
	case map[string]any:
		return nonEmpty(v)
	case string:
		s := strings.TrimSpace(v)
		if s == "" || s == "{}" {
			return false
		}
		var m map[string]any
		if json.Unmarshal([]byte(s), &m) == nil {
			return nonEmpty(m)
		}
		return true
	}
	return false
}

// draftEdgeBranchHint 识别边的分支标记（与 workflow 内部 branchHint 保持同一套写法）。
func draftEdgeBranchHint(e *workflow.Edge) string {
	raw := workflow.CfgString(e.Config, "branch")
	if raw == "" {
		raw = strings.TrimSpace(e.Label)
	}
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "true", "yes", "y", "是":
		return "true"
	case "false", "no", "n", "否":
		return "false"
	default:
		return ""
	}
}

// defaultDraftConditionExpression 为缺失表达式的条件节点生成默认判断：优先判断上游节点输出是否非空。
func defaultDraftConditionExpression(g *workflow.Graph, nodeID string) string {
	for _, e := range g.Edges {
		if strings.TrimSpace(e.Target) != nodeID {
			continue
		}
		for _, n := range g.Nodes {
			if n.ID != strings.TrimSpace(e.Source) {
				continue
			}
			if n.Type != workflow.NodeAgent && n.Type != workflow.NodeTool {
				continue
			}
			if key := workflow.CfgString(n.Config, "output_key"); key != "" {
				return fmt.Sprintf(`{{outputs.%s}} != ""`, key)
			}
		}
	}
	return `{{previous.output}} != ""`
}

func appendUniqueStrings(dst []string, values ...string) []string {
	seen := make(map[string]bool, len(dst)+len(values))
	for _, v := range dst {
		seen[v] = true
	}
	for _, v := range values {
		v = strings.TrimSpace(v)
		if v == "" || seen[v] {
			continue
		}
		seen[v] = true
		dst = append(dst, v)
	}
	return dst
}
