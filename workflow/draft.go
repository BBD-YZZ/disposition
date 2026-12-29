package workflow

import (
	"fmt"
	"regexp"
	"strings"
)

// 自然语言草稿：把一句目标描述变成可校验、可在画布继续编辑的工作流图。
// 采用确定性的规则模板（不调用模型），保证每次都能生成合法草稿：
//   start → [hitl（命中高风险关键词时）] → agent → [condition（命中分支语义时）] → output* → end
// 生成结果会立即过一遍 ValidateGraph，确保保存前不会产出非法图。

// Draft 是自然语言生成的草稿工作流。Generator 表示来源：rule（规则模板）/ llm（模型生成）/ rule_fallback（模型失败回退）。
type Draft struct {
	Name        string      `json:"name"`
	Description string      `json:"description"`
	Graph       Graph       `json:"graph"`
	Notes       []string    `json:"notes"`
	Generator   string      `json:"generator,omitempty"`
	Audit       *DraftAudit `json:"audit,omitempty"`
}

// DraftAudit 是草稿的自动修复与风险审计结果，随草稿返回给前端展示。
type DraftAudit struct {
	Savable       bool     `json:"savable"`
	Validation    string   `json:"validation,omitempty"`
	Repaired      []string `json:"repaired,omitempty"`
	MissingFields []string `json:"missing_fields,omitempty"`
	RiskWarnings  []string `json:"risk_warnings,omitempty"`
	Assumptions   []string `json:"assumptions,omitempty"`
	HighRisk      bool     `json:"high_risk"`
	NeedsHITL     bool     `json:"needs_hitl"`
}

// HighRiskText 判断文本是否命中高风险动作关键词（规则草稿与审计共用）。
func HighRiskText(s string) bool {
	return draftHighRiskRe.MatchString(s)
}

// GraphHasHighRisk 判断图中是否包含高风险语义（标签/指令/工具参数/显式风险标记）。
func GraphHasHighRisk(g *Graph) bool {
	if g == nil {
		return false
	}
	for _, n := range g.Nodes {
		cfg := n.Config
		if strings.EqualFold(CfgString(cfg, "risk_level"), "high") ||
			strings.EqualFold(CfgString(cfg, "requires_human_confirmation"), "true") {
			return true
		}
		for _, text := range []string{
			n.Label, CfgString(cfg, "instruction"), CfgString(cfg, "prompt"),
			CfgString(cfg, "tool_name"), CfgString(cfg, "arguments"), CfgString(cfg, "static_value"),
		} {
			if draftHighRiskRe.MatchString(text) {
				return true
			}
		}
	}
	return false
}

// GraphHasHITL 判断图中是否存在人工审批节点。
func GraphHasHITL(g *Graph) bool {
	if g == nil {
		return false
	}
	for _, n := range g.Nodes {
		if strings.EqualFold(strings.TrimSpace(n.Type), NodeHITL) {
			return true
		}
	}
	return false
}

var draftHighRiskRe = regexp.MustCompile(`(?i)(隔离|封禁|加固|修复|执行|命令|脚本|删除|清理|阻断|封锁|攻击|利用|getshell|shell|payload|exploit|写入|修改|提权|爆破|横向|持久化|poc|注入)`)
var draftBranchRe = regexp.MustCompile(`(?i)(如果|若|判断|是否|条件|分支|when|if\b|存在)`)

// BuildDraft 根据自然语言目标生成工作流草稿。
func BuildDraft(prompt string) *Draft {
	prompt = strings.TrimSpace(prompt)
	if prompt == "" {
		prompt = "执行指定任务并输出结果"
	}
	name := "草稿 · " + firstLine(prompt, 18)
	highRisk := draftHighRiskRe.MatchString(prompt)
	withCondition := draftBranchRe.MatchString(prompt)

	d := &Draft{Name: name, Description: prompt}
	var notes []string

	// 横向排布坐标：命中 hitl / condition 时动态拉伸，保证画布打开就可读。
	x := 80.0
	const y = 220.0
	nextX := func() float64 {
		cur := x
		x += 200
		return cur
	}

	id := 0
	addNode := func(nodeType, label string, pos Position, cfg map[string]any) string {
		id++
		nid := fmt.Sprintf("%s_%d", nodeType, id)
		if cfg == nil {
			cfg = map[string]any{}
		}
		d.Graph.Nodes = append(d.Graph.Nodes, Node{ID: nid, Type: nodeType, Label: label, Position: pos, Config: cfg})
		return nid
	}
	edgeIdx := 0
	addEdge := func(src, dst, label string, cfg map[string]any) {
		edgeIdx++
		if cfg == nil {
			cfg = map[string]any{}
		}
		d.Graph.Edges = append(d.Graph.Edges, Edge{
			ID: fmt.Sprintf("e%d", edgeIdx), Source: src, Target: dst, Label: label, Config: cfg,
		})
	}

	startID := addNode(NodeStart, "开始", Position{X: nextX(), Y: y}, nil)
	prev := startID

	if highRisk {
		hitlID := addNode(NodeHITL, "执行前人工确认", Position{X: nextX(), Y: y}, map[string]any{
			"prompt":   "请确认是否执行以下工作流任务：\n{{inputs.message}}",
			"reviewer": "human",
		})
		addEdge(prev, hitlID, "", nil)
		prev = hitlID
		notes = append(notes, "检测到高风险动作关键词，已插入人工确认（HITL）节点；运行到该节点会暂停等待人工批准。")
	}

	agentID := addNode(NodeAgent, "执行任务", Position{X: nextX(), Y: y}, map[string]any{
		"agent_key":       "auto",
		"instruction":     prompt,
		"output_key":      "agent_result",
		"max_turns":       20,
		"timeout_seconds": 300,
	})
	addEdge(prev, agentID, "", nil)
	prev = agentID

	if withCondition {
		condID := addNode(NodeCondition, "结果是否非空", Position{X: nextX(), Y: y}, map[string]any{
			"expression": `{{outputs.agent_result}} != ""`,
		})
		addEdge(prev, condID, "", nil)
		// 输出节点是终点（不能有出边），因此用坐标上下分叉：是走上方输出、否走下方输出。
		x += 40
		okOutput := addNode(NodeOutput, "结果输出", Position{X: x, Y: y - 90}, map[string]any{
			"output_key": "result",
			"source_binding": map[string]any{
				"from":  "outputs",
				"field": "agent_result",
			},
		})
		badOutput := addNode(NodeOutput, "空结果提示", Position{X: x, Y: y + 90}, map[string]any{
			"output_key":   "error",
			"static_value": "上游 Agent 节点没有产出结果，请检查节点指令或输入。",
		})
		addEdge(condID, okOutput, "是", map[string]any{"branch": "true"})
		addEdge(condID, badOutput, "否", map[string]any{"branch": "false"})
		notes = append(notes, "检测到分支语义，已加入条件节点判断 agent_result 是否非空（是/否两条分支）。")
	} else {
		outputID := addNode(NodeOutput, "结果输出", Position{X: nextX(), Y: y}, map[string]any{
			"output_key": "result",
			"source_binding": map[string]any{
				"from":  "outputs",
				"field": "agent_result",
			},
		})
		addEdge(prev, outputID, "", nil)
	}

	notes = append(notes, "Agent 节点默认使用 auto 智能体、20 轮上限、300 秒超时；可在画布中调整智能体、指令与输出变量。")
	notes = append(notes, "变量引用格式：{{inputs.message}}、{{previous.output}}、{{outputs.agent_result}}。")

	d.Notes = notes
	if err := ValidateGraph(&d.Graph); err != nil {
		// 理论上不会发生；兜底返回最小合法草稿，避免把非法图交给画布。
		d.Graph = minimalDraftGraph(prompt)
		d.Notes = append(d.Notes, "草稿模板校验失败，已回退为最小流程："+err.Error())
	}
	audit := &DraftAudit{Savable: true, HighRisk: highRisk, NeedsHITL: GraphHasHITL(&d.Graph)}
	if audit.HighRisk && !audit.NeedsHITL {
		audit.RiskWarnings = append(audit.RiskWarnings, "检测到高风险动作语义，但流程中没有 HITL 人工审批节点，请确认后再运行。")
	}
	d.Audit = audit
	return d
}

func minimalDraftGraph(prompt string) Graph {
	g := Graph{}
	g.Nodes = []Node{
		{ID: "start_1", Type: NodeStart, Label: "开始", Position: Position{X: 80, Y: 220}},
		{ID: "agent_2", Type: NodeAgent, Label: "执行任务", Position: Position{X: 280, Y: 220}, Config: map[string]any{
			"agent_key": "auto", "instruction": prompt, "output_key": "agent_result", "max_turns": 20, "timeout_seconds": 300,
		}},
		{ID: "output_3", Type: NodeOutput, Label: "结果输出", Position: Position{X: 480, Y: 220}, Config: map[string]any{
			"output_key": "result", "source_binding": map[string]any{"from": "outputs", "field": "agent_result"},
		}},
	}
	g.Edges = []Edge{
		{ID: "e1", Source: "start_1", Target: "agent_2"},
		{ID: "e2", Source: "agent_2", Target: "output_3"},
	}
	return g
}
