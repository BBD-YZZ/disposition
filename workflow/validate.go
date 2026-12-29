package workflow

import (
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"
)

// 图校验：节点/连线合法性、拓扑约束、节点配置、DAG 无环、从 start 可达且能到达 output/end。
// 保存工作流与启动运行前都会执行同一套校验。

var allowedNodeTypes = map[string]bool{
	NodeStart:     true,
	NodeAgent:     true,
	NodeTool:      true,
	NodeCondition: true,
	NodeHITL:      true,
	NodeOutput:    true,
	NodeEnd:       true,
}

// 图规模上限：防止模型或误操作生成超大图导致校验/调度/画布渲染失去响应。
const (
	MaxGraphNodes = 200
	MaxGraphEdges = 400
)

// ParseGraph 解析图 JSON 并做规范化（不改动语义）。
func ParseGraph(raw []byte) (*Graph, error) {
	var g Graph
	if len(strings.TrimSpace(string(raw))) == 0 {
		return nil, fmt.Errorf("工作流图为空")
	}
	if err := json.Unmarshal(raw, &g); err != nil {
		return nil, fmt.Errorf("工作流图 JSON 解析失败: %w", err)
	}
	normalizeGraph(&g)
	return &g, nil
}

// ValidateGraph 校验工作流图定义；返回带节点名/ID 的中文错误信息。
func ValidateGraph(g *Graph) error {
	if g == nil {
		return fmt.Errorf("工作流图为空")
	}
	normalizeGraph(g)
	if err := validateNodeDefinitions(g); err != nil {
		return err
	}
	idx := buildGraphIndex(g)
	if err := validateGraphEdges(g, idx); err != nil {
		return err
	}
	if err := validateNodeTopology(idx); err != nil {
		return err
	}
	if err := validateNodeConfigs(idx); err != nil {
		return err
	}
	if err := validateDAG(idx); err != nil {
		return err
	}
	return validateReachability(idx)
}

type graphIndex struct {
	nodes    map[string]Node
	outgoing map[string][]Edge
	incoming map[string][]Edge
}

func buildGraphIndex(g *Graph) *graphIndex {
	idx := &graphIndex{
		nodes:    make(map[string]Node, len(g.Nodes)),
		outgoing: make(map[string][]Edge),
		incoming: make(map[string][]Edge),
	}
	for _, n := range g.Nodes {
		if n.ID == "" {
			continue
		}
		idx.nodes[n.ID] = n
	}
	for _, e := range g.Edges {
		if _, ok := idx.nodes[e.Source]; !ok {
			continue
		}
		if _, ok := idx.nodes[e.Target]; !ok {
			continue
		}
		idx.outgoing[e.Source] = append(idx.outgoing[e.Source], e)
		idx.incoming[e.Target] = append(idx.incoming[e.Target], e)
	}
	for src := range idx.outgoing {
		sortEdgesByCanvas(idx.outgoing[src], idx.nodes)
	}
	return idx
}

func sortEdgesByCanvas(edges []Edge, nodes map[string]Node) {
	sort.SliceStable(edges, func(i, j int) bool {
		a, b := nodes[edges[i].Target], nodes[edges[j].Target]
		if a.Position.Y != b.Position.Y {
			return a.Position.Y < b.Position.Y
		}
		if a.Position.X != b.Position.X {
			return a.Position.X < b.Position.X
		}
		return edges[i].Target < edges[j].Target
	})
}

func sortNodeIDsByCanvas(ids []string, nodes map[string]Node) {
	sort.SliceStable(ids, func(i, j int) bool {
		a, b := nodes[ids[i]], nodes[ids[j]]
		if a.Position.Y != b.Position.Y {
			return a.Position.Y < b.Position.Y
		}
		if a.Position.X != b.Position.X {
			return a.Position.X < b.Position.X
		}
		return ids[i] < ids[j]
	})
}

func nodeDisplayName(n Node) string {
	if n.Label != "" {
		return n.Label
	}
	return n.ID
}

func validateNodeDefinitions(g *Graph) error {
	if len(g.Nodes) > MaxGraphNodes {
		return fmt.Errorf("工作流节点数超过上限 %d（当前 %d）", MaxGraphNodes, len(g.Nodes))
	}
	seen := make(map[string]bool, len(g.Nodes))
	for _, n := range g.Nodes {
		if n.ID == "" {
			return fmt.Errorf("工作流存在空节点 ID")
		}
		if seen[n.ID] {
			return fmt.Errorf("工作流存在重复节点 ID: %s", n.ID)
		}
		seen[n.ID] = true
		nodeType := strings.ToLower(strings.TrimSpace(n.Type))
		if nodeType == "" {
			return fmt.Errorf("节点「%s」缺少节点类型", n.ID)
		}
		if !allowedNodeTypes[nodeType] {
			return fmt.Errorf("节点「%s」使用了未知节点类型: %s", n.ID, n.Type)
		}
	}
	return nil
}

func validateGraphEdges(g *Graph, idx *graphIndex) error {
	if len(g.Edges) > MaxGraphEdges {
		return fmt.Errorf("工作流连线数超过上限 %d（当前 %d）", MaxGraphEdges, len(g.Edges))
	}
	seen := make(map[string]bool, len(g.Edges))
	for _, e := range g.Edges {
		if e.ID != "" {
			if seen[e.ID] {
				return fmt.Errorf("工作流存在重复连线 ID: %s", e.ID)
			}
			seen[e.ID] = true
		}
		if e.Source == "" || e.Target == "" {
			return fmt.Errorf("工作流存在源或目标为空的连线")
		}
		if e.Source == e.Target {
			return fmt.Errorf("连线「%s」不能自环", e.ID)
		}
		if _, ok := idx.nodes[e.Source]; !ok {
			return fmt.Errorf("连线「%s」引用了不存在的源节点: %s", e.ID, e.Source)
		}
		if _, ok := idx.nodes[e.Target]; !ok {
			return fmt.Errorf("连线「%s」引用了不存在的目标节点: %s", e.ID, e.Target)
		}
	}
	return nil
}

func explicitStartNodeIDs(idx *graphIndex) []string {
	var ids []string
	for id, n := range idx.nodes {
		if n.Type == NodeStart {
			ids = append(ids, id)
		}
	}
	sortNodeIDsByCanvas(ids, idx.nodes)
	return ids
}

func outputNodeIDs(idx *graphIndex) []string {
	var ids []string
	for id, n := range idx.nodes {
		if n.Type == NodeOutput {
			ids = append(ids, id)
		}
	}
	sortNodeIDsByCanvas(ids, idx.nodes)
	return ids
}

func validateNodeTopology(idx *graphIndex) error {
	if len(explicitStartNodeIDs(idx)) == 0 {
		return fmt.Errorf("工作流至少需要一个开始节点（start）")
	}
	if len(outputNodeIDs(idx)) == 0 {
		return fmt.Errorf("工作流至少需要一个输出节点（output）")
	}
	ids := make([]string, 0, len(idx.nodes))
	for id := range idx.nodes {
		ids = append(ids, id)
	}
	sortNodeIDsByCanvas(ids, idx.nodes)
	for _, id := range ids {
		n := idx.nodes[id]
		inDeg, outDeg := len(idx.incoming[id]), len(idx.outgoing[id])
		switch n.Type {
		case NodeStart:
			if inDeg > 0 {
				return fmt.Errorf("开始节点「%s」不能有入边", nodeDisplayName(n))
			}
			if outDeg == 0 {
				return fmt.Errorf("开始节点「%s」至少需要一条出边", nodeDisplayName(n))
			}
		case NodeOutput, NodeEnd:
			if inDeg == 0 {
				return fmt.Errorf("%s 节点「%s」至少需要一条入边", nodeTypeLabel(n.Type), nodeDisplayName(n))
			}
			if outDeg > 0 {
				return fmt.Errorf("%s 节点「%s」不能有出边", nodeTypeLabel(n.Type), nodeDisplayName(n))
			}
		default:
			if inDeg == 0 {
				return fmt.Errorf("节点「%s」不可达：非开始节点必须有入边", nodeDisplayName(n))
			}
			if outDeg == 0 {
				return fmt.Errorf("节点「%s」没有出边；请连接到 output/end 节点", nodeDisplayName(n))
			}
		}
	}
	return nil
}

func nodeTypeLabel(t string) string {
	switch t {
	case NodeOutput:
		return "输出"
	case NodeEnd:
		return "结束"
	case NodeStart:
		return "开始"
	case NodeAgent:
		return "Agent"
	case NodeTool:
		return "工具"
	case NodeCondition:
		return "条件"
	case NodeHITL:
		return "人工审批"
	default:
		return t
	}
}

func validateNodeConfigs(idx *graphIndex) error {
	ids := make([]string, 0, len(idx.nodes))
	for id := range idx.nodes {
		ids = append(ids, id)
	}
	sortNodeIDsByCanvas(ids, idx.nodes)
	for _, id := range ids {
		n := idx.nodes[id]
		label := nodeDisplayName(n)
		cfg := n.Config
		if strategy := CfgString(cfg, "join_strategy"); !IsValidJoinStrategy(strategy) {
			return fmt.Errorf("节点「%s」的 join_strategy 非法: %s（允许 all_merge / last_by_canvas / first_non_empty）", label, strategy)
		}
		switch n.Type {
		case NodeTool:
			if CfgString(cfg, "tool_name") == "" {
				return fmt.Errorf("工具节点「%s」必须选择工具", label)
			}
			if raw := CfgString(cfg, "arguments"); raw != "" {
				var tmp map[string]any
				if err := json.Unmarshal([]byte(raw), &tmp); err != nil {
					return fmt.Errorf("工具节点「%s」参数不是合法 JSON：%v", label, err)
				}
			}
			if err := positiveIntCfg(cfg, "timeout_seconds", "工具节点「"+label+"」"); err != nil {
				return err
			}
		case NodeAgent:
			if CfgString(cfg, "instruction") == "" {
				if _, ok := parseFieldBinding(cfg, "input_binding"); !ok {
					return fmt.Errorf("Agent 节点「%s」必须填写节点指令或输入绑定", label)
				}
			}
			if CfgString(cfg, "output_key") == "" {
				return fmt.Errorf("Agent 节点「%s」必须填写输出变量名", label)
			}
			if err := positiveIntCfg(cfg, "max_turns", "Agent 节点「"+label+"」"); err != nil {
				return err
			}
			if err := positiveIntCfg(cfg, "timeout_seconds", "Agent 节点「"+label+"」"); err != nil {
				return err
			}
		case NodeCondition:
			expr := CfgString(cfg, "expression")
			if expr == "" {
				return fmt.Errorf("条件节点「%s」必须填写表达式", label)
			}
			if err := ValidateExpression(expr); err != nil {
				return fmt.Errorf("条件节点「%s」表达式非法: %w", label, err)
			}
			edges := idx.outgoing[id]
			if len(edges) < 1 || len(edges) > 2 {
				return fmt.Errorf("条件节点「%s」需要 1 到 2 条出边（是/否）", label)
			}
			seenHint := map[string]bool{}
			for _, e := range edges {
				hint := branchHint(e)
				if hint == "" {
					return fmt.Errorf("条件节点「%s」的出边必须标记为是/否或 true/false", label)
				}
				if seenHint[hint] {
					return fmt.Errorf("条件节点「%s」存在重复分支标签: %s", label, hint)
				}
				seenHint[hint] = true
			}
		case NodeOutput:
			if CfgString(cfg, "output_key") == "" {
				return fmt.Errorf("输出节点「%s」必须填写输出变量名", label)
			}
		}
		for _, e := range idx.outgoing[id] {
			if cond := edgeCondition(e); cond != "" {
				if err := ValidateExpression(cond); err != nil {
					return fmt.Errorf("节点「%s」的连线条件非法: %w", label, err)
				}
			}
		}
	}
	return nil
}

func positiveIntCfg(cfg map[string]any, key, owner string) error {
	if cfg == nil {
		return nil
	}
	raw, ok := cfg[key]
	if !ok || raw == nil {
		return nil
	}
	s := strings.TrimSpace(fmt.Sprint(raw))
	if s == "" {
		return nil
	}
	if n, err := strconv.Atoi(s); err != nil || n <= 0 {
		return fmt.Errorf("%s 的 %s 必须是正整数", owner, key)
	}
	return nil
}

func edgeCondition(e Edge) string {
	if c := CfgString(e.Config, "condition"); c != "" {
		return c
	}
	return CfgString(e.Config, "expression")
}

func validateDAG(idx *graphIndex) error {
	state := make(map[string]int, len(idx.nodes)) // 0 未访问 1 栈中 2 完成
	var visit func(string) error
	visit = func(id string) error {
		switch state[id] {
		case 1:
			return fmt.Errorf("工作流存在环路，工作流编排必须是 DAG: %s", id)
		case 2:
			return nil
		}
		state[id] = 1
		for _, e := range idx.outgoing[id] {
			if err := visit(e.Target); err != nil {
				return err
			}
		}
		state[id] = 2
		return nil
	}
	ids := make([]string, 0, len(idx.nodes))
	for id := range idx.nodes {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		if err := visit(id); err != nil {
			return err
		}
	}
	return nil
}

func validateReachability(idx *graphIndex) error {
	starts := explicitStartNodeIDs(idx)
	reached := map[string]bool{}
	queue := append([]string(nil), starts...)
	for len(queue) > 0 {
		id := queue[0]
		queue = queue[1:]
		if reached[id] {
			continue
		}
		reached[id] = true
		for _, e := range idx.outgoing[id] {
			queue = append(queue, e.Target)
		}
	}
	ids := make([]string, 0, len(idx.nodes))
	for id := range idx.nodes {
		ids = append(ids, id)
	}
	sortNodeIDsByCanvas(ids, idx.nodes)
	for _, id := range ids {
		if !reached[id] {
			return fmt.Errorf("节点「%s」不可达：没有从开始节点连通到该节点", nodeDisplayName(idx.nodes[id]))
		}
	}

	canReachTerminal := map[string]bool{}
	visiting := map[string]bool{}
	var reachesTerminal func(string) bool
	reachesTerminal = func(id string) bool {
		if canReachTerminal[id] {
			return true
		}
		if visiting[id] {
			return false
		}
		visiting[id] = true
		n := idx.nodes[id]
		if n.Type == NodeOutput || n.Type == NodeEnd {
			canReachTerminal[id] = true
			visiting[id] = false
			return true
		}
		for _, e := range idx.outgoing[id] {
			if reachesTerminal(e.Target) {
				canReachTerminal[id] = true
				visiting[id] = false
				return true
			}
		}
		visiting[id] = false
		return false
	}
	for _, id := range ids {
		if !reachesTerminal(id) {
			return fmt.Errorf("节点「%s」无法到达 output/end 终点", nodeDisplayName(idx.nodes[id]))
		}
	}
	return nil
}
