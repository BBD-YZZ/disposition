package server

import (
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"github.com/BBD-YZZ/disposition/db"
)

// 攻击链成果沉淀到项目事实黑板（P2 延伸）：
//   - 只把真实 tool_use/tool_result 还原出的链节点与 findings 表登记的真实漏洞写成项目事实；
//   - fact_key 带目标与任务维度，避免跨目标/跨任务撞键覆盖；
//   - 统一走 MergeProjectFact 幂等合并：不覆盖既有摘要/置信度/pinned，正文追加且不丢旧证据；
//   - 正文显式携带 tool_call_id 与证据片段，保证黑板可追溯。

type attackChainPromoteResult struct {
	ProjectKey string   `json:"project_key"`
	TaskID     int64    `json:"task_id"`
	Created    int      `json:"created"`
	Updated    int      `json:"updated"`
	Unchanged  int      `json:"unchanged"`
	Findings   int      `json:"findings"`
	Facts      []string `json:"facts"`
}

// projectKeyForTask 解析任务归属的项目 key：优先会话绑定，其次从目标/任务名提取 IP/域名。
func (s *Server) projectKeyForTask(taskName, goal string, convID int64) string {
	if convID > 0 {
		if key := s.conversationProjectKey(convID); key != "" {
			return key
		}
	}
	for _, text := range []string{goal, taskName} {
		if target := orchestrationTargetRe.FindString(text); target != "" {
			return strings.ToLower(target)
		}
	}
	return ""
}

// projectFactKeySegment 清洗 fact_key 中的目标/任务片段，避免分隔符撞键。
func projectFactKeySegment(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	s = strings.NewReplacer("/", "_", "\\", "_", " ", "_").Replace(s)
	s = projectFactSafeToken(s, 80)
	if s == "" {
		return "default"
	}
	return s
}

// promoteAttackChainToProjectFacts 把报告沉淀为 target / chain / finding 三类事实。
func (s *Server) promoteAttackChainToProjectFacts(taskID int64, taskName, goal string, convID int64, projectKey string, report *attackChainReport) (*attackChainPromoteResult, error) {
	target := projectFactKeySegment(projectKey)
	targetKey := "target/" + target
	chainKey := fmt.Sprintf("chain/%s/task-%d", target, taskID)

	out := &attackChainPromoteResult{ProjectKey: projectKey, TaskID: taskID, Findings: len(report.Findings), Facts: []string{}}
	merged := func(f db.ProjectFact) error {
		f.ProjectKey = projectKey
		f.FactKey = strings.TrimSpace(f.FactKey)
		f.SourceTask = taskID
		f.SourceConversation = convID
		res, err := s.m.pg.MergeProjectFact(f)
		if err != nil {
			return err
		}
		switch {
		case res.Created:
			out.Created++
		case res.Updated:
			out.Updated++
		default:
			out.Unchanged++
		}
		out.Facts = append(out.Facts, f.FactKey)
		return nil
	}

	// 1) 目标事实：只建索引锚点，不覆盖已有目标描述。
	targetSummary := fmt.Sprintf("目标 %s（任务 #%d 的攻击目标）", strings.TrimSpace(projectKey), taskID)
	targetBody := fmt.Sprintf("结论：%s 是任务 #%d（%s）的攻击目标。\n目标：%s\n关联：chain/%s/task-%d\n",
		strings.TrimSpace(projectKey), taskID, promoteClip(taskName, 80), promoteClip(goal, 400), target, taskID)
	if err := merged(db.ProjectFact{
		FactKey: targetKey, Category: "target", Summary: planClip(targetSummary, 180),
		Body: targetBody, Confidence: "confirmed",
	}); err != nil {
		return nil, err
	}

	// 2) 漏洞事实：每条真实 finding 一条，key 带目标与漏洞 ID，避免与其它目标/任务撞键。
	findingKeys := make([]string, 0, len(report.Findings))
	for _, f := range report.Findings {
		findingKey := fmt.Sprintf("finding/%s/%d", target, f.ID)
		findingKeys = append(findingKeys, findingKey)
		node, confirmed := attackChainFindingNode(report, f.ID)
		conf := "tentative"
		if confirmed {
			conf = "confirmed"
		}
		summary := planClip(fmt.Sprintf("[%s] %s @ %s", promoteClip(f.Severity, 12), promoteClip(f.Name, 100), projectKey), 180)
		body := buildFindingPromoteBody(taskID, taskName, projectKey, target, chainKey, f, node)
		if err := merged(db.ProjectFact{
			FactKey: findingKey, Category: "finding", Summary: summary, Body: body, Confidence: conf,
			Links: []db.ProjectFactLink{
				{To: targetKey, Type: "discovered_on"},
				{To: chainKey, Type: "part_of"},
			},
		}); err != nil {
			return nil, err
		}
	}

	// 3) 攻击链事实：记录阶段序列、每个真实节点（含 tool_call_id 与证据）及关联漏洞。
	chainLinks := []db.ProjectFactLink{{To: targetKey, Type: "discovered_on"}}
	for _, fk := range findingKeys {
		chainLinks = append(chainLinks, db.ProjectFactLink{To: fk, Type: "contains"})
	}
	chainSummary := planClip(fmt.Sprintf("任务 #%d 攻击链：%d 个已核对节点 / 共 %d 个，关联漏洞 %d 条", taskID, report.Summary.VerifiedNodes, report.Summary.TotalNodes, len(report.Findings)), 180)
	chainBody := buildChainPromoteBody(taskID, taskName, projectKey, chainKey, report)
	chainConfidence := "confirmed"
	if !report.Summary.TraceValidated || report.Summary.UnverifiedNodes > 0 {
		chainConfidence = "tentative"
	}
	if err := merged(db.ProjectFact{
		FactKey: chainKey, Category: "chain", Summary: chainSummary, Body: chainBody, Confidence: chainConfidence,
		Links: chainLinks,
	}); err != nil {
		return nil, err
	}
	return out, nil
}

// attackChainFindingNode 找到确认该漏洞的链节点；只有节点已核对（verified）才算有直接证据。
func attackChainFindingNode(report *attackChainReport, findingID int64) (attackChainNode, bool) {
	for _, n := range report.Nodes {
		if n.FindingID == findingID {
			return n, n.Status == "verified"
		}
	}
	return attackChainNode{}, false
}

func buildFindingPromoteBody(taskID int64, taskName, projectKey, targetKey, chainKey string, f attackChainFinding, node attackChainNode) string {
	var b strings.Builder
	fmt.Fprintf(&b, "结论：漏洞 #%d「%s」已在目标 %s 确认（严重级别 %s，分类 %s）。\n", f.ID, promoteClip(f.Name, 120), projectKey, promoteClip(f.Severity, 20), promoteClip(f.VulnClass, 40))
	fmt.Fprintf(&b, "证据：\n")
	if node.FindingID > 0 {
		fmt.Fprintf(&b, "- 节点 [%s] %s（状态 %s，工具 %s，tool_call_id %s，时间 %s）\n",
			node.PhaseLabel, promoteClip(node.Title, 120), node.Status, node.Tool, node.ToolUseID, promoteClip(node.At, 32))
		if s := strings.TrimSpace(node.Summary); s != "" {
			fmt.Fprintf(&b, "  摘要：%s\n", promoteClip(s, 240))
		}
		if e := strings.TrimSpace(node.Evidence); e != "" {
			fmt.Fprintf(&b, "  原始片段：%s\n", promoteClip(e, 300))
		}
	} else {
		fmt.Fprintf(&b, "- findings#%d（node=%d，severity=%s；由任务流程登记，见 findings 表）\n", f.ID, f.NodeID, promoteClip(f.Severity, 20))
	}
	if s := strings.TrimSpace(f.Summary); s != "" {
		fmt.Fprintf(&b, "摘要：%s\n", promoteClip(s, 400))
	}
	fmt.Fprintf(&b, "复现步骤：按链路 %s 的前置节点复现，检查同款输入是否仍命中该漏洞。\n", chainKey)
	fmt.Fprintf(&b, "影响与前提：详见原始节点证据；未复核前不要把本结论外推到其它目标。\n")
	fmt.Fprintf(&b, "关联：任务 #%d（%s）；%s；%s\n", taskID, promoteClip(taskName, 80), chainKey, targetKey)
	return b.String()
}

func buildChainPromoteBody(taskID int64, taskName, projectKey, chainKey string, report *attackChainReport) string {
	var b strings.Builder
	seq := strings.Join(report.Summary.PhaseSequence, " → ")
	if seq == "" {
		seq = "（无阶段记录）"
	}
	fmt.Fprintf(&b, "结论：任务 #%d（%s）在目标 %s 还原出 %d 个攻击链节点（已核对 %d，失败 %d），关联漏洞 %d 条。\n",
		taskID, promoteClip(taskName, 80), projectKey, report.Summary.TotalNodes, report.Summary.VerifiedNodes, report.Summary.FailedNodes, len(report.Findings))
	fmt.Fprintf(&b, "证据：以下节点全部来自真实 tool_use + tool_result 配对（tool_call_id 可回溯活动记录）；未执行计划与模型口头结论不进入链路。\n")
	if unver := report.Summary.UnverifiedNodes; unver > 0 {
		fmt.Fprintf(&b, "证据校验：有 %d 个节点的证据引用无法解析到真实记录，已标记未核对（链路置信度降为 tentative）。\n", unver)
	}
	fmt.Fprintf(&b, "阶段序列：%s\n", seq)
	fmt.Fprintf(&b, "复现步骤：\n")
	for i, n := range report.Nodes {
		fmt.Fprintf(&b, "%d. [%s] %s（工具 %s，tool_call_id %s，状态 %s，执行方 %s，时间 %s）\n",
			i+1, n.PhaseLabel, promoteClip(n.Title, 120), n.Tool, n.ToolUseID, n.Status, promoteClip(n.Worker, 40), promoteClip(n.At, 32))
		if s := strings.TrimSpace(n.Summary); s != "" {
			fmt.Fprintf(&b, "   摘要：%s\n", promoteClip(s, 240))
		}
		if e := strings.TrimSpace(n.Evidence); e != "" {
			fmt.Fprintf(&b, "   证据：%s\n", promoteClip(e, 260))
		}
	}
	if len(report.Findings) > 0 {
		fmt.Fprintf(&b, "关联漏洞：\n")
		for _, f := range report.Findings {
			fmt.Fprintf(&b, "- #%d %s（%s / %s）\n", f.ID, promoteClip(f.Name, 120), promoteClip(f.Severity, 20), promoteClip(f.VulnClass, 40))
		}
	}
	fmt.Fprintf(&b, "影响与前提：链路只证明本次已发生的真实动作，不代表其它端口/路径同样可用。\n")
	fmt.Fprintf(&b, "关联：%s；任务 #%d\n", chainKey, taskID)
	return b.String()
}

// promoteClip 按字符数截断并压成单行，避免正文过长或破坏结构。
func promoteClip(s string, limit int) string {
	s = strings.Join(strings.Fields(s), " ")
	r := []rune(s)
	if limit > 0 && len(r) > limit {
		return string(r[:limit-1]) + "…"
	}
	return s
}

// taskAttackChainPromote POST /api/tasks/{id}/attackchain/promote
func (s *Server) taskAttackChainPromote(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, 405, "method not allowed")
		return
	}
	taskID, err := strconv.ParseInt(strings.TrimSpace(r.PathValue("id")), 10, 64)
	if err != nil || taskID <= 0 {
		writeErr(w, 400, "任务 ID 无效")
		return
	}
	var taskName, goal string
	var convID, expID int64
	err = s.m.pg.QueryRow(`
SELECT COALESCE(name,''), COALESCE(goal,''), COALESCE(conversation_id,0), exploration_id
FROM tasks WHERE id=$1 AND deleted_at IS NULL`, taskID).Scan(&taskName, &goal, &convID, &expID)
	if err != nil || expID <= 0 {
		writeErr(w, 404, "任务不存在或尚未绑定探索记录")
		return
	}
	report, err := s.buildAttackChain(taskID, taskName, goal, convID, expID)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if len(report.Nodes) == 0 && len(report.Findings) == 0 {
		writeErr(w, 400, "该任务还没有可沉淀的攻击链节点或漏洞")
		return
	}
	projectKey := s.projectKeyForTask(taskName, goal, convID)
	if projectKey == "" {
		writeErr(w, 400, "无法确定项目目标：请在任务目标中写明 IP/域名，或把任务绑定到编排会话后再沉淀")
		return
	}
	res, err := s.promoteAttackChainToProjectFacts(taskID, taskName, goal, convID, projectKey, report)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, res)
}
