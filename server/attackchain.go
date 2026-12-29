package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// 攻击链分析（阶段 4）：
// 从任务探索流里真实的 tool_use / tool_result 记录还原「攻击链节点 + 边」。
// 约束：每个节点必须来自真实工具调用（带非空 tool_use_id 且能找到对应 tool_result），
// 不允许凭空生成节点；同时联动该任务的漏洞记录（finding_id / finding_node_id）。

const attackChainMaxNodes = 24

type attackChainNode struct {
	ID               string  `json:"id"`
	Phase            string  `json:"phase"`
	PhaseLabel       string  `json:"phase_label"`
	Title            string  `json:"title"`
	Summary          string  `json:"summary"`
	Tool             string  `json:"tool"`
	ToolUseID        string  `json:"tool_use_id"`
	Worker           string  `json:"worker"`
	Status           string  `json:"status"` // verified | failed | unverified
	EvidenceVerified bool    `json:"evidence_verified"`
	Evidence         string  `json:"evidence,omitempty"`
	FindingID        int64   `json:"finding_id,omitempty"`
	FindingNodeID    int64   `json:"finding_node_id,omitempty"`
	At               string  `json:"at"`
	ActivityIDs      []int64 `json:"activity_ids"`
}

type attackChainEdge struct {
	From string `json:"from"`
	To   string `json:"to"`
	Rel  string `json:"rel"` // leads_to | confirms
}

type attackChainFinding struct {
	ID        int64  `json:"id"`
	NodeID    int64  `json:"node_id"`
	Severity  string `json:"severity"`
	VulnClass string `json:"vulnclass"`
	Name      string `json:"name"`
	Summary   string `json:"summary,omitempty"`
}

type attackChainSummary struct {
	TotalNodes      int            `json:"total_nodes"`
	VerifiedNodes   int            `json:"verified_nodes"`
	FailedNodes     int            `json:"failed_nodes"`
	UnverifiedNodes int            `json:"unverified_nodes"`
	PhaseCounts     map[string]int `json:"phase_counts"`
	PhaseSequence   []string       `json:"phase_sequence"`
	Narrative       string         `json:"narrative"`
	FindingsTotal   int            `json:"findings_total"`
	TraceValidated  bool           `json:"trace_validated"`
}

type attackChainReport struct {
	TaskID         int64                `json:"task_id"`
	ConversationID int64                `json:"conversation_id,omitempty"`
	TaskName       string               `json:"task_name"`
	Goal           string               `json:"goal"`
	GeneratedAt    time.Time            `json:"generated_at"`
	Summary        attackChainSummary   `json:"summary"`
	Nodes          []attackChainNode    `json:"nodes"`
	Edges          []attackChainEdge    `json:"edges"`
	Findings       []attackChainFinding `json:"findings"`
}

type attackChainActivity struct {
	ID        int64
	Worker    string
	Kind      string
	Tool      string
	ToolUseID string
	IsError   bool
	Summary   string
	Detail    string
	CreatedAt time.Time
}

var attackFindingIDRe = regexp.MustCompile(`"finding_id"\s*:\s*"?(\d+)"?`)
var attackFindingNodeRe = regexp.MustCompile(`"finding_node_id"\s*:\s*"?(\d+)"?`)

var attackPhaseOrder = []string{"recon", "enumeration", "exploit", "impact", "finding"}

var attackPhaseLabel = map[string]string{
	"recon":       "信息收集",
	"enumeration": "服务识别",
	"exploit":     "访问验证",
	"impact":      "影响深化",
	"finding":     "漏洞确认",
	"other":       "其他动作",
}

// classifyAttackAction 按工具与入参文本归类攻击阶段。
func classifyAttackAction(tool, text string) (phase, label string) {
	switch tool {
	case "report_finding", "update_finding_report", "bind_finding_traffic":
		return "finding", attackPhaseLabel["finding"]
	case "traffic_search", "traffic_get":
		return "enumeration", attackPhaseLabel["enumeration"]
	case "WebFetch":
		return "enumeration", attackPhaseLabel["enumeration"]
	}
	lower := strings.ToLower(text)
	containsAny := func(words ...string) bool {
		for _, w := range words {
			if strings.Contains(lower, w) {
				return true
			}
		}
		return false
	}
	switch {
	case containsAny("config set", "set key", "appendonly", "slaveof", "module load", "eval ", "upload", "shell", "lateral", "persistence", "backdoor", "写入", "持久化", "横向"):
		return "impact", attackPhaseLabel["impact"]
	case containsAny("unauth", "未授权", "exploit", "inject", "sqli", "xss", "rce", "poc", "payload", "brute", "crack", "config get", "弱口令", "绕过", "verify", "unverified", "验证", "复测"):
		return "exploit", attackPhaseLabel["exploit"]
	case containsAny("nmap", "masscan", "rustscan", "arp-scan", "subfinder", "whois", "nslookup", "dig ", "test-netconnection", "端口", "port scan", "ping "):
		return "recon", attackPhaseLabel["recon"]
	case containsAny("curl", "http://", "https://", "invoke-webrequest", "banner", "service", "version", "redis_probe", "info", "auth", "login", "dirb", "gobuster", "ffuf", "nikto", "nuclei", "whatweb", "smb", "ftp", "ssh", "tcp", "probe", "python", "指纹", "服务识别"):
		return "enumeration", attackPhaseLabel["enumeration"]
	default:
		return "other", attackPhaseLabel["other"]
	}
}

func attackCommandText(tool, detail string) string {
	trimmed := strings.TrimSpace(detail)
	if trimmed == "" {
		return tool
	}
	var obj map[string]any
	if json.Unmarshal([]byte(trimmed), &obj) == nil {
		for _, key := range []string{"command", "url", "query", "name", "fact_key", "path", "pattern"} {
			if v, ok := obj[key]; ok {
				if s, ok := v.(string); ok && strings.TrimSpace(s) != "" {
					return s
				}
			}
		}
	}
	return trimmed
}

// attackChainSignalTool 判断该工具调用是否适合作为攻击链节点（避免把清单/读目录等杂项画进链）。
func attackChainSignalTool(tool, text string) bool {
	switch tool {
	case "Bash":
		// 纯环境准备命令（Get-Date、where.exe、python --version 等）没有攻击语义，不进入攻击链。
		return attackTitleCommand(text) != ""
	case "report_finding", "WebFetch", "traffic_search", "traffic_get", "bind_finding_traffic", "update_finding_report":
		return true
	}
	// 只读查询/技能加载等元工具不进入攻击链。
	for _, prefix := range []string{"list_", "get_", "search_", "read_"} {
		if strings.HasPrefix(tool, prefix) {
			return false
		}
	}
	switch tool {
	case "", "Write", "Edit", "MultiEdit", "Read", "LS", "Glob", "Grep", "Sleep", "TodoWrite",
		"Skill", "graph_overview", "upsert_project_fact", "record_fact", "deprecate_project_fact", "insert_assets",
		"TaskOutput", "TaskStop", "TaskList", "Monitor":
		return false
	}
	return strings.TrimSpace(text) != ""
}

// attackSplitCommand 按分号/换行切分命令段，忽略引号（含转义）内的分隔符，
// 避免 `python -c "a=1; b=2"` 被错误拆段。
func attackSplitCommand(line string) []string {
	var out []string
	var b strings.Builder
	var quote rune
	escaped := false
	for _, r := range line {
		if escaped {
			b.WriteRune(r)
			escaped = false
			continue
		}
		if (r == '`' || r == '\\') && quote == '"' {
			escaped = true
			b.WriteRune(r)
			continue
		}
		if quote != 0 {
			if r == quote {
				quote = 0
			}
			b.WriteRune(r)
			continue
		}
		if r == '\'' || r == '"' {
			quote = r
			b.WriteRune(r)
			continue
		}
		if r == ';' || r == '\n' || r == '\r' {
			if s := strings.TrimSpace(b.String()); s != "" {
				out = append(out, s)
			}
			b.Reset()
			continue
		}
		b.WriteRune(r)
	}
	if s := strings.TrimSpace(b.String()); s != "" {
		out = append(out, s)
	}
	return out
}

// attackIsNoiseSegment 判断命令段是否只是环境/时间准备，而非攻击动作。
func attackIsNoiseSegment(seg string) bool {
	s := strings.ToLower(strings.TrimSpace(seg))
	if s == "" {
		return true
	}
	for _, prefix := range []string{
		"$env:", "cd ", "set-location", "where.exe ", "get-date", "get-command",
		"python --version", "py --version", "python -v", "py -v",
		"echo ", "write-output", "start-sleep", "sleep ",
	} {
		if strings.HasPrefix(s, prefix) {
			return true
		}
	}
	return false
}

// attackTitleCommand 把 `cd ...; $env:...; python xxx.py` 这类复合命令压成最后一个有信号的可读动作；
// 全部是环境准备段时返回空串（该调用不进攻击链）。
func attackTitleCommand(text string) string {
	line := firstLine(text, 400)
	segs := attackSplitCommand(line)
	for i := len(segs) - 1; i >= 0; i-- {
		if attackIsNoiseSegment(segs[i]) {
			continue
		}
		return segs[i]
	}
	return ""
}

func attackNodeTitle(tool, text string, phase string) string {
	if tool == "update_finding_report" {
		// 入参是整段 JSON（首字段多为 counterevidence），直接给可读标题而不是吐 JSON 原文。
		if m := attackFindingIDRe.FindStringSubmatch(text); len(m) > 1 {
			return "更新漏洞报告 #" + m[1]
		}
		return "更新漏洞报告"
	}
	if tool == "report_finding" {
		var obj map[string]any
		name := ""
		if json.Unmarshal([]byte(strings.TrimSpace(text)), &obj) == nil {
			for _, k := range []string{"name", "summary", "vulnclass"} {
				if v, ok := obj[k]; ok {
					if s, ok := v.(string); ok && strings.TrimSpace(s) != "" {
						name = strings.TrimSpace(s)
						break
					}
				}
			}
		}
		// text 可能只是 command 文本而不是完整 JSON：直接取摘要。
		if name == "" {
			name = firstLine(text, 60)
		}
		return "确认漏洞：" + planClip(name, 48)
	}
	cmd := attackTitleCommand(text)
	if cmd == "" {
		return attackPhaseLabel[phase] + " · " + tool
	}
	return attackPhaseLabel[phase] + " · " + planClip(cmd, 60)
}

// buildAttackChain 从探索活动与漏洞记录构建攻击链报告。
func (s *Server) buildAttackChain(taskID int64, taskName, goal string, convID int64, explorationID int64) (*attackChainReport, error) {
	rows, err := s.m.pg.Query(`
SELECT id, COALESCE(worker,''), COALESCE(kind,''), COALESCE(tool,''), COALESCE(tool_use_id,''),
       COALESCE(is_error,false), COALESCE(summary,''), COALESCE(detail,''), created_at
FROM activity
WHERE exploration_id=$1 AND kind IN ('tool_use','tool_result') AND COALESCE(tool_use_id,'')<>''
ORDER BY id
LIMIT 4000`, explorationID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var uses []attackChainActivity
	results := map[string]attackChainActivity{}
	// 真实记录集合：供节点级证据校验（节点 tool_use_id / activity ids / 显式引用必须能落到这里）。
	realActivityIDs := map[int64]bool{}
	for rows.Next() {
		var a attackChainActivity
		if err := rows.Scan(&a.ID, &a.Worker, &a.Kind, &a.Tool, &a.ToolUseID, &a.IsError, &a.Summary, &a.Detail, &a.CreatedAt); err != nil {
			return nil, err
		}
		realActivityIDs[a.ID] = true
		if a.Kind == "tool_use" {
			uses = append(uses, a)
		} else if _, exists := results[a.ToolUseID]; !exists {
			results[a.ToolUseID] = a
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	report := &attackChainReport{
		TaskID: taskID, ConversationID: convID, TaskName: taskName, Goal: goal,
		GeneratedAt: time.Now(), Nodes: []attackChainNode{}, Edges: []attackChainEdge{}, Findings: []attackChainFinding{},
	}
	// 漏洞联动：任务下已登记的漏洞列表。
	frows, ferr := s.m.pg.Query(`
SELECT id, COALESCE(node_id,0), COALESCE(severity,''), COALESCE(vulnclass,''), COALESCE(name,''), COALESCE(summary,'')
FROM findings WHERE task_id=$1 ORDER BY id DESC LIMIT 100`, taskID)
	if ferr == nil {
		defer frows.Close()
		for frows.Next() {
			var f attackChainFinding
			if err := frows.Scan(&f.ID, &f.NodeID, &f.Severity, &f.VulnClass, &f.Name, &f.Summary); err == nil {
				report.Findings = append(report.Findings, f)
			}
		}
	}
	report.Summary.FindingsTotal = len(report.Findings)

	seenSig := map[string]bool{}
	seenFinding := map[int64]bool{}
	counts := map[string]int{}
	added := 0
	for _, u := range uses {
		if added >= attackChainMaxNodes {
			break
		}
		res, ok := results[u.ToolUseID]
		if !ok {
			// 没有真实 tool_result 的调用不进攻击链，避免把中断/未执行的计划当成已发生动作。
			continue
		}
		text := attackCommandText(u.Tool, u.Detail)
		if !attackChainSignalTool(u.Tool, text) {
			continue
		}
		phase, label := classifyAttackAction(u.Tool, text)
		// 去重：同阶段 + 同命令/摘要只保留第一次。
		sig := phase + "|" + strings.Join(strings.Fields(firstLine(text, 120)), " ")
		if seenSig[sig] {
			continue
		}
		seenSig[sig] = true

		node := attackChainNode{
			ID: fmt.Sprintf("n%d", added+1), Phase: phase, PhaseLabel: label,
			Title:   attackNodeTitle(u.Tool, text, phase),
			Summary: planClip(firstLine(res.Summary, 240), 240),
			Tool:    u.Tool, ToolUseID: u.ToolUseID, Worker: u.Worker,
			Status: "verified", Evidence: planClip(strings.TrimSpace(res.Detail), 600),
			At: u.CreatedAt.Format(time.RFC3339), ActivityIDs: []int64{u.ID, res.ID},
		}
		if res.IsError {
			node.Status = "failed"
		}
		if strings.TrimSpace(node.Summary) == "" {
			node.Summary = planClip(firstLine(node.Evidence, 200), 200)
		}
		if u.Tool == "report_finding" {
			if m := attackFindingIDRe.FindStringSubmatch(res.Detail); len(m) > 1 {
				node.FindingID, _ = strconv.ParseInt(m[1], 10, 64)
			}
			if m := attackFindingNodeRe.FindStringSubmatch(res.Detail); len(m) > 1 && node.FindingNodeID == 0 {
				node.FindingNodeID, _ = strconv.ParseInt(m[1], 10, 64)
			}
			if node.FindingID > 0 {
				seenFinding[node.FindingID] = true
			}
		}
		report.Nodes = append(report.Nodes, node)
		counts[phase]++
		if len(report.Nodes) > 1 {
			rel := "leads_to"
			if phase == "finding" {
				rel = "confirms"
			}
			report.Edges = append(report.Edges, attackChainEdge{
				From: report.Nodes[len(report.Nodes)-2].ID, To: node.ID, Rel: rel,
			})
		}
		added++
	}

	// 如果任务有漏洞但没有任何 report_finding 节点（例如漏洞由其他流程写入），
	// 仍以真实漏洞记录补一条 finding 节点，并明确标注其证据来自 findings 表。
	for _, f := range report.Findings {
		if seenFinding[f.ID] || added >= attackChainMaxNodes {
			continue
		}
		phase := "finding"
		node := attackChainNode{
			ID: fmt.Sprintf("n%d", added+1), Phase: phase, PhaseLabel: attackPhaseLabel[phase],
			Title: "确认漏洞：" + planClip(f.Name, 48), Summary: planClip(f.Summary, 240),
			Tool: "finding_record", Worker: "system", Status: "verified",
			Evidence:  fmt.Sprintf("findings#%d（node=%d, severity=%s）", f.ID, f.NodeID, f.Severity),
			FindingID: f.ID, FindingNodeID: f.NodeID, At: report.GeneratedAt.Format(time.RFC3339),
		}
		if len(report.Nodes) > 0 {
			report.Edges = append(report.Edges, attackChainEdge{From: report.Nodes[len(report.Nodes)-1].ID, To: node.ID, Rel: "confirms"})
		}
		report.Nodes = append(report.Nodes, node)
		counts[phase]++
		seenFinding[f.ID] = true
		added++
	}

	// 节点级证据校验：复用 Finalization Gate 的显式引用解析（activity/evidence/finding/tool_use_id），
	// 校验节点自身 tool_use_id、活动 id 与文本引用是否都能落到本任务真实记录；无法解析的节点标未核对。
	realToolUseIDs := map[string]bool{}
	for _, u := range uses {
		if _, ok := results[u.ToolUseID]; ok {
			realToolUseIDs[u.ToolUseID] = true
		}
	}
	realFindings := map[int64]bool{}
	for _, f := range report.Findings {
		realFindings[f.ID] = true
	}
	resolver := evidenceCitationResolver{
		Activity: func(id int64) bool { return realActivityIDs[id] },
		Finding:  func(id int64) bool { return realFindings[id] },
		ToolUse:  func(id string) bool { return realToolUseIDs[id] },
		Evidence: func(id int64) bool {
			if convID <= 0 || s == nil || s.m == nil || s.m.pg == nil {
				return false
			}
			var one int
			return s.m.pg.QueryRow(`SELECT 1 FROM orchestration_evidence WHERE conversation_id=$1 AND id=$2`, convID, id).Scan(&one) == nil
		},
	}
	verifyAttackChainEvidence(report, resolver, realActivityIDs, realToolUseIDs, realFindings)

	report.Summary.TotalNodes = len(report.Nodes)
	report.Summary.VerifiedNodes = 0
	report.Summary.FailedNodes = 0
	report.Summary.UnverifiedNodes = 0
	report.Summary.PhaseCounts = map[string]int{}
	for _, n := range report.Nodes {
		switch {
		case n.Status == "unverified" || !n.EvidenceVerified:
			report.Summary.UnverifiedNodes++
		case n.Status == "verified":
			report.Summary.VerifiedNodes++
		case n.Status == "failed":
			report.Summary.FailedNodes++
		}
		report.Summary.PhaseCounts[n.Phase]++
	}
	for _, ph := range attackPhaseOrder {
		if counts[ph] > 0 {
			report.Summary.PhaseSequence = append(report.Summary.PhaseSequence, attackPhaseLabel[ph])
		}
	}
	if counts["other"] > 0 {
		report.Summary.PhaseSequence = append(report.Summary.PhaseSequence, attackPhaseLabel["other"])
	}
	report.Summary.TraceValidated = report.Summary.UnverifiedNodes == 0
	ver := report.Summary.VerifiedNodes
	fail := report.Summary.FailedNodes
	unver := report.Summary.UnverifiedNodes
	report.Summary.Narrative = fmt.Sprintf("从真实工具调用还原 %d 个攻击链节点（已核对 %d，失败 %d），覆盖 %s；关联漏洞 %d 条。",
		report.Summary.TotalNodes, ver, fail, strings.Join(report.Summary.PhaseSequence, " → "), report.Summary.FindingsTotal)
	if unver > 0 {
		report.Summary.Narrative += fmt.Sprintf("其中 %d 个节点的证据引用无法解析到真实记录，已标记为未核对。", unver)
	}
	if report.Summary.TotalNodes == 0 {
		report.Summary.Narrative = "当前任务的探索流中还没有可还原的真实工具调用（tool_use + tool_result）。"
	}
	return report, nil
}

// verifyAttackChainEvidence 对攻击链报告做节点级证据校验（复用 Finalization Gate 的显式引用解析）：
//   - 工具节点必须有真实配对的 tool_use_id，且活动的 activity id 在任务探索流中存在；
//   - findings 节点必须指向任务真实漏洞记录；
//   - 节点摘要/证据里显式引用的 activity:/finding:/evidence:/tool_use_id 必须都能解析。
//
// 校验失败的节点状态改为 unverified，不计入已核对数量；返回未通过节点数。
func verifyAttackChainEvidence(report *attackChainReport, resolver evidenceCitationResolver, realActivityIDs map[int64]bool, realToolUseIDs map[string]bool, realFindings map[int64]bool) int {
	if report == nil {
		return 0
	}
	failed := 0
	for i := range report.Nodes {
		n := &report.Nodes[i]
		ok := true
		if n.Tool == "finding_record" {
			if n.FindingID <= 0 || !realFindings[n.FindingID] {
				ok = false
			}
		} else if strings.TrimSpace(n.ToolUseID) == "" || !realToolUseIDs[n.ToolUseID] {
			ok = false
		}
		if ok {
			for _, id := range n.ActivityIDs {
				if !realActivityIDs[id] {
					ok = false
					break
				}
			}
		}
		if ok && len(resolveInvalidEvidenceCitations(n.Summary+"\n"+n.Evidence, resolver)) > 0 {
			ok = false
		}
		n.EvidenceVerified = ok
		if !ok {
			n.Status = "unverified"
			failed++
		}
	}
	return failed
}

// pgAttackChain GET /api/attackchain?task=<id> 或 ?conversation_id=<id>
func (s *Server) pgAttackChain(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	var taskID int64
	var taskName, goal string
	var convID, expID int64
	var err error
	if raw := strings.TrimSpace(q.Get("task")); raw != "" {
		taskID, err = strconv.ParseInt(raw, 10, 64)
		if err != nil || taskID <= 0 {
			writeErr(w, 400, "task 参数无效")
			return
		}
		err = s.m.pg.QueryRow(`
SELECT COALESCE(name,''), COALESCE(goal,''), COALESCE(conversation_id,0), exploration_id
FROM tasks WHERE id=$1 AND deleted_at IS NULL`, taskID).Scan(&taskName, &goal, &convID, &expID)
	} else if raw := strings.TrimSpace(q.Get("conversation_id")); raw != "" {
		cid, perr := strconv.ParseInt(raw, 10, 64)
		if perr != nil || cid <= 0 {
			writeErr(w, 400, "conversation_id 参数无效")
			return
		}
		convID = cid
		err = s.m.pg.QueryRow(`
SELECT id, COALESCE(name,''), COALESCE(goal,''), exploration_id
FROM tasks WHERE conversation_id=$1 AND deleted_at IS NULL ORDER BY id DESC LIMIT 1`, convID).
			Scan(&taskID, &taskName, &goal, &expID)
	} else {
		writeErr(w, 400, "需要 task 或 conversation_id 参数")
		return
	}
	if err != nil || taskID <= 0 || expID <= 0 {
		writeErr(w, 404, "任务不存在或尚未绑定探索记录")
		return
	}
	report, err := s.buildAttackChain(taskID, taskName, goal, convID, expID)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, report)
}
