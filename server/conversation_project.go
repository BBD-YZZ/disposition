package server

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"unicode"

	"github.com/BBD-YZZ/disposition/agent"
	"github.com/BBD-YZZ/disposition/db"
)

// 项目级事实黑板（编排模式专用）：
//   - project_key 默认取用户首条目标里的 IP/域名（如 192.168.80.128），同一目标的新会话共享事实；
//   - 只在 plan_execute / supervisor 上下文注入工具与索引，单兵作战完全不携带 ProjectFacts。

const (
	projectFactIndexLimit      = 2000 // 整块（标题 + 索引行 + 省略提示 + 引导）的字符预算
	projectFactIndexFetchLimit = 60
	projectFactIndexSummaryCap = 180
	projectFactIndexMaxEdges   = 8
	projectFactIndexFooter     = "需要正文用 get_project_fact(fact_key)；确认新认知立即 upsert_project_fact；可复现漏洞仍用 report_finding。\n"
	projectFactIndexEmptyHint  = "（暂无事实；确认新认知后请调用 upsert_project_fact 写入，后续会话自动复用）\n"
)

// ensureOrchestrationProject 确定并持久化会话的项目 key。
func (s *Server) ensureOrchestrationProject(c *db.Conversation, msg string) string {
	if s == nil || s.m == nil || s.m.pg == nil || c == nil {
		return ""
	}
	existing, _ := s.m.pg.GetConversationProjectKey(c.ID)
	key := strings.TrimSpace(existing)
	// 从用户本轮指令里识别目标（优先 IP/域名），识别到就归到该目标项目。
	if target := orchestrationTargetRe.FindString(msg); target != "" {
		key = strings.ToLower(target)
	}
	if key == "" {
		key = "default"
	}
	// 专家协作「从零模式」：分配独立项目 key（连带独立工作区），忽略该目标历史项目事实与历史产物。
	if c.Mode == db.ConversationModeSupervisor && c.FreshContext {
		key = freshProjectKey(key, c.ID)
	}
	if key != existing {
		if err := s.m.pg.SetConversationProjectKey(c.ID, key); err != nil {
			logProjectFactErr(c.ID, "绑定项目失败", err)
		}
	}
	return key
}

// freshProjectKey 返回专家协作从零模式的隔离项目 key；幂等追加会话后缀，避免重复拼后缀。
func freshProjectKey(base string, convID int64) string {
	base = strings.TrimSpace(base)
	if base == "" {
		base = "default"
	}
	suffix := fmt.Sprintf("#fresh-%d", convID)
	if strings.HasSuffix(base, suffix) {
		return base
	}
	return base + suffix
}

// conversationProjectKey 读取会话已绑定的项目 key（没有返回空串）。
func (s *Server) conversationProjectKey(convID int64) string {
	if s == nil || s.m == nil || s.m.pg == nil || convID <= 0 {
		return ""
	}
	key, _ := s.m.pg.GetConversationProjectKey(convID)
	return strings.TrimSpace(key)
}

// projectFactPromptBlock 生成项目事实索引块（只含 key + 摘要 + 关系，不含 body）。
func (s *Server) projectFactPromptBlock(projectKey string) string {
	projectKey = strings.TrimSpace(projectKey)
	if s == nil || s.m == nil || s.m.pg == nil || projectKey == "" {
		return ""
	}
	entries, err := s.m.pg.ListProjectFactIndex(projectKey, projectFactIndexFetchLimit)
	if err != nil {
		logProjectFactErr(0, "读取项目事实索引失败", err)
		return ""
	}
	var stats *db.ProjectFactStats
	if st, serr := s.m.pg.GetProjectFactStats(projectKey); serr != nil {
		logProjectFactErr(0, "读取项目事实统计失败", serr)
	} else {
		stats = st
	}
	return renderProjectFactIndexBlockWithStats(projectKey, entries, stats, projectFactIndexLimit)
}

// renderProjectFactIndexBlock 渲染项目事实索引块（不带统计行，保留给单测与旧调用方）。
func renderProjectFactIndexBlock(projectKey string, entries []db.ProjectFactIndexEntry, budget int) string {
	return renderProjectFactIndexBlockWithStats(projectKey, entries, nil, budget)
}

// renderProjectFactIndexBlockWithStats 渲染项目事实索引块：
//   - 标题/统计行/引导固定计入预算，省略提示预留空间，整块不超过 budget 字符；
//   - 逐条尝试完整行（摘要 + 关系），放不下时降级为紧凑行，仍放不下则跳过并计入省略数量；
//   - 全部放不下时给出极简降级提示，引导模型用工具检索；
//   - 自由文本与标识符都做单行清洗，防止换行/定界符伪造索引行。
func renderProjectFactIndexBlockWithStats(projectKey string, entries []db.ProjectFactIndexEntry, stats *db.ProjectFactStats, budget int) string {
	if budget <= 0 {
		budget = projectFactIndexLimit
	}
	key := projectFactSafeToken(projectKey, 80)
	if key == "" {
		key = "default"
	}
	header := fmt.Sprintf("【项目事实黑板（project: %s；跨会话共享的已确认事实索引）】\n", key)
	statsLine := projectFactStatsText(stats)
	if len(entries) == 0 {
		return header + statsLine + projectFactIndexEmptyHint + projectFactIndexFooter
	}
	omitLine := fmt.Sprintf("（另有 %d 条未显示，可用 list_project_facts / search_project_facts 检索）\n", len(entries))
	allOmittedLine := fmt.Sprintf("（共 %d 条事实因索引预算未显示；请用 list_project_facts / search_project_facts 检索，get_project_fact 读取正文）\n", len(entries))
	reserve := len([]rune(omitLine)) + len([]rune(statsLine))
	if n := len([]rune(allOmittedLine)) + len([]rune(statsLine)); n > reserve {
		reserve = n
	}
	lineBudget := budget - len([]rune(header)) - len([]rune(projectFactIndexFooter)) - reserve
	if lineBudget < 0 {
		lineBudget = 0
	}
	var body strings.Builder
	body.WriteString(statsLine)
	used, written := 0, 0
	for _, e := range entries {
		line := projectFactIndexLine(e, true)
		if used+len([]rune(line)) > lineBudget {
			compact := projectFactIndexLine(e, false)
			if used+len([]rune(compact)) > lineBudget {
				continue // 放不下就跳过，后续统一计入省略数量
			}
			line = compact
		}
		body.WriteString(line)
		used += len([]rune(line))
		written++
	}
	omitted := len(entries) - written
	if written == 0 {
		return header + allOmittedLine + projectFactIndexFooter
	}
	if omitted > 0 {
		fmt.Fprintf(&body, "（另有 %d 条未显示，可用 list_project_facts / search_project_facts 检索）\n", omitted)
	}
	out := header + body.String() + projectFactIndexFooter
	if len([]rune(out)) > budget {
		// 预算极端紧张（例如标题被超长 project_key 撑大）：退化为极简提示，保证不超预算。
		return header + allOmittedLine + projectFactIndexFooter
	}
	return out
}

// projectFactStatsText 渲染黑板稀疏统计行（单行、不含正文）：有效/置信度/置顶/分类/缺正文/已废弃。
func projectFactStatsText(stats *db.ProjectFactStats) string {
	if stats == nil || (stats.Total == 0 && stats.Deprecated == 0) {
		return ""
	}
	parts := []string{fmt.Sprintf("统计：有效 %d 条（confirmed %d / tentative %d）", stats.Total, stats.Confirmed, stats.Tentative)}
	if stats.Pinned > 0 {
		parts = append(parts, fmt.Sprintf("置顶 %d", stats.Pinned))
	}
	if len(stats.Categories) > 0 {
		type catCount struct {
			name  string
			count int
		}
		list := make([]catCount, 0, len(stats.Categories))
		for name, count := range stats.Categories {
			safe := projectFactSafeToken(name, 24)
			if safe == "" || count <= 0 {
				continue
			}
			list = append(list, catCount{name: safe, count: count})
		}
		sort.Slice(list, func(i, j int) bool {
			if list[i].count != list[j].count {
				return list[i].count > list[j].count
			}
			return list[i].name < list[j].name
		})
		const maxCats = 8
		shown := make([]string, 0, maxCats)
		for i, c := range list {
			if i >= maxCats {
				break
			}
			shown = append(shown, fmt.Sprintf("%s %d", c.name, c.count))
		}
		if len(shown) > 0 {
			text := "分类 " + strings.Join(shown, " / ")
			if len(list) > maxCats {
				text += " 等"
			}
			parts = append(parts, text)
		}
	}
	if stats.MissingBody > 0 {
		parts = append(parts, fmt.Sprintf("缺正文 %d 条（仅摘要，需补全证据）", stats.MissingBody))
	}
	if stats.Deprecated > 0 {
		parts = append(parts, fmt.Sprintf("已废弃 %d 条", stats.Deprecated))
	}
	return strings.Join(parts, " · ") + "\n"
}

// projectFactIndexLine 渲染一条事实索引行；full=false 为降级紧凑行（不含摘要与关系）。
func projectFactIndexLine(e db.ProjectFactIndexEntry, full bool) string {
	cat := projectFactSafeToken(e.Category, 24)
	if cat == "" {
		cat = "fact"
	}
	key := projectFactSafeToken(e.FactKey, 120)
	if key == "" {
		key = "fact"
	}
	conf := projectFactSafeToken(e.Confidence, 16)
	if conf == "" {
		conf = "confirmed"
	}
	line := fmt.Sprintf("- [%s] %s (%s)", cat, key, conf)
	if !full {
		return line + "\n"
	}
	line = fmt.Sprintf("- [%s] %s — %s (%s)", cat, key, projectFactSafeSummary(e.Summary, projectFactIndexSummaryCap), conf)
	if rel := projectFactRelationsText(e); rel != "" {
		line += rel
	}
	return line + "\n"
}

// projectFactRelationsText 渲染出边（type→target）与入边（type←source），各自限量避免单行膨胀。
func projectFactRelationsText(e db.ProjectFactIndexEntry) string {
	var b strings.Builder
	if out := projectFactEdgeParts(e.Outgoing, true); len(out) > 0 {
		b.WriteString(" {出边: " + strings.Join(out, ", ") + "}")
	}
	if in := projectFactEdgeParts(e.Incoming, false); len(in) > 0 {
		b.WriteString(" {入边: " + strings.Join(in, ", ") + "}")
	}
	return b.String()
}

func projectFactEdgeParts(edges []db.ProjectFactEdge, outgoing bool) []string {
	parts := make([]string, 0, len(edges))
	for _, edge := range edges {
		if len(parts) >= projectFactIndexMaxEdges {
			return append(parts, "…")
		}
		typ := projectFactSafeToken(edge.EdgeType, 24)
		if !db.IsValidProjectFactEdgeType(typ) {
			continue
		}
		other := edge.TargetFactKey
		if !outgoing {
			other = edge.SourceFactKey
		}
		other = projectFactSafeToken(other, 120)
		if other == "" {
			continue
		}
		if outgoing {
			parts = append(parts, typ+"→"+other)
		} else {
			parts = append(parts, typ+"←"+other)
		}
	}
	return parts
}

// projectFactSafeToken 清洗 fact_key / 分类 / 置信度 / 边端点等标识符：
// 控制字符与结构性定界符替换为下划线，防止换行或分隔符伪造索引行。
func projectFactSafeToken(s string, limit int) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case unicode.IsControl(r) || unicode.IsSpace(r):
			b.WriteByte('_')
		case strings.ContainsRune("[]{}【】［］—→←", r):
			b.WriteByte('_')
		default:
			b.WriteRune(r)
		}
	}
	out := strings.Trim(b.String(), "_")
	if out == "" {
		return ""
	}
	r := []rune(out)
	if limit > 0 && len(r) > limit {
		return string(r[:limit])
	}
	return out
}

// projectFactSafeSummary 把模型生成的摘要压成单行并移除会被误认为索引块定界符的字符。
func projectFactSafeSummary(s string, limit int) string {
	s = strings.Map(func(r rune) rune {
		switch r {
		case '[', ']', '{', '}', '【', '】', '［', '］':
			return ' '
		}
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, s)
	s = strings.Join(strings.Fields(s), " ")
	r := []rune(s)
	if limit > 0 && len(r) > limit {
		return string(r[:limit]) + "…"
	}
	return s
}

func logProjectFactErr(convID int64, what string, err error) {
	// 项目黑板失败只记日志，绝不阻断对话。
	if convID > 0 {
		fmt.Printf("[conv %d] %s: %v\n", convID, what, err)
		return
	}
	fmt.Printf("[项目黑板] %s: %v\n", what, err)
}

// withProjectFacts 给编排上下文挂上项目事实工具（单兵不调用本函数）。
func (s *Server) withProjectFacts(ctx context.Context, c *db.Conversation) context.Context {
	if s == nil || s.m == nil || s.m.pg == nil || c == nil || c.Mode == db.ConversationModeSingle {
		return ctx
	}
	key := s.conversationProjectKey(c.ID)
	if key == "" {
		return ctx
	}
	return agent.WithProjectFacts(ctx, &agent.ProjectFacts{DB: s.m.pg, ProjectKey: key, WorkspaceDir: s.projectWorkspaceDir(key)})
}

// withVulnIntel 只给编排与专家协作挂只读漏洞情报工具；单兵模式直接返回原 ctx，
// 工具列表与系统提示保持零变化。情报总开关是否开启不影响工具可用性：库为空时工具会如实返回空结果。
// CWE→skill 索引按当前 skillDir 现读（技能数量少，读取开销可忽略；技能增删后无需重启即可联动）。
func (s *Server) withVulnIntel(ctx context.Context, c *db.Conversation) context.Context {
	if s == nil || s.m == nil || s.m.vulnintel == nil || c == nil {
		return ctx
	}
	if c.Mode != db.ConversationModePlanExecute && c.Mode != db.ConversationModeSupervisor {
		return ctx
	}
	return agent.WithVulnIntel(ctx, s.m.vulnintel, BuildCweSkillIndex(s.skillDir))
}
