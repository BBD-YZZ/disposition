package agent

import (
	"sort"
	"strconv"
	"strings"
	"unicode"

	"github.com/BBD-YZZ/disposition/db"
)

// FindingRecallEnabled 由宿主注入：是否把「历史同类漏洞」自动注入 planner/worker 的
// 上下文。nil 或返回 false 时不注入（agent 仍可自己调 search_findings 工具主动查）。
// 与 ToolDeferBuiltin 同一套写法：每轮实时读取，改设置无需重建 agent。
var FindingRecallEnabled func() bool

const (
	recallMaxKeywords  = 4   // 单轮最多用几个关键词检索（每次检索一条 SQL）
	recallMaxHits      = 5   // 单轮最多注入几条历史发现
	recallMaxChars     = 900 // 注入块总字符上限（含提示语），防 token 膨胀
	recallNameRunes    = 40  // 单条漏洞名截断
	recallSnippetRunes = 110 // 单条摘要截断
)

// recallTerms 是内置的漏洞/攻击/常见组件中英文词表。检索是「整串子串匹配」，
// 不能直接拿整句中文目标去查，所以先从目标/意图文本里挑出这些词作为查询词。
// 顺序即优先级：越靠前越能代表「要找哪类历史经验」。
var recallTerms = []string{
	"sql注入", "sql injection", "命令执行", "代码执行", "rce", "反序列化", "deserialization",
	"文件上传", "任意文件读取", "任意文件下载", "文件包含", "路径穿越", "目录穿越", "目录遍历",
	"xss", "csrf", "ssrf", "xxe", "ssti", "模板注入", "jndi", "ldap注入",
	"越权", "未授权", "认证绕过", "登录绕过", "弱口令", "默认口令", "暴力破解",
	"信息泄露", "敏感信息", "逻辑漏洞", "支付漏洞", "开放重定向", "open redirect",
	"jwt", "oauth", "cors", "graphql", "actuator", "swagger",
	"log4j", "fastjson", "shiro", "weblogic", "struts", "thinkphp", "spring", "tomcat",
	"jenkins", "nacos", "redis", "mysql", "postgresql", "mongodb", "elasticsearch", "phpmyadmin",
}

// recallStopwords 过滤 JSON 字段名与无信息量的英文词，避免把 payload 结构当关键词。
var recallStopwords = map[string]bool{
	"title": true, "summary": true, "description": true, "detail": true, "details": true,
	"intent": true, "payload": true, "node": true, "assets": true, "asset": true,
	"scope": true, "target": true, "targets": true, "type": true, "state": true, "text": true,
	"http": true, "https": true, "html": true, "json": true, "true": true, "false": true,
	"null": true, "this": true, "that": true, "with": true, "from": true, "task": true, "data": true,
}

// extractRecallKeywords 从若干段文本里抽出用于历史检索的关键词（最多 recallMaxKeywords 个）：
// 先命中内置漏洞词表（语义最准），不够再用 ASCII 词元（主机名/框架名/IP 等）补齐。
func extractRecallKeywords(texts ...string) []string {
	joined := strings.ToLower(strings.Join(texts, "\n"))
	if strings.TrimSpace(joined) == "" {
		return nil
	}
	seen := make(map[string]bool, recallMaxKeywords)
	out := make([]string, 0, recallMaxKeywords)
	add := func(s string) {
		if len(out) >= recallMaxKeywords || seen[s] {
			return
		}
		seen[s] = true
		out = append(out, s)
	}
	for _, term := range recallTerms {
		if len(out) >= recallMaxKeywords {
			return out
		}
		if strings.Contains(joined, term) {
			add(term)
		}
	}
	for _, tok := range asciiTokens(joined) {
		add(tok)
		if len(out) >= recallMaxKeywords {
			break
		}
	}
	return out
}

// asciiTokens 抽长度 ≥4 的 ASCII 词元（字母数字与 -_. ），过滤停用词并排序，
// 使同一段文本每次抽取顺序一致（便于 planner 用签名去重）。
func asciiTokens(s string) []string {
	var out []string
	var b strings.Builder
	flush := func() {
		w := b.String()
		b.Reset()
		if len(w) < 4 || recallStopwords[w] {
			return
		}
		out = append(out, w)
	}
	for _, r := range s {
		if r < 128 && (unicode.IsLetter(r) || unicode.IsDigit(r) || r == '-' || r == '_' || r == '.') {
			b.WriteRune(r)
			continue
		}
		flush()
	}
	flush()
	sort.Strings(out)
	return out
}

// recallFindings 按多个关键词分别检索并合并去重（同一条只留相似度最高的那次），
// 按相似度降序取前 recallMaxHits 条。单个关键词出错只丢它自己的结果。
func recallFindings(f FindingSearcher, taskID int64, keywords []string) []*db.FindingSearchHit {
	best := make(map[int64]*db.FindingSearchHit, len(keywords)*recallMaxHits)
	for _, kw := range keywords {
		hits, err := f.SearchFindings(db.FindingSearchQuery{Query: kw, ExcludeTask: taskID, Limit: recallMaxHits})
		if err != nil {
			continue
		}
		for _, h := range hits {
			if h == nil {
				continue
			}
			if old, ok := best[h.ID]; !ok || h.Score > old.Score {
				best[h.ID] = h
			}
		}
	}
	out := make([]*db.FindingSearchHit, 0, len(best))
	for _, h := range best {
		out = append(out, h)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Score != out[j].Score {
			return out[i].Score > out[j].Score
		}
		return out[i].ID > out[j].ID
	})
	if len(out) > recallMaxHits {
		out = out[:recallMaxHits]
	}
	return out
}

// findingRecallBlock 是注入入口：关键词抽取 → 检索历史发现 → 渲染成提示块。
// 关闭、无检索器、抽不到关键词、零命中或检索出错时一律返回 ""，绝不打断本轮。
func findingRecallBlock(f FindingSearcher, taskID int64, texts ...string) string {
	if FindingRecallEnabled == nil || !FindingRecallEnabled() || f == nil {
		return ""
	}
	kw := extractRecallKeywords(texts...)
	if len(kw) == 0 {
		return ""
	}
	return renderRecalledFindings(recallFindings(f, taskID, kw))
}

// renderRecalledFindings 把命中渲染成一段紧凑提示。总量受 recallMaxChars 约束：
// 超预算就从后往前丢整条，宁少不超。
func renderRecalledFindings(hits []*db.FindingSearchHit) string {
	if len(hits) == 0 {
		return ""
	}
	const head = "\n\n【历史同类漏洞（平台知识库自动检索，仅供参考；要完整证据或更多结果请用 search_findings）】："
	const tail = "\n（以上是其它任务的历史结论，不能替代本任务实测：是否成立必须自己验证，别照抄结论。）"
	lines := make([]string, 0, len(hits))
	for _, h := range hits {
		if h == nil {
			continue
		}
		var b strings.Builder
		b.WriteString("\n- #")
		b.WriteString(strconv.FormatInt(h.ID, 10))
		if sev := strings.TrimSpace(h.Severity); sev != "" {
			b.WriteString(" [")
			b.WriteString(sev)
			b.WriteString("]")
		}
		if vc := strings.TrimSpace(h.VulnClass); vc != "" {
			b.WriteString("[")
			b.WriteString(recallClip(vc, recallNameRunes))
			b.WriteString("]")
		}
		b.WriteString(" ")
		b.WriteString(recallClip(strings.TrimSpace(h.Name), recallNameRunes))
		if tn := strings.TrimSpace(h.TaskName); tn != "" {
			b.WriteString("（任务：")
			b.WriteString(recallClip(tn, recallNameRunes))
			b.WriteString("）")
		}
		if sn := strings.TrimSpace(h.Snippet); sn != "" {
			b.WriteString("：")
			b.WriteString(recallClip(sn, recallSnippetRunes))
		}
		lines = append(lines, b.String())
	}
	budget := recallMaxChars - runeLen(head) - runeLen(tail)
	if budget <= 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString(head)
	for _, ln := range lines {
		n := runeLen(ln)
		if n > budget {
			break
		}
		b.WriteString(ln)
		budget -= n
	}
	if b.Len() == len(head) {
		return "" // 一条都放不下：宁可不注入，也不给只有提示语的空块
	}
	b.WriteString(tail)
	return b.String()
}

// recallSourceTexts 收集 planner 本轮可用于检索历史漏洞的文本：任务目标 + 本轮触发的人话 +
// 本任务已有意图（意图里往往才带「SQL注入/越权」这类具体方向词）。
func recallSourceTexts(goal string, ts *db.ExplorationStore, triggers []TriggerEvent) []string {
	texts := []string{goal}
	for _, ev := range triggers {
		texts = append(texts, ev.Goals...)
		texts = append(texts, ev.Hints...)
		if ev.NewGoal != "" {
			texts = append(texts, ev.NewGoal)
		}
		if ev.OldGoal != "" {
			texts = append(texts, ev.OldGoal)
		}
		if ev.Summary != "" {
			texts = append(texts, ev.Summary)
		}
		if ev.Detail != "" {
			texts = append(texts, ev.Detail)
		}
	}
	if ts != nil {
		if nodes, err := ts.ListByKind(db.KindIntent, 20); err == nil {
			for _, n := range nodes {
				texts = append(texts, string(n.Payload))
			}
		}
	}
	return texts
}

// recallForRound 是 planner 侧的注入入口：同一任务的关键词签名没变就不重复注入
// （planner 图一变就唤醒，每轮重塞同一批历史纯属浪费 token）。
func (p *Planner) recallForRound(taskID int64, texts ...string) string {
	if FindingRecallEnabled == nil || !FindingRecallEnabled() || p.finder == nil {
		return ""
	}
	kw := extractRecallKeywords(texts...)
	if len(kw) == 0 {
		return ""
	}
	sig := strings.Join(kw, "|")
	p.recallMu.Lock()
	last := p.recallSig[taskID]
	p.recallMu.Unlock()
	if last == sig {
		return ""
	}
	block := renderRecalledFindings(recallFindings(p.finder, taskID, kw))
	if block == "" {
		return "" // 没命中不记签名：意图变化后仍可再试
	}
	p.recallMu.Lock()
	if p.recallSig == nil {
		p.recallSig = make(map[int64]string)
	}
	p.recallSig[taskID] = sig
	p.recallMu.Unlock()
	return block
}

// recallClip 按 rune 截断（中文不截半个字），超长补省略号。
func recallClip(s string, n int) string {
	if n <= 0 {
		return ""
	}
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n]) + "…"
}

func runeLen(s string) int { return len([]rune(s)) }
