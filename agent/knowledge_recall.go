package agent

import (
	"context"
	"strings"

	"github.com/BBD-YZZ/disposition/knowledge"
)

// KnowledgeRecallEnabled 由宿主注入：是否把平台知识库检索结果自动注入对话/规划/执行上下文。
// nil 或 false 时不自动注入（agent 仍可按需调用 search_knowledge 主动检索）。
// 与 FindingRecallEnabled 同一套写法：每轮实时读取，改设置无需重建 agent。
var KnowledgeRecallEnabled func() bool

const (
	kbRecallTopK        = 3    // 自动注入最多取几条知识片段
	kbRecallMinScore    = 0.18 // 低于该分数的片段视为无关，不注入（宁可少注入也不污染上下文）
	kbRecallMaxChars    = 1300 // 注入块总字符上限（含提示语）
	kbRecallPerHitChars = 380  // 单条片段内容截断字符数
	kbRecallQueryRunes  = 80   // 回退到原文查询时的字符上限
)

// knowledgeRecallQuery 构造自动检索的查询串：优先用内置安全词表抽出的关键词（语义聚焦），
// 抽不到时取原文第一个有效分句（上限 80 字），避免整段口语把检索词冲散、也便于日志阅读。
func knowledgeRecallQuery(texts ...string) string {
	joined := strings.TrimSpace(strings.Join(texts, "\n"))
	if joined == "" {
		return ""
	}
	if kw := extractRecallKeywords(texts...); len(kw) > 0 {
		return strings.Join(kw, " ")
	}
	clauses := strings.NewReplacer(
		"？", "\n", "?", "\n", "。", "\n", ".", "\n",
		"！", "\n", "!", "\n", "；", "\n", ";", "\n",
	).Replace(joined)
	for _, line := range strings.Split(clauses, "\n") {
		line = strings.TrimSpace(line)
		if runeLen(line) >= 2 {
			return recallClip(line, kbRecallQueryRunes)
		}
	}
	return recallClip(joined, kbRecallQueryRunes)
}

// KnowledgeRecallBlock 是对话入口使用的知识库自动检索注入块。关闭开关、无检索器、
// 无命中或检索出错时一律返回 ""，不打断本轮。
func KnowledgeRecallBlock(ctx context.Context, searcher KnowledgeSearcher, texts ...string) string {
	return recallKnowledgeBlock(ctx, searcher, kbRecallTopK, texts...)
}

func recallKnowledgeBlock(ctx context.Context, searcher KnowledgeSearcher, topK int, texts ...string) string {
	if KnowledgeRecallEnabled == nil || !KnowledgeRecallEnabled() || searcher == nil {
		return ""
	}
	query := knowledgeRecallQuery(texts...)
	if query == "" {
		return ""
	}
	hits, err := searcher.SearchKnowledge(ctx, query, "", topK)
	if err != nil || len(hits) == 0 {
		return ""
	}
	return renderRecalledKnowledge(hits)
}

// renderRecalledKnowledge 把命中渲染成紧凑的知识参考块；单条分数低于阈值时丢弃，
// 总长受 kbRecallMaxChars 约束（超出从后往前整条丢弃）。
func renderRecalledKnowledge(hits []knowledge.Hit) string {
	const head = "\n\n【平台知识库检索（自动，仅供参考；要更多片段请调用 search_knowledge）】："
	const tail = "\n（以上为平台知识库资料，可能不适用于当前版本/环境；结论必须结合目标实测核对。）"
	budget := kbRecallMaxChars - runeLen(head) - runeLen(tail)
	if budget <= 0 {
		return ""
	}
	var b strings.Builder
	for _, h := range hits {
		if h.Score < kbRecallMinScore {
			continue
		}
		var line strings.Builder
		line.WriteString("\n- 《")
		line.WriteString(recallClip(strings.TrimSpace(h.Title), 40))
		line.WriteString("》")
		if c := strings.TrimSpace(h.Category); c != "" {
			line.WriteString("[")
			line.WriteString(recallClip(c, 20))
			line.WriteString("]")
		}
		if hd := strings.TrimSpace(h.Heading); hd != "" {
			line.WriteString(" ")
			line.WriteString(recallClip(hd, 40))
			line.WriteString("：")
		} else {
			line.WriteString("：")
		}
		line.WriteString(recallClip(strings.TrimSpace(h.Content), kbRecallPerHitChars))
		ln := line.String()
		n := runeLen(ln)
		if n > budget {
			break
		}
		b.WriteString(ln)
		budget -= n
	}
	if b.Len() == 0 {
		return ""
	}
	return head + b.String() + tail
}

// knowledgeRecallForRound 是 planner 侧注入入口：同一任务查询签名未变时不重复注入
// （planner 图一变就唤醒，每轮重塞同一批知识纯属浪费 token）。
func (p *Planner) knowledgeRecallForRound(ctx context.Context, taskID int64, texts ...string) string {
	if KnowledgeRecallEnabled == nil || !KnowledgeRecallEnabled() || p.knowledge == nil {
		return ""
	}
	query := knowledgeRecallQuery(texts...)
	if query == "" {
		return ""
	}
	p.kbMu.Lock()
	last := p.kbSig[taskID]
	p.kbMu.Unlock()
	if last == query {
		return ""
	}
	block := recallKnowledgeBlock(ctx, p.knowledge, kbRecallTopK, texts...)
	if block == "" {
		return "" // 没命中不记签名：后续意图变化或知识库更新后仍可再次尝试
	}
	p.kbMu.Lock()
	if p.kbSig == nil {
		p.kbSig = make(map[int64]string)
	}
	p.kbSig[taskID] = query
	p.kbMu.Unlock()
	return block
}
