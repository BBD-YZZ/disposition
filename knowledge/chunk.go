// Package knowledge 实现安全知识库 RAG 的纯逻辑部分：文本分块、可选向量嵌入、
// 混合检索（BM25 关键词 + 余弦向量相似度）。持久化在 db 包，HTTP 与编排接线在 server 包。
package knowledge

import (
	"strings"
	"unicode/utf8"
)

const (
	// DefaultChunkSize 单个知识块的字符（rune）上限。中文以 2~3 字为一个语义片段，
	// 600 字左右既能容纳完整段落，又不会让单条检索结果淹没注入预算。
	DefaultChunkSize = 600
	// DefaultChunkOverlap 相邻知识块重叠字符数，避免一句话被切成两半后两边都检索不到。
	DefaultChunkOverlap = 100
	// MaxChunksPerDocument 单篇文档最多切出的知识块数，防止超大文档把检索库撑爆。
	MaxChunksPerDocument = 2000
)

// Chunk 是一段切分后的知识文本。Heading 记录该段所属的 Markdown 标题（没有则为空），
// 用于检索结果展示与打分时提高标题相关性。
type Chunk struct {
	Index   int    `json:"index"`
	Heading string `json:"heading"`
	Content string `json:"content"`
}

// Split 把一篇知识文档切分成若干知识块。
//
// 规则：
//  1. 先按 Markdown 标题分节（代码围栏里的 # 不算标题），每节保留最近的标题路径；
//  2. 节内按空行切段落，超长段落再按句子/硬切分到 size 以内；
//  3. 段落按顺序累积到接近 size 即落块；相邻块之间保留 overlap 字的尾部重叠。
func Split(title, content string, size, overlap int) []Chunk {
	if size <= 0 {
		size = DefaultChunkSize
	}
	if overlap < 0 {
		overlap = 0
	}
	if overlap >= size {
		overlap = size / 5
	}
	content = normalizeNewlines(content)
	content = strings.TrimSpace(content)
	if content == "" {
		return nil
	}

	sections := splitMarkdownSections(content)
	out := make([]Chunk, 0, 8)
	for _, sec := range sections {
		units := splitUnits(sec.body, size)
		if len(units) == 0 {
			continue
		}
		out = appendChunkSection(out, sec.heading, units, size, overlap)
		if len(out) >= MaxChunksPerDocument {
			break
		}
	}
	if len(out) > MaxChunksPerDocument {
		out = out[:MaxChunksPerDocument]
	}
	for i := range out {
		out[i].Index = i
	}
	return out
}

type markdownSection struct {
	heading string
	body    string
}

func normalizeNewlines(s string) string {
	s = strings.ReplaceAll(s, "\r\n", "\n")
	s = strings.ReplaceAll(s, "\r", "\n")
	return s
}

// splitMarkdownSections 按 Markdown 标题分节；没有标题时整篇作为一节。
// 标题路径只保留当前及上级最近标题，例如 "# 标题 / ## 小节" 记作 "标题 > 小节"。
func splitMarkdownSections(content string) []markdownSection {
	lines := strings.Split(content, "\n")
	var sections []markdownSection
	var body strings.Builder
	headings := make([]string, 0, 4) // 下标 = 标题层级-1
	curHeading := ""
	inFence := false
	flush := func() {
		text := strings.TrimSpace(body.String())
		body.Reset()
		if text != "" {
			sections = append(sections, markdownSection{heading: curHeading, body: text})
		}
	}
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "```") || strings.HasPrefix(trimmed, "~~~") {
			inFence = !inFence
		}
		if !inFence {
			if lv, text, ok := parseMarkdownHeading(trimmed); ok {
				flush()
				for len(headings) < lv {
					headings = append(headings, "")
				}
				headings[lv-1] = text
				if len(headings) > lv {
					headings = headings[:lv]
				}
				parts := make([]string, 0, lv)
				for _, h := range headings {
					if h != "" {
						parts = append(parts, h)
					}
				}
				curHeading = strings.Join(parts, " > ")
				continue
			}
		}
		body.WriteString(line)
		body.WriteByte('\n')
	}
	flush()
	if len(sections) == 0 {
		return []markdownSection{{body: content}}
	}
	return sections
}

func parseMarkdownHeading(line string) (level int, text string, ok bool) {
	if !strings.HasPrefix(line, "#") {
		return 0, "", false
	}
	n := 0
	for n < len(line) && line[n] == '#' {
		n++
	}
	if n == 0 || n > 6 {
		return 0, "", false
	}
	if n < len(line) && line[n] != ' ' && line[n] != '\t' {
		return 0, "", false
	}
	text = strings.TrimSpace(strings.TrimLeft(line[n:], "# \t"))
	if text == "" {
		return 0, "", false
	}
	if r := []rune(text); len(r) > 120 {
		text = string(r[:120])
	}
	return n, text, true
}

// splitUnits 把一节正文拆成若干不超过 size 的段落/句子单元（每个单元单独不超限）。
func splitUnits(body string, size int) []string {
	paragraphs := splitParagraphs(body)
	units := make([]string, 0, len(paragraphs))
	for _, p := range paragraphs {
		if runeCount(p) <= size {
			units = append(units, p)
			continue
		}
		units = append(units, splitOversizeParagraph(p, size)...)
	}
	return units
}

// splitParagraphs 按空行切段；连续单个换行保持在同段（列表/代码块常靠单换行分条目）。
func splitParagraphs(body string) []string {
	var out []string
	var cur strings.Builder
	flush := func() {
		if s := strings.TrimSpace(cur.String()); s != "" {
			out = append(out, s)
		}
		cur.Reset()
	}
	for _, line := range strings.Split(body, "\n") {
		if strings.TrimSpace(line) == "" {
			flush()
			continue
		}
		if cur.Len() > 0 {
			cur.WriteByte('\n')
		}
		cur.WriteString(line)
	}
	flush()
	return out
}

// splitOversizeParagraph 把超长段落按句末标点切成小段，仍超限则按 rune 数硬切。
func splitOversizeParagraph(para string, size int) []string {
	sentences := splitSentences(para)
	out := make([]string, 0, len(sentences))
	var cur strings.Builder
	curLen := 0
	flush := func() {
		if s := strings.TrimSpace(cur.String()); s != "" {
			out = append(out, s)
		}
		cur.Reset()
		curLen = 0
	}
	for _, sent := range sentences {
		if runeCount(sent) > size {
			flush()
			out = append(out, hardWrap(sent, size)...)
			continue
		}
		addLen := runeCount(sent)
		if curLen > 0 {
			addLen++ // 句间换行
		}
		if curLen > 0 && curLen+addLen > size {
			flush()
		}
		if curLen > 0 {
			cur.WriteByte('\n')
			curLen++
		}
		cur.WriteString(sent)
		curLen += runeCount(sent)
	}
	flush()
	return out
}

// splitSentences 在句末标点后切句（保留标点），不丢弃任何非空白文本。
func splitSentences(s string) []string {
	var out []string
	var cur strings.Builder
	for _, r := range s {
		cur.WriteRune(r)
		switch r {
		case '。', '！', '？', '；', '.', '!', '?', ';', '\n':
			if v := strings.TrimSpace(cur.String()); v != "" {
				out = append(out, v)
			}
			cur.Reset()
		}
	}
	if v := strings.TrimSpace(cur.String()); v != "" {
		out = append(out, v)
	}
	return out
}

// hardWrap 按 rune 硬切，避免切出半个 UTF-8 字符。
func hardWrap(s string, size int) []string {
	runes := []rune(s)
	if len(runes) <= size {
		return []string{s}
	}
	out := make([]string, 0, (len(runes)+size-1)/size)
	for len(runes) > 0 {
		n := size
		if n > len(runes) {
			n = len(runes)
		}
		out = append(out, string(runes[:n]))
		runes = runes[n:]
	}
	return out
}

// appendChunkSection 把一节内的单元累积成知识块，并在相邻块间保留尾部重叠。
func appendChunkSection(out []Chunk, heading string, units []string, size, overlap int) []Chunk {
	var cur strings.Builder
	curLen := 0
	emit := func() string {
		text := strings.TrimSpace(cur.String())
		cur.Reset()
		curLen = 0
		if text == "" {
			return ""
		}
		out = append(out, Chunk{Heading: heading, Content: text})
		return text
	}
	var tail string // 上一块末尾，用于垫到下一块开头
	for _, unit := range units {
		uLen := runeCount(unit)
		sep := 0
		if curLen > 0 {
			sep = 2 // "\n\n"
		}
		if curLen > 0 && curLen+sep+uLen > size {
			prev := emit()
			tail = clipRunes(prev, overlap)
			if tail != "" && runeCount(tail)+2+uLen <= size {
				cur.WriteString(tail)
				cur.WriteString("\n\n")
				curLen = runeCount(tail) + 2
			}
		}
		if curLen > 0 {
			cur.WriteString("\n\n")
			curLen += 2
		}
		cur.WriteString(unit)
		curLen += uLen
	}
	emit()
	return out
}

func clipRunes(s string, n int) string {
	if n <= 0 {
		return ""
	}
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[len(r)-n:])
}

func runeCount(s string) int { return utf8.RuneCountInString(s) }
