package knowledge

import (
	"math"
	"sort"
	"strings"
	"unicode"
)

// StoredChunk 是检索时的知识块视图（由 db 层组装）。
type StoredChunk struct {
	ChunkID    int64
	DocumentID int64
	ChunkIndex int
	Title      string
	Category   string
	Heading    string
	Content    string
	Embedding  []float32
	EmbedModel string
}

// Hit 是一条检索命中结果。VectorScore / LexicalScore 用于前端解释打分依据。
type Hit struct {
	ChunkID      int64   `json:"chunk_id"`
	DocumentID   int64   `json:"document_id"`
	ChunkIndex   int     `json:"chunk_index"`
	Title        string  `json:"title"`
	Category     string  `json:"category"`
	Heading      string  `json:"heading"`
	Content      string  `json:"content"`
	Score        float64 `json:"score"`
	VectorScore  float64 `json:"vector_score"`
	LexicalScore float64 `json:"lexical_score"`
}

// SearchOptions 控制检索范围与阈值。
type SearchOptions struct {
	TopK       int
	MinScore   float64
	Category   string // 空=不限分类；非空按分类精确匹配（大小写不敏感）
	EmbedModel string // 当前查询向量对应的模型名；切换模型后旧向量不参与混合打分
}

// DefaultSearchMinScore 是关键词检索的默认最低分；低于该值的分块视为无关。
const DefaultSearchMinScore = 0.12

// Tokenize 把中英文混合文本切成检索词元：
//   - ASCII 字母数字按单词切分（长度 ≥2），大小写不敏感；
//   - 连续汉字按二元组切分（单字成词时保留单字）。
//
// 中文二元组不需要分词词典，对安全术语（命令执行、反序列化、越权）与中英混排都稳定。
func Tokenize(s string) []string {
	s = strings.ToLower(s)
	var out []string
	var ascii strings.Builder
	var han []rune
	flushASCII := func() {
		if ascii.Len() >= 2 {
			out = append(out, ascii.String())
		}
		ascii.Reset()
	}
	flushHan := func() {
		switch len(han) {
		case 0:
		case 1:
			out = append(out, string(han[0]))
		default:
			for i := 0; i+1 < len(han); i++ {
				out = append(out, string(han[i:i+2]))
			}
		}
		han = han[:0]
	}
	for _, r := range s {
		switch {
		case r < 128 && (unicode.IsLetter(r) || unicode.IsDigit(r)):
			flushHan()
			ascii.WriteRune(r)
		case unicode.Is(unicode.Han, r):
			flushASCII()
			han = append(han, r)
		default:
			flushASCII()
			flushHan()
		}
	}
	flushASCII()
	flushHan()
	return out
}

// indexedDoc 是预先切好词元的知识块，检索时不再重复分词。
type indexedDoc struct {
	chunk  StoredChunk
	tokens map[string]int
}

// Index 是内存检索索引：分块词元（标题/小节加权）与按分类预计算的文档频率。
// 构建后只读，可被多个 goroutine 并发检索。
type Index struct {
	docs         []indexedDoc
	byCategory   map[string][]indexedDoc
	dfAll        map[string]int
	dfByCategory map[string]map[string]int
}

// BuildIndex 预先对分块分词并统计词频/文档频率。向量与正文原样保留用于返回命中内容。
func BuildIndex(chunks []StoredChunk) *Index {
	idx := &Index{
		docs:         make([]indexedDoc, 0, len(chunks)),
		byCategory:   make(map[string][]indexedDoc),
		dfAll:        make(map[string]int),
		dfByCategory: make(map[string]map[string]int),
	}
	for _, c := range chunks {
		counts := make(map[string]int, 64)
		addTokens(counts, Tokenize(c.Title), 2)
		addTokens(counts, Tokenize(c.Heading), 2)
		addTokens(counts, Tokenize(c.Content), 1)
		if len(counts) == 0 {
			continue
		}
		doc := indexedDoc{chunk: c, tokens: counts}
		idx.docs = append(idx.docs, doc)
		for tok := range counts {
			idx.dfAll[tok]++
		}
		cat := strings.ToLower(strings.TrimSpace(c.Category))
		if cat == "" {
			continue
		}
		idx.byCategory[cat] = append(idx.byCategory[cat], doc)
		df := idx.dfByCategory[cat]
		if df == nil {
			df = make(map[string]int)
			idx.dfByCategory[cat] = df
		}
		for tok := range counts {
			df[tok]++
		}
	}
	return idx
}

// Count 返回索引中指定分类（空=全部）的可用分块数。
func (idx *Index) Count(category string) int {
	if idx == nil {
		return 0
	}
	cat := strings.ToLower(strings.TrimSpace(category))
	if cat == "" {
		return len(idx.docs)
	}
	return len(idx.byCategory[cat])
}

// Search 在索引上执行混合检索。queryVec 非空时启用向量相似度并与关键词分数融合，
// 否则退化为纯关键词检索；分块缺少匹配模型的向量时该分块按关键词分参与排序。
func (idx *Index) Search(query string, queryVec []float32, opts SearchOptions) ([]Hit, string) {
	topK := opts.TopK
	if topK <= 0 {
		topK = 5
	}
	if topK > 20 {
		topK = 20
	}
	minScore := opts.MinScore
	if minScore <= 0 {
		minScore = DefaultSearchMinScore
	}
	mode := "lexical"
	useVec := len(queryVec) > 0
	if useVec {
		mode = "hybrid"
	}

	// 原始词元权重 1，安全同义词扩展词元权重 0.6（见 aliases.go）。
	queryTokens := expandQueryTokens(query)
	if len(queryTokens) == 0 || idx == nil {
		return nil, mode
	}

	cat := strings.ToLower(strings.TrimSpace(opts.Category))
	docs := idx.docs
	df := idx.dfAll
	if cat != "" {
		docs = idx.byCategory[cat]
		df = idx.dfByCategory[cat]
	}
	if len(docs) == 0 {
		return nil, mode
	}

	// 关键词打分只统计「在库中出现过」的查询词元：自然语言问句里的口语词/停用词在库里
	// 不存在，若计入分母会把真正命中的领域词权重冲掉（例如「布尔盲注怎么判断？」）。
	// 同时按加权命中词元数饱和，避免单个泛词偶然命中就拿到高分。
	nDocs := float64(len(docs))
	type queryTerm struct {
		tok    string
		idf    float64 // 已乘以词元权重
		weight float64
	}
	terms := make([]queryTerm, 0, len(queryTokens))
	var knownIDF float64
	for _, qt := range queryTokens {
		d := df[qt.tok]
		if d == 0 {
			continue
		}
		idf := math.Log(1 + (nDocs-float64(d)+0.5)/(float64(d)+0.5))
		if idf <= 0 {
			continue
		}
		weighted := idf * qt.weight
		terms = append(terms, queryTerm{tok: qt.tok, idf: weighted, weight: qt.weight})
		knownIDF += weighted
	}

	type scored struct {
		hit Hit
	}
	candidates := make([]scored, 0, len(docs))
	for _, doc := range docs {
		var matchedIDF, tfWeighted, matchedWeight float64
		for _, term := range terms {
			tf := doc.tokens[term.tok]
			if tf == 0 {
				continue
			}
			matchedWeight += term.weight
			matchedIDF += term.idf
			tfWeighted += term.idf * float64(tf) / (float64(tf) + 1.5)
		}
		var lex float64
		if knownIDF > 0 && matchedWeight > 0 {
			rel := matchedIDF / knownIDF
			tfScore := tfWeighted / knownIDF
			sat := matchedWeight / (matchedWeight + 1.2)
			lex = sat * (0.55*rel + 0.45*tfScore)
		}

		var vec float64
		vecOK := useVec && len(doc.chunk.Embedding) == len(queryVec) &&
			(opts.EmbedModel == "" || doc.chunk.EmbedModel == "" || doc.chunk.EmbedModel == opts.EmbedModel)
		if vecOK {
			vec = Cosine(queryVec, doc.chunk.Embedding)
			if vec < 0 {
				vec = 0
			}
		}
		score := lex
		if useVec && vecOK {
			score = 0.65*vec + 0.35*lex
		}
		if score < minScore {
			continue
		}
		if matchedWeight == 0 && vec == 0 {
			continue
		}
		candidates = append(candidates, scored{hit: Hit{
			ChunkID:      doc.chunk.ChunkID,
			DocumentID:   doc.chunk.DocumentID,
			ChunkIndex:   doc.chunk.ChunkIndex,
			Title:        doc.chunk.Title,
			Category:     doc.chunk.Category,
			Heading:      doc.chunk.Heading,
			Content:      doc.chunk.Content,
			Score:        roundScore(score),
			VectorScore:  roundScore(vec),
			LexicalScore: roundScore(lex),
		}})
	}

	sort.SliceStable(candidates, func(i, j int) bool {
		a, b := candidates[i].hit, candidates[j].hit
		if a.Score != b.Score {
			return a.Score > b.Score
		}
		if a.LexicalScore != b.LexicalScore {
			return a.LexicalScore > b.LexicalScore
		}
		return a.ChunkID < b.ChunkID
	})
	if len(candidates) > topK {
		candidates = candidates[:topK]
	}
	hits := make([]Hit, 0, len(candidates))
	for _, c := range candidates {
		hits = append(hits, c.hit)
	}
	return hits, mode
}

// Search 对给定分块集合做一次性检索（内部构建临时索引）。需要重复检索同一批分块时
// 应使用 BuildIndex 复用分词结果。
func Search(chunks []StoredChunk, query string, queryVec []float32, opts SearchOptions) ([]Hit, string) {
	return BuildIndex(chunks).Search(query, queryVec, opts)
}

func addTokens(counts map[string]int, tokens []string, weight int) {
	for _, tok := range tokens {
		counts[tok] += weight
	}
}

func roundScore(v float64) float64 {
	return math.Round(v*10000) / 10000
}
