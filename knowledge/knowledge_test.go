package knowledge

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"unicode/utf8"
)

func TestSplitMarkdownSectionsAndHeadings(t *testing.T) {
	content := "# SQL 注入\n\nSQL 注入是最常见的 Web 漏洞之一。\n\n## 盲注\n\n布尔盲注通过页面差异判断。\n\n```bash\n# 这不是标题\necho hi\n```\n\n## 时间盲注\n\n用 sleep 判断延迟。\n"
	chunks := Split("SQL 注入手册", content, 200, 30)
	if len(chunks) < 3 {
		t.Fatalf("expected >=3 chunks, got %d: %+v", len(chunks), chunks)
	}
	hasBlind := false
	hasTime := false
	for i, c := range chunks {
		if c.Index != i {
			t.Fatalf("chunk index=%d want %d", c.Index, i)
		}
		if strings.Contains(c.Content, "布尔盲注") && strings.Contains(c.Heading, "盲注") {
			hasBlind = true
		}
		if strings.Contains(c.Content, "sleep") && strings.Contains(c.Heading, "时间盲注") {
			hasTime = true
		}
		if strings.Contains(c.Heading, "这不是标题") {
			t.Fatalf("代码围栏里的 # 不应被当成标题: %+v", c)
		}
	}
	if !hasBlind || !hasTime {
		t.Fatalf("标题路径或内容丢失: %+v", chunks)
	}
}

func TestSplitOversizeParagraphAndOverlap(t *testing.T) {
	para := strings.Repeat("这是一句用于测试超长段落切分的句子。", 40) // 720 字
	chunks := Split("长文", para, 120, 20)
	if len(chunks) < 4 {
		t.Fatalf("expected multiple chunks, got %d", len(chunks))
	}
	for _, c := range chunks {
		if n := utf8.RuneCountInString(c.Content); n > 140 {
			t.Fatalf("chunk too long: %d runes", n)
		}
		if !utf8.ValidString(c.Content) {
			t.Fatal("chunk is not valid UTF-8")
		}
	}
	if len(chunks) >= 2 && chunks[1].Content == "" {
		t.Fatal("second chunk empty")
	}
}

func TestSplitOverlapSmallParagraphs(t *testing.T) {
	paragraphs := []string{
		strings.Repeat("甲", 40),
		strings.Repeat("乙", 40),
		strings.Repeat("丙", 40),
		strings.Repeat("丁", 40),
		strings.Repeat("戊", 40),
	}
	chunks := Split("重叠测试", strings.Join(paragraphs, "\n\n"), 120, 20)
	if len(chunks) < 3 {
		t.Fatalf("expected >=3 chunks, got %d", len(chunks))
	}
	prevTail := tailOf(chunks[0].Content, 20)
	if !strings.HasPrefix(chunks[1].Content, prevTail) {
		t.Fatalf("expected chunk[1] to start with previous tail %q, got %q", prevTail, chunks[1].Content)
	}
	for _, c := range chunks {
		if n := utf8.RuneCountInString(c.Content); n > 120 {
			t.Fatalf("chunk exceeds size: %d", n)
		}
	}
}

func tailOf(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[len(r)-n:])
}

func TestSplitEmpty(t *testing.T) {
	if got := Split("标题", "   \n\n ", 100, 10); len(got) != 0 {
		t.Fatalf("empty content should yield no chunks, got %+v", got)
	}
}

func TestTokenizeMixed(t *testing.T) {
	got := Tokenize("SQL注入 与 Log4j CVE-2021-44228 命令执行")
	set := map[string]bool{}
	for _, tok := range got {
		set[tok] = true
	}
	for _, need := range []string{"sql", "注入", "log4j", "cve", "2021", "44228", "命令", "令执", "执行"} {
		if !set[need] {
			t.Errorf("missing token %q in %v", need, got)
		}
	}
}

func TestSearchLexical(t *testing.T) {
	chunks := []StoredChunk{
		{ChunkID: 1, DocumentID: 11, ChunkIndex: 0, Title: "SQL 注入手册", Category: "漏洞原理", Heading: "盲注", Content: "布尔盲注通过页面真假差异判断数据库内容。"},
		{ChunkID: 2, DocumentID: 12, ChunkIndex: 0, Title: "内网代理搭建", Category: "内网", Heading: "FRP", Content: "使用 frp 建立 socks5 代理，实现内网穿透。"},
		{ChunkID: 3, DocumentID: 13, ChunkIndex: 0, Title: "命令执行绕过", Category: "绕过技巧", Heading: "空格绕过", Content: "命令执行中可用 ${IFS} 代替空格绕过过滤。"},
	}
	hits, mode := Search(chunks, "布尔盲注怎么判断", nil, SearchOptions{TopK: 5})
	if mode != "lexical" {
		t.Fatalf("mode=%s want lexical", mode)
	}
	if len(hits) == 0 || hits[0].ChunkID != 1 {
		t.Fatalf("expected SQL injection chunk first, got %+v", hits)
	}
	if hits[0].LexicalScore <= 0 || hits[0].VectorScore != 0 {
		t.Fatalf("unexpected scores: %+v", hits[0])
	}

	// 分类过滤
	hits2, _ := Search(chunks, "命令执行 空格", nil, SearchOptions{TopK: 5, Category: "绕过技巧"})
	if len(hits2) == 0 || hits2[0].ChunkID != 3 {
		t.Fatalf("category filter failed: %+v", hits2)
	}

	// 完全不相关的查询不应返回命中
	if unrelated, _ := Search(chunks, "量子计算量子纠缠", nil, SearchOptions{TopK: 5}); len(unrelated) != 0 {
		t.Fatalf("unrelated query should return nothing, got %+v", unrelated)
	}
}

func TestSearchHybrid(t *testing.T) {
	chunks := []StoredChunk{
		{ChunkID: 1, DocumentID: 1, Title: "认证绕过", Content: "JWT 算法混淆可以伪造管理员令牌。", Embedding: []float32{1, 0, 0}, EmbedModel: "m1"},
		{ChunkID: 2, DocumentID: 2, Title: "文件上传", Content: "上传 webshell 获取权限。", Embedding: []float32{0, 1, 0}, EmbedModel: "m1"},
	}
	// 查询向量最接近 chunk 1，即使关键词不匹配也能命中（纯语义命中）。
	hits, mode := Search(chunks, "令牌伪造", []float32{0.95, 0.05, 0}, SearchOptions{TopK: 3, EmbedModel: "m1"})
	if mode != "hybrid" {
		t.Fatalf("mode=%s want hybrid", mode)
	}
	if len(hits) == 0 || hits[0].ChunkID != 1 || hits[0].VectorScore == 0 {
		t.Fatalf("hybrid semantic hit failed: %+v", hits)
	}
	// 模型名不匹配时旧向量不参与，只用关键词打分（本查询关键词确实命中 chunk 1，但 VectorScore 必须为 0）。
	hitsOther, _ := Search(chunks, "令牌伪造", []float32{0.95, 0.05, 0}, SearchOptions{TopK: 3, EmbedModel: "m2"})
	if len(hitsOther) != 1 || hitsOther[0].ChunkID != 1 || hitsOther[0].VectorScore != 0 || hitsOther[0].LexicalScore <= 0 {
		t.Fatalf("model mismatch should fall back to lexical only, got %+v", hitsOther)
	}
}

func TestSearchNaturalLanguageQuery(t *testing.T) {
	chunks := []StoredChunk{{
		ChunkID: 1, DocumentID: 1, Title: "SQL 注入检测手册",
		Heading: "SQL 注入检测 > 布尔盲注",
		Content: "布尔盲注通过页面真假差异逐位判断数据库内容，常用 substr 与 ascii 函数配合二分法。",
	}}
	// 整句自然语言提问：只统计库中出现过的词元，不能因口语停用词把领域词权重冲掉。
	hits, mode := Search(chunks, "布尔盲注怎么判断？请用两句话说明判断步骤", nil, SearchOptions{TopK: 5})
	if mode != "lexical" || len(hits) != 1 || hits[0].ChunkID != 1 {
		t.Fatalf("natural language query should hit chunk 1: %+v", hits)
	}
	if hits[0].LexicalScore < 0.4 {
		t.Fatalf("focused natural language query should score high, got %.4f", hits[0].LexicalScore)
	}
	// 完全不相关的长问句：库里没有任何词元命中 → 不返回结果。
	if none, _ := Search(chunks, "请问量子计算机的纠缠态如何测量", nil, SearchOptions{TopK: 5}); len(none) != 0 {
		t.Fatalf("unrelated natural language query should not hit: %+v", none)
	}
}

func TestEmbeddingEncoding(t *testing.T) {
	v := []float32{0.25, -1, 3.5}
	b := EncodeEmbedding(v)
	got := DecodeEmbedding(b)
	if len(got) != 3 || got[0] != 0.25 || got[1] != -1 || got[2] != 3.5 {
		t.Fatalf("roundtrip failed: %v", got)
	}
	if DecodeEmbedding([]byte{1, 2, 3}) != nil {
		t.Fatal("bad length should decode to nil")
	}
	if c := Cosine([]float32{1, 0}, []float32{1, 0}); c < 0.999 {
		t.Fatalf("cosine same=%.4f", c)
	}
	if c := Cosine([]float32{1, 0}, []float32{0, 1}); c != 0 {
		t.Fatalf("cosine orth=%.4f", c)
	}
	if c := Cosine([]float32{1}, []float32{1, 2}); c != 0 {
		t.Fatalf("cosine dim mismatch=%.4f", c)
	}
}

func TestHTTPEmbedder(t *testing.T) {
	var calls int
	var gotAuth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/embeddings" {
			t.Errorf("path=%s", r.URL.Path)
		}
		gotAuth = r.Header.Get("Authorization")
		var req struct {
			Model string   `json:"model"`
			Input []string `json:"input"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Fatalf("decode: %v", err)
		}
		calls++
		if req.Model != "text-embed" {
			t.Errorf("model=%s", req.Model)
		}
		type item struct {
			Index     int       `json:"index"`
			Embedding []float32 `json:"embedding"`
		}
		items := make([]item, 0, len(req.Input))
		for i, text := range req.Input {
			// 用文本长度生成一个可区分的向量，并故意倒序返回验证 index 对齐。
			items = append(items, item{Index: i, Embedding: []float32{float32(len(text)), float32(i)}})
		}
		for i, j := 0, len(items)-1; i < j; i, j = i+1, j-1 {
			items[i], items[j] = items[j], items[i]
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"data": items})
	}))
	defer srv.Close()

	e := &HTTPEmbedder{BaseURL: srv.URL + "/v1/", APIKey: "secret", ModelName: "text-embed", BatchSize: 2}
	vecs, err := e.Embed(context.Background(), []string{"a", "bb", "ccc"})
	if err != nil {
		t.Fatalf("embed: %v", err)
	}
	if calls != 2 {
		t.Fatalf("batch calls=%d want 2", calls)
	}
	if gotAuth != "Bearer secret" {
		t.Fatalf("auth=%q", gotAuth)
	}
	if len(vecs) != 3 || vecs[0][0] != 1 || vecs[1][0] != 2 || vecs[2][0] != 3 {
		t.Fatalf("index alignment failed: %v", vecs)
	}
}

func TestHTTPEmbedderErrors(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "fail") {
			w.WriteHeader(429)
			_, _ = w.Write([]byte(`{"error":{"message":"rate limited"}}`))
			return
		}
		_, _ = fmt.Fprint(w, `{"data":[]}`)
	}))
	defer srv.Close()
	e := &HTTPEmbedder{BaseURL: srv.URL + "/fail", ModelName: "m"}
	if _, err := e.Embed(context.Background(), []string{"x"}); err == nil || !strings.Contains(err.Error(), "429") {
		t.Fatalf("expected 429 error, got %v", err)
	}
	e2 := &HTTPEmbedder{BaseURL: srv.URL + "/empty", ModelName: "m"}
	if _, err := e2.Embed(context.Background(), []string{"x"}); err == nil || !strings.Contains(err.Error(), "条数不符") {
		t.Fatalf("expected count mismatch error, got %v", err)
	}
	if _, err := (&HTTPEmbedder{}).Embed(context.Background(), []string{"x"}); err == nil {
		t.Fatal("empty config should error")
	}
}
