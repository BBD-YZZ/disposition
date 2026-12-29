package knowledge

import (
	"sync"
	"testing"
)

func weightsOf(query string) map[string]float64 {
	m := map[string]float64{}
	for _, qt := range expandQueryTokens(query) {
		m[qt.tok] = qt.weight
	}
	return m
}

func TestExpandQueryTokensAliasesAndBoundary(t *testing.T) {
	// rce 作为独立词命中同义词组，扩展出「命令执行」等中文词元，权重 0.6；
	// 原词 rce 保持权重 1。
	w := weightsOf("rce")
	if w["rce"] != 1 {
		t.Fatalf("original token weight = %v, want 1", w["rce"])
	}
	for _, tok := range []string{"命令", "令执", "执行"} {
		if w[tok] != aliasExpansionWeight {
			t.Fatalf("synonym token %q weight = %v, want %v (all=%v)", tok, w[tok], aliasExpansionWeight, w)
		}
	}

	// ASCII 术语必须单词边界匹配：source 里的 rce 不能触发命令执行扩展。
	w = weightsOf("source")
	if _, ok := w["命令"]; ok {
		t.Fatalf("source should not trigger rce alias expansion: %v", w)
	}
	if _, ok := w["rce"]; ok {
		t.Fatalf("source should not produce rce token: %v", w)
	}

	// 中英文同义组：「信息收集」的文档可被口语「打点」召回。
	w = weightsOf("打点")
	if w["打点"] != 1 {
		t.Fatalf("打点 weight = %v", w["打点"])
	}
	if w["信息"] != aliasExpansionWeight {
		t.Fatalf("打点 should expand 信息收集 tokens, got %v", w)
	}

	// 原词同时出现在扩展结果中时保留更高权重 1。
	w = weightsOf("命令执行")
	if w["命令"] != 1 || w["令执"] != 1 || w["执行"] != 1 {
		t.Fatalf("original phrase tokens should keep weight 1: %v", w)
	}
	if w["rce"] != aliasExpansionWeight {
		t.Fatalf("命令执行 should expand rce with weight %v: %v", aliasExpansionWeight, w)
	}
}

func TestSearchSynonymExpansion(t *testing.T) {
	chunks := []StoredChunk{
		{ChunkID: 1, DocumentID: 11, Title: "命令执行绕过", Heading: "空格绕过", Content: "可用 ${IFS} 代替空格绕过过滤，从而执行系统命令。"},
		{ChunkID: 2, DocumentID: 12, Title: "渗透前准备", Heading: "信息收集", Content: "子域名枚举与端口探测属于信息收集阶段，为后续测试提供资产清单。"},
		{ChunkID: 3, DocumentID: 13, Title: "文件上传漏洞", Heading: "getshell", Content: "上传 webshell 到 Web 目录获取服务器权限。"},
	}

	// 文档里没有出现 rce 字面量，但「rce」同义词扩展应命中命令执行文档。
	hits, _ := Search(chunks, "rce", nil, SearchOptions{TopK: 5})
	if len(hits) == 0 || hits[0].ChunkID != 1 {
		t.Fatalf("rce should hit 命令执行 chunk via alias expansion, got %+v", hits)
	}
	if hits[0].LexicalScore <= 0 {
		t.Fatalf("synonym hit should have positive lexical score: %+v", hits[0])
	}

	// 口语「拿shell」→ getshell/webshell 组，命中文件上传文档（文档里没有「拿shell」字面量）。
	hits, _ = Search(chunks, "拿shell", nil, SearchOptions{TopK: 5})
	if len(hits) == 0 || hits[0].ChunkID != 3 {
		t.Fatalf("拿shell should hit webshell chunk via alias expansion, got %+v", hits)
	}

	// 口语「打点」→ 信息收集，命中第二篇。
	hits, _ = Search(chunks, "打点", nil, SearchOptions{TopK: 5})
	if len(hits) == 0 || hits[0].ChunkID != 2 {
		t.Fatalf("打点 should hit 信息收集 chunk, got %+v", hits)
	}

	// 不应因 source 内含 rce 而误扩展出命令执行词元。
	if hits, _ := Search(chunks, "source", nil, SearchOptions{TopK: 5}); len(hits) != 0 {
		t.Fatalf("source should not trigger rce expansion, got %+v", hits)
	}
}

func TestIndexCategoryCountAndConcurrentSearch(t *testing.T) {
	chunks := []StoredChunk{
		{ChunkID: 1, DocumentID: 11, Title: "SQL 注入手册", Category: "Web", Heading: "盲注", Content: "布尔盲注通过页面真假差异判断数据库内容。"},
		{ChunkID: 2, DocumentID: 12, Title: "内网代理搭建", Category: "内网", Heading: "FRP", Content: "使用 frp 建立 socks5 代理实现内网穿透。"},
	}
	idx := BuildIndex(chunks)
	if idx.Count("") != 2 || idx.Count("web") != 1 || idx.Count("Web") != 1 || idx.Count("不存在") != 0 {
		t.Fatalf("category counts wrong: all=%d web=%d upper=%d none=%d",
			idx.Count(""), idx.Count("web"), idx.Count("Web"), idx.Count("不存在"))
	}

	hits, _ := idx.Search("布尔盲注", nil, SearchOptions{TopK: 5, Category: "web"})
	if len(hits) != 1 || hits[0].ChunkID != 1 {
		t.Fatalf("category search wrong: %+v", hits)
	}
	hits, _ = idx.Search("内网穿透", nil, SearchOptions{TopK: 5})
	if len(hits) == 0 || hits[0].ChunkID != 2 {
		t.Fatalf("all search wrong: %+v", hits)
	}

	// 构建后的 Index 只读，可被并发检索；多次结果一致。
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 20; j++ {
				got, _ := idx.Search("rce 布尔盲注", nil, SearchOptions{TopK: 5})
				if len(got) == 0 {
					t.Errorf("concurrent search lost hits")
					return
				}
			}
		}()
	}
	wg.Wait()
}
