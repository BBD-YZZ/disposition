package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/BBD-YZZ/disposition/db"
)

// 知识库测试前后要恢复全局设置，避免污染真实运行环境。
func snapshotKnowledgeSettings(t *testing.T, pg *db.DB) func() {
	t.Helper()
	keys := []string{settingKBEmbedBaseURL, settingKBEmbedAPIKey, settingKBEmbedModel, settingKBRecall}
	type prev struct {
		val string
		ok  bool
	}
	saved := map[string]prev{}
	for _, k := range keys {
		v, ok, err := pg.GetSetting(k)
		if err != nil {
			t.Fatalf("读取设置 %s 失败: %v", k, err)
		}
		saved[k] = prev{val: v, ok: ok}
	}
	return func() {
		for k, p := range saved {
			if p.ok {
				_ = pg.SetSetting(k, p.val)
			} else {
				_, _ = pg.Exec(`DELETE FROM settings WHERE key=$1`, k)
			}
		}
	}
}

func knowledgeTestReset(t *testing.T, pg *db.DB) {
	t.Helper()
	restore := snapshotKnowledgeSettings(t, pg)
	t.Cleanup(restore)
	for _, k := range []string{settingKBEmbedBaseURL, settingKBEmbedAPIKey, settingKBEmbedModel} {
		if err := pg.SetSetting(k, ""); err != nil {
			t.Fatal(err)
		}
	}
	var maxLogID int64
	_ = pg.QueryRow(`SELECT COALESCE(MAX(id), 0) FROM kb_search_logs`).Scan(&maxLogID)
	t.Cleanup(func() {
		_, _ = pg.Exec(`DELETE FROM kb_search_logs WHERE id > $1`, maxLogID)
	})
}

func TestKnowledgeDocumentLifecycleAndLexicalSearch(t *testing.T) {
	s, h, token, pg := workflowTestServer(t)
	knowledgeTestReset(t, pg)
	uniq := fmt.Sprintf("t%d", time.Now().UnixNano())
	cat := "漏洞原理-" + uniq
	var docID int64
	t.Cleanup(func() {
		if docID > 0 {
			_, _ = pg.Exec(`DELETE FROM kb_documents WHERE id=$1`, docID)
		}
	})

	// 校验：空标题 / 空正文 → 400。
	code, body := workflowHTTP(t, h, token, http.MethodPost, "/api/knowledge/documents", map[string]any{"title": "  ", "content": "x"})
	if code != 400 {
		t.Fatalf("empty title should 400: %d %s", code, body)
	}
	code, body = workflowHTTP(t, h, token, http.MethodPost, "/api/knowledge/documents", map[string]any{"title": "x", "content": "  "})
	if code != 400 {
		t.Fatalf("empty content should 400: %d %s", code, body)
	}

	content := "## 盲注\n\n布尔盲注通过页面真假差异判断数据库内容。\n\n## 时间盲注\n\n使用 sleep 延迟判断，适合无回显场景。\n\n" +
		strings.Repeat("这部分用于测试超长段落切分。", 30)
	code, body = workflowHTTP(t, h, token, http.MethodPost, "/api/knowledge/documents", map[string]any{
		"title": "SQL 注入手册-" + uniq, "category": cat, "tags": []string{"sql", "sql", "盲注"},
		"content": content,
	})
	if code != 200 {
		t.Fatalf("create doc failed: %d %s", code, body)
	}
	var created struct {
		Document   db.KnowledgeDocument `json:"document"`
		EmbedError string               `json:"embed_error"`
	}
	if err := json.Unmarshal(body, &created); err != nil {
		t.Fatal(err)
	}
	docID = created.Document.ID
	if docID <= 0 || created.Document.ChunkCount < 2 || created.EmbedError != "" {
		t.Fatalf("create response wrong: %+v", created)
	}
	if len(created.Document.Tags) != 2 {
		t.Fatalf("tags should be normalized/deduped: %+v", created.Document.Tags)
	}

	// 概览：文档、统计、分类、日志。
	code, body = workflowHTTP(t, h, token, http.MethodGet, "/api/knowledge?category="+cat, nil)
	if code != 200 {
		t.Fatalf("overview failed: %d %s", code, body)
	}
	var ov struct {
		Documents  []db.KnowledgeDocument `json:"documents"`
		Stats      db.KnowledgeStats      `json:"stats"`
		Categories []string               `json:"categories"`
		Embed      map[string]any         `json:"embed"`
	}
	if err := json.Unmarshal(body, &ov); err != nil {
		t.Fatal(err)
	}
	if len(ov.Documents) != 1 || ov.Documents[0].ID != docID || ov.Documents[0].Preview == "" || ov.Documents[0].Content != "" {
		t.Fatalf("overview documents wrong: %+v", ov.Documents)
	}
	if ov.Stats.Documents < 1 || ov.Stats.Chunks < 2 || ov.Embed["configured"] != false || ov.Embed["mode"] != "lexical" {
		t.Fatalf("overview stats/embed wrong: %+v %+v", ov.Stats, ov.Embed)
	}
	foundCat := false
	for _, c := range ov.Categories {
		if c == cat {
			foundCat = true
		}
	}
	if !foundCat {
		t.Fatalf("category missing: %v", ov.Categories)
	}

	// 详情：返回全文与分块（未向量化）。
	code, body = workflowHTTP(t, h, token, http.MethodGet, fmt.Sprintf("/api/knowledge/documents/%d", docID), nil)
	if code != 200 || !strings.Contains(string(body), "布尔盲注") || !strings.Contains(string(body), `"has_embedding":false`) {
		t.Fatalf("detail failed: %d %s", code, body)
	}

	// 关键词检索：命中本分类文档，并写入 ui 检索日志。
	code, body = workflowHTTP(t, h, token, http.MethodPost, "/api/knowledge/search", map[string]any{
		"query": "布尔盲注 判断", "category": cat, "top_k": 5,
	})
	if code != 200 {
		t.Fatalf("search failed: %d %s", code, body)
	}
	var sr knowledgeSearchResponse
	if err := json.Unmarshal(body, &sr); err != nil {
		t.Fatal(err)
	}
	if sr.Mode != "lexical" || len(sr.Hits) == 0 || sr.Hits[0].DocumentID != docID || sr.Hits[0].LexicalScore <= 0 {
		t.Fatalf("lexical search wrong: %+v", sr)
	}

	// 不相关查询不应命中。
	code, body = workflowHTTP(t, h, token, http.MethodPost, "/api/knowledge/search", map[string]any{"query": "量子纠缠通信"})
	if code != 200 {
		t.Fatalf("unrelated search failed: %d %s", code, body)
	}
	var none knowledgeSearchResponse
	_ = json.Unmarshal(body, &none)
	if len(none.Hits) != 0 {
		t.Fatalf("unrelated query should return no hits: %+v", none)
	}

	// Agent 使用同一检索入口（实现 agent.KnowledgeSearcher）。
	hits, err := s.SearchKnowledge(context.Background(), "时间盲注 sleep", cat, 3)
	if err != nil || len(hits) == 0 || hits[0].DocumentID != docID {
		t.Fatalf("agent SearchKnowledge failed: err=%v hits=%+v", err, hits)
	}

	// 检索日志已记录（ui 页面检索与 agent 检索各一条）。
	code, body = workflowHTTP(t, h, token, http.MethodGet, "/api/knowledge/logs?limit=10", nil)
	if code != 200 || !strings.Contains(string(body), "布尔盲注 判断") || !strings.Contains(string(body), `"source":"agent"`) {
		t.Fatalf("search logs missing: %d %s", code, body)
	}

	// 更新：内容变更后重新分块索引，关键词检索命中新内容。
	code, body = workflowHTTP(t, h, token, http.MethodPut, fmt.Sprintf("/api/knowledge/documents/%d", docID), map[string]any{
		"title": "SQL 注入手册（修订）-" + uniq, "category": cat, "tags": []string{"sql"},
		"content": "## 报错注入\n\n通过 extractvalue 函数在报错信息中带出数据。",
	})
	if code != 200 || !strings.Contains(string(body), "extractvalue") {
		t.Fatalf("update failed: %d %s", code, body)
	}
	code, body = workflowHTTP(t, h, token, http.MethodPost, "/api/knowledge/search", map[string]any{"query": "extractvalue 报错注入", "category": cat})
	if code != 200 {
		t.Fatalf("search after update failed: %d %s", code, body)
	}
	sr = knowledgeSearchResponse{}
	_ = json.Unmarshal(body, &sr)
	if len(sr.Hits) == 0 || sr.Hits[0].DocumentID != docID {
		t.Fatalf("updated content should be searchable: %+v", sr)
	}

	// 停用 → 不再参与检索；启用 → 恢复。
	code, body = workflowHTTP(t, h, token, http.MethodPost, fmt.Sprintf("/api/knowledge/documents/%d/toggle", docID), map[string]any{"enabled": false})
	if code != 200 {
		t.Fatalf("disable failed: %d %s", code, body)
	}
	code, body = workflowHTTP(t, h, token, http.MethodPost, "/api/knowledge/search", map[string]any{"query": "extractvalue 报错注入", "category": cat})
	if code != 200 {
		t.Fatalf("search disabled failed: %d %s", code, body)
	}
	sr = knowledgeSearchResponse{}
	_ = json.Unmarshal(body, &sr)
	if len(sr.Hits) != 0 {
		t.Fatalf("disabled doc should not be searched: %+v", sr)
	}
	if code, body = workflowHTTP(t, h, token, http.MethodPost, fmt.Sprintf("/api/knowledge/documents/%d/toggle", docID), map[string]any{"enabled": true}); code != 200 {
		t.Fatalf("enable failed: %d %s", code, body)
	}

	// 单篇重建索引与全量重建。
	code, body = workflowHTTP(t, h, token, http.MethodPost, fmt.Sprintf("/api/knowledge/documents/%d/reindex", docID), map[string]any{})
	if code != 200 {
		t.Fatalf("reindex one failed: %d %s", code, body)
	}
	code, body = workflowHTTP(t, h, token, http.MethodPost, "/api/knowledge/reindex", map[string]any{})
	if code != 200 || !strings.Contains(string(body), `"failed":0`) {
		t.Fatalf("reindex all failed: %d %s", code, body)
	}

	// 删除后详情 404。
	code, body = workflowHTTP(t, h, token, http.MethodDelete, fmt.Sprintf("/api/knowledge/documents/%d", docID), nil)
	if code != 200 || !strings.Contains(string(body), `"deleted":true`) {
		t.Fatalf("delete failed: %d %s", code, body)
	}
	docID = 0
	if code, _ = workflowHTTP(t, h, token, http.MethodGet, fmt.Sprintf("/api/knowledge/documents/%d", created.Document.ID), nil); code != 404 {
		t.Fatalf("deleted doc should 404, got %d", code)
	}
}

func TestKnowledgeHybridEmbeddingSettings(t *testing.T) {
	_, h, token, pg := workflowTestServer(t)
	knowledgeTestReset(t, pg)

	uniq := fmt.Sprintf("h%d", time.Now().UnixNano())
	cat := "混合检索-" + uniq
	embedSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/fail") {
			w.WriteHeader(500)
			_, _ = w.Write([]byte(`{"error":"boom"}`))
			return
		}
		var req struct {
			Model string   `json:"model"`
			Input []string `json:"input"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Errorf("decode embed req: %v", err)
			return
		}
		data := make([]map[string]any, 0, len(req.Input))
		for i, text := range req.Input {
			v := []float32{0, 1}
			if strings.Contains(text, "注入") || strings.Contains(strings.ToLower(text), "sql") {
				v = []float32{1, 0}
			}
			data = append(data, map[string]any{"index": i, "embedding": v})
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"data": data})
	}))
	t.Cleanup(embedSrv.Close)

	docIDs := make([]int64, 0)
	t.Cleanup(func() {
		for _, id := range docIDs {
			_, _ = pg.Exec(`DELETE FROM kb_documents WHERE id=$1`, id)
		}
	})

	// 配置校验：只填一半 / 非法地址 → 400。
	if code, body := workflowHTTP(t, h, token, http.MethodPut, "/api/knowledge/settings", map[string]any{"base_url": embedSrv.URL + "/v1", "model": ""}); code != 400 {
		t.Fatalf("half config should 400: %d %s", code, body)
	}
	if code, body := workflowHTTP(t, h, token, http.MethodPut, "/api/knowledge/settings", map[string]any{"base_url": "ftp://x", "model": "m"}); code != 400 {
		t.Fatalf("bad url should 400: %d %s", code, body)
	}

	// 保存嵌入配置：密钥不回显。
	code, body := workflowHTTP(t, h, token, http.MethodPut, "/api/knowledge/settings", map[string]any{
		"base_url": embedSrv.URL + "/v1/", "model": "test-embed", "api_key": "secret-key-xyz",
	})
	if code != 200 || strings.Contains(string(body), "secret-key-xyz") {
		t.Fatalf("save settings failed or leaked key: %d %s", code, body)
	}
	var st map[string]any
	_ = json.Unmarshal(body, &st)
	if st["configured"] != true || st["mode"] != "hybrid" || st["has_key"] != true {
		t.Fatalf("settings response wrong: %+v", st)
	}

	// 连接测试。
	code, body = workflowHTTP(t, h, token, http.MethodPost, "/api/knowledge/settings/test", map[string]any{})
	if code != 200 || !strings.Contains(string(body), `"ok":true`) || !strings.Contains(string(body), `"dim":2`) {
		t.Fatalf("embed test failed: %d %s", code, body)
	}

	// 创建两篇文档：A 偏 SQL 注入（向量 [1,0]），B 偏内网代理（向量 [0,1]）。
	code, body = workflowHTTP(t, h, token, http.MethodPost, "/api/knowledge/documents", map[string]any{
		"title": "SQL 注入检测-" + uniq, "category": cat,
		"content": "## 布尔盲注\n\nSQL 注入可通过布尔盲注逐位判断数据库内容。",
	})
	if code != 200 {
		t.Fatalf("create A failed: %d %s", code, body)
	}
	var cA struct {
		Document   db.KnowledgeDocument `json:"document"`
		EmbedError string               `json:"embed_error"`
	}
	_ = json.Unmarshal(body, &cA)
	docIDs = append(docIDs, cA.Document.ID)
	if cA.Document.ChunkCount < 1 || cA.EmbedError != "" || cA.Document.EmbedModel != "test-embed" {
		t.Fatalf("doc A should be embedded: %+v", cA)
	}
	code, body = workflowHTTP(t, h, token, http.MethodPost, "/api/knowledge/documents", map[string]any{
		"title": "内网代理搭建-" + uniq, "category": cat,
		"content": "## FRP\n\n使用 frp 建立 socks5 代理实现内网穿透。",
	})
	if code != 200 {
		t.Fatalf("create B failed: %d %s", code, body)
	}
	var cB struct {
		Document db.KnowledgeDocument `json:"document"`
	}
	_ = json.Unmarshal(body, &cB)
	docIDs = append(docIDs, cB.Document.ID)

	// 详情：分块已向量化。
	code, body = workflowHTTP(t, h, token, http.MethodGet, fmt.Sprintf("/api/knowledge/documents/%d", cA.Document.ID), nil)
	if code != 200 || !strings.Contains(string(body), `"has_embedding":true`) {
		t.Fatalf("detail should show embedded chunks: %d %s", code, body)
	}

	// 混合检索：关键词 + 向量；命中 SQL 文档。
	code, body = workflowHTTP(t, h, token, http.MethodPost, "/api/knowledge/search", map[string]any{"query": "SQL 注入 布尔盲注", "category": cat, "top_k": 5})
	if code != 200 {
		t.Fatalf("hybrid search failed: %d %s", code, body)
	}
	var sr knowledgeSearchResponse
	_ = json.Unmarshal(body, &sr)
	if sr.Mode != "hybrid" || len(sr.Hits) == 0 || sr.Hits[0].DocumentID != cA.Document.ID || sr.Hits[0].VectorScore <= 0 {
		t.Fatalf("hybrid search wrong: %+v", sr)
	}

	// 纯语义命中：查询与 B 无共同关键词，但向量相同（[0,1]），仍应命中 B。
	code, body = workflowHTTP(t, h, token, http.MethodPost, "/api/knowledge/search", map[string]any{"query": "totally unrelated english words", "category": cat})
	if code != 200 {
		t.Fatalf("semantic search failed: %d %s", code, body)
	}
	sr = knowledgeSearchResponse{}
	_ = json.Unmarshal(body, &sr)
	if sr.Mode != "hybrid" || len(sr.Hits) == 0 || sr.Hits[0].DocumentID != cB.Document.ID || sr.Hits[0].VectorScore <= 0 || sr.Hits[0].LexicalScore != 0 {
		t.Fatalf("vector-only retrieval wrong: %+v", sr)
	}

	// 向量接口故障时：创建文档仍成功（写入分块，带回 embed_error），检索退回关键词模式。
	code, body = workflowHTTP(t, h, token, http.MethodPut, "/api/knowledge/settings", map[string]any{
		"base_url": embedSrv.URL + "/fail", "model": "test-embed",
	})
	if code != 200 {
		t.Fatalf("save failing endpoint settings: %d %s", code, body)
	}
	code, body = workflowHTTP(t, h, token, http.MethodPost, "/api/knowledge/documents", map[string]any{
		"title": "命令执行检测-" + uniq, "category": cat,
		"content": "## 空格绕过\n\n命令执行可用 ${IFS} 绕过空格过滤。",
	})
	if code != 200 {
		t.Fatalf("create with failing embed failed: %d %s", code, body)
	}
	var cC struct {
		Document   db.KnowledgeDocument `json:"document"`
		EmbedError string               `json:"embed_error"`
	}
	_ = json.Unmarshal(body, &cC)
	docIDs = append(docIDs, cC.Document.ID)
	if cC.EmbedError == "" || cC.Document.ChunkCount < 1 {
		t.Fatalf("expected embed_error with lexical chunks: %+v", cC)
	}
	code, body = workflowHTTP(t, h, token, http.MethodPost, "/api/knowledge/search", map[string]any{"query": "命令执行 空格绕过", "category": cat})
	if code != 200 {
		t.Fatalf("fallback search failed: %d %s", code, body)
	}
	sr = knowledgeSearchResponse{}
	_ = json.Unmarshal(body, &sr)
	if sr.Mode != "lexical" || sr.EmbedError == "" || len(sr.Hits) == 0 || sr.Hits[0].DocumentID != cC.Document.ID {
		t.Fatalf("embedding failure fallback wrong: %+v", sr)
	}

	// 恢复正确向量接口并全量重建：之前失败的文档补上向量，B 文档命中恢复混合打分。
	code, body = workflowHTTP(t, h, token, http.MethodPut, "/api/knowledge/settings", map[string]any{
		"base_url": embedSrv.URL + "/v1", "model": "test-embed", "clear_api_key": true,
	})
	if code != 200 || !strings.Contains(string(body), `"has_key":false`) {
		t.Fatalf("clear key settings failed: %d %s", code, body)
	}
	code, body = workflowHTTP(t, h, token, http.MethodPost, "/api/knowledge/reindex", map[string]any{})
	if code != 200 || !strings.Contains(string(body), `"failed":0`) || !strings.Contains(string(body), `"embed_failed":0`) {
		t.Fatalf("reindex all after fixing embed failed: %d %s", code, body)
	}

	// 关闭向量配置：回到纯关键词模式。
	code, body = workflowHTTP(t, h, token, http.MethodPut, "/api/knowledge/settings", map[string]any{"base_url": "", "model": ""})
	if code != 200 || !strings.Contains(string(body), `"configured":false`) {
		t.Fatalf("disable embed settings failed: %d %s", code, body)
	}
}

func TestKnowledgeRecallSetting(t *testing.T) {
	_, h, token, pg := workflowTestServer(t)
	restore := snapshotKnowledgeSettings(t, pg)
	t.Cleanup(restore)

	code, body := workflowHTTP(t, h, token, http.MethodPut, "/api/settings", map[string]any{"knowledge_recall_inject": false})
	if code != 200 || !strings.Contains(string(body), `"knowledge_recall_inject":false`) {
		t.Fatalf("disable knowledge recall failed: %d %s", code, body)
	}
	if pg.GetBool(settingKBRecall, true) {
		t.Fatal("setting should be false after update")
	}
	code, body = workflowHTTP(t, h, token, http.MethodPut, "/api/settings", map[string]any{"knowledge_recall_inject": true})
	if code != 200 || !strings.Contains(string(body), `"knowledge_recall_inject":true`) {
		t.Fatalf("enable knowledge recall failed: %d %s", code, body)
	}
}

// TestKnowledgeIndexCacheReuseAndInvalidate 验证内存索引缓存：连续检索复用同一份索引，
// 文档更新后缓存失效并重建，检索立即命中新内容、不再命中旧内容。
func TestKnowledgeIndexCacheReuseAndInvalidate(t *testing.T) {
	s, h, token, pg := workflowTestServer(t)
	knowledgeTestReset(t, pg)
	uniq := fmt.Sprintf("c%d", time.Now().UnixNano())
	cat := "缓存验证-" + uniq
	var docID int64
	t.Cleanup(func() {
		if docID > 0 {
			_, _ = pg.Exec(`DELETE FROM kb_documents WHERE id=$1`, docID)
		}
	})
	currentCache := func() *knowledgeIndexCache {
		s.kbCacheMu.Lock()
		defer s.kbCacheMu.Unlock()
		return s.kbCache
	}
	search := func(q string) knowledgeSearchResponse {
		t.Helper()
		code, body := workflowHTTP(t, h, token, http.MethodPost, "/api/knowledge/search", map[string]any{"query": q, "category": cat})
		if code != 200 {
			t.Fatalf("search %q failed: %d %s", q, code, body)
		}
		var sr knowledgeSearchResponse
		if err := json.Unmarshal(body, &sr); err != nil {
			t.Fatal(err)
		}
		return sr
	}

	code, body := workflowHTTP(t, h, token, http.MethodPost, "/api/knowledge/documents", map[string]any{
		"title": "缓存验证文档-" + uniq, "category": cat,
		"content": "## 旧内容\n\n唯一关键字 CACHEALPHA 用于验证内存索引缓存。",
	})
	if code != 200 {
		t.Fatalf("create failed: %d %s", code, body)
	}
	var created struct {
		Document db.KnowledgeDocument `json:"document"`
	}
	_ = json.Unmarshal(body, &created)
	docID = created.Document.ID

	if sr := search("CACHEALPHA"); len(sr.Hits) == 0 || sr.Hits[0].DocumentID != docID {
		t.Fatalf("initial search should hit: %+v", sr)
	}
	first := currentCache()
	if first == nil || first.index == nil || first.index.Count(cat) == 0 {
		t.Fatalf("index cache should be populated after first search")
	}
	if sr := search("CACHEALPHA 内存索引"); len(sr.Hits) == 0 {
		t.Fatalf("second search should hit from cache: %+v", sr)
	}
	if again := currentCache(); again != first {
		t.Fatalf("repeated search should reuse the same cached index (old=%p new=%p)", first, again)
	}

	// 更新内容：处理器失效缓存，下次检索重建并命中新关键字。
	code, body = workflowHTTP(t, h, token, http.MethodPut, fmt.Sprintf("/api/knowledge/documents/%d", docID), map[string]any{
		"title": "缓存验证文档（新）-" + uniq, "category": cat,
		"content": "## 新内容\n\n更新后的关键字 CACHEBETA 应替代旧关键字。",
	})
	if code != 200 {
		t.Fatalf("update failed: %d %s", code, body)
	}
	if currentCache() != nil {
		t.Fatal("update handler should invalidate the index cache")
	}
	if sr := search("CACHEBETA"); len(sr.Hits) == 0 || sr.Hits[0].DocumentID != docID {
		t.Fatalf("search after update should hit new content: %+v", sr)
	}
	if sr := search("CACHEALPHA"); len(sr.Hits) != 0 {
		t.Fatalf("stale cached content should not be searchable after update: %+v", sr)
	}
	rebuilt := currentCache()
	if rebuilt == nil || rebuilt == first {
		t.Fatalf("cache should be rebuilt after invalidation (old=%p new=%p)", first, rebuilt)
	}
}
