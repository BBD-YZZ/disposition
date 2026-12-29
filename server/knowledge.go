package server

import (
	"context"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/BBD-YZZ/disposition/agent"
	"github.com/BBD-YZZ/disposition/db"
	"github.com/BBD-YZZ/disposition/knowledge"
)

// 编译期断言：*Server 实现 agent 侧的检索接口。
var _ agent.KnowledgeSearcher = (*Server)(nil)

// 安全知识库 RAG：文档 CRUD、分块建索引（可选向量嵌入）、混合检索、检索日志与嵌入模型配置。
// 路由全部挂在 Handler 的鉴权中间件之后；不依赖 pgvector 扩展，未配置向量模型时纯关键词检索可用。

const (
	settingKBEmbedBaseURL = "kb_embed_base_url"
	settingKBEmbedAPIKey  = "kb_embed_api_key"
	settingKBEmbedModel   = "kb_embed_model"
	settingKBRecall       = "knowledge_recall_inject"
)

const (
	kbMaxDocRunes    = 300000
	kbMaxTitleRunes  = 200
	kbMaxCatRunes    = 80
	kbMaxTagRunes    = 32
	kbMaxTags        = 20
	kbMaxQueryRunes  = 1000
	kbDefaultTopK    = 5
	kbMaxTopK        = 20
	kbEmbedTimeout   = 120 * time.Second
	kbQueryEmbedWait = 30 * time.Second
)

// ---------- 嵌入模型配置 ----------

func (s *Server) knowledgeEmbedConfig() (baseURL, apiKey, model string) {
	if s == nil || s.m == nil || s.m.pg == nil {
		return "", "", ""
	}
	baseURL, _, _ = s.m.pg.GetSetting(settingKBEmbedBaseURL)
	apiKey, _, _ = s.m.pg.GetSetting(settingKBEmbedAPIKey)
	model, _, _ = s.m.pg.GetSetting(settingKBEmbedModel)
	return strings.TrimSpace(baseURL), strings.TrimSpace(apiKey), strings.TrimSpace(model)
}

// knowledgeEmbedder 返回当前配置的向量嵌入器；未配置 BaseURL 或模型名时返回 nil（纯关键词模式）。
func (s *Server) knowledgeEmbedder() *knowledge.HTTPEmbedder {
	base, key, model := s.knowledgeEmbedConfig()
	if base == "" || model == "" {
		return nil
	}
	return &knowledge.HTTPEmbedder{BaseURL: base, APIKey: key, ModelName: model}
}

func (s *Server) knowledgeRecallEnabled() bool {
	if s == nil || s.m == nil || s.m.pg == nil {
		return false
	}
	return s.m.pg.GetBool(settingKBRecall, false)
}

func (s *Server) knowledgeSettingsPayload() map[string]any {
	base, key, model := s.knowledgeEmbedConfig()
	configured := base != "" && model != ""
	mode := "lexical"
	if configured {
		mode = "hybrid"
	}
	return map[string]any{
		"base_url":       base,
		"model":          model,
		"has_key":        key != "",
		"configured":     configured,
		"mode":           mode,
		"recall_enabled": s.knowledgeRecallEnabled(),
		"chunk_size":     knowledge.DefaultChunkSize,
		"chunk_overlap":  knowledge.DefaultChunkOverlap,
	}
}

func (s *Server) pgGetKnowledgeSettings(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, s.knowledgeSettingsPayload())
}

func (s *Server) pgSaveKnowledgeSettings(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req struct {
		BaseURL     string `json:"base_url"`
		Model       string `json:"model"`
		APIKey      string `json:"api_key"`
		ClearAPIKey bool   `json:"clear_api_key"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	base := trimTrailingSlash(strings.TrimSpace(req.BaseURL))
	model := strings.TrimSpace(req.Model)
	if base != "" {
		u, err := url.Parse(base)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			writeErr(w, 400, "向量接口地址需是合法的 http:// 或 https:// 地址")
			return
		}
	}
	if (base == "") != (model == "") {
		writeErr(w, 400, "向量接口地址与模型名需同时填写（或同时留空关闭向量检索）")
		return
	}
	if err := pg.SetSetting(settingKBEmbedBaseURL, base); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if err := pg.SetSetting(settingKBEmbedModel, model); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if req.ClearAPIKey {
		if err := pg.SetSetting(settingKBEmbedAPIKey, ""); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	} else if key := strings.TrimSpace(req.APIKey); key != "" {
		if err := pg.SetSetting(settingKBEmbedAPIKey, key); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	writeJSON(w, 200, s.knowledgeSettingsPayload())
}

func (s *Server) pgTestKnowledgeEmbedding(w http.ResponseWriter, r *http.Request) {
	emb := s.knowledgeEmbedder()
	if emb == nil {
		writeErr(w, 400, "尚未配置向量模型：请先填写接口地址与模型名并保存")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), kbQueryEmbedWait)
	defer cancel()
	start := time.Now()
	vecs, err := emb.Embed(ctx, []string{"安全知识库向量连接测试"})
	if err != nil {
		writeErr(w, 502, "向量接口调用失败："+err.Error())
		return
	}
	if len(vecs) == 0 || len(vecs[0]) == 0 {
		writeErr(w, 502, "向量接口返回了空向量")
		return
	}
	writeJSON(w, 200, map[string]any{
		"ok":         true,
		"model":      emb.Model(),
		"dim":        len(vecs[0]),
		"latency_ms": time.Since(start).Milliseconds(),
	})
}

// ---------- 文档与索引 ----------

type knowledgeDocReq struct {
	Title    string   `json:"title"`
	Category string   `json:"category"`
	Tags     []string `json:"tags"`
	Content  string   `json:"content"`
	Enabled  *bool    `json:"enabled"`
}

func normalizeKnowledgeDocReq(req *knowledgeDocReq) string {
	req.Title = strings.TrimSpace(req.Title)
	req.Category = strings.TrimSpace(req.Category)
	req.Content = strings.TrimSpace(req.Content)
	if req.Title == "" {
		return "标题不能为空"
	}
	if len([]rune(req.Title)) > kbMaxTitleRunes {
		return fmt.Sprintf("标题不能超过 %d 字", kbMaxTitleRunes)
	}
	if len([]rune(req.Category)) > kbMaxCatRunes {
		return fmt.Sprintf("分类不能超过 %d 字", kbMaxCatRunes)
	}
	if req.Content == "" {
		return "正文不能为空"
	}
	if len([]rune(req.Content)) > kbMaxDocRunes {
		return fmt.Sprintf("正文过长（单篇最多 %d 字），请拆分后分别上传", kbMaxDocRunes)
	}
	tags := make([]string, 0, len(req.Tags))
	seen := make(map[string]bool, len(req.Tags))
	for _, t := range req.Tags {
		t = strings.TrimSpace(t)
		if t == "" || seen[t] {
			continue
		}
		if len([]rune(t)) > kbMaxTagRunes {
			return fmt.Sprintf("单个标签不能超过 %d 字", kbMaxTagRunes)
		}
		seen[t] = true
		tags = append(tags, t)
		if len(tags) >= kbMaxTags {
			break
		}
	}
	req.Tags = tags
	return ""
}

func (s *Server) pgKnowledgeOverview(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	category := strings.TrimSpace(r.URL.Query().Get("category"))
	docs, err := pg.ListKnowledgeDocuments(category)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	stats, err := pg.KnowledgeStats()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	categories, err := pg.KnowledgeCategories()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	logs, err := pg.ListKnowledgeSearchLogs(20)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if docs == nil {
		docs = []*db.KnowledgeDocument{}
	}
	if categories == nil {
		categories = []string{}
	}
	if logs == nil {
		logs = []*db.KnowledgeSearchLog{}
	}
	writeJSON(w, 200, map[string]any{
		"documents":      docs,
		"stats":          stats,
		"categories":     categories,
		"logs":           logs,
		"embed":          s.knowledgeSettingsPayload(),
		"recall_enabled": s.knowledgeRecallEnabled(),
	})
}

func (s *Server) pgCreateKnowledgeDocument(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	defer s.invalidateKnowledgeIndex()
	var req knowledgeDocReq
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	if msg := normalizeKnowledgeDocReq(&req); msg != "" {
		writeErr(w, 400, msg)
		return
	}
	enabled := true
	if req.Enabled != nil {
		enabled = *req.Enabled
	}
	id, err := pg.CreateKnowledgeDocument(&db.KnowledgeDocument{
		Title: req.Title, Category: req.Category, Tags: req.Tags, Content: req.Content, Enabled: enabled,
	})
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	doc, err := pg.GetKnowledgeDocument(id)
	if err != nil || doc == nil {
		writeErr(w, 500, "创建后读取文档失败")
		return
	}
	res, idxErr := s.indexKnowledgeDocument(r.Context(), doc)
	if idxErr != nil {
		_, _ = pg.DeleteKnowledgeDocument(id)
		writeErr(w, 500, "建立索引失败："+idxErr.Error())
		return
	}
	doc, _ = pg.GetKnowledgeDocument(id)
	writeJSON(w, 200, map[string]any{"document": doc, "embed_error": res.EmbedError})
}

func (s *Server) pgGetKnowledgeDocument(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, 400, "bad knowledge document id")
		return
	}
	doc, err := pg.GetKnowledgeDocument(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if doc == nil {
		writeErr(w, 404, "知识文档不存在")
		return
	}
	rows, err := pg.ListKnowledgeChunksByDocument(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	chunks := make([]map[string]any, 0, len(rows))
	for _, c := range rows {
		chunks = append(chunks, map[string]any{
			"id":            c.ID,
			"chunk_index":   c.ChunkIndex,
			"heading":       c.Heading,
			"content":       c.Content,
			"has_embedding": len(c.Embedding) > 0,
			"embed_model":   c.EmbedModel,
		})
	}
	writeJSON(w, 200, map[string]any{"document": doc, "chunks": chunks})
}

func (s *Server) pgUpdateKnowledgeDocument(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	defer s.invalidateKnowledgeIndex()
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, 400, "bad knowledge document id")
		return
	}
	existing, err := pg.GetKnowledgeDocument(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if existing == nil {
		writeErr(w, 404, "知识文档不存在")
		return
	}
	var req knowledgeDocReq
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	if msg := normalizeKnowledgeDocReq(&req); msg != "" {
		writeErr(w, 400, msg)
		return
	}
	enabled := existing.Enabled
	if req.Enabled != nil {
		enabled = *req.Enabled
	}
	doc := &db.KnowledgeDocument{
		ID: id, Title: req.Title, Category: req.Category, Tags: req.Tags, Content: req.Content, Enabled: enabled,
	}
	updated, err := pg.UpdateKnowledgeDocument(doc)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if !updated {
		writeErr(w, 404, "知识文档不存在")
		return
	}
	fresh, err := pg.GetKnowledgeDocument(id)
	if err != nil || fresh == nil {
		writeErr(w, 500, "更新后读取文档失败")
		return
	}
	res, idxErr := s.indexKnowledgeDocument(r.Context(), fresh)
	if idxErr != nil {
		writeErr(w, 500, "更新成功但建立索引失败："+idxErr.Error())
		return
	}
	fresh, _ = pg.GetKnowledgeDocument(id)
	writeJSON(w, 200, map[string]any{"document": fresh, "embed_error": res.EmbedError})
}

func (s *Server) pgToggleKnowledgeDocument(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	defer s.invalidateKnowledgeIndex()
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, 400, "bad knowledge document id")
		return
	}
	var req struct {
		Enabled bool `json:"enabled"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	updated, err := pg.SetKnowledgeDocumentEnabled(id, req.Enabled)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if !updated {
		writeErr(w, 404, "知识文档不存在")
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "enabled": req.Enabled})
}

func (s *Server) pgDeleteKnowledgeDocument(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	defer s.invalidateKnowledgeIndex()
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, 400, "bad knowledge document id")
		return
	}
	deleted, err := pg.DeleteKnowledgeDocument(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if !deleted {
		writeErr(w, 404, "知识文档不存在")
		return
	}
	writeJSON(w, 200, map[string]any{"deleted": true})
}

func (s *Server) pgReindexKnowledgeDocument(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	defer s.invalidateKnowledgeIndex()
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, 400, "bad knowledge document id")
		return
	}
	doc, err := pg.GetKnowledgeDocument(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if doc == nil {
		writeErr(w, 404, "知识文档不存在")
		return
	}
	res, idxErr := s.indexKnowledgeDocument(r.Context(), doc)
	if idxErr != nil {
		writeErr(w, 500, "建立索引失败："+idxErr.Error())
		return
	}
	fresh, _ := pg.GetKnowledgeDocument(id)
	writeJSON(w, 200, map[string]any{"document": fresh, "embed_error": res.EmbedError})
}

func (s *Server) pgReindexAllKnowledge(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	defer s.invalidateKnowledgeIndex()
	docs, err := pg.ListKnowledgeDocuments("")
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	var succeeded, failed, embedFailed int
	errs := make([]string, 0)
	for _, summary := range docs {
		doc, err := pg.GetKnowledgeDocument(summary.ID)
		if err != nil || doc == nil {
			failed++
			if len(errs) < 20 {
				errs = append(errs, fmt.Sprintf("#%d 读取失败", summary.ID))
			}
			continue
		}
		res, idxErr := s.indexKnowledgeDocument(r.Context(), doc)
		if idxErr != nil {
			failed++
			if len(errs) < 20 {
				errs = append(errs, fmt.Sprintf("《%s》: %v", doc.Title, idxErr))
			}
			continue
		}
		succeeded++
		if res.EmbedError != "" {
			embedFailed++
			if len(errs) < 20 {
				errs = append(errs, fmt.Sprintf("《%s》向量化失败: %s", doc.Title, res.EmbedError))
			}
		}
	}
	writeJSON(w, 200, map[string]any{
		"total":        len(docs),
		"succeeded":    succeeded,
		"failed":       failed,
		"embed_failed": embedFailed,
		"errors":       errs,
	})
}

// knowledgeIndexCache 是单个 Server 进程内的知识库检索索引缓存：
// 缓存所有启用文档的分块（含向量）与预分词索引，避免每次检索重新读库并对全文分词。
type knowledgeIndexCache struct {
	chunks []knowledge.StoredChunk
	index  *knowledge.Index
}

// knowledgeIndex 返回缓存的检索索引；首次访问或文档变更失效后从 PG 懒加载重建。
// 持有互斥锁完成加载，避免并发的首次检索重复构建同一份索引。
func (s *Server) knowledgeIndex() ([]knowledge.StoredChunk, *knowledge.Index, error) {
	if s == nil || s.m == nil || s.m.pg == nil {
		return nil, nil, fmt.Errorf("数据库不可用")
	}
	s.kbCacheMu.Lock()
	defer s.kbCacheMu.Unlock()
	if s.kbCache != nil {
		return s.kbCache.chunks, s.kbCache.index, nil
	}
	chunks, err := s.m.pg.LoadKnowledgeIndex("")
	if err != nil {
		return nil, nil, err
	}
	idx := knowledge.BuildIndex(chunks)
	s.kbCache = &knowledgeIndexCache{chunks: chunks, index: idx}
	return chunks, idx, nil
}

// invalidateKnowledgeIndex 在文档/分块变化后丢弃内存索引，下次检索重新加载。
// 注意：缓存为单实例内存缓存；若多实例共享同一数据库，其他实例的写入需等各实例重建后才能看到。
func (s *Server) invalidateKnowledgeIndex() {
	if s == nil {
		return
	}
	s.kbCacheMu.Lock()
	s.kbCache = nil
	s.kbCacheMu.Unlock()
}

type knowledgeIndexResult struct {
	ChunkCount int
	EmbedModel string
	EmbedError string
}

// indexKnowledgeDocument 把文档正文按标题/段落切块；配置了向量模型时同时向量化并写入库。
// 向量化失败不阻塞关键词检索：分块照常写入，只在返回值里带回 EmbedError 供界面提示。
func (s *Server) indexKnowledgeDocument(ctx context.Context, doc *db.KnowledgeDocument) (*knowledgeIndexResult, error) {
	if doc == nil {
		return nil, fmt.Errorf("文档为空")
	}
	chunks := knowledge.Split(doc.Title, doc.Content, knowledge.DefaultChunkSize, knowledge.DefaultChunkOverlap)
	if len(chunks) == 0 {
		return nil, fmt.Errorf("文档正文为空，无法切分")
	}
	inputs := make([]db.KnowledgeChunkInput, len(chunks))
	for i, c := range chunks {
		inputs[i] = db.KnowledgeChunkInput{Index: c.Index, Heading: c.Heading, Content: c.Content}
	}
	res := &knowledgeIndexResult{ChunkCount: len(chunks)}
	if emb := s.knowledgeEmbedder(); emb != nil {
		texts := make([]string, len(chunks))
		for i, c := range chunks {
			texts[i] = knowledgeEmbedText(doc.Title, c.Heading, c.Content)
		}
		ectx, cancel := context.WithTimeout(ctx, kbEmbedTimeout)
		vecs, err := emb.Embed(ectx, texts)
		cancel()
		if err != nil {
			res.EmbedError = err.Error()
		} else if len(vecs) != len(chunks) {
			res.EmbedError = fmt.Sprintf("向量接口返回条数不符：期望 %d，实际 %d", len(chunks), len(vecs))
		} else {
			for i := range inputs {
				if len(vecs[i]) > 0 {
					inputs[i].Embedding = knowledge.EncodeEmbedding(vecs[i])
					inputs[i].EmbedModel = emb.Model()
				}
			}
			res.EmbedModel = emb.Model()
		}
	}
	if s.m == nil || s.m.pg == nil {
		return nil, fmt.Errorf("数据库不可用")
	}
	if err := s.m.pg.ReplaceKnowledgeChunks(doc.ID, inputs, res.EmbedModel); err != nil {
		return nil, err
	}
	return res, nil
}

func knowledgeEmbedText(title, heading, content string) string {
	var b strings.Builder
	if t := strings.TrimSpace(title); t != "" {
		b.WriteString(t)
		b.WriteString("\n")
	}
	if h := strings.TrimSpace(heading); h != "" {
		b.WriteString(h)
		b.WriteString("\n")
	}
	b.WriteString(content)
	return b.String()
}

// ---------- 检索 ----------

type knowledgeSearchResponse struct {
	Query         string          `json:"query"`
	Category      string          `json:"category,omitempty"`
	TopK          int             `json:"top_k"`
	Mode          string          `json:"mode"`
	Hits          []knowledge.Hit `json:"hits"`
	LatencyMs     int             `json:"latency_ms"`
	IndexedChunks int             `json:"indexed_chunks"`
	EmbedError    string          `json:"embed_error,omitempty"`
}

// searchKnowledgeInternal 是检索统一入口：加载启用文档分块 →（可选）查询向量 → 混合打分 → 记检索日志。
func (s *Server) searchKnowledgeInternal(ctx context.Context, query, category string, topK int, minScore float64, source string) (*knowledgeSearchResponse, error) {
	if s == nil || s.m == nil || s.m.pg == nil {
		return nil, fmt.Errorf("数据库不可用")
	}
	query = strings.TrimSpace(query)
	if query == "" {
		return nil, fmt.Errorf("检索内容不能为空")
	}
	if r := []rune(query); len(r) > kbMaxQueryRunes {
		query = string(r[:kbMaxQueryRunes])
	}
	topK = clampKnowledgeTopK(topK)
	category = strings.TrimSpace(category)
	start := time.Now()

	chunks, index, err := s.knowledgeIndex()
	if err != nil {
		return nil, err
	}
	resp := &knowledgeSearchResponse{
		Query: query, Category: category, TopK: topK, Mode: "lexical",
		Hits: []knowledge.Hit{}, IndexedChunks: index.Count(category),
	}

	var qvec []float32
	embedModel := ""
	if emb := s.knowledgeEmbedder(); emb != nil && len(chunks) > 0 {
		embedModel = emb.Model()
		ectx, cancel := context.WithTimeout(ctx, kbQueryEmbedWait)
		vecs, err := emb.Embed(ectx, []string{query})
		cancel()
		if err != nil {
			resp.EmbedError = err.Error()
		} else if len(vecs) > 0 && len(vecs[0]) > 0 {
			qvec = vecs[0]
		}
	}
	hits, mode := index.Search(query, qvec, knowledge.SearchOptions{
		TopK: topK, MinScore: minScore, Category: category, EmbedModel: embedModel,
	})
	if hits != nil {
		resp.Hits = hits
	}
	resp.Mode = mode
	resp.LatencyMs = int(time.Since(start).Milliseconds())

	topScore := 0.0
	if len(resp.Hits) > 0 {
		topScore = resp.Hits[0].Score
	}
	// 知识库为空时不记日志：对话/规划每轮都会自动尝试检索，空库时记日志只会刷屏。
	if len(chunks) > 0 {
		if err := s.m.pg.AddKnowledgeSearchLog(&db.KnowledgeSearchLog{
			Query: query, Category: category, TopK: topK, HitCount: len(resp.Hits),
			TopScore: topScore, Mode: resp.Mode, LatencyMs: resp.LatencyMs, Source: source,
		}); err != nil {
			log.Printf("[knowledge] 写入检索日志失败: %v", err)
		}
	}
	return resp, nil
}

// SearchKnowledge 实现 agent.KnowledgeSearcher：供 search_knowledge 工具与自动检索注入调用。
func (s *Server) SearchKnowledge(ctx context.Context, query, category string, topK int) ([]knowledge.Hit, error) {
	resp, err := s.searchKnowledgeInternal(ctx, query, category, topK, knowledge.DefaultSearchMinScore, "agent")
	if err != nil {
		return nil, err
	}
	return resp.Hits, nil
}

func clampKnowledgeTopK(topK int) int {
	if topK <= 0 {
		return kbDefaultTopK
	}
	if topK > kbMaxTopK {
		return kbMaxTopK
	}
	return topK
}

func (s *Server) pgSearchKnowledge(w http.ResponseWriter, r *http.Request) {
	if s.pg(w) == nil {
		return
	}
	var req struct {
		Query    string  `json:"query"`
		Category string  `json:"category"`
		TopK     int     `json:"top_k"`
		MinScore float64 `json:"min_score"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	if strings.TrimSpace(req.Query) == "" {
		writeErr(w, 400, "请输入要检索的问题或关键词")
		return
	}
	if req.MinScore < 0 || req.MinScore > 1 {
		writeErr(w, 400, "min_score 需在 0~1 之间")
		return
	}
	resp, err := s.searchKnowledgeInternal(r.Context(), req.Query, req.Category, req.TopK, req.MinScore, "ui")
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, resp)
}

func (s *Server) pgKnowledgeSearchLogs(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	logs, err := pg.ListKnowledgeSearchLogs(limit)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if logs == nil {
		logs = []*db.KnowledgeSearchLog{}
	}
	writeJSON(w, 200, map[string]any{"logs": logs})
}
