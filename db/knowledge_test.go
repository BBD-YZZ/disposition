package db

import (
	"testing"
	"time"
	"unicode/utf8"

	"github.com/BBD-YZZ/disposition/knowledge"
)

func TestKnowledgeCRUDAndIndex(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()

	suffix := time.Now().Format("150405.000")
	tags := []string{"sql", "bypass"}
	id, err := d.CreateKnowledgeDocument(&KnowledgeDocument{
		Title:    "SQL 注入手册-" + suffix,
		Category: "漏洞原理-" + suffix,
		Tags:     tags,
		Content:  "## 盲注\n\n布尔盲注通过页面差异判断数据库内容。\n\n## 时间盲注\n\n使用 sleep 观察延迟。",
		Enabled:  true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteKnowledgeDocument(id)

	// 列表：只返回摘要、不返回全文，并保留标签。
	list, err := d.ListKnowledgeDocuments("漏洞原理-" + suffix)
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 1 || list[0].ID != id {
		t.Fatalf("list filtered by category failed: %+v", list)
	}
	if list[0].Content != "" || list[0].Preview == "" {
		t.Fatalf("list should carry preview only: %+v", list[0])
	}
	if len(list[0].Tags) != 2 || list[0].Tags[0] != "sql" {
		t.Fatalf("tags lost: %+v", list[0].Tags)
	}

	// 详情：返回全文。
	doc, err := d.GetKnowledgeDocument(id)
	if err != nil || doc == nil {
		t.Fatalf("get doc: %v %+v", err, doc)
	}
	if doc.Content == "" || doc.CharCount != utf8.RuneCountInString(doc.Content) {
		t.Fatalf("content/char_count wrong: %+v", doc)
	}

	// 写入分块（一块带向量、一块不带）并回写计数。
	emb1 := knowledge.EncodeEmbedding([]float32{0.5, 0.5})
	if err := d.ReplaceKnowledgeChunks(id, []KnowledgeChunkInput{
		{Index: 0, Heading: "盲注", Content: "布尔盲注通过页面差异判断数据库内容。", Embedding: emb1, EmbedModel: "m1"},
		{Index: 1, Heading: "时间盲注", Content: "使用 sleep 观察延迟。"},
	}, "m1"); err != nil {
		t.Fatal(err)
	}
	doc, _ = d.GetKnowledgeDocument(id)
	if doc.ChunkCount != 2 || doc.EmbedModel != "m1" || doc.IndexedAt == nil {
		t.Fatalf("index metadata not updated: %+v", doc)
	}
	rows, err := d.ListKnowledgeChunksByDocument(id)
	if err != nil || len(rows) != 2 {
		t.Fatalf("chunks len=%d err=%v", len(rows), err)
	}
	if len(rows[0].Embedding) != len(emb1) || len(rows[1].Embedding) != 0 {
		t.Fatalf("embedding storage wrong: %d / %d", len(rows[0].Embedding), len(rows[1].Embedding))
	}

	// 检索索引：启用文档可加载且向量还原正确；停用后不再加载。
	idx, err := d.LoadKnowledgeIndex("漏洞原理-" + suffix)
	if err != nil || len(idx) != 2 {
		t.Fatalf("load index len=%d err=%v", len(idx), err)
	}
	if idx[0].DocumentID != id || idx[0].Title != doc.Title || len(idx[0].Embedding) != 2 || idx[0].Embedding[0] != 0.5 {
		t.Fatalf("loaded chunk wrong: %+v", idx[0])
	}
	if ok, err := d.SetKnowledgeDocumentEnabled(id, false); err != nil || !ok {
		t.Fatalf("disable: ok=%v err=%v", ok, err)
	}
	idx, err = d.LoadKnowledgeIndex("漏洞原理-" + suffix)
	if err != nil || len(idx) != 0 {
		t.Fatalf("disabled doc should not be indexed, len=%d err=%v", len(idx), err)
	}

	// 统计与分类。
	st, err := d.KnowledgeStats()
	if err != nil || st.Documents < 1 || st.Chunks < 2 {
		t.Fatalf("stats failed: %+v err=%v", st, err)
	}
	cats, err := d.KnowledgeCategories()
	if err != nil {
		t.Fatal(err)
	}
	foundCat := false
	for _, c := range cats {
		if c == "漏洞原理-"+suffix {
			foundCat = true
		}
	}
	if !foundCat {
		t.Fatalf("category missing in %v", cats)
	}

	// 更新文档并删除。
	doc.Title = "SQL 注入手册（修订）-" + suffix
	if ok, err := d.UpdateKnowledgeDocument(doc); err != nil || !ok {
		t.Fatalf("update: ok=%v err=%v", ok, err)
	}
	if ok, err := d.DeleteKnowledgeDocument(id); err != nil || !ok {
		t.Fatalf("delete: ok=%v err=%v", ok, err)
	}
	if got, _ := d.GetKnowledgeDocument(id); got != nil {
		t.Fatalf("doc should be gone: %+v", got)
	}
}

func TestKnowledgeSearchLogs(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()

	marker := "日志测试-" + time.Now().Format("150405.000")
	if err := d.AddKnowledgeSearchLog(&KnowledgeSearchLog{
		Query: marker, Category: "漏洞原理", TopK: 5, HitCount: 2, TopScore: 0.77, Mode: "hybrid", LatencyMs: 12, Source: "ui",
	}); err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = d.Exec(`DELETE FROM kb_search_logs WHERE query=$1`, marker) }()
	logs, err := d.ListKnowledgeSearchLogs(5)
	if err != nil {
		t.Fatal(err)
	}
	if len(logs) == 0 || logs[0].Query != marker || logs[0].HitCount != 2 || logs[0].Mode != "hybrid" {
		t.Fatalf("latest log missing: %+v", logs)
	}
}
