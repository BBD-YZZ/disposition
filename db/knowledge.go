package db

import (
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/BBD-YZZ/disposition/knowledge"
)

// 安全知识库 RAG 持久化：kb_documents（文档）、kb_chunks（分块 + 可选向量）、kb_search_logs（检索日志）。
// 向量以 BYTEA 存小端 float32，不依赖 pgvector 扩展；检索计算在 knowledge 包内完成。

// KnowledgeDocument 是一片知识文档。列表接口不返回全文，仅返回 Preview；详情接口返回 Content。
type KnowledgeDocument struct {
	ID         int64      `json:"id"`
	Title      string     `json:"title"`
	Category   string     `json:"category"`
	Tags       []string   `json:"tags"`
	Content    string     `json:"content,omitempty"`
	Preview    string     `json:"preview,omitempty"`
	CharCount  int        `json:"char_count"`
	ChunkCount int        `json:"chunk_count"`
	Enabled    bool       `json:"enabled"`
	EmbedModel string     `json:"embed_model"`
	IndexedAt  *time.Time `json:"indexed_at,omitempty"`
	CreatedAt  time.Time  `json:"created_at"`
	UpdatedAt  time.Time  `json:"updated_at"`
}

// KnowledgeChunkInput 是写入分块时的输入（Embedding 为空表示未向量化）。
type KnowledgeChunkInput struct {
	Index      int
	Heading    string
	Content    string
	Embedding  []byte
	EmbedModel string
}

// KnowledgeChunkRow 是从库中读取的分块原始行（Embedding 为编码后的字节串）。
type KnowledgeChunkRow struct {
	ID         int64
	DocumentID int64
	ChunkIndex int
	Heading    string
	Content    string
	Embedding  []byte
	EmbedModel string
}

// KnowledgeSearchLog 是一次检索的摘要，用于页面展示最近检索历史。
type KnowledgeSearchLog struct {
	ID        int64     `json:"id"`
	Query     string    `json:"query"`
	Category  string    `json:"category"`
	TopK      int       `json:"top_k"`
	HitCount  int       `json:"hit_count"`
	TopScore  float64   `json:"top_score"`
	Mode      string    `json:"mode"`
	LatencyMs int       `json:"latency_ms"`
	Source    string    `json:"source"`
	CreatedAt time.Time `json:"created_at"`
}

// KnowledgeStats 是知识库总览指标。
type KnowledgeStats struct {
	Documents      int        `json:"documents"`
	Enabled        int        `json:"enabled"`
	Chunks         int        `json:"chunks"`
	EmbeddedChunks int        `json:"embedded_chunks"`
	Categories     int        `json:"categories"`
	TotalChars     int64      `json:"total_chars"`
	LastIndexedAt  *time.Time `json:"last_indexed_at,omitempty"`
}

const kbDocListCols = `id, title, category, COALESCE(tags, '[]'::jsonb), LEFT(content, 240), char_count, chunk_count,
	enabled, embed_model, indexed_at, created_at, updated_at`

func scanKnowledgeDocument(row interface{ Scan(...any) error }, withContent bool) (*KnowledgeDocument, error) {
	var d KnowledgeDocument
	var tagsRaw []byte
	var preview sql.NullString
	if withContent {
		err := row.Scan(&d.ID, &d.Title, &d.Category, &tagsRaw, &d.Content, &d.CharCount, &d.ChunkCount,
			&d.Enabled, &d.EmbedModel, &d.IndexedAt, &d.CreatedAt, &d.UpdatedAt)
		if err != nil {
			return nil, err
		}
	} else {
		err := row.Scan(&d.ID, &d.Title, &d.Category, &tagsRaw, &preview, &d.CharCount, &d.ChunkCount,
			&d.Enabled, &d.EmbedModel, &d.IndexedAt, &d.CreatedAt, &d.UpdatedAt)
		if err != nil {
			return nil, err
		}
		d.Preview = preview.String
	}
	if len(tagsRaw) > 0 {
		_ = json.Unmarshal(tagsRaw, &d.Tags)
	}
	if d.Tags == nil {
		d.Tags = []string{}
	}
	return &d, nil
}

// ListKnowledgeDocuments 按分类列出文档（最近更新在前），不返回全文。
func (d *DB) ListKnowledgeDocuments(category string) ([]*KnowledgeDocument, error) {
	q := `SELECT ` + kbDocListCols + ` FROM kb_documents`
	var args []any
	if c := strings.TrimSpace(category); c != "" {
		q += ` WHERE lower(category) = lower($1)`
		args = append(args, c)
	}
	q += ` ORDER BY updated_at DESC, id DESC`
	rows, err := d.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]*KnowledgeDocument, 0)
	for rows.Next() {
		doc, err := scanKnowledgeDocument(rows, false)
		if err != nil {
			return nil, err
		}
		out = append(out, doc)
	}
	return out, rows.Err()
}

// GetKnowledgeDocument 读取单个文档（含全文）；不存在返回 nil, nil。
func (d *DB) GetKnowledgeDocument(id int64) (*KnowledgeDocument, error) {
	row := d.QueryRow(`SELECT id, title, category, COALESCE(tags, '[]'::jsonb), content, char_count, chunk_count,
		enabled, embed_model, indexed_at, created_at, updated_at FROM kb_documents WHERE id=$1`, id)
	doc, err := scanKnowledgeDocument(row, true)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return doc, err
}

// CreateKnowledgeDocument 新建文档行（分块索引由调用方随后写入）。
func (d *DB) CreateKnowledgeDocument(doc *KnowledgeDocument) (int64, error) {
	tags, err := json.Marshal(nonNilStrings(doc.Tags))
	if err != nil {
		return 0, err
	}
	var id int64
	err = d.QueryRow(`
INSERT INTO kb_documents(title, category, tags, content, char_count, enabled)
VALUES ($1, $2, $3::jsonb, $4, $5, $6) RETURNING id`,
		doc.Title, strings.TrimSpace(doc.Category), string(tags), doc.Content, utf8.RuneCountInString(doc.Content), doc.Enabled).Scan(&id)
	return id, err
}

// UpdateKnowledgeDocument 更新文档元数据与全文（分块由调用方重新索引）。
func (d *DB) UpdateKnowledgeDocument(doc *KnowledgeDocument) (bool, error) {
	tags, err := json.Marshal(nonNilStrings(doc.Tags))
	if err != nil {
		return false, err
	}
	res, err := d.Exec(`
UPDATE kb_documents SET title=$1, category=$2, tags=$3::jsonb, content=$4, char_count=$5, enabled=$6
WHERE id=$7`,
		doc.Title, strings.TrimSpace(doc.Category), string(tags), doc.Content,
		utf8.RuneCountInString(doc.Content), doc.Enabled, doc.ID)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

// SetKnowledgeDocumentEnabled 切换文档启用状态。
func (d *DB) SetKnowledgeDocumentEnabled(id int64, enabled bool) (bool, error) {
	res, err := d.Exec(`UPDATE kb_documents SET enabled=$1 WHERE id=$2`, enabled, id)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

// DeleteKnowledgeDocument 删除文档（分块级联删除）。
func (d *DB) DeleteKnowledgeDocument(id int64) (bool, error) {
	res, err := d.Exec(`DELETE FROM kb_documents WHERE id=$1`, id)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

// ReplaceKnowledgeChunks 在一个事务中替换文档的全部分块并回写 chunk_count / embed_model / indexed_at。
func (d *DB) ReplaceKnowledgeChunks(docID int64, chunks []KnowledgeChunkInput, embedModel string) error {
	tx, err := d.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck
	if _, err := tx.Exec(`DELETE FROM kb_chunks WHERE document_id=$1`, docID); err != nil {
		return err
	}
	for _, c := range chunks {
		var emb any
		if len(c.Embedding) > 0 {
			emb = c.Embedding
		}
		model := c.EmbedModel
		if model == "" {
			model = embedModel
		}
		if _, err := tx.Exec(`
INSERT INTO kb_chunks(document_id, chunk_index, heading, content, embedding, embed_model)
VALUES ($1, $2, $3, $4, $5, $6)`,
			docID, c.Index, c.Heading, c.Content, emb, model); err != nil {
			return err
		}
	}
	if _, err := tx.Exec(`
UPDATE kb_documents SET chunk_count=$1, embed_model=$2, indexed_at=now() WHERE id=$3`,
		len(chunks), embedModel, docID); err != nil {
		return err
	}
	return tx.Commit()
}

// ListKnowledgeChunksByDocument 读取单个文档的分块（按顺序，供页面查看）。
func (d *DB) ListKnowledgeChunksByDocument(docID int64) ([]*KnowledgeChunkRow, error) {
	rows, err := d.Query(`SELECT id, document_id, chunk_index, heading, content, embedding, embed_model
		FROM kb_chunks WHERE document_id=$1 ORDER BY chunk_index ASC, id ASC`, docID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]*KnowledgeChunkRow, 0)
	for rows.Next() {
		var c KnowledgeChunkRow
		if err := rows.Scan(&c.ID, &c.DocumentID, &c.ChunkIndex, &c.Heading, &c.Content, &c.Embedding, &c.EmbedModel); err != nil {
			return nil, err
		}
		out = append(out, &c)
	}
	return out, rows.Err()
}

// LoadKnowledgeIndex 读取所有启用文档的分块，组装成检索用的 StoredChunk 列表。
// category 非空时只加载该分类（大小写不敏感）。Embedding 自动解码为 []float32。
func (d *DB) LoadKnowledgeIndex(category string) ([]knowledge.StoredChunk, error) {
	q := `SELECT c.id, c.document_id, c.chunk_index, d.title, d.category, c.heading, c.content, c.embedding, c.embed_model
		FROM kb_chunks c JOIN kb_documents d ON d.id = c.document_id
		WHERE d.enabled = true`
	var args []any
	if c := strings.TrimSpace(category); c != "" {
		q += ` AND lower(d.category) = lower($1)`
		args = append(args, c)
	}
	q += ` ORDER BY d.id ASC, c.chunk_index ASC, c.id ASC`
	rows, err := d.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]knowledge.StoredChunk, 0)
	for rows.Next() {
		var c knowledge.StoredChunk
		var emb []byte
		if err := rows.Scan(&c.ChunkID, &c.DocumentID, &c.ChunkIndex, &c.Title, &c.Category,
			&c.Heading, &c.Content, &emb, &c.EmbedModel); err != nil {
			return nil, err
		}
		if len(emb) > 0 {
			c.Embedding = knowledge.DecodeEmbedding(emb)
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// KnowledgeStats 统计知识库总览指标。
func (d *DB) KnowledgeStats() (*KnowledgeStats, error) {
	st := &KnowledgeStats{}
	if err := d.QueryRow(`
SELECT COUNT(*), COUNT(*) FILTER (WHERE enabled), COALESCE(SUM(char_count), 0), MAX(indexed_at)
FROM kb_documents`).Scan(&st.Documents, &st.Enabled, &st.TotalChars, &st.LastIndexedAt); err != nil {
		return nil, err
	}
	if err := d.QueryRow(`
SELECT COUNT(*), COUNT(*) FILTER (WHERE embedding IS NOT NULL AND octet_length(embedding) > 0)
FROM kb_chunks`).Scan(&st.Chunks, &st.EmbeddedChunks); err != nil {
		return nil, err
	}
	if err := d.QueryRow(`SELECT COUNT(DISTINCT category) FROM kb_documents WHERE category <> ''`).Scan(&st.Categories); err != nil {
		return nil, err
	}
	return st, nil
}

// KnowledgeCategories 返回现有文档的非空分类列表（按名称排序）。
func (d *DB) KnowledgeCategories() ([]string, error) {
	rows, err := d.Query(`SELECT DISTINCT category FROM kb_documents WHERE category <> '' ORDER BY category ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]string, 0)
	for rows.Next() {
		var c string
		if err := rows.Scan(&c); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// AddKnowledgeSearchLog 写入一条检索日志；失败不影响检索主流程（由调用方决定是否记日志）。
func (d *DB) AddKnowledgeSearchLog(l *KnowledgeSearchLog) error {
	query := l.Query
	if r := []rune(query); len(r) > 500 {
		query = string(r[:500])
	}
	_, err := d.Exec(`
INSERT INTO kb_search_logs(query, category, top_k, hit_count, top_score, mode, latency_ms, source)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`,
		query, l.Category, l.TopK, l.HitCount, l.TopScore, l.Mode, l.LatencyMs, l.Source)
	return err
}

// ListKnowledgeSearchLogs 读取最近检索日志（默认 20 条，最多 100 条）。
func (d *DB) ListKnowledgeSearchLogs(limit int) ([]*KnowledgeSearchLog, error) {
	if limit <= 0 {
		limit = 20
	}
	if limit > 100 {
		limit = 100
	}
	rows, err := d.Query(`
SELECT id, query, category, top_k, hit_count, top_score, mode, latency_ms, source, created_at
FROM kb_search_logs ORDER BY id DESC LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]*KnowledgeSearchLog, 0)
	for rows.Next() {
		var l KnowledgeSearchLog
		if err := rows.Scan(&l.ID, &l.Query, &l.Category, &l.TopK, &l.HitCount, &l.TopScore,
			&l.Mode, &l.LatencyMs, &l.Source, &l.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, &l)
	}
	return out, rows.Err()
}

func nonNilStrings(in []string) []string {
	out := make([]string, 0, len(in))
	for _, s := range in {
		if t := strings.TrimSpace(s); t != "" {
			out = append(out, t)
		}
	}
	return out
}
