package db

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"
)

// ProjectFact 是跨会话共享的项目级事实（编排黑板）。
// 与 conversation_facts 不同：它按 project_key 归属（通常是对账目标 IP/域名），
// 同一目标的新会话可以直接复用之前确认过的资产、端口、凭据特征与排除项。
type ProjectFact struct {
	ID                 int64             `json:"id"`
	ProjectKey         string            `json:"project_key"`
	FactKey            string            `json:"fact_key"`
	Category           string            `json:"category"`
	Summary            string            `json:"summary"`
	Body               string            `json:"body"`
	Confidence         string            `json:"confidence"` // confirmed | tentative | deprecated
	Pinned             bool              `json:"pinned,omitempty"`
	Links              []ProjectFactLink `json:"links,omitempty"`
	SourceConversation int64             `json:"source_conversation_id,omitempty"`
	SourceTask         int64             `json:"source_task_id,omitempty"`
	CreatedAt          time.Time         `json:"created_at"`
	UpdatedAt          time.Time         `json:"updated_at"`
}

type ProjectFactLink struct {
	To   string `json:"to"`
	Type string `json:"type"`
}

// ProjectFactEdge 是项目事实之间的关系边（独立表 project_fact_edges）。
// 方向语义：source_fact_key --edge_type--> target_fact_key（与 links[{to,type}] 一致）。
type ProjectFactEdge struct {
	ID                 int64     `json:"id"`
	ProjectKey         string    `json:"project_key"`
	SourceFactKey      string    `json:"source_fact_key"`
	TargetFactKey      string    `json:"target_fact_key"`
	EdgeType           string    `json:"edge_type"`
	Confidence         string    `json:"confidence"`
	SourceConversation int64     `json:"source_conversation_id,omitempty"`
	CreatedAt          time.Time `json:"created_at"`
	UpdatedAt          time.Time `json:"updated_at"`
}

// ProjectFactIndexEntry 是注入 prompt 的黑板索引条目（不含 body，附带入边/出边）。
type ProjectFactIndexEntry struct {
	ProjectFact
	Outgoing []ProjectFactEdge `json:"outgoing_edges,omitempty"`
	Incoming []ProjectFactEdge `json:"incoming_edges,omitempty"`
}

// ProjectFactStats 是项目黑板索引的稀疏统计（不含正文），用于注入块首行概览。
type ProjectFactStats struct {
	Total       int            `json:"total"`        // 有效事实数（不含 deprecated）
	Confirmed   int            `json:"confirmed"`    // 已确认
	Tentative   int            `json:"tentative"`    // 待确认
	Deprecated  int            `json:"deprecated"`   // 已废弃（不进入索引）
	Pinned      int            `json:"pinned"`       // 置顶数
	MissingBody int            `json:"missing_body"` // 仅有摘要、缺少正文的事实数
	Categories  map[string]int `json:"categories"`   // 按分类统计（不含 deprecated）
}

// ProjectFactMergeResult 是 MergeProjectFact 的返回：Created/Updated 表示是否新建或产生变更。
type ProjectFactMergeResult struct {
	Fact    *ProjectFact
	Created bool
	Updated bool
}

const maxProjectFactBodyRune = 12000

// 关系边类型白名单，与 schema.sql 中 project_fact_edges.edge_type 的 CHECK 约束保持一致。
var ProjectFactEdgeTypes = []string{
	"discovered_on", "leads_to", "enables", "depends_on", "exploits", "contains", "part_of", "supports",
}

var projectFactEdgeTypeSet = func() map[string]bool {
	m := make(map[string]bool, len(ProjectFactEdgeTypes))
	for _, t := range ProjectFactEdgeTypes {
		m[t] = true
	}
	return m
}()

const (
	maxProjectFactLinks       = 32
	maxProjectFactLinkKeyRune = 160
	projectFactIndexFetchCap  = 500
	projectFactEdgeFetchCap   = 2000
)

// IsValidProjectFactEdgeType 判断关系边类型是否在白名单内（忽略大小写与首尾空白）。
func IsValidProjectFactEdgeType(t string) bool {
	return projectFactEdgeTypeSet[strings.ToLower(strings.TrimSpace(t))]
}

// NormalizeProjectFactLinks 归一化关系边：去空白、类型小写、拒绝自环与未知类型、去重、限量。
// 返回值 dropped 列出被拒绝的无效项（去重不算无效），供调用方报错或审计。
func NormalizeProjectFactLinks(factKey string, links []ProjectFactLink) ([]ProjectFactLink, []string) {
	factKey = strings.TrimSpace(factKey)
	out := make([]ProjectFactLink, 0, len(links))
	var dropped []string
	seen := make(map[string]bool, len(links))
	for i, l := range links {
		to := strings.TrimSpace(l.To)
		typ := strings.ToLower(strings.TrimSpace(l.Type))
		if to == "" {
			dropped = append(dropped, fmt.Sprintf("links[%d] 缺少 to", i))
			continue
		}
		if typ == "" {
			dropped = append(dropped, fmt.Sprintf("links[%d] 缺少 type", i))
			continue
		}
		if !projectFactEdgeTypeSet[typ] {
			dropped = append(dropped, fmt.Sprintf("links[%d] 未知关系类型 %q（允许：%s）", i, typ, strings.Join(ProjectFactEdgeTypes, "/")))
			continue
		}
		if to == factKey {
			dropped = append(dropped, fmt.Sprintf("links[%d] 不能指向自身 %q", i, to))
			continue
		}
		if len([]rune(to)) > maxProjectFactLinkKeyRune {
			dropped = append(dropped, fmt.Sprintf("links[%d] 目标 fact_key 过长（上限 %d 字符）", i, maxProjectFactLinkKeyRune))
			continue
		}
		key := typ + "\x00" + to
		if seen[key] {
			continue
		}
		seen[key] = true
		if len(out) >= maxProjectFactLinks {
			dropped = append(dropped, fmt.Sprintf("links 超过上限 %d 条，多余项已忽略", maxProjectFactLinks))
			break
		}
		out = append(out, ProjectFactLink{To: to, Type: typ})
	}
	return out, dropped
}

// GetConversationProjectKey 读取会话绑定的项目 key；没有返回空串。
func (d *DB) GetConversationProjectKey(convID int64) (string, error) {
	var key string
	err := d.QueryRow(`SELECT project_key FROM conversation_project_keys WHERE conversation_id=$1`, convID).Scan(&key)
	if err == sql.ErrNoRows {
		return "", nil
	}
	return key, err
}

// SetConversationProjectKey 绑定/更新会话的项目 key。
func (d *DB) SetConversationProjectKey(convID int64, key string) error {
	key = strings.TrimSpace(key)
	if key == "" {
		return nil
	}
	_, err := d.Exec(`
INSERT INTO conversation_project_keys(conversation_id, project_key, updated_at)
VALUES ($1, $2, now())
ON CONFLICT (conversation_id) DO UPDATE SET project_key=EXCLUDED.project_key, updated_at=now()`,
		convID, key)
	return err
}

const projectFactCols = `id, project_key, fact_key, category, summary, body, confidence, pinned, COALESCE(links::text,'[]'), COALESCE(source_conversation_id,0), COALESCE(source_task_id,0), created_at, updated_at`

// projectFactIndexCols 不含 body，避免把大段正文读进进程。
const projectFactIndexCols = `id, project_key, fact_key, category, summary, confidence, pinned, COALESCE(links::text,'[]'), COALESCE(source_conversation_id,0), COALESCE(source_task_id,0), created_at, updated_at`

func scanProjectFact(sc interface{ Scan(...any) error }) (*ProjectFact, error) {
	var f ProjectFact
	var linksRaw string
	if err := sc.Scan(&f.ID, &f.ProjectKey, &f.FactKey, &f.Category, &f.Summary, &f.Body, &f.Confidence, &f.Pinned,
		&linksRaw, &f.SourceConversation, &f.SourceTask, &f.CreatedAt, &f.UpdatedAt); err != nil {
		return nil, err
	}
	_ = json.Unmarshal([]byte(linksRaw), &f.Links)
	return &f, nil
}

func scanProjectFactIndex(sc interface{ Scan(...any) error }) (*ProjectFact, error) {
	var f ProjectFact
	var linksRaw string
	if err := sc.Scan(&f.ID, &f.ProjectKey, &f.FactKey, &f.Category, &f.Summary, &f.Confidence, &f.Pinned,
		&linksRaw, &f.SourceConversation, &f.SourceTask, &f.CreatedAt, &f.UpdatedAt); err != nil {
		return nil, err
	}
	_ = json.Unmarshal([]byte(linksRaw), &f.Links)
	return &f, nil
}

// syncProjectFactEdges 用给定 links 全量替换某条事实的出边（与 links 覆盖语义一致）。
func syncProjectFactEdges(tx *sql.Tx, projectKey, factKey, confidence string, sourceConv int64, links []ProjectFactLink) error {
	if _, err := tx.Exec(`DELETE FROM project_fact_edges WHERE project_key=$1 AND source_fact_key=$2`, projectKey, factKey); err != nil {
		return err
	}
	for _, l := range links {
		if _, err := tx.Exec(`
INSERT INTO project_fact_edges(project_key, source_fact_key, target_fact_key, edge_type, confidence, source_conversation_id, updated_at)
VALUES ($1, $2, $3, $4, $5, NULLIF($6,0), now())
ON CONFLICT (project_key, source_fact_key, target_fact_key, edge_type) DO UPDATE SET
  confidence=EXCLUDED.confidence,
  source_conversation_id=COALESCE(EXCLUDED.source_conversation_id, project_fact_edges.source_conversation_id),
  updated_at=now()`,
			projectKey, factKey, l.To, l.Type, confidence, sourceConv); err != nil {
			return err
		}
	}
	return nil
}

// UpsertProjectFact 写入/覆盖项目事实（同 project_key + fact_key 覆盖），并同步关系边表。
func (d *DB) UpsertProjectFact(f ProjectFact) (*ProjectFact, error) {
	f.ProjectKey = strings.TrimSpace(f.ProjectKey)
	f.FactKey = strings.TrimSpace(f.FactKey)
	f.Category = strings.TrimSpace(f.Category)
	f.Summary = strings.TrimSpace(f.Summary)
	f.Body = strings.TrimSpace(f.Body)
	if f.ProjectKey == "" || f.FactKey == "" || f.Summary == "" {
		return nil, errors.New("project_key / fact_key / summary 不能为空")
	}
	if f.Confidence == "" {
		f.Confidence = "confirmed"
	}
	links, _ := NormalizeProjectFactLinks(f.FactKey, f.Links)
	linksJSON, err := json.Marshal(links)
	if err != nil {
		return nil, err
	}
	tx, err := d.Begin()
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()
	row := tx.QueryRow(`
INSERT INTO project_facts(project_key, fact_key, category, summary, body, confidence, pinned, links, source_conversation_id, source_task_id, updated_at)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8::jsonb, NULLIF($9,0), NULLIF($10,0), now())
ON CONFLICT (project_key, fact_key) DO UPDATE SET
  category=EXCLUDED.category,
  summary=EXCLUDED.summary,
  body=EXCLUDED.body,
  confidence=EXCLUDED.confidence,
  pinned=project_facts.pinned OR EXCLUDED.pinned,
  links=EXCLUDED.links,
  source_conversation_id=COALESCE(EXCLUDED.source_conversation_id, project_facts.source_conversation_id),
  source_task_id=COALESCE(EXCLUDED.source_task_id, project_facts.source_task_id),
  updated_at=now()
RETURNING `+projectFactCols,
		f.ProjectKey, f.FactKey, f.Category, f.Summary, f.Body, f.Confidence, f.Pinned, string(linksJSON), f.SourceConversation, f.SourceTask)
	out, err := scanProjectFact(row)
	if err != nil {
		return nil, err
	}
	if err := syncProjectFactEdges(tx, f.ProjectKey, f.FactKey, out.Confidence, f.SourceConversation, links); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return out, nil
}

// MergeProjectFact 幂等合并写入项目事实（供攻击链成果沉淀等自动写入使用）：
//   - 不覆盖既有摘要、语气与 pinned；置信度只升不降（tentative → confirmed 允许）；
//   - body 采用追加合并，已包含相同正文时视为幂等；超长时保留头尾并标注截断；
//   - links 取并集（不丢弃既有关系边）；
//   - 已废弃（deprecated）的事实不做改写，避免自动流程悄悄复活人工废弃的结论。
func (d *DB) MergeProjectFact(f ProjectFact) (*ProjectFactMergeResult, error) {
	f.ProjectKey = strings.TrimSpace(f.ProjectKey)
	f.FactKey = strings.TrimSpace(f.FactKey)
	f.Category = strings.TrimSpace(f.Category)
	f.Summary = strings.TrimSpace(f.Summary)
	f.Body = strings.TrimSpace(f.Body)
	if f.ProjectKey == "" || f.FactKey == "" || f.Summary == "" {
		return nil, errors.New("project_key / fact_key / summary 不能为空")
	}
	inConf := strings.ToLower(strings.TrimSpace(f.Confidence))
	if inConf != "confirmed" && inConf != "tentative" {
		inConf = "confirmed"
	}
	links, _ := NormalizeProjectFactLinks(f.FactKey, f.Links)
	linksJSON, err := json.Marshal(links)
	if err != nil {
		return nil, err
	}
	tx, err := d.Begin()
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()

	existing, err := scanProjectFact(tx.QueryRow(`SELECT `+projectFactCols+` FROM project_facts WHERE project_key=$1 AND fact_key=$2 FOR UPDATE`,
		f.ProjectKey, f.FactKey))
	if err == sql.ErrNoRows {
		row := tx.QueryRow(`
INSERT INTO project_facts(project_key, fact_key, category, summary, body, confidence, pinned, links, source_conversation_id, source_task_id, updated_at)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8::jsonb, NULLIF($9,0), NULLIF($10,0), now())
RETURNING `+projectFactCols,
			f.ProjectKey, f.FactKey, f.Category, f.Summary, f.Body, inConf, f.Pinned, string(linksJSON), f.SourceConversation, f.SourceTask)
		out, err := scanProjectFact(row)
		if err != nil {
			return nil, err
		}
		if err := syncProjectFactEdges(tx, f.ProjectKey, f.FactKey, out.Confidence, f.SourceConversation, links); err != nil {
			return nil, err
		}
		if err := tx.Commit(); err != nil {
			return nil, err
		}
		return &ProjectFactMergeResult{Fact: out, Created: true, Updated: true}, nil
	}
	if err != nil {
		return nil, err
	}
	// 已废弃事实保留人工结论，不自动改写。
	if strings.EqualFold(existing.Confidence, "deprecated") {
		return &ProjectFactMergeResult{Fact: existing}, nil
	}

	merged := *existing
	changed := false
	if merged.Category == "" && f.Category != "" {
		merged.Category, changed = f.Category, true
	}
	if merged.Summary == "" && f.Summary != "" {
		merged.Summary, changed = f.Summary, true
	}
	if inConf == "confirmed" && !strings.EqualFold(existing.Confidence, "confirmed") {
		merged.Confidence, changed = "confirmed", true
	}
	if f.Body != "" {
		switch {
		case merged.Body == "":
			merged.Body, changed = f.Body, true
		case strings.Contains(merged.Body, f.Body):
			// 正文已包含，幂等跳过
		case strings.Contains(f.Body, merged.Body):
			merged.Body, changed = truncateProjectFactBody(f.Body), true
		default:
			merged.Body, changed = truncateProjectFactBody(merged.Body+"\n\n---\n"+f.Body), true
		}
	}
	if f.Pinned && !merged.Pinned {
		merged.Pinned, changed = true, true
	}
	mergedLinks, _ := NormalizeProjectFactLinks(merged.FactKey, append(append([]ProjectFactLink{}, existing.Links...), links...))
	if !sameProjectFactLinks(existing.Links, mergedLinks) {
		merged.Links, changed = mergedLinks, true
	}
	if merged.SourceConversation == 0 && f.SourceConversation != 0 {
		merged.SourceConversation, changed = f.SourceConversation, true
	}
	if merged.SourceTask == 0 && f.SourceTask != 0 {
		merged.SourceTask, changed = f.SourceTask, true
	}
	if !changed {
		return &ProjectFactMergeResult{Fact: existing}, nil
	}
	mergedJSON, err := json.Marshal(merged.Links)
	if err != nil {
		return nil, err
	}
	row := tx.QueryRow(`
UPDATE project_facts SET category=$1, summary=$2, body=$3, confidence=$4, pinned=$5, links=$6::jsonb,
  source_conversation_id=COALESCE(NULLIF($7,0), source_conversation_id),
  source_task_id=COALESCE(NULLIF($8,0), source_task_id),
  updated_at=now()
WHERE project_key=$9 AND fact_key=$10
RETURNING `+projectFactCols,
		merged.Category, merged.Summary, merged.Body, merged.Confidence, merged.Pinned, string(mergedJSON),
		merged.SourceConversation, merged.SourceTask, merged.ProjectKey, merged.FactKey)
	out, err := scanProjectFact(row)
	if err != nil {
		return nil, err
	}
	if err := syncProjectFactEdges(tx, merged.ProjectKey, merged.FactKey, out.Confidence, merged.SourceConversation, merged.Links); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return &ProjectFactMergeResult{Fact: out, Updated: true}, nil
}

// truncateProjectFactBody 超长正文保留头尾，避免自动合并无限膨胀同时不丢最新证据。
func truncateProjectFactBody(body string) string {
	r := []rune(body)
	if len(r) <= maxProjectFactBodyRune {
		return body
	}
	head := maxProjectFactBodyRune * 6 / 10
	tail := maxProjectFactBodyRune - head
	return string(r[:head]) + "\n…（中间省略）…\n" + string(r[len(r)-tail:])
}

// sameProjectFactLinks 比较两条归一化后的关系边列表（顺序不敏感）。
func sameProjectFactLinks(a, b []ProjectFactLink) bool {
	if len(a) != len(b) {
		return false
	}
	seen := make(map[string]int, len(a))
	for _, l := range a {
		seen[l.Type+"\x00"+l.To]++
	}
	for _, l := range b {
		k := l.Type + "\x00" + l.To
		if seen[k] == 0 {
			return false
		}
		seen[k]--
	}
	return true
}

// GetProjectFactStats 统计项目黑板的有效/废弃/置顶/缺正文与分类数量，供稀疏概览展示。
func (d *DB) GetProjectFactStats(projectKey string) (*ProjectFactStats, error) {
	rows, err := d.Query(`
SELECT COALESCE(category,''), COALESCE(confidence,''), pinned, btrim(COALESCE(body,'')) <> ''
FROM project_facts WHERE project_key=$1`, strings.TrimSpace(projectKey))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	stats := &ProjectFactStats{Categories: map[string]int{}}
	for rows.Next() {
		var cat, conf string
		var pinned, hasBody bool
		if err := rows.Scan(&cat, &conf, &pinned, &hasBody); err != nil {
			return nil, err
		}
		switch strings.ToLower(strings.TrimSpace(conf)) {
		case "deprecated":
			stats.Deprecated++
			continue
		case "tentative":
			stats.Tentative++
		default:
			stats.Confirmed++
		}
		stats.Total++
		if pinned {
			stats.Pinned++
		}
		if !hasBody {
			stats.MissingBody++
		}
		c := strings.ToLower(strings.TrimSpace(cat))
		if c == "" {
			c = "fact"
		}
		stats.Categories[c]++
	}
	return stats, rows.Err()
}

// GetProjectFact 读取单条事实（含 body）。
func (d *DB) GetProjectFact(projectKey, factKey string) (*ProjectFact, error) {
	row := d.QueryRow(`SELECT `+projectFactCols+` FROM project_facts WHERE project_key=$1 AND fact_key=$2`,
		strings.TrimSpace(projectKey), strings.TrimSpace(factKey))
	f, err := scanProjectFact(row)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	return f, err
}

// ListProjectFacts 列出项目事实（可按 category 过滤，含已废弃项，按更新时间倒序）。
func (d *DB) ListProjectFacts(projectKey, category string, limit int) ([]ProjectFact, error) {
	if limit <= 0 || limit > 200 {
		limit = 60
	}
	rows, err := d.Query(`
SELECT `+projectFactCols+` FROM project_facts
WHERE project_key=$1 AND ($2='' OR category=$2)
ORDER BY updated_at DESC, id DESC LIMIT $3`,
		strings.TrimSpace(projectKey), strings.TrimSpace(category), limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []ProjectFact{}
	for rows.Next() {
		f, err := scanProjectFact(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *f)
	}
	return out, rows.Err()
}

// ListProjectFactEdges 列出项目内有效的具体关系边；端点缺失或已废弃的边一律不返回（fail-closed）。
func (d *DB) ListProjectFactEdges(projectKey string) ([]ProjectFactEdge, error) {
	rows, err := d.Query(`
SELECT e.id, e.project_key, e.source_fact_key, e.target_fact_key, e.edge_type, e.confidence,
       COALESCE(e.source_conversation_id,0), e.created_at, e.updated_at
FROM project_fact_edges e
JOIN project_facts sf ON sf.project_key=e.project_key AND sf.fact_key=e.source_fact_key AND sf.confidence <> 'deprecated'
JOIN project_facts tf ON tf.project_key=e.project_key AND tf.fact_key=e.target_fact_key AND tf.confidence <> 'deprecated'
WHERE e.project_key=$1 AND e.confidence <> 'deprecated'
ORDER BY e.updated_at DESC, e.id DESC
LIMIT $2`, strings.TrimSpace(projectKey), projectFactEdgeFetchCap)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []ProjectFactEdge{}
	for rows.Next() {
		var e ProjectFactEdge
		if err := rows.Scan(&e.ID, &e.ProjectKey, &e.SourceFactKey, &e.TargetFactKey, &e.EdgeType, &e.Confidence,
			&e.SourceConversation, &e.CreatedAt, &e.UpdatedAt); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// projectFactIndexPriority 决定黑板索引的展示优先级：置顶 > 类别 > 置信度。
func projectFactIndexPriority(f ProjectFact) int {
	score := 0
	if f.Pinned {
		score += 1000
	}
	c := strings.ToLower(strings.TrimSpace(f.Category))
	switch c {
	case "target":
		score += 400
	case "finding", "chain":
		score += 300
	case "exploit", "poc":
		score += 250
	case "auth", "infra", "business":
		score += 200
	case "note":
		score += 50
	default:
		key := strings.ToLower(strings.TrimSpace(f.FactKey))
		switch {
		case strings.HasPrefix(key, "target/"):
			score += 400
		case strings.HasPrefix(key, "finding/"), strings.HasPrefix(key, "chain/"):
			score += 300
		}
	}
	switch strings.ToLower(strings.TrimSpace(f.Confidence)) {
	case "confirmed":
		score += 80
	case "tentative":
		score += 10
	}
	return score
}

// ListProjectFactIndex 返回注入 prompt 的项目黑板索引：不含 body、排除 deprecated、
// 按 pinned/类别/置信度/更新时间排序，并附带每条事实的入边与出边。
func (d *DB) ListProjectFactIndex(projectKey string, limit int) ([]ProjectFactIndexEntry, error) {
	projectKey = strings.TrimSpace(projectKey)
	if limit <= 0 || limit > 200 {
		limit = 60
	}
	rows, err := d.Query(`
SELECT `+projectFactIndexCols+` FROM project_facts
WHERE project_key=$1 AND confidence <> 'deprecated'
ORDER BY updated_at DESC, id DESC LIMIT $2`, projectKey, projectFactIndexFetchCap)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	facts := make([]ProjectFact, 0, 32)
	for rows.Next() {
		f, err := scanProjectFactIndex(rows)
		if err != nil {
			return nil, err
		}
		facts = append(facts, *f)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	sort.SliceStable(facts, func(i, j int) bool {
		pi, pj := projectFactIndexPriority(facts[i]), projectFactIndexPriority(facts[j])
		if pi != pj {
			return pi > pj
		}
		if !facts[i].UpdatedAt.Equal(facts[j].UpdatedAt) {
			return facts[i].UpdatedAt.After(facts[j].UpdatedAt)
		}
		return facts[i].ID > facts[j].ID
	})
	if len(facts) > limit {
		facts = facts[:limit]
	}
	entries := make([]ProjectFactIndexEntry, 0, len(facts))
	idx := make(map[string]int, len(facts))
	for i := range facts {
		entries = append(entries, ProjectFactIndexEntry{ProjectFact: facts[i]})
		idx[facts[i].FactKey] = i
	}
	edges, err := d.ListProjectFactEdges(projectKey)
	if err != nil {
		return nil, err
	}
	for _, e := range edges {
		if i, ok := idx[e.SourceFactKey]; ok {
			entries[i].Outgoing = append(entries[i].Outgoing, e)
		}
		if i, ok := idx[e.TargetFactKey]; ok {
			entries[i].Incoming = append(entries[i].Incoming, e)
		}
	}
	// 兼容旧数据：边表无记录但 links JSONB 非空时，用 links 补出边。
	for i := range entries {
		if len(entries[i].Outgoing) > 0 || len(entries[i].Links) == 0 {
			continue
		}
		norm, _ := NormalizeProjectFactLinks(entries[i].FactKey, entries[i].Links)
		for _, l := range norm {
			entries[i].Outgoing = append(entries[i].Outgoing, ProjectFactEdge{
				ProjectKey:    projectKey,
				SourceFactKey: entries[i].FactKey,
				TargetFactKey: l.To,
				EdgeType:      l.Type,
				Confidence:    entries[i].Confidence,
			})
		}
	}
	return entries, nil
}

// SearchProjectFacts 按关键字搜索 fact_key/summary/body。
func (d *DB) SearchProjectFacts(projectKey, query string, limit int) ([]ProjectFact, error) {
	if limit <= 0 || limit > 100 {
		limit = 20
	}
	pat := "%" + strings.TrimSpace(query) + "%"
	rows, err := d.Query(`
SELECT `+projectFactCols+` FROM project_facts
WHERE project_key=$1 AND (fact_key ILIKE $2 OR summary ILIKE $2 OR body ILIKE $2)
ORDER BY updated_at DESC, id DESC LIMIT $3`,
		strings.TrimSpace(projectKey), pat, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []ProjectFact{}
	for rows.Next() {
		f, err := scanProjectFact(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *f)
	}
	return out, rows.Err()
}

// DeprecateProjectFact 把事实标记为 deprecated（不删除，保留审计）。
func (d *DB) DeprecateProjectFact(projectKey, factKey string) (bool, error) {
	res, err := d.Exec(`UPDATE project_facts SET confidence='deprecated', updated_at=now() WHERE project_key=$1 AND fact_key=$2`,
		strings.TrimSpace(projectKey), strings.TrimSpace(factKey))
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

// migrateLegacyProjectFactLinks 把旧版 project_facts.links JSONB 同步进独立边表（一次性、幂等）。
func (d *DB) migrateLegacyProjectFactLinks() error {
	if v, _, _ := d.GetSetting("project_fact_edges_v1"); v == "done" {
		return nil
	}
	_, err := d.Exec(`
INSERT INTO project_fact_edges(project_key, source_fact_key, target_fact_key, edge_type, confidence, source_conversation_id, updated_at)
SELECT f.project_key, f.fact_key, btrim(e->>'to'), lower(btrim(e->>'type')),
       CASE WHEN btrim(COALESCE(f.confidence,'')) = '' THEN 'confirmed' ELSE f.confidence END,
       f.source_conversation_id, now()
FROM project_facts f
CROSS JOIN LATERAL jsonb_array_elements(CASE WHEN jsonb_typeof(f.links) = 'array' THEN f.links ELSE '[]'::jsonb END) AS e
WHERE btrim(COALESCE(e->>'to','')) <> ''
  AND lower(btrim(COALESCE(e->>'type',''))) IN ('discovered_on','leads_to','enables','depends_on','exploits','contains','part_of','supports')
  AND btrim(e->>'to') <> f.fact_key
ON CONFLICT (project_key, source_fact_key, target_fact_key, edge_type) DO NOTHING`)
	if err != nil {
		return err
	}
	return d.SetSetting("project_fact_edges_v1", "done")
}
