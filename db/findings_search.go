package db

import (
	"fmt"
	"strings"
	"sync"
	"time"
)

// FindingSearchQuery 是「历史发现检索」的输入。Query 必填；其余为可选过滤。
// 检索范围刻意限定在 findings 表（独立漏洞记录）：它们跨任务保留，是「以前做过
// 什么、有没有同类漏洞」的知识沉淀；探索图里的节点只属于单个任务，用 list_findings。
type FindingSearchQuery struct {
	Query       string // 关键词，忽略大小写，匹配 name/vulnclass/summary/evidence/report
	Severity    string // critical|high|medium|low，可选
	Status      string // 处置状态，可选
	ExcludeTask int64  // 排除该任务自身的记录（本任务内查重用 list_findings），可选
	Limit       int    // 返回条数，默认 10，上限 50
}

// FindingSearchHit 是一条历史发现检索结果。字段刻意精简：检索用于「借鉴思路/查重」，
// 不是拉全量记录——需要完整证据时再按 id 取详情。
type FindingSearchHit struct {
	CreatedAt time.Time `json:"created_at"`
	ID        int64     `json:"id"`
	TaskID    int64     `json:"task_id,omitempty"`
	VulnClass string    `json:"vulnclass,omitempty"`
	Name      string    `json:"name,omitempty"`
	Severity  string    `json:"severity,omitempty"`
	Status    string    `json:"status,omitempty"`
	TaskName  string    `json:"task_name,omitempty"`
	Snippet   string    `json:"snippet,omitempty"` // 命中关键词附近的上下文片段
	Score     float64   `json:"score,omitempty"`   // pg_trgm 相似度；降级 ILIKE 时恒为 0
}

const (
	findingSearchDefaultLimit = 10
	findingSearchMaxLimit     = 50
	findingSnippetMaxRunes    = 160
)

// trigram 探测结果进程内缓存：DB 是进程级单例，扩展装没装一次就够。
var (
	trgmOnce  sync.Once
	trgmReady bool
)

// HasTrigram 报告当前库是否装了 pg_trgm。schema.sql 会尽力 CREATE EXTENSION；没有
// 权限的部署装不上，此时检索降级为纯 ILIKE（功能不变，只是没有相似度排序）。
func (d *DB) HasTrigram() bool {
	trgmOnce.Do(func() {
		var ok bool
		if err := d.QueryRow(`SELECT EXISTS(SELECT 1 FROM pg_extension WHERE extname='pg_trgm')`).Scan(&ok); err == nil {
			trgmReady = ok
		}
	})
	return trgmReady
}

// SearchFindings 跨任务检索历史发现（findings 表）。匹配 name/vulnclass/summary/
// evidence/report 五个文本字段；装了 pg_trgm 时按相似度排序，否则按时间倒序。
func (d *DB) SearchFindings(q FindingSearchQuery) ([]*FindingSearchHit, error) {
	kw := strings.TrimSpace(q.Query)
	if kw == "" {
		return nil, fmt.Errorf("检索关键词不能为空")
	}
	limit := q.Limit
	if limit <= 0 {
		limit = findingSearchDefaultLimit
	}
	if limit > findingSearchMaxLimit {
		limit = findingSearchMaxLimit
	}

	var args []any
	ph := func() string { return fmt.Sprintf("$%d", len(args)) }
	// ILIKE 通配符转义：关键词里的 % _ \ 按字面匹配，避免用户输入把检索放大成全表。
	escaped := strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(kw)

	args = append(args, "%"+escaped+"%")
	like := ph()
	conds := []string{fmt.Sprintf(`(
		COALESCE(f.name, '') ILIKE %s ESCAPE '\' OR
		f.vulnclass ILIKE %s ESCAPE '\' OR
		f.summary ILIKE %s ESCAPE '\' OR
		COALESCE(f.evidence, '') ILIKE %s ESCAPE '\' OR
		COALESCE(f.report, '') ILIKE %s ESCAPE '\'
	)`, like, like, like, like, like)}

	if sev := strings.TrimSpace(q.Severity); sev != "" {
		args = append(args, sev)
		conds = append(conds, "f.severity = "+ph())
	}
	if st := strings.TrimSpace(q.Status); st != "" {
		args = append(args, st)
		conds = append(conds, "COALESCE(f.status, 'pending') = "+ph())
	}
	if q.ExcludeTask > 0 {
		args = append(args, q.ExcludeTask)
		conds = append(conds, "f.task_id IS DISTINCT FROM "+ph())
	}

	// 相似度只用于排序：没有 pg_trgm 时置 0，配合时间倒序仍能得到稳定结果。
	scoreExpr := "0::float8"
	if d.HasTrigram() {
		args = append(args, kw)
		scoreExpr = fmt.Sprintf(
			"similarity(COALESCE(f.name, '') || ' ' || f.vulnclass || ' ' || f.summary, %s)::float8", ph())
	}

	args = append(args, limit)
	sql := fmt.Sprintf(`
		SELECT f.id, COALESCE(f.task_id, 0), COALESCE(t.name, ''), COALESCE(t.description, ''),
		       f.vulnclass, COALESCE(f.name, ''), f.severity, COALESCE(f.status, 'pending'),
		       f.summary, COALESCE(f.evidence, ''), %s AS score, f.created_at
		FROM findings f
		LEFT JOIN tasks t ON t.id = f.task_id
		WHERE %s
		ORDER BY score DESC, f.created_at DESC, f.id DESC
		LIMIT %s`, scoreExpr, strings.Join(conds, " AND "), ph())

	rows, err := d.Query(sql, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]*FindingSearchHit, 0, limit)
	for rows.Next() {
		var h FindingSearchHit
		var summary, evidence, desc string
		if err := rows.Scan(&h.ID, &h.TaskID, &h.TaskName, &desc, &h.VulnClass, &h.Name,
			&h.Severity, &h.Status, &summary, &evidence, &h.Score, &h.CreatedAt); err != nil {
			return nil, err
		}
		if h.TaskName == "" {
			h.TaskName = desc
		}
		h.Snippet = findingSnippet(summary, evidence, kw)
		out = append(out, &h)
	}
	return out, rows.Err()
}

// findingSnippet 从摘要（为空则退到证据）里截出命中关键词附近的上下文，避免把整段
// 证据/报告塞进模型上下文。按 rune 切，中文不会截出半个字。
func findingSnippet(summary, evidence, kw string) string {
	body := strings.TrimSpace(summary)
	if body == "" {
		body = strings.TrimSpace(evidence)
	}
	if body == "" {
		return ""
	}
	rs := []rune(body)
	lowerBody := strings.ToLower(body)
	lowerKw := strings.ToLower(kw)
	start := 0
	// 关键词在 rune 序列里的位置：按字节命中点换算成 rune 下标。
	if i := strings.Index(lowerBody, lowerKw); i > 0 {
		start = len([]rune(body[:i]))
	}
	const lead = 40 // 命中点前保留的上下文
	if start > lead {
		start -= lead
	} else {
		start = 0
	}
	if start >= len(rs) {
		start = 0
	}
	end := start + findingSnippetMaxRunes
	if end > len(rs) {
		end = len(rs)
	}
	out := strings.TrimSpace(string(rs[start:end]))
	if start > 0 {
		out = "…" + out
	}
	if end < len(rs) {
		out += "…"
	}
	return out
}
