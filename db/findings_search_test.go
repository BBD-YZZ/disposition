package db

import (
	"strings"
	"testing"
	"time"
)

// M8-B 历史发现检索：跨任务按关键词命中 findings 表的文本字段，支持等级/状态过滤与
// 「排除当前任务」。本测试自己建任务与漏洞行，结束前删干净（findings 在任务删除后
// 会被 SET NULL 保留，所以必须显式删）。
func TestSearchFindings(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()

	suffix := time.Now().Format("150405-000")
	tk, err := d.CreateTask("检索测试-"+suffix, "目标", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(tk.ID)

	sqlID, err := d.AddFinding(tk.ID, 0, "SQL 注入", "登录接口 SQL 注入 检索样本", "high",
		"id 未过滤导致注入，可绕过登录", "GET /login?id=1' 返回 SQL 报错", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	fileID, err := d.AddFinding(tk.ID, 0, "文件读取", "任意文件读取 检索样本", "low",
		"download 参数未校验路径", "GET /download?file=../../etc/passwd", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_, _ = d.Exec(`DELETE FROM findings WHERE id = ANY($1)`, []int64{sqlID, fileID})
	}()

	// 关键词命中 + 片段：中文关键词必须能命中中文摘要（pg_trgm 不参与过滤，只影响排序）。
	hits, err := d.SearchFindings(FindingSearchQuery{Query: "SQL 注入 检索样本", ExcludeTask: 0, Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	var hit *FindingSearchHit
	for _, h := range hits {
		if h.ID == sqlID {
			hit = h
			break
		}
	}
	if hit == nil {
		t.Fatalf("want finding %d in hits, got %+v", sqlID, hits)
	}
	if hit.VulnClass != "SQL 注入" || hit.Severity != "high" || hit.TaskID != tk.ID {
		t.Fatalf("hit fields wrong: %+v", hit)
	}
	if hit.TaskName == "" {
		t.Fatalf("task name should be joined in: %+v", hit)
	}
	if !strings.Contains(hit.Snippet, "SQL 注入") && !strings.Contains(hit.Snippet, "id 未过滤") {
		t.Fatalf("snippet should carry the matched context, got %q", hit.Snippet)
	}

	// 证据字段也参与匹配：关键词只出现在 evidence 里也能命中。
	if h, err := d.SearchFindings(FindingSearchQuery{Query: "passwd", Limit: 10}); err != nil {
		t.Fatal(err)
	} else if !containsID(h, fileID) {
		t.Fatalf("evidence match should hit %d, got %+v", fileID, h)
	}

	// 等级过滤：high 不应带出 low 的记录。
	if h, err := d.SearchFindings(FindingSearchQuery{Query: "检索样本", Severity: "high", Limit: 10}); err != nil {
		t.Fatal(err)
	} else if containsID(h, fileID) || !containsID(h, sqlID) {
		t.Fatalf("severity filter wrong: %+v", h)
	}

	// 排除当前任务：本任务的两条都应消失。
	if h, err := d.SearchFindings(FindingSearchQuery{Query: "检索样本", ExcludeTask: tk.ID, Limit: 10}); err != nil {
		t.Fatal(err)
	} else if containsID(h, sqlID) || containsID(h, fileID) {
		t.Fatalf("ExcludeTask should drop current task rows: %+v", h)
	}

	// 空关键词直接报错，而不是退化成「匹配全部」。
	if _, err := d.SearchFindings(FindingSearchQuery{Query: "   "}); err == nil {
		t.Fatal("blank query must be rejected")
	}

	// ILIKE 通配符按字面处理：单独的 % 不应命中所有行。
	if h, err := d.SearchFindings(FindingSearchQuery{Query: "%", Limit: 10}); err != nil {
		t.Fatal(err)
	} else if containsID(h, sqlID) {
		t.Fatalf("'%%' must be treated literally, got %+v", h)
	}
}

func containsID(hits []*FindingSearchHit, id int64) bool {
	for _, h := range hits {
		if h.ID == id {
			return true
		}
	}
	return false
}
