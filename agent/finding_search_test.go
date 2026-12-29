package agent

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/BBD-YZZ/disposition/db"
)

type fakeFindingSearcher struct {
	got  db.FindingSearchQuery
	hits []*db.FindingSearchHit
	err  error
}

func (f *fakeFindingSearcher) SearchFindings(q db.FindingSearchQuery) ([]*db.FindingSearchHit, error) {
	f.got = q
	return f.hits, f.err
}

// 没有注入检索器时必须给出可读的不可用提示，而不是空结果或 panic。
func TestSearchFindingsWithoutSearcher(t *testing.T) {
	ts := NewToolSet(nil, "")
	res, err := ts.searchFindings().Call(t.Context(), json.RawMessage(`{"query":"sql 注入"}`), nil)
	if err != nil {
		t.Fatalf("call: %v", err)
	}
	if out := res.Flatten(); out == "" || !contains(out, "不可用") {
		t.Fatalf("want unavailable hint, got %q", out)
	}
}

// query 为空直接拒绝，不把它当成「匹配全部」打到库上。
func TestSearchFindingsRequiresQuery(t *testing.T) {
	fs := &fakeFindingSearcher{}
	ts := NewToolSet(nil, "")
	ts.SetFindingSearcher(fs)
	res, err := ts.searchFindings().Call(t.Context(), json.RawMessage(`{"query":"  "}`), nil)
	if err != nil {
		t.Fatalf("call: %v", err)
	}
	if !contains(res.Flatten(), "query 不能为空") {
		t.Fatalf("want empty-query rejection, got %q", res.Flatten())
	}
	if fs.got.Query != "" {
		t.Fatalf("searcher must not be called, got %+v", fs.got)
	}
}

// 正常路径：参数透传（含排除当前任务）、结果按 {query,count,findings} 返回。
func TestSearchFindingsPassesThrough(t *testing.T) {
	fs := &fakeFindingSearcher{hits: []*db.FindingSearchHit{
		{ID: 12, TaskID: 3, TaskName: "演示任务", VulnClass: "SQL 注入", Name: "登录接口注入", Severity: "high", Status: "confirmed", Snippet: "id 未过滤"},
	}}
	ts := NewToolSet(nil, "worker")
	ts.SetFindingSearcher(fs)
	ts.SetTaskID(99)

	out := callReadJSON(t, ts.searchFindings(), `{"query":"sql 注入","severity":"high","limit":5}`)
	m, ok := out.(map[string]any)
	if !ok {
		t.Fatalf("want object result, got %T", out)
	}
	if fs.got.Query != "sql 注入" || fs.got.Severity != "high" || fs.got.Limit != 5 {
		t.Fatalf("params not passed through: %+v", fs.got)
	}
	if fs.got.ExcludeTask != 99 {
		t.Fatalf("current task must be excluded from history search, got %d", fs.got.ExcludeTask)
	}
	if fmt.Sprint(m["count"]) != "1" {
		t.Fatalf("want count=1, got %v", m["count"])
	}
	items, _ := m["findings"].([]any)
	if len(items) != 1 {
		t.Fatalf("want 1 hit, got %v", m["findings"])
	}
	first, _ := items[0].(map[string]any)
	if fmt.Sprint(first["id"]) != "12" || first["snippet"] != "id 未过滤" {
		t.Fatalf("hit fields not preserved: %v", first)
	}
}

// 检索器报错时把原因透给模型（便于它改参数或换工具），不吞掉。
func TestSearchFindingsPropagatesError(t *testing.T) {
	fs := &fakeFindingSearcher{err: fmt.Errorf("db down")}
	ts := NewToolSet(nil, "")
	ts.SetFindingSearcher(fs)
	res, err := ts.searchFindings().Call(t.Context(), json.RawMessage(`{"query":"x"}`), nil)
	if err != nil {
		t.Fatalf("call: %v", err)
	}
	if !contains(res.Flatten(), "db down") {
		t.Fatalf("want error surfaced, got %q", res.Flatten())
	}
}

func contains(s, sub string) bool { return strings.Contains(s, sub) }

// 真实链路：工具 → db.DB.SearchFindings → findings 表。无库环境自动跳过。
func TestSearchFindingsAgainstDB(t *testing.T) {
	d := testDB(t)
	defer d.Close()

	tk, err := d.CreateTask("检索工具联调-"+time.Now().Format("150405.000"), "目标", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(tk.ID)
	fid, err := d.AddFinding(tk.ID, 0, "SQL 注入", "联调样本 登录注入", "high", "id 未过滤", "poc", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = d.Exec(`DELETE FROM findings WHERE id=$1`, fid) }()

	// 带任务上下文时排除本任务自身的记录（本任务查重走 list_findings）。
	scoped := NewToolSet(nil, "worker")
	scoped.SetFindingSearcher(d)
	scoped.SetTaskID(tk.ID)
	scopedOut := callReadJSON(t, scoped.searchFindings(), `{"query":"联调样本"}`)
	if got := fmt.Sprint(scopedOut.(map[string]any)["count"]); got != "0" {
		t.Fatalf("current task must be excluded from history search, count=%s", got)
	}

	// 无任务上下文（跨任务视角）应命中，并带回 task_id/片段。
	global := NewToolSet(nil, "worker")
	global.SetFindingSearcher(d)
	m := callReadJSON(t, global.searchFindings(), `{"query":"联调样本"}`).(map[string]any)
	if got := fmt.Sprint(m["count"]); got != "1" {
		t.Fatalf("want 1 hit, got count=%s (%v)", got, m)
	}
	first := m["findings"].([]any)[0].(map[string]any)
	if fmt.Sprint(first["id"]) != fmt.Sprint(fid) || fmt.Sprint(first["task_id"]) != fmt.Sprint(tk.ID) {
		t.Fatalf("hit identity wrong: %v", first)
	}
	if s, _ := first["snippet"].(string); !strings.Contains(s, "id 未过滤") && !strings.Contains(s, "联调样本") {
		t.Fatalf("snippet should carry matched context, got %q", s)
	}
}
