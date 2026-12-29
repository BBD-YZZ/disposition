package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestProjectFactUpsertToolValidatesLinks(t *testing.T) {
	d := testDB(t)
	key := fmt.Sprintf("pf-agent-%d", time.Now().UnixNano())
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM project_fact_edges WHERE project_key=$1`, key)
		_, _ = d.Exec(`DELETE FROM project_facts WHERE project_key=$1`, key)
		_ = d.Close()
	})
	tool := projectFactUpsertTool(&ProjectFacts{DB: d, ProjectKey: key})
	call := func(payload any) string {
		t.Helper()
		raw, _ := json.Marshal(payload)
		res, err := tool.Call(context.Background(), raw, nil)
		if err != nil {
			t.Fatalf("tool call error: %v", err)
		}
		return res.Flatten()
	}

	// 非白名单类型必须报错且不落库。
	out := call(map[string]any{
		"fact_key": "auth/redis", "summary": "redis unauth",
		"links": []map[string]any{{"to": "target/10.0.0.1", "type": "hacked_by"}},
	})
	if !strings.Contains(out, "links 无效") || !strings.Contains(out, "discovered_on") {
		t.Fatalf("应提示非法 links 与允许类型，实际: %s", out)
	}
	if f, err := d.GetProjectFact(key, "auth/redis"); err != nil || f != nil {
		t.Fatalf("非法 links 不应写入事实: f=%+v err=%v", f, err)
	}

	// 自环同样拒绝。
	out = call(map[string]any{
		"fact_key": "auth/redis", "summary": "redis unauth",
		"links": []map[string]any{{"to": "auth/redis", "type": "leads_to"}},
	})
	if !strings.Contains(out, "links 无效") || !strings.Contains(out, "不能指向自身") {
		t.Fatalf("自环应被拒绝，实际: %s", out)
	}

	call(map[string]any{"fact_key": "target/10.0.0.1", "summary": "target host"})
	// 合法 links：类型大小写归一、重复项去重、支持 pinned。
	out = call(map[string]any{
		"fact_key": "auth/redis", "summary": "redis unauth", "body": "完整步骤", "confidence": "tentative", "pinned": true,
		"links": []map[string]any{
			{"to": " target/10.0.0.1 ", "type": " DISCOVERED_ON "},
			{"to": "target/10.0.0.1", "type": "discovered_on"},
		},
	})
	if !strings.Contains(out, `"pinned":true`) {
		t.Fatalf("返回应包含 pinned: %s", out)
	}
	f, err := d.GetProjectFact(key, "auth/redis")
	if err != nil || f == nil {
		t.Fatalf("事实应已落库: f=%+v err=%v", f, err)
	}
	if !f.Pinned || f.Confidence != "tentative" {
		t.Fatalf("pinned/confidence 未生效: %+v", f)
	}
	if len(f.Links) != 1 || f.Links[0].To != "target/10.0.0.1" || f.Links[0].Type != "discovered_on" {
		t.Fatalf("links 未归一化去重: %+v", f.Links)
	}
	edges, err := d.ListProjectFactEdges(key)
	if err != nil {
		t.Fatal(err)
	}
	if len(edges) != 1 || edges[0].EdgeType != "discovered_on" || edges[0].TargetFactKey != "target/10.0.0.1" {
		t.Fatalf("关系边未写入独立边表: %+v", edges)
	}
}
