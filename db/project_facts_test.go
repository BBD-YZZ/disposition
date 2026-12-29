package db

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestNormalizeProjectFactLinks(t *testing.T) {
	links, dropped := NormalizeProjectFactLinks(" target/a ", []ProjectFactLink{
		{To: " auth/redis ", Type: " EXPLOITS "},
		{To: "auth/redis", Type: "exploits"}, // 重复项静默去重
		{To: "target/a", Type: "leads_to"},   // 自环
		{To: " ", Type: "leads_to"},          // 缺少 to
		{To: "x/y", Type: "nonsense"},        // 未知类型
		{To: "x/y", Type: ""},                // 缺少 type
	})
	if len(links) != 1 || links[0].To != "auth/redis" || links[0].Type != "exploits" {
		t.Fatalf("归一化结果不对: %+v", links)
	}
	if len(dropped) != 4 {
		t.Fatalf("应丢弃 4 项无效链接，实际 %d: %v", len(dropped), dropped)
	}

	many := make([]ProjectFactLink, 0, maxProjectFactLinks+5)
	for i := range maxProjectFactLinks + 5 {
		many = append(many, ProjectFactLink{To: fmt.Sprintf("k/%d", i), Type: "supports"})
	}
	out, dropped := NormalizeProjectFactLinks("k/self", many)
	if len(out) != maxProjectFactLinks {
		t.Fatalf("应截断到 %d 条，实际 %d", maxProjectFactLinks, len(out))
	}
	if len(dropped) == 0 || !strings.Contains(dropped[0], "上限") {
		t.Fatalf("超过上限应返回提示，实际: %v", dropped)
	}
}

func TestProjectFactEdgesIndexAndDeprecate(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatalf("open test database: %v", err)
	}
	key := fmt.Sprintf("pf-test-%d", time.Now().UnixNano())
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM project_fact_edges WHERE project_key=$1`, key)
		_, _ = d.Exec(`DELETE FROM project_facts WHERE project_key=$1`, key)
		_ = d.Close()
	})

	mustUpsert := func(f ProjectFact) *ProjectFact {
		t.Helper()
		f.ProjectKey = key
		out, err := d.UpsertProjectFact(f)
		if err != nil {
			t.Fatalf("upsert %s: %v", f.FactKey, err)
		}
		return out
	}

	mustUpsert(ProjectFact{FactKey: "target/10.0.0.1", Category: "target", Summary: "目标主机", Body: "SECRET_BODY_TARGET"})
	auth := mustUpsert(ProjectFact{
		FactKey: "auth/redis", Category: "auth", Summary: "Redis 未授权", Body: "SECRET_BODY_AUTH",
		Links: []ProjectFactLink{
			{To: "target/10.0.0.1", Type: "discovered_on"},
			{To: "auth/redis", Type: "leads_to"},
			{To: "x/y", Type: "bad_type"},
		},
	})
	if len(auth.Links) != 1 || auth.Links[0].Type != "discovered_on" {
		t.Fatalf("落库 links 应只保留合法项: %+v", auth.Links)
	}
	mustUpsert(ProjectFact{FactKey: "note/pinned", Category: "note", Summary: "置顶记录", Pinned: true, Confidence: "tentative"})
	mustUpsert(ProjectFact{
		FactKey: "finding/old", Category: "finding", Summary: "待废弃结论",
		Links: []ProjectFactLink{{To: "target/10.0.0.1", Type: "exploits"}},
	})
	if ok, err := d.DeprecateProjectFact(key, "finding/old"); err != nil || !ok {
		t.Fatalf("deprecate: ok=%v err=%v", ok, err)
	}

	var edgeCount int
	if err := d.QueryRow(`SELECT count(*) FROM project_fact_edges WHERE project_key=$1`, key).Scan(&edgeCount); err != nil {
		t.Fatal(err)
	}
	if edgeCount != 2 {
		t.Fatalf("边表应有 2 条边（auth→target、finding/old→target），实际 %d", edgeCount)
	}

	entries, err := d.ListProjectFactIndex(key, 60)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 3 {
		t.Fatalf("索引应排除 deprecated，期望 3 条，实际 %d: %+v", len(entries), entries)
	}
	// 排序：pinned（note/pinned）> target > auth。
	wantOrder := []string{"note/pinned", "target/10.0.0.1", "auth/redis"}
	for i, want := range wantOrder {
		if entries[i].FactKey != want {
			t.Fatalf("第 %d 位应为 %s，实际 %s（顺序：%s/%s/%s）", i, want, entries[i].FactKey,
				entries[0].FactKey, entries[1].FactKey, entries[2].FactKey)
		}
	}
	for _, e := range entries {
		if e.Body != "" {
			t.Fatalf("索引条目不应包含 body: %s", e.FactKey)
		}
	}
	byKey := map[string]ProjectFactIndexEntry{}
	for _, e := range entries {
		byKey[e.FactKey] = e
	}
	if out := byKey["auth/redis"].Outgoing; len(out) != 1 || out[0].TargetFactKey != "target/10.0.0.1" || out[0].EdgeType != "discovered_on" {
		t.Fatalf("auth 出边不对: %+v", out)
	}
	if in := byKey["target/10.0.0.1"].Incoming; len(in) != 1 || in[0].SourceFactKey != "auth/redis" {
		t.Fatalf("target 入边应只剩 auth（已废弃 finding 被过滤）: %+v", in)
	}

	// links 为全量覆盖：更新 auth 的 links 后旧边被替换。
	updated := mustUpsert(ProjectFact{
		FactKey: "auth/redis", Category: "auth", Summary: "Redis 未授权（更新）", Body: "body2",
		Links: []ProjectFactLink{{To: "target/10.0.0.1", Type: "leads_to"}},
	})
	if len(updated.Links) != 1 || updated.Links[0].Type != "leads_to" {
		t.Fatalf("更新后 links 不对: %+v", updated.Links)
	}
	var edges []ProjectFactEdge
	edges, err = d.ListProjectFactEdges(key)
	if err != nil {
		t.Fatal(err)
	}
	if len(edges) != 1 || edges[0].EdgeType != "leads_to" || edges[0].SourceFactKey != "auth/redis" {
		t.Fatalf("覆盖更新后边表应只剩 leads_to: %+v", edges)
	}
	// 不带 links 再更新：出边被清空（与 links 覆盖语义一致）。
	mustUpsert(ProjectFact{FactKey: "auth/redis", Category: "auth", Summary: "无链接", Body: "body3"})
	if edges, err = d.ListProjectFactEdges(key); err != nil || len(edges) != 0 {
		t.Fatalf("清空 links 后应无边: edges=%+v err=%v", edges, err)
	}

	// 兼容双读：绕过 Upsert 直接写入旧版 links JSONB（无 edge 行）仍能投影出出边。
	if _, err := d.Exec(`
INSERT INTO project_facts(project_key, fact_key, category, summary, body, confidence, links)
VALUES ($1, 'legacy/x', 'note', '旧数据兼容', '', 'confirmed', $2::jsonb)`,
		key, `[{"to":"target/10.0.0.1","type":"supports"}]`); err != nil {
		t.Fatal(err)
	}
	entries, err = d.ListProjectFactIndex(key, 60)
	if err != nil {
		t.Fatal(err)
	}
	foundLegacy := false
	for _, e := range entries {
		if e.FactKey == "legacy/x" {
			foundLegacy = true
			if len(e.Outgoing) != 1 || e.Outgoing[0].EdgeType != "supports" || e.Outgoing[0].TargetFactKey != "target/10.0.0.1" {
				t.Fatalf("legacy links 兼容出边不对: %+v", e.Outgoing)
			}
		}
	}
	if !foundLegacy {
		t.Fatalf("legacy/x 应在索引中")
	}
}

func TestMergeProjectFactPreservesManualDataAndStats(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatalf("open test database: %v", err)
	}
	key := fmt.Sprintf("pf-merge-%d", time.Now().UnixNano())
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM project_fact_edges WHERE project_key=$1`, key)
		_, _ = d.Exec(`DELETE FROM project_facts WHERE project_key=$1`, key)
		_ = d.Close()
	})

	// 人工先写入一条置顶 confirmed 事实，带自定义摘要、正文与出边。
	if _, err := d.UpsertProjectFact(ProjectFact{
		ProjectKey: key, FactKey: "finding/t0/7", Category: "finding", Summary: "人工摘要",
		Body: "人工补充证据", Confidence: "confirmed", Pinned: true,
		Links: []ProjectFactLink{{To: "target/t0", Type: "discovered_on"}},
	}); err != nil {
		t.Fatal(err)
	}
	// 自动沉淀用 tentative 合并：不得降级置信度、不得覆盖摘要或 pinned、正文追加、边取并集。
	res, err := d.MergeProjectFact(ProjectFact{
		ProjectKey: key, FactKey: "finding/t0/7", Category: "finding", Summary: "自动摘要",
		Body: "自动证据 tool_call_id=toolu_9", Confidence: "tentative",
		Links: []ProjectFactLink{{To: "chain/t0/task-1", Type: "part_of"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.Created || !res.Updated {
		t.Fatalf("应更新既有事实: %+v", res)
	}
	if res.Fact.Summary != "人工摘要" || !res.Fact.Pinned || res.Fact.Confidence != "confirmed" {
		t.Fatalf("人工摘要/置顶/置信度被覆盖: %+v", res.Fact)
	}
	if !strings.Contains(res.Fact.Body, "人工补充证据") || !strings.Contains(res.Fact.Body, "toolu_9") {
		t.Fatalf("正文应追加且保留旧证据: %q", res.Fact.Body)
	}
	if len(res.Fact.Links) != 2 {
		t.Fatalf("links 应取并集（2 条），实际 %+v", res.Fact.Links)
	}
	// 再次合并完全相同的输入：幂等不更新。
	again, err := d.MergeProjectFact(ProjectFact{
		ProjectKey: key, FactKey: "finding/t0/7", Category: "finding", Summary: "自动摘要",
		Body: "自动证据 tool_call_id=toolu_9", Confidence: "tentative",
		Links: []ProjectFactLink{{To: "chain/t0/task-1", Type: "part_of"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if again.Created || again.Updated {
		t.Fatalf("重复合并应幂等: %+v", again)
	}
	// tentative 事实被 confirmed 合并时升级；缺正文统计应能反映。
	if _, err := d.MergeProjectFact(ProjectFact{ProjectKey: key, FactKey: "note/no-body", Category: "note", Summary: "只有摘要", Confidence: "tentative"}); err != nil {
		t.Fatal(err)
	}
	up, err := d.MergeProjectFact(ProjectFact{ProjectKey: key, FactKey: "note/no-body", Category: "note", Summary: "只有摘要", Confidence: "confirmed"})
	if err != nil || up.Fact.Confidence != "confirmed" {
		t.Fatalf("tentative 应升级为 confirmed: %+v err=%v", up, err)
	}
	if _, err := d.MergeProjectFact(ProjectFact{ProjectKey: key, FactKey: "note/dep", Category: "note", Summary: "已废弃"}); err != nil {
		t.Fatal(err)
	}
	if ok, err := d.DeprecateProjectFact(key, "note/dep"); err != nil || !ok {
		t.Fatalf("deprecate: ok=%v err=%v", ok, err)
	}
	// 已废弃事实不被自动合并复活。
	revive, err := d.MergeProjectFact(ProjectFact{ProjectKey: key, FactKey: "note/dep", Category: "note", Summary: "新摘要", Body: "新正文", Confidence: "confirmed"})
	if err != nil {
		t.Fatal(err)
	}
	if revive.Created || revive.Updated || revive.Fact.Confidence != "deprecated" {
		t.Fatalf("deprecated 事实不应被自动改写: %+v", revive)
	}
	stats, err := d.GetProjectFactStats(key)
	if err != nil {
		t.Fatal(err)
	}
	if stats.Total != 2 || stats.Deprecated != 1 || stats.Pinned != 1 || stats.Confirmed != 2 || stats.Tentative != 0 || stats.MissingBody != 1 {
		t.Fatalf("统计不对: %+v", stats)
	}
	if stats.Categories["finding"] != 1 || stats.Categories["note"] != 1 {
		t.Fatalf("分类统计不对: %+v", stats.Categories)
	}
}
