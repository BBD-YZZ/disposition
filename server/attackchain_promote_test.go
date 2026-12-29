package server

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/BBD-YZZ/disposition/db"
)

func TestProjectFactStatsRendering(t *testing.T) {
	stats := &db.ProjectFactStats{
		Total: 5, Confirmed: 4, Tentative: 1, Deprecated: 1, Pinned: 2, MissingBody: 1,
		Categories: map[string]int{"finding": 3, "target": 2, "note]\n- forged": 1},
	}
	line := projectFactStatsText(stats)
	for _, want := range []string{"统计：有效 5 条", "confirmed 4 / tentative 1", "置顶 2", "分类 ", "finding 3", "target 2", "缺正文 1 条", "已废弃 1 条"} {
		if !strings.Contains(line, want) {
			t.Fatalf("统计行缺少 %q: %s", want, line)
		}
	}
	if strings.Count(line, "\n") != 1 || !strings.HasSuffix(line, "\n") {
		t.Fatalf("统计行必须是单行（防注入）: %q", line)
	}
	if strings.Contains(line, "forged\n") {
		t.Fatalf("分类名换行未被清洗: %q", line)
	}

	entries := []db.ProjectFactIndexEntry{{
		ProjectFact: db.ProjectFact{FactKey: "target/10.0.0.1", Category: "target", Summary: "目标主机", Confidence: "confirmed", Body: "SECRET_BODY"},
	}}
	out := renderProjectFactIndexBlockWithStats("10.0.0.1", entries, stats, projectFactIndexLimit)
	if !strings.Contains(out, "统计：有效 5 条") || strings.Contains(out, "SECRET_BODY") {
		t.Fatalf("索引块统计/正文控制不对:\n%s", out)
	}
	if n := len([]rune(out)); n > projectFactIndexLimit {
		t.Fatalf("索引块超预算: %d > %d", n, projectFactIndexLimit)
	}
	if strings.Contains(out, "\n\n") {
		t.Fatalf("索引块不应有空行:\n%s", out)
	}
}

func TestPromoteAttackChainToProjectFacts(t *testing.T) {
	s, _, _, pg := workflowTestServer(t)
	key := fmt.Sprintf("promote-test-%d.example", time.Now().UnixNano())
	t.Cleanup(func() {
		_, _ = pg.Exec(`DELETE FROM project_fact_edges WHERE project_key=$1`, key)
		_, _ = pg.Exec(`DELETE FROM project_facts WHERE project_key=$1`, key)
	})
	seg := projectFactKeySegment(key)
	targetKey := "target/" + seg
	chainKey := fmt.Sprintf("chain/%s/task-146", seg)
	findingKey := fmt.Sprintf("finding/%s/7", seg)
	findingKey2 := fmt.Sprintf("finding/%s/8", seg)

	report := &attackChainReport{
		TaskID: 146, TaskName: "对话编排 · 目标", Goal: "测试目标 " + key,
		Summary: attackChainSummary{
			TotalNodes: 2, VerifiedNodes: 2, PhaseSequence: []string{"信息收集", "漏洞确认"},
			Narrative: "还原 2 个节点", TraceValidated: true,
		},
		Nodes: []attackChainNode{
			{ID: "n1", Phase: "recon", PhaseLabel: "信息收集", Title: "信息收集 · Test-NetConnection", Summary: "6379 可连接",
				Tool: "Bash", ToolUseID: "toolu_01", Worker: "planner", Status: "verified", Evidence: "ComputerName: 192.0.2.10",
				At: "2026-12-25T10:00:00+08:00"},
			{ID: "n2", Phase: "finding", PhaseLabel: "漏洞确认", Title: "确认漏洞：Redis 未授权访问", Summary: "返回 PONG",
				Tool: "report_finding", ToolUseID: "toolu_02", Worker: "worker", Status: "verified", Evidence: "#7 node=11",
				FindingID: 7, FindingNodeID: 11, At: "2026-12-25T10:01:00+08:00"},
		},
		Findings: []attackChainFinding{
			{ID: 7, NodeID: 11, Severity: "high", VulnClass: "未授权访问", Name: "Redis 未授权访问", Summary: "6379 可未授权执行 INFO"},
			{ID: 8, NodeID: 0, Severity: "low", VulnClass: "信息泄露", Name: "目录列表", Summary: "存在目录列表"},
		},
	}

	res, err := s.promoteAttackChainToProjectFacts(146, report.TaskName, report.Goal, 0, key, report)
	if err != nil {
		t.Fatal(err)
	}
	if res.Created != 4 || res.Updated != 0 || res.Unchanged != 0 || res.Findings != 2 || len(res.Facts) != 4 {
		t.Fatalf("首次沉淀结果不对: %+v", res)
	}
	target, err := pg.GetProjectFact(key, targetKey)
	if err != nil || target == nil || target.Category != "target" || !strings.Contains(target.FactKey, seg) {
		t.Fatalf("目标事实不对: %+v err=%v", target, err)
	}
	chain, err := pg.GetProjectFact(key, chainKey)
	if err != nil || chain == nil {
		t.Fatalf("链路事实缺失: %v", err)
	}
	if !strings.Contains(chain.Body, "toolu_01") || !strings.Contains(chain.Body, "toolu_02") || !strings.Contains(chain.Body, "Test-NetConnection") {
		t.Fatalf("链路正文应包含真实 tool_call_id 与节点:\n%s", chain.Body)
	}
	if !strings.Contains(chain.Body, "Redis 未授权访问") {
		t.Fatalf("链路正文应列出关联漏洞:\n%s", chain.Body)
	}
	f1, err := pg.GetProjectFact(key, findingKey)
	if err != nil || f1 == nil {
		t.Fatalf("漏洞事实缺失: %v", err)
	}
	if f1.Confidence != "confirmed" || !strings.Contains(f1.Body, "toolu_02") || !strings.Contains(f1.Body, "Redis 未授权访问") {
		t.Fatalf("已核对漏洞事实不对: %+v", f1)
	}
	f2, err := pg.GetProjectFact(key, findingKey2)
	if err != nil || f2 == nil || f2.Confidence != "tentative" {
		t.Fatalf("无链节点的漏洞应标 tentative: %+v err=%v", f2, err)
	}
	// 关系边：chain→target discovered_on；chain→finding contains；finding→target discovered_on。
	edges, err := pg.ListProjectFactEdges(key)
	if err != nil {
		t.Fatal(err)
	}
	edgeSet := map[string]bool{}
	for _, e := range edges {
		edgeSet[e.SourceFactKey+"|"+e.EdgeType+"|"+e.TargetFactKey] = true
	}
	for _, want := range []string{
		chainKey + "|discovered_on|" + targetKey,
		chainKey + "|contains|" + findingKey,
		chainKey + "|contains|" + findingKey2,
		findingKey + "|discovered_on|" + targetKey,
	} {
		if !edgeSet[want] {
			t.Fatalf("缺少边 %s；实际: %v", want, edgeSet)
		}
	}

	// 再次沉淀：完全幂等，不产生更新。
	res2, err := s.promoteAttackChainToProjectFacts(146, report.TaskName, report.Goal, 0, key, report)
	if err != nil {
		t.Fatal(err)
	}
	if res2.Created != 0 || res2.Updated != 0 || res2.Unchanged != 4 {
		t.Fatalf("重复沉淀应幂等: %+v", res2)
	}

	// 人工预置的事实（置顶/自定义摘要/已有正文）不被自动沉淀覆盖，只追加证据与并集边。
	if _, err := pg.UpsertProjectFact(db.ProjectFact{
		ProjectKey: key, FactKey: findingKey, Category: "finding", Summary: "人工摘要",
		Body: "人工补充证据", Confidence: "tentative", Pinned: true,
		Links: []db.ProjectFactLink{{To: targetKey, Type: "discovered_on"}},
	}); err != nil {
		t.Fatal(err)
	}
	res3, err := s.promoteAttackChainToProjectFacts(146, report.TaskName, report.Goal, 0, key, report)
	if err != nil {
		t.Fatal(err)
	}
	if res3.Created != 0 || res3.Updated != 1 || res3.Unchanged != 3 {
		t.Fatalf("人工事实合并结果不对: %+v", res3)
	}
	f1, err = pg.GetProjectFact(key, findingKey)
	if err != nil || f1 == nil {
		t.Fatalf("读取合并后漏洞事实失败: %v", err)
	}
	if f1.Summary != "人工摘要" || !f1.Pinned || f1.Confidence != "confirmed" {
		t.Fatalf("摘要/置顶/置信度处理不对: %+v", f1)
	}
	if !strings.Contains(f1.Body, "人工补充证据") || !strings.Contains(f1.Body, "toolu_02") {
		t.Fatalf("正文应追加合并: %q", f1.Body)
	}
	if len(f1.Links) != 2 {
		t.Fatalf("links 应并集保留 discovered_on + part_of: %+v", f1.Links)
	}
	stats, err := pg.GetProjectFactStats(key)
	if err != nil {
		t.Fatal(err)
	}
	if stats.Total != 4 || stats.Confirmed != 3 || stats.Tentative != 1 || stats.Pinned != 1 {
		t.Fatalf("沉淀后统计不对: %+v", stats)
	}
}

func TestProjectFactKeySegmentSanitize(t *testing.T) {
	if got := projectFactKeySegment(" 192.168.80.128 "); got != "192.168.80.128" {
		t.Fatalf("目标段清洗不对: %q", got)
	}
	if got := projectFactKeySegment("a/b evil"); strings.ContainsAny(got, "/ ") || got == "" {
		t.Fatalf("非法字符未清洗: %q", got)
	}
	if got := projectFactKeySegment("  "); got != "default" {
		t.Fatalf("空目标应回落 default: %q", got)
	}
}
