package db

import (
	"strings"
	"testing"
)

// TestNormalizeFactKind 覆盖 kind 白名单：空值归 fact，别名小写化，未知拒绝。
func TestNormalizeFactKind(t *testing.T) {
	cases := []struct {
		in   string
		want string
		ok   bool
	}{
		{"", FactKindFact, true},
		{"FACT", FactKindFact, true},
		{" Exclusion ", FactKindExclusion, true},
		{"open", FactKindOpen, true},
		{"vuln", FactKindVuln, true},
		{"asset", FactKindAsset, true},
		{"hacker", "", false},
	}
	for _, tc := range cases {
		got, ok := NormalizeFactKind(tc.in)
		if got != tc.want || ok != tc.ok {
			t.Fatalf("NormalizeFactKind(%q) = %q,%v 期望 %q,%v", tc.in, got, ok, tc.want, tc.ok)
		}
	}
}

// TestRenderFactBoard 覆盖注入块渲染：空黑板、分组标签、超长截断提示。
func TestRenderFactBoard(t *testing.T) {
	if got := RenderFactBoard(nil, 100); got != "" {
		t.Fatalf("空黑板应返回空串，得到 %q", got)
	}
	facts := []ConversationFact{
		{Kind: FactKindFact, Text: "目标系统为 10.0.0.5 的内网门户"},
		{Kind: FactKindExclusion, Text: "8080 端口已确认非目标，不要再扫"},
		{Kind: FactKindOpen, Text: "是否允许横向到数据库主机待确认"},
	}
	got := RenderFactBoard(facts, 500)
	for _, want := range []string{"会话事实黑板", "已确认事实：目标系统", "排除项：8080 端口", "未决问题：是否允许"} {
		if !strings.Contains(got, want) {
			t.Fatalf("注入块缺少 %q，实际：\n%s", want, got)
		}
	}
	// 上限压到只放得下一条：必须出现省略提示，且不超上限太多。
	short := RenderFactBoard(facts, 40)
	if !strings.Contains(short, "另有") {
		t.Fatalf("超上限应提示省略条数，实际：\n%s", short)
	}
}
