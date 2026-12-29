package server

import (
	"testing"

	"github.com/BBD-YZZ/disposition/db"
)

// TestBudgetedEmit 覆盖单轮编排预算：累计 result token、首次超限提示一次并取消、非 result 不计。
func TestBudgetedEmit(t *testing.T) {
	var got []db.Activity
	cancelled := 0
	emit := budgetedEmit(func(a db.Activity) { got = append(got, a) }, 100, func(error) { cancelled++ })

	pt := func(n int) *int { return &n }
	emit(db.Activity{Worker: "auto", Kind: "text", Summary: "开始"})
	emit(db.Activity{Worker: "auto", Kind: "result", InputTokens: pt(60), OutputTokens: pt(10)})
	if cancelled != 0 {
		t.Fatalf("未超预算就取消了：%d", cancelled)
	}
	emit(db.Activity{Worker: "sub:recon:1", Lane: "sub:recon:1", Kind: "result", InputTokens: pt(40), OutputTokens: pt(5)})
	if cancelled != 1 {
		t.Fatalf("超预算应取消一次，实际 %d", cancelled)
	}
	// 再超一次不重复提示、不重复取消。
	emit(db.Activity{Worker: "sub:recon:1", Lane: "sub:recon:1", Kind: "result", InputTokens: pt(500)})
	if cancelled != 1 {
		t.Fatalf("重复取消：%d", cancelled)
	}
	warns := 0
	for _, a := range got {
		if a.Kind == "text" && a.Summary != "开始" {
			warns++
			if a.Lane != "sub:recon:1" {
				t.Fatalf("提示行应沿用触发泳道，实际 %q", a.Lane)
			}
		}
	}
	if warns != 1 {
		t.Fatalf("超预算提示应只有一条，实际 %d", warns)
	}
}

// TestActivityTokens 覆盖 token 计数对 nil 字段的容忍。
func TestActivityTokens(t *testing.T) {
	pt := func(n int) *int { return &n }
	if n := activityTokens(db.Activity{}); n != 0 {
		t.Fatalf("空活动应为 0，实际 %d", n)
	}
	if n := activityTokens(db.Activity{InputTokens: pt(7), OutputTokens: pt(3)}); n != 10 {
		t.Fatalf("应为 10，实际 %d", n)
	}
	// 缓存命中已包含在 input_tokens 内，不得重复计入预算。
	if n := activityTokens(db.Activity{InputTokens: pt(1000), CacheReadTokens: pt(900), OutputTokens: pt(20)}); n != 120 {
		t.Fatalf("缓存命中应从预算中扣除，应为 120，实际 %d", n)
	}
}

// TestBudgetedEmitWithUsage 校验 run 级 token 汇总读取（阶段 0 可观测性基线）。
func TestBudgetedEmitWithUsage(t *testing.T) {
	pt := func(n int) *int { return &n }
	wrapped, usage := budgetedEmitWithUsage(func(db.Activity) {}, 1000, func(error) {})
	if usage() != 0 {
		t.Fatalf("初始用量应为 0，实际 %d", usage())
	}
	wrapped(db.Activity{Kind: "text", Summary: "不计入"})
	wrapped(db.Activity{Kind: "result", InputTokens: pt(100), CacheReadTokens: pt(40), OutputTokens: pt(10)})
	if got := usage(); got != 70 {
		t.Fatalf("用量应为 70，实际 %d", got)
	}
}
