package server

import (
	"fmt"
	"strings"
	"testing"

	"github.com/BBD-YZZ/disposition/db"
)

// TestParseReplannerDecision 覆盖复盘器输出解析：三种决策、围栏、未知决策与空输出。
func TestParseReplannerDecision(t *testing.T) {
	cases := []struct {
		name    string
		text    string
		want    string
		wantN   int
		wantErr bool
	}{
		{"继续", `{"decision":"continue","reason":"继续剩余步骤"}`, "continue", 0, false},
		{"调整计划", `{"decision":"replan","reason":"发现新线索","steps":[{"title":"验证 6379","task":"确认未授权访问"}]}`, "replan", 1, false},
		{"提前收尾", "```json\n{\"decision\":\"respond\",\"reason\":\"证据已足够\",\"focus\":\"重点说明 Redis\"}\n```", "respond", 0, false},
		{"未知决策", `{"decision":"skip","reason":"x"}`, "", 0, true},
		{"非 JSON", `我认为可以继续`, "", 0, true},
		{"空输出", `   `, "", 0, true},
		{"围栏+缺 task 步骤被丢弃", `{"decision":"replan","steps":[{"title":"只有标题"}]}`, "replan", 0, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := parseReplannerDecision(tc.text)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("期望解析失败，实际得到 %+v", got)
				}
				return
			}
			if err != nil {
				t.Fatalf("解析失败: %v", err)
			}
			if got.Decision != tc.want {
				t.Fatalf("decision = %q，期望 %q", got.Decision, tc.want)
			}
			if len(got.Steps) != tc.wantN {
				t.Fatalf("steps = %d，期望 %d", len(got.Steps), tc.wantN)
			}
		})
	}
}

// TestRenderPlanExecutedStepsFoldsOldSteps 校验步骤结果折叠：最近 N 步保留正文，早期只留标题，单步超长截断。
func TestRenderPlanExecutedStepsFoldsOldSteps(t *testing.T) {
	steps := make([]db.ConversationPlanStep, 0, 12)
	for i := 1; i <= 12; i++ {
		steps = append(steps, db.ConversationPlanStep{
			Idx:    i,
			Title:  fmt.Sprintf("步骤%d", i),
			Status: "completed",
			Result: fmt.Sprintf("结果%d-%s", i, strings.Repeat("证", 20)),
		})
	}
	out := renderPlanExecutedSteps(steps, 8, 10)
	if !strings.Contains(out, "前 4 步仅保留标题") {
		t.Fatalf("早期步骤应折叠为标题：%s", out)
	}
	if strings.Contains(out, "结果1-") || strings.Contains(out, "结果4-") {
		t.Fatalf("早期步骤不应保留正文：%s", out)
	}
	if !strings.Contains(out, "### 第 12 步 · 步骤12（completed）") {
		t.Fatalf("最近步骤应保留正文：%s", out)
	}
	// 单步结果被 planClip 截断到 10 个 rune + 省略号。
	if !strings.Contains(out, "结果12-证") {
		t.Fatalf("最近步骤正文缺失：%s", out)
	}
	if strings.Contains(out, strings.Repeat("证", 12)) {
		t.Fatalf("单步结果未按上限截断：%s", out)
	}
}

// TestCapPlanReplacementSteps 校验重规划追加步骤的总量/单次上限，以及已完成步骤保留逻辑。
func TestCapPlanReplacementSteps(t *testing.T) {
	plan := &db.ConversationPlan{}
	for i := 0; i < 5; i++ {
		plan.Steps = append(plan.Steps, db.ConversationPlanStep{Idx: i + 1, Status: "completed"})
	}
	makeSteps := func(n int) []db.PlanStepInput {
		out := make([]db.PlanStepInput, n)
		for i := range out {
			out[i] = db.PlanStepInput{Title: fmt.Sprintf("s%d", i), Task: "t"}
		}
		return out
	}
	// 总上限 12、已完成 5：最多还能加 7；但单次最多 planMaxSteps(6)。
	if got := capPlanReplacementSteps(plan, makeSteps(10)); len(got) != planMaxSteps {
		t.Fatalf("单次追加 = %d，期望 %d", len(got), planMaxSteps)
	}
	// 已完成 12 步：不能再追加。
	full := &db.ConversationPlan{}
	for i := 0; i < planMaxTotalSteps; i++ {
		full.Steps = append(full.Steps, db.ConversationPlanStep{Status: "completed"})
	}
	if got := capPlanReplacementSteps(full, makeSteps(2)); len(got) != 0 {
		t.Fatalf("达到总上限后不应再追加，实际 %d", len(got))
	}
	// 已完成 10 步：只剩 2 个位置。
	ten := &db.ConversationPlan{}
	for i := 0; i < 10; i++ {
		ten.Steps = append(ten.Steps, db.ConversationPlanStep{Status: "completed"})
	}
	if got := capPlanReplacementSteps(ten, makeSteps(6)); len(got) != 2 {
		t.Fatalf("总上限约束应为 2，实际 %d", len(got))
	}
}

// TestClampPlanIterations 校验重规划轮次配置范围。
func TestClampPlanIterations(t *testing.T) {
	if got := clampPlanIterations(0); got != 1 {
		t.Fatalf("下限应为 1，实际 %d", got)
	}
	if got := clampPlanIterations(999); got != planLoopHardMaxIterations {
		t.Fatalf("上限应为 %d，实际 %d", planLoopHardMaxIterations, got)
	}
	if got := clampPlanIterations(10); got != 10 {
		t.Fatalf("合法值不应被改写，实际 %d", got)
	}
}

// TestPlanLoopEnvConfig 校验环境变量开关与上限覆盖（特性开关，便于线上回退）。
func TestPlanLoopEnvConfig(t *testing.T) {
	var s *Server
	t.Setenv("DISPOSITION_PLAN_REPLAN", "0")
	if s.planReplanEnabled() {
		t.Fatal("环境变量关闭时应返回 false")
	}
	t.Setenv("DISPOSITION_PLAN_REPLAN", "1")
	if !s.planReplanEnabled() {
		t.Fatal("环境变量开启时应返回 true")
	}
	t.Setenv("DISPOSITION_PLAN_LOOP_MAX_ITERATIONS", "99")
	if got := s.planLoopMaxIterations(); got != planLoopHardMaxIterations {
		t.Fatalf("环境变量上限应被钳制到 %d，实际 %d", planLoopHardMaxIterations, got)
	}
	t.Setenv("DISPOSITION_PLAN_LOOP_MAX_ITERATIONS", "5")
	if got := s.planLoopMaxIterations(); got != 5 {
		t.Fatalf("环境变量应生效为 5，实际 %d", got)
	}
}
