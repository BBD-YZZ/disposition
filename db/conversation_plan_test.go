package db

import "testing"

// TestConversationPlanRoundTrip 覆盖计划落库、覆盖旧计划、步骤状态流转。
func TestConversationPlanRoundTrip(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.Close() })

	c, err := d.CreateConversation("test", "plan-roundtrip", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM conversations WHERE id=$1`, c.ID) })

	if p, err := d.GetPlan(c.ID); err != nil || p != nil {
		t.Fatalf("新会话不应有计划: plan=%v err=%v", p, err)
	}

	plan, err := d.ReplacePlan(c.ID, "目标A", []PlanStepInput{
		{Title: "第一步", Task: "列目录"},
		{Title: "第二步", Task: "总结"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if plan.Status != "running" || len(plan.Steps) != 2 || plan.Steps[0].Idx != 1 || plan.Steps[0].Status != "pending" {
		t.Fatalf("计划落库不符合预期: %+v", plan)
	}

	if err := d.SetPlanStepStatus(plan.Steps[0].ID, "completed", "结果一", ""); err != nil {
		t.Fatal(err)
	}
	if err := d.SetPlanStatus(plan.ID, "failed", "第二步失败"); err != nil {
		t.Fatal(err)
	}
	got, err := d.GetPlan(c.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Steps[0].Status != "completed" || got.Steps[0].Result != "结果一" || got.Steps[0].FinishedAt == nil {
		t.Fatalf("步骤状态未生效: %+v", got.Steps[0])
	}
	if got.Status != "failed" || got.Error != "第二步失败" {
		t.Fatalf("计划状态未生效: %+v", got)
	}

	// 重新规划应覆盖旧计划（一个会话只保留一份）。
	plan2, err := d.ReplacePlan(c.ID, "目标B", []PlanStepInput{{Title: "唯一一步", Task: "重来"}})
	if err != nil {
		t.Fatal(err)
	}
	if plan2.ID == plan.ID || len(plan2.Steps) != 1 {
		t.Fatalf("旧计划未被覆盖: %+v", plan2)
	}
}
