package server

import (
	"testing"

	"github.com/BBD-YZZ/disposition/db"
)

// TestGoalMetDrainPendingActiveIntents 覆盖目标达成后的收尾排空判定：
// open/running 意图计入待排空；done/stopped 等已了结状态不计入；无未完成意图时才允许直接收尾。
func TestGoalMetDrainPendingActiveIntents(t *testing.T) {
	s, _, _, _ := workflowTestServer(t)
	s.m.tasks = map[string]*Task{}

	task, err := s.m.CreateTaskWithOptions("drain fixture", "目标达成后收尾排空", db.TaskCreateOptions{Name: "drain fixture"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = s.m.pg.Exec(`DELETE FROM tasks WHERE id=$1`, task.ID)
	})
	if n := goalMetDrainPending(task); n != 0 {
		t.Fatalf("没有意图时无需排空，实际 %d", n)
	}
	openID, err := task.Store.AddNode(db.KindIntent, map[string]any{"summary": "排队意图"}, 0, "open", "system", nil)
	if err != nil {
		t.Fatal(err)
	}
	runningID, err := task.Store.AddNode(db.KindIntent, map[string]any{"summary": "在跑意图"}, 0, "running", "system", nil)
	if err != nil {
		t.Fatal(err)
	}
	if n := goalMetDrainPending(task); n != 2 {
		t.Fatalf("open/running 意图都应计入待排空，实际 %d", n)
	}
	if err := task.Store.SetNodeState(openID, "done"); err != nil {
		t.Fatal(err)
	}
	if n := goalMetDrainPending(task); n != 1 {
		t.Fatalf("已完成意图不应计入待排空，实际 %d", n)
	}
	if err := task.Store.SetNodeState(runningID, "stopped"); err != nil {
		t.Fatal(err)
	}
	if n := goalMetDrainPending(task); n != 0 {
		t.Fatalf("已停止意图不应计入待排空，实际 %d", n)
	}
}
