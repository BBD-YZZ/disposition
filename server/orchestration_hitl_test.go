package server

import (
	"context"
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"github.com/BBD-YZZ/disposition/db"
	"github.com/BBD-YZZ/disposition/intercept"
)

// orchestrationHitlFixture 建一个绑定自动任务的编排会话，供 HITL 闭环测试使用。
func orchestrationHitlFixture(t *testing.T) (*db.DB, *db.Conversation, *db.Task) {
	t.Helper()
	dsn, _, err := db.DSN()
	if err != nil {
		t.Skip("no test database configured")
	}
	d, err := db.Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.Close() })
	conv, err := d.CreateConversation("auto", "编排 HITL 测试", nil)
	if err != nil {
		t.Fatal(err)
	}
	task, err := d.CreateTaskWithOptions("编排 HITL 测试任务", "验证编排内审批归属", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`UPDATE tasks SET conversation_id=$1 WHERE id=$2`, conv.ID, task.ID); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM intercept_pending WHERE conversation_id=$1`, conv.ID)
		_, _ = d.Exec(`DELETE FROM conversations WHERE id=$1`, conv.ID)
		_, _ = d.Exec(`DELETE FROM tasks WHERE id=$1`, task.ID)
	})
	return d, conv, task
}

// TestOrchestrationInterceptContextInjectsTask 校验编排上下文注入了绑定任务 id 与执行方名称；
// 未绑定任务时回退到会话级审批归属：task_id 留空，但执行方与活动接收器照常注入。
func TestOrchestrationInterceptContextInjectsTask(t *testing.T) {
	d, conv, task := orchestrationHitlFixture(t)
	s := &Server{m: &Manager{pg: d}}

	ctx := s.orchestrationInterceptContext(context.Background(), conv, "计划步骤 2", func(db.Activity) {})
	taskID, actor := intercept.TaskInfoFromContext(ctx)
	if taskID != fmt.Sprint(task.ID) || actor != "计划步骤 2" {
		t.Fatalf("注入结果不符: taskID=%q actor=%q，期望 %q / 计划步骤 2", taskID, actor, fmt.Sprint(task.ID))
	}

	other, err := d.CreateConversation("auto", "未绑定任务会话", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM conversations WHERE id=$1`, other.ID) })
	plain := s.orchestrationInterceptContext(context.Background(), other, "计划步骤 2", func(db.Activity) {})
	if taskID, actor := intercept.TaskInfoFromContext(plain); taskID != "" || actor != "计划步骤 2" {
		t.Fatalf("未绑定任务应回退会话级归属: taskID=%q actor=%q", taskID, actor)
	}
}

// TestOrchestrationHandleAskUsesEmitAndTaskScope 校验 ask 审批在编排上下文中：
// 审批记录归属绑定任务与执行方、请求活动走注入的 emit（而非直接写对话流）、
// 放行后阻塞方恢复、统计口径能汇总本轮审批次数。
func TestOrchestrationHandleAskUsesEmitAndTaskScope(t *testing.T) {
	d, conv, task := orchestrationHitlFixture(t)
	ic := intercept.New(d)

	emitCh := make(chan db.Activity, 4)
	base, cancel := context.WithCancel(context.Background())
	defer cancel()
	ctx := intercept.WithConvID(base, conv.ID)
	ctx = intercept.WithTaskContext(ctx, fmt.Sprint(task.ID), "计划步骤 1", func(a db.Activity) { emitCh <- a })

	done := make(chan bool, 1)
	go func() {
		done <- ic.HandleAsk(ctx, conv.ID, intercept.Decision{Action: "ask", Message: "测试规则要求审批"}, "Bash", []byte(`{"command":"echo HITL_PROBE"}`))
	}()

	var act db.Activity
	select {
	case act = <-emitCh:
	case <-time.After(5 * time.Second):
		t.Fatal("等待审批活动超时")
	}
	var payload struct {
		PendingID int64 `json:"pending_id"`
	}
	if err := json.Unmarshal([]byte(act.Detail), &payload); err != nil || payload.PendingID == 0 {
		t.Fatalf("审批活动未携带 pending_id: detail=%s err=%v", act.Detail, err)
	}

	var taskID, agentName, status string
	if err := d.QueryRow(`SELECT COALESCE(task_id,''), COALESCE(agent_name,''), status FROM intercept_pending WHERE id=$1`, payload.PendingID).
		Scan(&taskID, &agentName, &status); err != nil {
		t.Fatal(err)
	}
	if taskID != fmt.Sprint(task.ID) || agentName != "计划步骤 1" || status != "pending" {
		t.Fatalf("审批记录归属不符: task_id=%q agent=%q status=%q", taskID, agentName, status)
	}

	// 走注入 emit 后，不应再直接向对话流重复写一条 intercept_request。
	var convCount int
	if err := d.QueryRow(`SELECT COUNT(*) FROM conversation_activities WHERE conversation_id=$1 AND kind='intercept_request'`, conv.ID).Scan(&convCount); err != nil {
		t.Fatal(err)
	}
	if convCount != 0 {
		t.Fatalf("审批活动不应重复写入对话流: count=%d", convCount)
	}

	if err := ic.Decide(payload.PendingID, true); err != nil {
		t.Fatal(err)
	}
	select {
	case allowed := <-done:
		if !allowed {
			t.Fatal("人工放行后 HandleAsk 应返回 true")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("人工放行后阻塞方未恢复")
	}

	s := &Server{m: &Manager{pg: d}}
	total, allowed, denied, timeout, pending := s.orchestrationApprovalStats(conv.ID, time.Now().Add(-time.Minute))
	if total != 1 || allowed != 1 || denied != 0 || timeout != 0 || pending != 0 {
		t.Fatalf("审批统计不符: total=%d allowed=%d denied=%d timeout=%d pending=%d", total, allowed, denied, timeout, pending)
	}
}
