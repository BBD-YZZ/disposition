package server

import (
	"context"
	"strconv"
	"strings"
	"testing"

	"github.com/BBD-YZZ/disposition/db"
	"github.com/BBD-YZZ/disposition/intercept"
)

// TestSingleConversationAutoCreatesAndFinishesTask 覆盖智能对话单兵模式：
// 首轮自动创建并绑定任务、任务中心可见、活动镜像进任务探索流、成功后自动收尾；
// 同时校验手动绑定的既有任务不被误标完成、reporter/retester 系统会话不自动建任务。
func TestSingleConversationAutoCreatesAndFinishesTask(t *testing.T) {
	s, _, _, pg := workflowTestServer(t)
	s.m.tasks = map[string]*Task{}

	conv, err := pg.CreateConversation("auto", "单兵任务测试", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = pg.Exec(`DELETE FROM tasks WHERE conversation_id=$1`, conv.ID)
		_, _ = pg.Exec(`DELETE FROM conversations WHERE id=$1`, conv.ID)
	})
	s.ensureOrchestrationTask(conv, "针对目标IP：192.0.2.55 进行全面渗透测试")
	taskID, expID, _, ok := s.boundTaskForConversation(conv.ID)
	if !ok || taskID <= 0 || expID <= 0 {
		t.Fatalf("单兵会话应自动创建并绑定任务：taskID=%d expID=%d ok=%v", taskID, expID, ok)
	}
	var name, desc, status string
	if err := pg.QueryRow(`SELECT COALESCE(name,''), COALESCE(description,''), status FROM tasks WHERE id=$1`, taskID).
		Scan(&name, &desc, &status); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(desc, singleConversationTaskDescPrefix) || !strings.HasPrefix(name, "智能对话 · 192.0.2.55") {
		t.Fatalf("单兵自动任务命名/描述不符：name=%q desc=%q", name, desc)
	}
	if status != "created" {
		t.Fatalf("新任务初始状态应为 created，实际 %q", status)
	}
	if _, found := s.m.Task(strconv.FormatInt(taskID, 10)); !found {
		t.Fatalf("自动创建的任务应立刻出现在任务中心内存列表：taskID=%d", taskID)
	}

	// 活动镜像进任务探索流（任务详情可见），绑定上下文返回对应 exploration id。
	ctx, boundExp := s.withBoundTaskTools(context.Background(), conv)
	if ctx == nil || boundExp != expID {
		t.Fatalf("withBoundTaskTools 应返回绑定任务的 exploration id：got=%d want=%d", boundExp, expID)
	}
	s.conversationEmit(conv, boundExp)(db.Activity{Worker: "auto", Kind: "text", Summary: "单兵活动镜像"})
	var mirrored int
	if err := pg.QueryRow(`SELECT COUNT(*) FROM activity WHERE exploration_id=$1 AND summary='单兵活动镜像'`, expID).Scan(&mirrored); err != nil {
		t.Fatal(err)
	}
	if mirrored != 1 {
		t.Fatalf("单兵活动应镜像到任务探索流，实际 %d 条", mirrored)
	}

	// 跑完自动收尾为 done（内存与库一致）。
	s.finishOrchestrationTask(conv)
	if err := pg.QueryRow(`SELECT status FROM tasks WHERE id=$1`, taskID).Scan(&status); err != nil {
		t.Fatal(err)
	}
	if status != "done" {
		t.Fatalf("单兵任务成功后应标 done，实际 %q", status)
	}
	if task, found := s.m.Task(strconv.FormatInt(taskID, 10)); !found || task.lifecycleSnapshot().Status != "done" {
		t.Fatalf("任务中心内存任务状态应同步为 done：found=%v", found)
	}

	// 手动绑定的既有任务：单兵会话不新建任务，也不在对话结束后被误标 done。
	existing, err := pg.CreateTaskWithOptions("既有任务", "人工创建", db.TaskCreateOptions{Name: "既有任务"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = pg.Exec(`DELETE FROM tasks WHERE id=$1`, existing.ID) })
	other, err := pg.CreateConversation("auto", "单兵绑定既有任务", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = pg.Exec(`DELETE FROM tasks WHERE conversation_id=$1`, other.ID)
		_, _ = pg.Exec(`DELETE FROM conversations WHERE id=$1`, other.ID)
	})
	if _, err := pg.Exec(`UPDATE tasks SET conversation_id=$1 WHERE id=$2`, other.ID, existing.ID); err != nil {
		t.Fatal(err)
	}
	s.ensureOrchestrationTask(other, "对 192.0.2.66 做检查")
	if tid, _, _, ok := s.boundTaskForConversation(other.ID); !ok || tid != existing.ID {
		t.Fatalf("已绑定任务的会话不应新建任务：tid=%d ok=%v", tid, ok)
	}
	s.finishOrchestrationTask(other)
	var existingStatus string
	if err := pg.QueryRow(`SELECT status FROM tasks WHERE id=$1`, existing.ID).Scan(&existingStatus); err != nil {
		t.Fatal(err)
	}
	if existingStatus == "done" {
		t.Fatal("单兵对话不应把用户手动绑定的既有任务标成 done")
	}

	// reporter / retester 系统会话不自动建任务。
	for _, key := range []string{"reporter", db.FindingRetestAgentKey} {
		sysConv, err := pg.CreateConversation(key, "系统会话 "+key, nil)
		if err != nil {
			t.Fatal(err)
		}
		s.ensureOrchestrationTask(sysConv, "工具触发消息")
		if tid, _, _, ok := s.boundTaskForConversation(sysConv.ID); ok || tid > 0 {
			t.Fatalf("%s 系统会话不应自动建任务：tid=%d ok=%v", key, tid, ok)
		}
		_ = pg.DeleteConversation(sysConv.ID)
	}
}

// TestSpawnTaskAdoptsPlaceholderAndMirrorsCockpitFlow 覆盖：
//  1. 智能对话调用 spawn_task 时直接接管会话的占位任务（任务中心只保留一条），
//     下发前的对话流仍在同一任务探索流里，总指挥官可见；
//  2. 任务指挥舱总指挥官的对话流回显到绑定的智能对话会话（双向展示同步，token 不重复计数）。
func TestSpawnTaskAdoptsPlaceholderAndMirrorsCockpitFlow(t *testing.T) {
	s, _, _, pg := workflowTestServer(t)
	s.m.tasks = map[string]*Task{}

	conv, err := pg.CreateConversation("auto", "单兵下发接管", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = pg.Exec(`DELETE FROM tasks WHERE conversation_id=$1`, conv.ID)
		_, _ = pg.Exec(`DELETE FROM conversations WHERE id=$1`, conv.ID)
	})
	s.ensureOrchestrationTask(conv, "针对目标IP：192.0.2.77 进行全面渗透测试")
	taskID, expID, _, ok := s.boundTaskForConversation(conv.ID)
	if !ok || taskID <= 0 || expID <= 0 {
		t.Fatalf("单兵会话应自动创建并绑定占位任务：taskID=%d expID=%d ok=%v", taskID, expID, ok)
	}
	// 下发前产生的智能对话流已镜像到占位任务的探索流。
	s.conversationEmit(conv, expID)(db.Activity{Worker: "auto", Kind: "user", Summary: "针对目标IP：192.0.2.77 进行全面渗透测试"})

	// 模拟 spawn_task：接管占位任务，而不是再建一条任务。
	adopted, err := s.spawnOrAdoptTask(intercept.WithConvID(context.Background(), conv.ID),
		"全面渗透测试 192.0.2.77（授权资产）", "对授权资产 192.0.2.77 进行全面渗透测试",
		db.TaskCreateOptions{Name: "全面渗透测试 192.0.2.77（授权资产）", TimeoutSeconds: 600})
	if err != nil {
		t.Fatal(err)
	}
	if adopted == nil || adopted.ID != strconv.FormatInt(taskID, 10) {
		t.Fatalf("spawn_task 应接管占位任务 #%d，实际 %+v", taskID, adopted)
	}
	var name, desc, goal, status string
	if err := pg.QueryRow(`SELECT COALESCE(name,''), COALESCE(description,''), COALESCE(goal,''), status FROM tasks WHERE id=$1`, taskID).
		Scan(&name, &desc, &goal, &status); err != nil {
		t.Fatal(err)
	}
	if name != "全面渗透测试 192.0.2.77（授权资产）" || desc != name || !strings.Contains(goal, "192.0.2.77") {
		t.Fatalf("接管后任务信息未更新：name=%q desc=%q goal=%q", name, desc, goal)
	}
	var boundCount int
	if err := pg.QueryRow(`SELECT COUNT(*) FROM tasks WHERE conversation_id=$1 AND deleted_at IS NULL`, conv.ID).Scan(&boundCount); err != nil {
		t.Fatal(err)
	}
	if boundCount != 1 {
		t.Fatalf("同一会话应只保留一条绑定任务，实际 %d 条", boundCount)
	}
	var mirrored int
	if err := pg.QueryRow(`SELECT COUNT(*) FROM activity WHERE exploration_id=$1 AND worker='mainagent' AND COALESCE(main_seg,0)=0 AND summary LIKE '%192.0.2.77%'`, expID).Scan(&mirrored); err != nil {
		t.Fatal(err)
	}
	if mirrored != 1 {
		t.Fatalf("智能对话流应保留在接管任务的探索流（总指挥官段 0），实际 %d 条", mirrored)
	}
	if s.adoptableSpawnTask(conv.ID) != nil {
		t.Fatal("已接管的占位任务不应再次被接管")
	}

	// 反向：任务总指挥官对话流回显到绑定的智能对话会话。
	cid, worker := s.taskConversationBinding(adopted.ID)
	if cid != conv.ID || worker != "auto" {
		t.Fatalf("任务应绑定到智能对话会话：cid=%d worker=%q", cid, worker)
	}
	seg0 := 0
	in, out := 11, 7
	s.mirrorTaskActivityToConversation(cid, worker, db.Activity{Worker: "mainagent", Kind: "user", Summary: "总指挥官：请继续深入探测", MainSeg: &seg0})
	s.mirrorTaskActivityToConversation(cid, worker, db.Activity{Worker: "mainagent", Kind: "result", Summary: "总指挥官：已追加意图", InputTokens: &in, OutputTokens: &out, MainSeg: &seg0})
	var mirroredBack int
	if err := pg.QueryRow(`SELECT COUNT(*) FROM conversation_activities WHERE conversation_id=$1 AND worker='auto' AND summary IN ('总指挥官：请继续深入探测','总指挥官：已追加意图')`, conv.ID).Scan(&mirroredBack); err != nil {
		t.Fatal(err)
	}
	if mirroredBack != 2 {
		t.Fatalf("总指挥官对话流应回显到智能对话会话，实际 %d 条", mirroredBack)
	}
	var tokenRows int
	if err := pg.QueryRow(`SELECT COUNT(*) FROM conversation_activities WHERE conversation_id=$1 AND kind='result' AND summary='总指挥官：已追加意图' AND input_tokens IS NULL AND output_tokens IS NULL`, conv.ID).Scan(&tokenRows); err != nil {
		t.Fatal(err)
	}
	if tokenRows != 1 {
		t.Fatal("回显到对话流的总指挥官步骤不应重复计入 token")
	}
}
