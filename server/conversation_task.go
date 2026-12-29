package server

import (
	"context"
	"database/sql"
	"fmt"
	"log"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	actool "github.com/Autumn-27/norma/tool"
	"github.com/BBD-YZZ/disposition/agent"
	"github.com/BBD-YZZ/disposition/db"
)

// 会话 ↔ 任务绑定：会话侧的大屏按这里的绑定关系决定展示哪个任务。
// 一个会话最多绑定一个任务，同一任务也只归属一个会话（绑定新任务会解绑旧任务）。

// singleConversationTaskDescPrefix 标记「智能对话（单兵）自动创建」的任务，
// 用于收尾时只把自动任务标完成，避免误改用户手动绑定的既有任务。
const singleConversationTaskDescPrefix = "智能对话 · 会话 #"

// autoTaskConversation 判断该会话是否应自动创建/绑定任务：
// 普通单兵对话、计划执行、专家协作都需要任务中心可见的产出；
// reporter / retester 是由漏洞/任务触发的系统会话，不自动建任务。
func autoTaskConversation(c *db.Conversation) bool {
	if c == nil {
		return false
	}
	switch strings.ToLower(strings.TrimSpace(c.AgentKey)) {
	case "reporter", db.FindingRetestAgentKey:
		return false
	}
	title := strings.TrimSpace(c.Title)
	if strings.HasPrefix(title, "工具触发") || strings.HasPrefix(title, "合并触发") {
		return false
	}
	switch c.Mode {
	case db.ConversationModeSingle, db.ConversationModePlanExecute, db.ConversationModeSupervisor:
		return true
	default:
		return false
	}
}

// conversationTaskPrefix 返回任务名称/描述前缀：单兵用「智能对话」，其余编排用「对话编排」。
func conversationTaskPrefix(c *db.Conversation) string {
	if c != nil && c.Mode == db.ConversationModeSingle {
		return "智能对话"
	}
	return "对话编排"
}

// getConversationTask 返回会话当前绑定的任务 id（优先运行中的任务）。
func (s *Server) getConversationTask(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	convID, ok := pathInt(r, "id")
	if !ok || convID <= 0 {
		writeErr(w, http.StatusBadRequest, "会话 id 无效")
		return
	}
	var taskID int64
	err := pg.QueryRow(`
SELECT id FROM tasks
WHERE conversation_id=$1 AND deleted_at IS NULL
ORDER BY (status='running') DESC, id DESC
LIMIT 1`, convID).Scan(&taskID)
	if err == sql.ErrNoRows {
		writeJSON(w, http.StatusOK, map[string]any{"task_id": nil})
		return
	}
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"task_id": i64s(taskID)})
}

// setConversationTask 设置或清除会话绑定的任务。
// 请求体：{"task_id":"12"} 绑定；{"task_id":null} 或 {"task_id":""} 解绑。
func (s *Server) setConversationTask(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	convID, ok := pathInt(r, "id")
	if !ok || convID <= 0 {
		writeErr(w, http.StatusBadRequest, "会话 id 无效")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4<<10)
	var req struct {
		TaskID *string `json:"task_id"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "bad json: "+err.Error())
		return
	}
	var exists int64
	if err := pg.QueryRow(`SELECT id FROM conversations WHERE id=$1`, convID).Scan(&exists); err != nil {
		if err == sql.ErrNoRows {
			writeErr(w, http.StatusNotFound, "会话不存在")
			return
		}
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}

	raw := ""
	if req.TaskID != nil {
		raw = strings.TrimSpace(*req.TaskID)
	}
	if raw == "" {
		if _, err := pg.Exec(`UPDATE tasks SET conversation_id=NULL WHERE conversation_id=$1`, convID); err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"task_id": nil})
		return
	}
	taskID, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || taskID <= 0 {
		writeErr(w, http.StatusBadRequest, "任务 id 无效")
		return
	}
	tx, err := pg.Begin()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	defer tx.Rollback()
	// 同一会话只保留一个任务：先解绑该会话下的其他任务。
	if _, err := tx.Exec(`UPDATE tasks SET conversation_id=NULL WHERE conversation_id=$1 AND id<>$2`, convID, taskID); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	res, err := tx.Exec(`UPDATE tasks SET conversation_id=$1 WHERE id=$2 AND deleted_at IS NULL`, convID, taskID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if affected, _ := res.RowsAffected(); affected == 0 {
		writeErr(w, http.StatusNotFound, "任务不存在")
		return
	}
	if err := tx.Commit(); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"task_id": i64s(taskID), "conversation_id": i64s(convID)})
}

// ---------- 编排会话写入绑定任务的装配 ----------

// boundTaskForConversation resolves the task a conversation is bound to (running
// task first), plus its exploration id and coverage flag. ok=false when unbound.
func (s *Server) boundTaskForConversation(convID int64) (taskID, expID int64, coverage, ok bool) {
	if convID <= 0 || s.m == nil || s.m.pg == nil {
		return 0, 0, false, false
	}
	err := s.m.pg.QueryRow(`
SELECT id, exploration_id, coverage_enabled FROM tasks
WHERE conversation_id=$1 AND deleted_at IS NULL
ORDER BY (status='running') DESC, id DESC
LIMIT 1`, convID).Scan(&taskID, &expID, &coverage)
	if err != nil {
		return 0, 0, false, false
	}
	return taskID, expID, coverage, true
}

// withBoundTaskTools mounts task-scoped write tools onto the run context for a
// conversation bound to a task (single / plan_execute / supervisor), so its
// report_finding / record_fact / insert_assets land in that task's exploration
// graph + findings + asset library. reporter/retester 系统会话不注入。
// Returns the exploration id to mirror activities into (0 = none).
func (s *Server) withBoundTaskTools(ctx context.Context, c *db.Conversation) (context.Context, int64) {
	if !autoTaskConversation(c) {
		return ctx, 0
	}
	taskID, expID, coverage, ok := s.boundTaskForConversation(c.ID)
	if !ok {
		return ctx, 0
	}
	pg := s.m.pg
	factory := func() []actool.CoreTool {
		tsx := agent.NewToolSet(pg.Exploration(expID), c.AgentKey)
		tsx.SetTaskID(taskID)
		tsx.SetFindingRecorder(s.evidenceStore())
		tsx.SetAssetStore(pg.Assets(), pg.Companies())
		tsx.SetCoverageEnabled(coverage)
		return tsx.TaskWriteTools()
	}
	return agent.WithTaskTools(ctx, factory), expID
}

// conversationEmit returns the activity sink for a conversation run: it always
// writes to conversation_activities, and additionally mirrors into the bound
// task's exploration feed so the task cockpit (会话/探索链路/播报) shows the
// orchestration. Token counters are zeroed on the mirrored copy — the run's token
// usage is already attributed to the conversation, mirroring it would double count.
func (s *Server) conversationEmit(c *db.Conversation, expID int64) func(db.Activity) {
	return func(rec db.Activity) {
		if _, err := s.m.pg.AppendConvActivity(c.ID, rec); err != nil {
			log.Printf("[conv %d] append activity failed: %v", c.ID, err)
		}
		// 编排内部审计/计量行只进会话账，不镜像到任务探索流，避免任务驾驶舱
		// 出现不认识的 kind 或被误渲染成对话。
		if rec.Kind == activityKindDecisionUsage || rec.Kind == activityKindFinalization {
			return
		}
		if expID <= 0 {
			return
		}
		mirrored := rec
		mirrored.InputTokens, mirrored.OutputTokens = nil, nil
		mirrored.CacheReadTokens, mirrored.CacheWriteTokens = nil, nil
		// 任务驾驶舱的会话列表只按 worker=mainagent/planner/system 或 intent 分桶，
		// 编排泳道（对话主泳道 / plan:N / sub:role:n）直接镜像会落到 unknown 导致会话为空，
		// 这里归一化成驾驶舱认识的泳道：主泳道 → 总指挥官，计划/专家子泳道 → 作战参谋。
		switch w := mirrored.Worker; {
		case w == "" || w == c.AgentKey:
			mirrored.Worker = "mainagent"
		case strings.HasPrefix(w, planLanePrefix), strings.HasPrefix(w, supervisorLanePrefix):
			mirrored.Worker = "planner"
		}
		// 主泳道落到任务当前的总指挥官分段，避免任务里新建会话后看不到后续智能对话流。
		if mirrored.Worker == "mainagent" {
			if seg, err := s.m.pg.Exploration(expID).CurrentMainSeg(); err == nil && seg > 0 {
				mirrored.MainSeg = &seg
			}
		}
		if _, err := s.m.pg.Exploration(expID).AppendActivity(mirrored); err != nil {
			log.Printf("[conv %d] mirror activity to exploration %d failed: %v", c.ID, expID, err)
		}
	}
}

// orchestrationTargetRe 从用户指令里粗略提取目标（IP 优先，其次域名），用于任务命名。
var orchestrationTargetRe = regexp.MustCompile(`(?:[0-9]{1,3}\.){3}[0-9]{1,3}|[a-zA-Z0-9][a-zA-Z0-9\-]*\.[a-zA-Z]{2,}`)

// orchestrationTaskName 生成任务中心里可读的任务名：能认出目标就用目标，否则截取首行。
func orchestrationTaskName(prefix, msg string) string {
	if target := orchestrationTargetRe.FindString(msg); target != "" {
		return prefix + " · " + target
	}
	line := strings.TrimSpace(strings.SplitN(strings.TrimSpace(msg), "\n", 2)[0])
	if r := []rune(line); len(r) > 24 {
		line = string(r[:24]) + "…"
	}
	if line == "" {
		line = "未命名"
	}
	return prefix + " · " + line
}

// ensureOrchestrationTask 给对话会话自动建一个任务并绑定（单兵 / 计划执行 / 专家协作都生效）：
// 绑定后 withBoundTaskTools 才会给会话挂上 report_finding / insert_assets，
// 活动也会镜像进任务探索流，于是任务中心、指挥舱、漏洞库都能看到这次对话的产出。
// 任务以 created 状态创建（不会被任务调度器派 worker 重复执行），跑完由调用方标记完成。
func (s *Server) ensureOrchestrationTask(c *db.Conversation, msg string) {
	if s == nil || s.m == nil || s.m.pg == nil || c == nil {
		return
	}
	if !autoTaskConversation(c) {
		return
	}
	if _, _, _, ok := s.boundTaskForConversation(c.ID); ok {
		return
	}
	goal := strings.TrimSpace(msg)
	if goal == "" {
		s.warnOrchestrationTaskFallback(c, "缺少任务目标，无法自动创建任务")
		return
	}
	if r := []rune(goal); len(r) > 800 {
		goal = string(r[:800])
	}
	prefix := conversationTaskPrefix(c)
	name := orchestrationTaskName(prefix, msg)
	t, err := s.m.pg.CreateTaskWithOptions(fmt.Sprintf("%s · 会话 #%d", prefix, c.ID), goal,
		db.TaskCreateOptions{Name: name})
	if err != nil {
		log.Printf("[conv %d] 自动创建任务失败: %v", c.ID, err)
		s.warnOrchestrationTaskFallback(c, "自动创建任务失败："+err.Error())
		return
	}
	if _, err := s.m.pg.Exec(`UPDATE tasks SET conversation_id=$1 WHERE id=$2`, c.ID, t.ID); err != nil {
		log.Printf("[conv %d] 绑定自动任务 %d 失败: %v", c.ID, t.ID, err)
		s.warnOrchestrationTaskFallback(c, fmt.Sprintf("绑定自动任务 #%d 失败：%v", t.ID, err))
		return
	}
	_, _ = s.m.pg.AppendConvActivity(c.ID, db.Activity{Worker: c.AgentKey, Kind: "text",
		Summary: fmt.Sprintf("已自动关联任务 #%d：漏洞/资产/活动会写入该任务，任务中心与指挥舱可见", t.ID)})
	// /api/tasks 读的是内存管理器里的任务表，新建的任务必须加载进去才立刻可见。
	s.m.LoadExisting()
}

// warnOrchestrationTaskFallback 在自动创建/绑定任务失败时写一条显著告警活动：
// 本轮审批会回退到会话级归属（无任务 id），避免归属缺失被静默忽略。
func (s *Server) warnOrchestrationTaskFallback(c *db.Conversation, reason string) {
	if s == nil || s.m == nil || s.m.pg == nil || c == nil {
		return
	}
	_, _ = s.m.pg.AppendConvActivity(c.ID, db.Activity{Worker: c.AgentKey, Kind: "text", IsError: true,
		Summary: "自动创建/绑定任务失败，本轮审批将回退到会话级归属（无任务 id）：" + planClip(reason, 160)})
}

// adoptableSpawnTask 找到智能对话（single）会话当前绑定的自动占位任务，供 spawn_task 直接接管：
// 避免「会话占位任务 + 执行任务」两条并存，并让对话流与执行产出落在同一条任务里。
// 仅当任务由会话自动创建且尚未开始执行（无 goal/intent 节点）时返回，其余情况返回 nil。
func (s *Server) adoptableSpawnTask(convID int64) *Task {
	if convID <= 0 || s == nil || s.m == nil || s.m.pg == nil {
		return nil
	}
	var mode, desc string
	var taskID, expID int64
	err := s.m.pg.QueryRow(`
SELECT COALESCE(c.mode,''), COALESCE(t.description,''), t.id, t.exploration_id
FROM conversations c
JOIN tasks t ON t.conversation_id=c.id AND t.deleted_at IS NULL
WHERE c.id=$1
ORDER BY (t.status='running') DESC, t.id DESC
LIMIT 1`, convID).Scan(&mode, &desc, &taskID, &expID)
	if err != nil {
		return nil
	}
	if mode != db.ConversationModeSingle || !strings.HasPrefix(desc, singleConversationTaskDescPrefix) {
		return nil
	}
	var started int
	if err := s.m.pg.QueryRow(`SELECT COUNT(*) FROM exploration_nodes WHERE exploration_id=$1 AND kind IN ('goal','intent')`, expID).Scan(&started); err != nil || started > 0 {
		return nil
	}
	t, ok := s.m.Task(strconv.FormatInt(taskID, 10))
	if !ok {
		return nil
	}
	return t
}

// taskConversationBinding 返回任务绑定的会话 id 与会话 agent 名（用于回显对话流）。
// 任务未绑定会话时返回 (0, "")。
func (s *Server) taskConversationBinding(taskID string) (int64, string) {
	if taskID == "" || s == nil || s.m == nil || s.m.pg == nil {
		return 0, ""
	}
	var convID int64
	var key string
	err := s.m.pg.QueryRow(`
SELECT c.id, COALESCE(c.agent_key,'')
FROM tasks t JOIN conversations c ON c.id=t.conversation_id
WHERE t.id=$1 AND t.deleted_at IS NULL`, taskID).Scan(&convID, &key)
	if err != nil {
		return 0, ""
	}
	if strings.TrimSpace(key) == "" {
		key = "mainagent"
	}
	return convID, key
}

// mirrorTaskActivityToConversation 把任务指挥舱总指挥官的对话流回显到绑定的智能对话会话，
// 实现任务指挥舱 ↔ 智能对话的双向显示同步。只写 conversation_activities 展示层，
// 不写会话 transcript、不改变会话 agent 上下文；token 清零避免与任务侧重复统计。
func (s *Server) mirrorTaskActivityToConversation(convID int64, worker string, rec db.Activity) {
	if convID <= 0 || s == nil || s.m == nil || s.m.pg == nil {
		return
	}
	if rec.Kind == activityKindDecisionUsage || rec.Kind == activityKindFinalization {
		return
	}
	mirrored := rec
	mirrored.ID = 0
	mirrored.Worker = worker
	mirrored.MainSeg = nil
	mirrored.InputTokens, mirrored.OutputTokens = nil, nil
	mirrored.CacheReadTokens, mirrored.CacheWriteTokens = nil, nil
	if _, err := s.m.pg.AppendConvActivity(convID, mirrored); err != nil {
		log.Printf("[conv %d] 任务总指挥官对话流回显失败: %v", convID, err)
	}
}

// finishOrchestrationTask 在对话/编排顺利跑完后把自动创建的任务标记完成，
// 避免任务中心里一直停留在 created 状态。失败/中止时保持原状，便于用户手动重跑。
func (s *Server) finishOrchestrationTask(c *db.Conversation) {
	if s == nil || s.m == nil || s.m.pg == nil || c == nil {
		return
	}
	taskID, _, _, bound := s.boundTaskForConversation(c.ID)
	if !bound {
		return
	}
	// 单兵（智能对话）只收尾自动创建的任务，避免误把用户手动绑定的既有任务改成 done。
	if c.Mode == db.ConversationModeSingle {
		var desc string
		if err := s.m.pg.QueryRow(`SELECT COALESCE(description,'') FROM tasks WHERE id=$1`, taskID).Scan(&desc); err != nil ||
			!strings.HasPrefix(desc, singleConversationTaskDescPrefix) {
			return
		}
	}
	if _, err := s.m.pg.Exec(`UPDATE tasks SET status='done' WHERE id=$1 AND status IN ('created','running')`, taskID); err != nil {
		log.Printf("[conv %d] 标记任务 %d 完成失败: %v", c.ID, taskID, err)
		return
	}
	// 任务中心读的是内存里的任务对象，同步改一次状态，否则列表还显示「已创建」。
	if t, found := s.m.Task(strconv.FormatInt(taskID, 10)); found {
		t.updateLifecycle(func(ls *taskLifecycleState) {
			ls.Status = "done"
			ls.CompletedAt = time.Now().Unix()
		})
	}
}
