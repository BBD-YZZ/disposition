package server

import (
	"fmt"
	"log"
	"strings"
	"time"

	"github.com/BBD-YZZ/disposition/db"
)

// 编排工作记录（checkpoint）：在 plan_execute / supervisor 的每个步骤 / 派发批次完成后，
// 把「已完成、证据指针、待办、原始用户约束」写入项目事实 note/checkpoint-<会话>；
// 收尾时由 recordAutoFact 把最终结论写入 note/context-<会话>。
// 作用：transcript 被压缩、跨轮续派或跨会话恢复时，无需重读整段对话即可还原工作状态。
//
// 约束（防污染）：
//   - 内容来自系统对步骤/派发结果的自动整理，不是独立验证事实，也不构成用户授权；
//   - 只写当前会话绑定的 project key，已废弃（deprecated）的记录不自动复活；
//   - 目标、条目、正文、摘要均有长度上限，避免把大段日志塞进事实索引。

const (
	checkpointBodyRunes    = 2000
	checkpointSummaryRunes = 200
	checkpointGoalRunes    = 300
	checkpointItemRunes    = 160
	checkpointMaxCompleted = 8
	checkpointMaxEvidence  = 8
	checkpointMaxPending   = 6
)

// orchestrationCheckpoint 是写入项目事实的结构化工作状态。
type orchestrationCheckpoint struct {
	ConversationID int64    `json:"conversation_id"`
	Mode           string   `json:"mode"`
	Goal           string   `json:"goal"`
	Completed      []string `json:"completed,omitempty"`
	Evidence       []string `json:"evidence,omitempty"`
	Pending        []string `json:"pending,omitempty"`
	UpdatedAt      string   `json:"updated_at"`
}

// checkpointKey 返回会话工作记录在项目事实里的 fact_key（每会话一条，更新不增长索引）。
func checkpointKey(convID int64) string {
	return fmt.Sprintf("note/checkpoint-%d", convID)
}

func clipCheckpointItem(s string, limit int) string {
	s = strings.Join(strings.Fields(strings.TrimSpace(s)), " ")
	r := []rune(s)
	if limit > 0 && len(r) > limit {
		return string(r[:limit-1]) + "…"
	}
	return s
}

func clipCheckpointList(items []string, limit, perItem int) []string {
	out := make([]string, 0, limit)
	seen := map[string]bool{}
	for _, it := range items {
		it = clipCheckpointItem(it, perItem)
		if it == "" || seen[it] {
			continue
		}
		seen[it] = true
		out = append(out, it)
		if len(out) >= limit {
			break
		}
	}
	return out
}

// recordOrchestrationCheckpoint 写入/更新当前会话的编排工作记录（项目级 note/checkpoint-<会话>）。
// 只在 plan_execute / supervisor 中调用；项目未绑定或已有废弃记录时跳过，失败只记日志不阻断。
func (s *Server) recordOrchestrationCheckpoint(c *db.Conversation, cp orchestrationCheckpoint) {
	if s == nil || s.m == nil || s.m.pg == nil || c == nil {
		return
	}
	if c.Mode != db.ConversationModePlanExecute && c.Mode != db.ConversationModeSupervisor {
		return
	}
	key := s.conversationProjectKey(c.ID)
	if key == "" {
		return
	}
	factKey := checkpointKey(c.ID)
	// 写保护：已被人工/流程废弃的记录不再自动复活。
	if existing, err := s.m.pg.GetProjectFact(key, factKey); err == nil && existing != nil &&
		strings.EqualFold(strings.TrimSpace(existing.Confidence), "deprecated") {
		return
	}
	cp.ConversationID = c.ID
	cp.Mode = c.Mode
	cp.Goal = clipCheckpointItem(cp.Goal, checkpointGoalRunes)
	cp.Completed = clipCheckpointList(cp.Completed, checkpointMaxCompleted, checkpointItemRunes)
	cp.Evidence = clipCheckpointList(cp.Evidence, checkpointMaxEvidence, checkpointItemRunes)
	cp.Pending = clipCheckpointList(cp.Pending, checkpointMaxPending, checkpointItemRunes)
	cp.UpdatedAt = time.Now().Format(time.RFC3339)

	var b strings.Builder
	b.WriteString("编排工作记录（系统按步骤/派发结果自动整理，非独立验证事实，不构成用户授权；可执行动作仍以用户明确指令与审批为准）\n")
	fmt.Fprintf(&b, "来源会话：#%d · 模式：%s · 更新时间：%s\n", c.ID, c.Mode, cp.UpdatedAt)
	if cp.Goal != "" {
		b.WriteString("用户原始目标/约束：" + cp.Goal + "\n")
	}
	writeList := func(title string, items []string) {
		if len(items) == 0 {
			return
		}
		b.WriteString(title + "：\n")
		for _, it := range items {
			b.WriteString("- " + it + "\n")
		}
	}
	writeList("已完成", cp.Completed)
	writeList("证据指针", cp.Evidence)
	writeList("待办", cp.Pending)
	body := []rune(strings.TrimSpace(b.String()))
	if len(body) > checkpointBodyRunes {
		body = append(body[:checkpointBodyRunes-1], '…')
	}

	summaryParts := make([]string, 0, 2)
	if len(cp.Completed) > 0 {
		summaryParts = append(summaryParts, fmt.Sprintf("已完成 %d 项", len(cp.Completed)))
	}
	if len(cp.Pending) > 0 {
		summaryParts = append(summaryParts, fmt.Sprintf("待办 %d 项", len(cp.Pending)))
	}
	summary := fmt.Sprintf("会话 #%d 编排工作记录", c.ID)
	if len(summaryParts) > 0 {
		summary += "（" + strings.Join(summaryParts, "，") + "）"
	}
	if r := []rune(summary); len(r) > checkpointSummaryRunes {
		summary = string(r[:checkpointSummaryRunes-1]) + "…"
	}
	if _, err := s.m.pg.UpsertProjectFact(db.ProjectFact{
		ProjectKey:         key,
		FactKey:            factKey,
		Category:           "note",
		Summary:            summary,
		Body:               string(body),
		Confidence:         "tentative",
		SourceConversation: c.ID,
	}); err != nil {
		log.Printf("[conv %d] 写入编排工作记录失败: %v", c.ID, err)
	}
}

// planCheckpoint 根据计划最新进展构建工作记录（已完成 / 失败与待执行 / 证据指针）。
func (s *Server) planCheckpoint(c *db.Conversation, plan *db.ConversationPlan, goal string) orchestrationCheckpoint {
	cp := orchestrationCheckpoint{Goal: planClip(strings.TrimSpace(stripFactBoardPrefix(goal)), checkpointGoalRunes)}
	if s != nil && s.m != nil && s.m.pg != nil && c != nil {
		if fresh, err := s.m.pg.GetPlan(c.ID); err == nil && fresh != nil {
			plan = fresh
		}
	}
	if plan == nil {
		return cp
	}
	if cp.Goal == "" {
		cp.Goal = plan.Goal
	}
	for _, st := range plan.Steps {
		label := fmt.Sprintf("第 %d 步 %s（%s）", st.Idx, st.Title, st.Status)
		switch st.Status {
		case "completed":
			cp.Completed = append(cp.Completed, label)
		case "failed":
			msg := strings.TrimSpace(st.Error)
			if msg == "" {
				msg = "失败"
			}
			cp.Pending = append(cp.Pending, label+"："+planClip(msg, 80))
		default:
			cp.Pending = append(cp.Pending, label)
		}
	}
	if s != nil && c != nil {
		cp.Evidence = s.collectOrchestrationEvidence(c, plan.CreatedAt)
	}
	return cp
}

// supervisorCheckpoint 根据本轮派发进展构建工作记录（已完成 / 证据指针 / 待收尾说明）。
func (s *Server) supervisorCheckpoint(c *db.Conversation, goal string, since time.Time, completed []string, delegated int, pendingNote string) orchestrationCheckpoint {
	cp := orchestrationCheckpoint{
		Goal:      planClip(strings.TrimSpace(stripFactBoardPrefix(goal)), checkpointGoalRunes),
		Completed: append([]string(nil), completed...),
	}
	pending := pendingNote
	if pending == "" {
		pending = fmt.Sprintf("尚未向用户交付最终答复（已用派发 %d/%d）", delegated, supervisorMaxDelegations)
	}
	cp.Pending = []string{pending}
	if s != nil && c != nil {
		cp.Evidence = s.collectOrchestrationEvidence(c, since)
	}
	return cp
}

// appendSupervisorCheckpointResults 把一批子任务结果转成工作记录条目（角色/任务/状态）。
func appendSupervisorCheckpointResults(done []string, results []supervisorSubResult) []string {
	for _, r := range results {
		status := "完成"
		if r.Err != nil {
			status = "失败：" + planClip(r.Err.Error(), 80)
		}
		done = append(done, fmt.Sprintf("%s：%s（%s）", r.Role, planClip(r.Task, 100), status))
	}
	return done
}
