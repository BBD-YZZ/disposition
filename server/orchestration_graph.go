package server

import (
	"fmt"
	"log"

	"github.com/BBD-YZZ/disposition/db"
)

// addOrchestrationGraphNode 把编排产出写成任务探索图里的 fact 节点，并挂到任务根节点上，
// 让任务驾驶舱的「探索链路」能展示计划步骤与协作子角色，而不是只有单兵意图图。
// 仅编排任务绑定存在时生效；单兵任务不走这里。
func (s *Server) addOrchestrationGraphNode(convID int64, kindLabel, summary, detail, worker string) {
	if s == nil || s.m == nil || s.m.pg == nil || convID <= 0 {
		return
	}
	taskID, expID, _, ok := s.boundTaskForConversation(convID)
	if !ok || taskID <= 0 || expID <= 0 {
		return
	}
	store := s.m.pg.Exploration(expID)
	if store == nil {
		return
	}
	payload := map[string]any{
		"summary":         summary,
		"detail":          detail,
		"worker":          worker,
		"conversation_id": convID,
		"task_id":         taskID,
		"source":          "orchestration",
		"kind_label":      kindLabel,
	}
	id, err := store.AddNode(db.KindFact, payload, 5, "confirmed", "conversation", nil)
	if err != nil {
		log.Printf("[conv %d] 写入编排探索节点失败: %v", convID, err)
		return
	}
	if root, err := store.OriginFactID(); err == nil && root > 0 {
		if err := store.Link(root, db.RelSpawns, id); err != nil {
			log.Printf("[conv %d] 关联编排探索节点失败: %v", convID, err)
		}
	}
}

// addPlanStepGraphNode 记录一个已完成计划步骤的探索节点。
func (s *Server) addPlanStepGraphNode(convID int64, st db.ConversationPlanStep, result string) {
	title := fmt.Sprintf("计划步骤 %d · %s", st.Idx, st.Title)
	s.addOrchestrationGraphNode(convID, "plan_step", title, planClip(result, 1200), "plan")
}

// addSubAgentGraphNode 记录一个已完成协作子角色的探索节点。
func (s *Server) addSubAgentGraphNode(convID int64, roleLabel, task, result string) {
	title := fmt.Sprintf("协作子角色 · %s", roleLabel)
	s.addOrchestrationGraphNode(convID, "supervisor_subagent", title,
		"任务："+planClip(task, 400)+"\n结果："+planClip(result, 800), "sub:"+roleLabel)
}
