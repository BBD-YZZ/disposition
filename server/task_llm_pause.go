package server

import (
	"context"
	"log"
	"time"

	"github.com/BBD-YZZ/disposition/agent"
	"github.com/BBD-YZZ/disposition/db"
)

// pauseTaskForLLM commits the recoverable task pause before cancelling execution.
// The order is intentional: a temporary database failure must not interrupt a task
// that cannot be shown as paused or resumed by the operator.
func (s *Server) pauseTaskForLLM(t *Task, errorKind string) bool {
	if t == nil || s.engine.IsDeleting(t.ID) {
		return false
	}
	s.concMu.Lock()
	defer s.concMu.Unlock()
	current, exists := s.m.Task(t.ID)
	if !exists || current != t || s.engine.IsDeleting(t.ID) {
		return false
	}
	lifecycle := t.lifecycleSnapshot()
	if lifecycle.Paused || isTerminalStatus(lifecycle.Status) {
		return false
	}
	ctx, cancel := context.WithTimeout(s.ctx, 5*time.Second)
	defer cancel()
	changed, err := s.m.ApplyTaskLLMPause(ctx, t.ID, errorKind)
	if err != nil {
		log.Printf("[task-llm] task %s 自动暂停持久化失败: %v", t.ID, err)
		return false
	}
	if !changed {
		return false
	}
	s.engine.Pause(t.ID, agent.AbortLLMUnavailable)
	s.cancelTaskChat(t.ID, agent.AbortChatLLMUnavailable)
	summary := "LLM 请求超时，任务已自动暂停。请检查服务可用性或网络后继续。"
	if errorKind == "quota_exhausted" {
		summary = "LLM 已无可用额度，任务已自动暂停；补充额度或调整配置后继续。"
	}
	s.engine.emitActivity(t, db.Activity{Worker: "system", Kind: "text", IsError: true, Summary: summary})
	s.goBackground(s.reconcileConcurrency)
	return true
}
