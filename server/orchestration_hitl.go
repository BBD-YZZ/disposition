package server

import (
	"context"
	"fmt"
	"strconv"
	"time"

	"github.com/BBD-YZZ/disposition/db"
	"github.com/BBD-YZZ/disposition/intercept"
)

// 编排内 HITL/拦截闭环（阶段 4）：
// 计划执行 / 专家协作的子步骤与单兵共用同一套 guard → intercept 规则链（无需新建表或审批路由）。
// 这里只补编排特有的三件事，且仅编排模式调用，单兵路径行为保持不变：
//  1. 给步骤 ctx 注入绑定任务 id 与执行方名称：审批记录归属到任务（任务详情「拦截审批」可见）；
//  2. 审批请求活动走主泳道 emit 并镜像进任务探索流：聊天页审批卡片实时可见、可直接允许/拒绝；
//  3. 轮次结束输出本轮审批汇总（放行/拒绝/超时），让「挂起 → 决策 → 继续或终止」形成闭环。

// orchestrationInterceptContext 给编排步骤挂上拦截上下文：绑定任务 id、执行方（写入
// intercept_pending.agent_name）与活动接收器。未绑定任务（自动建任务失败或历史会话）时不静默丢弃，
// 而是回退到会话级审批归属：task_id 留空（NULL），conversation_id 仍由 intercept.WithConvID 记录，
// 执行方与活动接收器照常注入，审批记录与请求卡片都有明确归属。
func (s *Server) orchestrationInterceptContext(ctx context.Context, c *db.Conversation, actor string, emit func(db.Activity)) context.Context {
	if s == nil || s.m == nil || s.m.pg == nil || c == nil {
		return ctx
	}
	if actor == "" {
		actor = "编排任务"
	}
	taskID, _, _, ok := s.boundTaskForConversation(c.ID)
	if ok && taskID > 0 {
		return intercept.WithTaskContext(ctx, strconv.FormatInt(taskID, 10), actor, emit)
	}
	return intercept.WithTaskContext(ctx, "", actor, emit)
}

// orchestrationApprovalStats 汇总本轮编排产生的人工审批次数（按状态分桶）。
func (s *Server) orchestrationApprovalStats(convID int64, since time.Time) (total, allowed, denied, timeout, pending int64) {
	if s == nil || s.m == nil || s.m.pg == nil || convID <= 0 {
		return
	}
	_ = s.m.pg.QueryRow(`
SELECT COUNT(*),
       COUNT(*) FILTER (WHERE status='allowed'),
       COUNT(*) FILTER (WHERE status='denied'),
       COUNT(*) FILTER (WHERE status='timeout'),
       COUNT(*) FILTER (WHERE status='pending')
FROM intercept_pending
WHERE conversation_id=$1 AND created_at >= $2`, convID, since).
		Scan(&total, &allowed, &denied, &timeout, &pending)
	return
}

// emitOrchestrationApprovalSummary 在本轮编排结束后向主泳道写一条审批汇总活动；
// 本轮没有触发审批时不写任何东西。
func (s *Server) emitOrchestrationApprovalSummary(c *db.Conversation, emit func(db.Activity), since time.Time) {
	if s == nil || c == nil || emit == nil {
		return
	}
	total, allowed, denied, timeout, pending := s.orchestrationApprovalStats(c.ID, since)
	if total == 0 {
		return
	}
	summary := fmt.Sprintf("本轮编排触发人工审批 %d 次：放行 %d · 拒绝 %d · 超时 %d", total, allowed, denied, timeout)
	if pending > 0 {
		summary += fmt.Sprintf(" · 待处理 %d", pending)
	}
	emit(db.Activity{Worker: c.AgentKey, Kind: "text", Summary: summary})
}
