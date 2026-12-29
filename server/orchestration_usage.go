package server

import (
	"github.com/BBD-YZZ/disposition/db"
)

// 编排内部活动的两种非对话型 kind：只用于审计与成本统计，不渲染到聊天消息流。
// 单兵路径不会产生这两种 kind，行为与展示完全不变。
const (
	// activityKindDecisionUsage 记录规划器/复盘器/主管决定等「决策类 LLM 调用」的
	// token 用量。它不保存模型正文，只让预算与会话 token 统计覆盖这些调用。
	activityKindDecisionUsage = "decision_usage"
	// activityKindFinalization 记录 Finalization Gate 的结构化判定（Detail 为 JSON）。
	// 通过时不展示给用户；未通过时的错误/候选由调用方已有的 IsError 文本活动呈现。
	activityKindFinalization = "finalization"
)

// decisionUsageEmit 包装决策类 LLM 调用的 emit：丢弃中间 text/thinking/tool 事件，
// 只把终态 result 转为不渲染的 decision_usage 行（保留 token 字段），使其进入
// 编排预算与 conversation_activities / 会话 token 汇总。
func decisionUsageEmit(emit func(db.Activity), agentKey, label string) func(db.Activity) {
	if emit == nil {
		return nil
	}
	return func(rec db.Activity) {
		if rec.Kind != "result" {
			return
		}
		emit(db.Activity{
			Worker:           agentKey,
			Kind:             activityKindDecisionUsage,
			IsError:          rec.IsError,
			Summary:          label + "（决策调用）",
			InputTokens:      rec.InputTokens,
			OutputTokens:     rec.OutputTokens,
			CacheReadTokens:  rec.CacheReadTokens,
			CacheWriteTokens: rec.CacheWriteTokens,
		})
	}
}

// isTokenAccountedActivity 报告一条活动是否计入编排 token 预算/会话用量。
func isTokenAccountedActivity(kind string) bool {
	return kind == "result" || kind == activityKindDecisionUsage
}
