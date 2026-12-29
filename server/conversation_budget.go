package server

import (
	"fmt"
	"sync"

	"github.com/BBD-YZZ/disposition/agent"
	"github.com/BBD-YZZ/disposition/db"
)

// 单轮多 Agent 编排的 token 预算（输入 + 输出累计；缓存读取不重复计入）。
// 只对 plan_execute / supervisor 生效：这两条链路会派发多个子会话，成本可能成倍放大；
// single 保持原有行为，只受 agent 的 maxTurns / runSecs 约束。
const orchestrationTokenBudget = 3_000_000

// activityTokens 返回一条 result 活动计入本轮预算的 token 数。
// provider 的 input_tokens 已经包含缓存命中部分（cache_read_tokens 是其子集），
// 预算只统计真正新发送/新生成的内容，否则缓存命中会被重复计入、预算瞬间穿仓。
func activityTokens(a db.Activity) int {
	n := 0
	if a.InputTokens != nil {
		n += *a.InputTokens
	}
	if a.CacheReadTokens != nil {
		n -= *a.CacheReadTokens
	}
	if a.OutputTokens != nil {
		n += *a.OutputTokens
	}
	if n < 0 {
		return 0
	}
	return n
}

// budgetedEmit 包装 emit：累计 result 行 token，首次超预算时写一条可读提示并取消本轮。
// 只提示一次，避免每个后续 result 都重复刷屏。
// 内嵌互斥锁：并行派发时多个子 Agent 会并发 emit，计数与「只提示一次」必须串行。
func budgetedEmit(emit func(db.Activity), budget int, cancel func(error)) func(db.Activity) {
	wrapped, _ := budgetedEmitWithUsage(emit, budget, cancel)
	return wrapped
}

// budgetedEmitWithUsage 与 budgetedEmit 相同，但额外返回读取当前已用 token 的函数，
// 供运行结束后记录 run 级 token 汇总日志（不改变单兵路径，仅编排模式使用）。
func budgetedEmitWithUsage(emit func(db.Activity), budget int, cancel func(error)) (func(db.Activity), func() int) {
	var mu sync.Mutex
	used, notified := 0, false
	wrapped := func(rec db.Activity) {
		mu.Lock()
		if isTokenAccountedActivity(rec.Kind) && budget > 0 {
			used += activityTokens(rec)
			if !notified && used > budget {
				notified = true
				notice := db.Activity{Worker: rec.Worker, Lane: rec.Lane, Kind: "text",
					Summary: fmt.Sprintf("本轮编排已用约 %d token，超过预算 %d，正在中止后续步骤", used, budget)}
				mu.Unlock()
				emit(notice)
				cancel(agent.AbortChatBudgetExceeded)
				emit(rec)
				return
			}
		}
		mu.Unlock()
		emit(rec)
	}
	usage := func() int {
		mu.Lock()
		defer mu.Unlock()
		return used
	}
	return wrapped, usage
}
