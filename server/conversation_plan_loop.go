package server

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/BBD-YZZ/disposition/agent"
	"github.com/BBD-YZZ/disposition/db"
)

// 计划执行 2.0：Planner → Executor → Replanner 循环。
//
// 与旧线性路径的关系：
//   - 设置 plan_execute_replan_enabled=false（或环境变量 DISPOSITION_PLAN_REPLAN=0）时，
//     完全回退到 runPlanStepsLinear，行为与升级前一致；
//   - 默认开启重规划：每执行完一步，让复盘器基于真实结果决定「继续 / 调整剩余步骤 / 提前收尾」。
//   - 单兵作战（mode=single）不会进入本文件任何逻辑。

const (
	settingPlanLoopMaxIterations = "plan_execute_loop_max_iterations"
	settingPlanReplanEnabled     = "plan_execute_replan_enabled"
	settingPlanStepRetry         = "plan_execute_step_retry"
	settingPlanStepTimeout       = "plan_execute_step_timeout_minutes"

	planDefaultLoopMaxIterations  = 10 // 与竞品 plan_execute_loop_max_iterations 默认值对齐
	planLoopHardMaxIterations     = 30 // 防止配置过大导致成本失控
	planDefaultStepRetry          = 1  // 步骤失败默认重试 1 次后标记 blocked
	planStepRetryHardMax          = 3  // 防止重试配置过大导致成本失控
	planDefaultStepTimeoutMinutes = 8  // 单步默认时间预算（分钟），避免单步扫描独占整轮
	planStepTimeoutHardMaxMinutes = 30 // 单步预算硬上限，防止配置过大
	planStepPromptKeepFull        = 8  // 写给模型看的步骤结果：最近 N 步保留正文
	planStepPromptResultLimit     = 4000
	planMaxTotalSteps             = 12 // 重规划追加步骤后的总步数硬上限（含已完成）
	planReplannerTurns            = 2
	planReplannerTimeout          = 3 * time.Minute
	planReplannerLane             = "plan:replanner"
)

// replannerDecision 是复盘器的结构化输出。
type replannerDecision struct {
	Decision string        `json:"decision"`
	Reason   string        `json:"reason"`
	Steps    []plannedStep `json:"steps"`
	Focus    string        `json:"focus"`
}

// runPlanSteps 按配置选择线性执行或 Planner→Executor→Replanner 循环。
func (s *Server) runPlanSteps(ctx context.Context, c *db.Conversation, ca *agent.ChatAgent, plan *db.ConversationPlan, sessionID string, maxTurns int, maxDuration time.Duration, webSearch bool, emit func(db.Activity)) error {
	if !s.planReplanEnabled() {
		return s.runPlanStepsLinear(ctx, c, ca, plan, sessionID, maxTurns, maxDuration, webSearch, emit)
	}
	return s.runPlanStepsLoop(ctx, c, ca, plan, sessionID, maxTurns, maxDuration, webSearch, emit)
}

// planReplanEnabled 读取重规划开关：环境变量优先，其次 settings，默认开启。
func (s *Server) planReplanEnabled() bool {
	if v := strings.TrimSpace(strings.ToLower(os.Getenv("DISPOSITION_PLAN_REPLAN"))); v != "" {
		switch v {
		case "0", "false", "off", "no":
			return false
		case "1", "true", "on", "yes":
			return true
		}
	}
	if s != nil && s.m != nil && s.m.pg != nil {
		return s.m.pg.GetBool(settingPlanReplanEnabled, true)
	}
	return true
}

// planLoopMaxIterations 读取单轮重规划上限：环境变量 > settings > 默认 10，范围 1..30。
func (s *Server) planLoopMaxIterations() int {
	if v := strings.TrimSpace(os.Getenv("DISPOSITION_PLAN_LOOP_MAX_ITERATIONS")); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			return clampPlanIterations(n)
		}
	}
	if s != nil && s.m != nil && s.m.pg != nil {
		if v, ok, _ := s.m.pg.GetSetting(settingPlanLoopMaxIterations); ok {
			if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil && n > 0 {
				return clampPlanIterations(n)
			}
		}
	}
	return planDefaultLoopMaxIterations
}

func clampPlanIterations(n int) int {
	if n < 1 {
		return 1
	}
	if n > planLoopHardMaxIterations {
		return planLoopHardMaxIterations
	}
	return n
}

// planStepRetryCount 读取单步失败后的重试次数：环境变量 > settings > 默认 1，范围 0..3。
func (s *Server) planStepRetryCount() int {
	if v := strings.TrimSpace(os.Getenv("DISPOSITION_PLAN_STEP_RETRY")); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n >= 0 {
			return clampPlanStepRetry(n)
		}
	}
	if s != nil && s.m != nil && s.m.pg != nil {
		if v, ok, _ := s.m.pg.GetSetting(settingPlanStepRetry); ok && strings.TrimSpace(v) != "" {
			if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil && n >= 0 {
				return clampPlanStepRetry(n)
			}
		}
	}
	return planDefaultStepRetry
}

func clampPlanStepRetry(n int) int {
	if n < 0 {
		return 0
	}
	if n > planStepRetryHardMax {
		return planStepRetryHardMax
	}
	return n
}

// planStepTimeoutMinutes 读取单步时间预算（分钟）：环境变量 > settings > 默认 8，范围 1..30。
func (s *Server) planStepTimeoutMinutes() int {
	if v := strings.TrimSpace(os.Getenv("DISPOSITION_PLAN_STEP_TIMEOUT_MINUTES")); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			return clampPlanStepTimeout(n)
		}
	}
	if s != nil && s.m != nil && s.m.pg != nil {
		if v, ok, _ := s.m.pg.GetSetting(settingPlanStepTimeout); ok && strings.TrimSpace(v) != "" {
			if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil && n > 0 {
				return clampPlanStepTimeout(n)
			}
		}
	}
	return planDefaultStepTimeoutMinutes
}

func clampPlanStepTimeout(n int) int {
	if n < 1 {
		return 1
	}
	if n > planStepTimeoutHardMaxMinutes {
		return planStepTimeoutHardMaxMinutes
	}
	return n
}

// planStepBudget 计算当前步骤可用的时间预算：配置的单步预算、agent 单次时长与整轮剩余时间三者取小。
func (s *Server) planStepBudget(maxDuration time.Duration, deadline time.Time) time.Duration {
	budget := time.Duration(s.planStepTimeoutMinutes()) * time.Minute
	if maxDuration > 0 && (budget <= 0 || maxDuration < budget) {
		budget = maxDuration
	}
	if !deadline.IsZero() {
		if rem := time.Until(deadline); rem > 0 && rem < budget {
			budget = rem
		} else if rem <= 0 {
			budget = time.Second
		}
	}
	if budget <= 0 {
		budget = time.Duration(planDefaultStepTimeoutMinutes) * time.Minute
	}
	return budget
}

// planBlockedSteps 返回计划中执行重试后仍失败、状态为 blocked 的步骤。
func planBlockedSteps(plan *db.ConversationPlan) []db.ConversationPlanStep {
	if plan == nil {
		return nil
	}
	out := make([]db.ConversationPlanStep, 0)
	for _, st := range plan.Steps {
		if st.Status == "blocked" {
			out = append(out, st)
		}
	}
	return out
}

// planBlockedStepSummary 把 blocked 步骤压成一行可读摘要（用于计划错误说明/事件）。
func planBlockedStepSummary(plan *db.ConversationPlan) string {
	blocked := planBlockedSteps(plan)
	if len(blocked) == 0 {
		return ""
	}
	parts := make([]string, 0, len(blocked))
	for _, st := range blocked {
		label := fmt.Sprintf("第 %d 步 %s", st.Idx, planClip(st.Title, 24))
		if strings.TrimSpace(st.Error) != "" {
			label += "（" + planClip(st.Error, 80) + "）"
		}
		parts = append(parts, label)
	}
	return strings.Join(parts, "；")
}

// planRunDeadline 计算本轮计划总时长预算：单步上限 × 待执行步数（下限 10 分钟，上限 3 小时）。
func planRunDeadline(plan *db.ConversationPlan, maxDuration time.Duration) time.Time {
	if maxDuration <= 0 || plan == nil {
		return time.Time{}
	}
	pending := 0
	for _, st := range plan.Steps {
		if st.Status != "completed" {
			pending++
		}
	}
	if pending < 1 {
		pending = 1
	}
	total := maxDuration * time.Duration(pending)
	if total < 10*time.Minute {
		total = 10 * time.Minute
	}
	if total > 3*time.Hour {
		total = 3 * time.Hour
	}
	return time.Now().Add(total)
}

func hasPendingPlanSteps(plan *db.ConversationPlan) bool {
	if plan == nil {
		return false
	}
	for _, st := range plan.Steps {
		if st.Status == "pending" {
			return true
		}
	}
	return false
}

// planStepPrompt 构造单步执行提示：目标 + 当前步骤 + 前序进展摘要 + 完成判据。
func planStepPrompt(goal string, st db.ConversationPlanStep, total int, prior string) string {
	if strings.TrimSpace(prior) == "" {
		prior = "（无，这是第一步）"
	}
	return fmt.Sprintf(`目标：%s

当前步骤（第 %d/%d 步）：%s

%s

前序进展（已完成，不要重复执行；需要这些信息时直接引用）：
%s

完成判据（满足即收尾）：
1. 本步骤的问题已有明确结论（是/否、版本、路径等）；
2. 结论附至少一条真实命令与输出作为证据；
3. 若本步骤任务里已写明「完成判据」，以满足该判据为准；
4. 若本步确认了可复现的漏洞/风险，必须调用 report_finding 写入（否则漏洞库与任务报告里没有这条发现）；
5. 最多再补充验证 2 轮，不要反复自我复核同一内容；
6. 若遇到连接重置/超时/403/404/空响应/WAF 拦截，不得直接判阴性，必须按下方要求换方式复测后再下结论；本步受单步时间预算限制，到时会自动中断并标记 blocked，请优先完成核心验证，重扫描分段做。

`+planDeepVerificationGuide+`

要求：只完成本步骤，不要提前做后续步骤；结束时用 3-6 行说明已完成什么、关键结论与证据（路径/命令/引用）。`,
		goal, st.Idx, total, st.Title, st.Task, prior)
}

// runPlanStepsLoop 迭代执行：Executor 执行一步 → Replanner 复盘决定下一步。
func (s *Server) runPlanStepsLoop(ctx context.Context, c *db.Conversation, ca *agent.ChatAgent, plan *db.ConversationPlan, sessionID string, maxTurns int, maxDuration time.Duration, webSearch bool, emit func(db.Activity)) error {
	maxRounds := s.planLoopMaxIterations()
	_ = s.m.pg.SetPlanMaxIterations(plan.ID, maxRounds)
	plan.MaxIterations = maxRounds
	deadline := planRunDeadline(plan, maxDuration)
	rounds := 0
	ran := 0

	// 恢复/重跑时，把已完成步骤的结论先放进共享摘要。
	var digest strings.Builder
	for _, st := range plan.Steps {
		if st.Status == "completed" && strings.TrimSpace(st.Result) != "" {
			appendPlanDigest(&digest, st, st.Result)
		}
	}

	hitLimit := false
	for {
		if ctx.Err() != nil {
			_ = s.m.pg.SetPlanStatus(plan.ID, "stopped", "已停止")
			emit(db.Activity{Worker: c.AgentKey, Kind: "text",
				Summary: "已停止本轮计划执行（未完成步骤已保留，可重跑）"})
			return ctx.Err()
		}
		if !deadline.IsZero() && time.Now().After(deadline) {
			_ = s.m.pg.SetPlanStatus(plan.ID, "failed", "总时长超限，已中止")
			return fmt.Errorf("总时长超限，已中止")
		}
		// 每轮重新读库：重规划会增删剩余步骤，摘要/索引都以最新计划为准。
		fresh, perr := s.m.pg.GetPlan(c.ID)
		if perr == nil && fresh != nil {
			plan = fresh
		}
		next := -1
		for i := range plan.Steps {
			if plan.Steps[i].Status == "pending" {
				next = i
				break
			}
		}
		if next < 0 {
			break
		}
		st := plan.Steps[next]
		lane := fmt.Sprintf("%s%d", planLanePrefix, st.Idx)
		emit(db.Activity{Worker: lane, Kind: "text",
			Summary: fmt.Sprintf("第 %d/%d 步 · %s", st.Idx, len(plan.Steps), st.Title)})
		_ = s.m.pg.SetPlanStepStatus(st.ID, "running", "", "")
		stepTurns := maxTurns
		if stepTurns <= 0 || stepTurns > planStepMaxTurns {
			stepTurns = planStepMaxTurns
		}
		stepPrompt := planStepPrompt(plan.Goal, st, len(plan.Steps), digest.String())
		if pb := s.projectContextPromptBlock(s.conversationProjectKey(c.ID)); pb != "" {
			stepPrompt = pb + "\n\n" + stepPrompt
		}
		laneEmit := func(r db.Activity) {
			r.Worker = lane
			emit(r)
		}
		// 编排内 HITL：步骤上下文带绑定任务与「计划步骤 N」执行方，审批记录归属任务、卡片进主泳道。
		stepCtx := s.orchestrationInterceptContext(ctx, c, fmt.Sprintf("计划步骤 %d", st.Idx), emit)
		// 单步时间预算：超时立即收口为 blocked（不再重试），避免全端口扫描等重步骤独占整轮。
		stepBudget := s.planStepBudget(maxDuration, deadline)
		stepRunCtx, stepCancel := context.WithTimeout(stepCtx, stepBudget)
		// 步骤级失败策略：失败先重试（默认 1 次）；仍失败标记 blocked 交复盘器决策，不立即把整份计划置失败。
		maxStepRetries := s.planStepRetryCount()
		var text string
		var err error
		stepTimedOut := false
		for attempt := 0; attempt <= maxStepRetries; attempt++ {
			prompt := stepPrompt
			if attempt > 0 {
				emit(db.Activity{Worker: lane, Kind: "text", IsError: true,
					Summary: fmt.Sprintf("第 %d 步执行失败，重试 %d/%d：%s", st.Idx, attempt, maxStepRetries, planClip(err.Error(), 120))})
				prompt += fmt.Sprintf("\n\n注意：上一次尝试执行失败（%s）。请重新完成本步骤，避免重复无效调用，并给出可复核证据。", planClip(err.Error(), 200))
			}
			text, err = ca.Chat(stepRunCtx, c.AgentKey, fmt.Sprintf("%s-s%d", sessionID, st.Idx),
				prompt, stepTurns, maxDuration, webSearch, laneEmit)
			if err == nil || ctx.Err() != nil {
				break
			}
			if stepRunCtx.Err() == context.DeadlineExceeded {
				stepTimedOut = true
				break
			}
		}
		stepCancel()
		if err != nil {
			if ctx.Err() != nil {
				_ = s.m.pg.SetPlanStepStatus(st.ID, "failed", "", "已停止")
				_ = s.m.pg.SetPlanStatus(plan.ID, "stopped", "已停止")
				return err
			}
			if stepTimedOut {
				timeoutMsg := fmt.Sprintf("步骤超时（单步预算 %s），已标记 blocked", stepBudget.Round(time.Second))
				_ = s.m.pg.SetPlanStepStatus(st.ID, "blocked", planClip(text, planResultLimit), timeoutMsg)
				emit(db.Activity{Worker: lane, Kind: "text", IsError: true,
					Summary: fmt.Sprintf("第 %d 步执行超时（单步预算 %s），已标记 blocked，交由复盘器决策", st.Idx, stepBudget.Round(time.Second))})
			} else {
				_ = s.m.pg.SetPlanStepStatus(st.ID, "blocked", planClip(text, planResultLimit), planClip(err.Error(), 500))
				emit(db.Activity{Worker: lane, Kind: "text", IsError: true,
					Summary: fmt.Sprintf("第 %d 步重试 %d 次后仍失败，已标记 blocked，交由复盘器决策：%s", st.Idx, maxStepRetries, planClip(err.Error(), 140))})
			}
		} else {
			ran++
			_ = s.m.pg.SetPlanStepStatus(st.ID, "completed", planClip(text, planResultLimit), "")
			s.addPlanStepGraphNode(c.ID, st, text)
			s.recordOrchestrationEvidenceFiles(c.ID, "plan_step", fmt.Sprintf("step-%d", st.Idx), fmt.Sprintf("%s-s%d", sessionID, st.Idx))
			appendPlanDigest(&digest, st, text)
		}

		// 刷新计划（含刚完成的步骤），供复盘器使用。
		if fresh, err := s.m.pg.GetPlan(c.ID); err == nil && fresh != nil {
			plan = fresh
		}
		// 每步完成后更新工作记录：已完成 / 证据指针 / 待办，压缩或重跑时可直接还原状态。
		s.recordOrchestrationCheckpoint(c, s.planCheckpoint(c, plan, plan.Goal))
		if rounds >= maxRounds {
			if hasPendingPlanSteps(plan) {
				hitLimit = true
				break
			}
			continue
		}
		replanCtx := s.orchestrationInterceptContext(ctx, c, "计划复盘", emit)
		dec, derr := s.replannerDecide(replanCtx, ca, c, plan, digest.String(), sessionID, rounds+1, maxRounds, emit)
		if derr != nil {
			if ctx.Err() != nil {
				_ = s.m.pg.SetPlanStatus(plan.ID, "stopped", "已停止")
				emit(db.Activity{Worker: c.AgentKey, Kind: "text",
					Summary: "已停止本轮计划执行（未完成步骤已保留，可重跑）"})
				return ctx.Err()
			}
			emit(db.Activity{Worker: planReplannerLane, Lane: planReplannerLane, Kind: "text", IsError: true,
				Summary: "（复盘不可用，按原计划继续：" + planClip(derr.Error(), 140) + "）"})
			continue
		}
		rounds++
		iter, ierr := s.m.pg.IncrementPlanIteration(plan.ID)
		if ierr != nil {
			log.Printf("[conv %d] 记录重规划次数失败: %v", c.ID, ierr)
			iter = plan.Iterations + 1
		}
		plan.Iterations = iter
		emit(db.Activity{Worker: planReplannerLane, Lane: planReplannerLane, Kind: "text",
			Summary: replannerEventSummary(rounds, maxRounds, dec), Detail: dec.Focus})

		switch dec.Decision {
		case "respond":
			// 复盘判定已足够交付：清掉未执行的 pending 步骤（保留 blocked 记录），直接进入汇总。
			if err := s.m.pg.DropPendingPlanSteps(plan.ID); err != nil {
				log.Printf("[conv %d] 清理剩余步骤失败: %v", c.ID, err)
			}
			goto done
		case "replan":
			newSteps := planStepsFromPlanned(dec.Steps)
			if len(newSteps) == 0 {
				emit(db.Activity{Worker: planReplannerLane, Lane: planReplannerLane, Kind: "text",
					Summary: "（复盘建议调整计划但未给出有效步骤，按原计划继续）"})
				continue
			}
			newSteps = capPlanReplacementSteps(plan, newSteps)
			if len(newSteps) == 0 {
				emit(db.Activity{Worker: planReplannerLane, Lane: planReplannerLane, Kind: "text",
					Summary: "（已到总步数上限，无法再追加步骤，继续执行现有剩余步骤）"})
				continue
			}
			if err := s.m.pg.ReplacePendingPlanSteps(plan.ID, newSteps); err != nil {
				log.Printf("[conv %d] 替换剩余步骤失败: %v", c.ID, err)
				emit(db.Activity{Worker: planReplannerLane, Lane: planReplannerLane, Kind: "text", IsError: true,
					Summary: "（更新剩余步骤失败：" + planClip(err.Error(), 120) + "）"})
				continue
			}
			emit(db.Activity{Worker: planReplannerLane, Lane: planReplannerLane, Kind: "text",
				Summary: fmt.Sprintf("已更新剩余步骤：%s", planStepTitles(newSteps))})
		case "continue":
			if len(dec.Steps) > 0 {
				newSteps := capPlanReplacementSteps(plan, planStepsFromPlanned(dec.Steps))
				if len(newSteps) > 0 {
					if err := s.m.pg.ReplacePendingPlanSteps(plan.ID, newSteps); err != nil {
						log.Printf("[conv %d] 微调剩余步骤失败: %v", c.ID, err)
					} else {
						emit(db.Activity{Worker: planReplannerLane, Lane: planReplannerLane, Kind: "text",
							Summary: fmt.Sprintf("已微调剩余步骤：%s", planStepTitles(newSteps))})
					}
				}
			}
		}
	}

done:
	// 复盘可能删改过步骤，收尾前以库内最新计划为准（blocked 步骤需进入最终汇总与交付校验）。
	if fresh, err := s.m.pg.GetPlan(c.ID); err == nil && fresh != nil {
		plan = fresh
	}
	if hitLimit {
		_ = s.m.pg.SetPlanStatus(plan.ID, "failed", fmt.Sprintf("达到重规划上限（%d 轮），提前进入汇总", maxRounds))
		emit(db.Activity{Worker: c.AgentKey, Kind: "text",
			Summary: fmt.Sprintf("已达到重规划上限（%d 轮），剩余步骤转入汇总", maxRounds)})
		return s.summarizePlan(ctx, c, ca, plan, sessionID, maxTurns, maxDuration, webSearch, emit, true)
	}
	blockedSummary := planBlockedStepSummary(plan)
	if ran == 0 && blockedSummary == "" {
		return s.finishPlanWhenNothingRan(ctx, c, ca, plan, sessionID, maxTurns, maxDuration, webSearch, emit)
	}
	planErr := ""
	if blockedSummary != "" {
		planErr = "部分步骤阻塞未完成：" + blockedSummary
	}
	_ = s.m.pg.SetPlanStatus(plan.ID, "completed", planErr)
	return s.summarizePlan(ctx, c, ca, plan, sessionID, maxTurns, maxDuration, webSearch, emit, blockedSummary != "")
}

// renderPlanExecutedSteps 把已完成/失败/阻塞步骤渲染给复盘器：最近 keepFull 步保留正文，早期折叠为标题。
func renderPlanExecutedSteps(steps []db.ConversationPlanStep, keepFull, maxRunes int) string {
	done := make([]db.ConversationPlanStep, 0, len(steps))
	for _, st := range steps {
		if st.Status == "completed" || st.Status == "failed" || st.Status == "blocked" {
			done = append(done, st)
		}
	}
	if len(done) == 0 {
		return "（暂无已完成步骤）\n"
	}
	if keepFull <= 0 {
		keepFull = planStepPromptKeepFull
	}
	if maxRunes <= 0 {
		maxRunes = planStepPromptResultLimit
	}
	var b strings.Builder
	start := 0
	if len(done) > keepFull {
		start = len(done) - keepFull
		fmt.Fprintf(&b, "（前 %d 步仅保留标题，完整结果已省略；最近 %d 步保留正文）\n", start, keepFull)
		for _, st := range done[:start] {
			fmt.Fprintf(&b, "- 第 %d 步 · %s（%s）\n", st.Idx, st.Title, st.Status)
		}
	}
	for _, st := range done[start:] {
		fmt.Fprintf(&b, "\n### 第 %d 步 · %s（%s）\n", st.Idx, st.Title, st.Status)
		if strings.TrimSpace(st.Result) != "" {
			b.WriteString(planClip(st.Result, maxRunes) + "\n")
		}
		if strings.TrimSpace(st.Error) != "" {
			b.WriteString("错误：" + planClip(st.Error, 400) + "\n")
		}
	}
	return b.String()
}

// pendingPlanStepsText 把尚未执行的步骤列给复盘器。
func pendingPlanStepsText(plan *db.ConversationPlan) string {
	var b strings.Builder
	for _, st := range plan.Steps {
		if st.Status != "pending" {
			continue
		}
		fmt.Fprintf(&b, "- 第 %d 步 · %s\n  %s\n", st.Idx, st.Title, planClip(strings.ReplaceAll(st.Task, "\n", " "), 600))
	}
	if b.Len() == 0 {
		return "（无）\n"
	}
	return b.String()
}

// replannerPrompt 构造复盘器输入。
func (s *Server) replannerPrompt(c *db.Conversation, plan *db.ConversationPlan, digest, sessionID string, round, maxRounds int) string {
	var b strings.Builder
	fmt.Fprintf(&b, "你是计划执行的任务复盘与重规划器（第 %d/%d 轮复盘）。\n", round, maxRounds)
	b.WriteString("请根据「目标 + 已完成步骤的真实结果 + 剩余步骤」，决定下一步怎么走。\n\n")
	b.WriteString("用户目标：\n" + plan.Goal + "\n\n")
	b.WriteString("已完成步骤（最近步骤保留正文，较早步骤只保留标题）：\n")
	b.WriteString(renderPlanExecutedSteps(plan.Steps, planStepPromptKeepFull, planStepPromptResultLimit))
	if blocked := planBlockedStepSummary(plan); blocked != "" {
		b.WriteString("\n阻塞步骤（重试后仍失败，需要你决定处理方式）：\n- " + blocked + "\n")
	}
	b.WriteString("\n剩余步骤（尚未执行，可增删改）：\n")
	b.WriteString(pendingPlanStepsText(plan))
	if digest := strings.TrimSpace(digest); digest != "" {
		b.WriteString("\n前序结论摘要：\n" + planClip(digest, planDigestLimit) + "\n")
	}
	if board := s.factBoardPrompt(c.ID); board != "" {
		b.WriteString("\n会话事实黑板：\n" + planClip(board, 1500) + "\n")
	}
	if pb := s.projectContextPromptBlock(s.conversationProjectKey(c.ID)); pb != "" {
		b.WriteString("\n" + pb)
	}
	if idx := s.planEvidenceIndex(sessionID, plan.Steps); idx != "" {
		b.WriteString("\n真实证据文件清单（引用证据时只能引用这里列出的文件）：\n" + idx)
	}
	b.WriteString(`
输出要求：
1. 只输出一个 JSON 对象，不要解释、不要代码块围栏。
2. 结构：{"decision":"continue|replan|respond","reason":"一句话理由","steps":[{"title":"短标题","task":"给执行器的具体任务"}],"focus":"给最终汇总的补充提示（可选）"}
3. decision 含义：
   - continue：保持现有剩余步骤继续执行；若给出 steps，则用 steps 替换剩余步骤（微调）；
   - replan：根据新发现调整剩余步骤，必须给出 steps（只列尚未执行的步骤，不要重复已完成步骤）；如果认为无需继续，请改用 respond；
   - respond：已完成结果已覆盖目标，或剩余步骤已无必要，直接进入最终汇总。
4. steps 中每步必须自包含目标标识（IP/URL/域名+路径）、范围边界、唯一动作与成功标准；task 末尾单独一行写「完成判据：…」。
5. 发现新线索或新漏洞时，优先安排验证/利用验证步骤；不要机械重复已完成的扫描；最多 ` + strconv.Itoa(planMaxSteps) + ` 个剩余步骤。
6. 全部使用中文；不要编造证据文件或命令输出。
7. 若存在状态为 blocked 的步骤（自动重试/单步超时后仍失败或超时）：优先用 replan 换用可行的替代方法/缩小范围/调整前置依赖；若已无继续价值，用 respond 基于已完成结果提前收尾，最终结论必须把 blocked 步骤列为未完成/未验证项；不要原样重复同一失败动作。
8. 深度验证与阴性判定：候选、连接重置、超时、403/404、空响应或 WAF 拦截不得直接判「不存在/未发现」；应安排复测步骤换传输方式或路径变体（curl 与 python/原始套接字、带与不带 /prod-api 前缀、分号路径、编码/大小写变体），并补齐 Actuator 敏感子端点、未授权业务接口/越权、Swagger 鉴权缺口、默认凭据/验证码绕过、SQLi/命令注入/上传/SSRF 等高价值验证点；每步须能在单步时间预算内完成。
` + "\n\n" + planDeepVerificationGuide)
	return b.String()
}

// replannerDecide 调一次模型做复盘，返回结构化决策。
func (s *Server) replannerDecide(ctx context.Context, ca *agent.ChatAgent, c *db.Conversation, plan *db.ConversationPlan, digest, sessionID string, round, maxRounds int, emit func(db.Activity)) (*replannerDecision, error) {
	prompt := s.replannerPrompt(c, plan, digest, sessionID, round, maxRounds)
	text, err := ca.Chat(ctx, c.AgentKey, fmt.Sprintf("%s-replan-%d", sessionID, round), prompt,
		planReplannerTurns, planReplannerTimeout, false,
		decisionUsageEmit(emit, c.AgentKey, "计划复盘"))
	if err != nil {
		return nil, err
	}
	return parseReplannerDecision(text)
}

// parseReplannerDecision 解析复盘器 JSON（容忍围栏与前后废话）。
func parseReplannerDecision(text string) (*replannerDecision, error) {
	raw := strings.TrimSpace(text)
	if raw == "" {
		return nil, fmt.Errorf("复盘决策为空")
	}
	if strings.HasPrefix(raw, "```") {
		raw = strings.TrimPrefix(raw, "```json")
		raw = strings.TrimPrefix(raw, "```")
		if idx := strings.LastIndex(raw, "```"); idx >= 0 {
			raw = raw[:idx]
		}
		raw = strings.TrimSpace(raw)
	}
	obj := extractJSONObject(raw)
	if obj == "" {
		return nil, fmt.Errorf("复盘决策不是 JSON")
	}
	var d replannerDecision
	if err := json.Unmarshal([]byte(obj), &d); err != nil {
		return nil, fmt.Errorf("复盘决策解析失败：%w", err)
	}
	d.Decision = strings.ToLower(strings.TrimSpace(d.Decision))
	switch d.Decision {
	case "continue", "replan", "respond":
	default:
		return nil, fmt.Errorf("未知复盘决策 %q", d.Decision)
	}
	d.Reason = strings.TrimSpace(d.Reason)
	d.Focus = strings.TrimSpace(d.Focus)
	if len(d.Steps) > 0 {
		d.Steps = normalizePlannedSteps(d.Steps)
	}
	return &d, nil
}

// planStepsFromPlanned 把规划/复盘产出转成落库步骤。
func planStepsFromPlanned(in []plannedStep) []db.PlanStepInput {
	out := make([]db.PlanStepInput, 0, len(in))
	for _, st := range in {
		title := strings.TrimSpace(st.Title)
		task := strings.TrimSpace(st.Task)
		if task == "" {
			continue
		}
		if title == "" {
			title = firstLine(task, 24)
		}
		out = append(out, db.PlanStepInput{Title: title, Task: task})
	}
	return out
}

// capPlanReplacementSteps 限制重规划后的剩余步骤：总步数不超过 planMaxTotalSteps，单次不超过 planMaxSteps。
func capPlanReplacementSteps(plan *db.ConversationPlan, steps []db.PlanStepInput) []db.PlanStepInput {
	if len(steps) == 0 || plan == nil {
		return nil
	}
	completed := 0
	for _, st := range plan.Steps {
		if st.Status == "completed" {
			completed++
		}
	}
	allowed := planMaxTotalSteps - completed
	if allowed <= 0 {
		return nil
	}
	if len(steps) > allowed {
		steps = steps[:allowed]
	}
	if len(steps) > planMaxSteps {
		steps = steps[:planMaxSteps]
	}
	return steps
}

// replannerEventSummary 生成复盘事件的可读摘要。
func replannerEventSummary(round, maxRounds int, dec *replannerDecision) string {
	label := map[string]string{
		"continue": "继续执行",
		"replan":   "调整计划",
		"respond":  "提前收尾",
	}[dec.Decision]
	if label == "" {
		label = dec.Decision
	}
	s := fmt.Sprintf("第 %d/%d 轮复盘：%s", round, maxRounds, label)
	if dec.Reason != "" {
		s += " · " + planClip(dec.Reason, 120)
	}
	return s
}

// planStepTitles 把一组步骤标题拼成一行，用于事件摘要。
func planStepTitles(steps []db.PlanStepInput) string {
	parts := make([]string, 0, len(steps))
	for _, st := range steps {
		parts = append(parts, planClip(st.Title, 24))
	}
	return strings.Join(parts, " / ")
}
