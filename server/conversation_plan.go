package server

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/BBD-YZZ/disposition/agent"
	"github.com/BBD-YZZ/disposition/db"
)

// 计划执行（mode=plan_execute）编排器。
//
// 流程：规划（一次 LLM 调用产出 JSON 步骤）→ 顺序执行（每步一个独立子会话，
// 只带目标与本步任务）→ 汇总（把各步结论整合成一条回答）。
//
// 与单兵执行完全隔离：只有 mode=plan_execute 的会话会进入这里，single 路径不受影响；
// 规划失败或步骤失败时会明确降级/中止，并把原因写回计划，前端可读。

const (
	planMaxSteps    = 6       // 单次计划最多步骤，避免成本失控
	planLanePrefix  = "plan:" // 子步骤事件泳道前缀（Worker 字段承载）
	planResultLimit = 4000    // 单步结果入库截断（字符）
	// 单步轮次上限：agent 未配置上限（0）时按此兜底，避免一步之内无限自我复核
	// （实测出现过单步 295 轮仍在自查的情况）。
	planStepMaxTurns = 40
	// 步骤间共享上下文的摘要总长度上限，防止后序步骤提示词被前序结论撑爆。
	planDigestLimit = 4000
)

// planDeepVerificationGuide 深度验证与阴性判定约束：仅注入计划执行的规划/步骤/复盘提示，不影响单兵。
// 针对真实目标对照测试暴露的问题：单步全端口扫描吃掉大半时长、连接重置/404 直接判阴性、
// 漏掉 Actuator 敏感子端点与未授权业务接口等高价值验证点。
const planDeepVerificationGuide = `深度验证与阴性判定要求（计划执行必须遵守）：
1. 粒度与时耗：每步只做一个可在单步时间预算内完成的可验证动作（建议 5-8 分钟内）；全端口扫描、大字典目录枚举等重扫描必须拆成小范围/分批/低速率定向步骤，禁止把 20 分钟级扫描塞进单步。
2. 高价值验证点（按目标实际入口选择，不要漏项）：Spring Boot Actuator 索引及敏感子端点（env / nacosconfig / nacosdiscovery / sentinel / prometheus / heapdump 等）与分号路径、编码路径绕过；未授权业务接口读写、越权与 IDOR；Swagger/OpenAPI 暴露与接口鉴权缺口；默认/弱口令与验证码绕过；SQL 注入/命令注入/文件上传/SSRF 等可复现注入；明文协议与管理面暴露；BladeX/RuoYi/Blade 等框架已知通杀入口。
3. 阴性判定：探测出现连接重置、超时、403、404、空响应或 WAF 拦截时，不得直接判定「不存在/未发现」；必须至少换一种传输方式或路径变体复测（curl 与 python/原始套接字、带与不带 /prod-api 等前缀、分号路径、大小写/编码变体、调整 UA/速率），并记录两种方式的结果；仍失败才写「未发现/未验证」，同时说明尝试过的命令与响应。
4. 候选与落库：发现候选漏洞必须做最小化复现并调用 report_finding 落库；无法复现的只能写候选/未验证，不得登记为确认漏洞。
5. 留下后续线索：未测端口/入口、被 WAF 拦截的路径、疑似框架与版本必须明确写入结论，供复盘器追加步骤。`

type plannedStep struct {
	Title string `json:"title"`
	Task  string `json:"task"`
}

type plannedDoc struct {
	Goal  string        `json:"goal"`
	Steps []plannedStep `json:"steps"`
}

// planPrompt 要求模型只输出 JSON，便于稳定解析。
func planPrompt(goal string) string {
	return `你是任务的编排规划器。请把用户目标拆成可顺序执行的步骤，用于逐个交给执行器完成。

用户目标：
` + goal + `

` + planDeepVerificationGuide + `

输出要求：
1. 只输出一个 JSON 对象，不要任何解释、不要代码块围栏。
2. 结构：{"goal":"一句话目标","steps":[{"title":"短标题","task":"给执行器的具体任务"}]}
3. 步骤数 1-` + fmt.Sprint(planMaxSteps) + ` 步；每步自成闭环，能单独执行并产出可验证结果，且能在单步时间预算内完成。
4. task 要写清做什么、看什么、产出什么，不要写"同上"或引用其他步骤的细节；每步必须自包含目标标识（IP/URL/域名+路径）与范围边界，禁止写"按上文目标""沿用默认主机"。
5. task 结尾必须单独写一行「完成判据：…」，用一句话说明满足什么就算本步完成（例如"确认 22 端口开放且取到 SSH 版本即完成"），供执行器判断何时收尾。
6. 每步只做一件事；若确认了可复现漏洞，必须要求执行器调用 report_finding 落库，不要等全部步骤结束再写。
7. 规划时必须覆盖上面「高价值验证点」中与目标入口匹配的关键项；重步骤（全端口扫描、大字典枚举）拆成多个小范围步骤，不要把扫描和深度验证合并成一步。`
}

// parsePlan 从模型回复里提取计划（宽松解析，容忍围栏、前后废话与轻微 JSON 缺陷）。
// 对齐竞品 lenient plan：严格 JSON 失败时先尝试提取 "steps" 数组，仍失败则把整段纯文本作为一步。
func parsePlan(text string) (*plannedDoc, error) {
	raw := strings.TrimSpace(text)
	if raw == "" {
		return nil, fmt.Errorf("计划为空")
	}
	// 去掉代码块围栏，避免围栏影响提取。
	if strings.HasPrefix(raw, "```") {
		raw = strings.TrimPrefix(raw, "```json")
		raw = strings.TrimPrefix(raw, "```")
		if idx := strings.LastIndex(raw, "```"); idx >= 0 {
			raw = raw[:idx]
		}
		raw = strings.TrimSpace(raw)
	}
	obj := extractJSONObject(raw)
	if obj != "" {
		var doc plannedDoc
		if err := json.Unmarshal([]byte(obj), &doc); err == nil {
			if steps := normalizePlannedSteps(doc.Steps); len(steps) > 0 {
				doc.Steps = steps
				return &doc, nil
			}
			// JSON 合法但没有可用步骤（空数组/缺 task）：明确失败，不把整段 JSON 当一步。
			return nil, fmt.Errorf("计划为空")
		}
	}
	// 轻微 JSON 缺陷：单独抠出 "steps" 数组再解析。
	if steps := extractPlannedStepsLoose(raw); len(steps) > 0 {
		goal := firstLine(raw, 60)
		if obj != "" {
			var partial struct {
				Goal string `json:"goal"`
			}
			if json.Unmarshal([]byte(obj), &partial) == nil && strings.TrimSpace(partial.Goal) != "" {
				goal = strings.TrimSpace(partial.Goal)
			}
		}
		return &plannedDoc{Goal: goal, Steps: steps}, nil
	}
	// 纯文本兜底：整段内容作为一步执行，至少让编排继续推进而不是直接降级单兵。
	fallback := strings.TrimSpace(raw)
	if fallback == "" {
		return nil, fmt.Errorf("计划为空")
	}
	title := firstLine(fallback, 24)
	return &plannedDoc{Goal: title, Steps: []plannedStep{{Title: title, Task: fallback}}}, nil
}

// normalizePlannedSteps 清洗并截断步骤列表：丢弃空 task、补标题、限制初始步数。
func normalizePlannedSteps(in []plannedStep) []plannedStep {
	out := make([]plannedStep, 0, len(in))
	for _, st := range in {
		st.Title = strings.TrimSpace(st.Title)
		st.Task = strings.TrimSpace(st.Task)
		if st.Task == "" {
			continue
		}
		if st.Title == "" {
			st.Title = firstLine(st.Task, 24)
		}
		out = append(out, st)
		if len(out) >= planMaxSteps {
			break
		}
	}
	return out
}

// extractJSONObject 取文本里第一个完整配对的 JSON 对象（正确跳过字符串内的花括号）。
// 同一条回复里出现多个 JSON 或前后夹带说明时，也只取第一个对象，避免 Unmarshal 报额外字符。
func extractJSONObject(s string) string {
	start := strings.Index(s, "{")
	if start < 0 {
		return ""
	}
	depth, inStr, esc := 0, false, false
	for i := start; i < len(s); i++ {
		c := s[i]
		if inStr {
			switch {
			case esc:
				esc = false
			case c == '\\':
				esc = true
			case c == '"':
				inStr = false
			}
			continue
		}
		switch c {
		case '"':
			inStr = true
		case '{':
			depth++
		case '}':
			depth--
			if depth == 0 {
				return s[start : i+1]
			}
		}
	}
	return ""
}

// extractPlannedStepsLoose 在 JSON 轻微损坏时，按括号配对抠出 "steps" 数组并容错解析。
func extractPlannedStepsLoose(s string) []plannedStep {
	lower := strings.ToLower(s)
	key := `"steps"`
	i := strings.Index(lower, key)
	if i < 0 {
		return nil
	}
	start := strings.Index(s[i:], "[")
	if start < 0 {
		return nil
	}
	start += i
	depth := 0
	for j := start; j < len(s); j++ {
		switch s[j] {
		case '[':
			depth++
		case ']':
			depth--
			if depth == 0 {
				arr := s[start : j+1]
				var objs []plannedStep
				if err := json.Unmarshal([]byte(arr), &objs); err == nil {
					if steps := normalizePlannedSteps(objs); len(steps) > 0 {
						return steps
					}
				}
				var strs []string
				if err := json.Unmarshal([]byte(arr), &strs); err == nil {
					steps := make([]plannedStep, 0, len(strs))
					for _, t := range strs {
						t = strings.TrimSpace(t)
						if t != "" {
							steps = append(steps, plannedStep{Title: firstLine(t, 24), Task: t})
						}
					}
					return normalizePlannedSteps(steps)
				}
				return nil
			}
		}
	}
	return nil
}

// planClip 截断过长文本（按 rune，避免切断多字节字符）。
func planClip(s string, limit int) string {
	r := []rune(s)
	if len(r) <= limit {
		return s
	}
	return string(r[:limit]) + "…"
}

// appendPlanDigest 把一步的结论压成一行写进共享上下文，总长超过 planDigestLimit 就不再追加。
func appendPlanDigest(b *strings.Builder, st db.ConversationPlanStep, text string) {
	one := strings.Join(strings.Fields(text), " ")
	if one == "" {
		one = "（本步未产出文字结论）"
	}
	line := fmt.Sprintf("- 第 %d 步 · %s：%s\n", st.Idx, st.Title, planClip(one, 500))
	if b.Len()+len([]rune(line)) > planDigestLimit {
		return
	}
	b.WriteString(line)
}

// generatePlan 调一次模型产出计划并落库（覆盖该会话旧计划）。
func (s *Server) generatePlan(ctx context.Context, ca *agent.ChatAgent, c *db.Conversation, goal, sessionID string, emit func(db.Activity)) (*db.ConversationPlan, error) {
	// 规划调用计入编排预算与会话 token 统计（只落不看正文的 decision_usage 行）。
	text, err := ca.Chat(ctx, c.AgentKey, sessionID+"-planner", planPrompt(goal), 2, 3*time.Minute, false,
		decisionUsageEmit(emit, c.AgentKey, "规划计划"))
	if err != nil {
		return nil, err
	}
	doc, err := parsePlan(text)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(doc.Goal) == "" {
		doc.Goal = firstLine(goal, 80)
	}
	inputs := make([]db.PlanStepInput, 0, len(doc.Steps))
	for _, st := range doc.Steps {
		inputs = append(inputs, db.PlanStepInput{Title: st.Title, Task: st.Task})
	}
	plan, err := s.m.pg.ReplacePlan(c.ID, doc.Goal, inputs)
	if err != nil {
		return nil, err
	}
	maxIter := s.planLoopMaxIterations()
	if err := s.m.pg.SetPlanMaxIterations(plan.ID, maxIter); err != nil {
		log.Printf("[conv %d] 记录计划重规划上限失败: %v", c.ID, err)
	}
	plan.MaxIterations = maxIter
	return plan, nil
}

// runPlanExecute 是 plan_execute 的入口：规划 → 顺序执行 → 汇总。
// 规划失败时降级为单兵执行（返回单兵执行的错误），保证用户总能得到答复。
func (s *Server) runPlanExecute(ctx context.Context, c *db.Conversation, ca *agent.ChatAgent, msg, sessionID string, maxTurns int, maxDuration time.Duration, webSearch bool, emit func(db.Activity)) error {
	plan, err := s.generatePlan(ctx, ca, c, msg, sessionID, emit)
	if err != nil {
		if ctx.Err() != nil {
			return err
		}
		emit(db.Activity{Worker: c.AgentKey, Kind: "text",
			Summary: "（规划失败，已降级为单兵执行：" + planClip(err.Error(), 160) + "）"})
		_, ferr := ca.Chat(ctx, c.AgentKey, sessionID, msg, maxTurns, maxDuration, webSearch, emit)
		return ferr
	}
	emit(db.Activity{Worker: c.AgentKey, Kind: "text",
		Summary: fmt.Sprintf("执行计划：共 %d 步 · %s", len(plan.Steps), planClip(plan.Goal, 60))})
	return s.runPlanSteps(ctx, c, ca, plan, sessionID, maxTurns, maxDuration, webSearch, emit)
}

// runPlanStepsLinear 是关闭重规划时的线性执行路径（与升级前行为一致）：顺序跑完待执行步骤后汇总。
func (s *Server) runPlanStepsLinear(ctx context.Context, c *db.Conversation, ca *agent.ChatAgent, plan *db.ConversationPlan, sessionID string, maxTurns int, maxDuration time.Duration, webSearch bool, emit func(db.Activity)) error {
	// 总时长预算：单步上限 × 待执行步数（至少 10 分钟），硬上限 3 小时。
	// 之前固定按「单步上限 × 2」算，真实渗透计划有 5-6 步、每步动辄二十分钟，
	// 跑完前几步就整轮超时，后续步骤永远轮不到。
	var deadline time.Time
	if maxDuration > 0 {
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
		deadline = time.Now().Add(total)
	}
	ran := 0
	// 步骤间共享上下文：把已完成步骤的结论摘要带进下一步，避免后序步骤重复扫描同一目标。
	// 重跑场景下已完成的步骤不会再执行，所以先把它们已有的结论放进摘要。
	var digest strings.Builder
	for _, st := range plan.Steps {
		if st.Status == "completed" && strings.TrimSpace(st.Result) != "" {
			appendPlanDigest(&digest, st, st.Result)
		}
	}
	for i := range plan.Steps {
		st := plan.Steps[i]
		if st.Status == "completed" {
			continue
		}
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
		lane := fmt.Sprintf("%s%d", planLanePrefix, st.Idx)
		emit(db.Activity{Worker: lane, Kind: "text",
			Summary: fmt.Sprintf("第 %d/%d 步 · %s", st.Idx, len(plan.Steps), st.Title)})
		_ = s.m.pg.SetPlanStepStatus(st.ID, "running", "", "")
		// 单步轮次上限：agent 没配上限时兜底 40 轮，否则一步会无限自查。
		stepTurns := maxTurns
		if stepTurns <= 0 || stepTurns > planStepMaxTurns {
			stepTurns = planStepMaxTurns
		}
		prior := "（无，这是第一步）"
		if digest.Len() > 0 {
			prior = digest.String()
		}
		task := planStepPrompt(plan.Goal, st, len(plan.Steps), prior)
		if pb := s.projectContextPromptBlock(s.conversationProjectKey(c.ID)); pb != "" {
			task = pb + "\n\n" + task
		}
		laneEmit := func(r db.Activity) {
			r.Worker = lane
			emit(r)
		}
		// 编排内 HITL：步骤上下文带绑定任务与「计划步骤 N」执行方，审批记录归属任务、卡片进主泳道。
		stepCtx := s.orchestrationInterceptContext(ctx, c, fmt.Sprintf("计划步骤 %d", st.Idx), emit)
		// 单步时间预算：超时立即收口为 blocked（不再重试），继续后续步骤。
		var stepDeadline time.Time
		if !deadline.IsZero() {
			stepDeadline = deadline
		}
		stepBudget := s.planStepBudget(maxDuration, stepDeadline)
		stepRunCtx, stepCancel := context.WithTimeout(stepCtx, stepBudget)
		// 步骤级失败策略：失败先重试（默认 1 次）；仍失败标记 blocked 并继续后续步骤，收尾按部分交付处理。
		maxStepRetries := s.planStepRetryCount()
		var text string
		var err error
		stepTimedOut := false
		for attempt := 0; attempt <= maxStepRetries; attempt++ {
			prompt := task
			if attempt > 0 {
				emit(db.Activity{Worker: lane, Kind: "text", IsError: true,
					Summary: fmt.Sprintf("第 %d 步执行失败，重试 %d/%d：%s", st.Idx, attempt, maxStepRetries, planClip(err.Error(), 120))})
				prompt += fmt.Sprintf("\n\n注意：上一次尝试执行失败（%s）。请重新完成本步骤，避免重复无效调用，并给出可复核证据。", planClip(err.Error(), 200))
			}
			text, err = ca.Chat(stepRunCtx, c.AgentKey, fmt.Sprintf("%s-s%d", sessionID, st.Idx), prompt,
				stepTurns, maxDuration, webSearch, laneEmit)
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
					Summary: fmt.Sprintf("第 %d 步执行超时（单步预算 %s），已标记 blocked，继续执行后续步骤", st.Idx, stepBudget.Round(time.Second))})
			} else {
				_ = s.m.pg.SetPlanStepStatus(st.ID, "blocked", planClip(text, planResultLimit), planClip(err.Error(), 500))
				emit(db.Activity{Worker: lane, Kind: "text", IsError: true,
					Summary: fmt.Sprintf("第 %d 步重试 %d 次后仍失败，已标记 blocked，继续执行后续步骤：%s", st.Idx, maxStepRetries, planClip(err.Error(), 140))})
			}
		} else {
			ran++
			_ = s.m.pg.SetPlanStepStatus(st.ID, "completed", planClip(text, planResultLimit), "")
			s.addPlanStepGraphNode(c.ID, st, text)
			s.recordOrchestrationEvidenceFiles(c.ID, "plan_step", fmt.Sprintf("step-%d", st.Idx), fmt.Sprintf("%s-s%d", sessionID, st.Idx))
			appendPlanDigest(&digest, st, text)
		}
		// 每步完成后更新工作记录：已完成 / 证据指针 / 待办，压缩或重跑时可直接还原状态。
		s.recordOrchestrationCheckpoint(c, s.planCheckpoint(c, plan, plan.Goal))
	}
	if fresh, ferr := s.m.pg.GetPlan(c.ID); ferr == nil && fresh != nil {
		plan = fresh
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

// planNoRunOutcome 判断「本轮没有任何步骤可执行」时的收敛动作：
// 空计划/无已完成步骤 → failed（不能永远停在 running）；有已完成步骤
// （例如汇总失败后重跑）→ 允许重跑汇总，最终收敛为 completed。
func planNoRunOutcome(plan *db.ConversationPlan) (summarize bool, reason string) {
	if plan == nil || len(plan.Steps) == 0 {
		return false, "计划没有可执行步骤"
	}
	completed := 0
	for _, st := range plan.Steps {
		if st.Status == "completed" {
			completed++
		}
	}
	if completed > 0 {
		return true, ""
	}
	return false, "计划没有可执行步骤"
}

// finishPlanWhenNothingRan 统一收敛 ran==0 出口，避免重跑/无 pending 时计划永久卡 running。
func (s *Server) finishPlanWhenNothingRan(ctx context.Context, c *db.Conversation, ca *agent.ChatAgent, plan *db.ConversationPlan, sessionID string, maxTurns int, maxDuration time.Duration, webSearch bool, emit func(db.Activity)) error {
	shouldSummarize, reason := planNoRunOutcome(plan)
	if !shouldSummarize {
		_ = s.m.pg.SetPlanStatus(plan.ID, "failed", reason)
		return fmt.Errorf("%s", reason)
	}
	_ = s.m.pg.SetPlanStatus(plan.ID, "completed", "")
	return s.summarizePlan(ctx, c, ca, plan, sessionID, maxTurns, maxDuration, webSearch, emit, false)
}

// planEvidenceIndex 列出各步骤工作目录里真实存在的证据文件，供汇总阶段只引用真实证据。
// 每步最多列 8 个文件，跳过 uploads 目录，避免提示词被无关文件撑大。
func (s *Server) planEvidenceIndex(sessionID string, steps []db.ConversationPlanStep) string {
	if s == nil || s.m == nil || s.m.dir == "" || sessionID == "" {
		return ""
	}
	const perStep = 8
	var b strings.Builder
	for _, st := range steps {
		root := filepath.Join(s.m.dir, "sessions", fmt.Sprintf("%s-s%d", sessionID, st.Idx))
		var files []string
		_ = filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
			if err != nil || d == nil {
				return nil
			}
			if d.IsDir() {
				if d.Name() == "uploads" {
					return filepath.SkipDir
				}
				return nil
			}
			rel, rerr := filepath.Rel(root, path)
			if rerr != nil || strings.HasPrefix(rel, "..") {
				return nil
			}
			if len(files) < perStep {
				files = append(files, filepath.ToSlash(rel))
			}
			return nil
		})
		if len(files) == 0 {
			continue
		}
		b.WriteString(fmt.Sprintf("第 %d 步（目录 sessions/%s-s%d）：\n", st.Idx, sessionID, st.Idx))
		for _, f := range files {
			b.WriteString("  - " + f + "\n")
		}
	}
	return b.String()
}

// summarizePlan 把各步骤结论汇总成一条面向用户的回答（走主泳道）。
// allowPartial=true 用于「达到重规划上限提前汇总」：允许仍有 pending 步骤，
// 但证据与空答复校验仍与正常收尾一致。
func (s *Server) summarizePlan(ctx context.Context, c *db.Conversation, ca *agent.ChatAgent, plan *db.ConversationPlan, sessionID string, maxTurns int, maxDuration time.Duration, webSearch bool, emit func(db.Activity), allowPartial bool) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	fresh, err := s.m.pg.GetPlan(c.ID)
	if err == nil && fresh != nil {
		plan = fresh
	}
	var b strings.Builder
	b.WriteString("目标：" + plan.Goal + "\n\n各步骤执行结果：\n")
	for _, st := range plan.Steps {
		b.WriteString(fmt.Sprintf("\n## 第 %d 步 · %s（%s）\n", st.Idx, st.Title, st.Status))
		if st.Result != "" {
			b.WriteString(st.Result + "\n")
		}
		if st.Error != "" {
			b.WriteString("错误：" + st.Error + "\n")
		}
	}
	if idx := s.orchestrationEvidenceIndex(c.ID); idx != "" {
		b.WriteString("\n已登记证据清单（只能引用这里列出的文件）：\n" + idx)
	} else if idx := s.planEvidenceIndex(sessionID, plan.Steps); idx != "" {
		b.WriteString("\n可用证据文件清单（只能引用这里列出的文件，路径相对各步骤工作目录）：\n" + idx)
	}
	b.WriteString("\n要求：基于以上步骤结果，给用户一份整合后的结论；保留关键证据与未完成项，不要逐字复述步骤日志。")
	b.WriteString("\n硬性要求：每条结论/漏洞都必须标明证据文件（必须来自上面的清单），清单里没有的一律写成【未验证】并说明缺什么证据；不要编造文件路径或命令输出。")
	b.WriteString("\n标注为 blocked 或未完成的步骤必须明确列入「未完成项」并说明失败原因，不得写成已完成或已验证。")
	emit(db.Activity{Worker: c.AgentKey, Kind: "text", Summary: "汇总各步骤结果…"})
	buffered := newBufferedResultEmit(emit)
	summaryText, ferr := ca.Chat(ctx, c.AgentKey, sessionID+"-summary", b.String(), maxTurns, maxDuration, webSearch, buffered.Emit)
	if ferr != nil {
		buffered.Flush(nil)
		if ctx.Err() != nil {
			_ = s.m.pg.SetPlanStatus(plan.ID, "stopped", "汇总阶段已停止")
			return ferr
		}
		_ = s.m.pg.SetPlanStatus(plan.ID, "failed", "汇总失败："+planClip(ferr.Error(), 200))
		return ferr
	}
	// 与专家协作共用 Finalization Gate：汇总候选必须通过代码级校验才允许交付。
	decision := s.decidePlanFinalization(c, plan, summaryText, allowPartial)
	emitFinalizationDecision(emit, c, decision)
	if !decision.Finalizable {
		buffered.Flush(nil)
		_ = s.m.pg.SetPlanStatus(plan.ID, "failed", "最终交付未通过校验："+decision.missingText())
		emit(db.Activity{Worker: c.AgentKey, Kind: "text", IsError: true,
			Summary: "最终交付未通过校验：" + decision.missingText() + "（以下为未验证候选）", Detail: summaryText})
		return fmt.Errorf("最终交付未通过校验：%s", decision.missingText())
	}
	buffered.Flush(func(s string) string { return annotateInvalidCitations(s, decision.InvalidCitations) })
	// 计划执行的最终结论写入事实黑板，后续轮次（含压缩后）仍能引用；之前只有专家协作写了。
	s.recordAutoFact(c.ID, autoFactExcerpt(summaryText, 240))
	// 收尾时刷新工作记录，反映最终步骤状态（全部完成 / 提前汇总时的待办）。
	s.recordOrchestrationCheckpoint(c, s.planCheckpoint(c, plan, plan.Goal))
	return nil
}

// pgConversationPlan 读取会话当前计划（含步骤），无计划返回 plan=null。
func (s *Server) pgConversationPlan(w http.ResponseWriter, r *http.Request) {
	pg, c, ok := s.convByID(w, r)
	if !ok {
		return
	}
	plan, err := pg.GetPlan(c.ID)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"plan": plan})
}

// pgRetryConversationPlan 从第一个未完成的步骤重跑（已完成的步骤保留结果）。
// 复用会话忙碌标记，避免与正在进行的对话轮冲突。
func (s *Server) pgRetryConversationPlan(w http.ResponseWriter, r *http.Request) {
	pg, c, ok := s.convByID(w, r)
	if !ok {
		return
	}
	plan, err := pg.GetPlan(c.ID)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if plan == nil {
		writeErr(w, 404, "该会话没有可重跑的计划")
		return
	}
	// 计划重跑接口：若计划为空则没有可重跑内容，直接拒绝，避免把状态置 running 后立即悬空。
	if len(plan.Steps) == 0 {
		writeErr(w, 409, "计划没有可执行步骤")
		return
	}
	if plan.Status == "running" {
		writeErr(w, 409, "计划正在执行中")
		return
	}
	busyKey := s.convBusyKey(c.ID)
	s.chatMu.Lock()
	if s.chatBusy[busyKey] || s.conversationDeleting[busyKey] {
		s.chatMu.Unlock()
		writeErr(w, 409, "该会话正在处理，请稍候")
		return
	}
	s.chatBusy[busyKey] = true
	s.chatMu.Unlock()
	for _, st := range plan.Steps {
		if st.Status != "completed" {
			_ = pg.SetPlanStepStatus(st.ID, "pending", "", "")
		}
	}
	if err := pg.SetPlanStatus(plan.ID, "running", ""); err != nil {
		log.Printf("[conv %d] retry plan: %v", c.ID, err)
	}
	s.resumeConversationPlan(c, plan, busyKey)
	writeJSON(w, 202, map[string]any{"status": "accepted"})
}

// resumeConversationPlan 在后台从待执行步骤继续跑，结束（成功/失败/停止）后清理忙碌标记。
func (s *Server) resumeConversationPlan(c *db.Conversation, plan *db.ConversationPlan, busyKey string) {
	ctx, cancel := s.conversationRunContext(c.ID, busyKey)
	// 重跑同样沿用绑定任务的写入工具与活动镜像，避免重跑时产出落在会话里。
	ctx, boundExpID := s.withBoundTaskTools(ctx, c)
	ctx = s.withProjectFacts(ctx, c)
	ctx = s.withVulnIntel(ctx, c)
	if !s.goBackground(func() {
		defer func() {
			cancel(agent.AbortChatTurnFinished)
			s.chatMu.Lock()
			delete(s.chatBusy, busyKey)
			delete(s.chatCancel, busyKey)
			s.chatMu.Unlock()
		}()
		ca := s.resolveChatAgent(c)
		if ca == nil {
			_ = s.m.pg.SetPlanStatus(plan.ID, "failed", s.chatUnavailableReason())
			return
		}
		emit := s.conversationEmit(c, boundExpID)
		// 重跑同样套编排 token 预算：规划/复盘/步骤调用的用量口径与首次运行一致。
		emit, usage := budgetedEmitWithUsage(emit, orchestrationTokenBudget, func(err error) { cancel(err) })
		runStart := time.Now()
		// 重跑沿用编排内 HITL 上下文：审批记录同样归属绑定任务、请求卡片进主泳道。
		runCtx := s.orchestrationInterceptContext(ctx, c, "编排任务（重跑）", emit)
		maxTurns := s.agentMaxTurns(c.AgentKey)
		maxDuration := time.Duration(s.agentRunSeconds(c.AgentKey)) * time.Second
		webSearch := false
		if a, err := s.m.pg.GetAgentByKey(c.AgentKey); err == nil && a != nil {
			webSearch = a.WebSearch
		}
		if err := s.runPlanSteps(runCtx, c, ca, plan, busyKey, maxTurns, maxDuration, webSearch, emit); err != nil {
			log.Printf("[conv %d] retry plan failed: %v", c.ID, err)
		}
		log.Printf("[conv %d] 计划重跑结束 tokens≈%d/%d", c.ID, usage(), orchestrationTokenBudget)
		s.emitOrchestrationApprovalSummary(c, emit, runStart)
		_ = s.m.pg.TouchConversation(c.ID)
	}) {
		cancel(agent.AbortShutdown)
		s.chatMu.Lock()
		delete(s.chatBusy, busyKey)
		delete(s.chatCancel, busyKey)
		s.chatMu.Unlock()
		_ = s.m.pg.SetPlanStatus(plan.ID, "failed", "服务繁忙，重跑未启动")
	}
}
