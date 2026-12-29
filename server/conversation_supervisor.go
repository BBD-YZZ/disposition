package server

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/BBD-YZZ/disposition/agent"
	"github.com/BBD-YZZ/disposition/db"
)

// 专家协作（mode=supervisor）编排器。
//
// 主管（控制器）每轮只做一个决定：自己给最终答复、亲自执行、或派给子角色。
// 子角色来自 orchestration_roles（内置 + 自定义），复用 ChatAgent 执行；事件泳道 sub:<role>:<n>。
// 派发必须携带交接包（目标/范围/成功标准），缺失会被要求重写；子角色可按角色限制工具与轮次。
// 交付前经过 Finalization Gate 校验，未通过则补一轮验证或拒绝作为终态交付。
// 派发次数有硬上限，避免无限委派与成本失控。

const (
	supervisorMaxDelegations = 4 // 单轮最多派发次数
	supervisorMaxParallel    = 3 // 一条决定里最多并行几个子任务
	supervisorRoleLimit      = 3000
	supervisorLanePrefix     = "sub:"
)

// supervisorFreshDeniedTools 专家协作「从零模式」禁止读取跨任务历史成果的工具：
// 历史任务漏洞/过程、跨任务漏洞检索。项目事实与工作区已通过隔离 project key 与独立目录隔离。
var supervisorFreshDeniedTools = []string{
	"list_tasks",
	"list_task_findings",
	"get_task_node_detail",
	"get_task_graph",
	"list_task_worker_traces",
	"get_task_worker_trace",
	"search_task_worker_traces",
	"search_findings",
}

// supervisorFreshContext 判断会话是否启用专家协作从零模式（仅 supervisor 生效）。
func supervisorFreshContext(c *db.Conversation) bool {
	return c != nil && c.Mode == db.ConversationModeSupervisor && c.FreshContext
}

const supervisorFreshHint = `

从零模式（已开启，高于常规复用约定）：
- 本会话使用独立项目工作区与项目事实空间，不得读取或复用历史项目报告、历史产物与历史任务 findings；跨任务读取工具已禁用。
- 面向全面渗透测试等目标，必须先派发本轮侦察/验证（recon/verify 或 direct）再收尾，不能仅凭模型记忆或旧结论直接 final。
- final 只能基于本轮真实工具输出/子任务证据；未在本轮验证的结论一律标注【未验证】；确认漏洞要求落到当前绑定任务（report_finding）。`

// supervisorRunDeadline 给一轮协作设总墙钟上限：单次子任务上限 × (最多派发次数+1)，
// 下限 10 分钟、上限 3 小时；maxDuration<=0 时不额外限制。
func supervisorRunDeadline(maxDuration time.Duration) time.Time {
	if maxDuration <= 0 {
		return time.Time{}
	}
	total := maxDuration * time.Duration(supervisorMaxDelegations+1)
	if total < 10*time.Minute {
		total = 10 * time.Minute
	}
	if total > 3*time.Hour {
		total = 3 * time.Hour
	}
	return time.Now().Add(total)
}

// supervisorTaskFingerprint 对「角色 + 规范化任务文本」生成去重指纹；空白折叠、大小写归一。
func supervisorTaskFingerprint(role, task string) string {
	return normalizeRoleKey(role) + "\x00" + strings.ToLower(strings.Join(strings.Fields(task), " "))
}

// recordCompletedSubTasks 把成功完成的子任务加入去重集合，避免同一轮重复派发完全相同的工作。
func recordCompletedSubTasks(completed map[string]bool, results []supervisorSubResult) {
	for _, r := range results {
		if r.Err == nil {
			completed[supervisorTaskFingerprint(r.Role, r.Task)] = true
		}
	}
}

// supervisorTask 是派发交接包：task 之外强制包含 target / scope / success_criteria。
type supervisorTask struct {
	Role             string `json:"role"`
	Task             string `json:"task"`
	Target           string `json:"target"`
	Scope            string `json:"scope"`
	SuccessCriteria  string `json:"success_criteria"`
	KnownFacts       string `json:"known_facts,omitempty"`
	Forbidden        string `json:"forbidden,omitempty"`
	EvidenceRequired bool   `json:"evidence_required,omitempty"`
}

// supervisorAction 是主管的一次结构化决定。
type supervisorAction struct {
	Action           string           `json:"action"` // delegate | direct | final
	Role             string           `json:"role"`
	Task             string           `json:"task"`
	Tasks            []supervisorTask `json:"tasks"`
	Answer           string           `json:"answer"`
	Target           string           `json:"target"`
	Scope            string           `json:"scope"`
	SuccessCriteria  string           `json:"success_criteria"`
	KnownFacts       string           `json:"known_facts"`
	Forbidden        string           `json:"forbidden"`
	EvidenceRequired bool             `json:"evidence_required"`
}

// supervisorParallelHint 只在会话开启并行派发时追加，避免默认行为被改变。
const supervisorParallelHint = `

并行派发（已开启）：
- 多个子任务互不依赖时，可以一次派出 2~3 个（放在 tasks 数组里）。
- 每个 task 仍必须带完整交接包；有先后依赖（后一步要用前一步结果）的任务必须分成不同轮次。
- 单轮派发总次数上限 4 次，超出的部分会被系统丢弃。`

// supervisorControllerPrompt 根据当前可用角色动态生成主管提示词与交接包契约。
func supervisorControllerPrompt(roles map[string]orchestrationRole) string {
	var b strings.Builder
	b.WriteString("你是「专家协作」的主管（supervisor）。你可以自己给最终答复、亲自执行，或把子任务派给子角色。\n\n")
	b.WriteString("可用角色：\n")
	order := []string{"recon", "verify", "exploit", "summary"}
	seen := map[string]bool{}
	for _, k := range order {
		if r, ok := roles[k]; ok {
			b.WriteString(fmt.Sprintf("- %s（%s）：%s\n", k, r.Label, firstLine(r.Description, 60)))
			seen[k] = true
		}
	}
	custom := make([]string, 0)
	for k := range roles {
		if !seen[k] {
			custom = append(custom, k)
		}
	}
	for i := 0; i < len(custom); i++ {
		for j := i + 1; j < len(custom); j++ {
			if custom[j] < custom[i] {
				custom[i], custom[j] = custom[j], custom[i]
			}
		}
	}
	for _, k := range custom {
		r := roles[k]
		label := r.Label
		if label == "" {
			label = k
		}
		b.WriteString(fmt.Sprintf("- %s（%s）：%s\n", k, label, firstLine(r.Description, 60)))
	}
	b.WriteString(`
每一轮你只能输出一个 JSON 对象，不要任何解释、不要代码块围栏：
1. 派发：{"action":"delegate","tasks":[{"role":"recon|verify|exploit|summary|自定义角色","task":"给子角色的自包含任务","target":"目标 IP/URL/域名+路径","scope":"允许测试的范围边界","success_criteria":"满足什么算本步完成","known_facts":"已知事实摘要（可选）","forbidden":"禁止事项（可选）","evidence_required":true}]}
   （单个任务也可写成 {"action":"delegate","role":"...","task":"...","target":"...","scope":"...","success_criteria":"..."}）
2. 亲自执行：{"action":"direct","task":"要你亲自完成的补充动作","target":"...","scope":"...","success_criteria":"..."}
3. 收尾：{"action":"final","answer":"给用户的最终答复（Markdown）"}

规则：
- 简单问题直接 final，不要为派发而派发。
- 交接包强制：delegate / direct 必须显式写 target、scope、success_criteria；缺失会被系统拒绝并要求重写。
- 子角色看不到对话历史，task 必须自包含：写清目标、要检查什么、产出什么；已知事实放 known_facts，禁止重复已完成的扫描。
- 角色与任务匹配：只差验证的交给 verify，不要交给 recon 从头侦察；影响验证交给 exploit；简单查询你自己 final。
- direct 仅用于没有合适角色或需要主管亲自补一条证据的场景，不要用它替代所有派发。
- 同一任务不要重复派发；已有结论足够时立即 final。
- final 必须基于已有事实作答，保留关键证据与未决项；确认了可复现漏洞时要求子角色调用 report_finding 落库。`)
	return b.String()
}

const supervisorDirectPrompt = `你是「专家协作」的主管，正在亲自执行一个补充动作。
请直接使用可用工具完成本轮任务，给出可复现的证据（命令输出/请求响应/文件路径）；不要转交他人，也不要输出 JSON。
完成后用 3-6 行说明：做了什么、关键结论、证据与仍不确定的部分。`

const supervisorFinalPrompt = `你是「专家协作」的主管。子角色已经完成若干派发任务，现在需要你收尾。
请直接输出给用户的最终答复（Markdown），不要再输出 JSON，也不要再派发任务。
保留关键证据（命令/路径/引用）与未决事项；结论要能独立阅读；没有证据支撑的结论必须写成【未验证】。`

// parseSupervisorAction 解析主管输出（内置角色校验，便于单测/兼容旧调用）。
func parseSupervisorAction(text string) (*supervisorAction, error) {
	return parseSupervisorActionWithRoles(text, func(role string) bool {
		_, ok := builtinOrchestrationRoles()[normalizeRoleKey(role)]
		return ok
	})
}

// validateSupervisorTask 校验交接包完整性：目标 / 范围 / 成功标准缺一不可。
func validateSupervisorTask(t *supervisorTask) error {
	missing := make([]string, 0, 3)
	if strings.TrimSpace(t.Target) == "" {
		missing = append(missing, "target")
	}
	if strings.TrimSpace(t.Scope) == "" {
		missing = append(missing, "scope")
	}
	if strings.TrimSpace(t.SuccessCriteria) == "" {
		missing = append(missing, "success_criteria")
	}
	if len(missing) > 0 {
		return fmt.Errorf("交接包不完整，缺少 %s", strings.Join(missing, " / "))
	}
	return nil
}

// sanitizeSupervisorOutput 清理模型输出里的 BOM、零宽字符和不换行空格。
func sanitizeSupervisorOutput(s string) string {
	s = strings.Map(func(r rune) rune {
		switch r {
		case '\ufeff', '\u200b', '\u200c', '\u200d', '\u2060':
			return -1
		case '\u00a0':
			return ' '
		}
		return r
	}, s)
	return strings.TrimSpace(s)
}

// repairLatin1Mojibake 尝试恢复「UTF-8 被按 Latin-1 解读」产生的乱码输出：
// 仅当所有字符都落在 Latin-1 且还原后的字节是合法 UTF-8 时生效，否则返回空串。
func repairLatin1Mojibake(s string) string {
	if s == "" {
		return ""
	}
	buf := make([]byte, 0, len(s))
	for _, r := range s {
		if r > 0xff {
			return ""
		}
		buf = append(buf, byte(r))
	}
	if !utf8.Valid(buf) {
		return ""
	}
	return string(buf)
}

// balancedJSONObjectAt 从 s[start] 的 '{' 开始找到配对 '}'，正确跳过字符串和转义。
func balancedJSONObjectAt(s string, start int) string {
	if start < 0 || start >= len(s) || s[start] != '{' {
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

// supervisorJSONCandidates 收集文本中所有完整配对 JSON 对象（跳过代码块围栏与前后说明），
// 修复旧实现只取第一个对象、多个对象或夹带尾随字符时直接解析失败的问题。
func supervisorJSONCandidates(s string) []string {
	out := make([]string, 0, 2)
	seen := map[string]bool{}
	for i := 0; i < len(s); i++ {
		if s[i] != '{' {
			continue
		}
		obj := balancedJSONObjectAt(s, i)
		if obj == "" {
			continue
		}
		if !seen[obj] {
			seen[obj] = true
			out = append(out, obj)
		}
		i += len(obj) - 1
	}
	return out
}

// repairLooseSupervisorJSON 对轻微损坏的 JSON 做保守修复：
// 转义字符串内裸换行/制表符/控制字符，去掉 } / ] 前多余的尾逗号。
func repairLooseSupervisorJSON(s string) string {
	var b strings.Builder
	b.Grow(len(s) + 16)
	inStr, esc := false, false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if inStr {
			if esc {
				b.WriteByte(c)
				esc = false
				continue
			}
			switch c {
			case '\\':
				b.WriteByte(c)
				esc = true
			case '"':
				b.WriteByte(c)
				inStr = false
			case '\n':
				b.WriteString(`\n`)
			case '\r':
				// 丢弃 CR，换行由 \n 表达
			case '\t':
				b.WriteString(`\t`)
			default:
				if c < 0x20 {
					fmt.Fprintf(&b, `\u%04x`, c)
				} else {
					b.WriteByte(c)
				}
			}
			continue
		}
		if c == '"' {
			inStr = true
			b.WriteByte(c)
			continue
		}
		if c == '}' || c == ']' {
			cur := strings.TrimRight(b.String(), " \t\r\n")
			if strings.HasSuffix(cur, ",") {
				b.Reset()
				b.WriteString(strings.TrimSuffix(cur, ","))
			}
		}
		b.WriteByte(c)
	}
	return b.String()
}

// decodeSupervisorAction 解码并校验单个 JSON 对象（动作、角色、交接包）。
func decodeSupervisorAction(cand string, roleExists func(string) bool) (*supervisorAction, error) {
	var a supervisorAction
	if err := json.Unmarshal([]byte(cand), &a); err != nil {
		return nil, fmt.Errorf("编排指令解析失败：%w", err)
	}
	a.Action = strings.ToLower(strings.TrimSpace(a.Action))
	switch a.Action {
	case "final":
		if strings.TrimSpace(a.Answer) == "" {
			return nil, fmt.Errorf("final 缺少 answer")
		}
	case "direct":
		if strings.TrimSpace(a.Task) == "" {
			return nil, fmt.Errorf("direct 缺少 task")
		}
		packet := supervisorTask{Task: strings.TrimSpace(a.Task), Target: strings.TrimSpace(a.Target),
			Scope: strings.TrimSpace(a.Scope), SuccessCriteria: strings.TrimSpace(a.SuccessCriteria),
			KnownFacts: strings.TrimSpace(a.KnownFacts), Forbidden: strings.TrimSpace(a.Forbidden),
			EvidenceRequired: a.EvidenceRequired}
		if err := validateSupervisorTask(&packet); err != nil {
			return nil, fmt.Errorf("direct %w", err)
		}
		a.Task, a.Target, a.Scope, a.SuccessCriteria = packet.Task, packet.Target, packet.Scope, packet.SuccessCriteria
		a.KnownFacts, a.Forbidden = packet.KnownFacts, packet.Forbidden
	case "delegate":
		// 归一化：单条 {role,task,...} 与批量 {tasks:[...]} 两种写法都接受。
		if len(a.Tasks) == 0 && strings.TrimSpace(a.Role) != "" {
			a.Tasks = []supervisorTask{{
				Role: a.Role, Task: a.Task, Target: a.Target, Scope: a.Scope, SuccessCriteria: a.SuccessCriteria,
				KnownFacts: a.KnownFacts, Forbidden: a.Forbidden, EvidenceRequired: a.EvidenceRequired,
			}}
		}
		valid := make([]supervisorTask, 0, len(a.Tasks))
		for _, t := range a.Tasks {
			t.Role = normalizeRoleKey(t.Role)
			if t.Role == "" {
				return nil, fmt.Errorf("delegate 缺少 role")
			}
			if roleExists != nil && !roleExists(t.Role) {
				return nil, fmt.Errorf("未知角色 %q", t.Role)
			}
			if strings.TrimSpace(t.Task) == "" {
				return nil, fmt.Errorf("delegate 缺少 task")
			}
			t.Task = strings.TrimSpace(t.Task)
			t.Target = strings.TrimSpace(t.Target)
			t.Scope = strings.TrimSpace(t.Scope)
			t.SuccessCriteria = strings.TrimSpace(t.SuccessCriteria)
			t.KnownFacts = strings.TrimSpace(t.KnownFacts)
			t.Forbidden = strings.TrimSpace(t.Forbidden)
			if err := validateSupervisorTask(&t); err != nil {
				return nil, fmt.Errorf("派发 %s 的%s", t.Role, err.Error())
			}
			if len(valid) >= supervisorMaxParallel {
				continue // 超出并行上限的条目直接丢弃，不报错
			}
			valid = append(valid, t)
		}
		if len(valid) == 0 {
			return nil, fmt.Errorf("delegate 缺少 task")
		}
		a.Tasks = valid
	default:
		return nil, fmt.Errorf("未知 action %q", a.Action)
	}
	return &a, nil
}

// parseSupervisorActionWithRoles 解析主管输出并校验角色与交接包（容忍围栏、前后说明、
// 多 JSON 对象、轻微转义缺陷与 UTF-8/Latin-1 乱码）。
func parseSupervisorActionWithRoles(text string, roleExists func(string) bool) (*supervisorAction, error) {
	raw := sanitizeSupervisorOutput(text)
	if raw == "" {
		return nil, fmt.Errorf("编排指令为空")
	}
	tryParse := func(src string) (*supervisorAction, error) {
		cands := supervisorJSONCandidates(src)
		if len(cands) == 0 {
			return nil, fmt.Errorf("编排指令不是 JSON（未找到 {} 对象）")
		}
		var lastErr error
		for _, cand := range cands {
			a, err := decodeSupervisorAction(cand, roleExists)
			if err == nil {
				return a, nil
			}
			lastErr = err
			if fixed := repairLooseSupervisorJSON(cand); fixed != cand {
				if a2, err2 := decodeSupervisorAction(fixed, roleExists); err2 == nil {
					return a2, nil
				}
			}
		}
		return nil, lastErr
	}
	// 先尝试修复 Latin-1 乱码（若整段文本恰好是 UTF-8 被错解的结果），再尝试原文。
	var firstErr error
	if fixed := repairLatin1Mojibake(raw); fixed != "" && fixed != raw {
		if a, err := tryParse(fixed); err == nil {
			return a, nil
		}
	}
	a, err := tryParse(raw)
	if err == nil {
		return a, nil
	}
	if firstErr == nil {
		firstErr = err
	}
	return nil, firstErr
}

// supervisorDecide 让主管做一次决定（JSON）。feedback 非空时用于纠正上一次不合规输出。
func (s *Server) supervisorDecide(ctx context.Context, ca *agent.ChatAgent, c *db.Conversation, roles map[string]orchestrationRole, goal, history, feedback, sessionID string, parallel bool, emit func(db.Activity)) (*supervisorAction, error) {
	msg := "用户目标：\n" + goal + "\n\n已发生的派发与结果：\n" + history
	if strings.TrimSpace(feedback) != "" {
		msg += "\n\n上一次输出不合规，请修正后重新输出：" + feedback
	}
	msg += "\n\n请输出下一步的 JSON 决定。"
	sys := supervisorControllerPrompt(roles)
	if parallel {
		sys += supervisorParallelHint
	}
	text, err := ca.ChatWithSystem(ctx, c.AgentKey, sessionID+"-sup", sys, msg, 2, 3*time.Minute, false,
		decisionUsageEmit(emit, c.AgentKey, "主管决定"))
	if err != nil {
		return nil, err
	}
	return parseSupervisorActionWithRoles(text, func(role string) bool {
		r, ok := roles[normalizeRoleKey(role)]
		return ok && (r.Enabled || r.Builtin)
	})
}

// isInjectedPromptBlockStart 识别编排上下文可能前置的提示块标题。
func isInjectedPromptBlockStart(s string) bool {
	return strings.HasPrefix(s, "【会话事实黑板") ||
		strings.HasPrefix(s, "【项目事实黑板") ||
		strings.HasPrefix(s, "【项目续接摘要") ||
		strings.HasPrefix(s, "【项目共享工作区") ||
		strings.HasPrefix(s, "【漏洞情报") ||
		strings.HasPrefix(s, "【平台知识库检索")
}

// stripFactBoardPrefix 去掉 runConversation 注入的会话/项目黑板、续接摘要与共享工作区前缀，保留用户原始目标。
// 块末尾自带换行，拼接用户消息时是 "\n\n" → 块之间形成三个连续换行，以此定位整块结束。
func stripFactBoardPrefix(msg string) string {
	for {
		trimmed := strings.TrimSpace(msg)
		if !isInjectedPromptBlockStart(trimmed) {
			return trimmed
		}
		if idx := strings.Index(trimmed, "\n\n\n"); idx >= 0 {
			msg = trimmed[idx+3:]
			continue
		}
		// 兜底：没有三连换行时至少剥掉标题行，避免把黑板标题误当用户目标。
		if idx := strings.Index(trimmed, "】\n"); idx >= 0 {
			return strings.TrimSpace(trimmed[idx+len("】\n"):])
		}
		return trimmed
	}
}

// firstTargetFromGoal 从用户目标/历史里提取首个 IP 或域名，用于自动补全交接包。
func firstTargetFromGoal(goal string) string {
	if m := orchestrationTargetRe.FindString(goal); m != "" {
		return m
	}
	return "见用户目标"
}

// buildSupervisorSubAgentMessage 把交接包与用户原文注入子角色输入（子角色系统提示保持纯角色定义）。
func buildSupervisorSubAgentMessage(t supervisorTask, userContext string) string {
	var b strings.Builder
	b.WriteString("## 交接包（来自主管，必须遵守）\n")
	if t.Target != "" {
		b.WriteString("- 目标标识：" + t.Target + "\n")
	}
	if t.Scope != "" {
		b.WriteString("- 范围边界：" + t.Scope + "\n")
	}
	if t.SuccessCriteria != "" {
		b.WriteString("- 成功标准：" + t.SuccessCriteria + "\n")
	}
	if t.KnownFacts != "" {
		b.WriteString("- 已知事实：" + planClip(t.KnownFacts, 800) + "\n")
	}
	if t.Forbidden != "" {
		b.WriteString("- 禁止事项：" + planClip(t.Forbidden, 500) + "\n")
	}
	if t.EvidenceRequired {
		b.WriteString("- 证据要求：必须给出可复现命令/请求与真实输出\n")
	}
	b.WriteString("\n## 本轮唯一任务\n" + t.Task + "\n")
	if u := strings.TrimSpace(stripFactBoardPrefix(userContext)); u != "" {
		b.WriteString("\n## 用户原始目标（约束优先；与任务描述冲突时以这里为准）\n" + planClip(u, 2500) + "\n")
	}
	b.WriteString("\n要求：只完成本次交接任务，不要重复已完成步骤；结论必须有真实命令/输出支撑；确认可复现漏洞时调用 report_finding 写入；不清楚就写「未确认」。")
	return b.String()
}

type supervisorSubResult struct {
	Role string
	Task string
	Text string
	N    int
	Err  error
}

func writeSupervisorHistoryEntry(history *strings.Builder, r supervisorSubResult, suffix string) {
	history.WriteString(fmt.Sprintf("\n## 第 %d 次派发%s · %s\n任务：%s\n结果：\n%s\n",
		r.N, suffix, r.Role, r.Task, planClip(r.Text, supervisorRoleLimit)))
	if r.Err != nil {
		history.WriteString("错误：" + planClip(r.Err.Error(), 300) + "\n")
	}
}

func writeSupervisorHistoryBatch(history *strings.Builder, results []supervisorSubResult, startN int, suffix string) {
	if len(results) == 1 {
		writeSupervisorHistoryEntry(history, results[0], suffix)
		return
	}
	history.WriteString(fmt.Sprintf("\n## 并行批次%s · 第 %d-%d 次派发\n（以下任务同时执行，彼此独立）\n", suffix, startN, startN+len(results)-1))
	for _, r := range results {
		history.WriteString(fmt.Sprintf("\n### %s（第 %d 次）\n任务：%s\n结果：\n%s\n", r.Role, r.N, r.Task, planClip(r.Text, supervisorRoleLimit)))
		if r.Err != nil {
			history.WriteString("错误：" + planClip(r.Err.Error(), 300) + "\n")
		}
	}
}

// rebuildSupervisorResumeState 把同一轮的历史派发记录还原为：主管历史文本、已用派发次数、
// 已完成任务去重集合、工作记录已完成条目。只有 status=completed 的历史派发视为已完成（不重跑）。
func rebuildSupervisorResumeState(rows []db.ConversationSubAgent) (history strings.Builder, delegated int, completedTasks map[string]bool, checkpointDone []string) {
	completedTasks = map[string]bool{}
	checkpointDone = make([]string, 0, len(rows))
	for _, sa := range rows {
		delegated++
		var priorErr error
		if sa.Status != "completed" {
			msg := strings.TrimSpace(sa.Error)
			if msg == "" {
				msg = "历史派发未完成（" + sa.Status + "）"
			}
			priorErr = fmt.Errorf("%s", msg)
		}
		writeSupervisorHistoryEntry(&history, supervisorSubResult{
			Role: sa.Role, Task: sa.Task, Text: sa.Result, N: delegated, Err: priorErr,
		}, "（历史派发）")
		if sa.Status == "completed" {
			completedTasks[supervisorTaskFingerprint(sa.Role, sa.Task)] = true
			checkpointDone = append(checkpointDone, fmt.Sprintf("%s：%s（完成）", sa.Role, planClip(sa.Task, 100)))
		}
	}
	return history, delegated, completedTasks, checkpointDone
}

// runSupervisor 是 supervisor 模式入口：主管决定 → 派发/亲自执行 → 收尾。
// 首轮决定重试仍失败时降级为单兵执行，保证用户总能得到答复。
func (s *Server) runSupervisor(ctx context.Context, c *db.Conversation, ca *agent.ChatAgent, msg, sessionID string, maxTurns int, maxDuration time.Duration, webSearch bool, emit func(db.Activity)) error {
	return s.runSupervisorResume(ctx, c, ca, msg, sessionID, maxTurns, maxDuration, webSearch, emit, 0)
}

// runSupervisorResume 是 supervisor 主循环；resumeTurnSeq>0 表示从指定轮次续派：
// 只重建历史结果与已用派发额度，已完成子任务不重跑，剩余额度交给主管继续决定。
func (s *Server) runSupervisorResume(ctx context.Context, c *db.Conversation, ca *agent.ChatAgent, msg, sessionID string, maxTurns int, maxDuration time.Duration, webSearch bool, emit func(db.Activity), resumeTurnSeq int) error {
	// 并发派发时多个子 Agent 会同时 emit，这里串行化，保证预算计数与事件顺序稳定。
	outer := emit
	var emitMu sync.Mutex
	emit = func(a db.Activity) {
		emitMu.Lock()
		defer emitMu.Unlock()
		outer(a)
	}

	// 本轮证据边界：只认本轮开始的工具调用/证据文件/漏洞记录，防止上一轮证据冒充。
	since := time.Now()
	deadline := supervisorRunDeadline(maxDuration)
	// 轮次号：新轮从 1 开始；续派复用历史轮次，保证子 Agent 记录按轮隔离。
	turnSeq := resumeTurnSeq
	if turnSeq <= 0 {
		if n, err := s.m.pg.NextSubAgentTurnSeq(c.ID); err == nil {
			turnSeq = n
		}
	}
	roles := s.activeOrchestrationRoles()
	var history strings.Builder
	delegated := 0
	completedTasks := map[string]bool{}
	checkpointDone := make([]string, 0, 8)
	if resumeTurnSeq > 0 {
		rows, err := s.m.pg.ListSubAgentsByTurn(c.ID, turnSeq)
		if err != nil {
			return fmt.Errorf("读取续派历史失败: %w", err)
		}
		history, delegated, completedTasks, checkpointDone = rebuildSupervisorResumeState(rows)
	}
	// retried 标记是否已做过「未验证项回头补一轮」；gateRetried 标记是否已因 Finalization Gate 补过一轮证据。
	retried := false
	gateRetried := false
	parallel := c.ParallelSubAgents
	// 从零模式：主管/亲自执行/收尾上下文禁止跨任务历史读取工具。
	if supervisorFreshContext(c) {
		ctx = agent.WithToolPolicy(ctx, nil, supervisorFreshDeniedTools)
	}
	// stopNotice 在用户停止/预算超限等中断场景给主泳道留一行可读收尾，
	// 否则主线程最后一条消息会停在子 Agent 泳道的「运行被中断」上。
	stopNotice := func() {
		emit(db.Activity{Worker: c.AgentKey, Kind: "text",
			Summary: fmt.Sprintf("已停止本轮协作（共完成 %d 次派发，正在运行的子 Agent 已中止）", delegated)})
		s.recordOrchestrationCheckpoint(c, s.supervisorCheckpoint(c, msg, since, checkpointDone, delegated,
			"本轮已停止/中断（已完成结果保留，可续派）"))
	}
	for i := 0; i <= supervisorMaxDelegations; i++ {
		if ctx.Err() != nil {
			stopNotice()
			return ctx.Err()
		}
		if !deadline.IsZero() && time.Now().After(deadline) {
			emit(db.Activity{Worker: c.AgentKey, Kind: "text", IsError: true,
				Summary: "协作总时长超限，已中止本轮（已完成结果保留，可续派）"})
			s.recordOrchestrationCheckpoint(c, s.supervisorCheckpoint(c, msg, since, checkpointDone, delegated,
				"协作总时长超限，已中止本轮（已完成结果保留，可续派）"))
			return fmt.Errorf("协作总时长超限，已中止")
		}
		act, err := s.supervisorDecide(ctx, ca, c, roles, msg, history.String(), "", sessionID, parallel, emit)
		if err != nil {
			if ctx.Err() != nil {
				stopNotice()
				return err
			}
			// 主管输出不合规：给一次明确反馈要求重写（交接包缺失/JSON 解析失败/未知角色）。
			emit(db.Activity{Worker: c.AgentKey, Kind: "text",
				Summary: "（主管决定不合规，要求重写：" + planClip(err.Error(), 120) + "）"})
			act, err = s.supervisorDecide(ctx, ca, c, roles, msg, history.String(), err.Error(), sessionID, parallel, emit)
			if err != nil {
				if ctx.Err() != nil {
					stopNotice()
					return err
				}
				if delegated == 0 {
					emit(db.Activity{Worker: c.AgentKey, Kind: "text",
						Summary: "（协作编排不可用，已降级为单兵执行：" + planClip(err.Error(), 160) + "）"})
					_, ferr := ca.Chat(ctx, c.AgentKey, sessionID, msg, maxTurns, maxDuration, webSearch, emit)
					return ferr
				}
				emit(db.Activity{Worker: c.AgentKey, Kind: "text", IsError: true,
					Summary: "（协作编排中断：" + planClip(err.Error(), 160) + "）"})
				return err
			}
		}
		if act.Action == "final" {
			answer := strings.TrimSpace(act.Answer)
			// 未验证项回头补一轮：主管要收尾但结论里还留着未验证/待验证项，且还有派发余量，
			// 就先派一次 verify 把缺口补掉再收尾，避免把「未验证」的结论直接交给用户。
			if !retried && delegated < supervisorMaxDelegations && hasUnverifiedItems(answer) {
				retried = true
				emit(db.Activity{Worker: c.AgentKey, Kind: "text",
					Summary: "结论里还有未验证项，追加一轮验证派发…"})
				batch := []supervisorTask{{
					Role: "verify",
					Task: "以下结论里含有未验证/待验证项，请只针对这些项做补充验证，给出可复现命令与输出证据，" +
						"并逐项说明最终成立还是不成立：\n" + planClip(answer, 800),
					Target:           firstTargetFromGoal(msg),
					Scope:            "仅针对上述最终结论中列为未验证/待验证的项",
					SuccessCriteria:  "逐项给出成立/不成立的结论与可复现证据",
					EvidenceRequired: true,
				}}
				results := s.runSubBatch(ctx, c, ca, batch, delegated+1, turnSeq, msg, sessionID, maxTurns, maxDuration, webSearch, emit)
				delegated += len(results)
				recordCompletedSubTasks(completedTasks, results)
				checkpointDone = appendSupervisorCheckpointResults(checkpointDone, results)
				s.recordOrchestrationCheckpoint(c, s.supervisorCheckpoint(c, msg, since, checkpointDone, delegated, ""))
				writeSupervisorHistoryBatch(&history, results, delegated-len(results)+1, "（补充验证）")
				if ctx.Err() != nil {
					stopNotice()
					return ctx.Err()
				}
				continue
			}
			// Finalization Gate：候选答复必须通过代码级校验才允许作为终态交付。
			// 只有发生过派发/亲自执行（delegated>0）才强制要求工具证据；简单问答直接 final 不受影响。
			requireEvidence := delegated > 0
			decision := s.decideSupervisorFinalization(c, answer, since, requireEvidence)
			emitFinalizationDecision(emit, c, decision)
			if !decision.Finalizable {
				if !gateRetried && delegated < supervisorMaxDelegations && ctx.Err() == nil {
					gateRetried = true
					emit(db.Activity{Worker: c.AgentKey, Kind: "text",
						Summary: "最终交付未通过校验（" + decision.missingText() + "），追加一轮证据补齐…"})
					batch := []supervisorTask{{
						Role: "verify",
						Task: "最终交付校验未通过，缺口：" + decision.missingText() + "。请补齐可核对证据" +
							"（真实命令输出或任务漏洞记录），并明确哪些结论仍然无法验证：\n" + planClip(answer, 600),
						Target:           firstTargetFromGoal(msg),
						Scope:            "仅针对最终交付缺失的证据项做补充验证",
						SuccessCriteria:  "给出至少一条真实工具输出或漏洞记录，并说明结论是否成立",
						EvidenceRequired: true,
					}}
					results := s.runSubBatch(ctx, c, ca, batch, delegated+1, turnSeq, msg, sessionID, maxTurns, maxDuration, webSearch, emit)
					delegated += len(results)
					recordCompletedSubTasks(completedTasks, results)
					checkpointDone = appendSupervisorCheckpointResults(checkpointDone, results)
					s.recordOrchestrationCheckpoint(c, s.supervisorCheckpoint(c, msg, since, checkpointDone, delegated, ""))
					writeSupervisorHistoryBatch(&history, results, delegated-len(results)+1, "（Finalization Gate 补证）")
					if ctx.Err() != nil {
						stopNotice()
						return ctx.Err()
					}
					continue
				}
				emit(db.Activity{Worker: c.AgentKey, Kind: "text", IsError: true,
					Summary: "最终交付未通过校验：" + decision.missingText() + "（以下为未验证候选）", Detail: answer})
				return fmt.Errorf("最终交付未通过校验：%s", decision.missingText())
			}
			answer = annotateInvalidCitations(answer, decision.InvalidCitations)
			emit(db.Activity{Worker: c.AgentKey, Kind: "text", Summary: firstLine(answer, 200), Detail: answer})
			// 把本轮结论记入事实黑板，后续轮次即使 transcript 被压缩也能引用。
			s.recordAutoFact(c.ID, autoFactExcerpt(answer, 240))
			s.recordOrchestrationCheckpoint(c, s.supervisorCheckpoint(c, msg, since, checkpointDone, delegated, "已交付最终答复"))
			return nil
		}
		if act.Action == "direct" {
			if delegated >= supervisorMaxDelegations {
				break
			}
			fp := supervisorTaskFingerprint("direct", act.Task)
			if completedTasks[fp] {
				emit(db.Activity{Worker: c.AgentKey, Kind: "text",
					Summary: "（跳过重复派发：相同任务已完成，复用历史结果）"})
				history.WriteString("\n（系统：主管重复要求执行已完成任务，已跳过，请基于历史结果决定下一步。）\n")
				continue
			}
			n := delegated + 1
			packet := supervisorTask{Task: act.Task, Target: act.Target, Scope: act.Scope, SuccessCriteria: act.SuccessCriteria,
				KnownFacts: act.KnownFacts, Forbidden: act.Forbidden, EvidenceRequired: act.EvidenceRequired}
			text, derr := s.runDirectSupervisorStep(ctx, c, ca, packet, msg, sessionID, n, maxTurns, maxDuration, webSearch, emit)
			delegated++
			r := supervisorSubResult{Role: "direct", Task: act.Task, Text: text, N: n, Err: derr}
			writeSupervisorHistoryEntry(&history, r, "（主管亲自执行）")
			if derr == nil {
				completedTasks[fp] = true
			}
			checkpointDone = appendSupervisorCheckpointResults(checkpointDone, []supervisorSubResult{r})
			s.recordOrchestrationCheckpoint(c, s.supervisorCheckpoint(c, msg, since, checkpointDone, delegated, ""))
			if derr != nil && ctx.Err() != nil {
				stopNotice()
				return ctx.Err()
			}
			continue
		}
		// 派发次数用尽 → 要求主管直接收尾。
		if delegated >= supervisorMaxDelegations {
			break
		}
		batch, droppedParallel, droppedLimit := supervisorBatch(act.Tasks, parallel, supervisorMaxDelegations-delegated)
		if droppedParallel > 0 {
			emit(db.Activity{Worker: c.AgentKey, Kind: "text",
				Summary: fmt.Sprintf("（并行派发未开启，本轮只执行 1 个子任务，已丢弃 %d 个）", droppedParallel)})
		}
		if droppedLimit > 0 {
			emit(db.Activity{Worker: c.AgentKey, Kind: "text",
				Summary: fmt.Sprintf("（派发次数上限 %d，本轮丢弃 %d 个超额子任务）", supervisorMaxDelegations, droppedLimit)})
		}
		if len(batch) == 0 {
			break
		}
		// 派发去重：相同「角色 + 规范化任务」且已完成的结果直接复用，不重复消耗派发额度。
		deduped := batch[:0]
		droppedDup := 0
		for _, t := range batch {
			if completedTasks[supervisorTaskFingerprint(t.Role, t.Task)] {
				droppedDup++
				emit(db.Activity{Worker: c.AgentKey, Kind: "text",
					Summary: fmt.Sprintf("（跳过重复派发：%s 的相同任务已完成，复用历史结果）", t.Role)})
				continue
			}
			deduped = append(deduped, t)
		}
		batch = deduped
		if droppedDup > 0 && len(batch) == 0 {
			history.WriteString("\n（系统：主管重复派发了已完成的任务，已跳过；请基于历史结果继续或直接收尾。）\n")
			continue
		}
		startN := delegated + 1
		if len(batch) > 1 {
			roles := make([]string, len(batch))
			for j, t := range batch {
				roles[j] = t.Role
			}
			emit(db.Activity{Worker: c.AgentKey, Kind: "text",
				Summary: fmt.Sprintf("并行派发 %d 个子任务：%s", len(batch), strings.Join(roles, " / "))})
		}
		results := s.runSubBatch(ctx, c, ca, batch, startN, turnSeq, msg, sessionID, maxTurns, maxDuration, webSearch, emit)
		delegated += len(batch)
		recordCompletedSubTasks(completedTasks, results)
		checkpointDone = appendSupervisorCheckpointResults(checkpointDone, results)
		s.recordOrchestrationCheckpoint(c, s.supervisorCheckpoint(c, msg, since, checkpointDone, delegated, ""))
		writeSupervisorHistoryBatch(&history, results, startN, "")
		if ctx.Err() != nil {
			stopNotice()
			return ctx.Err()
		}
	}
	// 轮次/派发用尽：让主管基于已有结果强制收尾。
	return s.supervisorFinal(ctx, c, ca, msg, history.String(), sessionID, maxTurns, maxDuration, webSearch, emit, since)
}

// runDirectSupervisorStep 主管亲自执行一次补充动作（不写 conversation_subagents，事件走 sub:direct:<n>）。
func (s *Server) runDirectSupervisorStep(ctx context.Context, c *db.Conversation, ca *agent.ChatAgent, packet supervisorTask, userContext, sessionID string, n, maxTurns int, maxDuration time.Duration, webSearch bool, emit func(db.Activity)) (string, error) {
	lane := fmt.Sprintf("%sdirect:%d", supervisorLanePrefix, n)
	emit(db.Activity{Worker: lane, Kind: "text", Summary: "主管亲自执行 · " + planClip(packet.Task, 80)})
	msg := buildSupervisorSubAgentMessage(packet, userContext)
	if pb := s.projectContextPromptBlock(s.conversationProjectKey(c.ID)); pb != "" {
		msg += "\n\n" + pb
	}
	directEmit := func(r db.Activity) {
		r.Worker = lane
		emit(r)
	}
	// 编排内 HITL：主管亲自执行同样挂上绑定任务上下文。
	directCtx := s.orchestrationInterceptContext(ctx, c, fmt.Sprintf("主管执行 #%d", n), emit)
	text, err := ca.ChatWithSystem(directCtx, c.AgentKey, fmt.Sprintf("%s-direct%d", sessionID, n), supervisorDirectPrompt, msg,
		maxTurns, maxDuration, webSearch, directEmit)
	if err == nil {
		s.addSubAgentGraphNode(c.ID, "主管亲自执行", packet.Task, text)
		s.recordOrchestrationEvidenceFiles(c.ID, "direct", fmt.Sprintf("direct#%d", n), fmt.Sprintf("%s-direct%d", sessionID, n))
	}
	return text, err
}

// supervisorBatch 决定本轮实际执行哪些派发：并行关闭时只保留首个，并受剩余派发次数限制。
// 返回被丢弃的数量，供调用方写一条可读提示。
func supervisorBatch(tasks []supervisorTask, parallel bool, remain int) (batch []supervisorTask, droppedParallel, droppedLimit int) {
	batch = tasks
	if !parallel && len(batch) > 1 {
		droppedParallel = len(batch) - 1
		batch = batch[:1]
	}
	if remain <= 0 {
		return nil, droppedParallel, len(batch)
	}
	if len(batch) > remain {
		droppedLimit = len(batch) - remain
		batch = batch[:remain]
	}
	return batch, droppedParallel, droppedLimit
}

// runSubBatch 并发执行一批派发（可以是 1 条），结果顺序与入参一致。
func (s *Server) runSubBatch(ctx context.Context, c *db.Conversation, ca *agent.ChatAgent, tasks []supervisorTask, startN, turnSeq int, userContext, sessionID string, maxTurns int, maxDuration time.Duration, webSearch bool, emit func(db.Activity)) []supervisorSubResult {
	out := make([]supervisorSubResult, len(tasks))
	var wg sync.WaitGroup
	for i, t := range tasks {
		wg.Add(1)
		go func(i int, t supervisorTask) {
			defer wg.Done()
			n := startN + i
			text, err := s.runSubAgent(ctx, c, ca, t, userContext, sessionID, n, turnSeq, maxTurns, maxDuration, webSearch, emit)
			out[i] = supervisorSubResult{Role: t.Role, Task: t.Task, Text: text, N: n, Err: err}
		}(i, t)
	}
	wg.Wait()
	return out
}

// hasUnverifiedItems 判断交付结论里是否还留着未验证/待验证项（用于触发补充验证派发）。
func hasUnverifiedItems(s string) bool {
	for _, kw := range []string{"未验证", "待验证"} {
		if strings.Contains(s, kw) {
			return true
		}
	}
	return false
}

// runSubAgent 执行一次派发（记录到 conversation_subagents，事件进 sub:<role>:<n> 泳道）。
// 子角色按注册表加载提示词/工具策略/轮次上限；失败自动重试一次；输入注入交接包与用户原文。
func (s *Server) runSubAgent(ctx context.Context, c *db.Conversation, ca *agent.ChatAgent, t supervisorTask, userContext, sessionID string, n, turnSeq, maxTurns int, maxDuration time.Duration, webSearch bool, emit func(db.Activity)) (string, error) {
	def, ok := s.orchestrationRole(t.Role)
	if !ok {
		return "", fmt.Errorf("未知或已停用的子角色 %q", t.Role)
	}
	label := def.Label
	if label == "" {
		label = t.Role
	}
	lane := fmt.Sprintf("%s%s:%d", supervisorLanePrefix, t.Role, n)
	emit(db.Activity{Worker: lane, Kind: "text", Summary: fmt.Sprintf("派发 %s · %s", label, planClip(t.Task, 80))})
	subID, err := s.m.pg.CreateSubAgentTurn(c.ID, turnSeq, t.Role, t.Task)
	if err != nil {
		log.Printf("[conv %d] create subagent: %v", c.ID, err)
	}
	// 工具策略与轮次上限只作用于子角色本轮 ctx/参数，单兵与主管决定调用不受影响。
	denied := def.DeniedTools
	if supervisorFreshContext(c) {
		denied = append(append([]string{}, denied...), supervisorFreshDeniedTools...)
	}
	runCtx := agent.WithToolPolicy(ctx, def.AllowedTools, denied)
	// 编排内 HITL：子角色上下文带绑定任务与「<角色> #N」执行方，审批记录归属任务、卡片进主泳道。
	runCtx = s.orchestrationInterceptContext(runCtx, c, fmt.Sprintf("%s #%d", label, n), emit)
	turns := maxTurns
	if def.MaxTurns > 0 {
		turns = def.MaxTurns
	}
	msg := buildSupervisorSubAgentMessage(t, userContext)
	if pb := s.projectContextPromptBlock(s.conversationProjectKey(c.ID)); pb != "" {
		msg += "\n\n" + pb
	}
	emitFn := func(r db.Activity) {
		r.Worker = lane
		emit(r)
	}
	var text string
	var runErr error
	for attempt := 1; attempt <= 2; attempt++ {
		text, runErr = ca.ChatWithSystem(runCtx, c.AgentKey, fmt.Sprintf("%s-%s%d", sessionID, t.Role, n), def.Prompt, msg,
			turns, maxDuration, webSearch, emitFn)
		if runErr == nil || ctx.Err() != nil {
			break
		}
		if attempt == 1 {
			emit(db.Activity{Worker: lane, Kind: "text", IsError: true,
				Summary: "（子角色执行失败，重试一次：" + planClip(runErr.Error(), 120) + "）"})
		}
	}
	if subID != 0 {
		switch {
		case runErr != nil && ctx.Err() != nil:
			_ = s.m.pg.FinishSubAgent(subID, "stopped", planClip(text, planResultLimit), "已停止")
		case runErr != nil:
			_ = s.m.pg.FinishSubAgent(subID, "failed", planClip(text, planResultLimit), planClip(runErr.Error(), 500))
		default:
			_ = s.m.pg.FinishSubAgent(subID, "completed", planClip(text, planResultLimit), "")
			s.addSubAgentGraphNode(c.ID, label, t.Task, text)
		}
	}
	return text, runErr
}

// supervisorFinal 在派发次数用尽时强制收尾（一次性正文，不再要求 JSON）。
func (s *Server) supervisorFinal(ctx context.Context, c *db.Conversation, ca *agent.ChatAgent, goal, history, sessionID string, maxTurns int, maxDuration time.Duration, webSearch bool, emit func(db.Activity), since time.Time) error {
	emit(db.Activity{Worker: c.AgentKey, Kind: "text", Summary: "汇总协作结果…"})
	msg := "用户目标：\n" + goal + "\n\n已发生的派发与结果：\n" + history + "\n\n请直接输出给用户的最终答复（Markdown），保留关键证据与未决项。"
	buffered := newBufferedResultEmit(emit)
	answer, err := ca.ChatWithSystem(ctx, c.AgentKey, sessionID+"-sup-final", supervisorFinalPrompt, msg, maxTurns, maxDuration, webSearch, buffered.Emit)
	if err != nil {
		buffered.Flush(nil)
		return err
	}
	decision := s.decideSupervisorFinalization(c, answer, since, true)
	emitFinalizationDecision(emit, c, decision)
	if !decision.Finalizable {
		buffered.Flush(nil)
		emit(db.Activity{Worker: c.AgentKey, Kind: "text", IsError: true,
			Summary: "最终交付未通过校验：" + decision.missingText() + "（以下为未验证候选）", Detail: answer})
		return fmt.Errorf("最终交付未通过校验：%s", decision.missingText())
	}
	buffered.Flush(func(s string) string { return annotateInvalidCitations(s, decision.InvalidCitations) })
	s.recordAutoFact(c.ID, autoFactExcerpt(answer, 240))
	return nil
}

// pgConversationSubAgents 返回会话最近的派发记录（前端协作泳道用）。
func (s *Server) pgConversationSubAgents(w http.ResponseWriter, r *http.Request) {
	pg, c, ok := s.convByID(w, r)
	if !ok {
		return
	}
	list, err := pg.ListSubAgents(c.ID, 50)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"subagents": list})
}

// pgRetryConversationSubAgents 从最近一轮派发断点续派：读取该轮历史派发记录并重建主管上下文，
// 遗留 running 收口为 stopped，已完成子任务不重跑。复用会话忙碌标记，避免与当前轮次冲突。
func (s *Server) pgRetryConversationSubAgents(w http.ResponseWriter, r *http.Request) {
	pg, c, ok := s.convByID(w, r)
	if !ok {
		return
	}
	if c.Mode != db.ConversationModeSupervisor {
		writeErr(w, 409, "仅专家协作（supervisor）会话支持续派")
		return
	}
	turnSeq, err := pg.LatestSubAgentTurnSeq(c.ID)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if turnSeq <= 0 {
		writeErr(w, 404, "该会话没有可续派的派发记录")
		return
	}
	goal, err := pg.LastUserMessage(c.ID)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	goal = strings.TrimSpace(goal)
	if goal == "" {
		writeErr(w, 409, "找不到可续派的用户目标")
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
	// 续派前把该轮遗留的 running 记录收口，避免历史里永久悬挂。
	if err := pg.StopRunningSubAgents(c.ID, turnSeq); err != nil {
		log.Printf("[conv %d] stop running subagents: %v", c.ID, err)
	}
	s.resumeConversationSupervisor(c, goal, turnSeq, busyKey)
	writeJSON(w, 202, map[string]any{"status": "accepted", "turn_seq": turnSeq})
}

// resumeConversationSupervisor 在后台从指定轮次续派，结束（成功/失败/停止）后清理忙碌标记。
func (s *Server) resumeConversationSupervisor(c *db.Conversation, goal string, turnSeq int, busyKey string) {
	ctx, cancel := s.conversationRunContext(c.ID, busyKey)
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
			log.Printf("[conv %d] resume supervisor: %s", c.ID, s.chatUnavailableReason())
			return
		}
		// 与首轮一致：把会话黑板、项目上下文、资产情报块前置到用户目标，子角色仍只看交接包。
		msg := goal
		if !supervisorFreshContext(c) {
			if board := s.factBoardPrompt(c.ID); board != "" {
				msg = board + "\n\n" + msg
			}
		}
		if pb := s.projectContextPromptBlock(s.conversationProjectKey(c.ID)); pb != "" {
			msg = pb + "\n\n" + msg
		}
		if vb := s.vulnIntelAssetPromptBlock(c); vb != "" {
			msg = vb + "\n\n" + msg
		}
		emit := s.conversationEmit(c, boundExpID)
		// 续派同样套编排 token 预算：主管决定/子角色调用的用量口径与首次运行一致。
		emit, usage := budgetedEmitWithUsage(emit, orchestrationTokenBudget, func(err error) { cancel(err) })
		runStart := time.Now()
		runCtx := s.orchestrationInterceptContext(ctx, c, "编排任务（续派）", emit)
		maxTurns := s.agentMaxTurns(c.AgentKey)
		maxDuration := time.Duration(s.agentRunSeconds(c.AgentKey)) * time.Second
		webSearch := false
		if a, err := s.m.pg.GetAgentByKey(c.AgentKey); err == nil && a != nil {
			webSearch = a.WebSearch
		}
		err := s.runSupervisorResume(runCtx, c, ca, msg, busyKey, maxTurns, maxDuration, webSearch, emit, turnSeq)
		if err != nil {
			log.Printf("[conv %d] resume supervisor failed: %v", c.ID, err)
			if runCtx.Err() == nil {
				_, _ = s.m.pg.AppendConvActivity(c.ID, db.Activity{Worker: c.AgentKey, Kind: "text", IsError: true,
					Summary: "（续派出错：" + err.Error() + "）", Detail: err.Error()})
			}
		} else {
			s.finishOrchestrationTask(c)
		}
		log.Printf("[conv %d] 协作续派结束 turn=%d tokens≈%d/%d", c.ID, turnSeq, usage(), orchestrationTokenBudget)
		s.emitOrchestrationApprovalSummary(c, emit, runStart)
		_ = s.m.pg.TouchConversation(c.ID)
	}) {
		cancel(agent.AbortShutdown)
		s.chatMu.Lock()
		delete(s.chatBusy, busyKey)
		delete(s.chatCancel, busyKey)
		s.chatMu.Unlock()
		log.Printf("[conv %d] resume supervisor: 后台任务启动失败", c.ID)
	}
}
