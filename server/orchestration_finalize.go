package server

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/BBD-YZZ/disposition/db"
)

// OrchestrationFinalization（统一最终交付校验）：
// 对齐竞品 agentfinalizer 的硬约束——模型输出的自然语言只是「候选结论」，
// 只有通过代码级校验（非空、无未完成子任务/步骤、具备时间边界内的真实证据）
// 才允许作为终态交付。plan_execute 与 supervisor 共用同一判定实现；单兵路径不进入这里。

const (
	finalizeStatusCompleted  = "completed"
	finalizeStatusInProgress = "in_progress"
	finalizeStatusBlocked    = "blocked"

	finalizeReasonVerified        = "verified"
	finalizeReasonVerifiedPart    = "verified_partial"
	finalizeReasonEmpty           = "empty_answer"
	finalizeReasonSubagents       = "pending_subagents"
	finalizeReasonPlanSteps       = "pending_plan_steps"
	finalizeReasonMissingEvidence = "missing_evidence"
)

type finalizationDecision struct {
	Status             string   `json:"status"`
	Finalizable        bool     `json:"finalizable"`
	Finalized          bool     `json:"finalized"`
	CompletionReason   string   `json:"completion_reason"`
	MissingChecks      []string `json:"missing_checks,omitempty"`
	EvidenceVerified   bool     `json:"evidence_verified"`
	EvidenceRefs       []string `json:"evidence_refs,omitempty"`
	CitationChecked    bool     `json:"citation_checked,omitempty"`
	InvalidCitations   []string `json:"invalid_citations,omitempty"`
	PendingSubagentIDs []int64  `json:"pending_subagent_ids,omitempty"`
	PendingStepIDs     []int64  `json:"pending_step_ids,omitempty"`
}

func (d finalizationDecision) missingText() string {
	if len(d.MissingChecks) == 0 {
		return d.CompletionReason
	}
	return strings.Join(d.MissingChecks, "；")
}

// finalizationScope 描述一次最终交付校验的边界与强度。
type finalizationScope struct {
	Mode             string
	Since            time.Time // 证据时间下界：supervisor 本轮开始时间 / plan 创建时间
	RequireEvidence  bool
	AllowPartialPlan bool // 达到重规划上限提前汇总时允许仍有 pending 步骤
	plan             *db.ConversationPlan
}

// decidePlanFinalization 对 plan_execute 的汇总候选做硬校验。
func (s *Server) decidePlanFinalization(c *db.Conversation, plan *db.ConversationPlan, answer string, allowPartial bool) finalizationDecision {
	var since time.Time
	requireEvidence := false
	if plan != nil {
		since = plan.CreatedAt
		for _, st := range plan.Steps {
			if st.Status == "completed" {
				requireEvidence = true
				break
			}
		}
	}
	return s.decideOrchestrationFinalization(c, answer, finalizationScope{
		Mode: db.ConversationModePlanExecute, Since: since,
		RequireEvidence: requireEvidence, AllowPartialPlan: allowPartial, plan: plan,
	})
}

// decideSupervisorFinalization 对主管候选最终答复做硬校验。
// requireEvidence=true 时要求本轮（since 之后）存在工具调用/证据文件/漏洞记录；
// 简单问答（未派发任何子角色）由调用方传 false，不强行要求工具证据。
func (s *Server) decideSupervisorFinalization(c *db.Conversation, answer string, since time.Time, requireEvidence bool) finalizationDecision {
	return s.decideOrchestrationFinalization(c, answer, finalizationScope{
		Mode: db.ConversationModeSupervisor, Since: since, RequireEvidence: requireEvidence,
	})
}

// decideOrchestrationFinalization 是 plan_execute / supervisor 共用的最终交付判定。
func (s *Server) decideOrchestrationFinalization(c *db.Conversation, answer string, scope finalizationScope) finalizationDecision {
	text := strings.TrimSpace(answer)
	if text == "" {
		return finalizationDecision{Status: finalizeStatusBlocked, CompletionReason: finalizeReasonEmpty,
			MissingChecks: []string{"最终答复为空"}, EvidenceVerified: false}
	}
	partialPlan := false
	if scope.Mode == db.ConversationModeSupervisor && s != nil && s.m != nil && s.m.pg != nil && c != nil {
		if list, err := s.m.pg.ListSubAgents(c.ID, 100); err == nil {
			var running []int64
			for _, a := range list {
				if a.Status != "running" {
					continue
				}
				// 只认本轮运行中的子 Agent，避免上一轮遗留的 running 永久卡住本轮交付。
				if !scope.Since.IsZero() && a.StartedAt.Before(scope.Since) {
					continue
				}
				running = append(running, a.ID)
			}
			if len(running) > 0 {
				return finalizationDecision{Status: finalizeStatusInProgress, CompletionReason: finalizeReasonSubagents,
					MissingChecks:      []string{"仍有子角色任务在运行（subagent #" + joinInt64(running) + "）"},
					EvidenceVerified:   false,
					PendingSubagentIDs: running,
				}
			}
		}
	}
	if scope.Mode == db.ConversationModePlanExecute && scope.plan != nil {
		var running, pending []int64
		for _, st := range scope.plan.Steps {
			switch st.Status {
			case "running":
				running = append(running, st.ID)
			case "pending", "blocked":
				pending = append(pending, st.ID)
			}
		}
		if len(running) > 0 {
			return finalizationDecision{Status: finalizeStatusInProgress, CompletionReason: finalizeReasonPlanSteps,
				MissingChecks:    []string{"仍有计划步骤在运行（step #" + joinInt64(running) + "）"},
				EvidenceVerified: false, PendingStepIDs: running,
			}
		}
		if len(pending) > 0 {
			if !scope.AllowPartialPlan {
				return finalizationDecision{Status: finalizeStatusBlocked, CompletionReason: finalizeReasonPlanSteps,
					MissingChecks:    []string{fmt.Sprintf("仍有 %d 个计划步骤未完成（step #%s）", len(pending), joinInt64(pending))},
					EvidenceVerified: false, PendingStepIDs: pending,
				}
			}
			partialPlan = true
		}
	}
	refs := s.collectOrchestrationEvidence(c, scope.Since)
	if scope.RequireEvidence && len(refs) == 0 {
		return finalizationDecision{Status: finalizeStatusBlocked, CompletionReason: finalizeReasonMissingEvidence,
			MissingChecks:    []string{"缺少本轮/本计划内可核对的工具执行证据（工具调用、证据文件或任务漏洞记录均为空）"},
			EvidenceVerified: false, EvidenceRefs: refs,
		}
	}
	// 结论→证据引用校验：答案里显式引用的 activity:/evidence:/finding:/tool_use_id 必须能解析到
	// 边界内的真实记录；解析不到的引用不阻断交付，但会被标注【未验证】并记入判定结果。
	citationChecked, invalidCitations := s.checkOrchestrationCitations(c, scope.Since, text)
	reason := finalizeReasonVerified
	if partialPlan {
		reason = finalizeReasonVerifiedPart
	}
	return finalizationDecision{
		Status: finalizeStatusCompleted, Finalizable: true, Finalized: true,
		CompletionReason: reason, EvidenceVerified: len(refs) > 0, EvidenceRefs: refs,
		CitationChecked: citationChecked, InvalidCitations: invalidCitations,
	}
}

var (
	// 显式证据引用：activity:123 / evidence:45 / finding:67（中英文冒号均可）。
	evidenceRefCitationRe = regexp.MustCompile(`(?i)\b(activity|evidence|finding)\s*[:：]\s*(\d{1,12})\b`)
	// 显式工具调用引用：tool_use_id: call_xxx / tool_use_id=xxx / tool_use_id：xxx。
	toolUseCitationRe = regexp.MustCompile("(?i)tool_use_id\\s*[:：=]\\s*[`\"']?([A-Za-z0-9_.:\\-]{3,})")
)

// evidenceCitation 是一条显式结论→证据引用（activity:/evidence:/finding:<id>）。
type evidenceCitation struct {
	Kind string // activity | evidence | finding
	ID   int64
}

// evidenceCitationResolver 提供「引用是否存在」的判定；由调用方按各自数据域实现：
// Finalization Gate 查会话时间边界内的活动/证据/漏洞，攻击链查任务探索流真实记录。
type evidenceCitationResolver struct {
	Activity func(id int64) bool
	Evidence func(id int64) bool
	Finding  func(id int64) bool
	ToolUse  func(toolUseID string) bool
}

// parseEvidenceCitations 从文本中提取显式证据引用与 tool_use_id 引用（Finalization 与攻击链共用）。
func parseEvidenceCitations(text string) ([]evidenceCitation, []string) {
	refMatches := evidenceRefCitationRe.FindAllStringSubmatch(text, -1)
	toolMatches := toolUseCitationRe.FindAllStringSubmatch(text, -1)
	refs := make([]evidenceCitation, 0, len(refMatches))
	for _, m := range refMatches {
		id, err := strconv.ParseInt(m[2], 10, 64)
		if err != nil || id <= 0 {
			continue
		}
		refs = append(refs, evidenceCitation{Kind: strings.ToLower(m[1]), ID: id})
	}
	toolIDs := make([]string, 0, len(toolMatches))
	for _, m := range toolMatches {
		id := strings.TrimRight(strings.TrimSpace(m[1]), ".,;，。；")
		if id != "" {
			toolIDs = append(toolIDs, id)
		}
	}
	return refs, toolIDs
}

// resolveInvalidEvidenceCitations 用解析器校验文本中的显式引用，返回无法解析的引用（去重、最多 10 条）。
func resolveInvalidEvidenceCitations(text string, r evidenceCitationResolver) []string {
	refs, toolIDs := parseEvidenceCitations(text)
	if len(refs) == 0 && len(toolIDs) == 0 {
		return nil
	}
	invalid := make([]string, 0, 4)
	seen := map[string]bool{}
	addInvalid := func(ref string) {
		if ref == "" || seen[ref] || len(invalid) >= 10 {
			return
		}
		seen[ref] = true
		invalid = append(invalid, ref)
	}
	for _, ref := range refs {
		var ok bool
		switch ref.Kind {
		case "activity":
			ok = r.Activity != nil && r.Activity(ref.ID)
		case "evidence":
			ok = r.Evidence != nil && r.Evidence(ref.ID)
		case "finding":
			ok = r.Finding != nil && r.Finding(ref.ID)
		}
		if !ok {
			addInvalid(ref.Kind + ":" + strconv.FormatInt(ref.ID, 10))
		}
	}
	for _, id := range toolIDs {
		if r.ToolUse == nil || !r.ToolUse(id) {
			addInvalid("tool_use_id:" + id)
		}
	}
	return invalid
}

// checkOrchestrationCitations 校验最终答复里显式证据引用能否在边界内解析到真实记录。
// checked=false 表示缺少可校验数据源（不误报）；invalid 返回解析不到的引用（去重、最多 10 条）。
func (s *Server) checkOrchestrationCitations(c *db.Conversation, since time.Time, answer string) (bool, []string) {
	if s == nil || s.m == nil || s.m.pg == nil || c == nil {
		return false, nil
	}
	refs, toolIDs := parseEvidenceCitations(answer)
	if len(refs) == 0 && len(toolIDs) == 0 {
		return true, nil
	}
	var sinceArg any
	if !since.IsZero() {
		sinceArg = since
	}
	exists := func(q string, args ...any) bool {
		var one int
		return s.m.pg.QueryRow(q, args...).Scan(&one) == nil
	}
	taskID, _, _, hasTask := s.boundTaskForConversation(c.ID)
	resolver := evidenceCitationResolver{
		Activity: func(id int64) bool {
			return exists(`SELECT 1 FROM conversation_activities
WHERE conversation_id=$1 AND id=$2 AND ($3::timestamptz IS NULL OR created_at >= $3)`, c.ID, id, sinceArg)
		},
		Evidence: func(id int64) bool {
			return exists(`SELECT 1 FROM orchestration_evidence
WHERE conversation_id=$1 AND id=$2 AND ($3::timestamptz IS NULL OR created_at >= $3)`, c.ID, id, sinceArg)
		},
		Finding: func(id int64) bool {
			if !hasTask || taskID <= 0 {
				return false
			}
			return exists(`SELECT 1 FROM findings
WHERE task_id=$1 AND id=$2 AND ($3::timestamptz IS NULL OR created_at >= $3)`, taskID, id, sinceArg)
		},
		ToolUse: func(id string) bool {
			return exists(`SELECT 1 FROM conversation_activities
WHERE conversation_id=$1 AND tool_use_id=$2 AND kind IN ('tool_use','tool_result')
  AND ($3::timestamptz IS NULL OR created_at >= $3)`, c.ID, id, sinceArg)
		},
	}
	return true, resolveInvalidEvidenceCitations(answer, resolver)
}

// annotateInvalidCitations 在交付正文末尾追加【未验证】声明：把无法解析到真实记录的引用显式降级，
// 避免模型编造的证据引用被当成已核实结论。
func annotateInvalidCitations(answer string, invalid []string) string {
	if len(invalid) == 0 {
		return answer
	}
	quoted := make([]string, len(invalid))
	for i, ref := range invalid {
		quoted[i] = "`" + ref + "`"
	}
	var b strings.Builder
	b.WriteString(strings.TrimRight(answer, "\n"))
	b.WriteString("\n\n---\n【未验证】以下引用无法解析到本轮/本计划内登记的真实证据，相关结论不作为已验证结论：")
	b.WriteString(strings.Join(quoted, "、"))
	return b.String()
}

// bufferedResultEmit 暂存 chat 结束时写入的 kind=result 活动，让调用方在通过 Finalization 校验、
// 完成无效引用标注后再落地，避免「候选正文先展示、校验后发现是编造引用」的时序问题。
type bufferedResultEmit struct {
	mu      sync.Mutex
	emit    func(db.Activity)
	pending *db.Activity
}

func newBufferedResultEmit(emit func(db.Activity)) *bufferedResultEmit {
	return &bufferedResultEmit{emit: emit}
}

// Emit 拦截 result 活动暂存，其余活动原样透传（token 计量/顺序不受影响）。
func (b *bufferedResultEmit) Emit(a db.Activity) {
	if a.Kind == "result" {
		b.mu.Lock()
		cp := a
		b.pending = &cp
		b.mu.Unlock()
		return
	}
	if b.emit != nil {
		b.emit(a)
	}
}

// Flush 把暂存的 result 活动落地；annotate 非空时改写 Detail（并刷新 Summary），否则原样落地。
func (b *bufferedResultEmit) Flush(annotate func(string) string) {
	b.mu.Lock()
	pending := b.pending
	b.pending = nil
	b.mu.Unlock()
	if pending == nil || b.emit == nil {
		return
	}
	a := *pending
	if annotate != nil && a.Detail != "" {
		if out := annotate(a.Detail); out != a.Detail {
			a.Detail = out
			a.Summary = firstLine(out, 400)
		}
	}
	b.emit(a)
}

func joinInt64(ids []int64) string {
	if len(ids) == 0 {
		return ""
	}
	parts := make([]string, 0, len(ids))
	for i, id := range ids {
		if i >= 6 {
			parts = append(parts, "…")
			break
		}
		parts = append(parts, strconv.FormatInt(id, 10))
	}
	return strings.Join(parts, ",")
}

// collectOrchestrationEvidence 收集 since 之后的可核对证据引用：
// 已登记证据文件（orchestration_evidence）、本轮工具调用/结果活动、本轮新增漏洞记录。
// since 为零值时不设时间边界（仅用于兼容调用方未提供时间的情况）。
func (s *Server) collectOrchestrationEvidence(c *db.Conversation, since time.Time) []string {
	if s == nil || s.m == nil || s.m.pg == nil || c == nil {
		return nil
	}
	var sinceArg any
	if !since.IsZero() {
		sinceArg = since
	}
	refs := make([]string, 0, 16)
	seen := map[string]bool{}
	add := func(ref string) {
		if ref == "" || seen[ref] || len(refs) >= 20 {
			return
		}
		seen[ref] = true
		refs = append(refs, ref)
	}
	queryIDs := func(q string, args ...any) []int64 {
		rows, err := s.m.pg.Query(q, args...)
		if err != nil {
			return nil
		}
		defer rows.Close()
		var ids []int64
		for rows.Next() {
			var id int64
			if rows.Scan(&id) == nil {
				ids = append(ids, id)
			}
		}
		return ids
	}
	// 1) 已登记证据文件（每步/每子角色落盘证据）。
	for _, id := range queryIDs(`SELECT id FROM orchestration_evidence
WHERE conversation_id=$1 AND ($2::timestamptz IS NULL OR created_at >= $2)
ORDER BY id DESC LIMIT 10`, c.ID, sinceArg) {
		add("evidence:" + strconv.FormatInt(id, 10))
	}
	// 2) 本轮工具调用/结果活动（时间边界防止上一轮工具记录冒充本轮证据）。
	for _, id := range queryIDs(`SELECT id FROM conversation_activities
WHERE conversation_id=$1 AND kind IN ('tool_use','tool_result')
  AND ($2::timestamptz IS NULL OR created_at >= $2)
ORDER BY id DESC LIMIT 10`, c.ID, sinceArg) {
		add("activity:" + strconv.FormatInt(id, 10))
	}
	// 3) 绑定任务本轮新增的漏洞记录。
	if taskID, _, _, ok := s.boundTaskForConversation(c.ID); ok && taskID > 0 {
		for _, id := range queryIDs(`SELECT id FROM findings
WHERE task_id=$1 AND ($2::timestamptz IS NULL OR created_at >= $2)
ORDER BY id DESC LIMIT 10`, taskID, sinceArg) {
			add("finding:" + strconv.FormatInt(id, 10))
		}
	}
	return refs
}

// emitFinalizationDecision 把结构化判定写入 conversation_activities(kind='finalization')。
// 该 kind 不渲染到消息流，只通过活动接口/详情供审计；未通过时调用方仍会写可读错误与候选。
func emitFinalizationDecision(emit func(db.Activity), c *db.Conversation, d finalizationDecision) {
	if emit == nil || c == nil {
		return
	}
	detail, _ := json.Marshal(d)
	summary := fmt.Sprintf("最终交付校验通过（证据 %d 条）", len(d.EvidenceRefs))
	if !d.Finalizable {
		summary = "最终交付校验未通过：" + d.missingText()
	}
	emit(db.Activity{Worker: c.AgentKey, Kind: activityKindFinalization,
		IsError: !d.Finalizable, Summary: summary, Detail: string(detail)})
}
