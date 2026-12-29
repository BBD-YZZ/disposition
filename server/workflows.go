package server

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	actool "github.com/Autumn-27/norma/tool"
	"github.com/BBD-YZZ/disposition/agent"
	"github.com/BBD-YZZ/disposition/db"
	"github.com/BBD-YZZ/disposition/guard"
	"github.com/BBD-YZZ/disposition/intercept"
	"github.com/BBD-YZZ/disposition/llmrec"
	"github.com/BBD-YZZ/disposition/notify"
	"github.com/BBD-YZZ/disposition/workflow"
)

// 工作流（固定剧本）：HTTP 接口、运行编排（Agent / 工具 / HITL 节点执行器）与运行状态持久化。
// 不改变单兵与对话编排路径；只有用户主动发起工作流运行才会执行这里。

// ---------- 运行注册表（HITL 等待队列 + 取消句柄） ----------
//
// 工作流 HITL 同时在全局审批中心登记一条 intercept_pending 记录。审批可能来自两处：
//   - 全局审批页 / 系统拦截审批页 → interceptor.Decide → onDecide 回调 → deliverByPending
//   - 工作流运行记录弹窗 → POST /api/workflow-runs/{runId}/hitl → interceptor.DecideWithReason → 同上
// 因此等待队列同时按 runID 与 pendingID 建索引，两边任一入口裁决都能唤醒运行 goroutine。

type workflowHitlDecision struct {
	Approved bool
	Comment  string
}

type workflowWaiter struct {
	runID     string
	pendingID int64
	ch        chan workflowHitlDecision
}

type workflowRunRegistry struct {
	mu        sync.Mutex
	byRun     map[string]*workflowWaiter
	byPending map[int64]*workflowWaiter
	cancels   map[string]context.CancelFunc
}

var workflowRuns = &workflowRunRegistry{}

func (r *workflowRunRegistry) setCancel(runID string, cancel context.CancelFunc) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.cancels == nil {
		r.cancels = map[string]context.CancelFunc{}
	}
	r.cancels[runID] = cancel
}

func (r *workflowRunRegistry) clear(runID string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.cancels, runID)
	if w, ok := r.byRun[runID]; ok {
		delete(r.byRun, runID)
		if w.pendingID > 0 {
			delete(r.byPending, w.pendingID)
		}
	}
}

func (r *workflowRunRegistry) cancelRun(runID string) bool {
	r.mu.Lock()
	cancel := r.cancels[runID]
	r.mu.Unlock()
	if cancel == nil {
		return false
	}
	cancel()
	return true
}

func (r *workflowRunRegistry) addWaiter(runID string, pendingID int64) (chan workflowHitlDecision, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.byRun == nil {
		r.byRun = map[string]*workflowWaiter{}
	}
	if r.byPending == nil {
		r.byPending = map[int64]*workflowWaiter{}
	}
	if _, exists := r.byRun[runID]; exists {
		return nil, fmt.Errorf("该运行已有等待中的审批")
	}
	w := &workflowWaiter{runID: runID, pendingID: pendingID, ch: make(chan workflowHitlDecision, 1)}
	r.byRun[runID] = w
	if pendingID > 0 {
		r.byPending[pendingID] = w
	}
	return w.ch, nil
}

func (r *workflowRunRegistry) removeWaiter(runID string, pendingID int64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if w, ok := r.byRun[runID]; ok {
		delete(r.byRun, runID)
		if w.pendingID > 0 {
			delete(r.byPending, w.pendingID)
		}
	}
	if pendingID > 0 {
		delete(r.byPending, pendingID)
	}
}

func (r *workflowRunRegistry) deliverByRun(runID string, dec workflowHitlDecision) bool {
	r.mu.Lock()
	w := r.byRun[runID]
	if w == nil {
		r.mu.Unlock()
		return false
	}
	delete(r.byRun, runID)
	if w.pendingID > 0 {
		delete(r.byPending, w.pendingID)
	}
	r.mu.Unlock()
	select {
	case w.ch <- dec:
	default:
	}
	return true
}

func (r *workflowRunRegistry) deliverByPending(pendingID int64, dec workflowHitlDecision) bool {
	if pendingID <= 0 {
		return false
	}
	r.mu.Lock()
	w := r.byPending[pendingID]
	if w == nil {
		r.mu.Unlock()
		return false
	}
	delete(r.byPending, pendingID)
	delete(r.byRun, w.runID)
	r.mu.Unlock()
	select {
	case w.ch <- dec:
	default:
	}
	return true
}

// ---------- 工作流定义 CRUD ----------

type workflowSaveReq struct {
	Name        string          `json:"name"`
	Description string          `json:"description"`
	Enabled     *bool           `json:"enabled"`
	Graph       json.RawMessage `json:"graph"`
}

// parseAndValidateWorkflowGraph 解析并校验图，返回规范化后的图与 JSON 字节。
func parseAndValidateWorkflowGraph(raw json.RawMessage) (*workflow.Graph, []byte, error) {
	g, err := workflow.ParseGraph(raw)
	if err != nil {
		return nil, nil, err
	}
	if err := workflow.ValidateGraph(g); err != nil {
		return nil, nil, err
	}
	b, err := json.Marshal(g)
	if err != nil {
		return nil, nil, fmt.Errorf("工作流图编码失败: %w", err)
	}
	return g, b, nil
}

func (s *Server) pgListWorkflows(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	list, err := pg.ListWorkflows()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if list == nil {
		list = []db.Workflow{}
	}
	writeJSON(w, 200, map[string]any{"workflows": list})
}

func (s *Server) pgGetWorkflow(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, 400, "bad workflow id")
		return
	}
	wf, err := pg.GetWorkflow(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if wf == nil {
		writeErr(w, 404, "工作流不存在")
		return
	}
	writeJSON(w, 200, wf)
}

func (s *Server) pgCreateWorkflow(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req workflowSaveReq
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	name := strings.TrimSpace(req.Name)
	if name == "" {
		writeErr(w, 400, "工作流名称不能为空")
		return
	}
	if len([]rune(name)) > 80 {
		writeErr(w, 400, "工作流名称不能超过 80 个字符")
		return
	}
	_, graphJSON, err := parseAndValidateWorkflowGraph(req.Graph)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	enabled := true
	if req.Enabled != nil {
		enabled = *req.Enabled
	}
	wf, err := pg.CreateWorkflow(name, strings.TrimSpace(req.Description), enabled, graphJSON)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, wf)
}

func (s *Server) pgUpdateWorkflow(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, 400, "bad workflow id")
		return
	}
	var req workflowSaveReq
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	name := strings.TrimSpace(req.Name)
	if name == "" {
		writeErr(w, 400, "工作流名称不能为空")
		return
	}
	if len([]rune(name)) > 80 {
		writeErr(w, 400, "工作流名称不能超过 80 个字符")
		return
	}
	_, graphJSON, err := parseAndValidateWorkflowGraph(req.Graph)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	enabled := true
	if req.Enabled != nil {
		enabled = *req.Enabled
	}
	wf, err := pg.UpdateWorkflow(id, name, strings.TrimSpace(req.Description), enabled, graphJSON)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if wf == nil {
		writeErr(w, 404, "工作流不存在")
		return
	}
	writeJSON(w, 200, wf)
}

func (s *Server) pgDeleteWorkflow(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, 400, "bad workflow id")
		return
	}
	deleted, err := pg.DeleteWorkflow(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"deleted": deleted})
}

func (s *Server) pgToggleWorkflow(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, 400, "bad workflow id")
		return
	}
	var req struct {
		Enabled bool `json:"enabled"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	if err := pg.SetWorkflowEnabled(id, req.Enabled); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "enabled": req.Enabled})
}

// ---------- 校验 / 自然语言草稿 ----------

func (s *Server) pgValidateWorkflow(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Graph json.RawMessage `json:"graph"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	g, err := workflow.ParseGraph(req.Graph)
	if err == nil {
		err = workflow.ValidateGraph(g)
	}
	if err != nil {
		writeJSON(w, 200, map[string]any{"valid": false, "error": err.Error()})
		return
	}
	writeJSON(w, 200, map[string]any{"valid": true})
}

func (s *Server) pgDraftWorkflow(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Prompt string `json:"prompt"`
		UseLLM bool   `json:"use_llm"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	prompt := strings.TrimSpace(req.Prompt)
	if prompt == "" {
		writeErr(w, 400, "请填写工作流目标描述")
		return
	}
	if r := []rune(prompt); len(r) > 2000 {
		prompt = string(r[:2000])
	}
	if !req.UseLLM {
		d := workflow.BuildDraft(prompt)
		d.Generator = "rule"
		writeJSON(w, 200, d)
		return
	}
	// AI 智能草稿：调用模型生成节点图并做完整校验；失败时回退规则草稿并在说明里标明原因。
	llmDraft, err := s.llmWorkflowDraft(r.Context(), prompt)
	if err == nil {
		llmDraft.Generator = "llm"
		writeJSON(w, 200, llmDraft)
		return
	}
	log.Printf("[workflow] AI 草稿生成失败，回退规则草稿: %v", err)
	d := workflow.BuildDraft(prompt)
	d.Generator = "rule_fallback"
	d.Notes = append([]string{"AI 智能生成失败，已回退规则草稿：" + planClip(err.Error(), 180)}, d.Notes...)
	writeJSON(w, 200, d)
}

// activeChatAgent 取当前激活模型配置对应的 ChatAgent（LLM 草稿等无会话场景使用）。
func (s *Server) activeChatAgent() *agent.ChatAgent {
	if s == nil || s.m == nil {
		return nil
	}
	if s.m.pg != nil {
		if p, err := s.m.pg.ActiveProfile(); err == nil && p != nil {
			if ca := s.chatAgentForProfile(p.ID); ca != nil {
				return ca
			}
		}
	}
	return s.chatAgentRef()
}

// llmWorkflowDraft 调用模型生成工作流草稿：模型只输出 JSON（不带工具），
// 返回后经 Parse/Validate/Layout 兜底，确保交给前端的结果一定是合法可编辑的图。
func (s *Server) llmWorkflowDraft(ctx context.Context, prompt string) (*workflow.Draft, error) {
	ca := s.activeChatAgent()
	if ca == nil {
		return nil, fmt.Errorf("%s", s.chatUnavailableReason())
	}
	toolNames := make([]string, 0)
	for _, opt := range s.workflowToolCatalog(ctx, "auto") {
		toolNames = append(toolNames, opt.Name)
	}
	if len(toolNames) > 60 {
		toolNames = toolNames[:60]
	}
	rctx, cancel := context.WithTimeout(ctx, 120*time.Second)
	defer cancel()
	raw, err := ca.Complete(rctx, workflowDraftSystemPrompt(toolNames), prompt, 4096)
	if err != nil {
		return nil, fmt.Errorf("调用模型失败: %w", err)
	}
	return parseLLMWorkflowDraft(raw, prompt)
}

func workflowDraftSystemPrompt(tools []string) string {
	var b strings.Builder
	b.WriteString(`你是安全编排工作流设计器。根据用户的目标描述，输出一个可直接执行的 DAG 工作流 JSON。
只输出一个 JSON 对象，不要 markdown 代码块围栏，不要解释、不要多余文字。

输出格式：
{"name":"简短中文名称","description":"一句话说明","graph":{"nodes":[节点...],"edges":[连线...]},"audit":{"missing_fields":[],"assumptions":[],"risk_warnings":[]}}
（audit 可选：把缺失的工具/做出的假设/风险提示写在这里，没有就留空数组。）

节点结构：{"id":"唯一ID","type":"节点类型","label":"中文标签","position":{"x":数字,"y":数字},"config":{...}}
连线结构：{"id":"唯一ID","source":"源节点ID","target":"目标节点ID","label":"可选标签","config":{}}

可用节点类型与 config：
1. start：必须有且只能有 1 个，无 config；输出运行输入 message。
2. agent：{"agent_key":"auto","instruction":"节点指令（可含 {{inputs.message}} 等模板）","output_key":"变量名","max_turns":20,"timeout_seconds":300}
3. tool：{"agent_key":"auto","tool_name":"必须来自下方可用工具清单","arguments":"JSON字符串，模板必须放在引号内，如 {\"command\":\"echo {{inputs.message}}\"}","output_key":"可选变量名","timeout_seconds":120}
4. condition：{"expression":"条件表达式"}；表达式支持 == != > >= < <= contains matches 以及 && / ||；出边必须用 label "是"/"否" 并在 config 里写 {"branch":"true"} 或 {"branch":"false"}，最多两条出边。
5. hitl：{"prompt":"等待人工审批时展示的说明（可含模板）","reviewer":"human"}；在执行写入/修改/利用/攻击/删除等高风险步骤前必须插入。
6. output：{"output_key":"输出变量名","source_binding":{"from":"outputs","field":"变量名"}}，或 {"output_key":"...","static_value":"静态文本"}；output 是终点节点，不能有出边；至少 1 个 output 节点。
7. end：可选终点，不能有出边。

硬约束（不满足会被校验拒绝）：
- 只能有一个 start；至少一个 output；所有节点从 start 可达且能到达 output/end；连线无环、无自环。
- 每个非 start 节点必须有入边；condition/agent/tool/hitl 必须有出边；output/end 不能有出边。
- agent 节点必须有 instruction 与 output_key；tool 节点必须有 tool_name 且只能选清单中的名字。
- 变量模板写法：{{inputs.message}}、{{previous.output}}、{{outputs.变量名}}、{{节点ID.output}}。
- 多上游汇聚：节点有多个上游同时激活时，可在 config 里写 join_strategy（all_merge 默认拼接各分支输出 / last_by_canvas 取画布最后一个 / first_non_empty 取第一个非空输出）。
- 节点建议 2-8 个；主线从左到右排布 position（x 约 80、320、560、800…，y 约 200；分支上下错开）。
- 最终需要产出一份可读结论时，用 agent 节点产出结果并用 output 节点登记为 result。
`)
	if len(tools) > 0 {
		b.WriteString("\n可用工具清单（tool 节点只能从这里选择）：\n")
		b.WriteString(strings.Join(tools, "、"))
		b.WriteString("\n")
	} else {
		b.WriteString("\n当前没有可用的非内置工具；tool 节点可使用内置工具 Bash、Read、Write、Edit、MultiEdit、LS、Glob、Grep、Sleep。\n")
	}
	return b.String()
}

// parseLLMWorkflowDraft 从模型输出中抠出 JSON 并校验为合法草稿（未提供工具清单时跳过未知工具降级）。
func parseLLMWorkflowDraft(raw, prompt string) (*workflow.Draft, error) {
	return parseLLMWorkflowDraftWithTools(raw, prompt, nil)
}

// parseLLMWorkflowDraftWithTools 解析模型输出：先做归一化自动修复与风险审计，再校验图并兜底排布坐标。
// knownTools 为当前可用工具名（为空表示未知，不做未知工具降级）。
func parseLLMWorkflowDraftWithTools(raw, prompt string, knownTools []string) (*workflow.Draft, error) {
	trimmed := strings.TrimSpace(raw)
	if strings.HasPrefix(trimmed, "```") {
		// 去掉围栏行（```json / ```）
		if i := strings.Index(trimmed, "\n"); i >= 0 {
			trimmed = trimmed[i+1:]
		}
		if j := strings.LastIndex(trimmed, "```"); j >= 0 {
			trimmed = trimmed[:j]
		}
	}
	obj := extractJSONObject(trimmed)
	if obj == "" {
		return nil, fmt.Errorf("模型输出中没有完整 JSON 对象（可能被截断或格式不符）")
	}
	var env struct {
		Name        string          `json:"name"`
		Description string          `json:"description"`
		Graph       *workflow.Graph `json:"graph"`
		Audit       *struct {
			MissingFields []string `json:"missing_fields"`
			Assumptions   []string `json:"assumptions"`
			RiskWarnings  []string `json:"risk_warnings"`
		} `json:"audit"`
	}
	if err := json.Unmarshal([]byte(obj), &env); err != nil {
		return nil, fmt.Errorf("解析模型 JSON 失败: %w", err)
	}
	g := env.Graph
	if g == nil {
		var direct workflow.Graph
		if err2 := json.Unmarshal([]byte(obj), &direct); err2 == nil && len(direct.Nodes) > 0 {
			g = &direct
		}
	}
	if g == nil || len(g.Nodes) == 0 {
		return nil, fmt.Errorf("模型输出缺少 graph.nodes")
	}
	var toolSet map[string]bool
	if len(knownTools) > 0 {
		toolSet = make(map[string]bool, len(knownTools))
		for _, name := range knownTools {
			if key := strings.ToLower(strings.TrimSpace(name)); key != "" {
				toolSet[key] = true
			}
		}
	}
	audit := normalizeWorkflowDraftGraph(g, toolSet, prompt)
	if env.Audit != nil {
		audit.MissingFields = appendUniqueStrings(audit.MissingFields, env.Audit.MissingFields...)
		audit.Assumptions = appendUniqueStrings(audit.Assumptions, env.Audit.Assumptions...)
		audit.RiskWarnings = appendUniqueStrings(audit.RiskWarnings, env.Audit.RiskWarnings...)
	}
	if err := workflow.ValidateGraph(g); err != nil {
		return nil, fmt.Errorf("模型生成的图未通过校验: %w", err)
	}
	audit.Savable = true
	// 坐标缺失或重叠时自动分层排布，避免画布上节点叠在一起。
	needLayout := false
	seenPos := map[string]bool{}
	for _, n := range g.Nodes {
		if n.Position.X == 0 && n.Position.Y == 0 {
			needLayout = true
			break
		}
		key := fmt.Sprintf("%.0f,%.0f", n.Position.X, n.Position.Y)
		if seenPos[key] {
			needLayout = true
			break
		}
		seenPos[key] = true
	}
	if needLayout {
		workflow.AutoLayout(g)
		audit.Assumptions = appendUniqueStrings(audit.Assumptions, "部分节点缺少坐标或坐标重叠，已自动分层排布。")
	}
	name := strings.TrimSpace(env.Name)
	if name == "" {
		name = "AI 草稿 · " + firstLine(prompt, 18)
	}
	desc := strings.TrimSpace(env.Description)
	if desc == "" {
		desc = prompt
	}
	notes := []string{"由 LLM 根据目标生成并通过图校验；请检查节点指令、工具名与审批节点后再保存运行。"}
	if n := len(audit.Repaired); n > 0 {
		notes = append(notes, fmt.Sprintf("已自动修复 %d 项草稿问题，详见审计信息。", n))
	}
	if n := len(audit.MissingFields); n > 0 {
		notes = append(notes, fmt.Sprintf("有 %d 项缺失能力已降级处理，详见审计信息。", n))
	}
	if len(audit.RiskWarnings) > 0 {
		notes = append(notes, fmt.Sprintf("存在 %d 条风险提示，运行前请先确认。", len(audit.RiskWarnings)))
	}
	return &workflow.Draft{
		Name:        name,
		Description: desc,
		Graph:       *g,
		Generator:   "llm",
		Notes:       notes,
		Audit:       audit,
	}, nil
}

// ---------- 工具节点可用清单 ----------

// workflowToolOption 是工具节点下拉选项（来源：内置 / 自定义 / 领域 / MCP）。
type workflowToolOption struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	Source      string `json:"source"`
}

// workflowToolCatalog 返回指定智能体当前可见的工具清单（与 Agent 运行时工具装配一致：
// 内置工具 + 绑定到该智能体的领域/自定义工具 + 可见 MCP 服务器工具）。
func (s *Server) workflowToolCatalog(ctx context.Context, agentKey string) []workflowToolOption {
	if s == nil || s.m == nil || s.m.pg == nil {
		return []workflowToolOption{}
	}
	agentKey = strings.TrimSpace(agentKey)
	if agentKey == "" {
		agentKey = "auto"
	}
	if a, err := s.m.pg.GetAgentByKey(agentKey); err != nil || a == nil {
		return []workflowToolOption{}
	}
	ctx = agent.WithRunInfo(ctx, agent.RunInfo{SessionID: "workflow-tool-options-" + agentKey})
	tools, _, cleanup := agent.AugmentTools(ctx, agentKey, actool.DefaultTools())
	defer cleanup()

	builtin := map[string]bool{}
	for _, t := range actool.DefaultTools() {
		builtin[t.Name()] = true
	}
	rows, _ := s.m.pg.ListTools()
	rowByKey := make(map[string]*db.Tool, len(rows))
	for _, row := range rows {
		if row != nil {
			rowByKey[row.Key] = row
		}
	}
	seen := map[string]bool{}
	out := make([]workflowToolOption, 0, len(tools))
	for _, t := range tools {
		if t == nil {
			continue
		}
		name := t.Name()
		if name == "" || seen[name] {
			continue
		}
		seen[name] = true
		src := "扩展"
		switch {
		case builtin[name]:
			src = "内置"
		case strings.HasPrefix(name, "mcp__"):
			src = "MCP"
		default:
			if row, ok := rowByKey[name]; ok {
				if row.System {
					src = "领域"
				} else {
					src = "自定义"
				}
			} else {
				src = "MCP"
			}
		}
		desc := strings.TrimSpace(t.Description())
		if r := []rune(desc); len(r) > 180 {
			desc = string(r[:180]) + "…"
		}
		out = append(out, workflowToolOption{Name: name, Description: desc, Source: src})
	}
	rank := map[string]int{"内置": 0, "自定义": 1, "领域": 2, "MCP": 3, "扩展": 4}
	sort.SliceStable(out, func(i, j int) bool {
		if rank[out[i].Source] != rank[out[j].Source] {
			return rank[out[i].Source] < rank[out[j].Source]
		}
		return out[i].Name < out[j].Name
	})
	return out
}

// pgWorkflowToolOptions GET /api/workflows/tool-options?agent_key=auto
func (s *Server) pgWorkflowToolOptions(w http.ResponseWriter, r *http.Request) {
	if s == nil || s.m == nil || s.m.pg == nil {
		writeErr(w, 503, "数据库不可用")
		return
	}
	agentKey := strings.TrimSpace(r.URL.Query().Get("agent_key"))
	if agentKey == "" {
		agentKey = "auto"
	}
	writeJSON(w, 200, map[string]any{"agent_key": agentKey, "tools": s.workflowToolCatalog(r.Context(), agentKey)})
}

// ---------- 运行：启动 / 查询 / HITL 决策 / 取消 ----------

func newWorkflowRunID() string {
	var b [12]byte
	if _, err := rand.Read(b[:]); err != nil {
		return fmt.Sprintf("wf-%d", time.Now().UnixNano())
	}
	return "wf-" + hex.EncodeToString(b[:])
}

func (s *Server) pgStartWorkflowRun(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, 400, "bad workflow id")
		return
	}
	wf, err := pg.GetWorkflow(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if wf == nil {
		writeErr(w, 404, "工作流不存在")
		return
	}
	if !wf.Enabled {
		writeErr(w, 409, "工作流已禁用，请先启用后再运行")
		return
	}
	g, _, err := parseAndValidateWorkflowGraph(wf.Graph)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	var req workflowStartReq
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	inputs := map[string]any{}
	for k, v := range req.Inputs {
		inputs[k] = v
	}
	if msg := strings.TrimSpace(req.Message); msg != "" {
		if _, exists := inputs["message"]; !exists {
			inputs["message"] = msg
		}
	}
	if _, exists := inputs["message"]; !exists {
		inputs["message"] = ""
	}
	runID, err := s.launchWorkflowRun(wf, g, inputs, false)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 202, map[string]any{"run_id": runID, "status": "running"})
}

// launchWorkflowRun 创建运行记录并启动后台 goroutine。
// onlyIfIdle 为真时若该工作流已有 running/awaiting_hitl 运行则跳过（触发器避免堆积）。
func (s *Server) launchWorkflowRun(wf *db.Workflow, g *workflow.Graph, inputs map[string]any, onlyIfIdle bool) (string, error) {
	if s == nil || s.m == nil || s.m.pg == nil {
		return "", fmt.Errorf("数据库不可用")
	}
	if wf == nil || g == nil {
		return "", fmt.Errorf("工作流或节点图为空")
	}
	if onlyIfIdle {
		active, err := s.m.pg.HasActiveWorkflowRun(wf.ID)
		if err != nil {
			return "", err
		}
		if active {
			return "", fmt.Errorf("工作流已有运行中/待审批的任务，跳过本次触发")
		}
	}
	if inputs == nil {
		inputs = map[string]any{}
	}
	if _, exists := inputs["message"]; !exists {
		inputs["message"] = ""
	}
	runID := newWorkflowRunID()
	inputsJSON, _ := json.Marshal(inputs)
	row := &db.WorkflowRun{
		ID: runID, WorkflowID: wf.ID, WorkflowVersion: wf.Version, Status: "running",
		Inputs: inputsJSON, Outputs: []byte(`{}`), NodeRuns: []byte(`[]`),
	}
	if err := s.m.pg.CreateWorkflowRun(row); err != nil {
		return "", err
	}
	parent := s.ctx
	if parent == nil {
		parent = context.Background()
	}
	runCtx, cancel := context.WithCancel(parent)
	workflowRuns.setCancel(runID, cancel)
	go func() {
		defer func() {
			workflowRuns.clear(runID)
			cancel()
		}()
		s.executeWorkflowRun(runCtx, runID, wf.ID, wf.Name, *g, inputs)
	}()
	return runID, nil
}

type workflowStartReq struct {
	Inputs  map[string]any `json:"inputs"`
	Message string         `json:"message"`
}

func (s *Server) pgListWorkflowRuns(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, 400, "bad workflow id")
		return
	}
	limit := atoiDefault(r.URL.Query().Get("limit"), 20)
	runs, err := pg.ListWorkflowRuns(id, limit)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if runs == nil {
		runs = []db.WorkflowRun{}
	}
	writeJSON(w, 200, map[string]any{"runs": runs})
}

func (s *Server) pgGetWorkflowRun(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	runID := strings.TrimSpace(r.PathValue("runId"))
	if runID == "" {
		writeErr(w, 400, "bad run id")
		return
	}
	run, err := pg.GetWorkflowRun(runID)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if run == nil {
		writeErr(w, 404, "运行记录不存在")
		return
	}
	writeJSON(w, 200, run)
}

func (s *Server) pgDecideWorkflowHitl(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	runID := strings.TrimSpace(r.PathValue("runId"))
	if runID == "" {
		writeErr(w, 400, "bad run id")
		return
	}
	var req struct {
		Approved bool   `json:"approved"`
		Comment  string `json:"comment"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	run, err := pg.GetWorkflowRun(runID)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if run == nil {
		writeErr(w, 404, "运行记录不存在")
		return
	}
	if run.Status != "awaiting_hitl" {
		writeErr(w, 409, "当前运行不在等待人工审批状态")
		return
	}
	comment := strings.TrimSpace(req.Comment)
	var pending workflow.PendingHitl
	_ = json.Unmarshal(run.PendingHitl, &pending)
	if pending.PendingID > 0 && s.m.interceptor != nil {
		// 走全局审批中心同一个裁决入口：写库 + onDecide 回调唤醒等待方，审批记录页同步更新。
		if err := s.m.interceptor.DecideWithReason(pending.PendingID, req.Approved, comment); err != nil {
			if errors.Is(err, intercept.ErrAlreadyDecided) {
				writeErr(w, 409, err.Error())
				return
			}
			writeErr(w, 500, err.Error())
			return
		}
		// 兜底：若进程内未注册 onDecide（例如测试构造的 Server），直接唤醒本进程等待方。
		finalComment := comment
		if finalComment == "" && !req.Approved {
			finalComment = "人工审批拒绝"
		}
		workflowRuns.deliverByRun(runID, workflowHitlDecision{Approved: req.Approved, Comment: finalComment})
		writeJSON(w, 200, map[string]any{"ok": true, "pending_id": pending.PendingID})
		return
	}
	if !workflowRuns.deliverByRun(runID, workflowHitlDecision{Approved: req.Approved, Comment: comment}) {
		writeErr(w, 409, "审批窗口已关闭（可能已处理或服务已重启）")
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

func (s *Server) pgCancelWorkflowRun(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	runID := strings.TrimSpace(r.PathValue("runId"))
	if runID == "" {
		writeErr(w, 400, "bad run id")
		return
	}
	run, err := pg.GetWorkflowRun(runID)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if run == nil {
		writeErr(w, 404, "运行记录不存在")
		return
	}
	if run.Status != "running" && run.Status != "awaiting_hitl" {
		writeErr(w, 409, "运行已结束，无法取消")
		return
	}
	if !workflowRuns.cancelRun(runID) {
		writeErr(w, 409, "运行不在当前进程中（可能已中断）")
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

// recoverInterruptedWorkflowRuns 启动时把上次进程遗留的未完成工作流运行标为 interrupted。
func (s *Server) recoverInterruptedWorkflowRuns() {
	if s == nil || s.m == nil || s.m.pg == nil {
		return
	}
	n, err := s.m.pg.MarkInterruptedWorkflowRuns()
	if err != nil {
		log.Printf("[workflow] 重启恢复失败: %v", err)
		return
	}
	if n > 0 {
		log.Printf("[workflow] 重启恢复：%d 个未完成的工作流运行标记为 interrupted", n)
	}
}

// ---------- 运行执行与节点执行器 ----------

func (s *Server) executeWorkflowRun(ctx context.Context, runID string, wfID int64, wfName string, graph workflow.Graph, inputs map[string]any) {
	started := time.Now()
	res := workflow.Run(ctx, workflow.RunOptions{
		RunID:   runID,
		Graph:   graph,
		Inputs:  inputs,
		Agent:   s.workflowAgentInvoker(),
		Tool:    s.workflowToolInvoker(),
		Approve: s.workflowApprovalWaiter(runID, wfID, wfName),
		OnProgress: func(ev workflow.Event) {
			runsJSON, err1 := json.Marshal(ev.NodeRuns)
			outsJSON, err2 := json.Marshal(ev.Outputs)
			if err1 != nil || err2 != nil {
				return
			}
			if err := s.m.pg.UpdateWorkflowRunProgress(runID, runsJSON, outsJSON); err != nil {
				log.Printf("[workflow] run %s 进度写入失败: %v", runID, err)
			}
		},
	})
	status := res.Status
	if status == "" {
		status = workflow.StatusFailed
	}
	// 运行结束后回到 llm_usage 台账按节点/模型汇总用量并折算费用，回填到运行指标与各节点记录。
	metrics := res.Metrics
	if s.m != nil && s.m.pg != nil {
		rows, err := s.m.pg.TaskLLMUsageByWorkerModel(workflowUsageTaskID(runID))
		if err != nil {
			log.Printf("[workflow] run %s 读取 LLM 用量失败: %v", runID, err)
		} else {
			applyWorkflowUsageMetrics(&metrics, rows, loadLLMPricing(s.m.pg), res.NodeRuns)
		}
	}
	if metrics.DurationMS <= 0 {
		metrics.DurationMS = time.Since(started).Milliseconds()
	}
	res.Metrics = metrics
	runsJSON, _ := json.Marshal(res.NodeRuns)
	outsJSON, _ := json.Marshal(res.Outputs)
	metricsJSON, _ := json.Marshal(metrics)
	if err := s.m.pg.FinishWorkflowRun(runID, status, outsJSON, runsJSON, metricsJSON, res.Error); err != nil {
		log.Printf("[workflow] run %s 结束状态写入失败: %v", runID, err)
	}
	log.Printf("[workflow] run %s 结束 status=%s nodes=%d llm_calls=%d tokens=%d cost=%.6f err=%s",
		runID, status, len(res.NodeRuns), metrics.LLMCalls, metrics.TotalTokens, metrics.CostUSD, res.Error)
}

// workflowAgentInvoker 通过 ChatAgent 执行 Agent 节点：沿用对应智能体的系统提示与工具装配，
// 独立 session 目录（sessions/wf-<runID>-<nodeID>），不污染任何会话记录。
func (s *Server) workflowAgentInvoker() workflow.AgentInvoker {
	return func(ctx context.Context, req workflow.AgentRequest) (string, error) {
		cfg := req.Node.Config
		agentKey := workflow.CfgString(cfg, "agent_key")
		if agentKey == "" {
			agentKey = "auto"
		}
		ca := s.resolveChatAgent(&db.Conversation{AgentKey: agentKey})
		if ca == nil {
			return "", fmt.Errorf("%s", s.chatUnavailableReason())
		}
		webSearch := false
		if a, err := s.m.pg.GetAgentByKey(agentKey); err == nil && a != nil {
			webSearch = a.WebSearch
		}
		turns := workflow.CfgInt(cfg, "max_turns", 20)
		if turns <= 0 {
			turns = 20
		}
		if turns > 80 {
			turns = 80
		}
		seconds := workflow.CfgInt(cfg, "timeout_seconds", 300)
		if seconds <= 0 {
			seconds = 300
		}
		if seconds > 1800 {
			seconds = 1800
		}
		runCtx, cancel := context.WithTimeout(ctx, time.Duration(seconds)*time.Second)
		defer cancel()
		// 把本节点 LLM 调用记到 llm_usage.task_id=workflow:<runID>、worker=workflow:<nodeID>，
		// 运行结束后按此回填工作流与节点的 token/费用指标。
		runCtx = llmrec.WithTaskID(runCtx, workflowUsageTaskID(req.RunID))
		runCtx = llmrec.WithWorker(runCtx, workflowNodeWorker(req.Node.ID))
		sessionID := fmt.Sprintf("wf-%s-%s", req.RunID, req.Node.ID)
		return ca.Chat(runCtx, agentKey, sessionID, req.Message, turns, time.Duration(seconds)*time.Second, webSearch, nil)
	}
}

// workflowToolInvoker 调用工具节点指定的工具：按节点的 agent_key 走与 Agent 相同的工具装配
// （内置工具 + 绑定到该智能体的领域/自定义工具 + 可见 MCP 服务器工具），
// 调用前先过平台 guard 拦截规则（与 Agent 工具调用同一套规则链），参数模板由引擎解析后传入。
func (s *Server) workflowToolInvoker() workflow.ToolInvoker {
	return func(ctx context.Context, req workflow.ToolRequest) (string, bool, error) {
		toolName := workflow.CfgString(req.Node.Config, "tool_name")
		if toolName == "" {
			return "", true, fmt.Errorf("工具节点未指定工具")
		}
		agentKey := workflow.CfgString(req.Node.Config, "agent_key")
		if agentKey == "" {
			agentKey = "auto"
		}
		sessionID := fmt.Sprintf("wf-%s-%s", req.RunID, req.Node.ID)
		tctx := agent.WithRunInfo(ctx, agent.RunInfo{SessionID: sessionID})
		tools, _, cleanup := agent.AugmentTools(tctx, agentKey, actool.DefaultTools())
		defer cleanup()
		var core actool.CoreTool
		for _, t := range tools {
			if t.Name() == toolName {
				core = t
				break
			}
		}
		if core == nil {
			return "", true, fmt.Errorf("工具 %q 对智能体 %q 不可见：请检查该智能体的内置工具绑定、自定义工具启用状态或 MCP 服务器是否可用", toolName, agentKey)
		}
		input, err := json.Marshal(req.Arguments)
		if err != nil {
			return "", true, fmt.Errorf("工具参数编码失败: %w", err)
		}
		// 平台拦截规则（deny 直接拦截；ask 作用域为「全部」时会进入审批队列）。
		g := guard.NewWithInterceptor(s.m.interceptor)
		blocked, msg, updated := g.Hooks().PreToolUse(tctx, toolName, input)
		if blocked {
			return msg, true, nil
		}
		if len(updated) > 0 {
			input = updated
		}
		dir := filepath.Join(s.m.dir, "sessions", sessionID)
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return "", true, err
		}
		tc := &actool.ToolContext{
			WorkingDir:     dir,
			MaxOutputChars: 20000,
			OutputDir:      filepath.Join(dir, "cmd-output"),
		}
		result, callErr := core.Call(tctx, input, tc)
		if callErr != nil {
			g.Hooks().PostToolUse(tctx, toolName, input, []byte(callErr.Error()), true)
			return "", true, callErr
		}
		out := result.Flatten()
		g.Hooks().PostToolUse(tctx, toolName, input, []byte(out), result.IsError)
		out = truncateWorkflowToolOutput(dir, req.Node.ID, out)
		return out, result.IsError, nil
	}
}

// 工具节点输出上限：超过后保留头尾并落盘完整输出，避免超长输出进入变量池/运行记录。
const (
	workflowToolOutputMaxRunes  = 12000
	workflowToolOutputHeadRunes = 5800
	workflowToolOutputTailRunes = 5800
)

// truncateWorkflowToolOutput 对超长工具输出做头尾裁剪，并在中间写明省略字符数；
// 完整输出尽力保存到会话节点的 cmd-output 目录（文件权限 0600），落盘失败不影响裁剪后的返回。
// 返回文本总长度控制在约 workflowToolOutputMaxRunes 以内（含标记与路径）。
func truncateWorkflowToolOutput(dir, nodeID, output string) string {
	runes := []rune(output)
	if len(runes) <= workflowToolOutputMaxRunes {
		return output
	}
	omitted := len(runes) - workflowToolOutputHeadRunes - workflowToolOutputTailRunes
	if omitted < 0 {
		omitted = 0
	}
	outDir := filepath.Join(dir, "cmd-output")
	persistPath := ""
	var persistErr error
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		persistErr = err
	} else {
		name := fmt.Sprintf("%s-%d.txt", sanitizeWorkflowFileSegment(nodeID), time.Now().UnixNano())
		p := filepath.Join(outDir, name)
		if err := os.WriteFile(p, []byte(output), 0o600); err != nil {
			persistErr = err
		} else {
			persistPath = p
		}
	}
	var b strings.Builder
	fmt.Fprintf(&b, "[工具输出过长已截断：共 %d 字，保留头尾，中间省略 %d 字]\n", len(runes), omitted)
	if persistPath != "" {
		fmt.Fprintf(&b, "完整输出已保存：%s\n", persistPath)
	} else if persistErr != nil {
		// 路径可能包含服务器目录信息，这里只给出错误原因，避免泄漏到模型/运行记录。
		fmt.Fprintf(&b, "完整输出落盘失败：%v\n", persistErr)
	}
	b.WriteString("--- 开头 ---\n")
	b.WriteString(string(runes[:workflowToolOutputHeadRunes]))
	b.WriteString("\n... [中间省略] ...\n")
	b.WriteString(string(runes[len(runes)-workflowToolOutputTailRunes:]))
	b.WriteString("\n--- 结尾 ---")
	return b.String()
}

// sanitizeWorkflowFileSegment 把节点 ID 清理为安全的文件名片段，防止路径穿越。
func sanitizeWorkflowFileSegment(s string) string {
	var b strings.Builder
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' || r == '.' {
			b.WriteRune(r)
		} else {
			b.WriteRune('_')
		}
	}
	out := strings.Trim(b.String(), ".")
	if out == "" {
		return "node"
	}
	if rs := []rune(out); len(rs) > 80 {
		out = string(rs[:80])
	}
	return out
}

// workflowApprovalWaiter 实现工作流 HITL 节点：向全局审批中心登记待审批记录、写 awaiting_hitl 状态、
// 写通知事件，并阻塞等待人工决策（来自全局审批页或运行记录弹窗均可）。
func (s *Server) workflowApprovalWaiter(runID string, wfID int64, wfName string) workflow.ApprovalFunc {
	return func(ctx context.Context, req workflow.ApprovalRequest) (bool, string, error) {
		if ctx.Err() != nil {
			return false, "", ctx.Err()
		}
		label := req.Node.Label
		if label == "" {
			label = req.Node.ID
		}
		reviewer := req.Reviewer
		if reviewer == "" {
			reviewer = "human"
		}
		if wfName == "" {
			wfName = fmt.Sprintf("工作流 #%d", wfID)
		}
		// 先向全局审批中心登记待审批记录（审批记录页/侧栏红点/通知均可见）。
		pendingID, err := s.m.pg.CreateWorkflowHitlPending(runID, wfID, wfName, req.Node.ID, label, req.Prompt, reviewer)
		if err != nil {
			return false, "", fmt.Errorf("登记全局审批失败: %w", err)
		}
		pending := workflow.PendingHitl{NodeID: req.Node.ID, Label: label, Prompt: req.Prompt, Reviewer: reviewer, PendingID: pendingID}
		pendingJSON, _ := json.Marshal(pending)
		// 先登记等待通道，再写 awaiting_hitl 状态：避免审批请求先到、通道还没注册的竞态。
		ch, err := workflowRuns.addWaiter(runID, pendingID)
		if err != nil {
			_, _ = s.m.pg.ResolveIntercept(pendingID, "denied", "deny", "工作流审批等待登记失败")
			return false, "", err
		}
		defer workflowRuns.removeWaiter(runID, pendingID)
		if err := s.m.pg.SetWorkflowRunHitl(runID, pendingJSON); err != nil {
			_, _ = s.m.pg.ResolveIntercept(pendingID, "denied", "deny", "工作流审批状态写入失败")
			return false, "", fmt.Errorf("写入待审批状态失败: %w", err)
		}
		// 通知推送（事件写入失败不影响审批本身；通知引擎异步分派）。
		s.enqueueWorkflowHitlNotification(ctx, runID, wfID, wfName, req.Node.ID, label, req.Prompt, pendingID)
		select {
		case <-ctx.Done():
			_, _ = s.m.pg.ResolveIntercept(pendingID, "denied", "deny", "工作流运行已取消，审批自动关闭")
			return false, "", ctx.Err()
		case dec := <-ch:
			if ctx.Err() != nil {
				_, _ = s.m.pg.ResolveIntercept(pendingID, "denied", "deny", "工作流运行已取消，审批自动关闭")
				return false, "", ctx.Err()
			}
			if err := s.m.pg.ClearWorkflowRunHitl(runID); err != nil {
				log.Printf("[workflow] run %s 清理审批状态失败: %v", runID, err)
			}
			return dec.Approved, dec.Comment, nil
		}
	}
}

// enqueueWorkflowHitlNotification 写入一条工作流待审批通知事件；通知故障不影响运行。
func (s *Server) enqueueWorkflowHitlNotification(ctx context.Context, runID string, wfID int64, wfName, nodeID, nodeLabel, prompt string, pendingID int64) {
	if s == nil || s.m == nil || s.m.pg == nil {
		return
	}
	snap := notify.Snapshot{
		Kind:              notify.EventWorkflowHitl,
		Name:              fmt.Sprintf("工作流「%s」等待人工审批", wfName),
		VulnClass:         "工作流审批",
		Severity:          "high",
		Summary:           fmt.Sprintf("节点「%s」：%s（审批单 #%d，请到审批记录处理）", nodeLabel, planClip(strings.TrimSpace(prompt), 240), pendingID),
		WorkflowID:        wfID,
		WorkflowName:      wfName,
		WorkflowRunID:     runID,
		WorkflowNodeID:    nodeID,
		WorkflowNodeLabel: nodeLabel,
		WorkflowPrompt:    planClip(prompt, 1200),
		WorkflowPendingID: pendingID,
	}
	if _, err := s.m.pg.AddNotificationEvent(ctx, notify.EventWorkflowHitl, 0, snap); err != nil {
		log.Printf("[workflow] run %s 写入审批通知事件失败: %v", runID, err)
	}
}

// wireWorkflowApprovalHook 把全局审批裁决回调接到工作流运行注册表（由 Server 初始化调用）。
func (s *Server) wireWorkflowApprovalHook() {
	if s == nil || s.m == nil || s.m.interceptor == nil {
		return
	}
	s.m.interceptor.SetOnDecide(func(pendingID int64, allowed bool, reason string) {
		workflowRuns.deliverByPending(pendingID, workflowHitlDecision{Approved: allowed, Comment: reason})
	})
}
