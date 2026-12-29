package agent

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Autumn-27/norma/agentcore"
	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
	"github.com/Autumn-27/norma/transcript"
	"github.com/BBD-YZZ/disposition/db"
	"github.com/BBD-YZZ/disposition/guard"
	"github.com/BBD-YZZ/disposition/intercept"
)

// ChatAgent is the generic, task-independent conversational runner behind the chat
// page. It generalizes MainAgent.Chat: any agent (built-in OR a custom one, by
// key) can be chatted with, multi-turn history resumed from the transcript. It is
// a PURE ASSISTANT — base tools are the SDK DefaultTools (Bash/Read/Write/Edit/
// LS/Glob/Grep) plus whatever skills/MCP the key is made visible; NO pentest
// graph/task context is injected (that stays exclusive to MainAgent).
type ChatAgent struct {
	prov           llm.Provider
	model          string
	workDir        string
	tx             *transcript.Store
	window         int
	proxyAddr      string
	proxyCACert    string
	webSearch      WebSearchOpts
	guard          *guard.Guard // optional; nil disables intercept hooks for chat
	nonStreamingFn func() bool  // resolver: use non-streaming (Complete) path? (nil = streaming)
	noaEnabledFn   func() bool  // resolver: use experimental noa compaction? (nil = off)
	maxTokensFn    func() int   // resolver: per-reply output cap (nil/0 = send no cap)
}

func NewChatAgent(prov llm.Provider, model, workDir string, tx *transcript.Store, window int) *ChatAgent {
	return &ChatAgent{prov: prov, model: model, workDir: workDir, tx: tx, window: window}
}

// SetNonStreaming wires a resolver deciding whether chat runs use the
// non-streaming model path (true = non-streaming). nil/unset = streaming.
func (c *ChatAgent) SetNonStreaming(fn func() bool) { c.nonStreamingFn = fn }

func (c *ChatAgent) nonStreaming() bool { return c.nonStreamingFn != nil && c.nonStreamingFn() }

// SetNoaEnabled wires a resolver deciding whether chat runs use the experimental
// noa context-compression mechanism. nil/unset = off (built-in compaction). Read
// per run so the settings toggle takes effect without rebuilding the agent.
func (c *ChatAgent) SetNoaEnabled(fn func() bool) { c.noaEnabledFn = fn }

// SetMaxTokens wires a resolver for the per-reply output cap. nil/unset or 0 =
// send no cap and let the endpoint decide. Read per run, like nonStreaming.
func (c *ChatAgent) SetMaxTokens(fn func() int) { c.maxTokensFn = fn }

func (c *ChatAgent) maxTokens() int {
	if c.maxTokensFn == nil {
		return 0
	}
	return c.maxTokensFn()
}

// SetProxy points the chat agent's WebFetch/Bash at the recording proxy plus the
// CA cert it trusts (empty addr = direct). Kept for parity with the other agents.
func (c *ChatAgent) SetProxy(addr, caCert string) { c.proxyAddr, c.proxyCACert = addr, caCert }

// SetWebSearch selects the web_search backend for the chat agent (off by default).
func (c *ChatAgent) SetWebSearch(o WebSearchOpts) { c.webSearch = o }

// SetGuard attaches a guard (with user-configured intercept rules) to this chat
// agent. Must be called before Chat; safe to call multiple times.
func (c *ChatAgent) SetGuard(g *guard.Guard) { c.guard = g }

// chatWorkDirSpec returns a working-directory notice appended to every chat
// agent's system prompt. Mirrors artifactSpec but without pentest-specific
// wording ("payload", "抓响应体") that would be odd in a general assistant.
func chatWorkDirSpec(workDir string) string {
	return "\n\n**文件输出规约**：需要写文件时，一律写到工作目录 " + workDir + "（这是默认 CWD，相对路径即落在这里，也可用该绝对路径）——不要写 /tmp 或其他绝对路径。"
}

// chatSystem renders the DB-managed prompt body for agentKey. Custom agents have
// no per-key in-code default, so DefaultAssistantPrompt is the render fallback.
func chatSystem(agentKey, dataDir, workDir string) string {
	return renderSystem(agentKey, DefaultAssistantPrompt, chatVars{DataDir: dataDir, Now: nowStr()}) + skillUseGuidance + chatWorkDirSpec(workDir)
}

// chatSystemWithOverride 在给了角色提示时用它替换 DB 渲染结果，其余通用规约保持一致。
func chatSystemWithOverride(agentKey, dataDir, workDir, override string) string {
	if override != "" {
		return override + "\n\n" + skillUseGuidance + chatWorkDirSpec(workDir)
	}
	return chatSystem(agentKey, dataDir, workDir)
}

// chatVars carries the runtime variables a custom agent's prompt may reference.
// DataDir (server data root) + Now (server wall-clock, refreshed each turn) are the
// universal ones; any other {{.X}} fails to render and falls back to
// DefaultAssistantPrompt.
type chatVars struct{ DataDir, Now string }

// Complete 执行一次不带工具的单轮补全（流式收集文本），供工作流 LLM 草稿等结构化生成场景使用。
// 不写会话 transcript、不装配工具，也不会触发拦截/审批；调用方用 ctx 控制超时与取消。
func (c *ChatAgent) Complete(ctx context.Context, system, user string, maxTokens int) (string, error) {
	if c == nil || c.prov == nil {
		return "", fmt.Errorf("LLM 未配置")
	}
	temp := 0.2
	req := llm.CompletionRequest{
		System:      []string{system},
		Messages:    []llm.Message{llm.UserText(user)},
		MaxTokens:   maxTokens,
		Temperature: &temp,
	}
	var sb strings.Builder
	for ev, err := range c.prov.Stream(ctx, req) {
		if err != nil {
			return "", err
		}
		if ev.Type == llm.SETextDelta {
			sb.WriteString(ev.Text)
		}
	}
	return sb.String(), nil
}

// Chat runs ONE turn of a conversation with the agent identified by agentKey,
// resuming prior history keyed by sessionID. maxTurns is the per-turn agent step
// budget (0 = unlimited). maxDuration is the wall-clock run budget per turn
// (0 = unlimited); the timer resets each time Chat is called, so a new user
// message always starts a fresh countdown. webSearch gates network search for
// THIS agent (the global backend/key still come from the chat agent's config,
// but each agent decides on/off). emit receives each execution step (thinking /
// tool_use / tool_result / text / result), tagged with the agent key as the
// worker lane.
func (c *ChatAgent) Chat(ctx context.Context, agentKey, sessionID, message string, maxTurns int, maxDuration time.Duration, webSearch bool, emit func(db.Activity)) (string, error) {
	return c.chat(ctx, agentKey, sessionID, "", message, maxTurns, maxDuration, webSearch, emit)
}

// ChatWithSystem 与 Chat 相同，但用 systemOverride 替换默认的「按 agentKey 渲染」的系统提示。
// 供编排器的内置角色（侦察/验证/汇总）使用：角色提示 + 通用技能/工作目录规约，不落 DB agent。
func (c *ChatAgent) ChatWithSystem(ctx context.Context, agentKey, sessionID, systemOverride, message string, maxTurns int, maxDuration time.Duration, webSearch bool, emit func(db.Activity)) (string, error) {
	return c.chat(ctx, agentKey, sessionID, systemOverride, message, maxTurns, maxDuration, webSearch, emit)
}

// taskToolsContextKey carries a factory that builds task-scoped write tools for a
// bound orchestration conversation (plan_execute / supervisor). It is a factory,
// not a ready slice, because supervisor may run sub-agents concurrently and each
// needs its own ToolSet (write counters are not atomic). Injected via context (not
// a ChatAgent field) because one ChatAgent instance is shared across conversations.
type taskToolsContextKey struct{}

// WithTaskTools attaches a task-tool factory to ctx. A nil factory is a no-op.
func WithTaskTools(ctx context.Context, factory func() []actool.CoreTool) context.Context {
	if factory == nil {
		return ctx
	}
	return context.WithValue(ctx, taskToolsContextKey{}, factory)
}

func taskToolsFactoryFromContext(ctx context.Context) func() []actool.CoreTool {
	factory, _ := ctx.Value(taskToolsContextKey{}).(func() []actool.CoreTool)
	return factory
}

// toolPolicyContextKey 承载编排子角色的工具白名单/黑名单。
// 仅当上下文里显式带上策略时才过滤工具；单兵/普通对话不带该值，行为完全不变。
type toolPolicyContextKey struct{}

type toolPolicy struct {
	allowed []string
	denied  []string
}

// WithToolPolicy 给本轮运行附加工具可见性策略：allowed 非空时只保留命中的工具，
// denied 中的工具始终剔除；支持精确名、全量 "*" 与末尾通配 "xxx*"。
func WithToolPolicy(ctx context.Context, allowed, denied []string) context.Context {
	if len(allowed) == 0 && len(denied) == 0 {
		return ctx
	}
	return context.WithValue(ctx, toolPolicyContextKey{}, &toolPolicy{
		allowed: append([]string(nil), allowed...),
		denied:  append([]string(nil), denied...),
	})
}

func toolPolicyFromContext(ctx context.Context) *toolPolicy {
	p, _ := ctx.Value(toolPolicyContextKey{}).(*toolPolicy)
	return p
}

func toolNameMatches(pattern, name string) bool {
	pattern = strings.TrimSpace(pattern)
	if pattern == "" {
		return false
	}
	if pattern == "*" {
		return true
	}
	if strings.HasSuffix(pattern, "*") {
		return strings.HasPrefix(name, strings.TrimSuffix(pattern, "*"))
	}
	return pattern == name
}

func toolListMatches(patterns []string, name string) bool {
	for _, p := range patterns {
		if toolNameMatches(p, name) {
			return true
		}
	}
	return false
}

func applyToolPolicy(tools []actool.CoreTool, p *toolPolicy) []actool.CoreTool {
	if p == nil || len(tools) == 0 {
		return tools
	}
	out := make([]actool.CoreTool, 0, len(tools))
	for _, t := range tools {
		name := t.Name()
		if len(p.denied) > 0 && toolListMatches(p.denied, name) {
			continue
		}
		if len(p.allowed) > 0 && !toolListMatches(p.allowed, name) {
			continue
		}
		out = append(out, t)
	}
	return out
}

func (c *ChatAgent) chat(ctx context.Context, agentKey, sessionID, systemOverride, message string, maxTurns int, maxDuration time.Duration, webSearch bool, emit func(db.Activity)) (string, error) {
	// gate the global web-search opts by this agent's own flag.
	ws := c.webSearch
	if !webSearch {
		ws.Enabled = false
	}

	// Per-session working directory: <workDir>/sessions/<sessionID>/
	// Isolates file writes across conversations, mirroring how workers use i<intentID>/.
	sessionWorkDir := filepath.Join(c.workDir, "sessions", sessionID)
	_ = os.MkdirAll(sessionWorkDir, 0o755)
	ctx = intercept.WithReviewWorkingDirectory(ctx, sessionWorkDir)

	// Pure assistant: DefaultTools as the base; AugmentTools layers in the key's
	// visible skills/MCP and lets the DB tools table filter/override. DefaultTools
	// have no tools-table rows, so they always pass through.
	base := actool.DefaultTools()
	ctx = WithRunInfo(ctx, RunInfo{SessionID: sessionID})
	tools, def, cleanup := AugmentTools(ctx, agentKey, base)
	defer cleanup()
	// Bound-task write tools are appended AFTER AugmentTools so the DB tools-table
	// filter can't drop them, and any same-named domain tool is replaced by the
	// task-scoped instance (the bound version must win). Built fresh per run so
	// concurrent sub-agents never share a ToolSet.
	var taskTools []actool.CoreTool
	if factory := taskToolsFactoryFromContext(ctx); factory != nil {
		taskTools = factory()
	}
	if len(taskTools) > 0 {
		names := make(map[string]bool, len(taskTools))
		for _, t := range taskTools {
			names[t.Name()] = true
		}
		merged := make([]actool.CoreTool, 0, len(tools)+len(taskTools))
		for _, t := range tools {
			if !names[t.Name()] {
				merged = append(merged, t)
			}
		}
		for _, t := range taskTools {
			merged = append(merged, guardPanic(t))
		}
		tools = merged
	}
	// 项目级事实黑板工具（仅编排上下文注入；单兵不带 ProjectFacts，行为不变）。
	pf := projectFactsFromContext(ctx)
	if pf != nil {
		for _, t := range projectFactTools(pf) {
			tools = append(tools, guardPanic(t))
		}
	}
	// 漏洞情报只读工具（仅编排/专家协作上下文注入；单兵不带 WithVulnIntel，工具与提示均不出现）。
	vi := VulnIntelFromContext(ctx)
	if vi != nil {
		for _, t := range vulnIntelTools(vi) {
			tools = append(tools, guardPanic(t))
		}
	}
	// 编排子角色的工具策略在最后过滤：白名单/黑名单对基础工具与任务写入工具同时生效。
	tools = applyToolPolicy(tools, toolPolicyFromContext(ctx))
	// 编排模式（带 ProjectFacts 上下文）强制启用按需工具披露：非核心工具 schema 不随每轮全量发送，
	// 模型用 SearchExtraTools 检索后再 ExecuteExtraTool 调用；单兵/普通对话仍只受全局开关控制。
	if pf != nil {
		def = deferNonCoreToolsWithMode(tools, def, true)
	}

	chatSys := chatSystemWithOverride(agentKey, c.workDir, sessionWorkDir, systemOverride) + backgroundTaskSection()
	if len(taskTools) > 0 {
		chatSys += findingTrafficGuidance +
			"\n\n**任务写入已绑定**：本会话已绑定任务，report_finding / record_fact / insert_assets 的写入会直接进入该任务的探索图谱、资产与漏洞库。" +
			"凡在本轮确认了可复现的漏洞或风险，必须调用 report_finding 写入（名称、等级、证据引用），否则这条发现不会出现在漏洞库与任务报告里；" +
			"写之前先核实清楚，避免污染任务图谱，也不要重复登记同一漏洞。" +
			"若上方角色提示中提到「独立平台对话没有任务上下文 / 不能直接通过 report_finding 登记」，那是未绑定任务时的旧说明；本会话已绑定任务，以本段为准，可直接调用 report_finding / record_fact / insert_assets 写入当前任务。"
	}
	if pf != nil {
		chatSys += projectFactsGuidance
	}
	if vi != nil {
		chatSys += vulnIntelGuidance
	}
	system, boundary := deferredSystem(chatSys, def)
	opts := agentcore.Options{
		Provider:        c.prov,
		SystemPrompt:    system,
		DynamicBoundary: boundary,
		Tools:           tools,
		DeferredTools:   def.Deferred,
		UnlockSet:       def.Unlock,
		PermissionMode:  permission.ModeBypass,
		EnableWebFetch:  true, // 走记录代理留痕；载入代理 CA 验证 MITM 重签的 HTTPS 证书
		WebFetchProxy:   c.proxyAddr,
		WebFetchCACert:  c.proxyCACert,
		// 联网搜索(可选)。ddgs 无需 key；brave-free 需 BraveKey；tavily 需 TavilyKey。
		// WebSearchProxy 是独立出口代理(http/https/socks5)，与记录流量的 MITM 代理无关；空则直连。
		EnableWebSearch:       ws.Enabled,
		WebSearchBackend:      ws.Backend,
		BraveSearchAPIKey:     ws.BraveKey,
		TavilySearchAPIKey:    ws.TavilyKey,
		DeepSeekSearchBaseURL: ws.DeepSeekBaseURL,
		DeepSeekSearchAPIKey:  ws.DeepSeekAPIKey,
		DeepSeekSearchModel:   ws.DeepSeekModel,
		WebSearchProxy:        ws.Proxy,
		BashEnv:               proxyEnv(c.proxyAddr, c.proxyCACert), // Bash 子命令默认走代理+信任 CA
		WorkingDir:            sessionWorkDir,
		MaxTurns:              maxTurns,
		MaxDuration:           maxDuration,
		Compaction:            compactionConfig(c.window),
		Todos:                 actool.NewTodoStore(),
		// large tool output spills to cmd-output/ under the session dir.
		// 截断上限用 SDK 默认(tool.Capture 的 30000 字符)。
		ToolOutputDir: filepath.Join(sessionWorkDir, "cmd-output"),
		// 命中预算(步数)→ SDK 跑收尾:输出一句总结。Prompt 与收尾轮数按本 agent key 后台可编辑
		// (自定义 agent 各自一份;留空/0 用通用默认:10 轮)。
		Settlement:   wrapupSettlement(agentKey, nil),
		NonStreaming: c.nonStreaming(), // 该 profile 选非流式时走 Provider.Complete
		MaxTokens:    c.maxTokens(),    // 0 = 不发上限,由服务端默认值决定
	}
	if c.guard != nil {
		opts.Hooks = c.guard.Hooks()
	}
	if c.tx != nil { // persist raw human↔AI conversation; one accumulating file per thread
		opts.Transcript = c.tx
		opts.SessionID = sessionID
	}
	// 实验功能:开启后由 noa 接管上下文压缩(归档集中在 <workDir>/noa/<SessionID> 下,持久)。
	enableNoa(&opts, c.noaEnabledFn, c.workDir, "chat-"+sessionID, noaWarn("chat-"+sessionID))
	ctx = attachSideCapture(ctx, &opts)
	s := agentcore.NewSession(opts)
	defer s.Close()
	// reload prior conversation so the agent has context across turns (each Chat is
	// a fresh session). First turn: no file yet → Resume loads nothing and proceeds.
	if c.tx != nil {
		_ = s.Resume(sessionID)
	}
	// re-unlock skill-gated MCPs from prior Skill() calls in the reloaded history so
	// revealed tools stay callable across the fresh session.
	seedUnlockFromHistory(s.Messages(), def.UnlockSkill)
	text, _, err := captureRunSession(ctx, s, message, func(r db.Activity) {
		if emit != nil {
			r.Worker = agentKey
			emit(r)
		}
	})
	return text, err
}
