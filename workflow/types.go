// Package workflow 实现可复用的工作流节点引擎（DAG）：
// 图定义校验、变量池与模板替换、条件表达式、start/agent/tool/condition/hitl/output/end 节点执行，
// 以及从自然语言生成草稿。
//
// 设计约束：引擎不依赖 server / agent，具体节点能力（Agent 运行、内置工具执行、人工审批）
// 通过回调注入，便于单测与复用；工作流是「固定剧本」扩展能力，不改变单兵与对话编排路径。
package workflow

import (
	"context"
	"time"
)

// 节点类型常量（与前端画布调色板保持一致）。
const (
	NodeStart     = "start"
	NodeAgent     = "agent"
	NodeTool      = "tool"
	NodeCondition = "condition"
	NodeHITL      = "hitl"
	NodeOutput    = "output"
	NodeEnd       = "end"
)

// 运行终态。
const (
	StatusCompleted = "completed"
	StatusFailed    = "failed"
	StatusRejected  = "rejected"
	StatusCancelled = "cancelled"
)

// 工具节点默认与最大超时（秒）。节点未配置 timeout_seconds 时使用默认值。
const (
	DefaultToolTimeoutSeconds = 120
	MaxToolTimeoutSeconds     = 1800
)

// 多上游汇聚策略：节点有多个上游同时激活时如何生成 previous.output。
// 默认 all_merge（按画布顺序拼接各分支输出）；未知值在保存/运行前校验拒绝。
const (
	JoinAllMerge      = "all_merge"
	JoinLastByCanvas  = "last_by_canvas"
	JoinFirstNonEmpty = "first_non_empty"
)

// IsValidJoinStrategy 判断 join_strategy 配置是否合法（空串表示默认 all_merge）。
func IsValidJoinStrategy(v string) bool {
	switch v {
	case "", JoinAllMerge, JoinLastByCanvas, JoinFirstNonEmpty:
		return true
	default:
		return false
	}
}

// Position 是节点在画布上的坐标。
type Position struct {
	X float64 `json:"x"`
	Y float64 `json:"y"`
}

// Node 是工作流的一个节点。Config 字段随节点类型不同：
//   - agent: agent_key / instruction / output_key / max_turns / timeout_seconds / input_binding
//   - tool: tool_name / arguments(JSON 字符串，可含 {{模板}}) / output_key / timeout_seconds
//   - condition: expression（支持 && || == != > >= < <= contains matches）
//   - hitl: prompt / reviewer
//   - output: output_key / static_value 或 source_binding
type Node struct {
	ID       string         `json:"id"`
	Type     string         `json:"type"`
	Label    string         `json:"label,omitempty"`
	Position Position       `json:"position"`
	Config   map[string]any `json:"config,omitempty"`
}

// Edge 是节点之间的有向连线。条件节点出边需在 Config.branch 或 Label 标记 true/false。
type Edge struct {
	ID     string         `json:"id,omitempty"`
	Source string         `json:"source"`
	Target string         `json:"target"`
	Label  string         `json:"label,omitempty"`
	Config map[string]any `json:"config,omitempty"`
}

// Graph 是一张完整的工作流图。
type Graph struct {
	Nodes  []Node         `json:"nodes"`
	Edges  []Edge         `json:"edges"`
	Config map[string]any `json:"config,omitempty"`
}

// NodeRun 是单个节点的执行记录（含被条件跳过的节点）。
type NodeRun struct {
	NodeID     string    `json:"node_id"`
	Type       string    `json:"type"`
	Label      string    `json:"label,omitempty"`
	Status     string    `json:"status"` // completed | failed | rejected | skipped | cancelled
	Output     string    `json:"output,omitempty"`
	Error      string    `json:"error,omitempty"`
	StartedAt  time.Time `json:"started_at"`
	FinishedAt time.Time `json:"finished_at"`
	DurationMS int64     `json:"duration_ms"`
	// Agent 节点消耗的 LLM token/费用（由服务端在运行结束后按用量台账回填）。
	InputTokens      int     `json:"input_tokens,omitempty"`
	OutputTokens     int     `json:"output_tokens,omitempty"`
	CacheReadTokens  int     `json:"cache_read_tokens,omitempty"`
	CacheWriteTokens int     `json:"cache_write_tokens,omitempty"`
	CostUSD          float64 `json:"cost_usd,omitempty"`
}

// PendingHitl 描述运行停在哪个人工审批节点；PendingID 为全局审批中心（intercept_pending）的记录号。
type PendingHitl struct {
	NodeID    string `json:"node_id"`
	Label     string `json:"label,omitempty"`
	Prompt    string `json:"prompt"`
	Reviewer  string `json:"reviewer"`
	PendingID int64  `json:"pending_id,omitempty"`
}

// AgentRequest 是 Agent 节点调用外部执行器时的入参。
type AgentRequest struct {
	RunID   string
	Node    Node
	Message string
}

// AgentInvoker 执行一个 Agent 节点并返回最终文本。
type AgentInvoker func(ctx context.Context, req AgentRequest) (string, error)

// ToolRequest 是工具节点调用外部执行器时的入参（参数模板已解析）。
type ToolRequest struct {
	RunID     string
	Node      Node
	Arguments map[string]any
}

// ToolInvoker 直接调用一个工具；isError 表示工具返回了错误结果。
type ToolInvoker func(ctx context.Context, req ToolRequest) (output string, isError bool, err error)

// ApprovalRequest 是 HITL 节点请求人工审批时的入参。
type ApprovalRequest struct {
	RunID    string
	Node     Node
	Prompt   string
	Reviewer string
}

// ApprovalFunc 阻塞等待人工决策；approved=false 表示拒绝（comment 作为拒绝原因）。
type ApprovalFunc func(ctx context.Context, req ApprovalRequest) (approved bool, comment string, err error)

// Event 是运行进度快照，供调用方持久化到运行记录。
type Event struct {
	RunID    string         `json:"run_id"`
	NodeRuns []NodeRun      `json:"node_runs"`
	Outputs  map[string]any `json:"outputs"`
	Executed []string       `json:"executed"`
	Skipped  []string       `json:"skipped"`
}

// RunOptions 控制一次工作流运行。
type RunOptions struct {
	RunID      string
	Graph      Graph
	Inputs     map[string]any
	Agent      AgentInvoker
	Tool       ToolInvoker
	Approve    ApprovalFunc
	OnProgress func(Event)
}

// Result 是一次运行的完整结果。
type Result struct {
	Status   string         `json:"status"`
	Outputs  map[string]any `json:"outputs"`
	NodeRuns []NodeRun      `json:"node_runs"`
	Executed []string       `json:"executed"`
	Skipped  []string       `json:"skipped"`
	Error    string         `json:"error,omitempty"`
	Metrics  RunMetrics     `json:"metrics"`
}

// RunMetrics 是一次工作流的运行指标：节点/调用计数、用时，以及服务端回填的 LLM token/费用。
// CostUSD 为按模型单价配置（每百万 token）计算出的估算费用；未配置单价的模型不计入费用，
// 此时 Priced=false 且 UnpricedModels 列出缺失单价的模型。
type RunMetrics struct {
	TotalNodes       int      `json:"total_nodes"`
	ExecutedNodes    int      `json:"executed_nodes"`
	SkippedNodes     int      `json:"skipped_nodes"`
	FailedNodes      int      `json:"failed_nodes"`
	ToolCalls        int      `json:"tool_calls"`
	AgentCalls       int      `json:"agent_calls"`
	LLMCalls         int      `json:"llm_calls"`
	InputTokens      int      `json:"input_tokens"`
	OutputTokens     int      `json:"output_tokens"`
	CacheReadTokens  int      `json:"cache_read_tokens"`
	CacheWriteTokens int      `json:"cache_write_tokens"`
	TotalTokens      int      `json:"total_tokens"`
	CostUSD          float64  `json:"cost_usd"`
	Priced           bool     `json:"priced"`
	Currency         string   `json:"currency,omitempty"`
	UnpricedModels   []string `json:"unpriced_models,omitempty"`
	DurationMS       int64    `json:"duration_ms"`
}
