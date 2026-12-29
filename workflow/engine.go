package workflow

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// Run 执行一次工作流运行。返回的 Result 始终非空：即使校验失败、节点失败或人工拒绝，
// 也会带上已完成节点记录与当前输出，供上层落库与展示。
func Run(ctx context.Context, opts RunOptions) *Result {
	start := time.Now()
	res := &Result{
		Status:   StatusFailed,
		Outputs:  map[string]any{},
		NodeRuns: []NodeRun{},
		Executed: []string{},
		Skipped:  []string{},
	}
	st := newRunState(opts.Inputs)
	runWorkflow(ctx, opts, st, res)
	res.Outputs = snapshotMap(st.outputs)
	res.Metrics = buildRunMetrics(opts.Graph, res, time.Since(start))
	emitProgress(opts, res, st)
	return res
}

// buildRunMetrics 汇总引擎层运行指标（节点/调用计数与总耗时）。
// token/费用由服务端在运行结束后按 llm_usage 台账与单价配置回填。
func buildRunMetrics(g Graph, res *Result, duration time.Duration) RunMetrics {
	m := RunMetrics{
		TotalNodes:    len(g.Nodes),
		ExecutedNodes: len(res.Executed),
		SkippedNodes:  len(res.Skipped),
		DurationMS:    duration.Milliseconds(),
	}
	for _, nr := range res.NodeRuns {
		switch nr.Status {
		case StatusFailed, StatusRejected, StatusCancelled:
			m.FailedNodes++
		}
		if nr.Status == "skipped" {
			continue
		}
		switch nr.Type {
		case NodeTool:
			m.ToolCalls++
		case NodeAgent:
			m.AgentCalls++
		}
	}
	return m
}

func runWorkflow(ctx context.Context, opts RunOptions, st *runState, res *Result) {
	g := opts.Graph
	normalizeGraph(&g)
	if err := ValidateGraph(&g); err != nil {
		res.Status = StatusFailed
		res.Error = err.Error()
		return
	}
	idx := buildGraphIndex(&g)
	order, err := topoOrder(idx)
	if err != nil {
		res.Status = StatusFailed
		res.Error = err.Error()
		return
	}
	edgeActive := make(map[string]bool, len(g.Edges))
	for _, id := range order {
		if ctx.Err() != nil {
			res.Status = StatusCancelled
			res.Error = "已取消"
			return
		}
		node := idx.nodes[id]
		activeIn := make([]Edge, 0, len(idx.incoming[id]))
		if node.Type != NodeStart {
			for _, e := range idx.incoming[id] {
				if edgeActive[e.ID] {
					activeIn = append(activeIn, e)
				}
			}
		}
		now := time.Now()
		if node.Type != NodeStart && len(activeIn) == 0 {
			// 条件分支未命中：记录 skipped 并继续后续拓扑节点。
			res.Skipped = append(res.Skipped, id)
			res.NodeRuns = append(res.NodeRuns, NodeRun{
				NodeID: id, Type: node.Type, Label: node.Label, Status: "skipped",
				StartedAt: now, FinishedAt: now,
			})
			st.nodeOutputs[id] = map[string]any{"skipped": true}
			emitProgress(opts, res, st)
			continue
		}
		// 计算上游输出（多上游汇聚时按画布顺序拼接各分支输出）。
		switch {
		case node.Type == NodeStart:
			msg := valueString(st.inputs["message"])
			st.lastOutput = map[string]any{"output": msg, "message": msg}
		case len(activeIn) == 1:
			if out := st.nodeOutputs[activeIn[0].Source]; out != nil {
				st.lastOutput = out
			} else {
				st.lastOutput = map[string]any{"output": ""}
			}
		default:
			sortEdgesByCanvas(activeIn, idx.nodes)
			switch CfgString(node.Config, "join_strategy") {
			case JoinLastByCanvas:
				out := st.nodeOutputs[activeIn[len(activeIn)-1].Source]
				if out != nil {
					st.lastOutput = out
				} else {
					st.lastOutput = map[string]any{"output": ""}
				}
			case JoinFirstNonEmpty:
				var picked map[string]any
				for _, e := range activeIn {
					out := st.nodeOutputs[e.Source]
					if out != nil && strings.TrimSpace(valueString(out["output"])) != "" {
						picked = out
						break
					}
				}
				if picked != nil {
					st.lastOutput = picked
				} else {
					st.lastOutput = map[string]any{"output": ""}
				}
			default: // all_merge（默认，保持原有拼接语义）
				var b strings.Builder
				for _, e := range activeIn {
					out := st.nodeOutputs[e.Source]
					label := e.Label
					if label == "" {
						label = nodeDisplayName(idx.nodes[e.Source])
					}
					fmt.Fprintf(&b, "【%s】\n%s\n", label, valueString(out["output"]))
				}
				st.lastOutput = map[string]any{"output": strings.TrimSpace(b.String())}
			}
		}

		out, status, errText := executeNode(ctx, opts, node, st)
		finished := time.Now()
		nr := NodeRun{
			NodeID: id, Type: node.Type, Label: node.Label, Status: status,
			Error: errText, StartedAt: now, FinishedAt: finished, DurationMS: finished.Sub(now).Milliseconds(),
		}
		if out != nil {
			nr.Output = clipRunes(valueString(out["output"]), 8000)
		}
		res.NodeRuns = append(res.NodeRuns, nr)
		if status != StatusCompleted {
			res.Status = status
			res.Error = errText
			emitProgress(opts, res, st)
			return
		}
		res.Executed = append(res.Executed, id)
		if out == nil {
			out = map[string]any{}
		}
		st.nodeOutputs[id] = out
		st.lastOutput = out
		// 决定本次节点激活哪些出边。
		for edgeIdx, e := range idx.outgoing[id] {
			if edgeActiveFor(node, out, e, edgeIdx, st) {
				edgeActive[e.ID] = true
			}
		}
		emitProgress(opts, res, st)
	}
	res.Status = StatusCompleted
}

// topoOrder 返回按画布位置稳定排序的拓扑序。
func topoOrder(idx *graphIndex) ([]string, error) {
	inDeg := make(map[string]int, len(idx.nodes))
	for id := range idx.nodes {
		inDeg[id] = len(idx.incoming[id])
	}
	var queue []string
	for id, d := range inDeg {
		if d == 0 {
			queue = append(queue, id)
		}
	}
	sortNodeIDsByCanvas(queue, idx.nodes)
	order := make([]string, 0, len(idx.nodes))
	for len(queue) > 0 {
		id := queue[0]
		queue = queue[1:]
		order = append(order, id)
		for _, e := range idx.outgoing[id] {
			inDeg[e.Target]--
			if inDeg[e.Target] == 0 {
				queue = append(queue, e.Target)
				sortNodeIDsByCanvas(queue, idx.nodes)
			}
		}
	}
	if len(order) != len(idx.nodes) {
		return nil, fmt.Errorf("工作流存在环路")
	}
	return order, nil
}

// edgeActiveFor 决定一条出边是否被激活：条件节点按分支标签命中，其余节点按连线条件（可选）。
func edgeActiveFor(node Node, out map[string]any, e Edge, edgeIdx int, st *runState) bool {
	if node.Type == NodeCondition {
		matched, _ := out["matched"].(bool)
		hint := branchHint(e)
		if hint == "" {
			switch edgeIdx {
			case 0:
				hint = "true"
			case 1:
				hint = "false"
			}
		}
		return (hint == "true" && matched) || (hint == "false" && !matched)
	}
	if cond := edgeCondition(e); cond != "" {
		return evalCondition(cond, st)
	}
	return true
}

func executeNode(ctx context.Context, opts RunOptions, node Node, st *runState) (out map[string]any, status string, errText string) {
	cfg := node.Config
	switch node.Type {
	case NodeStart:
		msg := valueString(st.inputs["message"])
		return map[string]any{"output": msg, "message": msg, "inputs": st.inputs}, StatusCompleted, ""
	case NodeCondition:
		matched := evalCondition(CfgString(cfg, "expression"), st)
		return map[string]any{"matched": matched, "output": strconv.FormatBool(matched)}, StatusCompleted, ""
	case NodeOutput:
		key := CfgString(cfg, "output_key")
		if key == "" {
			key = "result"
		}
		val := st.resolveOutputValue(cfg)
		st.outputs[key] = val
		return map[string]any{"output": valueString(val), "output_key": key}, StatusCompleted, ""
	case NodeEnd:
		return map[string]any{"output": valueString(st.lastOutput["output"])}, StatusCompleted, ""
	case NodeAgent:
		if opts.Agent == nil {
			return map[string]any{}, StatusFailed, "未配置 Agent 执行器"
		}
		resp, err := opts.Agent(ctx, AgentRequest{RunID: opts.RunID, Node: node, Message: st.buildAgentMessage(cfg)})
		if err != nil {
			if ctx.Err() != nil {
				return map[string]any{}, StatusCancelled, "已取消"
			}
			return map[string]any{}, StatusFailed, err.Error()
		}
		if key := CfgString(cfg, "output_key"); key != "" {
			st.outputs[key] = resp
		}
		return map[string]any{"output": resp, "agent_key": CfgString(cfg, "agent_key")}, StatusCompleted, ""
	case NodeTool:
		if opts.Tool == nil {
			return map[string]any{}, StatusFailed, "未配置工具执行器"
		}
		args, err := st.resolveToolArguments(cfg)
		if err != nil {
			return map[string]any{}, StatusFailed, err.Error()
		}
		// 工具节点超时：默认 120 秒，最大 1800 秒；到点取消 ctx 并标记失败。
		seconds := CfgInt(cfg, "timeout_seconds", DefaultToolTimeoutSeconds)
		if seconds <= 0 {
			seconds = DefaultToolTimeoutSeconds
		}
		if seconds > MaxToolTimeoutSeconds {
			seconds = MaxToolTimeoutSeconds
		}
		toolCtx, cancel := context.WithTimeout(ctx, time.Duration(seconds)*time.Second)
		res, isErr, err := opts.Tool(toolCtx, ToolRequest{RunID: opts.RunID, Node: node, Arguments: args})
		timedOut := toolCtx.Err() == context.DeadlineExceeded
		cancel()
		if err == nil && timedOut {
			err = context.DeadlineExceeded
		}
		if err != nil {
			if ctx.Err() != nil {
				return map[string]any{}, StatusCancelled, "已取消"
			}
			if timedOut {
				return map[string]any{}, StatusFailed, fmt.Sprintf("工具节点执行超时（%d 秒）", seconds)
			}
			return map[string]any{}, StatusFailed, err.Error()
		}
		if key := CfgString(cfg, "output_key"); key != "" {
			st.outputs[key] = res
		}
		if isErr {
			msg := strings.TrimSpace(res)
			if msg == "" {
				msg = "工具返回错误"
			}
			return map[string]any{"output": res, "tool_name": CfgString(cfg, "tool_name")}, StatusFailed, msg
		}
		return map[string]any{"output": res, "tool_name": CfgString(cfg, "tool_name")}, StatusCompleted, ""
	case NodeHITL:
		if opts.Approve == nil {
			return map[string]any{}, StatusFailed, "未配置人工审批执行器"
		}
		prompt := strings.TrimSpace(st.resolveTemplate(CfgString(cfg, "prompt")))
		if prompt == "" {
			prompt = strings.TrimSpace(valueString(st.lastOutput["output"]))
		}
		if prompt == "" {
			prompt = "请确认是否继续执行后续节点"
		}
		reviewer := CfgString(cfg, "reviewer")
		if reviewer == "" {
			reviewer = "human"
		}
		approved, comment, err := opts.Approve(ctx, ApprovalRequest{RunID: opts.RunID, Node: node, Prompt: prompt, Reviewer: reviewer})
		hitlOut := map[string]any{"output": prompt, "approved": approved, "comment": comment}
		if err != nil {
			if ctx.Err() != nil {
				return hitlOut, StatusCancelled, "已取消"
			}
			return hitlOut, StatusFailed, err.Error()
		}
		if !approved {
			reason := strings.TrimSpace(comment)
			if reason == "" {
				reason = "人工审批拒绝"
			}
			return hitlOut, StatusRejected, reason
		}
		return hitlOut, StatusCompleted, ""
	default:
		return map[string]any{}, StatusFailed, "未知节点类型: " + node.Type
	}
}

func snapshotMap(m map[string]any) map[string]any {
	out := make(map[string]any, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

func emitProgress(opts RunOptions, res *Result, st *runState) {
	if opts.OnProgress == nil {
		return
	}
	opts.OnProgress(Event{
		RunID:    opts.RunID,
		NodeRuns: append([]NodeRun(nil), res.NodeRuns...),
		Outputs:  snapshotMap(st.outputs),
		Executed: append([]string(nil), res.Executed...),
		Skipped:  append([]string(nil), res.Skipped...),
	})
}
