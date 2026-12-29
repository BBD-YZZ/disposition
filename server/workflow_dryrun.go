package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"

	"github.com/BBD-YZZ/disposition/workflow"
)

// workflowDryRunReq 是工作流试运行请求：直接传当前画布图（支持未保存修改）。
type workflowDryRunReq struct {
	Graph   *workflow.Graph `json:"graph"`
	Inputs  map[string]any  `json:"inputs"`
	Message string          `json:"message"`
}

// pgDryRunWorkflow 模拟运行一次工作流：
//   - 真实执行 start/condition/output/end 节点，按模板与表达式解析参数/分支；
//   - Agent/工具节点不产生真实调用与副作用，只返回占位输出（展示解析后的指令/参数）；
//   - HITL 自动通过；不写运行记录/活动/审批单，只返回节点轨迹与输出变量。
func (s *Server) pgDryRunWorkflow(w http.ResponseWriter, r *http.Request) {
	if pg := s.pg(w); pg == nil {
		return
	}
	var req workflowDryRunReq
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	if req.Graph == nil {
		writeErr(w, 400, "graph 不能为空")
		return
	}
	inputs := make(map[string]any, len(req.Inputs)+1)
	for k, v := range req.Inputs {
		inputs[k] = v
	}
	msg := strings.TrimSpace(req.Message)
	if msg == "" {
		if existing, ok := inputs["message"].(string); ok && strings.TrimSpace(existing) != "" {
			msg = strings.TrimSpace(existing)
		} else {
			msg = "（试运行输入）"
		}
	}
	if runes := []rune(msg); len(runes) > 4000 {
		msg = string(runes[:4000]) + "…"
	}
	inputs["message"] = msg

	res := workflow.Run(r.Context(), workflow.RunOptions{
		RunID:  "dry-run",
		Graph:  *req.Graph,
		Inputs: inputs,
		Agent: func(_ context.Context, req workflow.AgentRequest) (string, error) {
			label := req.Node.Label
			if label == "" {
				label = req.Node.ID
			}
			return fmt.Sprintf("【试运行】Agent 节点「%s」未真实调用模型。\n解析后的节点输入：\n%s", label, planClip(req.Message, 1200)), nil
		},
		Tool: func(_ context.Context, req workflow.ToolRequest) (string, bool, error) {
			label := req.Node.Label
			if label == "" {
				label = req.Node.ID
			}
			toolName := workflow.CfgString(req.Node.Config, "tool_name")
			argsJSON, _ := json.MarshalIndent(req.Arguments, "", "  ")
			return fmt.Sprintf("【试运行】工具节点「%s」未真实执行。\n工具：%s\n解析后的参数：\n%s", label, toolName, planClip(string(argsJSON), 1500)), false, nil
		},
		Approve: func(_ context.Context, req workflow.ApprovalRequest) (bool, string, error) {
			return true, "试运行自动通过", nil
		},
	})
	writeJSON(w, 200, map[string]any{
		"dry_run":   true,
		"status":    res.Status,
		"error":     res.Error,
		"outputs":   res.Outputs,
		"node_runs": res.NodeRuns,
		"executed":  res.Executed,
		"skipped":   res.Skipped,
		"metrics":   res.Metrics,
	})
}
