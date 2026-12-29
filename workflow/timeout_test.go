package workflow

import (
	"context"
	"strings"
	"testing"
	"time"
)

func toolTimeoutGraph(timeoutSeconds any) Graph {
	toolCfg := map[string]any{
		"tool_name":  "probe",
		"output_key": "result",
	}
	if timeoutSeconds != nil {
		toolCfg["timeout_seconds"] = timeoutSeconds
	}
	return Graph{
		Nodes: []Node{
			{ID: "start", Type: NodeStart, Label: "开始"},
			{ID: "tool", Type: NodeTool, Label: "探测", Config: toolCfg},
			{ID: "out", Type: NodeOutput, Label: "输出", Config: map[string]any{
				"output_key": "result",
				"source_binding": map[string]any{
					"from": "outputs", "field": "result",
				},
			}},
		},
		Edges: []Edge{
			{ID: "e1", Source: "start", Target: "tool"},
			{ID: "e2", Source: "tool", Target: "out"},
		},
	}
}

func TestRunToolNodeTimeout(t *testing.T) {
	var gotDeadline bool
	res := Run(context.Background(), RunOptions{
		RunID:  "timeout-run",
		Graph:  toolTimeoutGraph(1),
		Inputs: map[string]any{"message": "test"},
		Tool: func(ctx context.Context, req ToolRequest) (string, bool, error) {
			_, gotDeadline = ctx.Deadline()
			<-ctx.Done()
			return "", false, ctx.Err()
		},
	})
	if !gotDeadline {
		t.Fatal("tool node should run under a deadline")
	}
	if res.Status != StatusFailed {
		t.Fatalf("status=%s, want failed (err=%s)", res.Status, res.Error)
	}
	if !strings.Contains(res.Error, "工具节点执行超时（1 秒）") {
		t.Fatalf("unexpected timeout error: %q", res.Error)
	}
	if len(res.NodeRuns) == 0 || res.NodeRuns[len(res.NodeRuns)-1].Status != StatusFailed {
		t.Fatalf("node run should be marked failed: %+v", res.NodeRuns)
	}
}

func TestRunToolNodeDefaultTimeout(t *testing.T) {
	var remaining time.Duration
	res := Run(context.Background(), RunOptions{
		RunID:  "default-timeout-run",
		Graph:  toolTimeoutGraph(nil),
		Inputs: map[string]any{"message": "test"},
		Tool: func(ctx context.Context, req ToolRequest) (string, bool, error) {
			if dl, ok := ctx.Deadline(); ok {
				remaining = time.Until(dl)
			}
			return "ok", false, nil
		},
	})
	if res.Status != StatusCompleted {
		t.Fatalf("status=%s, want completed (err=%s)", res.Status, res.Error)
	}
	if remaining < 100*time.Second || remaining > 121*time.Second {
		t.Fatalf("default tool deadline=%v, want about %ds", remaining, DefaultToolTimeoutSeconds)
	}
}

func TestRunToolNodeParentCancelStaysCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	res := Run(ctx, RunOptions{
		RunID:  "cancel-run",
		Graph:  toolTimeoutGraph(30),
		Inputs: map[string]any{"message": "test"},
		Tool: func(toolCtx context.Context, req ToolRequest) (string, bool, error) {
			cancel()
			<-toolCtx.Done()
			return "", false, toolCtx.Err()
		},
	})
	if res.Status != StatusCancelled {
		t.Fatalf("status=%s, want cancelled (err=%s)", res.Status, res.Error)
	}
}
