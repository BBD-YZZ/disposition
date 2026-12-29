package workflow

import (
	"context"
	"strings"
	"testing"
)

func joinTestGraph(strategy string) Graph {
	return Graph{
		Nodes: []Node{
			{ID: "s", Type: NodeStart, Label: "开始"},
			{ID: "a", Type: NodeAgent, Label: "A", Position: Position{X: 200, Y: 100}, Config: map[string]any{
				"instruction": "A", "output_key": "a_out",
			}},
			{ID: "b", Type: NodeAgent, Label: "B", Position: Position{X: 200, Y: 300}, Config: map[string]any{
				"instruction": "B", "output_key": "b_out",
			}},
			{ID: "o", Type: NodeOutput, Label: "输出", Position: Position{X: 420, Y: 200}, Config: map[string]any{
				"output_key": "result", "join_strategy": strategy,
			}},
		},
		Edges: []Edge{
			{Source: "s", Target: "a"},
			{Source: "s", Target: "b"},
			{Source: "a", Target: "o"},
			{Source: "b", Target: "o"},
		},
	}
}

func TestJoinStrategies(t *testing.T) {
	run := func(strategy, aOut, bOut string) string {
		t.Helper()
		g := joinTestGraph(strategy)
		if err := ValidateGraph(&g); err != nil {
			t.Fatalf("graph invalid (%s): %v", strategy, err)
		}
		res := Run(context.Background(), RunOptions{
			RunID: "join-" + strategy, Graph: g, Inputs: map[string]any{"message": "x"},
			Agent: func(_ context.Context, req AgentRequest) (string, error) {
				switch req.Node.ID {
				case "a":
					return aOut, nil
				case "b":
					return bOut, nil
				}
				return "", nil
			},
		})
		if res.Status != StatusCompleted {
			t.Fatalf("run failed (%s): %s", strategy, res.Error)
		}
		out, _ := res.Outputs["result"].(string)
		return out
	}

	merged := run("", "A-out", "B-out")
	if !strings.Contains(merged, "A-out") || !strings.Contains(merged, "B-out") {
		t.Fatalf("默认 all_merge 应拼接两个上游输出: %q", merged)
	}
	if got := run(JoinLastByCanvas, "A-out", "B-out"); got != "B-out" {
		t.Fatalf("last_by_canvas 应取画布最后一个上游 B: %q", got)
	}
	if got := run(JoinFirstNonEmpty, "", "B-out"); got != "B-out" {
		t.Fatalf("first_non_empty 应跳过空上游取 B: %q", got)
	}
	if got := run(JoinAllMerge, "A-out", "B-out"); !strings.Contains(got, "【A】") || !strings.Contains(got, "【B】") {
		t.Fatalf("显式 all_merge 应保持标签拼接语义: %q", got)
	}

	bad := joinTestGraph("bogus")
	if err := ValidateGraph(&bad); err == nil || !strings.Contains(err.Error(), "join_strategy") {
		t.Fatalf("非法 join_strategy 应被校验拒绝: %v", err)
	}
}

func TestRunMetricsBasicCounts(t *testing.T) {
	g := joinTestGraph(JoinAllMerge)
	res := Run(context.Background(), RunOptions{
		RunID: "metrics", Graph: g, Inputs: map[string]any{"message": "x"},
		Agent: func(context.Context, AgentRequest) (string, error) { return "ok", nil },
	})
	if res.Metrics.TotalNodes != 4 || res.Metrics.ExecutedNodes != 4 || res.Metrics.AgentCalls != 2 || res.Metrics.ToolCalls != 0 {
		t.Fatalf("运行指标计数不符: %+v", res.Metrics)
	}
	if res.Metrics.SkippedNodes != 0 || res.Metrics.FailedNodes != 0 || res.Metrics.DurationMS < 0 {
		t.Fatalf("运行指标状态字段不符: %+v", res.Metrics)
	}
}
