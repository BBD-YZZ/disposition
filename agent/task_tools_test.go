package agent

import (
	"context"
	"testing"

	actool "github.com/Autumn-27/norma/tool"
)

// TaskWriteTools must expose the task-scoped write/read subset even when the
// ToolSet is built with nil stores — construction is lazy, handlers guard stores.
func TestTaskWriteToolsSubset(t *testing.T) {
	tools := NewToolSet(nil, "chat").TaskWriteTools()
	got := map[string]bool{}
	for _, tl := range tools {
		got[tl.Name()] = true
	}
	for _, want := range []string{"graph_overview", "list_findings", "list_assets", "report_finding", "record_fact", "insert_assets"} {
		if !got[want] {
			t.Fatalf("TaskWriteTools missing %q (got %v)", want, got)
		}
	}
}

// WithTaskTools round-trips the factory through context; nil is a no-op.
func TestWithTaskToolsContext(t *testing.T) {
	if taskToolsFactoryFromContext(context.Background()) != nil {
		t.Fatal("background ctx should have no task-tool factory")
	}
	if got := WithTaskTools(context.Background(), nil); taskToolsFactoryFromContext(got) != nil {
		t.Fatal("WithTaskTools(nil) should be a no-op")
	}
	factory := func() []actool.CoreTool {
		return []actool.CoreTool{NewToolSet(nil, "chat").addFinding()}
	}
	ctx := WithTaskTools(context.Background(), factory)
	got := taskToolsFactoryFromContext(ctx)
	if got == nil {
		t.Fatal("factory not stored")
	}
	tools := got()
	if len(tools) != 1 || tools[0].Name() != "report_finding" {
		t.Fatalf("unexpected task tools: %v", tools)
	}
}
