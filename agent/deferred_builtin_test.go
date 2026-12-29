package agent

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
)

func stubTool(name string) actool.CoreTool {
	return actool.Build(actool.Spec{
		Name:        name,
		Description: name + " 说明",
		Schema:      map[string]any{"type": "object", "properties": map[string]any{}},
		ReadOnly:    func(json.RawMessage) bool { return true },
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Allowed()
		},
		Run: func(context.Context, json.RawMessage, *actool.ToolContext) (actool.Result, error) {
			return actool.Text("ok"), nil
		},
	})
}

func withDeferSwitch(t *testing.T, on bool) {
	t.Helper()
	prev := ToolDeferBuiltin
	ToolDeferBuiltin = func() bool { return on }
	t.Cleanup(func() { ToolDeferBuiltin = prev })
}

func TestBackgroundTaskToolsStayInline(t *testing.T) {
	withDeferSwitch(t, true)
	// 后台任务的取回入口即使出现在工具列表里也必须保持 inline，否则模型起了
	// 后台任务却看不到拿结果的工具。
	tools := []actool.CoreTool{
		stubTool("Bash"), stubTool("TaskOutput"), stubTool("TaskStop"), stubTool("TaskList"), stubTool("Monitor"),
		stubTool("upsert_asset"),
	}
	got := deferNonCoreTools(tools, DeferredInfo{Unlock: actool.NewUnlockSet()})
	if len(got.Deferred) != 1 || got.Deferred[0] != "upsert_asset" {
		t.Fatalf("只应 defer 域工具，got %v", got.Deferred)
	}
}

func TestBackgroundTaskSectionRespectsDisableSwitch(t *testing.T) {
	t.Setenv("AGENT_CORE_DISABLE_BACKGROUND_TASKS", "")
	sec := backgroundTaskSection()
	for _, want := range []string{"run_in_background", "TaskOutput", "TaskStop", "Monitor"} {
		if !strings.Contains(sec, want) {
			t.Fatalf("提示缺少 %s: %q", want, sec)
		}
	}
	t.Setenv("AGENT_CORE_DISABLE_BACKGROUND_TASKS", "1")
	if got := backgroundTaskSection(); got != "" {
		t.Fatalf("禁用后台任务时应返回空提示，got %q", got)
	}
}

func TestDeferNonCoreToolsOffKeepsEverythingInline(t *testing.T) {
	withDeferSwitch(t, false)
	tools := []actool.CoreTool{stubTool("Bash"), stubTool("upsert_asset")}
	def := DeferredInfo{}
	got := deferNonCoreTools(tools, def)
	if len(got.Deferred) != 0 {
		t.Fatalf("关闭时不应 defer 任何工具，got %v", got.Deferred)
	}
	if got.FindingGuidance != "" {
		t.Fatalf("关闭时不应追加提示，got %q", got.FindingGuidance)
	}
}

func TestDeferNonCoreToolsMovesOnlyNonCore(t *testing.T) {
	withDeferSwitch(t, true)
	tools := []actool.CoreTool{
		stubTool("Bash"),
		stubTool("Read"),
		stubTool("shell_open"),
		stubTool("mcp__scan__list_projects"),
		stubTool("upsert_asset"),
		stubTool("exploration_next_step"),
	}
	unlock := actool.NewUnlockSet()
	got := deferNonCoreTools(tools, DeferredInfo{Unlock: unlock})

	wantDeferred := map[string]bool{"upsert_asset": true, "exploration_next_step": true}
	if len(got.Deferred) != len(wantDeferred) {
		t.Fatalf("deferred 数量不对: %v", got.Deferred)
	}
	for _, n := range got.Deferred {
		if !wantDeferred[n] {
			t.Fatalf("不应 defer %q", n)
		}
	}
	// 名称仍在工具列表里（schema 由 SDK 隐藏，执行走 ExecuteExtraTool）
	if len(tools) != 6 {
		t.Fatalf("原工具列表不应被裁剪")
	}
	// 已 defer 的工具必须可执行，否则模型检索到却调不动
	exec := actool.NewExecuteExtraTool(actool.NewRegistry(tools...), unlock)
	call, _ := json.Marshal(map[string]any{"tool_name": "upsert_asset", "params": map[string]any{}})
	if _, err := exec.Call(context.Background(), call, nil); err != nil {
		t.Fatalf("已解锁的 deferred 工具应可执行: %v", err)
	}
	if !strings.Contains(got.FindingGuidance, "SearchExtraTools") {
		t.Fatalf("提示里缺少检索指引: %q", got.FindingGuidance)
	}
	if !strings.Contains(got.FindingGuidance, "2 个工具") {
		t.Fatalf("提示里应给出数量: %q", got.FindingGuidance)
	}
}

func TestDeferNonCoreToolsSkipsAlreadyDeferred(t *testing.T) {
	withDeferSwitch(t, true)
	tools := []actool.CoreTool{stubTool("upsert_asset")}
	got := deferNonCoreTools(tools, DeferredInfo{Deferred: []string{"upsert_asset"}})
	if len(got.Deferred) != 1 {
		t.Fatalf("不应重复加入: %v", got.Deferred)
	}
}

func TestDeferNonCoreToolsNoCandidateAddsNoHint(t *testing.T) {
	withDeferSwitch(t, true)
	tools := []actool.CoreTool{stubTool("Bash"), stubTool("Skill")}
	got := deferNonCoreTools(tools, DeferredInfo{})
	if len(got.Deferred) != 0 || got.FindingGuidance != "" {
		t.Fatalf("全是核心工具时不应产生改动: %v %q", got.Deferred, got.FindingGuidance)
	}
}
