package server

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	actool "github.com/Autumn-27/norma/tool"
)

func stubMCPTool(name string, run func(ctx context.Context, in json.RawMessage) (actool.Result, error)) actool.CoreTool {
	return actool.Build(actool.Spec{
		Name: name, Description: "stub", Schema: map[string]any{"type": "object"},
		Run: func(ctx context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			return run(ctx, in)
		},
	})
}

func TestMCPGuardConcurrencySlot(t *testing.T) {
	guard := newMCPServerGuard(1)
	var active, maxActive atomic.Int32
	tool := stubMCPTool("mcp__s__t", func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
		cur := active.Add(1)
		for {
			old := maxActive.Load()
			if cur <= old || maxActive.CompareAndSwap(old, cur) {
				break
			}
		}
		time.Sleep(80 * time.Millisecond)
		active.Add(-1)
		return actool.Text("ok"), nil
	})
	guarded := wrapMCPToolGuard(tool, guard)
	var wg sync.WaitGroup
	for range 3 {
		wg.Go(func() {
			if _, err := guarded.Call(context.Background(), json.RawMessage(`{}`), nil); err != nil {
				t.Errorf("Call error: %v", err)
			}
		})
	}
	wg.Wait()
	if maxActive.Load() != 1 {
		t.Fatalf("并发槽未生效: maxActive=%d", maxActive.Load())
	}
}

func TestMCPGuardBreakerAndHalfOpen(t *testing.T) {
	guard := newMCPServerGuard(2)
	var calls atomic.Int32
	var failMode atomic.Bool
	failMode.Store(true)
	tool := stubMCPTool("mcp__b__t", func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
		calls.Add(1)
		if failMode.Load() {
			return actool.Errorf("Error: dial tcp 127.0.0.1:1: connection refused"), nil
		}
		return actool.Text("ok"), nil
	})
	guarded := wrapMCPToolGuard(tool, guard)

	for range mcpGuardFailThreshold {
		if _, err := guarded.Call(context.Background(), json.RawMessage(`{}`), nil); err != nil {
			t.Fatalf("Call error: %v", err)
		}
	}
	if failures, openUntil := guard.snapshot(); failures != mcpGuardFailThreshold || openUntil.IsZero() {
		t.Fatalf("连续失败后应熔断: failures=%d openUntil=%v", failures, openUntil)
	}
	before := calls.Load()
	res, _ := guarded.Call(context.Background(), json.RawMessage(`{}`), nil)
	if calls.Load() != before {
		t.Fatalf("熔断期内不应调用底层工具")
	}
	if !res.IsError || !strings.Contains(res.Flatten(), "熔断") {
		t.Fatalf("熔断期内应返回明确错误: %+v / %s", res.IsError, res.Flatten())
	}

	// 模拟冷却期结束：半开探测成功则恢复。
	guard.mu.Lock()
	guard.openUntil = time.Now().Add(-time.Second)
	guard.mu.Unlock()
	failMode.Store(false)
	res, err := guarded.Call(context.Background(), json.RawMessage(`{}`), nil)
	if err != nil || res.IsError {
		t.Fatalf("半开探测成功应恢复: res=%+v err=%v", res.IsError, err)
	}
	if calls.Load() != before+1 {
		t.Fatalf("半开探测应恰好放行一次底层调用，实际增量 %d", calls.Load()-before)
	}
	if failures, openUntil := guard.snapshot(); failures != 0 || !openUntil.IsZero() {
		t.Fatalf("恢复后应清空熔断状态: failures=%d openUntil=%v", failures, openUntil)
	}
}

func TestMCPGuardBusinessErrorDoesNotTrip(t *testing.T) {
	guard := newMCPServerGuard(2)
	tool := stubMCPTool("mcp__biz__t", func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
		return actool.Errorf("Error: invalid argument: target is required"), nil
	})
	guarded := wrapMCPToolGuard(tool, guard)
	for range mcpGuardFailThreshold + 3 {
		_, _ = guarded.Call(context.Background(), json.RawMessage(`{}`), nil)
	}
	if failures, openUntil := guard.snapshot(); failures != 0 || !openUntil.IsZero() {
		t.Fatalf("业务错误不应触发熔断: failures=%d openUntil=%v", failures, openUntil)
	}

	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	if mcpToolCallFailed(canceled, actool.Errorf("Error: context canceled"), nil) {
		t.Fatal("用户取消不应计入 MCP 失败")
	}
	if !mcpToolCallFailed(context.Background(), actool.Result{}, errors.New("boom")) {
		t.Fatal("非空 error 应计入 MCP 失败")
	}
	if !mcpToolCallFailed(context.Background(), actool.Errorf("Error: dial tcp: connection refused"), nil) {
		t.Fatal("传输类错误应计入 MCP 失败")
	}
}
