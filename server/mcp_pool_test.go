package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/BBD-YZZ/disposition/db"
)

func TestMCPPoolReuseRefreshAndSweep(t *testing.T) {
	closeMCPPool()
	t.Cleanup(closeMCPPool)

	var initCalls, listCalls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			ID     json.RawMessage `json:"id"`
			Method string          `json:"method"`
			Params struct {
				Name string `json:"name"`
			} `json:"params"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "invalid JSON-RPC request", http.StatusBadRequest)
			return
		}
		if req.Method == "notifications/initialized" {
			w.WriteHeader(http.StatusAccepted)
			return
		}
		var result any
		switch req.Method {
		case "initialize":
			initCalls.Add(1)
			result = map[string]any{
				"protocolVersion": "2025-06-18",
				"capabilities":    map[string]any{"tools": map[string]any{}},
				"serverInfo":      map[string]any{"name": "pool-fixture", "version": "1"},
			}
		case "tools/list":
			listCalls.Add(1)
			result = map[string]any{"tools": []any{map[string]any{
				"name": "echo", "description": "echo fixture",
				"inputSchema": map[string]any{"type": "object", "properties": map[string]any{}},
			}}}
		case "tools/call":
			result = map[string]any{"content": []any{map[string]any{"type": "text", "text": "pool-ok"}}}
		default:
			http.Error(w, "unsupported method", http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": result})
	}))
	t.Cleanup(srv.Close)

	m := &db.MCPServer{
		ID: time.Now().UnixNano(), Name: "pool-test", Transport: "http", URL: srv.URL,
		Env: json.RawMessage(`{}`), Args: json.RawMessage(`[]`),
	}
	tools1, release1, err := acquireMCPTools(context.Background(), m)
	if err != nil {
		t.Fatalf("首次获取失败: %v", err)
	}
	if len(tools1) != 1 || initCalls.Load() != 1 || listCalls.Load() != 1 {
		t.Fatalf("首次建连/发现异常: tools=%d init=%d list=%d", len(tools1), initCalls.Load(), listCalls.Load())
	}

	// 活跃引用存在时即使清单过期也先复用旧清单，避免切断正在执行的 run。
	key := mcpPoolKey(m)
	mcpPoolMu.Lock()
	entry := mcpPool[key]
	mcpPoolMu.Unlock()
	if entry == nil {
		t.Fatal("池中缺少连接条目")
	}
	entry.mu.Lock()
	entry.toolsAt = time.Now().Add(-time.Hour)
	entry.mu.Unlock()
	_, release2, err := acquireMCPTools(context.Background(), m)
	if err != nil {
		t.Fatalf("复用获取失败: %v", err)
	}
	if initCalls.Load() != 1 || listCalls.Load() != 1 {
		t.Fatalf("活跃引用期间不应重连: init=%d list=%d", initCalls.Load(), listCalls.Load())
	}
	release1()
	release2()

	// 引用归零且清单过期后，再次获取应重连并刷新 tools/list。
	tools3, release3, err := acquireMCPTools(context.Background(), m)
	if err != nil {
		t.Fatalf("TTL 刷新获取失败: %v", err)
	}
	if initCalls.Load() != 2 || listCalls.Load() != 2 || len(tools3) != 1 {
		t.Fatalf("TTL 过期应重连刷新: init=%d list=%d", initCalls.Load(), listCalls.Load())
	}
	// 池化工具的调用路径可用。
	res, callErr := tools3[0].Call(context.Background(), json.RawMessage(`{}`), nil)
	if callErr != nil || res.IsError || res.Flatten() != "pool-ok" {
		t.Fatalf("池化工具调用失败: err=%v res=%+v text=%q", callErr, res.IsError, res.Flatten())
	}
	release3()

	// 空闲超过空闲 TTL 时清理器关闭连接并清空清单。
	entry.mu.Lock()
	entry.lastUsed = time.Now().Add(-2 * mcpPoolIdleTTL)
	entry.mu.Unlock()
	sweepMCPPool(time.Now())
	entry.mu.Lock()
	closed := entry.client == nil && entry.tools == nil
	entry.mu.Unlock()
	if !closed {
		t.Fatal("空闲清理未关闭连接")
	}
	tools4, release4, err := acquireMCPTools(context.Background(), m)
	if err != nil {
		t.Fatalf("清理后重建失败: %v", err)
	}
	if initCalls.Load() != 3 || listCalls.Load() != 3 || len(tools4) != 1 {
		t.Fatalf("清理后应重新建连: init=%d list=%d", initCalls.Load(), listCalls.Load())
	}
	release4()

	// 配置变化（如环境变量/URL）必须映射到不同池条目。
	changed := *m
	changed.URL = srv.URL + "/other"
	if mcpPoolKey(&changed) == key {
		t.Fatal("配置变化后池键应不同")
	}
	changed = *m
	changed.Env = json.RawMessage(`{"Authorization":"Bearer changed"}`)
	if mcpPoolKey(&changed) == key {
		t.Fatal("环境变量变化后池键应不同")
	}
}
