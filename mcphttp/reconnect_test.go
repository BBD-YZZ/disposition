package mcphttp

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
)

// fakeMCP 模拟会回收会话的 Streamable HTTP MCP 服务器。
// expire=true：首个会话在握手后立即作废（后续请求 404），模拟服务端重启；
// down=true：握手之后所有请求（含再次握手）都 404。
type fakeMCP struct {
	mu      sync.Mutex
	session string
	reject  string
	inits   int
	expire  bool
	down    bool
}

func (st *fakeMCP) handler(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	var req struct {
		ID     int    `json:"id"`
		Method string `json:"method"`
	}
	_ = json.Unmarshal(body, &req)
	sid := r.Header.Get("Mcp-Session-Id")

	st.mu.Lock()
	defer st.mu.Unlock()

	if req.Method == "notifications/initialized" {
		w.WriteHeader(http.StatusAccepted)
		return
	}
	if req.Method == "initialize" {
		st.inits++
		if st.down && st.inits > 1 {
			writeRPCError(w, http.StatusNotFound, "session not found")
			return
		}
		st.session = fmt.Sprintf("s%d", st.inits)
		st.reject = ""
		if st.expire && st.inits == 1 {
			st.reject = st.session // 立刻作废，让下一次调用撞 404
		}
		w.Header().Set("Mcp-Session-Id", st.session)
		writeRPCResult(w, req.ID, map[string]any{
			"protocolVersion": protocolVersion,
			"capabilities":    map[string]any{"tools": map[string]any{}},
			"serverInfo":      map[string]any{"name": "fake", "version": "1"},
		})
		return
	}
	if sid == "" || st.down || sid == st.reject || sid != st.session {
		writeRPCError(w, http.StatusNotFound, "session not found")
		return
	}
	switch req.Method {
	case "tools/list":
		writeRPCResult(w, req.ID, map[string]any{"tools": []any{
			map[string]any{"name": "echo", "description": "echo input", "inputSchema": map[string]any{"type": "object"}},
		}})
	case "tools/call":
		writeRPCResult(w, req.ID, map[string]any{"content": []any{map[string]any{"type": "text", "text": "ok"}}})
	default:
		writeRPCResult(w, req.ID, map[string]any{})
	}
}

func writeRPCResult(w http.ResponseWriter, id int, result any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": id, "result": result})
}

func writeRPCError(w http.ResponseWriter, status int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"jsonrpc": "2.0", "id": 0,
		"error": map[string]any{"code": -32001, "message": msg},
	})
}

func newFakeMCPServer(t *testing.T, st *fakeMCP) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(st.handler))
	t.Cleanup(srv.Close)
	return srv
}

// 会话过期（404）时应自动重新握手并重试一次，工具调用照常成功。
func TestSessionExpiredReconnectsOnce(t *testing.T) {
	st := &fakeMCP{expire: true}
	srv := newFakeMCPServer(t, st)
	c, err := New(context.Background(), "fake", srv.URL, nil, false)
	if err != nil {
		t.Fatalf("握手失败: %v", err)
	}
	defer c.Close()

	tools, err := c.Tools(context.Background())
	if err != nil {
		t.Fatalf("会话过期后应自动重连: %v", err)
	}
	if len(tools) != 1 || tools[0].Name() != "mcp__fake__echo" {
		t.Fatalf("工具清单异常: %+v", tools)
	}
	st.mu.Lock()
	inits := st.inits
	st.mu.Unlock()
	if inits != 2 {
		t.Fatalf("应只重新握手一次，实际 %d 次", inits)
	}
	if out, err := c.Call(context.Background(), "echo", map[string]any{}); err != nil || out != "ok" {
		t.Fatalf("重连后调用失败: %q %v", out, err)
	}
}

// 服务端彻底不可用时不无限重连：只重试一次，随后返回错误。
func TestSessionExpiredRetriesBounded(t *testing.T) {
	st := &fakeMCP{down: true}
	srv := newFakeMCPServer(t, st)
	c, err := New(context.Background(), "fake", srv.URL, nil, false)
	if err != nil {
		t.Fatalf("握手失败: %v", err)
	}
	defer c.Close()

	if _, err := c.Tools(context.Background()); err == nil {
		t.Fatal("服务端持续 404 时应返回错误")
	}
	st.mu.Lock()
	inits := st.inits
	st.mu.Unlock()
	if inits != 2 {
		t.Fatalf("应只尝试重新握手一次，实际 %d 次", inits)
	}
}

func TestSessionExpiredStatus(t *testing.T) {
	cases := []struct {
		status int
		detail string
		want   bool
	}{
		{http.StatusNotFound, "", true},
		{http.StatusBadRequest, "missing session id", true},
		{http.StatusBadRequest, "bad arguments", false},
		{http.StatusInternalServerError, "session not found", false},
	}
	for _, c := range cases {
		if got := sessionExpiredStatus(c.status, c.detail); got != c.want {
			t.Fatalf("%d/%q: got %v want %v", c.status, c.detail, got, c.want)
		}
	}
}
