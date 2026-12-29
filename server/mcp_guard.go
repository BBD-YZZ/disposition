package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	actool "github.com/Autumn-27/norma/tool"
	"github.com/BBD-YZZ/disposition/db"
)

// 外部 MCP 调用的稳定性外层（不依赖具体传输）：
//   - 每个 MCP 服务器独立并发槽，避免单台慢服务器拖垮整轮工具调用；
//   - 连续传输类失败触发熔断，熔断期内立即失败；冷却后半开只放行一个探测请求，
//     成功则恢复，失败则重新熔断；
//   - 仅把传输/超时/协议类错误计为失败，工具业务错误（参数不合法等）不会触发熔断。

const (
	mcpGuardMaxConcurrent = 4
	mcpGuardFailThreshold = 5
	mcpGuardOpenDuration  = 30 * time.Second
)

var mcpTransportErrorMarkers = []string{
	"context deadline exceeded",
	"i/o timeout",
	"timeout",
	"connection refused",
	"connection reset",
	"broken pipe",
	"unexpected eof",
	"no such host",
	"tls handshake",
	"mcp rpc error",
	"bad mcp response",
	"mcp sse",
	"http 5",
	"session not found",
	"goaway",
	"process exited",
	"stream closed",
}

type mcpServerGuard struct {
	sem           chan struct{}
	threshold     int
	openDuration  time.Duration
	mu            sync.Mutex
	failures      int
	openUntil     time.Time
	trialInFlight bool
}

func newMCPServerGuard(maxConcurrent int) *mcpServerGuard {
	if maxConcurrent <= 0 {
		maxConcurrent = mcpGuardMaxConcurrent
	}
	return &mcpServerGuard{
		sem:          make(chan struct{}, maxConcurrent),
		threshold:    mcpGuardFailThreshold,
		openDuration: mcpGuardOpenDuration,
	}
}

// enter 获取并发槽并做熔断检查；返回的 leave 必须调用一次以释放槽并上报结果。
func (g *mcpServerGuard) enter(ctx context.Context) (func(failed bool), error) {
	halfOpen := false
	g.mu.Lock()
	now := time.Now()
	if !g.openUntil.IsZero() {
		if now.Before(g.openUntil) {
			remain := g.openUntil.Sub(now).Round(time.Second)
			failures := g.failures
			g.mu.Unlock()
			return nil, fmt.Errorf("MCP 服务器熔断中（连续失败 %d 次），请约 %s 后重试", failures, remain)
		}
		if g.trialInFlight {
			g.mu.Unlock()
			return nil, errors.New("MCP 服务器熔断恢复探测中，请稍后重试")
		}
		halfOpen = true
		g.trialInFlight = true
	}
	g.mu.Unlock()

	select {
	case g.sem <- struct{}{}:
	case <-ctx.Done():
		if halfOpen {
			g.mu.Lock()
			g.trialInFlight = false
			g.mu.Unlock()
		}
		return nil, ctx.Err()
	}
	var once sync.Once
	leave := func(failed bool) {
		once.Do(func() {
			<-g.sem
			g.mu.Lock()
			defer g.mu.Unlock()
			if halfOpen {
				g.trialInFlight = false
			}
			if failed {
				g.failures++
				if g.failures >= g.threshold {
					g.openUntil = time.Now().Add(g.openDuration)
				}
				return
			}
			g.failures = 0
			g.openUntil = time.Time{}
		})
	}
	return leave, nil
}

// snapshots 供测试/观测读取当前熔断状态。
func (g *mcpServerGuard) snapshot() (failures int, openUntil time.Time) {
	if g == nil {
		return 0, time.Time{}
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.failures, g.openUntil
}

func mcpGuardKey(m *db.MCPServer) string {
	if m == nil {
		return "nil"
	}
	return fmt.Sprintf("%d|%s|%s|%s|%s", m.ID, m.Transport, m.URL, m.Command, string(m.Args))
}

var (
	mcpGuardMu sync.Mutex
	mcpGuards  = map[string]*mcpServerGuard{}
)

func mcpGuardFor(m *db.MCPServer) *mcpServerGuard {
	key := mcpGuardKey(m)
	mcpGuardMu.Lock()
	defer mcpGuardMu.Unlock()
	if g := mcpGuards[key]; g != nil {
		return g
	}
	g := newMCPServerGuard(mcpGuardMaxConcurrent)
	mcpGuards[key] = g
	return g
}

// resetMCPGuards 清空进程内 MCP 熔断/并发状态（配置更新或测试隔离使用）。
func resetMCPGuards() {
	mcpGuardMu.Lock()
	mcpGuards = map[string]*mcpServerGuard{}
	mcpGuardMu.Unlock()
}

type mcpGuardedTool struct {
	actool.CoreTool
	guard *mcpServerGuard
}

func wrapMCPToolGuard(t actool.CoreTool, guard *mcpServerGuard) actool.CoreTool {
	if t == nil || guard == nil {
		return t
	}
	return &mcpGuardedTool{CoreTool: t, guard: guard}
}

func (t *mcpGuardedTool) Call(ctx context.Context, in json.RawMessage, tc *actool.ToolContext) (res actool.Result, err error) {
	leave, gerr := t.guard.enter(ctx)
	if gerr != nil {
		return actool.Errorf("Error: " + gerr.Error()), nil
	}
	failed := true
	defer func() { leave(failed) }()
	res, err = t.CoreTool.Call(ctx, in, tc)
	failed = mcpToolCallFailed(ctx, res, err)
	return res, err
}

// mcpToolCallFailed 判断一次工具调用是否应计入 MCP 熔断：只统计传输/超时/协议错误。
func mcpToolCallFailed(ctx context.Context, res actool.Result, err error) bool {
	ctxErr := ctx.Err()
	if ctxErr != nil {
		if errors.Is(ctxErr, context.DeadlineExceeded) {
			return true
		}
		if errors.Is(ctxErr, context.Canceled) {
			return false // 用户主动停止不计入服务器失败
		}
	}
	if err != nil {
		return true
	}
	if !res.IsError {
		return false
	}
	text := strings.ToLower(res.Flatten())
	for _, marker := range mcpTransportErrorMarkers {
		if strings.Contains(text, marker) {
			return true
		}
	}
	return false
}
