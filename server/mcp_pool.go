package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"log"
	"sync"
	"time"

	actool "github.com/Autumn-27/norma/tool"
	"github.com/BBD-YZZ/disposition/db"
)

// MCP 跨 run 连接池 + 短 TTL 工具清单缓存：
//   - 同一 MCP 配置（含 ID/传输/命令/参数/环境/URL）在多个 run 之间复用连接与 tools/list 结果；
//   - 工具清单 TTL（60s）到期且没有活跃引用时重连并刷新；仍有活跃引用时先复用旧清单，
//     等引用归零后的下一次获取再刷新，避免切断正在执行的 run；
//   - 空闲超过 idle TTL（5 分钟）由后台清理器关闭连接；服务关闭时统一关闭全部连接。
//   - run 的 cleanup 只释放引用计数，不再直接关闭共享连接。

const (
	mcpPoolToolsTTL     = 60 * time.Second
	mcpPoolIdleTTL      = 5 * time.Minute
	mcpPoolReapInterval = 30 * time.Second
)

type mcpPoolEntry struct {
	mu       sync.Mutex
	key      string
	client   mcpClient
	tools    []actool.CoreTool
	toolsAt  time.Time
	lastUsed time.Time
	refs     int
}

var (
	mcpPoolMu sync.Mutex
	mcpPool   = map[string]*mcpPoolEntry{}
)

func mcpPoolKey(m *db.MCPServer) string {
	if m == nil {
		return "nil"
	}
	// 配置摘要作为池键：环境变量（可能含密钥）只参与哈希，不落日志/键名。
	payload, _ := json.Marshal(map[string]any{
		"id": m.ID, "name": m.Name, "transport": m.Transport,
		"command": m.Command, "args": string(m.Args), "env": string(m.Env),
		"url": m.URL, "insecure": m.Insecure,
	})
	sum := sha256.Sum256(payload)
	return hex.EncodeToString(sum[:])
}

// acquireMCPTools 从连接池取该 MCP 的工具清单（必要时建连/刷新），返回释放引用回调。
func acquireMCPTools(ctx context.Context, m *db.MCPServer) ([]actool.CoreTool, func(), error) {
	key := mcpPoolKey(m)
	mcpPoolMu.Lock()
	entry := mcpPool[key]
	if entry == nil {
		entry = &mcpPoolEntry{key: key}
		mcpPool[key] = entry
	}
	mcpPoolMu.Unlock()

	entry.mu.Lock()
	defer entry.mu.Unlock()
	now := time.Now()
	// 清单在 TTL 内，或仍有活跃引用时直接复用；否则重连并重新 tools/list。
	reuse := entry.client != nil && entry.tools != nil &&
		(now.Sub(entry.toolsAt) <= mcpPoolToolsTTL || entry.refs > 0)
	if !reuse {
		if entry.client != nil {
			_ = entry.client.Close()
			entry.client = nil
			entry.tools = nil
		}
		cl, err := connectMCP(ctx, m)
		if err != nil {
			return nil, nil, err
		}
		tools, err := cl.Tools(ctx)
		if err != nil {
			_ = cl.Close()
			return nil, nil, err
		}
		entry.client = cl
		entry.tools = tools
		entry.toolsAt = time.Now()
	}
	entry.refs++
	entry.lastUsed = time.Now()

	var once sync.Once
	release := func() {
		once.Do(func() {
			entry.mu.Lock()
			if entry.refs > 0 {
				entry.refs--
			}
			entry.lastUsed = time.Now()
			entry.mu.Unlock()
		})
	}
	return entry.tools, release, nil
}

// sweepMCPPool 关闭空闲超过 ttl 且无引用的连接与缓存工具清单。
func sweepMCPPool(now time.Time) {
	mcpPoolMu.Lock()
	entries := make([]*mcpPoolEntry, 0, len(mcpPool))
	for _, e := range mcpPool {
		entries = append(entries, e)
	}
	mcpPoolMu.Unlock()
	for _, e := range entries {
		e.mu.Lock()
		if e.refs == 0 && e.client != nil && now.Sub(e.lastUsed) > mcpPoolIdleTTL {
			if err := e.client.Close(); err != nil {
				log.Printf("[mcp] 关闭空闲连接失败: %v", err)
			}
			e.client = nil
			e.tools = nil
		}
		e.mu.Unlock()
	}
}

// mcpPoolReaper 周期清理空闲 MCP 连接，随服务 ctx 退出。
func mcpPoolReaper(ctx context.Context) {
	t := time.NewTicker(mcpPoolReapInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-t.C:
			sweepMCPPool(now)
		}
	}
}

// closeMCPPool 关闭并清空全部池化连接（服务关闭/测试清理）。
func closeMCPPool() {
	mcpPoolMu.Lock()
	entries := make([]*mcpPoolEntry, 0, len(mcpPool))
	for key, e := range mcpPool {
		entries = append(entries, e)
		delete(mcpPool, key)
	}
	mcpPoolMu.Unlock()
	for _, e := range entries {
		e.mu.Lock()
		if e.client != nil {
			_ = e.client.Close()
			e.client = nil
			e.tools = nil
		}
		e.mu.Unlock()
	}
}
