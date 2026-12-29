package server

import (
	"context"
	"fmt"
	"log"
	"strings"
	"time"

	"github.com/Autumn-27/norma/mcp"
	actool "github.com/Autumn-27/norma/tool"
	"github.com/BBD-YZZ/disposition/db"
	"github.com/BBD-YZZ/disposition/mcphttp"
)

// mcpClient is the shared surface of a connected MCP server (stdio, Streamable HTTP,
// or legacy SSE),
// so tools/list and cleanup are handled uniformly regardless of transport.
type mcpClient interface {
	Tools(context.Context) ([]actool.CoreTool, error)
	Close() error
}

// connectMCP dials one MCP server per its transport. Callers must Close the client.
func connectMCP(ctx context.Context, m *db.MCPServer) (mcpClient, error) {
	if err := validateMCPConfig(m); err != nil {
		return nil, err
	}
	switch m.Transport {
	case "stdio":
		env, err := resolveMCPEnv(m.Env)
		if err != nil {
			return nil, err
		}
		return mcp.NewStdioClient(ctx, m.Name, m.Command, env, jsonStrSlice(m.Args)...)
	case "http":
		// env map doubles as HTTP headers (e.g. Authorization).
		env, err := resolveMCPEnv(m.Env)
		if err != nil {
			return nil, err
		}
		return mcphttp.New(ctx, m.Name, m.URL, env, m.Insecure)
	case "sse":
		env, err := resolveMCPEnv(m.Env)
		if err != nil {
			return nil, err
		}
		return mcphttp.NewSSE(ctx, m.Name, m.URL, env, m.Insecure)
	default:
		return nil, fmt.Errorf("未知传输方式 %q", m.Transport)
	}
}

func validateMCPConfig(m *db.MCPServer) error {
	if m == nil {
		return fmt.Errorf("MCP 配置为空")
	}
	switch m.Transport {
	case "stdio":
		if strings.TrimSpace(m.Command) == "" {
			return fmt.Errorf("stdio 传输缺少命令")
		}
	case "http", "sse":
		if strings.TrimSpace(m.URL) == "" {
			return fmt.Errorf("%s 传输缺少 URL", m.Transport)
		}
	default:
		return fmt.Errorf("未知传输方式 %q", m.Transport)
	}
	return nil
}

// discoverAndCacheMCP connects to one MCP, lists its tools, and persists the tool
// names to mcp_tools_cache so the UI shows them without a live connection.
func (s *Server) discoverAndCacheMCP(ctx context.Context, m *db.MCPServer) error {
	cl, err := connectMCP(ctx, m)
	if err != nil {
		return err
	}
	defer cl.Close()
	ts, err := cl.Tools(ctx)
	if err != nil {
		return err
	}
	tools := make([]db.MCPTool, 0, len(ts))
	for _, t := range ts {
		tools = append(tools, db.MCPTool{Name: t.Name(), Description: t.Description()})
	}
	if err := s.m.pg.SaveMCPTools(m.ID, tools); err != nil {
		return err
	}
	log.Printf("[mcp] %s 发现 %d 个工具并已缓存", m.Name, len(tools))
	return nil
}

// mcpCacheTTL / mcpCacheSweep 控制工具缓存的自动刷新节奏：缓存缺失或超过 TTL 时，
// 后台任务会静默重连该服务器重新发现工具，避免服务器端新增/改名工具后 UI 一直
// 显示旧清单（以前只能手工点「刷新工具」）。只有过期的服务器才真正建立连接。
const (
	mcpCacheTTL   = 24 * time.Hour
	mcpCacheSweep = 30 * time.Minute
)

// mcpToolCacheLoop 启动时补齐/刷新 MCP 工具缓存，随后按 mcpCacheSweep 周期巡检。
// 全程顺序执行，不会同时拉起多个 stdio 服务器（npx），也不阻塞启动。
func (s *Server) mcpToolCacheLoop() {
	s.syncMCPToolCaches()
	t := time.NewTicker(mcpCacheSweep)
	defer t.Stop()
	for {
		select {
		case <-s.ctx.Done():
			return
		case <-t.C:
			s.syncMCPToolCaches()
		}
	}
}

// syncMCPToolCaches refreshes the tool cache of every enabled MCP whose cache is
// missing or stale. Best-effort: a failure just leaves the old cache for the next
// sweep (or for the manual "refresh tools" button).
func (s *Server) syncMCPToolCaches() {
	servers, err := s.m.pg.ListMCP()
	if err != nil {
		log.Printf("[mcp] 工具缓存巡检: 读取列表失败: %v", err)
		return
	}
	now := time.Now()
	for _, m := range servers {
		if !m.Enabled {
			continue
		}
		if err := validateMCPConfig(m); err != nil {
			log.Printf("[mcp] 工具缓存巡检跳过 %s: %v", m.Name, err)
			continue
		}
		if !mcpCacheStale(m, now, mcpCacheTTL) {
			continue
		}
		ctx, cancel := context.WithTimeout(s.ctx, 90*time.Second)
		if err := s.discoverAndCacheMCP(ctx, m); err != nil {
			log.Printf("[mcp] 工具缓存刷新 %s 失败: %v", m.Name, err)
		}
		cancel()
	}
}

// mcpCacheStale reports whether a server needs (re)discovery: never discovered, or
// last discovery older than ttl. Servers cached before this check existed have a
// non-nil CacheAt from mcp_tools_cache.discovered_at.
func mcpCacheStale(m *db.MCPServer, now time.Time, ttl time.Duration) bool {
	if m == nil {
		return false
	}
	if m.CacheAt == nil {
		return true
	}
	return now.Sub(*m.CacheAt) > ttl
}
