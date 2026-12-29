package server

import (
	"testing"
	"time"

	"github.com/BBD-YZZ/disposition/db"
)

// 缓存过期判定：从未发现 → 刷新；超过 TTL → 刷新；TTL 内不动（避免反复拉起 stdio 服务器）。
func TestMCPCacheStale(t *testing.T) {
	now := time.Now()
	old := now.Add(-25 * time.Hour)
	fresh := now.Add(-time.Minute)
	cases := []struct {
		name string
		m    *db.MCPServer
		want bool
	}{
		{"nil", nil, false},
		{"从未发现", &db.MCPServer{}, true},
		{"早于 TTL", &db.MCPServer{CacheAt: &old}, true},
		{"TTL 内", &db.MCPServer{CacheAt: &fresh}, false},
	}
	for _, c := range cases {
		if got := mcpCacheStale(c.m, now, mcpCacheTTL); got != c.want {
			t.Fatalf("%s: got %v want %v", c.name, got, c.want)
		}
	}
}
