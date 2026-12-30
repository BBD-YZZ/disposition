// 漏洞情报 API：状态与配置、手动同步/中断、连通性诊断。
package server

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/BBD-YZZ/disposition/traffic"
	"github.com/BBD-YZZ/disposition/vulnintel"
)

// 情报配置（对外脱敏：key/token 只回 set 布尔与尾号）。
type vulnintelConfigDTO struct {
	Enabled             bool   `json:"enabled"`
	NvdAPIKey           string `json:"nvd_api_key"` // 读取时为掩码；写入时不传/空=保持
	NvdKeySet           bool   `json:"nvd_key_set"`
	GitHubToken         string `json:"github_token"` // 读取时为掩码；写入时不传/空=保持
	GitHubTokenSet      bool   `json:"github_token_set"`
	Proxy               string `json:"proxy"`
	EffectiveProxy      string `json:"effective_proxy"` // 只读回显：专用代理为空时跟随全局代理
	PocEnabled          bool   `json:"poc_enabled"`
	BackfillDays        int    `json:"backfill_days"`
	MaxRuntimeMin       int    `json:"max_runtime_minutes"`
	FastLaneEnabled     bool   `json:"fast_lane_enabled"`
	FastLaneIntervalMin int    `json:"fast_lane_interval_minutes"`
	FastLaneWindowDays  int    `json:"fast_lane_window_days"`
}

func (s *Server) vulnintelConfigForWrite() vulnintelConfigDTO {
	pg := s.m.pg
	return vulnintelConfigDTO{
		Enabled:             pg.GetBool(settingVulnIntelOn, true),
		NvdAPIKey:           strings.TrimSpace(vulnIntelSettingString(pg, settingVulnIntelNvdKey)),
		GitHubToken:         strings.TrimSpace(vulnIntelSettingString(pg, settingVulnIntelGitHubToken)),
		Proxy:               strings.TrimSpace(vulnIntelSettingString(pg, settingVulnIntelProxy)),
		EffectiveProxy:      s.m.vulnIntelProxy(),
		PocEnabled:          pg.GetBool(settingVulnIntelPocEnabled, false),
		BackfillDays:        vulnIntelIntSetting(pg, settingVulnIntelBackfillDays, 0),
		MaxRuntimeMin:       vulnIntelIntSetting(pg, settingVulnIntelMaxRuntimeMin, defaultVulnIntelMaxRuntimeMin),
		FastLaneEnabled:     pg.GetBool(settingVulnIntelFastLaneOn, true),
		FastLaneIntervalMin: vulnIntelIntSetting(pg, settingVulnIntelFastLaneMinutes, int(defaultVulnIntelFastLaneInterval/time.Minute)),
		FastLaneWindowDays:  vulnIntelIntSetting(pg, settingVulnIntelFastLaneWindowDays, defaultVulnIntelFastLaneWindowDay),
	}
}

func (s *Server) vulnintelStatus(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	m := s.m
	if m == nil || m.vulnintel == nil {
		writeErr(w, 503, "漏洞情报库未初始化")
		return
	}
	st := m.vulnintel.StatusSnapshot(r.Context())
	st["enabled"] = m.vulnIntelEnabled()

	// 每源补错误诊断，原样保留 last_error 全文与可执行建议。
	if raw, ok := st["sources"].([]vulnintel.SyncState); ok {
		rows := make([]map[string]any, 0, len(raw))
		for _, src := range raw {
			rows = append(rows, map[string]any{
				"source":       src.Source,
				"last_sync_at": src.LastSyncAt,
				"cursor":       src.Cursor,
				"total_synced": src.TotalSynced,
				"last_error":   src.LastError,
				"enabled":      src.Enabled,
				"error_hint":   vulnIntelErrorHint(src.LastError),
				"ok":           src.LastError == "" && src.LastSyncAt != nil,
			})
		}
		st["sources"] = rows
	}

	cfg := s.vulnintelConfigForWrite()
	cfg.NvdKeySet = cfg.NvdAPIKey != ""
	cfg.GitHubTokenSet = cfg.GitHubToken != ""
	cfg.NvdAPIKey = maskSecret(cfg.NvdAPIKey)
	cfg.GitHubToken = maskSecret(cfg.GitHubToken)
	st["config"] = cfg
	running, startedAt := m.VulnIntelSyncState()
	st["sync_running"] = running
	st["sync_started_at"] = startedAt
	st["sync_phase"] = m.SyncPhase()
	st["next_tick_hint"] = "主同步每 6 小时一轮（启动后约 90 秒检查）；近期高危快通道每 30 分钟一轮（启动后约 7 分钟检查）；GHSA 随主同步/快通道增量补版本区间，随后做资产指纹联动。总开关默认开启。"
	writeJSON(w, 200, st)
}

// maskSecret 遮掉凭据：空串原样返回，有值只留长度与尾号。
func maskSecret(v string) string {
	v = strings.TrimSpace(v)
	if v == "" {
		return ""
	}
	if len(v) <= 4 {
		return "****"
	}
	return "••••••••" + v[len(v)-4:]
}

// vulnintelSaveConfig 保存配置。key/token 传空串表示保持不变，传 "-" 清除。
func (s *Server) vulnintelSaveConfig(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req struct {
		Enabled             *bool   `json:"enabled"`
		NvdAPIKey           *string `json:"nvd_api_key"`
		GitHubToken         *string `json:"github_token"`
		Proxy               *string `json:"proxy"`
		PocEnabled          *bool   `json:"poc_enabled"`
		BackfillDays        *int    `json:"backfill_days"`
		MaxRuntimeMin       *int    `json:"max_runtime_minutes"`
		FastLaneEnabled     *bool   `json:"fast_lane_enabled"`
		FastLaneIntervalMin *int    `json:"fast_lane_interval_minutes"`
		FastLaneWindowDays  *int    `json:"fast_lane_window_days"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if req.Enabled != nil {
		if err := pg.SetBool(settingVulnIntelOn, *req.Enabled); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	setSecret := func(key string, val *string) error {
		if val == nil {
			return nil
		}
		v := strings.TrimSpace(*val)
		if v == "-" {
			return pg.SetSetting(key, "")
		}
		if v == "" {
			return nil // 留空 = 保持当前值，避免前端清空输入框就丢凭据
		}
		return pg.SetSetting(key, v)
	}
	if err := setSecret(settingVulnIntelNvdKey, req.NvdAPIKey); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if err := setSecret(settingVulnIntelGitHubToken, req.GitHubToken); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if req.Proxy != nil {
		p := strings.TrimSpace(*req.Proxy)
		if p != "" {
			if _, err := traffic.ValidateProxyURL(p); err != nil {
				writeErr(w, 400, err.Error())
				return
			}
		}
		if err := pg.SetSetting(settingVulnIntelProxy, p); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	if req.PocEnabled != nil {
		if err := pg.SetBool(settingVulnIntelPocEnabled, *req.PocEnabled); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	if req.BackfillDays != nil {
		d := *req.BackfillDays
		if d < 0 {
			d = 0
		}
		if err := pg.SetSetting(settingVulnIntelBackfillDays, fmt.Sprintf("%d", d)); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	if req.MaxRuntimeMin != nil {
		mn := *req.MaxRuntimeMin
		if mn < 5 {
			mn = 5
		}
		if err := pg.SetSetting(settingVulnIntelMaxRuntimeMin, fmt.Sprintf("%d", mn)); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	if req.FastLaneEnabled != nil {
		if err := pg.SetBool(settingVulnIntelFastLaneOn, *req.FastLaneEnabled); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	if req.FastLaneIntervalMin != nil {
		mn := *req.FastLaneIntervalMin
		if mn < 5 {
			mn = 5
		}
		if err := pg.SetSetting(settingVulnIntelFastLaneMinutes, fmt.Sprintf("%d", mn)); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	if req.FastLaneWindowDays != nil {
		d := *req.FastLaneWindowDays
		if d < 7 {
			d = 7
		}
		if err := pg.SetSetting(settingVulnIntelFastLaneWindowDays, fmt.Sprintf("%d", d)); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

func (s *Server) vulnintelSyncNow(w http.ResponseWriter, r *http.Request) {
	if pg := s.pg(w); pg == nil {
		return
	}
	if !s.m.SyncVulnIntelNow() {
		writeErr(w, 409, "已有一轮同步在进行中（可点「中断」后再发起）")
		return
	}
	writeJSON(w, 200, map[string]any{"accepted": true})
}

func (s *Server) vulnintelSyncCancel(w http.ResponseWriter, r *http.Request) {
	if pg := s.pg(w); pg == nil {
		return
	}
	if !s.m.CancelVulnIntelSync() {
		writeErr(w, 409, "当前没有在跑的同步轮")
		return
	}
	writeJSON(w, 200, map[string]any{"cancelling": true})
}

// vulnintelAssetMatches 返回资产指纹命中列表（只读，供管理页查看）。
func (s *Server) vulnintelAssetMatches(w http.ResponseWriter, r *http.Request) {
	if pg := s.pg(w); pg == nil {
		return
	}
	if s.m == nil || s.m.vulnintel == nil {
		writeErr(w, 503, "漏洞情报库未初始化")
		return
	}
	limit := 50
	if raw := strings.TrimSpace(r.URL.Query().Get("limit")); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n > 0 {
			limit = n
		}
	}
	if limit > 200 {
		limit = 50
	}
	offset := 0
	if raw := strings.TrimSpace(r.URL.Query().Get("offset")); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n >= 0 {
			offset = n
		}
	}
	rows, total, err := s.m.vulnintel.ListAssetMatchesPage(r.Context(), 0, 0, limit, offset)
	if err != nil {
		writeErr(w, 500, "读取资产联动命中失败: "+err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{
		"matches": rows,
		"total":   total,
		"limit":   limit,
		"offset":  offset,
	})
}

// --- 连通性诊断 ---

type vulnIntelProbeResult struct {
	Source    string `json:"source"`
	Target    string `json:"target"`
	OK        bool   `json:"ok"`
	Status    int    `json:"status"`
	LatencyMS int64  `json:"latency_ms"`
	Error     string `json:"error,omitempty"`
	Hint      string `json:"hint,omitempty"`
	ProxyUsed string `json:"proxy_used,omitempty"`
}

// vulnintelProbe 逐源真实探测一次，区分是源、代理还是网络问题。
func (s *Server) vulnintelProbe(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req struct {
		Proxy *string `json:"proxy"`
	}
	_ = decode(r, &req)
	proxy := s.m.vulnIntelProxy()
	if req.Proxy != nil && strings.TrimSpace(*req.Proxy) != "" {
		proxy = strings.TrimSpace(*req.Proxy)
	}
	client, err := vulnintel.NewNvdClient("", proxy)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	checks := []struct{ source, target string }{
		{"nvd", "https://services.nvd.nist.gov/rest/json/cves/2.0?resultsPerPage=1"},
		{"kev", "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"},
		{"ghsa", "https://api.github.com/advisories?per_page=1"},
		{"github", "https://api.github.com/rate_limit"},
	}
	results := make([]vulnIntelProbeResult, 0, len(checks))
	for _, c := range checks {
		results = append(results, probeIntelURL(r.Context(), client.HTTP, c.source, c.target, proxy))
	}
	writeJSON(w, 200, map[string]any{
		"proxy":     proxy,
		"effective": proxy == "",
		"results":   results,
	})
}

func probeIntelURL(ctx context.Context, hc *http.Client, source, target, proxy string) vulnIntelProbeResult {
	res := vulnIntelProbeResult{Source: source, Target: target, ProxyUsed: proxy}
	if hc == nil {
		hc = &http.Client{Timeout: 10 * time.Second}
	}
	qctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(qctx, http.MethodGet, target, nil)
	if err != nil {
		res.Error = err.Error()
		res.Hint = vulnIntelErrorHint(res.Error)
		return res
	}
	start := time.Now()
	resp, err := hc.Do(req)
	res.LatencyMS = time.Since(start).Milliseconds()
	if err != nil {
		res.Error = err.Error()
		res.Hint = vulnIntelErrorHint(res.Error)
		return res
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	res.Status = resp.StatusCode
	res.OK = resp.StatusCode == http.StatusOK
	if !res.OK {
		res.Error = fmt.Sprintf("HTTP %d", resp.StatusCode)
	}
	res.Hint = vulnIntelErrorHint(res.Error)
	return res
}

// vulnIntelErrorHint 把底层错误翻成可照着修的中文建议。
func vulnIntelErrorHint(err string) string {
	e := strings.ToLower(err)
	switch {
	case err == "":
		return ""
	case strings.Contains(e, "proxyconnect") || strings.Contains(e, "socks") ||
		strings.Contains(e, "proxy is unreachable"):
		return "代理连不上：检查「同步代理」地址/端口，或留空跟随系统全局代理。"
	case strings.Contains(e, "no such host") || strings.Contains(e, "dial tcp: lookup"):
		return "DNS 解析失败：直连解析不了该域名（常见于 cisa.gov / github.com）。填写一个能出网的代理即可。"
	case strings.Contains(e, "context deadline") || strings.Contains(e, "client.timeout"):
		return "请求超时：网络慢或代理节点不可用。换一个代理，或增大「单轮上限」让重试有更多时间。"
	case strings.Contains(e, "401") && (strings.Contains(e, "status 401") || strings.Contains(e, "http 401")):
		return "401 未授权：API Key / Token 无效或过期，重新填一个。"
	case strings.Contains(e, "403") && (strings.Contains(e, "status 403") || strings.Contains(e, "http 403")):
		return "403 被拒：多为触发了数据源限速（NVD 匿名仅 5 次/30 秒）。填 NVD API Key 或换代理。"
	case strings.Contains(e, "404") && (strings.Contains(e, "status 404") || strings.Contains(e, "http 404")):
		return "404：数据源路径变了，或代理返回了拦截页。点「测试连通性」看是哪一环。"
	case strings.Contains(e, "429") || strings.Contains(e, "rate limit"):
		return "被限速：稍后自动重试（游标会续跑），或配置 NVD API Key / GitHub Token 提升配额。"
	case strings.Contains(e, "x509") || strings.Contains(e, "tls"):
		return "TLS 证书校验失败：多半是代理做了 MITM。换普通 http 代理，或把代理 CA 加入信任。"
	case strings.Contains(e, "i/o timeout"):
		return "连接超时：换代理或稍后重试。"
	default:
		return "看完整错误；先点「测试连通性」区分是网络/代理问题还是数据源问题。"
	}
}
