// 漏洞情报同步的运行时配置、定时循环与并发控制。
//
// 设计边界（P1）：
//   - 漏洞情报属于平台级只读基础设施，后台同步只写 vuln_* 表；
//   - 不修改单兵作战的工具集、系统提示与会话上下文；
//   - 计划执行 / 专家协作通过 withVulnIntel 注入只读查询工具（agent 侧按 ctx 判断）。
package server

import (
	"context"
	"errors"
	"log"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/BBD-YZZ/disposition/vulnintel"
)

// 漏洞情报的可配置项（settings）。
const (
	settingVulnIntelOn            = "vulnintel_enabled"
	settingVulnIntelNvdKey        = "vulnintel_nvd_api_key"
	settingVulnIntelGitHubToken   = "vulnintel_github_token"
	settingVulnIntelPocEnabled    = "vulnintel_poc_enabled"
	settingVulnIntelBackfillDays  = "vulnintel_backfill_days"
	settingVulnIntelMaxRuntimeMin = "vulnintel_max_runtime_minutes"
	settingVulnIntelProxy         = "vulnintel_proxy"

	// 近期高危快通道（独立于主同步的 lastModified 游标）。
	settingVulnIntelFastLaneOn         = "vulnintel_fast_lane_enabled"
	settingVulnIntelFastLaneMinutes    = "vulnintel_fast_lane_interval_minutes"
	settingVulnIntelFastLaneWindowDays = "vulnintel_fast_lane_window_days"
)

const (
	defaultVulnIntelMaxRuntimeMin = 30
	defaultVulnIntelInterval      = 6 * time.Hour

	defaultVulnIntelFastLaneInterval  = 30 * time.Minute
	defaultVulnIntelFastLaneWindowDay = 7
	defaultVulnIntelFastLaneMaxTime   = 5 * time.Minute

	// GitHub Advisory Database 补充来源：复用 GitHub Token，游标存 vuln_sync_state。
	vulnintelSourceGhsa         = "ghsa"
	defaultVulnIntelGhsaMaxPage = 3
)

var errVulnSyncRunning = errors.New("vulnintel sync already running")

// vulnIntelEnabled 报告总开关；默认开启：未显式保存过设置时按开启处理，
// 后台主同步与快通道按计划自动运行（用户仍可在管理页关闭）。
func (m *Manager) vulnIntelEnabled() bool {
	if m == nil || m.pg == nil {
		return false
	}
	return m.pg.GetBool(settingVulnIntelOn, true)
}

// fastLaneEnabled 跟随总开关，并允许单独关闭快通道观察主同步。
func (m *Manager) fastLaneEnabled() bool {
	if m == nil || m.pg == nil {
		return false
	}
	if !m.pg.GetBool(settingVulnIntelOn, true) {
		return false
	}
	return m.pg.GetBool(settingVulnIntelFastLaneOn, true)
}

// vulnIntelProxy 解析同步出网代理：专用代理优先，否则跟随全局出口代理。
func (m *Manager) vulnIntelProxy() string {
	if m == nil || m.pg == nil {
		return ""
	}
	if v := strings.TrimSpace(vulnIntelSettingString(m.pg, settingVulnIntelProxy)); v != "" {
		return v
	}
	return strings.TrimSpace(m.GlobalProxy())
}

// vulnIntelConfig 组装主同步配置；每轮都重新读取，UI 修改下一轮生效。
func (m *Manager) vulnIntelConfig() vulnintel.Config {
	cfg := vulnintel.Config{
		ProxyURL:     m.vulnIntelProxy(),
		PocEnabled:   m.pg.GetBool(settingVulnIntelPocEnabled, false),
		BackfillDays: vulnIntelIntSetting(m.pg, settingVulnIntelBackfillDays, 0),
	}
	cfg.NvdAPIKey = strings.TrimSpace(vulnIntelSettingString(m.pg, settingVulnIntelNvdKey))
	if cfg.NvdAPIKey == "" {
		cfg.NvdAPIKey = strings.TrimSpace(os.Getenv("NVD_API_KEY"))
	}
	cfg.GitHubToken = strings.TrimSpace(vulnIntelSettingString(m.pg, settingVulnIntelGitHubToken))
	if cfg.GitHubToken == "" {
		cfg.GitHubToken = strings.TrimSpace(os.Getenv("GITHUB_TOKEN"))
	}
	if mins := vulnIntelIntSetting(m.pg, settingVulnIntelMaxRuntimeMin, defaultVulnIntelMaxRuntimeMin); mins > 0 {
		cfg.MaxRuntime = time.Duration(mins) * time.Minute
	}
	return cfg
}

// fastLaneConfig 组装近期高危快通道配置，与主同步共享 NVD 限速推导。
func (m *Manager) fastLaneConfig() vulnintel.FastLaneConfig {
	key := strings.TrimSpace(vulnIntelSettingString(m.pg, settingVulnIntelNvdKey))
	if key == "" {
		key = strings.TrimSpace(os.Getenv("NVD_API_KEY"))
	}
	windowDays := vulnIntelIntSetting(m.pg, settingVulnIntelFastLaneWindowDays, defaultVulnIntelFastLaneWindowDay)
	cfg := vulnintel.FastLaneConfig{
		ProxyURL:   m.vulnIntelProxy(),
		NvdAPIKey:  key,
		WindowDays: windowDays,
		MaxRuntime: defaultVulnIntelFastLaneMaxTime,
	}
	cfg.PageDelay = vulnintel.PageDelayFor(cfg.NvdAPIKey)
	return cfg
}

// runVulnIntelLoop 是主同步定时循环；启动后延迟 90 秒检查第一轮，之后每 6 小时一轮。
func (m *Manager) runVulnIntelLoop() {
	if m == nil || m.vulnintel == nil {
		return
	}
	if !m.waitVulnStop(90 * time.Second) {
		return
	}
	for {
		if m.vulnIntelEnabled() {
			ctx, cancel := context.WithTimeout(context.Background(), 45*time.Minute)
			if err := m.runVulnIntelPass(ctx); err != nil && !errors.Is(err, errVulnSyncRunning) {
				log.Printf("[vulnintel] 定时同步未完整完成: %v", err)
			}
			cancel()
		}
		if !m.waitVulnStop(defaultVulnIntelInterval) {
			return
		}
	}
}

// runVulnIntelFastLane 是近期高危快通道的独立循环；与主同步错峰并各自加锁。
func (m *Manager) runVulnIntelFastLane() {
	if m == nil || m.vulnintel == nil {
		return
	}
	if !m.waitVulnStop(7 * time.Minute) {
		return
	}
	for {
		if m.fastLaneEnabled() {
			m.fastLaneOnce()
		}
		interval := defaultVulnIntelFastLaneInterval
		if mins := vulnIntelIntSetting(m.pg, settingVulnIntelFastLaneMinutes, 0); mins > 0 {
			interval = time.Duration(mins) * time.Minute
		}
		if !m.waitVulnStop(interval) {
			return
		}
	}
}

// waitVulnStop 等待 d，若 Manager 正在关闭则返回 false 提前退出。
func (m *Manager) waitVulnStop(d time.Duration) bool {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-timer.C:
		return true
	case <-m.vulnStop:
		return false
	}
}

// fastLaneOnce 跑一轮快通道：近期高危入库 → GHSA 补版本区间 → 资产指纹联动。
func (m *Manager) fastLaneOnce() {
	if m == nil || m.vulnintel == nil {
		return
	}
	if !m.vulnFastLaneMu.TryLock() {
		return
	}
	defer m.vulnFastLaneMu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), defaultVulnIntelFastLaneMaxTime+time.Minute)
	defer cancel()
	res, err := vulnintel.RunFastLane(ctx, m.vulnintel, m.fastLaneConfig())
	if err != nil {
		log.Printf("[vulnintel] 快通道本轮失败: %v", err)
		return
	}
	if res.Stored > 0 || res.Truncated {
		log.Printf("[vulnintel] 快通道: 扫 %d 条，入库 %d 条（版本待定 %d 条），截断=%v，游标=%s",
			res.Scanned, res.Stored, res.VersionUndetermined, res.Truncated, res.Cursor)
	}
	// 快通道拉完立刻补 GHSA 版本区间，再把新命中同步到资产匹配表。
	ghsaAdded := 0
	if ctx.Err() == nil {
		ghsaAdded = m.syncGhsaVersions(ctx)
	}
	if res.Stored > 0 || ghsaAdded > 0 {
		m.linkVulnIntelAssets()
	}
}

// syncGhsaVersions 增量拉 GHSA advisory，给库内 CVE 补版本区间与 CWE。
// 游标与分页进度存在 vuln_sync_state(source='ghsa')：窗口按页倒序扫描，单轮
// 未扫完时保存 page_cursor 下轮续跑，扫完才推进增量游标，避免漏掉旧页。
// 失败只记该源错误，不影响 NVD 主流程。
func (m *Manager) syncGhsaVersions(ctx context.Context) int {
	if m == nil || m.vulnintel == nil || m.pg == nil {
		return 0
	}
	if !m.vulnGhsaMu.TryLock() {
		return 0
	}
	defer m.vulnGhsaMu.Unlock()

	token := strings.TrimSpace(vulnIntelSettingString(m.pg, settingVulnIntelGitHubToken))
	if token == "" {
		token = strings.TrimSpace(os.Getenv("GITHUB_TOKEN"))
	}
	client, err := vulnintel.NewGhsaClient(token, m.vulnIntelProxy())
	if err != nil {
		log.Printf("[vulnintel] GHSA 客户端初始化失败: %v", err)
		return 0
	}
	state, err := m.vulnintel.GetSyncState(ctx, vulnintelSourceGhsa)
	if err != nil {
		log.Printf("[vulnintel] GHSA 读取游标失败: %v", err)
		return 0
	}
	now := time.Now()
	since := now.Add(-7 * 24 * time.Hour)
	if strings.TrimSpace(state.Cursor) != "" {
		if t, perr := time.Parse(time.RFC3339, state.Cursor); perr == nil {
			since = t
		}
	}
	startPage, maxUpdated := parseGhsaPageCursor(state.PageCursor)
	gctx, cancel := context.WithTimeout(ctx, 10*time.Minute)
	defer cancel()
	res, syncErr := m.vulnintel.SyncGhsa(gctx, client, since, startPage, defaultVulnIntelGhsaMaxPage)
	count := 0
	if res != nil {
		count = res.Upserted + res.Merged
		if res.MaxUpdated.After(maxUpdated) {
			maxUpdated = res.MaxUpdated
		}
		if count > 0 {
			log.Printf("[vulnintel] GHSA: 拉 %d 条，新增 %d 条，合并补区间 %d 条",
				res.Fetched, res.Upserted, res.Merged)
		}
		if res.More {
			nextPage := res.NextPage
			if nextPage <= 0 {
				nextPage = startPage
			}
			state.Cursor = since.UTC().Format(time.RFC3339)
			state.PageCursor = formatGhsaPageCursor(nextPage, maxUpdated)
			log.Printf("[vulnintel] GHSA 本轮未扫完当前窗口，下轮从第 %d 页续跑", nextPage)
		} else {
			nextCursor := since
			if maxUpdated.After(since) {
				nextCursor = maxUpdated
			}
			state.Cursor = nextCursor.UTC().Format(time.RFC3339)
			state.PageCursor = ""
		}
	}
	if syncErr != nil && !errors.Is(syncErr, context.Canceled) && !errors.Is(syncErr, context.DeadlineExceeded) {
		log.Printf("[vulnintel] GHSA 同步未完整完成: %v", syncErr)
	}
	state.Source = vulnintelSourceGhsa
	state.Enabled = true
	state.LastSyncAt = nowPtr()
	state.TotalSynced += int64(count)
	if syncErr != nil {
		state.LastError = syncErr.Error()
	} else {
		state.LastError = ""
	}
	if err := m.vulnintel.SaveSyncState(ctx, state); err != nil {
		log.Printf("[vulnintel] GHSA 保存状态失败: %v", err)
	}
	return count
}

// parseGhsaPageCursor 解析 "<page>|<maxUpdatedRFC3339>"，非法值回退到第 1 页。
func parseGhsaPageCursor(raw string) (page int, maxUpdated time.Time) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return 1, time.Time{}
	}
	parts := strings.SplitN(raw, "|", 2)
	page = 1
	if n, err := strconv.Atoi(strings.TrimSpace(parts[0])); err == nil && n >= 1 {
		page = n
	}
	if len(parts) == 2 && strings.TrimSpace(parts[1]) != "" {
		if t, err := time.Parse(time.RFC3339, strings.TrimSpace(parts[1])); err == nil {
			maxUpdated = t
		}
	}
	return page, maxUpdated
}

func formatGhsaPageCursor(page int, maxUpdated time.Time) string {
	if page < 1 {
		page = 1
	}
	if maxUpdated.IsZero() {
		return strconv.Itoa(page) + "|"
	}
	return strconv.Itoa(page) + "|" + maxUpdated.UTC().Format(time.RFC3339)
}

func nowPtr() *time.Time {
	t := time.Now()
	return &t
}

// SyncVulnIntelNow 手动触发一轮主同步（后台执行）；忽略 enabled 开关，点按钮即同步。
func (m *Manager) SyncVulnIntelNow() bool {
	if m == nil || m.vulnintel == nil {
		return false
	}
	if !m.vulnSyncMu.TryLock() {
		return false
	}
	m.vulnSyncRunning.Store(true)
	m.vulnSyncStartedAt.Store(time.Now().Unix())
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Minute)
	m.storeSyncCancel(cancel)
	go func() {
		defer m.vulnSyncMu.Unlock()
		defer m.vulnSyncRunning.Store(false)
		defer m.clearSyncCancel()
		defer cancel()
		if err := m.vulnIntelPassLocked(ctx); err != nil {
			log.Printf("[vulnintel] 手动同步未完整完成: %v", err)
		}
	}()
	return true
}

// runVulnIntelPass 定时循环入口：与手动触发共用同一把锁，避免并发抢限速/写游标。
func (m *Manager) runVulnIntelPass(ctx context.Context) error {
	if !m.vulnSyncMu.TryLock() {
		return errVulnSyncRunning
	}
	defer m.vulnSyncMu.Unlock()
	m.vulnSyncRunning.Store(true)
	m.vulnSyncStartedAt.Store(time.Now().Unix())
	runCtx, cancel := context.WithCancel(ctx)
	m.storeSyncCancel(cancel)
	defer cancel()
	defer m.vulnSyncRunning.Store(false)
	defer m.clearSyncCancel()
	return m.vulnIntelPassLocked(runCtx)
}

// vulnIntelPassLocked 执行一轮 CVE/KEV/PoC 同步 → GHSA 补区间 → 资产指纹联动；
// 调用方持有 vulnSyncMu。
func (m *Manager) vulnIntelPassLocked(ctx context.Context) error {
	if m == nil || m.vulnintel == nil {
		return nil
	}
	m.SetVulnSyncPhase("漏洞情报同步中（CVE / KEV / PoC）")
	err := vulnintel.Run(ctx, m.vulnintel, m.vulnIntelConfig())
	if ctx.Err() != nil {
		m.SetVulnSyncPhase("已中断")
		log.Printf("[vulnintel] 本轮同步被中断（进度保留，可重新发起）")
		return ctx.Err()
	}
	if err != nil {
		log.Printf("[vulnintel] 本轮同步未完整完成: %v（游标已保留，下轮续跑）", err)
	}
	// GHSA 是补充来源，失败不影响本轮主同步结果。
	m.SetVulnSyncPhase("GHSA 版本区间同步")
	m.syncGhsaVersions(ctx)
	if ctx.Err() != nil {
		m.SetVulnSyncPhase("已中断")
		log.Printf("[vulnintel] 本轮同步在 GHSA 阶段被中断（进度保留，可重新发起）")
		return ctx.Err()
	}
	m.SetVulnSyncPhase("资产指纹联动")
	m.linkVulnIntelAssets()
	m.SetVulnSyncPhase("")
	return err
}

// storeSyncCancel 等「可中断同步」辅助函数。
func (m *Manager) storeSyncCancel(cancel context.CancelFunc) {
	m.vulnSyncCancel.Store(cancel)
}

func (m *Manager) clearSyncCancel() {
	m.vulnSyncCancel.Store(context.CancelFunc(func() {}))
}

// CancelVulnIntelSync 协作式中断当前同步；返回 false 表示当前没有在跑的轮。
func (m *Manager) CancelVulnIntelSync() bool {
	if m == nil || !m.vulnSyncRunning.Load() {
		return false
	}
	if cancel, ok := m.vulnSyncCancel.Load().(context.CancelFunc); ok {
		cancel()
		log.Printf("[vulnintel] 收到中断请求，当前同步轮将被取消")
		return true
	}
	return false
}

// SetVulnSyncPhase / SyncPhase 供状态接口展示当前同步阶段。
func (m *Manager) SetVulnSyncPhase(f string) {
	if m != nil {
		m.vulnSyncPhase.Store(f)
	}
}

func (m *Manager) SyncPhase() string {
	if m == nil {
		return ""
	}
	if v, ok := m.vulnSyncPhase.Load().(string); ok {
		return v
	}
	return ""
}

// VulnIntelSyncState 返回是否在同步及开始时间（unix 秒，0=未开始）。
func (m *Manager) VulnIntelSyncState() (running bool, startedAt int64) {
	if m == nil {
		return false, 0
	}
	return m.vulnSyncRunning.Load(), m.vulnSyncStartedAt.Load()
}

// vulnIntelIntSetting / vulnIntelSettingString 读取字符串/整数设置。
func vulnIntelIntSetting(pg interface {
	GetSetting(string) (string, bool, error)
}, key string, def int) int {
	v, ok, err := pg.GetSetting(key)
	if err != nil || !ok {
		return def
	}
	n, err := strconv.Atoi(strings.TrimSpace(v))
	if err != nil {
		return def
	}
	return n
}

func vulnIntelSettingString(pg interface {
	GetSetting(string) (string, bool, error)
}, key string) string {
	v, _, _ := pg.GetSetting(key)
	return v
}
