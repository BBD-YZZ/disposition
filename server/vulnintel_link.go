// 资产图联动与编排上下文注入。
//
// 边界：匹配结果写平台级 vuln_asset_matches 表，不写任何任务的探索图；
// 只有 plan_execute / supervisor 会话会在本轮输入前收到绑定任务的资产命中块，
// single 模式不注入、看不到该块，行为与 P1 完全一致。
package server

import (
	"context"
	"fmt"
	"log"
	"strings"
	"time"
	"unicode"

	"github.com/BBD-YZZ/disposition/db"
	"github.com/BBD-YZZ/disposition/vulnintel"
)

// linkVulnIntelAssets 重新计算资产指纹命中并全量替换落库（best-effort，不阻断同步）。
func (m *Manager) linkVulnIntelAssets() {
	if m == nil || m.vulnintel == nil {
		return
	}
	if !m.vulnLinkMu.TryLock() {
		return // 主同步与快通道同时触发时只跑一份
	}
	defer m.vulnLinkMu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	res, err := m.vulnintel.LinkAssetsToVulns(ctx)
	if err != nil {
		log.Printf("[vulnintel] 资产联动查询失败: %v", err)
		return
	}
	saved, err := m.vulnintel.ReplaceAssetMatches(ctx, res.Matches)
	if err != nil {
		log.Printf("[vulnintel] 资产联动落库失败: %v", err)
		return
	}
	log.Printf("[vulnintel] 资产联动: 扫描资产 %d，命中资产 %d，写入匹配 %d 条（候选 CVE %d 组）",
		res.ScannedAssets, res.MatchedAssets, saved, len(res.Matches))
}

// vulnIntelAssetPromptBlock 为编排/专家协作生成本轮注入的资产情报块。
// single 会话直接返回空串；任何读库失败也只返回空串（不阻断对话）。
func (s *Server) vulnIntelAssetPromptBlock(c *db.Conversation) string {
	if s == nil || s.m == nil || s.m.pg == nil || s.m.vulnintel == nil || c == nil {
		return ""
	}
	if c.Mode != db.ConversationModePlanExecute && c.Mode != db.ConversationModeSupervisor {
		return ""
	}
	taskID, _, _, ok := s.boundTaskForConversation(c.ID)
	if !ok || taskID <= 0 {
		return ""
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	rows, err := s.m.vulnintel.ListAssetMatches(ctx, taskID, 0, 30)
	if err != nil {
		log.Printf("[conv %d] 读取资产情报命中失败: %v", c.ID, err)
		return ""
	}
	if len(rows) == 0 {
		return ""
	}
	return renderVulnIntelAssetBlock(taskID, rows)
}

// renderVulnIntelAssetBlock 把命中行压成有字符预算的提示块（最多 4 个资产 × 5 条）。
func renderVulnIntelAssetBlock(taskID int64, rows []vulnintel.AssetMatchRow) string {
	if len(rows) == 0 {
		return ""
	}
	type assetGroup struct {
		id    int64
		label string
		tech  string
		items []vulnintel.AssetMatchRow
	}
	groups := []*assetGroup{}
	byID := map[int64]*assetGroup{}
	for _, r := range rows {
		g := byID[r.AssetID]
		if g == nil {
			g = &assetGroup{id: r.AssetID, label: sanitizeIntelPromptText(r.AssetLabel), tech: sanitizeIntelPromptText(r.Technology)}
			byID[r.AssetID] = g
			groups = append(groups, g)
		}
		if g.tech == "" && r.Technology != "" {
			g.tech = sanitizeIntelPromptText(r.Technology)
		}
		g.items = append(g.items, r)
	}
	const maxAssets = 4
	const maxPerAsset = 5
	var b strings.Builder
	fmt.Fprintf(&b, "【漏洞情报 · 资产联动（绑定任务 #%d 的资产指纹命中公开已知漏洞，仅为候选，需要核验）】\n", taskID)
	shown := 0
	for i, g := range groups {
		if i >= maxAssets {
			break
		}
		var parts []string
		for j, it := range g.items {
			if j >= maxPerAsset {
				parts = append(parts, fmt.Sprintf("等 %d 条", len(g.items)))
				break
			}
			label := it.Severity
			if label == "" {
				label = "UNKNOWN"
			}
			if it.Score != nil {
				label = fmt.Sprintf("%s %.1f", label, *it.Score)
			}
			if it.KEV {
				label += "，KEV 已在野利用"
			}
			parts = append(parts, fmt.Sprintf("%s（%s）", it.CVEID, label))
		}
		head := fmt.Sprintf("- 资产 #%d", g.id)
		if g.label != "" {
			head += "（" + g.label + "）"
		}
		if g.tech != "" {
			head += " 指纹「" + g.tech + "」"
		}
		fmt.Fprintf(&b, "%s 命中：%s\n", head, strings.Join(parts, "；"))
		shown += len(g.items)
	}
	if len(groups) > maxAssets || shown < len(rows) {
		fmt.Fprintf(&b, "（其余命中可用 search_asset_vulns(task_id=%d) 查看）\n", taskID)
	}
	b.WriteString("这些命中来自资产 technologies 与已知漏洞组件名的宽匹配，**不代表已确认漏洞**：先用 get_vuln 看受影响版本区间与参考链接，按目标实际版本与行为验证；确认可复现后用 get_poc 找现成利用并用 report_finding 写入发现。\n")
	return b.String()
}

// sanitizeIntelPromptText 清理外部文本中的换行/控制字符，避免伪造提示块行。
func sanitizeIntelPromptText(s string) string {
	s = strings.Map(func(r rune) rune {
		if r == '\n' || r == '\r' || r == '\t' {
			return ' '
		}
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, s)
	s = strings.Join(strings.Fields(s), " ")
	if r := []rune(s); len(r) > 120 {
		return string(r[:120]) + "…"
	}
	return s
}
