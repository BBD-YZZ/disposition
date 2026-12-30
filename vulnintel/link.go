package vulnintel

// 资产图联动：把库内已知漏洞按组件名与 service 资产的 technologies 指纹做
// 宽匹配，产出命中清单并写入 vuln_asset_matches。本文件不依赖 agent 包，
// 也不写入任何任务的探索图——单兵作战链路的上下文与工具保持零变化。
//
// 与早期版本相比：
//   - 不再只匹配「近 7 天修改或 KEV」的 500 条候选，而是从资产指纹提取 token
//     直接按 lower(product) 索引查询全部 CVE（首次全量回填后也能覆盖旧漏洞）；
//   - 过滤 go/net/http/tls/security 等泛化词，避免任意 HTTP 服务误配 Apache；
//   - 每资产最多保留 50 条（KEV 与高分优先），防止大型组件把匹配表撑爆；
//   - 写入采用全量替换，资产/组件变化后旧命中不会残留。

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"sort"
	"strings"
)

// AssetVulnMatch 记一条资产-CVE 命中（含任务维度，供调用方按任务聚合）。
type AssetVulnMatch struct {
	CVEID      string   `json:"cve_id"`
	AssetID    int64    `json:"asset_id"`
	TaskID     int64    `json:"task_id,omitempty"`
	Severity   string   `json:"severity"`
	KEV        bool     `json:"kev"`
	Score      *float64 `json:"cvss_score,omitempty"`
	Product    string   `json:"product"`
	Technology string   `json:"technology,omitempty"`
}

// AssetLinkResult 是一次联动的统计。
type AssetLinkResult struct {
	ScannedAssets int
	MatchedAssets int
	Matches       []AssetVulnMatch
}

// AssetMatchRow 是资产命中表的查询行（供 API / 编排上下文 / 工具使用）。
type AssetMatchRow struct {
	AssetID    int64    `json:"asset_id"`
	AssetLabel string   `json:"asset_label"`
	CVEID      string   `json:"cve_id"`
	Product    string   `json:"product"`
	Technology string   `json:"technology"`
	Severity   string   `json:"severity"`
	Score      *float64 `json:"cvss_score,omitempty"`
	KEV        bool     `json:"kev"`
}

// maxAssetMatchesPerAsset 是单个资产保留的命中上限（KEV 优先、高分次之）。
const maxAssetMatchesPerAsset = 50

// genericTechTokens 是过于泛化的词：不能单独作为 CPE product 查询词，
// 否则任意 HTTP 服务都会命中 Apache http_server 等大量无关 CVE。
// 组合词（如 spring_security、apache_tomcat）不受此表影响。
var genericTechTokens = map[string]bool{
	"go": true, "net": true, "http": true, "https": true,
	"tls": true, "ssl": true, "server": true, "service": true,
	"web": true, "app": true, "application": true, "security": true,
	"framework": true, "system": true, "linux": true, "windows": true,
	"apache": true, "microsoft": true, "oracle": true, "vmware": true,
	"pivotal": true, "ubuntu": true, "debian": true,
}

// techTokens 把技术指纹串归一成词干：去版本号、拆空格与常见分隔符，补
// 连字符/点号变体、相邻词下划线组合（Spring Security → spring_security），
// 再展开常见 CPE product 别名。
func techTokens(s string) []string {
	s = strings.ToLower(s)
	s = strings.NewReplacer("/", " ", "_", " ", "(", " ", ")", " ", ",", " ", ";", " ").Replace(s)
	raw := strings.Fields(s)
	base := make([]string, 0, len(raw))
	seenBase := map[string]bool{}
	for _, f := range raw {
		f = strings.Trim(f, ".,:;!?")
		if len(f) < 2 || f == "v" || isVersionish(f) {
			continue
		}
		if !seenBase[f] {
			seenBase[f] = true
			base = append(base, f)
		}
	}
	toks := make([]string, 0, len(base)*4)
	add := func(t string) {
		t = strings.TrimSpace(t)
		if t != "" {
			toks = append(toks, t)
		}
	}
	for _, f := range base {
		add(f)
		if strings.Contains(f, "-") {
			add(strings.ReplaceAll(f, "-", " "))
			if alt := strings.ReplaceAll(f, "-", ""); len(alt) >= 2 {
				add(alt)
			}
		}
		if strings.Contains(f, ".") {
			if compact := strings.ReplaceAll(f, ".", ""); len(compact) >= 3 {
				add(compact)
			}
		}
	}
	// 相邻词下划线组合：Spring Security → spring_security、Apache Tomcat → apache_tomcat。
	for i := 0; i+1 < len(base); i++ {
		add(base[i] + "_" + base[i+1])
	}
	// 别名：tech 侧 token 映射到常见 CPE product 形态。
	for _, tok := range append([]string{}, toks...) {
		for _, alt := range techAliases[tok] {
			alts := []string{strings.ToLower(alt)}
			if !strings.Contains(alt, "_") && !strings.Contains(alt, ".") {
				alts = strings.Fields(strings.ToLower(alt))
			}
			for _, sub := range alts {
				add(sub)
			}
		}
	}
	seen := map[string]bool{}
	out := make([]string, 0, len(toks))
	for _, t := range toks {
		for _, sub := range strings.Fields(t) {
			if !seen[sub] {
				seen[sub] = true
				out = append(out, sub)
			}
		}
	}
	return out
}

// isVersionish：至少两个数字且带点或 v 前缀 → "1.24"、"v12"、"2.4.49"。
func isVersionish(s string) bool {
	digits := 0
	for _, r := range s {
		if r >= '0' && r <= '9' {
			digits++
		}
	}
	return digits >= 2 && (strings.Contains(s, ".") || strings.HasPrefix(s, "v"))
}

// techAliases 是资产技术侧 token → CPE product 形态的别名表。
// 刻意不收泛化的 "http"（会把 Go net/http 等任意 HTTP 服务误配到 Apache httpd）。
var techAliases = map[string][]string{
	"httpd":           {"http_server"},
	"iis":             {"internet_information_services"},
	"exchange":        {"exchange_server"},
	"sqlserver":       {"sql_server"},
	"activedirectory": {"active_directory"},
	"win":             {"windows"},
	"winserver":       {"windows"},
	"cent":            {"centos"},
	"ubuntu":          {"ubuntu_linux"},
	"debian":          {"debian_linux"},
	"vmwareesxi":      {"esxi"},
	"tomcat":          {"apache_tomcat"},
	"struts":          {"apache_struts"},
	"log4j":           {"apache_log4j"},
	"spring":          {"spring_framework", "vmware_spring", "pivotal_spring"},
	"springsecurity":  {"spring_security"},
	"next.js":         {"nextjs"},
	"nextjs":          {"next.js"},
	"nginx":           {"nginx"},
	"solr":            {"solr"},
}

type assetTechToken struct {
	assetID int64
	tech    string
}

type linkedCVE struct {
	CVEID      string
	Severity   string
	Score      *float64
	KEV        bool
	Product    string
	Technology string
}

// LinkAssetsToVulns 从全部 service 资产指纹提取查询 token，按 lower(product)
// 索引直接匹配 vuln_cpe_products（覆盖全库 CVE，不限最近修改/KEV）。
func (s *Store) LinkAssetsToVulns(ctx context.Context) (*AssetLinkResult, error) {
	type assetRow struct {
		ID    int64
		Techs []string
		Tasks []int64
	}
	aRows, err := s.db.QueryContext(ctx, `
SELECT a.id, COALESCE(array_to_json(a.technologies)::text, '[]'),
       COALESCE((
         SELECT array_to_json(array_agg(DISTINCT t))
         FROM (
           SELECT unnest(a.task_ids) AS t
           UNION ALL
           SELECT l.task_id FROM task_asset_links l WHERE l.asset_id = a.id
         ) x
         WHERE t IS NOT NULL
       ), '[]')
FROM assets a
WHERE a.type = 'service' AND cardinality(a.technologies) > 0`)
	if err != nil {
		return nil, fmt.Errorf("query assets: %w", err)
	}
	assets := []assetRow{}
	for aRows.Next() {
		var r assetRow
		var techs, tasks []byte
		if err := aRows.Scan(&r.ID, &techs, &tasks); err == nil {
			_ = json.Unmarshal(techs, &r.Techs)
			_ = json.Unmarshal(tasks, &r.Tasks)
			assets = append(assets, r)
		}
	}
	aRows.Close()
	if err := aRows.Err(); err != nil {
		return nil, err
	}
	res := &AssetLinkResult{ScannedAssets: len(assets), Matches: []AssetVulnMatch{}}
	if len(assets) == 0 {
		log.Printf("[vulnintel] asset link: scanned=0 matched=0 matches=0")
		return res, nil
	}

	// token → 命中该 token 的资产/技术指纹；同一 token 只保留资产维度去重。
	tokenIndex := map[string][]assetTechToken{}
	tokenSeen := map[string]bool{}
	for _, a := range assets {
		for _, tech := range a.Techs {
			for _, tok := range techTokens(tech) {
				if genericTechTokens[tok] || len(tok) < 2 {
					continue
				}
				key := fmt.Sprintf("%d\x00%s\x00%s", a.ID, tech, tok)
				if tokenSeen[key] {
					continue
				}
				tokenSeen[key] = true
				tokenIndex[tok] = append(tokenIndex[tok], assetTechToken{assetID: a.ID, tech: tech})
			}
		}
	}
	if len(tokenIndex) == 0 {
		log.Printf("[vulnintel] asset link: scanned=%d matched=0 matches=0 (no usable tokens)", len(assets))
		return res, nil
	}
	tokens := make([]string, 0, len(tokenIndex))
	for tok := range tokenIndex {
		tokens = append(tokens, tok)
	}
	sort.Strings(tokens)

	type cveRow struct {
		CVEID, Severity string
		Score           *float64
		KEV             bool
		Product         string
	}
	rows, err := s.db.QueryContext(ctx, `
SELECT c.cve_id, c.severity, c.cvss_score, c.kev, p.product
FROM vuln_cpe_products p
JOIN vuln_cves c ON c.cve_id = p.cve_id
WHERE lower(p.product) = ANY($1::text[])
ORDER BY c.kev DESC, COALESCE(c.cvss_score, 0) DESC`, marshalTextArray(tokens))
	if err != nil {
		return nil, fmt.Errorf("query matching cves: %w", err)
	}
	perAsset := map[int64]map[string]linkedCVE{}
	for rows.Next() {
		var c cveRow
		if err := rows.Scan(&c.CVEID, &c.Severity, &c.Score, &c.KEV, &c.Product); err != nil {
			continue
		}
		for _, at := range tokenIndex[strings.ToLower(c.Product)] {
			m := perAsset[at.assetID]
			if m == nil {
				m = map[string]linkedCVE{}
				perAsset[at.assetID] = m
			}
			if _, ok := m[c.CVEID]; !ok {
				m[c.CVEID] = linkedCVE{
					CVEID: c.CVEID, Severity: c.Severity, Score: c.Score,
					KEV: c.KEV, Product: c.Product, Technology: at.tech,
				}
			}
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}

	assetByID := map[int64]assetRow{}
	for _, a := range assets {
		assetByID[a.ID] = a
	}
	for assetID, hitMap := range perAsset {
		a := assetByID[assetID]
		hits := make([]linkedCVE, 0, len(hitMap))
		for _, h := range hitMap {
			hits = append(hits, h)
		}
		sort.Slice(hits, func(i, j int) bool {
			if hits[i].KEV != hits[j].KEV {
				return hits[i].KEV
			}
			si, sj := 0.0, 0.0
			if hits[i].Score != nil {
				si = *hits[i].Score
			}
			if hits[j].Score != nil {
				sj = *hits[j].Score
			}
			if si != sj {
				return si > sj
			}
			return hits[i].CVEID < hits[j].CVEID
		})
		if len(hits) > maxAssetMatchesPerAsset {
			hits = hits[:maxAssetMatchesPerAsset]
		}
		if len(hits) == 0 {
			continue
		}
		res.MatchedAssets++
		for _, h := range hits {
			base := AssetVulnMatch{
				CVEID: h.CVEID, AssetID: assetID, Severity: h.Severity,
				KEV: h.KEV, Score: h.Score, Product: h.Product, Technology: h.Technology,
			}
			if len(a.Tasks) == 0 {
				res.Matches = append(res.Matches, base)
				continue
			}
			for _, taskID := range a.Tasks {
				m := base
				m.TaskID = taskID
				res.Matches = append(res.Matches, m)
			}
		}
	}
	log.Printf("[vulnintel] asset link: scanned=%d matched=%d matches=%d tokens=%d",
		res.ScannedAssets, res.MatchedAssets, len(res.Matches), len(tokens))
	return res, nil
}

// ReplaceAssetMatches 全量替换资产-CVE 命中（事务内删除旧表再写入，避免残留
// 已失效命中）。按 asset_id + cve_id 去重；不写任何任务探索图。
func (s *Store) ReplaceAssetMatches(ctx context.Context, matches []AssetVulnMatch) (int, error) {
	type key struct {
		asset int64
		cve   string
	}
	uniq := make([]AssetVulnMatch, 0, len(matches))
	seen := map[key]bool{}
	for _, m := range matches {
		if m.AssetID <= 0 || m.CVEID == "" {
			continue
		}
		k := key{m.AssetID, m.CVEID}
		if seen[k] {
			continue
		}
		seen[k] = true
		uniq = append(uniq, m)
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `DELETE FROM vuln_asset_matches`); err != nil {
		return 0, fmt.Errorf("clear asset matches: %w", err)
	}
	for _, m := range uniq {
		if _, err := tx.ExecContext(ctx, `INSERT INTO vuln_asset_matches
			(asset_id, cve_id, product, technology, matched_at)
			VALUES ($1,$2,$3,$4,now())`,
			m.AssetID, m.CVEID, m.Product, m.Technology); err != nil {
			return 0, fmt.Errorf("insert asset match %d/%s: %w", m.AssetID, m.CVEID, err)
		}
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return len(uniq), nil
}

// ListAssetMatches 查资产命中（taskID / assetID 传 0 表示不限）。
func (s *Store) ListAssetMatches(ctx context.Context, taskID, assetID int64, limit int) ([]AssetMatchRow, error) {
	rows, _, err := s.ListAssetMatchesPage(ctx, taskID, assetID, limit, 0)
	return rows, err
}

// ListAssetMatchesPage 按 offset/limit 分页查询资产命中，同时返回过滤后的总数，
// 供管理页分页展示，避免命中较多时把整页拉得很长。
func (s *Store) ListAssetMatchesPage(ctx context.Context, taskID, assetID int64, limit, offset int) ([]AssetMatchRow, int64, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	if offset < 0 {
		offset = 0
	}
	const filter = `
FROM vuln_asset_matches m
JOIN assets a ON a.id = m.asset_id
JOIN vuln_cves c ON c.cve_id = m.cve_id
WHERE ($1::bigint = 0 OR m.asset_id = $1)
  AND ($2::bigint = 0 OR $2::bigint = ANY(a.task_ids)
       OR EXISTS (SELECT 1 FROM task_asset_links l WHERE l.task_id = $2 AND l.asset_id = m.asset_id))`
	var total int64
	if err := s.db.QueryRowContext(ctx, `SELECT count(*)`+filter, assetID, taskID).Scan(&total); err != nil {
		return nil, 0, err
	}
	rows, err := s.db.QueryContext(ctx, `
SELECT m.asset_id,
       COALESCE(NULLIF(a.url,''), NULLIF(a.domain,''), NULLIF(a.ip,''), 'asset#' || a.id::text),
       m.cve_id, m.product, m.technology, c.severity, c.cvss_score, c.kev`+filter+`
ORDER BY c.kev DESC, COALESCE(c.cvss_score, 0) DESC, m.asset_id ASC, m.cve_id ASC
LIMIT $3 OFFSET $4`, assetID, taskID, limit, offset)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := []AssetMatchRow{}
	for rows.Next() {
		var r AssetMatchRow
		if err := rows.Scan(&r.AssetID, &r.AssetLabel, &r.CVEID, &r.Product, &r.Technology,
			&r.Severity, &r.Score, &r.KEV); err != nil {
			return nil, 0, err
		}
		out = append(out, r)
	}
	return out, total, rows.Err()
}

// FormatHint 组装一条 hint 文本（同一资产多个 CVE 聚合为一条，KEV 在前）。
func FormatHint(m []AssetVulnMatch, assetID int64) string {
	seen := map[string]bool{}
	list := []AssetVulnMatch{}
	for _, x := range m {
		if !seen[x.CVEID] {
			seen[x.CVEID] = true
			list = append(list, x)
		}
	}
	var b strings.Builder
	fmt.Fprintf(&b, "[情报联动] 资产(id=%d)的组件指纹命中已知漏洞 %d 条:", assetID, len(list))
	for i, x := range list {
		if i >= 8 {
			fmt.Fprintf(&b, " 等 %d 条(其余用 search_vulns(product) 自查)", len(list))
			break
		}
		if i > 0 {
			b.WriteString("; ")
		}
		fmt.Fprintf(&b, "%s(%s", x.CVEID, x.Severity)
		if x.Score != nil {
			fmt.Fprintf(&b, " %.1f", *x.Score)
		}
		if x.KEV {
			b.WriteString(",KEV 已在野利用")
		}
		fmt.Fprintf(&b, ")")
	}
	b.WriteString("。用 get_vuln(cve_id) 看影响区间、get_poc(cve_id) 找现成利用,再决定是否值得派意图验证。")
	return b.String()
}
