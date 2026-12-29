package vulnintel

// GHSA 条目入库：复用 vuln_cves + vuln_cpe_products，不建新表。
//
// 与 NVD 的关系：
//   - vuln_cves 以 cve_id 为主键，source 标记主要来源；
//   - vuln_cpe_products 主键含 source（cve_id, source, vendor, product），
//     两源各自维护版本区间，NVD upsert 只清 source='nvd'、GHSA 只清 source='ghsa'；
//   - 同一 CVE 已有 NVD 记录时，GHSA 只补版本区间与 CWE，不覆盖 NVD 的标题/描述/评分；
//   - 版本判定（VersionInRange）对所有来源取并集：任一来源判定命中即视为命中，
//     这是偏保守的方向（宁可多报，由模型结合实际版本验证）。

import (
	"context"
	"fmt"
	"strings"
	"time"
)

// GhsaSyncResult 是一轮 GHSA 同步的结果。
type GhsaSyncResult struct {
	// Fetched 是本轮拉到的原始 advisory 数（已按 since 过滤后处理数为准）。
	Fetched int `json:"fetched"`
	// Upserted 是新增入库条数。
	Upserted int `json:"upserted"`
	// Merged 是给已有 CVE 补版本区间/CWE（含 KEV 存根补全详情）的条数。
	Merged int `json:"merged"`
	// MaxUpdated 是本轮处理到的最新 updated_at（跨分页由调用方合并保留）。
	MaxUpdated time.Time `json:"max_updated,omitempty"`
	// More 为 true 表示本轮因 maxPages 上限未扫完当前窗口，下次从 NextPage 续。
	More     bool `json:"more,omitempty"`
	NextPage int  `json:"next_page,omitempty"`
	// Errors 是本轮按条聚合的错误（不含 token）。
	Errors []string `json:"errors,omitempty"`
}

// UpsertGhsa 把一条 GHSA finding 写入库。
// 返回 "merged" 表示该 CVE 已在库（NVD 等已写入），这次只补版本区间与 CWE。
func (s *Store) UpsertGhsa(ctx context.Context, f GhsaFinding) (string, error) {
	if f.ID == "" {
		return "", fmt.Errorf("vulnintel: empty ghsa id")
	}
	meta, exists, err := s.getCveMeta(ctx, f.ID)
	if err != nil {
		return "", err
	}
	if exists {
		// KEV 存根行只有 kev 标记没有详情：GHSA 是能拿到的第一份完整情报，
		// 补全标题/描述/评分/引用，但仍保留 kev 标记（不碰 kev/kev_date_added）。
		if meta.Source == "kev" {
			if err := s.enrichGhsaStub(ctx, f); err != nil {
				return "", err
			}
		}
		if err := s.mergeGhsaVersion(ctx, f); err != nil {
			return "", err
		}
		if err := s.mergeGhsaCWEs(ctx, f); err != nil {
			return "", err
		}
		return "merged", nil
	}

	criteria := ghsaCriteria(f)
	refs := marshalJSONB(f.Refs)
	cwes := marshalTextArray(f.Cwes)
	published := nullTime(f.Published)
	modified := nullTime(f.Updated)

	res, err := s.db.ExecContext(ctx, `INSERT INTO vuln_cves
		(cve_id, source, title, description, severity, cvss_score, cvss_vector,
		 published_at, modified_at, cpe_criteria, refs, cwes, synced_at)
		VALUES ($1,'ghsa',$2,$3,$4,$5,'',$6,$7,$8,$9,$10::text[],now())
		ON CONFLICT (cve_id) DO NOTHING`,
		f.ID, f.Title, f.Description, f.Severity, f.Score, published, modified, criteria, refs, cwes)
	if err != nil {
		return "", fmt.Errorf("upsert ghsa %s: %w", f.ID, err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		// 与 NVD 并发写入撞车：对方先插入，按合并路径只补区间/CWE。
		if err := s.mergeGhsaVersion(ctx, f); err != nil {
			return "", err
		}
		if err := s.mergeGhsaCWEs(ctx, f); err != nil {
			return "", err
		}
		return "merged", nil
	}
	if _, err := s.db.ExecContext(ctx, `DELETE FROM vuln_cpe_products WHERE cve_id=$1 AND source='ghsa'`, f.ID); err != nil {
		return "", fmt.Errorf("clear ghsa index %s: %w", f.ID, err)
	}
	if err := s.insertGhsaIndexRows(ctx, f); err != nil {
		return "", err
	}
	return "upserted", nil
}

// insertGhsaIndexRows 把 GHSA 受影响包的版本区间写入 source='ghsa' 的索引行。
func (s *Store) insertGhsaIndexRows(ctx context.Context, f GhsaFinding) error {
	for _, p := range f.Packages {
		r := ghsaRangeToCPERange(p.Range)
		for _, idx := range ghsaIndexRows(p) {
			if _, err := s.db.ExecContext(ctx, `INSERT INTO vuln_cpe_products
				(cve_id, source, vendor, product, version_start_incl, version_start_excl, version_end_incl, version_end_excl)
				VALUES ($1,'ghsa',$2,$3,NULLIF($4,''),NULLIF($5,''),NULLIF($6,''),NULLIF($7,''))
				ON CONFLICT (cve_id, source, vendor, product) DO UPDATE SET
				  version_start_incl = COALESCE(NULLIF($4,''), vuln_cpe_products.version_start_incl),
				  version_start_excl = COALESCE(NULLIF($5,''), vuln_cpe_products.version_start_excl),
				  version_end_incl   = COALESCE(NULLIF($6,''), vuln_cpe_products.version_end_incl),
				  version_end_excl   = COALESCE(NULLIF($7,''), vuln_cpe_products.version_end_excl)`,
				f.ID, idx.vendor, idx.product, r.StartIncluding, r.StartExcluding,
				r.EndIncluding, r.EndExcluding); err != nil {
				return fmt.Errorf("index ghsa %s: %w", f.ID, err)
			}
		}
	}
	return nil
}

// mergeGhsaVersion 给已有的 CVE 补 GHSA 版本区间（只写 source='ghsa' 的行，
// 不触碰 NVD 区间，也不覆盖 vuln_cves 的标题/描述/评分）。
func (s *Store) mergeGhsaVersion(ctx context.Context, f GhsaFinding) error {
	return s.insertGhsaIndexRows(ctx, f)
}

// mergeGhsaCWEs 把 GHSA 的弱点编号并进已有行的 cwes 数组（并集去重）。
func (s *Store) mergeGhsaCWEs(ctx context.Context, f GhsaFinding) error {
	if len(f.Cwes) == 0 {
		return nil
	}
	if _, err := s.db.ExecContext(ctx, `UPDATE vuln_cves SET
		cwes=(SELECT ARRAY(SELECT DISTINCT unnest(cwes || $1::text[])))
		WHERE cve_id=$2`,
		marshalTextArray(f.Cwes), f.ID); err != nil {
		return fmt.Errorf("merge ghsa cwes %s: %w", f.ID, err)
	}
	return nil
}

type cveMeta struct {
	Source string
}

// getCveMeta 判断 CVE 是否已在库，并取出 source 用于区分 KEV 存根补全路径。
func (s *Store) getCveMeta(ctx context.Context, cveID string) (cveMeta, bool, error) {
	var m cveMeta
	err := s.db.QueryRowContext(ctx, `SELECT COALESCE(source,'nvd') FROM vuln_cves WHERE cve_id=$1`, cveID).Scan(&m.Source)
	if err != nil {
		if isNoRows(err) {
			return m, false, nil
		}
		return m, false, fmt.Errorf("check cve %s: %w", cveID, err)
	}
	return m, true, nil
}

// enrichGhsaStub 用 GHSA 情报补全 KEV 存根行（只更新 source='kev' 的行）。
func (s *Store) enrichGhsaStub(ctx context.Context, f GhsaFinding) error {
	if _, err := s.db.ExecContext(ctx, `UPDATE vuln_cves SET
		source='ghsa', title=$2, description=$3, severity=$4, cvss_score=$5,
		cvss_vector='', published_at=$6, modified_at=$7,
		cpe_criteria=$8, refs=$9, synced_at=now()
		WHERE cve_id=$1 AND source='kev'`,
		f.ID, f.Title, f.Description, f.Severity, f.Score,
		nullTime(f.Published), nullTime(f.Updated),
		ghsaCriteria(f), marshalJSONB(f.Refs)); err != nil {
		return fmt.Errorf("enrich ghsa stub %s: %w", f.ID, err)
	}
	return nil
}

// ghsaIdxRow 是 GHSA 包在倒排索引里的一个 (vendor, product) 形态。
type ghsaIdxRow struct {
	vendor  string
	product string
}

// ghsaIndexRows 把一个 GHSA 包转成倒排索引里的候选形态。
// GHSA 包名是 vendor/package（composer）或单段（npm），而资产技术指纹写的是
// "Contao 5.3" / "Apache Tomcat" 这类形态；折中存多种形态用于宽匹配。
func ghsaIndexRows(p GhsaPackage) []ghsaIdxRow {
	name := strings.ToLower(strings.TrimSpace(p.Name))
	if name == "" {
		return nil
	}
	out := []ghsaIdxRow{}
	vendor, product := "", name
	if i := strings.Index(name, "/"); i >= 0 {
		vendor = name[:i]
		product = name[i+1:]
	}
	underscored := strings.ReplaceAll(product, "-", "_")
	if underscored != "" {
		out = append(out, ghsaIdxRow{vendor: vendor, product: underscored})
	}
	if product != "" && product != underscored {
		// 原样保留连字符形态，便于按包名原文检索与版本判定。
		out = append(out, ghsaIdxRow{vendor: vendor, product: product})
	}
	if underscored != product && len(underscored) >= 2 {
		out = append(out, ghsaIdxRow{vendor: "", product: strings.ReplaceAll(product, "-", "")})
	}
	if vendor != "" {
		out = append(out, ghsaIdxRow{vendor: vendor, product: name})
		if len(vendor) >= 2 {
			out = append(out, ghsaIdxRow{vendor: "", product: vendor})
		}
	}
	// 去重，避免同一 advisory 内多个包/索引重复插入。
	seen := map[ghsaIdxRow]bool{}
	uniq := out[:0]
	for _, r := range out {
		if r.product == "" || seen[r] {
			continue
		}
		seen[r] = true
		uniq = append(uniq, r)
	}
	return uniq
}

// ghsaRangeToCPERange 把 GHSA 的 semver 区间转成 CPE 区间列。
// 复合区间（AND）取最紧的下界与最紧的上界；解析出未知片段时不设边界。
func ghsaRangeToCPERange(expr string) CPERange {
	conds, unknown := ParseGhsaRange(expr)
	if len(conds) == 0 || len(unknown) > 0 {
		return CPERange{}
	}
	var r CPERange
	setStart := func(incl, excl string) {
		if incl != "" {
			if r.StartIncluding == "" || cmpVersions(incl, r.StartIncluding) > 0 {
				r.StartIncluding = incl
			}
			if r.StartExcluding != "" && cmpVersions(incl, r.StartExcluding) >= 0 {
				r.StartIncluding, r.StartExcluding = incl, ""
			}
		}
		if excl != "" {
			if r.StartExcluding == "" || cmpVersions(excl, r.StartExcluding) > 0 {
				r.StartExcluding = excl
			}
			if r.StartIncluding != "" && cmpVersions(excl, r.StartIncluding) <= 0 {
				r.StartExcluding, r.StartIncluding = excl, ""
			}
		}
	}
	setEnd := func(incl, excl string) {
		if incl != "" {
			if r.EndIncluding == "" || cmpVersions(incl, r.EndIncluding) < 0 {
				r.EndIncluding = incl
			}
			if r.EndExcluding != "" && cmpVersions(incl, r.EndExcluding) <= 0 {
				r.EndIncluding, r.EndExcluding = incl, ""
			}
		}
		if excl != "" {
			if r.EndExcluding == "" || cmpVersions(excl, r.EndExcluding) < 0 {
				r.EndExcluding = excl
			}
			if r.EndIncluding != "" && cmpVersions(excl, r.EndIncluding) >= 0 {
				r.EndExcluding, r.EndIncluding = excl, ""
			}
		}
	}
	for _, c := range conds {
		v := c.Ver.String()
		switch c.Op {
		case ">":
			setStart("", v)
		case ">=":
			setStart(v, "")
		case "<":
			setEnd("", v)
		case "<=":
			setEnd(v, "")
		case "=":
			setStart(v, "")
			setEnd(v, "")
		}
	}
	return r
}

// ghsaCriteria 生成 GHSA 条目的 cpe_criteria 描述（展示用，不是真 CPE）。
func ghsaCriteria(f GhsaFinding) any {
	out := make([]string, 0, len(f.Packages))
	for _, p := range f.Packages {
		s := fmt.Sprintf("ghsa:%s/%s %s", p.Ecosystem, p.Name, p.Range)
		if p.PatchedVersion != "" {
			s += " (patched: " + p.PatchedVersion + ")"
		}
		out = append(out, s)
	}
	return marshalJSONB(out)
}

// SyncGhsa 跑一轮 GHSA 同步（增量：since 之后 updated 的 advisory）。
// startPage 从 1 开始；因 maxPages 上限未扫完整个窗口时返回 More=true + NextPage，
// 调用方把分页进度保存到 vuln_sync_state.page_cursor，下次从 NextPage 继续，
// 避免「只取了最新一页就推进游标、旧页永久跳过」的数据缺口。
func (s *Store) SyncGhsa(ctx context.Context, c *GhsaClient, since time.Time, startPage, maxPages int) (*GhsaSyncResult, error) {
	if c == nil {
		return nil, fmt.Errorf("vulnintel: nil ghsa client")
	}
	if maxPages <= 0 {
		maxPages = 3
	}
	if startPage <= 0 {
		startPage = 1
	}
	perPage := c.PerPag
	if perPage <= 0 || perPage > 100 {
		perPage = 100
	}
	res := &GhsaSyncResult{}
	for i := 0; i < maxPages; i++ {
		page := startPage + i
		if err := ctx.Err(); err != nil {
			res.Errors = append(res.Errors, err.Error())
			res.More = true
			res.NextPage = page
			return res, err
		}
		advs, err := c.FetchAdvisories(ctx, page)
		if err != nil {
			res.Errors = append(res.Errors, fmt.Sprintf("ghsa page %d: %v", page, err))
			res.More = true
			res.NextPage = page // 下次重试当前页，不跳过
			return res, fmt.Errorf("ghsa page %d: %w", page, err)
		}
		res.Fetched += len(advs)
		if len(advs) == 0 {
			return res, nil
		}
		pageErrors := 0
		pageNew := 0
		doneWindow := false
		for _, a := range advs {
			f := ParseGhsa(a)
			if f.Updated.After(res.MaxUpdated) {
				res.MaxUpdated = f.Updated
			}
			// 按 updated 倒序：遇到 <= since 的条目，本页剩余只会更旧，窗口扫描结束。
			if !since.IsZero() && !f.Updated.IsZero() && !f.Updated.After(since) {
				doneWindow = true
				break
			}
			pageNew++
			outcome, err := s.UpsertGhsa(ctx, f)
			if err != nil {
				res.Errors = append(res.Errors, fmt.Sprintf("%s: %v", f.ID, err))
				pageErrors++
				continue
			}
			switch outcome {
			case "merged":
				res.Merged++
			default:
				res.Upserted++
			}
		}
		if pageErrors > 0 {
			// 有写库失败：停在当前页，下次重试整页（幂等 upsert），不推进游标丢条目。
			res.More = true
			res.NextPage = page
			return res, fmt.Errorf("ghsa page %d: %d errors (%s)", page, pageErrors, res.Errors[len(res.Errors)-1])
		}
		if len(advs) < perPage || doneWindow || pageNew == 0 {
			return res, nil
		}
		if i == maxPages-1 {
			res.More = true
			res.NextPage = page + 1
		}
	}
	return res, nil
}

// GhsaVersionNote 是 GHSA 补充版本信息后的提示文案。
func GhsaVersionNote(f GhsaFinding) string {
	if len(f.Packages) == 0 {
		return ""
	}
	parts := make([]string, 0, len(f.Packages))
	for _, p := range f.Packages {
		s := p.Name
		if p.Range != "" {
			s += " " + p.Range
		}
		if p.PatchedVersion != "" {
			s += "（修复于 " + p.PatchedVersion + "）"
		}
		parts = append(parts, s)
	}
	return fmt.Sprintf("GitHub Advisory Database 补充的受影响版本：%s（GHSA %s）",
		strings.Join(parts, "；"), f.GHSID)
}
