package vulnintel

// GitHub Advisory Database 客户端（第二数据源）。
//
// 为什么需要它：NVD 对新披露 CVE 常常不填受影响版本区间；GHSA 的版本区间
// 是必填的，且带 first_patched_version，正好补 NVD 的缺口。它覆盖的是有包
// 生态的组件（composer/npm/pip/maven/nuget/go/rust 等），核心语言本身的
// CVE 仍以 NVD + 厂商公告为准——所以 GHSA 是补充而不是替代。

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// GhsaClient 访问 GitHub Advisory Database REST API。
// 公开 advisory 匿名可读；配置 token 后配额更宽。
type GhsaClient struct {
	Base   string // 测试可覆盖；默认 api.github.com
	Token  string
	HTTP   *http.Client
	PerPag int
}

// NewGhsaClient 建一个 GHSA 客户端。
func NewGhsaClient(token string, proxyURL string) (*GhsaClient, error) {
	transport, err := newFallbackTransport(proxyURL)
	if err != nil {
		return nil, err
	}
	return &GhsaClient{
		Base:   "https://api.github.com",
		Token:  strings.TrimSpace(token),
		HTTP:   &http.Client{Timeout: 60 * time.Second, Transport: transport},
		PerPag: 100,
	}, nil
}

// GhsaAdvisory 是 GHSA API 返回的 advisory 子集。
type GhsaAdvisory struct {
	GHSID           string              `json:"ghsa_id"`
	CVEID           string              `json:"cve_id"`
	URL             string              `json:"html_url"`
	Summary         string              `json:"summary"`
	Description     string              `json:"description"`
	Severity        string              `json:"severity"`
	CVSS            *GhsaCVSS           `json:"cvss"`
	CVSSSeverity    *GhsaCVSSSeverity   `json:"cvss_severity"`
	Published       string              `json:"published_at"`
	Updated         string              `json:"updated_at"`
	Withdrawn       string              `json:"withdrawn_at"`
	Vulnerabilities []GhsaVulnerability `json:"vulnerabilities"`
	References      []json.RawMessage   `json:"references"`
	Cwes            []GhsaCWE           `json:"cwes"`
}

// GhsaCVSS 是 advisory 自带的 CVSS 向量（无向量时仍有 severity 文本）。
type GhsaCVSS struct {
	VectorString string  `json:"vector_string"`
	Score        float64 `json:"score"`
}

// GhsaCVSSSeverity 是 CVSS v3/v4 的分项。
type GhsaCVSSSeverity struct {
	Score    float64 `json:"score"`
	Severity string  `json:"severity"`
}

// GhsaVulnerability 描述一个受影响的包。
type GhsaVulnerability struct {
	Package struct {
		Ecosystem string `json:"ecosystem"`
		Name      string `json:"name"`
	} `json:"package"`
	VulnerableVersionRange string          `json:"vulnerable_version_range"`
	FirstPatchedVersion    json.RawMessage `json:"first_patched_version"`
}

// patchedVersionFromRaw 兼容字符串与 {"identifier": "..."} 两种形态。
func patchedVersionFromRaw(raw json.RawMessage) string {
	if len(raw) == 0 {
		return ""
	}
	var s string
	if err := json.Unmarshal(raw, &s); err == nil {
		return strings.TrimSpace(s)
	}
	var obj struct {
		Identifier string `json:"identifier"`
	}
	if err := json.Unmarshal(raw, &obj); err == nil {
		return strings.TrimSpace(obj.Identifier)
	}
	return ""
}

// referenceURL 从一条 reference 里取出 URL（兼容字符串与对象形态）。
func referenceURL(raw json.RawMessage) string {
	var s string
	if err := json.Unmarshal(raw, &s); err == nil {
		return strings.TrimSpace(s)
	}
	var obj struct {
		URL string `json:"url"`
	}
	if err := json.Unmarshal(raw, &obj); err == nil {
		return strings.TrimSpace(obj.URL)
	}
	return ""
}

// GhsaCWE 是弱点编号。
type GhsaCWE struct {
	CWEID string `json:"cwe_id"`
	Name  string `json:"name"`
}

// GhsaFinding 是 GHSA advisory 的语义化解析结果。
type GhsaFinding struct {
	// ID 是主键：CVE 号优先（可并入 NVD 记录），没有则用 GHSA 号。
	ID          string
	GHSID       string
	Title       string
	Description string
	Severity    string
	Score       *float64
	Published   time.Time
	Updated     time.Time
	Refs        []string
	Packages    []GhsaPackage
	Cwes        []string
}

// GhsaPackage 是一个受影响包及其版本区间。
type GhsaPackage struct {
	Ecosystem      string
	Name           string
	Range          string
	PatchedVersion string
}

// GhsaAffected 描述「该包的这个版本受影响」的判定结果。
type GhsaAffected struct {
	Package  GhsaPackage
	Affected bool
	Reason   string
}

// FetchAdvisories 拉 GHSA advisory 列表（按 updated 倒序）。
// 返回原始整页（不在客户端按 since 过滤），由 SyncGhsa 负责过滤与分页游标推进，
// 避免「首页取最新 100 条就推进游标、旧页尚未处理却永久跳过」的数据缺口。
func (c *GhsaClient) FetchAdvisories(ctx context.Context, page int) ([]GhsaAdvisory, error) {
	perPage := c.PerPag
	if perPage <= 0 || perPage > 100 {
		perPage = 100
	}
	q := url.Values{}
	q.Set("per_page", strconv.Itoa(perPage))
	q.Set("page", strconv.Itoa(page))
	q.Set("sort", "updated")
	q.Set("direction", "desc")

	u := c.Base + "/advisories?" + q.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	c.setHeaders(req)

	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("ghsa: status %d: %s", resp.StatusCode, snippet(body))
	}
	var out []GhsaAdvisory
	if err := json.Unmarshal(body, &out); err != nil {
		return nil, fmt.Errorf("ghsa: decode: %w", err)
	}
	return out, nil
}

// FetchByCVEID 按 CVE 号精确查 GHSA（预留：后续快速补区间用）。
func (c *GhsaClient) FetchByCVEID(ctx context.Context, cveID string) ([]GhsaAdvisory, error) {
	q := url.Values{}
	q.Set("cve_id", cveID)
	q.Set("per_page", "10")
	u := c.Base + "/advisories?" + q.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	c.setHeaders(req)
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("ghsa: status %d: %s", resp.StatusCode, snippet(body))
	}
	var out []GhsaAdvisory
	if err := json.Unmarshal(body, &out); err != nil {
		return nil, fmt.Errorf("ghsa: decode: %w", err)
	}
	return out, nil
}

func (c *GhsaClient) setHeaders(req *http.Request) {
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	req.Header.Set("User-Agent", "disposition-vulnintel")
	if c.Token != "" {
		req.Header.Set("Authorization", "Bearer "+c.Token)
	}
}

// snippet 截短错误正文。
func snippet(b []byte) string {
	s := strings.TrimSpace(string(b))
	if len(s) > 200 {
		return s[:200] + "…"
	}
	return s
}

// ParseGhsa 把一条 advisory 解析成 Finding。
// 没有 CVE 号的 advisory 也保留（ID 用 GHSA 号）——版本区间才是我们要的东西。
func ParseGhsa(a GhsaAdvisory) GhsaFinding {
	f := GhsaFinding{
		GHSID:       a.GHSID,
		Title:       strings.TrimSpace(a.Summary),
		Description: strings.TrimSpace(a.Description),
		Refs:        []string{},
		Cwes:        []string{},
	}
	if f.Title == "" {
		f.Title = strings.TrimSpace(a.Description)
	}
	if len(f.Title) > 300 {
		f.Title = f.Title[:300]
	}
	f.ID = strings.TrimSpace(a.CVEID)
	if f.ID == "" {
		f.ID = strings.TrimSpace(a.GHSID)
	}
	if a.CVSS != nil && a.CVSS.Score > 0 {
		s := a.CVSS.Score
		f.Score = &s
		f.Severity = severityFromScore(s)
	} else if a.CVSSSeverity != nil && a.CVSSSeverity.Score > 0 {
		s := a.CVSSSeverity.Score
		f.Score = &s
		f.Severity = severityFromScore(s)
	} else {
		f.Severity = severityFromText(a.Severity)
	}
	if t, err := time.Parse(time.RFC3339, a.Published); err == nil {
		f.Published = t
	}
	if t, err := time.Parse(time.RFC3339, a.Updated); err == nil {
		f.Updated = t
	}
	for _, r := range a.References {
		if u := referenceURL(r); u != "" {
			f.Refs = append(f.Refs, u)
		}
	}
	for _, cw := range a.Cwes {
		if strings.TrimSpace(cw.CWEID) != "" {
			f.Cwes = append(f.Cwes, strings.ToUpper(strings.TrimSpace(cw.CWEID)))
		}
	}
	for _, v := range a.Vulnerabilities {
		p := GhsaPackage{
			Ecosystem: v.Package.Ecosystem,
			Name:      v.Package.Name,
			Range:     strings.TrimSpace(v.VulnerableVersionRange),
		}
		if p.Name == "" {
			continue
		}
		p.PatchedVersion = patchedVersionFromRaw(v.FirstPatchedVersion)
		f.Packages = append(f.Packages, p)
	}
	return f
}

// severityFromScore 按 CVSS 分数归一化严重度。
func severityFromScore(score float64) string {
	switch {
	case score >= 9.0:
		return "CRITICAL"
	case score >= 7.0:
		return "HIGH"
	case score >= 4.0:
		return "MEDIUM"
	case score > 0:
		return "LOW"
	default:
		return "UNKNOWN"
	}
}

// severityFromText 按文本严重度归一化。
func severityFromText(s string) string {
	switch strings.ToUpper(strings.TrimSpace(s)) {
	case "CRITICAL":
		return "CRITICAL"
	case "HIGH":
		return "HIGH"
	case "MODERATE", "MEDIUM":
		return "MEDIUM"
	case "LOW":
		return "LOW"
	default:
		return "UNKNOWN"
	}
}
