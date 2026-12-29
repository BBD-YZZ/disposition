package agent

import (
	"context"
	"encoding/json"
	"strings"

	actool "github.com/Autumn-27/norma/tool"

	"github.com/BBD-YZZ/disposition/vulnintel"
)

// 漏洞情报工具（vulnintel）：只读查询 NVD / CISA KEV / PoC 聚合结果。
// 仅编排上下文（计划执行 / 专家协作）通过 WithVulnIntel 注入，单兵不携带。
// 与 projectFactsContextKey 一样做成 context 注入，保证单兵的工具 schema、
// 系统提示和会话上下文完全不变。

type vulnIntelContextKey struct{}

// vulnIntelBinding 是本轮编排上下文携带的只读情报能力：情报库 + CWE→skill 索引。
type vulnIntelBinding struct {
	store     *vulnintel.Store
	cweSkills map[string][]string
}

// WithVulnIntel 把进程共享的只读情报库与 CWE→skill 索引挂到本轮编排上下文。
// 传 nil 或非编排上下文不注入，单兵链路不会调用到这里。
func WithVulnIntel(ctx context.Context, store *vulnintel.Store, cweSkills map[string][]string) context.Context {
	if store == nil {
		return ctx
	}
	return context.WithValue(ctx, vulnIntelContextKey{}, &vulnIntelBinding{store: store, cweSkills: cweSkills})
}

// VulnIntelFromContext 取出本轮注入的情报库；nil 表示未注入（单兵/未启用）。
func VulnIntelFromContext(ctx context.Context) *vulnintel.Store {
	b, _ := ctx.Value(vulnIntelContextKey{}).(*vulnIntelBinding)
	if b == nil {
		return nil
	}
	return b.store
}

// cweSkillsFromContext 取出 CWE→skill 索引（未注入返回 nil）。
func cweSkillsFromContext(ctx context.Context) map[string][]string {
	b, _ := ctx.Value(vulnIntelContextKey{}).(*vulnIntelBinding)
	if b == nil {
		return nil
	}
	return b.cweSkills
}

// relatedSkillsFor 返回覆盖任一给定 CWE 的去重 skill 调用名列表。
func relatedSkillsFor(idx map[string][]string, cwes []string) []string {
	if len(idx) == 0 || len(cwes) == 0 {
		return nil
	}
	seen := map[string]bool{}
	var out []string
	for _, c := range cwes {
		for _, s := range idx[strings.ToUpper(strings.TrimSpace(c))] {
			if s != "" && !seen[s] {
				seen[s] = true
				out = append(out, s)
			}
		}
	}
	return out
}

// vulnIntelGuidance 只在编排/专家协作的漏洞情报上下文注入；单兵不会拼接。
const vulnIntelGuidance = `

**漏洞情报库已接入（只读，仅编排/专家协作可用）**：
- 识别出目标组件/版本后，先调用 search_vulns 查公开已知漏洞（NVD + GitHub Advisory + CISA KEV，KEV 优先）；扫到新组件但不知道具体 CVE 时，用 search_recent_critical 看最近披露的高危漏洞；需要对单条细节时用 get_vuln；找现成 PoC 用 get_poc；资产指纹命中可用 search_asset_vulns 查看。
- 版本判定是三态的：version_in_range=true 表示落在受影响区间；false 只表示当前结构化区间不匹配，**不等于安全**（NVD 可能留空或填错）；version_in_range 缺失或 version_undetermined=true 时更不能判成不受影响，要结合 get_vuln 的 cpe_criteria / references 与目标实际行为验证。
- search_vulns / get_vuln 返回 related_skills 时，说明这些方法论 skill 按其 CWE 标签覆盖了该漏洞类型——深挖验证前可用 Skill 工具加载对应 skill，按其验证步骤与证据要求执行。
- 情报只给候选方向，最终结论仍以真实验证与证据为准；不要把 component 命中直接写成已确认漏洞。
- 已知面（查情报）与未知面（从目标行为挖逻辑漏洞/越权）是两条线，不要只打有 CVE 的组件。`

// vulnIntelTools 为本轮编排会话构建只读情报工具。
func vulnIntelTools(store *vulnintel.Store) []actool.CoreTool {
	if store == nil {
		return nil
	}
	return []actool.CoreTool{
		searchVulnsTool(store),
		getVulnTool(store),
		searchRecentCriticalTool(store),
		getPocTool(store),
		searchAssetVulnsTool(store),
	}
}

func searchVulnsTool(store *vulnintel.Store) actool.CoreTool {
	return readTool(
		"search_vulns",
		"按组件名检索【公开已知漏洞】库（NVD + GitHub Advisory Database + CISA KEV 在野利用清单）。"+
			"识别出目标组件（Web 中间件/框架/服务/固件等）后先查这里：有 KEV 标记=已在野利用、优先考虑；"+
			"结果里的 cvss_score 与 severity 用于排优先级；source 标明来自 nvd 还是 ghsa（GHSA 区间必填、可信度更高）。\n"+
			"给 version 参数可做版本判定：\n"+
			"  - version_in_range=true → 目标版本**落在受影响区间内**（优先验证）\n"+
			"  - version_in_range=false → 目标版本**不在**受影响区间（通常不用优先打）\n"+
			"  - 该字段缺失 → 无结构化区间，版本是否受影响需自行判断（用 get_vuln 看 cpe_criteria 的版本区间语法）\n"+
			"**version_in_range=false 不等于安全**——NVD 对新披露的 CVE 常填错或留空区间，"+
			"拿不准时用 get_vuln 看原始区间与参考链接。\n"+
			"返回条数有限，命中多时提高 limit 或加 vendor 收窄。",
		obj(map[string]any{
			"product": str("组件名，如 httpd / nginx / thinkphp / tomcat / weblogic；支持 % 通配"),
			"vendor":  str("厂商名过滤(可选)，如 apache / oracle，用于区分同名组件"),
			"version": str("目标版本号(可选，如 2.4.49)：命中过 CPE 版本段的结果会标记 version_seen_in_criteria"),
			"limit":   intp("返回条数上限(默认 20，最大 50)"),
		}, "product"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Product string `json:"product"`
				Vendor  string `json:"vendor"`
				Version string `json:"version"`
				Limit   int    `json:"limit"`
			}
			_ = json.Unmarshal(in, &a)
			if strings.TrimSpace(a.Product) == "" {
				return actool.Errorf("product 不能为空"), nil
			}
			hits, err := store.SearchVulns(ctx, a.Vendor, a.Product, a.Version, a.Limit)
			if err != nil {
				return actool.Errorf("检索漏洞失败: " + err.Error()), nil
			}
			if len(hits) == 0 {
				return jsonResult(map[string]any{
					"count": 0,
					"note":  "该组件名在情报库无命中（可能拼写与 CPE 命名不符，试换常见缩写如 httpd/IIS；或该组件近期无已知漏洞）",
				})
			}
			kev := 0
			var allCWEs []string
			for _, h := range hits {
				if h.KEV {
					kev++
				}
				allCWEs = append(allCWEs, h.Cwes...)
			}
			res := map[string]any{
				"count":           len(hits),
				"kev_count":       kev,
				"vulnerabilities": hits,
				"note":            "kev=true 表示 CISA 已确认在野利用，价值最高；source 标明来自 nvd 还是 ghsa（GHSA 区间必填、可信度更高）；下一步用 get_vuln 看单条详情（影响版本区间/参考链接）",
			}
			if skills := relatedSkillsFor(cweSkillsFromContext(ctx), allCWEs); len(skills) > 0 {
				res["related_skills"] = skills
				res["skill_note"] = "这些方法论 skill 的 CWE 标签覆盖了命中漏洞类型，深挖前可用 Skill 工具加载对应 skill"
			}
			return jsonResult(res)
		},
	)
}

// vulnDetailWithSkills 在 VulnDetail 之上附带 CWE→skill 联动字段（无联动时
// 不出现这两个字段，响应形状与基础版本完全一致）。
type vulnDetailWithSkills struct {
	*vulnintel.VulnDetail
	RelatedSkills []string `json:"related_skills,omitempty"`
	SkillNote     string   `json:"skill_note,omitempty"`
}

func getVulnTool(store *vulnintel.Store) actool.CoreTool {
	return readTool(
		"get_vuln",
		"取单条已知漏洞的完整详情：英文原始描述、CVSS 评分与向量、是否 KEV、"+
			"cpe_criteria（NVD 的影响范围原文，cpe:2.3:a:厂商:组件:版本:... 字符串，"+
			"配套 versionEndExcluding / versionStartIncluding 等区间字段表达影响范围）、"+
			"references（利用/公告/补丁链接）。用它判断目标版本是否命中、以及去哪找现成利用。",
		obj(map[string]any{
			"cve_id": str("CVE 编号，如 CVE-2021-41773"),
		}, "cve_id"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				CVEID string `json:"cve_id"`
			}
			_ = json.Unmarshal(in, &a)
			if strings.TrimSpace(a.CVEID) == "" {
				return actool.Errorf("cve_id 不能为空"), nil
			}
			d, err := store.GetVuln(ctx, a.CVEID)
			if err != nil {
				return actool.Errorf("查询漏洞失败: " + err.Error()), nil
			}
			if d == nil {
				return actool.Errorf(a.CVEID + " 不在情报库中（库只收录公开同步的数据源）"), nil
			}
			if skills := relatedSkillsFor(cweSkillsFromContext(ctx), d.Cwes); len(skills) > 0 {
				return jsonResult(vulnDetailWithSkills{
					VulnDetail:    d,
					RelatedSkills: skills,
					SkillNote:     "这些方法论 skill 的 CWE 标签覆盖了该漏洞类型——深挖验证前可用 Skill 工具加载对应验证步骤与证据要求",
				})
			}
			return jsonResult(d)
		},
	)
}

func searchRecentCriticalTool(store *vulnintel.Store) actool.CoreTool {
	return readTool(
		"search_recent_critical",
		"查【最近披露的高危漏洞】（CVSS≥9.0 或 CISA KEV 已在野利用）。"+
			"用法：扫到某个组件/资产后（指纹形如 PHP/8.1.2、Apache httpd 2.4.49），"+
			"用它问「最近这个方向出了什么高危」——不需要事先知道 CVE 号。"+
			"结果里的 products 字段是受影响产品（vendor/product），用它和你的目标"+
			"指纹比对；version_undetermined=true 表示 NVD 还没填受影响版本区间，"+
			"【不代表你的版本不受影响】——这类刚披露的漏洞通常还没补版本信息，值得优先"+
			"查厂商 advisory（用 get_vuln 看 refs 里的安全公告）确认受影响版本后，再手工验证。",
		obj(map[string]any{
			"days":  intp("回看天数(默认 7,最大 90)。刚披露的漏洞用小值(3~14)即可"),
			"limit": intp("返回条数上限(默认 20,最大 100)"),
		}),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Days  int `json:"days"`
				Limit int `json:"limit"`
			}
			_ = json.Unmarshal(in, &a)
			if a.Days < 0 {
				return actool.Errorf("days 不能为负"), nil
			}
			if a.Days > 90 {
				a.Days = 90
			}
			hits, err := store.SearchRecentCritical(ctx, a.Days, a.Limit)
			if err != nil {
				return actool.Errorf("查询近期高危漏洞失败: " + err.Error()), nil
			}
			if len(hits) == 0 {
				return jsonResult(map[string]any{
					"count": 0,
					"note":  "最近窗口内情报库没有新的高危漏洞（快通道按 CVSS≥9.0 或 KEV 收录；库只收录公开同步的数据源）",
				})
			}
			undet := 0
			for _, h := range hits {
				if h.VersionUndetermined {
					undet++
				}
			}
			return jsonResult(map[string]any{
				"count":                len(hits),
				"version_undetermined": undet,
				"vulnerabilities":      hits,
				"note":                 "version_undetermined=true 的条目表示 NVD 未填受影响版本区间——不等于不受影响，优先查厂商 advisory 确认",
			})
		},
	)
}

func getPocTool(store *vulnintel.Store) actool.CoreTool {
	return readTool(
		"get_poc",
		"取单条已知漏洞的【现成 PoC/利用】聚合：GitHub 上引用该 CVE 的公开仓库，"+
			"按星数排序。先 search_vulns 确认漏洞存在，再 get_poc 找现成弹药；返回的是"+
			"仓库地址与描述，不替你执行——用 Bash clone/分析仓库内容、按其说明构造利用。"+
			"没有命中只代表公开仓库没有现成代码，不代表漏洞不可利用。",
		obj(map[string]any{
			"cve_id": str("CVE 编号，如 CVE-2021-41773"),
		}, "cve_id"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				CVEID string `json:"cve_id"`
			}
			_ = json.Unmarshal(in, &a)
			if strings.TrimSpace(a.CVEID) == "" {
				return actool.Errorf("cve_id 不能为空"), nil
			}
			hits, err := store.GetPoCs(ctx, a.CVEID)
			if err != nil {
				return actool.Errorf("查询 PoC 失败: " + err.Error()), nil
			}
			return jsonResult(map[string]any{
				"count": len(hits),
				"pocs":  hits,
			})
		},
	)
}

func searchAssetVulnsTool(store *vulnintel.Store) actool.CoreTool {
	return readTool(
		"search_asset_vulns",
		"查看【资产指纹联动命中】：同步后的公开漏洞按组件名与资产 technologies 指纹宽匹配，"+
			"结果写入平台级匹配表（不改写任务图）。可按 task_id 看某任务关联资产的命中，或按 asset_id 看单个资产；"+
			"不传则返回最近的全局命中。命中只是候选，不代表已确认漏洞——用 get_vuln 看受影响版本区间，"+
			"结合目标实际版本与行为验证后再决定是否投入测试。",
		obj(map[string]any{
			"asset_id": intp("资产 ID（可选）"),
			"task_id":  intp("任务 ID（可选，只看该任务关联资产）"),
			"limit":    intp("返回条数上限（默认 20，最大 100）"),
		}),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				AssetID int64 `json:"asset_id"`
				TaskID  int64 `json:"task_id"`
				Limit   int   `json:"limit"`
			}
			_ = json.Unmarshal(in, &a)
			limit := a.Limit
			if limit <= 0 {
				limit = 20
			}
			if limit > 100 {
				limit = 100
			}
			rows, err := store.ListAssetMatches(ctx, a.TaskID, a.AssetID, limit)
			if err != nil {
				return actool.Errorf("查询资产联动命中失败: " + err.Error()), nil
			}
			return jsonResult(map[string]any{
				"count":   len(rows),
				"matches": rows,
				"note":    "命中来自资产 technologies 与已知漏洞组件名的宽匹配，**不代表已确认漏洞**；用 get_vuln 看受影响版本区间并按目标实际版本验证",
			})
		},
	)
}
