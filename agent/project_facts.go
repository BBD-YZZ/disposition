package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	actool "github.com/Autumn-27/norma/tool"
	"github.com/BBD-YZZ/disposition/db"
)

// ProjectFacts 把项目级事实黑板挂到本轮编排上下文。
// 只有编排模式（计划执行 / 专家协作）会注入；单兵作战不带该上下文，工具与提示词均不出现。
type ProjectFacts struct {
	DB           *db.DB
	ProjectKey   string
	WorkspaceDir string // 项目共享工作区目录（跨会话复用；为空时不暴露工作区工具）
}

type projectFactsContextKey struct{}

func WithProjectFacts(ctx context.Context, pf *ProjectFacts) context.Context {
	if pf == nil || pf.DB == nil || strings.TrimSpace(pf.ProjectKey) == "" {
		return ctx
	}
	return context.WithValue(ctx, projectFactsContextKey{}, pf)
}

func projectFactsFromContext(ctx context.Context) *ProjectFacts {
	pf, _ := ctx.Value(projectFactsContextKey{}).(*ProjectFacts)
	return pf
}

const projectFactsGuidance = `

**项目事实黑板已接入（跨会话共享）**：
- 事实按目标（project_key）归属，同一目标的新会话会自动复用之前确认过的结论；索引只含 fact_key + 摘要 + 入/出边关系，需要正文时调用 get_project_fact，禁止凭摘要臆造细节。
- 每确认一条新认知（开放端口/服务版本、入口路径、认证态或凭据特征、可利用点、排除项）后立即调用 upsert_project_fact（同 fact_key 覆盖更新），不要等会话结束再写。
- 关系边通过 links 声明（当前事实 → 目标事实）：type 只能取 discovered_on / leads_to / enables / depends_on / exploits / contains / part_of / supports；不能指向自身。index 会同时展示出边（→）与入边（←），便于还原攻击路径。
- 高优先级事实可置 pinned=true，会排在索引最前；索引有固定字符预算，放不下的条目会提示用 list_project_facts / search_project_facts 检索。
- 项目共享工作区（跨会话复用）：可复用脚本/依赖/产物放工作区 artifacts/ 下；写新脚本前先用 list_project_workspace 查看已有文件，成功后用 upsert_project_fact 以 artifact/<名称> 登记（category=artifact，body 写相对路径、用途与运行方式）。
- 可交付漏洞仍用 report_finding 写入漏洞库；项目事实负责攻击链上下文与复现细节（body 要写完整步骤、原始输出与关联漏洞 ID）。
- 证据不足或不成立的内容用 deprecate_project_fact 或标为 tentative，不要伪装成 confirmed。

**事实质量模板（写入前对照，宁缺毋滥）**：
- fact_key 使用稳定、可检索的命名：target/<host>、finding/<漏洞slug>、chain/<阶段或任务>、auth/<service>、artifact/<名称>、note/context-<会话>；跨任务沉淀时必须带目标或任务维度，避免撞键覆盖。
- summary 单行 ≤ 120 字，只写「什么 + 在哪 + 如何验证」，不换行、不写正文。
- body 按固定结构写，缺证据就降级 tentative：
  - 结论：一句话说明已证实的事实；
  - 证据：实际命令/请求与响应片段（附 tool_call_id 或证据文件相对路径，不写「已验证」之类空话）；
  - 复现步骤：1. … 2. …；
  - 影响与前提：版本/权限/网络前提与影响面；
  - 关联：finding #ID / 任务 #ID / 相关 fact_key。
- 已写入的事实需要更新时优先补充 body 证据，不要清空旧正文；被推翻的结论用 deprecate_project_fact。`

func projectFactTools(pf *ProjectFacts) []actool.CoreTool {
	tools := []actool.CoreTool{
		projectFactUpsertTool(pf),
		projectFactGetTool(pf),
		projectFactListTool(pf),
		projectFactSearchTool(pf),
		projectFactDeprecateTool(pf),
	}
	if pf != nil && strings.TrimSpace(pf.WorkspaceDir) != "" {
		tools = append(tools, projectWorkspaceListTool(pf))
	}
	return tools
}

// projectWorkspaceListTool 列出项目共享工作区文件（不跟随符号链接、跳过隐藏/依赖目录、限深 5）。
func projectWorkspaceListTool(pf *ProjectFacts) actool.CoreTool {
	schema := obj(map[string]any{
		"subdir": str("可选：工作区内的相对子目录（如 artifacts）；不允许绝对路径或 .. 越界"),
		"limit":  intp("最多返回文件数，默认 100，最大 200"),
	})
	return readTool("list_project_workspace", "列出项目共享工作区里的已有文件（不跟随符号链接，跳过隐藏/依赖目录）。新建脚本或复用依赖前先查看，避免重复实现。", schema, func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
		var a struct {
			Subdir string `json:"subdir"`
			Limit  int    `json:"limit"`
		}
		if len(in) > 0 {
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf(err.Error()), nil
			}
		}
		listing, err := ListProjectWorkspace(pf.WorkspaceDir, a.Subdir, a.Limit)
		if err != nil {
			return actool.Errorf(err.Error()), nil
		}
		out, _ := json.Marshal(listing)
		return actool.Text(string(out)), nil
	})
}

func projectFactUpsertTool(pf *ProjectFacts) actool.CoreTool {
	schema := obj(map[string]any{
		"fact_key":   str("稳定事实键，建议 category/slug，例如 target/primary、auth/redis、finding/redis-unauth"),
		"category":   str("分类：target / auth / infra / business / finding / chain / exploit / poc / test / artifact / note"),
		"summary":    str("一行摘要（≤120 字）：什么 + 在哪 + 如何验证（仅用于索引展示，禁止写正文；正文放 body）"),
		"body":       str("完整可复现上下文，按模板写：结论 / 证据（命令、请求响应片段、tool_call_id 或证据路径）/ 复现步骤 / 影响与前提 / 关联（finding #ID、任务 #ID、fact_key）；禁止只写结论"),
		"confidence": str("confirmed | tentative，默认 confirmed"),
		"pinned":     map[string]any{"type": "boolean", "description": "可选：true 表示置顶到项目黑板索引最前（高优先级事实）"},
		"links": map[string]any{"type": "array", "description": "可选关系边（当前事实 → to），type 仅允许 discovered_on/leads_to/enables/depends_on/exploits/contains/part_of/supports，例如 [{\"to\":\"target/192.168.80.128\",\"type\":\"discovered_on\"}]",
			"items": obj(map[string]any{"to": str("关联 fact_key（不能等于自身）"), "type": str("关系类型（白名单内）")}, "to", "type")},
	}, "fact_key", "summary")
	return writeTool("upsert_project_fact", "写入/覆盖项目事实黑板（同 fact_key 覆盖更新，links 为全量覆盖）。每确认一条新认知立即写入，避免上下文压缩后丢失。", schema, func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
		var a struct {
			FactKey    string               `json:"fact_key"`
			Category   string               `json:"category"`
			Summary    string               `json:"summary"`
			Body       string               `json:"body"`
			Confidence string               `json:"confidence"`
			Pinned     bool                 `json:"pinned"`
			Links      []db.ProjectFactLink `json:"links"`
		}
		if err := json.Unmarshal(in, &a); err != nil {
			return actool.Errorf(err.Error()), nil
		}
		if strings.TrimSpace(a.FactKey) == "" || strings.TrimSpace(a.Summary) == "" {
			return actool.Errorf("fact_key 与 summary 不能为空"), nil
		}
		links, dropped := db.NormalizeProjectFactLinks(a.FactKey, a.Links)
		if len(dropped) > 0 {
			return actool.Errorf(fmt.Sprintf("links 无效：%s；允许的关系类型：%s", strings.Join(dropped, "；"), strings.Join(db.ProjectFactEdgeTypes, ", "))), nil
		}
		f, err := pf.DB.UpsertProjectFact(db.ProjectFact{
			ProjectKey: pf.ProjectKey, FactKey: a.FactKey, Category: a.Category,
			Summary: a.Summary, Body: a.Body, Confidence: a.Confidence, Pinned: a.Pinned, Links: links,
		})
		if err != nil {
			return actool.Errorf(err.Error()), nil
		}
		out, _ := json.Marshal(map[string]any{
			"ok": true, "project_key": f.ProjectKey, "fact_key": f.FactKey,
			"confidence": f.Confidence, "pinned": f.Pinned, "links": f.Links, "updated_at": f.UpdatedAt,
		})
		return actool.Text(string(out)), nil
	})
}

func projectFactGetTool(pf *ProjectFacts) actool.CoreTool {
	schema := obj(map[string]any{"fact_key": str("要读取的事实 key")}, "fact_key")
	return readTool("get_project_fact", "读取项目事实正文。索引摘要不足时必须调用本工具获取 body，禁止凭摘要臆造细节。", schema, func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
		var a struct {
			FactKey string `json:"fact_key"`
		}
		if err := json.Unmarshal(in, &a); err != nil {
			return actool.Errorf(err.Error()), nil
		}
		f, err := pf.DB.GetProjectFact(pf.ProjectKey, a.FactKey)
		if err != nil {
			return actool.Errorf(err.Error()), nil
		}
		if f == nil {
			return actool.Errorf("未找到项目事实 " + strings.TrimSpace(a.FactKey)), nil
		}
		out, _ := json.Marshal(f)
		return actool.Text(string(out)), nil
	})
}

func projectFactListTool(pf *ProjectFacts) actool.CoreTool {
	schema := obj(map[string]any{
		"category": str("可选分类过滤"),
		"limit":    intp("最多返回条数，默认 50"),
	})
	return readTool("list_project_facts", "列出当前项目的项目事实索引（含摘要与置信度）。", schema, func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
		var a struct {
			Category string `json:"category"`
			Limit    int    `json:"limit"`
		}
		_ = json.Unmarshal(in, &a)
		list, err := pf.DB.ListProjectFacts(pf.ProjectKey, a.Category, a.Limit)
		if err != nil {
			return actool.Errorf(err.Error()), nil
		}
		out, _ := json.Marshal(map[string]any{"project_key": pf.ProjectKey, "facts": list})
		return actool.Text(string(out)), nil
	})
}

func projectFactSearchTool(pf *ProjectFacts) actool.CoreTool {
	schema := obj(map[string]any{
		"query": str("搜索关键字（匹配 fact_key/summary/body）"),
		"limit": intp("最多返回条数，默认 20"),
	}, "query")
	return readTool("search_project_facts", "按关键字搜索当前项目的项目事实。", schema, func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
		var a struct {
			Query string `json:"query"`
			Limit int    `json:"limit"`
		}
		if err := json.Unmarshal(in, &a); err != nil {
			return actool.Errorf(err.Error()), nil
		}
		list, err := pf.DB.SearchProjectFacts(pf.ProjectKey, a.Query, a.Limit)
		if err != nil {
			return actool.Errorf(err.Error()), nil
		}
		out, _ := json.Marshal(map[string]any{"project_key": pf.ProjectKey, "facts": list})
		return actool.Text(string(out)), nil
	})
}

func projectFactDeprecateTool(pf *ProjectFacts) actool.CoreTool {
	schema := obj(map[string]any{"fact_key": str("要废弃的事实 key")}, "fact_key")
	return writeTool("deprecate_project_fact", "把错误或过时的项目事实标记为 deprecated（保留审计，不删除）。", schema, func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
		var a struct {
			FactKey string `json:"fact_key"`
		}
		if err := json.Unmarshal(in, &a); err != nil {
			return actool.Errorf(err.Error()), nil
		}
		ok, err := pf.DB.DeprecateProjectFact(pf.ProjectKey, a.FactKey)
		if err != nil {
			return actool.Errorf(err.Error()), nil
		}
		if !ok {
			return actool.Errorf("未找到项目事实 " + strings.TrimSpace(a.FactKey)), nil
		}
		return actool.Text(`{"ok":true,"confidence":"deprecated"}`), nil
	})
}
