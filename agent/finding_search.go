package agent

import (
	"context"
	"encoding/json"
	"strings"

	actool "github.com/Autumn-27/norma/tool"
	"github.com/BBD-YZZ/disposition/db"
)

// FindingSearcher 由宿主注入：跨任务检索历史发现（findings 表）。与 FindingRecorder
// 一样，agent 不持有全局库句柄，由 server 侧接线；nil 时 search_findings 报不可用。
type FindingSearcher interface {
	SearchFindings(db.FindingSearchQuery) ([]*db.FindingSearchHit, error)
}

func (t *ToolSet) SetFindingSearcher(s FindingSearcher)   { t.finder = s }
func (w *Worker) SetFindingSearcher(s FindingSearcher)    { w.finder = s }
func (p *Planner) SetFindingSearcher(s FindingSearcher)   { p.finder = s }
func (m *MainAgent) SetFindingSearcher(s FindingSearcher) { m.finder = s }

// searchFindings 暴露「历史发现知识库」：跨任务按关键词模糊检索已确认的漏洞。
// 与 list_findings 的分工——后者是【本任务及直接关联任务】的探索图节点，用于查重；
// 本工具查的是【全库历史 findings 表】，用于借鉴同类漏洞的判定思路与证据写法。
func (t *ToolSet) searchFindings() actool.CoreTool {
	return readTool("search_findings",
		"按关键词检索【跨任务历史漏洞知识库】(匹配漏洞名称/类别/摘要/证据/详细报告)。适用场景：开工前看同类漏洞通常怎么判定与利用、报漏洞前确认历史上是否已有同样问题、复盘时找既往案例。返回紧凑条目(id/task/名称/类别/等级/状态/命中片段)，需要完整证据时再取详情。只查【本任务内】已确认的漏洞请用 list_findings。",
		obj(map[string]any{
			"query":    str("关键词（必填），如 sql 注入、未授权访问、ThinkPHP、文件上传"),
			"severity": str("可选：按等级过滤 critical|high|medium|low"),
			"status":   str("可选：按处置状态过滤 pending|in_progress|confirmed|resolved|fixed|false_positive|ignored|duplicate|risk_accepted"),
			"limit":    intp("返回条数，默认 10，上限 50"),
		}, "query"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			if t.finder == nil {
				return actool.Errorf("search_findings 当前不可用：本次运行没有接入历史发现库。本任务内的漏洞请用 list_findings。"), nil
			}
			var a struct {
				Query    string `json:"query"`
				Severity string `json:"severity"`
				Status   string `json:"status"`
				Limit    int    `json:"limit"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if strings.TrimSpace(a.Query) == "" {
				return actool.Errorf("query 不能为空：请给出要检索的漏洞关键词"), nil
			}
			hits, err := t.finder.SearchFindings(db.FindingSearchQuery{
				Query:       a.Query,
				Severity:    a.Severity,
				Status:      a.Status,
				ExcludeTask: t.taskID, // 本任务自身的记录用 list_findings 看，不重复占用检索结果
				Limit:       a.Limit,
			})
			if err != nil {
				return actool.Errorf("检索历史发现失败：" + err.Error()), nil
			}
			return jsonResult(map[string]any{"query": a.Query, "count": len(hits), "findings": hits})
		})
}
