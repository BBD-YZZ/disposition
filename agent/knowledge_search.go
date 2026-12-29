package agent

import (
	"context"
	"encoding/json"
	"strings"

	actool "github.com/Autumn-27/norma/tool"
	"github.com/BBD-YZZ/disposition/knowledge"
)

// KnowledgeSearcher 由宿主注入：检索平台安全知识库（RAG）。agent 包不持有库句柄，
// 由 server 侧接线；nil 时 search_knowledge 报不可用。
type KnowledgeSearcher interface {
	SearchKnowledge(ctx context.Context, query, category string, topK int) ([]knowledge.Hit, error)
}

func (t *ToolSet) SetKnowledgeSearcher(s KnowledgeSearcher)   { t.knowledge = s }
func (w *Worker) SetKnowledgeSearcher(s KnowledgeSearcher)    { w.knowledge = s }
func (p *Planner) SetKnowledgeSearcher(s KnowledgeSearcher)   { p.knowledge = s }
func (m *MainAgent) SetKnowledgeSearcher(s KnowledgeSearcher) { m.knowledge = s }

const (
	knowledgeToolMaxTopK     = 10
	knowledgeToolHitRunes    = 900
	knowledgeToolDefaultTopK = 5
)

// searchKnowledge 暴露平台安全知识库检索：漏洞原理、检测方法、绕过技巧、历史经验等文档分块。
// 与 search_findings（历史漏洞实例）互补：本工具查的是「知识/方法论」，不限定本任务。
func (t *ToolSet) searchKnowledge() actool.CoreTool {
	return readTool("search_knowledge",
		"检索【平台安全知识库 RAG】(漏洞原理、检测步骤、载荷构造、绕过技巧、组件加固等人工整理文档)。适用场景：不确定某类漏洞如何探测/验证、需要标准步骤与命令模板、想参考团队沉淀的笔记与案例。返回最相关的若干知识片段(标题/分类/小节/得分/内容摘录)；需要看某个漏洞在本平台的历史实际案例请用 search_findings。知识库内容只作参考，结论必须结合目标实测。",
		obj(map[string]any{
			"query":    str("检索问题/关键词（必填），如 布尔盲注 判断、Log4j JNDI 利用、Shiro 550 检测"),
			"category": str("可选：限定知识库分类（如 漏洞原理、绕过技巧、加固建议），留空检索全部分类"),
			"top_k":    intp("返回片段数，默认 5，上限 10"),
		}, "query"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			if t.knowledge == nil {
				return actool.Errorf("search_knowledge 当前不可用：本次运行没有接入平台知识库检索。"), nil
			}
			var a struct {
				Query    string `json:"query"`
				Category string `json:"category"`
				TopK     int    `json:"top_k"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			query := strings.TrimSpace(a.Query)
			if query == "" {
				return actool.Errorf("query 不能为空：请给出要检索的安全知识主题或关键词"), nil
			}
			topK := a.TopK
			if topK <= 0 {
				topK = knowledgeToolDefaultTopK
			}
			if topK > knowledgeToolMaxTopK {
				topK = knowledgeToolMaxTopK
			}
			hits, err := t.knowledge.SearchKnowledge(ctx, query, strings.TrimSpace(a.Category), topK)
			if err != nil {
				return actool.Errorf("检索知识库失败：" + err.Error()), nil
			}
			items := make([]map[string]any, 0, len(hits))
			for _, h := range hits {
				items = append(items, map[string]any{
					"document_id": h.DocumentID,
					"chunk_id":    h.ChunkID,
					"title":       h.Title,
					"category":    h.Category,
					"heading":     h.Heading,
					"score":       h.Score,
					"content":     recallClip(h.Content, knowledgeToolHitRunes),
				})
			}
			out := map[string]any{
				"query": a.Query,
				"count": len(items),
				"hits":  items,
				"note":  "知识库内容只作参考，不能替代对实际目标的验证；引用前请核对版本与环境。",
			}
			if len(items) == 0 {
				out["hint"] = "知识库未检索到相关内容：可换更具体的关键词或去掉分类限制；也可能知识库尚未录入该类资料。"
			}
			return jsonResult(out)
		})
}
