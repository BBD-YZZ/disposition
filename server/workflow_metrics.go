package server

import (
	"math"
	"sort"
	"strings"

	"github.com/BBD-YZZ/disposition/db"
	"github.com/BBD-YZZ/disposition/workflow"
)

// 工作流 LLM 用量归因：
//   - llm_usage.task_id = "workflow:<runID>"；
//   - llm_usage.worker  = "workflow:<nodeID>"（运行结束后按此回填节点 token/费用）。
const (
	workflowUsageTaskPrefix = "workflow:"
	workflowWorkerPrefix    = "workflow:"
)

func workflowUsageTaskID(runID string) string {
	return workflowUsageTaskPrefix + strings.TrimSpace(runID)
}

func workflowNodeWorker(nodeID string) string {
	return workflowWorkerPrefix + strings.TrimSpace(nodeID)
}

// applyWorkflowUsageMetrics 把按节点/模型汇总的用量折算费用后写入 RunMetrics 与对应 NodeRun。
// nodeRuns 传入切片底层数组会被就地回填（Token/Cost 字段）。
func applyWorkflowUsageMetrics(metrics *workflow.RunMetrics, rows []db.WorkflowUsageRow, pricing llmPricingConfig, nodeRuns []workflow.NodeRun) {
	metrics.Currency = pricing.Currency
	if metrics.Currency == "" {
		metrics.Currency = "USD"
	}
	if len(rows) == 0 {
		return
	}
	byNode := make(map[string]*workflow.NodeRun, len(nodeRuns))
	for i := range nodeRuns {
		byNode[nodeRuns[i].NodeID] = &nodeRuns[i]
	}
	allPriced := true
	unpriced := map[string]bool{}
	for _, row := range rows {
		metrics.LLMCalls += row.Calls
		metrics.InputTokens += row.InputTokens
		metrics.OutputTokens += row.OutputTokens
		metrics.CacheReadTokens += row.CacheReadTokens
		metrics.CacheWriteTokens += row.CacheWriteTokens
		cost, priced := pricing.costFor(row.Model, row.InputTokens, row.OutputTokens, row.CacheReadTokens, row.CacheWriteTokens)
		if priced {
			metrics.CostUSD += cost
		} else {
			allPriced = false
			model := strings.TrimSpace(row.Model)
			if model == "" {
				model = "(unknown)"
			}
			unpriced[model] = true
		}
		nodeID := strings.TrimPrefix(row.Worker, workflowWorkerPrefix)
		if nodeID != row.Worker {
			if nr := byNode[nodeID]; nr != nil {
				nr.InputTokens += row.InputTokens
				nr.OutputTokens += row.OutputTokens
				nr.CacheReadTokens += row.CacheReadTokens
				nr.CacheWriteTokens += row.CacheWriteTokens
				if priced {
					nr.CostUSD += cost
				}
			}
		}
	}
	metrics.TotalTokens = metrics.InputTokens + metrics.OutputTokens + metrics.CacheReadTokens + metrics.CacheWriteTokens
	metrics.Priced = allPriced && metrics.LLMCalls > 0
	if len(unpriced) > 0 {
		models := make([]string, 0, len(unpriced))
		for m := range unpriced {
			models = append(models, m)
		}
		sort.Strings(models)
		metrics.UnpricedModels = models
	}
	metrics.CostUSD = math.Round(metrics.CostUSD*1e6) / 1e6
}
