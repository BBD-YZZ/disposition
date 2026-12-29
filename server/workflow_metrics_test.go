package server

import (
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/BBD-YZZ/disposition/db"
	"github.com/BBD-YZZ/disposition/workflow"
)

func TestApplyWorkflowUsageMetrics(t *testing.T) {
	pricing := llmPricingConfig{
		Currency: "USD",
		Models: map[string]llmPrice{
			"Model-A": {InputPerMillion: 2, OutputPerMillion: 4, CacheReadPerMillion: 0.5, CacheWritePerMillion: 1},
		},
	}
	rows := []db.WorkflowUsageRow{
		{Worker: "workflow:agent_2", Model: "model-a", Calls: 2, InputTokens: 1000, OutputTokens: 500, CacheReadTokens: 100, CacheWriteTokens: 50},
		{Worker: "workflow:agent_3", Model: "unknown-model", Calls: 1, InputTokens: 1000000},
	}
	nodes := []workflow.NodeRun{
		{NodeID: "agent_2", Type: workflow.NodeAgent},
		{NodeID: "agent_3", Type: workflow.NodeAgent},
	}
	metrics := workflow.RunMetrics{TotalNodes: 4, ExecutedNodes: 4, AgentCalls: 2}
	applyWorkflowUsageMetrics(&metrics, rows, pricing, nodes)

	if metrics.LLMCalls != 3 || metrics.InputTokens != 1001000 || metrics.OutputTokens != 500 ||
		metrics.CacheReadTokens != 100 || metrics.CacheWriteTokens != 50 {
		t.Fatalf("用量汇总不符: %+v", metrics)
	}
	wantTotal := 1001000 + 500 + 100 + 50
	if metrics.TotalTokens != wantTotal {
		t.Fatalf("TotalTokens=%d want %d", metrics.TotalTokens, wantTotal)
	}
	wantCost := 0.002 + 0.002 + 0.00005 + 0.00005
	if math.Abs(metrics.CostUSD-wantCost) > 1e-9 {
		t.Fatalf("CostUSD=%v want %v", metrics.CostUSD, wantCost)
	}
	if metrics.Priced {
		t.Fatalf("存在未配置单价模型时应 Priced=false: %+v", metrics)
	}
	if len(metrics.UnpricedModels) != 1 || metrics.UnpricedModels[0] != "unknown-model" {
		t.Fatalf("UnpricedModels 不符: %v", metrics.UnpricedModels)
	}
	if nodes[0].InputTokens != 1000 || nodes[0].OutputTokens != 500 || math.Abs(nodes[0].CostUSD-wantCost) > 1e-9 {
		t.Fatalf("节点 token/费用回填不符: %+v", nodes[0])
	}
	if nodes[1].InputTokens != 1000000 || nodes[1].CostUSD != 0 {
		t.Fatalf("未定价节点应只统计 token: %+v", nodes[1])
	}

	// 通配符兜底单价：所有模型均定价 → Priced=true。
	wild := llmPricingConfig{Currency: "USD", Models: map[string]llmPrice{
		"*": {InputPerMillion: 1, OutputPerMillion: 1},
	}}
	m2 := workflow.RunMetrics{}
	applyWorkflowUsageMetrics(&m2, rows, wild, nil)
	if !m2.Priced || len(m2.UnpricedModels) != 0 || math.Abs(m2.CostUSD-1.0015) > 1e-9 {
		t.Fatalf("通配符单价计算不符: %+v", m2)
	}
}

func TestLLMPricingConfigNormalization(t *testing.T) {
	cfg, err := normalizeLLMPricingConfig(llmPricingConfig{
		Currency: " cny ",
		Models: map[string]llmPrice{
			" gpt-4o ": {InputPerMillion: 1.5, OutputPerMillion: 3},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Currency != "CNY" {
		t.Fatalf("currency=%q", cfg.Currency)
	}
	if _, ok := cfg.Models["gpt-4o"]; !ok {
		t.Fatalf("模型名未 trim: %+v", cfg.Models)
	}
	if _, err := normalizeLLMPricingConfig(llmPricingConfig{Models: map[string]llmPrice{"m": {InputPerMillion: -1}}}); err == nil {
		t.Fatal("负单价应被拒绝")
	}
	cost, priced := cfg.costFor("GPT-4o", 1_000_000, 1_000_000, 0, 0)
	if !priced || math.Abs(cost-4.5) > 1e-9 {
		t.Fatalf("大小写不敏感计价不符: cost=%v priced=%v", cost, priced)
	}
}

func TestLLMPricingAPIAndWorkflowRunMetricsPersistence(t *testing.T) {
	s, h, token, pg := workflowTestServer(t)
	_ = s
	oldVal, hadOld, err := pg.GetSetting(llmPricingSettingKey)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if hadOld {
			_ = pg.SetSetting(llmPricingSettingKey, oldVal)
		} else {
			_, _ = pg.Exec(`DELETE FROM settings WHERE key=$1`, llmPricingSettingKey)
		}
	})

	code, raw := workflowHTTP(t, h, token, http.MethodGet, "/api/llm/pricing", nil)
	if code != 200 || !strings.Contains(string(raw), `"currency":"USD"`) {
		t.Fatalf("读取默认单价失败: %d %s", code, raw)
	}
	code, raw = workflowHTTP(t, h, token, http.MethodPut, "/api/llm/pricing", map[string]any{
		"currency": "usd",
		"models": map[string]any{
			"test-model": map[string]any{"input_per_million": 2, "output_per_million": 4, "cache_read_per_million": 0.5, "cache_write_per_million": 1},
		},
	})
	if code != 200 || !strings.Contains(string(raw), `"test-model"`) {
		t.Fatalf("保存单价失败: %d %s", code, raw)
	}
	code, _ = workflowHTTP(t, h, token, http.MethodPut, "/api/llm/pricing", map[string]any{
		"models": map[string]any{"bad": map[string]any{"input_per_million": -1}},
	})
	if code != 400 {
		t.Fatalf("负单价应返回 400，实际 %d", code)
	}
	code, raw = workflowHTTP(t, h, token, http.MethodGet, "/api/llm/pricing", nil)
	if code != 200 || !strings.Contains(string(raw), `"USD"`) || !strings.Contains(string(raw), `"test-model"`) {
		t.Fatalf("读取已保存单价失败: %d %s", code, raw)
	}

	// TaskLLMUsageByWorkerModel 按 worker/model 汇总。
	taskID := fmt.Sprintf("workflow:test-%d", time.Now().UnixNano())
	for i := range 2 {
		if err := pg.InsertLLMUsage(&db.LLMUsage{
			TaskID: taskID, Worker: "workflow:agent_2", Model: "test-model", ProfileName: "p",
			InputTokens: 1000 + i, OutputTokens: 500, CacheRead: 100, CacheWrite: 50,
		}); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() { _, _ = pg.Exec(`DELETE FROM llm_usage WHERE task_id=$1`, taskID) })
	rows, err := pg.TaskLLMUsageByWorkerModel(taskID)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0].Calls != 2 || rows[0].InputTokens != 2001 || rows[0].OutputTokens != 1000 {
		t.Fatalf("用量分组汇总不符: %+v", rows)
	}

	// workflow_runs.metrics 持久化。
	wf, err := pg.CreateWorkflow("指标持久化", "", true, []byte(`{"nodes":[],"edges":[]}`))
	if err != nil {
		t.Fatal(err)
	}
	run := &db.WorkflowRun{ID: fmt.Sprintf("wfmetrics-%d", time.Now().UnixNano()), WorkflowID: wf.ID, WorkflowVersion: wf.Version, Status: "running", Inputs: []byte(`{"message":"x"}`)}
	if err := pg.CreateWorkflowRun(run); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = pg.Exec(`DELETE FROM workflows WHERE id=$1`, wf.ID) })
	metricsJSON, _ := json.Marshal(workflow.RunMetrics{TotalNodes: 3, ExecutedNodes: 3, LLMCalls: 2, TotalTokens: 3000, CostUSD: 0.01, Priced: true, Currency: "USD"})
	if err := pg.FinishWorkflowRun(run.ID, "completed", []byte(`{"result":"ok"}`), []byte(`[]`), metricsJSON, ""); err != nil {
		t.Fatal(err)
	}
	got, err := pg.GetWorkflowRun(run.ID)
	if err != nil || got == nil {
		t.Fatalf("GetWorkflowRun: %v %v", got, err)
	}
	var rm workflow.RunMetrics
	if err := json.Unmarshal(got.Metrics, &rm); err != nil {
		t.Fatalf("decode metrics: %v (%s)", err, got.Metrics)
	}
	if rm.LLMCalls != 2 || rm.TotalTokens != 3000 || !rm.Priced || rm.CostUSD != 0.01 {
		t.Fatalf("持久化 metrics 不符: %+v", rm)
	}
}
