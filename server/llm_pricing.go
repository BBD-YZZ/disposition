package server

import (
	"encoding/json"
	"fmt"
	"log"
	"math"
	"net/http"
	"strings"

	"github.com/BBD-YZZ/disposition/db"
)

// LLM 计费单价配置（settings.llm_model_pricing）：
// 按模型名（不区分大小写，支持 "*" 兜底）配置每百万 token 的单价；
// 未配置单价的模型不计入费用，工作流运行指标会标记 Priced=false 并列出缺失模型。
const llmPricingSettingKey = "llm_model_pricing"

type llmPrice struct {
	InputPerMillion      float64 `json:"input_per_million"`
	OutputPerMillion     float64 `json:"output_per_million"`
	CacheReadPerMillion  float64 `json:"cache_read_per_million"`
	CacheWritePerMillion float64 `json:"cache_write_per_million"`
}

type llmPricingConfig struct {
	Currency string              `json:"currency"`
	Models   map[string]llmPrice `json:"models"`
}

func defaultLLMPricingConfig() llmPricingConfig {
	return llmPricingConfig{Currency: "USD", Models: map[string]llmPrice{}}
}

func normalizeLLMPricingConfig(cfg llmPricingConfig) (llmPricingConfig, error) {
	cfg.Currency = strings.ToUpper(strings.TrimSpace(cfg.Currency))
	if cfg.Currency == "" {
		cfg.Currency = "USD"
	}
	clean := make(map[string]llmPrice, len(cfg.Models))
	for rawModel, p := range cfg.Models {
		model := strings.TrimSpace(rawModel)
		if model == "" {
			return cfg, fmt.Errorf("模型名不能为空")
		}
		fields := []struct {
			name string
			v    float64
		}{
			{"input_per_million", p.InputPerMillion},
			{"output_per_million", p.OutputPerMillion},
			{"cache_read_per_million", p.CacheReadPerMillion},
			{"cache_write_per_million", p.CacheWritePerMillion},
		}
		for _, f := range fields {
			if math.IsNaN(f.v) || math.IsInf(f.v, 0) || f.v < 0 {
				return cfg, fmt.Errorf("模型 %q 的 %s 必须是非负数字", model, f.name)
			}
		}
		clean[model] = p
	}
	cfg.Models = clean
	return cfg, nil
}

func loadLLMPricing(pg *db.DB) llmPricingConfig {
	cfg := defaultLLMPricingConfig()
	if pg == nil {
		return cfg
	}
	raw, ok, err := pg.GetSetting(llmPricingSettingKey)
	if err != nil {
		log.Printf("[workflow] 读取 LLM 单价配置失败: %v", err)
		return cfg
	}
	if !ok || strings.TrimSpace(raw) == "" {
		return cfg
	}
	var parsed llmPricingConfig
	if err := json.Unmarshal([]byte(raw), &parsed); err != nil {
		log.Printf("[workflow] 解析 LLM 单价配置失败: %v", err)
		return cfg
	}
	normalized, err := normalizeLLMPricingConfig(parsed)
	if err != nil {
		log.Printf("[workflow] LLM 单价配置非法: %v", err)
		return cfg
	}
	return normalized
}

func (c llmPricingConfig) priceForModel(model string) (llmPrice, bool) {
	model = strings.TrimSpace(model)
	if model != "" {
		for k, p := range c.Models {
			if strings.EqualFold(strings.TrimSpace(k), model) {
				return p, true
			}
		}
	}
	for k, p := range c.Models {
		if strings.TrimSpace(k) == "*" {
			return p, true
		}
	}
	return llmPrice{}, false
}

// costFor 按单价配置计算费用；第二个返回值表示该模型是否配置了单价。
func (c llmPricingConfig) costFor(model string, input, output, cacheRead, cacheWrite int) (float64, bool) {
	p, ok := c.priceForModel(model)
	if !ok {
		return 0, false
	}
	cost := float64(input)/1e6*p.InputPerMillion +
		float64(output)/1e6*p.OutputPerMillion +
		float64(cacheRead)/1e6*p.CacheReadPerMillion +
		float64(cacheWrite)/1e6*p.CacheWritePerMillion
	return cost, true
}

func (s *Server) pgGetLLMPricing(w http.ResponseWriter, r *http.Request) {
	if pg := s.pg(w); pg == nil {
		return
	}
	writeJSON(w, 200, loadLLMPricing(s.m.pg))
}

func (s *Server) pgSaveLLMPricing(w http.ResponseWriter, r *http.Request) {
	if pg := s.pg(w); pg == nil {
		return
	}
	var req llmPricingConfig
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	cfg, err := normalizeLLMPricingConfig(req)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	raw, err := json.Marshal(cfg)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if err := s.m.pg.SetSetting(llmPricingSettingKey, string(raw)); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, cfg)
}
