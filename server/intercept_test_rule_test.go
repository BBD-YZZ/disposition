package server

import (
	"encoding/json"
	"net/http"
	"testing"
)

func TestInterceptRuleTestEndpointAndGovDomainRule(t *testing.T) {
	s, h, token, pg := workflowTestServer(t)

	// 启动 seed 应已写入内置政府域名规则。
	rules, err := pg.ListInterceptRules()
	if err != nil {
		t.Fatal(err)
	}
	foundGov := false
	for _, r := range rules {
		if r.Name == "[内置] 政府网站保护" {
			foundGov = true
			break
		}
	}
	if !foundGov {
		t.Fatal("built-in government domain rule should be seeded")
	}

	callTest := func(body map[string]any) (int, map[string]any) {
		t.Helper()
		code, raw := workflowHTTP(t, h, token, http.MethodPost, "/api/intercept/rules/test", body)
		var out map[string]any
		if err := json.Unmarshal(raw, &out); err != nil {
			t.Fatalf("decode response failed: %v (%s)", err, raw)
		}
		return code, out
	}

	// 普通政府域名命中内置规则。
	code, resp := callTest(map[string]any{
		"tool_name":  "Bash",
		"tool_input": map[string]any{"command": "curl https://www.gov.cn/"},
	})
	if code != 200 || resp["matched"] != true {
		t.Fatalf("gov domain should match: code=%d resp=%v", code, resp)
	}
	dec, _ := resp["decision"].(map[string]any)
	if dec["action"] != "deny" || dec["rule_name"] != "[内置] 政府网站保护" {
		t.Fatalf("unexpected gov decision: %v", dec)
	}

	// 原始 JSON 转义（\u0067ov）经候选归一化后仍命中。
	code, resp = callTest(map[string]any{
		"tool_name":  "Bash",
		"tool_input": `{"command":"curl https://www.\u0067ov.cn/"}`,
	})
	if code != 200 || resp["matched"] != true {
		t.Fatalf("escaped gov domain should still match: code=%d resp=%v", code, resp)
	}

	// 普通域名不命中。
	code, resp = callTest(map[string]any{
		"tool_name":  "Bash",
		"tool_input": map[string]any{"command": "curl https://example.com/"},
	})
	if code != 200 || resp["matched"] != false {
		t.Fatalf("example.com should not match: code=%d resp=%v", code, resp)
	}

	// 参数校验。
	if code, _ := callTest(map[string]any{"tool_name": "", "tool_input": map[string]any{}}); code != 400 {
		t.Fatalf("empty tool_name should be 400, got %d", code)
	}

	// 自定义规则：JSON 转义的值仍能命中（验证候选归一化对普通规则生效且不改规则定义）。
	rule, err := pg.CreateInterceptRule("[测试] 候选归一化", "tool_input", "string", "SECRET-TOKEN", "deny", "命中敏感标记", 999, true, false, 60, "deny")
	if err != nil {
		t.Fatal(err)
	}
	s.m.interceptor.Invalidate()
	t.Cleanup(func() {
		_, _ = pg.Exec(`DELETE FROM intercept_rules WHERE id=$1`, rule.ID)
	})
	code, resp = callTest(map[string]any{
		"tool_name":  "Bash",
		"tool_input": `{"command":"echo \u0053ECRET-TOKEN"}`,
	})
	if code != 200 || resp["matched"] != true {
		t.Fatalf("escaped token should match temp rule: code=%d resp=%v", code, resp)
	}
	if dec, _ := resp["decision"].(map[string]any); dec["rule_name"] != "[测试] 候选归一化" {
		t.Fatalf("temp rule should be reported: %v", resp)
	}

	// tool_input 传字符串形式（内部原始文本）也应支持并匹配。
	code, resp = callTest(map[string]any{
		"tool_name":  "Bash",
		"tool_input": `{"command":"echo SECRET-TOKEN"}`,
	})
	if code != 200 || resp["matched"] != true {
		t.Fatalf("raw string tool_input should match: %v", resp)
	}

	// 试匹配不应产生 pending 审批或审计记录。
	var pendingBefore, pendingAfter int
	_ = pg.QueryRow(`SELECT COUNT(*) FROM intercept_pending`).Scan(&pendingBefore)
	_, _ = callTest(map[string]any{
		"tool_name":  "Bash",
		"tool_input": map[string]any{"command": "curl https://www.gov.cn/"},
	})
	_ = pg.QueryRow(`SELECT COUNT(*) FROM intercept_pending`).Scan(&pendingAfter)
	if pendingAfter != pendingBefore {
		t.Fatalf("test endpoint must not mutate intercept_pending: before=%d after=%d", pendingBefore, pendingAfter)
	}
}
