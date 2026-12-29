package agent

import (
	"context"
	"testing"
)

// TestToolPolicyContext 校验子角色工具策略的匹配语义（精确、通配、黑名单优先）。
func TestToolPolicyContext(t *testing.T) {
	if got := WithToolPolicy(context.Background(), nil, nil); toolPolicyFromContext(got) != nil {
		t.Fatal("空策略不应注入上下文")
	}
	ctx := WithToolPolicy(context.Background(), []string{"Bash", "report_*"}, []string{"report_bad"})
	p := toolPolicyFromContext(ctx)
	if p == nil {
		t.Fatal("策略应注入上下文")
	}
	if !toolListMatches(p.allowed, "Bash") || !toolListMatches(p.allowed, "report_finding") {
		t.Fatal("精确名与末尾通配应命中")
	}
	if toolListMatches(p.allowed, "Read") {
		t.Fatal("未列入白名单的工具不应命中")
	}
	if !toolListMatches(p.denied, "report_bad") || !toolListMatches([]string{"*"}, "anything") {
		t.Fatal("黑名单与全量通配应命中")
	}
}
