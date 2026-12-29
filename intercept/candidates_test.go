package intercept

import (
	"regexp"
	"strings"
	"testing"

	"github.com/BBD-YZZ/disposition/db"
)

func interceptRule(pattern string) db.InterceptRule {
	return db.InterceptRule{Pattern: pattern, MatchType: "string", MatchTarget: "tool_input", Action: "deny"}
}

func TestInputCandidatesDecodeJSONKeysValuesAndPercent(t *testing.T) {
	// JSON 转义的工具名/键名/值：\u0065cho → echo，\u0064anger_key → danger_key；
	// 双重百分号编码：%252e%252e%252fetc%252fpasswd → ../etc/passwd。
	input := []byte(`{"\u0064anger_key":"%252e%252e%252fetc%252fpasswd","command":"\u0065cho hi"}`)
	cands := inputCandidates(input)
	joined := strings.Join(cands, "\n")
	for _, want := range []string{"danger_key", "echo hi", "../etc/passwd"} {
		if !strings.Contains(joined, want) {
			t.Errorf("candidates missing %q: %v", want, cands)
		}
	}

	// 规则匹配：字符串 contains 与正则都应对还原后的候选生效。
	contains := compiledRule{InterceptRule: interceptRule("echo hi")}
	if !ruleMatches(contains, "Bash", input) {
		t.Fatal("contains rule should match JSON-escaped echo")
	}
	reRule := compiledRule{InterceptRule: interceptRule("danger_key")}
	reRule.MatchType = "regex"
	reRule.re = regexp.MustCompile(reRule.Pattern)
	if !ruleMatches(reRule, "Bash", input) {
		t.Fatal("regex rule should match JSON-escaped key name")
	}
}

func TestRuleMatchesKeepsRawAndHandlesNonJSON(t *testing.T) {
	// 非 JSON 输入：原始文本 + 百分号解码仍可匹配，保持旧行为。
	raw := []byte("cmd=curl%20http://example.com/%252e%252e%252fetc%252fpasswd")
	rule := compiledRule{InterceptRule: interceptRule("%2e%2e%2fetc%2fpasswd")}
	if !ruleMatches(rule, "Bash", raw) {
		t.Fatal("rule should match partially decoded input")
	}

	// 原始 JSON 文本规则（按转义形态写正则是旧用法）仍能匹配 raw 候选。
	escaped := []byte(`{"command":"\u0065cho hi"}`)
	rawRule := compiledRule{InterceptRule: interceptRule(`\\u0065cho`)}
	rawRule.MatchType = "regex"
	rawRule.re = regexp.MustCompile(rawRule.Pattern)
	if !ruleMatches(rawRule, "Bash", escaped) {
		t.Fatal("raw JSON text should remain a candidate for legacy rules")
	}

	// 工具名正则匹配不受影响。
	toolRule := compiledRule{InterceptRule: interceptRule("^Bash$")}
	toolRule.MatchTarget = "tool_name"
	toolRule.MatchType = "regex"
	toolRule.re = regexp.MustCompile(toolRule.Pattern)
	if !ruleMatches(toolRule, "Bash", []byte(`{}`)) {
		t.Fatal("tool_name regex should match Bash")
	}
	if ruleMatches(toolRule, "Read", []byte(`{}`)) {
		t.Fatal("tool_name regex should not match Read")
	}
}

func TestInputCandidatesBoundLargeInput(t *testing.T) {
	// 超过派生阈值的大输入只保留原始文本，不做 JSON 递归与解码复制。
	big := `{"command":"` + strings.Repeat("a", maxInputCandidateBytes+16) + `"}`
	cands := inputCandidates([]byte(big))
	if len(cands) != 1 || cands[0] != big {
		t.Fatalf("large input should keep only raw candidate, got %d candidates", len(cands))
	}
}
