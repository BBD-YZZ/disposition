package intercept

import (
	"encoding/json"
	"sort"
	"strings"
)

// 规则匹配候选文本的边界，避免对大参数做无界复制/递归，或让候选数量失控。
const (
	maxInputCandidateBytes = 256 * 1024 // 超过该大小的输入只匹配原始文本
	maxCandidateCount      = 128
	maxCandidateTextBytes  = 512 * 1024
	maxCandidateJSONDepth  = 32
	maxPercentDecodeRounds = 3
)

// toolNameCandidates 返回工具名候选（原名 + 百分号解码变体）。
func toolNameCandidates(name string) []string {
	out := make([]string, 0, maxPercentDecodeRounds+1)
	seen := make(map[string]bool, maxPercentDecodeRounds+1)
	add := func(s string) {
		if s == "" || seen[s] {
			return
		}
		seen[s] = true
		out = append(out, s)
	}
	for _, v := range percentDecodeVariants(name) {
		add(v)
	}
	return out
}

// inputCandidates 返回工具输入用于规则匹配的候选文本：
//   - 原始输入（保留以兼容既有按原始 JSON 文本匹配的规则）；
//   - 最多 3 轮 %xx 解码变体（原始文本与 JSON 解析出的字符串/键名都会展开）；
//   - JSON 解析后的归一化 JSON（\uXXXX 等转义还原）、所有键名与字符串值（含嵌套）。
//
// 这样模型无法仅靠 JSON 转义（如 \u0067ov）或 URL 编码绕过规则；匹配仍是“任一候选命中即命中”。
func inputCandidates(input []byte) []string {
	raw := string(input)
	out := make([]string, 0, 8)
	seen := make(map[string]bool, 16)
	totalBytes := 0
	add := func(s string) {
		if s == "" || len(out) >= maxCandidateCount || totalBytes+len(s) > maxCandidateTextBytes {
			return
		}
		if seen[s] {
			return
		}
		seen[s] = true
		out = append(out, s)
		totalBytes += len(s)
	}
	// 原始输入始终保留为第一个候选（即使超过派生上限，也不丢原有匹配能力）。
	seen[raw] = true
	out = append(out, raw)
	totalBytes += len(raw)
	if len(input) == 0 || len(input) > maxInputCandidateBytes {
		return out
	}
	for _, v := range percentDecodeVariants(raw) {
		add(v)
	}
	var v any
	if err := json.Unmarshal(input, &v); err != nil {
		return out
	}
	if normalized, err := json.Marshal(v); err == nil {
		add(string(normalized))
	}
	var walk func(any, int)
	walk = func(x any, depth int) {
		if depth > maxCandidateJSONDepth || len(out) >= maxCandidateCount {
			return
		}
		switch val := x.(type) {
		case map[string]any:
			keys := make([]string, 0, len(val))
			for k := range val {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				add(k)
				for _, kv := range percentDecodeVariants(k) {
					add(kv)
				}
				walk(val[k], depth+1)
			}
		case []any:
			for _, child := range val {
				walk(child, depth+1)
			}
		case string:
			add(val)
			for _, sv := range percentDecodeVariants(val) {
				add(sv)
			}
		}
	}
	walk(v, 0)
	return out
}

// percentDecodeVariants 返回原文及最多 maxPercentDecodeRounds 轮 %xx 解码结果。
// 仅处理合法 %HH，非法序列原样保留；不做 '+'→空格 转换，避免改变查询语义。
func percentDecodeVariants(s string) []string {
	out := make([]string, 0, maxPercentDecodeRounds+1)
	cur := s
	out = append(out, cur)
	for i := 0; i < maxPercentDecodeRounds; i++ {
		next, changed := percentDecodeOnce(cur)
		if !changed {
			break
		}
		out = append(out, next)
		cur = next
	}
	return out
}

func percentDecodeOnce(s string) (string, bool) {
	if !strings.Contains(s, "%") {
		return s, false
	}
	var b strings.Builder
	b.Grow(len(s))
	changed := false
	for i := 0; i < len(s); i++ {
		if s[i] == '%' && i+2 < len(s) {
			hi, ok1 := fromHex(s[i+1])
			lo, ok2 := fromHex(s[i+2])
			if ok1 && ok2 {
				b.WriteByte(hi<<4 | lo)
				i += 2
				changed = true
				continue
			}
		}
		b.WriteByte(s[i])
	}
	if !changed {
		return s, false
	}
	return b.String(), true
}

func fromHex(c byte) (byte, bool) {
	switch {
	case c >= '0' && c <= '9':
		return c - '0', true
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10, true
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10, true
	default:
		return 0, false
	}
}

// matchRuleCandidates 判断规则是否命中任一候选文本。
func matchRuleCandidates(r compiledRule, candidates []string) bool {
	if r.MatchType == "regex" {
		if r.re == nil {
			return false
		}
		for _, c := range candidates {
			if r.re.MatchString(c) {
				return true
			}
		}
		return false
	}
	for _, c := range candidates {
		if strings.Contains(c, r.Pattern) {
			return true
		}
	}
	return false
}
