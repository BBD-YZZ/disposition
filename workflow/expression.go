package workflow

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// 条件表达式：支持 && / || 组合与比较运算 == != > >= < <= contains matches；
// 操作数可以是 {{变量}} 模板、JSON 常量或引号字符串；无运算符时按真值判断。
// 不支持括号嵌套（保持简单可验证）。

var expressionOps = []string{">=", "<=", "==", "!=", " contains ", " matches ", ">", "<"}

// ValidateExpression 校验条件表达式语法（保存时门禁）。
func ValidateExpression(expr string) error {
	expr = strings.TrimSpace(expr)
	if expr == "" {
		return fmt.Errorf("条件表达式不能为空")
	}
	for _, orPart := range splitBool(expr, "||") {
		for _, atom := range splitBool(orPart, "&&") {
			if err := validateExpressionAtom(atom); err != nil {
				return err
			}
		}
	}
	return nil
}

func validateExpressionAtom(expr string) error {
	expr = strings.TrimSpace(expr)
	if expr == "" {
		return fmt.Errorf("条件表达式存在空片段")
	}
	if strings.Count(expr, "{{") != strings.Count(expr, "}}") {
		return fmt.Errorf("条件表达式模板括号不匹配: %s", expr)
	}
	for _, op := range expressionOps {
		left, right, ok := splitExpressionAtom(expr, op)
		if !ok {
			continue
		}
		if strings.TrimSpace(left) == "" || strings.TrimSpace(right) == "" {
			return fmt.Errorf("表达式 %q 两侧不能为空: %s", strings.TrimSpace(op), expr)
		}
		if strings.TrimSpace(op) == "matches" {
			pattern := cleanComparable(resolveStaticTemplate(right))
			if _, err := regexp.Compile(pattern); err != nil {
				return fmt.Errorf("matches 正则非法: %w", err)
			}
		}
		return nil
	}
	return nil
}

func resolveStaticTemplate(s string) string {
	return templateVarRe.ReplaceAllString(s, "value")
}

func splitBool(expr, sep string) []string {
	parts := strings.Split(expr, sep)
	out := make([]string, 0, len(parts))
	for _, part := range parts {
		if s := strings.TrimSpace(part); s != "" {
			out = append(out, s)
		}
	}
	if len(out) == 0 {
		return []string{strings.TrimSpace(expr)}
	}
	return out
}

func splitExpressionAtom(expr, op string) (string, string, bool) {
	idx := strings.Index(expr, op)
	if idx < 0 {
		return "", "", false
	}
	return expr[:idx], expr[idx+len(op):], true
}

func cleanComparable(s string) string {
	s = strings.TrimSpace(s)
	s = strings.Trim(s, `"'`)
	return s
}

// evalCondition 计算条件表达式在当前变量池下是否成立。
func evalCondition(expr string, st *runState) bool {
	expr = strings.TrimSpace(expr)
	if expr == "" {
		return true
	}
	for _, orPart := range splitBool(expr, "||") {
		allOK := true
		for _, atom := range splitBool(orPart, "&&") {
			if !evalExpressionAtom(atom, st) {
				allOK = false
				break
			}
		}
		if allOK {
			return true
		}
	}
	return false
}

func evalExpressionAtom(expr string, st *runState) bool {
	expr = strings.TrimSpace(expr)
	for _, op := range expressionOps {
		left, right, ok := splitExpressionAtom(expr, op)
		if !ok {
			continue
		}
		l := cleanComparable(resolveExpressionOperand(left, st))
		r := cleanComparable(resolveExpressionOperand(right, st))
		switch strings.TrimSpace(op) {
		case "==":
			return l == r
		case "!=":
			return l != r
		case ">":
			return compareNumeric(l, r, func(a, b float64) bool { return a > b })
		case ">=":
			return compareNumeric(l, r, func(a, b float64) bool { return a >= b })
		case "<":
			return compareNumeric(l, r, func(a, b float64) bool { return a < b })
		case "<=":
			return compareNumeric(l, r, func(a, b float64) bool { return a <= b })
		case "contains":
			return strings.Contains(l, r)
		case "matches":
			re, err := regexp.Compile(r)
			return err == nil && re.MatchString(l)
		}
	}
	v := strings.ToLower(cleanComparable(resolveExpressionOperand(expr, st)))
	return v != "" && v != "false" && v != "0" && v != "null" && v != "<nil>"
}

func resolveExpressionOperand(raw string, st *runState) string {
	trimmed := strings.TrimSpace(raw)
	if m := singleTemplateRe.FindStringSubmatch(trimmed); len(m) == 2 {
		v := st.valueFromPath(m[1])
		if v == nil {
			return ""
		}
		return fmt.Sprint(v)
	}
	return st.resolveTemplate(trimmed)
}

func compareNumeric(left, right string, cmp func(a, b float64) bool) bool {
	a, errA := strconv.ParseFloat(cleanComparable(left), 64)
	b, errB := strconv.ParseFloat(cleanComparable(right), 64)
	if errA != nil || errB != nil {
		return false
	}
	return cmp(a, b)
}

// branchHint 取条件节点出边的分支标记：Config.branch 优先，其次 Label；识别 是/否 与 yes/no。
func branchHint(e Edge) string {
	raw := CfgString(e.Config, "branch")
	if raw == "" {
		raw = strings.TrimSpace(e.Label)
	}
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "true", "yes", "y", "是":
		return "true"
	case "false", "no", "n", "否":
		return "false"
	default:
		return ""
	}
}
