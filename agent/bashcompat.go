package agent

import (
	"context"
	"encoding/json"
	"regexp"
	"runtime"
	"strings"

	actool "github.com/Autumn-27/norma/tool"
)

// Windows 上 norma 的 Bash 工具固定用 Windows PowerShell 5.1（-NoProfile -NonInteractive
// -Command）执行，模型按「bash」写出来的命令会踩两类坑：
//  1. 语法：PS 5.1 不支持 && / ||、2>/dev/null、VAR=x cmd、行尾 \ 续行；
//  2. 编码：PS 默认按 OEM 代码页（GBK）写 stdout，中文路径/输出回到会话里变乱码。
//
// 这里在调用 Bash 前后各补一刀：把常见 POSIX 片段翻成 PS 5.1 可执行写法，并在命令前
// 把控制台输入输出编码统一成 UTF-8。只在 Windows 生效，其它平台原样透传。
const psUTF8Prefix = "[Console]::OutputEncoding=[Text.Encoding]::UTF8; $OutputEncoding=[Text.Encoding]::UTF8; "

const windowsBashNote = "\n\n当前 Bash 实际由 Windows PowerShell 5.1 执行：管道与 ; 可用，&& / || 与 2>/dev/null 会由平台自动翻译；文件路径建议用引号包裹。控制台已强制 UTF-8，中文输出可正常回传。交互式程序仍用 shell_open。"

// WrapBash 供装配层之外的直接复用点（如自定义 command 工具）套用同一层 Windows 适配。
func WrapBash(t actool.CoreTool) actool.CoreTool { return bashCompat(t) }

// bashCompat 给 Bash 工具加上 Windows 命令翻译/编码适配，并补一段运行环境说明。
func bashCompat(t actool.CoreTool) actool.CoreTool {
	if runtime.GOOS != "windows" || t == nil {
		return t
	}
	decorated := DecorateTool(t, t.Description()+windowsBashNote, t.InputSchema())
	return &bashCompatTool{CoreTool: decorated}
}

type bashCompatTool struct{ actool.CoreTool }

func (b *bashCompatTool) Call(ctx context.Context, in json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
	var args map[string]any
	if err := json.Unmarshal(in, &args); err != nil {
		return b.CoreTool.Call(ctx, in, tc)
	}
	cmd, _ := args["command"].(string)
	if strings.TrimSpace(cmd) == "" {
		return b.CoreTool.Call(ctx, in, tc)
	}
	args["command"] = psUTF8Prefix + translateShellCommand(cmd)
	next, err := json.Marshal(args)
	if err != nil {
		return b.CoreTool.Call(ctx, in, tc)
	}
	return b.CoreTool.Call(ctx, next, tc)
}

type logicSeg struct {
	op   string // 进入本段之前的分隔符：""（首段）/ "&&" / "||"
	text string
}

// translateShellCommand 把 bash 风格的命令翻成 PowerShell 5.1 能执行的形式。
// 只处理高频且无歧义的浅层语法，其它内容保持原样，让模型按真实报错自行修正。
func translateShellCommand(cmd string) string {
	var b strings.Builder
	for i, seg := range splitTopLevelLogic(cmd) {
		text := translateFragment(seg.text)
		if text == "" {
			continue
		}
		switch seg.op {
		case "&&":
			b.WriteString("; if ($?) { ")
			b.WriteString(text)
			b.WriteString(" }")
		case "||":
			b.WriteString("; if (-not $?) { ")
			b.WriteString(text)
			b.WriteString(" }")
		default:
			if i > 0 {
				b.WriteString("; ")
			}
			b.WriteString(text)
		}
	}
	return b.String()
}

// splitTopLevelLogic 按顶层 && / || 切段：引号和 $(...) 内的符号不参与切分。
func splitTopLevelLogic(s string) []logicSeg {
	var out []logicSeg
	start, depth := 0, 0
	var quote byte
	esc := false
	prevOp := ""
	for i := 0; i < len(s); i++ {
		c := s[i]
		if esc {
			esc = false
			continue
		}
		if quote != 0 {
			if quote == '"' && c == '\\' {
				esc = true
				continue
			}
			if c == quote {
				quote = 0
			}
			continue
		}
		switch c {
		case '\'', '"':
			quote = c
		case '$':
			if i+1 < len(s) && s[i+1] == '(' {
				depth++
				i++
			}
		case '(':
			if depth > 0 {
				depth++
			}
		case ')':
			if depth > 0 {
				depth--
			}
		case '&', '|':
			if depth == 0 && i+1 < len(s) && s[i+1] == c {
				out = append(out, logicSeg{op: prevOp, text: s[start:i]})
				prevOp = s[i : i+2]
				i++
				start = i + 1
			}
		}
	}
	out = append(out, logicSeg{op: prevOp, text: s[start:]})
	return out
}

var (
	envAssignRe = regexp.MustCompile(`^([A-Za-z_][A-Za-z0-9_]*)=`)
	envNameRe   = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)
)

// translateFragment 处理单段命令：环境变量前缀、export/unset、重定向与续行。
func translateFragment(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	var pre []string
	for {
		if rest, ok := strings.CutPrefix(s, "export "); ok {
			if name, val, tail, ok2 := cutEnvAssign(rest); ok2 {
				pre = append(pre, "$env:"+name+"='"+escapeSingle(val)+"'")
				s = tail
				continue
			}
			break
		}
		if rest, ok := strings.CutPrefix(s, "unset "); ok {
			name := strings.TrimSpace(rest)
			if envNameRe.MatchString(name) {
				pre = append(pre, "Remove-Item Env:"+name+" -ErrorAction SilentlyContinue")
				s = ""
				continue
			}
			break
		}
		name, val, tail, ok := cutEnvAssign(s)
		if !ok {
			break
		}
		pre = append(pre, "$env:"+name+"='"+escapeSingle(val)+"'")
		s = tail
	}
	if expr, ok := translateTestExpr(s); ok {
		s = expr
	}
	s = rewritePOSIXBits(s)
	s = translatePipeStages(s)
	if s != "" {
		pre = append(pre, s)
	}
	return strings.Join(pre, "; ")
}

var testExprRe = regexp.MustCompile(`^(?:test\s+-([efd])\s+(.+)|\[\s+-([efd])\s+(.+?)\s+\])$`)

var (
	headStageRe = regexp.MustCompile(`^\s*head\s+(?:-n\s*)?-?(\d+)\s*$`)
	tailStageRe = regexp.MustCompile(`^\s*tail\s+(?:-n\s*)?-?(\d+)\s*$`)
)

// translatePipeStages 把管道里的 head/tail 换成 Select-Object：PowerShell 没有这两个
// 别名，不翻就会报「无法将 head 项识别为 cmdlet」。只翻整段就是 head/tail 的情况。
func translatePipeStages(s string) string {
	if !strings.Contains(s, "|") {
		return s
	}
	parts := splitTopLevelPipes(s)
	changed := false
	for i, p := range parts {
		if m := headStageRe.FindStringSubmatch(p); m != nil {
			parts[i] = " Select-Object -First " + m[1] + " "
			changed = true
			continue
		}
		if m := tailStageRe.FindStringSubmatch(p); m != nil {
			parts[i] = " Select-Object -Last " + m[1] + " "
			changed = true
		}
	}
	if !changed {
		return s
	}
	return strings.TrimSpace(strings.Join(parts, "|"))
}

// splitTopLevelPipes 按顶层单个 | 切段（|| 不算，引号和 $(...) 内不算）。
func splitTopLevelPipes(s string) []string {
	var out []string
	start, depth := 0, 0
	var quote byte
	esc := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if esc {
			esc = false
			continue
		}
		if quote != 0 {
			if quote == '"' && c == '\\' {
				esc = true
				continue
			}
			if c == quote {
				quote = 0
			}
			continue
		}
		switch c {
		case '\'', '"':
			quote = c
		case '$':
			if i+1 < len(s) && s[i+1] == '(' {
				depth++
				i++
			}
		case '(':
			if depth > 0 {
				depth++
			}
		case ')':
			if depth > 0 {
				depth--
			}
		case '|':
			if depth == 0 && (i+1 >= len(s) || s[i+1] != '|') && (i == 0 || s[i-1] != '|') {
				out = append(out, s[start:i])
				start = i + 1
			}
		}
	}
	return append(out, s[start:])
}

// translateTestExpr 把 test -f/-e/-d（含 [ -f ] 形式）翻成 Test-Path，整段匹配才翻。
func translateTestExpr(s string) (string, bool) {
	m := testExprRe.FindStringSubmatch(s)
	if m == nil {
		return "", false
	}
	flag, path := m[1], m[2]
	if flag == "" {
		flag, path = m[3], m[4]
	}
	if flag == "d" {
		return "Test-Path -PathType Container " + path, true
	}
	return "Test-Path " + path, true
}

// cutEnvAssign 拆出形如 NAME=value 的前缀赋值，返回剩余命令。
func cutEnvAssign(s string) (name, val, rest string, ok bool) {
	m := envAssignRe.FindStringSubmatch(s)
	if m == nil {
		return "", "", "", false
	}
	name = m[1]
	r := s[len(m[0]):]
	if r == "" {
		return "", "", "", false
	}
	switch r[0] {
	case '"', '\'':
		q := r[0]
		end := strings.IndexByte(r[1:], q)
		if end < 0 {
			return "", "", "", false
		}
		val = r[1 : 1+end]
		rest = strings.TrimLeft(r[2+end:], " \t")
	default:
		idx := strings.IndexAny(r, " \t")
		if idx < 0 {
			val, rest = r, ""
		} else {
			val, rest = r[:idx], strings.TrimLeft(r[idx:], " \t")
		}
	}
	return name, val, rest, true
}

func escapeSingle(s string) string { return strings.ReplaceAll(s, "'", "''") }

// rewritePOSIXBits 在引号外把 /dev/null、&> 翻成 PowerShell 写法，并把行尾 \ 续行
// 换成反引号续行；引号内的内容一律不动。
func rewritePOSIXBits(s string) string {
	var b strings.Builder
	var quote byte
	for i := 0; i < len(s); i++ {
		c := s[i]
		if quote != 0 {
			b.WriteByte(c)
			if c == '\\' && quote == '"' && i+1 < len(s) {
				i++
				b.WriteByte(s[i])
				continue
			}
			if c == quote {
				quote = 0
			}
			continue
		}
		switch c {
		case '\'', '"':
			quote = c
			b.WriteByte(c)
		case '\\':
			if i+1 < len(s) && (s[i+1] == '\n' || (s[i+1] == '\r' && i+2 < len(s) && s[i+2] == '\n')) {
				b.WriteByte('`')
				continue
			}
			b.WriteByte(c)
			if i+1 < len(s) {
				i++
				b.WriteByte(s[i])
			}
		case '&':
			// 2>&1 / >&2 是合法的 PS 重定向，不能当成 &> 合并重定向。
			if i > 0 && s[i-1] == '>' {
				b.WriteByte(c)
				continue
			}
			if i+1 < len(s) && s[i+1] == '>' {
				b.WriteString("*>")
				i++
				continue
			}
			b.WriteByte(c)
		case '/':
			if strings.HasPrefix(s[i:], "/dev/null") {
				b.WriteString("$null")
				i += len("/dev/null") - 1
				continue
			}
			b.WriteByte(c)
		case '`':
			// bash 的反引号命令替换在 PS 里是转义符，翻成 $(...)；同行闭合才算替换，
			// 行尾的反引号是 PS 自己的续行符，保持原样。
			if j := strings.IndexByte(s[i+1:], '`'); j >= 0 && !strings.ContainsAny(s[i+1:i+1+j], "\r\n") {
				b.WriteString("$(" + rewritePOSIXBits(s[i+1:i+1+j]) + ")")
				i += j + 1
				continue
			}
			b.WriteByte(c)
		default:
			b.WriteByte(c)
		}
	}
	return b.String()
}
