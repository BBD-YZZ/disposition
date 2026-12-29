package workflow

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// 变量池与模板替换：
//   - {{inputs.message}} / {{input.target}}：运行输入
//   - {{previous.output}} / {{prev.output}}：当前节点上游输出
//   - {{outputs.summary}}：已登记的输出变量
//   - {{node_id.output}}：某个已执行节点的输出
var templateVarRe = regexp.MustCompile(`\{\{\s*([a-zA-Z0-9_.-]+)\s*\}\}`)
var singleTemplateRe = regexp.MustCompile(`^\{\{\s*([a-zA-Z0-9_.-]+)\s*\}\}$`)

// normalizeGraph 规范化图（去空白、类型小写、补齐空 map 与连线 ID）。
func normalizeGraph(g *Graph) {
	if g.Config == nil {
		g.Config = map[string]any{}
	}
	for i := range g.Nodes {
		n := &g.Nodes[i]
		n.ID = strings.TrimSpace(n.ID)
		n.Type = strings.ToLower(strings.TrimSpace(n.Type))
		n.Label = strings.TrimSpace(n.Label)
		if n.Config == nil {
			n.Config = map[string]any{}
		}
	}
	for i := range g.Edges {
		e := &g.Edges[i]
		e.ID = strings.TrimSpace(e.ID)
		e.Source = strings.TrimSpace(e.Source)
		e.Target = strings.TrimSpace(e.Target)
		e.Label = strings.TrimSpace(e.Label)
		if e.Config == nil {
			e.Config = map[string]any{}
		}
		if e.ID == "" {
			e.ID = fmt.Sprintf("edge-%d", i+1)
		}
	}
}

// CfgString 读取字符串配置（兼容数字/布尔等标量，去掉首尾空白）。
func CfgString(cfg map[string]any, key string) string {
	if cfg == nil {
		return ""
	}
	v, ok := cfg[key]
	if !ok || v == nil {
		return ""
	}
	switch x := v.(type) {
	case string:
		return strings.TrimSpace(x)
	default:
		return strings.TrimSpace(fmt.Sprint(x))
	}
}

// CfgInt 读取整数配置，缺省或非法时返回 def。
func CfgInt(cfg map[string]any, key string, def int) int {
	if cfg == nil {
		return def
	}
	v, ok := cfg[key]
	if !ok || v == nil {
		return def
	}
	switch x := v.(type) {
	case float64:
		return int(x)
	case int:
		return x
	case int64:
		return int(x)
	case json.Number:
		if n, err := x.Int64(); err == nil {
			return int(n)
		}
	case string:
		if n, err := strconv.Atoi(strings.TrimSpace(x)); err == nil {
			return n
		}
	}
	return def
}

// runState 是单次运行的变量池。
type runState struct {
	inputs      map[string]any
	outputs     map[string]any
	nodeOutputs map[string]map[string]any
	lastOutput  map[string]any
}

func newRunState(inputs map[string]any) *runState {
	in := make(map[string]any, len(inputs))
	for k, v := range inputs {
		in[k] = v
	}
	return &runState{
		inputs:      in,
		outputs:     map[string]any{},
		nodeOutputs: map[string]map[string]any{},
		lastOutput:  map[string]any{},
	}
}

func (st *runState) valueFromPath(path string) any {
	parts := strings.Split(strings.TrimSpace(path), ".")
	if len(parts) == 0 || parts[0] == "" {
		return nil
	}
	var cur any
	switch parts[0] {
	case "inputs", "input":
		cur = st.inputs
	case "previous", "prev":
		cur = st.lastOutput
	case "outputs":
		cur = st.outputs
	default:
		if v, ok := st.inputs[parts[0]]; ok {
			cur = v
		} else if v, ok := st.nodeOutputs[parts[0]]; ok {
			cur = v
		} else {
			return nil
		}
	}
	for _, p := range parts[1:] {
		m, ok := cur.(map[string]any)
		if !ok {
			return nil
		}
		cur = m[p]
	}
	return cur
}

// resolveTemplate 把字符串里的 {{变量}} 替换为当前值（缺失变量替换为空串）。
func (st *runState) resolveTemplate(s string) string {
	if s == "" {
		return ""
	}
	return templateVarRe.ReplaceAllStringFunc(s, func(match string) string {
		m := templateVarRe.FindStringSubmatch(match)
		if len(m) != 2 {
			return match
		}
		v := st.valueFromPath(m[1])
		if v == nil {
			return ""
		}
		return fmt.Sprint(v)
	})
}

// resolveTemplateValue 若整个字符串就是一个 {{变量}} 则保留原始类型（数字/布尔等）。
func (st *runState) resolveTemplateValue(s string) any {
	trimmed := strings.TrimSpace(s)
	if m := singleTemplateRe.FindStringSubmatch(trimmed); len(m) == 2 {
		v := st.valueFromPath(m[1])
		if v == nil {
			return ""
		}
		return v
	}
	return st.resolveTemplate(s)
}

// fieldBinding 是字段绑定（from + field），用于输入/输出/HITL 提示词取上游值。
type fieldBinding struct {
	From  string `json:"from"`
	Field string `json:"field"`
}

func parseFieldBinding(cfg map[string]any, keys ...string) (fieldBinding, bool) {
	if cfg == nil {
		return fieldBinding{}, false
	}
	for _, key := range keys {
		raw, ok := cfg[key]
		if !ok || raw == nil {
			continue
		}
		switch v := raw.(type) {
		case map[string]any:
			fb := fieldBinding{From: CfgString(v, "from"), Field: CfgString(v, "field")}
			if fb.From != "" || fb.Field != "" {
				return fb, true
			}
		case string:
			s := strings.TrimSpace(v)
			if s == "" {
				continue
			}
			var fb fieldBinding
			if json.Unmarshal([]byte(s), &fb) == nil && (fb.From != "" || fb.Field != "") {
				return fb, true
			}
		}
	}
	return fieldBinding{}, false
}

func (st *runState) resolveBinding(b fieldBinding) any {
	from := strings.TrimSpace(b.From)
	field := strings.TrimSpace(b.Field)
	if field == "" {
		field = "output"
	}
	if from == "" || from == "previous" || from == "prev" {
		if field == "output" {
			return st.lastOutput["output"]
		}
		return st.valueFromPath("previous." + field)
	}
	if from == "inputs" || from == "input" {
		if field == "" {
			return st.inputs
		}
		return st.valueFromPath("inputs." + field)
	}
	if from == "outputs" {
		return st.valueFromPath("outputs." + field)
	}
	return st.valueFromPath(from + "." + field)
}

func valueString(v any) string {
	if v == nil {
		return ""
	}
	return fmt.Sprint(v)
}

// resolveNodeInput 解析节点上游输入：优先 input_binding，否则取上一步输出。
func (st *runState) resolveNodeInput(cfg map[string]any) string {
	if b, ok := parseFieldBinding(cfg, "input_binding"); ok {
		return strings.TrimSpace(valueString(st.resolveBinding(b)))
	}
	return strings.TrimSpace(valueString(st.lastOutput["output"]))
}

// resolveOutputValue 解析 output/end 节点的取值：static_value 优先，其次 source_binding，最后上一步输出。
func (st *runState) resolveOutputValue(cfg map[string]any) any {
	if raw, ok := cfg["static_value"]; ok && raw != nil {
		if s := strings.TrimSpace(fmt.Sprint(raw)); s != "" {
			return st.resolveTemplateValue(s)
		}
	}
	if b, ok := parseFieldBinding(cfg, "source_binding"); ok {
		return st.resolveBinding(b)
	}
	return st.lastOutput["output"]
}

// buildAgentMessage 组装 Agent 节点提示词：上游输入 + 已解析模板的节点指令。
func (st *runState) buildAgentMessage(cfg map[string]any) string {
	instruction := strings.TrimSpace(st.resolveTemplate(CfgString(cfg, "instruction")))
	upstream := strings.TrimSpace(st.resolveNodeInput(cfg))
	if instruction == "" {
		if upstream != "" {
			return "请基于上游节点输出继续处理：\n" + upstream
		}
		return "请基于上游节点输出继续处理。"
	}
	if upstream == "" {
		return instruction
	}
	return "上游输入：\n" + upstream + "\n\n节点指令：\n" + instruction
}

// resolveToolArguments 解析工具节点参数：先按 JSON 解析，再递归替换字符串里的模板，
// 避免模板值中的引号/换行破坏 JSON 结构。
func (st *runState) resolveToolArguments(cfg map[string]any) (map[string]any, error) {
	raw := CfgString(cfg, "arguments")
	if raw == "" {
		return map[string]any{}, nil
	}
	var args map[string]any
	if err := json.Unmarshal([]byte(raw), &args); err != nil {
		return nil, fmt.Errorf("工具参数不是合法 JSON：%w", err)
	}
	if args == nil {
		args = map[string]any{}
	}
	resolveValueTemplates(args, st)
	return args, nil
}

func resolveValueTemplates(v any, st *runState) {
	switch x := v.(type) {
	case map[string]any:
		for k, item := range x {
			if s, ok := item.(string); ok {
				if templateVarRe.MatchString(s) {
					x[k] = st.resolveTemplateValue(s)
				}
			} else {
				resolveValueTemplates(item, st)
			}
		}
	case []any:
		for i, item := range x {
			if s, ok := item.(string); ok {
				if templateVarRe.MatchString(s) {
					x[i] = st.resolveTemplateValue(s)
				}
			} else {
				resolveValueTemplates(item, st)
			}
		}
	}
}

// firstLine 取第一行并裁剪到 max 个字符。
func firstLine(s string, max int) string {
	s = strings.TrimSpace(s)
	if i := strings.IndexAny(s, "\r\n"); i >= 0 {
		s = strings.TrimSpace(s[:i])
	}
	return clipRunes(s, max)
}

// clipRunes 按字符（非字节）截断并追加省略号。
func clipRunes(s string, max int) string {
	s = strings.TrimSpace(s)
	if max <= 0 {
		return s
	}
	r := []rune(s)
	if len(r) <= max {
		return s
	}
	return string(r[:max]) + "…"
}
