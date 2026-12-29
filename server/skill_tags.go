package server

// skill 标准化标签解析（CWE / ATT&CK / class）。
//
// 标签写在 SKILL.md 的 YAML frontmatter 里：
//
//	---
//	name: owasp-top-10-testing
//	tags:
//	  cwe: [CWE-79, CWE-89]
//	---
//
// norma 的 skill.LoadDir 用 yaml.Unmarshal 到固定字段，未知字段会被忽略，
// 所以加标签对技能加载完全透明。这里手写解析，避免为读取几个列表引入新依赖，
// 同时兼容 inline 数组与多行 "- item" 两种写法。

import (
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// SkillTags 是一个 skill 的标准化标签。
type SkillTags struct {
	CWE    []string
	Attack []string
	Class  []string
}

// Empty 报告是否一个标签都没有。
func (t SkillTags) Empty() bool {
	return len(t.CWE) == 0 && len(t.Attack) == 0 && len(t.Class) == 0
}

// ParseSkillTags 从 SKILL.md 解析标签；无标签或 frontmatter 损坏返回空值。
func ParseSkillTags(path string) SkillTags {
	var out SkillTags
	data, err := os.ReadFile(path)
	if err != nil {
		return out
	}
	fmLines := skillFrontmatterLines(string(data))
	if len(fmLines) == 0 {
		return out
	}
	inTags := false
	tagsIndent := 0
	var curKey string
	var curVals []string
	flush := func() {
		if curKey == "" {
			return
		}
		switch curKey {
		case "cwe":
			out.CWE = append(out.CWE, normalizeTagList(curVals, strings.ToUpper)...)
		case "attack":
			out.Attack = append(out.Attack, normalizeTagList(curVals, strings.ToUpper)...)
		case "class":
			out.Class = append(out.Class, normalizeTagList(curVals, strings.ToLower)...)
		}
		curKey, curVals = "", nil
	}
	for _, raw := range fmLines {
		line := strings.TrimRight(raw, " \t\r")
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		indent := len(line) - len(strings.TrimLeft(line, " \t"))
		if !inTags {
			if indent == 0 && strings.HasPrefix(trimmed, "tags:") {
				inTags = true
				tagsIndent = indent
			}
			continue
		}
		if indent <= tagsIndent {
			flush()
			inTags = false
			if strings.HasPrefix(trimmed, "tags:") {
				inTags = true
			}
			continue
		}
		if strings.HasPrefix(trimmed, "- ") || trimmed == "-" {
			if curKey != "" {
				item := strings.TrimSpace(strings.TrimPrefix(trimmed, "-"))
				if item != "" {
					curVals = append(curVals, item)
				}
			}
			continue
		}
		if idx := strings.IndexByte(trimmed, ':'); idx >= 0 {
			flush()
			curKey = strings.ToLower(strings.TrimSpace(trimmed[:idx]))
			rest := strings.TrimSpace(trimmed[idx+1:])
			if rest != "" {
				curVals = parseInlineTagList(rest)
			}
		}
	}
	flush()
	return out
}

// skillFrontmatterLines 返回 YAML frontmatter 的行（不含定界符）。
func skillFrontmatterLines(content string) []string {
	content = strings.ReplaceAll(content, "\r\n", "\n")
	lines := strings.Split(content, "\n")
	if len(lines) < 3 || strings.TrimSpace(lines[0]) != "---" {
		return nil
	}
	end := -1
	for i := 1; i < len(lines); i++ {
		if strings.TrimSpace(lines[i]) == "---" {
			end = i
			break
		}
	}
	if end < 0 {
		return nil
	}
	return lines[1:end]
}

// parseInlineTagList 解析 `[a, b, "c"]` 或 `a, b` 形式。
func parseInlineTagList(v string) []string {
	v = strings.TrimSpace(v)
	v = strings.TrimPrefix(v, "[")
	v = strings.TrimSuffix(v, "]")
	parts := strings.Split(v, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		p = strings.Trim(strings.TrimSpace(p), `"'`)
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

func normalizeTagList(in []string, conv func(string) string) []string {
	out := make([]string, 0, len(in))
	seen := map[string]bool{}
	for _, s := range in {
		s = strings.TrimSpace(conv(strings.Trim(strings.TrimSpace(s), `"'`)))
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	return out
}

// skillInvocationName 读 frontmatter 的 name 字段（Skill 工具的调用名）。
func skillInvocationName(content string) string {
	lines := skillFrontmatterLines(content)
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "name:") {
			return strings.Trim(strings.TrimSpace(strings.TrimPrefix(trimmed, "name:")), `"'`)
		}
	}
	return ""
}

// BuildCweSkillIndex 构建 CWE 编号 → skill 调用名 的倒排索引。
// 键优先取 frontmatter 的 name（Skill 工具按它查找），缺失时退回目录名。
func BuildCweSkillIndex(dir string) map[string][]string {
	out := map[string][]string{}
	if strings.TrimSpace(dir) == "" {
		return out
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return out
	}
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		mdPath := filepath.Join(dir, e.Name(), "SKILL.md")
		tags := ParseSkillTags(mdPath)
		if tags.Empty() {
			continue
		}
		name := e.Name()
		if b, err := os.ReadFile(mdPath); err == nil {
			if n := skillInvocationName(string(b)); n != "" {
				name = n
			}
		}
		for _, c := range tags.CWE {
			out[c] = append(out[c], name)
		}
	}
	for k := range out {
		sort.Strings(out[k])
		out[k] = dedupeStrings(out[k])
	}
	return out
}

func dedupeStrings(in []string) []string {
	if len(in) < 2 {
		return in
	}
	out := in[:1]
	for _, s := range in[1:] {
		if s != out[len(out)-1] {
			out = append(out, s)
		}
	}
	return out
}
