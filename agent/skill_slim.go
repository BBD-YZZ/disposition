package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/permission"
	"github.com/Autumn-27/norma/skill"
	actool "github.com/Autumn-27/norma/tool"
)

// Skill body inlining (M7-B). The SDK always injects a skill's full instructions
// on invocation; for the large bundled skills (api-recon ~20 KB) that dumps the
// whole document into the context on every load, and compaction re-injects it.
// SlimSkillTool keeps the SDK's tool contract identical — same name, schema,
// listing, OnInvoke and Extra-message injection — but clips an oversized body to
// its first N characters and appends a navigation footer (full path + sibling
// Markdown files with sizes) so the model can Read exactly the part it needs.
// Skill files themselves are never modified.
const (
	defaultSkillInlineChars = 8000 // 0 = never clip
	skillListingMaxChars    = 8000
	skillDescMaxChars       = 500
	skillRefDocsMax         = 12
	skillHeadingsMax        = 24
)

// SkillInlineLimit, when set by the host, returns the configured body cap in
// characters (0 = never clip) and whether it is configured at all. M9-A wires it
// to the settings table so the budget is adjustable from the UI per run; the
// DISPOSITION_SKILL_INLINE_MAX env var still wins as a deployment escape hatch.
var SkillInlineLimit func() (int, bool)

// DefaultSkillInlineChars exposes the built-in cap so the settings UI can echo
// the effective value when nothing is configured.
func DefaultSkillInlineChars() int { return defaultSkillInlineChars }

// skillInlineLimit resolves the body cap: env override → host setting → default.
func skillInlineLimit() int {
	if v := strings.TrimSpace(os.Getenv("DISPOSITION_SKILL_INLINE_MAX")); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n >= 0 {
			return n
		}
	}
	if SkillInlineLimit != nil {
		if n, ok := SkillInlineLimit(); ok && n >= 0 {
			return n
		}
	}
	return defaultSkillInlineChars
}

// SlimSkillTool builds the Skill meta-tool with oversized bodies clipped.
func SlimSkillTool(reg *skill.Registry) actool.CoreTool {
	avail := skillListing(reg)
	known := skillNameList(reg)
	return actool.Build(actool.Spec{
		Name:        "Skill",
		Description: "Invokes a named skill — a reusable procedure — and returns its step-by-step instructions for you to follow. Use a skill when the task matches one of the available skills below.",
		Prompt:      "Available skills:" + avail,
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"name": map[string]any{"type": "string", "description": "The skill to invoke."},
				"args": map[string]any{"type": "string", "description": "Optional additional context for the skill."},
			},
			"required": []any{"name"},
		},
		ReadOnly:   func(json.RawMessage) bool { return true },
		Concurrent: func(json.RawMessage) bool { return false },
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Allowed()
		},
		Run: func(_ context.Context, input json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			var in struct {
				Name string `json:"name"`
				Args string `json:"args"`
			}
			if err := json.Unmarshal(input, &in); err != nil {
				return actool.Result{}, err
			}
			s, ok := reg.Get(in.Name)
			if !ok {
				return actool.Errorf(fmt.Sprintf("Error: unknown skill %q. Available: %s", in.Name, strings.Join(known, ", "))), nil
			}
			instructions := s.Instructions
			if s.Dir != "" {
				instructions = strings.ReplaceAll(instructions, "${SKILL_DIR}", s.Dir)
			}
			instructions = clipSkillBody(instructions, s.Dir, skillInlineLimit())
			body := instructions
			if strings.TrimSpace(in.Args) != "" {
				body += "\n\n## Additional context from the caller\n\n" + in.Args
			}
			invocation := llm.SkillInvocationMessage(s.Name, s.Dir, body)
			ack := fmt.Sprintf("Skill %q loaded. Its instructions were added to the conversation as a separate guidance message — follow them.", s.Name)
			if reg.OnInvoke != nil {
				if extra := reg.OnInvoke(s); extra != "" {
					ack += "\n\n" + extra
				}
			}
			return actool.Result{
				Content: []llm.ContentBlock{llm.TextBlock(ack)},
				Extra:   []llm.Message{invocation},
			}, nil
		},
	})
}

// clipSkillBody returns body unchanged when it fits the limit (or clipping is
// off), otherwise its first limit characters plus a footer pointing at the full
// file and the sibling Markdown files that can be read on demand.
func clipSkillBody(body, dir string, limit int) string {
	if limit <= 0 {
		return body
	}
	runes := []rune(body)
	if len(runes) <= limit {
		return body
	}
	head := string(runes[:limit])
	// 尽量在行边界截断，避免半行/半句。
	if i := strings.LastIndex(head, "\n"); i > limit/2 {
		head = head[:i]
	}
	var b strings.Builder
	b.WriteString(head)
	fmt.Fprintf(&b, "\n\n[技能正文共 %d 字，本次只载入前 %d 字。", len(runes), len([]rune(head)))
	if dir != "" {
		fmt.Fprintf(&b, "完整正文：%s（用 Read 按行范围读取需要的部分）。", filepath.Join(dir, "SKILL.md"))
		if heads := skillHeadings(body); len(heads) > 0 {
			off := skillFrontmatterOffset(dir)
			total := len(strings.Split(body, "\n"))
			b.WriteString("\n正文结构（行号区间：标题，可用 Read 的 offset/limit 直接跳到对应位置）：")
			for i, h := range heads {
				end := total
				if i+1 < len(heads) {
					end = heads[i+1].line - 1 // 本节到下一个标题之前
				}
				fmt.Fprintf(&b, "\n- %d-%d: %s", h.line+off, end+off, h.text)
			}
		}
		refs := skillRefDocs(dir)
		if len(refs) > 0 {
			b.WriteString("\n可按需精读的同目录文件：")
			for _, r := range refs {
				fmt.Fprintf(&b, "\n- %s（%d 字节）", filepath.Join(dir, r.path), r.size)
			}
		}
	} else {
		b.WriteString("技能正文过长，请按需向用户确认细节。")
	}
	b.WriteString("]")
	return b.String()
}

// skillFrontmatterOffset returns how many leading lines SKILL.md spends on its
// YAML frontmatter, so heading line numbers (which are relative to the body) can
// be reported in the file's own coordinates. 0 when absent or unreadable.
func skillFrontmatterOffset(dir string) int {
	data, err := os.ReadFile(filepath.Join(dir, "SKILL.md"))
	if err != nil {
		return 0
	}
	lines := strings.Split(string(data), "\n")
	if len(lines) == 0 || strings.TrimSpace(lines[0]) != "---" {
		return 0
	}
	end := -1
	for i := 1; i < len(lines); i++ {
		if strings.TrimSpace(lines[i]) == "---" {
			end = i
			break
		}
	}
	if end < 0 {
		return 0
	}
	// 正文首行的 0-based 行号：跳过 frontmatter 之后的空行（parse 会把这些空行 TrimLeft 掉，
	// 所以正文第 1 行并不紧跟结束标记）。
	for j := end + 1; j < len(lines); j++ {
		if strings.TrimSpace(lines[j]) != "" {
			return j
		}
	}
	return end + 1
}

type skillRef struct {
	path string // 相对技能目录
	size int64
}

// skillHeading is one Markdown heading with its 1-based line number in the body,
// so the model can Read exactly the section it needs after a clip.
type skillHeading struct {
	line int
	text string
}

// skillHeadings extracts up to skillHeadingsMax headings (levels 1-3) with line
// numbers. Line numbers count from the top of the instructions body — the same
// coordinate system the model would use after reading SKILL.md minus frontmatter,
// so the footer tells it to subtract the frontmatter offset when reading the file.
func skillHeadings(body string) []skillHeading {
	var out []skillHeading
	for i, line := range strings.Split(body, "\n") {
		trimmed := strings.TrimSpace(line)
		if !strings.HasPrefix(trimmed, "#") {
			continue
		}
		level := len(trimmed) - len(strings.TrimLeft(trimmed, "#"))
		if level > 3 {
			continue
		}
		text := strings.TrimSpace(strings.TrimLeft(trimmed, "#"))
		if text == "" {
			continue
		}
		if r := []rune(text); len(r) > 80 {
			text = string(r[:80]) + "…"
		}
		out = append(out, skillHeading{line: i + 1, text: text})
		if len(out) >= skillHeadingsMax {
			break
		}
	}
	return out
}

// skillRefDocs lists the Markdown files a skill ships besides SKILL.md: direct
// children plus references/*.md, sorted by path, capped at skillRefDocsMax.
func skillRefDocs(dir string) []skillRef {
	var out []skillRef
	add := func(rel string) {
		st, err := os.Stat(filepath.Join(dir, rel))
		if err != nil || st.IsDir() {
			return
		}
		out = append(out, skillRef{path: rel, size: st.Size()})
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".md") || e.Name() == "SKILL.md" {
			continue
		}
		add(e.Name())
	}
	if sub, err := os.ReadDir(filepath.Join(dir, "references")); err == nil {
		for _, e := range sub {
			if e.IsDir() || !strings.HasSuffix(e.Name(), ".md") {
				continue
			}
			add(filepath.Join("references", e.Name()))
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].path < out[j].path })
	if len(out) > skillRefDocsMax {
		out = out[:skillRefDocsMax]
	}
	return out
}

// skillNameList returns the registry's skill names, sorted, for error messages.
func skillNameList(reg *skill.Registry) []string {
	out := make([]string, 0, len(reg.List()))
	for _, s := range reg.List() {
		out = append(out, s.Name)
	}
	sort.Strings(out)
	return out
}

// SkillCatalogUsage reports the per-turn skill listing footprint: characters
// spent by the Skill tool description, the hard budget, the skill count, and
// whether the budget already forced the listing down to names only (descriptions
// dropped — the model loses its "when to use" signal). M9-A surfaces this on the
// skills page so the budget is observable instead of a silent cliff.
func SkillCatalogUsage(reg *skill.Registry) (chars, budget, count int, namesOnly bool) {
	if reg == nil {
		return 0, skillListingMaxChars, 0, false
	}
	listing, degraded := buildSkillListing(reg)
	return len([]rune(listing)), skillListingMaxChars, len(reg.List()), degraded
}

// skillListing mirrors the SDK's available-skills listing (name + description,
// clipping long descriptions and degrading to name-only past the budget).
func skillListing(reg *skill.Registry) string {
	listing, _ := buildSkillListing(reg)
	return listing
}

// buildSkillListing renders the listing and reports whether it degraded to
// names only. Shared by skillListing and SkillCatalogUsage so the reported
// footprint always equals what the model actually receives.
func buildSkillListing(reg *skill.Registry) (string, bool) {
	var b strings.Builder
	used := 0
	namesOnly := false
	for _, s := range reg.List() {
		desc := s.Description
		if desc == "" {
			desc = s.WhenToUse
		}
		if r := []rune(desc); len(r) > skillDescMaxChars {
			desc = string(r[:skillDescMaxChars]) + "…"
		}
		line := "\n- " + s.Name
		if !namesOnly {
			full := line + ": " + desc
			if used+len([]rune(full)) > skillListingMaxChars {
				namesOnly = true
			} else {
				line = full
			}
		}
		b.WriteString(line)
		used += len([]rune(line))
	}
	return b.String(), namesOnly
}
