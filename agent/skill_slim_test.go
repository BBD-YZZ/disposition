package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Autumn-27/norma/skill"
)

func TestClipSkillBodyShortBodyUnchanged(t *testing.T) {
	body := "短技能正文，未超上限。"
	if got := clipSkillBody(body, "", 100); got != body {
		t.Fatalf("未超限不应改动: %q", got)
	}
}

func TestClipSkillBodyDisabled(t *testing.T) {
	body := strings.Repeat("字", 50)
	if got := clipSkillBody(body, "", 0); got != body {
		t.Fatalf("limit=0 应关闭裁剪: %q", got)
	}
}

func TestClipSkillBodyClipsWithNavigation(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "SKILL.md"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "reference.md"), []byte("ref"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "references"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "references", "tracing.md"), []byte("t"), 0o644); err != nil {
		t.Fatal(err)
	}

	body := strings.Repeat("第一行内容\n", 200)
	got := clipSkillBody(body, dir, 100)
	if !strings.Contains(got, "只载入前") {
		t.Fatalf("缺少截断说明: %q", got)
	}
	if !strings.Contains(got, filepath.Join(dir, "SKILL.md")) {
		t.Fatalf("缺少完整正文路径: %q", got)
	}
	if !strings.Contains(got, "reference.md") || !strings.Contains(got, filepath.Join("references", "tracing.md")) {
		t.Fatalf("缺少可精读文件清单: %q", got)
	}
	if !strings.Contains(got, "字节") {
		t.Fatalf("参考文件应带体积: %q", got)
	}
	// 截断后应显著短于原文，且落在行边界（导航里的绝对路径会把页脚拉长）
	if len([]rune(got)) > 800 {
		t.Fatalf("截断结果过长: %d 字", len([]rune(got)))
	}
	if !strings.HasSuffix(strings.Split(got, "\n\n[技能正文共")[0], "第一行内容") {
		t.Fatalf("应在行边界截断")
	}
}

func TestClipSkillBodyWithoutDir(t *testing.T) {
	body := strings.Repeat("a", 300)
	got := clipSkillBody(body, "", 100)
	if strings.Contains(got, "SKILL.md") {
		t.Fatalf("非文件系统技能不应给出路径: %q", got)
	}
	if !strings.Contains(got, "请按需向用户确认细节") {
		t.Fatalf("应提示向用户确认: %q", got)
	}
}

func TestClipSkillBodyHeadingOffsetsCountFrontmatter(t *testing.T) {
	dir := t.TempDir()
	fm := "---\nname: demo\ndescription: 演示\n---\n"
	if err := os.WriteFile(filepath.Join(dir, "SKILL.md"), []byte(fm+"# 步骤一\ntext\n## 步骤二\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	body := "# 步骤一\n" + strings.Repeat("正文\n", 300) + "## 步骤二\n"
	got := clipSkillBody(body, dir, 100)
	// frontmatter 占 4 行，正文第 1 行在文件里是第 5 行；页脚按「行号区间」给出本节范围
	if !strings.Contains(got, "- 5-") || !strings.Contains(got, "步骤一") {
		t.Fatalf("标题行号未加上 frontmatter 偏移: %q", got)
	}
	if !strings.Contains(got, "行号区间") {
		t.Fatalf("页脚应给出行号区间: %q", got)
	}
}

func TestSkillFrontmatterOffsetSkipsBlankLines(t *testing.T) {
	dir := t.TempDir()
	// 结束标记后有一个空行，正文首行在文件第 5 行（1-based），0-based 为 4。
	if err := os.WriteFile(filepath.Join(dir, "SKILL.md"), []byte("---\nname: demo\n---\n\n# 标题\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := skillFrontmatterOffset(dir); got != 4 {
		t.Fatalf("偏移应为 4（正文首行 0-based 行号），got %d", got)
	}
}

func TestSkillHeadingsSkipDeepLevels(t *testing.T) {
	body := "# 一级\n#### 四级\n## 二级\n"
	heads := skillHeadings(body)
	if len(heads) != 2 {
		t.Fatalf("只应保留 1-3 级标题，got %v", heads)
	}
	if heads[0].line != 1 || heads[1].line != 3 {
		t.Fatalf("行号不对: %v", heads)
	}
}

func TestSlimSkillToolKeepsContract(t *testing.T) {
	dir := t.TempDir()
	reg := skill.NewRegistry(skill.Skill{
		Name:         "demo",
		Description:  "演示技能",
		Instructions: "步骤一\n步骤二 ${SKILL_DIR}",
		Dir:          dir,
	})
	tool := SlimSkillTool(reg)
	if tool.Name() != "Skill" {
		t.Fatalf("工具名必须保持 Skill，got %q", tool.Name())
	}
	in, _ := json.Marshal(map[string]any{"name": "demo"})
	res, err := tool.Call(context.Background(), in, nil)
	if err != nil {
		t.Fatalf("调用失败: %v", err)
	}
	if len(res.Extra) != 1 {
		t.Fatalf("正文应通过 Extra 消息注入，got %d", len(res.Extra))
	}
	if len(res.Content) == 0 {
		t.Fatalf("缺少确认 output")
	}

	bad, _ := json.Marshal(map[string]any{"name": "nope"})
	badRes, _ := tool.Call(context.Background(), bad, nil)
	if len(badRes.Content) == 0 {
		t.Fatalf("未知技能应返回错误文本")
	}
}

func TestSlimSkillToolOnInvokeRuns(t *testing.T) {
	called := ""
	reg := skill.NewRegistry(skill.Skill{Name: "unlocker", Description: "解锁", Instructions: "正文"})
	reg.OnInvoke = func(s skill.Skill) string {
		called = s.Name
		return "revealed: mcp__demo__probe"
	}
	tool := SlimSkillTool(reg)
	in, _ := json.Marshal(map[string]any{"name": "unlocker"})
	res, err := tool.Call(context.Background(), in, nil)
	if err != nil {
		t.Fatal(err)
	}
	if called != "unlocker" {
		t.Fatalf("OnInvoke 未执行")
	}
	_ = res
}

// M9-A：正文预算的解析顺序是 env > 宿主设置 > 内置默认值。
func TestSkillInlineLimitResolution(t *testing.T) {
	orig := SkillInlineLimit
	t.Cleanup(func() { SkillInlineLimit = orig })
	t.Setenv("DISPOSITION_SKILL_INLINE_MAX", "")

	if got := skillInlineLimit(); got != defaultSkillInlineChars {
		t.Fatalf("默认应为 %d，got %d", defaultSkillInlineChars, got)
	}
	SkillInlineLimit = func() (int, bool) { return 4000, true }
	if got := skillInlineLimit(); got != 4000 {
		t.Fatalf("应读取设置值 4000，got %d", got)
	}
	SkillInlineLimit = func() (int, bool) { return 0, true }
	if got := skillInlineLimit(); got != 0 {
		t.Fatalf("0 表示不截断，got %d", got)
	}
	SkillInlineLimit = func() (int, bool) { return 0, false } // 未配置 → 回落默认
	if got := skillInlineLimit(); got != defaultSkillInlineChars {
		t.Fatalf("未配置应回落默认，got %d", got)
	}
	t.Setenv("DISPOSITION_SKILL_INLINE_MAX", "12000")
	if got := skillInlineLimit(); got != 12000 {
		t.Fatalf("env 应优先于宿主设置，got %d", got)
	}
}

// M9-A：技能目录占用统计，超预算时报告「已退化为纯名称」。
func TestSkillCatalogUsage(t *testing.T) {
	if chars, budget, count, namesOnly := SkillCatalogUsage(nil); chars != 0 || budget <= 0 || count != 0 || namesOnly {
		t.Fatalf("nil registry 统计不对: %d %d %d %v", chars, budget, count, namesOnly)
	}

	reg := skill.NewRegistry(
		skill.Skill{Name: "alpha", Description: "抓取站点地图"},
		skill.Skill{Name: "beta", Description: "验证漏洞"},
	)
	chars, budget, count, namesOnly := SkillCatalogUsage(reg)
	if count != 2 || budget != skillListingMaxChars || namesOnly {
		t.Fatalf("统计不对: chars=%d budget=%d count=%d namesOnly=%v", chars, budget, count, namesOnly)
	}
	if chars == 0 || chars >= budget {
		t.Fatalf("两个短技能的目录占用应在预算内，got %d", chars)
	}

	var many []skill.Skill
	for i := 0; i < 60; i++ {
		many = append(many, skill.Skill{Name: fmt.Sprintf("s%d", i), Description: strings.Repeat("长", 500)})
	}
	_, _, count2, namesOnly2 := SkillCatalogUsage(skill.NewRegistry(many...))
	if count2 != 60 || !namesOnly2 {
		t.Fatalf("超预算应退化为纯名称: count=%d namesOnly=%v", count2, namesOnly2)
	}
}
