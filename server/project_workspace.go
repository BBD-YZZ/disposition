package server

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/BBD-YZZ/disposition/agent"
	"github.com/BBD-YZZ/disposition/db"
)

// 项目共享工作区 + 续聊恢复摘要（仅编排模式注入，单兵路径不携带）：
//   - 同一 project_key 的会话/步骤共享 <dataDir>/projects/<safe-key>-<hash>/，产物统一放 artifacts/；
//   - 续接摘要从项目事实里挑最近的 context note、artifact、test 结论，给摘要 + 正文预览（≤2000 字），
//     完整正文仍用 get_project_fact 懒加载，避免把大段 body 塞进每轮提示词。

const (
	projectResumeBudgetRunes     = 2000
	projectResumePerCategory     = 3
	projectResumePreviewRunes    = 320
	projectResumeNotePreviewRune = 220
	projectWorkspaceListLimit    = 24
	projectWorkspaceBlockBudget  = 4000
)

// projectWorkspaceDir 计算并确保项目共享工作区目录（含 artifacts 子目录）存在。
func (s *Server) projectWorkspaceDir(projectKey string) string {
	if s == nil || s.m == nil || strings.TrimSpace(s.m.dir) == "" {
		return ""
	}
	key := strings.TrimSpace(projectKey)
	if key == "" {
		return ""
	}
	seg := sanitizeWorkflowFileSegment(key)
	if r := []rune(seg); len(r) > 48 {
		seg = string(r[:48])
	}
	if seg == "" {
		seg = "project"
	}
	sum := sha256.Sum256([]byte(key))
	dir := filepath.Join(s.m.dir, "projects", seg+"-"+hex.EncodeToString(sum[:4]))
	if err := os.MkdirAll(filepath.Join(dir, "artifacts"), 0o755); err != nil {
		logProjectFactErr(0, "创建项目共享工作区失败", err)
		return ""
	}
	return dir
}

// projectWorkspacePromptBlock 渲染项目共享工作区提示（路径、复用约定与最近文件清单）。
func (s *Server) projectWorkspacePromptBlock(projectKey string) string {
	dir := s.projectWorkspaceDir(projectKey)
	if dir == "" {
		return ""
	}
	var b strings.Builder
	b.WriteString("【项目共享工作区（同一项目跨会话复用）】\n")
	fmt.Fprintf(&b, "- 目录：%s（可复用脚本、依赖与产物放 artifacts/ 下）\n", dir)
	b.WriteString("- 复用前先调用 list_project_workspace 查看已有文件，避免重复实现；成功后用 upsert_project_fact 以 artifact/<名称> 登记（category=artifact，body 写相对路径、用途与运行方式）。\n")
	listing, err := agent.ListProjectWorkspace(dir, "", projectWorkspaceListLimit)
	if err == nil && len(listing.Files) > 0 {
		b.WriteString("- 现有文件（最近修改优先，最多 24 个）：\n")
		for _, f := range listing.Files {
			line := fmt.Sprintf("  - %s（%d 字节，%s）\n", projectFactSafeToken(f.Path, 140), f.Size, f.ModTime)
			if len([]rune(b.String()))+len([]rune(line)) > projectWorkspaceBlockBudget {
				b.WriteString("  - …（达到提示预算，更多文件请用 list_project_workspace 查询）\n")
				break
			}
			b.WriteString(line)
		}
		if listing.Truncated && len([]rune(b.String()))+70 <= projectWorkspaceBlockBudget {
			b.WriteString("（清单不完整，仅列出部分文件；完整清单用 list_project_workspace 查询）\n")
		}
	} else {
		b.WriteString("- 当前工作区暂无文件。\n")
	}
	return b.String()
}

// projectResumePromptBlock 渲染跨会话续接摘要：最近 context note、artifact 与 test 结论。
func (s *Server) projectResumePromptBlock(projectKey string) string {
	projectKey = strings.TrimSpace(projectKey)
	if s == nil || s.m == nil || s.m.pg == nil || projectKey == "" {
		return ""
	}
	load := func(category string, limit int) []db.ProjectFact {
		list, err := s.m.pg.ListProjectFacts(projectKey, category, limit)
		if err != nil {
			logProjectFactErr(0, "读取项目续接事实失败", err)
			return nil
		}
		out := make([]db.ProjectFact, 0, limit)
		for _, f := range list {
			if strings.EqualFold(strings.TrimSpace(f.Confidence), "deprecated") {
				continue
			}
			out = append(out, f)
			if len(out) >= limit {
				break
			}
		}
		return out
	}
	notes := load("note", 20)
	// 只取最新的 note/context-* 续接记录，其他 note 属于普通备注不重复占用预算。
	var contextNotes []db.ProjectFact
	for _, f := range notes {
		if strings.HasPrefix(f.FactKey, "note/context-") {
			contextNotes = append(contextNotes, f)
			break
		}
	}
	artifacts := load("artifact", projectResumePerCategory)
	tests := load("test", projectResumePerCategory)
	if len(contextNotes)+len(artifacts)+len(tests) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString("【项目续接摘要（跨会话恢复：最近 context / artifact / test 结论；完整正文用 get_project_fact）】\n")
	appendSection := func(title string, facts []db.ProjectFact, previewRunes int) {
		if len(facts) == 0 {
			return
		}
		if len([]rune(b.String()))+len([]rune(title))+120 > projectResumeBudgetRunes {
			return
		}
		b.WriteString(title + "\n")
		for i, f := range facts {
			line := resumeFactLine(f, previewRunes)
			if len([]rune(b.String()))+len([]rune(line))+120 > projectResumeBudgetRunes {
				fmt.Fprintf(&b, "  - …（另有 %d 条未显示，请用 list_project_facts / search_project_facts 检索）\n", len(facts)-i)
				break
			}
			b.WriteString(line)
		}
	}
	appendSection("上下文续接：", contextNotes, projectResumeNotePreviewRune)
	appendSection("产物记录（artifact）：", artifacts, projectResumePreviewRunes)
	appendSection("测试结论（test）：", tests, projectResumePreviewRunes)
	b.WriteString("继续前先核对证据是否仍有效；需要复现步骤/原始输出时用 get_project_fact(fact_key) 读取完整正文。\n")
	if len([]rune(b.String())) > projectResumeBudgetRunes {
		return "【项目续接摘要】已有 artifact/test/context 记录；请用 list_project_facts / search_project_facts 检索并用 get_project_fact 读取正文。\n"
	}
	return b.String()
}

func resumeFactLine(f db.ProjectFact, previewRunes int) string {
	cat := projectFactSafeToken(f.Category, 24)
	if cat == "" {
		cat = "fact"
	}
	key := projectFactSafeToken(f.FactKey, 120)
	if key == "" {
		key = "fact"
	}
	conf := projectFactSafeToken(f.Confidence, 16)
	if conf == "" {
		conf = "confirmed"
	}
	summary := projectFactSafeSummary(f.Summary, 160)
	src := ""
	if f.SourceConversation > 0 {
		src = fmt.Sprintf(" · 来源会话 #%d", f.SourceConversation)
	}
	line := fmt.Sprintf("- [%s] %s — %s (%s%s)\n", cat, key, summary, conf, src)
	if preview := projectFactSafeSummary(f.Body, previewRunes); preview != "" {
		line += "  预览：" + preview + "\n"
	}
	return line
}

// projectContextPromptBlock 组合项目事实索引 + 续接摘要 + 共享工作区提示，作为编排上下文的统一注入块。
func (s *Server) projectContextPromptBlock(projectKey string) string {
	var blocks []string
	if b := s.projectFactPromptBlock(projectKey); b != "" {
		blocks = append(blocks, strings.TrimRight(b, "\n"))
	}
	if b := s.projectResumePromptBlock(projectKey); b != "" {
		blocks = append(blocks, strings.TrimRight(b, "\n"))
	}
	if b := s.projectWorkspacePromptBlock(projectKey); b != "" {
		blocks = append(blocks, strings.TrimRight(b, "\n"))
	}
	if len(blocks) == 0 {
		return ""
	}
	return strings.Join(blocks, "\n") + "\n"
}
