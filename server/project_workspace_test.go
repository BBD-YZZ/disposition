package server

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/BBD-YZZ/disposition/db"
)

func TestProjectWorkspaceAndResumeBlocks(t *testing.T) {
	s, _, _, pg := workflowTestServer(t)
	key := fmt.Sprintf("pf-ws-%d", time.Now().UnixNano())
	t.Cleanup(func() {
		_, _ = pg.Exec(`DELETE FROM project_fact_edges WHERE project_key=$1`, key)
		_, _ = pg.Exec(`DELETE FROM project_facts WHERE project_key=$1`, key)
	})

	upsert := func(f db.ProjectFact) {
		t.Helper()
		f.ProjectKey = key
		if _, err := pg.UpsertProjectFact(f); err != nil {
			t.Fatal(err)
		}
	}
	upsert(db.ProjectFact{
		FactKey: "artifact/recon", Category: "artifact", Summary: "子域枚举脚本",
		Body: "路径 artifacts/recon.py；用法 python3 artifacts/recon.py target\n完整输出略", SourceConversation: 42,
	})
	upsert(db.ProjectFact{FactKey: "artifact/second", Category: "artifact", Summary: "第二个产物", Body: "body2"})
	upsert(db.ProjectFact{FactKey: "artifact/old", Category: "artifact", Summary: "已废弃产物", Body: "old"})
	if ok, err := pg.DeprecateProjectFact(key, "artifact/old"); err != nil || !ok {
		t.Fatalf("deprecate: ok=%v err=%v", ok, err)
	}
	upsert(db.ProjectFact{FactKey: "test/redis-unauth", Category: "test", Summary: "Redis 未授权验证通过", Body: "PING/INFO 实测输出"})
	upsert(db.ProjectFact{FactKey: "note/context-42", Category: "note", Summary: "上轮会话结论", Body: "上轮确认 6379 开放", Confidence: "tentative"})

	resume := s.projectResumePromptBlock(key)
	if resume == "" || !strings.HasPrefix(resume, "【项目续接摘要") {
		t.Fatalf("续接摘要为空或格式不符: %q", resume)
	}
	for _, want := range []string{"note/context-42", "artifact/recon", "test/redis-unauth", "预览：", "来源会话 #42"} {
		if !strings.Contains(resume, want) {
			t.Fatalf("续接摘要缺少 %q:\n%s", want, resume)
		}
	}
	if strings.Contains(resume, "artifact/old") || strings.Contains(resume, "已废弃") {
		t.Fatalf("续接摘要不应包含 deprecated 事实:\n%s", resume)
	}
	if n := len([]rune(resume)); n > projectResumeBudgetRunes {
		t.Fatalf("续接摘要超预算: %d > %d", n, projectResumeBudgetRunes)
	}

	// 共享工作区目录与提示块：只列出工作区内文件，跳过依赖目录。
	wsDir := s.projectWorkspaceDir(key)
	if wsDir == "" {
		t.Fatal("工作区目录为空")
	}
	if err := os.MkdirAll(filepath.Join(wsDir, "artifacts"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(wsDir, "artifacts", "recon.py"), []byte("print(1)"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(wsDir, "node_modules", "pkg"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(wsDir, "node_modules", "pkg", "x.js"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	wsBlock := s.projectWorkspacePromptBlock(key)
	if !strings.Contains(wsBlock, wsDir) || !strings.Contains(wsBlock, "artifacts/recon.py") {
		t.Fatalf("工作区提示块缺少路径或文件:\n%s", wsBlock)
	}
	if strings.Contains(wsBlock, "node_modules") {
		t.Fatalf("工作区清单不应包含依赖目录:\n%s", wsBlock)
	}
	if n := len([]rune(wsBlock)); n > projectWorkspaceBlockBudget {
		t.Fatalf("工作区提示块超预算: %d > %d", n, projectWorkspaceBlockBudget)
	}

	// 组合块：事实索引 + 续接摘要 + 工作区；可被 stripFactBoardPrefix 整块剥离。
	ctxBlock := s.projectContextPromptBlock(key)
	if !strings.Contains(ctxBlock, "【项目事实黑板") || !strings.Contains(ctxBlock, "【项目续接摘要") || !strings.Contains(ctxBlock, "【项目共享工作区") {
		t.Fatalf("组合块缺少子块:\n%s", ctxBlock)
	}
	stripped := stripFactBoardPrefix(ctxBlock + "\n\n用户原始目标：检查 6379")
	if stripped != "用户原始目标：检查 6379" {
		t.Fatalf("组合块未整块剥离: %q", stripped)
	}
	// 仅剩续接摘要/工作区时也应能剥离。
	resumeOnly := stripFactBoardPrefix(resume + "\n\n目标 X")
	if resumeOnly != "目标 X" {
		t.Fatalf("仅续接摘要前缀未剥离: %q", resumeOnly)
	}
	wsOnly := stripFactBoardPrefix(wsBlock + "\n\n目标 Y")
	if wsOnly != "目标 Y" {
		t.Fatalf("仅工作区前缀未剥离: %q", wsOnly)
	}
}
