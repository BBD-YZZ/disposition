package agent

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestListProjectWorkspaceFiltersAndLimits(t *testing.T) {
	root := t.TempDir()
	mustWrite := func(rel, content string) {
		t.Helper()
		p := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	mustWrite("artifacts/recon.py", "print('recon')")
	mustWrite("artifacts/nested/probe.sh", "echo probe")
	mustWrite("node_modules/pkg/index.js", "ignored")
	mustWrite(".hidden/secret.txt", "ignored")
	mustWrite("root-note.md", "hello")

	listing, err := ListProjectWorkspace(root, "", 100)
	if err != nil {
		t.Fatal(err)
	}
	paths := map[string]bool{}
	for _, f := range listing.Files {
		paths[f.Path] = true
	}
	if !paths["artifacts/recon.py"] || !paths["artifacts/nested/probe.sh"] || !paths["root-note.md"] {
		t.Fatalf("缺少应列出的文件: %+v", listing.Files)
	}
	for p := range paths {
		if strings.Contains(p, "node_modules") || strings.Contains(p, ".hidden") {
			t.Fatalf("不应列出隐藏/依赖目录文件: %s", p)
		}
	}

	// subdir 过滤与 limit 截断。
	sub, err := ListProjectWorkspace(root, "artifacts", 1)
	if err != nil {
		t.Fatal(err)
	}
	if sub.Count != 1 || !sub.Truncated || !strings.HasPrefix(sub.Files[0].Path, "artifacts/") {
		t.Fatalf("subdir/limit 行为不符: %+v", sub)
	}

	// 越界与绝对路径拒绝。
	for _, subdir := range []string{"../outside", "..", string(filepath.Separator)} {
		if _, err := ListProjectWorkspace(root, subdir, 10); err == nil {
			t.Fatalf("subdir %q 应被拒绝", subdir)
		}
	}
}

func TestProjectWorkspaceToolExposure(t *testing.T) {
	pf := &ProjectFacts{ProjectKey: "p", WorkspaceDir: t.TempDir()}
	var workspaceTool any
	for _, tool := range projectFactTools(pf) {
		if tool.Name() == "list_project_workspace" {
			workspaceTool = tool
		}
	}
	if workspaceTool == nil {
		t.Fatal("配置共享工作区后应暴露 list_project_workspace 工具")
	}
	var found bool
	for _, tool := range projectFactTools(&ProjectFacts{ProjectKey: "p"}) {
		if tool.Name() == "list_project_workspace" {
			found = true
		}
	}
	if found {
		t.Fatal("未配置共享工作区时不应暴露 list_project_workspace")
	}

	// 工具调用返回 JSON 清单。
	root := pf.WorkspaceDir
	if err := os.MkdirAll(filepath.Join(root, "artifacts"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "artifacts", "a.py"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	tool := projectWorkspaceListTool(pf)
	res, err := tool.Call(context.Background(), json.RawMessage(`{"subdir":"artifacts"}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	var out WorkspaceListing
	if err := json.Unmarshal([]byte(res.Flatten()), &out); err != nil {
		t.Fatalf("decode listing: %v (%s)", err, res.Flatten())
	}
	if out.Count != 1 || out.Files[0].Path != "artifacts/a.py" {
		t.Fatalf("工具返回清单不符: %+v", out)
	}
}
