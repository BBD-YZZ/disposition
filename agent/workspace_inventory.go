package agent

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// 项目共享工作区清单（不跟随符号链接、跳过隐藏与依赖目录、限深 5、硬扫描上限 1500 项）。
// 供编排 Agent 的 list_project_workspace 工具与项目提示块复用；单兵模式不注入。
const (
	WorkspaceInventoryMaxEntries   = 1500
	WorkspaceInventoryMaxDepth     = 5
	WorkspaceInventoryDefaultLimit = 100
	WorkspaceInventoryMaxLimit     = 200
)

var workspaceSkipDirs = map[string]bool{
	"node_modules": true, ".git": true, "vendor": true, "__pycache__": true,
	".venv": true, "venv": true, "dist": true, "build": true, "target": true,
	"cmd-output": true, "uploads": true,
}

type WorkspaceFileEntry struct {
	Path    string `json:"path"`
	Size    int64  `json:"size"`
	ModTime string `json:"mod_time"`
}

type WorkspaceListing struct {
	Workspace       string               `json:"workspace"`
	Subdir          string               `json:"subdir,omitempty"`
	Files           []WorkspaceFileEntry `json:"files"`
	Count           int                  `json:"count"`
	Scanned         int                  `json:"scanned"`
	Truncated       bool                 `json:"truncated"`
	SkippedSymlinks int                  `json:"skipped_symlinks"`
}

// ListProjectWorkspace 列出项目共享工作区内的文件（相对工作区的路径）。
// 任何越界 subdir、符号链接或非目录都会返回明确错误；工作区不存在时返回空清单。
func ListProjectWorkspace(root, subdir string, limit int) (WorkspaceListing, error) {
	root = strings.TrimSpace(root)
	if root == "" {
		return WorkspaceListing{}, errors.New("项目共享工作区未配置")
	}
	if limit <= 0 {
		limit = WorkspaceInventoryDefaultLimit
	}
	if limit > WorkspaceInventoryMaxLimit {
		limit = WorkspaceInventoryMaxLimit
	}
	cleanRoot := filepath.Clean(root)
	if rootInfo, err := os.Lstat(cleanRoot); err != nil {
		if os.IsNotExist(err) {
			return WorkspaceListing{Workspace: cleanRoot, Files: []WorkspaceFileEntry{}}, nil
		}
		return WorkspaceListing{}, err
	} else if rootInfo.Mode()&os.ModeSymlink != 0 {
		return WorkspaceListing{}, fmt.Errorf("项目工作区路径不能是符号链接: %s", cleanRoot)
	}
	start := cleanRoot
	sub := strings.TrimSpace(subdir)
	if sub != "" {
		cleaned := filepath.Clean(sub)
		if filepath.IsAbs(cleaned) || filepath.VolumeName(cleaned) != "" ||
			strings.HasPrefix(cleaned, string(filepath.Separator)) || strings.HasPrefix(cleaned, "/") ||
			cleaned == ".." || strings.HasPrefix(cleaned, ".."+string(filepath.Separator)) {
			return WorkspaceListing{}, fmt.Errorf("subdir 只能是工作区内的相对路径: %q", subdir)
		}
		start = filepath.Join(cleanRoot, cleaned)
		rel, err := filepath.Rel(cleanRoot, start)
		if err != nil || strings.HasPrefix(rel, "..") {
			return WorkspaceListing{}, fmt.Errorf("subdir 越界: %q", subdir)
		}
	}
	info, err := os.Lstat(start)
	if err != nil {
		if os.IsNotExist(err) {
			return WorkspaceListing{Workspace: cleanRoot, Subdir: filepath.ToSlash(sub), Files: []WorkspaceFileEntry{}}, nil
		}
		return WorkspaceListing{}, err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return WorkspaceListing{}, fmt.Errorf("不跟随符号链接目录: %q", subdir)
	}
	if !info.IsDir() {
		return WorkspaceListing{}, fmt.Errorf("subdir 不是目录: %q", subdir)
	}
	listing := WorkspaceListing{Workspace: cleanRoot, Subdir: filepath.ToSlash(sub), Files: []WorkspaceFileEntry{}}
	all := make([]WorkspaceFileEntry, 0, 64)
	scanned := 0
	walkErr := filepath.WalkDir(start, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil || d == nil {
			return nil
		}
		if scanned >= WorkspaceInventoryMaxEntries {
			listing.Truncated = true
			return filepath.SkipAll
		}
		scanned++
		rel, rerr := filepath.Rel(start, path)
		if rerr != nil {
			return nil
		}
		if rel == "." {
			return nil
		}
		relRoot, rerr := filepath.Rel(cleanRoot, path)
		if rerr != nil || strings.HasPrefix(relRoot, "..") {
			return nil
		}
		depth := strings.Count(filepath.ToSlash(rel), "/") + 1
		if d.Type()&os.ModeSymlink != 0 {
			listing.SkippedSymlinks++
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		name := d.Name()
		if strings.HasPrefix(name, ".") {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if d.IsDir() {
			if workspaceSkipDirs[name] || depth >= WorkspaceInventoryMaxDepth {
				return filepath.SkipDir
			}
			return nil
		}
		if depth > WorkspaceInventoryMaxDepth || !d.Type().IsRegular() {
			return nil
		}
		fi, ferr := d.Info()
		if ferr != nil {
			return nil
		}
		all = append(all, WorkspaceFileEntry{
			Path:    filepath.ToSlash(relRoot),
			Size:    fi.Size(),
			ModTime: fi.ModTime().Format(time.RFC3339),
		})
		return nil
	})
	if walkErr != nil {
		return listing, walkErr
	}
	listing.Scanned = scanned
	sort.Slice(all, func(i, j int) bool {
		if all[i].ModTime != all[j].ModTime {
			return all[i].ModTime > all[j].ModTime
		}
		return all[i].Path < all[j].Path
	})
	if len(all) > limit {
		all = all[:limit]
		listing.Truncated = true
	}
	listing.Files = all
	listing.Count = len(all)
	return listing, nil
}
