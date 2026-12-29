package server

import (
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"

	"github.com/BBD-YZZ/disposition/db"
)

// recordOrchestrationEvidenceFiles 扫描某个编排子会话（计划步骤 / 协作子角色）的工作目录，
// 把真实落盘文件写入持久化证据清单；失败只记日志，不影响主流程。
func (s *Server) recordOrchestrationEvidenceFiles(convID int64, sourceType, sourceRef, sessionDirName string) {
	if s == nil || s.m == nil || s.m.pg == nil || s.m.dir == "" || convID <= 0 || sessionDirName == "" {
		return
	}
	root := filepath.Join(s.m.dir, "sessions", sessionDirName)
	info, err := os.Stat(root)
	if err != nil || !info.IsDir() {
		return
	}
	taskID, _, _, _ := s.boundTaskForConversation(convID)
	const maxFiles = 50
	count := 0
	err = filepath.WalkDir(root, func(path string, d os.DirEntry, walkErr error) error {
		if walkErr != nil || d == nil {
			return nil
		}
		if d.IsDir() {
			if d.Name() == "uploads" || d.Name() == "cmd-output" || strings.HasPrefix(d.Name(), ".") {
				return filepath.SkipDir
			}
			return nil
		}
		if count >= maxFiles {
			return filepath.SkipAll
		}
		rel, rerr := filepath.Rel(root, path)
		if rerr != nil || strings.HasPrefix(rel, "..") {
			return nil
		}
		fi, ferr := d.Info()
		if ferr != nil {
			return nil
		}
		relPath := filepath.ToSlash(filepath.Join("sessions", sessionDirName, rel))
		if err := s.m.pg.AddOrchestrationEvidence(db.OrchestrationEvidence{
			ConversationID: convID, TaskID: taskID, SourceType: sourceType,
			SourceRef: sourceRef, FilePath: relPath, SizeBytes: fi.Size(),
		}); err != nil {
			log.Printf("[conv %d] 登记证据文件失败 %s: %v", convID, relPath, err)
			return nil
		}
		count++
		return nil
	})
	if err != nil {
		log.Printf("[conv %d] 扫描证据目录失败 %s: %v", convID, root, err)
	}
}

// orchestrationEvidenceIndex 把已登记证据清单渲染成给汇总/复盘器引用的文本。
func (s *Server) orchestrationEvidenceIndex(convID int64) string {
	if s == nil || s.m == nil || s.m.pg == nil || convID <= 0 {
		return ""
	}
	list, err := s.m.pg.ListOrchestrationEvidence(convID)
	if err != nil || len(list) == 0 {
		return ""
	}
	var b strings.Builder
	for _, e := range list {
		fmt.Fprintf(&b, "- [%s %s] %s（%d 字节）\n", e.SourceType, e.SourceRef, e.FilePath, e.SizeBytes)
	}
	return b.String()
}
