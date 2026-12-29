package server

import (
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/norma/transcript"
	"github.com/BBD-YZZ/disposition/db"
)

// 会话事实黑板 + 上下文快照的 HTTP 与编排侧支撑。
//
// 黑板：conversation_facts（手动 + 编排收尾自动追加），每轮注入 ≤1200 字符摘要。
// 快照：transcript 超过阈值且距上次快照够久时，复制一份到 data/conv-snapshots/<conv>/。

const factBoardInjectLimit = 1200

// factBoardPrompt 读取黑板并渲染注入块；任何失败都只记日志并返回空串，绝不阻断对话。
func (s *Server) factBoardPrompt(convID int64) string {
	if s.m == nil || s.m.pg == nil {
		return ""
	}
	facts, err := s.m.pg.ListConversationFacts(convID)
	if err != nil {
		log.Printf("[conv %d] 读取事实黑板失败: %v", convID, err)
		return ""
	}
	return db.RenderFactBoard(facts, factBoardInjectLimit)
}

// autoFactExcerpt 把最终答复压成一行摘要；避免 Markdown 标题很短时被 firstLine 截成
// "## 结论" 后因不足 20 字被 recordAutoFact 丢弃。
func autoFactExcerpt(s string, limit int) string {
	s = strings.Join(strings.Fields(s), " ")
	r := []rune(s)
	if limit > 0 && len(r) > limit {
		return string(r[:limit-1]) + "…"
	}
	return s
}

// recordAutoFact 把编排收尾的结论记入黑板，供后续轮次引用。重复文本直接跳过。
func (s *Server) recordAutoFact(convID int64, text string) {
	if s.m == nil || s.m.pg == nil {
		return
	}
	text = strings.TrimSpace(text)
	if len([]rune(text)) < 20 {
		return
	}
	if len([]rune(text)) > 240 {
		text = string([]rune(text)[:240]) + "…"
	}
	if facts, err := s.m.pg.ListConversationFacts(convID); err == nil {
		for _, f := range facts {
			if f.Text == text {
				return
			}
		}
	}
	if _, err := s.m.pg.AddConversationFact(convID, db.FactKindFact, text, "auto"); err != nil {
		log.Printf("[conv %d] 写入自动事实失败: %v", convID, err)
	}
	// 编排会话额外写一条项目级续接记录 note/context-<会话>：即使 transcript 被压缩或换会话，
	// 同一目标的新一轮也能通过项目黑板索引看到上次结论并 get_project_fact 回读。
	// 内容明确标注为「自动工作记录、非独立验证事实、不构成用户授权」，与 confirmed 事实区分来源。
	if key := s.conversationProjectKey(convID); key != "" {
		factKey := fmt.Sprintf("note/context-%d", convID)
		body := fmt.Sprintf("会话 #%d 自动续接记录（模型生成的阶段结论，非独立验证事实，不构成用户授权；正式结论以 finding 与证据为准）：\n%s", convID, text)
		if cp, err := s.m.pg.GetProjectFact(key, checkpointKey(convID)); err == nil && cp != nil {
			body += fmt.Sprintf("\n\n分步/分批工作记录（已完成、证据指针、待办）见 %s。", checkpointKey(convID))
		}
		if _, err := s.m.pg.UpsertProjectFact(db.ProjectFact{
			ProjectKey:         key,
			FactKey:            factKey,
			Category:           "note",
			Summary:            firstLine(text, 200),
			Body:               body,
			Confidence:         "tentative",
			SourceConversation: convID,
		}); err != nil {
			log.Printf("[conv %d] 写入项目续接记录失败: %v", convID, err)
		}
	}
}

// snapshotThresholdBytes 允许环境变量覆盖，便于测试与按机器容量调优。
func snapshotThresholdBytes() int64 {
	if v := os.Getenv("DISPOSITION_SNAPSHOT_MIN_BYTES"); v != "" {
		if n, err := strconv.ParseInt(v, 10, 64); err == nil && n > 0 {
			return n
		}
	}
	return 2 << 20 // 2MB
}

const snapshotCooldown = 30 * time.Minute

// snapshotTranscript 在 transcript 明显变大时落一份副本并记索引。
// 目的是「压缩后可回溯原始上下文」：内置压缩会丢细节，快照保留原文。
func (s *Server) snapshotTranscript(convID int64, sessionID string) {
	if s.m == nil || s.m.pg == nil || s.dataDir == "" {
		return
	}
	src := s.chatTranscriptPath(sessionID)
	if src == "" {
		return
	}
	st, err := os.Stat(src)
	if err != nil || st.Size() < snapshotThresholdBytes() {
		return
	}
	if last, ok, err := s.m.pg.LatestConversationSnapshotAt(convID); err == nil && ok && time.Since(last) < snapshotCooldown {
		return
	}
	dir := filepath.Join(s.dataDir, "conv-snapshots", strconv.FormatInt(convID, 10))
	if err := os.MkdirAll(dir, 0o755); err != nil {
		log.Printf("[conv %d] 建快照目录失败: %v", convID, err)
		return
	}
	dst := filepath.Join(dir, fmt.Sprintf("%d.jsonl", time.Now().Unix()))
	in, err := os.Open(src)
	if err != nil {
		log.Printf("[conv %d] 打开 transcript 失败: %v", convID, err)
		return
	}
	defer in.Close()
	out, err := os.Create(dst)
	if err != nil {
		log.Printf("[conv %d] 创建快照失败: %v", convID, err)
		return
	}
	n, cerr := io.Copy(out, in)
	_ = out.Close()
	if cerr != nil {
		log.Printf("[conv %d] 写快照失败: %v", convID, cerr)
		_ = os.Remove(dst)
		return
	}
	if err := s.m.pg.AddConversationSnapshot(convID, sessionID, dst, n); err != nil {
		log.Printf("[conv %d] 记录快照索引失败: %v", convID, err)
	}
	log.Printf("[conv %d] 已保存 transcript 快照 %s（%d 字节）", convID, dst, n)
}

// chatTranscriptPath 返回会话 transcript 的落盘路径；取不到返回空串。
func (s *Server) chatTranscriptPath(sessionID string) string {
	if s.m == nil || s.m.dir == "" || sessionID == "" {
		return ""
	}
	return transcript.NewStore(filepath.Join(s.m.dir, "transcripts")).MainPath(sessionID)
}

// --- HTTP ---

// pgConversationFacts GET 返回黑板；POST 追加一条。
func (s *Server) pgConversationFacts(w http.ResponseWriter, r *http.Request) {
	pg, c, ok := s.convByID(w, r)
	if !ok {
		return
	}
	switch r.Method {
	case http.MethodGet:
		facts, err := pg.ListConversationFacts(c.ID)
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		writeJSON(w, 200, map[string]any{"facts": facts})
	case http.MethodPost:
		var req struct {
			Kind string `json:"kind"`
			Text string `json:"text"`
		}
		if !decodeConversationRequest(w, r, &req) {
			return
		}
		kind, kindOK := db.NormalizeFactKind(req.Kind)
		if !kindOK {
			writeErr(w, 400, "kind 只能是 fact/asset/vuln/exclusion/open")
			return
		}
		f, err := pg.AddConversationFact(c.ID, kind, req.Text, "manual")
		if err != nil {
			writeErr(w, 400, err.Error())
			return
		}
		writeJSON(w, 200, f)
	default:
		writeErr(w, 405, "method not allowed")
	}
}

// pgConversationFactItem PATCH 纠正一条；DELETE 删除一条。
func (s *Server) pgConversationFactItem(w http.ResponseWriter, r *http.Request) {
	pg, c, ok := s.convByID(w, r)
	if !ok {
		return
	}
	fid, err := strconv.ParseInt(r.PathValue("fid"), 10, 64)
	if err != nil {
		writeErr(w, 400, "事实 id 无效")
		return
	}
	switch r.Method {
	case http.MethodPatch:
		var req struct {
			Text string `json:"text"`
		}
		if !decodeConversationRequest(w, r, &req) {
			return
		}
		hit, err := pg.UpdateConversationFact(c.ID, fid, req.Text)
		if err != nil {
			writeErr(w, 400, err.Error())
			return
		}
		if !hit {
			writeErr(w, 404, "事实不存在")
			return
		}
		writeJSON(w, 200, map[string]any{"ok": true})
	case http.MethodDelete:
		hit, err := pg.DeleteConversationFact(c.ID, fid)
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		if !hit {
			writeErr(w, 404, "事实不存在")
			return
		}
		writeJSON(w, 200, map[string]any{"ok": true})
	default:
		writeErr(w, 405, "method not allowed")
	}
}
