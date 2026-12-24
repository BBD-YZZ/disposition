package server

import (
	"database/sql"
	"net/http"
	"strconv"
	"strings"
)

// 会话 ↔ 任务绑定：会话侧的大屏按这里的绑定关系决定展示哪个任务。
// 一个会话最多绑定一个任务，同一任务也只归属一个会话（绑定新任务会解绑旧任务）。

// getConversationTask 返回会话当前绑定的任务 id（优先运行中的任务）。
func (s *Server) getConversationTask(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	convID, ok := pathInt(r, "id")
	if !ok || convID <= 0 {
		writeErr(w, http.StatusBadRequest, "会话 id 无效")
		return
	}
	var taskID int64
	err := pg.QueryRow(`
SELECT id FROM tasks
WHERE conversation_id=$1 AND deleted_at IS NULL
ORDER BY (status='running') DESC, id DESC
LIMIT 1`, convID).Scan(&taskID)
	if err == sql.ErrNoRows {
		writeJSON(w, http.StatusOK, map[string]any{"task_id": nil})
		return
	}
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"task_id": i64s(taskID)})
}

// setConversationTask 设置或清除会话绑定的任务。
// 请求体：{"task_id":"12"} 绑定；{"task_id":null} 或 {"task_id":""} 解绑。
func (s *Server) setConversationTask(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	convID, ok := pathInt(r, "id")
	if !ok || convID <= 0 {
		writeErr(w, http.StatusBadRequest, "会话 id 无效")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4<<10)
	var req struct {
		TaskID *string `json:"task_id"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "bad json: "+err.Error())
		return
	}
	var exists int64
	if err := pg.QueryRow(`SELECT id FROM conversations WHERE id=$1`, convID).Scan(&exists); err != nil {
		if err == sql.ErrNoRows {
			writeErr(w, http.StatusNotFound, "会话不存在")
			return
		}
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}

	raw := ""
	if req.TaskID != nil {
		raw = strings.TrimSpace(*req.TaskID)
	}
	if raw == "" {
		if _, err := pg.Exec(`UPDATE tasks SET conversation_id=NULL WHERE conversation_id=$1`, convID); err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"task_id": nil})
		return
	}
	taskID, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || taskID <= 0 {
		writeErr(w, http.StatusBadRequest, "任务 id 无效")
		return
	}
	tx, err := pg.Begin()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	defer tx.Rollback()
	// 同一会话只保留一个任务：先解绑该会话下的其他任务。
	if _, err := tx.Exec(`UPDATE tasks SET conversation_id=NULL WHERE conversation_id=$1 AND id<>$2`, convID, taskID); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	res, err := tx.Exec(`UPDATE tasks SET conversation_id=$1 WHERE id=$2 AND deleted_at IS NULL`, convID, taskID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if affected, _ := res.RowsAffected(); affected == 0 {
		writeErr(w, http.StatusNotFound, "任务不存在")
		return
	}
	if err := tx.Commit(); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"task_id": i64s(taskID), "conversation_id": i64s(convID)})
}
