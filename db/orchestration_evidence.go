package db

import "time"

// OrchestrationEvidence 是编排任务持久化的证据清单（步骤/子角色工作目录里落盘的真实文件）。
// 汇总与 Finalization Gate 用它核对“是否有可引用的真实证据”，不依赖重新扫目录。
type OrchestrationEvidence struct {
	ID             int64     `json:"id"`
	ConversationID int64     `json:"conversation_id"`
	TaskID         int64     `json:"task_id,omitempty"`
	SourceType     string    `json:"source_type"` // plan_step | subagent | direct
	SourceRef      string    `json:"source_ref"`  // 步骤号或角色#序号
	FilePath       string    `json:"file_path"`
	SizeBytes      int64     `json:"size_bytes"`
	CreatedAt      time.Time `json:"created_at"`
}

// AddOrchestrationEvidence 登记一条证据文件（同来源同路径幂等更新大小）。
// 重复登记刷新 created_at：Finalization Gate 按本轮/本计划时间边界判断证据是否新鲜，
// 同一路径在新一轮重新落盘时不能被旧 created_at 误判为历史证据。
func (d *DB) AddOrchestrationEvidence(e OrchestrationEvidence) error {
	_, err := d.Exec(`
INSERT INTO orchestration_evidence(conversation_id, task_id, source_type, source_ref, file_path, size_bytes)
VALUES ($1, NULLIF($2,0), $3, $4, $5, $6)
ON CONFLICT (conversation_id, source_type, source_ref, file_path)
DO UPDATE SET size_bytes=EXCLUDED.size_bytes, task_id=COALESCE(EXCLUDED.task_id, orchestration_evidence.task_id),
              created_at=now()`,
		e.ConversationID, e.TaskID, e.SourceType, e.SourceRef, e.FilePath, e.SizeBytes)
	return err
}

// ListOrchestrationEvidence 读取会话的证据清单（按来源与路径排序）。
func (d *DB) ListOrchestrationEvidence(convID int64) ([]OrchestrationEvidence, error) {
	rows, err := d.Query(`
SELECT id, conversation_id, COALESCE(task_id,0), source_type, source_ref, file_path, size_bytes, created_at
FROM orchestration_evidence WHERE conversation_id=$1 ORDER BY source_type, source_ref, file_path`, convID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []OrchestrationEvidence{}
	for rows.Next() {
		var e OrchestrationEvidence
		if err := rows.Scan(&e.ID, &e.ConversationID, &e.TaskID, &e.SourceType, &e.SourceRef, &e.FilePath, &e.SizeBytes, &e.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// CountOrchestrationEvidence 返回会话已登记的证据文件数量。
func (d *DB) CountOrchestrationEvidence(convID int64) (int, error) {
	var n int
	err := d.QueryRow(`SELECT count(*) FROM orchestration_evidence WHERE conversation_id=$1`, convID).Scan(&n)
	return n, err
}
