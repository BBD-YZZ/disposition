package db

import (
	"database/sql"
	"time"
)

// ConversationSubAgent 是一次「主管 → 内置子角色」派发的运行记录（mode=supervisor）。
type ConversationSubAgent struct {
	ID             int64      `json:"id"`
	ConversationID int64      `json:"conversation_id"`
	TurnSeq        int        `json:"turn_seq"`
	Role           string     `json:"role"`   // recon | verify | summary
	Task           string     `json:"task"`   // 派发给该角色的任务
	Status         string     `json:"status"` // running | completed | failed | stopped | interrupted
	Result         string     `json:"result,omitempty"`
	Error          string     `json:"error,omitempty"`
	StartedAt      time.Time  `json:"started_at"`
	FinishedAt     *time.Time `json:"finished_at,omitempty"`
}

// CreateSubAgent 记录一次派发（状态 running，turn_seq=0 兼容旧调用）。
func (d *DB) CreateSubAgent(convID int64, role, task string) (int64, error) {
	return d.CreateSubAgentTurn(convID, 0, role, task)
}

// CreateSubAgentTurn 记录一次派发并写入轮次号，供同轮续派/隔离与前端按轮展示使用。
func (d *DB) CreateSubAgentTurn(convID int64, turnSeq int, role, task string) (int64, error) {
	var id int64
	err := d.QueryRow(`
INSERT INTO conversation_subagents(conversation_id, turn_seq, role, task, status) VALUES ($1, $2, $3, $4, 'running')
RETURNING id`, convID, turnSeq, role, task).Scan(&id)
	return id, err
}

// FinishSubAgent 回填派发结果（completed/failed/stopped + 结果或错误）。
func (d *DB) FinishSubAgent(id int64, status, result, errText string) error {
	_, err := d.Exec(`
UPDATE conversation_subagents SET status=$2, result=NULLIF($3,''), error=NULLIF($4,''), finished_at=now()
WHERE id=$1`, id, status, result, errText)
	return err
}

// ListSubAgents 读取会话最近的派发记录（最多 limit 条，按时间正序返回）。
func (d *DB) ListSubAgents(convID int64, limit int) ([]ConversationSubAgent, error) {
	if limit <= 0 {
		limit = 50
	}
	rows, err := d.Query(`
SELECT id, conversation_id, turn_seq, role, task, status, result, error, started_at, finished_at
FROM (
  SELECT * FROM conversation_subagents WHERE conversation_id=$1 ORDER BY id DESC LIMIT $2
) t ORDER BY id`, convID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []ConversationSubAgent{}
	for rows.Next() {
		var a ConversationSubAgent
		var result, errText sql.NullString
		var finished sql.NullTime
		if err := rows.Scan(&a.ID, &a.ConversationID, &a.TurnSeq, &a.Role, &a.Task, &a.Status, &result, &errText, &a.StartedAt, &finished); err != nil {
			return nil, err
		}
		a.Result, a.Error = result.String, errText.String
		if finished.Valid {
			a.FinishedAt = &finished.Time
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// ListSubAgentsByTurn 读取某一轮（turn_seq）内的全部派发记录，按 id 升序，用于断点续派重建历史。
func (d *DB) ListSubAgentsByTurn(convID int64, turnSeq int) ([]ConversationSubAgent, error) {
	rows, err := d.Query(`
SELECT id, conversation_id, turn_seq, role, task, status, result, error, started_at, finished_at
FROM conversation_subagents WHERE conversation_id=$1 AND turn_seq=$2 ORDER BY id`, convID, turnSeq)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []ConversationSubAgent{}
	for rows.Next() {
		var a ConversationSubAgent
		var result, errText sql.NullString
		var finished sql.NullTime
		if err := rows.Scan(&a.ID, &a.ConversationID, &a.TurnSeq, &a.Role, &a.Task, &a.Status, &result, &errText, &a.StartedAt, &finished); err != nil {
			return nil, err
		}
		a.Result, a.Error = result.String, errText.String
		if finished.Valid {
			a.FinishedAt = &finished.Time
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// NextSubAgentTurnSeq 分配该会话的下一个派发轮次号（从 1 开始）。
func (d *DB) NextSubAgentTurnSeq(convID int64) (int, error) {
	var n int
	err := d.QueryRow(`SELECT COALESCE(MAX(turn_seq), 0) + 1 FROM conversation_subagents WHERE conversation_id=$1`, convID).Scan(&n)
	return n, err
}

// LatestSubAgentTurnSeq 返回最近一次有派发记录的轮次号；没有记录返回 0。
func (d *DB) LatestSubAgentTurnSeq(convID int64) (int, error) {
	var n int
	err := d.QueryRow(`SELECT COALESCE(MAX(turn_seq), 0) FROM conversation_subagents WHERE conversation_id=$1`, convID).Scan(&n)
	return n, err
}

// StopRunningSubAgents 在续派前把该轮遗留的 running 记录收口为 stopped，避免历史里永久悬挂。
func (d *DB) StopRunningSubAgents(convID int64, turnSeq int) error {
	_, err := d.Exec(`
UPDATE conversation_subagents SET status='stopped', error=COALESCE(NULLIF(error,''), '续派前结束遗留运行'), finished_at=now()
WHERE conversation_id=$1 AND turn_seq=$2 AND status='running'`, convID, turnSeq)
	return err
}
