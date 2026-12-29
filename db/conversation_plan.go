package db

import (
	"database/sql"
	"time"
)

// ConversationPlan 是一个会话的「计划执行」编排结果：目标 + 有序步骤。
// 一个会话同时只保留一份计划（重新规划会覆盖旧计划），便于 UI 直接读取当前状态。
type ConversationPlan struct {
	ID             int64                  `json:"id"`
	ConversationID int64                  `json:"conversation_id"`
	Goal           string                 `json:"goal"`
	Status         string                 `json:"status"` // running | completed | failed | stopped
	Error          string                 `json:"error,omitempty"`
	Iterations     int                    `json:"iterations"`
	MaxIterations  int                    `json:"max_iterations"`
	CreatedAt      time.Time              `json:"created_at"`
	UpdatedAt      time.Time              `json:"updated_at"`
	Steps          []ConversationPlanStep `json:"steps"`
}

// ConversationPlanStep 是一步可独立执行的子任务。
type ConversationPlanStep struct {
	ID         int64      `json:"id"`
	PlanID     int64      `json:"plan_id"`
	Idx        int        `json:"idx"`
	Title      string     `json:"title"`
	Task       string     `json:"task"`
	Status     string     `json:"status"` // pending | running | completed | failed | skipped | blocked | interrupted
	Result     string     `json:"result,omitempty"`
	Error      string     `json:"error,omitempty"`
	StartedAt  *time.Time `json:"started_at,omitempty"`
	FinishedAt *time.Time `json:"finished_at,omitempty"`
}

// PlanStepInput 是规划器产出的一步（落库前）。
type PlanStepInput struct {
	Title string
	Task  string
}

// ReplacePlan 用新计划覆盖该会话的旧计划（含步骤），返回落库后的完整计划。
func (d *DB) ReplacePlan(convID int64, goal string, steps []PlanStepInput) (*ConversationPlan, error) {
	tx, err := d.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`DELETE FROM conversation_plans WHERE conversation_id=$1`, convID); err != nil {
		return nil, err
	}
	var planID int64
	if err := tx.QueryRow(`
INSERT INTO conversation_plans(conversation_id, goal, status) VALUES ($1, $2, 'running')
RETURNING id`, convID, goal).Scan(&planID); err != nil {
		return nil, err
	}
	for i, st := range steps {
		if _, err := tx.Exec(`
INSERT INTO conversation_plan_steps(plan_id, idx, title, task, status) VALUES ($1, $2, $3, $4, 'pending')`,
			planID, i+1, st.Title, st.Task); err != nil {
			return nil, err
		}
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return d.GetPlan(convID)
}

// GetPlan 读取会话当前计划（含步骤）。没有计划时返回 (nil, nil)。
func (d *DB) GetPlan(convID int64) (*ConversationPlan, error) {
	var p ConversationPlan
	var errText sql.NullString
	err := d.QueryRow(`
SELECT id, conversation_id, goal, status, error, created_at, updated_at
FROM conversation_plans WHERE conversation_id=$1`, convID).
		Scan(&p.ID, &p.ConversationID, &p.Goal, &p.Status, &errText, &p.CreatedAt, &p.UpdatedAt)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	p.Error = errText.String
	rows, err := d.Query(`
SELECT id, plan_id, idx, title, task, status, result, error, started_at, finished_at
FROM conversation_plan_steps WHERE plan_id=$1 ORDER BY idx`, p.ID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	p.Steps = []ConversationPlanStep{}
	for rows.Next() {
		var st ConversationPlanStep
		var result, stErr sql.NullString
		var started, finished sql.NullTime
		if err := rows.Scan(&st.ID, &st.PlanID, &st.Idx, &st.Title, &st.Task, &st.Status, &result, &stErr, &started, &finished); err != nil {
			return nil, err
		}
		st.Result, st.Error = result.String, stErr.String
		if started.Valid {
			st.StartedAt = &started.Time
		}
		if finished.Valid {
			st.FinishedAt = &finished.Time
		}
		p.Steps = append(p.Steps, st)
	}
	return &p, rows.Err()
}

// SetPlanStatus 更新计划整体状态（running/completed/failed/stopped）。
func (d *DB) SetPlanStatus(planID int64, status, errText string) error {
	_, err := d.Exec(`UPDATE conversation_plans SET status=$2, error=NULLIF($3,''), updated_at=now() WHERE id=$1`,
		planID, status, errText)
	return err
}

// SetPlanMaxIterations 记录本次计划运行允许的重规划轮次上限（仅展示与恢复参考）。
func (d *DB) SetPlanMaxIterations(planID int64, maxIter int) error {
	_, err := d.Exec(`UPDATE conversation_plans SET max_iterations=$2, updated_at=now() WHERE id=$1`,
		planID, maxIter)
	return err
}

// IncrementPlanIteration 记录一次实际发生的复盘/重规划，返回累计次数。
func (d *DB) IncrementPlanIteration(planID int64) (int, error) {
	var n int
	err := d.QueryRow(`UPDATE conversation_plans SET iterations=iterations+1, updated_at=now() WHERE id=$1 RETURNING iterations`,
		planID).Scan(&n)
	return n, err
}

// ReplacePendingPlanSteps 保留已完成步骤，替换所有尚未完成的步骤。
// 新步骤从已完成步骤的最大 idx 之后开始编号，保证计划卡片的编号连续可读。
func (d *DB) ReplacePendingPlanSteps(planID int64, steps []PlanStepInput) error {
	tx, err := d.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`DELETE FROM conversation_plan_steps WHERE plan_id=$1 AND status <> 'completed'`, planID); err != nil {
		return err
	}
	var base int
	if err := tx.QueryRow(`SELECT COALESCE(MAX(idx), 0) FROM conversation_plan_steps WHERE plan_id=$1`, planID).Scan(&base); err != nil {
		return err
	}
	for i, st := range steps {
		if _, err := tx.Exec(`
INSERT INTO conversation_plan_steps(plan_id, idx, title, task, status) VALUES ($1, $2, $3, $4, 'pending')`,
			planID, base+i+1, st.Title, st.Task); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// SetPlanStepStatus 更新单步状态；running 时记录开始时间，终态记录结束时间。
func (d *DB) SetPlanStepStatus(stepID int64, status, result, errText string) error {
	_, err := d.Exec(`
UPDATE conversation_plan_steps SET
  status=$2,
  result=NULLIF($3,''),
  error=NULLIF($4,''),
  started_at=CASE WHEN $2='running' THEN now() ELSE started_at END,
  finished_at=CASE WHEN $2 IN ('completed','failed','skipped','blocked') THEN now() ELSE finished_at END
WHERE id=$1`, stepID, status, result, errText)
	return err
}

// DropPendingPlanSteps 删除尚未执行的 pending 步骤，保留已完成与 blocked 步骤（复盘提前收尾用）。
func (d *DB) DropPendingPlanSteps(planID int64) error {
	_, err := d.Exec(`DELETE FROM conversation_plan_steps WHERE plan_id=$1 AND status='pending'`, planID)
	return err
}

// MarkInterruptedOrchestration 在进程启动时把上次遗留的 running 编排状态标为 interrupted。
// 没有存活的 goroutine 拥有这些计划/子 Agent，留着 running 会让前端永远转圈、也不允许重跑。
// 同时关闭这些编排会话上仍为 pending 的人工审批：等待方已随进程消失，留着只会在审批页形成僵尸请求。
func (d *DB) MarkInterruptedOrchestration() (plans, steps, subagents, approvals int64, err error) {
	res, err := d.Exec(`UPDATE conversation_plans SET status='interrupted', error='服务重启，执行中断', updated_at=now() WHERE status='running'`)
	if err != nil {
		return 0, 0, 0, 0, err
	}
	plans, _ = res.RowsAffected()
	res, err = d.Exec(`UPDATE conversation_plan_steps SET status='interrupted', error='服务重启，执行中断', finished_at=now() WHERE status='running'`)
	if err != nil {
		return plans, 0, 0, 0, err
	}
	steps, _ = res.RowsAffected()
	res, err = d.Exec(`UPDATE conversation_subagents SET status='interrupted', error='服务重启，执行中断', finished_at=now() WHERE status='running'`)
	if err != nil {
		return plans, steps, 0, 0, err
	}
	subagents, _ = res.RowsAffected()
	res, err = d.Exec(`UPDATE intercept_pending
SET status='denied', decided_at=NOW(),
    audit=CASE WHEN audit IS NULL THEN NULL ELSE audit || '{"effective_action":"deny","decision_reason":"服务重启，编排中断，审批自动关闭","execution_status":"not_executed"}'::jsonb END
WHERE status='pending' AND conversation_id IN (
    SELECT conversation_id FROM conversation_plans WHERE status='interrupted'
    UNION
    SELECT conversation_id FROM conversation_subagents WHERE status='interrupted')`)
	if err != nil {
		return plans, steps, subagents, 0, err
	}
	approvals, _ = res.RowsAffected()
	return plans, steps, subagents, approvals, nil
}
