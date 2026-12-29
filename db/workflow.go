package db

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

// 工作流（固定剧本）持久化：workflows 存节点图定义，workflow_runs 存每次运行的状态、
// 变量输出、节点结果与待人工审批（HITL）信息。节点引擎在 workflow/ 包。

// Workflow 是一条工作流定义（含最近一次运行摘要，供列表页展示）。
type Workflow struct {
	ID               int64           `json:"id"`
	Name             string          `json:"name"`
	Description      string          `json:"description"`
	Enabled          bool            `json:"enabled"`
	Version          int             `json:"version"`
	Graph            json.RawMessage `json:"graph"`
	CreatedAt        time.Time       `json:"created_at"`
	UpdatedAt        time.Time       `json:"updated_at"`
	LastRunID        string          `json:"last_run_id,omitempty"`
	LastRunStatus    string          `json:"last_run_status,omitempty"`
	LastRunStartedAt *time.Time      `json:"last_run_started_at,omitempty"`
}

// WorkflowRun 是一次工作流运行记录。
type WorkflowRun struct {
	ID              string          `json:"id"`
	WorkflowID      int64           `json:"workflow_id"`
	WorkflowVersion int             `json:"workflow_version"`
	WorkflowName    string          `json:"workflow_name,omitempty"`
	Status          string          `json:"status"`
	Inputs          json.RawMessage `json:"inputs"`
	Outputs         json.RawMessage `json:"outputs"`
	NodeRuns        json.RawMessage `json:"node_runs"`
	Metrics         json.RawMessage `json:"metrics,omitempty"`
	PendingHitl     json.RawMessage `json:"pending_hitl,omitempty"`
	Error           string          `json:"error"`
	StartedAt       time.Time       `json:"started_at"`
	FinishedAt      *time.Time      `json:"finished_at,omitempty"`
}

const workflowSelectCols = `w.id, w.name, w.description, w.enabled, w.version, w.graph, w.created_at, w.updated_at,
	COALESCE(r.id, ''), COALESCE(r.status, ''), r.started_at`

const workflowFromWithLastRun = `FROM workflows w
	LEFT JOIN LATERAL (
		SELECT id, status, started_at FROM workflow_runs WHERE workflow_id=w.id ORDER BY started_at DESC LIMIT 1
	) r ON true`

func scanWorkflow(row interface{ Scan(...any) error }) (*Workflow, error) {
	var w Workflow
	if err := row.Scan(&w.ID, &w.Name, &w.Description, &w.Enabled, &w.Version, &w.Graph,
		&w.CreatedAt, &w.UpdatedAt, &w.LastRunID, &w.LastRunStatus, &w.LastRunStartedAt); err != nil {
		return nil, err
	}
	return &w, nil
}

// ListWorkflows 返回全部工作流（最近更新在前），附带最近一次运行摘要。
func (d *DB) ListWorkflows() ([]Workflow, error) {
	rows, err := d.Query(`SELECT ` + workflowSelectCols + ` ` + workflowFromWithLastRun + ` ORDER BY w.updated_at DESC, w.id DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Workflow
	for rows.Next() {
		w, err := scanWorkflow(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *w)
	}
	return out, rows.Err()
}

// GetWorkflow 读取单个工作流定义（不存在返回 nil, nil）。
func (d *DB) GetWorkflow(id int64) (*Workflow, error) {
	row := d.QueryRow(`SELECT `+workflowSelectCols+` `+workflowFromWithLastRun+` WHERE w.id=$1`, id)
	w, err := scanWorkflow(row)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, nil
		}
		return nil, err
	}
	return w, nil
}

// CreateWorkflow 新建工作流（版本 1）。
func (d *DB) CreateWorkflow(name, description string, enabled bool, graph []byte) (*Workflow, error) {
	row := d.QueryRow(`
INSERT INTO workflows(name, description, enabled, version, graph)
VALUES ($1, $2, $3, 1, $4)
RETURNING id`, name, description, enabled, jsonParam(graph, `{"nodes":[],"edges":[]}`))
	var id int64
	if err := row.Scan(&id); err != nil {
		return nil, err
	}
	return d.GetWorkflow(id)
}

// UpdateWorkflow 更新定义并把版本号 +1（运行记录据此区分图版本）。
func (d *DB) UpdateWorkflow(id int64, name, description string, enabled bool, graph []byte) (*Workflow, error) {
	res, err := d.Exec(`
UPDATE workflows SET name=$2, description=$3, enabled=$4, graph=$5, version=version+1, updated_at=now()
WHERE id=$1`, id, name, description, enabled, jsonParam(graph, `{"nodes":[],"edges":[]}`))
	if err != nil {
		return nil, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return nil, nil
	}
	return d.GetWorkflow(id)
}

// SetWorkflowEnabled 启停工作流。
func (d *DB) SetWorkflowEnabled(id int64, enabled bool) error {
	_, err := d.Exec(`UPDATE workflows SET enabled=$2, updated_at=now() WHERE id=$1`, id, enabled)
	return err
}

// DeleteWorkflow 删除工作流（运行记录随外键级联删除）。
func (d *DB) DeleteWorkflow(id int64) (bool, error) {
	res, err := d.Exec(`DELETE FROM workflows WHERE id=$1`, id)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

// jsonParam 把可能为空的 JSON 字节替换为兜底值（避免把空串写入 JSONB 报错）。
func jsonParam(raw []byte, fallback string) []byte {
	if len(raw) == 0 {
		return []byte(fallback)
	}
	return raw
}

// CreateWorkflowRun 新建一次运行记录（初始状态 running）。
func (d *DB) CreateWorkflowRun(run *WorkflowRun) error {
	_, err := d.Exec(`
INSERT INTO workflow_runs(id, workflow_id, workflow_version, status, inputs, outputs, node_runs, error)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`,
		run.ID, run.WorkflowID, run.WorkflowVersion, run.Status,
		jsonParam(run.Inputs, `{}`), jsonParam(run.Outputs, `{}`), jsonParam(run.NodeRuns, `[]`), run.Error)
	return err
}

// UpdateWorkflowRunProgress 更新运行中的节点结果与输出变量（不改状态）。
func (d *DB) UpdateWorkflowRunProgress(id string, nodeRuns, outputs []byte) error {
	_, err := d.Exec(`UPDATE workflow_runs SET node_runs=$2, outputs=$3 WHERE id=$1 AND status IN ('running','awaiting_hitl')`,
		id, jsonParam(nodeRuns, `[]`), jsonParam(outputs, `{}`))
	return err
}

// SetWorkflowRunHitl 标记运行停在 HITL 节点等待人工审批。
func (d *DB) SetWorkflowRunHitl(id string, pending []byte) error {
	_, err := d.Exec(`UPDATE workflow_runs SET status='awaiting_hitl', pending_hitl=$2 WHERE id=$1`, id, jsonParam(pending, `{}`))
	return err
}

// ClearWorkflowRunHitl 人工已决策，运行恢复 running 并清掉待审批标记。
func (d *DB) ClearWorkflowRunHitl(id string) error {
	_, err := d.Exec(`UPDATE workflow_runs SET status='running', pending_hitl=NULL WHERE id=$1`, id)
	return err
}

// FinishWorkflowRun 写入运行终态（completed/failed/rejected/cancelled/interrupted）。
func (d *DB) FinishWorkflowRun(id, status string, outputs, nodeRuns, metrics []byte, errText string) error {
	_, err := d.Exec(`
UPDATE workflow_runs SET status=$2, outputs=$3, node_runs=$4, metrics=$5, error=$6, pending_hitl=NULL, finished_at=now()
WHERE id=$1`, id, status, jsonParam(outputs, `{}`), jsonParam(nodeRuns, `[]`), jsonParam(metrics, `{}`), errText)
	return err
}

const workflowRunCols = `r.id, r.workflow_id, r.workflow_version, COALESCE(w.name, ''), r.status, r.inputs, r.outputs,
	r.node_runs, COALESCE(r.metrics, '{}'::jsonb), COALESCE(r.pending_hitl, 'null'::jsonb), r.error, r.started_at, r.finished_at`

const workflowRunFrom = `FROM workflow_runs r LEFT JOIN workflows w ON w.id = r.workflow_id`

func scanWorkflowRun(row interface{ Scan(...any) error }) (*WorkflowRun, error) {
	var r WorkflowRun
	if err := row.Scan(&r.ID, &r.WorkflowID, &r.WorkflowVersion, &r.WorkflowName, &r.Status, &r.Inputs, &r.Outputs,
		&r.NodeRuns, &r.Metrics, &r.PendingHitl, &r.Error, &r.StartedAt, &r.FinishedAt); err != nil {
		return nil, err
	}
	return &r, nil
}

// GetWorkflowRun 读取单次运行记录（不存在返回 nil, nil）。
func (d *DB) GetWorkflowRun(id string) (*WorkflowRun, error) {
	row := d.QueryRow(`SELECT `+workflowRunCols+` `+workflowRunFrom+` WHERE r.id=$1`, id)
	r, err := scanWorkflowRun(row)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, nil
		}
		return nil, err
	}
	return r, nil
}

// ListWorkflowRuns 返回某工作流最近的运行记录（新的在前）。
func (d *DB) ListWorkflowRuns(workflowID int64, limit int) ([]WorkflowRun, error) {
	if limit <= 0 || limit > 100 {
		limit = 20
	}
	rows, err := d.Query(`SELECT `+workflowRunCols+` `+workflowRunFrom+` WHERE r.workflow_id=$1 ORDER BY r.started_at DESC LIMIT $2`, workflowID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []WorkflowRun
	for rows.Next() {
		r, err := scanWorkflowRun(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *r)
	}
	return out, rows.Err()
}

// MarkInterruptedWorkflowRuns 启动时把上次进程遗留的 running/awaiting_hitl 运行标为 interrupted，
// 避免前端永远转圈；等待中的审批随进程消失，运行视为中断。
// 同步关闭这些运行登记在全局审批中心的 pending 记录，避免审批页残留僵尸请求。
func (d *DB) MarkInterruptedWorkflowRuns() (int64, error) {
	tx, err := d.Begin()
	if err != nil {
		return 0, err
	}
	defer tx.Rollback() //nolint:errcheck
	if _, err := tx.Exec(`
UPDATE intercept_pending SET status='denied', decided_at=NOW(),
    audit=CASE WHEN audit IS NULL THEN NULL ELSE audit || '{"effective_action":"deny","decision_reason":"服务重启，工作流运行中断，审批自动关闭","execution_status":"not_executed"}'::jsonb END
WHERE status='pending' AND workflow_run_id IN (
    SELECT id FROM workflow_runs WHERE status IN ('running','awaiting_hitl'))`); err != nil {
		return 0, err
	}
	res, err := tx.Exec(`
UPDATE workflow_runs SET status='interrupted', error='服务重启，执行中断', pending_hitl=NULL, finished_at=now()
WHERE status IN ('running','awaiting_hitl')`)
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return n, nil
}

// HasActiveWorkflowRun 报告工作流是否存在运行中或等待人工审批的任务（触发器据此避免重复触发堆积）。
func (d *DB) HasActiveWorkflowRun(workflowID int64) (bool, error) {
	var exists bool
	err := d.QueryRow(`
SELECT EXISTS(SELECT 1 FROM workflow_runs WHERE workflow_id=$1 AND status IN ('running','awaiting_hitl'))`, workflowID).Scan(&exists)
	return exists, err
}

// CreateWorkflowHitlPending 在工作流 HITL 节点等待时向全局审批中心（intercept_pending）登记一条待审批记录。
// tool_name 固定为 workflow_hitl，workflow_run_id 记录来源运行，便于审批页区分与运行中断时自动关闭。
func (d *DB) CreateWorkflowHitlPending(runID string, workflowID int64, workflowName, nodeID, nodeLabel, prompt, reviewer string) (int64, error) {
	input := map[string]any{
		"workflow_id":   workflowID,
		"workflow_name": workflowName,
		"run_id":        runID,
		"node_id":       nodeID,
		"node_label":    nodeLabel,
		"prompt":        prompt,
		"reviewer":      reviewer,
	}
	rawInput, err := json.Marshal(input)
	if err != nil {
		return 0, err
	}
	safeInput, err := interceptJSONBSafe(rawInput)
	if err != nil {
		return 0, fmt.Errorf("encode workflow hitl input: %w", err)
	}
	reason := fmt.Sprintf("工作流「%s」节点「%s」等待人工审批", workflowName, nodeLabel)
	auditRaw, err := json.Marshal(&InterceptAudit{
		InitialAction:   "ask",
		InitialReason:   reason,
		ExecutionStatus: "not_started",
		CapturedAt:      time.Now().UTC(),
	})
	if err != nil {
		return 0, err
	}
	agentName := "工作流·" + workflowName
	if r := []rune(agentName); len(r) > 80 {
		agentName = string(r[:80])
	}
	var id int64
	err = d.QueryRow(`
INSERT INTO intercept_pending(rule_id, conversation_id, task_id, agent_name, tool_name, tool_input, reason, decision_source, audit, workflow_run_id)
VALUES (NULL, NULL, NULL, $1, 'workflow_hitl', $2, $3, 'unknown', $4, $5) RETURNING id`,
		agentName, safeInput, reason, string(auditRaw), runID).Scan(&id)
	return id, err
}

// ---------- 工作流触发器 ----------

// WorkflowTrigger 绑定到工作流的定时 / 事件触发器。
type WorkflowTrigger struct {
	ID                int64      `json:"id"`
	WorkflowID        int64      `json:"workflow_id"`
	Enabled           bool       `json:"enabled"`
	IntervalSec       int        `json:"interval_sec"`
	IntervalMessage   string     `json:"interval_message"`
	OnFinding         bool       `json:"on_finding"`
	FindingMessage    string     `json:"finding_message"`
	OnTaskCreate      bool       `json:"on_task_create"`
	TaskCreateMessage string     `json:"task_create_message"`
	LastFire          *time.Time `json:"last_fire,omitempty"`
	CreatedAt         time.Time  `json:"created_at"`
	UpdatedAt         time.Time  `json:"updated_at"`
}

const workflowTriggerCols = `id, workflow_id, enabled, interval_sec, interval_message, on_finding, finding_message,
	on_task_create, task_create_message, last_fire, created_at, updated_at`

func scanWorkflowTrigger(row interface{ Scan(...any) error }) (*WorkflowTrigger, error) {
	var t WorkflowTrigger
	if err := row.Scan(&t.ID, &t.WorkflowID, &t.Enabled, &t.IntervalSec, &t.IntervalMessage,
		&t.OnFinding, &t.FindingMessage, &t.OnTaskCreate, &t.TaskCreateMessage,
		&t.LastFire, &t.CreatedAt, &t.UpdatedAt); err != nil {
		return nil, err
	}
	return &t, nil
}

// ListWorkflowTriggers 返回某工作流的全部触发器。
func (d *DB) ListWorkflowTriggers(workflowID int64) ([]WorkflowTrigger, error) {
	rows, err := d.Query(`SELECT `+workflowTriggerCols+` FROM workflow_triggers WHERE workflow_id=$1 ORDER BY id`, workflowID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []WorkflowTrigger{}
	for rows.Next() {
		t, err := scanWorkflowTrigger(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *t)
	}
	return out, rows.Err()
}

// ListEnabledWorkflowTriggers 返回全部启用中的工作流触发器（调度器每轮读取）。
func (d *DB) ListEnabledWorkflowTriggers() ([]*WorkflowTrigger, error) {
	rows, err := d.Query(`SELECT ` + workflowTriggerCols + ` FROM workflow_triggers WHERE enabled ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*WorkflowTrigger
	for rows.Next() {
		t, err := scanWorkflowTrigger(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// CreateWorkflowTrigger 新建触发器。
func (d *DB) CreateWorkflowTrigger(t *WorkflowTrigger) (*WorkflowTrigger, error) {
	row := d.QueryRow(`
INSERT INTO workflow_triggers(workflow_id, enabled, interval_sec, interval_message, on_finding, finding_message,
    on_task_create, task_create_message)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
RETURNING `+workflowTriggerCols,
		t.WorkflowID, t.Enabled, t.IntervalSec, t.IntervalMessage, t.OnFinding, t.FindingMessage,
		t.OnTaskCreate, t.TaskCreateMessage)
	return scanWorkflowTrigger(row)
}

// UpdateWorkflowTrigger 更新触发器；返回 false 表示不存在或不属于该工作流。
func (d *DB) UpdateWorkflowTrigger(t *WorkflowTrigger) (bool, error) {
	res, err := d.Exec(`
UPDATE workflow_triggers SET enabled=$3, interval_sec=$4, interval_message=$5, on_finding=$6,
    finding_message=$7, on_task_create=$8, task_create_message=$9, updated_at=now()
WHERE id=$1 AND workflow_id=$2`,
		t.ID, t.WorkflowID, t.Enabled, t.IntervalSec, t.IntervalMessage, t.OnFinding, t.FindingMessage,
		t.OnTaskCreate, t.TaskCreateMessage)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

// DeleteWorkflowTrigger 删除触发器。
func (d *DB) DeleteWorkflowTrigger(workflowID, id int64) (bool, error) {
	res, err := d.Exec(`DELETE FROM workflow_triggers WHERE id=$1 AND workflow_id=$2`, id, workflowID)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

// TouchWorkflowTriggerFire 记录定时触发器的上次触发时间。
func (d *DB) TouchWorkflowTriggerFire(id int64) error {
	_, err := d.Exec(`UPDATE workflow_triggers SET last_fire=now() WHERE id=$1`, id)
	return err
}
