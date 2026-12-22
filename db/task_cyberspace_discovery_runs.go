package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

const MaxTaskCyberspaceDiscoveryAttempts = 3

type TaskCyberspaceDiscoveryRun struct {
	ID          int64           `json:"id"`
	TaskID      int64           `json:"task_id"`
	Target      string          `json:"target"`
	Providers   []string        `json:"providers"`
	State       string          `json:"state"`
	Attempt     int             `json:"attempt"`
	Warnings    []string        `json:"warnings,omitempty"`
	Summary     json.RawMessage `json:"summary,omitempty"`
	LastError   string          `json:"last_error,omitempty"`
	StartedAt   time.Time       `json:"started_at"`
	CompletedAt *time.Time      `json:"completed_at,omitempty"`
}

func (d *DB) StartTaskCyberspaceDiscoveryRun(ctx context.Context, taskID int64, target string, providers []string) (TaskCyberspaceDiscoveryRun, error) {
	if taskID <= 0 || strings.TrimSpace(target) == "" {
		return TaskCyberspaceDiscoveryRun{}, fmt.Errorf("invalid cyberspace discovery run")
	}
	providers = distinctNonEmptyStrings(providers)
	var run TaskCyberspaceDiscoveryRun
	var rawProviders []byte
	err := d.QueryRowContext(ctx, `INSERT INTO task_cyberspace_discovery_runs(task_id,target,providers,state)
VALUES($1,$2,$3,'running')
RETURNING id,task_id,target,array_to_json(providers),state,attempt,started_at`, taskID, strings.TrimSpace(target), providers).Scan(
		&run.ID, &run.TaskID, &run.Target, &rawProviders, &run.State, &run.Attempt, &run.StartedAt,
	)
	if err != nil {
		return run, err
	}
	if err := json.Unmarshal(rawProviders, &run.Providers); err != nil {
		return TaskCyberspaceDiscoveryRun{}, fmt.Errorf("decode cyberspace discovery providers: %w", err)
	}
	return run, nil
}

func (d *DB) CompleteTaskCyberspaceDiscoveryRun(ctx context.Context, id int64, state string, warnings []string, summary any, lastError string) error {
	if id <= 0 || (state != "completed" && state != "partial" && state != "failed") {
		return fmt.Errorf("invalid cyberspace discovery completion")
	}
	warnings = distinctNonEmptyStrings(warnings)
	raw, err := json.Marshal(summary)
	if err != nil {
		return fmt.Errorf("encode cyberspace discovery summary: %w", err)
	}
	result, err := d.ExecContext(ctx, `UPDATE task_cyberspace_discovery_runs
SET state=$2,warnings=$3::jsonb,summary=$4::jsonb,last_error=$5,completed_at=now(),updated_at=now()
WHERE id=$1 AND state='running'`, id, state, mustJSON(warnings), string(raw), strings.TrimSpace(lastError))
	if err != nil {
		return err
	}
	changed, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if changed != 1 {
		return fmt.Errorf("cyberspace discovery run is unavailable")
	}
	return nil
}

// RecoverTaskCyberspaceDiscoveryRuns makes an interrupted backend pass visible
// as retryable. A process cannot safely resume a provider call it no longer owns.
func (d *DB) RecoverTaskCyberspaceDiscoveryRuns(ctx context.Context, taskID int64) (int64, error) {
	if taskID <= 0 {
		return 0, fmt.Errorf("task id must be positive")
	}
	const message = "服务重启前的发现未完成，请人工重新发现"
	result, err := d.ExecContext(ctx, `UPDATE task_cyberspace_discovery_runs
SET state='failed',warnings=$2::jsonb,last_error=$3,completed_at=now(),updated_at=now()
WHERE task_id=$1 AND state='running'`, taskID, mustJSON([]string{message}), message)
	if err != nil {
		return 0, err
	}
	return result.RowsAffected()
}

func (d *DB) RetryTaskCyberspaceDiscoveryRun(ctx context.Context, id int64) (TaskCyberspaceDiscoveryRun, bool, error) {
	if id <= 0 {
		return TaskCyberspaceDiscoveryRun{}, false, fmt.Errorf("invalid cyberspace discovery run")
	}
	var run TaskCyberspaceDiscoveryRun
	var rawProviders []byte
	err := d.QueryRowContext(ctx, `UPDATE task_cyberspace_discovery_runs
SET state='running',attempt=attempt+1,warnings='[]'::jsonb,summary='{}'::jsonb,last_error='',started_at=now(),completed_at=NULL,updated_at=now()
WHERE id=$1 AND state IN ('partial','failed') AND attempt < $2
	RETURNING id,task_id,target,array_to_json(providers),state,attempt,started_at`, id, MaxTaskCyberspaceDiscoveryAttempts).Scan(
		&run.ID, &run.TaskID, &run.Target, &rawProviders, &run.State, &run.Attempt, &run.StartedAt,
	)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return TaskCyberspaceDiscoveryRun{}, false, nil
		}
		return TaskCyberspaceDiscoveryRun{}, false, err
	}
	if err := json.Unmarshal(rawProviders, &run.Providers); err != nil {
		return TaskCyberspaceDiscoveryRun{}, false, fmt.Errorf("decode cyberspace discovery providers: %w", err)
	}
	return run, true, nil
}

func (d *DB) TaskCyberspaceDiscoveryRuns(ctx context.Context, taskID int64, limit int) ([]TaskCyberspaceDiscoveryRun, error) {
	if taskID <= 0 {
		return nil, fmt.Errorf("task id must be positive")
	}
	if limit < 1 || limit > 20 {
		limit = 10
	}
	rows, err := d.QueryContext(ctx, `SELECT id,task_id,target,array_to_json(providers),state,attempt,warnings,summary,last_error,started_at,completed_at
FROM task_cyberspace_discovery_runs WHERE task_id=$1 ORDER BY id DESC LIMIT $2`, taskID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]TaskCyberspaceDiscoveryRun, 0, limit)
	for rows.Next() {
		var run TaskCyberspaceDiscoveryRun
		var providers, warnings []byte
		if err := rows.Scan(&run.ID, &run.TaskID, &run.Target, &providers, &run.State, &run.Attempt, &warnings, &run.Summary, &run.LastError, &run.StartedAt, &run.CompletedAt); err != nil {
			return nil, err
		}
		if err := json.Unmarshal(providers, &run.Providers); err != nil {
			return nil, fmt.Errorf("decode cyberspace discovery providers: %w", err)
		}
		if err := json.Unmarshal(warnings, &run.Warnings); err != nil {
			return nil, fmt.Errorf("decode cyberspace discovery warnings: %w", err)
		}
		out = append(out, run)
	}
	return out, rows.Err()
}

func distinctNonEmptyStrings(values []string) []string {
	seen := make(map[string]struct{}, len(values))
	out := make([]string, 0, len(values))
	for _, value := range values {
		value = strings.TrimSpace(value)
		if value == "" {
			continue
		}
		if _, exists := seen[value]; exists {
			continue
		}
		seen[value] = struct{}{}
		out = append(out, value)
	}
	return out
}

func mustJSON(value any) string {
	raw, _ := json.Marshal(value)
	return string(raw)
}
