package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"
)

type TaskCyberspaceEvidence struct {
	ID          string
	AssetID     int64
	Observation json.RawMessage
	SavedAt     time.Time
}

type TaskCyberspaceReview struct {
	ID        string
	Review    json.RawMessage
	CreatedAt time.Time
}

var ErrCyberspaceEvidenceUnavailable = errors.New("task or cyberspace evidence is no longer available")

func lockCyberspaceTask(ctx context.Context, tx *sql.Tx, taskID int64) error {
	var id int64
	err := tx.QueryRowContext(ctx, `SELECT id FROM tasks
WHERE id=$1 AND deleted_at IS NULL AND archived_at IS NULL FOR SHARE`, taskID).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrCyberspaceEvidenceUnavailable
	}
	return err
}

func (d *DB) SaveTaskCyberspaceEvidence(ctx context.Context, taskID int64, evidence TaskCyberspaceEvidence) (TaskCyberspaceEvidence, error) {
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return TaskCyberspaceEvidence{}, err
	}
	defer tx.Rollback()
	if err := lockCyberspaceTask(ctx, tx, taskID); err != nil {
		return TaskCyberspaceEvidence{}, err
	}
	var assetID int64
	err = tx.QueryRowContext(ctx, `SELECT asset_id FROM task_asset_links WHERE task_id=$1 AND asset_id=$2 FOR KEY SHARE`,
		taskID, evidence.AssetID).Scan(&assetID)
	if errors.Is(err, sql.ErrNoRows) {
		return TaskCyberspaceEvidence{}, ErrCyberspaceEvidenceUnavailable
	}
	if err != nil {
		return TaskCyberspaceEvidence{}, err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO task_cyberspace_evidence(task_id,id,asset_id,observation)
VALUES($1,$2,$3,$4) ON CONFLICT(task_id,id) DO NOTHING`, taskID, evidence.ID, evidence.AssetID, evidence.Observation); err != nil {
		return TaskCyberspaceEvidence{}, err
	}
	err = tx.QueryRowContext(ctx, `SELECT saved_at FROM task_cyberspace_evidence WHERE task_id=$1 AND id=$2`,
		taskID, evidence.ID).Scan(&evidence.SavedAt)
	if err != nil {
		return TaskCyberspaceEvidence{}, err
	}
	return evidence, tx.Commit()
}

func (d *DB) TaskCyberspaceEvidence(ctx context.Context, taskID int64, ids []string) ([]TaskCyberspaceEvidence, error) {
	var filter any
	if ids != nil {
		raw, err := json.Marshal(ids)
		if err != nil {
			return nil, err
		}
		filter = raw
	}
	rows, err := d.QueryContext(ctx, `SELECT id::text,asset_id,observation,saved_at FROM task_cyberspace_evidence
WHERE task_id=$1 AND ($2::jsonb IS NULL OR id IN (SELECT value::uuid FROM jsonb_array_elements_text($2::jsonb)))
ORDER BY saved_at DESC,id`, taskID, filter)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := []TaskCyberspaceEvidence{}
	for rows.Next() {
		var record TaskCyberspaceEvidence
		if err := rows.Scan(&record.ID, &record.AssetID, &record.Observation, &record.SavedAt); err != nil {
			return nil, err
		}
		result = append(result, record)
	}
	return result, rows.Err()
}

func (d *DB) TaskCyberspaceReviews(ctx context.Context, taskID int64) ([]TaskCyberspaceReview, error) {
	rows, err := d.QueryContext(ctx, `SELECT id::text,review,created_at FROM task_cyberspace_reviews
WHERE task_id=$1 ORDER BY created_at DESC,id`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := []TaskCyberspaceReview{}
	for rows.Next() {
		var record TaskCyberspaceReview
		if err := rows.Scan(&record.ID, &record.Review, &record.CreatedAt); err != nil {
			return nil, err
		}
		result = append(result, record)
	}
	return result, rows.Err()
}

func (d *DB) TaskCyberspaceReview(ctx context.Context, taskID int64, id string) (TaskCyberspaceReview, error) {
	var record TaskCyberspaceReview
	err := d.QueryRowContext(ctx, `SELECT id::text,review,created_at FROM task_cyberspace_reviews WHERE task_id=$1 AND id=$2`,
		taskID, id).Scan(&record.ID, &record.Review, &record.CreatedAt)
	return record, err
}

func (d *DB) SaveTaskCyberspaceReview(ctx context.Context, taskID int64, record TaskCyberspaceReview, evidenceIDs []string) (TaskCyberspaceReview, error) {
	ids, err := json.Marshal(evidenceIDs)
	if err != nil {
		return TaskCyberspaceReview{}, err
	}
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return TaskCyberspaceReview{}, err
	}
	defer tx.Rollback()
	if err := lockCyberspaceTask(ctx, tx, taskID); err != nil {
		return TaskCyberspaceReview{}, err
	}
	var count int
	err = tx.QueryRowContext(ctx, `SELECT count(*) FROM (
 SELECT id FROM task_cyberspace_evidence WHERE task_id=$1
 AND id IN (SELECT value::uuid FROM jsonb_array_elements_text($2::jsonb)) ORDER BY id FOR KEY SHARE
) evidence`, taskID, ids).Scan(&count)
	if err != nil {
		return TaskCyberspaceReview{}, err
	}
	if count != len(evidenceIDs) {
		return TaskCyberspaceReview{}, ErrCyberspaceEvidenceUnavailable
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO task_cyberspace_reviews(task_id,id,review)
VALUES($1,$2,$3) ON CONFLICT(task_id,id) DO NOTHING`, taskID, record.ID, record.Review); err != nil {
		return TaskCyberspaceReview{}, err
	}
	err = tx.QueryRowContext(ctx, `SELECT review,created_at FROM task_cyberspace_reviews WHERE task_id=$1 AND id=$2`,
		taskID, record.ID).Scan(&record.Review, &record.CreatedAt)
	if err != nil {
		return TaskCyberspaceReview{}, err
	}
	return record, tx.Commit()
}
