package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
)

const (
	MaxTaskCyberspaceCandidatePage  = 50
	MaxTaskCyberspaceReviewBatch    = 100
	MaxTaskCyberspaceScheduledBatch = 20

	TaskCyberspaceExecutionFullAsset        = "full_asset"
	TaskCyberspaceExecutionApprovedServices = "approved_services"

	TaskCyberspaceWAFStatusDetected      = "detected"
	TaskCyberspaceWAFStatusNotDetected   = "not_detected"
	TaskCyberspaceWAFStatusBlocked       = "blocked"
	TaskCyberspaceWAFStatusUnavailable   = "unavailable"
	TaskCyberspaceWAFStatusNotApplicable = "not_applicable"
)

type TaskCyberspaceCandidate struct {
	ID                string                      `json:"candidate_id"`
	Domain            string                      `json:"domain"`
	ICP               string                      `json:"icp,omitempty"`
	Sources           []string                    `json:"sources"`
	Relation          string                      `json:"relation,omitempty"`
	OwnershipEvidence []string                    `json:"ownership_evidence"`
	ServiceHints      []TaskCyberspaceServiceHint `json:"service_hints,omitempty"`
	RelatedAddresses  []string                    `json:"related_addresses,omitempty"`
	DNSEvidence       []TaskCyberspaceDNSEvidence `json:"dns_evidence,omitempty"`
	WAFEvidence       *TaskCyberspaceWAFEvidence  `json:"waf_evidence,omitempty"`
	Priority          string                      `json:"priority,omitempty"`
	Assessment        string                      `json:"assessment,omitempty"`
	HandlingStatus    string                      `json:"handling_status"`
	HandlingReason    string                      `json:"handling_reason,omitempty"`
	ExecutionMode     string                      `json:"execution_mode,omitempty"`
	Scheduled         bool                        `json:"scheduled"`
}

type TaskCyberspaceServiceHint struct {
	Source           string `json:"source"`
	Host             string `json:"host,omitempty"`
	ConnectAddress   string `json:"connect_address,omitempty"`
	Title            string `json:"title,omitempty"`
	Server           string `json:"server,omitempty"`
	Organization     string `json:"organization,omitempty"`
	ASN              string `json:"asn,omitempty"`
	Protocol         string `json:"protocol,omitempty"`
	Port             string `json:"port,omitempty"`
	HTTPHost         string `json:"http_host,omitempty"`
	TLSMode          string `json:"tls_mode,omitempty"`
	TLSServerName    string `json:"tls_server_name,omitempty"`
	AllowInsecureTLS bool   `json:"allow_insecure_tls,omitempty"`
}

// TaskCyberspaceDNSEvidence preserves the resolution facts used for a candidate
// decision. This lets later reviewers distinguish a direct address from an edge.
type TaskCyberspaceDNSEvidence struct {
	Domain      string    `json:"domain"`
	Addresses   []string  `json:"addresses,omitempty"`
	CNAMEChain  []string  `json:"cname_chain,omitempty"`
	EdgeSignals []string  `json:"edge_signals,omitempty"`
	ResolvedAt  time.Time `json:"resolved_at"`
}

// TaskCyberspaceWAFObservation keeps one service-level WAF posture. A candidate
// can expose several Web services, so flattening their outcomes would hide an
// unsupported SNI profile behind a separate detected service.
type TaskCyberspaceWAFObservation struct {
	Target       string    `json:"target,omitempty"`
	Status       string    `json:"status"`
	Source       string    `json:"source"`
	Detected     bool      `json:"detected"`
	Confirmed    bool      `json:"confirmed"`
	Fingerprints []string  `json:"fingerprints,omitempty"`
	Detail       string    `json:"detail,omitempty"`
	ObservedAt   time.Time `json:"observed_at"`
}

// TaskCyberspaceWAFEvidence exposes the latest observation for compatibility
// while retaining the current state of every preflighted Web service.
type TaskCyberspaceWAFEvidence struct {
	Target       string                         `json:"target,omitempty"`
	Status       string                         `json:"status,omitempty"`
	Source       string                         `json:"source"`
	Detected     bool                           `json:"detected"`
	Confirmed    bool                           `json:"confirmed"`
	Fingerprints []string                       `json:"fingerprints,omitempty"`
	Detail       string                         `json:"detail,omitempty"`
	ObservedAt   time.Time                      `json:"observed_at"`
	Observations []TaskCyberspaceWAFObservation `json:"observations,omitempty"`
}

func ValidTaskCyberspaceExecutionMode(mode string) bool {
	return mode == TaskCyberspaceExecutionFullAsset || mode == TaskCyberspaceExecutionApprovedServices
}

type TaskCyberspaceCandidateReview struct {
	ID         string
	Priority   string
	Assessment string
}

type TaskCyberspaceCandidateResultReview struct {
	ID     string
	Status string
	Reason string
}

func (d *DB) SaveTaskCyberspaceCandidates(ctx context.Context, taskID int64, candidates []TaskCyberspaceCandidate) error {
	if taskID <= 0 {
		return fmt.Errorf("task id must be positive")
	}
	if len(candidates) > MaxDiscoveredTaskDomains {
		return fmt.Errorf("discovered domain limit exceeded")
	}
	if len(candidates) == 0 {
		return nil
	}
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck
	if err := coordinateWithSchemaMigration(tx); err != nil {
		return err
	}
	var taskExists bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS(
SELECT 1 FROM tasks WHERE id=$1 AND deleted_at IS NULL AND archived_at IS NULL)`, taskID).Scan(&taskExists); err != nil {
		return err
	}
	if !taskExists {
		return ErrTaskAssetTaskNotFound
	}
	for _, candidate := range candidates {
		if candidate.ID == "" || candidate.Domain == "" {
			return fmt.Errorf("candidate id and domain are required")
		}
		serviceHintsToSave := candidate.ServiceHints
		if serviceHintsToSave == nil {
			serviceHintsToSave = []TaskCyberspaceServiceHint{}
		}
		serviceHints, err := json.Marshal(serviceHintsToSave)
		if err != nil {
			return fmt.Errorf("encode candidate service hints: %w", err)
		}
		relatedAddressesToSave := candidate.RelatedAddresses
		if relatedAddressesToSave == nil {
			relatedAddressesToSave = []string{}
		}
		relatedAddresses, err := json.Marshal(relatedAddressesToSave)
		if err != nil {
			return fmt.Errorf("encode candidate related addresses: %w", err)
		}
		dnsEvidenceToSave := candidate.DNSEvidence
		if dnsEvidenceToSave == nil {
			dnsEvidenceToSave = []TaskCyberspaceDNSEvidence{}
		}
		dnsEvidence, err := json.Marshal(dnsEvidenceToSave)
		if err != nil {
			return fmt.Errorf("encode candidate DNS evidence: %w", err)
		}
		wafEvidence := []byte(`{}`)
		if candidate.WAFEvidence != nil {
			wafEvidence, err = json.Marshal(candidate.WAFEvidence)
			if err != nil {
				return fmt.Errorf("encode candidate WAF evidence: %w", err)
			}
		}
		handlingStatus := candidate.HandlingStatus
		if handlingStatus == "" {
			handlingStatus = "pending"
		}
		if handlingStatus != "pending" && handlingStatus != "auto_accepted" && handlingStatus != "approved" && handlingStatus != "rejected" {
			return fmt.Errorf("invalid candidate handling status")
		}
		executionMode := strings.TrimSpace(candidate.ExecutionMode)
		if executionMode == "" && handlingStatus == "auto_accepted" {
			executionMode = TaskCyberspaceExecutionFullAsset
		}
		if executionMode != "" && !ValidTaskCyberspaceExecutionMode(executionMode) {
			return fmt.Errorf("invalid candidate execution mode")
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO task_cyberspace_candidates AS c
(id,task_id,domain,icp,sources,relation,ownership_evidence,service_hints,related_addresses,dns_evidence,waf_evidence,handling_status,handling_reason,execution_mode,collected_at)
VALUES($1::uuid,$2,$3,$4,$5,$6,$7,$8::jsonb,$9::jsonb,$10::jsonb,$11::jsonb,$12,$13,$14,now())
ON CONFLICT(task_id,domain) DO UPDATE SET
  icp=COALESCE(NULLIF(EXCLUDED.icp,''),c.icp),
  sources=ARRAY(SELECT DISTINCT value FROM unnest(c.sources || EXCLUDED.sources) AS value ORDER BY value),
  relation=CASE WHEN EXCLUDED.relation='' THEN c.relation ELSE EXCLUDED.relation END,
  ownership_evidence=ARRAY(SELECT DISTINCT value FROM unnest(c.ownership_evidence || EXCLUDED.ownership_evidence) AS value ORDER BY value),
  service_hints=(SELECT COALESCE(jsonb_agg(DISTINCT value ORDER BY value),'[]'::jsonb)
    FROM jsonb_array_elements(c.service_hints || EXCLUDED.service_hints) AS item(value)),
  related_addresses=(SELECT COALESCE(jsonb_agg(DISTINCT value ORDER BY value),'[]'::jsonb)
    FROM jsonb_array_elements(c.related_addresses || EXCLUDED.related_addresses) AS item(value)),
	  dns_evidence=(SELECT COALESCE(jsonb_agg(DISTINCT value ORDER BY value),'[]'::jsonb)
	    FROM jsonb_array_elements(c.dns_evidence || EXCLUDED.dns_evidence) AS item(value)),
  handling_status=CASE WHEN EXCLUDED.sources @> ARRAY['task_egress']::text[] THEN 'pending'
    WHEN c.handling_status='pending' THEN EXCLUDED.handling_status ELSE c.handling_status END,
  handling_reason=CASE WHEN EXCLUDED.sources @> ARRAY['task_egress']::text[] AND EXCLUDED.handling_reason<>'' THEN EXCLUDED.handling_reason
    WHEN c.handling_status='pending' AND EXCLUDED.handling_reason<>'' THEN EXCLUDED.handling_reason ELSE c.handling_reason END,
	  execution_mode=CASE WHEN EXCLUDED.execution_mode<>'' AND (c.execution_mode='' OR c.handling_status='pending') THEN EXCLUDED.execution_mode ELSE c.execution_mode END,
  scheduled_at=CASE WHEN EXCLUDED.sources @> ARRAY['task_egress']::text[] THEN NULL ELSE c.scheduled_at END,
  result_review_status=CASE WHEN EXCLUDED.sources @> ARRAY['task_egress']::text[] THEN NULL ELSE c.result_review_status END,
  result_review_reason=CASE WHEN EXCLUDED.sources @> ARRAY['task_egress']::text[] THEN '' ELSE c.result_review_reason END,
  result_reviewed_at=CASE WHEN EXCLUDED.sources @> ARRAY['task_egress']::text[] THEN NULL ELSE c.result_reviewed_at END,
  result_review_history=CASE WHEN EXCLUDED.sources @> ARRAY['task_egress']::text[] THEN '[]'::jsonb ELSE c.result_review_history END,
  collected_at=EXCLUDED.collected_at,
  last_review=`+candidateStoredReviewSQL+`,
	priority='',assessment='',updated_at=now()`, candidate.ID, taskID, candidate.Domain, candidate.ICP, candidate.Sources, candidate.Relation, candidate.OwnershipEvidence, string(serviceHints), string(relatedAddresses), string(dnsEvidence), string(wafEvidence), handlingStatus, candidate.HandlingReason, executionMode)
		if err != nil {
			return fmt.Errorf("save cyberspace candidate %q: %w", candidate.Domain, err)
		}
	}
	return tx.Commit()
}

func (s *AssetStore) SaveTaskCyberspaceEgressCandidate(ctx context.Context, taskID int64, host, scheme string, port int, reason string) error {
	if s == nil || s.db == nil {
		return fmt.Errorf("asset store is unavailable")
	}
	host = strings.TrimSpace(host)
	scheme = strings.ToLower(strings.TrimSpace(scheme))
	if taskID <= 0 || host == "" || port < 1 || port > 65535 || (scheme != "http" && scheme != "https") {
		return fmt.Errorf("invalid blocked service candidate")
	}
	return s.db.SaveTaskCyberspaceCandidates(ctx, taskID, []TaskCyberspaceCandidate{{
		ID: uuid.NewString(), Domain: host, Sources: []string{"task_egress"},
		// 出口连接只证明 Work 曾尝试访问该服务，不能作为目标单位的归属证据。
		OwnershipEvidence: []string{"task_egress_unverified"},
		ServiceHints:      []TaskCyberspaceServiceHint{{Source: "task_egress", Host: host, Port: fmt.Sprint(port), Protocol: scheme}},
		HandlingStatus:    "pending", HandlingReason: reason,
	}})
}

func (d *DB) ListTaskCyberspaceCandidates(ctx context.Context, taskID int64, limit, offset int) ([]TaskCyberspaceCandidate, int, error) {
	if taskID <= 0 {
		return nil, 0, fmt.Errorf("task id must be positive")
	}
	if limit < 1 || limit > MaxTaskCyberspaceCandidatePage {
		limit = MaxTaskCyberspaceCandidatePage
	}
	if offset < 0 {
		offset = 0
	}
	var total int
	if err := d.QueryRowContext(ctx, `SELECT COUNT(*) FROM task_cyberspace_candidates WHERE task_id=$1 AND scheduled_at IS NULL AND handling_status='pending'`, taskID).Scan(&total); err != nil {
		return nil, 0, err
	}
	rows, err := d.QueryContext(ctx, `SELECT id::text,domain,icp,
COALESCE(array_to_json(sources)::text,'[]'),relation,
COALESCE(array_to_json(ownership_evidence)::text,'[]'),COALESCE(service_hints::text,'[]'),COALESCE(related_addresses::text,'[]'),COALESCE(dns_evidence::text,'[]'),COALESCE(waf_evidence::text,'{}'),priority,assessment,handling_status,handling_reason,execution_mode,
(scheduled_at IS NOT NULL)
FROM task_cyberspace_candidates
WHERE task_id=$1 AND scheduled_at IS NULL AND handling_status='pending'
ORDER BY CASE priority WHEN 'high' THEN 0 WHEN 'medium' THEN 1 WHEN 'low' THEN 2 ELSE 3 END,
  cardinality(sources) DESC,domain
LIMIT $2 OFFSET $3`, taskID, limit, offset)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	items := make([]TaskCyberspaceCandidate, 0)
	for rows.Next() {
		var item TaskCyberspaceCandidate
		var sourcesJSON, evidenceJSON, serviceHintsJSON, relatedAddressesJSON, dnsEvidenceJSON, wafEvidenceJSON string
		if err := rows.Scan(&item.ID, &item.Domain, &item.ICP, &sourcesJSON, &item.Relation, &evidenceJSON, &serviceHintsJSON, &relatedAddressesJSON, &dnsEvidenceJSON, &wafEvidenceJSON, &item.Priority, &item.Assessment, &item.HandlingStatus, &item.HandlingReason, &item.ExecutionMode, &item.Scheduled); err != nil {
			return nil, 0, err
		}
		if err := json.Unmarshal([]byte(sourcesJSON), &item.Sources); err != nil {
			return nil, 0, fmt.Errorf("decode candidate sources: %w", err)
		}
		if err := json.Unmarshal([]byte(evidenceJSON), &item.OwnershipEvidence); err != nil {
			return nil, 0, fmt.Errorf("decode candidate evidence: %w", err)
		}
		if err := json.Unmarshal([]byte(serviceHintsJSON), &item.ServiceHints); err != nil {
			return nil, 0, fmt.Errorf("decode candidate service hints: %w", err)
		}
		if err := json.Unmarshal([]byte(relatedAddressesJSON), &item.RelatedAddresses); err != nil {
			return nil, 0, fmt.Errorf("decode candidate related addresses: %w", err)
		}
		if err := json.Unmarshal([]byte(dnsEvidenceJSON), &item.DNSEvidence); err != nil {
			return nil, 0, fmt.Errorf("decode candidate DNS evidence: %w", err)
		}
		if wafEvidenceJSON != "{}" {
			if err := json.Unmarshal([]byte(wafEvidenceJSON), &item.WAFEvidence); err != nil {
				return nil, 0, fmt.Errorf("decode candidate WAF evidence: %w", err)
			}
		}
		items = append(items, item)
	}
	return items, total, rows.Err()
}

func (d *DB) GetTaskCyberspaceCandidate(ctx context.Context, taskID int64, candidateID string) (TaskCyberspaceCandidate, error) {
	var item TaskCyberspaceCandidate
	var sourcesJSON, evidenceJSON, serviceHintsJSON, relatedAddressesJSON, dnsEvidenceJSON, wafEvidenceJSON string
	err := d.QueryRowContext(ctx, `SELECT id::text,domain,icp,
COALESCE(array_to_json(sources)::text,'[]'),relation,
COALESCE(array_to_json(ownership_evidence)::text,'[]'),COALESCE(service_hints::text,'[]'),COALESCE(related_addresses::text,'[]'),COALESCE(dns_evidence::text,'[]'),COALESCE(waf_evidence::text,'{}'),priority,assessment,handling_status,handling_reason,execution_mode,
(scheduled_at IS NOT NULL)
FROM task_cyberspace_candidates
	WHERE task_id=$1 AND id=$2::uuid AND scheduled_at IS NULL AND handling_status='pending'`, taskID, candidateID).Scan(
		&item.ID, &item.Domain, &item.ICP, &sourcesJSON, &item.Relation,
		&evidenceJSON, &serviceHintsJSON, &relatedAddressesJSON, &dnsEvidenceJSON, &wafEvidenceJSON, &item.Priority, &item.Assessment, &item.HandlingStatus, &item.HandlingReason, &item.ExecutionMode, &item.Scheduled,
	)
	if err != nil {
		return TaskCyberspaceCandidate{}, err
	}
	if err := json.Unmarshal([]byte(sourcesJSON), &item.Sources); err != nil {
		return TaskCyberspaceCandidate{}, fmt.Errorf("decode candidate sources: %w", err)
	}
	if err := json.Unmarshal([]byte(evidenceJSON), &item.OwnershipEvidence); err != nil {
		return TaskCyberspaceCandidate{}, fmt.Errorf("decode candidate evidence: %w", err)
	}
	if err := json.Unmarshal([]byte(serviceHintsJSON), &item.ServiceHints); err != nil {
		return TaskCyberspaceCandidate{}, fmt.Errorf("decode candidate service hints: %w", err)
	}
	if err := json.Unmarshal([]byte(relatedAddressesJSON), &item.RelatedAddresses); err != nil {
		return TaskCyberspaceCandidate{}, fmt.Errorf("decode candidate related addresses: %w", err)
	}
	if err := json.Unmarshal([]byte(dnsEvidenceJSON), &item.DNSEvidence); err != nil {
		return TaskCyberspaceCandidate{}, fmt.Errorf("decode candidate DNS evidence: %w", err)
	}
	if wafEvidenceJSON != "{}" {
		if err := json.Unmarshal([]byte(wafEvidenceJSON), &item.WAFEvidence); err != nil {
			return TaskCyberspaceCandidate{}, fmt.Errorf("decode candidate WAF evidence: %w", err)
		}
	}
	return item, nil
}

func (d *DB) SetTaskCyberspaceCandidateDecision(ctx context.Context, taskID int64, candidateID, status, executionMode, reason string) error {
	if taskID <= 0 || candidateID == "" || (status != "approved" && status != "rejected" && status != "auto_accepted") || len(reason) > 2000 {
		return fmt.Errorf("invalid candidate decision")
	}
	executionMode = strings.TrimSpace(executionMode)
	if status == "rejected" {
		executionMode = ""
	} else if !ValidTaskCyberspaceExecutionMode(executionMode) {
		return fmt.Errorf("invalid candidate execution mode")
	}
	result, err := d.ExecContext(ctx, `UPDATE task_cyberspace_candidates
SET handling_status=$3,handling_reason=$4,execution_mode=$5,
    scheduled_at=CASE WHEN $3 IN ('approved','auto_accepted') THEN COALESCE(scheduled_at,now()) ELSE scheduled_at END,
    updated_at=now()
WHERE task_id=$1 AND id=$2::uuid AND scheduled_at IS NULL AND handling_status='pending'`, taskID, candidateID, status, reason, executionMode)
	if err != nil {
		return err
	}
	changed, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if changed != 1 {
		return fmt.Errorf("candidate is missing, belongs to another task, or was already handled")
	}
	return nil
}

func (d *DB) SetTaskCyberspaceCandidateResultReview(ctx context.Context, taskID int64, candidateID, status, reason string) error {
	return d.SetTaskCyberspaceCandidateResultReviews(ctx, taskID, []TaskCyberspaceCandidateResultReview{{
		ID: candidateID, Status: status, Reason: reason,
	}})
}

func (d *DB) SetTaskCyberspaceCandidateResultReviews(ctx context.Context, taskID int64, reviews []TaskCyberspaceCandidateResultReview) error {
	if taskID <= 0 || len(reviews) == 0 || len(reviews) > MaxTaskCyberspaceReviewBatch {
		return fmt.Errorf("invalid cyberspace result review batch")
	}
	seen := make(map[string]struct{}, len(reviews))
	for index := range reviews {
		review := &reviews[index]
		review.ID = strings.TrimSpace(review.ID)
		review.Status = strings.TrimSpace(review.Status)
		review.Reason = strings.TrimSpace(review.Reason)
		if _, err := uuid.Parse(review.ID); err != nil || (review.Status != "confirmed" && review.Status != "follow_up") || len([]rune(review.Reason)) < 2 || len([]rune(review.Reason)) > 500 {
			return fmt.Errorf("invalid cyberspace result review")
		}
		if _, duplicate := seen[review.ID]; duplicate {
			return fmt.Errorf("duplicate cyberspace result review candidate")
		}
		seen[review.ID] = struct{}{}
	}
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck
	for _, review := range reviews {
		result, err := tx.ExecContext(ctx, `UPDATE task_cyberspace_candidates c
	SET result_review_status=$3,result_review_reason=$4,result_reviewed_at=now(),
	    result_review_history=COALESCE(c.result_review_history,'[]'::jsonb) || jsonb_build_array(
	      jsonb_build_object('status',$3::text,'reason',$4::text,'reviewed_at',now())
	    ),updated_at=now()
WHERE c.task_id=$1 AND c.id=$2::uuid
  AND EXISTS (
    SELECT 1 FROM tasks t
    JOIN exploration_nodes n ON n.exploration_id=t.exploration_id
    JOIN exploration_anchors ea ON ea.node_id=n.id
    JOIN assets a ON a.id=ea.asset_id
    WHERE t.id=c.task_id AND n.kind='intent' AND n.payload->>'source'='cyberspace_search'
      AND (a.domain=c.domain OR a.ip=c.domain OR n.payload->>'candidate_domain'=c.domain)
  )
	  AND NOT EXISTS (
    SELECT 1 FROM tasks t
    JOIN exploration_nodes n ON n.exploration_id=t.exploration_id
    JOIN exploration_anchors ea ON ea.node_id=n.id
    JOIN assets a ON a.id=ea.asset_id
    WHERE t.id=c.task_id AND n.kind='intent' AND n.payload->>'source'='cyberspace_search'
      AND (a.domain=c.domain OR a.ip=c.domain OR n.payload->>'candidate_domain'=c.domain)
	      AND n.state NOT IN ('done','exhausted','blocked','stopped')
	      AND NOT (n.state='paused' AND n.blocked_reason='waf_confirmed_block')
  )
  AND ($3 <> 'confirmed' OR NOT EXISTS (
    SELECT 1 FROM tasks t
    JOIN exploration_nodes n ON n.exploration_id=t.exploration_id
    JOIN exploration_anchors ea ON ea.node_id=n.id
    JOIN assets a ON a.id=ea.asset_id
    WHERE t.id=c.task_id AND n.kind='intent' AND n.payload->>'source'='cyberspace_search'
      AND (a.domain=c.domain OR a.ip=c.domain OR n.payload->>'candidate_domain'=c.domain)
	      AND n.state <> 'done'
	  ))`, taskID, review.ID, review.Status, review.Reason)
		if err != nil {
			return err
		}
		changed, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if changed != 1 {
			return fmt.Errorf("candidate is unavailable or its test has not finished")
		}
	}
	return tx.Commit()
}

// SaveTaskCyberspaceCandidateWAFEvidence records the latest posture for one
// service without replacing other service outcomes on the same candidate. A
// detection is a traffic-shaping signal, not proof that the target cannot be
// tested.
func (d *DB) SaveTaskCyberspaceCandidateWAFEvidence(ctx context.Context, taskID int64, domain string, evidence TaskCyberspaceWAFEvidence) error {
	domain = strings.TrimSpace(domain)
	if evidence.Status == "" {
		switch {
		case evidence.Confirmed:
			evidence.Status = TaskCyberspaceWAFStatusBlocked
		case evidence.Detected:
			evidence.Status = TaskCyberspaceWAFStatusDetected
		default:
			evidence.Status = TaskCyberspaceWAFStatusNotDetected
		}
	}
	if taskID <= 0 || domain == "" || evidence.Source == "" || evidence.ObservedAt.IsZero() || !ValidTaskCyberspaceWAFStatus(evidence.Status) {
		return fmt.Errorf("invalid cyberspace WAF evidence")
	}
	if evidence.Confirmed {
		evidence.Status = TaskCyberspaceWAFStatusBlocked
		evidence.Detected = true
	}
	if evidence.Target == "" {
		evidence.Target = domain
	}
	observation := TaskCyberspaceWAFObservation{
		Target: evidence.Target, Status: evidence.Status, Source: evidence.Source,
		Detected: evidence.Detected, Confirmed: evidence.Confirmed, Fingerprints: evidence.Fingerprints,
		Detail: evidence.Detail, ObservedAt: evidence.ObservedAt,
	}
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck
	var previousRaw []byte
	if err := tx.QueryRowContext(ctx, `SELECT COALESCE(waf_evidence::text,'{}') FROM task_cyberspace_candidates
	WHERE task_id=$1 AND domain=$2 FOR UPDATE`, taskID, domain).Scan(&previousRaw); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("cyberspace candidate is unavailable")
		}
		return err
	}
	var current TaskCyberspaceWAFEvidence
	if len(previousRaw) > 0 && string(previousRaw) != "{}" {
		if err := json.Unmarshal(previousRaw, &current); err != nil {
			return fmt.Errorf("decode cyberspace WAF evidence: %w", err)
		}
	}
	current.Observations = upsertTaskCyberspaceWAFObservation(current, observation)
	current.Target = observation.Target
	current.Status = observation.Status
	current.Source = observation.Source
	current.Detected = observation.Detected
	current.Confirmed = observation.Confirmed
	current.Fingerprints = observation.Fingerprints
	current.Detail = observation.Detail
	current.ObservedAt = observation.ObservedAt
	raw, err := json.Marshal(current)
	if err != nil {
		return fmt.Errorf("encode cyberspace WAF evidence: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `UPDATE task_cyberspace_candidates
	SET waf_evidence=$3::jsonb,updated_at=now()
	WHERE task_id=$1 AND domain=$2`, taskID, domain, string(raw)); err != nil {
		return err
	}
	return tx.Commit()
}

func ValidTaskCyberspaceWAFStatus(status string) bool {
	switch status {
	case TaskCyberspaceWAFStatusDetected, TaskCyberspaceWAFStatusNotDetected,
		TaskCyberspaceWAFStatusBlocked, TaskCyberspaceWAFStatusUnavailable,
		TaskCyberspaceWAFStatusNotApplicable:
		return true
	default:
		return false
	}
}

func upsertTaskCyberspaceWAFObservation(current TaskCyberspaceWAFEvidence, observation TaskCyberspaceWAFObservation) []TaskCyberspaceWAFObservation {
	observations := append([]TaskCyberspaceWAFObservation(nil), current.Observations...)
	if len(observations) == 0 && current.Source != "" && !current.ObservedAt.IsZero() {
		legacyStatus := current.Status
		if !ValidTaskCyberspaceWAFStatus(legacyStatus) {
			if current.Confirmed {
				legacyStatus = TaskCyberspaceWAFStatusBlocked
			} else if current.Detected {
				legacyStatus = TaskCyberspaceWAFStatusDetected
			} else {
				legacyStatus = TaskCyberspaceWAFStatusNotDetected
			}
		}
		observations = append(observations, TaskCyberspaceWAFObservation{
			Target: current.Target, Status: legacyStatus, Source: current.Source, Detected: current.Detected,
			Confirmed: current.Confirmed, Fingerprints: current.Fingerprints, Detail: current.Detail, ObservedAt: current.ObservedAt,
		})
	}
	for index := range observations {
		if observations[index].Target == observation.Target {
			observations[index] = observation
			return observations
		}
	}
	return append(observations, observation)
}

func (d *DB) UpdateTaskCyberspaceCandidateReviews(ctx context.Context, taskID int64, reviews []TaskCyberspaceCandidateReview) error {
	if taskID <= 0 || len(reviews) > MaxTaskCyberspaceReviewBatch {
		return fmt.Errorf("invalid candidate review batch")
	}
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck
	for _, review := range reviews {
		if review.ID == "" || (review.Priority != "high" && review.Priority != "medium" && review.Priority != "low") || review.Assessment == "" || len(review.Assessment) > 2000 {
			return fmt.Errorf("invalid candidate review")
		}
		result, err := tx.ExecContext(ctx, `UPDATE task_cyberspace_candidates AS c
SET priority=$3,assessment=$4,updated_at=now(),
    last_review=jsonb_build_object('priority',$3::text,'assessment',$4::text,'recorded_at',now(),'evidence',`+candidateEvidenceSQL+`)
WHERE task_id=$1 AND id=$2::uuid AND scheduled_at IS NULL`, taskID, review.ID, review.Priority, review.Assessment)
		if err != nil {
			return err
		}
		count, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if count != 1 {
			return fmt.Errorf("candidate %s is missing, belongs to another task, or was already scheduled", review.ID)
		}
	}
	return tx.Commit()
}

func (d *DB) MarkTaskCyberspaceCandidatesScheduled(ctx context.Context, taskID int64, candidateIDs []string) error {
	if taskID <= 0 || len(candidateIDs) > MaxTaskCyberspaceScheduledBatch {
		return fmt.Errorf("invalid candidate scheduling batch")
	}
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck
	for _, id := range candidateIDs {
		result, err := tx.ExecContext(ctx, `UPDATE task_cyberspace_candidates
SET scheduled_at=COALESCE(scheduled_at,now()),updated_at=now()
WHERE task_id=$1 AND id=$2::uuid AND scheduled_at IS NULL AND handling_status='pending'`, taskID, id)
		if err != nil {
			return err
		}
		count, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if count != 1 {
			var exists bool
			if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM task_cyberspace_candidates WHERE task_id=$1 AND id=$2::uuid)`, taskID, id).Scan(&exists); err != nil {
				return err
			}
			if exists {
				return fmt.Errorf("candidate %s was already scheduled", id)
			}
			return fmt.Errorf("candidate %s is missing or belongs to another task", id)
		}
	}
	return tx.Commit()
}
