package db

import (
	"slices"
	"testing"

	"github.com/google/uuid"
)

func TestTaskCyberspaceCandidateViewRetainsPriorAssessment(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	task, err := d.CreateTaskWithOptions("synthetic candidate audit", "read stored evidence", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	other, err := d.CreateTaskWithOptions("separate synthetic task", "read stored evidence", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	candidate := TaskCyberspaceCandidate{
		ID: uuid.NewString(), Domain: "inventory.example.invalid", Sources: []string{"shodan", "fofa"},
		Relation: "subdomain", OwnershipEvidence: []string{"same_root_domain"},
		ServiceHints: []TaskCyberspaceServiceHint{{Source: "fofa", Title: "Original inventory record"}},
	}
	save := func() {
		t.Helper()
		if err := d.SaveTaskCyberspaceCandidates(ctx, task.ID, []TaskCyberspaceCandidate{candidate}); err != nil {
			t.Fatal(err)
		}
	}
	view := func() TaskCyberspaceCandidateView {
		t.Helper()
		items, more, err := d.TaskCyberspaceCandidateViews(ctx, task.ID, 0)
		if err != nil || more || len(items) != 1 {
			t.Fatalf("candidate view: count=%d more=%t err=%v", len(items), more, err)
		}
		return items[0]
	}
	save()
	if item := view(); item.CollectedAt == nil || item.LastReview != nil {
		t.Fatalf("new candidate view = %+v", item)
	}
	if items, _, err := d.TaskCyberspaceCandidateViews(ctx, other.ID, 0); err != nil || len(items) != 0 {
		t.Fatalf("another task received candidates: count=%d err=%v", len(items), err)
	}
	if _, err := d.ExecContext(ctx, `UPDATE task_cyberspace_candidates
SET collected_at=NULL,priority='low',assessment='升级前的候选结论。' WHERE task_id=$1`, task.ID); err != nil {
		t.Fatal(err)
	}
	if item := view(); item.CollectedAt != nil || item.LastReview == nil || item.LastReview.RecordedAt != nil ||
		item.LastReview.Assessment != "升级前的候选结论。" {
		t.Fatalf("legacy candidate review lost its unknown timestamps: %+v", item)
	}
	// First discovery after upgrade must preserve the evidence attached to the legacy review.
	candidate.ServiceHints[0].Title = "Changed since the legacy review"
	save()
	if item := view(); item.LastReview == nil || !slices.Equal(item.ChangedFields, []string{"service_hints"}) ||
		item.LastReview.Assessment != "升级前的候选结论。" || item.LastReview.RecordedAt != nil {
		t.Fatalf("first collection after upgrade lost the legacy review: %+v", item)
	}
	if err := d.UpdateTaskCyberspaceCandidateReviews(ctx, task.ID, []TaskCyberspaceCandidateReview{{
		ID: candidate.ID, Priority: "low", Assessment: "保留原始资产记录。",
	}}); err != nil {
		t.Fatal(err)
	}
	// Supplier ordering and collection time should not invalidate a review.
	slices.Reverse(candidate.Sources)
	save()
	if item := view(); item.LastReview == nil || item.LastReview.Assessment != "保留原始资产记录。" ||
		item.LastReview.RecordedAt == nil || len(item.ChangedFields) != 0 {
		t.Fatalf("unchanged evidence invalidated review: %+v", item)
	}
	candidate.ServiceHints[0].Title = "Updated inventory record"
	save()
	item := view()
	if item.LastReview == nil || item.LastReview.Assessment != "保留原始资产记录。" ||
		!slices.Equal(item.ChangedFields, []string{"service_hints"}) {
		t.Fatalf("changed evidence lost previous assessment: %+v", item)
	}
	var reviewedTitles []string
	for _, hint := range item.LastReview.Evidence.ServiceHints {
		reviewedTitles = append(reviewedTitles, hint.Title)
	}
	slices.Sort(reviewedTitles)
	if !slices.Equal(reviewedTitles, []string{"Changed since the legacy review", "Original inventory record"}) {
		t.Fatalf("review should retain all observations available at review time: %v", reviewedTitles)
	}
	if err := d.MarkTaskCyberspaceCandidatesScheduled(ctx, task.ID, []string{candidate.ID}); err != nil {
		t.Fatal(err)
	}
	if item := view(); item.ID != candidate.ID || item.LastReview == nil {
		t.Fatalf("candidate disappeared from the read-only view: %+v", item)
	}
}
