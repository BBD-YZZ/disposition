package db

import (
	"context"
	"testing"

	"github.com/google/uuid"
)

func TestTaskCyberspaceRedteamResultAndEgressFlow(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := d.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	})
	ctx := context.Background()
	task, err := d.CreateTaskWithOptions("red-team regression", "verify controlled discovery flow", TaskCreateOptions{
		CyberspaceAuthorizationConfirmed: true,
		CyberspaceAuthorizationScopes:    []string{"target.example.invalid"},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := d.DeleteTaskCascade(task.ID, true, false); err != nil {
			t.Errorf("cleanup red-team regression task: %v", err)
		}
	})
	assetID, err := d.Assets().UpsertRootDomain(UpsertRootDomainReq{Domain: "target.example.invalid", TaskID: task.ID})
	if err != nil {
		t.Fatal(err)
	}
	store := d.Exploration(task.ExplorationID)
	type caseDef struct {
		domain      string
		state       string
		blocked     string
		expectState string
	}
	cases := []caseDef{
		{domain: "done.target.example.invalid", state: "done", expectState: "completed"},
		{domain: "waf.target.example.invalid", state: "paused", blocked: "waf_confirmed_block", expectState: "waf_paused"},
		{domain: "exhausted.target.example.invalid", state: "exhausted", expectState: "needs_review"},
	}
	candidates := make(map[string]TaskCyberspaceCandidate, len(cases))
	for _, tc := range cases {
		candidate := TaskCyberspaceCandidate{
			ID: uuid.NewString(), Domain: tc.domain, Sources: []string{"fofa"}, Relation: "subdomain",
			OwnershipEvidence: []string{"same_root_domain"}, HandlingStatus: "auto_accepted", ExecutionMode: TaskCyberspaceExecutionFullAsset,
		}
		if err := d.SaveTaskCyberspaceCandidates(ctx, task.ID, []TaskCyberspaceCandidate{candidate}); err != nil {
			t.Fatal(err)
		}
		intentID, err := store.AddNode("intent", map[string]any{
			"source": "cyberspace_search", "candidate_domain": tc.domain, "execution_mode": TaskCyberspaceExecutionFullAsset,
		}, 1, tc.state, "test", []int64{assetID})
		if err != nil {
			t.Fatal(err)
		}
		if tc.blocked != "" {
			if _, err := d.ExecContext(ctx, `UPDATE exploration_nodes SET blocked_reason=$1 WHERE id=$2`, tc.blocked, intentID); err != nil {
				t.Fatal(err)
			}
		}
		candidates[tc.domain] = candidate
	}
	if err := d.Assets().SaveTaskCyberspaceEgressCandidate(ctx, task.ID, "redirected.example.invalid", "https", 443, "出口拒绝：需要人工复核"); err != nil {
		t.Fatal(err)
	}

	items, more, err := d.TaskCyberspaceCandidateViews(ctx, task.ID, 0)
	if err != nil || more {
		t.Fatalf("candidate view: more=%t err=%v", more, err)
	}
	views := make(map[string]TaskCyberspaceCandidateView, len(items))
	for _, item := range items {
		views[item.Domain] = item
	}
	for _, tc := range cases {
		item, ok := views[tc.domain]
		if !ok || item.TestState != tc.expectState {
			t.Fatalf("%s state: item=%+v expected=%s", tc.domain, item, tc.expectState)
		}
	}
	if item := views["waf.target.example.invalid"]; item.TestReason != "waf_confirmed_block" {
		t.Fatalf("WAF pause reason lost: %+v", item)
	}
	if item := views["redirected.example.invalid"]; item.HandlingStatus != "pending" || item.TestState != "not_scheduled" || item.ExecutionMode != "" || len(item.Evidence.OwnershipEvidence) != 1 || item.Evidence.OwnershipEvidence[0] != "task_egress_unverified" {
		t.Fatalf("blocked address unexpectedly scheduled: %+v", item)
	}

	if err := d.SetTaskCyberspaceCandidateResultReview(ctx, task.ID, candidates["done.target.example.invalid"].ID, "confirmed", "测试已完整结束"); err != nil {
		t.Fatalf("completed candidate confirmation: %v", err)
	}
	if err := d.SetTaskCyberspaceCandidateResultReview(ctx, task.ID, candidates["waf.target.example.invalid"].ID, "follow_up", "WAF 已确认拦截，保留低噪声后续路径"); err != nil {
		t.Fatalf("WAF-paused candidate follow-up: %v", err)
	}
	if err := d.SetTaskCyberspaceCandidateResultReview(ctx, task.ID, candidates["waf.target.example.invalid"].ID, "confirmed", "不能在暂停时确认完成"); err == nil {
		t.Fatal("WAF-paused candidate was incorrectly confirmed as complete")
	}
	if err := d.SetTaskCyberspaceCandidateResultReview(ctx, task.ID, candidates["exhausted.target.example.invalid"].ID, "follow_up", "测试配额结束，需要集中复核"); err != nil {
		t.Fatalf("exhausted candidate follow-up: %v", err)
	}
	if err := d.SetTaskCyberspaceCandidateResultReviews(ctx, task.ID, []TaskCyberspaceCandidateResultReview{
		{ID: candidates["done.target.example.invalid"].ID, Status: "follow_up", Reason: "准备验证批量复核的原子回滚"},
		{ID: candidates["waf.target.example.invalid"].ID, Status: "confirmed", Reason: "暂停状态不能确认完整结果"},
	}); err == nil {
		t.Fatal("batch result review accepted an ineligible confirmation")
	}
	items, _, err = d.TaskCyberspaceCandidateViews(ctx, task.ID, 0)
	if err != nil {
		t.Fatal(err)
	}
	views = make(map[string]TaskCyberspaceCandidateView, len(items))
	for _, item := range items {
		views[item.Domain] = item
	}
	if item := views["done.target.example.invalid"]; item.ResultReviewStatus != "confirmed" || len(item.ResultReviewHistory) != 1 {
		t.Fatalf("failed batch partially changed completed result: %+v", item)
	}
	if err := d.SetTaskCyberspaceCandidateResultReviews(ctx, task.ID, []TaskCyberspaceCandidateResultReview{
		{ID: candidates["done.target.example.invalid"].ID, Status: "follow_up", Reason: "集中复核后需要补充验证"},
		{ID: candidates["exhausted.target.example.invalid"].ID, Status: "follow_up", Reason: "集中复核后安排后续跟进"},
	}); err != nil {
		t.Fatalf("batch result review: %v", err)
	}
	items, _, err = d.TaskCyberspaceCandidateViews(ctx, task.ID, 0)
	if err != nil {
		t.Fatal(err)
	}
	views = make(map[string]TaskCyberspaceCandidateView, len(items))
	for _, item := range items {
		views[item.Domain] = item
	}
	if item := views["done.target.example.invalid"]; item.ResultReviewStatus != "follow_up" || len(item.ResultReviewHistory) != 2 || item.ResultReviewHistory[0].Status != "confirmed" || item.ResultReviewHistory[1].Status != "follow_up" {
		t.Fatalf("completed result review history = %+v", item)
	}
}
