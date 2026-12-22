package db

import (
	"context"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestTaskCyberspaceDiscoveryHistoryReadsProviders(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.Close() })
	task, err := d.CreateTask("history read regression", "verify stored provider lists", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := d.DeleteTaskCascade(task.ID, true, false); err != nil {
			t.Errorf("clean up history fixture: %v", err)
		}
	})
	for _, providers := range [][]string{{}, {"fofa", "shodan"}} {
		if _, err := d.ExecContext(t.Context(), `INSERT INTO task_cyberspace_discovery_runs(task_id,target,providers,state)
VALUES($1,'inventory.example.invalid',$2,'completed')`, task.ID, providers); err != nil {
			t.Fatal(err)
		}
	}
	runs, err := d.TaskCyberspaceDiscoveryRuns(t.Context(), task.ID, 10)
	if err != nil || len(runs) != 2 {
		t.Fatalf("history rows=%+v err=%v", runs, err)
	}
	if !slices.Equal(runs[0].Providers, []string{"fofa", "shodan"}) || runs[1].Providers == nil || len(runs[1].Providers) != 0 {
		t.Fatalf("unexpected history providers: %v, %v", runs[0].Providers, runs[1].Providers)
	}
}

func TestTaskCyberspaceDiscoveryRunAndEvidenceRoundTrip(t *testing.T) {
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
	task, err := d.CreateTaskWithOptions("cyberspace run regression", "verify persisted discovery metadata", TaskCreateOptions{
		CyberspaceAuthorizationConfirmed: true,
		CyberspaceAuthorizationScopes:    []string{"target.example.invalid"},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := d.DeleteTaskCascade(task.ID, true, false); err != nil {
			t.Errorf("cleanup discovery run task: %v", err)
		}
	})

	resolvedAt := time.Now().UTC().Truncate(time.Second)
	candidate := TaskCyberspaceCandidate{
		ID: uuid.NewString(), Domain: "app.target.example.invalid", Sources: []string{"fofa"}, Relation: "subdomain",
		OwnershipEvidence: []string{"same_root_domain"}, HandlingStatus: "pending",
		DNSEvidence: []TaskCyberspaceDNSEvidence{{
			Domain: "app.target.example.invalid", Addresses: []string{"203.0.113.10"}, CNAMEChain: []string{"app.target.example.invalid", "edge.example.cdn"}, EdgeSignals: []string{"cname:cloudfront.net"}, ResolvedAt: resolvedAt,
		}},
	}
	if err := d.SaveTaskCyberspaceCandidates(ctx, task.ID, []TaskCyberspaceCandidate{candidate}); err != nil {
		t.Fatal(err)
	}
	if err := d.SaveTaskCyberspaceCandidateWAFEvidence(ctx, task.ID, candidate.Domain, TaskCyberspaceWAFEvidence{
		Source: "wafw00f", Detected: true, Fingerprints: []string{"Cloudflare"}, Detail: "identified", ObservedAt: resolvedAt,
	}); err != nil {
		t.Fatal(err)
	}
	stored, err := d.GetTaskCyberspaceCandidate(ctx, task.ID, candidate.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(stored.DNSEvidence) != 1 || stored.DNSEvidence[0].CNAMEChain[1] != "edge.example.cdn" || stored.WAFEvidence == nil || stored.WAFEvidence.Source != "wafw00f" || !stored.WAFEvidence.Detected {
		t.Fatalf("candidate evidence was not retained: %+v", stored)
	}
	if err := d.SaveTaskCyberspaceCandidateWAFEvidence(ctx, task.ID, candidate.Domain, TaskCyberspaceWAFEvidence{
		Target: "https://app.target.example.invalid:8443/", Status: TaskCyberspaceWAFStatusNotApplicable,
		Source: "wafw00f", Detail: "显式 SNI 画像不能由 wafw00f 保留", ObservedAt: resolvedAt.Add(time.Second),
	}); err != nil {
		t.Fatal(err)
	}
	stored, err = d.GetTaskCyberspaceCandidate(ctx, task.ID, candidate.ID)
	if err != nil {
		t.Fatal(err)
	}
	if stored.WAFEvidence == nil || len(stored.WAFEvidence.Observations) != 2 || stored.WAFEvidence.Status != TaskCyberspaceWAFStatusNotApplicable {
		t.Fatalf("service-level WAF evidence was not retained: %+v", stored.WAFEvidence)
	}

	run, err := d.StartTaskCyberspaceDiscoveryRun(ctx, task.ID, "target.example.invalid", []string{"fofa", "fofa", "shodan"})
	if err != nil {
		t.Fatal(err)
	}
	if run.Attempt != 1 || !slices.Equal(run.Providers, []string{"fofa", "shodan"}) {
		t.Fatalf("start run = %+v", run)
	}
	if recovered, err := d.RecoverTaskCyberspaceDiscoveryRuns(ctx, task.ID); err != nil || recovered != 1 {
		t.Fatalf("recover interrupted run = %d, %v", recovered, err)
	}
	if run, changed, err := d.RetryTaskCyberspaceDiscoveryRun(ctx, run.ID); err != nil || !changed || run.Attempt != 2 {
		t.Fatalf("retry recovered run = %+v changed=%t err=%v", run, changed, err)
	}
	// Complete the second attempt; the same run can still receive one final retry.
	run.Attempt = 2
	if err := d.CompleteTaskCyberspaceDiscoveryRun(ctx, run.ID, "partial", []string{"timeout", "timeout", ""}, map[string]int{"saved": 1}, "timeout"); err != nil {
		t.Fatal(err)
	}
	runs, err := d.TaskCyberspaceDiscoveryRuns(ctx, task.ID, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(runs) != 1 || runs[0].State != "partial" || len(runs[0].Warnings) != 1 || runs[0].Warnings[0] != "timeout" {
		t.Fatalf("completed runs = %+v", runs)
	}
	retried, changed, err := d.RetryTaskCyberspaceDiscoveryRun(ctx, run.ID)
	if err != nil || !changed || retried.State != "running" || retried.Attempt != 3 {
		t.Fatalf("retry run = %+v changed=%t err=%v", retried, changed, err)
	}
}

func TestTaskCyberspaceDiscoveryRetryIsAtomic(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.Close() })
	task, err := d.CreateTaskWithOptions("discovery retry atomic", "verify concurrent retries", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.DeleteTaskCascade(task.ID, true, false) })
	run, err := d.StartTaskCyberspaceDiscoveryRun(t.Context(), task.ID, "target.example.invalid", []string{"fofa"})
	if err != nil {
		t.Fatal(err)
	}
	if err := d.CompleteTaskCyberspaceDiscoveryRun(t.Context(), run.ID, "failed", []string{"timeout"}, map[string]any{}, "timeout"); err != nil {
		t.Fatal(err)
	}

	type result struct {
		run     TaskCyberspaceDiscoveryRun
		changed bool
		err     error
	}
	results := make(chan result, 2)
	var workers sync.WaitGroup
	for range 2 {
		workers.Add(1)
		go func() {
			defer workers.Done()
			retry, changed, err := d.RetryTaskCyberspaceDiscoveryRun(context.Background(), run.ID)
			results <- result{run: retry, changed: changed, err: err}
		}()
	}
	workers.Wait()
	close(results)

	successes := 0
	for result := range results {
		if result.err != nil {
			t.Fatal(result.err)
		}
		if result.changed {
			successes++
			if result.run.Attempt != 2 || result.run.State != "running" {
				t.Fatalf("retry winner = %+v", result.run)
			}
		}
	}
	if successes != 1 {
		t.Fatalf("concurrent retries changed=%d, want 1", successes)
	}
}
