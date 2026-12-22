package agent

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/BBD-YZZ/disposition/db"
)

func TestExecuteWAFW00FUsesSingleLowNoiseJSONProbe(t *testing.T) {
	previousLookPath := wafw00fLookPath
	previousCommand := runWAFW00FCommand
	t.Cleanup(func() {
		wafw00fLookPath = previousLookPath
		runWAFW00FCommand = previousCommand
	})
	wafw00fLookPath = func(name string) (string, error) {
		if name != "wafw00f" {
			t.Fatalf("unexpected binary lookup: %s", name)
		}
		return "/test/bin/wafw00f", nil
	}
	var gotBinary string
	var gotArgs []string
	runWAFW00FCommand = func(_ context.Context, binary string, args []string) ([]byte, error) {
		gotBinary = binary
		gotArgs = append([]string(nil), args...)
		return []byte(`info: probe started
[{"url":"https://app.example.test/","detected":true,"firewall":"Cloudflare","manufacturer":"Cloudflare, Inc.","trigger_url":"https://app.example.test/probe"},{"url":"https://app.example.test/","detected":true,"firewall":"Cloudflare","manufacturer":"Cloudflare, Inc.","trigger_url":"https://app.example.test/probe"}]`), nil
	}

	ctx := WithRunInfo(context.Background(), RunInfo{EgressProxy: "http://127.0.0.1:43111"})
	result, err := executeWAFW00F(ctx, "https://app.example.test/", 7)
	if err != nil {
		t.Fatal(err)
	}
	if gotBinary != "/test/bin/wafw00f" {
		t.Fatalf("binary = %q", gotBinary)
	}
	wantArgs := []string{"-o", "-", "-f", "json", "--no-colors", "-r", "-T", "7", "-p", "http://127.0.0.1:43111", "https://app.example.test/"}
	if !reflect.DeepEqual(gotArgs, wantArgs) {
		t.Fatalf("args = %#v, want %#v", gotArgs, wantArgs)
	}
	if !result.Available || !result.Detected || result.Source != "wafw00f" || !reflect.DeepEqual(result.Fingerprints, []string{"Cloudflare (Cloudflare, Inc.)"}) || !reflect.DeepEqual(result.TriggerURLs, []string{"https://app.example.test/probe"}) {
		t.Fatalf("result = %+v", result)
	}
}

func TestExecuteWAFW00FRequiresStructuredOutput(t *testing.T) {
	previousLookPath := wafw00fLookPath
	previousCommand := runWAFW00FCommand
	t.Cleanup(func() {
		wafw00fLookPath = previousLookPath
		runWAFW00FCommand = previousCommand
	})
	wafw00fLookPath = func(string) (string, error) { return "/test/bin/wafw00f", nil }
	runWAFW00FCommand = func(context.Context, string, []string) ([]byte, error) {
		return []byte("not JSON"), errors.New("probe failed")
	}
	ctx := WithRunInfo(context.Background(), RunInfo{EgressProxy: "http://127.0.0.1:43111"})
	if _, err := executeWAFW00F(ctx, "https://app.example.test/", 7); err == nil {
		t.Fatal("expected malformed output to fail")
	}
}

func TestToolSetCachesSuccessfulWAFW00FProbeWithinWork(t *testing.T) {
	previousLookPath := wafw00fLookPath
	previousCommand := runWAFW00FCommand
	t.Cleanup(func() {
		wafw00fLookPath = previousLookPath
		runWAFW00FCommand = previousCommand
	})
	wafw00fLookPath = func(string) (string, error) { return "/test/bin/wafw00f", nil }
	called := 0
	runWAFW00FCommand = func(context.Context, string, []string) ([]byte, error) {
		called++
		return []byte(`[{"url":"https://app.example.test/","detected":false}]`), nil
	}
	ctx := WithRunInfo(context.Background(), RunInfo{EgressProxy: "http://127.0.0.1:43111"})
	tools := NewToolSet(nil, "worker")
	first, err := tools.executeWAFW00FOnce(ctx, "https://app.example.test/", 7)
	if err != nil || first.Cached {
		t.Fatalf("first probe = %+v, err=%v", first, err)
	}
	second, err := tools.executeWAFW00FOnce(ctx, "https://app.example.test/", 7)
	if err != nil || !second.Cached || called != 1 {
		t.Fatalf("second probe = %+v, called=%d, err=%v", second, called, err)
	}
}

func TestWAFW00FPreflightDeduplicatesDeclaredWebServices(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTaskWithOptions("waf preflight", "verify service preflight", db.TaskCreateOptions{
		CyberspaceAuthorizationConfirmed: true,
		CyberspaceAuthorizationScopes:    []string{"app.example.invalid"},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.DeleteTaskCascade(task.ID, true, false) })

	previousLookPath := wafw00fLookPath
	previousCommand := runWAFW00FCommand
	t.Cleanup(func() {
		wafw00fLookPath = previousLookPath
		runWAFW00FCommand = previousCommand
	})
	wafw00fLookPath = func(string) (string, error) { return "/test/bin/wafw00f", nil }
	called := 0
	runWAFW00FCommand = func(context.Context, string, []string) ([]byte, error) {
		called++
		return []byte(`[{"url":"https://app.example.invalid/","detected":true,"firewall":"Cloudflare"}]`), nil
	}

	tools := NewToolSet(nil, "worker")
	tools.SetAssetStore(d.Assets(), d.Companies())
	tools.SetTaskID(task.ID)
	intent := &db.Node{Payload: []byte(`{"scope_host":"app.example.invalid","candidate_domain":"app.example.invalid","service_hints":[{"host":"app.example.invalid","port":"443","protocol":"https"},{"host":"app.example.invalid","port":"443","protocol":"https"}]}`)}
	ctx := WithRunInfo(context.Background(), RunInfo{TaskID: task.ID, NetworkRestricted: true, EgressProxy: "http://127.0.0.1:43111"})
	var activities []db.Activity
	if !tools.preflightWAFW00F(ctx, intent, func(activity db.Activity) { activities = append(activities, activity) }) {
		t.Fatal("detected WAF preflight must enable the worker noise-reduction path")
	}
	if called != 1 || len(activities) != 1 {
		t.Fatalf("preflight calls=%d activities=%+v", called, activities)
	}
	var result WAFW00FProbeResult
	if err := json.Unmarshal([]byte(activities[0].Detail), &result); err != nil {
		t.Fatal(err)
	}
	if result.Status != db.TaskCyberspaceWAFStatusDetected || !result.Detected || result.Target != "https://app.example.invalid/" {
		t.Fatalf("preflight result = %+v", result)
	}
}

func TestWAFW00FPreflightUsesDefaultWebPortsForFullAssetWithoutServiceHints(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTaskWithOptions("waf default preflight", "verify full asset fallback", db.TaskCreateOptions{
		CyberspaceAuthorizationConfirmed: true,
		CyberspaceAuthorizationScopes:    []string{"app.example.invalid"},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.DeleteTaskCascade(task.ID, true, false) })

	previousLookPath := wafw00fLookPath
	previousCommand := runWAFW00FCommand
	t.Cleanup(func() {
		wafw00fLookPath = previousLookPath
		runWAFW00FCommand = previousCommand
	})
	wafw00fLookPath = func(string) (string, error) { return "/test/bin/wafw00f", nil }
	var targets []string
	runWAFW00FCommand = func(_ context.Context, _ string, args []string) ([]byte, error) {
		target := args[len(args)-1]
		targets = append(targets, target)
		return []byte(`[{"url":"` + target + `","detected":false}]`), nil
	}

	tools := NewToolSet(nil, "worker")
	tools.SetAssetStore(d.Assets(), d.Companies())
	tools.SetTaskID(task.ID)
	intent := &db.Node{Payload: []byte(`{"execution_mode":"full_asset","scope_host":"app.example.invalid","candidate_domain":"app.example.invalid"}`)}
	ctx := WithRunInfo(context.Background(), RunInfo{TaskID: task.ID, NetworkRestricted: true, EgressProxy: "http://127.0.0.1:43111"})
	var activities []db.Activity
	tools.preflightWAFW00F(ctx, intent, func(activity db.Activity) { activities = append(activities, activity) })
	if got, want := targets, []string{"https://app.example.invalid/", "http://app.example.invalid/"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("preflight targets = %v, want %v", got, want)
	}
	if len(activities) != 2 {
		t.Fatalf("activities = %+v", activities)
	}
}

func TestWAFW00FPreflightDoesNotDefaultApprovedServicesWithoutProfiles(t *testing.T) {
	tools := NewToolSet(nil, "worker")
	intent := &db.Node{Payload: []byte(`{"execution_mode":"approved_services","scope_host":"app.example.invalid"}`)}
	ctx := WithRunInfo(context.Background(), RunInfo{NetworkRestricted: true})
	if targets := tools.wafw00fPreflightTargets(ctx, intent); len(targets) != 0 {
		t.Fatalf("approved-services fallback targets = %+v", targets)
	}
}

func TestWAFW00FPreflightMarksExplicitSNIProfileNotApplicable(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTaskWithOptions("waf profile preflight", "verify explicit SNI is preserved", db.TaskCreateOptions{
		CyberspaceAuthorizationConfirmed: true,
		CyberspaceAuthorizationScopes:    []string{"app.example.invalid"},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.DeleteTaskCascade(task.ID, true, false) })

	previousLookPath := wafw00fLookPath
	t.Cleanup(func() { wafw00fLookPath = previousLookPath })
	wafw00fLookPath = func(string) (string, error) {
		t.Fatal("wafw00f must not run against an explicit SNI profile")
		return "", nil
	}

	tools := NewToolSet(nil, "worker")
	tools.SetAssetStore(d.Assets(), d.Companies())
	tools.SetTaskID(task.ID)
	tools.SetApprovedTaskServices([]approvedTaskService{{
		Host: "app.example.invalid", Port: 443, Scheme: "https", TLSMode: "explicit", TLSServerName: "legacy.example.invalid",
	}})
	ctx := WithRunInfo(context.Background(), RunInfo{TaskID: task.ID, NetworkRestricted: true, EgressProxy: "http://127.0.0.1:43111"})
	var activities []db.Activity
	tools.preflightWAFW00F(ctx, &db.Node{}, func(activity db.Activity) { activities = append(activities, activity) })
	if len(activities) != 1 {
		t.Fatalf("activities = %+v", activities)
	}
	var result WAFW00FProbeResult
	if err := json.Unmarshal([]byte(activities[0].Detail), &result); err != nil {
		t.Fatal(err)
	}
	if result.Status != db.TaskCyberspaceWAFStatusNotApplicable || !strings.Contains(result.Detail, "不改变已批准服务画像") {
		t.Fatalf("explicit SNI preflight result = %+v", result)
	}
}

func TestWAFW00FPreflightMarksInsecureTLSProfileNotApplicable(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTaskWithOptions("WAF 非标准 TLS 预检", "验证允许证书例外的服务不运行 wafw00f", db.TaskCreateOptions{
		CyberspaceAuthorizationConfirmed: true,
		CyberspaceAuthorizationScopes:    []string{"app.example.invalid"},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.DeleteTaskCascade(task.ID, true, false) })

	previousLookPath := wafw00fLookPath
	t.Cleanup(func() { wafw00fLookPath = previousLookPath })
	wafw00fLookPath = func(string) (string, error) {
		t.Fatal("wafw00f must not run against a profile that allows insecure TLS")
		return "", nil
	}

	tools := NewToolSet(nil, "worker")
	tools.SetAssetStore(d.Assets(), d.Companies())
	tools.SetTaskID(task.ID)
	tools.SetApprovedTaskServices([]approvedTaskService{{
		Host: "app.example.invalid", Port: 443, Scheme: "https", AllowInsecureTLS: true,
	}})
	ctx := WithRunInfo(context.Background(), RunInfo{TaskID: task.ID, NetworkRestricted: true, EgressProxy: "http://127.0.0.1:43111"})
	var activities []db.Activity
	tools.preflightWAFW00F(ctx, &db.Node{}, func(activity db.Activity) { activities = append(activities, activity) })
	if len(activities) != 1 {
		t.Fatalf("activities = %+v", activities)
	}
	var result WAFW00FProbeResult
	if err := json.Unmarshal([]byte(activities[0].Detail), &result); err != nil {
		t.Fatal(err)
	}
	if result.Status != db.TaskCyberspaceWAFStatusNotApplicable {
		t.Fatalf("insecure TLS preflight result = %+v", result)
	}
}

func TestWAFW00FStandardServiceHintRejectsSemanticOverrides(t *testing.T) {
	if !wafw00fStandardServiceHint(db.TaskCyberspaceServiceHint{Protocol: "https", Port: "443"}) {
		t.Fatal("standard HTTPS service was rejected")
	}
	for _, service := range []db.TaskCyberspaceServiceHint{
		{ConnectAddress: "192.0.2.10"},
		{HTTPHost: "legacy.example.invalid"},
		{TLSMode: "none"},
		{TLSMode: "explicit", TLSServerName: "legacy.example.invalid"},
		{AllowInsecureTLS: true},
	} {
		if wafw00fStandardServiceHint(service) {
			t.Fatalf("semantic override was incorrectly treated as standard: %+v", service)
		}
	}
}
