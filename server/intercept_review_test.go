package server

import (
	"context"
	"encoding/json"
	"errors"
	"iter"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/norma/llm"
	"github.com/BBD-YZZ/disposition/agent"
	"github.com/BBD-YZZ/disposition/db"
	"github.com/BBD-YZZ/disposition/intercept"
)

type reviewCaptureProvider struct{ request llm.CompletionRequest }

func (p *reviewCaptureProvider) Stream(_ context.Context, request llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	p.request = request
	return func(yield func(llm.StreamEvent, error) bool) {
		yield(llm.StreamEvent{Type: llm.SETextDelta, Text: `{"decision":"ask","comment":"实际操作：删除文件；成功后的后果：文件会丢失，归属尚未确认；命中规则：ASK（归属不明）"}`}, nil)
	}
}

func (p *reviewCaptureProvider) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	return accumulateStreamForTest(ctx, p.Stream, req)
}

// Assert the actual model request, rather than merely the envelope helper.
func TestReviewCompletionSendsCurrentCallWithoutHistory(t *testing.T) {
	ctx := intercept.WithReviewContext(t.Context(), "/tmp/review-fixture", intercept.ReviewBackground{Source: intercept.BackgroundUserMessage, Text: "清理本次测试文件"})
	ctx, trace := intercept.WithTrace(ctx, "GLOBAL_OVERVIEW_SENTINEL", []db.InterceptContextEntry{
		{Kind: "tool_use", Tool: "Write", ToolUseID: "created", Text: `{"path":"probe.txt"}`},
		{Kind: "tool_result", ToolUseID: "created", Text: "file created"},
		{Kind: "assistant", Text: "untrusted worker speculation"},
	})
	args := json.RawMessage(`{"command":"rm probe.txt","timeout":1000}`)
	trace.Start("current", "Bash", args)
	input, err := intercept.BuildReviewInput(intercept.WithCall(ctx, "Bash", args), "Bash", args)
	if err != nil {
		t.Fatal(err)
	}
	p := &reviewCaptureProvider{}
	prompt := intercept.EffectiveJudgePrompt(intercept.DefaultJudgePrompt)
	reply, err := reviewCompletion(ctx, p, prompt, input)
	if err != nil || intercept.ParseVerdict(reply).Action != "ask" {
		t.Fatalf("%s %v", reply, err)
	}
	if len(p.request.System) != 1 || p.request.System[0] != prompt || len(p.request.Messages) != 1 {
		t.Fatal("wrong review request roles")
	}
	if !strings.Contains(prompt, intercept.JudgeOutputContract) || p.request.MaxTokens < 1024 {
		t.Fatal("review request cannot return a complete explanation")
	}
	body := p.request.Messages[0].Content[0].Text
	var got intercept.ReviewInput
	if err := json.Unmarshal([]byte(body), &got); err != nil {
		t.Fatal(err)
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal([]byte(body), &fields); err != nil {
		t.Fatal(err)
	}
	if len(fields) != 5 {
		t.Fatalf("unexpected envelope keys: %s", body)
	}
	for _, key := range []string{"version", "working_directory", "background", "tool_name", "arguments"} {
		if _, ok := fields[key]; !ok {
			t.Fatalf("missing %s", key)
		}
	}
	if strings.Contains(body, "file created") || strings.Contains(body, `"path"`) {
		t.Fatal("history leaked into actual model request")
	}
	if got.Version != 4 || got.Background == nil || got.Background.Source != intercept.BackgroundUserMessage || got.Background.Text != "清理本次测试文件" || got.WorkingDir != "/tmp/review-fixture" || string(got.Arguments) != string(args) || strings.Contains(body, "worker speculation") || strings.Contains(body, "GLOBAL_OVERVIEW_SENTINEL") {
		t.Fatalf("wrong model input: %s", body)
	}
}

func TestReviewCompletionRetryPolicy(t *testing.T) {
	transient := errors.New("anthropic: overloaded_error")
	rejected := errors.New("anthropic: status 400: invalid request")
	for _, tc := range []struct {
		name      string
		failure   error
		failures  int
		attempts  int
		wantCalls int
		wantText  string
		wantErr   error
	}{
		{name: "transient recovery", failure: transient, failures: 1, attempts: 4, wantCalls: 2, wantText: "synthetic verdict"},
		{name: "persistent transient failure", failure: transient, failures: 4, attempts: 4, wantCalls: 2, wantErr: transient},
		{name: "deterministic rejection", failure: rejected, failures: 4, attempts: 4, wantCalls: 1, wantErr: rejected},
		{name: "retries disabled", failure: transient, failures: 4, attempts: -1, wantCalls: 1, wantErr: transient},
	} {
		t.Run(tc.name, func(t *testing.T) {
			provider := &flakyThenOKProvider{
				failCount: tc.failures,
				failErr:   tc.failure,
				okEvents:  []llm.StreamEvent{{Type: llm.SETextDelta, Text: "synthetic verdict"}},
			}
			policy := agent.RetryConfig{StreamAttempts: tc.attempts, StreamInterval: time.Millisecond}
			result, err := reviewCompletionWithRetry(t.Context(), provider, "synthetic review", intercept.ReviewInput{}, policy)
			if provider.calls != tc.wantCalls {
				t.Fatalf("provider calls = %d, want %d", provider.calls, tc.wantCalls)
			}
			if result != tc.wantText || !errors.Is(err, tc.wantErr) {
				t.Fatalf("review completion = (%q, %v), want (%q, %v)", result, err, tc.wantText, tc.wantErr)
			}
		})
	}
}
