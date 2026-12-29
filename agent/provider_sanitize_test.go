package agent

import (
	"context"
	"encoding/json"
	"errors"
	"iter"
	"reflect"
	"strings"
	"testing"

	"github.com/Autumn-27/norma/compaction"
	"github.com/Autumn-27/norma/llm"
)

func toolUseBlock(id, name, input string) llm.ContentBlock {
	return llm.ContentBlock{Type: llm.BlockToolUse, ID: id, Name: name, Input: json.RawMessage(input)}
}

func toolResultBlock(id, text string) llm.ContentBlock {
	return llm.ToolResultText(id, text, false)
}

func TestNormalizeProviderMessagesValidHistoryUnchanged(t *testing.T) {
	msgs := []llm.Message{
		llm.UserText("查一下"),
		{Role: llm.RoleAssistant, Content: []llm.ContentBlock{
			llm.TextBlock("我先执行"),
			toolUseBlock("call_1", "Bash", `{"command":"ls"}`),
		}},
		{Role: llm.RoleUser, Content: []llm.ContentBlock{toolResultBlock("call_1", "ok")}},
		{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock("完成")}},
	}
	got, changed := normalizeProviderMessages(msgs)
	if changed {
		t.Fatalf("valid history should not be changed: %+v", got)
	}
	if !reflect.DeepEqual(got, msgs) {
		t.Fatalf("valid history mutated:\n got=%+v\nwant=%+v", got, msgs)
	}
}

func TestNormalizeProviderMessagesRepairsToolPairs(t *testing.T) {
	t.Run("missing result inserts placeholder", func(t *testing.T) {
		msgs := []llm.Message{
			{Role: llm.RoleAssistant, Content: []llm.ContentBlock{toolUseBlock("call_1", "Bash", `{"command":"ls"}`)}},
			{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock("继续")}},
		}
		got, changed := normalizeProviderMessages(msgs)
		if !changed || len(got) != 3 {
			t.Fatalf("changed=%v len=%d from=%+v", changed, len(got), got)
		}
		if got[1].Role != llm.RoleUser || len(got[1].Content) != 1 {
			t.Fatalf("expected synthetic user result message: %+v", got[1])
		}
		tr := got[1].Content[0]
		if tr.Type != llm.BlockToolResult || tr.ToolUseID != "call_1" {
			t.Fatalf("bad placeholder block: %+v", tr)
		}
		if len(tr.Content) == 0 || !strings.Contains(tr.Content[0].Text, "lost or interrupted") {
			t.Fatalf("placeholder text missing: %+v", tr)
		}
	})

	t.Run("missing result before user text merges into one user message", func(t *testing.T) {
		msgs := []llm.Message{
			{Role: llm.RoleAssistant, Content: []llm.ContentBlock{toolUseBlock("call_1", "Bash", `{}`)}},
			llm.UserText("后台通知：任务完成"),
		}
		got, changed := normalizeProviderMessages(msgs)
		if !changed || len(got) != 2 {
			t.Fatalf("changed=%v len=%d", changed, len(got))
		}
		if len(got[1].Content) != 2 {
			t.Fatalf("expected placeholder result + original text in one user message: %+v", got[1])
		}
		if got[1].Content[0].Type != llm.BlockToolResult || got[1].Content[1].Type != llm.BlockText {
			t.Fatalf("unexpected merged content: %+v", got[1].Content)
		}
	})

	t.Run("empty id and invalid arguments repaired and paired", func(t *testing.T) {
		msgs := []llm.Message{
			{Role: llm.RoleAssistant, Content: []llm.ContentBlock{toolUseBlock("", "Bash", `{"command":`)}},
			{Role: llm.RoleUser, Content: []llm.ContentBlock{toolResultBlock("", "ok")}},
		}
		got, changed := normalizeProviderMessages(msgs)
		if !changed || len(got) != 2 {
			t.Fatalf("changed=%v len=%d", changed, len(got))
		}
		use := got[0].Content[0]
		res := got[1].Content[0]
		if use.ID == "" || !strings.HasPrefix(use.ID, "toolu_patch_") {
			t.Fatalf("empty id not patched: %q", use.ID)
		}
		if string(use.Input) != "{}" {
			t.Fatalf("invalid arguments not normalized: %s", use.Input)
		}
		if res.ToolUseID != use.ID || res.Content[0].Text != "ok" {
			t.Fatalf("result should pair with patched id: %+v vs %q", res, use.ID)
		}
		// 再次规范化应幂等。
		again, changedAgain := normalizeProviderMessages(got)
		if changedAgain || !reflect.DeepEqual(again, got) {
			t.Fatalf("normalization not idempotent: changed=%v", changedAgain)
		}
	})

	t.Run("orphan result removed and text preserved", func(t *testing.T) {
		msgs := []llm.Message{
			{Role: llm.RoleUser, Content: []llm.ContentBlock{
				toolResultBlock("ghost", "stale"),
				llm.TextBlock("补充说明"),
			}},
		}
		got, changed := normalizeProviderMessages(msgs)
		if !changed || len(got) != 1 || len(got[0].Content) != 1 {
			t.Fatalf("orphan result should be dropped, got %+v", got)
		}
		if got[0].Content[0].Type != llm.BlockText || got[0].Content[0].Text != "补充说明" {
			t.Fatalf("text block should remain: %+v", got[0].Content)
		}
	})

	t.Run("duplicate and out-of-order results normalized", func(t *testing.T) {
		msgs := []llm.Message{
			{Role: llm.RoleAssistant, Content: []llm.ContentBlock{
				toolUseBlock("a", "Read", `{}`),
				toolUseBlock("b", "Read", `{}`),
			}},
			{Role: llm.RoleUser, Content: []llm.ContentBlock{
				toolResultBlock("b", "result-b"),
				toolResultBlock("a", "result-a"),
				toolResultBlock("a", "duplicate-a"),
			}},
		}
		got, changed := normalizeProviderMessages(msgs)
		if !changed || len(got) != 2 || len(got[1].Content) != 2 {
			t.Fatalf("changed=%v messages=%+v", changed, got)
		}
		if got[1].Content[0].ToolUseID != "a" || got[1].Content[1].ToolUseID != "b" {
			t.Fatalf("results should follow tool_use order: %+v", got[1].Content)
		}
		if got[1].Content[0].Content[0].Text != "result-a" || got[1].Content[1].Content[0].Text != "result-b" {
			t.Fatalf("result contents mangled: %+v", got[1].Content)
		}
	})
}

type captureProvider struct {
	lastReq     llm.CompletionRequest
	completeErr error
	streamErr   error
	streamEvs   []llm.StreamEvent
}

func (p *captureProvider) Complete(_ context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	p.lastReq = req
	return llm.Message{}, "", llm.Usage{}, p.completeErr
}

func (p *captureProvider) Stream(_ context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	p.lastReq = req
	return func(yield func(llm.StreamEvent, error) bool) {
		for _, ev := range p.streamEvs {
			if !yield(ev, nil) {
				return
			}
		}
		if p.streamErr != nil {
			yield(llm.StreamEvent{}, p.streamErr)
		}
	}
}

func TestSanitizingProviderWrapsAndNormalizesOverflow(t *testing.T) {
	inner := &captureProvider{}
	prov := wrapSanitizingProvider(inner)

	// Complete: 请求被规范化。
	msgs := []llm.Message{
		{Role: llm.RoleAssistant, Content: []llm.ContentBlock{toolUseBlock("call_1", "Bash", `{"x":`)}},
	}
	if _, _, _, err := prov.Complete(context.Background(), llm.CompletionRequest{Messages: msgs}); err != nil {
		t.Fatal(err)
	}
	if len(inner.lastReq.Messages) != 2 || len(inner.lastReq.Messages[1].Content) == 0 {
		t.Fatalf("Complete should receive sanitized messages: %+v", inner.lastReq.Messages)
	}

	// 上下文超限变体（compaction.IsOverflow 原本不识别）会补上可识别前缀并保留原错误链。
	original := errors.New("input exceeds the model context window")
	inner.completeErr = original
	_, _, _, err := prov.Complete(context.Background(), llm.CompletionRequest{})
	if err == nil || !compaction.IsOverflow(err) || !errors.Is(err, original) {
		t.Fatalf("overflow error should be normalized and wrapped: %v", err)
	}

	// 普通错误原样返回。
	plain := errors.New("status 401: invalid api key")
	inner.completeErr = plain
	_, _, _, err = prov.Complete(context.Background(), llm.CompletionRequest{})
	if !errors.Is(err, plain) || compaction.IsOverflow(err) {
		t.Fatalf("plain error should pass through: %v", err)
	}

	// Stream: 同样归一化流内超限错误。
	inner.streamErr = errors.New("too many tokens in prompt")
	var gotErr error
	for _, err := range prov.Stream(context.Background(), llm.CompletionRequest{Messages: msgs}) {
		if err != nil {
			gotErr = err
		}
	}
	if gotErr == nil || !compaction.IsOverflow(gotErr) {
		t.Fatalf("stream overflow error should be normalized: %v", gotErr)
	}
}

var _ llm.Provider = (*captureProvider)(nil)
