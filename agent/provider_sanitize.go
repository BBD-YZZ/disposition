package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"iter"
	"reflect"
	"strings"

	"github.com/Autumn-27/norma/compaction"
	"github.com/Autumn-27/norma/llm"
)

// lostToolResultPlaceholder 是补在缺失工具结果位置上的占位文本。
// 它让模型知道该调用结果丢失，从而不依赖该结果继续，而不是让整轮请求被 provider 拒绝。
const lostToolResultPlaceholder = "[Tool execution result was lost or interrupted; continue without relying on this call.]"

// sanitizingProvider 在 Provider 边界做两件事（不改变任何调用方的业务逻辑）：
//  1. 工具调用配对修复：补齐/清洗 tool_use 与 tool_result，非法 arguments JSON 归一为 {}；
//  2. 上下文超限错误归一：把 provider 返回的"context window / too many tokens"等变体
//     包装成 harness/compaction 能识别的 context length 错误，从而触发 reactive 压缩重试。
type sanitizingProvider struct {
	inner llm.Provider
}

func wrapSanitizingProvider(p llm.Provider) llm.Provider {
	if p == nil {
		return nil
	}
	if _, ok := p.(*sanitizingProvider); ok {
		return p
	}
	return &sanitizingProvider{inner: p}
}

func (p *sanitizingProvider) Stream(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	req = sanitizeCompletionRequest(req)
	return func(yield func(llm.StreamEvent, error) bool) {
		for ev, err := range p.inner.Stream(ctx, req) {
			if err != nil {
				err = normalizeProviderError(err)
			}
			if !yield(ev, err) {
				return
			}
		}
	}
}

func (p *sanitizingProvider) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	req = sanitizeCompletionRequest(req)
	msg, stop, usage, err := p.inner.Complete(ctx, req)
	return msg, stop, usage, normalizeProviderError(err)
}

// normalizeProviderError 把上下文超限错误统一成 compaction.IsOverflow 可识别的形式，
// 保留原始错误链；非超限错误原样返回。
func normalizeProviderError(err error) error {
	if err == nil {
		return nil
	}
	if IsContextOverflowError(err) && !compaction.IsOverflow(err) {
		return fmt.Errorf("context length exceeded: %w", err)
	}
	return err
}

// sanitizeCompletionRequest 返回规范化 Messages 后的请求；无需修复时保持原请求不变。
func sanitizeCompletionRequest(req llm.CompletionRequest) llm.CompletionRequest {
	if len(req.Messages) == 0 {
		return req
	}
	msgs, changed := normalizeProviderMessages(req.Messages)
	if !changed {
		return req
	}
	req.Messages = msgs
	return req
}

// normalizeProviderMessages 保证消息历史对 provider 合法：
//   - 每个 assistant tool_use 都有唯一非空 ID，空/重复 ID 生成确定性补丁 ID；
//   - 非法或空 arguments JSON 改为 {};
//   - assistant tool_use 之后必须紧跟包含对应 tool_result 的 user 消息；缺失补占位，
//     乱序按 tool_use 顺序重排，重复结果去重；
//   - 无对应 assistant tool_use 的孤儿 tool_result 丢弃（保留同消息里的文本块）。
//
// 对已经合法的历史不做任何修改（changed=false，返回原切片），避免影响 prompt cache。
func normalizeProviderMessages(in []llm.Message) ([]llm.Message, bool) {
	out := make([]llm.Message, 0, len(in))
	usedIDs := make(map[string]bool)
	patchCounter := 0
	changed := false

	nextPatchedID := func(msgIdx, blockIdx int) string {
		for {
			id := fmt.Sprintf("toolu_patch_%d_%d", msgIdx, blockIdx)
			if patchCounter > 0 {
				id = fmt.Sprintf("%s_%d", id, patchCounter)
			}
			if !usedIDs[id] {
				usedIDs[id] = true
				return id
			}
			patchCounter++
		}
	}

	for i := 0; i < len(in); i++ {
		m := in[i]
		if m.Role == llm.RoleAssistant && len(m.ToolUses()) > 0 {
			blocks := make([]llm.ContentBlock, len(m.Content))
			copy(blocks, m.Content)
			type pendingUse struct {
				finalID string
				origID  string
			}
			pendings := make([]pendingUse, 0)
			msgChanged := false
			for bi := range blocks {
				b := &blocks[bi]
				if b.Type != llm.BlockToolUse {
					continue
				}
				orig := b.ID
				id := strings.TrimSpace(b.ID)
				if id == "" || usedIDs[id] {
					id = nextPatchedID(i, bi)
					b.ID = id
					msgChanged = true
				} else {
					usedIDs[id] = true
				}
				if len(b.Input) == 0 || !json.Valid(b.Input) {
					b.Input = json.RawMessage("{}")
					msgChanged = true
				}
				pendings = append(pendings, pendingUse{finalID: id, origID: orig})
			}
			if msgChanged {
				changed = true
			}
			out = append(out, llm.Message{Role: m.Role, Content: blocks})

			// 只有紧随其后的 user 消息才可能是结果消息；先收集其中的 tool_result 与其它块。
			var rawResults []llm.ContentBlock
			var trailing []llm.ContentBlock
			nextIsUser := false
			nextHasResult := false
			var nextMsg llm.Message
			if i+1 < len(in) && in[i+1].Role == llm.RoleUser {
				nextIsUser = true
				nextMsg = in[i+1]
				for _, b := range nextMsg.Content {
					if b.Type == llm.BlockToolResult {
						nextHasResult = true
						break
					}
				}
				if nextHasResult {
					for _, b := range nextMsg.Content {
						if b.Type == llm.BlockToolResult {
							rawResults = append(rawResults, b)
						} else {
							trailing = append(trailing, b)
						}
					}
				}
			}

			usedRes := make([]bool, len(rawResults))
			resultBlocks := make([]llm.ContentBlock, len(pendings))
			resultChanged := false
			for pi, pu := range pendings {
				for ri, rb := range rawResults {
					if usedRes[ri] {
						continue
					}
					rid := rb.ToolUseID
					match := false
					switch {
					case pu.finalID != "" && rid == pu.finalID:
						match = true
					case pu.origID != "" && rid == pu.origID:
						match = true
					case pu.origID == "" && rid == "":
						match = true
					}
					if !match {
						continue
					}
					usedRes[ri] = true
					nb := rb
					if nb.ToolUseID != pu.finalID {
						nb.ToolUseID = pu.finalID
						resultChanged = true
					}
					resultBlocks[pi] = nb
					break
				}
			}
			for pi, pu := range pendings {
				if resultBlocks[pi].Type == "" {
					resultBlocks[pi] = llm.ToolResultText(pu.finalID, lostToolResultPlaceholder, false)
					resultChanged = true
				}
			}

			if nextHasResult {
				newContent := append(append([]llm.ContentBlock(nil), resultBlocks...), trailing...)
				if len(newContent) == 0 {
					// 原消息只有孤儿结果（或重复结果被丢光），整条移除。
					changed = true
				} else if !resultChanged && reflect.DeepEqual(newContent, nextMsg.Content) {
					out = append(out, nextMsg)
				} else {
					out = append(out, llm.Message{Role: nextMsg.Role, Content: newContent})
					changed = true
				}
				i++
			} else if nextIsUser {
				// 下一条是无结果的 user 消息（如背景通知）：把占位结果与原内容合并为同一条 user 消息，
				// 避免拼出两条连续 user 消息导致部分 provider 拒绝。
				merged := append(append([]llm.ContentBlock(nil), resultBlocks...), nextMsg.Content...)
				out = append(out, llm.Message{Role: nextMsg.Role, Content: merged})
				changed = true
				i++
			} else {
				// 下一条是 assistant 或已到末尾：插入占位结果 user 消息。
				out = append(out, llm.Message{Role: llm.RoleUser, Content: resultBlocks})
				changed = true
			}
			continue
		}

		if m.Role == llm.RoleUser {
			hasResult := false
			for _, b := range m.Content {
				if b.Type == llm.BlockToolResult {
					hasResult = true
					break
				}
			}
			if !hasResult {
				out = append(out, m)
				continue
			}
			kept := make([]llm.ContentBlock, 0, len(m.Content))
			for _, b := range m.Content {
				if b.Type == llm.BlockToolResult {
					changed = true
					continue
				}
				kept = append(kept, b)
			}
			if len(kept) > 0 {
				out = append(out, llm.Message{Role: m.Role, Content: kept})
			}
			changed = true
			continue
		}
		out = append(out, m)
	}
	if !changed {
		return in, false
	}
	return out, true
}

var _ llm.Provider = (*sanitizingProvider)(nil)
