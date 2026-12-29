package agent

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/BBD-YZZ/disposition/knowledge"
)

type fakeKnowledgeSearcher struct {
	hits    []knowledge.Hit
	err     error
	lastQ   string
	lastCat string
	lastTop int
}

func (f *fakeKnowledgeSearcher) SearchKnowledge(_ context.Context, query, category string, topK int) ([]knowledge.Hit, error) {
	f.lastQ, f.lastCat, f.lastTop = query, category, topK
	if f.err != nil {
		return nil, f.err
	}
	if topK > 0 && len(f.hits) > topK {
		return f.hits[:topK], nil
	}
	return f.hits, nil
}

func TestSearchKnowledgeTool(t *testing.T) {
	ts := NewToolSet(nil, "")
	// 未注入检索器 → 明确的不可用提示，不 panic。
	res, err := ts.searchKnowledge().Call(context.Background(), json.RawMessage(`{"query":"sql注入"}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	if !res.IsError || !strings.Contains(res.Flatten(), "不可用") {
		t.Fatalf("want unavailable error, got IsError=%v %q", res.IsError, res.Flatten())
	}

	fake := &fakeKnowledgeSearcher{hits: []knowledge.Hit{
		{ChunkID: 11, DocumentID: 2, ChunkIndex: 1, Title: "SQL 注入手册", Category: "漏洞原理", Heading: "盲注", Content: strings.Repeat("布尔盲注通过页面差异判断。", 120), Score: 0.82},
	}}
	ts.SetKnowledgeSearcher(fake)

	// 空 query 拒绝。
	res, err = ts.searchKnowledge().Call(context.Background(), json.RawMessage(`{"query":"  "}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	if !res.IsError || !strings.Contains(res.Flatten(), "query 不能为空") {
		t.Fatalf("want empty query error, got IsError=%v %q", res.IsError, res.Flatten())
	}

	// 正常调用：透传 category、top_k 上限裁剪、返回内容截断。
	out := callReadJSON(t, ts.searchKnowledge(), `{"query":"布尔盲注","category":"漏洞原理","top_k":99}`).(map[string]any)
	if fake.lastQ != "布尔盲注" || fake.lastCat != "漏洞原理" || fake.lastTop != knowledgeToolMaxTopK {
		t.Fatalf("args not forwarded/clamped: q=%q cat=%q top=%d", fake.lastQ, fake.lastCat, fake.lastTop)
	}
	if out["count"].(float64) != 1 {
		t.Fatalf("count wrong: %v", out)
	}
	hit := out["hits"].([]any)[0].(map[string]any)
	content := hit["content"].(string)
	if !strings.Contains(content, "布尔盲注") || runeLen(content) > knowledgeToolHitRunes+1 {
		t.Fatalf("content not clipped properly: len=%d", runeLen(content))
	}
	if hit["title"] != "SQL 注入手册" || hit["heading"] != "盲注" {
		t.Fatalf("hit metadata wrong: %v", hit)
	}

	// 零命中：返回 count=0 与提示。
	fake.hits = nil
	out = callReadJSON(t, ts.searchKnowledge(), `{"query":"不存在的主题"}`).(map[string]any)
	if out["count"].(float64) != 0 || out["hint"] == nil {
		t.Fatalf("empty result should carry hint: %v", out)
	}
}

func TestKnowledgeRecallBlock(t *testing.T) {
	old := KnowledgeRecallEnabled
	t.Cleanup(func() { KnowledgeRecallEnabled = old })
	KnowledgeRecallEnabled = func() bool { return true }

	fake := &fakeKnowledgeSearcher{hits: []knowledge.Hit{
		{ChunkID: 1, DocumentID: 1, Title: "Log4j 利用指南", Category: "漏洞原理", Heading: "JNDI", Content: "通过 ldap 注入加载远程类。", Score: 0.7},
		{ChunkID: 2, DocumentID: 2, Title: "低相关片段", Content: "不应被注入的弱相关文本。", Score: 0.05},
	}}
	blk := KnowledgeRecallBlock(context.Background(), fake, "log4j jndi 利用")
	if !strings.Contains(blk, "平台知识库检索") || !strings.Contains(blk, "Log4j 利用指南") || !strings.Contains(blk, "ldap 注入") {
		t.Fatalf("recall block missing expected content: %q", blk)
	}
	if strings.Contains(blk, "低相关片段") {
		t.Fatalf("low-score hit should be filtered: %q", blk)
	}
	if !strings.Contains(blk, "必须结合目标实测") {
		t.Fatalf("tail reminder missing: %q", blk)
	}
	if n := runeLen(blk); n > kbRecallMaxChars {
		t.Fatalf("block exceeds budget: %d > %d", n, kbRecallMaxChars)
	}

	// 关闭开关 / 无检索器 / 检索报错 / 零命中：一律不注入。
	KnowledgeRecallEnabled = func() bool { return false }
	if got := KnowledgeRecallBlock(context.Background(), fake, "log4j"); got != "" {
		t.Fatalf("disabled should return empty, got %q", got)
	}
	KnowledgeRecallEnabled = func() bool { return true }
	if got := KnowledgeRecallBlock(context.Background(), nil, "log4j"); got != "" {
		t.Fatalf("nil searcher should return empty, got %q", got)
	}
	if got := KnowledgeRecallBlock(context.Background(), &fakeKnowledgeSearcher{err: context.DeadlineExceeded}, "log4j"); got != "" {
		t.Fatalf("search error should return empty, got %q", got)
	}
	if got := KnowledgeRecallBlock(context.Background(), &fakeKnowledgeSearcher{}, "log4j"); got != "" {
		t.Fatalf("no hits should return empty, got %q", got)
	}
}

func TestKnowledgeRecallQueryClause(t *testing.T) {
	// 没有命中内置安全词表时，取第一个有效分句（截断到 80 字），避免整段口语冲散检索词。
	if got := knowledgeRecallQuery("布尔盲注怎么判断？请用两句话说明判断步骤"); got != "布尔盲注怎么判断" {
		t.Fatalf("clause query = %q", got)
	}
	// 命中内置词表时用关键词拼查询串。
	if got := knowledgeRecallQuery("帮我看看 log4j 怎么利用"); got != "log4j" {
		t.Fatalf("keyword query = %q", got)
	}
	long := strings.Repeat("很长的口语描述", 40)
	if got := knowledgeRecallQuery(long); runeLen(got) > kbRecallQueryRunes+1 {
		t.Fatalf("long query should be clipped, got %d runes", runeLen(got))
	}
	if got := knowledgeRecallQuery("   "); got != "" {
		t.Fatalf("blank text should yield empty query, got %q", got)
	}
}

func TestPlannerKnowledgeRecallDedup(t *testing.T) {
	old := KnowledgeRecallEnabled
	t.Cleanup(func() { KnowledgeRecallEnabled = old })
	KnowledgeRecallEnabled = func() bool { return true }

	fake := &fakeKnowledgeSearcher{hits: []knowledge.Hit{
		{ChunkID: 1, DocumentID: 1, Title: "命令执行绕过", Content: "${IFS} 绕过空格过滤。", Score: 0.8},
	}}
	p := &Planner{knowledge: fake, kbSig: map[int64]string{}}

	blk := p.knowledgeRecallForRound(context.Background(), 7, "做一次命令执行测试")
	if blk == "" {
		t.Fatal("first round should inject knowledge block")
	}
	if again := p.knowledgeRecallForRound(context.Background(), 7, "做一次命令执行测试"); again != "" {
		t.Fatalf("same signature should not re-inject: %q", again)
	}
	if other := p.knowledgeRecallForRound(context.Background(), 7, "做一次 sql注入 测试"); other == "" {
		t.Fatal("changed query should inject again")
	}
	if otherTask := p.knowledgeRecallForRound(context.Background(), 8, "做一次命令执行测试"); otherTask == "" {
		t.Fatal("different task should inject independently")
	}
}
