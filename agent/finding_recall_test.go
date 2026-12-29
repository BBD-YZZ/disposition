package agent

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/BBD-YZZ/disposition/db"
)

// recallFakeSearcher 按关键词返回不同命中，用来验证多关键词合并/去重。
type recallFakeSearcher struct {
	hits    map[string][]*db.FindingSearchHit
	err     error
	queries []db.FindingSearchQuery
}

func (f *recallFakeSearcher) SearchFindings(q db.FindingSearchQuery) ([]*db.FindingSearchHit, error) {
	f.queries = append(f.queries, q)
	if f.err != nil {
		return nil, f.err
	}
	return f.hits[q.Query], nil
}

// recallOn 在测试期间打开注入开关。
func recallOn(t *testing.T) {
	t.Helper()
	prev := FindingRecallEnabled
	FindingRecallEnabled = func() bool { return true }
	t.Cleanup(func() { FindingRecallEnabled = prev })
}

func hasKeyword(kw []string, want string) bool {
	for _, k := range kw {
		if k == want {
			return true
		}
	}
	return false
}

// 漏洞词表优先命中，数量受 recallMaxKeywords 约束。
func TestExtractRecallKeywords(t *testing.T) {
	kw := extractRecallKeywords("对后台系统做 SQL注入 与 越权 测试，目标是 https://admin.example.com:8443/login")
	if !hasKeyword(kw, "sql注入") {
		t.Fatalf("未抽出 sql注入: %v", kw)
	}
	if !hasKeyword(kw, "越权") {
		t.Fatalf("未抽出 越权: %v", kw)
	}
	if len(kw) > recallMaxKeywords {
		t.Fatalf("关键词超上限 %d: %v", recallMaxKeywords, kw)
	}
}

// JSON 字段名不能被当成关键词，IP/主机名可以。
func TestExtractRecallKeywordsSkipsJSONFields(t *testing.T) {
	kw := extractRecallKeywords(`{"title":"探一下","summary":"看看","target":"10.0.0.5","payload":{}}`)
	for _, bad := range []string{"title", "summary", "target", "payload"} {
		if hasKeyword(kw, bad) {
			t.Fatalf("停用词 %q 被当成关键词: %v", bad, kw)
		}
	}
	if !hasKeyword(kw, "10.0.0.5") {
		t.Fatalf("目标 IP 未被保留: %v", kw)
	}
}

// 空文本不产生查询，避免对空关键词发 SQL（SearchFindings 会直接报错）。
func TestExtractRecallKeywordsEmpty(t *testing.T) {
	if kw := extractRecallKeywords("", "  "); len(kw) != 0 {
		t.Fatalf("空文本应无关键词，得到 %v", kw)
	}
}

// 开关关闭（nil）时不注入。
func TestFindingRecallBlockDisabled(t *testing.T) {
	prev := FindingRecallEnabled
	FindingRecallEnabled = nil
	t.Cleanup(func() { FindingRecallEnabled = prev })
	f := &recallFakeSearcher{hits: map[string][]*db.FindingSearchHit{"sql注入": {{ID: 1, Name: "x"}}}}
	if blk := findingRecallBlock(f, 7, "SQL注入"); blk != "" {
		t.Fatalf("关闭时应为空，得到 %q", blk)
	}
	if len(f.queries) != 0 {
		t.Fatalf("关闭时不应发起检索，实际 %v", f.queries)
	}
}

// 无检索器时静默跳过（auto/pentest 之外的构造路径可能没注入）。
func TestFindingRecallBlockWithoutSearcher(t *testing.T) {
	recallOn(t)
	if blk := findingRecallBlock(nil, 7, "SQL注入"); blk != "" {
		t.Fatalf("无检索器时应为空，得到 %q", blk)
	}
}

// 命中渲染：含标题、条目、任务名与相似度排序；总长度受预算约束。
func TestFindingRecallBlockRendersAndBudgets(t *testing.T) {
	recallOn(t)
	long := strings.Repeat("证据", 300)
	f := &recallFakeSearcher{hits: map[string][]*db.FindingSearchHit{
		"sql注入": {
			{ID: 2, VulnClass: "SQL注入", Name: "登录处报错注入", Severity: "高危", TaskName: "历史任务A", Snippet: long, Score: 0.9},
			{ID: 3, VulnClass: "SQL注入", Name: "另一处注入", Severity: "中危", TaskName: "历史任务B", Snippet: "布尔盲注", Score: 0.5},
		},
	}}
	blk := findingRecallBlock(f, 7, "对后台做 sql注入 测试")
	if blk == "" {
		t.Fatal("有关键词与命中时应产出注入块")
	}
	for _, want := range []string{"历史同类漏洞", "#2", "登录处报错注入", "历史任务A", "#3"} {
		if !strings.Contains(blk, want) {
			t.Fatalf("注入块缺少 %q:\n%s", want, blk)
		}
	}
	if n := runeLen(blk); n > recallMaxChars {
		t.Fatalf("注入块超预算: %d > %d", n, recallMaxChars)
	}
	if strings.Contains(blk, strings.Repeat("证据", 200)) {
		t.Fatal("摘要应被截断，不能整段塞入")
	}
}

// 多个关键词命中同一条发现时只注入一次（保留相似度更高的那次）。
func TestFindingRecallBlockDedupesAcrossKeywords(t *testing.T) {
	recallOn(t)
	f := &recallFakeSearcher{hits: map[string][]*db.FindingSearchHit{
		"sql注入": {{ID: 9, Name: "重复条目", Score: 0.4}},
		"越权":    {{ID: 9, Name: "重复条目", Score: 0.8}, {ID: 10, Name: "另一条", Score: 0.3}},
	}}
	blk := findingRecallBlock(f, 7, "sql注入 与 越权 都看看")
	if got := strings.Count(blk, "#9"); got != 1 {
		t.Fatalf("同一条发现应只出现一次，实际 %d 次:\n%s", got, blk)
	}
	if !strings.Contains(blk, "#10") {
		t.Fatalf("应包含第二个关键词的命中:\n%s", blk)
	}
	if strings.Index(blk, "#9") > strings.Index(blk, "#10") {
		t.Fatalf("应按相似度降序（#9 得分更高，应在前）:\n%s", blk)
	}
}

// 检索出错时返回空，不影响本轮规划/执行。
func TestFindingRecallBlockSwallowsError(t *testing.T) {
	recallOn(t)
	f := &recallFakeSearcher{err: errors.New("db down")}
	if blk := findingRecallBlock(f, 7, "sql注入"); blk != "" {
		t.Fatalf("检索出错时不应注入，得到 %q", blk)
	}
}

// 零命中不注入（不给只有提示语的空块）。
func TestFindingRecallBlockNoHits(t *testing.T) {
	recallOn(t)
	f := &recallFakeSearcher{hits: map[string][]*db.FindingSearchHit{}}
	if blk := findingRecallBlock(f, 7, "sql注入"); blk != "" {
		t.Fatalf("零命中时不应注入，得到 %q", blk)
	}
}

// planner 同一任务关键词签名不变时只注入一次，换了关键词才再注入。
func TestPlannerRecallForRoundDedupes(t *testing.T) {
	recallOn(t)
	f := &recallFakeSearcher{hits: map[string][]*db.FindingSearchHit{
		"sql注入": {{ID: 1, Name: "历史注入"}},
		"越权":    {{ID: 2, Name: "历史越权"}},
	}}
	p := NewPlanner(nil, "", "", nil, 0, 0)
	p.SetFindingSearcher(f)
	if blk := p.recallForRound(7, "sql注入"); blk == "" {
		t.Fatal("首次应注入")
	}
	if blk := p.recallForRound(7, "sql注入"); blk != "" {
		t.Fatalf("关键词未变时不应重复注入，得到 %q", blk)
	}
	if blk := p.recallForRound(7, "越权"); blk == "" {
		t.Fatal("关键词变化后应重新注入")
	}
	// 不同任务互不影响（签名按 taskID 分开记）。
	if blk := p.recallForRound(8, "sql注入"); blk == "" {
		t.Fatal("另一个任务应独立注入")
	}
}

// 排除本任务是硬要求：注入看起来像「历史」的东西必须来自别的任务。
func TestRecallFindingsExcludesCurrentTask(t *testing.T) {
	recallOn(t)
	f := &recallFakeSearcher{hits: map[string][]*db.FindingSearchHit{"sql注入": {{ID: 1, Name: "x"}}}}
	findingRecallBlock(f, 42, "sql注入")
	if len(f.queries) == 0 {
		t.Fatal("应发起检索")
	}
	if got := f.queries[0]; got.ExcludeTask != 42 || got.Query != "sql注入" {
		t.Fatalf("检索参数不对: %+v", got)
	}
}

// 真库链路：关键词抽取 → SearchFindings → 渲染 → planner 签名去重（不调 LLM）。
func TestRecallForRoundAgainstDB(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	tk, err := d.CreateTask("检索注入联调-"+time.Now().Format("150405.000"), "目标", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(tk.ID)
	fid, err := d.AddFinding(tk.ID, 0, "命令执行", "检索注入联调样本", "critical", "shiro 默认密钥导致命令执行", "poc", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = d.Exec(`DELETE FROM findings WHERE id=$1`, fid) }()

	recallOn(t)
	p := NewPlanner(nil, "", "", nil, 0, 0)
	p.SetFindingSearcher(d)
	// 用一个不存在的「当前任务」id 检索，等价于「别的任务交出的历史」。
	otherTask := tk.ID + 999999
	blk := p.recallForRound(otherTask, "做一次命令执行 与 反序列化 测试")
	if !strings.Contains(blk, "检索注入联调样本") {
		t.Fatalf("真库历史样本未注入:\n%s", blk)
	}
	if again := p.recallForRound(otherTask, "做一次命令执行 与 反序列化 测试"); again != "" {
		t.Fatalf("同一任务关键词未变时不应重复注入:\n%s", again)
	}
	// 本任务自身的发现不能当成「历史」注入。
	p2 := NewPlanner(nil, "", "", nil, 0, 0)
	p2.SetFindingSearcher(d)
	if self := p2.recallForRound(tk.ID, "做一次命令执行 与 反序列化 测试"); strings.Contains(self, "检索注入联调样本") {
		t.Fatalf("本任务的发现被当成历史注入了:\n%s", self)
	}
}
