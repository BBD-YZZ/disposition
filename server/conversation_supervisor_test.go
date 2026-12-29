package server

import (
	"strings"
	"testing"
)

// 交接包最小合法 JSON 片段（目标/范围/成功标准）。
const testSupEnvelope = `"target":"192.168.80.128:6379","scope":"仅只读探测","success_criteria":"给出 PING 与 INFO 输出"`

// TestParseSupervisorAction 覆盖主管决定解析：派发、收尾、围栏、非法角色/缺字段、交接包校验。
func TestParseSupervisorAction(t *testing.T) {
	cases := []struct {
		name    string
		text    string
		want    string
		role    string
		wantErr bool
	}{
		{"派发", `{"action":"delegate","role":"recon","task":"列出工作目录",` + testSupEnvelope + `}`, "delegate", "recon", false},
		{"收尾", `{"action":"final","answer":"结论如下"}`, "final", "", false},
		{"围栏", "```json\n{\"action\":\"delegate\",\"role\":\"verify\",\"task\":\"复核证据\"," + testSupEnvelope + "}\n```", "delegate", "verify", false},
		{"未知角色", `{"action":"delegate","role":"hacker","task":"x",` + testSupEnvelope + `}`, "", "", true},
		{"缺 task", `{"action":"delegate","role":"recon",` + testSupEnvelope + `}`, "", "", true},
		{"缺交接包 target", `{"action":"delegate","role":"recon","task":"列出目录","scope":"x","success_criteria":"y"}`, "", "", true},
		{"缺交接包 scope", `{"action":"delegate","role":"recon","task":"列出目录","target":"x","success_criteria":"y"}`, "", "", true},
		{"缺交接包 success", `{"action":"delegate","role":"recon","task":"列出目录","target":"x","scope":"y"}`, "", "", true},
		{"亲自执行", `{"action":"direct","task":"验证端口","target":"192.168.80.128","scope":"只读","success_criteria":"得到端口状态"}`, "direct", "", false},
		{"亲自执行缺交接包", `{"action":"direct","task":"验证端口"}`, "", "", true},
		{"final 缺 answer", `{"action":"final","answer":"  "}`, "", "", true},
		{"未知 action", `{"action":"think"}`, "", "", true},
		{"非 JSON", `我先看一下目录。`, "", "", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			act, err := parseSupervisorAction(tc.text)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("期望解析失败，实际得到 %+v", act)
				}
				return
			}
			if err != nil {
				t.Fatalf("解析失败: %v", err)
			}
			if act.Action != tc.want || act.Role != tc.role {
				t.Fatalf("解析结果 = %+v，期望 action=%s role=%s", act, tc.want, tc.role)
			}
		})
	}
}

// TestParseSupervisorBatch 覆盖批量派发：tasks 数组、角色小写化、超并行上限截断、空任务报错。
func TestParseSupervisorBatch(t *testing.T) {
	env := `"target":"192.168.80.128","scope":"只读","success_criteria":"给出证据"`
	act, err := parseSupervisorAction(`{"action":"delegate","tasks":[{"role":"recon","task":"列出目录",` + env + `},{"role":"VERIFY","task":"复核证据",` + env + `}]}`)
	if err != nil {
		t.Fatalf("批量派发解析失败: %v", err)
	}
	if len(act.Tasks) != 2 || act.Tasks[0].Role != "recon" || act.Tasks[1].Role != "verify" {
		t.Fatalf("批量派发结果 = %+v", act.Tasks)
	}
	// 单条写法归一化成 1 条 tasks。
	single, err := parseSupervisorAction(`{"action":"delegate","role":"summary","task":"收敛结论",` + env + `}`)
	if err != nil || len(single.Tasks) != 1 || single.Tasks[0].Role != "summary" {
		t.Fatalf("单条派发归一化失败: %+v %v", single, err)
	}
	// 超过并行上限只保留前 3 条。
	over, err := parseSupervisorAction(`{"action":"delegate","tasks":[{"role":"recon","task":"1",` + env + `},{"role":"recon","task":"2",` + env + `},{"role":"verify","task":"3",` + env + `},{"role":"verify","task":"4",` + env + `}]}`)
	if err != nil || len(over.Tasks) != supervisorMaxParallel {
		t.Fatalf("超上限截断失败: %+v %v", over, err)
	}
	// 批量里出现非法角色 / 空任务要报错。
	if _, err := parseSupervisorAction(`{"action":"delegate","tasks":[{"role":"hacker","task":"x",` + env + `}]}`); err == nil {
		t.Fatal("非法角色应报错")
	}
	if _, err := parseSupervisorAction(`{"action":"delegate","tasks":[{"role":"recon","task":"  ",` + env + `}]}`); err == nil {
		t.Fatal("空任务应报错")
	}
	if _, err := parseSupervisorAction(`{"action":"delegate","tasks":[]}`); err == nil {
		t.Fatal("空批次应报错")
	}
}

// TestParseSupervisorCustomRole 覆盖自定义角色校验回调与交接包缺失提示。
func TestParseSupervisorCustomRole(t *testing.T) {
	env := `"target":"t","scope":"s","success_criteria":"c"`
	exists := func(role string) bool { return role == "custom" }
	if _, err := parseSupervisorActionWithRoles(`{"action":"delegate","role":"custom","task":"x",`+env+`}`, exists); err != nil {
		t.Fatalf("自定义角色应可用: %v", err)
	}
	if _, err := parseSupervisorActionWithRoles(`{"action":"delegate","role":"other","task":"x",`+env+`}`, exists); err == nil {
		t.Fatal("未注册角色应报错")
	}
	_, err := parseSupervisorAction(`{"action":"delegate","role":"recon","task":"x","target":"t"}`)
	if err == nil || !strings.Contains(err.Error(), "scope") || !strings.Contains(err.Error(), "success_criteria") {
		t.Fatalf("错误信息应指出缺失字段，实际 %v", err)
	}
}

// TestSupervisorBatch 覆盖本轮实际执行的派发裁剪：关闭并行只留首个、超出剩余次数截断。
func TestSupervisorBatch(t *testing.T) {
	tasks := []supervisorTask{{Role: "recon", Task: "a"}, {Role: "verify", Task: "b"}, {Role: "summary", Task: "c"}}
	batch, dp, dl := supervisorBatch(tasks, false, 4)
	if len(batch) != 1 || dp != 2 || dl != 0 {
		t.Fatalf("关闭并行应只留首个: batch=%d dp=%d dl=%d", len(batch), dp, dl)
	}
	batch, dp, dl = supervisorBatch(tasks, true, 4)
	if len(batch) != 3 || dp != 0 || dl != 0 {
		t.Fatalf("开启并行应全部执行: batch=%d dp=%d dl=%d", len(batch), dp, dl)
	}
	batch, dp, dl = supervisorBatch(tasks, true, 2)
	if len(batch) != 2 || dp != 0 || dl != 1 {
		t.Fatalf("应按剩余次数截断: batch=%d dp=%d dl=%d", len(batch), dp, dl)
	}
	batch, dp, dl = supervisorBatch(tasks, true, 0)
	if len(batch) != 0 || dl != 3 {
		t.Fatalf("次数用尽应全部丢弃: batch=%d dp=%d dl=%d", len(batch), dp, dl)
	}
}
