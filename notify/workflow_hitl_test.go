package notify

import "testing"

// TestMatchWorkflowHitl 校验工作流 HITL 通知默认不推、只在渠道显式开启 on_workflow_hitl 时命中，
// 且不受漏洞任务/资产/级别过滤条件影响。
func TestMatchWorkflowHitl(t *testing.T) {
	ev := Snapshot{Kind: EventWorkflowHitl, Severity: "high", VulnClass: "工作流审批"}
	if Match(Filter{}, ev) {
		t.Fatal("未开启 on_workflow_hitl 的渠道不应收到工作流待审批通知")
	}
	if Match(Filter{OnStatusChange: true, OnLLMError: true}, ev) {
		t.Fatal("其他事件开关不应放行工作流待审批通知")
	}
	if !Match(Filter{OnWorkflowHitl: true}, ev) {
		t.Fatal("开启 on_workflow_hitl 的渠道应命中")
	}
	strict := Filter{OnWorkflowHitl: true, MinSeverity: "critical", TaskIDs: []int64{99}, VulnClassExclude: []string{"审批"}}
	if !Match(strict, ev) {
		t.Fatal("工作流待审批通知不应受漏洞级别/任务/类型过滤影响")
	}
}
