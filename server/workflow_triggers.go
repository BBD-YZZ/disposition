package server

import (
	"fmt"
	"net/http"
	"strings"

	"github.com/BBD-YZZ/disposition/db"
)

// 工作流触发器：把定时 / 事件（发现漏洞、新建任务）绑定到工作流，由 Scheduler 自动发起运行。
// 触发器启动运行前会检查工作流启用、节点图合法且当前没有运行中/待审批的运行，避免堆积。

type workflowTriggerReq struct {
	Enabled           bool   `json:"enabled"`
	IntervalSec       int    `json:"interval_sec"`
	IntervalMessage   string `json:"interval_message"`
	OnFinding         bool   `json:"on_finding"`
	FindingMessage    string `json:"finding_message"`
	OnTaskCreate      bool   `json:"on_task_create"`
	TaskCreateMessage string `json:"task_create_message"`
}

// normalizeWorkflowTriggerReq 归一并校验触发器请求；返回错误文案（空串=通过）。
func normalizeWorkflowTriggerReq(req *workflowTriggerReq) string {
	req.IntervalMessage = strings.TrimSpace(req.IntervalMessage)
	req.FindingMessage = strings.TrimSpace(req.FindingMessage)
	req.TaskCreateMessage = strings.TrimSpace(req.TaskCreateMessage)
	if req.IntervalSec < 0 {
		req.IntervalSec = 0
	}
	if req.IntervalSec > 0 && req.IntervalSec < 5 {
		return "定时间隔不能小于 5 秒（填 0 表示关闭定时触发）"
	}
	if req.IntervalSec == 0 && !req.OnFinding && !req.OnTaskCreate {
		return "至少选择一种触发条件（定时 / 发现漏洞 / 新建任务）"
	}
	return ""
}

func (s *Server) pgListWorkflowTriggers(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, 400, "bad workflow id")
		return
	}
	wf, err := pg.GetWorkflow(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if wf == nil {
		writeErr(w, 404, "工作流不存在")
		return
	}
	list, err := pg.ListWorkflowTriggers(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if list == nil {
		list = []db.WorkflowTrigger{}
	}
	writeJSON(w, 200, map[string]any{"triggers": list})
}

func (s *Server) pgCreateWorkflowTrigger(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, 400, "bad workflow id")
		return
	}
	wf, err := pg.GetWorkflow(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if wf == nil {
		writeErr(w, 404, "工作流不存在")
		return
	}
	var req workflowTriggerReq
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	if msg := normalizeWorkflowTriggerReq(&req); msg != "" {
		writeErr(w, 400, msg)
		return
	}
	tr, err := pg.CreateWorkflowTrigger(&db.WorkflowTrigger{
		WorkflowID:        id,
		Enabled:           req.Enabled,
		IntervalSec:       req.IntervalSec,
		IntervalMessage:   req.IntervalMessage,
		OnFinding:         req.OnFinding,
		FindingMessage:    req.FindingMessage,
		OnTaskCreate:      req.OnTaskCreate,
		TaskCreateMessage: req.TaskCreateMessage,
	})
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, tr)
}

func (s *Server) pgUpdateWorkflowTrigger(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, 400, "bad workflow id")
		return
	}
	tid, ok := pathInt(r, "tid")
	if !ok || tid <= 0 {
		writeErr(w, 400, "bad trigger id")
		return
	}
	var req workflowTriggerReq
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	if msg := normalizeWorkflowTriggerReq(&req); msg != "" {
		writeErr(w, 400, msg)
		return
	}
	updated, err := pg.UpdateWorkflowTrigger(&db.WorkflowTrigger{
		ID:                tid,
		WorkflowID:        id,
		Enabled:           req.Enabled,
		IntervalSec:       req.IntervalSec,
		IntervalMessage:   req.IntervalMessage,
		OnFinding:         req.OnFinding,
		FindingMessage:    req.FindingMessage,
		OnTaskCreate:      req.OnTaskCreate,
		TaskCreateMessage: req.TaskCreateMessage,
	})
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if !updated {
		writeErr(w, 404, "触发器不存在")
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

func (s *Server) pgDeleteWorkflowTrigger(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, 400, "bad workflow id")
		return
	}
	tid, ok := pathInt(r, "tid")
	if !ok || tid <= 0 {
		writeErr(w, 400, "bad trigger id")
		return
	}
	deleted, err := pg.DeleteWorkflowTrigger(id, tid)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"deleted": deleted})
}

// startWorkflowTriggerRun 供调度器按触发器发起一次工作流运行：
// 工作流启用、节点图合法且当前没有 running/awaiting_hitl 运行才会创建并启动。
func (s *Server) startWorkflowTriggerRun(wfID int64, message string, trigger map[string]any) (string, error) {
	if s == nil || s.m == nil || s.m.pg == nil {
		return "", fmt.Errorf("数据库不可用")
	}
	wf, err := s.m.pg.GetWorkflow(wfID)
	if err != nil {
		return "", err
	}
	if wf == nil {
		return "", fmt.Errorf("工作流不存在")
	}
	if !wf.Enabled {
		return "", fmt.Errorf("工作流已禁用")
	}
	g, _, err := parseAndValidateWorkflowGraph(wf.Graph)
	if err != nil {
		return "", err
	}
	inputs := map[string]any{"message": strings.TrimSpace(message)}
	if trigger != nil {
		inputs["trigger"] = trigger
	}
	return s.launchWorkflowRun(wf, g, inputs, true)
}
