package server

import (
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"strings"

	"github.com/BBD-YZZ/disposition/db"
)

// orchestrationRole 是专家协作（supervisor）可派发的子角色定义。
// 内置角色写在代码里；自定义角色持久化在 orchestration_roles 表，重启后仍可用。
type orchestrationRole struct {
	Key          string   `json:"key"`
	Label        string   `json:"label"`
	Description  string   `json:"description"`
	Prompt       string   `json:"prompt"`
	AllowedTools []string `json:"allowed_tools"`
	DeniedTools  []string `json:"denied_tools,omitempty"`
	MaxTurns     int      `json:"max_turns"`
	Enabled      bool     `json:"enabled"`
	Builtin      bool     `json:"builtin"`
}

// builtinOrchestrationRoles 返回内置子角色（不可删除；自定义角色不能覆盖同名 key）。
func builtinOrchestrationRoles() map[string]orchestrationRole {
	return map[string]orchestrationRole{
		"recon": {
			Key: "recon", Label: "侦察",
			Description: "信息收集与事实确认（目录/文件/配置/端口/指纹/日志等），只读优先",
			Prompt: "你是「侦察」子角色：负责信息收集与事实确认（目录/文件/配置/端口/指纹/日志等）。" +
				"优先只读操作，命令要短小可复核；不做写入或破坏性动作；不做最终结论。",
			AllowedTools: []string{},
			DeniedTools:  []string{"Write", "Edit", "report_finding", "record_fact", "insert_assets", "update_finding_report", "upsert_project_fact"},
			Enabled:      true, Builtin: true,
		},
		"verify": {
			Key: "verify", Label: "验证",
			Description: "复核结论与证据（复现步骤、命令输出、引用位置）",
			Prompt: "你是「验证」子角色：负责复核结论与证据（复现步骤、命令输出、引用位置）。" +
				"必须给出可复现的检查命令与观察结果，明确指出证据不足或不成立的部分。",
			AllowedTools: []string{},
			DeniedTools:  []string{"Write", "Edit", "record_fact", "insert_assets", "update_finding_report", "upsert_project_fact"},
			Enabled:      true, Builtin: true,
		},
		"exploit": {
			Key: "exploit", Label: "利用",
			Description: "在已确认漏洞上做可复现的影响验证（只读/低破坏优先）",
			Prompt: "你是「利用」子角色：在已确认的漏洞基础上做可复现的影响验证（只读或低破坏优先，禁止破坏性写入）。" +
				"必须给出 PoC 步骤、命令或请求与观察结果，说明实际影响范围、边界与失败条件；不编造输出。",
			AllowedTools: []string{},
			DeniedTools:  []string{"update_finding_report", "insert_assets", "upsert_project_fact"},
			Enabled:      true, Builtin: true,
		},
		"summary": {
			Key: "summary", Label: "汇总",
			Description: "把已有事实收敛成结构化结论（结论/证据/未决问题/下一步）",
			Prompt: "你是「汇总」子角色：把已有事实收敛成结构化结论（结论 / 证据 / 未决问题 / 下一步建议）。" +
				"只基于给定任务与事实，不要臆测；不清楚就写「未确认」。不要修改漏洞记录或交付报告（不要调用 update_finding_report）。",
			AllowedTools: []string{},
			DeniedTools:  []string{"update_finding_report", "Write", "Edit", "Bash", "report_finding", "record_fact", "insert_assets", "upsert_project_fact"},
			Enabled:      true, Builtin: true,
		},
	}
}

// orchestrationRoleMap 合并内置角色与自定义角色（自定义不能覆盖内置 key）。
func (s *Server) orchestrationRoleMap() map[string]orchestrationRole {
	out := builtinOrchestrationRoles()
	if s == nil || s.m == nil || s.m.pg == nil {
		return out
	}
	list, err := s.m.pg.ListOrchestrationRoles()
	if err != nil {
		log.Printf("[orch] 读取自定义编辑角色失败: %v", err)
		return out
	}
	for _, r := range list {
		key := normalizeRoleKey(r.Key)
		if key == "" {
			continue
		}
		if _, builtin := out[key]; builtin {
			continue
		}
		out[key] = orchestrationRole{
			Key: key, Label: strings.TrimSpace(r.Label), Description: strings.TrimSpace(r.Description),
			Prompt: strings.TrimSpace(r.Prompt), AllowedTools: append([]string(nil), r.AllowedTools...),
			DeniedTools: append([]string(nil), r.DeniedTools...),
			MaxTurns:    r.MaxTurns, Enabled: r.Enabled, Builtin: false,
		}
	}
	return out
}

// orchestrationRole 按 key 读取单个角色；不存在或已停用返回 false。
func (s *Server) orchestrationRole(key string) (orchestrationRole, bool) {
	key = normalizeRoleKey(key)
	roles := s.orchestrationRoleMap()
	r, ok := roles[key]
	if !ok || (!r.Enabled && !r.Builtin) {
		return orchestrationRole{}, false
	}
	return r, true
}

// activeOrchestrationRoles 返回可派发的角色（内置始终可用；自定义按 enabled）。
func (s *Server) activeOrchestrationRoles() map[string]orchestrationRole {
	out := map[string]orchestrationRole{}
	for key, r := range s.orchestrationRoleMap() {
		if r.Enabled || r.Builtin {
			out[key] = r
		}
	}
	return out
}

func normalizeRoleKey(s string) string {
	return strings.ToLower(strings.TrimSpace(s))
}

func validRoleKey(key string) bool {
	if key == "" || len(key) > 40 {
		return false
	}
	for _, r := range key {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '_' || r == '-' {
			continue
		}
		return false
	}
	return true
}

func cleanRoleTools(in []string) []string {
	out := make([]string, 0, len(in))
	seen := map[string]bool{}
	for _, raw := range in {
		s := strings.TrimSpace(raw)
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	return out
}

// pgOrchestrationRoles 列出内置 + 自定义角色。
func (s *Server) pgOrchestrationRoles(w http.ResponseWriter, r *http.Request) {
	roles := s.orchestrationRoleMap()
	// 输出固定顺序：内置在前，其余按 key 排序。
	order := []string{"recon", "verify", "exploit", "summary"}
	list := make([]orchestrationRole, 0, len(roles))
	seen := map[string]bool{}
	for _, k := range order {
		if role, ok := roles[k]; ok {
			list = append(list, role)
			seen[k] = true
		}
	}
	keys := make([]string, 0, len(roles))
	for k := range roles {
		if !seen[k] {
			keys = append(keys, k)
		}
	}
	// 简单选择排序，避免为了 1~2 个自定义角色引入 sort 依赖的可读性问题。
	for i := 0; i < len(keys); i++ {
		for j := i + 1; j < len(keys); j++ {
			if keys[j] < keys[i] {
				keys[i], keys[j] = keys[j], keys[i]
			}
		}
	}
	for _, k := range keys {
		list = append(list, roles[k])
	}
	writeJSON(w, 200, map[string]any{"roles": list})
}

type orchestrationRoleRequest struct {
	Key          string   `json:"key"`
	Label        string   `json:"label"`
	Description  string   `json:"description"`
	Prompt       string   `json:"prompt"`
	AllowedTools []string `json:"allowed_tools"`
	DeniedTools  []string `json:"denied_tools"`
	MaxTurns     int      `json:"max_turns"`
	Enabled      *bool    `json:"enabled"`
}

// pgUpsertOrchestrationRole 新增/更新自定义角色。
func (s *Server) pgUpsertOrchestrationRole(w http.ResponseWriter, r *http.Request) {
	var req orchestrationRoleRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	key := normalizeRoleKey(req.Key)
	if !validRoleKey(key) {
		writeErr(w, 400, "角色 key 只能由小写字母、数字、下划线和短横线组成（最长 40）")
		return
	}
	if _, builtin := builtinOrchestrationRoles()[key]; builtin {
		writeErr(w, 400, fmt.Sprintf("角色 %q 是内置角色，不能覆盖", key))
		return
	}
	label := strings.TrimSpace(req.Label)
	promptText := strings.TrimSpace(req.Prompt)
	if label == "" || promptText == "" {
		writeErr(w, 400, "角色名称与提示词不能为空")
		return
	}
	if req.MaxTurns < 0 || req.MaxTurns > 500 {
		writeErr(w, 400, "max_turns 需在 0 到 500 之间（0=跟随会话配置）")
		return
	}
	enabled := true
	if req.Enabled != nil {
		enabled = *req.Enabled
	}
	err := s.m.pg.UpsertOrchestrationRole(db.OrchestrationRole{
		Key: key, Label: label, Description: strings.TrimSpace(req.Description),
		Prompt: promptText, AllowedTools: cleanRoleTools(req.AllowedTools),
		DeniedTools: cleanRoleTools(req.DeniedTools),
		MaxTurns:    req.MaxTurns, Enabled: enabled,
	})
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "key": key})
}

// pgDeleteOrchestrationRole 删除自定义角色（内置角色拒绝删除）。
func (s *Server) pgDeleteOrchestrationRole(w http.ResponseWriter, r *http.Request) {
	key := normalizeRoleKey(r.PathValue("key"))
	if _, builtin := builtinOrchestrationRoles()[key]; builtin {
		writeErr(w, 400, "内置角色不能删除")
		return
	}
	if err := s.m.pg.DeleteOrchestrationRole(key); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}
