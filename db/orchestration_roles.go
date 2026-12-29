package db

import (
	"encoding/json"
	"strings"
)

// OrchestrationRole 是专家协作（supervisor）的自定义子角色。
// 内置角色定义在服务端代码里；本表只保存用户通过接口/页面新增的自定义角色。
type OrchestrationRole struct {
	Key          string   `json:"key"`
	Label        string   `json:"label"`
	Description  string   `json:"description"`
	Prompt       string   `json:"prompt"`
	AllowedTools []string `json:"allowed_tools"`
	DeniedTools  []string `json:"denied_tools"`
	MaxTurns     int      `json:"max_turns"`
	Enabled      bool     `json:"enabled"`
}

// ListOrchestrationRoles 读取全部自定义角色（按 key 排序）。
func (d *DB) ListOrchestrationRoles() ([]OrchestrationRole, error) {
	rows, err := d.Query(`
SELECT key, label, description, prompt, COALESCE(allowed_tools::text, '[]'),
       COALESCE(denied_tools::text, '[]'), max_turns, enabled
FROM orchestration_roles ORDER BY key`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []OrchestrationRole{}
	for rows.Next() {
		var r OrchestrationRole
		var toolsRaw, deniedRaw string
		if err := rows.Scan(&r.Key, &r.Label, &r.Description, &r.Prompt, &toolsRaw, &deniedRaw, &r.MaxTurns, &r.Enabled); err != nil {
			return nil, err
		}
		_ = json.Unmarshal([]byte(toolsRaw), &r.AllowedTools)
		_ = json.Unmarshal([]byte(deniedRaw), &r.DeniedTools)
		out = append(out, r)
	}
	return out, rows.Err()
}

// UpsertOrchestrationRole 新增或更新一个自定义角色。
func (d *DB) UpsertOrchestrationRole(r OrchestrationRole) error {
	allowed := r.AllowedTools
	if allowed == nil {
		allowed = []string{}
	}
	denied := r.DeniedTools
	if denied == nil {
		denied = []string{}
	}
	raw, err := json.Marshal(allowed)
	if err != nil {
		return err
	}
	deniedRaw, err := json.Marshal(denied)
	if err != nil {
		return err
	}
	_, err = d.Exec(`
INSERT INTO orchestration_roles(key, label, description, prompt, allowed_tools, denied_tools, max_turns, enabled, updated_at)
VALUES ($1, $2, $3, $4, $5::jsonb, $6::jsonb, $7, $8, now())
ON CONFLICT (key) DO UPDATE SET
  label=EXCLUDED.label,
  description=EXCLUDED.description,
  prompt=EXCLUDED.prompt,
  allowed_tools=EXCLUDED.allowed_tools,
  denied_tools=EXCLUDED.denied_tools,
  max_turns=EXCLUDED.max_turns,
  enabled=EXCLUDED.enabled,
  updated_at=now()`,
		strings.TrimSpace(r.Key), strings.TrimSpace(r.Label), strings.TrimSpace(r.Description),
		strings.TrimSpace(r.Prompt), string(raw), string(deniedRaw), r.MaxTurns, r.Enabled)
	return err
}

// DeleteOrchestrationRole 删除一个自定义角色。
func (d *DB) DeleteOrchestrationRole(key string) error {
	_, err := d.Exec(`DELETE FROM orchestration_roles WHERE key=$1`, strings.TrimSpace(key))
	return err
}
