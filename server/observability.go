package server

import (
	"log"
	"net/http"
	"time"

	"github.com/BBD-YZZ/disposition/db"
)

// 观测与成本看板（阶段 4）：
//   - 编排运行明细：每轮计划执行 / 专家协作的 token、步骤、复盘轮次、子代理耗时/成功率、发现数、每发现成本、证据与快照数；
//   - 全局模型用量：直接复用 llm_usage 账本的按配置汇总与近 30 天趋势。
// 只读聚合，不改变任何执行路径。

type observabilityTokens struct {
	InputTokens      int `json:"input_tokens"`
	OutputTokens     int `json:"output_tokens"`
	CacheReadTokens  int `json:"cache_read_tokens"`
	CacheWriteTokens int `json:"cache_write_tokens"`
	EffectiveTokens  int `json:"effective_tokens"` // input - cache_read + output（缓存命中不重复计费/预算）
}

type observabilityRun struct {
	ConversationID   int64               `json:"conversation_id"`
	Title            string              `json:"title"`
	Mode             string              `json:"mode"`
	CreatedAt        time.Time           `json:"created_at"`
	UpdatedAt        time.Time           `json:"updated_at"`
	TaskID           int64               `json:"task_id"`
	TaskName         string              `json:"task_name"`
	TaskStatus       string              `json:"task_status"`
	PlanStatus       string              `json:"plan_status"`
	PlanError        string              `json:"plan_error,omitempty"`
	StepsTotal       int                 `json:"steps_total"`
	StepsDone        int                 `json:"steps_done"`
	Replans          int                 `json:"replans"`
	MaxReplans       int                 `json:"max_replans"`
	Tokens           observabilityTokens `json:"tokens"`
	SubagentsTotal   int                 `json:"subagents_total"`
	SubagentsOK      int                 `json:"subagents_completed"`
	SubagentsBad     int                 `json:"subagents_failed"`
	AvgSubagentMs    float64             `json:"avg_subagent_ms"`
	Findings         int                 `json:"findings"`
	TokensPerFinding int                 `json:"tokens_per_finding"`
	EvidenceFiles    int                 `json:"evidence_files"`
	ContextSnapshots int                 `json:"context_snapshots"`
}

type observabilitySummary struct {
	RunsTotal           int     `json:"runs_total"`
	PlanRuns            int     `json:"plan_runs"`
	SupervisorRuns      int     `json:"supervisor_runs"`
	EffectiveTokens     int     `json:"effective_tokens"`
	InputTokens         int     `json:"input_tokens"`
	OutputTokens        int     `json:"output_tokens"`
	CacheReadTokens     int     `json:"cache_read_tokens"`
	FindingsTotal       int     `json:"findings_total"`
	TokensPerFinding    int     `json:"tokens_per_finding"`
	ReplansTotal        int     `json:"replans_total"`
	SubagentsTotal      int     `json:"subagents_total"`
	SubagentsCompleted  int     `json:"subagents_completed"`
	SubagentsFailed     int     `json:"subagents_failed"`
	SubagentSuccessRate float64 `json:"subagent_success_rate"`
	AvgSubagentMs       float64 `json:"avg_subagent_ms"`
	EvidenceFiles       int     `json:"evidence_files"`
	ContextSnapshots    int     `json:"context_snapshots"`
}

type observabilityMetrics struct {
	GeneratedAt    time.Time            `json:"generated_at"`
	Summary        observabilitySummary `json:"summary"`
	Runs           []observabilityRun   `json:"runs"`
	UsageByProfile []db.ProfileUsage    `json:"usage_by_profile"`
	UsageDaily     []db.ProfileDayUsage `json:"usage_daily"`
}

func effectiveTokens(in, out, cacheRead int) int {
	n := in - cacheRead
	if n < 0 {
		n = 0
	}
	return n + out
}

// collectObservabilityMetrics 聚合编排运行与全局模型用量。
func (s *Server) collectObservabilityMetrics() (*observabilityMetrics, error) {
	pg := s.m.PG()
	out := &observabilityMetrics{
		GeneratedAt: time.Now(), Runs: []observabilityRun{},
		UsageByProfile: []db.ProfileUsage{}, UsageDaily: []db.ProfileDayUsage{},
	}
	if pg == nil {
		return out, nil
	}
	rows, err := pg.Query(`
SELECT c.id, COALESCE(NULLIF(c.title,''), '会话 #' || c.id) AS title, c.mode,
       c.created_at, c.updated_at,
       COALESCE(t.id,0), COALESCE(t.name,''), COALESCE(t.status,''),
       COALESCE(p.status,''), COALESCE(p.error,''), COALESCE(p.iterations,0), COALESCE(p.max_iterations,0),
       COALESCE(st.total,0), COALESCE(st.done,0),
       COALESCE(tok.input,0), COALESCE(tok.output,0), COALESCE(tok.cache_read,0), COALESCE(tok.cache_write,0),
       COALESCE(sa.total,0), COALESCE(sa.ok,0), COALESCE(sa.bad,0), COALESCE(sa.avg_ms,0),
       COALESCE((SELECT count(*) FROM findings f WHERE f.task_id=t.id),0),
       COALESCE((SELECT count(*) FROM orchestration_evidence e WHERE e.conversation_id=c.id),0),
       COALESCE((SELECT count(*) FROM conversation_snapshots sn WHERE sn.conversation_id=c.id),0)
FROM conversations c
LEFT JOIN tasks t ON t.conversation_id=c.id AND t.deleted_at IS NULL AND t.archived_at IS NULL
LEFT JOIN conversation_plans p ON p.conversation_id=c.id
LEFT JOIN LATERAL (
  SELECT count(*) AS total, count(*) FILTER (WHERE s.status='completed') AS done
  FROM conversation_plan_steps s WHERE s.plan_id=p.id
) st ON true
LEFT JOIN LATERAL (
  SELECT sum(ca.input_tokens) AS input, sum(ca.output_tokens) AS output,
         sum(ca.cache_read_tokens) AS cache_read, sum(ca.cache_write_tokens) AS cache_write
  FROM conversation_activities ca WHERE ca.conversation_id=c.id AND ca.kind IN ('result','decision_usage')
) tok ON true
LEFT JOIN LATERAL (
  SELECT count(*) AS total,
         count(*) FILTER (WHERE sa.status='completed') AS ok,
         count(*) FILTER (WHERE sa.status IN ('failed','stopped')) AS bad,
         COALESCE(avg(EXTRACT(EPOCH FROM (COALESCE(sa.finished_at, sa.started_at)-sa.started_at))*1000)
                  FILTER (WHERE sa.status='completed'), 0)::double precision AS avg_ms
  FROM conversation_subagents sa WHERE sa.conversation_id=c.id
) sa ON true
WHERE c.mode IN ('plan_execute','supervisor')
ORDER BY c.updated_at DESC, c.id DESC
LIMIT 100`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	sum := &out.Summary
	var weightedSubagentMs float64
	for rows.Next() {
		var r observabilityRun
		if err := rows.Scan(&r.ConversationID, &r.Title, &r.Mode, &r.CreatedAt, &r.UpdatedAt,
			&r.TaskID, &r.TaskName, &r.TaskStatus,
			&r.PlanStatus, &r.PlanError, &r.Replans, &r.MaxReplans,
			&r.StepsTotal, &r.StepsDone,
			&r.Tokens.InputTokens, &r.Tokens.OutputTokens, &r.Tokens.CacheReadTokens, &r.Tokens.CacheWriteTokens,
			&r.SubagentsTotal, &r.SubagentsOK, &r.SubagentsBad, &r.AvgSubagentMs,
			&r.Findings, &r.EvidenceFiles, &r.ContextSnapshots); err != nil {
			return nil, err
		}
		r.Tokens.EffectiveTokens = effectiveTokens(r.Tokens.InputTokens, r.Tokens.OutputTokens, r.Tokens.CacheReadTokens)
		if r.Findings > 0 {
			r.TokensPerFinding = r.Tokens.EffectiveTokens / r.Findings
		}
		out.Runs = append(out.Runs, r)

		sum.RunsTotal++
		if r.Mode == db.ConversationModePlanExecute {
			sum.PlanRuns++
		} else if r.Mode == db.ConversationModeSupervisor {
			sum.SupervisorRuns++
		}
		sum.InputTokens += r.Tokens.InputTokens
		sum.OutputTokens += r.Tokens.OutputTokens
		sum.CacheReadTokens += r.Tokens.CacheReadTokens
		sum.EffectiveTokens += r.Tokens.EffectiveTokens
		sum.FindingsTotal += r.Findings
		sum.ReplansTotal += r.Replans
		sum.SubagentsTotal += r.SubagentsTotal
		sum.SubagentsCompleted += r.SubagentsOK
		sum.SubagentsFailed += r.SubagentsBad
		sum.EvidenceFiles += r.EvidenceFiles
		sum.ContextSnapshots += r.ContextSnapshots
		weightedSubagentMs += r.AvgSubagentMs * float64(r.SubagentsOK)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if sum.FindingsTotal > 0 {
		sum.TokensPerFinding = sum.EffectiveTokens / sum.FindingsTotal
	}
	terminalSubagents := sum.SubagentsCompleted + sum.SubagentsFailed
	if terminalSubagents > 0 {
		sum.SubagentSuccessRate = float64(sum.SubagentsCompleted) / float64(terminalSubagents)
		if sum.SubagentsCompleted > 0 {
			sum.AvgSubagentMs = weightedSubagentMs / float64(sum.SubagentsCompleted)
		}
	}
	if byProfile, err := pg.UsageByProfile(); err == nil {
		out.UsageByProfile = byProfile
	} else {
		log.Printf("[observability] 读取模型用量失败: %v", err)
	}
	if daily, err := pg.UsageDaily(30); err == nil {
		out.UsageDaily = daily
	} else {
		log.Printf("[observability] 读取每日用量失败: %v", err)
	}
	return out, nil
}

// pgObservabilityMetrics GET /api/observability/metrics
func (s *Server) pgObservabilityMetrics(w http.ResponseWriter, r *http.Request) {
	m, err := s.collectObservabilityMetrics()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, m)
}
