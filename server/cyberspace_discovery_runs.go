package server

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/BBD-YZZ/disposition/db"
)

const (
	cyberspaceDiscoveryRetryDelay         = 20 * time.Second
	cyberspaceDiscoveryResultPersistLimit = 5 * time.Second
)

// runTaskCyberspaceDiscovery makes the backend discovery pass observable and
// retryable. Candidate upserts remain idempotent, so a provider retry can safely
// merge new data without duplicating assets or changing approved decisions.
func (s *Server) runTaskCyberspaceDiscovery(ctx context.Context, task *Task) cyberspaceDiscoverySummary {
	if s == nil || s.cyberspace == nil || s.cyberspace.db == nil || task == nil {
		return cyberspaceDiscoverySummary{}
	}
	taskID, err := strconv.ParseInt(task.ID, 10, 64)
	if err != nil || taskID <= 0 {
		return cyberspaceDiscoverySummary{}
	}
	target, providers := s.cyberspaceDiscoveryRunInput(ctx, task, taskID)
	if target == "" {
		return s.discoverTaskAttackSurface(ctx, task)
	}
	run, err := s.cyberspace.db.StartTaskCyberspaceDiscoveryRun(ctx, taskID, target, providers)
	if err != nil {
		log.Printf("[cyberspace-discovery] task %s: 创建发现运行记录失败: %v", task.ID, err)
		return s.discoverTaskAttackSurface(ctx, task)
	}
	summary := s.completeTaskCyberspaceDiscoveryAttempt(ctx, task, run)
	if run.Attempt < db.MaxTaskCyberspaceDiscoveryAttempts && discoveryRetryable(summary) {
		s.scheduleTaskCyberspaceDiscoveryRetry(task.ID, run.ID)
	}
	return summary
}

func (s *Server) completeTaskCyberspaceDiscoveryAttempt(ctx context.Context, task *Task, run db.TaskCyberspaceDiscoveryRun) cyberspaceDiscoverySummary {
	summary := s.discoverTaskAttackSurface(ctx, task)
	state := "completed"
	lastError := ""
	if ctx.Err() != nil {
		state, lastError = "failed", ctx.Err().Error()
	} else if len(summary.Warnings) > 0 {
		state, lastError = "partial", strings.Join(summary.Warnings, "；")
	}
	persistCtx, cancel := context.WithTimeout(context.Background(), cyberspaceDiscoveryResultPersistLimit)
	defer cancel()
	if err := s.cyberspace.db.CompleteTaskCyberspaceDiscoveryRun(persistCtx, run.ID, state, summary.Warnings, summary, lastError); err != nil {
		log.Printf("[cyberspace-discovery] task %s run=%d: 保存发现运行结果失败: %v", task.ID, run.ID, err)
	}
	return summary
}

func (s *Server) cyberspaceDiscoveryRunInput(ctx context.Context, task *Task, taskID int64) (string, []string) {
	_, target, _, ok := parseTarget(task.Description)
	if !ok {
		_, target, _, ok = parseTarget(task.Goal)
	}
	if !ok {
		return "", nil
	}
	var raw string
	if err := s.cyberspace.db.QueryRowContext(ctx, `SELECT COALESCE(array_to_json(cyberspace_provider_ids)::text,'[]') FROM tasks WHERE id=$1`, taskID).Scan(&raw); err != nil {
		return target, nil
	}
	var providers []string
	if json.Unmarshal([]byte(raw), &providers) != nil {
		return target, nil
	}
	return target, providers
}

func discoveryRetryable(summary cyberspaceDiscoverySummary) bool {
	for _, warning := range summary.Warnings {
		value := strings.ToLower(warning)
		if strings.Contains(value, "timeout") || strings.Contains(value, "429") || strings.Contains(value, "rate") ||
			strings.Contains(value, "tempor") || strings.Contains(value, "连接") {
			return true
		}
	}
	return false
}

func (s *Server) scheduleTaskCyberspaceDiscoveryRetry(taskID string, runID int64) {
	if s == nil || runID <= 0 || !s.goBackground(func() {
		timer := time.NewTimer(cyberspaceDiscoveryRetryDelay)
		defer timer.Stop()
		select {
		case <-s.ctx.Done():
			return
		case <-timer.C:
		}
		if s.engine.IsDeleting(taskID) || s.engine.IsPaused(taskID) {
			return
		}
		task, ok := s.m.Task(taskID)
		if !ok || task == nil || !s.engine.beginTaskOperation(taskID) {
			return
		}
		defer s.engine.decInflight(taskID)
		run, retry, err := s.cyberspace.db.RetryTaskCyberspaceDiscoveryRun(s.ctx, runID)
		if err != nil || !retry {
			if err != nil {
				log.Printf("[cyberspace-discovery] task %s run=%d: 重试启动失败: %v", taskID, runID, err)
			}
			return
		}
		ctx, cancel := context.WithTimeout(s.engine.execContextFor(s.ctx, taskID), 2*time.Minute)
		defer cancel()
		summary := s.completeTaskCyberspaceDiscoveryAttempt(ctx, task, run)
		if run.Attempt < db.MaxTaskCyberspaceDiscoveryAttempts && discoveryRetryable(summary) {
			s.scheduleTaskCyberspaceDiscoveryRetry(taskID, runID)
		}
	}) {
		return
	}
}

func (s *Server) listTaskCyberspaceDiscoveryRuns(w http.ResponseWriter, r *http.Request) {
	task := s.cyberspaceEvidenceTask(w, r)
	if task == nil {
		return
	}
	runs, err := s.cyberspace.db.TaskCyberspaceDiscoveryRuns(r.Context(), task.ID, 10)
	if err != nil {
		writeErr(w, http.StatusServiceUnavailable, "无法读取网络空间发现记录")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": runs})
}

func (s *Server) retryTaskCyberspaceDiscovery(w http.ResponseWriter, r *http.Request) {
	task := s.cyberspaceEvidenceTask(w, r)
	if task == nil {
		return
	}
	if s.m == nil {
		writeErr(w, http.StatusServiceUnavailable, "任务运行上下文不可用")
		return
	}
	live, ok := s.m.Task(strconv.FormatInt(task.ID, 10))
	if !ok || live == nil || !s.engine.beginTaskOperation(live.ID) {
		writeErr(w, http.StatusConflict, "任务当前不可重新发现")
		return
	}
	if !s.goBackground(func() {
		defer s.engine.decInflight(live.ID)
		ctx, cancel := context.WithTimeout(s.ctx, 2*time.Minute)
		defer cancel()
		summary := s.runTaskCyberspaceDiscovery(ctx, live)
		message := fmt.Sprintf("已重新执行网络空间搜索：保存候选 %d 个，自动安排测试 %d 个，待人工复核 %d 个", summary.CandidatesSaved, summary.AutoScheduled, summary.PendingCandidates)
		if len(summary.Warnings) > 0 {
			message += "；" + strings.Join(summary.Warnings, "；")
		}
		s.engine.emitActivity(live, db.Activity{Worker: "system", Kind: "text", Summary: message})
	}) {
		s.engine.decInflight(live.ID)
		writeErr(w, http.StatusServiceUnavailable, "无法安排重新发现")
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]any{"queued": true})
}
