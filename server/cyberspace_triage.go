package server

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"strconv"
	"strings"

	actool "github.com/Autumn-27/norma/tool"
	"github.com/BBD-YZZ/disposition/agent"
	"github.com/BBD-YZZ/disposition/db"
	"github.com/google/uuid"
)

type cyberspaceCandidateListItem struct {
	db.TaskCyberspaceCandidate
	PrioritySignals []string `json:"priority_signals"`
}

func (s *Server) cyberspaceAttackSurfaceCandidateListTool() actool.CoreTool {
	return wrTool(
		"list_cyberspace_attack_surface_candidates",
		"列出当前任务中尚未安排测试的网络空间搜索候选。仅用于红队专项 Skill 的优先级评估；来源与域名标签只提供线索，不代表资产在线或存在漏洞。",
		objSchema(map[string]any{
			"limit":  map[string]any{"type": "integer", "minimum": 1, "maximum": db.MaxTaskCyberspaceCandidatePage, "description": "每页数量，默认 50"},
			"offset": map[string]any{"type": "integer", "minimum": 0, "description": "分页偏移量"},
		}),
		func(ctx context.Context, raw json.RawMessage) (actool.Result, error) {
			run := agent.RunInfoFrom(ctx)
			if run.TaskID <= 0 || s.m == nil || s.cyberspace == nil || s.cyberspace.db == nil {
				return actool.Errorf("仅任务 Worker 可读取网络空间候选"), nil
			}
			var args struct {
				Limit  int `json:"limit"`
				Offset int `json:"offset"`
			}
			if err := json.Unmarshal(raw, &args); err != nil {
				return actool.Errorf("候选分页参数无效"), nil
			}
			if args.Limit == 0 {
				args.Limit = db.MaxTaskCyberspaceCandidatePage
			}
			if args.Limit < 1 || args.Limit > db.MaxTaskCyberspaceCandidatePage || args.Offset < 0 || args.Offset > db.MaxDiscoveredTaskDomains {
				return actool.Errorf("候选分页范围无效"), nil
			}
			items, total, err := s.cyberspace.db.ListTaskCyberspaceCandidates(ctx, run.TaskID, args.Limit, args.Offset)
			if err != nil {
				return actool.Errorf("读取网络空间候选失败: " + err.Error()), nil
			}
			views := make([]cyberspaceCandidateListItem, 0, len(items))
			for _, item := range items {
				views = append(views, cyberspaceCandidateListItem{
					TaskCyberspaceCandidate: item,
					PrioritySignals:         cyberspaceCandidatePrioritySignals(item),
				})
			}
			return jsonResult(map[string]any{
				"total_pending": total,
				"offset":        args.Offset,
				"limit":         args.Limit,
				"has_more":      args.Offset+len(items) < total,
				"candidates":    views,
			})
		},
	)
}

type cyberspaceCandidateReviewInput struct {
	CandidateID     string                         `json:"candidate_id"`
	CandidateDomain string                         `json:"-"`
	Priority        string                         `json:"priority"`
	Assessment      string                         `json:"assessment"`
	Schedule        bool                           `json:"schedule"`
	ExecutionMode   string                         `json:"execution_mode"`
	Services        []db.TaskCyberspaceServiceHint `json:"services,omitempty"`
}

func (s *Server) cyberspaceAttackSurfaceReviewTool() actool.CoreTool {
	return wrTool(
		"review_cyberspace_attack_surface_candidates",
		"保存当前任务候选的优先级分析。该工具不能批准或安排测试；候选必须在详情页经人工复核后确认。只能传入候选列表返回的 candidate_id，不接受任意域名。必须先加载红队专项 Skill。",
		objSchema(map[string]any{
			"reviews": map[string]any{
				"type": "array", "minItems": 1, "maxItems": db.MaxTaskCyberspaceReviewBatch,
				"items": objSchema(map[string]any{
					"candidate_id": strParam("候选列表中的 candidate_id"),
					"priority":     map[string]any{"type": "string", "enum": []string{"high", "medium", "low"}, "description": "基于现有被动证据评估的测试优先级"},
					"assessment":   strParam("简要说明证据、预期测试价值和不确定性，最多 500 字符"),
					"schedule":     map[string]any{"type": "boolean", "description": "保留兼容字段，必须为 false；测试确认由人工复核完成"},
				}, "candidate_id", "priority", "assessment", "schedule"),
			},
		}, "reviews"),
		func(ctx context.Context, raw json.RawMessage) (actool.Result, error) {
			run := agent.RunInfoFrom(ctx)
			if run.TaskID <= 0 || s.m == nil || s.cyberspace == nil || s.cyberspace.db == nil {
				return actool.Errorf("仅任务 Worker 可安排网络空间候选测试"), nil
			}
			task, ok := s.m.Task(strconv.FormatInt(run.TaskID, 10))
			if !ok {
				return actool.Errorf("当前任务不存在"), nil
			}
			var args struct {
				Reviews []cyberspaceCandidateReviewInput `json:"reviews"`
			}
			if err := json.Unmarshal(raw, &args); err != nil || len(args.Reviews) == 0 || len(args.Reviews) > db.MaxTaskCyberspaceReviewBatch {
				return actool.Errorf("候选评估参数无效"), nil
			}
			var searchEnabled bool
			if err := s.cyberspace.db.QueryRowContext(ctx, `SELECT EXISTS(
SELECT 1 FROM tasks WHERE id=$1 AND deleted_at IS NULL AND archived_at IS NULL
  AND cyberspace_provider_ids IS NOT NULL AND cardinality(cyberspace_provider_ids)>0)`, run.TaskID).Scan(&searchEnabled); err != nil || !searchEnabled {
				return actool.Errorf("当前任务未启用网络空间搜索引擎"), nil
			}

			seen := make(map[string]struct{}, len(args.Reviews))
			reviews := make([]db.TaskCyberspaceCandidateReview, 0, len(args.Reviews))
			selected := make([]cyberspaceCandidateReviewInput, 0, db.MaxTaskCyberspaceScheduledBatch)
			for _, item := range args.Reviews {
				id, err := uuid.Parse(strings.TrimSpace(item.CandidateID))
				if err != nil {
					return actool.Errorf("候选 ID 无效"), nil
				}
				item.CandidateID = id.String()
				item.Assessment = strings.TrimSpace(item.Assessment)
				if item.Schedule {
					return actool.Errorf("网络空间候选需要人工复核确认，Worker 不能安排测试"), nil
				}
				if len(item.Assessment) == 0 || len([]rune(item.Assessment)) > 500 ||
					(item.Priority != "high" && item.Priority != "medium" && item.Priority != "low") ||
					(item.Schedule && item.Priority == "low") {
					return actool.Errorf("候选优先级或评估理由无效；低优先级候选不能安排测试"), nil
				}
				if _, exists := seen[item.CandidateID]; exists {
					return actool.Errorf("候选 ID 重复: " + item.CandidateID), nil
				}
				seen[item.CandidateID] = struct{}{}
				reviews = append(reviews, db.TaskCyberspaceCandidateReview{ID: item.CandidateID, Priority: item.Priority, Assessment: item.Assessment})
				if item.Schedule {
					selected = append(selected, item)
				}
			}
			if len(selected) > db.MaxTaskCyberspaceScheduledBatch {
				return actool.Errorf(fmt.Sprintf("单次最多安排 %d 个候选测试", db.MaxTaskCyberspaceScheduledBatch)), nil
			}

			candidates := make([]db.TaskCyberspaceCandidate, 0, len(selected))
			for _, item := range selected {
				candidate, err := s.cyberspace.db.GetTaskCyberspaceCandidate(ctx, run.TaskID, item.CandidateID)
				if err != nil {
					return actool.Errorf("候选不存在、已安排或不属于当前任务: " + item.CandidateID), nil
				}
				candidates = append(candidates, candidate)
			}
			if err := s.cyberspace.db.UpdateTaskCyberspaceCandidateReviews(ctx, run.TaskID, reviews); err != nil {
				return actool.Errorf("保存候选评估失败: " + err.Error()), nil
			}
			if len(selected) == 0 {
				_, pending, err := s.cyberspace.db.ListTaskCyberspaceCandidates(ctx, run.TaskID, 1, 0)
				if err != nil {
					return actool.Errorf("读取剩余候选失败: " + err.Error()), nil
				}
				return jsonResult(map[string]any{"reviewed": len(reviews), "scheduled": 0, "pending_candidates": pending})
			}
			if task.Store == nil {
				return actool.Errorf("当前任务缺少测试上下文"), nil
			}

			_, rawTarget, _, targetOK := parseTarget(task.Description)
			if !targetOK {
				_, rawTarget, _, targetOK = parseTarget(task.Goal)
			}
			if !targetOK || net.ParseIP(rawTarget) != nil {
				return actool.Errorf("当前任务原始目标不是可用于域名扩展的域名"), nil
			}
			boundary := cyberspacePreviewDomain(rawTarget)
			if boundary == "" {
				return actool.Errorf("当前任务原始目标域名无效"), nil
			}
			assets := s.cyberspace.db.Assets()
			globalBlock, err := assets.ListAssetInterceptRules()
			if err != nil {
				return actool.Errorf("无法读取全局拦截规则"), nil
			}
			taskBlock, taskAllow, err := assets.TaskInterceptRulesSplit(run.TaskID)
			if err != nil {
				return actool.Errorf("无法读取任务拦截规则"), nil
			}
			blockRules := append(globalBlock, taskBlock...)
			allowed := make([]db.TaskCyberspaceCandidate, 0, len(candidates))
			blocked := make([]map[string]string, 0)
			for _, candidate := range candidates {
				if !strings.HasSuffix(candidate.Domain, "."+boundary) && !hasOwnershipEvidence(cyberspaceEvidenceSet(candidate.OwnershipEvidence)) {
					blocked = append(blocked, map[string]string{"candidate_id": candidate.ID, "reason": "缺少单位归属证据"})
					continue
				}
				if decision := db.EvaluateAssetGate(blockRules, taskAllow, []string{candidate.Domain}, nil, nil); !decision.Allowed {
					blocked = append(blocked, map[string]string{"candidate_id": candidate.ID, "reason": "命中全局或任务拦截规则"})
					continue
				}
				allowed = append(allowed, candidate)
			}

			registered := make([]db.RegisteredTaskDomain, 0, len(allowed))
			if len(allowed) > 0 {
				discovered := make([]db.DiscoveredTaskDomain, 0, len(allowed))
				for _, candidate := range allowed {
					discovered = append(discovered, db.DiscoveredTaskDomain{
						Domain: candidate.Domain, ICP: candidate.ICP, Sources: candidate.Sources,
						Relation: candidate.Relation, OwnershipEvidence: candidate.OwnershipEvidence,
					})
				}
				registered, err = assets.RegisterDiscoveredTaskDomains(run.TaskID, boundary, discovered)
				if err != nil {
					return actool.Errorf("候选提升到任务范围失败: " + err.Error()), nil
				}
				ids := make([]string, 0, len(allowed))
				for _, candidate := range allowed {
					ids = append(ids, candidate.ID)
				}
				if err := s.cyberspace.db.MarkTaskCyberspaceCandidatesScheduled(ctx, run.TaskID, ids); err != nil {
					return actool.Errorf("保存候选安排状态失败: " + err.Error()), nil
				}
			}
			priorityByDomain := make(map[string]cyberspaceCandidateReviewInput, len(selected))
			for i, candidate := range candidates {
				priorityByDomain[candidate.Domain] = selected[i]
			}
			created := s.createCyberspaceCandidateIntents(ctx, task, registered, priorityByDomain)
			_, pending, err := s.cyberspace.db.ListTaskCyberspaceCandidates(ctx, run.TaskID, 1, 0)
			if err != nil {
				return actool.Errorf("读取剩余候选失败: " + err.Error()), nil
			}
			return jsonResult(map[string]any{
				"reviewed": len(reviews), "scheduled": len(registered), "created_test_intents": created,
				"blocked": blocked, "pending_candidates": pending,
			})
		},
	)
}

func (s *Server) createCyberspaceCandidateIntents(ctx context.Context, task *Task, registered []db.RegisteredTaskDomain, reviews map[string]cyberspaceCandidateReviewInput) int {
	if task == nil || task.Store == nil || s.cyberspace == nil || s.cyberspace.db == nil {
		return 0
	}
	originID, _ := task.Store.OriginFactID()
	created := 0
	for _, asset := range registered {
		if ctx.Err() != nil {
			break
		}
		existingServices, intentExists, err := s.existingCyberspaceIntentServices(ctx, task.Store.ID(), asset.AssetID, asset.Domain)
		if err != nil {
			log.Printf("[cyberspace-discovery] task %s: 检查域名测试意图失败: %v", task.ID, err)
			continue
		}
		review := reviews[asset.Domain]
		candidateDomain := strings.TrimSpace(review.CandidateDomain)
		if candidateDomain == "" {
			candidateDomain = asset.Domain
		}
		servicesToSchedule := make([]db.TaskCyberspaceServiceHint, 0, len(review.Services))
		if len(review.Services) == 0 && intentExists {
			for _, service := range []db.TaskCyberspaceServiceHint{
				{Source: "task_human_approval", Host: asset.Domain, Port: "80", Protocol: "http"},
				{Source: "task_human_approval", Host: asset.Domain, Port: "443", Protocol: "https"},
			} {
				if _, exists := existingServices[cyberspaceCandidateServiceKey(service, asset.Domain)]; !exists {
					servicesToSchedule = append(servicesToSchedule, service)
				}
			}
		} else {
			for _, service := range review.Services {
				key := cyberspaceCandidateServiceKey(service, asset.Domain)
				if _, exists := existingServices[key]; exists {
					continue
				}
				servicesToSchedule = append(servicesToSchedule, service)
			}
		}
		if intentExists && len(servicesToSchedule) == 0 {
			continue
		}
		if len(review.Services) > 0 || intentExists {
			review.Services = servicesToSchedule
		}
		if review.ExecutionMode == "" {
			review.ExecutionMode = db.TaskCyberspaceExecutionFullAsset
		}
		intentSummary := fmt.Sprintf("对网络空间候选资产 %s 执行安全测试（优先级：%s）", asset.Domain, review.Priority)
		if review.ExecutionMode == db.TaskCyberspaceExecutionApprovedServices {
			intentSummary += "；仅测试人工确认的具体服务，不扩展到同主机其他端口或服务"
		} else {
			intentSummary += "；按任务授权范围执行完整测试，被动服务记录仅作优先级线索"
		}
		intentID, err := task.Store.AddIntent(map[string]any{
			"summary": intentSummary, "asset_ids": []int64{asset.AssetID}, "source": "cyberspace_search", "scope_host": asset.Domain, "candidate_domain": candidateDomain,
			"priority": review.Priority, "assessment": review.Assessment, "execution_mode": review.ExecutionMode, "service_hints": review.Services,
		}, 8, []int64{asset.AssetID}, "cyberspace")
		if err != nil {
			log.Printf("[cyberspace-discovery] task %s: 创建域名测试意图失败: %v", task.ID, err)
			continue
		}
		created++
		if originID > 0 {
			if err := task.Store.Link(originID, db.RelDerivedFrom, intentID); err != nil {
				log.Printf("[cyberspace-discovery] task %s: 域名意图血缘登记失败: %v", task.ID, err)
			}
		}
	}
	return created
}

func (s *Server) existingCyberspaceIntentServices(ctx context.Context, explorationID, assetID int64, scopeHost string) (map[string]struct{}, bool, error) {
	rows, err := s.cyberspace.db.QueryContext(ctx, `SELECT node.payload
FROM exploration_nodes node JOIN exploration_anchors anchor ON anchor.node_id=node.id
WHERE node.exploration_id=$1 AND node.kind='intent' AND node.payload->>'source'='cyberspace_search'
  AND anchor.asset_id=$2`, explorationID, assetID)
	if err != nil {
		return nil, false, err
	}
	defer rows.Close()

	type intentPayload struct {
		ScopeHost    string                         `json:"scope_host"`
		ServiceHints []db.TaskCyberspaceServiceHint `json:"service_hints"`
	}
	existing := make(map[string]struct{})
	intentExists := false
	for rows.Next() {
		var rawPayload []byte
		if err := rows.Scan(&rawPayload); err != nil {
			return nil, false, err
		}
		intentExists = true
		var payload intentPayload
		if err := json.Unmarshal(rawPayload, &payload); err != nil {
			return nil, false, fmt.Errorf("decode existing cyberspace intent: %w", err)
		}
		host := payload.ScopeHost
		if strings.TrimSpace(host) == "" {
			host = scopeHost
		}
		if len(payload.ServiceHints) == 0 {
			existing[cyberspaceCandidateServiceKey(db.TaskCyberspaceServiceHint{Host: host, Port: "80", Protocol: "http"}, scopeHost)] = struct{}{}
			existing[cyberspaceCandidateServiceKey(db.TaskCyberspaceServiceHint{Host: host, Port: "443", Protocol: "https"}, scopeHost)] = struct{}{}
			continue
		}
		for _, service := range payload.ServiceHints {
			existing[cyberspaceCandidateServiceKey(service, host)] = struct{}{}
		}
	}
	if err := rows.Err(); err != nil {
		return nil, false, err
	}
	return existing, intentExists, nil
}

func cyberspaceCandidateServiceKey(service db.TaskCyberspaceServiceHint, fallbackHost string) string {
	host := strings.TrimSpace(service.Host)
	if host == "" {
		host = fallbackHost
	}
	if ip := net.ParseIP(host); ip != nil {
		host = ip.String()
	} else {
		host = db.DomainKey(host)
	}
	port, err := strconv.Atoi(strings.TrimSpace(service.Port))
	if host == "" || err != nil || port < 1 || port > 65535 {
		return ""
	}
	protocol := strings.ToLower(strings.TrimSpace(service.Protocol))
	scheme := ""
	if strings.Contains(protocol, "https") {
		scheme = "https"
	} else if strings.Contains(protocol, "http") {
		scheme = "http"
	} else {
		switch port {
		case 443, 8443, 9443:
			scheme = "https"
		case 80, 3000, 5000, 7001, 8000, 8008, 8080, 8081, 8888, 9000, 9090:
			scheme = "http"
		}
	}
	if scheme == "" {
		return ""
	}
	connectAddress := ""
	if strings.TrimSpace(service.ConnectAddress) != "" {
		ip := net.ParseIP(strings.TrimSpace(service.ConnectAddress))
		if ip == nil {
			return ""
		}
		connectAddress = ip.String()
	}
	return fmt.Sprintf("%s:%d/%s@%s", host, port, scheme, connectAddress)
}

func cyberspaceEvidenceSet(items []string) map[string]struct{} {
	set := make(map[string]struct{}, len(items))
	for _, item := range items {
		set[item] = struct{}{}
	}
	return set
}

func cyberspaceCandidatePrioritySignals(candidate db.TaskCyberspaceCandidate) []string {
	signals := make([]string, 0, 3)
	if len(candidate.Sources) > 1 {
		signals = append(signals, fmt.Sprintf("多来源交叉发现（%d 个来源）", len(candidate.Sources)))
	}
	labels := make(map[string]struct{})
	for _, label := range strings.FieldsFunc(candidate.Domain, func(r rune) bool { return r == '.' || r == '-' || r == '_' }) {
		labels[label] = struct{}{}
	}
	for _, group := range []struct {
		name  string
		words []string
	}{{"身份或远程入口线索", []string{"auth", "login", "sso", "vpn", "remote", "gateway"}},
		{"管理或 API 入口线索", []string{"api", "admin", "console", "portal", "manage"}},
		{"开发或运维系统线索", []string{"dev", "test", "staging", "jenkins", "git", "grafana", "kibana", "monitor"}}} {
		for _, word := range group.words {
			if _, ok := labels[word]; ok {
				signals = append(signals, group.name+"（域名标签推测，需核实）")
				break
			}
		}
	}
	if len(signals) == 0 {
		signals = append(signals, "当前仅有域名与来源信息，暂无线索支持更高优先级")
	}
	return signals
}
