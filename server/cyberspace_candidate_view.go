package server

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"strings"

	"github.com/BBD-YZZ/disposition/db"
	"github.com/google/uuid"
)

type cyberspaceServiceProfileInput struct {
	Index            int    `json:"index"`
	HTTPHost         string `json:"http_host"`
	TLSMode          string `json:"tls_mode"`
	TLSServerName    string `json:"tls_server_name"`
	AllowInsecureTLS bool   `json:"allow_insecure_tls"`
}

func (s *Server) listCyberspaceCandidateViews(w http.ResponseWriter, r *http.Request) {
	task := s.cyberspaceEvidenceTask(w, r)
	if task == nil {
		return
	}
	var offset int64
	if raw := r.URL.Query().Get("offset"); raw != "" {
		var err error
		offset, err = strconv.ParseInt(raw, 10, 32)
		if err != nil || offset < 0 {
			writeErr(w, http.StatusBadRequest, "候选分页参数无效")
			return
		}
	}
	items, hasMore, err := s.cyberspace.db.TaskCyberspaceCandidateViews(r.Context(), task.ID, int(offset))
	if err != nil {
		writeErr(w, http.StatusServiceUnavailable, "无法读取搜索候选")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items, "has_more": hasMore, "limit": db.MaxTaskCyberspaceCandidatePage})
}

func (s *Server) decideCyberspaceCandidate(w http.ResponseWriter, r *http.Request) {
	task := s.cyberspaceEvidenceTask(w, r)
	if task == nil {
		return
	}
	id, err := uuid.Parse(strings.TrimSpace(r.PathValue("candidate_id")))
	if err != nil {
		writeErr(w, http.StatusBadRequest, "候选标识无效")
		return
	}
	var body struct {
		Decision           string                          `json:"decision"`
		Reason             string                          `json:"reason"`
		ExecutionMode      string                          `json:"execution_mode"`
		ServiceHintIndexes []int                           `json:"service_hint_indexes"`
		ServiceProfiles    []cyberspaceServiceProfileInput `json:"service_profiles"`
	}
	if !decodeCyberspaceRequest(w, r, 8<<10, &body) {
		writeErr(w, http.StatusBadRequest, "复核内容无效")
		return
	}
	body.Decision = strings.TrimSpace(body.Decision)
	body.Reason = strings.TrimSpace(body.Reason)
	body.ExecutionMode = strings.TrimSpace(body.ExecutionMode)
	if body.Decision != "approve" && body.Decision != "reject" || len([]rune(body.Reason)) < 2 || len([]rune(body.Reason)) > 500 {
		writeErr(w, http.StatusBadRequest, "请选择批准或排除，并填写 2 到 500 字的复核依据")
		return
	}
	taskID, err := parseTaskID(r.PathValue("id"))
	if err != nil {
		writeErr(w, http.StatusBadRequest, "任务标识无效")
		return
	}
	candidate, err := s.cyberspace.db.GetTaskCyberspaceCandidate(r.Context(), taskID, id.String())
	if err != nil {
		writeErr(w, http.StatusConflict, "候选不存在或已处理")
		return
	}
	if body.Decision == "reject" {
		if err := s.cyberspace.db.SetTaskCyberspaceCandidateDecision(r.Context(), taskID, candidate.ID, "rejected", "", body.Reason); err != nil {
			writeErr(w, http.StatusConflict, "候选状态已变化，请刷新后重试")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"candidate_id": candidate.ID, "handling_status": "rejected"})
		return
	}
	if body.ExecutionMode == "" {
		body.ExecutionMode = db.TaskCyberspaceExecutionApprovedServices
	}
	if !db.ValidTaskCyberspaceExecutionMode(body.ExecutionMode) {
		writeErr(w, http.StatusBadRequest, "执行模式必须为完整资产或指定服务")
		return
	}
	profiles := make(map[int]cyberspaceServiceProfileInput, len(body.ServiceProfiles))
	for _, profile := range body.ServiceProfiles {
		if profile.Index < 0 || profile.Index >= len(candidate.ServiceHints) {
			writeErr(w, http.StatusBadRequest, "服务连接画像索引无效")
			return
		}
		if _, exists := profiles[profile.Index]; exists {
			writeErr(w, http.StatusBadRequest, "服务连接画像重复")
			return
		}
		profiles[profile.Index] = profile
	}
	selectedServices := make([]db.TaskCyberspaceServiceHint, 0, len(body.ServiceHintIndexes))
	seenServices := make(map[int]struct{}, len(body.ServiceHintIndexes))
	for _, index := range body.ServiceHintIndexes {
		if index < 0 || index >= len(candidate.ServiceHints) {
			writeErr(w, http.StatusBadRequest, "批准的服务线索无效")
			return
		}
		if _, exists := seenServices[index]; exists {
			writeErr(w, http.StatusBadRequest, "批准的服务线索重复")
			return
		}
		service := candidate.ServiceHints[index]
		host := strings.TrimSpace(service.Host)
		if ip := net.ParseIP(host); ip != nil {
			host = ip.String()
		} else {
			host = db.DomainKey(host)
		}
		port, portErr := strconv.Atoi(strings.TrimSpace(service.Port))
		if host == "" || (net.ParseIP(host) == nil && db.DomainKey(host) == "") || portErr != nil || port < 1 || port > 65535 || !isCyberspaceWebService(port, service.Protocol) {
			writeErr(w, http.StatusBadRequest, "批准服务必须包含有效主机、Web 端口和协议线索")
			return
		}
		seenServices[index] = struct{}{}
		service.Host = host
		service.Port = strconv.Itoa(port)
		if strings.TrimSpace(service.ConnectAddress) != "" {
			ip := net.ParseIP(strings.TrimSpace(service.ConnectAddress))
			if ip == nil {
				writeErr(w, http.StatusBadRequest, "批准服务的连接地址必须是有效 IP")
				return
			}
			service.ConnectAddress = ip.String()
		}
		if profile, ok := profiles[index]; ok {
			if err := applyCyberspaceServiceProfile(&service, profile); err != nil {
				writeErr(w, http.StatusBadRequest, err.Error())
				return
			}
		}
		selectedServices = append(selectedServices, service)
	}
	if body.ExecutionMode == db.TaskCyberspaceExecutionApprovedServices && len(selectedServices) == 0 {
		writeErr(w, http.StatusBadRequest, "批准服务线索时必须逐项选择需测试的具体服务")
		return
	}
	authorized, authorizationReason, err := s.cyberspace.db.TaskCyberspaceAuthorizationMatch(r.Context(), taskID, candidate.Domain)
	if err != nil {
		writeErr(w, http.StatusServiceUnavailable, "无法重新检查任务授权范围")
		return
	}
	if !authorized && body.ExecutionMode == db.TaskCyberspaceExecutionFullAsset {
		writeErr(w, http.StatusForbidden, authorizationReason+"；不能批准测试")
		return
	}
	if !authorized {
		authorizationReason = "候选主机不在授权范围；批准服务必须分别匹配其主机或连接地址的授权范围"
	}
	if s.m == nil {
		writeErr(w, http.StatusServiceUnavailable, "任务测试上下文不可用，未批准候选")
		return
	}
	liveTask, taskExists := s.m.Task(strconv.FormatInt(taskID, 10))
	if !taskExists || liveTask == nil || liveTask.Store == nil {
		writeErr(w, http.StatusServiceUnavailable, "任务测试上下文不可用，未批准候选")
		return
	}
	if len(selectedServices) > 0 {
		assets := s.cyberspace.db.Assets()
		globalBlock, err := assets.ListAssetInterceptRules()
		if err != nil {
			writeErr(w, http.StatusServiceUnavailable, "无法读取全局拦截规则")
			return
		}
		taskBlock, taskAllow, err := assets.TaskInterceptRulesSplit(taskID)
		if err != nil {
			writeErr(w, http.StatusServiceUnavailable, "无法读取任务拦截规则")
			return
		}
		blockRules := append(globalBlock, taskBlock...)
		for _, service := range selectedServices {
			host := strings.TrimSpace(service.Host)
			if host == "" {
				host = candidate.Domain
			}
			serviceAuthorized, serviceReason, err := s.cyberspace.db.TaskCyberspaceAuthorizationMatch(r.Context(), taskID, host)
			if err != nil {
				writeErr(w, http.StatusServiceUnavailable, "无法检查批准服务的授权范围")
				return
			}
			addressAuthorized := false
			if service.ConnectAddress != "" {
				addressAuthorized, _, err = s.cyberspace.db.TaskCyberspaceAuthorizationMatch(r.Context(), taskID, service.ConnectAddress)
				if err != nil {
					writeErr(w, http.StatusServiceUnavailable, "无法检查批准服务连接地址的授权范围")
					return
				}
			}
			if !serviceAuthorized && !addressAuthorized {
				writeErr(w, http.StatusForbidden, "服务 "+host+" 及其连接地址均未匹配任务授权范围："+serviceReason)
				return
			}
			domains, ips := []string{host}, []string(nil)
			if ip := net.ParseIP(host); ip != nil {
				domains, ips = nil, []string{ip.String()}
			}
			if service.ConnectAddress != "" {
				ips = append(ips, service.ConnectAddress)
			}
			scheme := "http"
			if strings.Contains(strings.ToLower(service.Protocol), "https") || service.Port == "443" || service.Port == "8443" {
				scheme = "https"
			}
			authority := host
			if service.Port != "" {
				authority = net.JoinHostPort(host, service.Port)
			}
			serviceURL := scheme + "://" + authority
			serviceURLs := []string{serviceURL}
			if service.ConnectAddress != "" {
				serviceURLs = append(serviceURLs, scheme+"://"+net.JoinHostPort(service.ConnectAddress, service.Port))
			}
			if gate := db.EvaluateAssetGate(blockRules, taskAllow, domains, ips, serviceURLs); !gate.Allowed {
				writeErr(w, http.StatusForbidden, "服务 "+host+" 命中全局或任务拦截规则")
				return
			}
		}
	}
	_, target, _, ok := parseTarget(task.Description)
	if !ok {
		_, target, _, ok = parseTarget(task.Goal)
	}
	if !ok {
		writeErr(w, http.StatusBadRequest, "当前任务目标不能用于候选复核")
		return
	}
	boundary := ""
	if net.ParseIP(target) == nil {
		boundary = cyberspacePreviewDomain(target)
		if boundary == "" {
			writeErr(w, http.StatusBadRequest, "当前任务目标域名无效")
			return
		}
	}
	var registered []db.RegisteredTaskDomain
	reviewsByScope := make(map[string]cyberspaceCandidateReviewInput)
	if ip := net.ParseIP(candidate.Domain); ip != nil && authorized {
		assets := s.cyberspace.db.Assets()
		globalBlock, err := assets.ListAssetInterceptRules()
		if err != nil {
			writeErr(w, http.StatusServiceUnavailable, "无法读取全局拦截规则")
			return
		}
		taskBlock, taskAllow, err := assets.TaskInterceptRulesSplit(taskID)
		if err != nil {
			writeErr(w, http.StatusServiceUnavailable, "无法读取任务拦截规则")
			return
		}
		if gate := db.EvaluateAssetGate(append(globalBlock, taskBlock...), taskAllow, []string{ip.String()}, nil, nil); !gate.Allowed {
			writeErr(w, http.StatusForbidden, "IP 命中全局或任务拦截规则，不能批准测试")
			return
		}
		ports := make([]db.PortService, 0, len(selectedServices))
		for _, service := range selectedServices {
			port, _ := strconv.Atoi(service.Port)
			ports = append(ports, db.PortService{Port: port, Service: service.Protocol})
		}
		assetID, upsertErr := s.cyberspace.db.Assets().UpsertIP(db.UpsertIPReq{IP: ip.String(), OpenPorts: ports, TaskID: taskID})
		if upsertErr != nil {
			writeErr(w, http.StatusForbidden, "IP 资产纳入任务失败："+upsertErr.Error())
			return
		}
		sourceSummary := "网络空间搜索发现的 IP 被动服务候选"
		if containsCyberspaceEvidence(candidate.Sources, "task_egress") {
			sourceSummary = "任务网络出口拦截的 IP 服务候选，经人工复核后纳入"
		}
		if err := s.cyberspace.db.Assets().SetTaskAssetSource(taskID, assetID, "cyberspace", sourceSummary, nil); err != nil {
			writeErr(w, http.StatusInternalServerError, "记录 IP 资产来源失败")
			return
		}
		registered = []db.RegisteredTaskDomain{{Domain: ip.String(), AssetID: assetID}}
		reviewsByScope[ip.String()] = cyberspaceCandidateReviewInput{CandidateDomain: candidate.Domain, Priority: "medium", Assessment: fmt.Sprintf("人工复核：%s", body.Reason), ExecutionMode: body.ExecutionMode, Services: selectedServices}
	} else if authorized && boundary != "" {
		evidence := append([]string(nil), candidate.OwnershipEvidence...)
		evidence = appendUniqueString(evidence, "human_confirmed_ownership")
		candidateDomain := db.DomainKey(candidate.Domain)
		if candidateDomain == boundary || strings.HasSuffix(candidateDomain, "."+boundary) {
			evidence = appendUniqueString(evidence, "same_root_domain")
		}
		discovered := db.DiscoveredTaskDomain{
			Domain: candidate.Domain, ICP: candidate.ICP, Sources: candidate.Sources,
			Relation: appendRelation(candidate.Relation, "human_review"), OwnershipEvidence: evidence,
		}
		registered, err = s.cyberspace.db.Assets().RegisterDiscoveredTaskDomains(taskID, boundary, []db.DiscoveredTaskDomain{discovered})
		if err != nil {
			writeErr(w, http.StatusForbidden, "候选未能通过授权或拦截复核："+err.Error())
			return
		}
		reviewsByScope[candidate.Domain] = cyberspaceCandidateReviewInput{CandidateDomain: candidate.Domain, Priority: "medium", Assessment: fmt.Sprintf("人工复核：%s", body.Reason), ExecutionMode: body.ExecutionMode, Services: selectedServices}
	} else {
		var err error
		registered, reviewsByScope, err = s.registerReviewedCyberspaceServices(r.Context(), taskID, candidate.Domain, selectedServices, body.ExecutionMode, body.Reason)
		if err != nil {
			writeErr(w, http.StatusForbidden, "批准服务未能通过授权或资产登记："+err.Error())
			return
		}
	}
	if len(registered) == 0 {
		writeErr(w, http.StatusConflict, "候选没有可登记的测试资产")
		return
	}
	decisionReason := body.Reason
	if body.ExecutionMode == db.TaskCyberspaceExecutionFullAsset {
		decisionReason += "；执行模式：完整资产测试"
	} else {
		decisionReason += "；执行模式：仅批准服务"
	}
	if len(selectedServices) > 0 {
		serviceLabels := make([]string, 0, len(selectedServices))
		for _, service := range selectedServices {
			label := service.Host
			if label == "" {
				label = candidate.Domain
			}
			profile := make([]string, 0, 3)
			if service.HTTPHost != "" {
				profile = append(profile, "HTTP Host="+service.HTTPHost)
			}
			switch service.TLSMode {
			case "none":
				profile = append(profile, "不发送 SNI")
			case "explicit":
				profile = append(profile, "SNI="+service.TLSServerName)
			}
			if service.AllowInsecureTLS {
				profile = append(profile, "记录证书校验异常")
			}
			if len(profile) > 0 {
				label += ":" + service.Port + "/" + service.Protocol + "（" + strings.Join(profile, "，") + "）"
			} else {
				label += ":" + service.Port + "/" + service.Protocol
			}
			serviceLabels = append(serviceLabels, label)
		}
		decisionReason += "；批准测试服务：" + strings.Join(serviceLabels, "、")
	}
	created := s.createCyberspaceCandidateIntents(r.Context(), liveTask, registered, reviewsByScope)
	var intentExists bool
	for _, asset := range registered {
		var assetIntentExists bool
		if err := s.cyberspace.db.QueryRowContext(r.Context(), `SELECT EXISTS(
SELECT 1 FROM exploration_anchors anchor JOIN exploration_nodes node ON node.id=anchor.node_id
WHERE node.exploration_id=$1 AND node.kind='intent' AND node.payload->>'source'='cyberspace_search'
	  AND anchor.asset_id=$2 AND (node.payload->>'candidate_domain'=$3 OR $2::bigint IN (
    SELECT candidate_asset.id FROM assets candidate_asset WHERE candidate_asset.domain=$3 OR candidate_asset.ip=$3)))`,
			liveTask.Store.ID(), asset.AssetID, candidate.Domain).Scan(&assetIntentExists); err != nil {
			writeErr(w, http.StatusServiceUnavailable, "已登记候选资产，但无法确认测试意图状态")
			return
		}
		intentExists = intentExists || assetIntentExists
	}
	if !intentExists {
		writeErr(w, http.StatusServiceUnavailable, "已登记候选资产，但测试意图创建失败；候选仍待复核")
		return
	}
	if err := s.cyberspace.db.SetTaskCyberspaceCandidateDecision(r.Context(), taskID, candidate.ID, "approved", body.ExecutionMode, decisionReason); err != nil {
		writeErr(w, http.StatusConflict, "测试意图已创建，但候选状态更新失败；刷新任务详情后复核")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"candidate_id": candidate.ID, "handling_status": "approved", "authorization_reason": authorizationReason,
		"created_test_intents": created,
	})
}

func (s *Server) registerReviewedCyberspaceServices(ctx context.Context, taskID int64, candidateDomain string, services []db.TaskCyberspaceServiceHint, executionMode, reason string) ([]db.RegisteredTaskDomain, map[string]cyberspaceCandidateReviewInput, error) {
	targetOrder := make([]string, 0, len(services))
	servicesByTarget := make(map[string][]db.TaskCyberspaceServiceHint, len(services))
	for _, service := range services {
		host := strings.TrimSpace(service.Host)
		if ip := net.ParseIP(host); ip != nil {
			host = ip.String()
		} else {
			host = db.DomainKey(host)
		}
		service.Host = host
		hostAuthorized, _, err := s.cyberspace.db.TaskCyberspaceAuthorizationMatch(ctx, taskID, host)
		if err != nil {
			return nil, nil, fmt.Errorf("检查服务主机 %q 的授权失败: %w", host, err)
		}
		addressAuthorized := false
		if service.ConnectAddress != "" {
			addressAuthorized, _, err = s.cyberspace.db.TaskCyberspaceAuthorizationMatch(ctx, taskID, service.ConnectAddress)
			if err != nil {
				return nil, nil, fmt.Errorf("检查连接地址 %q 的授权失败: %w", service.ConnectAddress, err)
			}
		}
		if !hostAuthorized && !addressAuthorized {
			return nil, nil, fmt.Errorf("服务 %q 及其连接地址均不在确认的授权范围内", host)
		}
		target := host
		if !hostAuthorized {
			target = service.ConnectAddress
		}
		if target == "" {
			return nil, nil, fmt.Errorf("服务 %q 缺少可登记的授权目标", host)
		}
		if _, exists := servicesByTarget[target]; !exists {
			targetOrder = append(targetOrder, target)
		}
		servicesByTarget[target] = append(servicesByTarget[target], service)
	}

	assets := s.cyberspace.db.Assets()
	registered := make([]db.RegisteredTaskDomain, 0, len(targetOrder))
	reviews := make(map[string]cyberspaceCandidateReviewInput, len(targetOrder))
	for _, target := range targetOrder {
		group := servicesByTarget[target]
		var assetID int64
		if ip := net.ParseIP(target); ip != nil {
			ports := make([]db.PortService, 0, len(group))
			for _, service := range group {
				port, _ := strconv.Atoi(service.Port)
				ports = append(ports, db.PortService{Port: port, Service: service.Protocol})
			}
			var err error
			assetID, err = assets.UpsertIP(db.UpsertIPReq{IP: ip.String(), OpenPorts: ports, TaskID: taskID})
			if err != nil {
				return nil, nil, err
			}
			target = ip.String()
		} else {
			for i, service := range group {
				port, _ := strconv.Atoi(service.Port)
				scheme := cyberspaceServiceScheme(service.Protocol, port)
				urlHost := net.JoinHostPort(target, strconv.Itoa(port))
				serviceURL := scheme + "://" + urlHost
				connectAddress := ""
				if service.ConnectAddress != "" {
					addressAuthorized, _, err := s.cyberspace.db.TaskCyberspaceAuthorizationMatch(ctx, taskID, service.ConnectAddress)
					if err != nil {
						return nil, nil, err
					}
					if addressAuthorized {
						connectAddress = service.ConnectAddress
					}
				}
				serviceAssetID, err := assets.UpsertHTTPService(db.UpsertHTTPServiceReq{
					URL: serviceURL, IP: connectAddress, TaskID: taskID,
				})
				if err != nil {
					return nil, nil, err
				}
				if i == 0 {
					assetID = serviceAssetID
				}
			}
		}
		if assetID <= 0 {
			return nil, nil, fmt.Errorf("服务目标 %q 未能登记为任务资产", target)
		}
		summary := fmt.Sprintf("网络空间候选 %s 经人工复核后确认：%s", candidateDomain, reason)
		if err := assets.SetTaskAssetSource(taskID, assetID, "cyberspace", summary, nil); err != nil {
			return nil, nil, fmt.Errorf("记录服务资产来源失败: %w", err)
		}
		registered = append(registered, db.RegisteredTaskDomain{Domain: target, AssetID: assetID})
		reviews[target] = cyberspaceCandidateReviewInput{
			CandidateDomain: candidateDomain, Priority: "medium", Assessment: fmt.Sprintf("人工复核：%s", reason), ExecutionMode: executionMode, Services: group,
		}
	}
	return registered, reviews, nil
}

func applyCyberspaceServiceProfile(service *db.TaskCyberspaceServiceHint, profile cyberspaceServiceProfileInput) error {
	if service == nil {
		return fmt.Errorf("服务连接画像无效")
	}
	httpHost := strings.TrimSpace(profile.HTTPHost)
	if httpHost != "" {
		if ip := net.ParseIP(httpHost); ip != nil {
			service.HTTPHost = ip.String()
		} else if service.HTTPHost = db.DomainKey(httpHost); service.HTTPHost == "" {
			return fmt.Errorf("HTTP Host 必须是有效域名或 IP")
		}
	}
	mode := strings.ToLower(strings.TrimSpace(profile.TLSMode))
	if mode == "" {
		mode = "auto"
	}
	if mode != "auto" && mode != "none" && mode != "explicit" {
		return fmt.Errorf("TLS SNI 模式无效")
	}
	service.TLSMode = mode
	service.TLSServerName = ""
	if mode == "explicit" {
		serverName := db.DomainKey(profile.TLSServerName)
		if serverName == "" {
			return fmt.Errorf("指定 SNI 时必须填写有效域名")
		}
		service.TLSServerName = serverName
	}
	service.AllowInsecureTLS = profile.AllowInsecureTLS
	return nil
}

func cyberspaceServiceScheme(protocol string, port int) string {
	protocol = strings.ToLower(strings.TrimSpace(protocol))
	if strings.Contains(protocol, "https") || port == 443 || port == 8443 || port == 9443 {
		return "https"
	}
	return "http"
}

func (s *Server) reviewCyberspaceCandidateResult(w http.ResponseWriter, r *http.Request) {
	task := s.cyberspaceEvidenceTask(w, r)
	if task == nil {
		return
	}
	id, err := uuid.Parse(strings.TrimSpace(r.PathValue("candidate_id")))
	if err != nil {
		writeErr(w, http.StatusBadRequest, "候选标识无效")
		return
	}
	var body struct {
		Decision string `json:"decision"`
		Reason   string `json:"reason"`
	}
	if !decodeCyberspaceRequest(w, r, 4<<10, &body) {
		writeErr(w, http.StatusBadRequest, "结果复核内容无效")
		return
	}
	body.Decision = strings.TrimSpace(body.Decision)
	body.Reason = strings.TrimSpace(body.Reason)
	if body.Decision != "confirmed" && body.Decision != "follow_up" || len([]rune(body.Reason)) < 2 || len([]rune(body.Reason)) > 500 {
		writeErr(w, http.StatusBadRequest, "请选择确认结果或需要跟进，并填写 2 到 500 字的复核依据")
		return
	}
	taskID, err := parseTaskID(r.PathValue("id"))
	if err != nil {
		writeErr(w, http.StatusBadRequest, "任务标识无效")
		return
	}
	if err := s.cyberspace.db.SetTaskCyberspaceCandidateResultReview(r.Context(), taskID, id.String(), body.Decision, body.Reason); err != nil {
		writeErr(w, http.StatusConflict, "测试尚未结束，或候选状态已变化；刷新后重试")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"candidate_id": id.String(), "result_review_status": body.Decision, "result_review_reason": body.Reason,
	})
}

func (s *Server) reviewCyberspaceCandidateResults(w http.ResponseWriter, r *http.Request) {
	task := s.cyberspaceEvidenceTask(w, r)
	if task == nil {
		return
	}
	var body struct {
		Reviews []struct {
			CandidateID string `json:"candidate_id"`
			Decision    string `json:"decision"`
			Reason      string `json:"reason"`
		} `json:"reviews"`
	}
	if !decodeCyberspaceRequest(w, r, 64<<10, &body) || len(body.Reviews) == 0 || len(body.Reviews) > db.MaxTaskCyberspaceReviewBatch {
		writeErr(w, http.StatusBadRequest, "批量结果复核内容无效")
		return
	}
	reviews := make([]db.TaskCyberspaceCandidateResultReview, 0, len(body.Reviews))
	for _, item := range body.Reviews {
		id, err := uuid.Parse(strings.TrimSpace(item.CandidateID))
		item.Decision = strings.TrimSpace(item.Decision)
		item.Reason = strings.TrimSpace(item.Reason)
		if err != nil || (item.Decision != "confirmed" && item.Decision != "follow_up") || len([]rune(item.Reason)) < 2 || len([]rune(item.Reason)) > 500 {
			writeErr(w, http.StatusBadRequest, "每项需选择确认结果或需要跟进，并填写 2 到 500 字的复核依据")
			return
		}
		reviews = append(reviews, db.TaskCyberspaceCandidateResultReview{ID: id.String(), Status: item.Decision, Reason: item.Reason})
	}
	if err := s.cyberspace.db.SetTaskCyberspaceCandidateResultReviews(r.Context(), task.ID, reviews); err != nil {
		writeErr(w, http.StatusConflict, "存在测试未结束或状态已变化的候选；本次批量复核未保存，请刷新后重试")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"reviewed": len(reviews)})
}
