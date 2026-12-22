package server

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	actool "github.com/Autumn-27/norma/tool"
	"github.com/BBD-YZZ/disposition/agent"
	"github.com/BBD-YZZ/disposition/db"
	"github.com/google/uuid"
)

const (
	cyberspaceDiscoveryPageSize         = 100
	cyberspaceDiscoveryWorkers          = 3
	cyberspaceDiscoveryTimeout          = 12 * time.Second
	cyberspaceDNSServiceAddressLimit    = 8
	cyberspaceCandidateServiceHintLimit = 100
)

var cyberspaceSubdomainDiscoveryProviders = map[string]bool{
	"chaos":          true,
	"fofa":           true,
	"hunter_qax":     true,
	"quake_360":      true,
	"shodan":         true,
	"zoomeye":        true,
	"virustotal":     true,
	"securitytrails": true,
}

var cyberspaceIPAddressDiscoveryProviders = map[string]bool{
	"fofa":   true,
	"shodan": true,
}

var cyberspaceRelativeSubdomainProviders = map[string]bool{
	"chaos":          true,
	"shodan":         true,
	"securitytrails": true,
}

type cyberspaceDiscoveryProviderResult struct {
	providerID    string
	observations  []cyberspaceDomainObservation
	owned         []cyberspaceOwnedDomain
	ownedIPs      []cyberspaceOwnedIP
	reason        string
	ownershipNote string
}

type cyberspaceDomainObservation struct {
	domain       string
	serviceHints []db.TaskCyberspaceServiceHint
}

type cyberspaceOwnedDomain struct {
	domain       string
	relation     string
	evidence     []string
	icp          string
	serviceHints []db.TaskCyberspaceServiceHint
}

type cyberspaceOwnedIP struct {
	ip                string
	relation          string
	evidence          []string
	icp               string
	associatedDomains map[string]struct{}
	serviceHints      []db.TaskCyberspaceServiceHint
}

type cyberspaceDiscoveryCandidate struct {
	sources               map[string]struct{}
	relations             map[string]struct{}
	evidence              map[string]struct{}
	serviceHints          map[string]db.TaskCyberspaceServiceHint
	serviceHintsTruncated bool
	relatedIPs            map[string]struct{}
	dnsEvidence           map[string]db.TaskCyberspaceDNSEvidence
	boundDomains          map[string]struct{}
	intercepted           bool
	icp                   string
}

type cyberspaceDNSResolution struct {
	addresses  []string
	cname      string
	cnameChain []string
	resolvedAt time.Time
}

type cyberspaceDiscoverySummary struct {
	TargetDomain      string   `json:"target_domain,omitempty"`
	TargetIP          string   `json:"target_ip,omitempty"`
	Providers         []string `json:"providers"`
	CandidatesSaved   int      `json:"candidates_saved"`
	AutoScheduled     int      `json:"auto_scheduled"`
	PendingCandidates int      `json:"pending_candidates"`
	Truncated         bool     `json:"truncated"`
	Warnings          []string `json:"warnings,omitempty"`
}

func cyberspaceSubdomainDiscoverySupported(providerID string) bool {
	return cyberspaceSubdomainDiscoveryProviders[providerID]
}

func cyberspaceIPAddressDiscoverySupported(providerID string) bool {
	return cyberspaceIPAddressDiscoveryProviders[providerID]
}

func cyberspaceDiscoveryCapabilities(providerID string) []string {
	capabilities := make([]string, 0)
	if cyberspaceSubdomainDiscoverySupported(providerID) {
		capabilities = append(capabilities, "子域名")
	}
	if providerID == "fofa" {
		capabilities = append(capabilities, "ICP备案主体", "证书持有者组织", "域名/IP 被动服务标题/协议/端口/服务端")
	}
	if providerID == "shodan" {
		capabilities = append(capabilities, "公网 IP 被动 Web 服务记录")
	}
	return capabilities
}

func (s *Server) discoverTaskAttackSurface(ctx context.Context, t *Task) (summary cyberspaceDiscoverySummary) {
	c := s.cyberspace
	if c == nil || c.db == nil || t == nil || ctx.Err() != nil {
		return summary
	}
	taskID, err := strconv.ParseInt(t.ID, 10, 64)
	if err != nil || taskID <= 0 {
		return summary
	}
	var selectionSet bool
	var rawProviderIDs string
	err = c.db.QueryRowContext(ctx, `SELECT cyberspace_provider_ids IS NOT NULL,
COALESCE(array_to_json(cyberspace_provider_ids)::text, '[]')
FROM tasks WHERE id=$1 AND deleted_at IS NULL AND archived_at IS NULL`, taskID).Scan(&selectionSet, &rawProviderIDs)
	if errors.Is(err, sql.ErrNoRows) {
		return summary
	}
	if err != nil {
		log.Printf("[cyberspace-discovery] task %s: 读取来源选择失败: %v", t.ID, err)
		return summary
	}
	if !selectionSet {
		return summary
	}
	var selectedIDs []string
	if err := json.Unmarshal([]byte(rawProviderIDs), &selectedIDs); err != nil {
		log.Printf("[cyberspace-discovery] task %s: 来源选择格式无效", t.ID)
		return summary
	}
	_, rawTarget, _, ok := parseTarget(t.Description)
	if !ok {
		_, rawTarget, _, ok = parseTarget(t.Goal)
	}
	if !ok {
		return summary
	}
	targetIP := net.ParseIP(rawTarget)
	providerIDs := make([]string, 0, len(selectedIDs))
	seenProviders := make(map[string]struct{}, len(selectedIDs))
	for _, providerID := range selectedIDs {
		supported := cyberspaceSubdomainDiscoverySupported(providerID)
		if targetIP != nil {
			supported = cyberspaceIPAddressDiscoverySupported(providerID)
		}
		if !supported {
			continue
		}
		if _, exists := seenProviders[providerID]; exists {
			continue
		}
		seenProviders[providerID] = struct{}{}
		providerIDs = append(providerIDs, providerID)
	}
	if len(providerIDs) == 0 {
		if targetIP != nil {
			summary.Warnings = append(summary.Warnings, "当前所选来源不支持按 IP 查询被动服务记录")
		}
		return summary
	}
	if targetIP != nil {
		return s.discoverTaskIPAddress(ctx, t, taskID, targetIP.String(), providerIDs)
	}
	boundary := cyberspacePreviewDomain(rawTarget)
	if boundary == "" {
		return summary
	}
	summary.TargetDomain = boundary
	summary.Providers = append(summary.Providers, providerIDs...)
	assets := c.db.Assets()
	globalBlock, err := assets.ListAssetInterceptRules()
	if err != nil {
		log.Printf("[cyberspace-discovery] task %s: 无法读取全局拦截规则", t.ID)
		return summary
	}
	taskBlock, taskAllow, err := assets.TaskInterceptRulesSplit(taskID)
	if err != nil {
		log.Printf("[cyberspace-discovery] task %s: 无法读取任务拦截规则", t.ID)
		return summary
	}
	blockRules := append(globalBlock, taskBlock...)
	if decision := db.EvaluateAssetGate(blockRules, taskAllow, []string{boundary}, nil, nil); !decision.Allowed {
		log.Printf("[cyberspace-discovery] task %s: 目标域名未通过资产范围规则", t.ID)
		return summary
	}
	if authorized, reason, scopeErr := c.db.TaskCyberspaceAuthorizationMatch(ctx, taskID, boundary); scopeErr != nil || !authorized {
		if scopeErr != nil {
			log.Printf("[cyberspace-discovery] task %s: 授权范围检查失败: %v", t.ID, scopeErr)
		} else {
			summary.Warnings = append(summary.Warnings, reason)
		}
		return summary
	}

	results := make(chan cyberspaceDiscoveryProviderResult, len(providerIDs))
	semaphore := make(chan struct{}, cyberspaceDiscoveryWorkers)
	var workers sync.WaitGroup
	for _, providerID := range providerIDs {
		providerID := providerID
		workers.Add(1)
		go func() {
			defer workers.Done()
			select {
			case semaphore <- struct{}{}:
			case <-ctx.Done():
				results <- cyberspaceDiscoveryProviderResult{providerID: providerID, reason: "cancelled"}
				return
			}
			defer func() { <-semaphore }()
			observations, reason := c.fetchTaskSubdomains(ctx, t.ID, providerID, boundary)
			result := cyberspaceDiscoveryProviderResult{providerID: providerID, observations: observations, reason: reason}
			if providerID == "fofa" {
				result.owned, result.ownedIPs, result.ownershipNote = c.fetchFOFAOrganizationAssets(ctx, taskID, boundary)
			}
			results <- result
		}()
	}
	go func() {
		workers.Wait()
		close(results)
	}()

	candidates := make(map[string]*cyberspaceDiscoveryCandidate)
	ipCandidates := make(map[string]*cyberspaceDiscoveryCandidate)
	for result := range results {
		if result.reason != "" {
			if result.reason != "cancelled" {
				log.Printf("[cyberspace-discovery] task %s provider=%s: %s", t.ID, result.providerID, result.reason)
				summary.Warnings = append(summary.Warnings, result.providerID+": "+result.reason)
			}
		}
		if result.ownershipNote != "" {
			summary.Warnings = append(summary.Warnings, result.providerID+" 组织归属查询: "+result.ownershipNote)
		}
		for _, observation := range result.observations {
			domain := normalizeCyberspaceDiscoveryDomain(observation.domain, boundary, cyberspaceRelativeSubdomainProviders[result.providerID])
			if domain == "" {
				continue
			}
			candidate := ensureCyberspaceDiscoveryCandidate(candidates, domain)
			candidate.sources[result.providerID] = struct{}{}
			candidate.relations["subdomain"] = struct{}{}
			candidate.evidence["same_root_domain"] = struct{}{}
			for _, hint := range observation.serviceHints {
				hint.Source = result.providerID
				addCyberspaceServiceHint(candidate, hint)
			}
		}
		for _, owned := range result.owned {
			domain := db.DomainKey(owned.domain)
			if domain == "" || net.ParseIP(domain) != nil || domain == boundary {
				continue
			}
			candidate := ensureCyberspaceDiscoveryCandidate(candidates, domain)
			candidate.sources[result.providerID] = struct{}{}
			if owned.icp != "" {
				candidate.icp = owned.icp
			}
			if strings.HasSuffix(domain, "."+boundary) {
				candidate.evidence["same_root_domain"] = struct{}{}
			}
			if owned.relation != "" {
				candidate.relations[owned.relation] = struct{}{}
			}
			for _, evidence := range owned.evidence {
				candidate.evidence[evidence] = struct{}{}
			}
			for _, hint := range owned.serviceHints {
				addCyberspaceServiceHint(candidate, hint)
			}
		}
		for _, owned := range result.ownedIPs {
			ip := net.ParseIP(owned.ip)
			if ip == nil {
				continue
			}
			if hasSharedEdgeServiceEvidence(owned.serviceHints) {
				for domain := range owned.associatedDomains {
					if candidate := candidates[domain]; candidate != nil {
						candidate.relatedIPs[ip.String()] = struct{}{}
						candidate.relations["cdn_waf_or_shared_edge"] = struct{}{}
						removeCyberspaceServiceConnectAddress(candidate, ip.String())
					}
				}
				continue
			}
			candidate := ensureCyberspaceDiscoveryCandidate(ipCandidates, ip.String())
			candidate.sources[result.providerID] = struct{}{}
			if owned.icp != "" {
				candidate.icp = owned.icp
			}
			if owned.relation != "" {
				candidate.relations[owned.relation] = struct{}{}
			}
			for _, evidence := range owned.evidence {
				candidate.evidence[evidence] = struct{}{}
			}
			for _, hint := range owned.serviceHints {
				if hint.Source == "" {
					hint.Source = result.providerID
				}
				addCyberspaceServiceHint(candidate, hint)
			}
		}
	}
	sort.Strings(summary.Warnings)
	if ctx.Err() != nil {
		return summary
	}

	domains := make([]string, 0, len(candidates))
	for domain := range candidates {
		domains = append(domains, domain)
	}
	sort.Strings(domains)
	accepted := make([]db.TaskCyberspaceCandidate, 0, min(len(domains), db.MaxDiscoveredTaskDomains))
	dnsDomains := append(append([]string(nil), domains...), boundary)
	resolutionsByDomain := resolveCyberspaceDomains(ctx, dnsDomains)
	domainsByAddress := make(map[string]map[string]struct{})
	cnameDomainsByAddress := make(map[string]map[string]struct{})
	edgeSignalsByAddress := make(map[string]map[string]struct{})
	serviceAddresses := make([]string, 0)
	seenServiceAddresses := make(map[string]struct{})
	for _, domain := range dnsDomains {
		resolution := resolutionsByDomain[domain]
		for _, address := range resolution.addresses {
			if domainsByAddress[address] == nil {
				domainsByAddress[address] = make(map[string]struct{})
			}
			domainsByAddress[address][domain] = struct{}{}
			if resolution.cname != "" {
				if cnameDomainsByAddress[address] == nil {
					cnameDomainsByAddress[address] = make(map[string]struct{})
				}
				cnameDomainsByAddress[address][domain] = struct{}{}
			}
			if _, exists := seenServiceAddresses[address]; exists {
				continue
			}
			seenServiceAddresses[address] = struct{}{}
			serviceAddresses = append(serviceAddresses, address)
		}
	}
	for _, domain := range dnsDomains {
		resolution := resolutionsByDomain[domain]
		dnsEvidence := db.TaskCyberspaceDNSEvidence{
			Domain: domain, Addresses: resolution.addresses, CNAMEChain: resolution.cnameChain, ResolvedAt: resolution.resolvedAt,
		}
		if candidate := candidates[domain]; candidate != nil {
			addCyberspaceDNSEvidence(candidate, dnsEvidence)
		}
		if resolution.cname != "" {
			for _, signal := range cnameEdgeSignals(resolution.cnameChain) {
				for _, address := range resolution.addresses {
					if edgeSignalsByAddress[address] == nil {
						edgeSignalsByAddress[address] = make(map[string]struct{})
					}
					edgeSignalsByAddress[address][signal] = struct{}{}
				}
			}
			if candidate := candidates[domain]; candidate != nil {
				candidate.relations["cname_resolution"] = struct{}{}
				candidate.evidence["dns_cname"] = struct{}{}
				candidate.relatedIPs[resolution.cname] = struct{}{}
			}
			for _, address := range resolution.addresses {
				candidate := ipCandidates[address]
				if candidate == nil || !containsOwnershipEvidence(sortedEvidence(candidate.evidence)) {
					continue
				}
				candidate.sources["dns"] = struct{}{}
				candidate.relations["cname_owned_address"] = struct{}{}
				candidate.evidence["dns_cname"] = struct{}{}
				candidate.boundDomains[domain] = struct{}{}
				addCyberspaceDNSEvidence(candidate, dnsEvidence)
			}
			continue
		}
		for _, address := range resolution.addresses {
			candidate := ensureCyberspaceDiscoveryCandidate(ipCandidates, address)
			candidate.sources["dns"] = struct{}{}
			candidate.relations["direct_dns_address"] = struct{}{}
			candidate.evidence["dns_a_record"] = struct{}{}
			candidate.boundDomains[domain] = struct{}{}
			addCyberspaceDNSEvidence(candidate, dnsEvidence)
			if domainCandidate := candidates[domain]; domainCandidate != nil {
				domainCandidate.relatedIPs[address] = struct{}{}
				domainCandidate.relations["direct_dns_address"] = struct{}{}
			}
		}
	}
	if len(serviceAddresses) > cyberspaceDNSServiceAddressLimit {
		serviceAddresses = serviceAddresses[:cyberspaceDNSServiceAddressLimit]
		summary.Truncated = true
		summary.Warnings = append(summary.Warnings, fmt.Sprintf("DNS 关联地址超过被动服务查询上限，仅查询前 %d 个地址", cyberspaceDNSServiceAddressLimit))
	}
	dnsServiceHints, serviceWarnings := c.fetchDNSAssociatedServices(ctx, taskID, providerIDs, serviceAddresses)
	summary.Warnings = append(summary.Warnings, serviceWarnings...)
	for address := range domainsByAddress {
		hints := dnsServiceHints[address]
		cnameAddress := len(cnameDomainsByAddress[address]) > 0
		cnameOwnedAddress := false
		if candidate := ipCandidates[address]; candidate != nil {
			cnameOwnedAddress = containsOwnershipEvidence(sortedEvidence(candidate.evidence))
		}
		if edgeSignalsByAddress[address] == nil {
			edgeSignalsByAddress[address] = make(map[string]struct{})
		}
		for _, signal := range sharedEdgeServiceSignals(hints) {
			edgeSignalsByAddress[address][signal] = struct{}{}
		}
		edgeSignals := sortedEvidence(edgeSignalsByAddress[address])
		edgeAddress := len(edgeSignals) > 0
		relatedOnlyAddress := edgeAddress || (cnameAddress && !cnameOwnedAddress)
		if candidate := ipCandidates[address]; candidate != nil {
			updateCandidateDNSEdgeSignals(candidate, address, edgeSignals)
		}
		for domain := range domainsByAddress[address] {
			if candidate := candidates[domain]; candidate != nil {
				updateCandidateDNSEdgeSignals(candidate, address, edgeSignals)
			}
		}
		if relatedOnlyAddress {
			delete(ipCandidates, address)
			for domain := range domainsByAddress[address] {
				if candidate := candidates[domain]; candidate != nil {
					candidate.relatedIPs[address] = struct{}{}
					switch {
					case edgeAddress:
						candidate.relations["cdn_waf_or_shared_edge"] = struct{}{}
						candidate.evidence["shared_edge_detected"] = struct{}{}
					case cnameAddress:
						candidate.relations["cname_resolution"] = struct{}{}
					}
					removeCyberspaceServiceConnectAddress(candidate, address)
				}
			}
		}
		for _, hint := range hints {
			host := normalizeCyberspaceServiceHost(hint.Host)
			if host == "" {
				continue
			}
			hint.Host = host
			if relatedOnlyAddress {
				hint.ConnectAddress = ""
			}
			port, err := strconv.Atoi(hint.Port)
			if err != nil || !isCyberspaceWebService(port, hint.Protocol) {
				continue
			}
			if net.ParseIP(host) != nil {
				if relatedOnlyAddress {
					continue
				}
				for domain := range domainsByAddress[address] {
					candidate := ensureCyberspaceDiscoveryCandidate(candidates, domain)
					candidate.sources[hint.Source] = struct{}{}
					candidate.relations["dns_passive_service"] = struct{}{}
					candidate.relatedIPs[address] = struct{}{}
					if domain == boundary || strings.HasSuffix(domain, "."+boundary) {
						candidate.evidence["same_root_domain"] = struct{}{}
					} else {
						candidate.evidence["dns_associated_service"] = struct{}{}
					}
					hint.Host = domain
					addCyberspaceServiceHint(candidate, hint)
				}
				continue
			}
			if host == boundary {
				candidate := ensureCyberspaceDiscoveryCandidate(candidates, boundary)
				candidate.sources[hint.Source] = struct{}{}
				candidate.relations["dns_passive_service"] = struct{}{}
				candidate.evidence["same_root_domain"] = struct{}{}
				candidate.relatedIPs[address] = struct{}{}
				addCyberspaceServiceHint(candidate, hint)
				continue
			}
			candidate := ensureCyberspaceDiscoveryCandidate(candidates, host)
			candidate.sources[hint.Source] = struct{}{}
			candidate.relations["dns_passive_service"] = struct{}{}
			candidate.relatedIPs[address] = struct{}{}
			if strings.HasSuffix(host, "."+boundary) {
				candidate.evidence["same_root_domain"] = struct{}{}
			} else {
				candidate.evidence["dns_associated_service"] = struct{}{}
			}
			addCyberspaceServiceHint(candidate, hint)
		}
	}
	domains = domains[:0]
	for domain := range candidates {
		domains = append(domains, domain)
	}
	sort.Strings(domains)
	serviceHintsTruncated := false
	for _, candidate := range candidates {
		serviceHintsTruncated = serviceHintsTruncated || candidate.serviceHintsTruncated
	}
	for _, candidate := range ipCandidates {
		serviceHintsTruncated = serviceHintsTruncated || candidate.serviceHintsTruncated
	}
	truncated := summary.Truncated || serviceHintsTruncated
	if serviceHintsTruncated {
		summary.Warnings = append(summary.Warnings, fmt.Sprintf("单资产被动服务线索超过 %d 条，已截断超出部分", cyberspaceCandidateServiceHintLimit))
	}
	for _, domain := range domains {
		if domain == boundary {
			continue
		}
		if len(accepted) == db.MaxDiscoveredTaskDomains {
			truncated = true
			break
		}
		candidate := candidates[domain]
		if decision := db.EvaluateAssetGate(blockRules, taskAllow, []string{domain}, nil, nil); !decision.Allowed {
			candidate.intercepted = true
		}
		if strings.HasSuffix(domain, "."+boundary) {
			candidate.evidence["same_root_domain"] = struct{}{}
		}
		for _, address := range resolutionsByDomain[domain].addresses {
			candidate.relatedIPs[address] = struct{}{}
		}
		sources := make([]string, 0, len(candidate.sources))
		for providerID := range candidate.sources {
			sources = append(sources, providerID)
		}
		sort.Strings(sources)
		relations := sortedEvidence(candidate.relations)
		evidence := sortedEvidence(candidate.evidence)
		relatedIPs := sortedEvidence(candidate.relatedIPs)
		authorized, authorizationReason, scopeErr := c.db.TaskCyberspaceAuthorizationMatch(ctx, taskID, domain)
		handlingReason := authorizationReason
		if scopeErr != nil {
			handlingReason = "授权范围匹配失败，需要人工核查"
		} else if !authorized {
			handlingReason = "未匹配创建任务时确认的授权范围，不能自动测试"
		} else if candidate.intercepted {
			handlingReason = "命中全局或任务拦截规则，不能安排测试"
		} else if !containsCyberspaceEvidence(evidence, "same_root_domain") {
			if containsCyberspaceEvidence(evidence, "dns_associated_service") {
				handlingReason = "被动服务记录与目标 DNS 解析地址相关，但服务主机跨出目标根域，需人工核验具体服务、归属和授权覆盖"
			} else if containsOwnershipEvidence(evidence) {
				handlingReason = "虽有单位归属线索，但跨根域服务需人工复核具体服务和授权覆盖"
			} else {
				handlingReason = "当前没有足够的单位归属证据，需人工核实资产归属和测试价值"
			}
		} else {
			handlingReason = "范围内归属证据明确，自动加入测试"
		}
		accepted = append(accepted, db.TaskCyberspaceCandidate{
			ID: uuid.NewString(), Domain: domain, ICP: candidate.icp, Sources: sources,
			Relation: strings.Join(relations, ","), OwnershipEvidence: evidence,
			ServiceHints: sortedServiceHints(candidate.serviceHints), RelatedAddresses: relatedIPs, DNSEvidence: sortedDNSEvidence(candidate.dnsEvidence),
			HandlingReason: handlingReason,
		})
	}
	if candidate := candidates[boundary]; candidate != nil && len(candidate.serviceHints) > 0 {
		if len(accepted) == db.MaxDiscoveredTaskDomains {
			truncated = true
		} else {
			if decision := db.EvaluateAssetGate(blockRules, taskAllow, []string{boundary}, nil, nil); !decision.Allowed {
				candidate.intercepted = true
			}
			sources := sortedEvidence(candidate.sources)
			evidence := sortedEvidence(candidate.evidence)
			relations := sortedEvidence(candidate.relations)
			relatedIPs := sortedEvidence(candidate.relatedIPs)
			authorized, authorizationReason, scopeErr := c.db.TaskCyberspaceAuthorizationMatch(ctx, taskID, boundary)
			handlingReason := "范围内归属证据明确，自动加入测试"
			if scopeErr != nil {
				handlingReason = "授权范围匹配失败，需要人工核查"
			} else if !authorized {
				handlingReason = authorizationReason
			} else if !containsCyberspaceEvidence(evidence, "same_root_domain") {
				handlingReason = "起始域名缺少同根域证据，需要人工复核"
			} else if candidate.intercepted {
				handlingReason = "命中全局或任务拦截规则，不能安排测试"
			}
			accepted = append(accepted, db.TaskCyberspaceCandidate{
				ID: uuid.NewString(), Domain: boundary, Sources: sources,
				Relation: strings.Join(relations, ","), OwnershipEvidence: evidence,
				ServiceHints: sortedServiceHints(candidate.serviceHints), RelatedAddresses: relatedIPs, DNSEvidence: sortedDNSEvidence(candidate.dnsEvidence),
				HandlingReason: handlingReason,
			})
		}
	}
	ipAddresses := make([]string, 0, len(ipCandidates))
	for ip := range ipCandidates {
		ipAddresses = append(ipAddresses, ip)
	}
	sort.Strings(ipAddresses)
	for _, ip := range ipAddresses {
		if len(accepted) == db.MaxDiscoveredTaskDomains {
			truncated = true
			break
		}
		candidate := ipCandidates[ip]
		if decision := db.EvaluateAssetGate(blockRules, taskAllow, []string{ip}, nil, nil); !decision.Allowed {
			candidate.intercepted = true
		}
		evidence := sortedEvidence(candidate.evidence)
		sources := sortedEvidence(candidate.sources)
		relations := sortedEvidence(candidate.relations)
		authorized, authorizationReason, scopeErr := c.db.TaskCyberspaceAuthorizationMatch(ctx, taskID, ip)
		directDNS := containsCyberspaceEvidence(evidence, "dns_a_record") && len(candidate.boundDomains) > 0
		cnameOwned := containsCyberspaceEvidence(evidence, "dns_cname") && len(candidate.boundDomains) > 0 && containsOwnershipEvidence(evidence)
		if scopeErr == nil && !authorized && (directDNS || cnameOwned) {
			for domain := range candidate.boundDomains {
				var domainReason string
				authorized, domainReason, scopeErr = c.db.TaskCyberspaceAuthorizationMatch(ctx, taskID, domain)
				if scopeErr != nil || authorized {
					authorizationReason = domainReason
					break
				}
			}
		}
		handlingReason := authorizationReason
		if scopeErr != nil {
			handlingReason = "授权范围匹配失败，需要人工核查"
		} else if !authorized {
			handlingReason = "未匹配创建任务时确认的授权网段，不能自动测试"
		} else if candidate.intercepted {
			handlingReason = "命中全局或任务拦截规则，不能安排测试"
		} else if directDNS {
			handlingReason = "同根域名的直连 A/AAAA 解析地址，自动作为 IP 资产加入测试"
		} else if cnameOwned {
			handlingReason = "CNAME 终点 IP 已由 ICP 或证书组织证据确认归属，自动作为 IP 资产加入测试"
		} else if containsCyberspaceEvidence(evidence, "dns_associated_ip") && !containsOwnershipEvidence(evidence) {
			handlingReason = "DNS 解析地址存在被动 Web 服务记录，但缺少目标单位控制权证据，需人工核验具体服务和授权覆盖"
		} else {
			handlingReason = "ICP 或证书组织证据确认归属，且 IP 命中授权范围，自动加入测试"
		}
		accepted = append(accepted, db.TaskCyberspaceCandidate{
			ID: uuid.NewString(), Domain: ip, ICP: candidate.icp, Sources: sources,
			Relation: strings.Join(relations, ","), OwnershipEvidence: evidence,
			ServiceHints: sortedServiceHints(candidate.serviceHints), DNSEvidence: sortedDNSEvidence(candidate.dnsEvidence),
			HandlingReason: handlingReason,
		})
	}
	if len(accepted) == 0 || ctx.Err() != nil {
		return summary
	}
	if err := c.db.SaveTaskCyberspaceCandidates(ctx, taskID, accepted); err != nil {
		log.Printf("[cyberspace-discovery] task %s: 保存候选失败: %v", t.ID, err)
		return summary
	}
	summary.CandidatesSaved = len(accepted)
	autoDiscoveries := make([]db.DiscoveredTaskDomain, 0, len(accepted))
	autoDiscoveredIPs := make([]db.DiscoveredTaskIP, 0, len(accepted))
	autoReviews := make(map[string]cyberspaceCandidateReviewInput)
	autoCandidateIDs := make(map[string]string, len(accepted))
	autoCandidateReasons := make(map[string]string, len(accepted))
	for _, candidate := range accepted {
		if !isCyberspaceAutoHandlingReason(candidate.HandlingReason) {
			continue
		}
		if ip := net.ParseIP(candidate.Domain); ip != nil {
			boundDomains := []string(nil)
			if discovered := ipCandidates[ip.String()]; discovered != nil {
				boundDomains = sortedEvidence(discovered.boundDomains)
			}
			autoDiscoveredIPs = append(autoDiscoveredIPs, db.DiscoveredTaskIP{
				IP: ip.String(), BoundDomains: boundDomains, ICP: candidate.ICP, Sources: candidate.Sources,
				Relation: candidate.Relation, OwnershipEvidence: candidate.OwnershipEvidence,
			})
		} else {
			if !containsCyberspaceEvidence(candidate.OwnershipEvidence, "same_root_domain") {
				continue
			}
			autoDiscoveries = append(autoDiscoveries, db.DiscoveredTaskDomain{
				Domain: candidate.Domain, ICP: candidate.ICP, Sources: candidate.Sources,
				Relation: candidate.Relation, OwnershipEvidence: candidate.OwnershipEvidence,
			})
		}
		autoReviews[candidate.Domain] = cyberspaceCandidateReviewInput{
			Priority: "medium", Assessment: "已命中创建任务时确认的授权范围，且发现来源提供了同根域或单位归属证据；系统自动安排测试。",
			Services: candidate.ServiceHints,
		}
		autoCandidateIDs[candidate.Domain] = candidate.ID
		autoCandidateReasons[candidate.Domain] = candidate.HandlingReason
	}
	registered := make([]db.RegisteredTaskDomain, 0, len(autoDiscoveries)+len(autoDiscoveredIPs))
	registeredDomains, domainErr := assets.RegisterDiscoveredTaskDomains(taskID, boundary, autoDiscoveries)
	if domainErr != nil {
		log.Printf("[cyberspace-discovery] task %s: 自动确认域名入范围失败: %v", t.ID, domainErr)
		summary.Warnings = append(summary.Warnings, "部分归属明确域名未能自动进入测试范围，请检查当前授权和拦截规则")
	} else {
		registered = append(registered, registeredDomains...)
	}
	registeredIPs, ipErr := assets.RegisterDiscoveredTaskIPs(taskID, autoDiscoveredIPs)
	if ipErr != nil {
		log.Printf("[cyberspace-discovery] task %s: 自动确认 IP 入范围失败: %v", t.ID, ipErr)
		summary.Warnings = append(summary.Warnings, "部分归属明确 IP 未能自动进入测试范围，请检查当前授权和拦截规则")
	} else {
		registered = append(registered, registeredIPs...)
	}
	summary.AutoScheduled = s.createCyberspaceCandidateIntents(ctx, t, registered, autoReviews)
	if t.Store != nil {
		for _, asset := range registered {
			candidateID := autoCandidateIDs[asset.Domain]
			if candidateID == "" {
				continue
			}
			var intentExists bool
			if err := c.db.QueryRowContext(ctx, `SELECT EXISTS(
SELECT 1 FROM exploration_anchors anchor
JOIN exploration_nodes node ON node.id=anchor.node_id
WHERE node.exploration_id=$1 AND node.kind='intent' AND node.payload->>'source'='cyberspace_search'
  AND anchor.asset_id=$2)`, t.Store.ID(), asset.AssetID).Scan(&intentExists); err != nil {
				log.Printf("[cyberspace-discovery] task %s: 确认自动测试意图失败: %v", t.ID, err)
				continue
			}
			if !intentExists {
				continue
			}
			if err := c.db.SetTaskCyberspaceCandidateDecision(ctx, taskID, candidateID, "auto_accepted", db.TaskCyberspaceExecutionFullAsset, autoCandidateReasons[asset.Domain]); err != nil {
				log.Printf("[cyberspace-discovery] task %s: 更新自动确认候选状态失败: %v", t.ID, err)
			}
		}
	}
	_, summary.PendingCandidates, err = c.db.ListTaskCyberspaceCandidates(ctx, taskID, 1, 0)
	if err != nil {
		log.Printf("[cyberspace-discovery] task %s: 统计候选失败: %v", t.ID, err)
	}
	summary.Truncated = truncated
	log.Printf("[cyberspace-discovery] task %s: 保存候选 %d 个，自动安排 %d 个，待人工复核 %d 个，达到数量上限=%t", t.ID, len(accepted), summary.AutoScheduled, summary.PendingCandidates, truncated)
	return summary
}

func (s *Server) discoverTaskIPAddress(ctx context.Context, task *Task, taskID int64, ip string, selectedProviders []string) cyberspaceDiscoverySummary {
	summary := cyberspaceDiscoverySummary{TargetIP: ip, Providers: []string{}}
	providerSet := make(map[string]struct{})
	for _, providerID := range selectedProviders {
		if !cyberspaceIPAddressDiscoverySupported(providerID) {
			continue
		}
		if _, exists := providerSet[providerID]; exists {
			continue
		}
		providerSet[providerID] = struct{}{}
		summary.Providers = append(summary.Providers, providerID)
	}
	if len(summary.Providers) == 0 {
		summary.Warnings = append(summary.Warnings, "当前所选来源不支持按 IP 查询被动服务记录")
		return summary
	}
	if authorized, reason, err := s.cyberspace.db.TaskCyberspaceAuthorizationMatch(ctx, taskID, ip); err != nil || !authorized {
		if err != nil {
			log.Printf("[cyberspace-discovery] task %s: IP 授权范围检查失败: %v", task.ID, err)
		} else {
			summary.Warnings = append(summary.Warnings, reason)
		}
		return summary
	}
	assets := s.cyberspace.db.Assets()
	globalBlock, err := assets.ListAssetInterceptRules()
	if err != nil {
		log.Printf("[cyberspace-discovery] task %s: 无法读取全局拦截规则", task.ID)
		return summary
	}
	taskBlock, taskAllow, err := assets.TaskInterceptRulesSplit(taskID)
	if err != nil {
		log.Printf("[cyberspace-discovery] task %s: 无法读取任务拦截规则", task.ID)
		return summary
	}
	if decision := db.EvaluateAssetGate(append(globalBlock, taskBlock...), taskAllow, []string{ip}, nil, nil); !decision.Allowed {
		summary.Warnings = append(summary.Warnings, "起始 IP 命中全局或任务拦截规则")
		return summary
	}
	serviceHints := make(map[string]db.TaskCyberspaceServiceHint)
	sources := make([]string, 0, len(summary.Providers))
	for _, providerID := range summary.Providers {
		var hints []db.TaskCyberspaceServiceHint
		var reason string
		switch providerID {
		case "fofa":
			hints, reason = s.cyberspace.fetchFOFAIPAddressServices(ctx, taskID, ip)
		case "shodan":
			hints, reason = s.cyberspace.fetchShodanIPAddressServices(ctx, taskID, ip)
		}
		if reason != "" {
			summary.Warnings = append(summary.Warnings, providerID+": "+reason)
			continue
		}
		if len(hints) == 0 {
			continue
		}
		sources = append(sources, providerID)
		for _, hint := range hints {
			key := cyberspaceServiceHintKey(hint)
			if _, exists := serviceHints[key]; !exists {
				serviceHints[key] = hint
			}
		}
	}
	if len(serviceHints) == 0 {
		return summary
	}
	sort.Strings(sources)
	candidate := db.TaskCyberspaceCandidate{
		ID: uuid.NewString(), Domain: ip, Sources: sources, Relation: "passive_service",
		OwnershipEvidence: []string{"authorized_target_ip"}, ServiceHints: sortedServiceHints(serviceHints),
		HandlingReason: "起始 IP 在已确认授权范围内；被动记录的服务端口需人工逐项核验后确认",
	}
	if err := s.cyberspace.db.SaveTaskCyberspaceCandidates(ctx, taskID, []db.TaskCyberspaceCandidate{candidate}); err != nil {
		log.Printf("[cyberspace-discovery] task %s: 保存 IP 服务候选失败: %v", task.ID, err)
		return summary
	}
	summary.CandidatesSaved = 1
	_, pending, err := s.cyberspace.db.ListTaskCyberspaceCandidates(ctx, taskID, 1, 0)
	summary.PendingCandidates = pending
	if err != nil {
		log.Printf("[cyberspace-discovery] task %s: 统计 IP 服务候选失败: %v", task.ID, err)
	}
	return summary
}

func (c *cyberspaceSearch) fetchDNSAssociatedServices(parent context.Context, taskID int64, providerIDs, addresses []string) (map[string][]db.TaskCyberspaceServiceHint, []string) {
	providers := make([]string, 0, len(providerIDs))
	seenProviders := make(map[string]struct{}, len(providerIDs))
	for _, providerID := range providerIDs {
		if !cyberspaceIPAddressDiscoverySupported(providerID) {
			continue
		}
		if _, exists := seenProviders[providerID]; exists {
			continue
		}
		seenProviders[providerID] = struct{}{}
		providers = append(providers, providerID)
	}
	if len(providers) == 0 || len(addresses) == 0 || c == nil {
		return map[string][]db.TaskCyberspaceServiceHint{}, nil
	}

	type result struct {
		providerID string
		address    string
		hints      []db.TaskCyberspaceServiceHint
		reason     string
	}
	results := make(chan result, len(providers)*len(addresses))
	var workers sync.WaitGroup
	for _, providerID := range providers {
		providerID := providerID
		workers.Add(1)
		go func() {
			defer workers.Done()
			for _, address := range addresses {
				if parent.Err() != nil {
					return
				}
				var hints []db.TaskCyberspaceServiceHint
				var reason string
				switch providerID {
				case "fofa":
					hints, reason = c.fetchFOFAIPAddressServices(parent, taskID, address)
				case "shodan":
					hints, reason = c.fetchShodanIPAddressServices(parent, taskID, address)
				}
				results <- result{providerID: providerID, address: address, hints: hints, reason: reason}
			}
		}()
	}
	go func() {
		workers.Wait()
		close(results)
	}()

	hintsByAddress := make(map[string]map[string]db.TaskCyberspaceServiceHint)
	failuresByProvider := make(map[string]map[string]int)
	for item := range results {
		if item.reason != "" {
			if item.reason == "cancelled" || parent.Err() != nil {
				continue
			}
			if failuresByProvider[item.providerID] == nil {
				failuresByProvider[item.providerID] = make(map[string]int)
			}
			failuresByProvider[item.providerID][item.reason]++
			continue
		}
		for _, hint := range item.hints {
			host := normalizeCyberspaceServiceHost(hint.Host)
			port, err := strconv.Atoi(hint.Port)
			if host == "" || err != nil || !isCyberspaceWebService(port, hint.Protocol) {
				continue
			}
			address, addressErr := netip.ParseAddr(item.address)
			if addressErr != nil || (hint.ConnectAddress != "" && !sameCyberspaceProductIP(hint.ConnectAddress, address)) {
				continue
			}
			hint.Source = item.providerID
			hint.Host = host
			hint.ConnectAddress = address.String()
			if hintsByAddress[item.address] == nil {
				hintsByAddress[item.address] = make(map[string]db.TaskCyberspaceServiceHint)
			}
			hintsByAddress[item.address][cyberspaceServiceHintKey(hint)] = hint
		}
	}

	warnings := make([]string, 0, len(failuresByProvider))
	for providerID, reasons := range failuresByProvider {
		reasonSet := make(map[string]struct{}, len(reasons))
		for reason := range reasons {
			reasonSet[reason] = struct{}{}
		}
		orderedReasons := sortedEvidence(reasonSet)
		if len(orderedReasons) == 0 {
			continue
		}
		failures := 0
		for _, count := range reasons {
			failures += count
		}
		warnings = append(warnings, fmt.Sprintf("%s DNS 关联地址被动服务查询失败 %d/%d 次，首要原因：%s", providerID, failures, len(addresses), orderedReasons[0]))
	}
	sort.Strings(warnings)
	serviceHints := make(map[string][]db.TaskCyberspaceServiceHint, len(hintsByAddress))
	for address, hints := range hintsByAddress {
		serviceHints[address] = sortedServiceHints(hints)
	}
	return serviceHints, warnings
}

func (c *cyberspaceSearch) fetchShodanIPAddressServices(parent context.Context, taskID int64, ip string) ([]db.TaskCyberspaceServiceHint, string) {
	provider, ok := cyberspaceProviderByID("shodan")
	if !ok || c == nil {
		return nil, "unsupported_provider"
	}
	c.mu.Lock()
	config, _, err := c.read(provider.id)
	if err != nil {
		c.mu.Unlock()
		return nil, "configuration_unavailable"
	}
	if !config.Enabled {
		c.mu.Unlock()
		return nil, "provider_disabled"
	}
	ctx, cancel := context.WithTimeout(parent, cyberspaceDiscoveryTimeout)
	if c.activeDiscoveries[provider.id] == nil {
		c.activeDiscoveries[provider.id] = make(map[string]context.CancelFunc)
	}
	taskKey := strconv.FormatInt(taskID, 10)
	c.activeDiscoveries[provider.id][taskKey] = cancel
	c.mu.Unlock()
	defer func() {
		cancel()
		c.mu.Lock()
		delete(c.activeDiscoveries[provider.id], taskKey)
		if len(c.activeDiscoveries[provider.id]) == 0 {
			delete(c.activeDiscoveries, provider.id)
		}
		c.mu.Unlock()
	}()

	key, account, err := c.openCredentials(provider.id, config)
	if err != nil {
		return nil, "credential_unavailable"
	}
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return nil, "invalid_target_ip"
	}
	request, err := newCyberspaceProductRequest(ctx, provider, cyberspaceTaskAsset{ip: addr}, cyberspaceFingerprintBasic, key, account, config.ZoomEyeRegion)
	if err != nil {
		return nil, "request_invalid"
	}
	response, err := c.client.Do(request)
	if err != nil {
		if ctx.Err() != nil {
			return nil, "cancelled"
		}
		return nil, cyberspaceTransportReason(err)
	}
	defer response.Body.Close()
	switch response.StatusCode {
	case http.StatusUnauthorized:
		return nil, "invalid_credential"
	case http.StatusForbidden, http.StatusPaymentRequired:
		return nil, "access_denied"
	case http.StatusTooManyRequests:
		return nil, "rate_limited"
	case http.StatusOK:
	default:
		return nil, "request_rejected"
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, cyberspaceShodanProductResponseLimit+1))
	if err != nil {
		return nil, cyberspaceTransportReason(err)
	}
	if len(body) > cyberspaceShodanProductResponseLimit {
		return nil, "response_too_large"
	}
	hints, err := parseShodanIPAddressServiceHints(addr, body)
	if err != nil {
		return nil, "invalid_response"
	}
	return hints, ""
}

func parseShodanIPAddressServiceHints(target netip.Addr, body []byte) ([]db.TaskCyberspaceServiceHint, error) {
	var data struct {
		IP    string          `json:"ip_str"`
		Error json.RawMessage `json:"error"`
		Rows  []struct {
			IP   string `json:"ip_str"`
			Port uint16 `json:"port"`
			HTTP *struct {
				Title  string `json:"title"`
				Server string `json:"server"`
			} `json:"http"`
			SSL json.RawMessage `json:"ssl"`
		} `json:"data"`
	}
	if err := json.Unmarshal(body, &data); err != nil || !target.IsValid() || data.Rows == nil {
		return nil, errors.New("invalid Shodan response")
	}
	errorValue := strings.TrimSpace(string(data.Error))
	if errorValue != "" && errorValue != "null" {
		return nil, errors.New("Shodan returned an error")
	}
	if data.IP != "" && !sameCyberspaceProductIP(data.IP, target) {
		return nil, errors.New("Shodan response IP does not match target")
	}
	hints := make(map[string]db.TaskCyberspaceServiceHint)
	for _, row := range data.Rows {
		if !sameCyberspaceProductIP(row.IP, target) || row.Port == 0 || row.HTTP == nil {
			continue
		}
		protocol := "http"
		if ssl := strings.TrimSpace(string(row.SSL)); ssl != "" && ssl != "null" && ssl != "false" ||
			row.Port == 443 || row.Port == 8443 || row.Port == 9443 {
			protocol = "https"
		}
		if !isCyberspaceWebService(int(row.Port), protocol) {
			continue
		}
		hint := db.TaskCyberspaceServiceHint{
			Source: "shodan", Host: target.String(), ConnectAddress: target.String(), Title: cyberspaceServiceField(row.HTTP.Title),
			Server: cyberspaceServiceField(row.HTTP.Server), Protocol: protocol, Port: strconv.Itoa(int(row.Port)),
		}
		key := strings.Join([]string{hint.Host, hint.ConnectAddress, hint.Protocol, hint.Port, hint.Title, hint.Server}, "|")
		hints[key] = hint
	}
	return sortedServiceHints(hints), nil
}

func (c *cyberspaceSearch) fetchFOFAIPAddressServices(parent context.Context, taskID int64, ip string) ([]db.TaskCyberspaceServiceHint, string) {
	provider, ok := cyberspaceProviderByID("fofa")
	if !ok || c == nil {
		return nil, "unsupported_provider"
	}
	c.mu.Lock()
	config, _, err := c.read(provider.id)
	if err != nil {
		c.mu.Unlock()
		return nil, "configuration_unavailable"
	}
	if !config.Enabled {
		c.mu.Unlock()
		return nil, "provider_disabled"
	}
	ctx, cancel := context.WithTimeout(parent, cyberspaceDiscoveryTimeout)
	if c.activeDiscoveries[provider.id] == nil {
		c.activeDiscoveries[provider.id] = make(map[string]context.CancelFunc)
	}
	taskKey := strconv.FormatInt(taskID, 10)
	c.activeDiscoveries[provider.id][taskKey] = cancel
	c.mu.Unlock()
	defer func() {
		cancel()
		c.mu.Lock()
		delete(c.activeDiscoveries[provider.id], taskKey)
		if len(c.activeDiscoveries[provider.id]) == 0 {
			delete(c.activeDiscoveries, provider.id)
		}
		c.mu.Unlock()
	}()
	key, account, err := c.openCredentials(provider.id, config)
	if err != nil {
		return nil, "credential_unavailable"
	}
	rows, reason := c.fetchFOFARowsWithFields(ctx, provider, `ip="`+fofaStringLiteral(ip)+`"`, key, account, "ip,domain,title,port,protocol,server,org,asn")
	if reason != "" {
		return nil, reason
	}
	hints := make([]db.TaskCyberspaceServiceHint, 0, len(rows))
	seen := make(map[string]struct{}, len(rows))
	for _, row := range rows {
		if len(row) < 5 || net.ParseIP(strings.TrimSpace(row[0])) == nil || net.ParseIP(strings.TrimSpace(row[0])).String() != ip {
			continue
		}
		port, err := strconv.Atoi(strings.TrimSpace(row[3]))
		if err != nil || port < 1 || port > 65535 || !isCyberspaceWebService(port, row[4]) {
			continue
		}
		host := db.DomainKey(row[1])
		if net.ParseIP(host) == nil {
			if host == "" || cyberspacePreviewDomain(host) == "" {
				host = ip
			}
		}
		hint := db.TaskCyberspaceServiceHint{
			Source: "fofa", Host: host, ConnectAddress: ip, Title: cyberspaceServiceField(row[2]), Port: strconv.Itoa(port),
			Protocol: cyberspaceServiceField(row[4]),
		}
		if len(row) > 5 {
			hint.Server = cyberspaceServiceField(row[5])
		}
		if len(row) > 6 {
			hint.Organization = cyberspaceServiceField(row[6])
		}
		if len(row) > 7 {
			hint.ASN = cyberspaceServiceField(row[7])
		}
		key := strings.Join([]string{hint.Host, hint.ConnectAddress, hint.Protocol, hint.Port, hint.Title, hint.Server, hint.Organization, hint.ASN}, "|")
		if _, exists := seen[key]; exists {
			continue
		}
		seen[key] = struct{}{}
		hints = append(hints, hint)
	}
	return sortedServiceHints(func() map[string]db.TaskCyberspaceServiceHint {
		result := make(map[string]db.TaskCyberspaceServiceHint, len(hints))
		for _, hint := range hints {
			result[strings.Join([]string{hint.Host, hint.ConnectAddress, hint.Protocol, hint.Port, hint.Title, hint.Server, hint.Organization, hint.ASN}, "|")] = hint
		}
		return result
	}()), ""
}

func isCyberspaceWebService(port int, protocol string) bool {
	protocol = strings.ToLower(strings.TrimSpace(protocol))
	if strings.Contains(protocol, "http") || strings.Contains(protocol, "https") {
		return true
	}
	switch port {
	case 80, 443, 3000, 5000, 7001, 8000, 8008, 8080, 8081, 8443, 8888, 9000, 9090, 9443:
		return true
	default:
		return false
	}
}

func hasSharedEdgeServiceEvidence(hints []db.TaskCyberspaceServiceHint) bool {
	return len(sharedEdgeServiceSignals(hints)) > 0
}

func sharedEdgeServiceSignals(hints []db.TaskCyberspaceServiceHint) []string {
	signals := make(map[string]struct{})
	for _, hint := range hints {
		banner := strings.ToLower(hint.Title + " " + hint.Server + " " + hint.Organization + " " + hint.ASN)
		for _, marker := range []string{
			"cloudflare", "cloudfront", "akamai", "fastly", "imperva", "incapsula", "sucuri", "stackpath",
			"azure front door", "azure cdn", "aws waf", "aliyun waf", "aliyun dcdn", "safeline", "fortiweb",
			"bunnycdn", "cdn77", "edgecast", "edgio", "gcore", "gcorelabs", "cachefly", "keycdn",
			"arvancloud", "ddos-guard", "vercel", "netlify", "github pages", "github.io", "huaweicloud cdn",
		} {
			if strings.Contains(banner, marker) {
				signals["被动服务标识 "+marker] = struct{}{}
			}
		}
	}
	return sortedEvidence(signals)
}

func cnameEdgeSignals(chain []string) []string {
	signals := make(map[string]struct{})
	for _, item := range chain {
		for suffix, provider := range map[string]string{
			"cloudflare.net": "Cloudflare", "cloudfront.net": "CloudFront", "fastly.net": "Fastly",
			"akamaiedge.net": "Akamai", "edgesuite.net": "Akamai", "edgekey.net": "Akamai",
			"incapdns.net": "Imperva", "impervadns.net": "Imperva", "azurefd.net": "Azure Front Door",
			"azureedge.net": "Azure CDN", "cdn77.org": "CDN77", "cdn77-ssl.net": "CDN77",
			"b-cdn.net": "Bunny CDN", "bunnycdn.net": "Bunny CDN", "edgecastcdn.net": "Edgecast",
			"systemcdn.net": "Edgecast", "netdna-cdn.com": "StackPath", "stackpathdns.com": "StackPath",
			"gcorelabs.net": "Gcore", "gcore.com": "Gcore", "cachefly.net": "CacheFly",
			"vercel-dns.com": "Vercel", "netlify.app": "Netlify", "github.io": "GitHub Pages",
			"kunlunca.com": "Alibaba Cloud CDN", "cdngslb.com": "Alibaba Cloud CDN", "hwcdn.net": "Huawei Cloud CDN",
		} {
			if item == suffix || strings.HasSuffix(item, "."+suffix) {
				signals["CNAME 指向 "+provider] = struct{}{}
			}
		}
	}
	return sortedEvidence(signals)
}

func updateCandidateDNSEdgeSignals(candidate *cyberspaceDiscoveryCandidate, address string, signals []string) {
	if candidate == nil || len(signals) == 0 {
		return
	}
	for domain, evidence := range candidate.dnsEvidence {
		for _, resolved := range evidence.Addresses {
			if resolved == address {
				evidence.EdgeSignals = signals
				candidate.dnsEvidence[domain] = evidence
				break
			}
		}
	}
}

func ensureCyberspaceDiscoveryCandidate(candidates map[string]*cyberspaceDiscoveryCandidate, domain string) *cyberspaceDiscoveryCandidate {
	candidate := candidates[domain]
	if candidate == nil {
		candidate = &cyberspaceDiscoveryCandidate{
			sources: map[string]struct{}{}, relations: map[string]struct{}{}, evidence: map[string]struct{}{},
			serviceHints: map[string]db.TaskCyberspaceServiceHint{}, relatedIPs: map[string]struct{}{},
			dnsEvidence: map[string]db.TaskCyberspaceDNSEvidence{}, boundDomains: map[string]struct{}{},
		}
		candidates[domain] = candidate
	}
	return candidate
}

func addCyberspaceDNSEvidence(candidate *cyberspaceDiscoveryCandidate, evidence db.TaskCyberspaceDNSEvidence) {
	if candidate == nil || evidence.Domain == "" {
		return
	}
	if candidate.dnsEvidence == nil {
		candidate.dnsEvidence = make(map[string]db.TaskCyberspaceDNSEvidence)
	}
	candidate.dnsEvidence[evidence.Domain] = evidence
}

func sortedDNSEvidence(values map[string]db.TaskCyberspaceDNSEvidence) []db.TaskCyberspaceDNSEvidence {
	out := make([]db.TaskCyberspaceDNSEvidence, 0, len(values))
	for _, evidence := range values {
		out = append(out, evidence)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Domain < out[j].Domain })
	return out
}

func sortedEvidence(values map[string]struct{}) []string {
	out := make([]string, 0, len(values))
	for value := range values {
		out = append(out, value)
	}
	sort.Strings(out)
	return out
}

func sortedServiceHints(values map[string]db.TaskCyberspaceServiceHint) []db.TaskCyberspaceServiceHint {
	out := make([]db.TaskCyberspaceServiceHint, 0, len(values))
	for _, hint := range values {
		out = append(out, hint)
	}
	sort.Slice(out, func(i, j int) bool {
		left := strings.Join([]string{out[i].Source, out[i].Host, out[i].ConnectAddress, out[i].Protocol, out[i].Port, out[i].Title, out[i].Server, out[i].Organization, out[i].ASN}, "|")
		right := strings.Join([]string{out[j].Source, out[j].Host, out[j].ConnectAddress, out[j].Protocol, out[j].Port, out[j].Title, out[j].Server, out[j].Organization, out[j].ASN}, "|")
		return left < right
	})
	return out
}

func normalizeCyberspaceServiceHost(raw string) string {
	raw = strings.TrimSpace(raw)
	if ip := net.ParseIP(raw); ip != nil {
		return ip.String()
	}
	domain := db.DomainKey(raw)
	if domain == "" || net.ParseIP(domain) != nil {
		return ""
	}
	return domain
}

func cyberspaceServiceHintKey(hint db.TaskCyberspaceServiceHint) string {
	return strings.Join([]string{hint.Source, hint.Host, hint.ConnectAddress, hint.Protocol, hint.Port, hint.Title, hint.Server, hint.Organization, hint.ASN}, "|")
}

func addCyberspaceServiceHint(candidate *cyberspaceDiscoveryCandidate, hint db.TaskCyberspaceServiceHint) {
	if candidate == nil {
		return
	}
	key := cyberspaceServiceHintKey(hint)
	if _, exists := candidate.serviceHints[key]; exists {
		return
	}
	if len(candidate.serviceHints) < cyberspaceCandidateServiceHintLimit {
		candidate.serviceHints[key] = hint
		return
	}
	candidate.serviceHintsTruncated = true
}

func removeCyberspaceServiceConnectAddress(candidate *cyberspaceDiscoveryCandidate, address string) {
	if candidate == nil {
		return
	}
	for key, hint := range candidate.serviceHints {
		if hint.ConnectAddress != address {
			continue
		}
		delete(candidate.serviceHints, key)
		hint.ConnectAddress = ""
		candidate.serviceHints[cyberspaceServiceHintKey(hint)] = hint
	}
}

func hasOwnershipEvidence(evidence map[string]struct{}) bool {
	_, hasICP := evidence["icp_match"]
	_, hasCertificateOrg := evidence["certificate_subject_org_match"]
	return hasICP || hasCertificateOrg
}

func containsOwnershipEvidence(evidence []string) bool {
	for _, item := range evidence {
		if item == "same_root_domain" || item == "icp_match" || item == "certificate_subject_org_match" {
			return true
		}
	}
	return false
}

func containsCyberspaceEvidence(evidence []string, want string) bool {
	for _, item := range evidence {
		if item == want {
			return true
		}
	}
	return false
}

const (
	cyberspaceAutoDomainReason       = "范围内归属证据明确，自动加入测试"
	cyberspaceAutoOwnedIPReason      = "ICP 或证书组织证据确认归属，且 IP 命中授权范围，自动加入测试"
	cyberspaceAutoDirectDNSIPReason  = "同根域名的直连 A/AAAA 解析地址，自动作为 IP 资产加入测试"
	cyberspaceAutoCNAMEOwnedIPReason = "CNAME 终点 IP 已由 ICP 或证书组织证据确认归属，自动作为 IP 资产加入测试"
)

func isCyberspaceAutoHandlingReason(reason string) bool {
	return reason == cyberspaceAutoDomainReason || reason == cyberspaceAutoOwnedIPReason || reason == cyberspaceAutoDirectDNSIPReason || reason == cyberspaceAutoCNAMEOwnedIPReason
}

func resolveCyberspaceDomains(ctx context.Context, domains []string) map[string]cyberspaceDNSResolution {
	lookupCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	type result struct {
		domain     string
		resolution cyberspaceDNSResolution
	}
	jobs := make(chan string)
	results := make(chan result, len(domains))
	workers := min(10, len(domains))
	var group sync.WaitGroup
	for i := 0; i < workers; i++ {
		group.Add(1)
		go func() {
			defer group.Done()
			for domain := range jobs {
				queryCtx, queryCancel := context.WithTimeout(lookupCtx, 2*time.Second)
				chain := resolveCyberspaceCNAMEChain(queryCtx, domain)
				addresses, err := net.DefaultResolver.LookupIPAddr(queryCtx, domain)
				queryCancel()
				resolved := map[string]struct{}{}
				if err == nil {
					for _, address := range addresses {
						if address.IP != nil {
							resolved[address.IP.String()] = struct{}{}
						}
					}
				}
				cname := ""
				if len(chain) > 0 {
					cname = chain[len(chain)-1]
				}
				results <- result{domain: domain, resolution: cyberspaceDNSResolution{
					addresses: sortedEvidence(resolved), cname: cname, cnameChain: chain, resolvedAt: time.Now().UTC(),
				}}
			}
		}()
	}
	go func() {
		defer close(jobs)
		for _, domain := range domains {
			select {
			case jobs <- domain:
			case <-lookupCtx.Done():
				return
			}
		}
	}()
	go func() {
		group.Wait()
		close(results)
	}()
	resolved := make(map[string]cyberspaceDNSResolution, len(domains))
	for item := range results {
		resolved[item.domain] = item.resolution
	}
	return resolved
}

func resolveCyberspaceCNAMEChain(ctx context.Context, domain string) []string {
	current := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(domain)), ".")
	if current == "" {
		return nil
	}
	chain := make([]string, 0, 4)
	seen := map[string]struct{}{current: {}}
	for len(chain) < 6 {
		canonical, err := net.DefaultResolver.LookupCNAME(ctx, current)
		canonical = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(canonical)), ".")
		if err != nil || canonical == "" || canonical == current {
			break
		}
		if _, exists := seen[canonical]; exists {
			break
		}
		chain = append(chain, canonical)
		seen[canonical] = struct{}{}
		current = canonical
	}
	return chain
}

func (s *Server) seedCyberspaceDiscoveryIntent(t *Task) {
	if s.cyberspace == nil || s.cyberspace.db == nil || t == nil || t.Store == nil {
		return
	}
	taskID, err := strconv.ParseInt(t.ID, 10, 64)
	if err != nil || taskID <= 0 {
		return
	}
	var selectionSet bool
	var rawProviderIDs string
	if err := s.cyberspace.db.QueryRow(`SELECT cyberspace_provider_ids IS NOT NULL,
COALESCE(array_to_json(cyberspace_provider_ids)::text, '[]')
FROM tasks WHERE id=$1 AND deleted_at IS NULL AND archived_at IS NULL`, taskID).Scan(&selectionSet, &rawProviderIDs); err != nil || !selectionSet {
		return
	}
	var providerIDs []string
	if json.Unmarshal([]byte(rawProviderIDs), &providerIDs) != nil {
		return
	}
	hasDiscoveryProvider := false
	for _, providerID := range providerIDs {
		if cyberspaceSubdomainDiscoverySupported(providerID) {
			hasDiscoveryProvider = true
			break
		}
	}
	if !hasDiscoveryProvider {
		return
	}
	_, rawTarget, _, ok := parseTarget(t.Description)
	if !ok {
		_, rawTarget, _, ok = parseTarget(t.Goal)
	}
	if !ok {
		return
	}
	startTarget := rawTarget
	if ip := net.ParseIP(rawTarget); ip != nil {
		startTarget = ip.String()
	} else {
		startTarget = cyberspacePreviewDomain(rawTarget)
	}
	if startTarget == "" {
		return
	}
	if authorized, _, scopeErr := s.cyberspace.db.TaskCyberspaceAuthorizationMatch(context.Background(), taskID, startTarget); scopeErr != nil || !authorized {
		return
	}
	assets := s.m.Assets()
	globalBlock, err := assets.ListAssetInterceptRules()
	if err != nil {
		log.Printf("[cyberspace-discovery] task %s: 无法读取全局拦截规则", t.ID)
		return
	}
	taskBlock, taskAllow, err := assets.TaskInterceptRulesSplit(taskID)
	if err != nil {
		log.Printf("[cyberspace-discovery] task %s: 无法读取任务拦截规则", t.ID)
		return
	}
	blockRules := append(globalBlock, taskBlock...)
	if decision := db.EvaluateAssetGate(blockRules, taskAllow, []string{startTarget}, nil, nil); !decision.Allowed {
		return
	}
	originID, _ := t.Store.OriginFactID()
	var intentExists bool
	if err := s.m.PG().QueryRow(`SELECT EXISTS(
SELECT 1 FROM exploration_nodes WHERE exploration_id=$1 AND kind='intent'
  AND payload->>'source'='cyberspace_search'
  AND payload->>'summary'=$2)`, t.Store.ID(), "调用 Skill redteam-cyberspace-attack-surface，通过已选网络空间搜索引擎发现并评估靶标单位自有资产，按优先级安排后续测试").Scan(&intentExists); err != nil || intentExists {
		return
	}
	intentID, err := t.Store.AddIntent(map[string]any{
		"summary": "调用 Skill redteam-cyberspace-attack-surface，通过已选网络空间搜索引擎发现并评估靶标单位自有资产，按优先级安排后续测试",
		"source":  "cyberspace_search",
	}, 9, nil, "cyberspace_search")
	if err != nil {
		log.Printf("[cyberspace-discovery] task %s: 创建专项 Skill 意图失败: %v", t.ID, err)
		return
	}
	if originID > 0 {
		if err := t.Store.Link(originID, db.RelDerivedFrom, intentID); err != nil {
			log.Printf("[cyberspace-discovery] task %s: 专项 Skill 意图血缘登记失败", t.ID)
		}
	}
}

func (s *Server) cyberspaceAttackSurfaceTool() actool.CoreTool {
	return wrTool(
		"search_cyberspace_attack_surface",
		"按本任务已选的网络空间搜索引擎，被动发现并保存目标单位的待评估资产候选；本工具不创建资产范围或测试意图。必须先加载 Skill redteam-cyberspace-attack-surface，后续由 Skill 评估候选并使用专用工具安排优先项。仅能使用本任务原始目标作为发现起点。",
		objSchema(map[string]any{}),
		func(ctx context.Context, _ json.RawMessage) (actool.Result, error) {
			run := agent.RunInfoFrom(ctx)
			if run.TaskID <= 0 || s.m == nil || s.cyberspace == nil {
				return actool.Errorf("仅任务 Worker 可调用网络空间资产发现"), nil
			}
			task, ok := s.m.Task(strconv.FormatInt(run.TaskID, 10))
			if !ok {
				return actool.Errorf("当前任务不存在"), nil
			}
			return jsonResult(s.discoverTaskAttackSurface(ctx, task))
		},
	)
}

func normalizeCyberspaceDiscoveryDomain(raw, boundary string, relative bool) string {
	raw = strings.ToLower(strings.TrimSpace(strings.TrimSuffix(raw, ".")))
	if raw == "" || strings.ContainsAny(raw, "*/\\:@?#[]%") {
		return ""
	}
	if relative && raw != boundary && !strings.HasSuffix(raw, "."+boundary) {
		raw += "." + boundary
	}
	domain := cyberspacePreviewDomain(raw)
	if domain == "" || domain == boundary || !strings.HasSuffix(domain, "."+boundary) {
		return ""
	}
	return domain
}

func (c *cyberspaceSearch) fetchTaskSubdomains(parent context.Context, taskID, providerID, domain string) ([]cyberspaceDomainObservation, string) {
	provider, ok := cyberspaceProviderByID(providerID)
	if !ok || !cyberspaceSubdomainDiscoverySupported(providerID) {
		return nil, "unsupported_provider"
	}
	c.mu.Lock()
	config, _, err := c.read(providerID)
	if err != nil {
		c.mu.Unlock()
		return nil, "configuration_unavailable"
	}
	if !config.Enabled {
		c.mu.Unlock()
		return nil, "provider_disabled"
	}
	ctx, cancel := context.WithTimeout(parent, cyberspaceDiscoveryTimeout)
	if c.activeDiscoveries[providerID] == nil {
		c.activeDiscoveries[providerID] = make(map[string]context.CancelFunc)
	}
	c.activeDiscoveries[providerID][taskID] = cancel
	c.mu.Unlock()
	defer func() {
		cancel()
		c.mu.Lock()
		delete(c.activeDiscoveries[providerID], taskID)
		if len(c.activeDiscoveries[providerID]) == 0 {
			delete(c.activeDiscoveries, providerID)
		}
		c.mu.Unlock()
	}()

	key, account, err := c.openCredentials(providerID, config)
	if err != nil {
		return nil, "credential_unavailable"
	}
	req, err := newCyberspaceSubdomainDiscoveryRequest(ctx, provider, domain, key, account, config.ZoomEyeRegion)
	if err != nil {
		return nil, "request_invalid"
	}
	res, err := c.client.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return nil, "cancelled"
		}
		return nil, cyberspaceTransportReason(err)
	}
	defer res.Body.Close()
	switch res.StatusCode {
	case http.StatusUnauthorized:
		return nil, "invalid_credential"
	case http.StatusForbidden, http.StatusPaymentRequired:
		return nil, "access_denied"
	case http.StatusTooManyRequests:
		return nil, "rate_limited"
	case http.StatusOK:
	default:
		return nil, "request_rejected"
	}
	body, err := io.ReadAll(io.LimitReader(res.Body, cyberspaceProbeLimit+1))
	if err != nil {
		return nil, cyberspaceTransportReason(err)
	}
	if len(body) > cyberspaceProbeLimit {
		return nil, "response_too_large"
	}
	observations, err := parseCyberspaceSubdomainObservations(providerID, body)
	if err != nil {
		return nil, "invalid_response"
	}
	return observations, ""
}

const maxFOFAIdentitySearches = 6

func (c *cyberspaceSearch) fetchFOFAOrganizationAssets(parent context.Context, taskID int64, domain string) ([]cyberspaceOwnedDomain, []cyberspaceOwnedIP, string) {
	provider, ok := cyberspaceProviderByID("fofa")
	if !ok || c == nil {
		return nil, nil, "unsupported_provider"
	}
	c.mu.Lock()
	config, _, err := c.read(provider.id)
	if err != nil {
		c.mu.Unlock()
		return nil, nil, "configuration_unavailable"
	}
	if !config.Enabled {
		c.mu.Unlock()
		return nil, nil, "provider_disabled"
	}
	ctx, cancel := context.WithTimeout(parent, cyberspaceDiscoveryTimeout)
	if c.activeDiscoveries[provider.id] == nil {
		c.activeDiscoveries[provider.id] = make(map[string]context.CancelFunc)
	}
	c.activeDiscoveries[provider.id][strconv.FormatInt(taskID, 10)] = cancel
	c.mu.Unlock()
	defer func() {
		cancel()
		c.mu.Lock()
		delete(c.activeDiscoveries[provider.id], strconv.FormatInt(taskID, 10))
		if len(c.activeDiscoveries[provider.id]) == 0 {
			delete(c.activeDiscoveries, provider.id)
		}
		c.mu.Unlock()
	}()

	key, account, err := c.openCredentials(provider.id, config)
	if err != nil {
		return nil, nil, "credential_unavailable"
	}
	seedQuery := `domain="` + fofaStringLiteral(domain) + `"`
	seedRows, reason := c.fetchFOFARowsWithFields(ctx, provider, seedQuery, key, account, "domain,icp,cert.subject.org,cert.subject.cn,ip,title,port,protocol,server")
	if reason != "" {
		return nil, nil, reason
	}
	icps := map[string]string{}
	organizations := map[string]string{}
	for _, row := range seedRows {
		if len(row) < 4 {
			continue
		}
		if value := strings.TrimSpace(row[1]); validFOFAIdentityValue(value) {
			if normalized := db.NormalizeICP(value); normalized != "" {
				icps[normalized] = value
			}
		}
		if value := strings.TrimSpace(row[2]); validFOFAIdentityValue(value) {
			if normalized := normalizeCyberspaceOrganization(value); normalized != "" {
				organizations[normalized] = value
			}
		}
	}

	queries := make([]struct{ kind, value string }, 0, maxFOFAIdentitySearches)
	for _, value := range sortedMapValues(icps) {
		if len(queries) == maxFOFAIdentitySearches {
			break
		}
		queries = append(queries, struct{ kind, value string }{"icp", value})
	}
	for _, value := range sortedMapValues(organizations) {
		if len(queries) == maxFOFAIdentitySearches {
			break
		}
		queries = append(queries, struct{ kind, value string }{"certificate_subject_org", value})
	}

	owned := make([]cyberspaceOwnedDomain, 0, cyberspaceDiscoveryPageSize)
	ownedByDomain := map[string]int{}
	ownedIPs := make([]cyberspaceOwnedIP, 0, cyberspaceDiscoveryPageSize)
	ownedIPIndexes := map[string]int{}
	ownershipReason := ""
	for _, item := range queries {
		if ctx.Err() != nil {
			return owned, ownedIPs, "cancelled"
		}
		queryValue := fofaStringLiteral(item.value)
		query := `icp="` + queryValue + `"`
		if item.kind == "certificate_subject_org" {
			query = `cert.subject.org="` + queryValue + `"`
		}
		rows, reason := c.fetchFOFARowsWithFields(ctx, provider, query, key, account, "domain,icp,cert.subject.org,cert.subject.cn,ip,title,port,protocol,server,org,asn")
		if reason != "" {
			if ownershipReason == "" {
				ownershipReason = reason
			}
			continue
		}
		mergeFOFAIdentityRowsAndIPs(&owned, ownedByDomain, &ownedIPs, ownedIPIndexes, domain, item.kind, item.value, rows)
		if len(owned) == cyberspaceDiscoveryPageSize || len(ownedIPs) == cyberspaceDiscoveryPageSize {
			return owned, ownedIPs, ownershipReason
		}
	}
	return owned, ownedIPs, ownershipReason
}

func mergeFOFAIdentityRows(owned *[]cyberspaceOwnedDomain, ownedByDomain map[string]int, boundary, kind, value string, rows [][]string) {
	mergeFOFAIdentityRowsAndIPs(owned, ownedByDomain, nil, nil, boundary, kind, value, rows)
}

func mergeFOFAIdentityRowsAndIPs(owned *[]cyberspaceOwnedDomain, ownedByDomain map[string]int, ownedIPs *[]cyberspaceOwnedIP, ownedIPIndexes map[string]int, boundary, kind, value string, rows [][]string) {
	for _, row := range rows {
		if len(row) < 4 {
			continue
		}
		candidateDomain := db.DomainKey(row[0])
		evidence := ""
		switch kind {
		case "icp":
			if normalized := db.NormalizeICP(value); normalized != "" && db.NormalizeICP(row[1]) == normalized {
				evidence = "icp_match"
			}
		case "certificate_subject_org":
			if normalized := normalizeCyberspaceOrganization(value); normalized != "" && normalizeCyberspaceOrganization(row[2]) == normalized {
				evidence = "certificate_subject_org_match"
			}
		}
		if evidence == "" {
			continue
		}
		var serviceHint db.TaskCyberspaceServiceHint
		if candidateDomain != "" && net.ParseIP(candidateDomain) == nil && len(row) > 7 {
			port, err := strconv.Atoi(strings.TrimSpace(row[6]))
			if err == nil && port > 0 && port <= 65535 && isCyberspaceWebService(port, row[7]) {
				serviceHint = db.TaskCyberspaceServiceHint{
					Source: "fofa", Host: candidateDomain, ConnectAddress: cyberspaceIPField(row[4]), Title: cyberspaceServiceField(row[5]),
					Port: strconv.Itoa(port), Protocol: cyberspaceServiceField(row[7]),
				}
				if len(row) > 8 {
					serviceHint.Server = cyberspaceServiceField(row[8])
				}
				if len(row) > 9 {
					serviceHint.Organization = cyberspaceServiceField(row[9])
				}
				if len(row) > 10 {
					serviceHint.ASN = cyberspaceServiceField(row[10])
				}
			}
		}
		if ownedIPs != nil && len(row) > 4 {
			if ip := net.ParseIP(strings.TrimSpace(row[4])); ip != nil {
				ipValue := ip.String()
				index, exists := ownedIPIndexes[ipValue]
				if !exists && len(*ownedIPs) < cyberspaceDiscoveryPageSize {
					index = len(*ownedIPs)
					ownedIPIndexes[ipValue] = len(*ownedIPs)
					icp := ""
					if kind == "icp" {
						icp = value
					}
					*ownedIPs = append(*ownedIPs, cyberspaceOwnedIP{
						ip: ipValue, relation: kind, evidence: []string{evidence}, icp: icp,
						associatedDomains: make(map[string]struct{}),
					})
					exists = true
				}
				if exists {
					if len((*ownedIPs)[index].evidence) > 0 && (*ownedIPs)[index].evidence[0] != evidence {
						(*ownedIPs)[index].evidence = appendUniqueString((*ownedIPs)[index].evidence, evidence)
						sort.Strings((*ownedIPs)[index].evidence)
					}
					(*ownedIPs)[index].relation = appendRelation((*ownedIPs)[index].relation, kind)
					if (*ownedIPs)[index].icp == "" && kind == "icp" {
						(*ownedIPs)[index].icp = value
					}
					if candidateDomain != "" && net.ParseIP(candidateDomain) == nil {
						(*ownedIPs)[index].associatedDomains[candidateDomain] = struct{}{}
					}
					if serviceHint.Port != "" {
						(*ownedIPs)[index].serviceHints = appendOwnedServiceHint((*ownedIPs)[index].serviceHints, serviceHint)
					}
				}
			}
		}
		if candidateDomain == "" || net.ParseIP(candidateDomain) != nil || candidateDomain == boundary {
			continue
		}
		icpValue := ""
		if kind == "icp" {
			icpValue = value
		}
		if index, exists := ownedByDomain[candidateDomain]; exists {
			(*owned)[index].evidence = appendUniqueString((*owned)[index].evidence, evidence)
			sort.Strings((*owned)[index].evidence)
			(*owned)[index].relation = appendRelation((*owned)[index].relation, kind)
			if (*owned)[index].icp == "" {
				(*owned)[index].icp = icpValue
			}
			if serviceHint.Port != "" {
				(*owned)[index].serviceHints = appendOwnedServiceHint((*owned)[index].serviceHints, serviceHint)
			}
			continue
		}
		ownedByDomain[candidateDomain] = len(*owned)
		candidate := cyberspaceOwnedDomain{
			domain: candidateDomain, relation: kind, evidence: []string{evidence}, icp: icpValue,
		}
		if serviceHint.Port != "" {
			candidate.serviceHints = []db.TaskCyberspaceServiceHint{serviceHint}
		}
		*owned = append(*owned, candidate)
		if len(*owned) == cyberspaceDiscoveryPageSize {
			return
		}
	}
}

func appendOwnedServiceHint(hints []db.TaskCyberspaceServiceHint, hint db.TaskCyberspaceServiceHint) []db.TaskCyberspaceServiceHint {
	for _, existing := range hints {
		if existing == hint {
			return hints
		}
	}
	return append(hints, hint)
}

func appendUniqueString(values []string, value string) []string {
	for _, existing := range values {
		if existing == value {
			return values
		}
	}
	return append(values, value)
}

func appendRelation(values, value string) string {
	if values == "" || values == value {
		return value
	}
	for _, existing := range strings.Split(values, ",") {
		if existing == value {
			return values
		}
	}
	parts := append(strings.Split(values, ","), value)
	sort.Strings(parts)
	return strings.Join(parts, ",")
}

func (c *cyberspaceSearch) fetchFOFARows(ctx context.Context, provider cyberspaceProvider, query, key, account string) ([][]string, string) {
	return c.fetchFOFARowsWithFields(ctx, provider, query, key, account, "domain,icp,cert.subject.org,cert.subject.cn")
}

func (c *cyberspaceSearch) fetchFOFARowsWithFields(ctx context.Context, provider cyberspaceProvider, query, key, account, fields string) ([][]string, string) {
	req, err := newCyberspaceFOFARequest(ctx, provider, query, key, account, fields)
	if err != nil {
		return nil, "request_invalid"
	}
	res, err := c.client.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return nil, "cancelled"
		}
		return nil, cyberspaceTransportReason(err)
	}
	defer res.Body.Close()
	switch res.StatusCode {
	case http.StatusUnauthorized:
		return nil, "invalid_credential"
	case http.StatusForbidden, http.StatusPaymentRequired:
		return nil, "access_denied"
	case http.StatusTooManyRequests:
		return nil, "rate_limited"
	case http.StatusOK:
	default:
		return nil, "request_rejected"
	}
	body, err := io.ReadAll(io.LimitReader(res.Body, cyberspaceProbeLimit+1))
	if err != nil {
		return nil, cyberspaceTransportReason(err)
	}
	if len(body) > cyberspaceProbeLimit {
		return nil, "response_too_large"
	}
	var data struct {
		Error   *bool      `json:"error"`
		Results [][]string `json:"results"`
	}
	if json.Unmarshal(body, &data) != nil || data.Error == nil || *data.Error {
		return nil, "invalid_response"
	}
	if len(data.Results) > cyberspaceDiscoveryPageSize {
		data.Results = data.Results[:cyberspaceDiscoveryPageSize]
	}
	return data.Results, ""
}

func newCyberspaceFOFAOrganizationRequest(ctx context.Context, provider cyberspaceProvider, query, key, account string) (*http.Request, error) {
	return newCyberspaceFOFARequest(ctx, provider, query, key, account, "domain,icp,cert.subject.org,cert.subject.cn")
}

func newCyberspaceFOFARequest(ctx context.Context, provider cyberspaceProvider, query, key, account, fields string) (*http.Request, error) {
	endpoint := cyberspaceDomainLookupBase[provider.id]
	if endpoint == "" {
		return nil, fmt.Errorf("FOFA search endpoint unavailable")
	}
	values := make(url.Values)
	values.Set("qbase64", base64.StdEncoding.EncodeToString([]byte(query)))
	values.Set("size", strconv.Itoa(cyberspaceDiscoveryPageSize))
	values.Set("fields", fields)
	values.Set("key", key)
	if account != "" {
		values.Set("email", account)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint+"?"+values.Encode(), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	return req, nil
}

func validFOFAIdentityValue(value string) bool {
	return value != "" && len(value) <= 256 && strings.TrimSpace(value) == value && !strings.ContainsAny(value, "\r\n\x00")
}

func fofaStringLiteral(value string) string {
	value = strings.ReplaceAll(value, `\`, `\\`)
	return strings.ReplaceAll(value, `"`, `\"`)
}

func normalizeCyberspaceOrganization(value string) string {
	return strings.ToLower(strings.Join(strings.Fields(strings.TrimSpace(value)), " "))
}

func sortedMapValues(values map[string]string) []string {
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	out := make([]string, 0, len(keys))
	for _, key := range keys {
		out = append(out, values[key])
	}
	return out
}

func newCyberspaceSubdomainDiscoveryRequest(ctx context.Context, provider cyberspaceProvider, domain, key, account string, region cyberspaceZoomEyeRegion) (*http.Request, error) {
	endpoint := ""
	method := http.MethodGet
	query := make(url.Values)
	var body io.Reader
	switch provider.id {
	case "chaos":
		endpoint = "https://dns.projectdiscovery.io/dns/" + url.PathEscape(domain) + "/subdomains"
	case "shodan":
		endpoint = "https://api.shodan.io/dns/domain/" + url.PathEscape(domain)
		query.Set("key", key)
	case "fofa":
		endpoint = cyberspaceDomainLookupBase[provider.id]
		query.Set("qbase64", base64.StdEncoding.EncodeToString([]byte(`domain="`+domain+`"`)))
		query.Set("size", strconv.Itoa(cyberspaceDiscoveryPageSize))
		query.Set("fields", "domain,title,port,protocol,server")
		query.Set("key", key)
		if account != "" {
			query.Set("email", account)
		}
	case "hunter_qax":
		endpoint = cyberspaceHunterQAX
		query.Set("api-key", key)
		query.Set("search", base64.URLEncoding.EncodeToString([]byte(`domain="`+domain+`"`)))
		query.Set("page", "1")
		query.Set("page_size", strconv.Itoa(cyberspaceDiscoveryPageSize))
		query.Set("is_web", "3")
		query.Set("fields", "domain")
	case "quake_360":
		endpoint = cyberspaceDomainLookupBase[provider.id]
		method = http.MethodPost
		payload, err := json.Marshal(struct {
			Query       string `json:"query"`
			Start       int    `json:"start"`
			Size        int    `json:"size"`
			IgnoreCache bool   `json:"ignore_cache"`
		}{Query: `domain:"` + domain + `"`, Size: cyberspaceDiscoveryPageSize})
		if err != nil {
			return nil, err
		}
		body = bytes.NewReader(payload)
	case "zoomeye":
		endpoint = cyberspaceDomainLookupBase[provider.id]
		if region == zoomEyeGlobal {
			endpoint = cyberspaceZoomEyeGlobalOrigin + "/v2/search"
		}
		payload, err := json.Marshal(struct {
			Query    string `json:"qbase64"`
			Fields   string `json:"fields"`
			Subtype  string `json:"sub_type"`
			Page     int    `json:"page"`
			PageSize int    `json:"pagesize"`
		}{base64.StdEncoding.EncodeToString([]byte(`domain="` + domain + `"`)), "domain", "web", 1, cyberspaceDiscoveryPageSize})
		if err != nil {
			return nil, err
		}
		method = http.MethodPost
		body = bytes.NewReader(payload)
	case "virustotal":
		endpoint = "https://www.virustotal.com/api/v3/domains/" + url.PathEscape(domain) + "/subdomains"
		query.Set("limit", "40")
	case "securitytrails":
		endpoint = "https://api.securitytrails.com/v1/domain/" + url.PathEscape(domain) + "/subdomains"
	default:
		return nil, fmt.Errorf("unsupported subdomain discovery provider")
	}
	if endpoint == "" {
		return nil, fmt.Errorf("missing subdomain discovery endpoint")
	}
	if len(query) > 0 {
		endpoint += "?" + query.Encode()
	}
	req, err := http.NewRequestWithContext(ctx, method, endpoint, body)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	switch provider.id {
	case "chaos":
		req.Header.Set("Authorization", key)
		req.Header.Set("Connection", "close")
	case "hunter_qax":
		req.Header.Set("Accept", "application/json")
	case "quake_360":
		req.Header.Set("X-QuakeToken", key)
	case "zoomeye":
		req.Header.Set("API-KEY", key)
	case "virustotal":
		req.Header.Set("x-apikey", key)
	case "securitytrails":
		req.Header.Set("APIKEY", key)
	}
	return req, nil
}

func parseCyberspaceSubdomainResponse(providerID string, body []byte) ([]string, error) {
	switch providerID {
	case "chaos":
		var data struct {
			Subdomains []string `json:"subdomains"`
		}
		if err := json.Unmarshal(body, &data); err != nil {
			return nil, err
		}
		return limitCyberspaceSubdomains(data.Subdomains), nil
	case "shodan":
		var data struct {
			Subdomains []string `json:"subdomains"`
		}
		if err := json.Unmarshal(body, &data); err != nil {
			return nil, err
		}
		return limitCyberspaceSubdomains(data.Subdomains), nil
	case "fofa":
		var data struct {
			Error   *bool      `json:"error"`
			Results [][]string `json:"results"`
		}
		if err := json.Unmarshal(body, &data); err != nil || data.Error == nil || *data.Error {
			return nil, errors.New("invalid FOFA response")
		}
		var domains []string
		for _, row := range data.Results {
			if len(row) > 0 {
				domains = append(domains, row[0])
				if len(domains) == cyberspaceDiscoveryPageSize {
					break
				}
			}
		}
		return domains, nil
	case "hunter_qax":
		var data struct {
			Code json.Number `json:"code"`
			Data struct {
				Rows []struct {
					Domain string `json:"domain"`
				} `json:"arr"`
			} `json:"data"`
		}
		if err := json.Unmarshal(body, &data); err != nil || data.Code != "200" {
			return nil, errors.New("invalid Hunter response")
		}
		domains := make([]string, 0, len(data.Data.Rows))
		for _, row := range data.Data.Rows {
			domains = append(domains, row.Domain)
			if len(domains) == cyberspaceDiscoveryPageSize {
				break
			}
		}
		return domains, nil
	case "quake_360":
		var data struct {
			Code *int `json:"code"`
			Rows []struct {
				Domain  string `json:"domain"`
				Service struct {
					HTTP struct {
						Host string `json:"host"`
					} `json:"http"`
				} `json:"service"`
			} `json:"data"`
		}
		if err := json.Unmarshal(body, &data); err != nil || data.Code == nil || *data.Code != 0 {
			return nil, errors.New("invalid Quake response")
		}
		domains := make([]string, 0, len(data.Rows))
		for _, row := range data.Rows {
			value := row.Domain
			if value == "" {
				value = row.Service.HTTP.Host
			}
			domains = append(domains, value)
			if len(domains) == cyberspaceDiscoveryPageSize {
				break
			}
		}
		return domains, nil
	case "zoomeye":
		var data struct {
			Code int `json:"code"`
			Rows []struct {
				Domain string `json:"domain"`
			} `json:"data"`
		}
		if err := json.Unmarshal(body, &data); err != nil || data.Code != 60000 {
			return nil, errors.New("invalid ZoomEye response")
		}
		domains := make([]string, 0, len(data.Rows))
		for _, row := range data.Rows {
			domains = append(domains, row.Domain)
			if len(domains) == cyberspaceDiscoveryPageSize {
				break
			}
		}
		return domains, nil
	case "virustotal":
		var data struct {
			Rows []struct {
				ID string `json:"id"`
			} `json:"data"`
		}
		if err := json.Unmarshal(body, &data); err != nil {
			return nil, err
		}
		domains := make([]string, 0, len(data.Rows))
		for _, row := range data.Rows {
			domains = append(domains, row.ID)
			if len(domains) == 40 {
				break
			}
		}
		return domains, nil
	case "securitytrails":
		var data struct {
			Subdomains []string `json:"subdomains"`
		}
		if err := json.Unmarshal(body, &data); err != nil {
			return nil, err
		}
		return limitCyberspaceSubdomains(data.Subdomains), nil
	default:
		return nil, errors.New("unsupported subdomain discovery provider")
	}
}

func parseCyberspaceSubdomainObservations(providerID string, body []byte) ([]cyberspaceDomainObservation, error) {
	if providerID != "fofa" {
		domains, err := parseCyberspaceSubdomainResponse(providerID, body)
		if err != nil {
			return nil, err
		}
		observations := make([]cyberspaceDomainObservation, 0, len(domains))
		for _, domain := range domains {
			observations = append(observations, cyberspaceDomainObservation{domain: domain})
		}
		return observations, nil
	}
	var data struct {
		Error   *bool      `json:"error"`
		Results [][]string `json:"results"`
	}
	if err := json.Unmarshal(body, &data); err != nil || data.Error == nil || *data.Error {
		return nil, errors.New("invalid FOFA response")
	}
	observations := make([]cyberspaceDomainObservation, 0, min(len(data.Results), cyberspaceDiscoveryPageSize))
	for _, row := range data.Results {
		if len(row) == 0 || strings.TrimSpace(row[0]) == "" {
			continue
		}
		observation := cyberspaceDomainObservation{domain: row[0]}
		hint := db.TaskCyberspaceServiceHint{Host: row[0]}
		if len(row) > 1 {
			hint.Title = cyberspaceServiceField(row[1])
		}
		if len(row) > 2 {
			hint.Port = cyberspaceServiceField(row[2])
		}
		if len(row) > 3 {
			hint.Protocol = cyberspaceServiceField(row[3])
		}
		if len(row) > 4 {
			hint.Server = cyberspaceServiceField(row[4])
		}
		if hint.Title != "" || hint.Port != "" || hint.Protocol != "" || hint.Server != "" {
			observation.serviceHints = []db.TaskCyberspaceServiceHint{hint}
		}
		observations = append(observations, observation)
		if len(observations) == cyberspaceDiscoveryPageSize {
			break
		}
	}
	return observations, nil
}

func cyberspaceServiceField(value string) string {
	value = strings.TrimSpace(value)
	runes := []rune(value)
	if len(runes) > 160 {
		value = string(runes[:160])
	}
	return value
}

func cyberspaceIPField(value string) string {
	if ip := net.ParseIP(strings.TrimSpace(value)); ip != nil {
		return ip.String()
	}
	return ""
}

func limitCyberspaceSubdomains(domains []string) []string {
	if len(domains) > cyberspaceDiscoveryPageSize {
		return domains[:cyberspaceDiscoveryPageSize]
	}
	return domains
}
