package db

import (
	"database/sql"
	"fmt"
	"net"
	"strings"
)

const MaxDiscoveredTaskDomains = 500

// MaxDiscoveredTaskSubdomains is kept for callers compiled against the first
// subdomain-only discovery phase.
const MaxDiscoveredTaskSubdomains = MaxDiscoveredTaskDomains

type DiscoveredTaskSubdomain struct {
	Domain  string
	Sources []string
}

type DiscoveredTaskDomain struct {
	Domain            string
	ICP               string
	Sources           []string
	Relation          string
	OwnershipEvidence []string
}

type DiscoveredTaskIP struct {
	IP                string
	BoundDomains      []string
	ICP               string
	Sources           []string
	Relation          string
	OwnershipEvidence []string
}

type RegisteredTaskSubdomain struct {
	Domain  string
	AssetID int64
}

func (s *AssetStore) RegisterDiscoveredTaskSubdomains(taskID int64, boundary string, candidates []DiscoveredTaskSubdomain) ([]RegisteredTaskSubdomain, error) {
	converted := make([]DiscoveredTaskDomain, 0, len(candidates))
	for _, candidate := range candidates {
		converted = append(converted, DiscoveredTaskDomain{
			Domain: candidate.Domain, Sources: candidate.Sources,
			Relation: "subdomain", OwnershipEvidence: []string{"same_root_domain"},
		})
	}
	registered, err := s.RegisterDiscoveredTaskDomains(taskID, boundary, converted)
	if err != nil {
		return nil, err
	}
	out := make([]RegisteredTaskSubdomain, 0, len(registered))
	for _, asset := range registered {
		out = append(out, RegisteredTaskSubdomain{Domain: asset.Domain, AssetID: asset.AssetID})
	}
	return out, nil
}

type RegisteredTaskDomain struct {
	Domain  string
	AssetID int64
}

func (s *AssetStore) RegisterDiscoveredTaskDomains(taskID int64, boundary string, candidates []DiscoveredTaskDomain) ([]RegisteredTaskDomain, error) {
	if taskID <= 0 {
		return nil, fmt.Errorf("task id must be positive")
	}
	if len(candidates) > MaxDiscoveredTaskDomains {
		return nil, fmt.Errorf("discovered domain limit exceeded")
	}
	boundaryScope, err := ParseScopeInput(ScopeInput{Kind: "domain", Value: boundary})
	if err != nil {
		return nil, fmt.Errorf("invalid discovery boundary: %w", err)
	}
	boundary = boundaryScope.Domain

	tx, err := s.db.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback() //nolint:errcheck
	if err := lockCompanyScopeMutation(tx); err != nil {
		return nil, err
	}
	var taskExists bool
	if err := tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM tasks WHERE id=$1 AND deleted_at IS NULL AND archived_at IS NULL)`, taskID).Scan(&taskExists); err != nil {
		return nil, err
	}
	if !taskExists {
		return nil, ErrTaskAssetTaskNotFound
	}
	// 防止审核后新增或修改拦截规则与资产提升并发，导致候选绕过最新规则。
	if _, err := tx.Exec(`LOCK TABLE asset_intercept_rules, task_intercept_rules IN SHARE MODE`); err != nil {
		return nil, fmt.Errorf("lock asset interception rules: %w", err)
	}
	globalBlock, taskBlock, taskAllow, err := discoveredDomainGateRules(tx, taskID)
	if err != nil {
		return nil, err
	}

	scoped := &AssetStore{db: s.db, company: s.company, tx: tx}
	blockRules := append(append([]AssetInterceptRule(nil), globalBlock...), taskBlock...)
	seen := make(map[string]struct{}, len(candidates))
	registered := make([]RegisteredTaskDomain, 0, len(candidates))
	for _, candidate := range candidates {
		rule, err := ParseScopeInput(ScopeInput{Kind: "domain", Value: candidate.Domain})
		if err != nil {
			return nil, fmt.Errorf("invalid discovered domain: %w", err)
		}
		domain := rule.Domain
		insideBoundary := domain == boundary || strings.HasSuffix(domain, "."+boundary)
		if insideBoundary && !containsDiscoveryEvidence(candidate.OwnershipEvidence, "same_root_domain") &&
			!(domain == boundary && containsDiscoveryEvidence(candidate.OwnershipEvidence, "human_confirmed_ownership")) {
			return nil, fmt.Errorf("in-boundary domain lacks root-domain evidence")
		}
		if !insideBoundary && !containsDiscoveredOwnershipEvidence(candidate.OwnershipEvidence) {
			return nil, fmt.Errorf("external domain lacks organization ownership evidence")
		}
		if _, exists := seen[domain]; exists {
			continue
		}
		seen[domain] = struct{}{}
		if decision := EvaluateAssetGate(blockRules, taskAllow, []string{domain}, nil, nil); !decision.Allowed {
			return nil, fmt.Errorf("discovered domain %q rejected by asset gate: %s", domain, decision.Reason)
		}
		authorized, err := taskCyberspaceAuthorizationMatchTx(tx, taskID, domain)
		if err != nil {
			return nil, fmt.Errorf("check task authorization for %q: %w", domain, err)
		}
		if !authorized {
			return nil, fmt.Errorf("discovered domain %q is outside the confirmed task authorization scope", domain)
		}

		var assetID int64
		assetType := "subdomain"
		rootDomain, _ := RootDomain(domain)
		if rootDomain == "" || domain == rootDomain {
			assetType = "root_domain"
			assetID, err = scoped.UpsertRootDomain(UpsertRootDomainReq{Domain: domain, ICP: candidate.ICP, TaskID: taskID})
		} else {
			assetID, err = scoped.UpsertSubdomain(UpsertSubdomainReq{Domain: domain, ICP: candidate.ICP, TaskID: taskID})
		}
		if err != nil {
			return nil, err
		}
		if assetType == "subdomain" {
			if _, err := tx.Exec(`UPDATE assets
SET task_ids = ARRAY(SELECT DISTINCT unnest(task_ids || ARRAY[$2::bigint]))
	WHERE id=$1 AND type='subdomain'`, assetID, taskID); err != nil {
				return nil, err
			}
		}
		sourceSummary := "被动发现"
		if containsDiscoveryEvidence(candidate.Sources, "task_egress") {
			sourceSummary = "任务网络出口拦截候选，经人工复核后纳入"
		}
		if len(candidate.Sources) > 0 {
			sourceSummary += ":" + strings.Join(candidate.Sources, ",")
		}
		if candidate.Relation != "" {
			sourceSummary += "; relation=" + candidate.Relation
		}
		var hasSource bool
		if err := tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM task_asset_links WHERE task_id=$1 AND asset_id=$2)`, taskID, assetID).Scan(&hasSource); err != nil {
			return nil, err
		}
		if !hasSource {
			if err := scoped.SetTaskAssetSource(taskID, assetID, "cyberspace", sourceSummary, nil); err != nil {
				return nil, err
			}
		}
		scopeKind := "subdomain"
		if assetType == "root_domain" {
			scopeKind = "root_domain"
		}
		reason := "由网络空间搜索引擎被动发现"
		if containsDiscoveryEvidence(candidate.OwnershipEvidence, "icp_match") {
			reason += "，与目标域名 ICP 主体匹配"
		} else if containsDiscoveryEvidence(candidate.OwnershipEvidence, "certificate_subject_org_match") {
			reason += "，证书持有者组织与目标域名匹配"
		} else if containsDiscoveryEvidence(candidate.OwnershipEvidence, "human_confirmed_ownership") {
			reason += "，已人工确认归属"
		} else if insideBoundary {
			reason += "，位于原始目标根域名边界内"
		}
		if _, err := scoped.upsertTaskScopeResult(TaskScope{
			TaskID: taskID,
			Kind:   scopeKind,
			Domain: domain,
			Source: "cyberspace",
			Reason: reason,
		}); err != nil {
			return nil, err
		}
		registered = append(registered, RegisteredTaskDomain{Domain: domain, AssetID: assetID})
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return registered, nil
}

func (s *AssetStore) RegisterDiscoveredTaskIPs(taskID int64, candidates []DiscoveredTaskIP) ([]RegisteredTaskDomain, error) {
	if taskID <= 0 || len(candidates) > MaxDiscoveredTaskDomains {
		return nil, fmt.Errorf("invalid discovered IP batch")
	}
	tx, err := s.db.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback() //nolint:errcheck
	if err := lockCompanyScopeMutation(tx); err != nil {
		return nil, err
	}
	var taskExists bool
	if err := tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM tasks WHERE id=$1 AND deleted_at IS NULL AND archived_at IS NULL)`, taskID).Scan(&taskExists); err != nil {
		return nil, err
	}
	if !taskExists {
		return nil, ErrTaskAssetTaskNotFound
	}
	if _, err := tx.Exec(`LOCK TABLE asset_intercept_rules, task_intercept_rules IN SHARE MODE`); err != nil {
		return nil, fmt.Errorf("lock asset interception rules: %w", err)
	}
	globalBlock, taskBlock, taskAllow, err := discoveredDomainGateRules(tx, taskID)
	if err != nil {
		return nil, err
	}
	scoped := &AssetStore{db: s.db, company: s.company, tx: tx}
	blockRules := append(append([]AssetInterceptRule(nil), globalBlock...), taskBlock...)
	seen := make(map[string]struct{}, len(candidates))
	registered := make([]RegisteredTaskDomain, 0, len(candidates))
	for _, candidate := range candidates {
		ip := net.ParseIP(strings.TrimSpace(candidate.IP))
		if ip == nil {
			return nil, fmt.Errorf("invalid discovered IP %q", candidate.IP)
		}
		value := ip.String()
		if _, exists := seen[value]; exists {
			continue
		}
		seen[value] = struct{}{}
		directDNS := containsDiscoveryEvidence(candidate.OwnershipEvidence, "dns_a_record") && len(candidate.BoundDomains) > 0
		cnameOwned := containsDiscoveryEvidence(candidate.OwnershipEvidence, "dns_cname") && len(candidate.BoundDomains) > 0 && containsDiscoveredOwnershipEvidence(candidate.OwnershipEvidence)
		if !containsDiscoveredOwnershipEvidence(candidate.OwnershipEvidence) && !directDNS {
			return nil, fmt.Errorf("discovered IP %q lacks organization ownership evidence", value)
		}
		authorized, err := taskCyberspaceAuthorizationMatchTx(tx, taskID, value)
		if err != nil {
			return nil, fmt.Errorf("check task authorization for IP %q: %w", value, err)
		}
		if !authorized && (directDNS || cnameOwned) {
			authorized, err = taskCyberspaceDirectDNSAuthorizationMatchTx(tx, taskID, candidate.BoundDomains)
			if err != nil {
				return nil, fmt.Errorf("check direct DNS authorization for IP %q: %w", value, err)
			}
		}
		if !authorized {
			return nil, fmt.Errorf("discovered IP %q is outside the confirmed task authorization scope", value)
		}
		if decision := EvaluateAssetGate(blockRules, taskAllow, []string{value}, nil, nil); !decision.Allowed {
			return nil, fmt.Errorf("discovered IP %q rejected by asset gate: %s", value, decision.Reason)
		}
		assetID, err := scoped.UpsertIP(UpsertIPReq{IP: value, BoundDomains: candidate.BoundDomains, TaskID: taskID})
		if err != nil {
			return nil, err
		}
		sourceSummary := "网络空间搜索确认归属的 IP"
		if len(candidate.Sources) > 0 {
			sourceSummary += ":" + strings.Join(candidate.Sources, ",")
		}
		if candidate.Relation != "" {
			sourceSummary += "; relation=" + candidate.Relation
		}
		if err := scoped.SetTaskAssetSource(taskID, assetID, "cyberspace", sourceSummary, nil); err != nil {
			return nil, err
		}
		reason := "由网络空间搜索发现"
		if directDNS {
			reason += "，同根域名直连 A/AAAA 解析"
		} else if cnameOwned {
			reason += "，CNAME 终点且 ICP 或证书组织确认归属"
		} else if containsDiscoveryEvidence(candidate.OwnershipEvidence, "icp_match") {
			reason += "，ICP备案主体与目标单位匹配"
		} else {
			reason += "，证书持有者组织与目标单位匹配"
		}
		if _, err := scoped.upsertTaskScopeResult(TaskScope{
			TaskID: taskID, Kind: "ip", Net: ipToHostCIDR(value), Source: "cyberspace", Reason: reason,
		}); err != nil {
			return nil, err
		}
		registered = append(registered, RegisteredTaskDomain{Domain: value, AssetID: assetID})
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return registered, nil
}

func discoveredDomainGateRules(tx *sql.Tx, taskID int64) (globalBlock, taskBlock, taskAllow []AssetInterceptRule, err error) {
	rows, err := tx.Query(`SELECT ` + assetInterceptRuleCols + ` FROM asset_intercept_rules ORDER BY builtin DESC, id DESC`)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("load global asset interception rules: %w", err)
	}
	for rows.Next() {
		rule, scanErr := scanAssetInterceptRule(rows)
		if scanErr != nil {
			rows.Close()
			return nil, nil, nil, scanErr
		}
		globalBlock = append(globalBlock, rule)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, nil, nil, err
	}
	if err := rows.Close(); err != nil {
		return nil, nil, nil, err
	}

	rows, err = tx.Query(`SELECT `+taskInterceptRuleCols+` FROM task_intercept_rules WHERE task_id=$1 ORDER BY action, id`, taskID)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("load task asset interception rules: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		rule, scanErr := scanTaskInterceptRule(rows)
		if scanErr != nil {
			return nil, nil, nil, scanErr
		}
		if rule.Action == "allow" {
			taskAllow = append(taskAllow, rule)
		} else {
			taskBlock = append(taskBlock, rule)
		}
	}
	if err := rows.Err(); err != nil {
		return nil, nil, nil, err
	}
	return globalBlock, taskBlock, taskAllow, nil
}

func containsDiscoveryEvidence(evidence []string, want string) bool {
	for _, item := range evidence {
		if item == want {
			return true
		}
	}
	return false
}

func containsDiscoveredOwnershipEvidence(evidence []string) bool {
	return containsDiscoveryEvidence(evidence, "icp_match") ||
		containsDiscoveryEvidence(evidence, "certificate_subject_org_match") ||
		containsDiscoveryEvidence(evidence, "human_confirmed_ownership")
}

func taskCyberspaceDirectDNSAuthorizationMatchTx(tx *sql.Tx, taskID int64, domains []string) (bool, error) {
	for _, rawDomain := range domains {
		domain := DomainKey(rawDomain)
		if domain == "" {
			continue
		}
		var matched bool
		if err := tx.QueryRow(`SELECT EXISTS(
SELECT 1 FROM task_redteam_authorization_scopes
WHERE task_id=$1 AND kind='root_domain' AND ($2=domain OR $2 LIKE '%.' || domain))`, taskID, domain).Scan(&matched); err != nil {
			return false, err
		}
		if matched {
			return true, nil
		}
	}
	return false, nil
}
