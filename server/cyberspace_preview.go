package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"net/netip"
	"slices"
	"strings"

	"github.com/BBD-YZZ/disposition/db"
	"golang.org/x/net/publicsuffix"
)

type cyberspacePreviewProvider struct {
	ID                      string   `json:"id"`
	Name                    string   `json:"name"`
	LookupReady             bool     `json:"lookup_ready"`
	ProductFingerprintModes []string `json:"product_fingerprint_modes,omitempty"`
}

type cyberspaceTaskAsset struct {
	taskID      int64
	id          int64
	domain      string
	ip          netip.Addr
	providerIDs []string
}

func (a cyberspaceTaskAsset) providerSelected(id string) bool {
	return a.providerIDs == nil || slices.Contains(a.providerIDs, id)
}

func (a cyberspaceTaskAsset) supportsProvider(id string) bool {
	if a.ip.IsValid() {
		return id == "shodan"
	}
	return cyberspaceDomainLookupBase[id] != ""
}

func (a cyberspaceTaskAsset) lookupReady(id string, certificate bool) bool {
	if certificate {
		return a.ip.IsValid() && id == cyberspaceCertificateProvider
	}
	return a.supportsProvider(id) && (a.ip.IsValid() || cyberspaceDomainLookupReady(id, a.domain))
}

func (s *Server) previewCyberspaceAsset(w http.ResponseWriter, r *http.Request) {
	asset, ok := s.cyberspace.taskPreviewAsset(w, r)
	if !ok {
		return
	}
	providers := make([]cyberspacePreviewProvider, 0, 6)
	var certificateProvider *cyberspacePreviewProvider
	for _, provider := range cyberspaceProviders {
		if !asset.providerSelected(provider.id) {
			continue
		}
		certificate := asset.lookupReady(provider.id, true)
		if !certificate && !asset.supportsProvider(provider.id) {
			continue
		}
		config, _, err := s.cyberspace.read(provider.id)
		if err != nil {
			writeErr(w, http.StatusServiceUnavailable, "读取搜索引擎配置失败")
			return
		}
		if config.Enabled {
			info := cyberspacePreviewProvider{ID: provider.id, Name: provider.name, LookupReady: asset.lookupReady(provider.id, certificate)}
			if certificate {
				certificateProvider = &info
			} else {
				if info.LookupReady {
					info.ProductFingerprintModes = asset.productFingerprintModes(provider.id)
				}
				providers = append(providers, info)
			}
		}
	}
	w.Header().Set("Cache-Control", "no-store")
	if asset.ip.IsValid() {
		response := map[string]any{"ip": asset.ip.String(), "providers": providers}
		if certificateProvider != nil {
			response["certificate_provider"] = certificateProvider
		}
		writeJSON(w, http.StatusOK, response)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"domain": asset.domain, "providers": providers})
}

func (c *cyberspaceSearch) taskPreviewAsset(w http.ResponseWriter, r *http.Request) (cyberspaceTaskAsset, bool) {
	taskID, err := parseTaskID(r.PathValue("id"))
	assetID, validAssetID := pathInt(r, "assetID")
	if err != nil || !validAssetID || assetID <= 0 {
		writeErr(w, http.StatusBadRequest, "任务或资产标识无效")
		return cyberspaceTaskAsset{}, false
	}
	asset, status, reason := c.readTaskPreviewAsset(r.Context(), taskID, assetID)
	if status != http.StatusOK {
		writeErr(w, status, reason)
		return cyberspaceTaskAsset{}, false
	}
	return asset, true
}

func (c *cyberspaceSearch) readTaskPreviewAsset(ctx context.Context, taskID, assetID int64) (cyberspaceTaskAsset, int, string) {
	if c == nil || c.db == nil {
		return cyberspaceTaskAsset{}, http.StatusServiceUnavailable, "搜索引擎配置库不可用"
	}
	asset := cyberspaceTaskAsset{taskID: taskID, id: assetID}
	var assetType, rawDomain, rawIP string
	var manualScope bool
	var providerIDs []byte
	err := c.db.QueryRowContext(ctx, `
SELECT asset.type, COALESCE(asset.domain, ''), COALESCE(asset.ip, ''), array_to_json(task.cyberspace_provider_ids), EXISTS (
	SELECT 1 FROM task_scope scope
	WHERE scope.task_id = task.id AND scope.source = 'manual'
	  AND scope.kind IN ('root_domain', 'subdomain') AND scope.domain = asset.domain
)
FROM tasks task
JOIN task_asset_links link ON link.task_id = task.id
JOIN assets asset ON asset.id = link.asset_id AND task.id = ANY(asset.task_ids)
WHERE task.id = $1 AND asset.id = $2 AND task.deleted_at IS NULL AND task.archived_at IS NULL
  AND asset.type IN ('root_domain', 'subdomain', 'ip')`, taskID, assetID).Scan(&assetType, &rawDomain, &rawIP, &providerIDs, &manualScope)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return cyberspaceTaskAsset{}, http.StatusNotFound, "当前任务未关联此资产"
	case err != nil:
		return cyberspaceTaskAsset{}, http.StatusServiceUnavailable, "读取任务资产失败"
	}
	if len(providerIDs) > 0 && json.Unmarshal(providerIDs, &asset.providerIDs) != nil {
		return cyberspaceTaskAsset{}, http.StatusServiceUnavailable, "无法读取任务的搜索引擎选择"
	}
	if assetType == "ip" {
		asset.ip = cyberspacePublicIP(rawIP)
		if !asset.ip.IsValid() {
			return cyberspaceTaskAsset{}, http.StatusBadRequest, "核验仅支持单个公网 IP"
		}
		prefix := netip.PrefixFrom(asset.ip, asset.ip.BitLen())
		err := c.db.QueryRowContext(ctx, `
SELECT EXISTS (SELECT 1 FROM task_scope
WHERE task_id = $1 AND source = 'manual' AND kind IN ('ip', 'cidr') AND net = $2::cidr)`,
			taskID, prefix.String()).Scan(&manualScope)
		if err != nil {
			return cyberspaceTaskAsset{}, http.StatusServiceUnavailable, "读取任务资产范围失败"
		}
		if !manualScope {
			return cyberspaceTaskAsset{}, http.StatusConflict, "请先在当前任务手工登记此单个公网 IP"
		}
		return asset, http.StatusOK, ""
	}
	if !manualScope {
		return cyberspaceTaskAsset{}, http.StatusConflict, "请先在当前任务手工登记此完整域名范围"
	}
	asset.domain = cyberspacePreviewDomain(rawDomain)
	if asset.domain == "" {
		return cyberspaceTaskAsset{}, http.StatusBadRequest, "核验预览需要有效的完整公开域名"
	}
	return asset, http.StatusOK, ""
}

var cyberspaceIPv6Unicast = netip.MustParsePrefix("2000::/3")

// Some IANA special-purpose ranges satisfy netip.Addr.IsGlobalUnicast.
var cyberspaceNonPublicPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("192.88.99.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("2001::/23"),
	netip.MustParsePrefix("2001:db8::/32"),
	netip.MustParsePrefix("2002::/16"),
	netip.MustParsePrefix("3fff::/20"),
}

func cyberspacePublicIP(raw string) netip.Addr {
	ip, err := netip.ParseAddr(raw)
	if err != nil || ip.Zone() != "" {
		return netip.Addr{}
	}
	ip = ip.Unmap()
	if !ip.IsGlobalUnicast() || ip.IsPrivate() || (ip.Is6() && !cyberspaceIPv6Unicast.Contains(ip)) {
		return netip.Addr{}
	}
	for _, prefix := range cyberspaceNonPublicPrefixes {
		if prefix.Contains(ip) {
			return netip.Addr{}
		}
	}
	return ip
}

func cyberspacePreviewDomain(raw string) string {
	// Scope parsing also accepts URLs. The preview must preserve the exact domain field.
	if strings.ContainsAny(raw, ":/?#[]@\\%*") {
		return ""
	}
	scope, err := db.ParseScopeInput(db.ScopeInput{Kind: "domain", Value: raw})
	if err != nil {
		return ""
	}
	domain := scope.Domain
	_, icann := publicsuffix.PublicSuffix(domain[strings.LastIndexByte(domain, '.')+1:])
	if !icann {
		return ""
	}
	if _, err := publicsuffix.EffectiveTLDPlusOne(domain); err != nil {
		return ""
	}
	return domain
}
