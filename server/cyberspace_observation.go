package server

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"golang.org/x/net/publicsuffix"
)

const cyberspaceCertificateProvider = "zoomeye"

var cyberspaceCertificateSHA1Pattern = regexp.MustCompile(`(?i)^(?:[0-9a-f]{40}|[0-9a-f]{2}(?::[0-9a-f]{2}){19})$`)

var cyberspaceDomainLookupBase = map[string]string{
	"chaos":      "https://dns.projectdiscovery.io/dns/",
	"fofa":       "https://fofa.info/api/v1/search/all",
	"hunter_qax": cyberspaceHunterQAX,
	"quake_360":  "https://quake.360.net/api/v3/search/quake_service",
	"shodan":     "https://api.shodan.io/dns/domain/",
	"zoomeye":    cyberspaceZoomEyeCNOrigin + "/v2/search",
}

func cyberspaceDomainLookupReady(id, domain string) bool {
	if id == "fofa" {
		root, err := publicsuffix.EffectiveTLDPlusOne(domain)
		return err == nil && root == domain
	}
	return cyberspaceDomainLookupBase[id] != ""
}

type cyberspaceAssetObservation struct {
	Provider                     string     `json:"provider"`
	Status                       string     `json:"status"`
	Reason                       string     `json:"reason,omitempty"`
	Count                        *uint64    `json:"count,omitempty"`
	ObservedAt                   *time.Time `json:"observed_at,omitempty"`
	QueriedAt                    time.Time  `json:"queried_at"`
	productFingerprints          []cyberspaceProductFingerprint
	productFingerprintsTruncated bool
}

func (s *Server) lookupCyberspaceAsset(w http.ResponseWriter, r *http.Request) {
	c := s.cyberspace
	asset, ok := c.taskPreviewAsset(w, r)
	if !ok {
		return
	}
	var input struct {
		ProviderID      string  `json:"provider_id"`
		CertificateSHA1 *string `json:"certificate_sha1"`
		EvidenceReceipt bool    `json:"include_evidence_receipt"`
		ProductMode     string  `json:"product_fingerprint_mode"`
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 512))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&input) != nil || decoder.Decode(new(any)) != io.EOF {
		writeErr(w, http.StatusBadRequest, "核验请求无效")
		return
	}
	certificate := ""
	if input.CertificateSHA1 != nil {
		certificate = normalizeCyberspaceCertificateSHA1(*input.CertificateSHA1)
		if certificate == "" {
			writeErr(w, http.StatusBadRequest, "请输入有效的 TLS 证书 SHA-1 指纹")
			return
		}
	}
	provider, ok := cyberspaceProviderByID(input.ProviderID)
	if !ok || !asset.lookupReady(provider.id, certificate != "") {
		writeErr(w, http.StatusBadRequest, "该供应商暂不支持核验此资产")
		return
	}
	if input.ProductMode != "" && (certificate != "" || !slices.Contains(asset.productFingerprintModes(provider.id), input.ProductMode)) {
		writeErr(w, http.StatusBadRequest, "当前资产或供应商不支持所选指纹字段")
		return
	}
	if !asset.providerSelected(provider.id) {
		writeErr(w, http.StatusForbidden, "当前任务未选择该搜索引擎")
		return
	}
	hits, err := c.db.Assets().CheckAssetsIntercept(asset.taskID, []int64{asset.id})
	if err != nil {
		writeErr(w, http.StatusServiceUnavailable, "无法检查资产拦截规则")
		return
	}
	if len(hits) != 0 {
		writeErr(w, http.StatusForbidden, "当前资产受拦截规则限制")
		return
	}

	c.mu.Lock()
	config, _, err := c.read(provider.id)
	if err != nil {
		c.mu.Unlock()
		writeErr(w, http.StatusServiceUnavailable, "无法读取供应商配置")
		return
	}
	if !config.Enabled || c.activeAssetLookups[provider.id] != nil {
		c.mu.Unlock()
		writeErr(w, http.StatusConflict, "供应商已停用或正在核验")
		return
	}
	ctx, cancel := context.WithCancel(r.Context())
	c.activeAssetLookups[provider.id] = cancel
	c.mu.Unlock()
	defer func() {
		cancel()
		c.mu.Lock()
		delete(c.activeAssetLookups, provider.id)
		c.mu.Unlock()
	}()

	key, account, err := c.openCredentials(provider.id, config)
	if err != nil {
		writeErr(w, http.StatusServiceUnavailable, "无法读取供应商凭据")
		return
	}
	result := c.readAssetObservation(ctx, provider, asset, certificate, input.ProductMode, key, account, config.ZoomEyeRegion)
	if ctx.Err() != nil {
		writeErr(w, http.StatusConflict, "核验已取消")
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	response := struct {
		cyberspaceAssetObservation
		Receipt               string                         `json:"evidence_receipt,omitempty"`
		Fingerprints          []cyberspaceProductFingerprint `json:"product_fingerprints,omitempty"`
		FingerprintsTruncated bool                           `json:"product_fingerprints_truncated,omitempty"`
	}{
		cyberspaceAssetObservation: result,
		Fingerprints:               result.productFingerprints,
		FingerprintsTruncated:      result.productFingerprintsTruncated,
	}
	if input.EvidenceReceipt {
		receipt, err := s.issueCyberspaceEvidenceReceipt(asset, provider.id, certificate != "", result)
		if err != nil {
			writeErr(w, http.StatusServiceUnavailable, "无法生成证据凭据")
			return
		}
		response.Receipt = receipt
	}
	writeJSON(w, http.StatusOK, response)
}

func newCyberspaceDomainRequest(ctx context.Context, provider cyberspaceProvider, domain, key, account string, region cyberspaceZoomEyeRegion) (*http.Request, error) {
	endpoint := cyberspaceDomainLookupBase[provider.id]
	method := http.MethodGet
	query := make(url.Values)
	var payload any
	switch provider.id {
	case "chaos", "shodan":
		endpoint += url.PathEscape(domain)
	case "fofa":
		query.Set("qbase64", base64.StdEncoding.EncodeToString(cyberspaceExactDomainQuery(domain)))
		query.Set("size", "1")
		query.Set("fields", "domain")
		if account != "" {
			query.Set("email", account)
		}
	case "hunter_qax":
		end := time.Now().UTC()
		query.Set("search", base64.URLEncoding.EncodeToString(cyberspaceExactDomainQuery(domain)))
		query.Set("page", "1")
		query.Set("page_size", "1")
		query.Set("is_web", "1")
		query.Set("start_time", end.AddDate(0, 0, -30).Format(time.DateOnly))
		query.Set("end_time", end.Format(time.DateOnly))
	case "zoomeye":
		return newCyberspaceZoomEyeRequest(ctx, cyberspaceExactDomainQuery(domain), "domain", "web", key, region)
	case "quake_360":
		method = http.MethodPost
		payload = struct {
			Query       string `json:"query"`
			Start       int    `json:"start"`
			Size        int    `json:"size"`
			IgnoreCache bool   `json:"ignore_cache"`
		}{Query: `domain:"` + domain + `"`, Size: 1}
	}
	var body io.Reader
	if payload != nil {
		encoded, err := json.Marshal(payload)
		if err != nil {
			return nil, err
		}
		body = bytes.NewReader(encoded)
	}
	req, err := http.NewRequestWithContext(ctx, method, endpoint, body)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if provider.header != "" {
		req.Header.Set(provider.header, key)
	}
	if provider.queryKey != "" {
		query.Set(provider.queryKey, key)
	}
	req.URL.RawQuery = query.Encode()
	return req, nil
}

func cyberspaceExactDomainQuery(domain string) []byte {
	return []byte(`domain=="` + domain + `"`)
}

func normalizeCyberspaceCertificateSHA1(raw string) string {
	raw = strings.TrimSpace(raw)
	if !cyberspaceCertificateSHA1Pattern.MatchString(raw) {
		return ""
	}
	return strings.ToUpper(strings.ReplaceAll(raw, ":", ""))
}

func newCyberspaceZoomEyeRequest(ctx context.Context, expression []byte, fields, subtype, key string, region cyberspaceZoomEyeRegion) (*http.Request, error) {
	body, err := json.Marshal(struct {
		Query    string `json:"qbase64"`
		Fields   string `json:"fields"`
		Subtype  string `json:"sub_type"`
		PageSize int    `json:"pagesize"`
	}{Query: base64.StdEncoding.EncodeToString(expression), Fields: fields, Subtype: subtype, PageSize: 1})
	if err != nil {
		return nil, err
	}
	endpoint := cyberspaceDomainLookupBase["zoomeye"]
	if region == zoomEyeGlobal {
		endpoint = cyberspaceZoomEyeGlobalOrigin + "/v2/search"
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("API-KEY", key)
	return req, nil
}

func newCyberspaceCertificateRequest(ctx context.Context, ip netip.Addr, sha1, key string, region cyberspaceZoomEyeRegion) (*http.Request, error) {
	subtype := "v4"
	if ip.Is6() {
		subtype = "v6"
	}
	// The fingerprint can be shared by unrelated systems, so every query is bound to the authorized IP.
	expression := `ip=="` + ip.String() + `" && ssl.cert.fingerprint=="` + sha1 + `"`
	return newCyberspaceZoomEyeRequest(ctx, []byte(expression), "ip", subtype, key, region)
}

func newCyberspaceIPRequest(ctx context.Context, ip netip.Addr, key string) (*http.Request, error) {
	q := url.Values{
		"key":   {key},
		"query": {"net:" + netip.PrefixFrom(ip, ip.BitLen()).String()},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://api.shodan.io/shodan/host/count?"+q.Encode(), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	return req, nil
}

func (c *cyberspaceSearch) readAssetObservation(ctx context.Context, provider cyberspaceProvider, asset cyberspaceTaskAsset, certificate, productMode, key, account string, region cyberspaceZoomEyeRegion) cyberspaceAssetObservation {
	result := cyberspaceAssetObservation{Provider: provider.name, Status: "unverified", QueriedAt: time.Now().UTC()}
	ctx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	var req *http.Request
	var err error
	switch {
	case certificate != "":
		req, err = newCyberspaceCertificateRequest(ctx, asset.ip, certificate, key, region)
	case productMode != "":
		req, err = newCyberspaceProductRequest(ctx, provider, asset, productMode, key, account, region)
	case asset.ip.IsValid():
		req, err = newCyberspaceIPRequest(ctx, asset.ip, key)
	default:
		req, err = newCyberspaceDomainRequest(ctx, provider, asset.domain, key, account, region)
	}
	if err != nil {
		result.Reason = "probe_error"
		return result
	}
	res, err := c.client.Do(req)
	if err != nil {
		result.Reason = cyberspaceTransportReason(err)
		return result
	}
	defer res.Body.Close()
	switch res.StatusCode {
	case http.StatusUnauthorized:
		result.Reason = "invalid_credential"
	case http.StatusForbidden, http.StatusPaymentRequired:
		result.Reason = "access_denied"
	case http.StatusTooManyRequests:
		result.Reason = "rate_limited"
	case http.StatusOK:
		limit := int64(cyberspaceProbeLimit)
		if provider.id == "shodan" && productMode != "" {
			// The IP detail API includes all indexed service records and their banners.
			limit = cyberspaceShodanProductResponseLimit
		}
		body, err := io.ReadAll(io.LimitReader(res.Body, limit+1))
		if err != nil {
			result.Reason = cyberspaceTransportReason(err)
			return result
		}
		if int64(len(body)) > limit {
			result.Reason = "response_too_large"
			return result
		}
		result.Reason = "invalid_response"
		switch {
		case certificate != "":
			result.readZoomEyeObservation(asset.ip.String(), true, body)
		case productMode != "":
			result.readProductFingerprints(provider.id, asset, productMode, body)
		case asset.ip.IsValid():
			result.readShodanIPObservation(body)
		default:
			result.readBody(provider.id, asset.domain, body)
		}
	default:
		result.Reason = "request_rejected"
	}
	return result
}

func (o *cyberspaceAssetObservation) readShodanIPObservation(body []byte) {
	var data struct {
		Total *uint64         `json:"total"`
		Error json.RawMessage `json:"error"`
	}
	if json.Unmarshal(body, &data) != nil || data.Total == nil || len(data.Error) != 0 {
		return
	}
	o.Status, o.Reason = "observed", ""
	if *data.Total == 0 {
		o.Status = "no_record"
	}
}

func (o *cyberspaceAssetObservation) readBody(id, domain string, body []byte) {
	switch id {
	case "fofa":
		var data struct {
			Error *bool      `json:"error"`
			Total *uint64    `json:"size"`
			Rows  [][]string `json:"results"`
		}
		if json.Unmarshal(body, &data) != nil || data.Error == nil {
			return
		}
		if *data.Error {
			o.Reason = "request_rejected"
		} else if data.Total != nil && len(data.Rows) == 1 && len(data.Rows[0]) == 1 {
			o.readExactMatch(domain, *data.Total, &data.Rows[0][0])
		} else if data.Total != nil && data.Rows != nil && len(data.Rows) == 0 {
			o.readExactMatch(domain, *data.Total, nil)
		}
	case "zoomeye":
		o.readZoomEyeObservation(domain, false, body)
	case "chaos":
		var payload map[string]json.RawMessage
		if json.Unmarshal(body, &payload) == nil {
			if count := cyberspaceChaosCount(payload, domain); count != nil {
				o.Count, o.Reason, o.Status = count, "", "observed"
				if *count == 0 {
					o.Status = "no_record"
				}
			}
		}
	case "shodan":
		o.readShodanObservation(domain, body)
	case "hunter_qax":
		o.readHunterQAXObservation(domain, body)
	case "quake_360":
		o.readQuakeObservation(domain, body)
	}
}

func (o *cyberspaceAssetObservation) readZoomEyeObservation(target string, isIP bool, body []byte) {
	var data struct {
		Code  int     `json:"code"`
		Total *uint64 `json:"total"`
		Rows  []struct {
			Domain string `json:"domain"`
			IP     string `json:"ip"`
		} `json:"data"`
	}
	if json.Unmarshal(body, &data) != nil || data.Code == 0 {
		return
	}
	if data.Code != 60000 {
		o.Reason = "request_rejected"
		return
	}
	if data.Total == nil || data.Rows == nil {
		return
	}
	switch len(data.Rows) {
	case 0:
		o.readExactMatch(target, *data.Total, nil)
	case 1:
		match := data.Rows[0].Domain
		if isIP {
			ip := cyberspacePublicIP(data.Rows[0].IP)
			if !ip.IsValid() {
				return
			}
			match = ip.String()
		}
		o.readExactMatch(target, *data.Total, &match)
	}
}

func (o *cyberspaceAssetObservation) readExactMatch(domain string, total uint64, match *string) {
	if total == 0 && match == nil {
		o.Status, o.Reason = "no_record", ""
	} else if total > 0 && match != nil && strings.EqualFold(strings.TrimSuffix(*match, "."), domain) {
		o.Status, o.Reason = "observed", ""
	}
}

func (o *cyberspaceAssetObservation) readHunterQAXObservation(domain string, body []byte) {
	var data struct {
		Code json.Number `json:"code"`
		Data struct {
			Total *uint64 `json:"total"`
			Rows  []struct {
				Domain string `json:"domain"`
			} `json:"arr"`
		} `json:"data"`
	}
	if json.Unmarshal(body, &data) != nil {
		return
	}
	switch data.Code {
	case "":
		return
	case "401":
		o.Reason = "invalid_credential"
	case "402", "403":
		o.Reason = "access_denied"
	case "429":
		o.Reason = "rate_limited"
	case "200":
		if data.Data.Total != nil && data.Data.Rows != nil {
			switch len(data.Data.Rows) {
			case 0:
				o.readExactMatch(domain, *data.Data.Total, nil)
			case 1:
				o.readExactMatch(domain, *data.Data.Total, &data.Data.Rows[0].Domain)
			}
		}
	default:
		o.Reason = "request_rejected"
	}
}

func (o *cyberspaceAssetObservation) readQuakeObservation(domain string, body []byte) {
	var data struct {
		Code *int `json:"code"`
		Rows []struct {
			Service struct {
				HTTP struct {
					Host string `json:"host"`
				} `json:"http"`
			} `json:"service"`
		} `json:"data"`
		Meta struct {
			Pagination struct {
				Count *uint64 `json:"count"`
				Total *uint64 `json:"total"`
			} `json:"pagination"`
		} `json:"meta"`
	}
	if json.Unmarshal(body, &data) != nil || data.Code == nil {
		return
	}
	if *data.Code != 0 {
		o.Reason = "request_rejected"
		return
	}
	pagination := data.Meta.Pagination
	if pagination.Count == nil || pagination.Total == nil || data.Rows == nil ||
		*pagination.Count != uint64(len(data.Rows)) || *pagination.Count > 1 || *pagination.Total < *pagination.Count {
		return
	}
	if *pagination.Total == 0 {
		o.readExactMatch(domain, 0, nil)
		return
	}
	// A literal filter can still return related hosts. The first row is evidence only when its host matches.
	o.Reason = "partial_result"
	if len(data.Rows) == 1 {
		host := data.Rows[0].Service.HTTP.Host
		if name, port, err := net.SplitHostPort(host); err == nil {
			if number, err := strconv.ParseUint(port, 10, 16); err == nil && number != 0 {
				host = name
			}
		}
		o.readExactMatch(domain, *pagination.Total, &host)
	}
}

func (o *cyberspaceAssetObservation) readShodanObservation(domain string, body []byte) {
	var data struct {
		Domain string `json:"domain"`
		More   bool   `json:"more"`
		Rows   []struct {
			Subdomain *string `json:"subdomain"`
			LastSeen  string  `json:"last_seen"`
		} `json:"data"`
		Error json.RawMessage `json:"error"`
	}
	if json.Unmarshal(body, &data) != nil || data.Domain != domain || data.Rows == nil || len(data.Error) != 0 {
		return
	}
	var found bool
	var latest *time.Time
	for _, row := range data.Rows {
		if row.Subdomain == nil {
			return
		}
		if *row.Subdomain != "" {
			continue
		}
		found = true
		if at, err := time.Parse(time.RFC3339Nano, row.LastSeen); err == nil &&
			(latest == nil || at.After(*latest)) {
			latest = &at
		}
	}
	if found {
		o.Status, o.Reason, o.ObservedAt = "observed", "", latest
		return
	}
	if data.More {
		o.Reason = "partial_result"
		return
	}
	o.Status, o.Reason = "no_record", ""
}
