package server

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"syscall"
	"time"
)

var (
	cyberspaceHunterPlanMessage       = regexp.MustCompile(`(?i)\bupgrade\b[^.!?\r\n]{0,48}\b(?:plan|subscription|membership)\b|升级(?:套餐|会员)`)
	cyberspaceHunterQuotaMessage      = regexp.MustCompile(`(?i)\b(?:quota|credits?|points|h[_ -]?points?)\b|额度|积分`)
	cyberspaceHunterRestrictedMessage = regexp.MustCompile(`(?i)\brequest\b[^.!?\r\n]{0,32}\brestricted\b|请求(?:已被|被|已|受到)?限制`)
)

const (
	cyberspaceProbeLimit          = 128 << 10
	cyberspaceProbeTimeout        = 5 * time.Second
	cyberspaceFixtureIP           = "192.0.2.1"
	cyberspaceFixtureDomain       = "example.com"
	cyberspaceHunterQAX           = "https://hunter.qianxin.com/openApi/search"
	cyberspaceVTUsers             = "https://www.virustotal.com/api/v3/users/"
	cyberspaceZoomEyeGlobalOrigin = "https://api.zoomeye.ai"
	cyberspaceZoomEyeCNOrigin     = "https://api.zoomeye.org"
	cyberspaceZoomEyeGlobal       = cyberspaceZoomEyeGlobalOrigin + "/v2/userinfo"
	cyberspaceZoomEyeCN           = cyberspaceZoomEyeCNOrigin + "/v2/userinfo"
)

type cyberspaceZoomEyeRegion string

const (
	zoomEyeGlobal cyberspaceZoomEyeRegion = "global"
	zoomEyeCN     cyberspaceZoomEyeRegion = "cn"
)

type cyberspaceProvider struct {
	id, name, credential string
	endpoint, method     string
	header, queryKey     string
	accountID            bool
	email                bool
	fixture              bool
	timeout              time.Duration
}

var cyberspaceProviders = []cyberspaceProvider{
	{id: "fofa", name: "FOFA", credential: "API Key", endpoint: "https://fofa.info/api/v1/info/my", queryKey: "key", email: true},
	{id: "hunter_qax", name: "奇安信鹰图", credential: "API Key", endpoint: cyberspaceHunterQAX, queryKey: "api-key", fixture: true},
	{id: "hunter_how", name: "hunter.how", credential: "API Key", endpoint: "https://api.hunter.how/search", queryKey: "api-key", fixture: true},
	{id: "shodan", name: "Shodan", credential: "API Key", endpoint: "https://api.shodan.io/api-info", queryKey: "key"},
	{id: "zoomeye", name: "ZoomEye", credential: "API Key", endpoint: cyberspaceZoomEyeGlobal, method: http.MethodPost, header: "API-KEY"},
	{id: "quake_360", name: "360 Quake", credential: "API Token", endpoint: "https://quake.360.net/api/v3/user/info", header: "X-QuakeToken"},
	{id: "virustotal", name: "VirusTotal", credential: "API Key", endpoint: "https://www.virustotal.com/api/v3/domains/" + cyberspaceFixtureDomain, header: "x-apikey", accountID: true},
	{id: "chaos", name: "ProjectDiscovery Chaos", credential: "API Key", endpoint: "https://dns.projectdiscovery.io/dns/" + cyberspaceFixtureDomain, header: "Authorization", fixture: true},
	{id: "securitytrails", name: "SecurityTrails", credential: "API Key", endpoint: "https://api.securitytrails.com/v1/ping", header: "APIKEY", timeout: 12 * time.Second},
}

func cyberspaceProviderByID(id string) (cyberspaceProvider, bool) {
	for _, provider := range cyberspaceProviders {
		if provider.id == id {
			return provider, true
		}
	}
	return cyberspaceProvider{}, false
}

func newCyberspaceProbeClient() *http.Client {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	// Requests can carry credentials in their URL. Use the fixed provider host directly.
	transport.Proxy = nil
	return &http.Client{
		Transport: transport,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

func probeCyberspaceProvider(ctx context.Context, client *http.Client, provider cyberspaceProvider, key, account string) (status, reason string, verifiedRegion cyberspaceZoomEyeRegion) {
	status, reason = probeCyberspaceEndpoint(ctx, client, provider, key, account)
	if provider.id != "zoomeye" || ctx.Err() != nil {
		return status, reason, ""
	}
	var primary, alternate cyberspaceZoomEyeRegion
	switch provider.endpoint {
	case cyberspaceZoomEyeGlobal:
		primary, alternate = zoomEyeGlobal, zoomEyeCN
		provider.endpoint = cyberspaceZoomEyeCN
	case cyberspaceZoomEyeCN:
		primary, alternate = zoomEyeCN, zoomEyeGlobal
		provider.endpoint = cyberspaceZoomEyeGlobal
	default:
		return status, reason, ""
	}
	if status == "passed" {
		return status, reason, primary
	}
	switch reason {
	case "invalid_credential", "timeout", "connection_interrupted":
		// The official sites can differ in key acceptance and network reachability.
		regionalStatus, regionalReason := probeCyberspaceEndpoint(ctx, client, provider, key, account)
		if regionalStatus == "passed" {
			return regionalStatus, regionalReason, alternate
		}
		if regionalReason != "invalid_credential" || reason == "invalid_credential" {
			return regionalStatus, regionalReason, ""
		}
	}
	return status, reason, ""
}

func probeCyberspaceEndpoint(ctx context.Context, client *http.Client, provider cyberspaceProvider, key, account string) (status, reason string) {
	if provider.endpoint == "" {
		return "unverified", "probe_unavailable"
	}
	endpoint := provider.endpoint
	accountLookup := provider.accountID && account != ""
	if accountLookup {
		endpoint = cyberspaceVTUsers + url.PathEscape(account)
	}
	timeout := provider.timeout
	if timeout == 0 {
		timeout = cyberspaceProbeTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, provider.method, endpoint, nil)
	if err != nil {
		return "failed", "probe_error"
	}
	req.Header.Set("Accept", "application/json")
	if provider.queryKey != "" {
		query := req.URL.Query()
		query.Set(provider.queryKey, key)
		if provider.email && account != "" {
			query.Set("email", account)
		}
		if provider.id == "hunter_qax" || provider.id == "hunter_how" {
			// These fixed examples keep the check independent of any task.
			end := time.Now().UTC().AddDate(0, 0, -1)
			query.Set("start_time", end.AddDate(0, 0, -1).Format(time.DateOnly))
			query.Set("end_time", end.Format(time.DateOnly))
			query.Set("page", "1")
			if provider.id == "hunter_qax" {
				query.Set("search", base64.URLEncoding.EncodeToString([]byte(`ip="`+cyberspaceFixtureIP+`"`)))
				query.Set("page_size", "1")
				query.Set("is_web", "1")
			} else {
				query.Set("query", base64.URLEncoding.EncodeToString([]byte(`domain="`+cyberspaceFixtureDomain+`"`)))
				query.Set("page_size", "10")
				query.Set("fields", "ip,port")
			}
		}
		req.URL.RawQuery = query.Encode()
	}
	if provider.header != "" {
		req.Header.Set(provider.header, key)
	}

	res, err := client.Do(req)
	if err != nil {
		return "failed", cyberspaceTransportReason(err)
	}
	defer res.Body.Close()
	switch {
	case res.StatusCode == http.StatusUnauthorized:
		return "failed", "invalid_credential"
	case res.StatusCode == http.StatusForbidden || res.StatusCode == http.StatusPaymentRequired:
		return "failed", "access_denied"
	case res.StatusCode == http.StatusTooManyRequests:
		return "failed", "rate_limited"
	case (provider.fixture || provider.accountID && !accountLookup) && (res.StatusCode == http.StatusBadRequest || res.StatusCode == http.StatusNotFound ||
		res.StatusCode == http.StatusUnprocessableEntity):
		if provider.id == "hunter_how" {
			return "unverified", "fixture_http_rejected"
		}
		return "unverified", "fixture_rejected"
	case res.StatusCode == http.StatusNotFound && accountLookup:
		return "failed", "account_not_found"
	case res.StatusCode >= 500:
		return "failed", "provider_unavailable"
	case res.StatusCode != http.StatusOK:
		return "failed", "request_rejected"
	}
	body, err := io.ReadAll(io.LimitReader(res.Body, cyberspaceProbeLimit+1))
	if err != nil {
		return "failed", cyberspaceTransportReason(err)
	}
	var payload map[string]json.RawMessage
	if len(body) > cyberspaceProbeLimit || json.Unmarshal(body, &payload) != nil {
		return "failed", "invalid_response"
	}
	return cyberspaceProbeResult(provider.id, payload, accountLookup)
}

func cyberspaceTransportReason(err error) string {
	var timeout net.Error
	var authority x509.UnknownAuthorityError
	var certificate *tls.CertificateVerificationError
	var dns *net.DNSError
	switch {
	case errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &timeout) && timeout.Timeout()):
		return "timeout"
	case errors.As(err, &authority):
		return "tls_untrusted_certificate"
	case errors.As(err, &certificate):
		return "tls_certificate_error"
	case errors.As(err, &dns):
		return "dns_error"
	case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF), errors.Is(err, syscall.ECONNRESET):
		return "connection_interrupted"
	default:
		return "network_error"
	}
}

func cyberspaceProbeResult(id string, payload map[string]json.RawMessage, accountLookup bool) (status, reason string) {
	switch id {
	case "hunter_qax", "hunter_how":
		var code *int
		if json.Unmarshal(payload["code"], &code) == nil && code != nil {
			switch *code {
			case http.StatusUnauthorized:
				return "failed", "provider_auth_rejected"
			case http.StatusForbidden, http.StatusPaymentRequired:
				return "failed", "access_denied"
			case http.StatusTooManyRequests:
				return "failed", "rate_limited"
			case http.StatusBadRequest, http.StatusNotFound, http.StatusUnprocessableEntity:
				if id == "hunter_how" {
					if *code == http.StatusBadRequest {
						if reason := hunterHowRejectionReason(payload); reason != "" {
							return "failed", reason
						}
					}
					return "unverified", "fixture_query_rejected"
				}
				return "unverified", "fixture_rejected"
			case http.StatusOK:
			default:
				return "failed", "request_rejected"
			}
			var data struct {
				Total *int `json:"total"`
			}
			if json.Unmarshal(payload["data"], &data) == nil && data.Total != nil && *data.Total >= 0 {
				return "passed", ""
			}
		}
	case "chaos":
		if cyberspaceChaosCount(payload, cyberspaceFixtureDomain) != nil {
			return "passed", ""
		}
	case "fofa":
		var rejected *bool
		if json.Unmarshal(payload["error"], &rejected) == nil && rejected != nil {
			if *rejected {
				return "failed", "request_rejected"
			}
			if len(payload["isvip"]) > 0 || len(payload["fofa_point"]) > 0 || len(payload["remain_api_query"]) > 0 {
				return "passed", ""
			}
		}
	case "zoomeye", "quake_360":
		var code *int
		if json.Unmarshal(payload["code"], &code) == nil && code != nil {
			if (id == "zoomeye" && *code != 60000) || (id == "quake_360" && *code != 0) {
				return "failed", "request_rejected"
			}
			var data map[string]json.RawMessage
			if json.Unmarshal(payload["data"], &data) == nil && len(data) > 0 {
				return "passed", ""
			}
		}
	case "shodan":
		var plan string
		if json.Unmarshal(payload["plan"], &plan) == nil && plan != "" && len(payload["error"]) == 0 {
			return "passed", ""
		}
	case "virustotal":
		var data struct {
			ID   string `json:"id"`
			Type string `json:"type"`
		}
		if json.Unmarshal(payload["data"], &data) == nil {
			if accountLookup && data.Type == "user" && data.ID != "" ||
				!accountLookup && data.Type == "domain" && data.ID == cyberspaceFixtureDomain {
				return "passed", ""
			}
		}
	case "securitytrails":
		var success bool
		if json.Unmarshal(payload["success"], &success) == nil && success {
			return "passed", ""
		}
	}
	return "failed", "invalid_response"
}

func hunterHowRejectionReason(payload map[string]json.RawMessage) string {
	var reason string
	for _, field := range []string{"message", "msg"} {
		var message string
		if json.Unmarshal(payload[field], &message) != nil {
			continue
		}
		switch {
		case cyberspaceHunterPlanMessage.MatchString(message):
			return "hunter_plan_required"
		case cyberspaceHunterQuotaMessage.MatchString(message):
			reason = "quota_rejected"
		case reason == "" && cyberspaceHunterRestrictedMessage.MatchString(message):
			reason = "hunter_request_restricted"
		}
	}
	return reason
}

func cyberspaceChaosCount(payload map[string]json.RawMessage, expectedDomain string) *uint64 {
	var domain string
	if raw, ok := payload["domain"]; ok && (json.Unmarshal(raw, &domain) != nil || domain != expectedDomain) {
		return nil
	}
	var count *uint64
	if (domain == expectedDomain && json.Unmarshal(payload["count"], &count) == nil && count != nil) ||
		(json.Unmarshal(payload["subdomains"], &count) == nil && count != nil) {
		return count
	}
	return nil
}
