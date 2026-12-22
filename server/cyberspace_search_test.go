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
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/BBD-YZZ/disposition/db"
)

type cyberspaceRoundTripFunc func(*http.Request) (*http.Response, error)

func (f cyberspaceRoundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

func TestCyberspaceAccountProbe(t *testing.T) {
	const fixtureKey = "synthetic-fixture"
	cases := []struct {
		id, path, header, query, body, account string
	}{
		{id: "fofa", path: "/api/v1/info/my", query: "key", body: `{"error":false,"fofa_point":0}`},
		{id: "shodan", path: "/api-info", query: "key", body: `{"plan":"example","query_credits":0}`},
		{id: "zoomeye", path: "/v2/userinfo", header: "API-KEY", body: `{"code":60000,"data":{"subscription":{}}}`},
		{id: "quake_360", path: "/api/v3/user/info", header: "X-QuakeToken", body: `{"code":0,"data":{"id":"fixture"}}`},
		{id: "virustotal", path: "/api/v3/users/synthetic-user", header: "x-apikey", account: "synthetic-user", body: `{"data":{"type":"user","id":"synthetic-user"}}`},
		{id: "virustotal", path: "/api/v3/domains/example.com", header: "x-apikey", body: `{"data":{"type":"domain","id":"example.com"}}`},
		{id: "securitytrails", path: "/v1/ping", header: "APIKEY", body: `{"success":true}`},
	}
	for _, tc := range cases {
		t.Run(tc.id, func(t *testing.T) {
			provider, ok := cyberspaceProviderByID(tc.id)
			if !ok {
				t.Fatal("provider missing")
			}
			client := newCyberspaceProbeClient()
			client.Transport = cyberspaceRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				if req.URL.Scheme != "https" || req.URL.Path != tc.path || req.Body != nil {
					t.Fatal("expected a provider account request")
				}
				if tc.id == "zoomeye" && req.Method != http.MethodPost || tc.id != "zoomeye" && req.Method != http.MethodGet {
					t.Fatal("unexpected request method")
				}
				if tc.header != "" && (req.Header.Get(tc.header) != fixtureKey || req.URL.RawQuery != "") {
					t.Fatal("expected credential only in the documented header")
				}
				if tc.query != "" && (req.URL.Query().Get(tc.query) != fixtureKey || len(req.URL.Query()) != 1) {
					t.Fatal("expected a query containing only the credential")
				}
				deadline, ok := req.Context().Deadline()
				remaining := time.Until(deadline)
				if !ok || (tc.id == "securitytrails" && (remaining <= 5*time.Second || remaining > 12*time.Second)) ||
					(tc.id != "securitytrails" && remaining > 5*time.Second) {
					t.Fatal("unexpected connection test timeout")
				}
				return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(tc.body))}, nil
			})
			if status, reason, _ := probeCyberspaceProvider(t.Context(), client, provider, fixtureKey, tc.account); status != "passed" || reason != "" {
				t.Fatalf("status=%s reason=%s", status, reason)
			}
		})
	}
}

func TestCyberspaceProbeRejectsUnsafeOrInvalidResponses(t *testing.T) {
	provider, _ := cyberspaceProviderByID("fofa")
	for _, tc := range []struct {
		code   int
		body   string
		reason string
	}{
		{http.StatusFound, "", "request_rejected"},
		{http.StatusUnauthorized, "", "invalid_credential"},
		{http.StatusForbidden, "", "access_denied"},
		{http.StatusTooManyRequests, "", "rate_limited"},
		{http.StatusServiceUnavailable, "", "provider_unavailable"},
		{http.StatusOK, `{"error":true,"errmsg":"synthetic error with fixture secret"}`, "request_rejected"},
		{http.StatusOK, `{"error":false}`, "invalid_response"},
		{http.StatusOK, strings.Repeat(" ", cyberspaceProbeLimit+1), "invalid_response"},
	} {
		t.Run(tc.reason, func(t *testing.T) {
			client := newCyberspaceProbeClient()
			count := 0
			client.Transport = cyberspaceRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				count++
				return &http.Response{
					StatusCode: tc.code,
					Header:     http.Header{"Location": []string{"https://example.invalid"}},
					Body:       io.NopCloser(strings.NewReader(tc.body)),
				}, nil
			})
			status, reason, _ := probeCyberspaceProvider(t.Context(), client, provider, "synthetic-fixture", "")
			if status != "failed" || reason != tc.reason || count != 1 {
				t.Fatalf("status=%s reason=%s requests=%d", status, reason, count)
			}
		})
	}
	for _, tc := range []struct {
		reason string
		err    error
	}{
		{"timeout", context.DeadlineExceeded},
		{"tls_untrusted_certificate", &tls.CertificateVerificationError{Err: x509.UnknownAuthorityError{}}},
		{"tls_certificate_error", &tls.CertificateVerificationError{Err: errors.New("synthetic certificate mismatch")}},
		{"dns_error", &net.DNSError{Err: "no such host"}},
		{"connection_interrupted", syscall.ECONNRESET},
		{"connection_interrupted", io.ErrUnexpectedEOF},
		{"network_error", errors.New("synthetic transport failure")},
	} {
		t.Run(tc.reason, func(t *testing.T) {
			client := newCyberspaceProbeClient()
			client.Transport = cyberspaceRoundTripFunc(func(_ *http.Request) (*http.Response, error) {
				return nil, tc.err
			})
			status, reason, _ := probeCyberspaceProvider(t.Context(), client, provider, "synthetic-fixture", "")
			if status != "failed" || reason != tc.reason {
				t.Fatalf("status=%s reason=%s", status, reason)
			}
		})
	}
}

func TestCyberspaceZoomEyeUsesOtherOfficialAccountEndpoint(t *testing.T) {
	provider, _ := cyberspaceProviderByID("zoomeye")
	for _, tc := range []struct {
		name               string
		primary, secondary int
		requests           int
		status, reason     string
		region             cyberspaceZoomEyeRegion
	}{
		{"regional-key", http.StatusUnauthorized, http.StatusOK, 2, "passed", "", zoomEyeCN},
		{"both-rejected", http.StatusUnauthorized, http.StatusUnauthorized, 2, "failed", "invalid_credential", ""},
		{"primary-timeout", 0, http.StatusOK, 2, "passed", "", zoomEyeCN},
		{"primary-timeout-regional-rejected", 0, http.StatusUnauthorized, 2, "failed", "timeout", ""},
		{"primary-ok", http.StatusOK, 0, 1, "passed", "", zoomEyeGlobal},
		{"limited", http.StatusTooManyRequests, 0, 1, "failed", "rate_limited", ""},
		{"forbidden", http.StatusForbidden, 0, 1, "failed", "access_denied", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client := newCyberspaceProbeClient()
			calls := 0
			client.Transport = cyberspaceRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				calls++
				expectedHost, status := "api.zoomeye.ai", tc.primary
				if calls == 2 {
					expectedHost, status = "api.zoomeye.org", tc.secondary
				}
				if req.URL.Host != expectedHost || req.URL.Scheme != "https" || req.URL.Path != "/v2/userinfo" ||
					req.URL.RawQuery != "" || req.Method != http.MethodPost || req.Header.Get("API-KEY") != "synthetic-key" {
					t.Fatal("unexpected account verification request")
				}
				if status == 0 {
					return nil, context.DeadlineExceeded
				}
				return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(`{"code":60000,"data":{"subscription":{}}}`))}, nil
			})
			status, reason, region := probeCyberspaceProvider(t.Context(), client, provider, "synthetic-key", "")
			if calls != tc.requests || status != tc.status || reason != tc.reason || region != tc.region {
				t.Fatalf("status=%s reason=%s region=%s requests=%d", status, reason, region, calls)
			}
		})
	}
}

func TestCyberspaceFixtureProbesUseReservedData(t *testing.T) {
	const fixtureKey = "synthetic-fixture"
	for _, tc := range []struct{ id, host, path, queryParam, size, response string }{
		{"hunter_qax", "hunter.qianxin.com", "/openApi/search", "search", "1", `{"code":200,"data":{"total":0,"arr":[]}}`},
		{"hunter_how", "api.hunter.how", "/search", "query", "10", `{"code":200,"data":{"total":0,"list":[]}}`},
		{"chaos", "dns.projectdiscovery.io", "/dns/" + cyberspaceFixtureDomain, "", "", `{"domain":"` + cyberspaceFixtureDomain + `","count":0}`},
		{"chaos", "dns.projectdiscovery.io", "/dns/" + cyberspaceFixtureDomain, "", "", `{"subdomains":0}`},
	} {
		t.Run(tc.id, func(t *testing.T) {
			p, ok := cyberspaceProviderByID(tc.id)
			if !ok {
				t.Fatal("provider missing")
			}
			client := newCyberspaceProbeClient()
			client.Transport = cyberspaceRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				if req.Method != http.MethodGet || req.URL.Scheme != "https" || req.URL.Host != tc.host || req.URL.Path != tc.path || req.Body != nil {
					t.Fatal("unexpected fixture request")
				}
				q := req.URL.Query()
				if tc.queryParam == "" {
					if req.Header.Get("Authorization") != fixtureKey || len(q) != 0 {
						t.Fatal("Chaos should only receive the fixed sample and credential header")
					}
				} else {
					sample, err := base64.URLEncoding.DecodeString(q.Get(tc.queryParam))
					expected := `ip="192.0.2.1"`
					if tc.id == "hunter_how" {
						expected = `domain="example.com"`
					}
					if err != nil || string(sample) != expected || len(q) != 7 ||
						q.Get("api-key") != fixtureKey || q.Get("page") != "1" || q.Get("page_size") != tc.size {
						t.Fatal("unexpected synthetic search parameters")
					}
					start, startErr := time.Parse(time.DateOnly, q.Get("start_time"))
					end, endErr := time.Parse(time.DateOnly, q.Get("end_time"))
					if startErr != nil || endErr != nil || end.Sub(start) != 24*time.Hour {
						t.Fatal("fixture search exceeded its one-day window")
					}
					if tc.id == "hunter_qax" && q.Get("is_web") != "1" || tc.id == "hunter_how" && q.Get("fields") != "ip,port" {
						t.Fatal("fixture result fields were not limited")
					}
				}
				return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(tc.response))}, nil
			})
			if status, reason, _ := probeCyberspaceProvider(t.Context(), client, p, fixtureKey, "unrelated-account"); status != "passed" || reason != "" {
				t.Fatalf("a valid empty result returned status=%s reason=%s", status, reason)
			}
		})
	}
}

func TestCyberspaceFixtureProbeFailureReasons(t *testing.T) {
	for _, tc := range []struct {
		id                   string
		code                 int
		body, status, reason string
	}{
		{"hunter_qax", http.StatusOK, `{"code":401,"data":null}`, "failed", "provider_auth_rejected"},
		{"hunter_qax", http.StatusOK, `{"code":400,"data":null}`, "unverified", "fixture_rejected"},
		{"hunter_how", http.StatusTooManyRequests, "", "failed", "rate_limited"},
		{"hunter_how", http.StatusOK, `{"code":429,"data":null}`, "failed", "rate_limited"},
		{"hunter_how", http.StatusOK, `{"code":403,"data":null}`, "failed", "access_denied"},
		{"hunter_how", http.StatusOK, `{"code":401,"data":null,"message":"Token expired"}`, "failed", "provider_auth_rejected"},
		{"hunter_how", http.StatusOK, `{"code":400,"data":null}`, "unverified", "fixture_query_rejected"},
		{"hunter_how", http.StatusOK, `{"code":400,"data":null,"message":"The search quota has been used up"}`, "failed", "quota_rejected"},
		{"hunter_how", http.StatusOK, `{"code":400,"data":null,"message":"Insufficient H points"}`, "failed", "quota_rejected"},
		{"hunter_how", http.StatusOK, `{"code":400,"data":null,"message":"Upgrade your plan or use H points to call the API"}`, "failed", "hunter_plan_required"},
		{"hunter_how", http.StatusOK, `{"code":400,"data":null,"msg":"API 查询额度用尽"}`, "failed", "quota_rejected"},
		{"hunter_how", http.StatusOK, `{"code":400,"data":null,"message":"Your request is restricted"}`, "failed", "hunter_request_restricted"},
		{"hunter_how", http.StatusOK, `{"code":400,"data":null,"message":"Invalid endpoints"}`, "unverified", "fixture_query_rejected"},
		{"hunter_how", http.StatusBadRequest, "", "unverified", "fixture_http_rejected"},
		{"hunter_how", http.StatusOK, `{"code":200,"data":{"list":[]}}`, "failed", "invalid_response"},
		{"chaos", http.StatusNotFound, "", "unverified", "fixture_rejected"},
		{"chaos", http.StatusOK, `{"domain":"unrelated.invalid","count":0}`, "failed", "invalid_response"},
		{"chaos", http.StatusOK, `{"subdomains":["fixture"]}`, "failed", "invalid_response"},
		{"chaos", http.StatusOK, `{"subdomains":-1}`, "failed", "invalid_response"},
		{"virustotal", http.StatusUnauthorized, "", "failed", "invalid_credential"},
		{"virustotal", http.StatusNotFound, `{"error":{"code":"NotFoundError"}}`, "unverified", "fixture_rejected"},
		{"virustotal", http.StatusOK, `{"data":{"type":"domain","id":"unrelated.invalid"}}`, "failed", "invalid_response"},
	} {
		t.Run(tc.id+"_"+tc.reason, func(t *testing.T) {
			p, _ := cyberspaceProviderByID(tc.id)
			client := newCyberspaceProbeClient()
			client.Transport = cyberspaceRoundTripFunc(func(_ *http.Request) (*http.Response, error) {
				return &http.Response{StatusCode: tc.code, Body: io.NopCloser(strings.NewReader(tc.body))}, nil
			})
			status, reason, _ := probeCyberspaceProvider(t.Context(), client, p, "synthetic-fixture", "")
			if status != tc.status || reason != tc.reason {
				t.Fatalf("status=%s reason=%s", status, reason)
			}
		})
	}
}

func TestCyberspaceConfigKeepsSecretsWriteOnly(t *testing.T) {
	c := newCyberspaceSearch(nil, t.TempDir())
	p, _ := cyberspaceProviderByID("virustotal")
	initial := cyberspaceConfig{Enabled: true}
	saved, err := c.updatedConfig(p.id, initial, cyberspaceConfigUpdate{
		Enabled: true, APIKey: "synthetic-fixture", AccountID: "synthetic-user",
	})
	if err != nil || saved.Revision != 1 || saved.Key == "" || saved.Account == "" {
		t.Fatal("credentials were not saved")
	}
	if info, err := os.Stat(c.keyPath); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatal("wrapping key permissions are not private")
	}
	stored, err := json.Marshal(saved)
	if err != nil || strings.Contains(string(stored), "synthetic-") {
		t.Fatal("plaintext credential was serialized")
	}
	published, err := json.Marshal(p.dto(saved))
	if err != nil || strings.Contains(string(published), saved.Key) || strings.Contains(string(published), saved.Account) ||
		strings.Contains(string(published), "synthetic-") || !strings.Contains(string(published), `"configured":true`) {
		t.Fatal("credential data leaked into the response or configuration status was lost")
	}
	reopened := newCyberspaceSearch(nil, filepath.Dir(c.keyPath))
	key, account, err := reopened.openCredentials(p.id, saved)
	if err != nil || key != "synthetic-fixture" || account != "synthetic-user" {
		t.Fatal("persisted credentials could not be reopened")
	}
	if _, _, err := reopened.openCredentials("shodan", saved); err == nil {
		t.Fatal("ciphertext was accepted for a different provider")
	}
	saved.Test = &cyberspaceTest{Status: "passed"}
	edited, err := c.updatedConfig(p.id, saved, cyberspaceConfigUpdate{Enabled: false})
	if err != nil || edited.Test != nil || edited.Key != saved.Key || edited.Revision != 2 {
		t.Fatal("disabling must preserve the credential and invalidate the test")
	}
	cleared, err := c.updatedConfig(p.id, edited, cyberspaceConfigUpdate{Clear: true})
	if err != nil || cleared.Key != "" || cleared.Account != "" || cleared.Revision != 3 {
		t.Fatal("clear did not remove the stored credentials")
	}
}

func TestCyberspaceProviderDTOUsesEmptyDiscoveryCapabilities(t *testing.T) {
	provider, ok := cyberspaceProviderByID("hunter_how")
	if !ok {
		t.Fatal("hunter.how provider is missing")
	}
	dto := provider.dto(cyberspaceConfig{})
	if dto.DiscoveryCapabilities == nil || len(dto.DiscoveryCapabilities) != 0 {
		t.Fatalf("discovery capabilities = %#v, want non-nil empty slice", dto.DiscoveryCapabilities)
	}
	payload, err := json.Marshal(dto)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(payload), `"discovery_capabilities":null`) {
		t.Fatalf("provider DTO emitted null discovery capabilities: %s", payload)
	}
}

func TestCyberspaceLegacyFOFAEmail(t *testing.T) {
	provider, _ := cyberspaceProviderByID("fofa")
	for _, p := range cyberspaceProviders {
		dto := p.dto(cyberspaceConfig{})
		if dto.SupportsEmail != (p.id == "fofa") || dto.NeedsAccountID != (p.id == "virustotal") {
			t.Fatalf("incorrect credential fields for %s", p.id)
		}
	}
	c := newCyberspaceSearch(nil, t.TempDir())
	legacyEmail := "synthetic-account@example.invalid"
	if !validCyberspaceEmail(legacyEmail) || validCyberspaceEmail("synthetic-name") ||
		validCyberspaceEmail("Test <"+legacyEmail+">") {
		t.Fatal("email validation did not distinguish a bare address")
	}
	saved, err := c.updatedConfig(provider.id, cyberspaceConfig{}, cyberspaceConfigUpdate{
		Enabled: true, APIKey: "synthetic-fixture", Email: &legacyEmail,
	})
	if err != nil || saved.Account == "" || strings.Contains(saved.Account, legacyEmail) {
		t.Fatal("FOFA email was not encrypted")
	}
	dto := provider.dto(saved)
	if !dto.Configured || !dto.EmailSet || dto.AccountIDSet {
		t.Fatal("FOFA configuration metadata is inconsistent")
	}
	body, err := json.Marshal(dto)
	if err != nil || strings.Contains(string(body), legacyEmail) || strings.Contains(string(body), saved.Account) {
		t.Fatal("FOFA email leaked into the configuration response")
	}
	key, email, err := c.openCredentials(provider.id, saved)
	if err != nil || email != legacyEmail {
		t.Fatal("FOFA email could not be restored")
	}
	c.client.Transport = cyberspaceRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		query := req.URL.Query()
		if req.URL.Host != "fofa.info" || query.Get("email") != legacyEmail || query.Get("key") != key || len(query) != 2 {
			t.Fatal("FOFA account check did not use its configured legacy credential pair")
		}
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(`{"error":false,"isvip":false}`))}, nil
	})
	if status, _, _ := probeCyberspaceProvider(t.Context(), c.client, provider, key, email); status != "passed" {
		t.Fatalf("legacy FOFA account check status=%s", status)
	}
	saved.Test = &cyberspaceTest{Status: "passed"}
	retained, err := c.updatedConfig(provider.id, saved, cyberspaceConfigUpdate{Enabled: true})
	if err != nil || retained.Account != saved.Account || retained.Revision != saved.Revision {
		t.Fatal("omitting the email should preserve it")
	}
	clearEmail := ""
	cleared, err := c.updatedConfig(provider.id, saved, cyberspaceConfigUpdate{Enabled: true, Email: &clearEmail})
	if err != nil || cleared.Account != "" || cleared.Key != saved.Key || cleared.Test != nil || cleared.Revision != saved.Revision+1 {
		t.Fatal("clearing the email should preserve the key and invalidate the test")
	}
}

func TestCyberspaceRoutesRequireAuthentication(t *testing.T) {
	handler := (&Server{m: &Manager{}}).Handler()
	for _, route := range []struct{ method, path string }{
		{"GET", "/api/cyberspace-search/providers"},
		{"PUT", "/api/cyberspace-search/providers/fofa"},
		{"POST", "/api/cyberspace-search/test"},
		{"GET", "/api/tasks/1/assets/1/cyberspace-preview"},
		{"POST", "/api/tasks/1/assets/1/cyberspace-observation"},
		{"GET", "/api/tasks/1/cyberspace-candidates"},
	} {
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, httptest.NewRequest(route.method, route.path, nil))
		if w.Code != http.StatusUnauthorized {
			t.Fatalf("%s %s returned %d", route.method, route.path, w.Code)
		}
	}
}

func TestCyberspacePostgresBatchAndRotation(t *testing.T) {
	dsn, _, err := db.DSN()
	if err != nil {
		t.Skip("test PostgreSQL not configured")
	}
	pg, err := db.Open(dsn)
	if err != nil {
		t.Skip("test PostgreSQL unavailable")
	}
	defer pg.Close()
	ids := []string{"shodan", "zoomeye", "hunter_how"}
	for _, provider := range cyberspaceProviders {
		_, exists, err := pg.GetSetting("cyberspace_search." + provider.id)
		if err != nil {
			t.Fatal(err)
		}
		if exists {
			t.Skip("test requires an isolated PostgreSQL without provider settings")
		}
	}
	defer func() {
		for _, id := range append(ids, "virustotal", "chaos") {
			if _, err := pg.Exec(`DELETE FROM settings WHERE key=$1`, "cyberspace_search."+id); err != nil {
				t.Error(err)
			}
		}
	}()
	ctx, cancel := context.WithCancel(t.Context())
	s := &Server{ctx: ctx, cancel: cancel, cyberspace: newCyberspaceSearch(pg, t.TempDir())}
	defer s.Close()
	oldProbeStarted := make(chan struct{}, 1)
	releaseOldProbe := make(chan struct{})
	s.cyberspace.client.Transport = cyberspaceRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		switch req.URL.Host {
		case "api.shodan.io":
			oldProbeStarted <- struct{}{}
			select {
			case <-releaseOldProbe:
			case <-req.Context().Done():
				return nil, req.Context().Err()
			}
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(strings.NewReader(`{"plan":"fixture"}`)),
			}, nil
		case "api.zoomeye.ai":
			if req.Header.Get("API-KEY") == "synthetic-new" {
				return &http.Response{
					StatusCode: http.StatusOK,
					Body:       io.NopCloser(strings.NewReader(`{"code":60000,"data":{"subscription":{}}}`)),
				}, nil
			}
			return &http.Response{StatusCode: http.StatusForbidden, Body: http.NoBody}, nil
		case "api.hunter.how":
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(strings.NewReader(`{"code":200,"data":{"total":0,"list":[]}}`)),
			}, nil
		default:
			t.Error("unexpected outbound request")
			return nil, errors.New("unexpected request")
		}
	})

	save := func(id, body string) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest(http.MethodPut, "/", strings.NewReader(body))
		r.SetPathValue("provider", id)
		w := httptest.NewRecorder()
		s.saveCyberspaceSearch(w, r)
		return w
	}
	config, _, err := s.cyberspace.read("chaos")
	if err != nil || config.Enabled {
		t.Fatal("new providers must default to disabled")
	}
	if w := save("chaos", `{"revision":0,"enabled":true}`); w.Code != http.StatusBadRequest {
		t.Fatalf("enabling without a key got status=%d", w.Code)
	}
	w := save("chaos", `{"revision":0,"api_key":"synthetic-disabled"}`)
	var provider cyberspaceProviderDTO
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &provider) != nil || !provider.Configured || provider.Enabled {
		t.Fatalf("saving a key should leave it configured and disabled; status=%d", w.Code)
	}
	if w := save("shodan", `{"revision":0,"enabled":true,"email":"fixture@example.invalid"}`); w.Code != http.StatusBadRequest {
		t.Fatalf("unexpected field for Shodan accepted with status=%d", w.Code)
	}
	for _, id := range ids {
		w := save(id, `{"revision":0,"enabled":true,"api_key":"synthetic-old"}`)
		if w.Code != http.StatusOK || strings.Contains(w.Body.String(), "synthetic-old") {
			t.Fatalf("%s save status=%d", id, w.Code)
		}
	}
	done := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		w := httptest.NewRecorder()
		s.testCyberspaceSearch(w, httptest.NewRequest(http.MethodPost, "/", nil))
		done <- w
	}()
	select {
	case <-oldProbeStarted:
	case <-time.After(3 * time.Second):
		t.Fatal("account check did not reach the mocked transport")
	}
	if w := save("shodan", `{"revision":1,"enabled":true,"api_key":"synthetic-new"}`); w.Code != http.StatusOK {
		t.Fatalf("rotation status=%d", w.Code)
	}
	if w := save("shodan", `{"revision":1,"enabled":false}`); w.Code != http.StatusConflict {
		t.Fatalf("stale config update status=%d", w.Code)
	}
	close(releaseOldProbe)

	select {
	case w := <-done:
		var result struct {
			Providers []cyberspaceProviderDTO `json:"providers"`
		}
		if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &result) != nil || len(result.Providers) != 9 {
			t.Fatalf("unexpected batch result status=%d", w.Code)
		}
		for _, p := range result.Providers {
			switch p.ID {
			case "shodan":
				if p.Test != nil || !p.Configured || p.Revision != 2 {
					t.Fatal("a stale result overrode the rotated credential")
				}
			case "zoomeye":
				if p.Test == nil || p.Test.Status != "failed" || p.Test.Reason != "access_denied" {
					t.Fatal("provider permission failure was not recorded")
				}
			case "hunter_how":
				if p.Test == nil || p.Test.Status != "passed" {
					t.Fatal("the synthetic query did not participate in the batch test")
				}
			case "chaos":
				if p.Test != nil || !p.Configured || p.Enabled {
					t.Fatal("batch testing changed the disabled provider")
				}
			}
		}
	case <-time.After(3 * time.Second):
		t.Fatal("batch did not return")
	}
	w = save("zoomeye", `{"revision":1,"enabled":true,"api_key":"synthetic-new"}`)
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &provider) != nil || provider.Test != nil || !provider.Enabled {
		t.Fatalf("saving a new ZoomEye key should invalidate the previous result; status=%d", w.Code)
	}
	zoomeye, _ := cyberspaceProviderByID("zoomeye")
	if err := s.testAndRecordCyberspaceProvider(s.cyberspace, zoomeye); err != nil {
		t.Fatal(err)
	}
	config, _, err = s.cyberspace.read("zoomeye")
	if err != nil || config.Test == nil || config.Test.Status != "passed" {
		t.Fatal("ZoomEye retest did not record the result for the new key")
	}
	restarted := newCyberspaceSearch(pg, filepath.Dir(s.cyberspace.keyPath))
	config, stored, err := restarted.read("shodan")
	if err != nil || strings.Contains(stored, "synthetic-new") {
		t.Fatal("config failed to load or plaintext credential was stored")
	}
	key, _, err := restarted.openCredentials("shodan", config)
	if err != nil || key != "synthetic-new" {
		t.Fatal("rotated credential did not survive reopening the storage")
	}
	if w := save("shodan", `{"revision":2,"enabled":true,"clear":true}`); w.Code != http.StatusOK {
		t.Fatalf("clear status=%d", w.Code)
	}
	config, _, err = restarted.read("shodan")
	if err != nil || config.Key != "" || config.Enabled {
		t.Fatal("clear must remove the key and disable the provider")
	}

	if w := save("virustotal", `{"revision":0,"enabled":true,"account_id":"synthetic-user"}`); w.Code != http.StatusBadRequest {
		t.Fatalf("account-only save status=%d, want 400", w.Code)
	}
	legacy, err := s.cyberspace.updatedConfig("virustotal", cyberspaceConfig{}, cyberspaceConfigUpdate{
		Enabled: true, AccountID: "synthetic-user",
	})
	if err != nil {
		t.Fatal(err)
	}
	legacy.Enabled = true
	if written, err := s.cyberspace.write("virustotal", "", legacy); err != nil || !written {
		t.Fatal("could not seed the legacy user-ID-only configuration")
	}
	config, _, err = restarted.read("virustotal")
	if err != nil || config.Enabled {
		t.Fatal("legacy row without a key must be treated as disabled")
	}
	w = save("virustotal", `{"revision":1,"enabled":false,"api_key":"synthetic-credential"}`)
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &provider) != nil ||
		!provider.Configured || !provider.AccountIDSet || provider.Enabled || strings.Contains(w.Body.String(), "synthetic-") {
		t.Fatalf("adding a key did not complete the old configuration securely; status=%d", w.Code)
	}
	config, _, err = restarted.read("virustotal")
	if err != nil || config.Account != legacy.Account {
		t.Fatal("adding the key changed the saved user ID")
	}

	if w := save("chaos", `{"revision":1,"enabled":true}`); w.Code != http.StatusOK {
		t.Fatalf("enabling a configured provider got status=%d", w.Code)
	}
	probeStarted := make(chan context.Context, 1)
	s.cyberspace.client.Transport = cyberspaceRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		probeStarted <- req.Context()
		<-req.Context().Done()
		return nil, req.Context().Err()
	})
	probeDone := make(chan error, 1)
	go func() {
		p, _ := cyberspaceProviderByID("chaos")
		probeDone <- s.testAndRecordCyberspaceProvider(s.cyberspace, p)
	}()
	var probeContext context.Context
	select {
	case probeContext = <-probeStarted:
	case <-time.After(3 * time.Second):
		t.Fatal("enabled provider did not reach the mocked transport")
	}
	if w := save("chaos", `{"revision":2,"enabled":false}`); w.Code != http.StatusOK {
		t.Fatalf("disabling during a test got status=%d", w.Code)
	}
	if !errors.Is(probeContext.Err(), context.Canceled) {
		t.Fatal("disabling did not cancel the request")
	}
	select {
	case err := <-probeDone:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("canceled test did not return")
	}
	config, _, err = restarted.read("chaos")
	if err != nil || config.Enabled || config.Test != nil || config.Revision != 3 {
		t.Fatal("disabled state or test result did not persist correctly")
	}
	key, _, err = restarted.openCredentials("chaos", config)
	if err != nil || key != "synthetic-disabled" {
		t.Fatal("disabling changed the saved credential")
	}
}
