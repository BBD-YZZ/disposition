package server

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/BBD-YZZ/disposition/db"
	"github.com/google/uuid"
)

func TestCyberspacePreviewDomain(t *testing.T) {
	for _, tc := range []struct{ raw, want string }{
		{" ExAmPlE.com. ", "example.com"},
		{"sub.example.com", "sub.example.com"},
		{"co.uk", ""},
		{"internal.local", ""},
		{"*.example.com", ""},
		{"https://example.com/path", ""},
		{"example.com:443", ""},
		{"example.com@other.example.com", ""},
		{"192.0.2.1", ""},
	} {
		if got := cyberspacePreviewDomain(tc.raw); got != tc.want {
			t.Errorf("domain %q produced %q, want %q", tc.raw, got, tc.want)
		}
	}
}

func TestCyberspacePublicIP(t *testing.T) {
	for _, tc := range []struct{ raw, want string }{
		{"8.8.8.8", "8.8.8.8"},
		{"::ffff:8.8.8.8", "8.8.8.8"},
		{"2001:4860:4860:0:0:0:0:8888", "2001:4860:4860::8888"},
		{"8.8.8.8/32", ""},
		{"10.0.0.1", ""},
		{"::ffff:10.0.0.1", ""},
		{"100.64.0.1", ""},
		{"127.0.0.1", ""},
		{"169.254.1.1", ""},
		{"192.0.2.1", ""},
		{"198.18.0.1", ""},
		{"fc00::1", ""},
		{"fe80::1%en0", ""},
		{"2001:db8::1", ""},
		{"3fff::1", ""},
		{"240.0.0.1", ""},
	} {
		ip := cyberspacePublicIP(tc.raw)
		if tc.want == "" && ip.IsValid() || tc.want != "" && ip.String() != tc.want {
			t.Errorf("public IP %q produced %v, want %q", tc.raw, ip, tc.want)
		}
	}
}

func TestCyberspaceIPPresenceSummary(t *testing.T) {
	for _, tc := range []struct{ body, want string }{
		{`{"total":3,"matches":[]}`, "observed"},
		{`{"total":0,"matches":[]}`, "no_record"},
		{`{"total":0,"error":"invalid"}`, "unverified"},
		{`{"total":-1}`, "unverified"},
		{`{"matches":[]}`, "unverified"},
	} {
		o := cyberspaceAssetObservation{Status: "unverified", Reason: "invalid_response"}
		o.readShodanIPObservation([]byte(tc.body))
		if o.Status != tc.want || o.Count != nil || (o.Reason != "") != (tc.want == "unverified") {
			t.Errorf("unexpected observation for %s: %+v", tc.body, o)
		}
	}
	req, err := newCyberspaceIPRequest(t.Context(), netip.MustParseAddr("2001:4860:4860::8888"), "fixture-only")
	if err != nil || req.URL.Query().Get("query") != "net:2001:4860:4860::8888/128" {
		t.Fatal("IPv6 request must specify a single /128")
	}
}

func TestCyberspaceCertificateRequest(t *testing.T) {
	fingerprint := strings.Repeat("AB", 20)
	for _, valid := range []string{strings.ToLower(fingerprint), strings.Repeat("ab:", 19) + "ab"} {
		if got := normalizeCyberspaceCertificateSHA1(valid); got != fingerprint {
			t.Fatalf("certificate SHA-1 normalized to %q", got)
		}
	}
	for _, invalid := range []string{"", strings.Repeat("G0", 20), strings.Repeat("AB", 32), fingerprint + `" || ip="192.0.2.1`} {
		if got := normalizeCyberspaceCertificateSHA1(invalid); got != "" {
			t.Fatal("accepted invalid certificate SHA-1")
		}
	}
	req, err := newCyberspaceCertificateRequest(t.Context(), netip.MustParseAddr("2001:4860:4860::8888"), fingerprint, "fixture-only", zoomEyeGlobal)
	if err != nil {
		t.Fatal(err)
	}
	if req.URL.Host != "api.zoomeye.ai" {
		t.Fatal("certificate lookup must use the verified region")
	}
	var body struct {
		Query    string `json:"qbase64"`
		Fields   string `json:"fields"`
		Subtype  string `json:"sub_type"`
		PageSize int    `json:"pagesize"`
	}
	if err := json.NewDecoder(req.Body).Decode(&body); err != nil {
		t.Fatal(err)
	}
	filter, err := base64.StdEncoding.DecodeString(body.Query)
	if err != nil || string(filter) != `ip=="2001:4860:4860::8888" && ssl.cert.fingerprint=="`+fingerprint+`"` ||
		body.Fields != "ip" || body.Subtype != "v6" || body.PageSize != 1 {
		t.Fatal("certificate search must limit the vendor query to one address and fingerprint")
	}
}

func TestCyberspaceCertificateObservationResponses(t *testing.T) {
	for _, tc := range []struct{ body, wantStatus, wantReason string }{
		{`{"code":60000,"total":3,"data":[{"ip":"8.8.8.8"}]}`, "observed", ""},
		{`{"code":60000,"total":0,"data":[]}`, "no_record", ""},
		{`{"code":60000,"total":1,"data":[{"ip":"8.8.4.4"}]}`, "unverified", "invalid_response"},
		{`{"code":60001,"total":0,"data":[]}`, "unverified", "request_rejected"},
		{`{"code":60000,"total":1,"data":[]}`, "unverified", "invalid_response"},
	} {
		o := cyberspaceAssetObservation{Status: "unverified", Reason: "invalid_response"}
		o.readZoomEyeObservation("8.8.8.8", true, []byte(tc.body))
		if o.Status != tc.wantStatus || o.Reason != tc.wantReason || o.Count != nil {
			t.Errorf("unexpected certificate response for %s: %+v", tc.body, o)
		}
	}
}

func TestCyberspaceExactDomainRequests(t *testing.T) {
	for _, id := range []string{"fofa", "hunter_qax", "quake_360", "zoomeye"} {
		t.Run(id, func(t *testing.T) {
			provider, ok := cyberspaceProviderByID(id)
			if !ok || !cyberspaceDomainLookupReady(id, cyberspaceFixtureDomain) {
				t.Fatal("provider is unavailable for the fixture domain")
			}
			const key = "synthetic-request-key"
			const account = "fixture@example.com"
			req, err := newCyberspaceDomainRequest(t.Context(), provider, cyberspaceFixtureDomain, key, account, zoomEyeGlobal)
			if err != nil {
				t.Fatal(err)
			}
			if req.URL.Scheme != "https" || req.Header.Get("Accept") != "application/json" {
				t.Fatal("expected an HTTPS request for JSON")
			}
			var encoded string
			encoding := base64.StdEncoding
			switch id {
			case "fofa":
				q := req.URL.Query()
				if req.Method != http.MethodGet || req.URL.Host != "fofa.info" || req.URL.Path != "/api/v1/search/all" ||
					len(q) != 5 || q.Get("key") != key || q.Get("email") != account || q.Get("fields") != "domain" || q.Get("size") != "1" {
					t.Fatal("unexpected FOFA request")
				}
				encoded = q.Get("qbase64")
			case "hunter_qax":
				q := req.URL.Query()
				if req.Method != http.MethodGet || req.URL.Host != "hunter.qianxin.com" || req.URL.Path != "/openApi/search" ||
					len(q) != 7 || q.Get("api-key") != key || q.Get("page") != "1" || q.Get("page_size") != "1" || q.Get("is_web") != "1" {
					t.Fatal("unexpected Hunter QAX request")
				}
				start, startErr := time.Parse(time.DateOnly, q.Get("start_time"))
				end, endErr := time.Parse(time.DateOnly, q.Get("end_time"))
				if startErr != nil || endErr != nil || !start.AddDate(0, 0, 30).Equal(end) {
					t.Fatal("expected a bounded 30-day search")
				}
				encoded, encoding = q.Get("search"), base64.URLEncoding
			case "quake_360":
				if req.Method != http.MethodPost || req.URL.Host != "quake.360.net" || req.URL.Path != "/api/v3/search/quake_service" ||
					req.URL.RawQuery != "" || req.Header.Get("X-QuakeToken") != key || req.Header.Get("Content-Type") != "application/json" {
					t.Fatal("unexpected Quake request")
				}
				var body map[string]any
				if err := json.NewDecoder(req.Body).Decode(&body); err != nil ||
					len(body) != 4 || body["query"] != `domain:"example.com"` || body["start"] != float64(0) ||
					body["size"] != float64(1) || body["ignore_cache"] != false {
					t.Fatal("expected one cached Quake record for the literal domain")
				}
				return
			case "zoomeye":
				if req.Method != http.MethodPost || req.URL.Host != "api.zoomeye.ai" || req.URL.Path != "/v2/search" ||
					req.URL.RawQuery != "" || req.Header.Get("API-KEY") != key || req.Header.Get("Content-Type") != "application/json" {
					t.Fatal("unexpected ZoomEye request")
				}
				var body map[string]any
				if err := json.NewDecoder(req.Body).Decode(&body); err != nil ||
					len(body) != 4 || body["fields"] != "domain" || body["sub_type"] != "web" || body["pagesize"] != float64(1) {
					t.Fatal("unexpected ZoomEye request body")
				}
				encoded, _ = body["qbase64"].(string)
			}
			query, decodeErr := encoding.DecodeString(encoded)
			if decodeErr != nil || string(query) != `domain=="example.com"` {
				t.Fatal("lookup must query the exact fixture domain only")
			}
		})
	}
}

func TestCyberspaceExactDomainResponses(t *testing.T) {
	for _, tc := range []struct{ provider, body, status, reason string }{
		{"fofa", `{"error":false,"size":2,"results":[["example.com"]]}`, "observed", ""},
		{"fofa", `{"error":false,"size":0,"results":[]}`, "no_record", ""},
		{"fofa", `{"error":false,"size":0}`, "unverified", "invalid_response"},
		{"fofa", `{"error":false,"size":2,"results":[["sub.example.com"]]}`, "unverified", "invalid_response"},
		{"fofa", `{"error":true,"errmsg":"synthetic provider error"}`, "unverified", "request_rejected"},
		{"zoomeye", `{"code":60000,"total":3,"data":[{"domain":"EXAMPLE.COM."}]}`, "observed", ""},
		{"zoomeye", `{"code":60000,"total":0,"data":[]}`, "no_record", ""},
		{"zoomeye", `{"code":60000,"total":0,"data":[{}]}`, "unverified", "invalid_response"},
		{"zoomeye", `{"code":60000,"total":1,"data":[{"domain":"www.example.com"}]}`, "unverified", "invalid_response"},
		{"zoomeye", `{"code":60001,"total":0,"data":[]}`, "unverified", "request_rejected"},
		{"hunter_qax", `{"code":"200","data":{"total":5,"arr":[{"domain":"example.com"}]}}`, "observed", ""},
		{"hunter_qax", `{"code":200,"data":{"total":0,"arr":[]}}`, "no_record", ""},
		{"hunter_qax", `{"code":200,"data":{"total":2,"arr":[{"domain":"sub.example.com"}]}}`, "unverified", "invalid_response"},
		{"hunter_qax", `{"code":200,"data":{"total":0,"arr":null}}`, "unverified", "invalid_response"},
		{"hunter_qax", `{"code":429,"msg":"synthetic provider error"}`, "unverified", "rate_limited"},
		{"quake_360", `{"code":0,"data":[{"service":{"http":{"host":"EXAMPLE.COM.:443"}}}],"meta":{"pagination":{"count":1,"total":15}}}`, "observed", ""},
		{"quake_360", `{"code":0,"data":[],"meta":{"pagination":{"count":0,"total":0}}}`, "no_record", ""},
		{"quake_360", `{"code":0,"data":[{"service":{"http":{"host":"sub.example.com"}}}],"meta":{"pagination":{"count":1,"total":2}}}`, "unverified", "partial_result"},
		{"quake_360", `{"code":0,"data":[{"service":{"http":{"host":"example.com:invalid"}}}],"meta":{"pagination":{"count":1,"total":2}}}`, "unverified", "partial_result"},
		{"quake_360", `{"code":0,"data":[],"meta":{"pagination":{"count":1,"total":2}}}`, "unverified", "invalid_response"},
		{"quake_360", `{"code":0,"data":[],"meta":{"pagination":{"count":0,"total":2}}}`, "unverified", "partial_result"},
	} {
		o := cyberspaceAssetObservation{Status: "unverified", Reason: "invalid_response"}
		o.readBody(tc.provider, cyberspaceFixtureDomain, []byte(tc.body))
		if o.Status != tc.status || o.Reason != tc.reason || o.Count != nil || o.ObservedAt != nil {
			t.Errorf("%s fixture %s gave status %q and reason %q", tc.provider, tc.body, o.Status, o.Reason)
		}
	}
}

func TestCyberspaceTaskDomainPreview(t *testing.T) {
	dsn, _, err := db.DSN()
	if err != nil {
		t.Skip("test PostgreSQL not configured")
	}
	pg, err := db.Open(dsn)
	if err != nil {
		t.Skip("test PostgreSQL unavailable")
	}
	t.Cleanup(func() {
		if err := pg.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	})
	for _, provider := range cyberspaceProviders {
		var exists bool
		if err := pg.QueryRow("SELECT EXISTS (SELECT 1 FROM settings WHERE key = $1)", "cyberspace_search."+provider.id).Scan(&exists); err != nil {
			t.Fatal(err)
		}
		if exists {
			t.Skip("test requires an isolated PostgreSQL without provider settings")
		}
	}

	newTask := func() int64 {
		t.Helper()
		task, err := pg.CreateTask("domain preview fixture", "", nil, 0, 0)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if err := pg.DeleteTask(task.ID); err != nil {
				t.Errorf("remove test task: %v", err)
			}
		})
		return task.ID
	}
	taskID, unrelatedTaskID := newTask(), newTask()
	assets := pg.Assets()
	domain := uuid.NewString() + ".example.com"
	assetID, err := assets.UpsertRootDomain(db.UpsertRootDomainReq{Domain: domain, TaskID: taskID})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := assets.DeleteByIDs([]int64{assetID}); err != nil {
			t.Errorf("remove fixture asset: %v", err)
		}
	})
	if err := assets.AddAutoScope(taskID, "root_domain", domain, "", ""); err != nil {
		t.Fatal(err)
	}

	c := newCyberspaceSearch(pg, t.TempDir())
	c.client.Transport = cyberspaceRoundTripFunc(func(*http.Request) (*http.Response, error) {
		t.Fatal("a preview attempted to contact a provider")
		return nil, nil
	})
	key, err := newJWTKey()
	if err != nil {
		t.Fatal(err)
	}
	token, err := signJWT(key)
	if err != nil {
		t.Fatal(err)
	}
	handler := (&Server{m: &Manager{pg: pg}, cyberspace: c, jwtKey: key}).Handler()
	preview := func(task, asset int64) *httptest.ResponseRecorder {
		t.Helper()
		path := fmt.Sprintf("/api/tasks/%d/assets/%d/cyberspace-preview", task, asset)
		request := httptest.NewRequest(http.MethodGet, path, nil)
		request.Header.Set("Authorization", "Bearer "+token)
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		return response
	}
	if status := preview(taskID, assetID).Code; status != http.StatusConflict {
		t.Fatalf("agent-only scope gave status %d, want 409", status)
	}
	if _, err := assets.AttachAssetsToTask(taskID, []int64{assetID}, "fixture manual inventory link"); err != nil {
		t.Fatal(err)
	}
	if status := preview(taskID, assetID).Code; status != http.StatusConflict {
		t.Fatalf("manual inventory attachment with automatic scope gave status %d, want 409", status)
	}
	mutation, err := assets.RegisterTaskAssetScopes(taskID, []db.ScopeInput{{Kind: "domain", Value: domain}})
	if err != nil || mutation.ScopesAdded != 0 || mutation.ScopesExisting != 1 {
		t.Fatalf("register existing automatic scope: mutation=%+v err=%v", mutation, err)
	}
	if status := preview(unrelatedTaskID, assetID).Code; status != http.StatusNotFound {
		t.Fatalf("unrelated task gave status %d, want 404", status)
	}
	child := "app." + domain
	childID, err := assets.UpsertSubdomain(db.UpsertSubdomainReq{Domain: child, TaskID: taskID})
	if err != nil {
		t.Fatal(err)
	}
	if err := assets.AddAutoScope(taskID, "subdomain", child, "", ""); err != nil {
		t.Fatal(err)
	}
	if status := preview(taskID, childID).Code; status != http.StatusConflict {
		t.Fatalf("registered parent did not protect child scope: status %d", status)
	}
	if _, err := assets.RegisterTaskAssetScopes(taskID, []db.ScopeInput{{Kind: "domain", Value: child}}); err != nil {
		t.Fatal(err)
	}
	if status := preview(taskID, childID).Code; status != http.StatusOK {
		t.Fatalf("exactly registered child gave status %d, want 200", status)
	}
	for id, enabled := range map[string]bool{"fofa": true, "shodan": false, "hunter_how": true, "securitytrails": true, "virustotal": true} {
		written, err := c.write(id, "", cyberspaceConfig{Enabled: enabled, Revision: 1, Key: "synthetic-preview-ciphertext"})
		if err != nil || !written {
			t.Fatalf("seed fixture %s: written=%t err=%v", id, written, err)
		}
		t.Cleanup(func() {
			if _, err := pg.Exec("DELETE FROM settings WHERE key = $1", "cyberspace_search."+id); err != nil {
				t.Errorf("remove provider fixture %s: %v", id, err)
			}
		})
	}
	result := preview(taskID, assetID)
	var body struct {
		Domain    string                      `json:"domain"`
		Providers []cyberspacePreviewProvider `json:"providers"`
	}
	if result.Code != http.StatusOK || json.Unmarshal(result.Body.Bytes(), &body) != nil ||
		body.Domain != domain || len(body.Providers) != 1 || body.Providers[0].ID != "fofa" || body.Providers[0].LookupReady ||
		strings.Contains(result.Body.String(), "synthetic-preview-ciphertext") || result.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("unexpected preview response status=%d", result.Code)
	}

	observe := func(provider string) *httptest.ResponseRecorder {
		t.Helper()
		path := fmt.Sprintf("/api/tasks/%d/assets/%d/cyberspace-observation", taskID, assetID)
		request := httptest.NewRequest(http.MethodPost, path, strings.NewReader(fmt.Sprintf(`{"provider_id":%q}`, provider)))
		request.Header.Set("Authorization", "Bearer "+token)
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		return response
	}
	if status := observe("fofa").Code; status != http.StatusBadRequest {
		t.Fatalf("FOFA subdomain lookup gave status %d", status)
	}
	if status := observe("virustotal").Code; status != http.StatusBadRequest {
		t.Fatalf("VirusTotal task lookup gave status %d", status)
	}
	if status := observe("shodan").Code; status != http.StatusConflict {
		t.Fatalf("disabled provider gave status %d", status)
	}
	for _, id := range []string{"chaos", "hunter_qax", "quake_360"} {
		config, err := c.updatedConfig(id, cyberspaceConfig{}, cyberspaceConfigUpdate{Enabled: true, APIKey: "synthetic-lookup-key"})
		if err != nil {
			t.Fatal(err)
		}
		if written, err := c.write(id, "", config); err != nil || !written {
			t.Fatalf("seed lookup %s: written=%t err=%v", id, written, err)
		}
		t.Cleanup(func() {
			if _, err := pg.Exec("DELETE FROM settings WHERE key = $1", "cyberspace_search."+id); err != nil {
				t.Errorf("remove lookup fixture %s: %v", id, err)
			}
		})
	}
	calls := 0
	c.client.Transport = cyberspaceRoundTripFunc(func(r *http.Request) (*http.Response, error) {
		calls++
		var reply string
		switch r.URL.Host {
		case "dns.projectdiscovery.io":
			if r.Method != http.MethodGet || r.URL.Scheme != "https" || r.URL.Path != "/dns/"+domain ||
				r.URL.RawQuery != "" || r.Header.Get("Authorization") != "synthetic-lookup-key" {
				t.Fatal("Chaos lookup did not use the registered domain and saved credential")
			}
			reply = `{"subdomains":3,"irrelevant":"fixture-only"}`
		case "hunter.qianxin.com":
			q := r.URL.Query()
			filter, err := base64.URLEncoding.DecodeString(q.Get("search"))
			if err != nil || string(filter) != `domain=="`+domain+`"` || q.Get("api-key") != "synthetic-lookup-key" {
				t.Fatal("Hunter QAX lookup did not use the registered domain and saved credential")
			}
			reply = fmt.Sprintf(`{"code":200,"data":{"total":2,"arr":[{"domain":%q,"url":"fixture-only"}]}}`, domain)
		case "quake.360.net":
			var query struct {
				Domain string `json:"query"`
			}
			if err := json.NewDecoder(r.Body).Decode(&query); err != nil ||
				query.Domain != `domain:"`+domain+`"` || r.Header.Get("X-QuakeToken") != "synthetic-lookup-key" {
				t.Fatal("Quake lookup did not use the registered domain and saved credential")
			}
			reply = fmt.Sprintf(`{"code":0,"data":[{"service":{"http":{"host":%q,"title":"fixture-only"}}}],"meta":{"pagination":{"count":1,"total":2}}}`, domain)
		default:
			t.Fatal("lookup reached an unexpected provider")
		}
		return &http.Response{
			StatusCode: http.StatusOK,
			Body:       io.NopCloser(strings.NewReader(reply)),
		}, nil
	})
	before, err := pg.SnapshotTaskArchive(taskID)
	if err != nil {
		t.Fatal(err)
	}
	result = observe("chaos")
	var observation cyberspaceAssetObservation
	if result.Code != http.StatusOK || json.Unmarshal(result.Body.Bytes(), &observation) != nil ||
		observation.Status != "observed" || observation.Count == nil || *observation.Count != 3 ||
		strings.Contains(result.Body.String(), "fixture-only") || result.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("unexpected observation status=%d", result.Code)
	}
	for _, id := range []string{"hunter_qax", "quake_360"} {
		result := observe(id)
		var observation cyberspaceAssetObservation
		if result.Code != http.StatusOK || json.Unmarshal(result.Body.Bytes(), &observation) != nil ||
			observation.Status != "observed" || observation.Count != nil || strings.Contains(result.Body.String(), "fixture-only") ||
			strings.Contains(result.Body.String(), domain) || result.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("unexpected %s observation status=%d", id, result.Code)
		}
	}
	after, err := pg.SnapshotTaskArchive(taskID)
	if err != nil {
		t.Fatal(err)
	}
	for table, rows := range before.Tables {
		if string(rows) != string(after.Tables[table]) {
			t.Errorf("read-only observation changed task archive table %s", table)
		}
	}
	var scopeID int64
	if err := pg.QueryRow(`SELECT id FROM task_scope WHERE task_id=$1 AND kind='root_domain' AND domain=$2 AND source='manual'`,
		taskID, domain).Scan(&scopeID); err != nil {
		t.Fatal(err)
	}
	if deleted, err := assets.DeleteTaskScope(taskID, scopeID); err != nil || !deleted {
		t.Fatalf("remove manual scope: deleted=%t err=%v", deleted, err)
	}
	if err := assets.AddAutoScope(taskID, "root_domain", domain, "", ""); err != nil {
		t.Fatal(err)
	}
	if status := observe("chaos").Code; status != http.StatusConflict || calls != 3 {
		t.Fatalf("revoked scope gave status %d with %d provider calls", status, calls)
	}
	if _, err := assets.RegisterTaskAssetScopes(taskID, []db.ScopeInput{{Kind: "domain", Value: domain}}); err != nil {
		t.Fatal(err)
	}
	rule, err := pg.CreateAssetInterceptRule("exact_domain", domain, "synthetic preview rule", true)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := pg.DeleteAssetInterceptRule(rule.ID); err != nil {
			t.Errorf("remove fixture intercept rule: %v", err)
		}
	})
	for _, id := range []string{"chaos", "hunter_qax", "quake_360"} {
		if status := observe(id).Code; status != http.StatusForbidden || calls != 3 {
			t.Fatalf("intercepted %s lookup gave status %d with %d provider calls", id, status, calls)
		}
	}
	if detached, err := assets.DetachAssetFromTask(taskID, assetID); err != nil || !detached {
		t.Fatalf("detach fixture asset: detached=%t err=%v", detached, err)
	}
	if status := preview(taskID, assetID).Code; status != http.StatusNotFound {
		t.Fatalf("preview after detaching asset gave status %d, want 404", status)
	}
}

func TestCyberspaceTaskIPObservation(t *testing.T) {
	dsn, _, err := db.DSN()
	if err != nil {
		t.Skip("test PostgreSQL not configured")
	}
	pg, err := db.Open(dsn)
	if err != nil {
		t.Skip("test PostgreSQL unavailable")
	}
	defer pg.Close()
	c := newCyberspaceSearch(pg, t.TempDir())
	for _, provider := range []string{"shodan", "zoomeye"} {
		if _, raw, err := c.read(provider); err != nil || raw != "" {
			t.Skip("test requires an isolated PostgreSQL without Shodan and ZoomEye settings")
		}
	}
	task, err := pg.CreateTask("IP observation fixture", "", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := pg.DeleteTask(task.ID); err != nil {
			t.Errorf("remove fixture task: %v", err)
		}
	}()
	sessionKey, err := newJWTKey()
	if err != nil {
		t.Fatal(err)
	}
	session, err := signJWT(sessionKey)
	if err != nil {
		t.Fatal(err)
	}
	srv := &Server{ctx: t.Context(), m: &Manager{pg: pg}, cyberspace: c, jwtKey: sessionKey}
	handler := srv.Handler()
	request := func(assetID int64, method, endpoint, input string) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest(method, fmt.Sprintf("/api/tasks/%d/assets/%d/%s", task.ID, assetID, endpoint), strings.NewReader(input))
		r.Header.Set("Authorization", "Bearer "+session)
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		return w
	}
	observe := func(assetID int64, provider string) *httptest.ResponseRecorder {
		t.Helper()
		return request(assetID, http.MethodPost, "cyberspace-observation", fmt.Sprintf(`{"provider_id":%q}`, provider))
	}
	certificate := strings.Repeat("ab:", 19) + "ab"
	observeCertificate := func(assetID int64, provider, fingerprint string) *httptest.ResponseRecorder {
		t.Helper()
		return request(assetID, http.MethodPost, "cyberspace-observation",
			fmt.Sprintf(`{"provider_id":%q,"certificate_sha1":%q}`, provider, fingerprint))
	}
	as := pg.Assets()
	const ip = "8.8.8.8"
	const ipv6 = "2001:4860:4860::8888"
	assetID, err := as.UpsertIP(db.UpsertIPReq{IP: ip, TaskID: task.ID})
	if err != nil {
		t.Fatal(err)
	}
	privateID, err := as.UpsertIP(db.UpsertIPReq{IP: "10.0.0.1", TaskID: task.ID})
	if err != nil {
		t.Fatal(err)
	}
	ipv6ID, err := as.UpsertIP(db.UpsertIPReq{IP: "2001:4860:4860:0:0:0:0:8888", TaskID: task.ID})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if _, err := as.DeleteByIDs([]int64{assetID, privateID, ipv6ID}); err != nil {
			t.Errorf("remove fixture IP assets: %v", err)
		}
	}()
	if err := as.AddAutoScope(task.ID, "ip", "", "", ip); err != nil {
		t.Fatal(err)
	}
	if _, err := as.RegisterTaskAssetScopes(task.ID, []db.ScopeInput{
		{Kind: "cidr", Value: ip + "/31"},
		{Kind: "cidr", Value: ipv6 + "/128"},
		{Kind: "ip", Value: "10.0.0.1"},
	}); err != nil {
		t.Fatal(err)
	}
	calls := 0
	accountCalls := 0
	zoomEyeHost := "api.zoomeye.org"
	accountStatus := http.StatusOK
	certificateStatus := http.StatusOK
	expectedQuery := "net:8.8.8.8/32"
	c.client.Transport = cyberspaceRoundTripFunc(func(r *http.Request) (*http.Response, error) {
		if r.URL.Path == "/v2/userinfo" {
			accountCalls++
			if r.URL.Host != "api.zoomeye.ai" || r.Header.Get("API-KEY") != "synthetic-certificate-key" {
				t.Fatal("unexpected ZoomEye account probe")
			}
			reply := `{"code":60000,"data":{"subscription":{}}}`
			return &http.Response{StatusCode: accountStatus, Body: io.NopCloser(strings.NewReader(reply))}, nil
		}
		calls++
		if r.URL.Host == zoomEyeHost {
			var body struct {
				Query    string `json:"qbase64"`
				Fields   string `json:"fields"`
				Subtype  string `json:"sub_type"`
				PageSize int    `json:"pagesize"`
			}
			if r.Method != http.MethodPost || r.URL.Scheme != "https" || r.URL.Path != "/v2/search" ||
				r.URL.RawQuery != "" || r.Header.Get("API-KEY") != "synthetic-certificate-key" ||
				json.NewDecoder(r.Body).Decode(&body) != nil {
				t.Fatal("unexpected provider certificate request")
			}
			filter, err := base64.StdEncoding.DecodeString(body.Query)
			if err != nil || string(filter) != `ip=="8.8.8.8" && ssl.cert.fingerprint=="`+strings.Repeat("AB", 20)+`"` ||
				body.Fields != "ip" || body.Subtype != "v4" || body.PageSize != 1 {
				t.Fatal("certificate request must use the authorized IP and exact SHA-1 fingerprint")
			}
			reply := `{"code":60000,"total":1,"data":[{"ip":"8.8.8.8","ignored":"fixture-only"}]}`
			return &http.Response{StatusCode: certificateStatus, Body: io.NopCloser(strings.NewReader(reply))}, nil
		}
		params := r.URL.Query()
		if r.Method != http.MethodGet || r.URL.Scheme != "https" || r.URL.Host != "api.shodan.io" ||
			r.URL.Path != "/shodan/host/count" || len(params) != 2 ||
			params.Get("query") != expectedQuery || params.Get("key") != "synthetic-ip-key" {
			t.Fatal("unexpected provider IP request")
		}
		body := `{"total":9,"matches":[{"irrelevant":"fixture-only"}]}`
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(body))}, nil
	})
	if got := observe(assetID, "shodan").Code; got != http.StatusConflict {
		t.Fatalf("broad CIDR and automatic host registration gave status %d, want 409", got)
	}
	if got := observeCertificate(assetID, "zoomeye", certificate).Code; got != http.StatusConflict {
		t.Fatalf("unregistered certificate IP gave status %d, want 409", got)
	}
	if got := observe(privateID, "shodan").Code; got != http.StatusBadRequest {
		t.Fatalf("registered private IP gave status %d, want 400", got)
	}
	if got := observeCertificate(privateID, "zoomeye", certificate).Code; got != http.StatusBadRequest {
		t.Fatalf("private certificate IP gave status %d, want 400", got)
	}
	if mutation, err := as.RegisterTaskAssetScopes(task.ID, []db.ScopeInput{{Kind: "ip", Value: ip}}); err != nil ||
		mutation.ScopesAdded != 0 || mutation.ScopesExisting != 1 {
		t.Fatalf("register existing IP scope: mutation=%+v err=%v", mutation, err)
	}
	if got := observe(assetID, "shodan").Code; got != http.StatusConflict {
		t.Fatalf("disabled provider gave status %d, want 409", got)
	}
	if got := observe(assetID, "chaos").Code; got != http.StatusBadRequest {
		t.Fatalf("unsupported provider gave status %d, want 400", got)
	}
	if got := observeCertificate(assetID, "zoomeye", certificate).Code; got != http.StatusConflict {
		t.Fatalf("disabled certificate provider gave status %d, want 409", got)
	}
	if got := observeCertificate(assetID, "shodan", certificate).Code; got != http.StatusBadRequest {
		t.Fatalf("wrong certificate provider gave status %d, want 400", got)
	}
	for id, synthetic := range map[string]string{"shodan": "synthetic-ip-key", "zoomeye": "synthetic-certificate-key"} {
		next, err := c.updatedConfig(id, cyberspaceConfig{}, cyberspaceConfigUpdate{Enabled: true, APIKey: synthetic})
		if err != nil {
			t.Fatal(err)
		}
		if written, err := c.write(id, "", next); err != nil || !written {
			t.Fatalf("seed enabled provider %s: written=%t err=%v", id, written, err)
		}
		defer func() {
			if _, err := pg.Exec("DELETE FROM settings WHERE key = $1", "cyberspace_search."+id); err != nil {
				t.Errorf("remove provider fixture %s: %v", id, err)
			}
		}()
	}
	if got := observeCertificate(assetID, "zoomeye", "invalid").Code; got != http.StatusBadRequest {
		t.Fatalf("invalid certificate fingerprint gave status %d, want 400", got)
	}
	preview := request(assetID, http.MethodGet, "cyberspace-preview", "")
	var available struct {
		IP                  string                      `json:"ip"`
		Providers           []cyberspacePreviewProvider `json:"providers"`
		CertificateProvider *cyberspacePreviewProvider  `json:"certificate_provider"`
	}
	if preview.Code != http.StatusOK || json.Unmarshal(preview.Body.Bytes(), &available) != nil ||
		available.IP != ip || len(available.Providers) != 1 || available.Providers[0].ID != "shodan" || !available.Providers[0].LookupReady ||
		available.CertificateProvider == nil || available.CertificateProvider.ID != "zoomeye" || !available.CertificateProvider.LookupReady ||
		preview.Header().Get("Cache-Control") != "no-store" || calls != 0 {
		t.Fatalf("unexpected preview status=%d calls=%d", preview.Code, calls)
	}
	value := observe(assetID, "shodan")
	var observation cyberspaceAssetObservation
	if value.Code != http.StatusOK || json.Unmarshal(value.Body.Bytes(), &observation) != nil ||
		observation.Provider != "Shodan" || observation.Status != "observed" || observation.Count != nil ||
		strings.Contains(value.Body.String(), "fixture-only") || strings.Contains(value.Body.String(), ip) || calls != 1 {
		t.Fatalf("unexpected IP observation status=%d calls=%d", value.Code, calls)
	}
	value = observeCertificate(assetID, "zoomeye", certificate)
	if value.Code != http.StatusOK || json.Unmarshal(value.Body.Bytes(), &observation) != nil ||
		observation.Provider != "ZoomEye" || observation.Status != "observed" || observation.Count != nil ||
		strings.Contains(value.Body.String(), "fixture-only") || strings.Contains(value.Body.String(), ip) ||
		strings.Contains(value.Body.String(), certificate) || calls != 2 {
		t.Fatalf("unexpected certificate observation status=%d calls=%d", value.Code, calls)
	}
	provider, _ := cyberspaceProviderByID("zoomeye")
	if err := srv.testAndRecordCyberspaceProvider(c, provider); err != nil {
		t.Fatal(err)
	}
	config, _, err := c.read(provider.id)
	if err != nil || config.ZoomEyeRegion != zoomEyeGlobal || config.Test == nil || config.Test.Status != "passed" {
		t.Fatal("expected the verified ZoomEye region in persisted settings")
	}
	accountStatus = http.StatusTooManyRequests
	if err := srv.testAndRecordCyberspaceProvider(c, provider); err != nil {
		t.Fatal(err)
	}
	zoomEyeHost = "api.zoomeye.ai"
	certificateStatus = http.StatusUnauthorized
	value = observeCertificate(assetID, "zoomeye", certificate)
	if value.Code != http.StatusOK || json.Unmarshal(value.Body.Bytes(), &observation) != nil ||
		observation.Reason != "invalid_credential" || calls != 3 || accountCalls != 2 {
		t.Fatalf("expected one certificate request on the verified site, status=%d calls=%d", value.Code, calls)
	}
	next, err := c.updatedConfig(provider.id, config, cyberspaceConfigUpdate{Enabled: true, APIKey: "synthetic-replacement"})
	if err != nil || next.ZoomEyeRegion != "" || next.Test != nil {
		t.Fatal("replacing the key must discard the previous account site")
	}
	rule, err := pg.CreateAssetInterceptRule("exact_ip", ip, "fixture IP intercept", true)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := pg.DeleteAssetInterceptRule(rule.ID); err != nil {
			t.Errorf("remove fixture IP intercept: %v", err)
		}
	}()
	if got := observe(assetID, "shodan").Code; got != http.StatusForbidden || calls != 3 {
		t.Fatalf("intercepted IP lookup gave status=%d calls=%d", got, calls)
	}
	if got := observeCertificate(assetID, "zoomeye", certificate).Code; got != http.StatusForbidden || calls != 3 {
		t.Fatalf("intercepted certificate lookup gave status=%d calls=%d", got, calls)
	}
	expectedQuery = "net:" + ipv6 + "/128"
	value = observe(ipv6ID, "shodan")
	if value.Code != http.StatusOK || json.Unmarshal(value.Body.Bytes(), &observation) != nil ||
		observation.Status != "observed" || calls != 4 {
		t.Fatalf("exact IPv6 scope gave status=%d calls=%d", value.Code, calls)
	}
}

func TestCyberspaceShodanObservationUsesExactDomainRows(t *testing.T) {
	for _, tc := range []struct{ body, status, reason string }{
		{`{"domain":"example.com","data":[{"subdomain":"","last_seen":"2026-11-01T12:00:00Z"}]}`, "observed", ""},
		{`{"domain":"example.com","data":[{"subdomain":"other","last_seen":"2026-11-01T12:00:00Z"}],"more":true}`, "unverified", "partial_result"},
		{`{"domain":"example.com","data":[]}`, "no_record", ""},
		{`{"domain":"example.com","data":[{"value":"unexpected"}]}`, "unverified", "invalid_response"},
	} {
		observation := cyberspaceAssetObservation{Status: "unverified", Reason: "invalid_response"}
		observation.readBody("shodan", "example.com", []byte(tc.body))
		if observation.Status != tc.status || observation.Reason != tc.reason {
			t.Fatalf("unexpected observation: %s/%s", observation.Status, observation.Reason)
		}
		if tc.status == "observed" && observation.ObservedAt == nil {
			t.Fatal("observation did not preserve the source timestamp")
		}
	}
}
