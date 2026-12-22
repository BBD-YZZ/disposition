package server

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/BBD-YZZ/disposition/db"
	"github.com/google/uuid"
)

func TestCyberspaceTaskEvidenceReview(t *testing.T) {
	dsn, _, err := db.DSN()
	if err != nil {
		t.Skip("test PostgreSQL not configured")
	}
	pg, err := db.Open(dsn)
	if err != nil {
		t.Skip("test PostgreSQL unavailable")
	}
	defer pg.Close()
	feature := newCyberspaceSearch(pg, t.TempDir())
	for _, id := range []string{"shodan", "zoomeye", "chaos"} {
		if _, raw, err := feature.read(id); err != nil || raw != "" {
			t.Skip("isolated settings database required")
		}
	}
	const domain = "review.example.com"
	const ip = "8.8.8.8"
	newTask := func() int64 {
		t.Helper()
		task, err := pg.CreateTask("task evidence example", "", nil, 0, 0)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := pg.Assets().RegisterTaskAssetScopes(task.ID, []db.ScopeInput{
			{Kind: "domain", Value: domain}, {Kind: "ip", Value: ip},
		}); err != nil {
			t.Fatal(err)
		}
		return task.ID
	}
	taskID, otherTaskID := newTask(), newTask()
	defer func() {
		for _, id := range []int64{taskID, otherTaskID} {
			if err := pg.DeleteTask(id); err != nil {
				t.Error(err)
			}
		}
	}()
	var domainID, ipID int64
	if err := pg.QueryRow(`SELECT id FROM assets WHERE domain=$1 AND $2=ANY(task_ids)`, domain, taskID).Scan(&domainID); err != nil {
		t.Fatal(err)
	}
	if err := pg.QueryRow(`SELECT id FROM assets WHERE ip=$1 AND type='ip' AND $2=ANY(task_ids)`, ip, taskID).Scan(&ipID); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"shodan", "zoomeye", "chaos"} {
		config, err := feature.updatedConfig(id, cyberspaceConfig{}, cyberspaceConfigUpdate{Enabled: true, APIKey: uuid.NewString()})
		if err != nil {
			t.Fatal(err)
		}
		if written, err := feature.write(id, "", config); err != nil || !written {
			t.Fatalf("could not seed fixture: %v", err)
		}
		defer func() {
			if _, err := pg.Exec(`DELETE FROM settings WHERE key=$1`, "cyberspace_search."+id); err != nil {
				t.Error(err)
			}
		}()
	}
	providerCalls := 0
	feature.client.Transport = cyberspaceRoundTripFunc(func(r *http.Request) (*http.Response, error) {
		providerCalls++
		status, body := http.StatusOK, "{}"
		switch r.URL.Host {
		case "api.shodan.io":
			if r.URL.Path == "/shodan/host/count" {
				body = `{"total":0}`
			} else {
				body = `{"domain":"review.example.com","data":[],"untrusted":"ignore-this-upstream-text"}`
			}
		case "api.zoomeye.org":
			var query struct{ Fields string }
			if err := json.NewDecoder(r.Body).Decode(&query); err != nil {
				t.Fatal(err)
			}
			if query.Fields == "ip" {
				body = `{"code":60000,"total":1,"data":[{"ip":"8.8.8.8"}]}`
			} else {
				status = http.StatusTooManyRequests
			}
		case "dns.projectdiscovery.io":
			body = `{"subdomains":5}`
		default:
			t.Fatal("unexpected supplier request")
		}
		return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(body))}, nil
	})
	key, err := newJWTKey()
	if err != nil {
		t.Fatal(err)
	}
	token, err := signJWT(key)
	if err != nil {
		t.Fatal(err)
	}
	model := &reportEvalProvider{}
	s := &Server{ctx: t.Context(), m: &Manager{pg: pg}, cyberspace: feature, jwtKey: key, llmOn: true, llmDirect: model}
	handler := s.Handler()
	request := func(method string, taskID int64, action string, value any, want int) *httptest.ResponseRecorder {
		t.Helper()
		raw, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		r := httptest.NewRequest(method, fmt.Sprintf("/api/tasks/%d/%s", taskID, action), strings.NewReader(string(raw)))
		r.Header.Set("Authorization", "Bearer "+token)
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		if w.Code != want {
			t.Fatalf("%s %s status=%d want=%d body=%s", method, action, w.Code, want, w.Body)
		}
		return w
	}
	observe := func(assetID int64, providerID, fingerprint string) string {
		t.Helper()
		input := map[string]any{"provider_id": providerID, "include_evidence_receipt": true}
		if fingerprint != "" {
			input["certificate_sha1"] = fingerprint
		}
		w := request(http.MethodPost, taskID, fmt.Sprintf("assets/%d/cyberspace-observation", assetID), input, http.StatusOK)
		var observation struct {
			Receipt string `json:"evidence_receipt"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &observation); err != nil || observation.Receipt == "" {
			t.Fatal("missing observation receipt")
		}
		payload, _, _ := strings.Cut(observation.Receipt, ".")
		normalized, err := base64.RawURLEncoding.DecodeString(payload)
		if err != nil || strings.Contains(string(normalized), "ignore-this-upstream-text") ||
			fingerprint != "" && strings.Contains(strings.ToLower(string(normalized)), fingerprint) {
			t.Fatal("receipt contained fields outside the observation summary")
		}
		return observation.Receipt
	}
	const path = "cyberspace-evidence"
	save := func(receipt string) taskCyberspaceEvidence {
		t.Helper()
		w := request(http.MethodPost, taskID, path, map[string]string{"receipt": receipt}, http.StatusOK)
		var evidence taskCyberspaceEvidence
		if err := json.Unmarshal(w.Body.Bytes(), &evidence); err != nil || evidence.ID == "" {
			t.Fatal("missing saved evidence ID")
		}
		return evidence
	}
	firstReceipt := observe(domainID, "shodan", "")
	request(http.MethodPost, otherTaskID, path, map[string]string{"receipt": firstReceipt}, http.StatusBadRequest)
	request(http.MethodPost, taskID, path, map[string]string{"receipt": "A" + firstReceipt}, http.StatusBadRequest)
	first := save(firstReceipt)
	if first.Status != "no_record" || first.Asset != domain || save(firstReceipt).ID != first.ID {
		t.Fatal("saved evidence is invalid or repeated save is not idempotent")
	}
	second := save(observe(domainID, "zoomeye", ""))
	if second.Status != "unverified" || second.Reason != "rate_limited" {
		t.Fatal("limited result must remain unverified")
	}
	model.result = `{"conclusions":[{"text":"当前可用来源未见记录。","evidence_ids":["E2"]}]}`
	run := func(input cyberspaceReviewInput, want int) taskCyberspaceReview {
		t.Helper()
		w := request(http.MethodPost, taskID, "cyberspace-review", input, want)
		var result taskCyberspaceReview
		if want == http.StatusOK {
			if err := json.Unmarshal(w.Body.Bytes(), &result); err != nil || result.ID == "" {
				t.Fatal("missing review ID")
			}
		}
		return result
	}
	input := cyberspaceReviewInput{EvidenceIDs: []string{first.ID, second.ID}}
	request(http.MethodPost, otherTaskID, "cyberspace-review", input, http.StatusNotFound)
	firstReview := run(input, http.StatusOK)
	if firstReview.Result.Next == nil || firstReview.Result.Next.Kind != "corroborate" || len(firstReview.Facts) != 2 ||
		firstReview.Result.Conclusions[0].EvidenceIDs[0] != first.ID || strings.Contains(model.request.Messages[0].Text(), first.ID) ||
		!strings.Contains(firstReview.Facts[0].Text, "限流") || !strings.Contains(firstReview.Facts[1].Text, "仅适用于此来源") {
		t.Fatal("provider facts and an available alternative must survive omissions in the model answer")
	}
	if replay := run(input, http.StatusOK); replay.ID != firstReview.ID || model.calls != 1 || len(model.request.Tools) != 0 || providerCalls != 2 {
		t.Fatal("review triggered an unexpected model or supplier call")
	}
	third := save(observe(domainID, "chaos", ""))
	model.result = `{"conclusions":[{"text":"存在历史收录。","evidence_ids":["E1"]}]}`
	input = cyberspaceReviewInput{EvidenceIDs: []string{first.ID, second.ID, third.ID}, PreviousID: firstReview.ID}
	secondReview := run(input, http.StatusOK)
	if secondReview.Result.Change == nil || len(secondReview.Result.Change.EvidenceIDs) != 1 || secondReview.Result.Change.EvidenceIDs[0] != third.ID ||
		len(secondReview.NewEvidenceIDs) != 1 || secondReview.NewEvidenceIDs[0] != third.ID ||
		!strings.Contains(model.request.Messages[0].Text(), "previous_conclusions") || providerCalls != 3 {
		t.Fatal("second review did not compare the newly added evidence")
	}
	address := save(observe(ipID, "shodan", ""))
	certificate := save(observe(ipID, "zoomeye", strings.Repeat("ab", 20)))
	if certificate.Kind != "certificate" || certificate.Asset != ip || address.Kind != "ip" {
		t.Fatal("IP and certificate evidence must retain distinct types")
	}
	input = cyberspaceReviewInput{EvidenceIDs: []string{address.ID, certificate.ID}}
	model.result = fmt.Sprintf(`{"conclusions":[{"text":"未在此任务中。","evidence_ids":[%q]}]}`, first.ID)
	run(input, http.StatusBadGateway)
	model.result = `{"conclusions":[{"text":"证书索引存在历史记录。","evidence_ids":["E1"]}],"conflicts":[{"text":"IP 和证书索引口径不同。","evidence_ids":["E2","E1"]}],"next":{"kind":"corroborate","evidence_id":"E1"}}`
	thirdReview := run(input, http.StatusOK)
	if thirdReview.Result.Next == nil || thirdReview.Result.Next.Kind != "review_observed_at" || thirdReview.Result.Next.EvidenceID != certificate.ID {
		t.Fatal("recommendation must reflect the available sources for the exact evidence type")
	}
	if strings.Contains(model.request.Messages[0].Text(), strings.Repeat("ab", 20)) || providerCalls != 5 {
		t.Fatal("review used the original fingerprint or called a supplier")
	}
	if detached, err := pg.Assets().DetachAssetFromTask(taskID, ipID); err != nil || !detached {
		t.Fatalf("detach fixture: %v", err)
	}
	run(input, http.StatusNotFound)
	items := request(http.MethodGet, taskID, path, nil, http.StatusOK)
	var history struct {
		Evidence []taskCyberspaceEvidence
		Reviews  []taskCyberspaceReview
	}
	if err := json.Unmarshal(items.Body.Bytes(), &history); err != nil || len(history.Evidence) != 3 || len(history.Reviews) != 3 {
		t.Fatal("unexpected evidence or review history after detaching asset")
	}
}
