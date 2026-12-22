package server

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/BBD-YZZ/disposition/db"
)

func TestCyberspaceTaskProviderSelection(t *testing.T) {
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
	for _, provider := range cyberspaceProviders {
		if _, raw, err := c.read(provider.id); err != nil || raw != "" {
			t.Skip("test requires an isolated PostgreSQL without provider settings")
		}
	}
	for id, enabled := range map[string]bool{"shodan": true, "zoomeye": true, "fofa": false, "virustotal": true} {
		config := cyberspaceConfig{Enabled: enabled, Revision: 1, Key: "synthetic-config"}
		if id == "shodan" || id == "zoomeye" {
			config, err = c.updatedConfig(id, cyberspaceConfig{}, cyberspaceConfigUpdate{Enabled: true, APIKey: "synthetic-lookup-key"})
			if err != nil {
				t.Fatal(err)
			}
		}
		if written, err := c.write(id, "", config); err != nil || !written {
			t.Fatalf("store %s fixture: written=%t err=%v", id, written, err)
		}
		defer func() {
			if _, err := pg.Exec("DELETE FROM settings WHERE key=$1", "cyberspace_search."+id); err != nil {
				t.Errorf("remove %s fixture: %v", id, err)
			}
		}()
	}
	t.Run("new task requires explicit selection", func(t *testing.T) {
		m := &Manager{pg: pg, tasks: map[string]*Task{}}
		task, err := m.CreateTaskWithOptions("search selection fixture", "", db.TaskCreateOptions{})
		if err != nil {
			t.Fatal(err)
		}
		id, err := parseTaskID(task.ID)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if err := pg.DeleteTask(id); err != nil {
				t.Errorf("remove fixture task: %v", err)
			}
		})
		var empty bool
		if err := pg.QueryRow(`SELECT cyberspace_provider_ids IS NOT NULL AND cardinality(cyberspace_provider_ids) = 0
			FROM tasks WHERE id = $1`, id).Scan(&empty); err != nil {
			t.Fatal(err)
		}
		if !empty {
			t.Fatal("expected an explicit empty provider list")
		}
		selected, err := pg.Assets().HasTaskCyberspaceSearchSelection(context.Background(), id)
		if err != nil {
			t.Fatal(err)
		}
		if selected {
			t.Fatal("an empty provider list must not activate red-team execution controls")
		}
	})
	calls := 0
	c.client.Transport = cyberspaceRoundTripFunc(func(r *http.Request) (*http.Response, error) {
		calls++
		body := ""
		switch {
		case r.URL.Host == "api.shodan.io" && r.URL.Query().Get("key") == "synthetic-lookup-key":
			body = `{"total":0}`
		case r.URL.Host == "api.zoomeye.org" && r.Header.Get("API-KEY") == "synthetic-lookup-key":
			body = `{"code":60000,"total":0,"data":[]}`
		default:
			t.Fatal("lookup reached an unexpected provider")
		}
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(body))}, nil
	})
	key, err := newJWTKey()
	if err != nil {
		t.Fatal(err)
	}
	session, err := signJWT(key)
	if err != nil {
		t.Fatal(err)
	}
	handler := (&Server{m: &Manager{pg: pg}, cyberspace: c, jwtKey: key}).Handler()
	for _, tc := range []struct {
		name        string
		ids         []string
		wantIP      bool
		wantCert    bool
		lookupCode  int
		certificate int
	}{
		{"legacy", nil, true, true, http.StatusOK, http.StatusOK},
		{"ip only", []string{"shodan"}, true, false, http.StatusOK, http.StatusForbidden},
		{"certificate only", []string{"zoomeye"}, false, true, http.StatusForbidden, http.StatusOK},
		{"none", []string{}, false, false, http.StatusForbidden, http.StatusForbidden},
	} {
		t.Run(tc.name, func(t *testing.T) {
			task, err := pg.CreateTaskWithOptions("search selection fixture", "", db.TaskCreateOptions{CyberspaceProviderIDs: tc.ids})
			if err != nil {
				t.Fatal(err)
			}
			defer func() {
				if err := pg.DeleteTask(task.ID); err != nil {
					t.Errorf("remove fixture task: %v", err)
				}
			}()
			selected, err := pg.Assets().HasTaskCyberspaceSearchSelection(context.Background(), task.ID)
			if err != nil {
				t.Fatal(err)
			}
			if selected != (len(tc.ids) > 0) {
				t.Fatalf("red-team execution selection = %t, want %t for providers %v", selected, len(tc.ids) > 0, tc.ids)
			}
			const ip = "8.8.8.8"
			as := pg.Assets()
			if _, err := as.RegisterTaskAssetScopes(task.ID, []db.ScopeInput{{Kind: "ip", Value: ip}}); err != nil {
				t.Fatal(err)
			}
			var assetID int64
			if err := pg.QueryRow("SELECT id FROM assets WHERE type='ip' AND ip=$1 AND $2=ANY(task_ids)", ip, task.ID).Scan(&assetID); err != nil {
				t.Fatal(err)
			}
			defer func() {
				if _, err := as.DeleteByIDs([]int64{assetID}); err != nil {
					t.Errorf("remove fixture asset: %v", err)
				}
			}()
			request := func(method, endpoint, input string) *httptest.ResponseRecorder {
				t.Helper()
				r := httptest.NewRequest(method, fmt.Sprintf("/api/tasks/%d/assets/%d/%s", task.ID, assetID, endpoint), strings.NewReader(input))
				r.Header.Set("Authorization", "Bearer "+session)
				w := httptest.NewRecorder()
				handler.ServeHTTP(w, r)
				return w
			}
			preview := request(http.MethodGet, "cyberspace-preview", "")
			var body struct {
				Providers           []cyberspacePreviewProvider `json:"providers"`
				CertificateProvider *cyberspacePreviewProvider  `json:"certificate_provider"`
			}
			if preview.Code != http.StatusOK || json.Unmarshal(preview.Body.Bytes(), &body) != nil ||
				(len(body.Providers) == 1) != tc.wantIP || (body.CertificateProvider != nil) != tc.wantCert {
				t.Fatalf("selection preview status=%d, body=%s", preview.Code, preview.Body)
			}
			lookup := request(http.MethodPost, "cyberspace-observation", `{"provider_id":"shodan"}`)
			if lookup.Code != tc.lookupCode {
				t.Fatalf("Shodan lookup status=%d, want %d", lookup.Code, tc.lookupCode)
			}
			certificate := request(http.MethodPost, "cyberspace-observation",
				fmt.Sprintf(`{"provider_id":"zoomeye","certificate_sha1":%q}`, strings.Repeat("AB", 20)))
			if certificate.Code != tc.certificate {
				t.Fatalf("certificate lookup status=%d, want %d", certificate.Code, tc.certificate)
			}
		})
	}
	if calls != 4 {
		t.Fatalf("made %d supplier requests, want 4", calls)
	}
}

func TestCyberspaceCreateTaskRejectsUnsupportedSelection(t *testing.T) {
	s := &Server{}
	for _, ids := range []string{`["hunter_how"]`, `["shodan","shodan"]`, `["unknown"]`} {
		r := httptest.NewRequest(http.MethodPost, "/api/tasks", strings.NewReader(`{"cyberspace_provider_ids":`+ids+`}`))
		w := httptest.NewRecorder()
		s.createTask(w, r)
		if w.Code != http.StatusBadRequest {
			t.Fatalf("selection %s gave status %d", ids, w.Code)
		}
	}
}
