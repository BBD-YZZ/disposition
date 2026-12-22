package server

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Autumn-27/norma/skill"
	"github.com/BBD-YZZ/disposition/agent"
	"github.com/BBD-YZZ/disposition/db"
	"github.com/google/uuid"
)

func TestBundledCoreSkillsLoad(t *testing.T) {
	reg, err := skill.LoadDir(filepath.Join("..", "skills"))
	if err != nil {
		t.Fatalf("load bundled skills: %v", err)
	}

	want := []string{
		"api-recon",
		"api-security-testing",
		"application-security-testing",
		"authorized-pentest-router",
		"conducting-internal-network-penetration-test",
		"find-security-vulnerabilities-in-code",
		"interpret-cyberspace-observations",
		"owasp-top-10-testing",
		"playwright-cli",
		"redteam-cyberspace-attack-surface",
		"scopesentry-mcp",
		"web-app-penetration-testing",
	}
	for _, name := range want {
		if _, ok := reg.Get(name); !ok {
			t.Errorf("bundled core skill %q was not loaded", name)
		}
	}
	if got := len(reg.List()); got != len(want) {
		t.Errorf("bundled Skill count=%d, want %d", got, len(want))
	}
}

func TestBundledObservationSkillInvocation(t *testing.T) {
	const name = "interpret-cyberspace-observations"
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

	previousAugment := agent.ToolAugment
	wireAgentAugment(pg, filepath.Join("..", "skills"), nil)
	t.Cleanup(func() { agent.ToolAugment = previousAugment })
	sessionID := uuid.NewString()
	t.Cleanup(func() {
		if _, err := pg.Exec(`DELETE FROM skill_usage WHERE skill = $1 AND session_id = $2`, name, sessionID); err != nil {
			t.Errorf("remove test invocation: %v", err)
		}
	})
	ctx := agent.WithRunInfo(t.Context(), agent.RunInfo{SessionID: sessionID})

	for _, key := range []string{"worker", "pentest"} {
		tools, _, cleanup := agent.AugmentTools(ctx, key, nil)
		cleanup()
		for _, tool := range tools {
			if tool.Name() == "Skill" && strings.Contains(tool.Prompt(), name) {
				t.Fatalf("observation skill visible by default to %s", key)
			}
		}
	}

	tools, deferred, cleanup := agent.AugmentTools(ctx, "auto", nil)
	defer cleanup()
	input := json.RawMessage(`{"name":"interpret-cyberspace-observations"}`)
	for _, tool := range tools {
		if tool.Name() != "Skill" {
			continue
		}
		result, err := tool.Call(ctx, input, nil)
		if err != nil || result.IsError || len(result.Extra) != 1 || !tool.IsReadOnly(input) || len(deferred.Deferred) != 0 {
			t.Fatalf("expected a read-only skill invocation with guidance and no deferred tools: %v", err)
		}
		var calls int
		err = pg.QueryRow(`SELECT count(*) FROM skill_usage WHERE skill = $1 AND session_id = $2 AND agent_key = 'auto' AND found`, name, sessionID).Scan(&calls)
		if err != nil || calls != 1 {
			t.Fatalf("expected one resolved Auto invocation, got %d: %v", calls, err)
		}
		return
	}
	t.Fatal("Auto is missing the Skill meta-tool")
}
