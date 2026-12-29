package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/Autumn-27/norma/skill"
	"github.com/BBD-YZZ/disposition/agent"
)

// M9-A：/api/skills 必须带回目录占用统计，且与实际下发的清单一致（占用字数 / 预算 /
// 技能数 / 是否已退化为纯名称）。不依赖数据库与鉴权，直接跑 handler。
func TestFSListSkillsCatalogPayload(t *testing.T) {
	dir := t.TempDir()
	for _, s := range []struct{ name, desc string }{
		{"alpha", "抓取站点地图并枚举接口"},
		{"beta", "验证 SQL 注入"},
	} {
		sub := filepath.Join(dir, s.name)
		if err := os.MkdirAll(sub, 0o755); err != nil {
			t.Fatal(err)
		}
		md := "---\nname: " + s.name + "\ndescription: " + s.desc + "\n---\n\n正文"
		if err := os.WriteFile(filepath.Join(sub, "SKILL.md"), []byte(md), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	srv := &Server{m: &Manager{}, skillDir: dir}
	rec := httptest.NewRecorder()
	srv.fsListSkills(rec, httptest.NewRequest(http.MethodGet, "/api/skills", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("状态码 %d: %s", rec.Code, rec.Body.String())
	}

	var body struct {
		Skills  []json.RawMessage `json:"skills"`
		Catalog *struct {
			Chars     int  `json:"chars"`
			Budget    int  `json:"budget"`
			Skills    int  `json:"skills"`
			NamesOnly bool `json:"names_only"`
		} `json:"catalog"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if len(body.Skills) != 2 {
		t.Fatalf("技能数不对: %d", len(body.Skills))
	}
	if body.Catalog == nil {
		t.Fatal("缺少 catalog 字段")
	}

	reg, err := skill.LoadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	chars, budget, count, namesOnly := agent.SkillCatalogUsage(reg)
	if body.Catalog.Chars != chars || body.Catalog.Budget != budget ||
		body.Catalog.Skills != count || body.Catalog.NamesOnly != namesOnly {
		t.Fatalf("catalog 与实际清单不一致: got %+v, want chars=%d budget=%d skills=%d namesOnly=%v",
			*body.Catalog, chars, budget, count, namesOnly)
	}
	if body.Catalog.Budget != 8000 || body.Catalog.Skills != 2 || body.Catalog.NamesOnly {
		t.Fatalf("两个短技能应在 8000 字预算内: %+v", *body.Catalog)
	}
	if body.Catalog.Chars <= 0 || body.Catalog.Chars >= body.Catalog.Budget {
		t.Fatalf("目录占用应在预算内: %d", body.Catalog.Chars)
	}
}
