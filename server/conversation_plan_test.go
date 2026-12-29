package server

import "testing"

// TestParsePlan 覆盖规划器输出解析：裸 JSON、代码块围栏、夹带说明文字、空计划。
func TestParsePlan(t *testing.T) {
	cases := []struct {
		name    string
		text    string
		wantN   int
		wantErr bool
	}{
		{"裸 JSON", `{"goal":"g","steps":[{"title":"a","task":"t1"},{"title":"b","task":"t2"}]}`, 2, false},
		{"围栏", "```json\n{\"goal\":\"g\",\"steps\":[{\"title\":\"a\",\"task\":\"t1\"}]}\n```", 1, false},
		{"夹带说明", `这是计划：{"goal":"g","steps":[{"title":"","task":"做点什么"}]} 以上。`, 1, false},
		{"空步骤", `{"goal":"g","steps":[]}`, 0, true},
		{"缺失 task", `{"goal":"g","steps":[{"title":"只有标题"}]}`, 0, true},
		{"非 JSON 兜底为一步", `好的，我会分两步执行。`, 1, false},
		{"损坏 JSON 抠 steps 对象数组", `{"goal":"g","steps":[{"title":"a","task":"t1"},{"title":"b","task":"t2"}]`, 2, false},
		{"损坏 JSON 抠 steps 字符串数组", `{"goal":"g","steps":["先扫端口","再验漏洞"]}`, 2, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			doc, err := parsePlan(tc.text)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("期望解析失败，实际得到 %+v", doc)
				}
				return
			}
			if err != nil {
				t.Fatalf("解析失败: %v", err)
			}
			if len(doc.Steps) != tc.wantN {
				t.Fatalf("步骤数 = %d，期望 %d", len(doc.Steps), tc.wantN)
			}
			for _, st := range doc.Steps {
				if st.Title == "" || st.Task == "" {
					t.Fatalf("步骤缺少标题或任务: %+v", st)
				}
			}
		})
	}
}

// TestParsePlanCapsSteps 校验超出上限的步骤会被截断，避免成本失控。
func TestParsePlanCapsSteps(t *testing.T) {
	steps := ""
	for i := 0; i < planMaxSteps+3; i++ {
		if i > 0 {
			steps += ","
		}
		steps += `{"title":"s","task":"t"}`
	}
	doc, err := parsePlan(`{"goal":"g","steps":[` + steps + `]}`)
	if err != nil {
		t.Fatal(err)
	}
	if len(doc.Steps) != planMaxSteps {
		t.Fatalf("步骤数 = %d，期望上限 %d", len(doc.Steps), planMaxSteps)
	}
}
