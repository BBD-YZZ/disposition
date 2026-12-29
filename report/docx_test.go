package report

import (
	"archive/zip"
	"bytes"
	"encoding/xml"
	"io"
	"strings"
	"testing"
)

func docxParts(t *testing.T, raw []byte) map[string]string {
	t.Helper()
	zr, err := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
	if err != nil {
		t.Fatalf("docx 不是合法 zip: %v", err)
	}
	out := map[string]string{}
	for _, f := range zr.File {
		rc, err := f.Open()
		if err != nil {
			t.Fatalf("打开 %s: %v", f.Name, err)
		}
		b, err := io.ReadAll(rc)
		_ = rc.Close()
		if err != nil {
			t.Fatalf("读取 %s: %v", f.Name, err)
		}
		out[f.Name] = string(b)
	}
	return out
}

const sampleMarkdown = `# 演示任务 <A&B>

**任务目标**：验证导出

## 摘要

- 确认发现：2 个
- 资产：ip 5、root_domain 2

## 漏洞目录

| 编号 | 漏洞名称 | 漏洞等级 |
| --- | --- | --- |
| #1 | SQL 注入 <login> | high |
| #2 | 信息泄露 | low |

---

### #1 · SQL 注入 <login>

参数 id 可注入，关键代码 ` + "`req.query.id`" + ` 未过滤。

1. 第一步复现
2. 第二步验证

` + "```" + `
GET /a?<id>=1'&x=2
-- 注释
` + "```" + `
`

func TestMarkdownDOCXStructure(t *testing.T) {
	raw, err := MarkdownDOCX("渗透测试报告", sampleMarkdown)
	if err != nil {
		t.Fatalf("MarkdownDOCX: %v", err)
	}
	parts := docxParts(t, raw)
	for _, want := range []string{"[Content_Types].xml", "_rels/.rels", "word/document.xml", "word/styles.xml", "word/_rels/document.xml.rels"} {
		if _, ok := parts[want]; !ok {
			t.Fatalf("缺少部件 %s（实际 %v）", want, parts)
		}
	}
	// Every part must be well-formed XML — one malformed part makes Word refuse the file.
	for name, body := range parts {
		dec := xml.NewDecoder(strings.NewReader(body))
		for {
			if _, err := dec.Token(); err != nil {
				if err == io.EOF {
					break
				}
				t.Fatalf("%s 不是合法 XML: %v", name, err)
			}
		}
	}
}

func TestMarkdownDOCXRendersSubset(t *testing.T) {
	raw, err := MarkdownDOCX("渗透测试报告", sampleMarkdown)
	if err != nil {
		t.Fatalf("MarkdownDOCX: %v", err)
	}
	doc := docxParts(t, raw)["word/document.xml"]

	for _, want := range []struct{ frag, why string }{
		{`<w:pStyle w:val="Title"/>`, "文档标题"},
		{`<w:pStyle w:val="Heading2"/>`, "二级标题"},
		{`<w:pStyle w:val="Heading3"/>`, "三级标题"},
		{`<w:pStyle w:val="Code"/>`, "代码块"},
		{`<w:pStyle w:val="Rule"/>`, "分隔线"},
		{`<w:tbl>`, "表格"},
		{`<w:rStyle w:val="CodeChar"/>`, "行内代码"},
		{"&lt;A&amp;B&gt;", "标题里的尖括号转义"},
		{"SQL 注入 &lt;login&gt;", "表格单元格转义"},
		{"GET /a?&lt;id&gt;=1&#39;&amp;x=2", "代码块内容保留并转义"},
		{"-- 注释", "代码块多行保留"},
		{"第一步复现", "有序列表"},
		{"确认发现：2 个", "列表文本"},
	} {
		if !strings.Contains(doc, want.frag) {
			t.Errorf("document.xml 缺少%s（%q）", want.why, want.frag)
		}
	}
	if strings.Contains(doc, "<A&B>") {
		t.Error("尖括号没有被转义")
	}
	// The bold marker must be consumed, not printed literally.
	if strings.Contains(doc, "**任务目标**") {
		t.Error("粗体标记没有被解析")
	}
	if !strings.Contains(doc, "<w:b/>") {
		t.Error("粗体 run 没有输出 w:b")
	}
}

func TestMarkdownDOCXEmptyRejected(t *testing.T) {
	if _, err := MarkdownDOCX("t", "   \n\t\n"); err == nil {
		t.Fatal("空 Markdown 应当报错")
	}
}
