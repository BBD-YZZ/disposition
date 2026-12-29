package notify

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"unicode/utf8"
)

// TestWeLinkSendSingle 校验 WeLink webhook 请求体契约：text 消息、毫秒时间戳、唯一 uuid、无 @。
func TestWeLinkSendSingle(t *testing.T) {
	var got map[string]any
	srv := capturePost(t, `{"code":"0","data":"success","message":"ok"}`, func(t *testing.T, body map[string]any, r *http.Request) {
		got = body
		if r.Method != http.MethodPost {
			t.Errorf("请求方法应为 POST，得到 %s", r.Method)
		}
		if body["messageType"] != "text" {
			t.Errorf("messageType 应为 text，得到 %v", body["messageType"])
		}
		content, _ := body["content"].(map[string]any)
		text, _ := content["text"].(string)
		if !strings.Contains(text, "【🟠 高危】") || !strings.Contains(text, "详情：https://disposition.local") {
			t.Errorf("单条正文缺少标题/详情: %q", text)
		}
		if n := utf8.RuneCountInString(text); n == 0 || n > weLinkMaxTextRunes {
			t.Errorf("正文长度应在 1~%d 字符内，实际 %d", weLinkMaxTextRunes, n)
		}
		if ts, ok := body["timeStamp"].(float64); !ok || ts < 1e12 {
			t.Errorf("timeStamp 应为毫秒时间戳: %v", body["timeStamp"])
		}
		uuid, _ := body["uuid"].(string)
		if len(uuid) != 32 || strings.Trim(uuid, "0123456789abcdef") != "" {
			t.Errorf("uuid 应为 32 位十六进制: %q", uuid)
		}
		if body["isAt"] != false || body["isAtAll"] != false {
			t.Errorf("默认不应 @ 人或 @ 全员: isAt=%v isAtAll=%v", body["isAt"], body["isAtAll"])
		}
	})
	kept, err := (weLinkChannel{}).Send(context.Background(), map[string]any{"webhook": srv.URL}, singleMsg())
	if err != nil {
		t.Fatalf("投递失败: %v", err)
	}
	if kept != 1 || got == nil {
		t.Fatalf("单条消息应送达 1 条，实际 kept=%d", kept)
	}
}

// TestWeLinkBatchPacksWithinLimit 校验汇总消息按字符上限打包，并返回实际送达条数。
func TestWeLinkBatchPacksWithinLimit(t *testing.T) {
	var gotText string
	srv := capturePost(t, `{"code":"0","data":"success","message":"ok"}`, func(t *testing.T, body map[string]any, _ *http.Request) {
		content, _ := body["content"].(map[string]any)
		gotText, _ = content["text"].(string)
	})
	kept, err := (weLinkChannel{}).Send(context.Background(), map[string]any{"webhook": srv.URL}, batchMsg(30))
	if err != nil {
		t.Fatalf("投递失败: %v", err)
	}
	if kept <= 0 || kept >= 30 {
		t.Fatalf("超长汇总应截断到部分条数，实际 kept=%d", kept)
	}
	if n := utf8.RuneCountInString(gotText); n > weLinkMaxTextRunes {
		t.Fatalf("汇总正文应不超过 %d 字符，实际 %d", weLinkMaxTextRunes, n)
	}
	if !strings.Contains(gotText, "稍后继续") || !strings.Contains(gotText, "近 30 分钟") {
		t.Fatalf("汇总正文缺少时间窗/截断提示: %s", gotText)
	}
}

// TestWeLinkSanitizesAtMention 校验不可信文本里的 @ 不会触发 @全员 高亮。
func TestWeLinkSanitizesAtMention(t *testing.T) {
	text, kept := weLinkText(Message{Items: []Item{{
		Name: "@all 紧急告警", Severity: "critical", Summary: "请联系 admin@example.com",
	}}})
	if kept != 1 || strings.Contains(text, "@all") || strings.Contains(text, "@example.com") {
		t.Fatalf("正文中的 @ 应被替换为全角: %s", text)
	}
	if !strings.Contains(text, "＠all") {
		t.Fatalf("应保留可读的全角 ＠ 文本: %s", text)
	}
}

// TestWeLinkBusinessErrors 校验 HTTP 200 下的业务码分类与错误信息。
func TestWeLinkBusinessErrors(t *testing.T) {
	srv := capturePost(t, `{"code":"58601","data":"","message":"参数错误"}`, nil)
	_, err := (weLinkChannel{}).Send(context.Background(), map[string]any{"webhook": srv.URL}, singleMsg())
	if err == nil || !IsPermanent(err) || !strings.Contains(err.Error(), "58601") {
		t.Fatalf("58601 参数错误应为永久失败并带错误码: %v", err)
	}
	srv2 := capturePost(t, `{"code":"58500","data":"","message":"服务异常"}`, nil)
	_, err = (weLinkChannel{}).Send(context.Background(), map[string]any{"webhook": srv2.URL}, singleMsg())
	if err == nil || IsPermanent(err) || !strings.Contains(err.Error(), "58500") {
		t.Fatalf("58500 服务异常应为可重试失败并带错误码: %v", err)
	}
}

// TestWeLinkValidate 校验缺少或非法 Webhook 时的报错文案。
func TestWeLinkValidate(t *testing.T) {
	if err := (weLinkChannel{}).Validate(map[string]any{}); err == nil || !strings.Contains(err.Error(), "Webhook") {
		t.Fatalf("缺少 Webhook 应报错并提到 Webhook: %v", err)
	}
	if err := (weLinkChannel{}).Validate(map[string]any{"webhook": "not-a-url"}); err == nil {
		t.Fatal("非法 Webhook 地址应校验失败")
	}
}

// TestWeLinkResponseCodeNumber 校验响应 code 为数字 0 时同样视为成功。
func TestWeLinkResponseCodeNumber(t *testing.T) {
	srv := capturePost(t, `{"code":0,"data":"success","message":"ok"}`, nil)
	kept, err := (weLinkChannel{}).Send(context.Background(), map[string]any{"webhook": srv.URL}, singleMsg())
	if err != nil || kept != 1 {
		t.Fatalf("数字 code=0 应视为成功: kept=%d err=%v", kept, err)
	}
}

// 确保请求体可以被序列化为 JSON（防御性编译断言：payload 中不含不可序列化字段）。
func TestWeLinkPayloadJSON(t *testing.T) {
	payload := map[string]any{
		"messageType": "text",
		"content":     map[string]any{"text": "hello"},
		"timeStamp":   int64(1700000000000),
		"uuid":        newWeLinkUUID(),
	}
	if _, err := json.Marshal(payload); err != nil {
		t.Fatalf("payload 无法序列化: %v", err)
	}
}
