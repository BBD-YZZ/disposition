package notify

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// weLinkMaxTextRunes 是 WeLink 机器人 text 消息正文上限（文档：1~500 字符）。
const weLinkMaxTextRunes = 500

// weLinkReservedRunes 预留给汇总消息头部（时间窗/条数/截断提示），确保头尾不被截掉。
const weLinkReservedRunes = 140

// weLinkChannel 实现华为 WeLink 群 webhook 机器人。
//
// 平台特性（依据 https://open.welink.huaweicloud.com/docs/#/990hh0/whokyc/mmkx2n）：
//   - POST 到 webhook 地址，token 与 channel 在 URL query 里，因此整个地址就是凭据；
//   - 只支持 text 消息，正文 1~500 字符；超出会被拒，所以客户端按字符数截断/打包；
//   - 请求体必须带毫秒级 timeStamp（10 分钟内有效）与全局唯一 uuid；
//   - 返回 HTTP 200，但业务错误在 code 字段（"0" 成功），不能只看 HTTP 状态。
type weLinkChannel struct{}

func (weLinkChannel) Kind() string { return KindWelink }

// WeLink 群机器人官方未给出明确频率；取与钉钉/企微一致的保守值。
func (weLinkChannel) DefaultRatePerMin() int { return 20 }

// webhook 地址里的 token 是完整凭据，整体掩码。
func (weLinkChannel) SecretKeys() []string { return []string{"webhook"} }

// webhook 同时是目的地与凭据，改地址必须重新填写。
func (weLinkChannel) DestinationKeys() []string { return []string{"webhook"} }

func (weLinkChannel) Validate(cfg map[string]any) error {
	hook := cfgString(cfg, "webhook")
	if hook == "" {
		return errors.New("缺少 Webhook 地址")
	}
	if err := validateHTTPURL(hook); err != nil {
		return fmt.Errorf("Webhook 地址无效: %w", err)
	}
	return nil
}

func (c weLinkChannel) Send(ctx context.Context, cfg map[string]any, m Message) (int, error) {
	if err := c.Validate(cfg); err != nil {
		return 0, Permanent(err)
	}
	text, kept := weLinkText(m)
	if strings.TrimSpace(text) == "" {
		return 0, Permanent(errors.New("消息内容为空"))
	}
	payload := map[string]any{
		"messageType": "text",
		"content":     map[string]any{"text": text},
		"timeStamp":   time.Now().UnixMilli(),
		"uuid":        newWeLinkUUID(),
		"isAt":        false,
		"isAtAll":     false,
	}
	raw, err := doJSON(ctx, "POST", cfgString(cfg, "webhook"), nil, payload)
	if err != nil {
		return 0, err
	}
	var res struct {
		Code    json.RawMessage `json:"code"`
		Message string          `json:"message"`
	}
	if err := json.Unmarshal(raw, &res); err != nil {
		return 0, fmt.Errorf("解析 WeLink 响应失败: %w (%s)", err, snippet(raw))
	}
	code := strings.Trim(strings.TrimSpace(string(res.Code)), `"`)
	if code == "0" {
		return kept, nil
	}
	// 58500 服务异常属于瞬时故障，可退避重试；58404/58601/58602 是配置错误，重试不会自愈。
	if code == "58500" {
		return 0, fmt.Errorf("WeLink 服务异常 %s: %s", code, res.Message)
	}
	if code == "" {
		return 0, fmt.Errorf("WeLink 响应缺少 code: %s", snippet(raw))
	}
	return 0, Permanent(fmt.Errorf("WeLink 返回错误 %s: %s", code, res.Message))
}

// newWeLinkUUID 生成 32 位十六进制 UUID（每次调用前重新生成，全局唯一）。
func newWeLinkUUID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return strconv.FormatInt(time.Now().UnixNano(), 16)
	}
	return hex.EncodeToString(b[:])
}

// weLinkSafe 把不可信文本压成单行并转义 @：
// 正文里的 @userid/@all 可能被 WeLink 解析成高亮提醒，而漏洞标题/摘要来自模型与被测目标，
// 不能让它触发 @全员，所以统一替换为全角 ＠。
func weLinkSafe(s string, maxRunes int) string {
	s = strings.ReplaceAll(OneLine(s, 0), "@", "＠")
	return TruncateRunes(s, maxRunes)
}

func weLinkTitle(it Item) string {
	return weLinkSafe(it.Title(), 80)
}

// weLinkLine 渲染汇总列表中的一行。
func weLinkLine(it Item, idx int) string {
	line := fmt.Sprintf("%d. [%s] %s", idx, SeverityLabel(it.Severity), weLinkTitle(it))
	if it.IsStatusChange() {
		line += fmt.Sprintf("（%s → %s）", StatusLabel(it.FromStatus), StatusLabel(it.ToStatus))
	}
	if a := assetLine(it.Assets, maxAssetsShown); a != "" {
		line += " | 资产：" + weLinkSafe(a, 80)
	}
	if it.Summary != "" {
		line += " — " + weLinkSafe(it.Summary, 60)
	}
	return line + "\n"
}

// weLinkSingleText 渲染单条推送正文。
func weLinkSingleText(it Item) string {
	var b strings.Builder
	fmt.Fprintf(&b, "【%s】%s\n", SeverityLabel(it.Severity), weLinkTitle(it))
	if it.IsStatusChange() {
		fmt.Fprintf(&b, "状态变更：%s → %s\n", StatusLabel(it.FromStatus), StatusLabel(it.ToStatus))
	}
	if it.VulnClass != "" && it.VulnClass != it.Title() {
		fmt.Fprintf(&b, "类型：%s\n", weLinkSafe(it.VulnClass, 60))
	}
	if a := assetLine(it.Assets, maxAssetsShown); a != "" {
		fmt.Fprintf(&b, "资产：%s\n", weLinkSafe(a, 100))
	}
	if it.Summary != "" {
		fmt.Fprintf(&b, "摘要：%s\n", weLinkSafe(it.Summary, 140))
	}
	if it.DetailURL != "" {
		fmt.Fprintf(&b, "详情：%s\n", it.DetailURL)
	}
	return b.String()
}

// weLinkText 渲染纯文本消息，返回正文与被实际写入的条目数（见 Channel.Send）。
func weLinkText(m Message) (string, int) {
	if !m.Batch {
		if len(m.Items) == 0 {
			return "", 0
		}
		return TruncateRunes(weLinkSingleText(m.Items[0]), weLinkMaxTextRunes), 1
	}
	footer := ""
	if m.HomeURL != "" {
		footer = "\n查看全部：" + m.HomeURL
	}
	kept := packItemCount(m.Items, weLinkMaxTextRunes, weLinkReservedRunes, footer, runeSize, func(it Item, idx int) string {
		return weLinkLine(it, idx+1)
	})
	items := m.Items[:kept]
	var b strings.Builder
	if m.WindowMinutes > 0 {
		fmt.Fprintf(&b, "近 %d 分钟新增 %d 个漏洞", m.WindowMinutes, len(m.Items))
	} else {
		fmt.Fprintf(&b, "新增 %d 个漏洞", len(m.Items))
	}
	if extra := len(m.Items) - len(items); extra > 0 {
		fmt.Fprintf(&b, "（本条显示前 %d 条，其余 %d 条稍后继续）\n", len(items), extra)
	} else {
		b.WriteString("\n")
	}
	for i, it := range items {
		b.WriteString(weLinkLine(it, i+1))
	}
	b.WriteString(footer)
	return TruncateRunes(b.String(), weLinkMaxTextRunes), kept
}
