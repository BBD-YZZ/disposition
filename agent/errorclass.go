package agent

import (
	"context"
	"errors"
	"regexp"
	"strconv"
	"strings"
)

// 模型错误分类（transient / context overflow / quota）集中在这里，供 Provider 装饰器、
// 服务端流式重试与测试共用，避免各层维护不一致的字符串规则。

// 模型错误文本里的 HTTP 状态码形式：status 429 / status=503 / HTTP 403 / status code 400。
var modelErrorStatusPattern = regexp.MustCompile(`(?i)(?:status(?:\s+code)?|http(?:\s+status)?)\s*[=:]?\s*(\d{3})\b`)

// contextOverflowMarkers 识别上下文超限错误（保留既有 "too long" 兼容，同时补齐各供应商常见文案）。
var contextOverflowMarkers = []string{
	"too long",
	"context length",
	"context_length",
	"context window",
	"context limit",
	"maximum context",
	"max context",
	"too many tokens",
	"exceeds the context",
	"exceeded the context",
	"exceeds the maximum context",
	"prompt is too long",
	"input is too long",
	"request is too long",
	"status 413",
}

// transientErrorMarkers 仅在错误文本没有显式 HTTP 状态码时使用。
var transientErrorMarkers = []string{
	"rate limit",
	"rate_limit",
	"rate-limit",
	"too many requests",
	"overloaded",
	"connection reset",
	"reset by peer",
	"connection refused",
	"connection closed",
	"connection aborted",
	"broken pipe",
	"unexpected eof",
	"unexpected end of file",
	"goaway",
	"tls handshake",
	"stream chunk",
	"failed to receive",
	"temporarily unavailable",
	"temporary failure",
	"temporary error",
	"service unavailable",
	"bad gateway",
	"gateway timeout",
	"i/o timeout",
	"request timeout",
	"timed out",
	"timeout",
	"try again",
}

// ModelErrorHTTPStatus 从模型错误文本中提取 HTTP 状态码（无则 ok=false）。
func ModelErrorHTTPStatus(msg string) (int, bool) {
	m := modelErrorStatusPattern.FindStringSubmatch(msg)
	if len(m) != 2 {
		return 0, false
	}
	code, err := strconv.Atoi(m[1])
	if err != nil || code < 100 || code > 599 {
		return 0, false
	}
	return code, true
}

// IsContextOverflowMessage 判断错误文本是否表示上下文超限（prompt/context too long）。
func IsContextOverflowMessage(msg string) bool {
	s := strings.ToLower(msg)
	for _, marker := range contextOverflowMarkers {
		if strings.Contains(s, marker) {
			return true
		}
	}
	return false
}

// IsContextOverflowError 判断错误是否为上下文超限。
func IsContextOverflowError(err error) bool {
	if err == nil {
		return false
	}
	return IsContextOverflowMessage(err.Error())
}

// IsTransientModelError 判断模型错误是否属于可重试的瞬时故障（限流、过载、连接抖动、流中断、5xx 等）。
// 明确排除：上下文取消/超时、额度耗尽、上下文超限、不可重试的 4xx 状态码。
// 无显式状态码时按错误文本标记判断；无法识别的无状态错误返回 false。
func IsTransientModelError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return false
	}
	msg := err.Error()
	if IsQuotaExhaustedMessage(msg) || IsContextOverflowMessage(msg) {
		return false
	}
	if code, ok := ModelErrorHTTPStatus(msg); ok {
		switch {
		case code == 408 || code == 409 || code == 425 || code == 429:
			return true
		case code >= 500 && code <= 599:
			return true
		default:
			return false
		}
	}
	lower := strings.ToLower(msg)
	for _, marker := range transientErrorMarkers {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return false
}
