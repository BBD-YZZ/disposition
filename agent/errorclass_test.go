package agent

import (
	"context"
	"errors"
	"testing"
)

func TestContextOverflowClassification(t *testing.T) {
	positive := []error{
		errors.New("anthropic: status 400: prompt is too long"),
		errors.New("openai: context_length_exceeded"),
		errors.New("input exceeds the model context window"),
		errors.New("too many tokens in the request"),
		errors.New("request exceeds the maximum context"),
		errors.New("http: status 413: payload too large"),
	}
	for _, err := range positive {
		if !IsContextOverflowError(err) {
			t.Errorf("expected overflow classification for %q", err)
		}
	}
	negative := []error{
		nil,
		context.Canceled,
		context.DeadlineExceeded,
		errors.New("status 401: invalid api key"),
		errors.New("temporary network error"),
		errors.New("invalid timeout argument"),
	}
	for _, err := range negative {
		if IsContextOverflowError(err) {
			t.Errorf("unexpected overflow classification for %v", err)
		}
	}
}

func TestTransientModelErrorClassification(t *testing.T) {
	transient := []error{
		errors.New("openai: status 429: rate limit exceeded"),
		errors.New("anthropic: status 529: overloaded_error"),
		errors.New("provider: status 503: service unavailable"),
		errors.New("gateway: HTTP 408 request timeout"),
		errors.New("upstream: status 409 conflict"),
		errors.New("upstream: status 425 too early"),
		errors.New("anthropic: overloaded_error"),
		errors.New("read tcp: connection reset by peer"),
		errors.New("unexpected EOF while reading stream"),
		errors.New("failed to receive stream chunk"),
		errors.New("tls handshake timeout"),
		errors.New("temporary failure in name resolution"),
	}
	for _, err := range transient {
		if !IsTransientModelError(err) {
			t.Errorf("expected transient classification for %q", err)
		}
	}

	nonTransient := []error{
		nil,
		context.Canceled,
		context.DeadlineExceeded,
		errors.New("openai: status 400: invalid request"),
		errors.New("status 401: invalid api key"),
		errors.New("status 403: permission denied"),
		errors.New("status 404: model not found"),
		errors.New("status 405: method not allowed"),
		errors.New("status 422: unprocessable entity"),
		errors.New("status 413: payload too large"),
		errors.New("status 402: insufficient_quota"),
		errors.New("status 429: insufficient_quota"),
		errors.New("input exceeds the model context window"),
		errors.New("invalid api key"),
	}
	for _, err := range nonTransient {
		if IsTransientModelError(err) {
			t.Errorf("unexpected transient classification for %v", err)
		}
	}
}

func TestModelErrorHTTPStatus(t *testing.T) {
	cases := map[string]int{
		"openai: status 402: insufficient_quota":    402,
		"anthropic: status 400: prompt is too long": 400,
		"gateway: status=503: service unavailable":  503,
		"proxy: HTTP 403 forbidden":                 403,
		"proxy: http status 429 too many requests":  429,
		"status code 408 request timeout":           408,
	}
	for msg, want := range cases {
		got, ok := ModelErrorHTTPStatus(msg)
		if !ok || got != want {
			t.Errorf("ModelErrorHTTPStatus(%q)=%d,%v want %d,true", msg, got, ok, want)
		}
	}
	for _, msg := range []string{"no status here", "status 999 invalid", "context cancelled"} {
		if got, ok := ModelErrorHTTPStatus(msg); ok {
			t.Errorf("ModelErrorHTTPStatus(%q)=%d,true want none", msg, got)
		}
	}
}
