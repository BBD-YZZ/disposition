package server

import (
	"errors"
	"testing"
)

func TestIsRetryableStreamErrorClassification(t *testing.T) {
	retryable := []error{
		errors.New("anthropic: overloaded_error"),
		errors.New("temporary network error"),
		errors.New("provider: status 408: request timeout"),
		errors.New("provider: status 409: conflict"),
		errors.New("provider: status 425: too early"),
		errors.New("provider: status 429: rate limit exceeded"),
		errors.New("provider: status 500: internal server error"),
		errors.New("provider: status 503: service unavailable"),
		errors.New("read tcp: connection reset by peer"),
		errors.New("failed to receive stream chunk: unexpected EOF"),
	}
	for _, err := range retryable {
		if !isRetryableStreamError(err) {
			t.Errorf("expected retryable stream error for %q", err)
		}
	}

	nonRetryable := []error{
		nil,
		errors.New("provider: status 400: bad request"),
		errors.New("provider: status 401: unauthorized"),
		errors.New("provider: status 403: forbidden"),
		errors.New("provider: status 404: not found"),
		errors.New("provider: status 405: method not allowed"),
		errors.New("provider: status 422: unprocessable"),
		errors.New("provider: status 413: payload too large"),
		errors.New("openai: status 402: insufficient_quota"),
		errors.New("openai: status 429: insufficient_quota"),
		errors.New("input exceeds the model context window"),
		errors.New("too many tokens in prompt"),
		errors.New("prompt is too long"),
	}
	for _, err := range nonRetryable {
		if isRetryableStreamError(err) {
			t.Errorf("expected non-retryable stream error for %v", err)
		}
	}
}
