package server

import "testing"

func TestDiscoveryRetryableOnlyRetriesTransientWarnings(t *testing.T) {
	tests := []struct {
		name     string
		warnings []string
		want     bool
	}{
		{name: "timeout", warnings: []string{"FOFA timeout"}, want: true},
		{name: "rate limited", warnings: []string{"provider returned 429"}, want: true},
		{name: "connection", warnings: []string{"连接被中断"}, want: true},
		{name: "credential rejected", warnings: []string{"provider request rejected: 401"}, want: false},
		{name: "invalid selection", warnings: []string{"未选择可用来源"}, want: false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := discoveryRetryable(cyberspaceDiscoverySummary{Warnings: tc.warnings}); got != tc.want {
				t.Fatalf("discoveryRetryable(%v) = %t, want %t", tc.warnings, got, tc.want)
			}
		})
	}
}
