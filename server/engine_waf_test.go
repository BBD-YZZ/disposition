package server

import "testing"

func TestTaskWAFSignalSeparatesDetectionFromConfirmedBlocking(t *testing.T) {
	detected, ok := taskWAFSignal("detect_wafw00f", nil, []byte(`{"source":"wafw00f","available":true,"detected":true,"fingerprints":["Cloudflare"],"trigger_urls":["https://app.example.test/"]}`))
	if !ok || !detected.Detected || detected.Confirmed {
		t.Fatalf("detection signal = %+v, ok=%v", detected, ok)
	}
	if detected.Source != "wafw00f" || len(detected.Fingerprints) != 1 || detected.Fingerprints[0] != "Cloudflare" {
		t.Fatalf("structured WAF evidence lost: %+v", detected)
	}
	notDetected, ok := taskWAFSignal("detect_wafw00f", nil, []byte(`{"source":"wafw00f","available":true,"target":"https://app.example.test/","status":"not_detected","detected":false}`))
	if !ok || notDetected.Detected || notDetected.Status != "not_detected" || notDetected.Target == "" {
		t.Fatalf("clean preflight status = %+v, ok=%v", notDetected, ok)
	}
	unavailable, ok := taskWAFSignal("detect_wafw00f", nil, []byte(`{"source":"wafw00f","available":false,"target":"https://app.example.test/","status":"unavailable","detail":"missing binary"}`))
	if !ok || unavailable.Detected || unavailable.Status != "unavailable" || unavailable.Detail != "missing binary" {
		t.Fatalf("unavailable preflight status = %+v, ok=%v", unavailable, ok)
	}

	blocked, ok := taskWAFSignal("http_request", nil, []byte("HTTP/2 403\ncf-mitigated: challenge"))
	if !ok || !blocked.Detected || !blocked.Confirmed {
		t.Fatalf("blocking signal = %+v, ok=%v", blocked, ok)
	}
	generic, ok := taskWAFSignal("http_request", nil, []byte("HTTP/1.1 429 Too Many Requests"))
	if !ok || generic.Detected || generic.Confirmed || !generic.BlockingResponse {
		t.Fatalf("generic rate limit must remain corroborating evidence: %+v, ok=%v", generic, ok)
	}

	if signal, ok := taskWAFSignal("bash", []byte("echo cloudflare"), []byte("cloudflare")); ok || signal.Detected {
		t.Fatalf("non-network command produced WAF signal: %+v", signal)
	}
}
