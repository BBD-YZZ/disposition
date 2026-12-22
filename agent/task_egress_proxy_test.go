package agent

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"testing"
	"time"

	"github.com/BBD-YZZ/disposition/db"
)

func TestTaskServiceAllowlistUsesExplicitExecutionMode(t *testing.T) {
	fullAsset := &db.Node{Payload: []byte(`{
"source":"cyberspace_search","execution_mode":"full_asset","scope_host":"app.example.test",
"service_hints":[{"host":"app.example.test","protocol":"https","port":"443"}]}`)}
	if services, restricted := taskServiceAllowlist(fullAsset); restricted || services != nil {
		t.Fatalf("full asset intent unexpectedly restricted: services=%v restricted=%v", services, restricted)
	}

	approvedServices := &db.Node{Payload: []byte(`{
"source":"cyberspace_search","execution_mode":"approved_services","scope_host":"legacy.example.test",
"service_hints":[{"host":"legacy.example.test","connect_address":"192.0.2.10","protocol":"https","port":"443","tls_mode":"none","allow_insecure_tls":true}]}`)}
	services, restricted := taskServiceAllowlist(approvedServices)
	if !restricted {
		t.Fatal("approved services intent must be restricted")
	}
	service, ok := services[serviceScopeKey("legacy.example.test", 443, "https")]
	if !ok {
		t.Fatal("approved HTTPS service is missing")
	}
	if service.ConnectAddress != "192.0.2.10" || service.TLSMode != "none" || !service.AllowInsecureTLS {
		t.Fatalf("service profile = %+v", service)
	}
}

func TestApprovedServiceForNoSNIAcceptsExactEndpointOnly(t *testing.T) {
	proxy := &taskEgressProxy{
		restrictServices: true,
		serviceEndpoints: map[string]approvedTaskService{
			serviceScopeKey("legacy.example.test", 443, "https"): {
				ConnectAddress: "192.0.2.10",
				TLSMode:        "none",
			},
		},
	}
	host, service, ok := proxy.approvedServiceForNoSNI("192.0.2.10", 443)
	if !ok || host != "legacy.example.test" || service.TLSMode != "none" {
		t.Fatalf("no-SNI endpoint match = host %q service %+v ok %v", host, service, ok)
	}
	if _, _, ok := proxy.approvedServiceForNoSNI("192.0.2.11", 443); ok {
		t.Fatal("unexpected no-SNI endpoint approval")
	}
}

func TestApprovedServiceForSNIAllowsExactExplicitProfile(t *testing.T) {
	proxy := &taskEgressProxy{
		restrictServices: true,
		serviceEndpoints: map[string]approvedTaskService{
			serviceScopeKey("legacy.example.test", 443, "https"): {
				ConnectAddress: "192.0.2.10",
				TLSMode:        "explicit",
				TLSServerName:  "vhost.example.test",
			},
		},
	}
	host, service, ok := proxy.approvedServiceForSNI("vhost.example.test", "vhost.example.test", 443)
	if !ok || host != "legacy.example.test" || service.ConnectAddress != "192.0.2.10" {
		t.Fatalf("explicit SNI match = host %q service %+v ok %v", host, service, ok)
	}
	if _, _, ok := proxy.approvedServiceForSNI("other.example.test", "vhost.example.test", 443); ok {
		t.Fatal("unexpected explicit SNI approval for another connection target")
	}
}

func TestObservableTLSServerNameTreatsECHAsNoSNI(t *testing.T) {
	if got := observableTLSServerName("public.example.test", true); got != "" {
		t.Fatalf("ECH exposed an untrusted SNI value: %q", got)
	}
	if got := observableTLSServerName("legacy.example.test", false); got != "legacy.example.test" {
		t.Fatalf("visible SNI changed: %q", got)
	}
}

func TestServeConnectRecordsUnapprovedServiceAsCandidate(t *testing.T) {
	recorded := make(chan struct {
		host   string
		port   int
		scheme string
	}, 1)
	proxy, err := startTaskEgressProxy(context.Background(), "", func(_ context.Context, host string, port int, scheme string) error {
		if host == "approved.example.test" && port == 443 && scheme == "https" {
			return nil
		}
		return errors.New("target is outside the task authorization")
	}, func(_ context.Context, host string, port int, scheme string, _ error) error {
		recorded <- struct {
			host   string
			port   int
			scheme string
		}{host, port, scheme}
		return nil
	}, map[string]approvedTaskService{
		serviceScopeKey("approved.example.test", 443, "https"): {Host: "approved.example.test", Port: 443, Scheme: "https"},
	}, true)
	if err != nil {
		t.Fatal(err)
	}
	defer proxy.Close()
	proxyURL, err := url.Parse(proxy.URL())
	if err != nil {
		t.Fatal(err)
	}
	conn, err := net.Dial("tcp", proxyURL.Host)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := fmt.Fprint(conn, "CONNECT redirect.example.test:443 HTTP/1.1\r\nHost: redirect.example.test:443\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	response, err := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: http.MethodConnect})
	if err != nil {
		t.Fatal(err)
	}
	_ = response.Body.Close()
	_ = tls.Client(conn, &tls.Config{ServerName: "redirect.example.test", InsecureSkipVerify: true}).Handshake() //nolint:gosec // only emits a ClientHello for the proxy test.
	select {
	case got := <-recorded:
		if got.host != "redirect.example.test" || got.port != 443 || got.scheme != "https" {
			t.Fatalf("candidate = %+v", got)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("unapproved HTTPS CONNECT did not produce a pending candidate")
	}
}

func TestWAFNoiseReductionSerializesNewRequests(t *testing.T) {
	base := time.Unix(0, 0)
	now := base
	var waits []time.Duration
	proxy := &taskEgressProxy{
		wafNoiseNow: func() time.Time { return now },
		wafNoiseWait: func(ctx context.Context, delay time.Duration) error {
			waits = append(waits, delay)
			now = now.Add(delay)
			return nil
		},
	}
	proxy.EnableWAFNoiseReduction()
	for range 3 {
		if err := proxy.waitForWAFNoise(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	if len(waits) != 2 || waits[0] != wafNoiseRequestInterval || waits[1] != wafNoiseRequestInterval {
		t.Fatalf("WAF noise waits = %v, want two %s waits", waits, wafNoiseRequestInterval)
	}
}

func TestWAFNoiseReductionHonorsCancellation(t *testing.T) {
	proxy := &taskEgressProxy{wafNoiseEnabled: true, wafNoiseNext: time.Now().Add(time.Second)}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := proxy.waitForWAFNoise(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("wait error = %v, want context cancellation", err)
	}
}

func TestWAFNoiseReductionAllowsOnlyOneInflightRequest(t *testing.T) {
	proxy := &taskEgressProxy{
		wafNoiseNow:  func() time.Time { return time.Unix(0, 0) },
		wafNoiseWait: func(context.Context, time.Duration) error { return nil },
	}
	proxy.EnableWAFNoiseReduction()
	firstRelease, err := proxy.acquireWAFNoise(context.Background())
	if err != nil {
		t.Fatal(err)
	}

	secondAcquired := make(chan func(), 1)
	secondErr := make(chan error, 1)
	go func() {
		release, err := proxy.acquireWAFNoise(context.Background())
		if err != nil {
			secondErr <- err
			return
		}
		secondAcquired <- release
	}()
	select {
	case release := <-secondAcquired:
		release()
		t.Fatal("second request acquired the WAF gate before the first request completed")
	case err := <-secondErr:
		t.Fatal(err)
	case <-time.After(50 * time.Millisecond):
	}

	firstRelease()
	select {
	case release := <-secondAcquired:
		release()
	case err := <-secondErr:
		t.Fatal(err)
	case <-time.After(time.Second):
		t.Fatal("second request did not acquire the WAF gate after the first completed")
	}
}

func TestWAFNoiseReductionGateHonorsCancellation(t *testing.T) {
	proxy := &taskEgressProxy{
		wafNoiseNow:  func() time.Time { return time.Unix(0, 0) },
		wafNoiseWait: func(context.Context, time.Duration) error { return nil },
	}
	proxy.EnableWAFNoiseReduction()
	firstRelease, err := proxy.acquireWAFNoise(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer firstRelease()

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := proxy.acquireWAFNoise(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("gate wait error = %v, want context cancellation", err)
	}
}
