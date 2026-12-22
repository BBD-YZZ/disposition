package agent

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/BBD-YZZ/disposition/db"
)

func TestExecuteApprovedServiceRequestAppliesNoSNIProfile(t *testing.T) {
	var (
		mu      sync.Mutex
		gotSNI  string
		gotHost string
	)
	backend := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		gotHost = r.Host
		mu.Unlock()
		_, _ = fmt.Fprint(w, "profile-applied")
	}))
	backend.TLS = &tls.Config{GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
		mu.Lock()
		gotSNI = hello.ServerName
		mu.Unlock()
		return nil, nil
	}}
	backend.StartTLS()
	defer backend.Close()
	address := backend.Listener.Addr().(*net.TCPAddr)

	service := approvedTaskService{
		Host:             "legacy.example.test",
		Port:             address.Port,
		Scheme:           "https",
		ConnectAddress:   address.IP.String(),
		HTTPHost:         "legacy-vhost.example.test",
		TLSMode:          "none",
		AllowInsecureTLS: true,
	}
	proxy := startProfileTestProxy(t, service)
	defer proxy.Close()
	ctx := WithRunInfo(context.Background(), RunInfo{NetworkRestricted: true, EgressProxy: proxy.URL()})
	response, err := executeApprovedServiceRequest(ctx, service, approvedServiceRequestInput{Method: "GET", Path: "/"})
	if err != nil {
		t.Fatalf("execute approved service request: %v", err)
	}
	if response.StatusCode != http.StatusOK || response.Body != "profile-applied" {
		t.Fatalf("response = %+v", response)
	}
	mu.Lock()
	defer mu.Unlock()
	if gotSNI != "" {
		t.Fatalf("expected no SNI, got %q", gotSNI)
	}
	if gotHost != service.HTTPHost {
		t.Fatalf("expected HTTP Host %q, got %q", service.HTTPHost, gotHost)
	}
}

func TestExecuteApprovedServiceRequestAppliesExplicitSNIProfile(t *testing.T) {
	var (
		mu      sync.Mutex
		gotSNI  string
		gotHost string
	)
	backend := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		gotHost = r.Host
		mu.Unlock()
		_, _ = fmt.Fprint(w, "explicit-profile-applied")
	}))
	backend.TLS = &tls.Config{GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
		mu.Lock()
		gotSNI = hello.ServerName
		mu.Unlock()
		return nil, nil
	}}
	backend.StartTLS()
	defer backend.Close()
	address := backend.Listener.Addr().(*net.TCPAddr)

	service := approvedTaskService{
		Host:             "legacy.example.test",
		Port:             address.Port,
		Scheme:           "https",
		ConnectAddress:   address.IP.String(),
		HTTPHost:         "legacy-vhost.example.test",
		TLSMode:          "explicit",
		TLSServerName:    "vhost.example.test",
		AllowInsecureTLS: true,
	}
	proxy := startProfileTestProxy(t, service)
	defer proxy.Close()
	ctx := WithRunInfo(context.Background(), RunInfo{NetworkRestricted: true, EgressProxy: proxy.URL()})
	response, err := executeApprovedServiceRequest(ctx, service, approvedServiceRequestInput{Method: "GET", Path: "/"})
	if err != nil {
		t.Fatalf("execute approved service request: %v", err)
	}
	if response.StatusCode != http.StatusOK || response.Body != "explicit-profile-applied" {
		t.Fatalf("response = %+v", response)
	}
	mu.Lock()
	defer mu.Unlock()
	if gotSNI != service.TLSServerName {
		t.Fatalf("expected SNI %q, got %q", service.TLSServerName, gotSNI)
	}
	if gotHost != service.HTTPHost {
		t.Fatalf("expected HTTP Host %q, got %q", service.HTTPHost, gotHost)
	}
}

func TestNormalizeApprovedServiceRequestRejectsHostOverride(t *testing.T) {
	_, _, _, _, err := normalizeApprovedServiceRequest(approvedServiceRequestInput{
		Method: "GET", Path: "/", Headers: map[string]string{"Host": "other.example.test"},
	})
	if err == nil {
		t.Fatal("Host override unexpectedly accepted")
	}
}

func startProfileTestProxy(t *testing.T, service approvedTaskService) *taskEgressProxy {
	t.Helper()
	proxy, err := startTaskEgressProxy(context.Background(), "", func(_ context.Context, host string, port int, scheme string) error {
		if host != service.Host || port != service.Port || scheme != service.Scheme {
			return fmt.Errorf("unexpected target %s:%d/%s", host, port, scheme)
		}
		return nil
	}, nil, map[string]approvedTaskService{
		serviceScopeKey(service.Host, service.Port, service.Scheme): service,
	}, true)
	if err != nil {
		t.Fatalf("start proxy: %v", err)
	}
	return proxy
}

func TestApprovedServiceProfilesAreStable(t *testing.T) {
	intent := []byte(`{
"source":"cyberspace_search","execution_mode":"approved_services","scope_host":"example.test",
"service_hints":[
 {"host":"b.example.test","protocol":"https","port":"443"},
 {"host":"a.example.test","protocol":"http","port":"80"}
]}`)
	profiles := approvedTaskServiceProfiles(&db.Node{Payload: intent})
	if len(profiles) != 2 {
		t.Fatalf("profiles = %+v", profiles)
	}
	if profiles[0].Host != "a.example.test" || profiles[0].Port != 80 || profiles[0].Scheme != "http" {
		t.Fatalf("first profile = %+v", profiles[0])
	}
	if profiles[1].Host != "b.example.test" || profiles[1].Port != 443 || profiles[1].Scheme != "https" {
		t.Fatalf("second profile = %+v", profiles[1])
	}
}
