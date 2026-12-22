package agent

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/BBD-YZZ/disposition/db"
)

const (
	maxTaskEgressDenialRecords = 100
	wafNoiseRequestInterval    = time.Second
)

type taskEgressProxy struct {
	listener           net.Listener
	server             *http.Server
	transport          *http.Transport
	upstream           *url.URL
	serviceEndpoints   map[string]approvedTaskService
	restrictServices   bool
	allow              func(context.Context, string, int, string) error
	onDenied           func(context.Context, string, int, string, error) error
	cancel             context.CancelFunc
	closeOnce          sync.Once
	closeErr           error
	mu                 sync.Mutex
	tunnels            map[net.Conn]struct{}
	denied             map[string]struct{}
	denialLimitReached bool
	wafNoiseMu         sync.Mutex
	wafNoiseEnabled    bool
	wafNoiseGate       chan struct{}
	wafNoiseNext       time.Time
	wafNoiseNow        func() time.Time
	wafNoiseWait       func(context.Context, time.Duration) error
}

// approvedTaskService binds one manually approved service to its optional
// connection identity. The execution gate only enforces transport facts it can
// observe; TLS/HTTP profile values remain available to the Worker for legacy
// endpoints that do not support conventional virtual-host negotiation.
type approvedTaskService struct {
	Host             string
	Port             int
	Scheme           string
	ConnectAddress   string
	HTTPHost         string
	TLSMode          string
	TLSServerName    string
	AllowInsecureTLS bool
}

func taskScopedEgressForRun(ctx context.Context, upstream string, assets *db.AssetStore, taskID int64, intent *db.Node) (*taskEgressProxy, bool, error) {
	if taskID <= 0 {
		return nil, false, nil
	}
	if assets == nil {
		return nil, false, errors.New("task asset authorization store is unavailable")
	}
	selected, err := assets.HasTaskCyberspaceSearchSelection(ctx, taskID)
	if err != nil {
		return nil, false, fmt.Errorf("check red-team task selection: %w", err)
	}
	if !selected {
		return nil, false, nil
	}
	authorized, err := assets.HasTaskCyberspaceAuthorization(ctx, taskID)
	if err != nil {
		return nil, false, fmt.Errorf("check confirmed task authorization: %w", err)
	}
	if !authorized {
		return nil, false, errors.New("red-team task has no confirmed authorization scope")
	}
	proxy, err := newTaskScopedEgressProxy(ctx, upstream, assets, taskID, intent)
	if err != nil {
		return nil, false, fmt.Errorf("start task-scoped network gate: %w", err)
	}
	return proxy, true, nil
}

func newTaskScopedEgressProxy(ctx context.Context, upstream string, assets *db.AssetStore, taskID int64, intent *db.Node) (*taskEgressProxy, error) {
	if assets == nil || taskID <= 0 {
		return nil, errors.New("task authorization context is unavailable")
	}
	services, restrictServices := taskServiceAllowlist(intent)
	allow := func(ctx context.Context, host string, port int, scheme string) error {
		connectAddress := ""
		if restrictServices {
			service, ok := services[serviceScopeKey(host, port, scheme)]
			if !ok {
				return errors.New("target service is not in the approved service list")
			}
			connectAddress = service.ConnectAddress
		}
		authorized, reason, err := assets.TaskCyberspaceExecutionTargetMatch(ctx, taskID, host)
		if err != nil {
			return errors.New("task authorization could not be checked")
		}
		if !authorized && connectAddress != "" {
			authorized, reason, err = assets.TaskCyberspaceExecutionTargetMatch(ctx, taskID, connectAddress)
			if err != nil {
				return errors.New("service connection address authorization could not be checked")
			}
		}
		if !authorized {
			return errors.New(reason)
		}
		globalBlock, err := assets.ListAssetInterceptRules()
		if err != nil {
			return errors.New("asset interception rules could not be loaded")
		}
		taskBlock, taskAllow, err := assets.TaskInterceptRulesSplit(taskID)
		if err != nil {
			return errors.New("task interception rules could not be loaded")
		}
		blockRules := append(globalBlock, taskBlock...)
		var domains, ips []string
		if ip := net.ParseIP(host); ip != nil {
			ips = []string{ip.String()}
		} else {
			domains = []string{db.DomainKey(host)}
		}
		serviceURLs := []string{scheme + "://" + net.JoinHostPort(host, strconv.Itoa(port))}
		if connectAddress != "" {
			ips = append(ips, connectAddress)
			serviceURLs = append(serviceURLs, scheme+"://"+net.JoinHostPort(connectAddress, strconv.Itoa(port)))
		}
		if decision := db.EvaluateAssetGate(blockRules, taskAllow, domains, ips, serviceURLs); !decision.Allowed {
			return errors.New(decision.Reason)
		}
		return nil
	}
	onDenied := func(_ context.Context, host string, port int, scheme string, denial error) error {
		host = normalizeServiceHost(host)
		if host == "" || port < 1 || port > 65535 || (scheme != "http" && scheme != "https") {
			return nil
		}
		reason := fmt.Sprintf("测试期间的请求被任务网络出口拦截，需人工复核目标归属、授权范围和服务价值。拦截原因：%s", denial.Error())
		if len([]rune(reason)) > 1000 {
			reason = string([]rune(reason)[:1000])
		}
		writeCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := assets.SaveTaskCyberspaceEgressCandidate(writeCtx, taskID, host, scheme, port, reason); err != nil {
			log.Printf("[task-egress] task %d: 保存被拦截服务候选 %q:%d 失败: %v", taskID, host, port, err)
			return err
		}
		return nil
	}
	return startTaskEgressProxy(ctx, upstream, allow, onDenied, services, restrictServices)
}

func taskServiceAllowlist(intent *db.Node) (map[string]approvedTaskService, bool) {
	if intent == nil {
		return nil, false
	}
	var payload struct {
		Source        string                         `json:"source"`
		ExecutionMode string                         `json:"execution_mode"`
		ScopeHost     string                         `json:"scope_host"`
		ServiceHints  []db.TaskCyberspaceServiceHint `json:"service_hints"`
	}
	if err := json.Unmarshal(intent.Payload, &payload); err != nil {
		return map[string]approvedTaskService{}, true
	}
	if payload.Source != "cyberspace_search" || payload.ExecutionMode != db.TaskCyberspaceExecutionApprovedServices {
		return nil, false
	}
	services := make(map[string]approvedTaskService, len(payload.ServiceHints))
	scopeHost := normalizeServiceHost(payload.ScopeHost)
	if len(payload.ServiceHints) == 0 {
		return services, true
	}
	for _, hint := range payload.ServiceHints {
		host := normalizeServiceHost(hint.Host)
		if host == "" {
			host = scopeHost
		}
		port, err := strconv.Atoi(strings.TrimSpace(hint.Port))
		if host == "" || err != nil || port < 1 || port > 65535 {
			return map[string]approvedTaskService{}, true
		}
		service := approvedTaskService{
			Host:             host,
			Port:             port,
			HTTPHost:         normalizeServiceHost(hint.HTTPHost),
			TLSMode:          strings.ToLower(strings.TrimSpace(hint.TLSMode)),
			TLSServerName:    normalizeServiceHost(hint.TLSServerName),
			AllowInsecureTLS: hint.AllowInsecureTLS,
		}
		if service.TLSMode == "" {
			service.TLSMode = "auto"
		}
		if service.TLSMode != "auto" && service.TLSMode != "none" && service.TLSMode != "explicit" {
			return map[string]approvedTaskService{}, true
		}
		if service.TLSMode == "explicit" && service.TLSServerName == "" {
			return map[string]approvedTaskService{}, true
		}
		if service.TLSMode != "explicit" {
			service.TLSServerName = ""
		}
		if strings.TrimSpace(hint.ConnectAddress) != "" {
			ip := net.ParseIP(strings.TrimSpace(hint.ConnectAddress))
			if ip == nil {
				return map[string]approvedTaskService{}, true
			}
			service.ConnectAddress = ip.String()
		}
		protocol := strings.ToLower(strings.TrimSpace(hint.Protocol))
		if strings.Contains(protocol, "http") {
			if strings.Contains(protocol, "https") {
				service.Scheme = "https"
				if !addTaskServiceEndpoint(services, serviceScopeKey(host, port, "https"), service) {
					return map[string]approvedTaskService{}, true
				}
			}
			if strings.Contains(protocol, "http") && !strings.HasPrefix(protocol, "https") {
				service.Scheme = "http"
				if !addTaskServiceEndpoint(services, serviceScopeKey(host, port, "http"), service) {
					return map[string]approvedTaskService{}, true
				}
			}
			continue
		}
		if protocol != "" {
			continue
		}
		if scheme, ok := cyberspaceHTTPHintScheme(port); ok {
			service.Scheme = scheme
			if !addTaskServiceEndpoint(services, serviceScopeKey(host, port, scheme), service) {
				return map[string]approvedTaskService{}, true
			}
		}
	}
	return services, true
}

func approvedTaskServiceProfiles(intent *db.Node) []approvedTaskService {
	services, restricted := taskServiceAllowlist(intent)
	if !restricted || len(services) == 0 {
		return nil
	}
	profiles := make([]approvedTaskService, 0, len(services))
	for _, service := range services {
		profiles = append(profiles, service)
	}
	sort.Slice(profiles, func(i, j int) bool {
		if profiles[i].Host != profiles[j].Host {
			return profiles[i].Host < profiles[j].Host
		}
		if profiles[i].Port != profiles[j].Port {
			return profiles[i].Port < profiles[j].Port
		}
		return profiles[i].Scheme < profiles[j].Scheme
	})
	return profiles
}

func addTaskServiceEndpoint(services map[string]approvedTaskService, key string, service approvedTaskService) bool {
	if existing, ok := services[key]; ok {
		if existing.ConnectAddress != "" && service.ConnectAddress != "" && existing.ConnectAddress != service.ConnectAddress {
			return false
		}
		if existing.ConnectAddress == "" && service.ConnectAddress != "" {
			existing.ConnectAddress = service.ConnectAddress
		}
		if existing.HTTPHost == "" {
			existing.HTTPHost = service.HTTPHost
		}
		if existing.TLSMode == "auto" && service.TLSMode != "auto" {
			existing.TLSMode = service.TLSMode
			existing.TLSServerName = service.TLSServerName
		}
		existing.AllowInsecureTLS = existing.AllowInsecureTLS || service.AllowInsecureTLS
		services[key] = existing
		return true
	}
	services[key] = service
	return true
}

func cyberspaceHTTPHintScheme(port int) (string, bool) {
	switch port {
	case 443, 8443, 9443:
		return "https", true
	case 80, 3000, 5000, 7001, 8000, 8008, 8080, 8081, 8888, 9000, 9090:
		return "http", true
	default:
		return "", false
	}
}

func normalizeServiceHost(host string) string {
	host = strings.TrimSpace(host)
	if ip := net.ParseIP(host); ip != nil {
		return ip.String()
	}
	return db.DomainKey(host)
}

func serviceScopeKey(host string, port int, scheme string) string {
	return normalizeServiceHost(host) + ":" + strconv.Itoa(port) + "/" + strings.ToLower(scheme)
}

func startTaskEgressProxy(parent context.Context, upstream string, allow func(context.Context, string, int, string) error, onDenied func(context.Context, string, int, string, error) error, serviceEndpoints map[string]approvedTaskService, restrictServices bool) (*taskEgressProxy, error) {
	if allow == nil {
		return nil, errors.New("task egress authorization is unavailable")
	}
	var proxyURL *url.URL
	if upstream != "" {
		parsed, err := url.Parse(upstream)
		if err != nil || parsed.Host == "" || (parsed.Scheme != "http" && parsed.Scheme != "https" && parsed.Scheme != "socks5") {
			return nil, errors.New("task egress upstream proxy is invalid")
		}
		proxyURL = parsed
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, fmt.Errorf("start task egress proxy: %w", err)
	}
	ctx, cancel := context.WithCancel(parent)
	proxy := &taskEgressProxy{
		listener: listener, upstream: proxyURL, serviceEndpoints: serviceEndpoints, restrictServices: restrictServices,
		allow: allow, onDenied: onDenied, cancel: cancel, tunnels: make(map[net.Conn]struct{}), denied: make(map[string]struct{}),
	}
	proxy.transport = &http.Transport{}
	if proxyURL != nil {
		proxy.transport.Proxy = http.ProxyURL(proxyURL)
	}
	proxy.server = &http.Server{
		Handler:           proxy,
		ReadHeaderTimeout: 10 * time.Second,
	}
	go func() {
		if err := proxy.server.Serve(listener); err != nil && !errors.Is(err, http.ErrServerClosed) {
			proxy.closeTunnels()
		}
	}()
	go func() {
		<-ctx.Done()
		_ = proxy.Close()
	}()
	return proxy, nil
}

func (p *taskEgressProxy) URL() string {
	if p == nil || p.listener == nil {
		return ""
	}
	return "http://" + p.listener.Addr().String()
}

func (p *taskEgressProxy) Close() error {
	if p == nil {
		return nil
	}
	p.closeOnce.Do(func() {
		p.cancel()
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		err := p.server.Shutdown(ctx)
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			p.closeErr = fmt.Errorf("stop task egress proxy: %w", err)
			if closeErr := p.server.Close(); closeErr != nil && !errors.Is(closeErr, http.ErrServerClosed) {
				p.closeErr = errors.Join(p.closeErr, fmt.Errorf("force close task egress proxy: %w", closeErr))
			}
		}
		p.closeTunnels()
		p.transport.CloseIdleConnections()
	})
	return p.closeErr
}

func (p *taskEgressProxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodConnect {
		p.serveConnect(w, r)
		return
	}
	if !r.URL.IsAbs() || r.URL.Hostname() == "" || (r.URL.Scheme != "http" && r.URL.Scheme != "https") {
		http.Error(w, "absolute HTTP(S) proxy URL required", http.StatusBadRequest)
		return
	}
	host := r.URL.Hostname()
	port := requestPort(r.URL)
	if err := p.checkAllowed(r.Context(), host, port, r.URL.Scheme); err != nil {
		http.Error(w, "task egress denied: "+err.Error(), http.StatusForbidden)
		return
	}
	requestHost := strings.TrimSpace(r.Host)
	if requestHost != "" {
		var requestPort int
		var authorityErr error
		requestHost, requestPort, authorityErr = splitProxyAuthority(requestHost, port)
		if authorityErr != nil {
			http.Error(w, "invalid HTTP Host authority", http.StatusBadRequest)
			return
		}
		if p.restrictServices {
			service, ok := p.approvedService(host, port, r.URL.Scheme)
			if !ok {
				http.Error(w, "task egress denied: target service is not in the approved service list", http.StatusForbidden)
				return
			}
			expectedHost := host
			if service.HTTPHost != "" {
				expectedHost = service.HTTPHost
			}
			if requestPort != port || requestHost != expectedHost {
				http.Error(w, "task egress denied: HTTP Host does not match the approved service profile", http.StatusForbidden)
				return
			}
		} else if err := p.checkAllowed(r.Context(), requestHost, requestPort, r.URL.Scheme); err != nil {
			http.Error(w, "task egress denied: "+err.Error(), http.StatusForbidden)
			return
		}
	}
	request := r.Clone(r.Context())
	request.RequestURI = ""
	request.Header = r.Header.Clone()
	stripProxyHeaders(request.Header)
	if endpoint := p.approvedEndpoint(host, port, r.URL.Scheme); endpoint != "" {
		request.URL.Host = net.JoinHostPort(endpoint, strconv.Itoa(port))
		request.Host = r.Host
	}
	releaseWAFNoise, err := p.acquireWAFNoise(r.Context())
	if err != nil {
		http.Error(w, "task egress request cancelled", http.StatusRequestTimeout)
		return
	}
	defer releaseWAFNoise()
	response, err := p.transport.RoundTrip(request)
	if err != nil {
		http.Error(w, "upstream request failed", http.StatusBadGateway)
		return
	}
	defer response.Body.Close()
	copyProxyHeaders(w.Header(), response.Header)
	w.WriteHeader(response.StatusCode)
	if _, err := io.Copy(w, response.Body); err != nil {
		return
	}
}

func (p *taskEgressProxy) serveConnect(w http.ResponseWriter, r *http.Request) {
	host, port, err := splitProxyAuthority(r.Host, 443)
	if err != nil {
		http.Error(w, "invalid CONNECT authority", http.StatusBadRequest)
		return
	}
	hijacker, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "HTTP hijacking is unavailable", http.StatusInternalServerError)
		return
	}
	client, buffered, err := hijacker.Hijack()
	if err != nil {
		return
	}
	p.track(client)
	var upstream net.Conn
	defer func() {
		p.untrack(client)
		_ = client.Close()
		if upstream != nil {
			p.untrack(upstream)
			_ = upstream.Close()
		}
	}()
	if _, err := buffered.WriteString("HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		return
	}
	if err := buffered.Flush(); err != nil {
		return
	}
	if err := client.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		return
	}
	clientHello, serverName, encryptedClientHello, err := readTLSClientHello(buffered)
	if err != nil {
		return
	}
	serverName = observableTLSServerName(serverName, encryptedClientHello)
	connectHost := normalizeServiceHost(host)
	serviceHost := connectHost
	var approved approvedTaskService
	if serverName == "" {
		if p.restrictServices {
			var ok bool
			serviceHost, approved, ok = p.approvedServiceForNoSNI(connectHost, port)
			if !ok || approved.TLSMode == "explicit" {
				_ = p.checkAllowed(r.Context(), connectHost, port, "https")
				return
			}
		}
	} else {
		serverName = normalizeServiceHost(serverName)
		if serverName == "" || net.ParseIP(serverName) != nil {
			return
		}
		serviceHost = serverName
		if p.restrictServices {
			var ok bool
			serviceHost, approved, ok = p.approvedServiceForSNI(connectHost, serverName, port)
			if !ok {
				_ = p.checkAllowed(r.Context(), connectHost, port, "https")
				return
			}
		} else if err := p.checkAllowed(r.Context(), serverName, port, "https"); err != nil {
			return
		}
	}
	if err := client.SetReadDeadline(time.Time{}); err != nil {
		return
	}
	if p.restrictServices {
		if err := p.checkAllowed(r.Context(), serviceHost, port, "https"); err != nil {
			return
		}
		endpoint := approved.ConnectAddress
		if endpoint != "" {
			if connectHost != serviceHost && connectHost != endpoint && !(approved.TLSMode == "explicit" && connectHost == approved.TLSServerName) {
				return
			}
			host = endpoint
		} else if connectHost != serviceHost {
			return
		}
	} else {
		if err := p.checkAllowed(r.Context(), host, port, "https"); err != nil {
			return
		}
		if serverName != "" && serviceHost != connectHost {
			if err := p.checkAllowed(r.Context(), serviceHost, port, "https"); err != nil {
				return
			}
		}
	}
	releaseWAFNoise, err := p.acquireWAFNoise(r.Context())
	if err != nil {
		return
	}
	defer releaseWAFNoise()
	upstream, err = p.dialTunnel(r.Context(), net.JoinHostPort(host, strconv.Itoa(port)))
	if err != nil {
		return
	}
	p.track(upstream)
	if _, err := upstream.Write(clientHello); err != nil {
		return
	}
	finished := make(chan struct{}, 2)
	go func() {
		_, _ = io.Copy(upstream, buffered)
		closeWrite(upstream)
		finished <- struct{}{}
	}()
	go func() {
		_, _ = io.Copy(client, upstream)
		closeWrite(client)
		finished <- struct{}{}
	}()
	<-finished
}

func (p *taskEgressProxy) approvedEndpoint(host string, port int, scheme string) string {
	service, ok := p.approvedService(host, port, scheme)
	if !ok {
		return ""
	}
	return service.ConnectAddress
}

func (p *taskEgressProxy) approvedService(host string, port int, scheme string) (approvedTaskService, bool) {
	if p == nil || !p.restrictServices {
		return approvedTaskService{}, false
	}
	service, ok := p.serviceEndpoints[serviceScopeKey(host, port, scheme)]
	return service, ok
}

func observableTLSServerName(serverName string, encryptedClientHello bool) string {
	// ECH intentionally hides the inner SNI. Treat it as no-SNI so an exact
	// approved CONNECT authority remains usable, while an explicit SNI profile
	// continues to reject it at the service gate.
	if encryptedClientHello {
		return ""
	}
	return serverName
}

func (p *taskEgressProxy) approvedServiceForNoSNI(connectHost string, port int) (string, approvedTaskService, bool) {
	if service, ok := p.approvedService(connectHost, port, "https"); ok {
		return connectHost, service, true
	}
	if p == nil || !p.restrictServices {
		return "", approvedTaskService{}, false
	}
	var matchedHost string
	var matched approvedTaskService
	for key, service := range p.serviceEndpoints {
		if service.ConnectAddress != connectHost || service.TLSMode == "explicit" || !strings.HasSuffix(key, ":"+strconv.Itoa(port)+"/https") {
			continue
		}
		if matchedHost != "" {
			return "", approvedTaskService{}, false
		}
		matchedHost = strings.TrimSuffix(strings.TrimSuffix(key, "/https"), ":"+strconv.Itoa(port))
		matched = service
	}
	return matchedHost, matched, matchedHost != ""
}

func (p *taskEgressProxy) approvedServiceForSNI(connectHost, serverName string, port int) (string, approvedTaskService, bool) {
	if service, ok := p.approvedService(serverName, port, "https"); ok {
		if service.TLSMode != "none" && (service.TLSMode != "explicit" || service.TLSServerName == serverName) {
			return serverName, service, true
		}
	}
	if p == nil || !p.restrictServices {
		return "", approvedTaskService{}, false
	}
	var matchedHost string
	var matched approvedTaskService
	for key, service := range p.serviceEndpoints {
		if service.TLSMode != "explicit" || service.TLSServerName != serverName || !strings.HasSuffix(key, ":"+strconv.Itoa(port)+"/https") {
			continue
		}
		if connectHost != serverName && connectHost != service.ConnectAddress {
			continue
		}
		if matchedHost != "" {
			return "", approvedTaskService{}, false
		}
		matchedHost = strings.TrimSuffix(strings.TrimSuffix(key, "/https"), ":"+strconv.Itoa(port))
		matched = service
	}
	return matchedHost, matched, matchedHost != ""
}

func (p *taskEgressProxy) checkAllowed(ctx context.Context, host string, port int, scheme string) error {
	err := p.allow(ctx, host, port, scheme)
	if err == nil || p.onDenied == nil {
		return err
	}
	host = normalizeServiceHost(host)
	key := serviceScopeKey(host, port, scheme)
	p.mu.Lock()
	if _, exists := p.denied[key]; exists {
		p.mu.Unlock()
		return err
	}
	if len(p.denied) >= maxTaskEgressDenialRecords {
		logLimit := !p.denialLimitReached
		p.denialLimitReached = true
		p.mu.Unlock()
		if logLimit {
			log.Printf("[task-egress] 单次运行已达到 %d 个被拦截服务候选的记录上限，后续目标仍会拦截但不会逐项入候选", maxTaskEgressDenialRecords)
		}
		return err
	}
	p.denied[key] = struct{}{}
	p.mu.Unlock()
	if saveErr := p.onDenied(ctx, host, port, scheme, err); saveErr != nil {
		p.mu.Lock()
		delete(p.denied, key)
		p.mu.Unlock()
	}
	return err
}

// EnableWAFNoiseReduction serializes HTTP requests and CONNECT tunnels for this
// Work after a WAF fingerprint is observed. It deliberately leaves routing and
// DNS unchanged.
func (p *taskEgressProxy) EnableWAFNoiseReduction() {
	if p == nil {
		return
	}
	p.wafNoiseMu.Lock()
	p.wafNoiseEnabled = true
	if p.wafNoiseGate == nil {
		p.wafNoiseGate = make(chan struct{}, 1)
	}
	p.wafNoiseNext = time.Time{}
	p.wafNoiseMu.Unlock()
}

func (p *taskEgressProxy) acquireWAFNoise(ctx context.Context) (func(), error) {
	if p == nil {
		return func() {}, nil
	}
	p.wafNoiseMu.Lock()
	if !p.wafNoiseEnabled {
		p.wafNoiseMu.Unlock()
		return func() {}, nil
	}
	if p.wafNoiseGate == nil {
		p.wafNoiseGate = make(chan struct{}, 1)
	}
	gate := p.wafNoiseGate
	p.wafNoiseMu.Unlock()
	select {
	case gate <- struct{}{}:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	if err := p.waitForWAFNoise(ctx); err != nil {
		<-gate
		return nil, err
	}
	return func() { <-gate }, nil
}

func (p *taskEgressProxy) waitForWAFNoise(ctx context.Context) error {
	if p == nil {
		return nil
	}
	p.wafNoiseMu.Lock()
	if !p.wafNoiseEnabled {
		p.wafNoiseMu.Unlock()
		return nil
	}
	now := time.Now()
	if p.wafNoiseNow != nil {
		now = p.wafNoiseNow()
	}
	start := p.wafNoiseNext
	if start.Before(now) {
		start = now
	}
	p.wafNoiseNext = start.Add(wafNoiseRequestInterval)
	p.wafNoiseMu.Unlock()
	if delay := start.Sub(now); delay > 0 {
		if p.wafNoiseWait != nil {
			return p.wafNoiseWait(ctx, delay)
		}
		timer := time.NewTimer(delay)
		defer timer.Stop()
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-timer.C:
		}
	}
	return nil
}

func (p *taskEgressProxy) dialTunnel(ctx context.Context, target string) (net.Conn, error) {
	dialer := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
	if p.upstream == nil {
		conn, err := dialer.DialContext(ctx, "tcp", target)
		if err != nil {
			return nil, err
		}
		return bindConnContext(ctx, conn), nil
	}
	switch p.upstream.Scheme {
	case "http", "https":
		conn, err := dialer.DialContext(ctx, "tcp", proxyAuthority(p.upstream))
		if err != nil {
			return nil, err
		}
		if p.upstream.Scheme == "https" {
			tlsConn := tls.Client(conn, &tls.Config{ServerName: p.upstream.Hostname(), MinVersion: tls.VersionTLS12})
			if err := tlsConn.HandshakeContext(ctx); err != nil {
				_ = conn.Close()
				return nil, err
			}
			conn = tlsConn
		}
		bound := bindConnContext(ctx, conn)
		if deadline, ok := ctx.Deadline(); ok {
			_ = bound.SetDeadline(deadline)
		}
		if err := writeUpstreamConnect(bound, p.upstream, target); err != nil {
			_ = bound.Close()
			return nil, err
		}
		reader := bufio.NewReader(bound)
		response, err := http.ReadResponse(reader, &http.Request{Method: http.MethodConnect})
		if err != nil {
			_ = bound.Close()
			return nil, err
		}
		if response.StatusCode < 200 || response.StatusCode >= 300 {
			_ = response.Body.Close()
			_ = bound.Close()
			return nil, fmt.Errorf("upstream proxy returned %s", response.Status)
		}
		_ = bound.SetDeadline(time.Time{})
		return &bufferedConn{Conn: bound, reader: reader}, nil
	case "socks5":
		conn, err := dialer.DialContext(ctx, "tcp", proxyAuthority(p.upstream))
		if err != nil {
			return nil, err
		}
		bound := bindConnContext(ctx, conn)
		if deadline, ok := ctx.Deadline(); ok {
			_ = bound.SetDeadline(deadline)
		}
		if err := socks5Connect(bound, p.upstream, target); err != nil {
			_ = bound.Close()
			return nil, err
		}
		_ = bound.SetDeadline(time.Time{})
		return bound, nil
	default:
		return nil, errors.New("unsupported upstream proxy scheme")
	}
}

func writeUpstreamConnect(conn net.Conn, proxyURL *url.URL, target string) error {
	if _, err := fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n", target, target); err != nil {
		return err
	}
	if proxyURL.User != nil {
		password, _ := proxyURL.User.Password()
		credential := proxyURL.User.Username() + ":" + password
		if _, err := fmt.Fprintf(conn, "Proxy-Authorization: Basic %s\r\n", base64.StdEncoding.EncodeToString([]byte(credential))); err != nil {
			return err
		}
	}
	_, err := io.WriteString(conn, "Proxy-Connection: Keep-Alive\r\n\r\n")
	return err
}

func socks5Connect(conn net.Conn, proxyURL *url.URL, target string) error {
	methods := []byte{0}
	if proxyURL.User != nil {
		methods = append(methods, 2)
	}
	if _, err := conn.Write(append([]byte{5, byte(len(methods))}, methods...)); err != nil {
		return err
	}
	methodReply := make([]byte, 2)
	if _, err := io.ReadFull(conn, methodReply); err != nil {
		return err
	}
	if methodReply[0] != 5 || methodReply[1] == 0xff {
		return errors.New("SOCKS5 proxy rejected authentication methods")
	}
	if methodReply[1] == 2 {
		if proxyURL.User == nil {
			return errors.New("SOCKS5 proxy requested unavailable credentials")
		}
		password, _ := proxyURL.User.Password()
		userBytes, passBytes := []byte(proxyURL.User.Username()), []byte(password)
		if len(userBytes) > 255 || len(passBytes) > 255 {
			return errors.New("SOCKS5 credentials exceed protocol limits")
		}
		if _, err := conn.Write(append(append([]byte{1, byte(len(userBytes))}, userBytes...), append([]byte{byte(len(passBytes))}, passBytes...)...)); err != nil {
			return err
		}
		authReply := make([]byte, 2)
		if _, err := io.ReadFull(conn, authReply); err != nil {
			return err
		}
		if authReply[1] != 0 {
			return errors.New("SOCKS5 authentication failed")
		}
	} else if methodReply[1] != 0 {
		return errors.New("SOCKS5 proxy selected an unsupported authentication method")
	}
	host, portText, err := net.SplitHostPort(target)
	if err != nil {
		return err
	}
	port, err := strconv.Atoi(portText)
	if err != nil || port < 1 || port > 65535 {
		return errors.New("invalid SOCKS5 target port")
	}
	address := []byte{3}
	if ip := net.ParseIP(host); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			address = append([]byte{1}, ip4...)
		} else {
			address = append([]byte{4}, ip.To16()...)
		}
	} else {
		if len(host) == 0 || len(host) > 255 {
			return errors.New("invalid SOCKS5 target host")
		}
		address = append(address, byte(len(host)))
		address = append(address, []byte(host)...)
	}
	request := append([]byte{5, 1, 0}, address...)
	portBytes := make([]byte, 2)
	binary.BigEndian.PutUint16(portBytes, uint16(port))
	request = append(request, portBytes...)
	if _, err := conn.Write(request); err != nil {
		return err
	}
	header := make([]byte, 4)
	if _, err := io.ReadFull(conn, header); err != nil {
		return err
	}
	if header[0] != 5 || header[1] != 0 {
		return fmt.Errorf("SOCKS5 connect failed with status %d", header[1])
	}
	var addressLength int
	switch header[3] {
	case 1:
		addressLength = net.IPv4len
	case 4:
		addressLength = net.IPv6len
	case 3:
		length := []byte{0}
		if _, err := io.ReadFull(conn, length); err != nil {
			return err
		}
		addressLength = int(length[0])
	default:
		return errors.New("SOCKS5 returned an invalid address type")
	}
	if _, err := io.CopyN(io.Discard, conn, int64(addressLength+2)); err != nil {
		return err
	}
	return nil
}

func splitProxyAuthority(authority string, defaultPort int) (string, int, error) {
	host, portText, err := net.SplitHostPort(authority)
	if err != nil {
		if strings.Contains(err.Error(), "missing port in address") {
			host = strings.Trim(authority, "[]")
			portText = strconv.Itoa(defaultPort)
		} else {
			return "", 0, err
		}
	}
	port, err := strconv.Atoi(portText)
	if err != nil || port < 1 || port > 65535 || strings.TrimSpace(host) == "" {
		return "", 0, errors.New("invalid host or port")
	}
	return strings.TrimSuffix(host, "."), port, nil
}

func requestPort(u *url.URL) int {
	if port := u.Port(); port != "" {
		value, _ := strconv.Atoi(port)
		return value
	}
	if u.Scheme == "https" {
		return 443
	}
	return 80
}

func schemeForPort(port int) string {
	if port == 443 || port == 8443 || port == 9443 {
		return "https"
	}
	return "http"
}

func proxyAuthority(proxyURL *url.URL) string {
	if proxyURL.Port() != "" {
		return proxyURL.Host
	}
	port := "80"
	if proxyURL.Scheme == "https" {
		port = "443"
	} else if proxyURL.Scheme == "socks5" {
		port = "1080"
	}
	return net.JoinHostPort(proxyURL.Hostname(), port)
}

type bufferedConn struct {
	net.Conn
	reader *bufio.Reader
}

func (c *bufferedConn) Read(p []byte) (int, error) { return c.reader.Read(p) }

type contextBoundConn struct {
	net.Conn
	stop func() bool
}

func bindConnContext(ctx context.Context, conn net.Conn) *contextBoundConn {
	bound := &contextBoundConn{Conn: conn}
	bound.stop = context.AfterFunc(ctx, func() { _ = conn.Close() })
	return bound
}

func (c *contextBoundConn) Close() error {
	if c.stop != nil {
		c.stop()
	}
	return c.Conn.Close()
}

func (p *taskEgressProxy) track(conn net.Conn) {
	p.mu.Lock()
	p.tunnels[conn] = struct{}{}
	p.mu.Unlock()
}

func (p *taskEgressProxy) untrack(conn net.Conn) {
	p.mu.Lock()
	delete(p.tunnels, conn)
	p.mu.Unlock()
}

func (p *taskEgressProxy) closeTunnels() {
	p.mu.Lock()
	tunnels := make([]net.Conn, 0, len(p.tunnels))
	for conn := range p.tunnels {
		tunnels = append(tunnels, conn)
	}
	p.tunnels = make(map[net.Conn]struct{})
	p.mu.Unlock()
	for _, conn := range tunnels {
		_ = conn.Close()
	}
}

func closeWrite(conn net.Conn) {
	if writer, ok := conn.(interface{ CloseWrite() error }); ok {
		_ = writer.CloseWrite()
	}
}

func copyProxyHeaders(dst, src http.Header) {
	for key, values := range src {
		for _, value := range values {
			dst.Add(key, value)
		}
	}
	stripProxyHeaders(dst)
}

func stripProxyHeaders(headers http.Header) {
	for _, value := range headers.Values("Connection") {
		for _, token := range strings.Split(value, ",") {
			headers.Del(http.CanonicalHeaderKey(strings.TrimSpace(token)))
		}
	}
	for _, key := range []string{"Connection", "Proxy-Connection", "Proxy-Authenticate", "Proxy-Authorization", "Keep-Alive", "Transfer-Encoding", "Upgrade"} {
		headers.Del(key)
	}
}
