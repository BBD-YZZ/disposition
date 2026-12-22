package agent

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	actool "github.com/Autumn-27/norma/tool"
)

const (
	maxApprovedServiceRequestBody = 64 << 10
	maxApprovedServiceResponse    = 128 << 10
)

type approvedServiceRequestInput struct {
	Profile        int               `json:"profile"`
	Method         string            `json:"method"`
	Path           string            `json:"path"`
	Headers        map[string]string `json:"headers"`
	Body           string            `json:"body"`
	TimeoutSeconds int               `json:"timeout_seconds"`
}

type approvedServiceResponse struct {
	StatusCode  int         `json:"status_code"`
	Status      string      `json:"status"`
	Headers     http.Header `json:"headers"`
	Body        string      `json:"body"`
	BodyCut     bool        `json:"body_cut"`
	Profile     int         `json:"profile"`
	Target      string      `json:"target"`
	RequestHost string      `json:"request_host"`
}

// approvedServiceRequest is the one profile-aware transport the worker can use
// when an operator approved only individual services. It owns connection and
// virtual-host selection so an unusual certificate or SNI setting is not merely
// written into an intent for the model to remember.
func (t *ToolSet) approvedServiceRequest() actool.CoreTool {
	return writeTool("request_approved_service",
		"对已批准服务按其连接画像发起 HTTP(S) 请求。画像会实际控制连接地址、HTTP Host、SNI 和证书校验；profile 从 1 开始。仅用于当前已批准服务，不能指定新目标。",
		obj(map[string]any{
			"profile":         intp("已批准服务画像编号，从 1 开始"),
			"method":          str("HTTP 方法，如 GET、POST、OPTIONS"),
			"path":            str("以 / 开头的请求路径，可含 query string"),
			"headers":         map[string]any{"type": "object", "additionalProperties": map[string]any{"type": "string"}, "description": "可选请求头；Host 由服务画像固定"},
			"body":            str("可选请求体，最多 64 KiB"),
			"timeout_seconds": intp("可选超时秒数，1-120，默认 20"),
		}, "profile", "method", "path"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var input approvedServiceRequestInput
			if err := json.Unmarshal(in, &input); err != nil {
				return actool.Errorf("请求参数无效：" + err.Error()), nil
			}
			if input.Profile < 1 || input.Profile > len(t.approvedServices) {
				return actool.Errorf("profile 必须对应当前意图中的已批准服务画像"), nil
			}
			response, err := executeApprovedServiceRequest(ctx, t.approvedServices[input.Profile-1], input)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			response.Profile = input.Profile
			return jsonResult(response)
		})
}

func renderApprovedServiceProfiles(services []approvedTaskService) string {
	if len(services) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString("\n\n【已批准服务连接画像】本意图仅可测试下列精确服务。Web 基线和后续按画像发起的请求必须调用 request_approved_service；不要手工改写 Host、SNI、连接地址或绕过任务代理。\n")
	for i, service := range services {
		fmt.Fprintf(&b, "%d. %s://%s:%d", i+1, service.Scheme, service.Host, service.Port)
		if service.ConnectAddress != "" {
			fmt.Fprintf(&b, "；连接地址=%s", service.ConnectAddress)
		}
		if service.HTTPHost != "" {
			fmt.Fprintf(&b, "；HTTP Host=%s", service.HTTPHost)
		}
		if service.TLSMode == "explicit" {
			fmt.Fprintf(&b, "；SNI=%s", service.TLSServerName)
		} else if service.TLSMode == "none" {
			b.WriteString("；不发送 SNI")
		}
		if service.AllowInsecureTLS {
			b.WriteString("；允许证书校验例外")
		}
		b.WriteByte('\n')
	}
	return b.String()
}

func executeApprovedServiceRequest(parent context.Context, service approvedTaskService, input approvedServiceRequestInput) (approvedServiceResponse, error) {
	if service.Host == "" || service.Port < 1 || (service.Scheme != "http" && service.Scheme != "https") {
		return approvedServiceResponse{}, fmt.Errorf("已批准服务画像不完整")
	}
	method, path, headers, timeout, err := normalizeApprovedServiceRequest(input)
	if err != nil {
		return approvedServiceResponse{}, err
	}
	if service.Scheme == "https" && service.TLSMode == "explicit" && service.TLSServerName != service.Host && service.ConnectAddress == "" {
		return approvedServiceResponse{}, fmt.Errorf("显式 SNI 画像必须同时指定连接地址，才能保持连接目标可验证")
	}
	run := RunInfoFrom(parent)
	if !run.NetworkRestricted || run.EgressProxy == "" {
		return approvedServiceResponse{}, fmt.Errorf("已批准服务请求只能在受任务网络出口约束的红队专项中执行")
	}
	proxyURL, err := url.Parse(run.EgressProxy)
	if err != nil || proxyURL.Scheme != "http" || proxyURL.Host == "" {
		return approvedServiceResponse{}, fmt.Errorf("任务网络出口不是可用的 HTTP 代理")
	}
	ctx, cancel := context.WithTimeout(parent, timeout)
	defer cancel()
	conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", proxyURL.Host)
	if err != nil {
		return approvedServiceResponse{}, fmt.Errorf("连接任务网络出口失败：%w", err)
	}
	defer conn.Close()

	targetURL, err := url.Parse(service.Scheme + "://" + net.JoinHostPort(service.Host, strconv.Itoa(service.Port)) + path)
	if err != nil {
		return approvedServiceResponse{}, fmt.Errorf("构建服务请求失败：%w", err)
	}
	request, err := http.NewRequestWithContext(ctx, method, targetURL.String(), strings.NewReader(input.Body))
	if err != nil {
		return approvedServiceResponse{}, fmt.Errorf("构建服务请求失败：%w", err)
	}
	request.Header = headers
	request.Host = service.Host
	if service.HTTPHost != "" {
		request.Host = service.HTTPHost
	}

	var response *http.Response
	if service.Scheme == "https" {
		response, err = writeApprovedServiceTLSRequest(ctx, conn, request, service, run.EgressCACert)
	} else {
		response, err = writeApprovedServiceHTTPProxyRequest(conn, request)
	}
	if err != nil {
		return approvedServiceResponse{}, err
	}
	defer response.Body.Close()
	body, cut, err := readApprovedServiceResponse(response.Body)
	if err != nil {
		return approvedServiceResponse{}, fmt.Errorf("读取服务响应失败：%w", err)
	}
	return approvedServiceResponse{
		StatusCode:  response.StatusCode,
		Status:      response.Status,
		Headers:     response.Header,
		Body:        body,
		BodyCut:     cut,
		Target:      targetURL.String(),
		RequestHost: request.Host,
	}, nil
}

func normalizeApprovedServiceRequest(input approvedServiceRequestInput) (string, string, http.Header, time.Duration, error) {
	method := strings.ToUpper(strings.TrimSpace(input.Method))
	if method == "" || len(method) > 32 {
		return "", "", nil, 0, fmt.Errorf("HTTP method 无效")
	}
	for _, r := range method {
		if r <= ' ' || r >= 127 || strings.ContainsRune("()<>@,;:\\<>/[]?={} ", r) {
			return "", "", nil, 0, fmt.Errorf("HTTP method 无效")
		}
	}
	path := strings.TrimSpace(input.Path)
	if path == "" {
		path = "/"
	}
	if !strings.HasPrefix(path, "/") || strings.HasPrefix(path, "//") || strings.ContainsAny(path, "\r\n") {
		return "", "", nil, 0, fmt.Errorf("path 必须是以单个 / 开头的相对路径")
	}
	if len(input.Body) > maxApprovedServiceRequestBody {
		return "", "", nil, 0, fmt.Errorf("请求体超过 64 KiB 限制")
	}
	headers := make(http.Header, len(input.Headers))
	for name, value := range input.Headers {
		name = strings.TrimSpace(name)
		if name == "" || strings.EqualFold(name, "Host") || strings.ContainsAny(name, "\r\n:") || strings.ContainsAny(value, "\r\n") {
			return "", "", nil, 0, fmt.Errorf("请求头 %q 无效或不允许覆盖 Host", name)
		}
		headers.Set(name, value)
	}
	seconds := input.TimeoutSeconds
	if seconds == 0 {
		seconds = 20
	}
	if seconds < 1 || seconds > 120 {
		return "", "", nil, 0, fmt.Errorf("timeout_seconds 必须在 1 到 120 之间")
	}
	return method, path, headers, time.Duration(seconds) * time.Second, nil
}

func writeApprovedServiceHTTPProxyRequest(conn net.Conn, request *http.Request) (*http.Response, error) {
	if err := request.WriteProxy(conn); err != nil {
		return nil, fmt.Errorf("通过任务网络出口发送 HTTP 请求失败：%w", err)
	}
	response, err := http.ReadResponse(bufio.NewReader(conn), request)
	if err != nil {
		return nil, fmt.Errorf("读取 HTTP 服务响应失败：%w", err)
	}
	return response, nil
}

func writeApprovedServiceTLSRequest(ctx context.Context, conn net.Conn, request *http.Request, service approvedTaskService, caCert string) (*http.Response, error) {
	connectHost := service.Host
	serverName := service.Host
	if service.TLSMode == "none" {
		serverName = ""
	}
	if service.TLSMode == "explicit" {
		connectHost = service.TLSServerName
		serverName = service.TLSServerName
	}
	authority := net.JoinHostPort(connectHost, strconv.Itoa(service.Port))
	if _, err := io.WriteString(conn, "CONNECT "+authority+" HTTP/1.1\r\nHost: "+authority+"\r\n\r\n"); err != nil {
		return nil, fmt.Errorf("通过任务网络出口建立 HTTPS 隧道失败：%w", err)
	}
	reader := bufio.NewReader(conn)
	connectResponse, err := http.ReadResponse(reader, &http.Request{Method: http.MethodConnect})
	if err != nil {
		return nil, fmt.Errorf("读取 HTTPS 隧道响应失败：%w", err)
	}
	if connectResponse.StatusCode != http.StatusOK {
		body, _, _ := readApprovedServiceResponse(connectResponse.Body)
		_ = connectResponse.Body.Close()
		return nil, fmt.Errorf("任务网络出口拒绝 HTTPS 隧道：%s %s", connectResponse.Status, strings.TrimSpace(body))
	}
	_ = connectResponse.Body.Close()
	config, err := approvedServiceTLSConfig(service, caCert, serverName)
	if err != nil {
		return nil, err
	}
	tlsConn := tls.Client(&bufferedConn{Conn: conn, reader: reader}, config)
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		return nil, fmt.Errorf("与已批准服务建立 TLS 连接失败：%w", err)
	}
	if err := request.Write(tlsConn); err != nil {
		_ = tlsConn.Close()
		return nil, fmt.Errorf("发送 HTTPS 服务请求失败：%w", err)
	}
	response, err := http.ReadResponse(bufio.NewReader(tlsConn), request)
	if err != nil {
		_ = tlsConn.Close()
		return nil, fmt.Errorf("读取 HTTPS 服务响应失败：%w", err)
	}
	return response, nil
}

func approvedServiceTLSConfig(service approvedTaskService, caCert, serverName string) (*tls.Config, error) {
	config := &tls.Config{ServerName: serverName, InsecureSkipVerify: service.AllowInsecureTLS} //nolint:gosec // 仅限经过人工批准的画像显式允许。
	if config.InsecureSkipVerify || caCert == "" {
		return config, nil
	}
	pem, err := os.ReadFile(caCert)
	if err != nil {
		return nil, fmt.Errorf("读取任务代理 CA 证书失败：%w", err)
	}
	pool, err := x509.SystemCertPool()
	if err != nil || pool == nil {
		pool = x509.NewCertPool()
	}
	if !pool.AppendCertsFromPEM(pem) {
		return nil, fmt.Errorf("任务代理 CA 证书无效")
	}
	config.RootCAs = pool
	return config, nil
}

func readApprovedServiceResponse(body io.Reader) (string, bool, error) {
	data, err := io.ReadAll(io.LimitReader(body, maxApprovedServiceResponse+1))
	if err != nil {
		return "", false, err
	}
	if len(data) > maxApprovedServiceResponse {
		return string(data[:maxApprovedServiceResponse]), true, nil
	}
	return string(data), false, nil
}
