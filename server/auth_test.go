package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// GetSetting 对"键不存在"和"读取出错"的返回值只差一个 error：两种情况 value 都是
// 空串。密码相关的 handler 一旦把 error 当成"还没设置密码"，就会在数据库抖动期间
// 敞开初始化入口——authInit 会放行一个未认证请求去覆盖已有的管理员密码，
// authStatus 则会把前端直接送到 /setup 去照着做这件事。
//
// 这两个测试把 handler 的连接池关掉来制造读取失败，断言两处都 fail closed。
func TestAuthStatusFailsClosedWhenDataSourceUnavailable(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	defer m.Close()
	// 关掉池子，让后续 GetSetting 返回 error 而不是 sql.ErrNoRows。
	if err := m.pg.Close(); err != nil {
		t.Fatal(err)
	}

	s := &Server{m: m}
	w := httptest.NewRecorder()
	s.authStatus(w, httptest.NewRequest("GET", "/api/auth/status", nil))

	if w.Code != 503 {
		t.Fatalf("status=%d want 503 (读失败被当成未初始化会把用户送去 /setup 覆盖密码); body=%s", w.Code, w.Body.String())
	}
	var payload struct {
		Initialized *bool `json:"initialized"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &payload); err == nil && payload.Initialized != nil {
		t.Fatalf("读失败时不应回答 initialized，得到 %v", *payload.Initialized)
	}
}

func TestAuthInitFailsClosedWhenDataSourceUnavailable(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	defer m.Close()
	if err := m.pg.Close(); err != nil {
		t.Fatal(err)
	}

	s := &Server{m: m}
	w := httptest.NewRecorder()
	body := strings.NewReader(`{"password":"correct horse battery"}`)
	s.authInit(w, httptest.NewRequest("POST", "/api/auth/init", body))

	if w.Code != 503 {
		t.Fatalf("status=%d want 503 (读失败时放行会让未认证请求覆盖已有密码); body=%s", w.Code, w.Body.String())
	}
	if strings.Contains(w.Body.String(), "token") {
		t.Fatalf("读失败时不应签发 token: %s", w.Body.String())
	}
}

func TestValidatePassword(t *testing.T) {
	for _, tc := range []struct {
		name, pw string
		wantErr  bool
	}{
		{"空", "", true},
		{"七位", "1234567", true},
		{"八位", "12345678", false},
		{"八个汉字按字符数而非字节数计", "密码密码密码密码", false},
		{"三个汉字够 9 字节但只有 3 个字符", "密码强", true},
		{"72 字节", strings.Repeat("a", 72), false},
		{"73 字节超出 bcrypt 上限", strings.Repeat("a", 73), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := validatePassword(tc.pw); (got != "") != tc.wantErr {
				t.Fatalf("validatePassword(%q)=%q, wantErr=%v", tc.pw, got, tc.wantErr)
			}
		})
	}
}

func TestExtractToken(t *testing.T) {
	tests := []struct {
		name          string
		method        string
		path          string
		cookieName    string
		cookie        string
		authorization string
		want          string
	}{
		{name: "GET cookie", method: http.MethodGet, path: "/api/tasks", cookie: "cookie-token", want: "cookie-token"},
		{name: "HEAD cookie", method: http.MethodHead, path: "/api/tasks", cookie: "cookie-token", want: "cookie-token"},
		// Cookie 认证对所有方法生效；CSRF 由 sameOriginRequest 单独拦截。
		{name: "POST cookie", method: http.MethodPost, path: "/api/tasks", cookie: "cookie-token", want: "cookie-token"},
		{name: "query token is never accepted", method: http.MethodGet, path: "/api/logs/stream?token=query-token"},
		{name: "POST query token is never accepted", method: http.MethodPost, path: "/api/logs/stream?token=query-token"},
		{name: "port-scoped legacy cookie is ignored", method: http.MethodGet, path: "/api/tasks", cookieName: "disposition_token_p8787", cookie: "stale-token"},
		{name: "bearer wins over cookie", method: http.MethodPost, path: "/api/tasks", cookie: "cookie-token", authorization: "Bearer header-token", want: "header-token"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest(tc.method, tc.path, nil)
			if tc.cookie != "" {
				cookieName := tc.cookieName
				if cookieName == "" {
					cookieName = authTokenCookieName
				}
				r.AddCookie(&http.Cookie{Name: cookieName, Value: tc.cookie})
			}
			if tc.authorization != "" {
				r.Header.Set("Authorization", tc.authorization)
			}
			if got := extractToken(r); got != tc.want {
				t.Fatalf("extractToken()=%q, want %q", got, tc.want)
			}
		})
	}
}

func TestSameOriginRequest(t *testing.T) {
	tests := []struct {
		name   string
		host   string
		origin string
		site   string
		xfh    string
		bearer bool
		want   bool
	}{
		{name: "同源 POST", host: "app.example.com", origin: "https://app.example.com", want: true},
		{name: "无 Origin（非浏览器客户端）", host: "app.example.com", want: true},
		{name: "跨站 Origin", host: "app.example.com", origin: "https://evil.example", want: false},
		{name: "跨站 Sec-Fetch-Site", host: "app.example.com", origin: "https://app.example.com", site: "cross-site", want: false},
		{name: "same-site 但跨源也拒绝", host: "app.example.com", origin: "https://api.app.example.com", site: "same-site", want: false},
		{name: "Bearer 客户端跳过 Origin 校验", host: "app.example.com", origin: "https://evil.example", bearer: true, want: true},
		{name: "Next dev 反代改写 Host 后仍是本机", host: "127.0.0.1:8787", origin: "http://localhost:3000", want: true},
		{name: "反向代理用 X-Forwarded-Host 还原访问站点", host: "127.0.0.1:8787", origin: "https://app.example.com", xfh: "app.example.com", want: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodPost, "/api/tasks", nil)
			r.Host = tc.host
			if tc.origin != "" {
				r.Header.Set("Origin", tc.origin)
			}
			if tc.site != "" {
				r.Header.Set("Sec-Fetch-Site", tc.site)
			}
			if tc.xfh != "" {
				r.Header.Set("X-Forwarded-Host", tc.xfh)
			}
			if tc.bearer {
				r.Header.Set("Authorization", "Bearer header-token")
			}
			if got := sameOriginRequest(r); got != tc.want {
				t.Fatalf("sameOriginRequest()=%v, want %v", got, tc.want)
			}
		})
	}
}

func TestInitAllowedRequiresSetupTokenForRemoteCallers(t *testing.T) {
	dataDir := t.TempDir()
	s := &Server{dataDir: dataDir}

	local := httptest.NewRequest(http.MethodPost, "/api/auth/init", nil)
	local.RemoteAddr = "127.0.0.1:54321"
	if ok, msg := s.initAllowed(local); !ok {
		t.Fatalf("回环请求应免令牌，却被拒绝: %s", msg)
	}

	// 反向代理会让 RemoteAddr 变成代理地址；只要出现转发头就必须走令牌校验，
	// 否则同机 nginx 后面的实例等于没有保护。
	proxied := httptest.NewRequest(http.MethodPost, "/api/auth/init", nil)
	proxied.RemoteAddr = "127.0.0.1:54321"
	proxied.Header.Set("X-Forwarded-For", "203.0.113.9")
	if ok, msg := s.initAllowed(proxied); ok || msg == "" {
		t.Fatalf("带转发头的请求不应因回环而免令牌，got ok=%v msg=%q", ok, msg)
	}

	remote := func(header string) *http.Request {
		r := httptest.NewRequest(http.MethodPost, "/api/auth/init", nil)
		r.RemoteAddr = "203.0.113.9:5555"
		if header != "" {
			r.Header.Set("X-Setup-Token", header)
		}
		return r
	}

	if ok, msg := s.initAllowed(remote("")); ok || msg == "" {
		t.Fatalf("远程无令牌应被拒绝并说明原因，got ok=%v msg=%q", ok, msg)
	}

	raw, err := os.ReadFile(filepath.Join(dataDir, setupTokenFilename))
	if err != nil {
		t.Fatalf("首次远程调用应生成初始化令牌文件: %v", err)
	}
	token := strings.TrimSpace(string(raw))
	if token == "" {
		t.Fatal("初始化令牌不应为空")
	}

	if ok, msg := s.initAllowed(remote("wrong-token")); ok {
		t.Fatalf("错误令牌不应放行: %s", msg)
	}
	if ok, msg := s.initAllowed(remote(token)); !ok {
		t.Fatalf("正确令牌应放行: %s", msg)
	}

	s.removeSetupToken()
	if _, err := os.Stat(filepath.Join(dataDir, setupTokenFilename)); !os.IsNotExist(err) {
		t.Fatalf("初始化完成后令牌文件应被删除, err=%v", err)
	}
}

func TestRotateJWTKeyInvalidatesPreviouslySignedTokens(t *testing.T) {
	path := filepath.Join(t.TempDir(), jwtKeyFilename)
	oldKey := []byte(strings.Repeat("old-key-", 4))
	if err := os.WriteFile(path, oldKey, 0o600); err != nil {
		t.Fatal(err)
	}
	oldToken, err := signJWT(oldKey)
	if err != nil {
		t.Fatal(err)
	}

	s := &Server{jwtKeyPath: path, jwtKey: oldKey}
	if err := s.rotateJWTKey(); err != nil {
		t.Fatal(err)
	}
	newKey := s.jwtKeySnapshot()
	if string(newKey) == string(oldKey) {
		t.Fatal("JWT key did not change")
	}
	if verifyJWT(oldToken, newKey) {
		t.Fatal("token signed by the previous key remained valid")
	}

	persisted, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(persisted) != string(newKey) {
		t.Fatal("rotated JWT key was not persisted")
	}
	newToken, err := signJWT(newKey)
	if err != nil {
		t.Fatal(err)
	}
	if !verifyJWT(newToken, persisted) {
		t.Fatal("token signed by the rotated key is invalid")
	}
}

// 登录限速：没有它，攻击者可以无限次调用 /api/auth/login 让服务端做 bcrypt。
func TestLoginThrottleLocksAfterRepeatedFailures(t *testing.T) {
	s := &Server{}
	const ip = "203.0.113.7"

	if wait := s.loginRetryAfter(ip); wait != 0 {
		t.Fatalf("未失败过时应放行，got %v", wait)
	}
	for i := 0; i < loginMaxFailures; i++ {
		s.recordLoginFailure(ip)
	}
	if wait := s.loginRetryAfter(ip); wait <= 0 {
		t.Fatal("连续失败达到阈值后应被锁定")
	}
	if wait := s.loginRetryAfter("198.51.100.1"); wait != 0 {
		t.Fatalf("其他来源 IP 不应被牵连，got %v", wait)
	}

	s.clearLoginFailures(ip)
	if wait := s.loginRetryAfter(ip); wait != 0 {
		t.Fatalf("登录成功后应清空失败记录，got %v", wait)
	}
}

func TestLoginThrottleEscalatesAndExpires(t *testing.T) {
	s := &Server{}
	const ip = "203.0.113.8"
	for i := 0; i < loginMaxFailures+2; i++ {
		s.recordLoginFailure(ip)
	}
	s.loginMu.Lock()
	locked := time.Until(s.loginFails[ip].lockedTo)
	s.loginMu.Unlock()
	if locked <= loginLockBase {
		t.Fatalf("继续失败应延长锁定，got %v", locked)
	}

	// 直接把锁定时间挪到过去，验证到期后自动放行（不真的等几分钟）。
	s.loginMu.Lock()
	s.loginFails[ip].lockedTo = time.Now().Add(-time.Second)
	s.loginMu.Unlock()
	if wait := s.loginRetryAfter(ip); wait != 0 {
		t.Fatalf("锁定到期后应放行，got %v", wait)
	}
}

func TestRecoverPanicsReturnsJSONError(t *testing.T) {
	s := &Server{}
	h := s.recoverPanics(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		panic("boom")
	}))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/tasks", nil))
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("panic 应转成 500，got %d", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "服务器内部错误") {
		t.Fatalf("响应体应带可读错误，got %q", rec.Body.String())
	}
}

func TestRecoverPanicsKeepsAlreadyWrittenResponse(t *testing.T) {
	s := &Server{}
	h := s.recoverPanics(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("partial"))
		panic("late boom")
	}))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/logs/stream", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("已开始写响应时不应再改状态码，got %d", rec.Code)
	}
	if rec.Body.String() != "partial" {
		t.Fatalf("已写内容不应被追加错误 JSON，got %q", rec.Body.String())
	}
}

func TestSecurityHeaders(t *testing.T) {
	rec := httptest.NewRecorder()
	securityHeaders(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	for header, want := range map[string]string{
		"X-Content-Type-Options": "nosniff",
		"X-Frame-Options":        "DENY",
		"Referrer-Policy":        "no-referrer",
	} {
		if got := rec.Header().Get(header); got != want {
			t.Fatalf("%s = %q, want %q", header, got, want)
		}
	}
}
