package server

import (
	"crypto/rand"
	"crypto/subtle"
	"fmt"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/golang-jwt/jwt/v5"
	"golang.org/x/crypto/bcrypt"

	"github.com/BBD-YZZ/disposition/db"
)

const (
	jwtKeyFilename = "jwt.key"
	authPassKey    = "auth.password_hash"
	jwtTTL         = 7 * 24 * time.Hour
	keyChars       = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"

	// setupTokenFilename 存放一次性初始化令牌：仅在管理员尚未设置密码时使用。
	// 远程（非回环）请求必须携带它才能调用 /api/auth/init，防止公网实例在
	// "首次启动到设置密码"的窗口内被他人抢注管理员密码。
	setupTokenFilename = "setup.token"
	// sessionCookieName 是无敏感信息的"已登录"标记，仅供前端路由守卫读取；
	// 真正的 JWT 放在 HttpOnly cookie 里，JS 无法读取。
	sessionCookieName = "disposition_session"
	// authTokenCookieName 保存 HttpOnly JWT。cookie 本身不含端口维度，浏览器也会
	// 跨端口复用 host-only cookie，因此不再按 Host 端口生成不同名字。
	authTokenCookieName = "disposition_token"

	// 下限与 setup 页的前端校验一致——校验只放在前端等于没放，直接打 API 就能
	// 绕过。上限是 bcrypt 的硬限制：超过 72 字节 GenerateFromPassword 会返回
	// ErrPasswordTooLong，提前挡掉好过让用户收到一句含义不明的「密码加密失败」。
	minPasswordRunes = 8
	maxPasswordBytes = 72

	// 管理员用户名：默认 disposition，可在设置里改成任意合法账号名。
	// 多账号上线后它只用于从旧版单管理员配置迁移出首个账号。
	authUsernameKey      = "auth.username"
	defaultAdminUsername = "disposition"
	minUsernameRunes     = 3
	maxUsernameRunes     = 32

	// 角色：管理员可管理账号，普通成员只能使用业务功能。
	roleAdmin  = "admin"
	roleMember = "member"
)

// authIdentity 是 JWT 里携带的登录身份。旧版本签发的 token 没有这些声明，
// 解析时会退化成「管理员」，因此升级后既有会话不会被强制登出。
type authIdentity struct {
	UID      int64
	Username string
	Role     string
}

func (id authIdentity) isAdmin() bool {
	return id.Role == "" || id.Role == roleAdmin
}

// 登录限速参数。系统只有一个固定管理员账号，暴力破解是登录接口唯一现实的威胁：
// 没有限速时攻击者可以无成本地反复让服务端做 bcrypt 校验。
const (
	loginMaxFailures = 5                // 窗口内允许的连续失败次数
	loginFailWindow  = 15 * time.Minute // 计数窗口
	loginLockBase    = time.Minute      // 触顶后的首次锁定时长
	loginLockMax     = 30 * time.Minute // 锁定上限（超出次数按倍数增长）
)

// loginFailure 是单个来源 IP 的失败记录。窗口内累计到 loginMaxFailures 次即锁定，
// 锁定时间从 loginLockBase 起按剩余失败次数翻倍，封顶 loginLockMax。
type loginFailure struct {
	failures int
	firstAt  time.Time
	lockedTo time.Time
}

// errDataSourceUnavailable 是密码相关读操作失败时统一的回复。这些 handler 绝不能
// 把"读不到"当成"没有设置"：authInit 曾因此在数据库报错时放行，让未认证请求覆盖
// 掉已有的管理员密码。
const errDataSourceUnavailable = "数据源暂时不可用，请稍后重试"

// validatePassword 返回空串表示通过，否则返回可直接展示给用户的中文原因。
func validatePassword(pw string) string {
	if utf8.RuneCountInString(pw) < minPasswordRunes {
		return fmt.Sprintf("密码长度至少 %d 位", minPasswordRunes)
	}
	if len(pw) > maxPasswordBytes {
		return fmt.Sprintf("密码长度不能超过 %d 字节", maxPasswordBytes)
	}
	return ""
}

// validateUsername 限制账号名可用字符，避免出现难以在登录页输入的名字。
func validateUsername(name string) string {
	n := utf8.RuneCountInString(name)
	if n < minUsernameRunes {
		return fmt.Sprintf("用户名长度至少 %d 位", minUsernameRunes)
	}
	if n > maxUsernameRunes {
		return fmt.Sprintf("用户名长度不能超过 %d 位", maxUsernameRunes)
	}
	for _, r := range name {
		ok := r == '_' || r == '-' || r == '.' ||
			(r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9')
		if !ok {
			return "用户名只能包含字母、数字、下划线、中划线和点"
		}
	}
	return ""
}

// adminUsername 返回当前管理员用户名；未设置或读取失败时回落默认值。
func (s *Server) adminUsername(pg *db.DB) (string, error) {
	name, ok, err := pg.GetSetting(authUsernameKey)
	if err != nil {
		return "", err
	}
	name = strings.TrimSpace(name)
	if !ok || name == "" {
		return defaultAdminUsername, nil
	}
	return name, nil
}

// loadOrCreateJWTKey reads the 32-byte signing key from keyDir/jwt.key. keyDir is
// the project base dir (next to the executable), NOT the browsable workspace root
// (dataDir) — the signing key must never be listable/downloadable via the file
// manager. Legacy installs kept it at dataDir/jwt.key; if present there and not yet
// at the new location, it is migrated (key preserved, so sessions stay valid) and
// the old file removed so it disappears from the workspace. On first run a random
// key is generated and persisted.
func loadOrCreateJWTKey(keyDir, dataDir string) ([]byte, error) {
	path := filepath.Join(keyDir, jwtKeyFilename)
	// one-time migration out of the old in-workspace location.
	if legacy := filepath.Join(dataDir, jwtKeyFilename); legacy != path {
		if _, err := os.Stat(path); os.IsNotExist(err) {
			if data, rerr := os.ReadFile(legacy); rerr == nil {
				if werr := os.WriteFile(path, data, 0o600); werr == nil {
					_ = os.Remove(legacy)
					log.Printf("[auth] JWT key 已从 %s 迁移到 %s（移出可浏览工作区）", legacy, path)
				}
			}
		}
	}
	if data, err := os.ReadFile(path); err == nil && len(strings.TrimSpace(string(data))) >= 32 {
		return []byte(strings.TrimSpace(string(data))), nil
	}
	buf, err := newJWTKey()
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(path, buf, 0600); err != nil {
		return nil, fmt.Errorf("write jwt key: %w", err)
	}
	log.Printf("[auth] 新 JWT key 已写入 %s", path)
	return buf, nil
}

func newJWTKey() ([]byte, error) {
	buf := make([]byte, 32)
	for i := range buf {
		n, err := rand.Int(rand.Reader, big.NewInt(int64(len(keyChars))))
		if err != nil {
			return nil, fmt.Errorf("generate jwt key: %w", err)
		}
		buf[i] = keyChars[n.Int64()]
	}
	return buf, nil
}

func persistJWTKey(path string, key []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".jwt-key-*")
	if err != nil {
		return fmt.Errorf("create temporary jwt key: %w", err)
	}
	tmpPath := tmp.Name()
	closed := false
	defer func() {
		if !closed {
			if err := tmp.Close(); err != nil {
				log.Printf("[auth] 临时 JWT key 关闭失败: %v", err)
			}
		}
		if err := os.Remove(tmpPath); err != nil && !os.IsNotExist(err) {
			log.Printf("[auth] 临时 JWT key 清理失败: %v", err)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		return fmt.Errorf("set temporary jwt key permissions: %w", err)
	}
	if _, err := tmp.Write(key); err != nil {
		return fmt.Errorf("write temporary jwt key: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		return fmt.Errorf("sync temporary jwt key: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temporary jwt key: %w", err)
	}
	closed = true
	if err := os.Rename(tmpPath, path); err != nil {
		return fmt.Errorf("replace jwt key: %w", err)
	}
	return nil
}

func (s *Server) jwtKeySnapshot() []byte {
	s.jwtKeyMu.RLock()
	defer s.jwtKeyMu.RUnlock()
	return s.jwtKey
}

func (s *Server) rotateJWTKey() error {
	if s.jwtKeyPath == "" {
		return fmt.Errorf("jwt key path is unavailable")
	}
	key, err := newJWTKey()
	if err != nil {
		return err
	}
	s.jwtKeyMu.Lock()
	defer s.jwtKeyMu.Unlock()
	if err := persistJWTKey(s.jwtKeyPath, key); err != nil {
		return err
	}
	s.jwtKey = key
	return nil
}

// signJWT 签发不含身份声明的旧式 token（测试与兼容路径用）。
func signJWT(key []byte) (string, error) {
	return signIdentityJWT(key, authIdentity{})
}

// signIdentityJWT 签发 7 天有效的 HS256 token，身份信息随声明一起下发。
func signIdentityJWT(key []byte, id authIdentity) (string, error) {
	claims := jwt.MapClaims{
		"sub": id.Username,
		"exp": time.Now().Add(jwtTTL).Unix(),
		"iat": time.Now().Unix(),
	}
	if id.UID != 0 {
		claims["uid"] = id.UID
	}
	if id.Role != "" {
		claims["role"] = id.Role
	}
	return jwt.NewWithClaims(jwt.SigningMethodHS256, claims).SignedString(key)
}

// parseJWT 解析并校验 token，返回携带的登录身份。
func parseJWT(tokenStr string, key []byte) (authIdentity, bool) {
	t, err := jwt.Parse(tokenStr, func(t *jwt.Token) (any, error) {
		if _, ok := t.Method.(*jwt.SigningMethodHMAC); !ok {
			return nil, fmt.Errorf("unexpected signing method")
		}
		return key, nil
	})
	if err != nil || !t.Valid {
		return authIdentity{}, false
	}
	claims, ok := t.Claims.(jwt.MapClaims)
	if !ok {
		return authIdentity{}, false
	}
	id := authIdentity{Role: roleAdmin}
	if name, ok := claims["sub"].(string); ok {
		id.Username = name
	}
	if role, ok := claims["role"].(string); ok && role != "" {
		id.Role = role
	}
	if uid, ok := claims["uid"].(float64); ok {
		id.UID = int64(uid)
	}
	return id, true
}

// verifyJWT returns true when tokenStr is a valid, non-expired HS256 token.
func verifyJWT(tokenStr string, key []byte) bool {
	_, ok := parseJWT(tokenStr, key)
	return ok
}

// extractToken resolves the caller's JWT. An explicit Authorization header always
// wins (non-browser API clients). Browsers authenticate with the HttpOnly cookie;
// cookie auth is accepted on unsafe methods too, and requireAuth applies a
// same-origin check so that ambient cookies cannot be replayed cross-site (CSRF).
// Tokens are never accepted from the query string, so they cannot leak via logs
// or Referer headers.
func extractToken(r *http.Request) string {
	if h := r.Header.Get("Authorization"); strings.HasPrefix(h, "Bearer ") {
		return strings.TrimPrefix(h, "Bearer ")
	}
	if c, err := r.Cookie(authTokenCookieName); err == nil && c.Value != "" {
		return c.Value
	}
	return ""
}

func isSafeMethod(method string) bool {
	return method == http.MethodGet || method == http.MethodHead || method == http.MethodOptions
}

// sameOriginRequest guards cookie-authenticated unsafe requests against CSRF.
// Explicit Bearer callers are not ambient credentials, so they are exempt.
func sameOriginRequest(r *http.Request) bool {
	if r.Header.Get("Authorization") != "" {
		return true
	}
	if site := r.Header.Get("Sec-Fetch-Site"); site != "" && site != "same-origin" && site != "none" {
		return false
	}
	origin := r.Header.Get("Origin")
	if origin == "" {
		// Non-browser clients have no ambient cookie to abuse.
		return true
	}
	u, err := url.Parse(origin)
	if err != nil || u.Host == "" {
		return false
	}
	// 反向代理常把 Host 改写成内网地址；X-Forwarded-Host 由代理写入，浏览器无法
	// 跨站伪造，用它判断"用户实际访问的站点"。
	host := r.Host
	if xfh := r.Header.Get("X-Forwarded-Host"); xfh != "" {
		host = xfh
	}
	if strings.EqualFold(u.Host, host) {
		return true
	}
	// Next dev 的 /api 反代会改写 Host（前端 localhost:3000 → 后端 127.0.0.1:8787）。
	// 两端都是本机回环时仍视为同源：这只影响开发者自己的机器，公网 Origin 不会命中。
	return isLoopbackHost(u.Hostname()) && isLoopbackHost(hostOnly(host))
}

func cookieSecure(r *http.Request) bool {
	if r.TLS != nil {
		return true
	}
	return strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https")
}

// setAuthCookies stores the JWT in an HttpOnly cookie so page scripts (and any XSS)
// cannot read or exfiltrate it. The companion session marker is intentionally
// readable: it only drives client-side routing, while the API still verifies the
// HttpOnly token.
func setAuthCookies(w http.ResponseWriter, r *http.Request, token string) {
	maxAge := int(jwtTTL.Seconds())
	secure := cookieSecure(r)
	http.SetCookie(w, &http.Cookie{
		Name:     authTokenCookieName,
		Value:    token,
		Path:     "/",
		MaxAge:   maxAge,
		HttpOnly: true,
		Secure:   secure,
		SameSite: http.SameSiteLaxMode,
	})
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    "1",
		Path:     "/",
		MaxAge:   maxAge,
		HttpOnly: false,
		Secure:   secure,
		SameSite: http.SameSiteLaxMode,
	})
}

func clearAuthCookies(w http.ResponseWriter, r *http.Request) {
	secure := cookieSecure(r)
	for _, name := range []string{authTokenCookieName, sessionCookieName} {
		http.SetCookie(w, &http.Cookie{
			Name:     name,
			Value:    "",
			Path:     "/",
			MaxAge:   -1,
			HttpOnly: name != sessionCookieName,
			Secure:   secure,
			SameSite: http.SameSiteLaxMode,
		})
	}
}

func setupTokenPath(dataDir string) string {
	return filepath.Join(dataDir, setupTokenFilename)
}

// ensureSetupToken returns the one-time initialization token, generating it on
// first use. The token is only needed while no admin password exists and is
// removed as soon as initialization succeeds.
func (s *Server) ensureSetupToken() (string, error) {
	path := setupTokenPath(s.dataDir)
	if data, err := os.ReadFile(path); err == nil {
		if tok := strings.TrimSpace(string(data)); tok != "" {
			return tok, nil
		}
	}
	buf := make([]byte, 32)
	for i := range buf {
		n, err := rand.Int(rand.Reader, big.NewInt(int64(len(keyChars))))
		if err != nil {
			return "", fmt.Errorf("generate setup token: %w", err)
		}
		buf[i] = keyChars[n.Int64()]
	}
	tok := string(buf)
	if err := os.WriteFile(path, []byte(tok), 0o600); err != nil {
		return "", fmt.Errorf("write setup token: %w", err)
	}
	log.Printf("[auth] 已生成一次性初始化令牌（%s）。首次设置管理员密码时若从非本机访问，需在页面填入该令牌；初始化成功后文件会被删除", path)
	return tok, nil
}

func (s *Server) removeSetupToken() {
	if err := os.Remove(setupTokenPath(s.dataDir)); err != nil && !os.IsNotExist(err) {
		log.Printf("[auth] 删除初始化令牌失败: %v", err)
	}
}

// initAllowed decides whether /api/auth/init may proceed. Loopback callers are
// trusted (local first-run); everything else must present X-Setup-Token. This
// closes the public "password squatting" window between first boot and setup.
func (s *Server) initAllowed(r *http.Request) (bool, string) {
	// 经过反向代理时 RemoteAddr 是代理自己的地址（可能就在本机），不能据此放行；
	// 只有直连的回环请求才享受免令牌。
	forwarded := r.Header.Get("X-Forwarded-For") != "" || r.Header.Get("Forwarded") != ""
	if !forwarded {
		if host, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
			if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
				return true, ""
			}
		}
	}
	want, err := s.ensureSetupToken()
	if err != nil {
		log.Printf("[auth] 初始化令牌不可用: %v", err)
		return false, "初始化令牌不可用，请检查服务端数据目录"
	}
	got := r.Header.Get("X-Setup-Token")
	if got != "" && subtle.ConstantTimeCompare([]byte(got), []byte(want)) == 1 {
		return true, ""
	}
	return false, "远程初始化需要初始化令牌：请查看服务端日志，或读取数据目录下的 setup.token"
}

// isLoopbackHost reports whether host names the local machine (localhost, 127.0.0.0/8, ::1).
func isLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func hostOnly(hostport string) string {
	if h, _, err := net.SplitHostPort(hostport); err == nil {
		return h
	}
	return hostport
}

// requireAuth wraps h with JWT validation.
// /api/auth/* and /api/health are exempt.
func (s *Server) requireAuth(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := r.URL.Path
		if strings.HasPrefix(p, "/api/auth/") || p == "/api/health" {
			h.ServeHTTP(w, r)
			return
		}
		tok := extractToken(r)
		if tok == "" {
			writeErr(w, 401, "未授权")
			return
		}
		if !isSafeMethod(r.Method) && !sameOriginRequest(r) {
			writeErr(w, 403, "跨站请求被拒绝")
			return
		}
		if !verifyJWT(tok, s.jwtKeySnapshot()) {
			writeErr(w, 401, "token 无效或已过期")
			return
		}
		h.ServeHTTP(w, r)
	})
}

// GET /api/auth/status — reports whether the admin password has been initialised.
// 读失败必须回 503 而不是 initialized:false：前端在 initialized:false 时会把用户
// 送到 /setup 去设置密码（login/page.tsx），把数据库故障包装成 200 等于把用户往
// 覆盖已有密码的路上推。
func (s *Server) authStatus(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	hash, _, err := pg.GetSetting(authPassKey)
	if err != nil {
		writeErr(w, 503, errDataSourceUnavailable)
		return
	}
	writeJSON(w, 200, map[string]any{"initialized": hash != ""})
}

// POST /api/auth/init — sets the password for the first time; rejected if already set.
func (s *Server) authInit(w http.ResponseWriter, r *http.Request) {
	// 初始化会写入会话 cookie，同样要挡跨站提交，否则任意站点都能替本机实例设置密码。
	if !sameOriginRequest(r) {
		writeErr(w, 403, "跨站请求被拒绝")
		return
	}
	pg := s.pg(w)
	if pg == nil {
		return
	}
	existing, _, err := pg.GetSetting(authPassKey)
	if err != nil {
		writeErr(w, 503, errDataSourceUnavailable)
		return
	}
	if existing != "" {
		writeErr(w, 403, "密码已设置")
		return
	}
	// 远程请求必须带一次性初始化令牌，避免公网实例被抢注管理员密码。
	if ok, msg := s.initAllowed(r); !ok {
		writeErr(w, 403, msg)
		return
	}
	var req struct {
		Password string `json:"password"`
	}
	if err := decode(r, &req); err != nil || req.Password == "" {
		writeErr(w, 400, "密码不能为空")
		return
	}
	if msg := validatePassword(req.Password); msg != "" {
		writeErr(w, 400, msg)
		return
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(req.Password), bcrypt.DefaultCost)
	if err != nil {
		writeErr(w, 500, "密码加密失败")
		return
	}
	// 用 INSERT ... ON CONFLICT DO NOTHING 而不是 upsert：上面那次 GetSetting 只是
	// 快速失败路径，真正"仅首次可设"的保证落在主键约束上。bcrypt 要跑几十毫秒，
	// 这期间别的请求完全可能先把密码设好，而读检查本身也可能因故障而失效。
	inserted, err := pg.InsertSettingIfAbsent(authPassKey, string(hash))
	if err != nil {
		writeErr(w, 500, "保存失败: "+err.Error())
		return
	}
	if !inserted {
		writeErr(w, 403, "密码已设置")
		return
	}
	// 首次初始化同时落一个管理员账号，之后所有登录都走 users 表。
	name, err := s.adminUsername(pg)
	if err != nil {
		writeErr(w, 503, errDataSourceUnavailable)
		return
	}
	if err := pg.UpsertAdminUser(name, string(hash)); err != nil {
		writeErr(w, 500, "保存失败: "+err.Error())
		return
	}
	user, found, err := pg.GetUserByUsername(name)
	if err != nil || !found {
		writeErr(w, 500, "保存失败")
		return
	}
	tok, err := signIdentityJWT(s.jwtKeySnapshot(), authIdentity{
		UID:      user.ID,
		Username: user.Username,
		Role:     user.Role,
	})
	if err != nil {
		writeErr(w, 500, "token 生成失败")
		return
	}
	s.removeSetupToken()
	setAuthCookies(w, r, tok)
	// 不把 JWT 放进响应体：否则 XSS 又能读到它，HttpOnly cookie 就失去意义。
	writeJSON(w, 200, map[string]any{"ok": true})
}

// POST /api/auth/change-password — changes the admin password. Requires a valid
// token (this route is under /api/auth/* which requireAuth exempts, so the token
// is validated here) AND the current password.
func (s *Server) authChangePassword(w http.ResponseWriter, r *http.Request) {
	s.authChangeMu.Lock()
	defer s.authChangeMu.Unlock()

	pg := s.pg(w)
	if pg == nil {
		return
	}
	if !sameOriginRequest(r) {
		writeErr(w, 403, "跨站请求被拒绝")
		return
	}
	identity, ok := parseJWT(extractToken(r), s.jwtKeySnapshot())
	if !ok {
		writeErr(w, 401, "未授权")
		return
	}
	var req struct {
		OldPassword string `json:"old_password"`
		NewPassword string `json:"new_password"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, "请求格式错误")
		return
	}
	if req.NewPassword == "" {
		writeErr(w, 400, "新密码不能为空")
		return
	}
	if msg := validatePassword(req.NewPassword); msg != "" {
		writeErr(w, 400, msg)
		return
	}
	// 当前账号的密码以 users 表为准；旧式（无 uid）会话回落到 settings。
	var err error
	curHash := ""
	if identity.UID != 0 {
		curHash, err = pg.GetUserPasswordHash(identity.UID)
		if err != nil {
			writeErr(w, 503, errDataSourceUnavailable)
			return
		}
	} else {
		var found bool
		curHash, found, err = pg.GetSetting(authPassKey)
		if err != nil {
			writeErr(w, 503, errDataSourceUnavailable)
			return
		}
		if !found {
			curHash = ""
		}
	}
	if curHash == "" {
		writeErr(w, 403, "密码未初始化，请先设置密码")
		return
	}
	if err := bcrypt.CompareHashAndPassword([]byte(curHash), []byte(req.OldPassword)); err != nil {
		writeErr(w, 401, "当前密码错误")
		return
	}
	newHash, err := bcrypt.GenerateFromPassword([]byte(req.NewPassword), bcrypt.DefaultCost)
	if err != nil {
		writeErr(w, 500, "密码加密失败")
		return
	}
	if err := s.rotateJWTKey(); err != nil {
		writeErr(w, 500, "会话刷新失败，请重试")
		return
	}
	if identity.UID != 0 {
		if err := pg.UpdateUserPassword(identity.UID, string(newHash)); err != nil {
			writeErr(w, 500, "保存失败: "+err.Error())
			return
		}
	}
	// settings 里的哈希只服务于旧版单管理员路径和 reset-password.sh，保持一致。
	if identity.isAdmin() {
		if err := pg.SetSetting(authPassKey, string(newHash)); err != nil {
			writeErr(w, 500, "保存失败: "+err.Error())
			return
		}
	}
	tok, err := signIdentityJWT(s.jwtKeySnapshot(), identity)
	if err != nil {
		writeErr(w, 500, "token 生成失败")
		return
	}
	setAuthCookies(w, r, tok)
	writeJSON(w, 200, map[string]any{"ok": true})
}

// GET /api/auth/me — 返回当前登录身份，供前端展示账号名。该路由落在
// /api/auth/* 前缀下（requireAuth 豁免），因此在这里自行校验 token。
func (s *Server) authMe(w http.ResponseWriter, r *http.Request) {
	identity, ok := parseJWT(extractToken(r), s.jwtKeySnapshot())
	if !ok {
		writeErr(w, 401, "未授权")
		return
	}
	pg := s.pg(w)
	if pg == nil {
		return
	}
	name, role := identity.Username, identity.Role
	// 旧式 token 没有身份声明，从后台配置里取当时的用户名。
	if name == "" {
		legacy, err := s.adminUsername(pg)
		if err != nil {
			writeErr(w, 503, errDataSourceUnavailable)
			return
		}
		name, role = legacy, roleAdmin
	}
	if err := s.ensureAdminUser(pg); err != nil {
		writeErr(w, 503, errDataSourceUnavailable)
		return
	}
	writeJSON(w, 200, map[string]any{"username": name, "role": role, "initialized": true})
}

// POST /api/auth/logout — clears the session cookies. Cookie-only sessions cannot
// be removed by JavaScript, so the frontend must call this endpoint.
func (s *Server) authLogout(w http.ResponseWriter, r *http.Request) {
	if !sameOriginRequest(r) {
		writeErr(w, 403, "跨站请求被拒绝")
		return
	}
	clearAuthCookies(w, r)
	writeJSON(w, 200, map[string]any{"ok": true})
}

// loginClientIP 取直连对端地址。刻意不读 X-Forwarded-For：该头可被客户端伪造，
// 拿它当限速键等于允许攻击者随便换 IP 绕过限制。
func loginClientIP(r *http.Request) string {
	if host, _, err := net.SplitHostPort(r.RemoteAddr); err == nil && host != "" {
		return host
	}
	return r.RemoteAddr
}

// loginRetryAfter 返回还需要等待多久；0 表示现在可以尝试登录。
func (s *Server) loginRetryAfter(ip string) time.Duration {
	s.loginMu.Lock()
	defer s.loginMu.Unlock()
	e := s.loginFails[ip]
	if e == nil {
		return 0
	}
	now := time.Now()
	if now.Before(e.lockedTo) {
		return e.lockedTo.Sub(now)
	}
	// 锁定期结束或已超出计数窗口：清掉记录，重新给满额机会。
	delete(s.loginFails, ip)
	return 0
}

// recordLoginFailure 记一次登录失败，达到阈值后按次数递增锁定时间。
func (s *Server) recordLoginFailure(ip string) {
	s.loginMu.Lock()
	defer s.loginMu.Unlock()
	now := time.Now()
	if s.loginFails == nil {
		s.loginFails = make(map[string]*loginFailure)
	}
	// 顺手清理已过期的记录，避免长期运行时 map 无限增长。
	for k, v := range s.loginFails {
		if now.After(v.lockedTo) && now.Sub(v.firstAt) > loginFailWindow {
			delete(s.loginFails, k)
		}
	}
	e := s.loginFails[ip]
	if e == nil || now.Sub(e.firstAt) > loginFailWindow {
		s.loginFails[ip] = &loginFailure{failures: 1, firstAt: now}
		return
	}
	e.failures++
	if e.failures < loginMaxFailures {
		return
	}
	lock := loginLockBase
	for i := loginMaxFailures; i < e.failures && lock < loginLockMax; i++ {
		lock *= 2
	}
	if lock > loginLockMax {
		lock = loginLockMax
	}
	e.lockedTo = now.Add(lock)
}

// clearLoginFailures 在登录成功后清空该 IP 的失败记录。
func (s *Server) clearLoginFailures(ip string) {
	s.loginMu.Lock()
	defer s.loginMu.Unlock()
	delete(s.loginFails, ip)
}

// POST /api/auth/login — validates username/password and returns a JWT.
func (s *Server) authLogin(w http.ResponseWriter, r *http.Request) {
	s.authChangeMu.RLock()
	defer s.authChangeMu.RUnlock()

	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, "请求格式错误")
		return
	}
	ip := loginClientIP(r)
	if wait := s.loginRetryAfter(ip); wait > 0 {
		secs := int(wait.Seconds()) + 1
		w.Header().Set("Retry-After", strconv.Itoa(secs))
		writeErr(w, 429, fmt.Sprintf("登录失败次数过多，请 %d 秒后再试", secs))
		return
	}
	// 登录走 users 表，用户名大小写不敏感（移动端常自动首字母大写）。
	if err := s.ensureAdminUser(pg); err != nil {
		writeErr(w, 503, errDataSourceUnavailable)
		return
	}
	username := strings.TrimSpace(req.Username)
	user, found, err := pg.GetUserByUsername(username)
	if err != nil {
		writeErr(w, 503, errDataSourceUnavailable)
		return
	}
	if !found {
		s.recordLoginFailure(ip)
		writeErr(w, 401, "用户名或密码错误")
		return
	}
	hash, err := pg.GetUserPasswordHash(user.ID)
	if err != nil {
		writeErr(w, 503, errDataSourceUnavailable)
		return
	}
	if hash == "" {
		writeErr(w, 403, "密码未初始化，请先设置密码")
		return
	}
	if err := bcrypt.CompareHashAndPassword([]byte(hash), []byte(req.Password)); err != nil {
		s.recordLoginFailure(ip)
		writeErr(w, 401, "用户名或密码错误")
		return
	}
	s.clearLoginFailures(ip)
	_ = pg.TouchUserLogin(user.ID)
	tok, err := signIdentityJWT(s.jwtKeySnapshot(), authIdentity{
		UID:      user.ID,
		Username: user.Username,
		Role:     user.Role,
	})
	if err != nil {
		writeErr(w, 500, "token 生成失败")
		return
	}
	setAuthCookies(w, r, tok)
	writeJSON(w, 200, map[string]any{"ok": true, "role": user.Role})
}

// ensureAdminUser 把旧版单管理员配置迁移成 users 表里的一行。
// 幂等：只要已有账号就什么都不做，旧密码哈希不会覆盖用户后来改过的密码。
func (s *Server) ensureAdminUser(pg *db.DB) error {
	n, err := pg.CountUsers()
	if err != nil || n > 0 {
		return err
	}
	hash, ok, err := pg.GetSetting(authPassKey)
	if err != nil {
		return err
	}
	if !ok || hash == "" {
		return nil
	}
	name, err := s.adminUsername(pg)
	if err != nil {
		return err
	}
	_, err = pg.InsertUserIfAbsent(name, hash, roleAdmin)
	return err
}
