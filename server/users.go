package server

import (
	"net/http"
	"strconv"
	"strings"

	"golang.org/x/crypto/bcrypt"

	"github.com/BBD-YZZ/disposition/db"
)

// requireAdmin 解析当前请求的登录身份，并确认调用者是管理员。
func (s *Server) requireAdmin(w http.ResponseWriter, r *http.Request) (authIdentity, bool) {
	id, ok := parseJWT(extractToken(r), s.jwtKeySnapshot())
	if !ok {
		writeErr(w, 401, "未授权")
		return authIdentity{}, false
	}
	if !id.isAdmin() {
		writeErr(w, 403, "需要管理员权限")
		return authIdentity{}, false
	}
	return id, true
}

func validRole(role string) bool {
	return role == roleAdmin || role == roleMember
}

// GET /api/users — 账号列表，仅管理员可见。
func (s *Server) listUsers(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireAdmin(w, r); !ok {
		return
	}
	pg := s.pg(w)
	if pg == nil {
		return
	}
	users, err := pg.ListUsers()
	if err != nil {
		writeErr(w, 503, errDataSourceUnavailable)
		return
	}
	writeJSON(w, 200, map[string]any{"users": users})
}

// POST /api/users — 新建账号。
func (s *Server) createUser(w http.ResponseWriter, r *http.Request) {
	s.authChangeMu.Lock()
	defer s.authChangeMu.Unlock()

	if _, ok := s.requireAdmin(w, r); !ok {
		return
	}
	if !sameOriginRequest(r) {
		writeErr(w, 403, "跨站请求被拒绝")
		return
	}
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
		Role     string `json:"role"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, "请求格式错误")
		return
	}
	name := strings.TrimSpace(req.Username)
	if msg := validateUsername(name); msg != "" {
		writeErr(w, 400, msg)
		return
	}
	if msg := validatePassword(req.Password); msg != "" {
		writeErr(w, 400, msg)
		return
	}
	role := strings.TrimSpace(req.Role)
	if role == "" {
		role = roleMember
	}
	if !validRole(role) {
		writeErr(w, 400, "角色只能是管理员或普通成员")
		return
	}
	if _, found, err := pg.GetUserByUsername(name); err != nil {
		writeErr(w, 503, errDataSourceUnavailable)
		return
	} else if found {
		writeErr(w, 409, "用户名已存在")
		return
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(req.Password), bcrypt.DefaultCost)
	if err != nil {
		writeErr(w, 500, "密码加密失败")
		return
	}
	user, err := pg.CreateUser(name, string(hash), role)
	if err != nil {
		writeErr(w, 500, "保存失败: "+err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"user": user})
}

// PATCH /api/users/{id} — 改用户名 / 重置密码 / 调整角色。
func (s *Server) updateUser(w http.ResponseWriter, r *http.Request) {
	s.authChangeMu.Lock()
	defer s.authChangeMu.Unlock()

	caller, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	if !sameOriginRequest(r) {
		writeErr(w, 403, "跨站请求被拒绝")
		return
	}
	pg := s.pg(w)
	if pg == nil {
		return
	}
	targetID, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || targetID <= 0 {
		writeErr(w, 400, "账号 ID 无效")
		return
	}
	var req struct {
		Username *string `json:"username"`
		Password *string `json:"password"`
		Role     *string `json:"role"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, "请求格式错误")
		return
	}
	users, err := pg.ListUsers()
	if err != nil {
		writeErr(w, 503, errDataSourceUnavailable)
		return
	}
	var target *db.User
	for i := range users {
		if users[i].ID == targetID {
			target = &users[i]
			break
		}
	}
	if target == nil {
		writeErr(w, 404, "账号不存在")
		return
	}
	if req.Role != nil {
		role := strings.TrimSpace(*req.Role)
		if !validRole(role) {
			writeErr(w, 400, "角色只能是管理员或普通成员")
			return
		}
		// 系统里必须始终保留至少一个管理员。
		if target.Role == roleAdmin && role != roleAdmin {
			admins, err := pg.CountAdmins()
			if err != nil {
				writeErr(w, 503, errDataSourceUnavailable)
				return
			}
			if admins <= 1 {
				writeErr(w, 400, "至少要保留一个管理员")
				return
			}
		}
		if err := pg.UpdateUserRole(targetID, role); err != nil {
			writeErr(w, 500, "保存失败: "+err.Error())
			return
		}
	}
	if req.Username != nil {
		name := strings.TrimSpace(*req.Username)
		if msg := validateUsername(name); msg != "" {
			writeErr(w, 400, msg)
			return
		}
		if !strings.EqualFold(name, target.Username) {
			if _, found, err := pg.GetUserByUsername(name); err != nil {
				writeErr(w, 503, errDataSourceUnavailable)
				return
			} else if found {
				writeErr(w, 409, "用户名已存在")
				return
			}
			if err := pg.UpdateUserUsername(targetID, name); err != nil {
				writeErr(w, 500, "保存失败: "+err.Error())
				return
			}
			if target.Username == caller.Username {
				// 旧会话里的用户名已失效，提示前端重新登录以免身份展示错乱。
				clearAuthCookies(w, r)
			}
		}
	}
	if req.Password != nil {
		if msg := validatePassword(*req.Password); msg != "" {
			writeErr(w, 400, msg)
			return
		}
		hash, err := bcrypt.GenerateFromPassword([]byte(*req.Password), bcrypt.DefaultCost)
		if err != nil {
			writeErr(w, 500, "密码加密失败")
			return
		}
		if err := pg.UpdateUserPassword(targetID, string(hash)); err != nil {
			writeErr(w, 500, "保存失败: "+err.Error())
			return
		}
		// 管理员改自己的密码时同步旧版单管理员哈希，保持 reset-password.sh 可用。
		if target.Username == caller.Username && caller.isAdmin() {
			_ = pg.SetSetting(authPassKey, string(hash))
		}
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

// DELETE /api/users/{id} — 删除账号。管理员账号受保护，不能被删除。
func (s *Server) deleteUser(w http.ResponseWriter, r *http.Request) {
	s.authChangeMu.Lock()
	defer s.authChangeMu.Unlock()

	caller, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	if !sameOriginRequest(r) {
		writeErr(w, 403, "跨站请求被拒绝")
		return
	}
	pg := s.pg(w)
	if pg == nil {
		return
	}
	targetID, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || targetID <= 0 {
		writeErr(w, 400, "账号 ID 无效")
		return
	}
	users, err := pg.ListUsers()
	if err != nil {
		writeErr(w, 503, errDataSourceUnavailable)
		return
	}
	for _, u := range users {
		if u.ID != targetID {
			continue
		}
		if u.Role == roleAdmin {
			writeErr(w, 400, "管理员账号不可删除")
			return
		}
		if u.ID == caller.UID {
			writeErr(w, 400, "不能删除当前登录的账号")
			return
		}
		if err := pg.DeleteUser(targetID); err != nil {
			writeErr(w, 500, "删除失败: "+err.Error())
			return
		}
		writeJSON(w, 200, map[string]any{"ok": true})
		return
	}
	writeErr(w, 404, "账号不存在")
}
