package db

import (
	"database/sql"
	"time"
)

// User 是登录账号。密码只以 bcrypt 哈希形式存在，从不回传。
type User struct {
	ID          int64      `json:"id"`
	Username    string     `json:"username"`
	Role        string     `json:"role"`
	CreatedAt   time.Time  `json:"created_at"`
	UpdatedAt   time.Time  `json:"updated_at"`
	LastLoginAt *time.Time `json:"last_login_at"`
}

// ListUsers 按创建顺序返回全部账号。
func (d *DB) ListUsers() ([]User, error) {
	rows, err := d.Query(`
SELECT id, username, role, created_at, updated_at, last_login_at
FROM users ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	users := []User{}
	for rows.Next() {
		var u User
		if err := rows.Scan(&u.ID, &u.Username, &u.Role, &u.CreatedAt, &u.UpdatedAt, &u.LastLoginAt); err != nil {
			return nil, err
		}
		users = append(users, u)
	}
	return users, rows.Err()
}

// GetUserByUsername 按用户名查找账号（大小写不敏感）。第二个返回值表示是否命中。
func (d *DB) GetUserByUsername(username string) (User, bool, error) {
	var u User
	err := d.QueryRow(`
SELECT id, username, role, created_at, updated_at, last_login_at
FROM users WHERE lower(username) = lower($1)`, username).
		Scan(&u.ID, &u.Username, &u.Role, &u.CreatedAt, &u.UpdatedAt, &u.LastLoginAt)
	if err == sql.ErrNoRows {
		return User{}, false, nil
	}
	if err != nil {
		return User{}, false, err
	}
	return u, true, nil
}

// GetUserPasswordHash 返回账号的密码哈希。
func (d *DB) GetUserPasswordHash(id int64) (string, error) {
	var hash string
	err := d.QueryRow(`SELECT password_hash FROM users WHERE id=$1`, id).Scan(&hash)
	return hash, err
}

// CreateUser 新建账号。用户名重复时返回错误（由唯一索引保证）。
func (d *DB) CreateUser(username, passwordHash, role string) (User, error) {
	var u User
	err := d.QueryRow(`
INSERT INTO users(username, password_hash, role) VALUES ($1, $2, $3)
RETURNING id, username, role, created_at, updated_at, last_login_at`,
		username, passwordHash, role).
		Scan(&u.ID, &u.Username, &u.Role, &u.CreatedAt, &u.UpdatedAt, &u.LastLoginAt)
	return u, err
}

// UpdateUserUsername 改名；keepAlive=false 之外的场景由调用方保证不重名。
func (d *DB) UpdateUserUsername(id int64, username string) error {
	_, err := d.Exec(`UPDATE users SET username=$2, updated_at=now() WHERE id=$1`, id, username)
	return err
}

// UpdateUserPassword 更新密码哈希。
func (d *DB) UpdateUserPassword(id int64, passwordHash string) error {
	_, err := d.Exec(`UPDATE users SET password_hash=$2, updated_at=now() WHERE id=$1`, id, passwordHash)
	return err
}

// UpdateUserRole 更新角色（admin / member）。
func (d *DB) UpdateUserRole(id int64, role string) error {
	_, err := d.Exec(`UPDATE users SET role=$2, updated_at=now() WHERE id=$1`, id, role)
	return err
}

// DeleteUser 删除账号。
func (d *DB) DeleteUser(id int64) error {
	_, err := d.Exec(`DELETE FROM users WHERE id=$1`, id)
	return err
}

// CountAdmins 统计管理员数量，用于保证系统里至少留一个管理员。
func (d *DB) CountAdmins() (int, error) {
	var n int
	err := d.QueryRow(`SELECT count(*) FROM users WHERE role='admin'`).Scan(&n)
	return n, err
}

// CountUsers 统计账号总数，用于判断是否还需要从 settings 迁移旧管理员。
func (d *DB) CountUsers() (int, error) {
	var n int
	err := d.QueryRow(`SELECT count(*) FROM users`).Scan(&n)
	return n, err
}

// TouchUserLogin 记录最近登录时间。
func (d *DB) TouchUserLogin(id int64) error {
	_, err := d.Exec(`UPDATE users SET last_login_at=now() WHERE id=$1`, id)
	return err
}

// InsertUserIfAbsent 只在用户名不存在时插入，用于把旧的单管理员迁移成 users 行。
func (d *DB) InsertUserIfAbsent(username, passwordHash, role string) (bool, error) {
	res, err := d.Exec(`
INSERT INTO users(username, password_hash, role) VALUES ($1, $2, $3)
ON CONFLICT DO NOTHING`, username, passwordHash, role)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	return n > 0, nil
}

// UpsertAdminUser 保证存在一个管理员账号并刷新其密码哈希（初始化/改密时用）。
func (d *DB) UpsertAdminUser(username, passwordHash string) error {
	_, err := d.Exec(`
INSERT INTO users(username, password_hash, role) VALUES ($1, $2, 'admin')
ON CONFLICT (lower(username)) DO UPDATE SET password_hash = EXCLUDED.password_hash, updated_at = now()`,
		username, passwordHash)
	return err
}
