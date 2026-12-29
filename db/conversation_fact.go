package db

import (
	"database/sql"
	"fmt"
	"strings"
	"time"
)

// ConversationFact 是会话事实黑板上的一条记录。
// 黑板的作用是「长会话防跑偏」：把已确认事实、资产/漏洞引用、排除项、未决问题
// 落库，每轮注入一段简短摘要，这样即使早期 transcript 被压缩掉，关键约束仍在线。
type ConversationFact struct {
	ID             int64     `json:"id"`
	ConversationID int64     `json:"conversation_id"`
	Kind           string    `json:"kind"`   // fact | asset | vuln | exclusion | open
	Text           string    `json:"text"`
	Source         string    `json:"source"` // manual | auto
	CreatedAt      time.Time `json:"created_at"`
	UpdatedAt      time.Time `json:"updated_at"`
}

const (
	FactKindFact      = "fact"      // 已确认事实
	FactKindAsset     = "asset"     // 资产 / 目标
	FactKindVuln      = "vuln"      // 漏洞 / 弱点
	FactKindExclusion = "exclusion" // 排除项（不要再查）
	FactKindOpen      = "open"      // 未决问题
)

// NormalizeFactKind 收敛 kind 到白名单；空值按 fact 处理，未知返回 false。
func NormalizeFactKind(kind string) (string, bool) {
	switch strings.ToLower(strings.TrimSpace(kind)) {
	case "", FactKindFact:
		return FactKindFact, true
	case FactKindAsset:
		return FactKindAsset, true
	case FactKindVuln:
		return FactKindVuln, true
	case FactKindExclusion:
		return FactKindExclusion, true
	case FactKindOpen:
		return FactKindOpen, true
	}
	return "", false
}

const factCols = `id, conversation_id, kind, text, source, created_at, updated_at`

func scanFact(row interface{ Scan(...any) error }) (*ConversationFact, error) {
	var f ConversationFact
	if err := row.Scan(&f.ID, &f.ConversationID, &f.Kind, &f.Text, &f.Source, &f.CreatedAt, &f.UpdatedAt); err != nil {
		return nil, err
	}
	return &f, nil
}

// ListConversationFacts 按写入顺序返回会话黑板。
func (d *DB) ListConversationFacts(convID int64) ([]ConversationFact, error) {
	rows, err := d.Query(`SELECT `+factCols+` FROM conversation_facts WHERE conversation_id=$1 ORDER BY id`, convID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ConversationFact
	for rows.Next() {
		f, err := scanFact(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *f)
	}
	return out, rows.Err()
}

// AddConversationFact 追加一条黑板记录；source 为空按 manual。
func (d *DB) AddConversationFact(convID int64, kind, text, source string) (*ConversationFact, error) {
	text = strings.TrimSpace(text)
	if text == "" {
		return nil, fmt.Errorf("事实内容不能为空")
	}
	if source == "" {
		source = "manual"
	}
	f, err := scanFact(d.QueryRow(`INSERT INTO conversation_facts(conversation_id, kind, text, source)
VALUES ($1,$2,$3,$4) RETURNING `+factCols, convID, kind, text, source))
	if err != nil {
		return nil, err
	}
	return f, nil
}

// UpdateConversationFact 只允许改正文（纠错）；返回是否命中。
func (d *DB) UpdateConversationFact(convID, id int64, text string) (bool, error) {
	text = strings.TrimSpace(text)
	if text == "" {
		return false, fmt.Errorf("事实内容不能为空")
	}
	res, err := d.Exec(`UPDATE conversation_facts SET text=$3, updated_at=now() WHERE id=$1 AND conversation_id=$2`, id, convID, text)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

// DeleteConversationFact 删除一条黑板记录。
func (d *DB) DeleteConversationFact(convID, id int64) (bool, error) {
	res, err := d.Exec(`DELETE FROM conversation_facts WHERE id=$1 AND conversation_id=$2`, id, convID)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

// AddConversationSnapshot 记录一次 transcript 快照落盘。
func (d *DB) AddConversationSnapshot(convID int64, sessionID, path string, bytes int64) error {
	_, err := d.Exec(`INSERT INTO conversation_snapshots(conversation_id, session_id, path, bytes)
VALUES ($1,$2,$3,$4)`, convID, sessionID, path, bytes)
	return err
}

// LatestConversationSnapshotAt 返回最近一次快照时间；没有返回 ok=false。
func (d *DB) LatestConversationSnapshotAt(convID int64) (time.Time, bool, error) {
	var ts sql.NullTime
	if err := d.QueryRow(`SELECT max(created_at) FROM conversation_snapshots WHERE conversation_id=$1`, convID).Scan(&ts); err != nil {
		return time.Time{}, false, err
	}
	if !ts.Valid {
		return time.Time{}, false, nil
	}
	return ts.Time, true, nil
}

// factKindLabel 是注入块里用的中文标签。
func factKindLabel(kind string) string {
	switch kind {
	case FactKindAsset:
		return "资产/目标"
	case FactKindVuln:
		return "漏洞/弱点"
	case FactKindExclusion:
		return "排除项"
	case FactKindOpen:
		return "未决问题"
	default:
		return "已确认事实"
	}
}

// RenderFactBoard 把黑板渲染成注入文本；空黑板返回空串。
// maxChars 是硬上限（按字符），超出时按行截断并标注省略条数——注入块要短，
// 它每轮都会被发送一次，不能因为黑板变长而把预算吃满。
func RenderFactBoard(facts []ConversationFact, maxChars int) string {
	if len(facts) == 0 {
		return ""
	}
	if maxChars <= 0 {
		maxChars = 1200
	}
	var sb strings.Builder
	sb.WriteString("【会话事实黑板（长期记忆，已确认；与它的冲突要以它为准，需要推翻请先说明依据）】\n")
	used := 0
	written := 0
	for _, f := range facts {
		text := strings.Join(strings.Fields(f.Text), " ")
		line := "- " + factKindLabel(f.Kind) + "：" + text + "\n"
		if used+len([]rune(line)) > maxChars && written > 0 {
			break
		}
		sb.WriteString(line)
		used += len([]rune(line))
		written++
	}
	if omitted := len(facts) - written; omitted > 0 {
		fmt.Fprintf(&sb, "（另有 %d 条未显示，可通过查看事实黑板获取）\n", omitted)
	}
	return sb.String()
}
