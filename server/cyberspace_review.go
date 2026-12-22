package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Autumn-27/norma/llm"
	"github.com/BBD-YZZ/disposition/agent"
	"github.com/BBD-YZZ/disposition/db"
	"github.com/BBD-YZZ/disposition/sidequestion"
	"github.com/google/uuid"
)

const maxCyberspaceReviewEvidence = 12

type cyberspaceReviewInput struct {
	EvidenceIDs []string `json:"evidence_ids"`
	PreviousID  string   `json:"previous_id,omitempty"`
}

type citedCyberspaceText struct {
	Text        string   `json:"text"`
	EvidenceIDs []string `json:"evidence_ids"`
}

type cyberspaceNextCheck struct {
	Kind       string `json:"kind"`
	EvidenceID string `json:"evidence_id"`
}

type cyberspaceReviewResult struct {
	Conclusions []citedCyberspaceText `json:"conclusions"`
	Conflicts   []citedCyberspaceText `json:"conflicts"`
	Gaps        []citedCyberspaceText `json:"gaps"`
	Next        *cyberspaceNextCheck  `json:"next"`
	Change      *citedCyberspaceText  `json:"change"`
}

type cyberspaceReviewRecord struct {
	cyberspaceReviewInput
	NewEvidenceIDs []string               `json:"new_evidence_ids"`
	Facts          []citedCyberspaceText  `json:"facts,omitempty"`
	Result         cyberspaceReviewResult `json:"result"`
}

type taskCyberspaceReview struct {
	cyberspaceReviewRecord
	ID        string    `json:"id"`
	CreatedAt time.Time `json:"created_at"`
}

const cyberspaceReviewInstructions = `你负责研判操作者选定的第三方历史索引证据。以 facts 中按来源核实的事实为准。每项结论写清资产、供应商和依据，保持域名、IP 和证书口径独立。一次查询无记录仅适用于该来源的本次查询。无法核验的结果不提供收录或未收录的依据，写进 gaps 并说明已知原因。限流影响的是索引查询。当前可达性需要独立证据，与查询是否成功无关。查询时间不可代替观测时间。相同 IP 或证书只能提示关联。禁止提供登录、渗透、扫描、攻击面扩展或凭据复用建议。
仅输出一个 JSON 对象。conclusions、conflicts 和 gaps 为数组，每条必须同时包含 text 和 evidence_ids。evidence_ids 使用输入中对应的简短编号，如 ["E1"]。conclusions 至少一项，无内容的其他数组写 []。next 为 null 或 {"kind":"corroborate|review_ownership|review_observed_at","evidence_id":"E1"}，kind 使用一个值。corroborate 表示人工在另一来源复核同一对象。收到 previous_conclusions 和 new_evidence_ids 时，change 使用与结论相同的对象结构，说明新增证据如何影响或延续判断，并引用新增证据编号。没有适用的变化时填写 null。`

func decodeCyberspaceReview(record db.TaskCyberspaceReview) (taskCyberspaceReview, error) {
	result := taskCyberspaceReview{ID: record.ID, CreatedAt: record.CreatedAt}
	err := json.Unmarshal(record.Review, &result.cyberspaceReviewRecord)
	return result, err
}

func (s *Server) listCyberspaceEvidence(w http.ResponseWriter, r *http.Request) {
	task := s.cyberspaceEvidenceTask(w, r)
	if task == nil {
		return
	}
	pg := s.cyberspace.db
	stored, err := pg.TaskCyberspaceEvidence(r.Context(), task.ID, nil)
	if err != nil {
		writeErr(w, http.StatusServiceUnavailable, "无法读取任务证据")
		return
	}
	evidence, err := decodeCyberspaceEvidence(stored)
	if err != nil {
		writeErr(w, http.StatusServiceUnavailable, "证据记录格式异常")
		return
	}
	storedReviews, err := pg.TaskCyberspaceReviews(r.Context(), task.ID)
	if err != nil {
		writeErr(w, http.StatusServiceUnavailable, "无法读取研判历史")
		return
	}
	reviews := make([]taskCyberspaceReview, 0, len(storedReviews))
	for _, record := range storedReviews {
		review, err := decodeCyberspaceReview(record)
		if err != nil {
			writeErr(w, http.StatusServiceUnavailable, "研判历史格式异常")
			return
		}
		reviews = append(reviews, review)
	}
	writeJSON(w, http.StatusOK, map[string]any{"evidence": evidence, "reviews": reviews})
}

func (input *cyberspaceReviewInput) normalize() bool {
	if len(input.EvidenceIDs) == 0 || len(input.EvidenceIDs) > maxCyberspaceReviewEvidence {
		return false
	}
	for i, raw := range input.EvidenceIDs {
		id, err := uuid.Parse(raw)
		if err != nil || id == uuid.Nil {
			return false
		}
		input.EvidenceIDs[i] = id.String()
	}
	slices.Sort(input.EvidenceIDs)
	if unique := slices.Compact(input.EvidenceIDs); len(unique) != len(input.EvidenceIDs) {
		return false
	}
	if input.PreviousID != "" {
		id, err := uuid.Parse(input.PreviousID)
		if err != nil || id == uuid.Nil {
			return false
		}
		input.PreviousID = id.String()
	}
	return true
}

func validCyberspaceReviewText(item citedCyberspaceText, ids []string) bool {
	return strings.TrimSpace(item.Text) != "" && utf8.RuneCountInString(item.Text) <= 600 &&
		len(item.EvidenceIDs) > 0 && len(item.EvidenceIDs) <= len(ids) && !slices.ContainsFunc(item.EvidenceIDs, func(id string) bool {
		return !slices.Contains(ids, id)
	})
}

func parseCyberspaceReview(text string, ids, newIDs []string) (cyberspaceReviewResult, bool) {
	var result cyberspaceReviewResult
	if len(text) > 32<<10 {
		return result, false
	}
	text = strings.TrimSpace(text)
	if strings.HasPrefix(text, "```json\n") && strings.HasSuffix(text, "```") {
		text = strings.TrimSuffix(strings.TrimPrefix(text, "```json\n"), "```")
	}
	decoder := json.NewDecoder(strings.NewReader(text))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&result) != nil || decoder.Decode(new(any)) != io.EOF || len(result.Conclusions) == 0 {
		return result, false
	}
	for _, group := range [][]citedCyberspaceText{result.Conclusions, result.Conflicts, result.Gaps} {
		if len(group) > 6 {
			return result, false
		}
		for _, item := range group {
			if !validCyberspaceReviewText(item, ids) {
				return result, false
			}
		}
	}
	if result.Next != nil {
		if !slices.Contains(ids, result.Next.EvidenceID) {
			return result, false
		}
		switch result.Next.Kind {
		case "corroborate", "review_ownership", "review_observed_at":
		default:
			return result, false
		}
	}
	if len(newIDs) == 0 {
		return result, result.Change == nil
	}
	return result, result.Change == nil || (validCyberspaceReviewText(*result.Change, ids) &&
		slices.ContainsFunc(result.Change.EvidenceIDs, func(id string) bool { return slices.Contains(newIDs, id) }))
}

func (s *Server) cyberspaceReviewProvider(task *db.Task) (llm.Provider, agent.Config, bool) {
	if task.ActiveLLMProfileID != nil {
		return s.providerForProfile(*task.ActiveLLMProfileID)
	}
	if len(task.LLMProfileIDs) > 0 {
		return nil, agent.Config{}, false
	}
	s.cfgMu.Lock()
	defer s.cfgMu.Unlock()
	return s.llmDirect, s.llmCfg, s.llmOn && s.llmDirect != nil
}

func (s *Server) checkCyberspaceReviewEvidence(w http.ResponseWriter, ctx context.Context, taskID int64, evidence []taskCyberspaceEvidence) bool {
	for _, item := range evidence {
		if status, reason := s.cyberspace.checkEvidenceAsset(ctx, taskID, item); status != http.StatusOK {
			writeErr(w, status, reason)
			return false
		}
	}
	return true
}

func (s *Server) runCyberspaceReview(w http.ResponseWriter, r *http.Request) {
	task := s.cyberspaceEvidenceTask(w, r)
	if task == nil {
		return
	}
	var input cyberspaceReviewInput
	if !decodeCyberspaceRequest(w, r, 4<<10, &input) || !input.normalize() {
		writeErr(w, http.StatusBadRequest, "请选择 1 至 12 条不同的任务证据")
		return
	}
	inputJSON, err := json.Marshal(input)
	if err != nil {
		writeErr(w, http.StatusServiceUnavailable, "无法处理研判请求")
		return
	}
	reviewID := uuid.NewSHA1(uuid.NameSpaceOID, []byte("disposition-cyberspace-review/"+strconv.FormatInt(task.ID, 10)+"/"+string(inputJSON))).String()
	if _, busy := s.evidenceReviews.LoadOrStore(task.ID, struct{}{}); busy {
		writeErr(w, http.StatusConflict, "当前任务已有研判正在进行")
		return
	}
	defer s.evidenceReviews.Delete(task.ID)
	ctx := r.Context()
	pg := s.cyberspace.db
	stored, err := pg.TaskCyberspaceEvidence(ctx, task.ID, input.EvidenceIDs)
	if err != nil {
		writeErr(w, http.StatusServiceUnavailable, "无法读取所选证据")
		return
	}
	if len(stored) != len(input.EvidenceIDs) {
		writeErr(w, http.StatusNotFound, "部分证据不在当前任务中或已移除")
		return
	}
	evidence, err := decodeCyberspaceEvidence(stored)
	if err != nil {
		writeErr(w, http.StatusServiceUnavailable, "证据记录格式异常")
		return
	}
	if !s.checkCyberspaceReviewEvidence(w, ctx, task.ID, evidence) {
		return
	}
	if existing, err := pg.TaskCyberspaceReview(ctx, task.ID, reviewID); err == nil {
		if review, err := decodeCyberspaceReview(existing); err == nil {
			writeJSON(w, http.StatusOK, review)
		} else {
			writeErr(w, http.StatusServiceUnavailable, "研判历史格式异常")
		}
		return
	} else if !errors.Is(err, sql.ErrNoRows) {
		writeErr(w, http.StatusServiceUnavailable, "无法读取研判历史")
		return
	}

	record := cyberspaceReviewRecord{cyberspaceReviewInput: input, NewEvidenceIDs: []string{}, Facts: cyberspaceReviewFacts(evidence)}
	var previousConclusions []citedCyberspaceText
	var comparisonIDs []string
	if input.PreviousID != "" {
		previous, err := pg.TaskCyberspaceReview(ctx, task.ID, input.PreviousID)
		if errors.Is(err, sql.ErrNoRows) {
			writeErr(w, http.StatusNotFound, "当前任务中没有该轮研判")
			return
		}
		decoded, decodeErr := decodeCyberspaceReview(previous)
		if err != nil || decodeErr != nil {
			writeErr(w, http.StatusServiceUnavailable, "无法读取上一轮研判")
			return
		}
		for _, id := range input.EvidenceIDs {
			if !slices.Contains(decoded.EvidenceIDs, id) {
				record.NewEvidenceIDs = append(record.NewEvidenceIDs, id)
			}
		}
		// A comparative prompt only includes the previous result when all its evidence is still selected.
		if len(record.NewEvidenceIDs) > 0 && !slices.ContainsFunc(decoded.EvidenceIDs, func(id string) bool {
			return !slices.Contains(input.EvidenceIDs, id)
		}) {
			previousConclusions, comparisonIDs = decoded.Result.Conclusions, record.NewEvidenceIDs
		}
	}
	provider, cfg, ok := s.cyberspaceReviewProvider(task)
	if !ok {
		writeErr(w, http.StatusServiceUnavailable, "没有可用的 LLM 配置，请检查系统中的模型设置")
		return
	}
	modelInput, refs := buildCyberspaceModelInput(evidence, record.Facts, previousConclusions, comparisonIDs)
	payload, err := json.Marshal(modelInput)
	if err != nil {
		writeErr(w, http.StatusServiceUnavailable, "无法装配研判证据")
		return
	}
	maxTokens := 2100
	if cfg.MaxTokens > 0 {
		maxTokens = min(maxTokens, cfg.MaxTokens)
	}
	modelCtx, cancel := context.WithTimeout(ctx, 45*time.Second)
	answer, err := (sidequestion.SideQuestionService{Provider: provider}).Answer(modelCtx, llm.CompletionRequest{
		System: []string{cyberspaceReviewInstructions}, Messages: []llm.Message{llm.UserText(string(payload))},
		MaxTokens: maxTokens,
	}, cfg.Stream, nil)
	hitDeadline := errors.Is(modelCtx.Err(), context.DeadlineExceeded)
	cancel()
	if hitDeadline {
		writeErr(w, http.StatusGatewayTimeout, "研判超时，可以稍后重试")
		return
	}
	if err != nil || answer.ToolUse {
		writeErr(w, http.StatusBadGateway, "模型未完成研判，请检查模型可用性或额度后重试")
		return
	}
	record.Result, ok = parseCyberspaceReview(answer.Text, refs.aliases, modelInput.NewIDs)
	if !ok {
		writeErr(w, http.StatusBadGateway, "模型回包格式或证据引用无效，可以重试")
		return
	}
	refs.restoreResult(&record.Result)
	if !s.checkCyberspaceReviewEvidence(w, ctx, task.ID, evidence) {
		return
	}
	if record.Result.Change == nil && len(comparisonIDs) > 0 {
		record.Result.Change = cyberspaceFactChange(evidence, comparisonIDs)
	}
	record.Result.Next = s.cyberspace.resolveReviewNextCheck(ctx, task.ID, evidence, record.Result.Next)
	reviewJSON, err := json.Marshal(record)
	if err != nil {
		writeErr(w, http.StatusServiceUnavailable, "无法处理研判结果")
		return
	}
	saved, err := pg.SaveTaskCyberspaceReview(ctx, task.ID, db.TaskCyberspaceReview{ID: reviewID, Review: reviewJSON}, input.EvidenceIDs)
	if errors.Is(err, db.ErrCyberspaceEvidenceUnavailable) {
		writeErr(w, http.StatusConflict, "任务或所选证据已移除")
		return
	}
	if err != nil {
		writeErr(w, http.StatusServiceUnavailable, "无法保存研判结果")
		return
	}
	review, err := decodeCyberspaceReview(saved)
	if err != nil {
		writeErr(w, http.StatusServiceUnavailable, "研判记录格式异常")
		return
	}
	writeJSON(w, http.StatusOK, review)
}
