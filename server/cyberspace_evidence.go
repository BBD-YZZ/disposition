package server

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/BBD-YZZ/disposition/db"
	"github.com/google/uuid"
)

const cyberspaceEvidenceReceiptTTL = 30 * time.Minute

type taskCyberspaceObservation struct {
	cyberspaceAssetObservation
	Asset      string `json:"asset"`
	Kind       string `json:"kind"`
	ProviderID string `json:"provider_id"`
}

type taskCyberspaceEvidence struct {
	taskCyberspaceObservation
	ID      string `json:"id"`
	AssetID int64  `json:"asset_id"`
}

type cyberspaceEvidenceReceipt struct {
	taskCyberspaceEvidence
	TaskID int64 `json:"task_id"`
}

func cyberspaceAssetLabel(asset cyberspaceTaskAsset) string {
	if asset.ip.IsValid() {
		return asset.ip.String()
	}
	return asset.domain
}

func cyberspaceReceiptMAC(key []byte, payload string) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte("disposition-cyberspace-evidence-v1\x00"))
	mac.Write([]byte(payload))
	return mac.Sum(nil)
}

func (s *Server) issueCyberspaceEvidenceReceipt(asset cyberspaceTaskAsset, providerID string, certificate bool, observation cyberspaceAssetObservation) (string, error) {
	key := s.jwtKeySnapshot()
	if len(key) == 0 {
		return "", errors.New("evidence receipt signing key unavailable")
	}
	id, err := uuid.NewRandom()
	if err != nil {
		return "", err
	}
	kind := "domain"
	if certificate {
		kind = "certificate"
	} else if asset.ip.IsValid() {
		kind = "ip"
	}
	receipt := cyberspaceEvidenceReceipt{TaskID: asset.taskID, taskCyberspaceEvidence: taskCyberspaceEvidence{
		ID: id.String(), AssetID: asset.id,
		taskCyberspaceObservation: taskCyberspaceObservation{
			cyberspaceAssetObservation: observation, Asset: cyberspaceAssetLabel(asset), Kind: kind, ProviderID: providerID,
		},
	}}
	data, err := json.Marshal(receipt)
	if err != nil {
		return "", err
	}
	payload := base64.RawURLEncoding.EncodeToString(data)
	signature := base64.RawURLEncoding.EncodeToString(cyberspaceReceiptMAC(key, payload))
	return payload + "." + signature, nil
}

func (s *Server) readCyberspaceEvidenceReceipt(token string, taskID int64, now time.Time) (cyberspaceEvidenceReceipt, bool) {
	var receipt cyberspaceEvidenceReceipt
	payload, signature, found := strings.Cut(token, ".")
	key := s.jwtKeySnapshot()
	mac, err := base64.RawURLEncoding.DecodeString(signature)
	if !found || len(key) == 0 || err != nil || !hmac.Equal(mac, cyberspaceReceiptMAC(key, payload)) {
		return receipt, false
	}
	data, err := base64.RawURLEncoding.DecodeString(payload)
	if err != nil || json.Unmarshal(data, &receipt) != nil || receipt.TaskID != taskID {
		return receipt, false
	}
	return receipt, !receipt.QueriedAt.IsZero() && !receipt.QueriedAt.After(now) && now.Sub(receipt.QueriedAt) <= cyberspaceEvidenceReceiptTTL
}

func decodeCyberspaceRequest(w http.ResponseWriter, r *http.Request, limit int64, value any) bool {
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, limit))
	decoder.DisallowUnknownFields()
	return decoder.Decode(value) == nil && decoder.Decode(new(any)) == io.EOF
}

func (s *Server) cyberspaceEvidenceTask(w http.ResponseWriter, r *http.Request) *db.Task {
	if s.cyberspace == nil || s.cyberspace.db == nil {
		writeErr(w, http.StatusServiceUnavailable, "任务证据库不可用")
		return nil
	}
	taskID, err := parseTaskID(r.PathValue("id"))
	if err != nil {
		writeErr(w, http.StatusBadRequest, "任务标识无效")
		return nil
	}
	task, err := s.cyberspace.db.GetTask(taskID)
	if err != nil {
		writeErr(w, http.StatusServiceUnavailable, "无法读取任务")
		return nil
	}
	if task == nil {
		writeErr(w, http.StatusNotFound, "任务不存在")
		return nil
	}
	w.Header().Set("Cache-Control", "no-store")
	return task
}

func (c *cyberspaceSearch) checkEvidenceAsset(ctx context.Context, taskID int64, evidence taskCyberspaceEvidence) (int, string) {
	asset, status, reason := c.readTaskPreviewAsset(ctx, taskID, evidence.AssetID)
	if status != http.StatusOK {
		return status, reason
	}
	if evidence.Asset != cyberspaceAssetLabel(asset) {
		return http.StatusConflict, "资产已变化，请重新核验"
	}
	hits, err := c.db.Assets().CheckAssetsIntercept(taskID, []int64{evidence.AssetID})
	if err != nil {
		return http.StatusServiceUnavailable, "无法检查资产拦截规则"
	}
	if len(hits) > 0 {
		return http.StatusForbidden, "当前资产受拦截规则限制"
	}
	return http.StatusOK, ""
}

func (s *Server) saveCyberspaceEvidence(w http.ResponseWriter, r *http.Request) {
	task := s.cyberspaceEvidenceTask(w, r)
	if task == nil {
		return
	}
	var input struct {
		Receipt string `json:"receipt"`
	}
	if !decodeCyberspaceRequest(w, r, 8<<10, &input) {
		writeErr(w, http.StatusBadRequest, "证据请求无效")
		return
	}
	receipt, ok := s.readCyberspaceEvidenceReceipt(input.Receipt, task.ID, time.Now())
	if !ok {
		writeErr(w, http.StatusBadRequest, "核验凭据无效或过期，请重新核验")
		return
	}
	if status, reason := s.cyberspace.checkEvidenceAsset(r.Context(), task.ID, receipt.taskCyberspaceEvidence); status != http.StatusOK {
		writeErr(w, status, reason)
		return
	}
	observation, err := json.Marshal(receipt.taskCyberspaceObservation)
	if err != nil {
		writeErr(w, http.StatusServiceUnavailable, "无法处理核验摘要")
		return
	}
	_, err = s.cyberspace.db.SaveTaskCyberspaceEvidence(r.Context(), task.ID, db.TaskCyberspaceEvidence{
		ID: receipt.ID, AssetID: receipt.AssetID, Observation: observation,
	})
	if errors.Is(err, db.ErrCyberspaceEvidenceUnavailable) {
		writeErr(w, http.StatusConflict, "任务或资产已移除")
		return
	}
	if err != nil {
		writeErr(w, http.StatusServiceUnavailable, "无法保存任务证据")
		return
	}
	writeJSON(w, http.StatusOK, receipt.taskCyberspaceEvidence)
}

func decodeCyberspaceEvidence(records []db.TaskCyberspaceEvidence) ([]taskCyberspaceEvidence, error) {
	result := make([]taskCyberspaceEvidence, 0, len(records))
	for _, record := range records {
		item := taskCyberspaceEvidence{ID: record.ID, AssetID: record.AssetID}
		if err := json.Unmarshal(record.Observation, &item.taskCyberspaceObservation); err != nil {
			return nil, err
		}
		result = append(result, item)
	}
	return result, nil
}
