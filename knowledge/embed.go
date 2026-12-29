package knowledge

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/http"
	"strings"
	"time"
)

// Embedder 把文本转成向量。配置了嵌入模型时由 server 注入 HTTPEmbedder；
// 未配置时检索自动退化为纯关键词（BM25）模式，知识库仍然可用。
type Embedder interface {
	Embed(ctx context.Context, texts []string) ([][]float32, error)
	Model() string
}

// HTTPEmbedder 调用 OpenAI 兼容的 /embeddings 接口（SiliconFlow、OpenAI、通义等均支持该协议）。
type HTTPEmbedder struct {
	BaseURL   string
	APIKey    string
	ModelName string
	Client    *http.Client
	BatchSize int
}

const (
	embedDefaultBatch   = 16
	embedDefaultTimeout = 60 * time.Second
	embedMaxResponse    = 32 << 20 // 32MB，防止异常响应撑爆内存
)

func (e *HTTPEmbedder) Model() string {
	if e == nil {
		return ""
	}
	return strings.TrimSpace(e.ModelName)
}

// Embed 分批请求向量接口。返回顺序与输入 texts 一一对应。
func (e *HTTPEmbedder) Embed(ctx context.Context, texts []string) ([][]float32, error) {
	if e == nil {
		return nil, fmt.Errorf("未配置向量模型")
	}
	if len(texts) == 0 {
		return nil, nil
	}
	base := strings.TrimRight(strings.TrimSpace(e.BaseURL), "/")
	model := strings.TrimSpace(e.ModelName)
	if base == "" || model == "" {
		return nil, fmt.Errorf("向量模型配置不完整（需要 Base URL 与模型名）")
	}
	endpoint := base + "/embeddings"
	if strings.HasSuffix(base, "/embeddings") {
		endpoint = base
	}
	client := e.Client
	if client == nil {
		client = &http.Client{Timeout: embedDefaultTimeout}
	}
	batch := e.BatchSize
	if batch <= 0 {
		batch = embedDefaultBatch
	}
	out := make([][]float32, 0, len(texts))
	for start := 0; start < len(texts); start += batch {
		end := start + batch
		if end > len(texts) {
			end = len(texts)
		}
		vecs, err := e.embedBatch(ctx, client, endpoint, model, texts[start:end])
		if err != nil {
			return nil, err
		}
		out = append(out, vecs...)
	}
	return out, nil
}

func (e *HTTPEmbedder) embedBatch(ctx context.Context, client *http.Client, endpoint, model string, batch []string) ([][]float32, error) {
	payload, err := json.Marshal(map[string]any{
		"model": model,
		"input": batch,
	})
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(payload))
	if err != nil {
		return nil, fmt.Errorf("构造向量请求失败: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	if key := strings.TrimSpace(e.APIKey); key != "" {
		req.Header.Set("Authorization", "Bearer "+key)
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("请求向量接口失败: %w", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, embedMaxResponse))
	if err != nil {
		return nil, fmt.Errorf("读取向量响应失败: %w", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		msg := strings.TrimSpace(string(body))
		if len([]rune(msg)) > 300 {
			msg = string([]rune(msg)[:300]) + "…"
		}
		return nil, fmt.Errorf("向量接口返回 %d: %s", resp.StatusCode, msg)
	}
	var parsed struct {
		Data []struct {
			Index     int       `json:"index"`
			Embedding []float32 `json:"embedding"`
		} `json:"data"`
	}
	if err := json.Unmarshal(body, &parsed); err != nil {
		return nil, fmt.Errorf("解析向量响应失败: %w", err)
	}
	if len(parsed.Data) != len(batch) {
		return nil, fmt.Errorf("向量接口返回条数不符：期望 %d，实际 %d", len(batch), len(parsed.Data))
	}
	out := make([][]float32, len(batch))
	for i, item := range parsed.Data {
		idx := item.Index
		if idx < 0 || idx >= len(batch) || out[idx] != nil {
			idx = i
		}
		if out[idx] != nil {
			return nil, fmt.Errorf("向量接口返回了重复的 index")
		}
		if len(item.Embedding) == 0 {
			return nil, fmt.Errorf("向量接口返回了空向量（index=%d）", idx)
		}
		out[idx] = item.Embedding
	}
	for i, v := range out {
		if len(v) == 0 {
			return nil, fmt.Errorf("向量接口缺少第 %d 条结果", i)
		}
	}
	return out, nil
}

// EncodeEmbedding 把向量编码为小端 float32 字节串，便于存进 BYTEA。
func EncodeEmbedding(v []float32) []byte {
	if len(v) == 0 {
		return nil
	}
	buf := make([]byte, len(v)*4)
	for i, f := range v {
		binary.LittleEndian.PutUint32(buf[i*4:], math.Float32bits(f))
	}
	return buf
}

// DecodeEmbedding 解码 EncodeEmbedding 的结果；长度不是 4 的倍数时返回 nil。
func DecodeEmbedding(b []byte) []float32 {
	if len(b) == 0 || len(b)%4 != 0 {
		return nil
	}
	out := make([]float32, len(b)/4)
	for i := range out {
		out[i] = math.Float32frombits(binary.LittleEndian.Uint32(b[i*4:]))
	}
	return out
}

// Cosine 计算两个向量的余弦相似度；维度不一致或零向量返回 0。
func Cosine(a, b []float32) float64 {
	if len(a) == 0 || len(a) != len(b) {
		return 0
	}
	var dot, na, nb float64
	for i := range a {
		x, y := float64(a[i]), float64(b[i])
		dot += x * y
		na += x * x
		nb += y * y
	}
	if na == 0 || nb == 0 {
		return 0
	}
	return dot / (math.Sqrt(na) * math.Sqrt(nb))
}
