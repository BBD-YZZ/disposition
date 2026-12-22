package server

import (
	"context"
	"fmt"
	"net/http"
	"slices"
	"strings"
)

func cyberspaceEvidenceSubject(item taskCyberspaceEvidence) string {
	switch item.Kind {
	case "certificate":
		return "公网 IP " + item.Asset + " 上的指定证书"
	case "ip":
		return "公网 IP " + item.Asset
	default:
		return "域名 " + item.Asset
	}
}

func cyberspaceReviewFacts(evidence []taskCyberspaceEvidence) []citedCyberspaceText {
	facts := make([]citedCyberspaceText, 0, len(evidence))
	for _, item := range evidence {
		subject := cyberspaceEvidenceSubject(item)
		var text string
		switch item.Status {
		case "observed":
			text = fmt.Sprintf("%s 的索引存在%s的历史记录。", item.Provider, subject)
			if item.ObservedAt == nil {
				text += "供应商观测时间未知。"
			}
		case "no_record":
			text = fmt.Sprintf("%s 本次查询未返回%s的记录。该结果仅适用于此来源。", item.Provider, subject)
		default:
			if item.Reason == "rate_limited" {
				text = fmt.Sprintf("%s 本次查询受限流影响，无法核验%s。", item.Provider, subject)
			} else {
				text = fmt.Sprintf("%s 本次查询无法核验%s。", item.Provider, subject)
			}
		}
		facts = append(facts, citedCyberspaceText{Text: text, EvidenceIDs: []string{item.ID}})
	}
	return facts
}

func cyberspaceFactChange(evidence []taskCyberspaceEvidence, newIDs []string) *citedCyberspaceText {
	var newlyObserved []taskCyberspaceEvidence
	for _, item := range evidence {
		if item.Status == "observed" && slices.Contains(newIDs, item.ID) {
			newlyObserved = append(newlyObserved, item)
		}
	}
	if len(newlyObserved) == 0 {
		return &citedCyberspaceText{Text: "新增查询未提供历史收录依据，结果仍需按各自来源解释。", EvidenceIDs: newIDs}
	}
	var changes, refs []string
	for _, item := range newlyObserved {
		alreadyObserved := slices.ContainsFunc(evidence, func(other taskCyberspaceEvidence) bool {
			return other.AssetID == item.AssetID && other.Kind == item.Kind && other.Status == "observed" && !slices.Contains(newIDs, other.ID)
		})
		if alreadyObserved {
			changes = append(changes, fmt.Sprintf("%s 为%s补充了一条历史记录。", item.Provider, cyberspaceEvidenceSubject(item)))
		} else {
			changes = append(changes, fmt.Sprintf("新增的 %s 记录使%s的历史收录有了依据。", item.Provider, cyberspaceEvidenceSubject(item)))
		}
		refs = append(refs, item.ID)
	}
	changes = append(changes, "当前可达性仍需独立证据。")
	return &citedCyberspaceText{Text: strings.Join(changes, ""), EvidenceIDs: refs}
}

func (c *cyberspaceSearch) resolveReviewNextCheck(ctx context.Context, taskID int64, evidence []taskCyberspaceEvidence, suggested *cyberspaceNextCheck) *cyberspaceNextCheck {
	if suggested != nil && suggested.Kind != "corroborate" {
		return suggested
	}
	if next := c.corroborationSuggestion(ctx, taskID, evidence); next != nil {
		return next
	}
	for _, item := range evidence {
		if item.Status == "observed" && item.ObservedAt == nil {
			return &cyberspaceNextCheck{Kind: "review_observed_at", EvidenceID: item.ID}
		}
	}
	return nil
}

func (c *cyberspaceSearch) corroborationSuggestion(ctx context.Context, taskID int64, evidence []taskCyberspaceEvidence) *cyberspaceNextCheck {
	for _, item := range evidence {
		if item.Status == "observed" {
			continue
		}
		asset, status, _ := c.readTaskPreviewAsset(ctx, taskID, item.AssetID)
		if status != http.StatusOK {
			continue
		}
		for _, provider := range cyberspaceProviders {
			if !asset.providerSelected(provider.id) || !asset.lookupReady(provider.id, item.Kind == "certificate") {
				continue
			}
			used := slices.ContainsFunc(evidence, func(other taskCyberspaceEvidence) bool {
				return other.AssetID == item.AssetID && other.Kind == item.Kind && other.ProviderID == provider.id
			})
			if used {
				continue
			}
			config, _, err := c.read(provider.id)
			if err == nil && config.Enabled {
				return &cyberspaceNextCheck{Kind: "corroborate", EvidenceID: item.ID}
			}
		}
	}
	return nil
}
