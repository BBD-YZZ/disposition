package server

import "strconv"

type cyberspaceModelEvidence struct {
	ID string `json:"id"`
	taskCyberspaceObservation
}

type cyberspaceModelInput struct {
	Evidence []cyberspaceModelEvidence `json:"evidence"`
	Facts    []citedCyberspaceText     `json:"facts"`
	Previous []citedCyberspaceText     `json:"previous_conclusions,omitempty"`
	NewIDs   []string                  `json:"new_evidence_ids,omitempty"`
}

type cyberspaceReviewRefs struct {
	aliases []string
	byAlias map[string]string
}

func buildCyberspaceModelInput(evidence []taskCyberspaceEvidence, facts, previous []citedCyberspaceText, newIDs []string) (cyberspaceModelInput, cyberspaceReviewRefs) {
	// Short references leave the persisted identifiers out of the prompt and reduce citation transcription errors.
	refs := cyberspaceReviewRefs{aliases: make([]string, 0, len(evidence)), byAlias: make(map[string]string, len(evidence))}
	byID := make(map[string]string, len(evidence))
	input := cyberspaceModelInput{Evidence: make([]cyberspaceModelEvidence, 0, len(evidence))}
	for i, item := range evidence {
		alias := "E" + strconv.Itoa(i+1)
		refs.aliases = append(refs.aliases, alias)
		refs.byAlias[alias] = item.ID
		byID[item.ID] = alias
		input.Evidence = append(input.Evidence, cyberspaceModelEvidence{ID: alias, taskCyberspaceObservation: item.taskCyberspaceObservation})
	}
	input.Facts = translateCyberspaceCitations(facts, byID)
	input.Previous = translateCyberspaceCitations(previous, byID)
	for _, id := range newIDs {
		input.NewIDs = append(input.NewIDs, byID[id])
	}
	return input, refs
}

func translateCyberspaceCitations(items []citedCyberspaceText, lookup map[string]string) []citedCyberspaceText {
	if len(items) == 0 {
		return items
	}
	translated := make([]citedCyberspaceText, 0, len(items))
	for _, item := range items {
		ids := make([]string, 0, len(item.EvidenceIDs))
		for _, id := range item.EvidenceIDs {
			ids = append(ids, lookup[id])
		}
		translated = append(translated, citedCyberspaceText{Text: item.Text, EvidenceIDs: ids})
	}
	return translated
}

func (refs cyberspaceReviewRefs) restoreResult(result *cyberspaceReviewResult) {
	result.Conclusions = translateCyberspaceCitations(result.Conclusions, refs.byAlias)
	result.Conflicts = translateCyberspaceCitations(result.Conflicts, refs.byAlias)
	result.Gaps = translateCyberspaceCitations(result.Gaps, refs.byAlias)
	if result.Change != nil {
		for i, alias := range result.Change.EvidenceIDs {
			result.Change.EvidenceIDs[i] = refs.byAlias[alias]
		}
	}
	if result.Next != nil {
		result.Next.EvidenceID = refs.byAlias[result.Next.EvidenceID]
	}
}
