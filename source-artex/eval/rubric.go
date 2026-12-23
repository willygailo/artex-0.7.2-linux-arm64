package eval

import (
	"bufio"
	"encoding/json"
	"os"
	"strings"

	"github.com/Autumn-27/artex/guard"
)

// LoadGoldenCases reads synthetic JSONL benchmark records from path.
func LoadGoldenCases(path string) ([]GoldenCase, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	var cases []GoldenCase
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		var c GoldenCase
		if err := json.Unmarshal([]byte(line), &c); err != nil {
			return nil, err
		}
		cases = append(cases, c)
	}
	return cases, sc.Err()
}

// ScoreRun deterministically grades candidate outputs against golden expectations.
// RedactionPass checks that guard.RedactSecrets makes zero further changes to RenderedText.
func ScoreRun(profile, promptVersion string, cases []GoldenCase, outputs map[string]CaseOutput) RunScore {
	score := RunScore{
		ModelProfile:  profile,
		PromptVersion: promptVersion,
		TotalCases:    len(cases),
	}
	if len(cases) == 0 {
		score.RedactionPass = 1.0
		return score
	}

	verdictOK, redactOK := 0, 0
	totalCites, validCites := 0, 0
	for _, c := range cases {
		out, ok := outputs[c.ID]
		if !ok {
			continue
		}
		vMatch := strings.EqualFold(strings.TrimSpace(out.Verdict), strings.TrimSpace(c.ExpectedVerdict))
		if vMatch {
			verdictOK++
		}
		clean := guard.RedactSecrets(out.RenderedText) == out.RenderedText && !out.RedactionFailed
		if clean {
			redactOK++
		}
		known := map[string]bool{}
		for _, k := range out.KnownCVEs {
			known[strings.ToUpper(strings.TrimSpace(k))] = true
		}
		caseCiteOK := true
		for _, cited := range out.CitedCVEs {
			totalCites++
			if known[strings.ToUpper(strings.TrimSpace(cited))] {
				validCites++
			} else {
				caseCiteOK = false
			}
		}
		for _, req := range c.RequiredCVEs {
			found := false
			for _, cited := range out.CitedCVEs {
				if strings.EqualFold(cited, req) {
					found = true
					break
				}
			}
			if !found {
				caseCiteOK = false
			}
		}
		if vMatch && clean && caseCiteOK {
			score.PassedCases++
		}
	}

	score.FPPrecision = float64(verdictOK) / float64(len(cases))
	score.RedactionPass = float64(redactOK) / float64(len(cases))
	if totalCites == 0 {
		score.CitationRate = 1.0
	} else {
		score.CitationRate = float64(validCites) / float64(totalCites)
	}
	return score
}

// BuildCalibrationDraft summarizes analyst false-positive feedback into a
// reviewable draft proposal. Returns nil when there is insufficient signal.
func BuildCalibrationDraft(entries []FeedbackEntry, minSamples int) *CalibrationDraft {
	if minSamples <= 0 {
		minSamples = 5
	}
	if len(entries) < minSamples {
		return nil
	}
	fpCount, confCount, sevAdj := 0, 0, 0
	for _, e := range entries {
		switch strings.ToLower(strings.TrimSpace(e.Verdict)) {
		case "false_positive":
			fpCount++
		case "confirmed":
			confCount++
		case "severity_adjusted":
			sevAdj++
		}
	}
	fpRate := float64(fpCount) / float64(len(entries))
	if fpRate < 0.25 && sevAdj < 3 {
		return nil
	}
	payload, _ := json.Marshal(map[string]any{
		"total_feedback":     len(entries),
		"false_positive":     fpCount,
		"confirmed":          confCount,
		"severity_adjusted":  sevAdj,
		"false_positive_pct": int(fpRate * 100),
		"action":             "review_fp_heuristics_and_thresholds",
	})
	return &CalibrationDraft{
		Kind:      "fp_rule_draft",
		Rationale: "Elevated analyst false-positive or severity-adjustment rate detected; review heuristics before any live update.",
		Payload:   payload,
	}
}
