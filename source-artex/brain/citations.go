package brain

import (
	"encoding/hex"
	"regexp"
	"strings"
)

var (
	reCVEID  = regexp.MustCompile(`\bCVE-\d{4}-\d{4,7}\b`)
	reSHA256 = regexp.MustCompile(`\b[a-f0-9]{64}\b`)
)

// ExtractCitations discovers CVE IDs and SHA-256 evidence hashes referenced in
// text and verifies them against caller-provided lookup sets.
func ExtractCitations(text string, knownCVEs, knownEvidenceHashes map[string]bool) []Citation {
	seen := map[string]bool{}
	var out []Citation

	for _, cve := range reCVEID.FindAllString(strings.ToUpper(text), -1) {
		key := "cve:" + cve
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, Citation{
			Kind:   "cve",
			Ref:    cve,
			Exists: knownCVEs[cve],
		})
	}
	for _, h := range reSHA256.FindAllString(strings.ToLower(text), -1) {
		if _, err := hex.DecodeString(h); err != nil {
			continue
		}
		key := "evidence:" + h
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, Citation{
			Kind:   "evidence_sha256",
			Ref:    h,
			Exists: knownEvidenceHashes[h],
		})
	}
	return out
}

// CitationCoverage returns the fraction of citations that resolve cleanly.
// Returns 1.0 when there are no citations to avoid divide-by-zero distortion.
func CitationCoverage(cites []Citation) float64 {
	if len(cites) == 0 {
		return 1.0
	}
	valid := 0
	for _, c := range cites {
		if c.Exists {
			valid++
		}
	}
	return float64(valid) / float64(len(cites))
}
