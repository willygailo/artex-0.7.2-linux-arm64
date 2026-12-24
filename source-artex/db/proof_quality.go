package db

import (
	"crypto/sha256"
	"encoding/hex"
	"slices"
	"strings"
)

// Proof quality grades for findings.
const (
	ProofGradeStrong   = "strong"
	ProofGradeModerate = "moderate"
	ProofGradeWeak     = "weak"
)

// ComputeProofGrade classifies the verifiability of a finding's proof-of-concept:
//   - strong: concrete proof output + linked proof/verification traffic snapshot
//     OR verifier-confirmed finding with non-empty command + observed output.
//   - moderate: concrete verbatim observed/evidence output (>= 24 chars) plus a
//     reproducible command, steps, or file:line reference (non-HTTP/TCP/SAST).
//   - weak: empty or prose-only claim lacking reproducible proof.
func ComputeProofGrade(f *DBFinding) string {
	if f == nil {
		return ProofGradeWeak
	}
	observed := strings.TrimSpace(f.PoCObserved)
	if observed == "" {
		observed = strings.TrimSpace(f.Evidence)
	}
	hasConcreteOutput := len([]rune(observed)) >= 24

	hasTrafficProof := false
	for _, b := range f.TrafficBindings {
		if b.Role == "proof" || b.Role == "verification" {
			if b.Snapshot.ReqHash != "" || b.Snapshot.RespHash != "" || b.Snapshot.URL != "" {
				hasTrafficProof = true
				break
			}
		}
	}
	hasRepro := strings.TrimSpace(f.PoCCommand) != "" || strings.TrimSpace(f.PoCSteps) != ""
	hasFileLine := strings.Contains(observed, ":") && (strings.Contains(observed, "/") || strings.Contains(observed, ".go") || strings.Contains(observed, ".py") || strings.Contains(observed, ".js") || strings.Contains(observed, ".ts") || strings.Contains(observed, ".yml") || strings.Contains(observed, ".yaml") || strings.Contains(observed, ".tf") || strings.Contains(observed, ".env"))

	if strings.EqualFold(f.VerificationState, "refuted") || strings.EqualFold(f.VerificationState, "false_positive") {
		return ProofGradeWeak
	}
	isConfirmed := strings.EqualFold(f.VerificationState, "confirmed")
	if hasConcreteOutput && hasTrafficProof {
		if isConfirmed {
			return ProofGradeStrong
		}
		return ProofGradeModerate
	}
	if hasConcreteOutput && isConfirmed && hasRepro {
		return ProofGradeStrong
	}
	if hasConcreteOutput && (hasRepro || hasFileLine || len(f.TrafficBindings) > 0) {
		return ProofGradeModerate
	}
	return ProofGradeWeak
}

// ComputeProofHash returns a deterministic SHA-256 hex digest over normalized
// finding identity, verification state, PoC proof fields, and sorted traffic
// snapshot hashes/IDs for tamper-evident reports.
func ComputeProofHash(f *DBFinding) string {
	if f == nil {
		return ""
	}
	var parts []string
	parts = append(parts,
		strings.ToLower(strings.TrimSpace(f.Severity)),
		strings.TrimSpace(f.Name),
		strings.TrimSpace(f.VulnClass),
		strings.ToLower(strings.TrimSpace(f.VerificationState)),
		strings.TrimSpace(f.PoCSteps),
		strings.TrimSpace(f.PoCCommand),
		strings.TrimSpace(f.PoCBaseline),
		strings.TrimSpace(f.PoCObserved),
		strings.TrimSpace(f.Evidence),
	)
	tHashes := make([]string, 0, len(f.TrafficBindings))
	for _, b := range f.TrafficBindings {
		tHashes = append(tHashes, b.Role+"|"+b.Snapshot.URL+"|"+b.Snapshot.ReqHash+"|"+b.Snapshot.RespHash)
	}
	slices.Sort(tHashes)
	parts = append(parts, tHashes...)
	sum := sha256.Sum256([]byte(strings.Join(parts, "\n---\n")))
	return hex.EncodeToString(sum[:])
}
