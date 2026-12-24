package cveintel

import (
	"math"
	"strings"
)

// ScoreAutumnRisk computes the deterministic Autumn Composite Risk Score (0–100)
// combining CVSS (v4.0 preferred, v3.1 fallback), EPSS exploitation probability,
// CISA KEV active exploitation status, asset exposure & criticality, verification
// proof confidence, zero-day/patch status, and documented compensating controls.
func ScoreAutumnRisk(in AutumnRiskInput) AutumnRiskResult {
	res := AutumnRiskResult{
		Breakdown: map[string]float64{},
		Rationale: []string{},
	}

	// 1. Base CVSS component (max 45 points)
	bestCVSS := 0.0
	switch {
	case in.CVSSV4Score > 0:
		bestCVSS = math.Min(10.0, in.CVSSV4Score)
		res.CVSSVersionUsed = "4.0"
	case in.CVSSV31Score > 0:
		bestCVSS = math.Min(10.0, in.CVSSV31Score)
		res.CVSSVersionUsed = "3.1"
	default:
		switch strings.ToLower(strings.TrimSpace(in.Severity)) {
		case "critical":
			bestCVSS = 9.5
		case "high":
			bestCVSS = 7.5
		case "medium":
			bestCVSS = 5.0
		case "low":
			bestCVSS = 2.5
		default:
			bestCVSS = 0.0
		}
		if bestCVSS > 0 {
			res.CVSSVersionUsed = "estimated"
		}
	}
	cvssPts := (bestCVSS / 10.0) * 45.0
	res.Breakdown["cvss"] = round2(cvssPts)

	// 2. EPSS likelihood component (max 20 points)
	epss := math.Max(0.0, math.Min(1.0, in.EPSSScore))
	epssPts := epss * 20.0
	if in.EPSSPercentile >= 0.90 && epssPts < 12.0 {
		epssPts = math.Min(20.0, epssPts+3.0)
		res.Rationale = append(res.Rationale, "EPSS percentile >= 90th boosted likelihood score")
	}
	res.Breakdown["epss"] = round2(epssPts)

	// 3. CISA KEV active exploitation bonus (+20 pts, +5 known ransomware)
	kevPts := 0.0
	if in.IsKEV {
		kevPts = 20.0
		res.Rationale = append(res.Rationale, "CISA KEV listed: active exploitation confirmed (enforces P0/48h floor)")
		if strings.EqualFold(strings.TrimSpace(in.KEVRansomware), "Known") {
			kevPts += 5.0
			res.Rationale = append(res.Rationale, "CISA KEV known ransomware campaign use (+5)")
		}
	}
	res.Breakdown["kev"] = kevPts

	// 4. Exposure + asset criticality (max 15 points)
	expPts := 4.0
	switch strings.ToLower(strings.TrimSpace(in.Exposure)) {
	case "external", "internet", "public":
		expPts = 8.0
	case "internal", "intranet":
		expPts = 3.0
	case "isolated", "airgapped", "offline":
		expPts = 1.0
	}
	critPts := 3.0
	switch strings.ToLower(strings.TrimSpace(in.Criticality)) {
	case "critical":
		critPts = 7.0
	case "high":
		critPts = 5.0
	case "medium":
		critPts = 3.0
	case "low":
		critPts = 1.0
	}
	envPts := expPts + critPts
	res.Breakdown["exposure_criticality"] = envPts

	raw := cvssPts + epssPts + kevPts + envPts

	// 5. Zero-day / unpatched risk flag (+5)
	zeroDay := in.ZeroDayRisk || (!in.PatchAvailable && strings.TrimSpace(in.FixedVersion) == "" && bestCVSS >= 7.0)
	res.ZeroDayRisk = zeroDay
	if zeroDay {
		raw += 5.0
		res.Breakdown["zero_day_bonus"] = 5.0
		res.Rationale = append(res.Rationale, "No published patch/fixed version yet (+5 zero-day risk flag)")
	}

	// 6. Proof confidence modifier (never reduces KEV below P0 floor)
	proofMod := 1.0
	switch strings.ToLower(strings.TrimSpace(in.ProofGrade)) {
	case "strong":
		proofMod = 1.0
	case "moderate":
		proofMod = 0.95
	case "weak":
		proofMod = 0.78
		res.Rationale = append(res.Rationale, "Weak proof grade: applied 0.78 confidence factor pending verification")
	}
	if !in.IsKEV {
		raw *= proofMod
	}

	// 7. Compensating controls residual adjustment (-15% only for concrete documented controls; never hides KEV)
	cc := strings.ToLower(strings.TrimSpace(in.CompensatingControls))
	if cc != "" && cc != "tbd" && cc != "none" && cc != "n/a" && cc != "na" && cc != "unknown" && cc != "-" {
		reduction := raw * 0.15
		raw -= reduction
		res.Breakdown["compensating_controls"] = -round2(reduction)
		res.Rationale = append(res.Rationale, "Documented compensating controls reduced residual score by 15%")
	}

	if raw > 100.0 {
		raw = 100.0
	}
	if raw < 0.0 {
		raw = 0.0
	}
	res.Score = round2(raw)

	// Priority tier & SLA window
	switch {
	case in.IsKEV:
		res.Tier = "P0"
		res.SeverityLabel = "critical"
		res.SLADays = 2
		res.SLAHours = 48
		if res.Score < 85.0 {
			res.Score = 85.0
		}
	case res.Score >= 85.0:
		res.Tier = "P0"
		res.SeverityLabel = "critical"
		res.SLADays = 7
		res.SLAHours = 168
	case res.Score >= 65.0:
		res.Tier = "P1"
		res.SeverityLabel = "high"
		res.SLADays = 14
		res.SLAHours = 336
	case res.Score >= 40.0:
		res.Tier = "P2"
		res.SeverityLabel = "medium"
		res.SLADays = 30
		res.SLAHours = 720
	case res.Score >= 20.0:
		res.Tier = "P3"
		res.SeverityLabel = "low"
		res.SLADays = 90
		res.SLAHours = 2160
	default:
		res.Tier = "P4"
		res.SeverityLabel = "low"
		res.SLADays = 180
		res.SLAHours = 4320
	}
	return res
}

// AnalyzeFalsePositive runs non-destructive rule checks to highlight likely false positives (feature 52).
func AnalyzeFalsePositive(in FalsePositiveInput) FalsePositiveAnalysis {
	out := FalsePositiveAnalysis{Confidence: "low", Reasons: []string{}}
	if strings.EqualFold(in.BackportStatus, "backported") {
		out.LikelyFalsePositive = true
		out.Confidence = "high"
		out.Reasons = append(out.Reasons, "Distribution security tracker indicates CVE fix is backported into the installed package")
	}
	if in.InstalledVersion != "" && in.FixedVersion != "" {
		if cmp, ok := CompareVersions(in.InstalledVersion, in.FixedVersion); ok && cmp >= 0 {
			out.LikelyFalsePositive = true
			out.Confidence = "high"
			out.Reasons = append(out.Reasons, "Installed version ("+in.InstalledVersion+") is >= fixed version ("+in.FixedVersion+")")
		}
	}
	if in.Reachable != nil && !*in.Reachable {
		out.Reasons = append(out.Reasons, "Vulnerable code path reported as unreachable from static/call-graph analysis")
		if !out.LikelyFalsePositive {
			out.Confidence = "medium"
		}
	}
	if strings.EqualFold(in.Exposure, "isolated") {
		out.Reasons = append(out.Reasons, "Asset exposure is isolated/air-gapped (reduced exploitability; verify local risk before closing)")
	}
	if strings.EqualFold(in.ProofGrade, "weak") {
		out.Reasons = append(out.Reasons, "Finding relies on weak/banner-only proof and requires verifier_worker confirmation")
	}
	return out
}

func round2(v float64) float64 {
	return math.Round(v*100) / 100
}
