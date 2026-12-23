package brain

import (
	"github.com/Autumn-27/artex/cveintel"
)

// CorrelateAssetAdvisory deterministically computes risk priority, SLA, and
// false-positive likelihood using cveintel without relying on LLM estimation.
func CorrelateAssetAdvisory(asset AssetCandidate, adv AdvisoryInput) CorrelationResult {
	risk := cveintel.ScoreAutumnRisk(cveintel.AutumnRiskInput{
		Severity:       adv.Severity,
		CVSSV31Score:   adv.CVSSV31Score,
		CVSSV4Score:    adv.CVSSV4Score,
		EPSSScore:      adv.EPSSScore,
		EPSSPercentile: adv.EPSSPercentile,
		IsKEV:          adv.IsKEV,
		KEVRansomware:  adv.KEVRansomware,
		Exposure:       asset.Exposure,
		Criticality:    asset.Criticality,
		ProofGrade:     "moderate",
		PatchAvailable: adv.PatchAvailable,
		FixedVersion:   adv.FixedVersion,
		ZeroDayRisk:    adv.ZeroDayRisk,
	})
	fp := cveintel.AnalyzeFalsePositive(cveintel.FalsePositiveInput{
		InstalledVersion: asset.InstalledVersion,
		FixedVersion:     adv.FixedVersion,
		Ecosystem:        asset.Ecosystem,
		BackportStatus:   asset.BackportStatus,
		Exposure:         asset.Exposure,
		ProofGrade:       "moderate",
		Reachable:        asset.Reachable,
	})
	return CorrelationResult{
		AssetID:       asset.ID,
		AssetName:     asset.Name,
		CVEID:         adv.CVEID,
		RiskScore:     risk.Score,
		Tier:          risk.Tier,
		SLADays:       risk.SLADays,
		LikelyFP:      fp.LikelyFalsePositive,
		FPConfidence:  fp.Confidence,
		FPReasons:     fp.Reasons,
		RiskRationale: risk.Rationale,
	}
}
