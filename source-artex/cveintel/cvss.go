package cveintel

import (
	"fmt"
	"math"
	"strings"
)

// roundupCVSS implements the FIRST CVSS v3.1 Roundup function (ceiling to 1 decimal place).
func roundupCVSS(val float64) float64 {
	intInput := math.Round(val * 100000)
	if math.Mod(intInput, 10000) == 0 {
		return intInput / 100000.0
	}
	return (math.Floor(intInput/10000) + 1) / 10.0
}

// SeverityFromScore maps a 0.0–10.0 CVSS score to qualitative severity.
func SeverityFromScore(score float64) string {
	switch {
	case score >= 9.0:
		return "critical"
	case score >= 7.0:
		return "high"
	case score >= 4.0:
		return "medium"
	case score > 0.0:
		return "low"
	default:
		return "none"
	}
}

// ParseCVSS parses a CVSS v3.1 or v4.0 vector string and returns its score & metrics.
// For v3.1, the exact FIRST base-score formula is computed.
// For v4.0, if officialScore > 0 is supplied (from NVD/CVE.org/GHSA), it is kept verbatim;
// otherwise a transparent base estimate is computed and marked Estimated=true.
func ParseCVSS(vector string, officialScore float64) (CVSSResult, error) {
	v := strings.TrimSpace(vector)
	if strings.HasPrefix(v, "CVSS:3.1/") || strings.HasPrefix(v, "CVSS:3.0/") {
		return parseCVSSV31(v)
	}
	if strings.HasPrefix(v, "CVSS:4.0/") {
		return parseCVSSV40(v, officialScore)
	}
	if v == "" && officialScore > 0 {
		return CVSSResult{
			Version:   "unknown",
			Score:     math.Min(10.0, math.Max(0.0, officialScore)),
			Severity:  SeverityFromScore(officialScore),
			Estimated: true,
		}, nil
	}
	return CVSSResult{}, fmt.Errorf("unsupported CVSS vector %q", v)
}

func parseVectorMetrics(v string) map[string]string {
	parts := strings.Split(v, "/")
	m := make(map[string]string, len(parts))
	for _, p := range parts[1:] {
		k, val, ok := strings.Cut(p, ":")
		if ok && k != "" && val != "" {
			m[strings.ToUpper(strings.TrimSpace(k))] = strings.ToUpper(strings.TrimSpace(val))
		}
	}
	return m
}

func parseCVSSV31(v string) (CVSSResult, error) {
	m := parseVectorMetrics(v)
	avW := map[string]float64{"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}
	acW := map[string]float64{"L": 0.77, "H": 0.44}
	uiW := map[string]float64{"N": 0.85, "R": 0.62}
	ciaW := map[string]float64{"N": 0.0, "L": 0.22, "H": 0.56}

	av, ok1 := avW[m["AV"]]
	ac, ok2 := acW[m["AC"]]
	ui, ok3 := uiW[m["UI"]]
	c, ok4 := ciaW[m["C"]]
	i, ok5 := ciaW[m["I"]]
	a, ok6 := ciaW[m["A"]]
	scope := m["S"]
	prKey := m["PR"]
	if !ok1 || !ok2 || !ok3 || !ok4 || !ok5 || !ok6 || (scope != "U" && scope != "C") {
		return CVSSResult{}, fmt.Errorf("incomplete CVSS v3.1 vector %q", v)
	}
	prTable := map[string]float64{"N": 0.85, "L": 0.62, "H": 0.27}
	if scope == "C" {
		prTable = map[string]float64{"N": 0.85, "L": 0.68, "H": 0.50}
	}
	pr, okPR := prTable[prKey]
	if !okPR {
		return CVSSResult{}, fmt.Errorf("invalid PR metric %q in CVSS v3.1 vector", prKey)
	}

	iss := 1.0 - ((1.0 - c) * (1.0 - i) * (1.0 - a))
	var impact float64
	if scope == "U" {
		impact = 6.42 * iss
	} else {
		impact = 7.52*(iss-0.029) - 3.25*math.Pow(iss-0.02, 15)
	}
	exploitability := 8.22 * av * ac * pr * ui
	score := 0.0
	if impact > 0 {
		if scope == "U" {
			score = roundupCVSS(math.Min(impact+exploitability, 10.0))
		} else {
			score = roundupCVSS(math.Min(1.08*(impact+exploitability), 10.0))
		}
	}
	ver := "3.1"
	if strings.HasPrefix(v, "CVSS:3.0/") {
		ver = "3.0"
	}
	return CVSSResult{
		Version:  ver,
		Vector:   v,
		Score:    score,
		Severity: SeverityFromScore(score),
		Metrics:  m,
	}, nil
}

func parseCVSSV40(v string, officialScore float64) (CVSSResult, error) {
	m := parseVectorMetrics(v)
	required := []string{"AV", "AC", "AT", "PR", "UI", "VC", "VI", "VA", "SC", "SI", "SA"}
	for _, k := range required {
		if m[k] == "" {
			return CVSSResult{}, fmt.Errorf("CVSS v4.0 vector missing required metric %s", k)
		}
	}
	if officialScore > 0 {
		s := math.Round(math.Min(10.0, officialScore)*10) / 10
		return CVSSResult{
			Version:  "4.0",
			Vector:   v,
			Score:    s,
			Severity: SeverityFromScore(s),
			Metrics:  m,
		}, nil
	}
	// Transparent fallback estimate when only the v4.0 vector string is available
	// without an official FIRST/NVD MacroVector score.
	av := map[string]float64{"N": 1.0, "A": 0.8, "L": 0.65, "P": 0.35}[m["AV"]]
	ac := map[string]float64{"L": 1.0, "H": 0.72}[m["AC"]]
	at := map[string]float64{"N": 1.0, "P": 0.78}[m["AT"]]
	pr := map[string]float64{"N": 1.0, "L": 0.82, "H": 0.60}[m["PR"]]
	ui := map[string]float64{"N": 1.0, "P": 0.88, "A": 0.75}[m["UI"]]
	cia := func(k string) float64 {
		return map[string]float64{"H": 1.0, "L": 0.45, "N": 0.0}[m[k]]
	}
	vulnImp := 1.0 - (1.0-cia("VC")*0.4)*(1.0-cia("VI")*0.4)*(1.0-cia("VA")*0.35)
	subImp := 1.0 - (1.0-cia("SC")*0.3)*(1.0-cia("SI")*0.3)*(1.0-cia("SA")*0.25)
	if vulnImp == 0 && subImp == 0 {
		return CVSSResult{Version: "4.0", Vector: v, Score: 0.0, Severity: "none", Estimated: true, Metrics: m}, nil
	}
	exp := av * ac * at * pr * ui
	imp := math.Min(1.0, vulnImp*0.8+subImp*0.4)
	est := math.Round(math.Min(10.0, (imp*6.5+exp*3.5)*1.0)*10) / 10
	return CVSSResult{
		Version:   "4.0",
		Vector:    v,
		Score:     est,
		Severity:  SeverityFromScore(est),
		Estimated: true,
		Metrics:   m,
	}, nil
}
