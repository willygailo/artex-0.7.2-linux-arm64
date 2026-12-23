package brain

import "testing"

func TestNormalizeSurfaceLayer(t *testing.T) {
	cases := map[string]string{
		"dns":      "dns",
		"EMAIL":    "dns",
		"waf":      "firewall",
		"tls":      "firewall",
		"postgres": "",
		"database": "db",
		"runtime":  "process",
		"api":      "process",
		"storage":  "files",
		"secrets":  "files",
	}
	for in, want := range cases {
		got, ok := NormalizeSurfaceLayer(in)
		if want == "" {
			if ok {
				t.Fatalf("expected %q to fail normalization, got %q", in, got)
			}
			continue
		}
		if !ok || got != want {
			t.Fatalf("NormalizeSurfaceLayer(%q) = (%q, %v), want %q", in, got, ok, want)
		}
	}
}

func TestScoreHypothesisPriorityBoundsAndOrdering(t *testing.T) {
	kev := ScoreHypothesisPriority("db", "external", "critical", true, 0.92, "verified", "critical")
	if kev != 100 {
		t.Fatalf("expected capped 100 score for KEV critical DB external, got %.1f", kev)
	}
	med := ScoreHypothesisPriority("dns", "internal", "low", false, 0.01, "inferred", "low")
	if med <= 0 || med >= kev {
		t.Fatalf("expected low internal DNS hypothesis (%.1f) < critical KEV DB (%.1f)", med, kev)
	}
	refuted := ScoreHypothesisPriority("db", "external", "critical", false, 0.5, "refuted", "high")
	if refuted != 5 {
		t.Fatalf("expected refuted hypothesis to drop to 5, got %.1f", refuted)
	}
}
