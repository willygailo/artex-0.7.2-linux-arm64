package db

import "testing"

func TestComputeProofGradeAndHash(t *testing.T) {
	weak := &DBFinding{Summary: "Maybe vulnerable", Evidence: "looks bad"}
	if got := ComputeProofGrade(weak); got != ProofGradeWeak {
		t.Fatalf("expected weak, got %s", got)
	}

	moderate := &DBFinding{
		PoCCommand:  "dig +short AXFR @ns1.example.com example.com",
		PoCObserved: "example.com. 3600 IN SOA ns1.example.com. admin.example.com. 1 3600 600 86400 3600",
	}
	if got := ComputeProofGrade(moderate); got != ProofGradeModerate {
		t.Fatalf("expected moderate, got %s", got)
	}

	unverifiedTraffic := &DBFinding{
		PoCObserved: "HTTP/1.1 200 OK — exposed admin configuration endpoint returned JSON metadata",
		TrafficBindings: []FindingTrafficBinding{
			{Role: "proof", Snapshot: TrafficEvidenceSnapshot{URL: "https://app.example.com/admin", ReqHash: "aaa", RespHash: "bbb"}},
		},
	}
	if got := ComputeProofGrade(unverifiedTraffic); got != ProofGradeModerate {
		t.Fatalf("expected unverified traffic proof capped at moderate, got %s", got)
	}

	refuted := *unverifiedTraffic
	refuted.VerificationState = "refuted"
	if got := ComputeProofGrade(&refuted); got != ProofGradeWeak {
		t.Fatalf("expected refuted finding graded weak, got %s", got)
	}

	strongTraffic := *unverifiedTraffic
	strongTraffic.VerificationState = "confirmed"
	if got := ComputeProofGrade(&strongTraffic); got != ProofGradeStrong {
		t.Fatalf("expected strong with confirmed traffic proof, got %s", got)
	}

	strongVerified := &DBFinding{
		VerificationState: "confirmed",
		PoCCommand:        "curl -sI https://app.example.com/",
		PoCObserved:       "HTTP/1.1 200 OK without Strict-Transport-Security or Content-Security-Policy header",
	}
	if got := ComputeProofGrade(strongVerified); got != ProofGradeStrong {
		t.Fatalf("expected strong when verified with command+output, got %s", got)
	}

	h1 := ComputeProofHash(&strongTraffic)
	h2 := ComputeProofHash(&strongTraffic)
	if h1 == "" || len(h1) != 64 || h1 != h2 {
		t.Fatalf("expected deterministic 64-char sha256 proof hash, got %q vs %q", h1, h2)
	}
	mutated := strongTraffic
	mutated.PoCObserved += "!"
	if ComputeProofHash(&mutated) == h1 {
		t.Fatal("proof hash must change when observed proof changes")
	}
	mutatedSev := strongTraffic
	mutatedSev.Severity = "critical"
	if ComputeProofHash(&mutatedSev) == h1 {
		t.Fatal("proof hash must change when severity changes")
	}
}
