package db

import "testing"

func TestFindingFingerprintNormalizesEquivalents(t *testing.T) {
	a := FindingFingerprint("https://API.Example.com/v1/users/", "SQL  Injection", "ID")
	b := FindingFingerprint("https://api.example.com/v1/users", "sql injection", " id ")
	if a != b {
		t.Fatalf("expected identical fingerprint for normalized equivalents: %s vs %s", a, b)
	}
	c := FindingFingerprint("https://api.example.com/v1/orders", "sql injection", "id")
	if a == c {
		t.Fatal("distinct paths must produce distinct fingerprints")
	}
}
