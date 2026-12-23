package evidence

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"
)

func TestVerifyAllDetectsTamperedBlob(t *testing.T) {
	dir := t.TempDir()
	good := []byte("valid evidence payload")
	goodSum := sha256.Sum256(good)
	goodHash := hex.EncodeToString(goodSum[:])

	badOrig := []byte("original evidence payload")
	badSum := sha256.Sum256(badOrig)
	badHash := hex.EncodeToString(badSum[:])

	write := func(hash string, data []byte) {
		t.Helper()
		p := filepath.Join(dir, "blobs", hash[:2], hash+".bin")
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(goodHash, good)
	write(badHash, []byte("tampered evidence payload"))

	s := New(nil, nil, dir)
	checked, mismatches, err := s.VerifyAll(context.Background())
	if err != nil {
		t.Fatalf("VerifyAll returned unexpected error: %v", err)
	}
	if checked != 2 || mismatches != 1 {
		t.Fatalf("expected checked=2 mismatches=1, got checked=%d mismatches=%d", checked, mismatches)
	}
}
