package server

import (
	"archive/zip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/evidence"
	"github.com/Autumn-27/artex/guard"
	"github.com/Autumn-27/artex/report"
)

func writeFindingsEvidenceZip(out io.Writer, findings []*db.DBFinding, stage string, now time.Time) error {
	zw := zip.NewWriter(out)
	if err := writeFindingsZipEntries(zw, findings, stage, now); err != nil {
		zw.Close()
		return err
	}
	return zw.Close()
}

func writeFindingsZipEntries(zw *zip.Writer, findings []*db.DBFinding, stage string, now time.Time) error {
	store := evidence.New(nil, nil, stage) // private export copy; not subject to GC
	used := map[string]int{}
	var manifestLines []string
	manifestLines = append(manifestLines,
		"ARTEX Proof Integrity Manifest (SHA-256)",
		"Platform: ARTEX (Developer: Willy Gailo)",
		"Generated: "+now.UTC().Format(time.RFC3339),
		"",
	)
	addTextEntry := func(entryName, body string) error {
		w, err := zw.Create(entryName)
		if err != nil {
			return err
		}
		if _, err = io.WriteString(w, body); err != nil {
			return err
		}
		sum := sha256.Sum256([]byte(body))
		manifestLines = append(manifestLines, fmt.Sprintf("%s  %s", hex.EncodeToString(sum[:]), entryName))
		return nil
	}

	sc := report.BuildHardeningScorecard(findings)
	if err := addTextEntry("SUMMARY_REPORT.md", report.FindingsMarkdown(findings, now)); err != nil {
		return err
	}
	if err := addTextEntry("HARDENING_CHECKLIST.md", report.HardeningChecklistMarkdown(sc)); err != nil {
		return err
	}
	if err := addTextEntry("REPORT.html", report.FindingsHTML(findings, now)); err != nil {
		return err
	}
	if sarifBytes, err := report.FindingsSARIF(findings, now); err == nil {
		if err := addTextEntry("REPORT.sarif.json", string(sarifBytes)); err != nil {
			return err
		}
	}

	for _, f := range findings {
		base := report.FindingFilename(f)
		name := base
		if n := used[base]; n > 0 {
			name = fmt.Sprintf("%s-%d.md", strings.TrimSuffix(base, ".md"), n+1)
		}
		used[base]++
		body := report.SingleFindingMarkdown(f, now)
		if err := addTextEntry(name, body); err != nil {
			return err
		}
		mdSum := sha256.Sum256([]byte(body))
		manifestLines = append(manifestLines, fmt.Sprintf("  finding #%d grade=%s proof_hash=%s file=%s sha256=%x", f.ID, f.ProofGrade, db.ComputeProofHash(f), name, mdSum))
		for _, b := range f.TrafficBindings {
			prefix := fmt.Sprintf("evidence/%d/%d/", f.ID, b.ID)
			manBytes, err := json.Marshal(b)
			if err != nil {
				return err
			}
			if guard.RedactSecretsEnabled() {
				manBytes = []byte(guard.RedactSecrets(string(manBytes)))
			}
			w, err := zw.Create(prefix + "manifest.json")
			if err != nil {
				return err
			}
			if _, err = w.Write(manBytes); err != nil {
				return err
			}
			manSum := sha256.Sum256(manBytes)
			manifestLines = append(manifestLines, fmt.Sprintf("    entry %smanifest.json sha256=%x", prefix, manSum))
			for _, side := range []string{"request", "response"} {
				if err := func() error {
					body, _, err := store.OpenBody(b.Snapshot, side)
					if err != nil {
						return err
					}
					defer body.Close()
					rawBody, err := io.ReadAll(io.LimitReader(body, 25*1024*1024))
					if err != nil {
						return err
					}
					head := b.Snapshot.ReqHead
					if side == "response" {
						head = b.Snapshot.RespHead
					}
					httpPayload := strings.TrimRight(head, "\r\n") + "\n\n" + string(rawBody)
					if guard.RedactSecretsEnabled() {
						httpPayload = guard.RedactSecrets(httpPayload)
						rawBody = []byte(guard.RedactSecrets(string(rawBody)))
					}
					w, err := zw.Create(prefix + side + ".http")
					if err != nil {
						return err
					}
					if _, err = io.WriteString(w, httpPayload); err != nil {
						return err
					}
					httpSum := sha256.Sum256([]byte(httpPayload))
					manifestLines = append(manifestLines, fmt.Sprintf("    entry %s%s.http sha256=%x", prefix, side, httpSum))
					w, err = zw.Create(prefix + side + ".bin")
					if err != nil {
						return err
					}
					if _, err = w.Write(rawBody); err != nil {
						return err
					}
					binSum := sha256.Sum256(rawBody)
					manifestLines = append(manifestLines, fmt.Sprintf("    entry %s%s.bin sha256=%x", prefix, side, binSum))
					return nil
				}(); err != nil {
					return err
				}
			}
		}
	}
	mw, err := zw.Create("PROOF_MANIFEST.txt")
	if err != nil {
		return err
	}
	_, err = io.WriteString(mw, strings.Join(manifestLines, "\n")+"\n")
	return err
}

func buildFindingsEvidenceZip(path string, findings []*db.DBFinding, stage string, now time.Time) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	writeErr := writeFindingsEvidenceZip(f, findings, stage, now)
	syncErr := f.Sync()
	closeErr := f.Close()
	if err := errors.Join(writeErr, syncErr, closeErr); err != nil {
		return err
	}
	// Re-read every compressed entry to validate the finished ZIP, including CRCs,
	// before the caller starts an HTTP download response.
	archive, err := zip.OpenReader(path)
	if err != nil {
		return err
	}
	defer archive.Close()
	for _, entry := range archive.File {
		r, err := entry.Open()
		if err != nil {
			return err
		}
		_, readErr := io.Copy(io.Discard, r)
		if err := errors.Join(readErr, r.Close()); err != nil {
			return err
		}
	}
	return nil
}
