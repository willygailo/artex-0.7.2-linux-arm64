package db

import (
	"crypto/sha256"
	"encoding/hex"
	"net/url"
	"strings"
)

// FindingFingerprint computes a deterministic deduplication key for a finding
// across concurrent Swarm workers using normalized host, path, vuln class, and parameter.
func FindingFingerprint(hostOrURL, vulnClass, param string) string {
	normHost := strings.ToLower(strings.TrimSpace(hostOrURL))
	normPath := ""
	if strings.Contains(normHost, "://") {
		if u, err := url.Parse(normHost); err == nil {
			normHost = strings.ToLower(u.Hostname())
			normPath = strings.TrimRight(strings.ToLower(u.EscapedPath()), "/")
		}
	} else if idx := strings.IndexByte(normHost, '/'); idx >= 0 {
		normPath = strings.TrimRight(normHost[idx:], "/")
		normHost = normHost[:idx]
	}
	normClass := strings.ToLower(strings.Join(strings.Fields(vulnClass), " "))
	normParam := strings.ToLower(strings.TrimSpace(param))
	raw := normHost + "|" + normPath + "|" + normClass + "|" + normParam
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:16])
}

// FindingCVEFingerprint computes a CVE-scoped deduplication key so concurrent
// scanners reporting the same CVE on the same asset/component merge cleanly.
func FindingCVEFingerprint(assetOrComponent, cveID string) string {
	raw := "cve|" + strings.ToLower(strings.TrimSpace(assetOrComponent)) + "|" + strings.ToUpper(strings.TrimSpace(cveID))
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:16])
}
