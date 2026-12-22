package ingest

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestResolveSafePathRejectsTraversalAndSymlink(t *testing.T) {
	dir := t.TempDir()
	outside := filepath.Join(t.TempDir(), "secret.txt")
	if err := os.WriteFile(outside, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "escape.jsonl")
	if err := os.Symlink(outside, link); err != nil {
		t.Fatal(err)
	}
	okFile := filepath.Join(dir, "sub", "scan.jsonl")
	if err := os.MkdirAll(filepath.Dir(okFile), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(okFile, []byte("{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	if _, err := ResolveSafePath(dir, "../escape.jsonl"); err == nil {
		t.Fatal("expected traversal rejection")
	}
	if _, err := ResolveSafePath(dir, "/etc/passwd"); err == nil {
		t.Fatal("expected absolute path rejection")
	}
	if _, err := ResolveSafePath(dir, "escape.jsonl"); err == nil {
		t.Fatal("expected symlink rejection")
	}
	got, err := ResolveSafePath(dir, "sub/scan.jsonl")
	if err != nil {
		t.Fatalf("expected valid path, got %v", err)
	}
	if !strings.HasSuffix(got, filepath.Join("sub", "scan.jsonl")) {
		t.Fatalf("unexpected resolved path: %s", got)
	}
}

func TestParseBytesAllFormats(t *testing.T) {
	cases := []struct {
		format string
		body   string
		wantN  int
		wantA  int
	}{
		{
			format: "nuclei-jsonl",
			body:   `{"template-id":"git-config","matched-at":"https://app.example.com/.git/config","info":{"name":"Git Config","severity":"medium","tags":["exposure"]}}` + "\n" + `not-json` + "\n",
			wantN:  1, wantA: 1,
		},
		{
			format: "ffuf-json",
			body:   `{"results":[{"url":"https://app.example.com/admin","status":200,"length":123,"words":10,"lines":5}]}`,
			wantN:  1, wantA: 1,
		},
		{
			format: "httpx-jsonl",
			body:   `{"url":"https://app.example.com","status_code":200,"title":"Home","tech":["nginx"],"host":"203.0.113.10"}`,
			wantN:  1, wantA: 1,
		},
		{
			format: "nmap-xml",
			body:   `<nmaprun><host><status state="up"/><address addr="203.0.113.10" addrtype="ipv4"/><ports><port protocol="tcp" portid="443"><state state="open"/><service name="https" product="nginx" version="1.27"/></port></ports></host></nmaprun>`,
			wantN:  1, wantA: 2,
		},
		{
			format: "subfinder-jsonl",
			body:   `{"host":"api.example.com","source":"crtsh"}`,
			wantN:  1, wantA: 1,
		},
		{
			format: "dnsx-jsonl",
			body:   `{"host":"api.example.com","a":["203.0.113.10"],"cname":["edge.example.net"]}`,
			wantN:  1, wantA: 2,
		},
		{
			format: "trivy-json",
			body:   `{"Results":[{"Target":"go.mod","Vulnerabilities":[{"VulnerabilityID":"CVE-2025-0001","PkgName":"foo","InstalledVersion":"1.0.0","FixedVersion":"1.0.1","Severity":"HIGH","Title":"Test"}],"Secrets":[{"RuleID":"aws-key","Severity":"CRITICAL","Title":"AWS","StartLine":5}]}]}`,
			wantN:  2, wantA: 0,
		},
		{
			format: "syft-cyclonedx",
			body:   `{"components":[{"name":"lodash","version":"4.17.21","type":"library","purl":"pkg:npm/lodash@4.17.21"}]}`,
			wantN:  1, wantA: 0,
		},
		{
			format: "gitleaks-json",
			body:   `[{"RuleID":"aws-access-token","Description":"AWS key","File":"config.env","StartLine":3,"Secret":"AKIAIOSFODNN7EXAMPLE","Match":"AKIAIOSFODNN7EXAMPLE"}]`,
			wantN:  1, wantA: 0,
		},
		{
			format: "semgrep-json",
			body:   `{"results":[{"check_id":"go.sqli","path":"db.go","start":{"line":42},"extra":{"message":"SQLi","severity":"ERROR"}}]}`,
			wantN:  1, wantA: 0,
		},
		{
			format: "sarif",
			body:   `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"demo"}},"results":[{"ruleId":"R1","level":"error","message":{"text":"issue"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"https://app.example.com/a"}}}]}]}]}`,
			wantN:  1, wantA: 1,
		},
	}

	for _, tc := range cases {
		t.Run(tc.format, func(t *testing.T) {
			res, err := ParseBytes(tc.format, "scan."+tc.format, []byte(tc.body), Options{})
			if err != nil {
				t.Fatalf("ParseBytes failed: %v", err)
			}
			if res.TotalItems != tc.wantN {
				t.Fatalf("TotalItems = %d, want %d", res.TotalItems, tc.wantN)
			}
			if len(res.Assets) != tc.wantA {
				t.Fatalf("Assets = %d, want %d", len(res.Assets), tc.wantA)
			}
			if tc.format == "gitleaks-json" && strings.Contains(res.Facts[0].Evidence+res.Facts[0].Summary, "AKIAIOSFODNN7EXAMPLE") {
				t.Fatal("raw gitleaks secret leaked into parsed fact")
			}
		})
	}
}
