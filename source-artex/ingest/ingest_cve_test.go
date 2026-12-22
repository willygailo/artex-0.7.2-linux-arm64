package ingest

import "testing"

func TestNewEcosystemAndSBOMParsers(t *testing.T) {
	spdx := []byte(`{"packages":[{"name":"flask","versionInfo":"2.3.0","licenseConcluded":"BSD-3-Clause","externalRefs":[{"referenceType":"purl","referenceLocator":"pkg:pypi/flask@2.3.0"},{"referenceType":"cpe23Type","referenceLocator":"cpe:2.3:a:palletsprojects:flask:2.3.0:*:*:*:*:*:*:*"}]}]}`)
	r1, err := ParseBytes("spdx-json", "sbom.spdx.json", spdx, Options{})
	if err != nil || len(r1.Components) != 1 || r1.Components[0].Ecosystem != "pypi" {
		t.Fatalf("spdx parse mismatch: err=%v comps=%+v", err, r1.Components)
	}

	osv := []byte(`{"results":[{"source":{"path":"requirements.txt"},"packages":[{"package":{"name":"requests","version":"2.19.0","ecosystem":"PyPI"},"vulnerabilities":[{"id":"PYSEC-2018-28","aliases":["CVE-2018-18074"],"summary":"Header leak"}]}]}]}`)
	r2, err := ParseBytes("osv-scanner-json", "osv.json", osv, Options{})
	if err != nil || len(r2.CVEs) != 1 || r2.CVEs[0].ID != "CVE-2018-18074" {
		t.Fatalf("osv-scanner parse mismatch: err=%v cves=%+v", err, r2.CVEs)
	}

	grype := []byte(`{"matches":[{"vulnerability":{"id":"CVE-2024-0001","severity":"High","fix":{"versions":["1.2.4"]},"description":"Fix available"},"artifact":{"name":"openssl","version":"1.2.3","type":"deb","purl":"pkg:deb/debian/openssl@1.2.3"}}]}`)
	r3, err := ParseBytes("grype-json", "grype.json", grype, Options{})
	if err != nil || len(r3.CVEs) != 1 || r3.CVEs[0].FixedVersion != "1.2.4" {
		t.Fatalf("grype parse mismatch: err=%v cves=%+v", err, r3.CVEs)
	}

	nmap := []byte(`<nmaprun><host><status state="up"/><address addr="10.0.0.5" addrtype="ipv4"/><os><osmatch name="Linux 6.1" accuracy="96"/></os><ports><port protocol="tcp" portid="443"><state state="open"/><service name="https" product="nginx" version="1.24.0"><cpe>cpe:/a:igor_sysoev:nginx:1.24.0</cpe></service></port></ports></host></nmaprun>`)
	r4, err := ParseBytes("nmap-xml", "nmap.xml", nmap, Options{})
	if err != nil || r4.Stats["os_identified"] != 1 || len(r4.Components) < 2 {
		t.Fatalf("nmap OS/CPE parse mismatch: err=%v stats=%+v comps=%+v", err, r4.Stats, r4.Components)
	}

	pip := []byte(`{"dependencies":[{"name":"django","version":"4.1.0","vulns":[{"id":"CVE-2024-27351","fix_versions":["4.2.11"],"description":"ReDoS"}]}]}`)
	r5, err := ParseBytes("pip-audit-json", "pip.json", pip, Options{})
	if err != nil || len(r5.CVEs) != 1 || r5.CVEs[0].FixedVersion != "4.2.11" {
		t.Fatalf("pip-audit mismatch: err=%v cves=%+v", err, r5.CVEs)
	}
}
