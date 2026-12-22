package ingest

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
)

func parseSPDXJSON(data []byte, res *Result, opts Options) error {
	var doc struct {
		Packages []struct {
			Name             string `json:"name"`
			VersionInfo      string `json:"versionInfo"`
			LicenseConcluded string `json:"licenseConcluded"`
			ExternalRefs     []struct {
				ReferenceType    string `json:"referenceType"`
				ReferenceLocator string `json:"referenceLocator"`
			} `json:"externalRefs"`
		} `json:"packages"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return fmt.Errorf("parse spdx-json: %w", err)
	}
	eco := map[string]int{}
	for _, p := range doc.Packages {
		if strings.TrimSpace(p.Name) == "" {
			continue
		}
		res.TotalItems++
		purl, cpe, kind := "", "", "generic"
		for _, ref := range p.ExternalRefs {
			switch ref.ReferenceType {
			case "purl":
				purl = ref.ReferenceLocator
				if strings.HasPrefix(purl, "pkg:") {
					rest := strings.TrimPrefix(purl, "pkg:")
					if idx := strings.IndexByte(rest, '/'); idx > 0 {
						kind = rest[:idx]
					}
				}
			case "cpe23Type":
				cpe = ref.ReferenceLocator
			}
		}
		res.Components = append(res.Components, ComponentCandidate{
			Ecosystem: kind,
			Name:      p.Name,
			Version:   p.VersionInfo,
			PURL:      purl,
			CPE:       cpe,
			PkgType:   "library",
			License:   p.LicenseConcluded,
		})
		eco[kind]++
		res.Stats["eco_"+kind]++
	}
	keys := make([]string, 0, len(eco))
	for k := range eco {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, fmt.Sprintf("%s=%d", k, eco[k]))
	}
	pushFact(res, FactCandidate{
		Summary:  fmt.Sprintf("[spdx-sbom] %d packages inventoried", res.TotalItems),
		Detail:   strings.Join(parts, ", "),
		Evidence: clip("ecosystems: "+strings.Join(parts, ", "), 280),
	}, opts.MaxFacts)
	return nil
}

func parseOSVScannerJSON(data []byte, res *Result, opts Options) error {
	var doc struct {
		Results []struct {
			Source struct {
				Path string `json:"path"`
			} `json:"source"`
			Packages []struct {
				Package struct {
					Name      string `json:"name"`
					Version   string `json:"version"`
					Ecosystem string `json:"ecosystem"`
				} `json:"package"`
				Vulnerabilities []struct {
					ID      string   `json:"id"`
					Aliases []string `json:"aliases"`
					Summary string   `json:"summary"`
				} `json:"vulnerabilities"`
			} `json:"packages"`
		} `json:"results"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return fmt.Errorf("parse osv-scanner-json: %w", err)
	}
	for _, r := range doc.Results {
		for _, p := range r.Packages {
			res.Components = append(res.Components, ComponentCandidate{
				Ecosystem: p.Package.Ecosystem,
				Name:      p.Package.Name,
				Version:   p.Package.Version,
				PkgType:   "library",
			})
			for _, v := range p.Vulnerabilities {
				res.TotalItems++
				id := strings.ToUpper(v.ID)
				for _, a := range v.Aliases {
					if strings.HasPrefix(strings.ToUpper(a), "CVE-") {
						id = strings.ToUpper(a)
						break
					}
				}
				res.Stats["eco_"+strings.ToLower(p.Package.Ecosystem)]++
				res.CVEs = append(res.CVEs, CVECandidate{
					ID:               id,
					PkgName:          p.Package.Name,
					Ecosystem:        p.Package.Ecosystem,
					InstalledVersion: p.Package.Version,
					Target:           r.Source.Path,
					Title:            v.Summary,
				})
				pushFact(res, FactCandidate{
					Summary:  fmt.Sprintf("[osv-scanner] %s in %s@%s (%s)", id, p.Package.Name, p.Package.Version, p.Package.Ecosystem),
					Detail:   clip(v.Summary, 280),
					Evidence: clip(fmt.Sprintf("%s %s@%s (%s)", id, p.Package.Name, p.Package.Version, r.Source.Path), 240),
					Severity: "medium",
				}, opts.MaxFacts)
			}
		}
	}
	return nil
}

func parseGrypeJSON(data []byte, res *Result, opts Options) error {
	var doc struct {
		Matches []struct {
			Vulnerability struct {
				ID       string `json:"id"`
				Severity string `json:"severity"`
				Fix      struct {
					Versions []string `json:"versions"`
				} `json:"fix"`
				Description string `json:"description"`
			} `json:"vulnerability"`
			Artifact struct {
				Name    string `json:"name"`
				Version string `json:"version"`
				Type    string `json:"type"`
				PURL    string `json:"purl"`
			} `json:"artifact"`
		} `json:"matches"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return fmt.Errorf("parse grype-json: %w", err)
	}
	for _, m := range doc.Matches {
		res.TotalItems++
		sev := strings.ToLower(m.Vulnerability.Severity)
		res.Stats["vuln_"+sev]++
		fix := ""
		if len(m.Vulnerability.Fix.Versions) > 0 {
			fix = m.Vulnerability.Fix.Versions[0]
		}
		res.CVEs = append(res.CVEs, CVECandidate{
			ID:               strings.ToUpper(m.Vulnerability.ID),
			PkgName:          m.Artifact.Name,
			Ecosystem:        m.Artifact.Type,
			InstalledVersion: m.Artifact.Version,
			FixedVersion:     fix,
			Severity:         sev,
			Title:            clip(m.Vulnerability.Description, 140),
		})
		res.Components = append(res.Components, ComponentCandidate{
			Ecosystem: m.Artifact.Type,
			Name:      m.Artifact.Name,
			Version:   m.Artifact.Version,
			PURL:      m.Artifact.PURL,
			PkgType:   "container",
		})
		pushFact(res, FactCandidate{
			Summary:  fmt.Sprintf("[grype/%s] %s in %s@%s", sev, m.Vulnerability.ID, m.Artifact.Name, m.Artifact.Version),
			Detail:   clip("fix="+fix+" "+m.Vulnerability.Description, 280),
			Evidence: clip(fmt.Sprintf("%s %s@%s -> fix %s", m.Vulnerability.ID, m.Artifact.Name, m.Artifact.Version, fix), 240),
			Severity: sev,
		}, opts.MaxFacts)
	}
	return nil
}

func parseNPMAuditJSON(data []byte, res *Result, opts Options) error {
	var doc struct {
		Vulnerabilities map[string]struct {
			Name     string `json:"name"`
			Severity string `json:"severity"`
			Range    string `json:"range"`
			Via      []any  `json:"via"`
		} `json:"vulnerabilities"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return fmt.Errorf("parse npm-audit-json: %w", err)
	}
	for name, v := range doc.Vulnerabilities {
		res.TotalItems++
		sev := strings.ToLower(v.Severity)
		res.Stats["severity_"+sev]++
		title := ""
		for _, item := range v.Via {
			if m, ok := item.(map[string]any); ok {
				if t, ok := m["title"].(string); ok && t != "" {
					title = t
					break
				}
			}
		}
		res.CVEs = append(res.CVEs, CVECandidate{
			ID:        name,
			PkgName:   name,
			Ecosystem: "npm",
			Severity:  sev,
			Title:     title,
		})
		pushFact(res, FactCandidate{
			Summary:  fmt.Sprintf("[npm-audit/%s] %s (%s)", sev, name, clip(title, 100)),
			Detail:   "range=" + v.Range,
			Evidence: clip(fmt.Sprintf("%s %s %s", name, v.Range, sev), 220),
			Severity: sev,
		}, opts.MaxFacts)
	}
	return nil
}

func parsePipAuditJSON(data []byte, res *Result, opts Options) error {
	var doc struct {
		Dependencies []struct {
			Name    string `json:"name"`
			Version string `json:"version"`
			Vulns   []struct {
				ID          string   `json:"id"`
				FixVersions []string `json:"fix_versions"`
				Description string   `json:"description"`
			} `json:"vulns"`
		} `json:"dependencies"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return fmt.Errorf("parse pip-audit-json: %w", err)
	}
	for _, dep := range doc.Dependencies {
		for _, v := range dep.Vulns {
			res.TotalItems++
			res.Stats["pypi_vulns"]++
			fix := ""
			if len(v.FixVersions) > 0 {
				fix = v.FixVersions[0]
			}
			res.CVEs = append(res.CVEs, CVECandidate{
				ID:               strings.ToUpper(v.ID),
				PkgName:          dep.Name,
				Ecosystem:        "PyPI",
				InstalledVersion: dep.Version,
				FixedVersion:     fix,
				Title:            clip(v.Description, 140),
			})
			pushFact(res, FactCandidate{
				Summary:  fmt.Sprintf("[pip-audit] %s in %s==%s (fix=%s)", v.ID, dep.Name, dep.Version, fix),
				Detail:   clip(v.Description, 280),
				Evidence: clip(fmt.Sprintf("%s %s==%s -> %s", v.ID, dep.Name, dep.Version, fix), 240),
				Severity: "high",
			}, opts.MaxFacts)
		}
	}
	return nil
}

func parseComposerAuditJSON(data []byte, res *Result, opts Options) error {
	var doc struct {
		Advisories map[string][]struct {
			CVE              string `json:"cve"`
			Title            string `json:"title"`
			AffectedVersions string `json:"affectedVersions"`
			Severity         string `json:"severity"`
		} `json:"advisories"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return fmt.Errorf("parse composer-audit-json: %w", err)
	}
	for pkg, list := range doc.Advisories {
		for _, a := range list {
			res.TotalItems++
			sev := strings.ToLower(a.Severity)
			if sev == "" {
				sev = "medium"
			}
			res.Stats["severity_"+sev]++
			id := strings.ToUpper(strings.TrimSpace(a.CVE))
			if id == "" {
				id = pkg
			}
			res.CVEs = append(res.CVEs, CVECandidate{
				ID:        id,
				PkgName:   pkg,
				Ecosystem: "Packagist",
				Severity:  sev,
				Title:     a.Title,
			})
			pushFact(res, FactCandidate{
				Summary:  fmt.Sprintf("[composer-audit/%s] %s in %s", sev, id, pkg),
				Detail:   clip(a.Title+" affected="+a.AffectedVersions, 280),
				Evidence: clip(fmt.Sprintf("%s %s %s", id, pkg, a.AffectedVersions), 240),
				Severity: sev,
			}, opts.MaxFacts)
		}
	}
	return nil
}

func parseGoVulnCheckJSON(data []byte, res *Result, opts Options) error {
	scanJSONL(data, res, func(line []byte) error {
		var rec struct {
			OSV *struct {
				ID      string   `json:"id"`
				Aliases []string `json:"aliases"`
				Summary string   `json:"summary"`
			} `json:"osv"`
		}
		if err := json.Unmarshal(line, &rec); err != nil {
			return err
		}
		if rec.OSV == nil || rec.OSV.ID == "" {
			return nil
		}
		res.TotalItems++
		res.Stats["go_vulns"]++
		id := strings.ToUpper(rec.OSV.ID)
		for _, a := range rec.OSV.Aliases {
			if strings.HasPrefix(strings.ToUpper(a), "CVE-") {
				id = strings.ToUpper(a)
				break
			}
		}
		res.CVEs = append(res.CVEs, CVECandidate{ID: id, Ecosystem: "Go", Title: rec.OSV.Summary})
		pushFact(res, FactCandidate{
			Summary:  fmt.Sprintf("[govulncheck] %s: %s", id, clip(rec.OSV.Summary, 140)),
			Evidence: clip(id+" "+rec.OSV.Summary, 240),
			Severity: "high",
		}, opts.MaxFacts)
		return nil
	})
	return nil
}

func parseCheckovJSON(data []byte, res *Result, opts Options) error {
	var doc struct {
		Results struct {
			FailedChecks []struct {
				CheckID  string `json:"check_id"`
				CheckNam string `json:"check_name"`
				FilePath string `json:"file_path"`
				Severity string `json:"severity"`
			} `json:"failed_checks"`
		} `json:"results"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return fmt.Errorf("parse checkov-json: %w", err)
	}
	for _, fc := range doc.Results.FailedChecks {
		res.TotalItems++
		sev := strings.ToLower(fc.Severity)
		if sev == "" {
			sev = "medium"
		}
		res.Stats["severity_"+sev]++
		pushFact(res, FactCandidate{
			Summary:  fmt.Sprintf("[checkov/%s] %s at %s", sev, fc.CheckID, clip(fc.FilePath, 100)),
			Detail:   clip(fc.CheckNam, 240),
			Evidence: clip(fc.CheckID+" "+fc.FilePath, 240),
			Severity: sev,
		}, opts.MaxFacts)
	}
	return nil
}
