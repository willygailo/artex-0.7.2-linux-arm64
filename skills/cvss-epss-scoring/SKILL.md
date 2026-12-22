---
name: cvss-epss-scoring
description: "Standardized CVSS v3.1, CVSS v4.0, EPSS, CISA KEV, and ARTEX Autumn Composite Risk Score (0-100, P0-P4 SLA) severity assessment and impact/exploitability analysis."
---

# CVSS v3.1, CVSS v4.0, EPSS & Autumn Risk Scoring

Use this skill when scoring, normalizing, or prioritizing confirmed findings and CVEs inside ARTEX.

## Autumn Composite Risk Score (0–100)
Call `score_autumn_risk` rather than inventing ad-hoc priority scores:
- **Base Severity (CVSS, max 45 pts)**: Prefers official CVSS v4.0; falls back to CVSS v3.1, then qualitative severity estimate (clearly labeled).
- **Exploitation Likelihood (EPSS, max 20 pts)**: `epss_score * 20` (with +3 boost when `epss_percentile >= 0.90` and base EPSS pts < 12).
- **Active Exploitation (CISA KEV, +20 bonus)**: Enforces **P0 floor** and **48-hour SLA**; adds +5 if `knownRansomwareCampaignUse == "Known"`.
- **Exposure & Asset Criticality (max 15 pts)**: `external=8` / `internal=3` / `isolated=1` + `critical=7` / `high=5` / `medium=3` / `low=1`.
- **Zero-Day / Unpatched Flag (+5)**: Applied when no patch/fixed version exists for High/Critical issues.
- **Confidence & Residual Adjustments**: Weak proof applies `0.78` confidence (non-KEV) pending `verifier_worker`; documented compensating controls reduce residual risk by `15%` (never hides KEV below P0).

## Default Priority Tiers & SLAs
| Tier | Score / Condition | Default SLA |
| :--- | :--- | :--- |
| **P0** | `KEV=true` or `Score >= 85` | `48h` (KEV) / `7d` |
| **P1** | `65–84` | `14d` |
| **P2** | `40–64` | `30d` |
| **P3** | `20–39` | `90d` |
| **P4** | `0–19` | `180d` |

Always record both the numeric score and the exact vector string (`cvss_vector`, `cvss_v4_vector`), noting when a v4.0 score is an estimate vs. official CNA/NVD output.
