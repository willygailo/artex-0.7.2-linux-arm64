---
name: web-content-discovery
description: "Invoke this skill for authorized, rate-limited web content discovery, virtual-host enumeration, backup/config exposure checks, archived URL collection, and parameter discovery using ffuf, feroxbuster, gobuster, dirsearch, katana, gau/waybackurls, arjun, and ARTEX's bundled wordlists (/opt/wordlists/)."
---

# web-content-discovery: tiered content, vhost & parameter discovery

Enumerate exposed paths, backup/configuration artifacts, virtual hosts,
archived URLs, and undocumented query parameters on authorized web targets with
strict rate limits and structured ingestion.

## Hard gates (read before running anything)

1. **Authorization & program policy.** Automated fuzzing/enumeration is active
   and generates noticeable log volume.
   - If automated scanners/brute-force are disallowed or capped below the pass
     rate, **skip wordlist fuzzing** and use passive archived URLs (`wayback` /
     `gau`) plus manual `robots.txt` / sitemap / JS inspection (`api-recon`).
2. **Scope & exclusions.** Target only in-scope origins. Exclude logout,
   password-reset, delete, webhook, or state-changing paths.
3. **Keep the recording proxy on.** Leave `HTTP_PROXY`/`HTTPS_PROXY` (`:8788`)
   enabled so discovered paths and follow-up verification requests are captured.
4. **Rate control.** Always pass explicit `-rate` and `-t` flags consistent with
   the program budget and `ARTEX_NOISE_PROFILE`. Start small before widening.
5. **Wordlist hygiene.** Never download unverified wordlists during a task. Use
   only baked `/opt/wordlists/` (or `./wordlists/` locally), verified offline
   via `./wordlists/fetch-seclists.sh`.

## Preflight check

```bash
for c in ffuf feroxbuster gobuster dirsearch katana gau waybackurls arjun paramspider jq; do
  command -v "$c" >/dev/null 2>&1 && echo "OK: $c" || echo "MISSING: $c"
done
ls -1 /opt/wordlists ./wordlists 2>/dev/null || true
```

## Tiered discovery workflow

Keep all outputs inside a **relative** folder `disc-out/` in the intent CWD
(`ingest_scan_output` rejects paths outside it or with symlinks).

```bash
mkdir -p disc-out
TARGET="https://example.com"
WL="/opt/wordlists"   # use ./wordlists when running outside the container
```

### 1. Fast passive URL collection (lowest noise)

Run before active fuzzing whenever allowed:

```bash
# Archived URLs (if installed)
command -v gau >/dev/null 2>&1 && echo "example.com" | gau --threads 2 --subs false > disc-out/gau.txt
command -v waybackurls >/dev/null 2>&1 && echo "example.com" | waybackurls > disc-out/wayback.txt

# Bounded active crawl (when active crawling is permitted)
command -v katana >/dev/null 2>&1 && katana -u "$TARGET" -d 2 -rl 10 -c 4 -jc -silent -jsonl -o disc-out/katana.jsonl
```

Deduplicate passive URLs by path/extension (`.json`, `.yaml`, `.bak`, `.old`,
`.env`, `.config`, `.map`) to prioritize targeted checks before broad sweeps.

### 2. Tier 1 fast content discovery (`ffuf`, deadline-safe)

```bash
head -n 200 "$WL/common.txt" > disc-out/common-fast.txt
ffuf -u "$TARGET/FUZZ" \
  -w disc-out/common-fast.txt \
  -mc 200,201,204,301,302,307,308,401,403 \
  -fc 404 \
  -rate 20 -t 10 -maxtime 120 \
  -of json -o disc-out/ffuf-fast.json
```

Immediately ingest instead of reading raw JSON into context:
- Call `ingest_scan_output` with `format: "ffuf-json"` and relative path
  `disc-out/ffuf-fast.json`.

### 3. Tier 2 targeted content / API / backup pass

Only run after calibrating wildcard/custom-404 responses (`-fs`, `-fl`, `-fw`,
or `-ac` auto-calibration):

```bash
# Full curated list with auto-calibration
ffuf -u "$TARGET/FUZZ" -w "$WL/common.txt" -ac \
  -mc 200,201,301,302,307,308,401,403 \
  -rate 25 -t 10 -of json -o disc-out/ffuf-common.json

# API segments (hand off deeper REST/SPA mapping to api-recon)
ffuf -u "$TARGET/api/FUZZ" -w "$WL/api.txt" -ac \
  -mc 200,201,301,302,401,403 -e .json \
  -rate 25 -t 10 -of json -o disc-out/ffuf-api.json
```

Optional exposure checks (single targeted GETs — verify only harmless metadata
headers/status, never dump secrets or private data):
- `/.env`, `/.git/HEAD`, `/.svn/entries`, `/server-status`, `/swagger.json`,
  `/openapi.json`, `/api-docs`, `/actuator/health`, `/phpinfo.php`.

If `feroxbuster`, `dirsearch`, or `gobuster` is installed for recursive/structured passes:
```bash
command -v feroxbuster >/dev/null 2>&1 && feroxbuster -u "$TARGET" -w "$WL/common.txt" -d 1 --rate-limit 20 --threads 5 \
  --auto-tune --json -o disc-out/ferox.jsonl
command -v dirsearch >/dev/null 2>&1 && dirsearch -u "$TARGET" -w "$WL/common.txt" -t 5 --max-rate=20 \
  --format=json -o disc-out/dirsearch.json
```

### 4. Virtual-host (`Host:` header) discovery

Always measure a bogus `Host:` baseline response first (`-fs` / `-fl` / `-fw`):

```bash
ffuf -u "$TARGET" -H "Host: FUZZ.example.com" -w "$WL/subdomains.txt" -ac \
  -mc 200,301,302,401,403 -rate 20 -t 10 \
  -of json -o disc-out/ffuf-vhost.json
```

Only follow up on vhosts belonging to the authorized domain scope.

### 5. Query parameter discovery

Use only on **read-only (`GET`)** non-state-changing endpoints:

```bash
# ffuf parameter pass (with auto-calibration)
ffuf -u "$TARGET/search?FUZZ=artexcheck" -w "$WL/params.txt" -ac \
  -mc 200 -rate 20 -t 10 -of json -o disc-out/ffuf-params.json

# arjun (if installed)
command -v arjun >/dev/null 2>&1 && arjun -u "$TARGET/search" -m GET -t 4 -oJ disc-out/arjun.json
```

## False-positive handling & evidence

- SPAs and WAFs frequently return `200 OK` with an identical fallback HTML page
  or block page. Always confirm baseline size/word count and inspect a real hit
  individually via proxy-routed `curl` or `HTTP` tool.
- Never report a directory-scan hit solely from `ffuf-json` output; confirm
  actual exposure and impact, then bind captured `:8788` traffic via
  `finding-evidence`.
- If a sensitive file (e.g., `.env`, backup archive, config dump) appears
  exposed, stop after confirming minimal harmless headers/key names — **do not
  exfiltrate credentials or copy secret values into the report** (redact them).

## Definition of done

- [ ] Program rate limit and scanner rules checked before active fuzzing
- [ ] Baseline/custom-404 calibration verified (`-ac` or `-fs`/`-fl`)
- [ ] Outputs saved under relative `disc-out/` and `ffuf-json` ingested via
      `ingest_scan_output`
- [ ] Exposed endpoints handed off to `api-recon`, `api-security`, or
      `web-app-testing`
- [ ] Confirmed exposures reproduced independently, redacted, and bound to
      captured traffic
