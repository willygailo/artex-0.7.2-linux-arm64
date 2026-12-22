package cveintel

import (
	"strconv"
	"strings"
)

type verToken struct {
	isNum bool
	num   int64
	str   string
}

func stripEpochAndPrefix(v string) (epoch int64, rest string) {
	s := strings.TrimSpace(v)
	s = strings.TrimPrefix(strings.TrimPrefix(s, "v"), "V")
	if idx := strings.IndexByte(s, ':'); idx > 0 {
		if e, err := strconv.ParseInt(s[:idx], 10, 64); err == nil {
			return e, s[idx+1:]
		}
	}
	return 0, s
}

func tokenizeVersion(s string) []verToken {
	var toks []verToken
	i := 0
	for i < len(s) {
		ch := s[i]
		if ch == '.' || ch == '-' || ch == '_' || ch == '+' || ch == '~' {
			i++
			continue
		}
		if ch >= '0' && ch <= '9' {
			j := i
			for j < len(s) && s[j] >= '0' && s[j] <= '9' {
				j++
			}
			n, _ := strconv.ParseInt(s[i:j], 10, 64)
			toks = append(toks, verToken{isNum: true, num: n})
			i = j
			continue
		}
		j := i
		for j < len(s) && !((s[j] >= '0' && s[j] <= '9') || s[j] == '.' || s[j] == '-' || s[j] == '_' || s[j] == '+' || s[j] == '~') {
			j++
		}
		toks = append(toks, verToken{isNum: false, str: strings.ToLower(s[i:j])})
		i = j
	}
	return toks
}

// CompareVersions compares two software versions (semver, pep440-lite, Debian/RPM epoch-aware).
// Returns -1 if a < b, 0 if equal, +1 if a > b, and ok=false if either input is empty.
func CompareVersions(a, b string) (int, bool) {
	a, b = strings.TrimSpace(a), strings.TrimSpace(b)
	if a == "" || b == "" {
		return 0, false
	}
	ea, ra := stripEpochAndPrefix(a)
	eb, rb := stripEpochAndPrefix(b)
	if ea != eb {
		if ea < eb {
			return -1, true
		}
		return 1, true
	}
	ta, tb := tokenizeVersion(ra), tokenizeVersion(rb)
	n := len(ta)
	if len(tb) > n {
		n = len(tb)
	}
	for i := 0; i < n; i++ {
		if i >= len(ta) {
			if tb[i].isNum && tb[i].num == 0 {
				continue
			}
			if !tb[i].isNum && isPrerelease(tb[i].str) {
				return 1, true
			}
			return -1, true
		}
		if i >= len(tb) {
			if ta[i].isNum && ta[i].num == 0 {
				continue
			}
			if !ta[i].isNum && isPrerelease(ta[i].str) {
				return -1, true
			}
			return 1, true
		}
		if ta[i].isNum && tb[i].isNum {
			if ta[i].num != tb[i].num {
				if ta[i].num < tb[i].num {
					return -1, true
				}
				return 1, true
			}
			continue
		}
		if ta[i].isNum != tb[i].isNum {
			if ta[i].isNum {
				return 1, true
			}
			return -1, true
		}
		if ta[i].str != tb[i].str {
			if ta[i].str < tb[i].str {
				return -1, true
			}
			return 1, true
		}
	}
	return 0, true
}

func isPrerelease(s string) bool {
	switch s {
	case "a", "alpha", "b", "beta", "rc", "pre", "dev":
		return true
	default:
		return false
	}
}

// IsVersionAffected reports whether installed satisfies [introduced, fixed) or [introduced, lastAffected].
func IsVersionAffected(installed string, r AffectedRange) bool {
	if strings.TrimSpace(installed) == "" {
		return false
	}
	if r.Introduced != "" && r.Introduced != "0" {
		if cmp, ok := CompareVersions(installed, r.Introduced); ok && cmp < 0 {
			return false
		}
	}
	if r.Fixed != "" {
		if cmp, ok := CompareVersions(installed, r.Fixed); ok && cmp >= 0 {
			return false
		}
		return true
	}
	if r.LastAff != "" {
		if cmp, ok := CompareVersions(installed, r.LastAff); ok && cmp > 0 {
			return false
		}
		return true
	}
	return r.Introduced != ""
}
