package guard

import (
	"os"
	"regexp"
	"strings"
)

// redactSecretsEnabled reports whether outbound/report secret redaction is active.
// Defaults to true; set ARTEX_REDACT_SECRETS=0/false/off/no to disable.
func redactSecretsEnabled() bool {
	v := strings.ToLower(strings.TrimSpace(os.Getenv("ARTEX_REDACT_SECRETS")))
	switch v {
	case "0", "false", "off", "no":
		return false
	default:
		return true
	}
}

type secretPattern struct {
	re   *regexp.Regexp
	repl func(string) string
}

var (
	rePrivateKey = regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----`)
	reAWSKey     = regexp.MustCompile(`\b(?:AKIA|ASIA|AROA|AIDA)[0-9A-Z]{16}\b`)
	reGitHubTok  = regexp.MustCompile(`\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{22,}\b`)
	reGitLabTok  = regexp.MustCompile(`\bglpat-[A-Za-z0-9\-_]{16,}\b`)
	reSlackTok   = regexp.MustCompile(`\bxox[baprs]-[A-Za-z0-9\-]{10,}\b`)
	reJWT        = regexp.MustCompile(`\beyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\b`)
	reAuthHeader = regexp.MustCompile(`(?i)\b(Authorization\s*:\s*(?:Bearer|Basic)\s+)([A-Za-z0-9\-._~+/]+=*)`)
	reQueryParam = regexp.MustCompile(`(?i)((?:api[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret|secret|password|passwd|pwd)=)([^&\s"'` + "`" + `<>]{6,})`)
)

func maskKeepEdges(s string) string {
	if len(s) <= 8 {
		return "[REDACTED]"
	}
	return s[:4] + "…" + s[len(s)-4:]
}

var secretPatterns = []secretPattern{
	{re: rePrivateKey, repl: func(string) string { return "[REDACTED_PRIVATE_KEY]" }},
	{re: reAWSKey, repl: maskKeepEdges},
	{re: reGitHubTok, repl: maskKeepEdges},
	{re: reGitLabTok, repl: maskKeepEdges},
	{re: reSlackTok, repl: maskKeepEdges},
	{re: reJWT, repl: func(s string) string {
		if len(s) <= 16 {
			return "[REDACTED_JWT]"
		}
		return s[:10] + "…[REDACTED_JWT]…" + s[len(s)-4:]
	}},
}

// RedactSecrets masks high-confidence credentials, API keys, tokens, JWTs,
// authorization headers, private keys, and sensitive URL/form parameters so
// reports and notifications disclose exposure safely without re-leaking secrets.
func RedactSecrets(text string) string {
	if text == "" || !redactSecretsEnabled() {
		return text
	}
	out := text
	for _, p := range secretPatterns {
		out = p.re.ReplaceAllStringFunc(out, p.repl)
	}
	out = reAuthHeader.ReplaceAllStringFunc(out, func(m string) string {
		parts := reAuthHeader.FindStringSubmatch(m)
		if len(parts) != 3 {
			return m
		}
		return parts[1] + maskKeepEdges(parts[2])
	})
	out = reQueryParam.ReplaceAllStringFunc(out, func(m string) string {
		parts := reQueryParam.FindStringSubmatch(m)
		if len(parts) != 3 {
			return m
		}
		val := parts[2]
		if strings.HasPrefix(val, "[REDACTED") || strings.Contains(val, "…") {
			return m
		}
		return parts[1] + maskKeepEdges(val)
	})
	return out
}
