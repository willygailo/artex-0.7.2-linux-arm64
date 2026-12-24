package guard

import (
	"log"
	"os"
	"regexp"
	"strings"
	"sync"
)

var redactDisabledWarnOnce sync.Once

// RedactSecretsEnabled reports whether outbound/report secret redaction is active.
// Defaults to true; ARTEX_STRICT_SECURITY=1 forces redaction on even if
// ARTEX_REDACT_SECRETS=0 is set.
func RedactSecretsEnabled() bool {
	return redactSecretsEnabled()
}

// redactSecretsEnabled reports whether outbound/report secret redaction is active.
// Defaults to true; ARTEX_STRICT_SECURITY=1 forces redaction on even if
// ARTEX_REDACT_SECRETS=0 is set.
func redactSecretsEnabled() bool {
	strict := strings.ToLower(strings.TrimSpace(os.Getenv("ARTEX_STRICT_SECURITY")))
	if strict == "1" || strict == "true" || strict == "on" || strict == "yes" {
		return true
	}
	v := strings.ToLower(strings.TrimSpace(os.Getenv("ARTEX_REDACT_SECRETS")))
	switch v {
	case "0", "false", "off", "no":
		redactDisabledWarnOnce.Do(func() {
			log.Printf("[guard] warning: secret redaction disabled via ARTEX_REDACT_SECRETS=%s", v)
		})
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
	reOpenAIKey  = regexp.MustCompile(`\bsk-(?:proj-|ant-|svcacct-)?[A-Za-z0-9_\-]{20,}\b`)
	reGoogleKey  = regexp.MustCompile(`\bAIza[0-9A-Za-z\-_]{35}\b`)
	reStripeKey  = regexp.MustCompile(`\b(?:sk|rk)_(?:live|test)_[0-9A-Za-z]{16,}\b`)
	reSendGrid   = regexp.MustCompile(`\bSG\.[A-Za-z0-9_\-]{16,}\.[A-Za-z0-9_\-]{20,}\b`)
	reTwilioKey  = regexp.MustCompile(`\bSK[0-9a-fA-F]{32}\b`)
	reDBURI      = regexp.MustCompile(`(?i)\b((?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqp|amqps)://[^:/\s@]+:)([^@\s"'` + "`" + `<>]+)(@)`)
	reCookieHdr  = regexp.MustCompile(`(?im)^(\s*(?:Set-)?Cookie\s*:\s*)([^\r\n]+)`)
	reCookiePair = regexp.MustCompile(`([^=;\s]+=)([^;\r\n]+)`)
	reJWT        = regexp.MustCompile(`\beyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\b`)
	reAuthHeader = regexp.MustCompile(`(?i)\b((?:Authorization\s*:\s*(?:Bearer|Basic|Digest|Token|AWS4-HMAC-SHA256)|X-API-Key\s*:|Api-Key\s*:)\s*)([^\r\n"']+)`)
	reQueryParam = regexp.MustCompile(`(?i)((?:api[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret|id[_-]?token|refresh[_-]?token|secret|password|passwd|pwd|token|code|sig|signature|key)=)([^&\s"'` + "`" + `<>]+)`)
)

func redactToken(string) string {
	return "[REDACTED]"
}

var secretPatterns = []secretPattern{
	{re: rePrivateKey, repl: func(string) string { return "[REDACTED_PRIVATE_KEY]" }},
	{re: reAWSKey, repl: redactToken},
	{re: reGitHubTok, repl: redactToken},
	{re: reGitLabTok, repl: redactToken},
	{re: reSlackTok, repl: redactToken},
	{re: reOpenAIKey, repl: redactToken},
	{re: reGoogleKey, repl: redactToken},
	{re: reStripeKey, repl: redactToken},
	{re: reSendGrid, repl: redactToken},
	{re: reTwilioKey, repl: redactToken},
	{re: reJWT, repl: func(string) string { return "[REDACTED_JWT]" }},
}

// RedactSecrets masks high-confidence credentials, API keys, tokens, JWTs,
// DB connection URIs, cookie values, authorization headers, private keys, and
// sensitive URL/form parameters so reports disclose exposure safely.
func RedactSecrets(text string) string {
	if text == "" || !redactSecretsEnabled() {
		return text
	}
	out := text
	for _, p := range secretPatterns {
		out = p.re.ReplaceAllStringFunc(out, p.repl)
	}
	out = reDBURI.ReplaceAllString(out, "${1}[REDACTED]${3}")
	out = reCookieHdr.ReplaceAllStringFunc(out, func(m string) string {
		parts := reCookieHdr.FindStringSubmatch(m)
		if len(parts) != 3 {
			return m
		}
		headerPrefix := parts[1]
		body := parts[2]
		isSetCookie := strings.HasPrefix(strings.ToLower(strings.TrimSpace(headerPrefix)), "set-cookie")
		first := true
		masked := reCookiePair.ReplaceAllStringFunc(body, func(pair string) string {
			kv := reCookiePair.FindStringSubmatch(pair)
			if len(kv) != 3 {
				return pair
			}
			// On Set-Cookie, preserve non-secret cookie attributes (Path, Domain, SameSite, Expires, Max-Age).
			if isSetCookie && !first {
				attr := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(kv[1]), "="))
				switch attr {
				case "path", "domain", "samesite", "expires", "max-age", "priority":
					return pair
				}
			}
			first = false
			return kv[1] + "[REDACTED]"
		})
		return headerPrefix + masked
	})
	out = reAuthHeader.ReplaceAllStringFunc(out, func(m string) string {
		parts := reAuthHeader.FindStringSubmatch(m)
		if len(parts) != 3 {
			return m
		}
		return parts[1] + "[REDACTED]"
	})
	out = reQueryParam.ReplaceAllStringFunc(out, func(m string) string {
		parts := reQueryParam.FindStringSubmatch(m)
		if len(parts) != 3 {
			return m
		}
		val := parts[2]
		if strings.HasPrefix(val, "[REDACTED") {
			return m
		}
		return parts[1] + "[REDACTED]"
	})
	return out
}
