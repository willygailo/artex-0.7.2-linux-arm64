package server

import (
	"net/http"
	"strings"
)

// setWebUISecurityHeaders applies defense-in-depth HTTP headers and cache
// guidance to embedded SPA responses. CSP starts in Report-Only mode so static
// Next.js inline hydration scripts can be audited before switching to enforce.
func setWebUISecurityHeaders(w http.ResponseWriter, assetPath string) {
	h := w.Header()
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
	h.Set("Content-Security-Policy-Report-Only",
		"default-src 'self'; img-src 'self' data: blob:; font-src 'self' data:; "+
			"style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; "+
			"connect-src 'self' ws: wss:; frame-ancestors 'none'; base-uri 'self'")
	if strings.HasPrefix(assetPath, "_next/static/") {
		h.Set("Cache-Control", "public, max-age=31536000, immutable")
	} else if assetPath == "" || assetPath == "index.html" || strings.HasSuffix(assetPath, ".html") {
		h.Set("Cache-Control", "no-cache")
	}
}
