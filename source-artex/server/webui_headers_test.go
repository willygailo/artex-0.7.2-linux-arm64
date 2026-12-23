package server

import (
	"net/http/httptest"
	"testing"
)

func TestSetWebUISecurityHeaders(t *testing.T) {
	rec := httptest.NewRecorder()
	setWebUISecurityHeaders(rec, "index.html")
	h := rec.Header()
	if h.Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("missing nosniff header: %q", h.Get("X-Content-Type-Options"))
	}
	if h.Get("X-Frame-Options") != "DENY" {
		t.Fatalf("missing X-Frame-Options header: %q", h.Get("X-Frame-Options"))
	}
	if h.Get("Referrer-Policy") != "no-referrer" {
		t.Fatalf("missing Referrer-Policy header: %q", h.Get("Referrer-Policy"))
	}
	if h.Get("Cache-Control") != "no-cache" {
		t.Fatalf("expected no-cache on index.html, got %q", h.Get("Cache-Control"))
	}

	staticRec := httptest.NewRecorder()
	setWebUISecurityHeaders(staticRec, "_next/static/chunks/app.js")
	if got := staticRec.Header().Get("Cache-Control"); got != "public, max-age=31536000, immutable" {
		t.Fatalf("expected immutable cache on static chunk, got %q", got)
	}
}
