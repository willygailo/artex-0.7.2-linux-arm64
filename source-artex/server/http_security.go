package server

import (
	"context"
	"net/http"
	"os"
	"strings"
	"time"
)

func parseAllowedOrigins(raw string) map[string]bool {
	out := map[string]bool{}
	for _, part := range strings.Split(raw, ",") {
		o := strings.TrimSpace(strings.TrimRight(part, "/"))
		if o != "" {
			out[o] = true
		}
	}
	return out
}

// cors applies an exact-match origin allowlist from ARTEX_CORS_ORIGINS.
// When unset, cross-origin Access-Control-Allow-Origin headers are omitted so
// browser access defaults strictly to same-origin.
func cors(next http.Handler) http.Handler {
	allowed := parseAllowedOrigins(os.Getenv("ARTEX_CORS_ORIGINS"))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if origin := strings.TrimRight(strings.TrimSpace(r.Header.Get("Origin")), "/"); origin != "" && allowed[origin] {
			w.Header().Set("Access-Control-Allow-Origin", origin)
			w.Header().Add("Vary", "Origin")
		}
		w.Header().Set("Access-Control-Allow-Methods", "GET,POST,PUT,DELETE,OPTIONS")
		w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization")
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// healthz is an unauthenticated container liveness probe.
func (s *Server) healthz(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"service": "artex",
		"version": BuildVersion,
	})
}

// readyz verifies PostgreSQL connectivity and data directory writability.
func (s *Server) readyz(w http.ResponseWriter, r *http.Request) {
	if s.m == nil || s.m.PG() == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"ok": false, "reason": "database unavailable"})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()
	if err := s.m.PG().PingContext(ctx); err != nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"ok": false, "reason": "database ping failed"})
		return
	}
	if s.m.dir != "" {
		f, err := os.CreateTemp(s.m.dir, ".readyz-*")
		if err != nil {
			writeJSON(w, http.StatusServiceUnavailable, map[string]any{"ok": false, "reason": "data dir not writable"})
			return
		}
		name := f.Name()
		_ = f.Close()
		_ = os.Remove(name)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"service": "artex",
		"version": BuildVersion,
	})
}
