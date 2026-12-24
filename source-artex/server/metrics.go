package server

import (
	"crypto/subtle"
	"fmt"
	"net"
	"net/http"
	"os"
	"strings"
	"sync/atomic"
	"time"
)

var (
	serverStartTime     = time.Now()
	authFailuresCounter atomic.Uint64
	guardBlocksCounter  atomic.Uint64
)

func recordAuthFailure() { authFailuresCounter.Add(1) }
func recordGuardBlock()  { guardBlocksCounter.Add(1) }

func metricsEnabled() bool {
	v := strings.ToLower(strings.TrimSpace(os.Getenv("ARTEX_METRICS_ENABLED")))
	return v == "1" || v == "true" || v == "on" || v == "yes"
}

func isLoopbackReq(r *http.Request) bool {
	host, _, err := net.SplitHostPort(strings.TrimSpace(r.RemoteAddr))
	if err != nil {
		host = strings.TrimSpace(r.RemoteAddr)
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func metricsAuthorized(s *Server, r *http.Request) bool {
	if isLoopbackReq(r) {
		return true
	}
	tok := extractToken(r)
	if mTok := strings.TrimSpace(os.Getenv("ARTEX_METRICS_TOKEN")); mTok != "" && tok != "" {
		if subtle.ConstantTimeCompare([]byte(tok), []byte(mTok)) == 1 {
			return true
		}
	}
	_, ok := s.parseArtexClaims(tok)
	return ok
}

// GET /metrics emits Prometheus text metrics with zero secret or target labels.
// Accessible on loopback, or externally when ARTEX_METRICS_ENABLED=1 with bearer
// auth (ARTEX_METRICS_TOKEN or operator JWT).
func (s *Server) metricsHandler(w http.ResponseWriter, r *http.Request) {
	if !metricsEnabled() && !isLoopbackReq(r) {
		writeErr(w, http.StatusNotFound, "metrics disabled")
		return
	}
	if !metricsAuthorized(s, r) {
		writeErr(w, http.StatusUnauthorized, "Unauthorized")
		return
	}
	activeTasks := 0
	var findingsTotal, roeExpiring, jwtRevoked int64
	sevCounts := map[string]int64{"critical": 0, "high": 0, "medium": 0, "low": 0}
	if s.m != nil && s.m.pg != nil {
		_ = s.m.pg.QueryRow(`SELECT count(*) FROM tasks WHERE status='running'`).Scan(&activeTasks)
		_ = s.m.pg.QueryRow(`SELECT count(*) FROM findings`).Scan(&findingsTotal)
		if rows, err := s.m.pg.Query(`SELECT lower(severity), count(*) FROM findings GROUP BY lower(severity)`); err == nil {
			for rows.Next() {
				var sev string
				var n int64
				if rows.Scan(&sev, &n) == nil {
					if _, ok := sevCounts[sev]; ok {
						sevCounts[sev] = n
					}
				}
			}
			_ = rows.Close()
		}
		_ = s.m.pg.QueryRow(`SELECT count(*) FROM task_roe WHERE expires_at > now() AND expires_at <= now() + interval '24 hours'`).Scan(&roeExpiring)
		_ = s.m.pg.QueryRow(`SELECT count(*) FROM revoked_jwts WHERE expires_at > now()`).Scan(&jwtRevoked)
	}
	uptime := time.Since(serverStartTime).Seconds()
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	fmt.Fprintf(w, "# HELP artex_uptime_seconds Process uptime in seconds.\n")
	fmt.Fprintf(w, "# TYPE artex_uptime_seconds gauge\n")
	fmt.Fprintf(w, "artex_uptime_seconds %.2f\n", uptime)
	fmt.Fprintf(w, "# HELP artex_tasks_active Currently running assessment tasks.\n")
	fmt.Fprintf(w, "# TYPE artex_tasks_active gauge\n")
	fmt.Fprintf(w, "artex_tasks_active %d\n", activeTasks)
	fmt.Fprintf(w, "# HELP artex_findings_total Total persisted findings.\n")
	fmt.Fprintf(w, "# TYPE artex_findings_total gauge\n")
	fmt.Fprintf(w, "artex_findings_total %d\n", findingsTotal)
	fmt.Fprintf(w, "# HELP artex_findings_by_severity Persisted findings grouped by severity.\n")
	fmt.Fprintf(w, "# TYPE artex_findings_by_severity gauge\n")
	for _, sev := range []string{"critical", "high", "medium", "low"} {
		fmt.Fprintf(w, "artex_findings_by_severity{severity=%q} %d\n", sev, sevCounts[sev])
	}
	fmt.Fprintf(w, "# HELP artex_roe_expiring_24h Active task_roe records expiring within 24 hours.\n")
	fmt.Fprintf(w, "# TYPE artex_roe_expiring_24h gauge\n")
	fmt.Fprintf(w, "artex_roe_expiring_24h %d\n", roeExpiring)
	fmt.Fprintf(w, "# HELP artex_jwt_revoked_active Active persistently revoked JWT entries.\n")
	fmt.Fprintf(w, "# TYPE artex_jwt_revoked_active gauge\n")
	fmt.Fprintf(w, "artex_jwt_revoked_active %d\n", jwtRevoked)
	fmt.Fprintf(w, "# HELP artex_auth_failures_total Failed login attempts since process start.\n")
	fmt.Fprintf(w, "# TYPE artex_auth_failures_total counter\n")
	fmt.Fprintf(w, "artex_auth_failures_total %d\n", authFailuresCounter.Load())
	fmt.Fprintf(w, "# HELP artex_guard_blocks_total ScopeGuard/intercept denials since process start.\n")
	fmt.Fprintf(w, "# TYPE artex_guard_blocks_total counter\n")
	fmt.Fprintf(w, "artex_guard_blocks_total %d\n", guardBlocksCounter.Load())
}
