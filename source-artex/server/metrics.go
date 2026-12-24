package server

import (
	"fmt"
	"net"
	"net/http"
	"os"
	"strings"
	"time"
)

var serverStartTime = time.Now()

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

// GET /metrics emits Prometheus text metrics with zero secret or target labels.
// Accessible only when ARTEX_METRICS_ENABLED=1 (or from loopback when bearer-authed).
func (s *Server) metricsHandler(w http.ResponseWriter, r *http.Request) {
	if !metricsEnabled() && !isLoopbackReq(r) {
		writeErr(w, http.StatusNotFound, "metrics disabled")
		return
	}
	if !isLoopbackReq(r) {
		if _, ok := s.parseArtexClaims(extractToken(r)); !ok {
			writeErr(w, http.StatusUnauthorized, "Unauthorized")
			return
		}
	}
	activeTasks := 0
	var findingsTotal int64
	if s.m != nil {
		if s.m.pg != nil {
			_ = s.m.pg.QueryRow(`SELECT count(*) FROM tasks WHERE status='running'`).Scan(&activeTasks)
			_ = s.m.pg.QueryRow(`SELECT count(*) FROM findings`).Scan(&findingsTotal)
		}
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
}
