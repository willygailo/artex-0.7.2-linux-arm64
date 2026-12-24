package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestMetricsTokenAndOutput(t *testing.T) {
	s := &Server{jwtKey: []byte("0123456789abcdef0123456789abcdef")}
	t.Setenv("ARTEX_METRICS_ENABLED", "1")
	t.Setenv("ARTEX_METRICS_TOKEN", "scrape-secret-123")

	// Remote request without token -> 401
	reqNoAuth := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	reqNoAuth.RemoteAddr = "10.0.0.5:5555"
	rr1 := httptest.NewRecorder()
	s.metricsHandler(rr1, reqNoAuth)
	if rr1.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without token, got %d", rr1.Code)
	}

	// Remote request with valid ARTEX_METRICS_TOKEN -> 200 and contains new metrics without secret leak
	reqOK := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	reqOK.RemoteAddr = "10.0.0.5:5555"
	reqOK.Header.Set("Authorization", "Bearer scrape-secret-123")
	rr2 := httptest.NewRecorder()
	s.metricsHandler(rr2, reqOK)
	if rr2.Code != http.StatusOK {
		t.Fatalf("expected 200 with metrics token, got %d", rr2.Code)
	}
	body := rr2.Body.String()
	for _, want := range []string{"artex_uptime_seconds", "artex_findings_by_severity", "artex_roe_expiring_24h", "artex_auth_failures_total", "artex_guard_blocks_total"} {
		if !strings.Contains(body, want) {
			t.Fatalf("missing metric %q in output:\n%s", want, body)
		}
	}
	if strings.Contains(body, "scrape-secret-123") {
		t.Fatal("metrics output leaked ARTEX_METRICS_TOKEN")
	}
}
