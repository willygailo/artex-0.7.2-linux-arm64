package agent

import (
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestQuotaAwareHTTPClient_EnvTimeouts(t *testing.T) {
	t.Setenv("ARTEX_LLM_RESPONSE_HEADER_TIMEOUT", "45s")
	t.Setenv("ARTEX_LLM_STREAM_IDLE_TIMEOUT", "2m")

	client, err := quotaAwareHTTPClient("", "")
	if err != nil {
		t.Fatalf("unexpected err: %v", err)
	}
	qt, ok := client.Transport.(quotaAwareTransport)
	if !ok {
		t.Fatalf("expected quotaAwareTransport, got %T", client.Transport)
	}
	if qt.streamIdleTimeout != 2*time.Minute {
		t.Fatalf("got streamIdleTimeout %s, want 2m", qt.streamIdleTimeout)
	}
	ht, ok := qt.base.(*http.Transport)
	if !ok {
		t.Fatalf("expected *http.Transport base, got %T", qt.base)
	}
	if ht.ResponseHeaderTimeout != 45*time.Second {
		t.Fatalf("got ResponseHeaderTimeout %s, want 45s", ht.ResponseHeaderTimeout)
	}
}

func TestIdleTimeoutReadCloser_Triggers(t *testing.T) {
	pr, pw := io.Pipe()
	defer pw.Close()

	rc := newIdleTimeoutReadCloser(pr, 40*time.Millisecond)
	defer rc.Close()

	buf := make([]byte, 16)
	_, err := rc.Read(buf)
	if err == nil || !strings.Contains(err.Error(), "stream idle timeout") {
		t.Fatalf("expected idle timeout error, got %v", err)
	}
}
