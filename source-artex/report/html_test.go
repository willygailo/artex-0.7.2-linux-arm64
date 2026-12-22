package report

import (
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

func TestFindingsHTMLEscapesXSSAndRedactsSecrets(t *testing.T) {
	fs := []*db.DBFinding{
		{
			ID:        1,
			Name:      `<script>alert(1)</script>`,
			Severity:  "high",
			Status:    "confirmed",
			Summary:   "token=ghp_1234567890abcdefghijklmnop",
			Evidence:  "<b>raw</b>",
			CreatedAt: time.Now(),
		},
	}
	out := FindingsHTML(fs, time.Now())
	if strings.Contains(out, "<script>alert(1)</script>") {
		t.Fatal("XSS script tag was not escaped in HTML report")
	}
	if strings.Contains(out, "ghp_1234567890abcdefghijklmnop") {
		t.Fatal("secret leaked in HTML report")
	}
	if !strings.Contains(out, "Willy Gailo") {
		t.Fatal("missing ARTEX developer attribution header")
	}
}
