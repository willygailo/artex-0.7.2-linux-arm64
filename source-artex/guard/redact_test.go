package guard

import (
	"strings"
	"testing"
)

func TestRedactSecretsMasksHighConfidenceCredentials(t *testing.T) {
	// Assemble synthetic Google API key fixture dynamically so secret scanners
	// do not flag the test source file itself.
	googleKey := "AIza" + "SyA" + strings.Repeat("1234567890", 3) + "12"
	sample := strings.Join([]string{
		"aws=AKIAIOSFODNN7EXAMPLE",
		"gh=ghp_1234567890abcdefghijklmnop",
		"gl=glpat-1234567890abcdef12",
		"slack=xoxb-123456789-abcdef",
		"jwt=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U",
		"Authorization: Bearer supersecretbearertoken1234",
		"openai=sk-proj-1234567890abcdefghijklmnop",
		"google=" + googleKey,
		"stripe=sk_live_1234567890abcdef123456",
		"sendgrid=SG.1234567890abcdef.1234567890abcdefghijklmnop",
		"db=postgres://admin:S3cretDbPass!@db.internal:5432/app",
		"Cookie: sessionid=abcdef1234567890xyz",
		"Set-Cookie: auth_tok=9876543210secretval; HttpOnly; Secure",
		"https://example.com/cb?api_key=my_real_secret_key_99&ok=1",
		"-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA...\n-----END RSA PRIVATE KEY-----",
		"normal_id=42 host=app.example.com",
	}, "\n")

	got := RedactSecrets(sample)
	for _, leaked := range []string{
		"AKIAIOSFODNN7EXAMPLE",
		"ghp_1234567890abcdefghijklmnop",
		"glpat-1234567890abcdef12",
		"xoxb-123456789-abcdef",
		"dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U",
		"supersecretbearertoken1234",
		"sk-proj-1234567890abcdefghijklmnop",
		googleKey,
		"sk_live_1234567890abcdef123456",
		"SG.1234567890abcdef.1234567890abcdefghijklmnop",
		"S3cretDbPass!",
		"abcdef1234567890xyz",
		"9876543210secretval",
		"my_real_secret_key_99",
		"MIIEowIBAAKCAQEA",
		"AKIA",
		"MPLE",
		"ghp_",
		"mnop",
		"eyJhbGciOi",
		"sR8U",
		"supersec",
		"1234",
		"AIza",
	} {
		if strings.Contains(got, leaked) {
			t.Fatalf("secret or edge fragment leaked in redacted output: %q\n%s", leaked, got)
		}
	}
	if !strings.Contains(got, "[REDACTED_PRIVATE_KEY]") {
		t.Fatalf("expected private key placeholder in %s", got)
	}
	if !strings.Contains(got, "[REDACTED_JWT]") {
		t.Fatalf("expected JWT placeholder in %s", got)
	}
	if !strings.Contains(got, "normal_id=42 host=app.example.com") {
		t.Fatalf("non-secret text altered: %s", got)
	}
}

func TestRedactSecretsCanBeDisabledByEnvUnlessStrict(t *testing.T) {
	t.Setenv("ARTEX_STRICT_SECURITY", "")
	t.Setenv("ARTEX_REDACT_SECRETS", "0")
	in := "aws=AKIAIOSFODNN7EXAMPLE"
	if got := RedactSecrets(in); got != in {
		t.Fatalf("expected unchanged text when disabled, got %q", got)
	}

	t.Setenv("ARTEX_STRICT_SECURITY", "1")
	if got := RedactSecrets(in); got != "aws=[REDACTED]" {
		t.Fatalf("expected ARTEX_STRICT_SECURITY to enforce redaction, got %q", got)
	}
}
