package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestPostgresDSNPrecedence(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	os.WriteFile(cfgPath, []byte(`{"database":{"host":"10.1.2.3","port":6000,"user":"u","password":"p","dbname":"d","sslmode":"require"}}`), 0o644)
	t.Setenv("ARTEX_CONFIG", cfgPath)

	// no env DSN → built from config file fields
	t.Setenv("ARTEX_PG_DSN", "")
	got, _, err := PostgresDSN()
	want := "postgres://u:p@10.1.2.3:6000/d?sslmode=require"
	if err != nil || got != want {
		t.Fatalf("from file: got %q err %v want %q", got, err, want)
	}

	// env wins over config file
	t.Setenv("ARTEX_PG_DSN", "postgres://envwins/x")
	if got, _, err := PostgresDSN(); err != nil || got != "postgres://envwins/x" {
		t.Fatalf("env should win, got %q err %v", got, err)
	}

	// no env, no file → error (no built-in default)
	t.Setenv("ARTEX_PG_DSN", "")
	t.Setenv("ARTEX_CONFIG", filepath.Join(dir, "nope.json"))
	if got, _, err := PostgresDSN(); err == nil {
		t.Fatalf("missing config should error, got %q", got)
	}

	// full dsn in config file is used verbatim
	os.WriteFile(cfgPath, []byte(`{"database":{"dsn":"postgres://full/dsn"}}`), 0o644)
	t.Setenv("ARTEX_CONFIG", cfgPath)
	if got, _, err := PostgresDSN(); err != nil || got != "postgres://full/dsn" {
		t.Fatalf("file dsn verbatim, got %q err %v", got, err)
	}
}

func TestPostgresDSNFromEnvParts(t *testing.T) {
	t.Setenv("ARTEX_CONFIG", filepath.Join(t.TempDir(), "missing.json"))
	t.Setenv("ARTEX_PG_DSN", "")
	t.Setenv("ARTEX_PG_HOST", "postgres")
	t.Setenv("ARTEX_PG_PORT", "5432")
	t.Setenv("ARTEX_PG_USER", "artex")
	t.Setenv("ARTEX_PG_PASSWORD", "p@ss/w:o?rd%")
	t.Setenv("ARTEX_PG_DBNAME", "artex_db")
	t.Setenv("ARTEX_PG_SSLMODE", "disable")

	got, src, err := PostgresDSN()
	if err != nil {
		t.Fatalf("unexpected err: %v", err)
	}
	want := "postgres://artex:p%40ss%2Fw%3Ao%3Frd%25@postgres:5432/artex_db?sslmode=disable"
	if got != want {
		t.Fatalf("got %q want %q", got, want)
	}
	if src == "" {
		t.Fatalf("expected non-empty source description")
	}

	// ARTEX_PG_DSN still takes precedence over ARTEX_PG_*.
	t.Setenv("ARTEX_PG_DSN", "postgres://override/db")
	got, _, err = PostgresDSN()
	if err != nil || got != "postgres://override/db" {
		t.Fatalf("expected ARTEX_PG_DSN override, got %q err %v", got, err)
	}
}

func TestLoadStrictReportsMalformedJSON(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "bad.json")
	if err := os.WriteFile(cfgPath, []byte(`{not valid json`), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("ARTEX_CONFIG", cfgPath)
	if _, err := LoadStrict(); err == nil {
		t.Fatal("expected error for malformed JSON config")
	}

	t.Setenv("ARTEX_CONFIG", filepath.Join(dir, "absent.json"))
	if _, err := LoadStrict(); err != nil {
		t.Fatalf("missing config should not error in LoadStrict: %v", err)
	}
}

func TestRedactMasksValidAndInvalidDSN(t *testing.T) {
	got := Redact("postgres://artex:supersecret@postgres:5432/artex?sslmode=require")
	if got != "postgres://artex:%2A%2A%2A%2A@postgres:5432/artex?sslmode=require" && got != "postgres://artex:****@postgres:5432/artex?sslmode=require" {
		t.Fatalf("unexpected redacted DSN: %q", got)
	}
	bad := Redact("://artex:leakedpass@host\n")
	if bad != "[INVALID_DSN_REDACTED]" {
		t.Fatalf("invalid DSN should return placeholder, got %q", bad)
	}
}
