package brain

import (
	"context"
	"os"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestBrainStorePGIntegration(t *testing.T) {
	dsn := os.Getenv("ARTEX_PG_DSN")
	if dsn == "" {
		t.Skip("ARTEX_PG_DSN not set")
	}
	pg, err := db.Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer pg.Close()

	st := NewStore(pg)
	ctx := context.Background()
	fakeTok := "ghp_" + "1234567890abcdefghijklmnop"
	saved, err := st.UpsertKBDocument(ctx, KBDocument{
		SourceType: "policy",
		SourceKey:  "TEST-TLS-001",
		Title:      "Enforce TLS 1.3 Strict Transport",
		Body:       "Rotate token " + fakeTok + " and enforce HSTS headers.",
	})
	if err != nil {
		t.Fatalf("UpsertKBDocument failed: %v", err)
	}
	t.Cleanup(func() { _, _ = pg.Exec(`DELETE FROM kb_documents WHERE id=$1`, saved.ID) })
	if strings.Contains(saved.Body, fakeTok) {
		t.Fatal("KB body leaked unredacted secret")
	}

	hits, err := st.SearchKBDocuments(ctx, "TLS strict", 10)
	if err != nil || len(hits) == 0 {
		t.Fatalf("SearchKBDocuments expected hits, got len=%d err=%v", len(hits), err)
	}
	if _, err := st.SearchKBDocuments(ctx, `'; DROP TABLE kb_documents; --`, 5); err != nil {
		t.Fatalf("FTS query failed on SQL metacharacters: %v", err)
	}

	prop, err := st.CreateProposal(ctx, Proposal{
		Kind:       "fp_rule_draft",
		Rationale:  "Test draft proposal",
		ProposedBy: "unit-test",
	})
	if err != nil || prop.Status != "draft" {
		t.Fatalf("CreateProposal unexpected: %+v err=%v", prop, err)
	}
	t.Cleanup(func() { _, _ = pg.Exec(`DELETE FROM knowledge_proposals WHERE id=$1`, prop.ID) })

	reviewed, err := st.ReviewProposal(ctx, prop.ID, "approved", "analyst")
	if err != nil || reviewed.Status != "approved" || reviewed.ReviewedBy != "analyst" {
		t.Fatalf("ReviewProposal unexpected: %+v err=%v", reviewed, err)
	}
}
