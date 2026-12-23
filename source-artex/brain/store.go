package brain

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/guard"
)

// Store wraps *db.DB for defensive KB search and human-gated proposals.
type Store struct {
	DB *db.DB
}

func NewStore(pg *db.DB) *Store { return &Store{DB: pg} }

// UpsertKBDocument sanitizes/redacts and stores a defensive KB record.
func (s *Store) UpsertKBDocument(ctx context.Context, doc KBDocument) (KBDocument, error) {
	clean, err := SanitizeDocument(doc)
	if err != nil {
		return KBDocument{}, err
	}
	err = s.DB.QueryRowContext(ctx, `
		INSERT INTO kb_documents (source_type, source_key, title, body, metadata, updated_at)
		VALUES ($1, $2, $3, $4, $5::jsonb, now())
		ON CONFLICT (source_type, source_key) DO UPDATE
		SET title = EXCLUDED.title,
		    body = EXCLUDED.body,
		    metadata = EXCLUDED.metadata,
		    updated_at = now()
		RETURNING id, updated_at
	`, clean.SourceType, clean.SourceKey, clean.Title, clean.Body, string(clean.Metadata)).
		Scan(&clean.ID, &clean.UpdatedAt)
	return clean, err
}

// SearchKBDocuments queries kb_documents using PostgreSQL full-text search.
func (s *Store) SearchKBDocuments(ctx context.Context, query string, limit int) ([]KBDocument, error) {
	if limit <= 0 || limit > 50 {
		limit = 20
	}
	rows, err := s.DB.QueryContext(ctx, `
		SELECT id, source_type, source_key, title, body, metadata,
		       ts_rank(tsv, websearch_to_tsquery('english', $1)) AS rank, updated_at
		FROM kb_documents
		WHERE ($1 = '' OR tsv @@ websearch_to_tsquery('english', $1))
		ORDER BY rank DESC, updated_at DESC
		LIMIT $2
	`, query, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []KBDocument
	for rows.Next() {
		var doc KBDocument
		if err := rows.Scan(&doc.ID, &doc.SourceType, &doc.SourceKey, &doc.Title, &doc.Body, &doc.Metadata, &doc.Rank, &doc.UpdatedAt); err != nil {
			return nil, err
		}
		out = append(out, doc)
	}
	return out, rows.Err()
}

// CreateProposal stages a new draft proposal requiring explicit human review.
func (s *Store) CreateProposal(ctx context.Context, p Proposal) (Proposal, error) {
	if len(p.Payload) == 0 {
		p.Payload = json.RawMessage(`{}`)
	}
	p.Rationale = guard.RedactSecrets(p.Rationale)
	p.Payload = json.RawMessage(guard.RedactSecrets(string(p.Payload)))
	if p.ProposedBy == "" {
		p.ProposedBy = "system"
	}
	p.Status = "draft"
	err := s.DB.QueryRowContext(ctx, `
		INSERT INTO knowledge_proposals (kind, status, rationale, payload, proposed_by)
		VALUES ($1, 'draft', $2, $3::jsonb, $4)
		RETURNING id, created_at
	`, p.Kind, p.Rationale, string(p.Payload), p.ProposedBy).Scan(&p.ID, &p.CreatedAt)
	return p, err
}

// ListProposals lists staged knowledge proposals newest-first.
func (s *Store) ListProposals(ctx context.Context, status string, limit int) ([]Proposal, error) {
	if limit <= 0 || limit > 100 {
		limit = 50
	}
	rows, err := s.DB.QueryContext(ctx, `
		SELECT id, kind, status, rationale, payload, proposed_by, COALESCE(reviewed_by,''), reviewed_at, created_at
		FROM knowledge_proposals
		WHERE ($1 = '' OR status = $1)
		ORDER BY created_at DESC, id DESC
		LIMIT $2
	`, status, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []Proposal
	for rows.Next() {
		var p Proposal
		if err := rows.Scan(&p.ID, &p.Kind, &p.Status, &p.Rationale, &p.Payload, &p.ProposedBy, &p.ReviewedBy, &p.ReviewedAt, &p.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// ReviewProposal approves or rejects a draft proposal with human reviewer attribution.
func (s *Store) ReviewProposal(ctx context.Context, id int64, status, reviewer string) (Proposal, error) {
	if status != "approved" && status != "rejected" {
		return Proposal{}, errors.New("status must be approved or rejected")
	}
	now := time.Now().UTC()
	var p Proposal
	err := s.DB.QueryRowContext(ctx, `
		UPDATE knowledge_proposals
		SET status = $2, reviewed_by = $3, reviewed_at = $4
		WHERE id = $1 AND status = 'draft'
		RETURNING id, kind, status, rationale, payload, proposed_by, COALESCE(reviewed_by,''), reviewed_at, created_at
	`, id, status, reviewer, now).
		Scan(&p.ID, &p.Kind, &p.Status, &p.Rationale, &p.Payload, &p.ProposedBy, &p.ReviewedBy, &p.ReviewedAt, &p.CreatedAt)
	if err != nil {
		return Proposal{}, fmt.Errorf("review proposal %d: %w", id, err)
	}
	return p, nil
}
