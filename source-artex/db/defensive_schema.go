package db

import "context"

const defensiveBrainSchemaSQL = `
CREATE TABLE IF NOT EXISTS kb_documents (
    id          BIGSERIAL PRIMARY KEY,
    source_type TEXT NOT NULL,
    source_key  TEXT NOT NULL,
    title       TEXT NOT NULL,
    body        TEXT NOT NULL,
    metadata    JSONB NOT NULL DEFAULT '{}'::jsonb,
    tsv         TSVECTOR GENERATED ALWAYS AS (
                    to_tsvector('english', coalesce(source_key,'') || ' ' || coalesce(title,'') || ' ' || coalesce(body,''))
                ) STORED,
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (source_type, source_key)
);
CREATE INDEX IF NOT EXISTS idx_kb_documents_tsv ON kb_documents USING GIN (tsv);

CREATE TABLE IF NOT EXISTS knowledge_proposals (
    id           BIGSERIAL PRIMARY KEY,
    kind         TEXT NOT NULL,
    status       TEXT NOT NULL DEFAULT 'draft',
    rationale    TEXT NOT NULL,
    payload      JSONB NOT NULL DEFAULT '{}'::jsonb,
    proposed_by  TEXT NOT NULL,
    reviewed_by  TEXT,
    reviewed_at  TIMESTAMPTZ,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS triage_feedback (
    id           BIGSERIAL PRIMARY KEY,
    finding_id   BIGINT NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
    verdict      TEXT NOT NULL,
    previous_sev TEXT,
    adjusted_sev TEXT,
    reason       TEXT NOT NULL DEFAULT '',
    reviewer     TEXT NOT NULL,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS eval_runs (
    id             BIGSERIAL PRIMARY KEY,
    model_profile  TEXT NOT NULL,
    prompt_version TEXT NOT NULL,
    fp_precision   DOUBLE PRECISION NOT NULL DEFAULT 0,
    citation_rate  DOUBLE PRECISION NOT NULL DEFAULT 0,
    redaction_pass DOUBLE PRECISION NOT NULL DEFAULT 1,
    total_cases    INT NOT NULL DEFAULT 0,
    passed_cases   INT NOT NULL DEFAULT 0,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS hardening_snapshots (
    id         BIGSERIAL PRIMARY KEY,
    task_id    BIGINT,
    score      INT NOT NULL,
    domains    JSONB NOT NULL DEFAULT '[]'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS planning_hypotheses (
    id              BIGSERIAL PRIMARY KEY,
    task_id         BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    title           TEXT NOT NULL,
    surface_layer   TEXT NOT NULL CHECK (surface_layer IN ('dns','firewall','db','process','files')),
    weakspot_class  TEXT NOT NULL DEFAULT '',
    rationale       TEXT NOT NULL DEFAULT '',
    priority_score  DOUBLE PRECISION NOT NULL DEFAULT 50,
    confidence      TEXT NOT NULL DEFAULT 'inferred' CHECK (confidence IN ('inferred','observed','verified','refuted')),
    status          TEXT NOT NULL DEFAULT 'brainstormed' CHECK (status IN ('brainstormed','dispatched','verified','refuted','deferred')),
    evidence_ids    BIGINT[] NOT NULL DEFAULT '{}',
    asset_ids       BIGINT[] NOT NULL DEFAULT '{}',
    intent_id       BIGINT,
    kb_refs         TEXT[] NOT NULL DEFAULT '{}',
    created_by      TEXT NOT NULL DEFAULT 'planner',
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_hypotheses_task_status
    ON planning_hypotheses(task_id, status, priority_score DESC);

CREATE TABLE IF NOT EXISTS surface_exposure_links (
    id              BIGSERIAL PRIMARY KEY,
    task_id         BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    src_layer       TEXT NOT NULL CHECK (src_layer IN ('dns','firewall','db','process','files')),
    dst_layer       TEXT NOT NULL CHECK (dst_layer IN ('dns','firewall','db','process','files')),
    src_asset_id    BIGINT REFERENCES assets(id) ON DELETE SET NULL,
    dst_asset_id    BIGINT REFERENCES assets(id) ON DELETE SET NULL,
    relation        TEXT NOT NULL CHECK (relation IN ('resolves_to','fronted_by','exposes','stores_in','reads_config','shares_boundary')),
    risk_note       TEXT NOT NULL DEFAULT '',
    control_gap     TEXT NOT NULL DEFAULT '',
    finding_ids     BIGINT[] NOT NULL DEFAULT '{}',
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_surface_links_task
    ON surface_exposure_links(task_id, src_layer, dst_layer);
`

func (d *DB) ensureDefensiveBrainSchema(ctx context.Context) error {
	_, err := d.ExecContext(ctx, defensiveBrainSchemaSQL)
	return err
}
