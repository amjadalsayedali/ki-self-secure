-- Audit log table as specified in docs/adr/ADR-004-speicher.md.
-- Hash-chain logic (canonical bytes, prev_hash, entry_hash) is implemented in the audit package.
CREATE TABLE audit_entry (
    seq          BIGINT PRIMARY KEY,
    kind         TEXT        NOT NULL,
    request_id   TEXT,
    ts           TIMESTAMPTZ NOT NULL,
    agent_id     TEXT,
    upstream     TEXT,
    method       TEXT,
    tool_name    TEXT,
    verdict      TEXT,
    stage        TEXT,
    rule_id      TEXT,
    reason       TEXT,
    args_summary JSONB,
    trace_id     TEXT,
    canonical    BYTEA       NOT NULL,
    prev_hash    BYTEA       NOT NULL,
    entry_hash   BYTEA       NOT NULL
);

-- The application role may only append and read (no UPDATE, DELETE, TRUNCATE).
GRANT SELECT, INSERT ON audit_entry TO ${appRole};
