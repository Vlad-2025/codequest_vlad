-- Milestone 4b: append-only, hash-chained server audit log.

CREATE TABLE audit_log (
    seq             BIGINT      PRIMARY KEY,
    at_millis       BIGINT      NOT NULL,
    actor           TEXT        NOT NULL,          -- user id, or '-' for the server
    action          TEXT        NOT NULL,
    target          TEXT        NOT NULL,
    statement_hash  TEXT        NOT NULL,          -- hash of the signed statement behind it, or '-'
    prev_hash       TEXT        NOT NULL,
    entry_hash      TEXT        NOT NULL UNIQUE
);
CREATE INDEX audit_log_actor ON audit_log (actor, seq);

-- Every few entries the server signs the latest hash.
CREATE TABLE audit_heads (
    seq         BIGINT  PRIMARY KEY REFERENCES audit_log (seq),
    entry_hash  TEXT    NOT NULL,
    at_millis   BIGINT  NOT NULL,
    signature   BYTEA   NOT NULL
);

-- Append-only: the database itself refuses changes and deletions.
-- (A database superuser could still disable this, which is exactly what the hash chain and the
-- signed heads catch.)
CREATE FUNCTION audit_append_only() RETURNS trigger AS $$
BEGIN
    RAISE EXCEPTION 'audit log is append-only';
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER audit_log_no_change BEFORE UPDATE OR DELETE ON audit_log
    FOR EACH ROW EXECUTE FUNCTION audit_append_only();
CREATE TRIGGER audit_heads_no_change BEFORE UPDATE OR DELETE ON audit_heads
    FOR EACH ROW EXECUTE FUNCTION audit_append_only();
