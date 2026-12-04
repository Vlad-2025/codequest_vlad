-- Milestone 5: assignment and delegation.

-- Each person's public encryption key bundle (X25519 + ML-KEM-768), signed by their own signing key.
ALTER TABLE users ADD COLUMN enc_key BYTEA;
ALTER TABLE users ADD COLUMN enc_key_sig BYTEA;

-- Who passed which task to whom. One row per recipient: nobody receives a task twice.
CREATE TABLE task_edges (
    task_id    UUID        NOT NULL REFERENCES tasks (id) ON DELETE CASCADE,
    from_user  UUID        NOT NULL REFERENCES users (id),
    to_user    UUID        NOT NULL REFERENCES users (id),
    depth      INT         NOT NULL CHECK (depth BETWEEN 1 AND 3),   -- MAX_DELEGATION_DEPTH = 3
    statement  TEXT        NOT NULL,
    signature  BYTEA       NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (task_id, to_user)
);
