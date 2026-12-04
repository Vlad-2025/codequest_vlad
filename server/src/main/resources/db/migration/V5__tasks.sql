-- Milestone 4a: end-to-end encrypted tasks with signed, hash-chained changes.
-- The server sees only what it needs to enforce rules: ids, status, version, who did what.
-- Title, description and deadline exist here only as ciphertext.

CREATE TABLE tasks (
    id                UUID        PRIMARY KEY,
    creator_id        UUID        NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    status            TEXT        NOT NULL CHECK (status IN ('open', 'in_progress', 'done')),
    version           INT         NOT NULL,
    deleted           BOOLEAN     NOT NULL DEFAULT false,
    ciphertext        BYTEA       NOT NULL,            -- AES-256-GCM, readable only on phones
    last_action_hash  TEXT        NOT NULL,
    created_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at        TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- The task key, wrapped (X25519 + ML-KEM-768) separately for each person allowed to read the task.
CREATE TABLE task_keys (
    task_id  UUID  NOT NULL REFERENCES tasks (id) ON DELETE CASCADE,
    user_id  UUID  NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    wrapped  BYTEA NOT NULL,
    PRIMARY KEY (task_id, user_id)
);

-- Every signed change, in order. Each statement contains the hash of the previous one.
CREATE TABLE task_actions (
    id          BIGSERIAL   PRIMARY KEY,
    task_id     UUID        NOT NULL REFERENCES tasks (id) ON DELETE CASCADE,
    actor_id    UUID        NOT NULL REFERENCES users (id),
    action      TEXT        NOT NULL,
    statement   TEXT        NOT NULL,
    signature   BYTEA       NOT NULL,
    hash        TEXT        NOT NULL UNIQUE,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX task_actions_task ON task_actions (task_id, id);

-- Highest statement counter seen per person: older statements can't be replayed.
CREATE TABLE action_seq (
    user_id   UUID   PRIMARY KEY REFERENCES users (id) ON DELETE CASCADE,
    last_seq  BIGINT NOT NULL
);
