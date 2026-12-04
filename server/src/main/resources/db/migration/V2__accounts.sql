-- Milestone 2: accounts, pending email verifications, registered phones, sessions.

CREATE TABLE users (
    id             UUID        PRIMARY KEY,
    email          TEXT        NOT NULL UNIQUE,            -- stored lower-case
    password_hash  TEXT        NOT NULL,                   -- Argon2id
    role           TEXT        NOT NULL CHECK (role IN ('admin', 'member')),
    failed_logins  INT         NOT NULL DEFAULT 0,
    locked_until   TIMESTAMPTZ,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- A started-but-unconfirmed registration (or move to a new phone). Deleted when finished.
CREATE TABLE enrollments (
    id             UUID        PRIMARY KEY,
    email          TEXT        NOT NULL,
    password_hash  TEXT        NOT NULL,
    user_id        UUID        REFERENCES users (id) ON DELETE CASCADE,  -- NULL = new account
    claims_admin   BOOLEAN     NOT NULL DEFAULT false,
    csr_pem        TEXT        NOT NULL,
    code_hash      BYTEA       NOT NULL,                   -- SHA-256 of the emailed code, never the code
    attempts       INT         NOT NULL DEFAULT 0,
    expires_at     TIMESTAMPTZ NOT NULL,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX enrollments_email ON enrollments (email);

-- Phones, identified by the SHA-256 of their TLS client certificate (what Caddy reports).
CREATE TABLE devices (
    cert_sha256    TEXT        PRIMARY KEY,
    user_id        UUID        NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    subject        TEXT        NOT NULL,
    not_after      TIMESTAMPTZ NOT NULL,
    revoked_at     TIMESTAMPTZ,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX devices_user ON devices (user_id);

-- Session tokens are stored hashed and only work with the certificate they were issued to.
CREATE TABLE sessions (
    token_hash     BYTEA       PRIMARY KEY,
    user_id        UUID        NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    cert_sha256    TEXT        NOT NULL REFERENCES devices (cert_sha256) ON DELETE CASCADE,
    expires_at     TIMESTAMPTZ NOT NULL,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now()
);
