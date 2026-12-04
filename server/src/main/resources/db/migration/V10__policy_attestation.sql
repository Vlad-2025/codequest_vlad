-- Milestone 10: admin-signed policy, device attestation results.

-- The current policy statement and the admin's signature over it (history is in the audit log).
CREATE TABLE org_policy (
    id          SMALLINT    PRIMARY KEY CHECK (id = 1),
    version     INT         NOT NULL,
    statement   TEXT        NOT NULL,
    signature   BYTEA       NOT NULL,
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- One-time challenges for attestation (a fresh one per check, valid 5 minutes).
CREATE TABLE attestation_challenges (
    challenge   BYTEA       PRIMARY KEY,
    user_id     UUID        NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    expires_at  TIMESTAMPTZ NOT NULL
);

-- Latest attestation verdict per device (= per account certificate).
ALTER TABLE devices ADD COLUMN attest_ok     BOOLEAN;
ALTER TABLE devices ADD COLUMN attest_report TEXT;
ALTER TABLE devices ADD COLUMN attest_at     TIMESTAMPTZ;
