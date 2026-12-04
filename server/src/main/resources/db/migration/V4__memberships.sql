-- Milestone 3b: personal signing keys, pending/certified membership, signed approvals.

ALTER TABLE users ADD COLUMN identity_key BYTEA;                 -- DER public key (EC P-256)
ALTER TABLE users ADD COLUMN membership TEXT NOT NULL DEFAULT 'pending'
    CHECK (membership IN ('pending', 'certified'));

-- The approval a trusted person signed for this member (one per member).
CREATE TABLE membership_certs (
    subject_id  UUID        PRIMARY KEY REFERENCES users (id) ON DELETE CASCADE,
    issuer_id   UUID        NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    statement   TEXT        NOT NULL,
    signature   BYTEA       NOT NULL,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Registering through an invite link remembers which invite to accept.
ALTER TABLE enrollments ADD COLUMN invite_token_hash BYTEA;
