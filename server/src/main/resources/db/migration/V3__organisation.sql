-- Milestone 3: invites and the "manages" / "equal" relations between people.

CREATE TABLE invites (
    id            UUID        PRIMARY KEY,
    email         TEXT        NOT NULL,                       -- who is invited (lower-case)
    inviter_id    UUID        NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    relationship  TEXT        NOT NULL CHECK (relationship IN ('subordinate', 'equal')),
    token_hash    BYTEA       NOT NULL UNIQUE,                -- SHA-256 of the link token, never the token
    status        TEXT        NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'accepted', 'declined')),
    expires_at    TIMESTAMPTZ NOT NULL,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX invites_email ON invites (email);
CREATE INDEX invites_inviter ON invites (inviter_id);

-- kind = 'manages': from_user manages to_user.
-- kind = 'equal':   stored in both directions, so lookups never need an OR.
CREATE TABLE relationships (
    from_user   UUID        NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    to_user     UUID        NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    kind        TEXT        NOT NULL CHECK (kind IN ('manages', 'equal')),
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (from_user, to_user),
    CHECK (from_user <> to_user)
);
CREATE INDEX relationships_to ON relationships (to_user);
