-- One row only: the hash of the one-time setup code that lets the first account become admin.
CREATE TABLE bootstrap (
    id              SMALLINT    PRIMARY KEY CHECK (id = 1),
    setup_code_hash BYTEA       NOT NULL CHECK (octet_length(setup_code_hash) = 32),
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    used_at         TIMESTAMPTZ
);
