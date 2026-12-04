-- Assistant: free/busy data that the scheduling tool computes on. Times only, never titles.

-- Working hours (company time zone). No row = Monday to Friday, 09:00 to 17:00.
CREATE TABLE work_hours (
    user_id    UUID     PRIMARY KEY REFERENCES users (id) ON DELETE CASCADE,
    days       SMALLINT NOT NULL CHECK (days BETWEEN 0 AND 127),   -- bit 0 = Monday ... bit 6 = Sunday
    start_min  SMALLINT NOT NULL CHECK (start_min BETWEEN 0 AND 1439),
    end_min    SMALLINT NOT NULL CHECK (end_min BETWEEN 1 AND 1440),
    CHECK (start_min < end_min)
);

-- Busy periods someone entered themselves.
CREATE TABLE busy_blocks (
    id         UUID        PRIMARY KEY,
    user_id    UUID        NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    starts_at  TIMESTAMPTZ NOT NULL,
    ends_at    TIMESTAMPTZ NOT NULL,
    CHECK (ends_at > starts_at),
    CHECK (ends_at - starts_at <= interval '14 days')
);
CREATE INDEX busy_blocks_user_time ON busy_blocks (user_id, starts_at);
