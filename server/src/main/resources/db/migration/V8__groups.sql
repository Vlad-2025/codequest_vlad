-- Milestone 6: groups with roles; tasks can be given to a group.

CREATE TABLE groups (
    id          UUID        PRIMARY KEY,
    name        TEXT        NOT NULL,
    leader_id   UUID        NOT NULL REFERENCES users (id),
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Each row carries the leader-signed statement that put the person in the group with this role.
CREATE TABLE group_members (
    group_id   UUID  NOT NULL REFERENCES groups (id) ON DELETE CASCADE,
    user_id    UUID  NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    role       TEXT  NOT NULL CHECK (role IN ('leader', 'sub_leader', 'member')),
    statement  TEXT  NOT NULL,
    signature  BYTEA NOT NULL,
    PRIMARY KEY (group_id, user_id)
);

-- Everyone who received a task (directly or through a group), at which level. Enforces "nobody twice".
CREATE TABLE task_recipients (
    task_id    UUID NOT NULL REFERENCES tasks (id) ON DELETE CASCADE,
    user_id    UUID NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    depth      INT  NOT NULL CHECK (depth BETWEEN 1 AND 3),
    via_group  UUID REFERENCES groups (id) ON DELETE SET NULL,
    PRIMARY KEY (task_id, user_id)
);
INSERT INTO task_recipients (task_id, user_id, depth) SELECT task_id, to_user, depth FROM task_edges;

-- A hand-off now goes to a person OR a group.
ALTER TABLE task_edges DROP CONSTRAINT task_edges_pkey;
ALTER TABLE task_edges ALTER COLUMN to_user DROP NOT NULL;
ALTER TABLE task_edges ADD COLUMN to_group UUID REFERENCES groups (id);
ALTER TABLE task_edges ADD COLUMN id BIGSERIAL PRIMARY KEY;
ALTER TABLE task_edges ADD CONSTRAINT task_edges_one_target CHECK ((to_user IS NULL) <> (to_group IS NULL));
CREATE UNIQUE INDEX task_edges_user_once ON task_edges (task_id, to_user) WHERE to_user IS NOT NULL;
CREATE UNIQUE INDEX task_edges_group_once ON task_edges (task_id, to_group) WHERE to_group IS NOT NULL;
