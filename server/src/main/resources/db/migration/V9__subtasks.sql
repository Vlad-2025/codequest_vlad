-- Milestone 9 (bonus): a group leader splits a group task into subtasks; the main task completes
-- automatically (server mark) when every subtask is done, and the leader confirms with a signature.

ALTER TABLE tasks ADD COLUMN parent_id   UUID REFERENCES tasks (id) ON DELETE CASCADE;
ALTER TABLE tasks ADD COLUMN split_group UUID REFERENCES groups (id);
ALTER TABLE tasks ADD COLUMN auto_done   BOOLEAN NOT NULL DEFAULT false;
CREATE INDEX tasks_parent ON tasks (parent_id);
