-- M6-3: Active login session last_seen_at metadata.
-- Note: sessions already has ip and user_agent columns from 0001_init.sql.
ALTER TABLE sessions ADD COLUMN last_seen_at TEXT NOT NULL DEFAULT '';
