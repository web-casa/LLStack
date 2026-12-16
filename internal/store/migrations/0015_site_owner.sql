-- Track site owner user_id (preserved from upstream schema without reseller roles)
ALTER TABLE sites ADD COLUMN user_id INTEGER REFERENCES users(id) ON DELETE SET NULL;
