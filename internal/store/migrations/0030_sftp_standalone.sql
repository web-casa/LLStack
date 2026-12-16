-- Standalone pure-Go SFTP virtual accounts (Argon2id password hash + optional SSH public key).
-- Replaces legacy host sshd_config.d drop-in so the panel never modifies host sshd.
ALTER TABLE sftp_accounts ADD COLUMN password_hash TEXT NOT NULL DEFAULT '';
ALTER TABLE sftp_accounts ADD COLUMN ssh_pubkey TEXT NOT NULL DEFAULT '';
