CREATE TABLE IF NOT EXISTS account_history (
  id INTEGER PRIMARY KEY,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  event TEXT NOT NULL,
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS account_history_by_user ON account_history(user_id,id DESC);

CREATE TABLE IF NOT EXISTS account_recovery_codes (
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  code_hash TEXT NOT NULL,
  PRIMARY KEY(user_id,code_hash)
);

CREATE TABLE IF NOT EXISTS account_trusted_devices (
  id TEXT PRIMARY KEY,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  token_hash TEXT NOT NULL,
  label TEXT NOT NULL,
  created_at TEXT NOT NULL,
  expires_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS account_device_sessions (
  device_id TEXT NOT NULL REFERENCES account_trusted_devices(id) ON DELETE CASCADE,
  session_hash TEXT NOT NULL REFERENCES sessions(id_hash) ON DELETE CASCADE,
  PRIMARY KEY(device_id,session_hash)
);
CREATE INDEX IF NOT EXISTS account_trusted_devices_by_user ON account_trusted_devices(user_id,expires_at);

CREATE TRIGGER IF NOT EXISTS account_history_user_create AFTER INSERT ON users
BEGIN
  INSERT INTO account_history(user_id,event,created_at) VALUES(NEW.id,'account_created',NEW.created_at);
END;

CREATE TRIGGER IF NOT EXISTS account_history_user_update
AFTER UPDATE OF username,email,password_hash,email_2fa_enabled,status,role,display_name,bio,profile_picture,
  banner_image,avatar_url,banner_url,locale,preferences_json,is_private ON users
BEGIN
  INSERT INTO account_history(user_id,event,created_at)
  SELECT NEW.id,'password_changed',strftime('%Y-%m-%dT%H:%M:%fZ','now') WHERE OLD.password_hash IS NOT NEW.password_hash;
  INSERT INTO account_history(user_id,event,created_at)
  SELECT NEW.id,'email_changed',strftime('%Y-%m-%dT%H:%M:%fZ','now') WHERE OLD.email IS NOT NEW.email;
  INSERT INTO account_history(user_id,event,created_at)
  SELECT NEW.id,'security_settings_changed',strftime('%Y-%m-%dT%H:%M:%fZ','now') WHERE OLD.email_2fa_enabled IS NOT NEW.email_2fa_enabled;
  INSERT INTO account_history(user_id,event,created_at)
  SELECT NEW.id,'privacy_changed',strftime('%Y-%m-%dT%H:%M:%fZ','now') WHERE OLD.is_private IS NOT NEW.is_private;
  INSERT INTO account_history(user_id,event,created_at)
  SELECT NEW.id,'account_status_changed',strftime('%Y-%m-%dT%H:%M:%fZ','now') WHERE OLD.status IS NOT NEW.status OR OLD.role IS NOT NEW.role;
  INSERT INTO account_history(user_id,event,created_at)
  SELECT NEW.id,'profile_changed',strftime('%Y-%m-%dT%H:%M:%fZ','now') WHERE OLD.username IS NOT NEW.username OR OLD.display_name IS NOT NEW.display_name OR OLD.bio IS NOT NEW.bio OR OLD.profile_picture IS NOT NEW.profile_picture OR OLD.banner_image IS NOT NEW.banner_image OR OLD.avatar_url IS NOT NEW.avatar_url OR OLD.banner_url IS NOT NEW.banner_url OR OLD.locale IS NOT NEW.locale OR OLD.preferences_json IS NOT NEW.preferences_json;

  DELETE FROM account_recovery_codes WHERE user_id=NEW.id AND
    (OLD.password_hash IS NOT NEW.password_hash OR OLD.email_2fa_enabled IS NOT NEW.email_2fa_enabled);
END;

CREATE TRIGGER IF NOT EXISTS account_history_session_create AFTER INSERT ON sessions
BEGIN
  INSERT INTO account_history(user_id,event,created_at) VALUES(NEW.user_id,'signed_in',NEW.created_at);
END;

CREATE TRIGGER IF NOT EXISTS account_history_consent_create AFTER INSERT ON oauth_user_consents
BEGIN
  INSERT INTO account_history(user_id,event,created_at) VALUES(NEW.user_id,'application_authorized',NEW.updated_at);
END;

CREATE TRIGGER IF NOT EXISTS account_history_consent_update AFTER UPDATE ON oauth_user_consents
WHEN OLD.scopes_json IS NOT NEW.scopes_json
BEGIN
  INSERT INTO account_history(user_id,event,created_at) VALUES(NEW.user_id,'application_permissions_changed',NEW.updated_at);
END;

CREATE TRIGGER IF NOT EXISTS account_history_consent_delete AFTER DELETE ON oauth_user_consents
WHEN EXISTS (SELECT 1 FROM users WHERE id=OLD.user_id)
BEGIN
  INSERT INTO account_history(user_id,event,created_at) VALUES(OLD.user_id,'application_disconnected',strftime('%Y-%m-%dT%H:%M:%fZ','now'));
END;

CREATE TRIGGER IF NOT EXISTS account_history_access_create AFTER INSERT ON oauth_connection_levels
BEGIN
  INSERT INTO account_history(user_id,event,created_at) VALUES(NEW.user_id,'plugin_access_changed',NEW.updated_at);
END;

CREATE TRIGGER IF NOT EXISTS account_history_access_update AFTER UPDATE ON oauth_connection_levels
WHEN OLD.access_level IS NOT NEW.access_level
BEGIN
  INSERT INTO account_history(user_id,event,created_at) VALUES(NEW.user_id,'plugin_access_changed',NEW.updated_at);
END;

CREATE TABLE IF NOT EXISTS account_passkeys (
  credential_id TEXT PRIMARY KEY,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  public_key TEXT NOT NULL,
  counter INTEGER NOT NULL,
  user_handle TEXT NOT NULL,
  transports_json TEXT NOT NULL,
  label TEXT NOT NULL,
  created_at TEXT NOT NULL,
  last_used_at TEXT
);
CREATE INDEX IF NOT EXISTS account_passkeys_by_user ON account_passkeys(user_id);

CREATE TABLE IF NOT EXISTS account_passkey_challenges (
  id_hash TEXT PRIMARY KEY,
  challenge TEXT NOT NULL,
  ceremony TEXT NOT NULL CHECK(ceremony IN ('registration','authentication')),
  user_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
  session_hash TEXT REFERENCES sessions(id_hash) ON DELETE CASCADE,
  user_handle TEXT,
  expires_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS account_passkey_challenge_expiry ON account_passkey_challenges(expires_at);

CREATE INDEX IF NOT EXISTS account_sessions_by_user ON sessions(CAST(user_id AS INTEGER), expires_at);
