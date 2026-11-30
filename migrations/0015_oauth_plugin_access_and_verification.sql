-- Trusted TC OAuth client classification and verification metadata.
-- Verification is granted only through a staff-protected endpoint, never during client registration.
CREATE TABLE IF NOT EXISTS oauth_client_metadata (
  client_id TEXT PRIMARY KEY NOT NULL REFERENCES oauth_clients(client_id) ON DELETE CASCADE,
  app_type TEXT NOT NULL DEFAULT 'application' CHECK(app_type IN ('application','plugin')),
  verified INTEGER NOT NULL DEFAULT 0 CHECK(verified IN (0,1)),
  verified_by TEXT,
  verified_at TEXT
);

-- Per-user plugin access controls. Missing rows mean the existing full granted scope.
CREATE TABLE IF NOT EXISTS oauth_connection_levels (
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  client_id TEXT NOT NULL REFERENCES oauth_clients(client_id) ON DELETE CASCADE,
  access_level TEXT NOT NULL CHECK(access_level IN ('none','read','write','full')),
  updated_at TEXT NOT NULL,
  PRIMARY KEY(user_id, client_id)
);
CREATE INDEX IF NOT EXISTS idx_oauth_levels_client ON oauth_connection_levels(client_id);

-- Recognize established ChatGPT plugin OAuth clients automatically.
INSERT INTO oauth_client_metadata(client_id,app_type)
SELECT client_id,'plugin' FROM oauth_clients
WHERE EXISTS (
  SELECT 1 FROM json_each(oauth_clients.redirect_uris_json)
  WHERE value = 'https://chatgpt.com/connector_platform_oauth_redirect'
)
ON CONFLICT(client_id) DO UPDATE SET app_type='plugin';
