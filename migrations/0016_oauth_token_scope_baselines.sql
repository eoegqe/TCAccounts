-- Preserve the maximum previously issued scopes for each OAuth token.
-- Access-level changes can lower or restore scopes without granting anything new.
CREATE TABLE IF NOT EXISTS oauth_token_scope_baselines (
  token_hash TEXT PRIMARY KEY NOT NULL REFERENCES oauth_tokens(token_hash) ON DELETE CASCADE,
  scopes TEXT NOT NULL
);
