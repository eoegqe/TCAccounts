-- Public client. TC Accounts validates the exact callback and S256 proof.
INSERT INTO oauth_clients(client_id, owner_user_id, name, redirect_uris_json, scopes_json, created_at)
SELECT 'tc_oK5-31gMHQJHI8IwBGBAiOJYWFbD0Gv2', id, 'Theegget Creations™ for ChatGPT',
  '["https://chatgpt.com/connector_platform_oauth_redirect"]',
  '["profile.username.read","profile.display_name.read","profile.bio.read","profile.avatar.read","profile.banner.read","profile.write"]',
  strftime('%Y-%m-%dT%H:%M:%fZ','now') FROM users WHERE id=1 AND role=5
ON CONFLICT(client_id) DO NOTHING;
