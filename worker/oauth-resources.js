export const ACCOUNTS = "https://accounts.theegget.com";
export const API = "https://api.theegget.com";
export const MCP = API + "/mcp";
export const PLUGIN_CLIENT = "tc_oK5-31gMHQJHI8IwBGBAiOJYWFbD0Gv2";
export const READ_GRANTS = {
  account_id: ["account.id.read", "profile", "profile.read"],
  username: ["profile.username.read", "profile", "profile.read"],
  display_name: ["profile.display_name.read"], bio: ["profile.bio.read"],
  avatar_url: ["profile.avatar.read"], banner_url: ["profile.banner.read"],
  email: ["email", "account.email.read"], created_at: ["account.created_at.read"],
  status: ["account.status.read"], verified: ["account.verified.read"], locale: ["account.locale.read"],
  preferences: ["account.preferences.read"]
};

export function validResource(params, clientId) {
  const resources = params.getAll("resource");
  if (clientId === PLUGIN_CLIENT) return resources.length === 1 && resources[0] === MCP;
  return !resources.length || (resources.length === 1 && [API, MCP].includes(resources[0]));
}

export async function resourceHash(kind, resource, value) {
  const bytes = new TextEncoder().encode(JSON.stringify([kind, resource, value]));
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", bytes));
  return "tc-api:" + btoa(String.fromCharCode(...digest)).replace(/\+/g,"-").replace(/\//g,"_").replace(/=+$/,"");
}

// Insert and remove the matching, unexpired grant in one D1 transaction.
// Legacy and resource-bound codes and tokens occupy disjoint hash namespaces.
export async function exchangeCode(db, args) {
  const {codeHash, clientId, redirect, challenge, now, tokenHash, expires} = args;
  const where = "code_hash=? AND client_id=? AND redirect_uri=? AND code_challenge_method='S256' AND code_challenge=? AND expires_at>?";
  const key = [codeHash, clientId, redirect, challenge, now];
  const [issued] = await db.batch([
    db.prepare("INSERT INTO oauth_tokens(token_hash,client_id,user_id,scope,expires_at,created_at) SELECT ?,client_id,user_id,scope,?,? FROM oauth_codes WHERE " + where + " RETURNING scope")
      .bind(tokenHash, expires, now, ...key),
    db.prepare("DELETE FROM oauth_codes WHERE " + where).bind(...key)
  ]);
  return issued.results?.[0]?.scope ?? null;
}
