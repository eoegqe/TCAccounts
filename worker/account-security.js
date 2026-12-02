const prefix = "/api/account";
const serviceDomains = new Map([
  ["social.theegget.com","social"],["chat.theegget.com","chat"],["sites.theegget.com","sites"],
  ["dev.theegget.com","dev"],["admin.theegget.com","admin"],
]);
const recoveryPattern = /^TC-[A-Z2-7]{4}(?:-[A-Z2-7]{4}){5}$/;
const deviceLifetime = 90 * 24 * 60 * 60;
const deviceCookieName = slot => "tc_trusted_device" + (slot >= 2 ? "_u" + slot : "");
const deviceCookie = (name, token) =>
  name + "=" + token + "; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=" + deviceLifetime;
const allResults = async (db, sql, ...params) => (await db.prepare(sql).bind(...params).all()).results;
const event = (db, userId, name) =>
  db.prepare("INSERT INTO account_history(user_id,event,created_at) VALUES(?,?,?)")
    .bind(userId, name, new Date().toISOString());

function recoveryCode() {
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  const bytes = crypto.getRandomValues(new Uint8Array(24));
  return "TC-" + Array.from({length: 6}, (_, group) =>
    Array.from(bytes.slice(group * 4, group * 4 + 4), byte => alphabet[byte & 31]).join("")
  ).join("-");
}

export function normalizeRecoveryCode(value) {
  const code = value.toUpperCase();
  return recoveryPattern.test(code) ? code : null;
}

export async function associateTrustedDevice(request, db, userId, sessionHash, hash, slot) {
  if (!request) return;
  const name = deviceCookieName(slot);
  const token = (request.headers.get("cookie") || "").split(";").map(value => value.trim())
    .find(value => value.startsWith(name + "="))?.slice(name.length + 1);
  if (!token || !/^[A-Za-z0-9_-]{43}$/.test(token)) return;
  await db.prepare(`INSERT OR IGNORE INTO account_device_sessions(device_id,session_hash)
    SELECT id,? FROM account_trusted_devices WHERE user_id=? AND token_hash=? AND expires_at>?`)
    .bind(sessionHash,userId,await hash(token),new Date().toISOString()).run();
}

export async function handleAccountSecurity(request, url, env, helpers) {
  if (!url.pathname.startsWith(prefix + "/")) return null;
  const {session,json,body,hash,verify,random,accountSlotFromRequest} = helpers;
  const {method} = request;
  const route = url.pathname.slice(prefix.length);
  if (!["/sessions","/sessions/others","/history","/trusted-devices","/recovery-codes","/export","/privacy","/services"].includes(route) &&
    !/^\/(?:sessions|trusted-devices)\/[A-Za-z0-9_-]{20,50}$/.test(route)) return null;
  if (method !== "GET" && request.headers.get("origin") !== url.origin) return json({error:"invalid_origin"},403);
  const db = env.TC;

  try {
    const current = await session(request, env);
    if (!current) return json({error:"not_authenticated"},401);
    const userId = current.user_id;
    const now = new Date().toISOString();
    const listSessions = async () => {
      const rows = await allResults(db,`SELECT id_hash,created_at,last_seen_at,expires_at FROM sessions
        WHERE CAST(user_id AS INTEGER)=CAST(? AS INTEGER) AND expires_at>? ORDER BY last_seen_at DESC,id_hash`,userId,now);
      return Promise.all(rows.map(async ({id_hash,...row}) =>
        ({...row,id:await hash("session-management:" + id_hash),current:id_hash === current.id_hash})));
    };
    const listServices = async () => {
      const [memberships, consents] = await Promise.all([
        allResults(db,`SELECT service_tag,status,linked_at,updated_at FROM tc_service_memberships WHERE user_id=?`,userId),
        allResults(db,`SELECT c.redirect_uris_json,o.created_at,o.updated_at FROM oauth_user_consents o JOIN oauth_clients c
          ON c.client_id=o.client_id WHERE o.user_id=? AND COALESCE((
            SELECT l.access_level FROM oauth_connection_levels l WHERE l.client_id=o.client_id AND l.user_id=o.user_id
          ),'full')<>'none' ORDER BY o.updated_at DESC`,userId)
      ]);
      const records = new Map(memberships.map(item => [item.service_tag,item]));
      for (const consent of consents) {
        for (const redirect of JSON.parse(consent.redirect_uris_json)) {
          try {
            const destination = new URL(redirect);
            const service = destination.protocol === "https:" && serviceDomains.get(destination.host);
            if (service && !records.has(service)) records.set(service,{
              service_tag:service,status:"active",linked_at:consent.created_at,updated_at:consent.updated_at,
            });
          } catch { /* A malformed OAuth redirect does not identify a service. */ }
        }
      }
      return [...records.values()].sort((a,b) => a.service_tag.localeCompare(b.service_tag));
    };

    if (method === "GET" && route === "/sessions") return json({sessions:await listSessions()});
    if (method === "DELETE" && route.startsWith("/sessions/")) {
      const target = route.slice("/sessions/".length);
      let query = db.prepare("DELETE FROM sessions WHERE CAST(user_id AS INTEGER)=CAST(? AS INTEGER) AND id_hash<>?").bind(userId,current.id_hash);
      if (target !== "others") {
        const rows = await allResults(db,"SELECT id_hash FROM sessions WHERE CAST(user_id AS INTEGER)=CAST(? AS INTEGER) AND expires_at>?",userId,now);
        let selected;
        for (const {id_hash} of rows) {
          if (id_hash !== current.id_hash && await hash("session-management:" + id_hash) === target) {
            selected = id_hash;
            break;
          }
        }
        if (!selected) return json({error:"session_not_found"},404);
        query = db.prepare("DELETE FROM sessions WHERE CAST(user_id AS INTEGER)=CAST(? AS INTEGER) AND id_hash=?").bind(userId,selected);
      }
      const [result] = await db.batch([query,event(db,userId,target === "others" ? "other_sessions_revoked" : "session_revoked")]);
      return json({revoked:result.meta.changes});
    }
    if (method === "GET" && route === "/history") {
      const before = url.searchParams.get("before");
      if (before && (!/^\d+$/.test(before) || !Number.isSafeInteger(Number(before)))) return json({error:"invalid_cursor"},400);
      const entries = await allResults(db,`SELECT id,event,created_at FROM account_history WHERE user_id=?
        AND (? IS NULL OR id < ?) ORDER BY id DESC LIMIT 51`,userId,before ? Number(before) : null,before ? Number(before) : null);
      return json({events:entries.slice(0,50),next:entries.length > 50 ? entries[49].id : null});
    }
    if (method === "GET" && route === "/trusted-devices") {
      const devices = await allResults(db,`SELECT d.id,d.label,d.created_at,d.expires_at,
        EXISTS(SELECT 1 FROM account_device_sessions s WHERE s.device_id=d.id AND s.session_hash=?) AS current
        FROM account_trusted_devices d WHERE d.user_id=? AND d.expires_at>? ORDER BY d.created_at DESC`,current.id_hash,userId,now);
      return json({devices});
    }
    if (method === "DELETE" && route.startsWith("/trusted-devices/")) {
      const id = route.slice("/trusted-devices/".length);
      const found = await db.prepare("SELECT 1 FROM account_trusted_devices WHERE id=? AND user_id=?").bind(id,userId).first();
      if (!found) return json({error:"device_not_found"},404);
      await db.batch([
        db.prepare(`DELETE FROM sessions WHERE CAST(user_id AS INTEGER)=CAST(? AS INTEGER) AND id_hash IN (
          SELECT m.session_hash FROM account_device_sessions m JOIN account_trusted_devices d ON d.id=m.device_id
          WHERE d.id=? AND d.user_id=?
        )`).bind(userId,id,userId),
        db.prepare("DELETE FROM account_trusted_devices WHERE id=? AND user_id=?").bind(id,userId),
        event(db,userId,"trusted_device_revoked")
      ]);
      return json({success:true});
    }
    if (method === "GET" && route === "/recovery-codes") {
      const count = await db.prepare("SELECT COUNT(*) AS remaining FROM account_recovery_codes WHERE user_id=?").bind(userId).first();
      return json({remaining:count.remaining});
    }
    if (method === "POST" && (route === "/trusted-devices" || route === "/recovery-codes")) {
      const input = await body(request);
      const password = input?.currentPassword;
      if (typeof password !== "string" || !password || password.length > 128) return json({error:"missing_password",message:"Enter your current password."},400);
      const account = await db.prepare("SELECT password_hash,email_2fa_enabled FROM users WHERE id=? AND status='active'").bind(userId).first();
      if (!account || !await verify(password,account.password_hash)) return json({error:"incorrect_password",message:"Your current password is incorrect."},403);
      if (route === "/recovery-codes") {
        if (!account.email_2fa_enabled) return json({error:"email_2fa_required",message:"Enable email verification before generating recovery codes."},409);
        const codes = Array.from({length: 8}, recoveryCode);
        const records = await Promise.all(codes.map(async code =>
          db.prepare(`INSERT INTO account_recovery_codes(user_id,code_hash)
            SELECT id,? FROM users WHERE id=? AND status='active' AND email_2fa_enabled=1 AND password_hash=?`)
            .bind(await hash("recovery:" + code),userId,account.password_hash)));
        const result = await db.batch([
          db.prepare(`DELETE FROM account_recovery_codes WHERE user_id=? AND EXISTS (
            SELECT 1 FROM users WHERE id=? AND status='active' AND email_2fa_enabled=1 AND password_hash=?
          )`).bind(userId,userId,account.password_hash),
          ...records,
          event(db,userId,"recovery_codes_regenerated")
        ]);
        if (!result[1]?.meta.changes) return json({error:"account_changed",message:"Your security settings changed. Try again."},409);
        return json({codes});
      }
      const label = typeof input.label === "string" ? input.label.trim() : "";
      if (!label || label.length > 80) return json({error:"invalid_device_label",message:"Enter a device name of up to 80 characters."},400);
      const id = random(18), token = random();
      const expires = new Date(Date.now() + deviceLifetime * 1000).toISOString();
      const [created] = await db.batch([
        db.prepare(`INSERT INTO account_trusted_devices(id,user_id,token_hash,label,created_at,expires_at)
          SELECT ?,?,?,?,?,? WHERE (SELECT COUNT(*) FROM account_trusted_devices WHERE CAST(user_id AS INTEGER)=CAST(? AS INTEGER) AND expires_at>?) < 20`)
          .bind(id,userId,await hash(token),label,now,expires,userId,now),
        db.prepare(`INSERT INTO account_device_sessions(device_id,session_hash) SELECT id,?
          FROM account_trusted_devices WHERE id=?`).bind(current.id_hash,id),
        db.prepare(`INSERT INTO account_history(user_id,event,created_at) SELECT user_id,'trusted_device_added',?
          FROM account_trusted_devices WHERE id=?`).bind(now,id)
      ]);
      if (!created.meta.changes) return json({error:"device_limit",message:"Remove a trusted device before adding another."},409);
      return json({success:true},201,{"set-cookie":deviceCookie(deviceCookieName(accountSlotFromRequest(request)),token)});
    }
    if (method === "GET" && route === "/privacy") {
      const row = await db.prepare("SELECT is_private FROM users WHERE id=?").bind(userId).first();
      return json({is_private:row.is_private === 1});
    }
    if (method === "PATCH" && route === "/privacy") {
      const input = await body(request);
      if (typeof input?.is_private !== "boolean") return json({error:"invalid_privacy_setting"},400);
      await db.prepare("UPDATE users SET is_private=?,updated_at=? WHERE id=? AND status='active'").bind(Number(input.is_private),now,userId).run();
      return json({is_private:input.is_private});
    }
    if (method === "GET" && route === "/services") return json({services:await listServices()});
    if (method === "GET" && route === "/export") {
      const [account,services,applications,activity,sessions,devices] = await Promise.all([
        db.prepare(`SELECT id,username,email,email_verified_at,status,created_at,updated_at,display_name,bio,
          COALESCE(NULLIF(avatar_url,''),profile_picture) AS profile_picture,
          COALESCE(NULLIF(banner_url,''),banner_image) AS banner_image,
          locale,is_private,account_type,verified,email_2fa_enabled FROM users WHERE id=?`).bind(userId).first(),
        listServices(),
        allResults(db,`SELECT c.name,o.scopes_json,o.created_at,o.updated_at,
          COALESCE(l.access_level,'full') AS access_level FROM oauth_user_consents o JOIN oauth_clients c
          ON c.client_id=o.client_id LEFT JOIN oauth_connection_levels l
          ON l.client_id=o.client_id AND l.user_id=o.user_id WHERE o.user_id=? ORDER BY o.updated_at DESC`,userId),
        allResults(db,"SELECT event,created_at FROM account_history WHERE user_id=? ORDER BY id DESC LIMIT 10000",userId),
        listSessions(),
        allResults(db,"SELECT label,created_at,expires_at FROM account_trusted_devices WHERE user_id=?",userId)
      ]);
      return json({exported_at:now,account,services,applications:applications.map(({scopes_json,...app}) =>
        ({...app,scopes:JSON.parse(scopes_json)})),activity,sessions:sessions.map(({id,...item})=>item),devices},200,
      {"content-disposition":'attachment; filename="tc-account-export.json"'});
    }
    return json({error:"method_not_allowed"},405);
  } catch (error) {
    console.error("TC account management unavailable:",error.message);
    return json({error:"account_management_unavailable",message:"Account management is temporarily unavailable."},503);
  }
}
