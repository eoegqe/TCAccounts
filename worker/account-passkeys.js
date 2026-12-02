import {
  generateAuthenticationOptions,
  generateRegistrationOptions,
  verifyAuthenticationResponse,
  verifyRegistrationResponse,
} from "@simplewebauthn/server";

const rpId = "accounts.theegget.com";
const origin = "https://" + rpId;
const noncePattern = /^[A-Za-z0-9_-]{43}$/;
const credentialPattern = /^[A-Za-z0-9_-]{1,1400}$/;
const encodeBytes = bytes => btoa(Array.from(bytes, byte => String.fromCharCode(byte)).join(""))
  .replace(/\+/g,"-").replace(/\//g,"_").replace(/=+$/g,"");
const decodeBytes = value => Uint8Array.from(atob(value.replace(/-/g,"+").replace(/_/g,"/")), byte => byte.charCodeAt());

export async function handlePasskeys(request, url, env, helpers) {
  const prefix = "/api/account/passkeys";
  if (url.pathname !== prefix && !url.pathname.startsWith(prefix + "/")) return null;
  const {session,json,body,hash,verify,random,createSession,cookie,age,accountSlotFromRequest} = helpers;
  if (url.origin !== origin || (request.method !== "GET" && request.headers.get("origin") !== origin)) {
    return json({error:"invalid_passkey_origin",message:"Passkeys require the TC Accounts website."},403);
  }
  const route = url.pathname.slice(prefix.length);
  const authentication = route === "/authentication/options" || route === "/authentication/finish";
  const registration = route === "/registration/options" || route === "/registration/finish";
  const db = env.TC;
  const now = new Date().toISOString();
  try {
    const current = authentication ? null : await session(request,env);
    if (!authentication && !current) return json({error:"not_authenticated"},401);
    if (request.method === "GET" && !route) {
      const rows = await db.prepare(`SELECT credential_id AS id,label,created_at,last_used_at FROM account_passkeys
        WHERE user_id=? ORDER BY created_at DESC`).bind(current.user_id).all();
      return json({passkeys:rows.results});
    }
    if (request.method === "DELETE" && credentialPattern.test(route.slice(1))) {
      const input = await body(request);
      if (!await passwordConfirmed(db,current.user_id,input?.currentPassword,verify)) {
        return json({error:"incorrect_password",message:"Enter your current password to remove this passkey."},403);
      }
      const [logged] = await db.batch([
        db.prepare(`INSERT INTO account_history(user_id,event,created_at) SELECT user_id,'passkey_removed',?
          FROM account_passkeys WHERE user_id=? AND credential_id=?`).bind(now,current.user_id,route.slice(1)),
        db.prepare("DELETE FROM account_passkeys WHERE user_id=? AND credential_id=?").bind(current.user_id,route.slice(1))
      ]);
      return logged.meta.changes ? json({success:true}) : json({error:"passkey_not_found"},404);
    }
    if (request.method !== "POST" || (!registration && !authentication)) return json({error:"method_not_allowed"},405);
    const ceremony = registration ? "registration" : "authentication";
    const input = await body(request);
    if (route.endsWith("/options")) {
      let options, userHandle;
      if (registration) {
        if (!await passwordConfirmed(db,current.user_id,input?.currentPassword,verify)) {
          return json({error:"incorrect_password",message:"Enter your current password to add a passkey."},403);
        }
        const rows = await db.prepare("SELECT credential_id,user_handle FROM account_passkeys WHERE user_id=?")
          .bind(current.user_id).all();
        if (rows.results.length >= 20) return json({error:"passkey_limit",message:"Remove a passkey before adding another."},409);
        userHandle = rows.results[0]?.user_handle || await hash("tc-webauthn:user:" + current.user_id);
        options = await generateRegistrationOptions({
          rpID:rpId, rpName:"Theegget Creations™", userName:current.username,
          userID:decodeBytes(userHandle), attestationType:"none",
          authenticatorSelection:{residentKey:"required",userVerification:"required"},
          excludeCredentials:rows.results.map(row => ({id:row.credential_id}))
        });
      } else {
        options = await generateAuthenticationOptions({rpID:rpId,userVerification:"required"});
      }
      const nonce = random();
      const expires = new Date(Date.now() + 300000).toISOString();
      await db.batch([
        db.prepare("DELETE FROM account_passkey_challenges WHERE expires_at<=?").bind(now),
        db.prepare(`INSERT INTO account_passkey_challenges(id_hash,challenge,ceremony,user_id,session_hash,user_handle,expires_at)
          VALUES(?,?,?,?,?,?,?)`).bind(await hash(nonce),options.challenge,ceremony,current?.user_id ?? null,current?.id_hash ?? null,userHandle ?? null,expires)
      ]);
      return json({nonce,options});
    }
    if (typeof input?.nonce !== "string" || !noncePattern.test(input.nonce) ||
        typeof input.response?.id !== "string" || !credentialPattern.test(input.response.id)) {
      return json({error:"invalid_passkey_response"},400);
    }
    const label = typeof input.label === "string" ? input.label.trim() : "";
    if (registration && (!label || label.length > 80)) return json({error:"invalid_passkey_name"},400);
    const challenge = await db.prepare(`DELETE FROM account_passkey_challenges WHERE id_hash=? AND ceremony=? AND expires_at>?
      AND session_hash IS ? RETURNING challenge,user_handle`).bind(await hash(input.nonce),ceremony,now,current?.id_hash ?? null).first();
    if (!challenge) return json({error:"passkey_challenge_expired",message:"That passkey request expired. Try again."},400);
    if (registration) {
      const verification = await verifyRegistrationResponse({
        response:input.response,expectedChallenge:challenge.challenge,expectedOrigin:origin,expectedRPID:rpId,requireUserVerification:true,
      }).catch(() => null);
      if (!verification?.verified) return json({error:"passkey_verification_failed",message:"Passkey registration could not be verified."},400);
      const {credential} = verification.registrationInfo;
      const [inserted] = await db.batch([
        db.prepare(`INSERT INTO account_passkeys(credential_id,user_id,public_key,counter,user_handle,transports_json,label,created_at)
          SELECT ?,?,?,?,?,?,?,? WHERE (SELECT COUNT(*) FROM account_passkeys WHERE user_id=?) < 20
          ON CONFLICT(credential_id) DO NOTHING`)
          .bind(credential.id,current.user_id,encodeBytes(credential.publicKey),credential.counter,challenge.user_handle,
            JSON.stringify(credential.transports || []),label,now,current.user_id),
        db.prepare(`INSERT INTO account_history(user_id,event,created_at)
          SELECT ?,'passkey_added',? WHERE changes()=1`).bind(current.user_id,now)
      ]);
      return inserted.meta.changes ? json({success:true},201) : json({error:"passkey_conflict",message:"This passkey is already registered or the limit was reached."},409);
    }
    const credential = await db.prepare(`SELECT k.*,u.username,u.email,u.status FROM account_passkeys k JOIN users u ON u.id=k.user_id
      WHERE k.credential_id=? AND u.status='active'`).bind(input.response.id).first();
    const failed = () => json({error:"passkey_verification_failed",message:"The passkey could not sign in."},401);
    if (!credential || input.response.response?.userHandle !== credential.user_handle) return failed();
    const verification = await verifyAuthenticationResponse({
      response:input.response,expectedChallenge:challenge.challenge,expectedOrigin:origin,expectedRPID:rpId,requireUserVerification:true,
      credential:{id:credential.credential_id,publicKey:decodeBytes(credential.public_key),counter:credential.counter,transports:JSON.parse(credential.transports_json)}
    }).catch(() => null);
    if (!verification?.verified) return failed();
    const updated = await db.prepare(`UPDATE account_passkeys SET counter=?,last_used_at=? WHERE credential_id=?
      AND user_id=? AND counter=?`).bind(verification.authenticationInfo.newCounter,now,credential.credential_id,credential.user_id,credential.counter).run();
    if (!updated.meta.changes) return failed();
    const token = await createSession(env,credential.user_id,request);
    return json({user:{id:credential.user_id,username:credential.username,email:credential.email,status:credential.status}},
      200,{"set-cookie":cookie(token,age,accountSlotFromRequest(request))});
  } catch (error) {
    console.error("TC passkey management unavailable:",error.message);
    return json({error:"passkey_unavailable",message:"Passkeys are temporarily unavailable."},503);
  }
}

async function passwordConfirmed(db,userId,password,verify) {
  if (typeof password !== "string" || !password || password.length > 128) return false;
  const account = await db.prepare("SELECT password_hash FROM users WHERE id=? AND status='active'").bind(userId).first();
  return Boolean(account && await verify(password,account.password_hash));
}
