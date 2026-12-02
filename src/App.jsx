import { browserSupportsWebAuthn, startAuthentication } from "@simplewebauthn/browser";
import { AccountSecurityControls, PrivacyControls, ServiceDashboard } from "./AccountControls.jsx";
import { useEffect, useState } from "react";

const API = "/api";

function safeReturnTo(value) {
  if (!value || value.includes("\\")) return null;
  if (value.startsWith("/") && !value.startsWith("//")) return value;
  try {
    const target = new URL(value, window.location.origin);
    if (target.origin === window.location.origin && !target.username && !target.password) {
      return target.pathname + target.search + target.hash;
    }
  } catch {}
  return null;
}

const RETURN_TO_KEY = "tcaccounts_pending_return_to";

function getReturnTo() {
  const params = new URLSearchParams(window.location.search);
  const candidate = params.get("return_to") || params.get("redirect_url") || params.get("redirect_uri");
  const internal = safeReturnTo(candidate);
  if (internal) {
    try { window.sessionStorage.setItem(RETURN_TO_KEY, internal); } catch {}
    return internal;
  }

  // Keep an OAuth authorization request intact if the login UI changes or
  // the browser restores the sign-in page before the form is submitted.
  try {
    const pending = safeReturnTo(window.sessionStorage.getItem(RETURN_TO_KEY));
    if (pending) return pending;
    window.sessionStorage.removeItem(RETURN_TO_KEY);
  } catch {}

  // App-registration links may return to their own registration screen after sign-in.
  if (pagePath(window.location.pathname) === "/auth" && candidate) {
    try {
      const target = new URL(candidate);
      if (
        target.protocol === "https:" &&
        !target.username &&
        !target.password &&
        ["panel-eggser.theegget.com", "panel.eggser.theegget.com"].includes(target.hostname)
      ) {
        return window.location.pathname + window.location.search;
      }
    } catch {}
  }
  return null;
}

// Capture OAuth return targets immediately, before sign-in state changes or route transitions.
if (typeof window !== "undefined") getReturnTo();

function consumeReturnTo(target) {
  try { window.sessionStorage.removeItem(RETURN_TO_KEY); } catch {}
  return target;
}

function getRegistrationDefaults() {
  const params = new URLSearchParams(window.location.search);
  const candidate = params.get("return_to") || params.get("redirect_uri");
  if (!candidate) return { name: "", redirectUri: "" };
  try {
    const url = new URL(candidate);
    if (url.username || url.password || url.hash) return { name: "", redirectUri: "" };
    if (url.protocol === "https:") {
      const redirectUri = url.origin + (url.pathname || "/");
      const name = url.hostname.includes("eggser") ? "Eggser Control Center" : url.hostname;
      return { name, redirectUri };
    }
    if (url.protocol === "tac:" && url.hostname === "oauth" && url.pathname === "/callback" && !url.search) {
      return { name: "TAC — The Admin Console", redirectUri: "tac://oauth/callback" };
    }
    return { name: "", redirectUri: "" };
  } catch {
    return { name: "", redirectUri: "" };
  }
}

function accountSlotFromPath(pathname) {
  const parts = String(pathname || "/").split("/").filter(Boolean);
  const match = (parts[parts.length - 1] || "").match(/^u([0-9]+)$/);
  return parts.length >= 2 && match && Number(match[1]) >= 2 ? Number(match[1]) : 0;
}

function pagePath(pathname) {
  const parts = String(pathname || "/").split("/").filter(Boolean);
  const match = (parts[parts.length - 1] || "").match(/^u([0-9]+)$/);
  if (parts.length >= 2 && match && Number(match[1]) >= 2) parts.pop();
  return "/" + parts.join("/");
}

function slotPath(pathname, slot) {
  const clean = pagePath(pathname);
  return Number(slot) >= 2 ? clean + "/u" + Number(slot) : clean;
}

async function request(path, options = {}, slotOverride) {
  const slot = slotOverride === undefined ? accountSlotFromPath(window.location.pathname) : Number(slotOverride);
  const suffix = slot >= 2 ? "/u" + slot : "";
  const [pathname, query] = path.split("?");
  const response = await fetch(API + pathname + suffix + (query ? "?" + query : ""), {
    ...options,
    credentials: "same-origin",
    headers: { "content-type": "application/json", ...options.headers }
  });
  const data = await response.json().catch(() => ({}));
  if (!response.ok) throw new Error(data.message || data.error || `Request failed (${response.status})`);
  return data;
}

const ROLE_LABELS = { 0: "Banned", 1: "User", 2: "Support", 3: "Admin", 4: "Co-owner", 5: "Owner" };

function isOwnerAccount(user) {
  const id = Number(user?.id);
  return Number.isSafeInteger(id) && id === 1;
}

function TextField({ label, ...props }) {
  return <label className="field"><span>{label}</span><input {...props} required /></label>;
}

export default function App() {
  const [mode, setMode] = useState(() => new URLSearchParams(window.location.search).has("reset_token") ? "reset" : "login");
  const [identifier, setIdentifier] = useState("");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [useRecovery, setUseRecovery] = useState(false);
  const [recoveryCode, setRecoveryCode] = useState("");
  const [resetToken, setResetToken] = useState(() => new URLSearchParams(window.location.search).get("reset_token") || "");
  const [user, setUser] = useState(null);
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState("");
  const [messageType, setMessageType] = useState("info");
  const [path, setPath] = useState(window.location.pathname);
  const [oauthClients, setOauthClients] = useState([]);
  const [connectedApps, setConnectedApps] = useState([]);
  const [connectionsLoaded, setConnectionsLoaded] = useState(false);
  const [accessBusy, setAccessBusy] = useState("");
  const [accountSlots, setAccountSlots] = useState([]);
  const [accountSlotsBusy, setAccountSlotsBusy] = useState(false);
  const [clientName, setClientName] = useState(() => getRegistrationDefaults().name);
  const [redirectUris, setRedirectUris] = useState(() => getRegistrationDefaults().redirectUri);
  const [clientBusy, setClientBusy] = useState(false);
  const [accountSection, setAccountSection] = useState("overview");
  const [profileDraft, setProfileDraft] = useState({bio:"",avatar_url:"",banner_url:"",display_name:"",locale:"en"});
  const [profileBusy, setProfileBusy] = useState(false);
  const [oauthScopes, setOauthScopes] = useState(["profile.read","profile.bio.read","profile.avatar.read","account.id.read"]);
  const [adminPreviewRole, setAdminPreviewRole] = useState("");
  const [adminPreviewBusy, setAdminPreviewBusy] = useState(false);
  const [currentPassword, setCurrentPassword] = useState("");
  const [newPassword, setNewPassword] = useState("");
  const [confirmPassword, setConfirmPassword] = useState("");
  const [passwordBusy, setPasswordBusy] = useState(false);
  const [challengeId, setChallengeId] = useState("");
  const [verificationCode, setVerificationCode] = useState("");
  const [twoFactorPassword, setTwoFactorPassword] = useState("");
  const [twoFactorBusy, setTwoFactorBusy] = useState(false);
  const [newEmail, setNewEmail] = useState("");
  const [emailChangePassword, setEmailChangePassword] = useState("");
  const [emailChangeChallenge, setEmailChangeChallenge] = useState("");
  const [emailChangeCode, setEmailChangeCode] = useState("");
  const [emailChangeBusy, setEmailChangeBusy] = useState(false);

  useEffect(() => {
    const onPopState = () => setPath(window.location.pathname);
    window.addEventListener("popstate", onPopState);
    return () => window.removeEventListener("popstate", onPopState);
  }, []);

  useEffect(() => {
    let active = true;
    request("/me").then(result => {
      if (active) setUser(result.user || null);
    }).catch(() => {
      if (active) setUser(null);
    }).finally(() => {
      if (active) setLoading(false);
    });
    return () => { active = false; };
  }, []);

  useEffect(() => {
    if (loading || !user || (pagePath(path) !== "/" && pagePath(path) !== "/login") || mode === "reset") return;
    const returnTo = consumeReturnTo(getReturnTo());
    window.location.replace(returnTo || slotPath("/accounts", activeSlot));
  }, [loading, user, path, mode]);

  useEffect(() => {
    if (!user || !isOwnerAccount(user) || pagePath(path) !== "/accounts" && !pagePath(path).startsWith("/accounts/")) return;
    request("/tcadmin/role-preview").then(result => setAdminPreviewRole(result.preview_role || "")).catch(() => setAdminPreviewRole(""));
  }, [user?.id, path]);

  useEffect(() => {
    if (!user || Number(user.role) === 0 || !(pagePath(path) === "/auth" || pagePath(path) === "/accounts" || pagePath(path).startsWith("/accounts/"))) return;
    let active=true;
    request("/oauth/connected").then(result=>{if(active){setConnectedApps(result.applications||[]);setConnectionsLoaded(true);}}).catch(error=>{
      if(active){setConnectionsLoaded(false);setConnectedApps([]);setMessage(error.message||"Could not load connected apps.");setMessageType("error");}
    });
    return()=>{active=false;};
  },[user?.id,path]);

  useEffect(() => {
    if (!user || !isOwnerAccount(user) || pagePath(path) !== "/auth") return;
    let active = true;
    request("/oauth/clients").then(result => {
      if (active) setOauthClients(result.clients || []);
    }).catch(error => {
      if (active) {
        setOauthClients([]);
        setMessage(error.message || "Applications could not be loaded.");
        setMessageType("error");
      }
    });
    return () => { active = false; };
  }, [user, path]);

  useEffect(() => {
    if (!user || !(pagePath(path) === "/accounts" || pagePath(path).startsWith("/accounts/"))) {
      setAccountSlots([]);
      return;
    }
    let active = true;
    setAccountSlotsBusy(true);
    request("/account-slots").then(result => {
      if (active) setAccountSlots(result.slots || []);
    }).catch(() => {
      if (active) setAccountSlots([]);
    }).finally(() => {
      if (active) setAccountSlotsBusy(false);
    });
    return () => { active = false; };
  }, [user, path]);

  const activeSlot = accountSlotFromPath(path);
  const accountsRoute = pagePath(path);
  const accountsPage = accountsRoute === "/accounts" || accountsRoute.startsWith("/accounts/");
  const authPage = accountsRoute === "/auth" || accountsRoute.startsWith("/auth/");

  function navigate(nextPath) {
    window.history.pushState({}, "", nextPath);
    setPath(nextPath);
    setMessage("");
  }

  function changeMode(nextMode) {
    setMode(nextMode);
    setUseRecovery(false);
    setRecoveryCode("");
    setPassword("");
    setMessage("");
    setChallengeId("");
    setVerificationCode("");
    if (nextMode !== "reset") setResetToken("");
  }

  async function loginWithPasskey() {
    setBusy(true);
    setMessage("");
    try {
      const {nonce,options} = await request("/account/passkeys/authentication/options",{method:"POST",body:"{}"});
      const response = await startAuthentication({optionsJSON:options});
      await request("/account/passkeys/authentication/finish",{method:"POST",body:JSON.stringify({nonce,response})});
      window.location.assign(consumeReturnTo(getReturnTo()) || slotPath("/accounts",activeSlot));
    } catch (error) {
      setMessage(error.message);
      setMessageType("error");
    } finally {
      setBusy(false);
    }
  }

  async function submit(event) {
    event.preventDefault();
    setBusy(true);
    setMessage("");
    try {
      if (mode === "verify") {
        const result = await request("/login/verify", { method: "POST", body: JSON.stringify({ challenge_id: challengeId, code: verificationCode }) });
        setUser(result.user || null);
        setVerificationCode("");
        setChallengeId("");
        const returnTo = consumeReturnTo(getReturnTo());
        window.location.assign(returnTo || slotPath("/accounts", activeSlot));
        return;
      }
      if (mode === "verify-register") {
        const result = await request("/register/verify", { method: "POST", body: JSON.stringify({ challenge_id: challengeId, code: verificationCode }) });
        setUser(result.user || null);
        setVerificationCode("");
        setChallengeId("");
        const returnTo = consumeReturnTo(getReturnTo());
        window.location.assign(returnTo || slotPath("/accounts", activeSlot));
        return;
      }
      if (mode === "forgot") {
        const result = await request("/password-reset/request", { method: "POST", body: JSON.stringify({ email: identifier.trim() }) });
        setMessage(result.message || "If an active TC account uses that email address, a password reset link will be sent shortly.");
        setMessageType("info");
        return;
      }
      if (mode === "reset") {
        const result = await request("/password-reset/confirm", { method: "POST", body: JSON.stringify({ token: resetToken, password }) });
        setPassword("");
        setResetToken("");
        window.history.replaceState({}, "", "/");
        setPath("/");
        setMode("login");
        setIdentifier("");
        setMessage(result.message || "Your password has been reset. Sign in with your new password.");
        setMessageType("info");
        return;
      }
      const result = mode === "register"
        ? await request("/register", { method: "POST", body: JSON.stringify({ username: identifier.trim(), email: email.trim(), password }) })
        : await request("/login", { method: "POST", body: JSON.stringify({ identifier: identifier.trim(), password, ...(useRecovery ? {recovery_code:recoveryCode} : {}) }) });
      setPassword("");
      if (result.requires_email_verification) {
        setChallengeId(result.challenge_id);
        setVerificationCode("");
        setMode("verify-register");
        setMessage(result.message || "A six-digit verification code has been sent to your email address.");
        setMessageType("info");
        return;
      }
      if (result.requires_email_2fa) {
        setChallengeId(result.challenge_id);
        setVerificationCode("");
        setMode("verify");
        setMessage("A six-digit verification code has been sent to your TC account email address.");
        setMessageType("info");
        return;
      }
      setUser(result.user || null);
      const returnTo = consumeReturnTo(getReturnTo());
      window.location.assign(returnTo || slotPath("/accounts", activeSlot));
    } catch (error) {
      setMessage(error.message || "We couldn't complete that request.");
      setMessageType("error");
    } finally {
      setBusy(false);
    }
  }

  async function logout() {
    setBusy(true);
    setMessage("");
    try {
      await request("/logout", { method: "POST", body: "{}" });
      setUser(null);
      setIdentifier("");
      setPassword("");
      navigate("/");
      changeMode("login");
    } catch (error) {
      setMessage(error.message || "Sign out failed.");
      setMessageType("error");
    } finally {
      setBusy(false);
    }
  }

  async function addAccountSlot() {
    const used = new Set(accountSlots.map(item => Number(item.slot)));
    let slot = 2;
    while (used.has(slot)) slot++;
    window.location.assign("/login/u" + slot + "?return_to=" + encodeURIComponent("/accounts/u" + slot));
  }

  async function removeAccountSlot(slot) {
    if (!window.confirm("Sign out this account on this device? The TC account itself will not be deleted.")) return;
    setAccountSlotsBusy(true);
    try {
      await request("/logout", { method: "POST", body: "{}" }, slot);
      setAccountSlots(items => items.filter(item => Number(item.slot) !== Number(slot)));
      if (Number(slot) === activeSlot) window.location.assign("/accounts");
    } catch (error) {
      setMessage(error.message || "The account slot could not be removed.");
      setMessageType("error");
    } finally {
      setAccountSlotsBusy(false);
    }
  }

  async function changePassword(event) {
    event.preventDefault();
    setMessage("");
    if (newPassword !== confirmPassword) {
      setMessage("The new passwords do not match.");
      setMessageType("error");
      return;
    }
    setPasswordBusy(true);
    try {
      const result = await request("/password/change", {
        method: "POST",
        body: JSON.stringify({ currentPassword, newPassword })
      });
      setCurrentPassword("");
      setNewPassword("");
      setConfirmPassword("");
      setMessage(result.message || "Your password has been changed.");
      setMessageType("info");
    } catch (error) {
      setMessage(error.message || "Your password could not be changed.");
      setMessageType("error");
    } finally {
      setPasswordBusy(false);
    }
  }

  async function toggleEmail2FA(event) {
    event.preventDefault();
    setTwoFactorBusy(true);
    setMessage("");
    try {
      const result = await request("/security/email-2fa", {
        method: "POST",
        body: JSON.stringify({ enabled: !user.email_2fa_enabled, currentPassword: twoFactorPassword })
      });
      setUser(current => ({ ...current, email_2fa_enabled: result.email_2fa_enabled }));
      setTwoFactorPassword("");
      setMessage(result.message);
      setMessageType("info");
    } catch (error) {
      setMessage(error.message || "The email 2FA setting could not be changed.");
      setMessageType("error");
    } finally {
      setTwoFactorBusy(false);
    }
  }

  async function requestEmailChange(event) {
    event.preventDefault();
    setEmailChangeBusy(true);
    setMessage("");
    try {
      const result = await request("/email/change/request", { method: "POST", body: JSON.stringify({ email: newEmail.trim(), currentPassword: emailChangePassword }) });
      setEmailChangeChallenge(result.challenge_id);
      setEmailChangeCode("");
      setEmailChangePassword("");
      setMessage(result.message);
      setMessageType("info");
    } catch (error) {
      setMessage(error.message || "A verification code could not be sent.");
      setMessageType("error");
    } finally { setEmailChangeBusy(false); }
  }

  async function verifyEmailChange(event) {
    event.preventDefault();
    setEmailChangeBusy(true);
    setMessage("");
    try {
      const result = await request("/email/change/verify", { method: "POST", body: JSON.stringify({ challenge_id: emailChangeChallenge, code: emailChangeCode }) });
      setUser(current => ({ ...current, email: result.email }));
      setNewEmail("");
      setEmailChangeChallenge("");
      setEmailChangeCode("");
      setMessage(result.message);
      setMessageType("info");
    } catch (error) {
      setMessage(error.message || "The new email address could not be verified.");
      setMessageType("error");
    } finally { setEmailChangeBusy(false); }
  }

  async function saveProfile(event) {
    event.preventDefault();
    setProfileBusy(true);
    setMessage("");
    try {
      const result = await request("/profile", { method: "PATCH", body: JSON.stringify(profileDraft) });
      setUser(current => ({ ...current, ...result.profile }));
      setMessage("Your profile has been updated.");
      setMessageType("info");
    } catch (error) {
      setMessage(error.message || "Your profile could not be updated.");
      setMessageType("error");
    } finally {
      setProfileBusy(false);
    }
  }

  async function createOAuthClient(event) {
    event.preventDefault();
    setClientBusy(true);
    setMessage("");
    try {
      const result = await request("/oauth/clients", {
        method: "POST",
        body: JSON.stringify({
          name: clientName.trim(),
          redirect_uris: redirectUris.split(/\r?\n/).map(value => value.trim()).filter(Boolean),
          scopes: oauthScopes
        })
      });
      setOauthClients(items => [result.client, ...items]);
      setClientName("");
      setRedirectUris("");
      setMessage("Application registered. Save its client ID.");
      setMessageType("info");
    } catch (error) {
      setMessage(error.message || "Could not register application.");
      setMessageType("error");
    } finally {
      setClientBusy(false);
    }
  }

  async function saveAdminPreviewRole(value) {
    setAdminPreviewBusy(true);
    try {
      const result = await request("/tcadmin/role-preview", { method: "POST", body: JSON.stringify({ preview_role: value || null }) });
      setAdminPreviewRole(result.preview_role || "");
      setMessage(value ? `TC Admin will display the ${ROLE_LABELS[Number(value)]} role.` : "TC Admin will display your actual Owner role.");
      setMessageType("info");
    } catch (error) {
      setMessage(error.message || "Could not update the TC Admin preview role.");
      setMessageType("error");
    } finally { setAdminPreviewBusy(false); }
  }

  async function changePluginAccess(clientId,level) {
    setAccessBusy(clientId);setMessage("");
    try{
      const result=await request("/oauth/connected/"+encodeURIComponent(clientId)+"/access",{method:"PATCH",body:JSON.stringify({access_level:level})});
      setConnectedApps(items=>items.map(app=>app.client_id===clientId?{...app,access_level:result.access_level}:app));
      setMessage("Plugin access updated.");setMessageType("info");
    }catch(error){setMessage(error.message||"Could not change plugin access.");setMessageType("error");}
    finally{setAccessBusy("");}
  }

  async function deleteOAuthClient(clientId) {
    if (!window.confirm("Revoke and delete this application? Its existing tokens will no longer be usable.")) return;
    try {
      await request("/oauth/clients/" + encodeURIComponent(clientId), { method: "DELETE", body: "{}" });
      setOauthClients(items => items.filter(item => item.client_id !== clientId));
      setMessage("Application deleted.");
      setMessageType("info");
    } catch (error) {
      setMessage(error.message || "Could not delete application.");
      setMessageType("error");
    }
  }

  async function disconnectApplication(app) {
    if (!window.confirm("Disconnect " + app.name + " and revoke its access?")) return;
    setAccessBusy(app.client_id);
    try {
      await request("/oauth/connected/" + encodeURIComponent(app.client_id),{method:"DELETE"});
      setConnectedApps(items => items.filter(item => item.client_id !== app.client_id));
      setMessage(app.name + " was disconnected.");
      setMessageType("info");
    } catch (error) {
      setMessage(error.message);
      setMessageType("error");
    } finally {
      setAccessBusy("");
    }
  }

  const connectedPanel = <div className="oauth-client-list">
    {!connectionsLoaded?<p className="muted">Connection information unavailable or loading.</p>:connectedApps.length===0?<p className="muted">No active OAuth connections.</p>:connectedApps.map(app=><div className="oauth-client" key={app.client_id+":"+app.scope}>
      <strong>{app.name} {Number(app.verified)===1?<span title="Reviewed by TC staff" style={{color:"#79b7ff"}}>✓ Verified</span>:null}</strong>
      <small>{app.app_type==="plugin"?"Connected plugin":"Connected application"}</small><small>Authorized permissions: {Array.isArray(app.scope) ? app.scope.join(", ") : app.scope || "Not returned by server"}</small>
      {app.app_type==="plugin"&&<label className="field"><span>Access level</span>
        <select value={app.access_level||"full"} disabled={accessBusy===app.client_id} onChange={event=>changePluginAccess(app.client_id,event.target.value)}>
          <option value="none">No access</option>
          <option value="read">Read only</option>
          <option value="write">Read and profile write</option>
          <option value="full">Full authorized access</option>
        </select>
        <small>Never grants permissions you did not originally authorize. Changes apply to existing tokens immediately.</small>
      </label>}
      <button className="button secondary" disabled={accessBusy===app.client_id} onClick={()=>disconnectApplication(app)}>Disconnect</button>
    </div>)}
  </div>;

  const feedback = message && <p className={`message ${messageType}`} role="status">{message}</p>;

  if (loading) {
    return <main className="auth-shell"><section className="panel loading-panel"><div className="tc-mark">TC</div><p className="brand-name">Theegget Creations</p><span className="spinner" /><p className="muted">Checking your session…</p></section></main>;
  }

  return (
    <main className="auth-shell">
      <section className={`panel ${accountsPage && user ? "dashboard-panel" : authPage && user ? "applications-panel" : "sign-in-panel"}`}>
        <div className="brand-lockup"><span className="tc-mark">TC</span><span className="brand-name">Theegget Creations</span></div>
        <div className="panel-heading"><span>{authPage ? "CONNECTED APPLICATIONS" : accountsPage ? "YOUR ACCOUNT" : "ACCOUNT ACCESS"}</span><span className="panel-status">{user ? "SIGNED IN" : "SECURE SIGN-IN"}</span></div>

        {authPage && user && !isOwnerAccount(user) ? (
          <>
            <h1>Connected applications</h1>
            <p className="muted">Manage the access levels of plugins connected to your TC identity.</p>
            <a className="button secondary" href={slotPath("/accounts", activeSlot)}>Back to account <span>↗</span></a>
            {connectedPanel}
            {feedback}
          </>
        ) : authPage && user && isOwnerAccount(user) ? (
          <>
            <h1>Connected applications</h1>
            <p className="muted">Manage apps that can request permission to use your TC identity. When you open this page from an app link, its name and HTTPS redirect URL are filled in for you; review them and register the app below.</p>
            <a className="button secondary" href={slotPath("/accounts", activeSlot)}>Back to account <span>↗</span></a>
            <h2 className="section-title">Your connections</h2>
            {connectedPanel}
            <h2 className="section-title">Register an application</h2>
            <form onSubmit={createOAuthClient}>
              <TextField label="Application name" value={clientName} onChange={event => setClientName(event.target.value)} placeholder="Eggser Control Center" minLength={2} maxLength={80} />
              <label className="field"><span>Redirect URLs (one per line)</span><textarea required rows={3} value={redirectUris} onChange={event => setRedirectUris(event.target.value)} placeholder="https://your-app.example/oauth/callback" /></label>
              <label className="field"><span>OAuth permissions</span>{["profile.read","profile.write","profile.bio.read","profile.avatar.read","profile.banner.read","profile.display_name.read","profile.username.read","account.id.read","account.created_at.read","account.status.read","account.verified.read","account.email.read","account.locale.read","account.preferences.read","account.preferences.write"].map(scope => <label key={scope}><input type="checkbox" checked={oauthScopes.includes(scope)} onChange={event => setOauthScopes(items => event.target.checked ? [...items,scope] : items.filter(item => item!==scope))}/> {scope}</label>)}</label>
              <button className="button" type="submit" disabled={clientBusy}>{clientBusy ? "Registering…" : "Register application"} <span>→</span></button>
            </form>
            <h2 className="section-title">Your applications</h2>
            <div className="oauth-client-list">
              {oauthClients.length === 0 ? <p className="muted">No applications registered yet.</p> : oauthClients.map(client => (
                <div className="oauth-client" key={client.client_id}>
                  <strong>{client.name} {Number(client.verified)===1?<span title="Reviewed by TC staff" style={{color:"#79b7ff"}}>✓ Verified</span>:null}</strong><small>{client.app_type==="plugin"?"Plugin":"Application"}</small><small>Client ID</small><code>{client.client_id}</code><small>Redirect URLs</small>
                  {(client.redirect_uris || []).map(uri => <code key={uri}>{uri}</code>)}
                  <small>Permissions: {(client.scopes || []).join(", ")}</small>
                  <button type="button" className="text-button danger" onClick={() => deleteOAuthClient(client.client_id)}>Revoke application</button>
                </div>
              ))}
            </div>
            {feedback}
          </>
        ) : accountsPage && !user ? (
          <>
            <h1>Sign in required</h1>
            <p className="muted">Sign in to manage your Theegget Creations account.</p>
            <button className="button" onClick={() => navigate(slotPath("/login", activeSlot))}>Go to sign in <span>→</span></button>
          </>
        ) : accountsPage && user && Number(user.role) === 0 ? (
          <>
            <p className="eyebrow">ACCOUNT STATUS</p>
            <h1>Access restricted</h1>
            <p className="muted">This TC account has been banned. Sign-in is available only to review this notice; connected applications and TC services are restricted.</p>
            <div className="profile">
              <div><span>Username</span><strong>{user.username}</strong></div>
              <div><span>Account ID</span><strong>{user.id}</strong></div>
              <div><span>Status</span><strong>Banned</strong></div>
            </div>
            <h2 className="section-title">Ban reason</h2>
            <p className="muted" style={{ whiteSpace: "pre-wrap", overflowWrap: "anywhere" }}>{user.ban_reason || "No ban reason was recorded. Contact TC support for assistance."}</p>
            <button className="button secondary" disabled={busy} onClick={logout}>{busy ? "Signing out…" : "Sign out"} <span>↗</span></button>
            {feedback}
          </>
        ) : accountsPage && user ? (
          <>
            <p className="eyebrow">ACCOUNT OVERVIEW</p>
            <h1>Welcome back, {user.username}.</h1>
            <p className="muted">Manage your Theegget Creations identity and connected applications.</p>
            <div className="profile">
              <div><span>Username</span><strong>{user.username}</strong></div>
              <div><span>Email</span><strong>{user.email || "Not provided"}</strong></div>
              <div><span>Status</span><strong>{user.status || "Active"}</strong></div>
              <div><span>Account ID</span><strong>{user.id}</strong></div>
              <div><span>TCAdmin role</span><strong>{ROLE_LABELS[Number(user.role ?? 1)] || "User"}</strong></div>
            </div>
            <section className="account-switcher">
              <div className="account-switcher-heading"><strong>Signed-in accounts</strong><button type="button" onClick={addAccountSlot} disabled={accountSlotsBusy}>Add account +</button></div>
              {accountSlots.length === 0 ? <p className="muted">{accountSlotsBusy ? "Loading account slots…" : "No additional accounts are signed in."}</p> : accountSlots.map(item => (
                <div className={Number(item.slot) === activeSlot ? "account-slot active" : "account-slot"} key={item.slot}>
                  <a href={slotPath("/accounts", item.slot)}><span>{item.user.username}</span><small>{Number(item.slot) === 0 ? "Main account" : "u" + item.slot}{Number(item.slot) === activeSlot ? " · Current" : ""}</small></a>
                  <button type="button" className="text-button danger" onClick={() => removeAccountSlot(item.slot)} disabled={accountSlotsBusy}>Remove</button>
                </div>
              ))}
            </section>
            <nav className="account-actions">
              <button className={accountSection === "overview" ? "selected" : ""} onClick={() => setAccountSection("overview")}>Overview</button>
              <button className={accountSection === "profile" ? "selected" : ""} onClick={() => {
                setProfileDraft({ display_name: user.display_name || "", bio: user.bio || "", avatar_url: user.avatar_url || "", banner_url: user.banner_url || "", locale: user.locale || "en" });
                setAccountSection("profile");
              }}>Profile</button>
              <button className={accountSection === "security" ? "selected" : ""} onClick={() => setAccountSection("security")}>Security</button>
              {isOwnerAccount(user) && <button className={accountSection === "developer" ? "selected" : ""} onClick={() => setAccountSection("developer")}>Developer</button>}
              <button className={accountSection === "privacy" ? "selected" : ""} onClick={() => setAccountSection("privacy")}>Privacy</button><a href={slotPath("/auth", activeSlot)}>Connected apps ↗</a>
            </nav>
            {accountSection === "profile" && <section className="security-section"><h2 className="section-title">Public profile</h2><form onSubmit={saveProfile}><TextField label="Display name" value={profileDraft.display_name} onChange={event=>setProfileDraft({...profileDraft,display_name:event.target.value})} maxLength={80} placeholder={user.username}/><label className="field"><span>Biography (500 characters max)</span><textarea rows={4} maxLength={500} value={profileDraft.bio} onChange={event=>setProfileDraft({...profileDraft,bio:event.target.value})}/></label><TextField label="Avatar image URL (HTTPS)" value={profileDraft.avatar_url} onChange={event=>setProfileDraft({...profileDraft,avatar_url:event.target.value})} placeholder="https://example.com/avatar.png"/><TextField label="Banner image URL (HTTPS)" value={profileDraft.banner_url} onChange={event=>setProfileDraft({...profileDraft,banner_url:event.target.value})} placeholder="https://example.com/banner.png"/><TextField label="Language preference" value={profileDraft.locale} onChange={event=>setProfileDraft({...profileDraft,locale:event.target.value})} maxLength={20}/><button className="button" type="submit" disabled={profileBusy}>{profileBusy?"Saving…":"Save profile"}</button></form></section>}
            {accountSection === "security" && (
              <div className="security-section">
                <h2 className="section-title">Email two-factor authentication</h2>
                <p className="muted">When enabled, TC Accounts will email a one-time code after your password is accepted on a new sign-in.</p>
                <form onSubmit={toggleEmail2FA}>
                  <TextField label="Current password" type="password" value={twoFactorPassword} onChange={event => setTwoFactorPassword(event.target.value)} autoComplete="current-password" placeholder="Confirm your password" />
                  <button className="button secondary" type="submit" disabled={twoFactorBusy}>{twoFactorBusy ? "Updating…" : user.email_2fa_enabled ? "Disable email 2FA" : "Enable email 2FA"}</button>
                </form>
                <p className="muted">Status: {user.email_2fa_enabled ? "Enabled" : "Disabled"}</p>
                <h2 className="section-title">Change email address</h2>
                <p className="muted">A verification code will be sent to the new address. Your current email remains active until the code is verified.</p>
                {!emailChangeChallenge ? (
                  <form onSubmit={requestEmailChange}>
                    <TextField label="New email address" type="email" value={newEmail} onChange={event => setNewEmail(event.target.value)} placeholder="new-address@example.com" autoComplete="email" />
                    <TextField label="Current password" type="password" value={emailChangePassword} onChange={event => setEmailChangePassword(event.target.value)} autoComplete="current-password" placeholder="Confirm your password" />
                    <button className="button secondary" type="submit" disabled={emailChangeBusy}>{emailChangeBusy ? "Sending code…" : "Send verification code"}</button>
                  </form>
                ) : (
                  <form onSubmit={verifyEmailChange}>
                    <p className="muted">Enter the six-digit code sent to {newEmail}.</p>
                    <TextField label="Email verification code" value={emailChangeCode} onChange={event => setEmailChangeCode(event.target.value.replace(/\\D/g, "").slice(0, 6))} placeholder="000000" inputMode="numeric" autoComplete="one-time-code" maxLength={6} minLength={6} />
                    <button className="button" type="submit" disabled={emailChangeBusy}>{emailChangeBusy ? "Verifying…" : "Verify new email"}</button>
                    <button className="text-button" type="button" onClick={() => { setEmailChangeChallenge(""); setEmailChangeCode(""); setMessage(""); }}>Cancel email change</button>
                  </form>
                )}
                <h2 className="section-title">Change password</h2>
                <p className="muted">Enter your current password, then choose a new password with at least 12 characters.</p>
                <form onSubmit={changePassword}>
                  <TextField label="Current password" type="password" value={currentPassword} onChange={event => setCurrentPassword(event.target.value)} autoComplete="current-password" placeholder="Enter current password" />
                  <TextField label="New password" type="password" value={newPassword} onChange={event => setNewPassword(event.target.value)} autoComplete="new-password" placeholder="At least 12 characters" minLength={12} />
                  <TextField label="Confirm new password" type="password" value={confirmPassword} onChange={event => setConfirmPassword(event.target.value)} autoComplete="new-password" placeholder="Enter the new password again" minLength={12} />
                  <button className="button" type="submit" disabled={passwordBusy}>{passwordBusy ? "Changing password…" : "Change password"} <span>→</span></button>
                </form>
              </div>
            )}
            {accountSection === "security" && <AccountSecurityControls request={request} emailVerification={Boolean(Number(user.email_2fa_enabled))} onSignOut={()=>window.location.assign(slotPath("/login",activeSlot))} />}
            {accountSection === "overview" && <ServiceDashboard request={request} />}
            {accountSection === "privacy" && <section className="security-section"><h2 className="section-title">Privacy center</h2><p className="muted">Manage your profile privacy and application authorizations.</p><PrivacyControls request={request} />{connectedPanel}</section>}
            {accountSection === "developer" && isOwnerAccount(user) && <section className="security-section"><h2 className="section-title">TC Admin role preview</h2><p className="muted">Choose which role TC Admin displays when you open it. This is a visual preview for your Owner account only. It never changes your real role or server permissions.</p><label className="field"><span>Act as role</span><select value={adminPreviewRole} disabled={adminPreviewBusy} onChange={event => saveAdminPreviewRole(event.target.value)}><option value="">5 · Owner (actual role)</option>{Object.entries(ROLE_LABELS).filter(([id]) => Number(id) !== 5).map(([id,label]) => <option key={id} value={id}>{id} · {label}</option>)}</select></label></section>}
            <button className="button secondary" disabled={busy} onClick={logout}>{busy ? "Signing out…" : "Sign out"} <span>↗</span></button>
            {feedback}
          </>
        ) : (
          <>
            <h1>{mode === "register" ? "Create your account." : mode === "forgot" ? "Reset your password." : mode === "reset" ? "Choose a new password." : mode === "verify" ? "Verify your sign-in." : mode === "verify-register" ? "Verify your email." : "Sign in."}</h1>
            <p className="muted">{mode === "register" ? "Create your Theegget Creations account. We’ll verify your email before creating the account." : mode === "forgot" ? "Enter the email address linked to your TC account. If it matches, we’ll send a one-time reset link." : mode === "reset" ? "Choose a new password for your Theegget Creations account." : mode === "verify" ? "Enter the six-digit code sent to your registered TC account email address." : mode === "verify-register" ? "Enter the six-digit code sent to the email address you provided. Your account will be created after verification." : "Use your Theegget Creations account to continue."}</p>
            <form onSubmit={submit}>
              {mode === "verify" || mode === "verify-register" ? <TextField label="Six-digit verification code" value={verificationCode} onChange={event => setVerificationCode(event.target.value.replace(/\D/g, "").slice(0, 6))} placeholder="000000" inputMode="numeric" autoComplete="one-time-code" maxLength={6} minLength={6} /> : mode === "register" ? <TextField label="Username" value={identifier} onChange={event => setIdentifier(event.target.value)} placeholder="Choose a username" autoComplete="username" minLength={3} /> : mode === "login" ? <TextField label="Username or email" value={identifier} onChange={event => setIdentifier(event.target.value)} placeholder="Enter username or email" autoComplete="username" /> : mode === "forgot" ? <TextField label="Email address" type="email" value={identifier} onChange={event => setIdentifier(event.target.value)} placeholder="you@example.com" autoComplete="email" required /> : null}
              {mode === "register" && <TextField label="Email address" type="email" value={email} onChange={event => setEmail(event.target.value)} placeholder="you@example.com" autoComplete="email" />}
              {(mode === "login" || mode === "register" || mode === "reset") && <TextField label={mode === "reset" ? "New password" : "Password"} type="password" value={password} onChange={event => setPassword(event.target.value)} placeholder={mode === "register" || mode === "reset" ? "At least 12 characters" : "Enter your password"} autoComplete={mode === "login" ? "current-password" : "new-password"} minLength={mode === "login" ? undefined : 12} required />}
              {mode === "login" && useRecovery && <TextField label="Recovery code" value={recoveryCode} onChange={event=>setRecoveryCode(event.target.value)} autoComplete="off" required />}
              <button className="button" type="submit" disabled={busy}>{busy ? "Please wait…" : mode === "register" ? "Send verification code" : mode === "forgot" ? "Send reset link" : mode === "reset" ? "Reset password" : mode === "verify" ? "Verify and sign in" : mode === "verify-register" ? "Verify email and create account" : "Sign in"} <span>→</span></button>
            </form>
            {mode === "login" && <p className="switch-copy"><button type="button" disabled={busy} onClick={()=>{setUseRecovery(!useRecovery);setRecoveryCode("");}}>{useRecovery ? "Use email verification" : "Use a recovery code"}</button></p>}
            {mode === "login" && browserSupportsWebAuthn() && <button className="button secondary" disabled={busy} type="button" onClick={loginWithPasskey}>Sign in with a passkey</button>}
            {feedback}
            {mode !== "verify" && mode !== "verify-register" && <p className="switch-copy">{mode === "register" ? "Already have an account?" : mode === "forgot" || mode === "reset" ? "Remembered your password?" : "New to Theegget Creations?"} <button type="button" onClick={() => changeMode(mode === "register" || mode === "forgot" || mode === "reset" ? "login" : "register")}>{mode === "register" ? "Sign in instead" : mode === "forgot" || mode === "reset" ? "Back to sign in" : "Create an account"}</button></p>}
            {(mode === "verify" || mode === "verify-register") && <p className="switch-copy"><button type="button" onClick={() => changeMode("login")}>Cancel and return to sign in</button></p>}
            {mode !== "forgot" && mode !== "reset" && <p className="privacy-note">Your account is managed by Theegget Creations. External accounts cannot be used to sign in.</p>}
          </>
        )}
        <footer className="auth-footer">© {new Date().getFullYear()} Theegget Creations</footer>
      </section>
    </main>
  );
}

