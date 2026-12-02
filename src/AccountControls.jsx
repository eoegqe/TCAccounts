import { useEffect, useState } from "react";
import { browserSupportsWebAuthn, startRegistration } from "@simplewebauthn/browser";

const formatTime = value => value ? new Date(value).toLocaleString() : "Never";
const historyLabels = {
  account_created:"Account created",password_changed:"Password changed",email_changed:"Email changed",
  profile_changed:"Profile or preferences changed",security_settings_changed:"Security settings changed",
  account_status_changed:"Account status or role changed",privacy_changed:"Privacy changed",
  signed_in:"Signed in",signed_out:"Signed out",session_revoked:"A session was revoked",other_sessions_revoked:"Other sessions were revoked",
  application_authorized:"Application authorized",application_permissions_changed:"Application permissions changed",
  application_disconnected:"Application disconnected",plugin_access_changed:"Plugin access changed",
  recovery_codes_regenerated:"Recovery codes generated",recovery_code_used:"A recovery code was used",
  trusted_device_added:"Trusted device added",trusted_device_revoked:"Trusted device revoked",
  passkey_added:"Passkey added",passkey_removed:"Passkey removed"
};
const services = {
  social:["Theegget’s Social","https://social.theegget.com"], chat:["TC Chat","https://chat.theegget.com"],
  sites:["TC Sites","https://sites.theegget.com"], dev:["TC Dev","https://dev.theegget.com"],
  admin:["TC Admin","https://admin.theegget.com"]
};

function useAccountData(request,path) {
  const [state,setState] = useState({});
  const [revision,setRevision] = useState(0);
  useEffect(() => {
    let active = true;
    request(path).then(data => { if (active) setState({path,data}); })
      .catch(error => { if (active) setState({path,error:error.message}); });
    return () => { active = false; };
  },[request,path,revision]);
  return [state.path === path ? state : {}, () => setRevision(value => value + 1)];
}

function LoadState({state}) {
  if (state.error) return <p className="message error" role="alert">{state.error}</p>;
  return state.data ? null : <p className="muted">Loading…</p>;
}

export function ServiceDashboard({request}) {
  const [state] = useAccountData(request,"/account/services");
  const memberships = state.data?.services;
  return <section className="security-section">
    <h2 className="section-title">Service dashboard</h2>
    <LoadState state={state} />
    {memberships?.length === 0 && <p className="muted">You have no recorded TC service connections.</p>}
    <div className="oauth-client-list">
      {memberships?.map(({service_tag,status,linked_at}) => {
        const [name,url] = services[service_tag] || [service_tag,null];
        return <article className="oauth-client" key={service_tag}><strong>{status === "active" && url ? <a href={url}>{name}</a> : name}</strong><small>{status === "active" ? "Connected" : "Revoked"} · {formatTime(linked_at)}</small></article>;
      })}
    </div>
    <p className="muted">Browse TC services</p>
    <div className="oauth-client-list">{Object.values(services).map(([name,url]) => <a key={url} className="button secondary" href={url}>{name}</a>)}</div>
  </section>;
}

export function PrivacyControls({request}) {
  const [state,reload] = useAccountData(request,"/account/privacy");
  const [busy,setBusy] = useState(false);
  const [error,setError] = useState("");
  async function run(action) {
    setBusy(true);
    setError("");
    try { await action(); } catch (failure) { setError(failure.message); }
    finally { setBusy(false); }
  }
  async function download() {
    const data = await request("/account/export");
    const url = URL.createObjectURL(new Blob([JSON.stringify(data,null,2)],{type:"application/json"}));
    const link = document.createElement("a");
    link.href = url;
    link.download = "tc-account-export.json";
    link.click();
    setTimeout(() => URL.revokeObjectURL(url),1000);
  }
  return <>
    <h3>Social profile privacy</h3>
    <LoadState state={state} />
    {state.data && <label className="field"><span><input type="checkbox" checked={state.data.is_private} disabled={busy}
      onChange={event => {
        const is_private = event.target.checked;
        run(async () => {
          await request("/account/privacy",{method:"PATCH",body:JSON.stringify({is_private})});
          reload();
        });
      }} /> Make my Social profile private</span></label>}
    <h3>Download account data</h3>
    <p className="muted">Includes your TC account profile, linked services, app authorizations, sessions, trusted device names, and up to 10,000 recent account events.</p>
    <button type="button" className="button secondary" disabled={busy} onClick={() => run(download)}>Download account JSON</button>
    {error && <p className="message error" role="alert">{error}</p>}
  </>;
}

export function AccountSecurityControls({request,onSignOut,emailVerification}) {
  const [sessions,refreshSessions] = useAccountData(request,"/account/sessions");
  const [devices,refreshDevices] = useAccountData(request,"/account/trusted-devices");
  const [recovery,refreshRecovery] = useAccountData(request,"/account/recovery-codes");
  const [history,refreshHistory] = useAccountData(request,"/account/history");
  const [passkeys,refreshPasskeys] = useAccountData(request,"/account/passkeys");
  const [extraEvents,setExtraEvents] = useState([]);
  const [cursor,setCursor] = useState(undefined);
  const [codes,setCodes] = useState([]);
  const [password,setPassword] = useState("");
  const [deviceName,setDeviceName] = useState("");
  const [passkeyName,setPasskeyName] = useState("");
  const [busy,setBusy] = useState(false);
  const [error,setError] = useState("");
  const hasWebAuthn = browserSupportsWebAuthn();
  useEffect(() => {
    refreshRecovery();
  },[emailVerification]);
  async function run(action) {
    setBusy(true);
    setError("");
    try { await action(); } catch (failure) { setError(failure.message); }
    finally { setBusy(false); }
  }
  function updateHistory() {
    setExtraEvents([]);
    setCursor(undefined);
    refreshHistory();
  }
  async function revokeSession(id) {
    await request("/account/sessions/" + id,{method:"DELETE"});
    refreshSessions();
    updateHistory();
  }
  async function revokeDevice(device) {
    if (!window.confirm(device.current ? "Revoke this device and sign out?" : "Revoke this trusted device and its sessions?")) return;
    await request("/account/trusted-devices/" + device.id,{method:"DELETE"});
    if (device.current) { onSignOut(); return; }
    refreshDevices();
    refreshSessions();
    updateHistory();
  }
  async function addDevice(event) {
    event.preventDefault();
    await run(async () => {
      await request("/account/trusted-devices",{method:"POST",body:JSON.stringify({label:deviceName,currentPassword:password})});
      setDeviceName("");
      setPassword("");
      refreshDevices();
      updateHistory();
    });
  }
  async function generateCodes() {
    if (recovery.data?.remaining > 0 && !window.confirm("Generate new codes and invalidate the unused codes?")) return;
    const result = await request("/account/recovery-codes",{method:"POST",body:JSON.stringify({currentPassword:password})});
    setCodes(result.codes);
    setPassword("");
    refreshRecovery();
    updateHistory();
  }
  async function addPasskey(event) {
    event.preventDefault();
    await run(async () => {
      const {nonce,options} = await request("/account/passkeys/registration/options",{method:"POST",body:JSON.stringify({currentPassword:password})});
      const response = await startRegistration({optionsJSON:options});
      await request("/account/passkeys/registration/finish",{method:"POST",body:JSON.stringify({nonce,response,label:passkeyName})});
      setPassword("");
      setPasskeyName("");
      refreshPasskeys();
      updateHistory();
    });
  }
  const next = cursor === undefined ? history.data?.next : cursor;
  return <section className="security-section">
    <h2 className="section-title">Active sessions</h2>
    <LoadState state={sessions} />
    <div className="oauth-client-list">{sessions.data?.sessions.map(item => <article className="oauth-client" key={item.id}>
      <strong>{item.current ? "Current session" : "Other session"}</strong>
      <small>Signed in {formatTime(item.created_at)} · Last active {formatTime(item.last_seen_at)}</small>
      {!item.current && <button className="button secondary" disabled={busy} onClick={() => run(() => revokeSession(item.id))}>Sign out session</button>}
    </article>)}</div>
    {sessions.data?.sessions.some(item => !item.current) && <button className="button secondary" disabled={busy}
      onClick={() => run(() => revokeSession("others"))}>Sign out all other sessions</button>}

    <h2 className="section-title">Trusted devices</h2>
    <p className="muted">Give this browser a recognizable name. Revoking a trusted device signs out the sessions linked to it.</p>
    <LoadState state={devices} />
    <div className="oauth-client-list">{devices.data?.devices.map(device => <article className="oauth-client" key={device.id}>
      <strong>{device.label}{device.current ? " (current session)" : ""}</strong>
      <small>Trust expires {formatTime(device.expires_at)}</small>
      <button className="button secondary" disabled={busy} onClick={() => run(() => revokeDevice(device))}>Revoke device</button>
    </article>)}</div>

    <label className="field"><span>Current password for device and recovery changes</span>
      <input type="password" autoComplete="current-password" value={password} onChange={event => setPassword(event.target.value)} />
    </label>
    <form onSubmit={addDevice}>
      <label className="field"><span>Device name</span><input value={deviceName} maxLength={80} required onChange={event => setDeviceName(event.target.value)} /></label>
      <button className="button secondary" disabled={busy || !password}>Trust this browser</button>
    </form>

    <h2 className="section-title">Passkeys</h2>
    <LoadState state={passkeys} />
    <div className="oauth-client-list">{passkeys.data?.passkeys.map(item => <article className="oauth-client" key={item.id}>
      <strong>{item.label}</strong><small>Added {formatTime(item.created_at)} · Last used {formatTime(item.last_used_at)}</small>
      <button className="button secondary" disabled={busy || !password} onClick={() => run(async () => {
        await request("/account/passkeys/" + item.id,{method:"DELETE",body:JSON.stringify({currentPassword:password})});
        setPassword("");
        refreshPasskeys();
        updateHistory();
      })}>Remove passkey</button>
    </article>)}</div>
    {hasWebAuthn && <form onSubmit={addPasskey}>
      <label className="field"><span>Passkey name</span><input value={passkeyName} maxLength={80} required onChange={event => setPasskeyName(event.target.value)} /></label>
      <button className="button secondary" disabled={busy || !password}>Add passkey</button>
    </form>}

    <h2 className="section-title">Recovery codes</h2>
    <p className="muted">{emailVerification ? "Use one code with your password if you cannot get your email verification code." : "Enable email verification to generate recovery codes."}</p>
    <LoadState state={recovery} />
    {recovery.data && <p>{recovery.data.remaining} unused codes</p>}
    {emailVerification && <button className="button secondary" disabled={busy || !password} onClick={() => run(generateCodes)}>Generate recovery codes</button>}
    {!!codes.length && <div><p>Store these codes somewhere safe. They are shown once.</p><ul>{codes.map(code => <li key={code}><code>{code}</code></li>)}</ul><button className="button secondary" onClick={() => setCodes([])}>Hide codes</button></div>}

    <h2 className="section-title">Account history</h2>
    <LoadState state={history} />
    {history.data && <div className="oauth-client-list">{[...history.data.events,...extraEvents].map(item =>
      <article className="oauth-client" key={item.id}><strong>{historyLabels[item.event] || item.event}</strong><small>{formatTime(item.created_at)}</small></article>
    )}</div>}
    {next && <button className="button secondary" disabled={busy} onClick={() => run(async () => {
      const result = await request("/account/history?before=" + next);
      setExtraEvents(items => [...items,...result.events]);
      setCursor(result.next);
    })}>Load earlier activity</button>}
    {error && <p className="message error" role="alert">{error}</p>}
  </section>;
}
