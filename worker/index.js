import { recordDeveloperApiRequest } from "./dev-analytics.js";
import { associateTrustedDevice, handleAccountSecurity, normalizeRecoveryCode } from "./account-security.js";
import { handlePasskeys } from "./account-passkeys.js";
import { connect } from "cloudflare:sockets";
import { TC_NOTIFICATION_TEMPLATES } from "./notification-templates.js";
import { ACCOUNTS, API, MCP, validResource, resourceHash, exchangeCode } from "./oauth-resources.js";
const json=(data,status=200,headers={})=>new Response(JSON.stringify(data),{status,headers:{"content-type":"application/json; charset=utf-8","cache-control":"no-store","x-content-type-options":"nosniff",...headers}});
const enc=new TextEncoder(), COOKIE="tc_session", AGE=2592000;
const CHATGPT_PLUGIN_REDIRECT="https://chatgpt.com/connector_platform_oauth_redirect";
const pluginFromRedirects=values=>Array.isArray(values)&&values.includes(CHATGPT_PLUGIN_REDIRECT);
function effectivePluginScopes(scopes,type,level){if(type!=="plugin"||!level||level==="full")return scopes;if(level==="none")return [];if(level==="read")return scopes.filter(s=>!s.endsWith(".write"));if(level==="write")return scopes.filter(s=>s!=="account.preferences.write");return [];}
const OAUTH_SCOPES=["profile","email","profile.write","profile.read","profile.bio.read","profile.avatar.read","profile.banner.read","profile.display_name.read","profile.username.read","account.id.read","account.created_at.read","account.status.read","account.verified.read","account.email.read","account.locale.read","account.preferences.read","account.preferences.write"];
const b64=b=>{let s="";for(const x of b)s+=String.fromCharCode(x);return btoa(s).replace(/\+/g,"-").replace(/\//g,"_").replace(/=+$/g,"")};
const random=(n=32)=>{const b=new Uint8Array(n);crypto.getRandomValues(b);return b64(b)};
const hash=async s=>b64(new Uint8Array(await crypto.subtle.digest("SHA-256",enc.encode(s))));
async function passwordHash(p,s=random(16)){const rounds=100000;const k=await crypto.subtle.importKey("raw",enc.encode(p),"PBKDF2",false,["deriveBits"]);const bits=await crypto.subtle.deriveBits({name:"PBKDF2",hash:"SHA-256",salt:enc.encode(s),iterations:rounds},k,256);return "pbkdf2_sha256$"+rounds+"$"+s+"$"+b64(new Uint8Array(bits));}
async function verify(p,stored){try{const parts=stored.split("$");if(parts.length===4&&parts[0]==="pbkdf2_sha256"&&parts[1]==="100000")return(await passwordHash(p,parts[2]))===stored;const prefix="pbkdf2_sha256100000",salt=stored.startsWith(prefix)?stored.slice(prefix.length,prefix.length+22):"";return !!salt&&stored===prefix+salt+(await passwordHash(p,salt)).split("$")[3]}catch{return false}}
function accountSlotFromRequest(req){try{const parts=new URL(req.url).pathname.split("/").filter(Boolean),m=(parts[parts.length-1]||"").match(/^u([0-9]+)$/);const n=Number(m?.[1]);return parts.length>=2&&Number.isSafeInteger(n)&&n>=2?n:0}catch{return 0}}
const cookie=(v,age,slot=0)=>`${slot>=2?COOKIE+"_u"+slot:COOKIE}=${v}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=${age}`;
function getCookie(req){const slot=accountSlotFromRequest(req),name=slot>=2?COOKIE+"_u"+slot:COOKIE;for(const p of (req.headers.get("cookie")||"").split(";")){const i=p.indexOf("=");if(i>=0&&p.slice(0,i).trim()===name)return p.slice(i+1).trim()}return ""}
function trustedTcOrigin(origin){try{const u=new URL(origin);return u.protocol==="https:"&&(u.hostname==="theegget.com"||u.hostname.endsWith(".theegget.com"))}catch{return false}}
function firstPartyJson(req,data,status=200){const origin=req.headers.get("origin")||"";return json(data,status,trustedTcOrigin(origin)?{"access-control-allow-origin":origin,"access-control-allow-credentials":"true","vary":"Origin"}:{})}
const corsJson=(req,data,status=200,headers={})=>{const origin=req.headers.get("origin");return json(data,status,{...(origin?{"access-control-allow-origin":origin,"access-control-allow-headers":"authorization, content-type","access-control-allow-methods":"GET, POST, OPTIONS","vary":"Origin"}:{}),...headers})};
async function body(req){try{return await req.json()}catch{return null}}
async function session(req,env){const t=getCookie(req);if(!t)return null;const h=await hash(t),now=new Date().toISOString();const u=await env.TC.prepare("SELECT s.id_hash,s.user_id,s.created_at,u.username,u.email,u.status FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.id_hash=? AND s.expires_at>? AND u.status='active'").bind(h,now).first();if(u)await env.TC.prepare("UPDATE sessions SET last_seen_at=? WHERE id_hash=?").bind(now,h).run();return u}
async function createSession(env,userId,request){const token=random(),now=new Date().toISOString(),expires=new Date(Date.now()+AGE*1000).toISOString();const sessionHash=await hash(token);await env.TC.prepare("INSERT INTO sessions(id_hash,user_id,expires_at,created_at,last_seen_at) VALUES(?,?,?,?,?)").bind(sessionHash,String(userId),expires,now,now).run();try{await associateTrustedDevice(request,env.TC,userId,sessionHash,hash,accountSlotFromRequest(request))}catch(error){console.error("Trusted device association unavailable:",error.message)}return token}

const base64Text=value=>{const bytes=enc.encode(value);let binary="";for(const byte of bytes)binary+=String.fromCharCode(byte);return btoa(binary)};
async function sendResetEmail(env,to,token,requestUrl){
if(!env.IONOS_SMTP_USER||!env.IONOS_SMTP_PASSWORD)throw new Error("IONOS SMTP secrets are missing");
const host=env.IONOS_SMTP_HOST||"smtp.ionos.com",from=env.IONOS_SMTP_FROM||"notify@theegget.com",port=Number(env.IONOS_SMTP_PORT||465);
const resetUrl=new URL("/",requestUrl);resetUrl.searchParams.set("reset_token",token);
const plain="A password reset was requested for your TC Accounts identity.\r\n\r\nUse this one-time link within 30 minutes to choose a new password:\r\n"+resetUrl.toString()+"\r\n\r\nIf you did not request this, you can ignore this email.";
const html="<div style=\"background:#080808;color:#f5f5f5;font-family:Arial,sans-serif;padding:32px\"><div style=\"max-width:520px;margin:auto;border:1px solid #292929;border-radius:16px;padding:28px;background:#111\"><p style=\"color:#aaa;font-size:12px\">THEEGGET CREATIONS · TC ACCOUNTS</p><h1 style=\"font-size:25px\">Reset your password</h1><p style=\"color:#bbb;line-height:1.6\">A password reset was requested for your TC Accounts identity. Use the link below within 30 minutes to choose a new password.</p><p><a href=\""+resetUrl.toString()+"\" style=\"display:inline-block;background:#fff;color:#111;padding:13px 18px;border-radius:8px;text-decoration:none;font-weight:bold\">Reset password</a></p><p style=\"color:#888;font-size:12px;line-height:1.6\">If you did not request this, you can ignore this email. The link can only be used once.</p><p style=\"color:#666;font-size:11px\">Theegget Creations</p></div></div>";
const socket=connect({hostname:host,port},{secureTransport:"on",allowHalfOpen:false});
const writer=socket.writable.getWriter(),reader=socket.readable.getReader(),decoder=new TextDecoder();
let pending="",lines=[];
const readReply=async()=>{const reply=[];while(true){const end=lines.findIndex(line=>/^\d{3} /.test(line));if(end>=0){reply.push(...lines.splice(0,end+1));return reply.join("\n")}const part=await reader.read();if(part.done)throw new Error("SMTP connection closed unexpectedly");pending+=decoder.decode(part.value,{stream:true});const split=pending.split("\r\n");pending=split.pop();lines.push(...split)}};
const command=async(line,expected)=>{await writer.write(enc.encode(line+"\r\n"));const result=await readReply();if(!expected.includes(Number(result.slice(0,3))))throw new Error("SMTP command failed with response "+result.slice(0,3));return result};
try{
const greeting=await readReply();if(!greeting.startsWith("220"))throw new Error("SMTP greeting failed");
await command("EHLO accounts.theegget.com",[250]);
await command("AUTH LOGIN",[334]);
await command(base64Text(env.IONOS_SMTP_USER),[334]);
await command(base64Text(env.IONOS_SMTP_PASSWORD),[235]);
await command("MAIL FROM:<"+from+">",[250]);
await command("RCPT TO:<"+to+">",[250,251]);
await command("DATA",[354]);
const mime=["From: Theegget Creations <"+from+">","To: <"+to+">","Subject: Reset your TC Accounts password","MIME-Version: 1.0","Content-Type: multipart/alternative; boundary=\"tcaccounts-reset\"","","--tcaccounts-reset","Content-Type: text/plain; charset=UTF-8","Content-Transfer-Encoding: base64","",base64Text(plain),"--tcaccounts-reset","Content-Type: text/html; charset=UTF-8","Content-Transfer-Encoding: base64","",base64Text(html),"--tcaccounts-reset--",""].join("\r\n");
await writer.write(enc.encode(mime+"\r\n.\r\n"));
const accepted=await readReply();if(!accepted.startsWith("250"))throw new Error("SMTP message was not accepted");
await command("QUIT",[221]);
}finally{try{await writer.close()}catch{}try{await reader.cancel()}catch{}try{socket.close()}catch{}}
};

async function sendEventNotification(env,user,subject,message){
if(!env.IONOS_SMTP_USER||!env.IONOS_SMTP_PASSWORD)throw new Error("IONOS SMTP secrets are missing");
const host=env.IONOS_SMTP_HOST||"smtp.ionos.com",from=env.IONOS_SMTP_FROM||"notify@theegget.com",port=Number(env.IONOS_SMTP_PORT||465);
const safe=value=>String(value).replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
const html=safe(message).replace(/\r\n|\r|\n/g,"<br>");
const b64=value=>{const raw=base64Text(value);return raw.replace(/.{1,76}/g,line=>line+"\r\n").trim()};
const socket=connect({hostname:host,port},{secureTransport:"on",allowHalfOpen:false});
const writer=socket.writable.getWriter(),reader=socket.readable.getReader(),decoder=new TextDecoder();
let pending="",lines=[];
const readReply=async()=>{while(true){const end=lines.findIndex(line=>/^\d{3} /.test(line));if(end>=0)return lines.splice(0,end+1).join("\n");const part=await reader.read();if(part.done)throw new Error("SMTP connection closed unexpectedly");pending+=decoder.decode(part.value,{stream:true});const split=pending.split("\r\n");pending=split.pop();lines.push(...split)}};
const command=async(line,expected)=>{await writer.write(enc.encode(line+"\r\n"));const result=await readReply();if(!expected.includes(Number(result.slice(0,3))))throw new Error("SMTP command failed with response "+result.slice(0,3));return result};
try{
const greeting=await readReply();if(!greeting.startsWith("220"))throw new Error("SMTP greeting failed");
await command("EHLO accounts.theegget.com",[250]);await command("AUTH LOGIN",[334]);await command(base64Text(env.IONOS_SMTP_USER),[334]);await command(base64Text(env.IONOS_SMTP_PASSWORD),[235]);
await command("MAIL FROM:<"+from+">",[250]);await command("RCPT TO:<"+String(user.email).replace(/[\r\n<>]/g,"")+">",[250,251]);await command("DATA",[354]);
const boundary="tc-event-"+crypto.randomUUID(),encodedSubject="=?UTF-8?B?"+btoa(unescape(encodeURIComponent(subject)))+"?=";
const mime=["From: Theegget Creations <"+from+">","To: <"+String(user.email).replace(/[\r\n<>]/g,"")+">","Subject: "+encodedSubject,"MIME-Version: 1.0",'Content-Type: multipart/alternative; boundary="'+boundary+'"',"","--"+boundary,"Content-Type: text/plain; charset=UTF-8","Content-Transfer-Encoding: base64","",b64(message),"--"+boundary,"Content-Type: text/html; charset=UTF-8","Content-Transfer-Encoding: base64","",b64('<div style="font-family:Arial,sans-serif;line-height:1.6;color:#202124">'+html+'</div>'),"--"+boundary+"--",""].join("\r\n");
await writer.write(enc.encode(mime+"\r\n.\r\n"));const accepted=await readReply();if(!accepted.startsWith("250"))throw new Error("SMTP message was not accepted");try{await command("QUIT",[221])}catch{}
}finally{try{await writer.close()}catch{}try{await reader.cancel()}catch{}try{socket.close()}catch{}}
}

async function sendPasswordChangedEmail(env,user){
if(!env.IONOS_SMTP_USER||!env.IONOS_SMTP_PASSWORD)throw new Error("IONOS SMTP secrets are missing");
const host=env.IONOS_SMTP_HOST||"smtp.ionos.com",from=env.IONOS_SMTP_FROM||"notify@theegget.com",port=Number(env.IONOS_SMTP_PORT||465);
const plain="hello "+user.username+"\r\n\r\nYour password has been changed.\r\n\r\nIf this was not you, secure your account now: https://accounts.theegget.com\r\nIf you have lost access to your account, contact support (support@theegget.com).\r\n\r\nBest, TC";
const safeName=String(user.username).replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
const html="<div style=\"font-family:Arial,sans-serif;line-height:1.6;color:#202124\"><p>hello "+safeName+"</p><p>Your password has been changed.</p><p>If this was not you, <a href=\"https://accounts.theegget.com\">secure your account now</a>.</p><p>If you have lost access to your account, contact support (<a href=\"mailto:support@theegget.com\">support@theegget.com</a>).</p><p>Best, TC</p></div>";
const socket=connect({hostname:host,port},{secureTransport:"on",allowHalfOpen:false});
const writer=socket.writable.getWriter(),reader=socket.readable.getReader(),decoder=new TextDecoder();
let pending="",lines=[];
const readReply=async()=>{const reply=[];while(true){const end=lines.findIndex(line=>/^\d{3} /.test(line));if(end>=0){reply.push(...lines.splice(0,end+1));return reply.join("\n")}const part=await reader.read();if(part.done)throw new Error("SMTP connection closed unexpectedly");pending+=decoder.decode(part.value,{stream:true});const split=pending.split("\r\n");pending=split.pop();lines.push(...split)}};
const command=async(line,expected)=>{await writer.write(enc.encode(line+"\r\n"));const result=await readReply();if(!expected.includes(Number(result.slice(0,3))))throw new Error("SMTP command failed with response "+result.slice(0,3));return result};
try{
const greeting=await readReply();if(!greeting.startsWith("220"))throw new Error("SMTP greeting failed");
await command("EHLO accounts.theegget.com",[250]);
await command("AUTH LOGIN",[334]);
await command(base64Text(env.IONOS_SMTP_USER),[334]);
await command(base64Text(env.IONOS_SMTP_PASSWORD),[235]);
await command("MAIL FROM:<"+from+">",[250]);
await command("RCPT TO:<"+user.email+">",[250,251]);
await command("DATA",[354]);
const boundary="tc-security-notice";
const mime=["From: Theegget Creations <"+from+">","To: <"+user.email+">","Subject: TC Security Notification","MIME-Version: 1.0","Content-Type: multipart/alternative; boundary=\""+boundary+"\"","","--"+boundary,"Content-Type: text/plain; charset=UTF-8","Content-Transfer-Encoding: base64","",base64Text(plain),"--"+boundary,"Content-Type: text/html; charset=UTF-8","Content-Transfer-Encoding: base64","",base64Text(html),"--"+boundary+"--",""].join("\r\n");
await writer.write(enc.encode(mime+"\r\n.\r\n"));
const accepted=await readReply();if(!accepted.startsWith("250"))throw new Error("SMTP message was not accepted");
await command("QUIT",[221]);
}finally{try{await writer.close()}catch{}try{await reader.cancel()}catch{}try{socket.close()}catch{}}
}



function mailboxAddress(value){
  const email=String(value||"").trim().toLowerCase();
  return /^[a-z0-9.!#$%&'*+/=?^_\x60{|}~-]+@theegget\.com$/i.test(email)?email:"";
}
async function authorizeSupportMailbox(request,env){
  const origin=request.headers.get("origin")||"";
  const cors={"access-control-allow-origin":origin,"vary":"Origin"};
  if(origin!=="https://admin.theegget.com")return {error:json({error:"origin_not_allowed"},403)};
  const token=(request.headers.get("authorization")||"").replace(/^Bearer\s+/i,"").trim();
  if(!token)return {error:json({error:"not_authenticated"},401,cors)};
  try{
    const account=await env.TC.prepare("SELECT u.id,u.username,u.role,u.status FROM oauth_tokens t JOIN users u ON u.id=t.user_id WHERE t.token_hash=? AND t.revoked_at IS NULL AND t.expires_at>? AND u.status='active' AND COALESCE(u.role,1)<>0").bind(await hash(token),new Date().toISOString()).first();
    if(!account)return {error:json({error:"not_authenticated"},401,cors)};
    if(Number(account.role)<2)return {error:json({error:"staff_only",message:"Support role or higher is required."},403,cors)};
    return {account,origin};
  }catch{return {error:json({error:"authorization_unavailable"},503,cors)}}
}
function supportJson(origin,data,status=200){
  return json(data,status,{"access-control-allow-origin":origin,"access-control-allow-methods":"POST, OPTIONS","access-control-allow-headers":"authorization, content-type","vary":"Origin"});
}
function decodeHeader(value){
  return String(value||"").replace(/=\?([^?]+)\?([bq])\?([^?]*)\?=/gi,(_,charset,encoding,encoded)=>{
    try{
      if(encoding.toLowerCase()==="b"){
        const binary=atob(encoded);
        const bytes=Uint8Array.from(binary,c=>c.charCodeAt(0));
        return new TextDecoder(charset,{fatal:false}).decode(bytes);
      }
      return encoded.replace(/_/g," ").replace(/=([0-9a-f]{2})/gi,(_,hex)=>String.fromCharCode(parseInt(hex,16)));
    }catch{return encoded}
  });
}
function parseHeaders(raw){
  const unfolded=String(raw||"").replace(/\r\n[ \t]+/g," ");
  const result={};
  for(const line of unfolded.split(/\r\n/)){
    const index=line.indexOf(":");
    if(index>0){const key=line.slice(0,index).trim().toLowerCase();result[key]=result[key]?result[key]+", "+line.slice(index+1).trim():line.slice(index+1).trim()}
  }
  return result;
}
function decodeQuotedPrintable(value){
  return String(value||"").replace(/=\r\n/g,"").replace(/=([0-9a-f]{2})/gi,(_,hex)=>String.fromCharCode(parseInt(hex,16)));
}
function decodePartBody(value,encoding){
  if(/^base64$/i.test(encoding||"")){
    try{const clean=String(value||"").replace(/\s/g,"");const binary=atob(clean);return new TextDecoder().decode(Uint8Array.from(binary,c=>c.charCodeAt(0)))}catch{return ""}
  }
  if(/^quoted-printable$/i.test(encoding||""))return decodeQuotedPrintable(value);
  return String(value||"");
}
function parseMail(raw){
  const separator=raw.indexOf("\r\n\r\n");
  const headers=parseHeaders(separator>=0?raw.slice(0,separator):raw);
  const content=separator>=0?raw.slice(separator+4):"";
  const subject=decodeHeader(headers.subject||"(no subject)");
  const from=decodeHeader(headers.from||"");
  const to=decodeHeader(headers.to||"");
  const messageId=headers["message-id"]||"";
  const contentType=headers["content-type"]||"text/plain";
  let text="",html="",attachments=[];
  const collect=(partRaw)=>{
    const split=partRaw.indexOf("\r\n\r\n");
    if(split<0)return;
    const h=parseHeaders(partRaw.slice(0,split)),body=partRaw.slice(split+4);
    const type=(h["content-type"]||"text/plain").toLowerCase();
    const transfer=h["content-transfer-encoding"]||"";
    const disposition=h["content-disposition"]||"";
    const filenameMatch=type.match(/name="?([^";]+)"?/i)||disposition.match(/filename="?([^";]+)"?/i);
    const boundaryMatch=type.match(/boundary="?([^";]+)"?/i);
    if(type.startsWith("multipart/")&&boundaryMatch){
      const boundary="--"+boundaryMatch[1];
      for(const part of body.split(boundary).slice(1)){
        if(part.startsWith("--"))continue;
        collect(part.replace(/^\r\n/,"").replace(/\r\n$/,""));
      }
      return;
    }
    if(filenameMatch||/attachment/i.test(disposition)){
      const filename=decodeHeader(filenameMatch?.[1]||"attachment");
      const binary=body.replace(/\r\n$/,"");
      attachments.push({filename,content_type:(h["content-type"]||"application/octet-stream").split(";")[0],size:/^base64$/i.test(transfer)?Math.floor(binary.replace(/\s/g,"").length*3/4):binary.length,content_base64:/^base64$/i.test(transfer)?binary.replace(/\s/g,""):btoa(binary)});
      return;
    }
    if(type.startsWith("text/plain"))text+=decodePartBody(body,transfer);
    else if(type.startsWith("text/html"))html+=decodePartBody(body,transfer);
  };
  collect("Content-Type: "+contentType+"\r\n"+(headers["content-transfer-encoding"]?"Content-Transfer-Encoding: "+headers["content-transfer-encoding"]+"\r\n":"")+"\r\n"+content);
  const cleanText=text.replace(/\r\n/g,"\n").replace(/\0/g,"").slice(0,100000);
  const plain=cleanText||html.replace(/<style[\s\S]*?<\/style>|<script[\s\S]*?<\/script>/gi,"").replace(/<[^>]+>/g," ").replace(/&nbsp;/gi," ").replace(/&amp;/gi,"&").replace(/&lt;/gi,"<").replace(/&gt;/gi,">").replace(/\s+/g," ").slice(0,100000);
  return {subject,from,to,date:headers.date||"",message_id:messageId,in_reply_to:headers["in-reply-to"]||"",body:plain,attachments};
}
async function openImap(email,password,env){
  const socket=connect({hostname:env.IONOS_IMAP_HOST||"imap.ionos.com",port:Number(env.IONOS_IMAP_PORT||993)},{secureTransport:"on",allowHalfOpen:false});
  const reader=socket.readable.getReader(),writer=socket.writable.getWriter(),decoder=new TextDecoder();
  let buffer=new Uint8Array(0),tagNumber=0;
  const append=part=>{const next=new Uint8Array(buffer.length+part.length);next.set(buffer);next.set(part,buffer.length);buffer=next};
  const readChunk=async()=>{const part=await reader.read();if(part.done)throw new Error("IMAP connection closed");append(part.value)};
  const readLine=async()=>{
    while(true){
      for(let i=0;i<buffer.length-1;i++)if(buffer[i]===13&&buffer[i+1]===10){
        const line=decoder.decode(buffer.slice(0,i));buffer=buffer.slice(i+2);return line;
      }
      await readChunk();
    }
  };
  const readBytes=async count=>{
    while(buffer.length<count)await readChunk();
    const result=buffer.slice(0,count);buffer=buffer.slice(count);return result;
  };
  const command=async value=>{
    const tag="A"+String(++tagNumber).padStart(3,"0");
    await writer.write(enc.encode(tag+" "+value+"\r\n"));
    const items=[];
    while(true){
      const line=await readLine();items.push({line});
      const literal=line.match(/\{(\d+)\+?\}$/);
      if(literal){const length=Number(literal[1]);if(!Number.isSafeInteger(length)||length>8*1024*1024)throw new Error("Message exceeds the 8 MB mailbox limit.");const bytes=await readBytes(length);items.push({literal:decoder.decode(bytes)});}
      if(line.startsWith(tag+" "))return {tag,line,items,ok:new RegExp("^"+tag+" OK(?:\\s|$)","i").test(line)};
    }
  };
  try{
    const greeting=await readLine();
    if(!greeting.startsWith("* OK"))throw new Error("IMAP service unavailable");
    const login=await command("LOGIN "+JSON.stringify(email)+" "+JSON.stringify(password));
    if(!login.ok)throw new Error("The TC mailbox address or password is incorrect.");
    return {
      command,
      close:async()=>{try{await command("LOGOUT")}catch{}try{await writer.close()}catch{}try{await reader.cancel()}catch{}try{socket.close()}catch{}}
    };
  }catch(e){try{await writer.close()}catch{}try{await reader.cancel()}catch{}try{socket.close()}catch{}throw e}
}
async function mailboxInbox(email,password,env){
  const imap=await openImap(email,password,env);
  try{
    const selected=await imap.command("SELECT INBOX");
    if(!selected.ok)throw new Error("Could not open the INBOX folder.");
    const search=await imap.command("UID SEARCH ALL");
    const searchLine=search.items.find(item=>item.line?.startsWith("* SEARCH"));
    const uids=(searchLine?.line||"").replace("* SEARCH","").trim().split(/\s+/).filter(Boolean).map(Number).filter(Number.isSafeInteger);
    const latest=uids.slice(-50).reverse();
    if(!latest.length)return {messages:[],total:0};
    const fetched=await imap.command("UID FETCH "+latest.join(",")+" (UID FLAGS INTERNALDATE RFC822.SIZE BODY.PEEK[HEADER.FIELDS (FROM TO SUBJECT DATE MESSAGE-ID)])");
    const messages=[];
    for(let i=0;i<fetched.items.length;i++){
      const item=fetched.items[i];
      if(!item.line?.includes("FETCH"))continue;
      const header=fetched.items[i+1]?.literal;
      if(typeof header!=="string")continue;
      const h=parseHeaders(header);
      const uid=Number((item.line.match(/\bUID\s+(\d+)/i)||[])[1]);
      if(!uid)continue;
      messages.push({uid,from:decodeHeader(h.from||""),to:decodeHeader(h.to||""),subject:decodeHeader(h.subject||"(no subject)"),date:h.date||"",message_id:h["message-id"]||"",unread:!/\bFLAGS\s+\([^)]*\\Seen/i.test(item.line)});
    }
    messages.sort((a,b)=>b.uid-a.uid);
    return {messages,total:uids.length};
  }finally{await imap.close()}
}
async function mailboxMessage(email,password,uid,env){
  const imap=await openImap(email,password,env);
  try{
    const selected=await imap.command("SELECT INBOX");if(!selected.ok)throw new Error("Could not open the INBOX folder.");
    const fetched=await imap.command("UID FETCH "+uid+" (UID BODY[])");
    const literal=fetched.items.find(item=>typeof item.literal==="string")?.literal;
    if(!fetched.ok||!literal)throw new Error("That support message could not be loaded.");
    return {uid,...parseMail(literal)};
  }finally{await imap.close()}
}
async function sendMailboxReply(email,password,recipient,subject,body,original,senderName,env){
  if(!env.IONOS_SMTP_HOST&&!env.IONOS_SMTP_PORT){} 
  const host=env.IONOS_SMTP_HOST||"smtp.ionos.com",port=Number(env.IONOS_SMTP_PORT||465);
  const socket=connect({hostname:host,port},{secureTransport:"on",allowHalfOpen:false});
  const writer=socket.writable.getWriter(),reader=socket.readable.getReader(),decoder=new TextDecoder();
  let pending="",lines=[];
  const readReply=async()=>{
    while(true){
      const end=lines.findIndex(line=>/^\d{3} /.test(line));
      if(end>=0)return lines.splice(0,end+1).join("\n");
      const part=await reader.read();if(part.done)throw new Error("SMTP connection closed");
      pending+=decoder.decode(part.value,{stream:true});const split=pending.split("\r\n");pending=split.pop();lines.push(...split);
    }
  };
  const command=async(line,expected)=>{
    await writer.write(enc.encode(line+"\r\n"));const response=await readReply();
    if(!expected.includes(Number(response.slice(0,3))))throw new Error("SMTP rejected the reply (code "+response.slice(0,3)+").");
    return response;
  };
  const safeAddress=value=>String(value||"").replace(/[\r\n<>]/g,"");
  try{
    const greeting=await readReply();if(!greeting.startsWith("220"))throw new Error("SMTP service unavailable");
    await command("EHLO admin.theegget.com",[250]);
    await command("AUTH LOGIN",[334]);
    const b64=value=>btoa(unescape(encodeURIComponent(value)));
    await command(b64(email),[334]);await command(b64(password),[235]);
    await command("MAIL FROM:<"+email+">",[250]);
    await command("RCPT TO:<"+safeAddress(recipient)+">",[250,251]);
    await command("DATA",[354]);
    const encodedSubject="=?UTF-8?B?"+btoa(unescape(encodeURIComponent(subject)))+"?=";
    const plain=String(body).replace(/\r\n/g,"\n").replace(/\r/g,"\n").replace(/\0/g,"");
    const refs=[original.message_id,original.in_reply_to].filter(Boolean).join(" ");
    const encodedSenderName="=?UTF-8?B?"+btoa(unescape(encodeURIComponent(String(senderName||"TC Support").replace(/[\r\n\0]/g,"").slice(0,100))))+"?=";
    const linesOut=["From: "+encodedSenderName+" <"+email+">","To: <"+safeAddress(recipient)+">","Subject: "+encodedSubject,"In-Reply-To: "+String(original.message_id||"").replace(/[\r\n]/g,""),"References: "+refs.replace(/[\r\n]/g,""),"MIME-Version: 1.0","Content-Type: text/plain; charset=UTF-8","Content-Transfer-Encoding: base64","",btoa(unescape(encodeURIComponent(plain))).replace(/.{1,76}/g,"$&\r\n"),""].join("\r\n");
    await writer.write(enc.encode(linesOut.replace(/^\./gm,"..")+"\r\n.\r\n"));
    const accepted=await readReply();if(!accepted.startsWith("250"))throw new Error("SMTP did not accept the reply.");
    try{await command("QUIT",[221])}catch{}
  }finally{try{await writer.close()}catch{}try{await reader.cancel()}catch{}try{socket.close()}catch{}}
}



const SUPPORT_TICKET_MAILBOX="support@theegget.com";
function supportSenderAddress(value){
  const text=String(value||"");
  const match=text.match(/<([^<>]+)>/);
  const address=(match?.[1]||text).trim().replace(/^mailto:/i,"");
  return /^[^@\s<>]+@[^@\s<>]+\.[^@\s<>]+$/.test(address)?address.toLowerCase():"";
}
async function sendTicketAcknowledgement(ticket,message,env){
  if(!env.IONOS_SMTP_PASSWORD)throw new Error("IONOS_SMTP_PASSWORD is not configured.");
  const original={message_id:message.email_message_id||"",in_reply_to:""};
  const bodyText="Your email has been received by Theegget Creations Support.\n\nTicket Number: "+ticket.ticket_number+"\n\nOur support team will review your message and respond as soon as possible.\n\nPlease include your ticket number in future replies.\n\nBest, TC";
  await sendMailboxReply(SUPPORT_TICKET_MAILBOX,env.IONOS_SMTP_PASSWORD,ticket.sender_email,"Ticket ["+ticket.ticket_number+"] received: "+ticket.subject,bodyText,original,"Theegget Creations Support",env);
  await env.TC.prepare("UPDATE support_ticket_messages SET acknowledgement_sent=1 WHERE id=?").bind(message.id).run();
  await env.TC.prepare("UPDATE support_tickets SET acknowledgement_sent=1,updated_at=? WHERE id=?").bind(new Date().toISOString(),ticket.id).run();
}
async function syncSupportTickets(env){
  const password=env.IONOS_SMTP_PASSWORD;
  if(!password)throw new Error("IONOS_SMTP_PASSWORD is not configured.");
  const imap=await openImap(SUPPORT_TICKET_MAILBOX,password,env);
  let imported=0;
  try{
    const selected=await imap.command("SELECT INBOX");
    if(!selected.ok)throw new Error("Could not select the support mailbox INBOX.");
    const state=await env.TC.prepare("SELECT setting_value FROM support_ticket_settings WHERE setting_key='last_uid'").first();
    const all=await imap.command("UID SEARCH ALL");
    const allLine=all.items.find(item=>item.line?.startsWith("* SEARCH"));
    const allUids=(allLine?.line||"").replace("* SEARCH","").trim().split(/\s+/).filter(Boolean).map(Number).filter(Number.isSafeInteger);
    let candidates=[];
    if(state){
      const lastUid=Number(state.setting_value)||0;
      const found=await imap.command("UID SEARCH UID "+(lastUid+1)+":*");
      const line=found.items.find(item=>item.line?.startsWith("* SEARCH"));
      candidates=(line?.line||"").replace("* SEARCH","").trim().split(/\s+/).filter(Boolean).map(Number).filter(Number.isSafeInteger);
    }else{
      const unseen=await imap.command("UID SEARCH UNSEEN");
      const line=unseen.items.find(item=>item.line?.startsWith("* SEARCH"));
      candidates=(line?.line||"").replace("* SEARCH","").trim().split(/\s+/).filter(Boolean).map(Number).filter(Number.isSafeInteger);
    }
    for(const uid of candidates){
      const duplicate=await env.TC.prepare("SELECT id FROM support_ticket_messages WHERE mailbox_uid=?").bind(uid).first();
      if(duplicate)continue;
      const fetched=await imap.command("UID FETCH "+uid+" (UID BODY.PEEK[])");
      const raw=fetched.items.find(item=>typeof item.literal==="string")?.literal;
      if(!fetched.ok||!raw)continue;
      const mail=parseMail(raw);
      const sender=supportSenderAddress(mail.from);
      if(!sender||sender===SUPPORT_TICKET_MAILBOX)continue;
      const now=new Date().toISOString();
      const requestedNumber=(mail.subject.match(/\bTC-([0-9]{6})\b/i)||[])[0]?.toUpperCase();
      let ticket=requestedNumber?await env.TC.prepare("SELECT * FROM support_tickets WHERE ticket_number=? AND sender_email=? COLLATE NOCASE").bind(requestedNumber,sender).first():null;
      let isNew=false;
      if(!ticket){
        const inserted=await env.TC.prepare("INSERT INTO support_tickets(sender_email,subject,created_at,updated_at,last_message_at) VALUES(?,?,?,?,?) RETURNING id").bind(sender,mail.subject||"(no subject)",now,now,now).first();
        const id=Number(inserted?.id);
        if(!id)throw new Error("Could not create a support ticket.");
        const number="TC-"+String(id).padStart(6,"0");
        await env.TC.prepare("UPDATE support_tickets SET ticket_number=? WHERE id=?").bind(number,id).run();
        ticket={id,ticket_number:number,sender_email:sender,subject:mail.subject||"(no subject)",status:"Open",acknowledgement_sent:0};
        isNew=true;
      }
      const insertedMessage=await env.TC.prepare("INSERT INTO support_ticket_messages(ticket_id,direction,sender_email,sender_name,body,email_message_id,mailbox_uid,created_at) VALUES(?,'inbound',?,?,?,?,?,?) RETURNING id").bind(ticket.id,sender,mail.from||sender,mail.body||"",mail.message_id||"",uid,now).first();
      await env.TC.prepare("UPDATE support_tickets SET updated_at=?,last_message_at=?,status=CASE WHEN assigned_admin_id IS NULL THEN 'Open' ELSE 'In Progress' END WHERE id=?").bind(now,now,ticket.id).run();
      imported++;
      try{await sendTicketAcknowledgement(ticket,{id:insertedMessage?.id,email_message_id:mail.message_id},env)}
      catch(error){console.error("Support ticket acknowledgement failed:",ticket.ticket_number,String(error?.message||error))}
    }
    if(allUids.length){
      const latest=allUids.reduce((maximum,uid)=>Math.max(maximum,uid),0);
      await env.TC.prepare("INSERT INTO support_ticket_settings(setting_key,setting_value) VALUES('last_uid',?) ON CONFLICT(setting_key) DO UPDATE SET setting_value=excluded.setting_value").bind(String(latest)).run();
    }else if(!state){
      await env.TC.prepare("INSERT INTO support_ticket_settings(setting_key,setting_value) VALUES('last_uid','0')").run();
    }
  }finally{await imap.close()}
  const pending=await env.TC.prepare("SELECT t.*,m.id AS inbound_message_id,m.email_message_id FROM support_tickets t JOIN support_ticket_messages m ON m.ticket_id=t.id WHERE m.direction='inbound' AND m.acknowledgement_sent=0 ORDER BY m.id ASC LIMIT 20").all();
  for(const ticket of pending.results||[]){
    try{await sendTicketAcknowledgement(ticket,{id:ticket.inbound_message_id,email_message_id:ticket.email_message_id},env)}
    catch(error){console.error("Support ticket acknowledgement retry failed:",ticket.ticket_number,String(error?.message||error))}
  }
  console.log("Support ticket sync completed:",imported,"new inbound messages.");
}

export default {async scheduled(controller,env,ctx){await syncSupportTickets(env)},async fetch(request,env,ctx){const url=new URL(request.url);const parts=url.pathname.split("/").filter(Boolean),first=(parts[0]||"").match(/^u([0-9]+)$/),last=(parts[parts.length-1]||"").match(/^u([0-9]+)$/);if(first&&parts.length>1)return new Response("<!doctype html><meta charset=utf-8><title>Wrong URL format</title><main style='font:15px system-ui;max-width:520px;margin:12vh auto;padding:28px;background:#111;color:#eee;border:1px solid #333;border-radius:14px'><h1>Wrong URL format</h1><p>The account slot must come after the page name. Move the account slot to the end of the URL.</p></main>",{status:400,headers:{"content-type":"text/html; charset=utf-8","cache-control":"no-store"}});if(last&&parts.length===1)return Response.redirect(new URL("/",url),308);if(last&&parts.length>=2){const n=Number(last[1]);if(n===0){url.pathname="/"+parts.slice(0,-1).join("/");return Response.redirect(url,308)}if(n===1)return new Response("<!doctype html><meta charset=utf-8><title>Wrong URL format</title><main style='font:15px system-ui;max-width:520px;margin:12vh auto;padding:28px;background:#111;color:#eee;border:1px solid #333;border-radius:14px'><h1>Wrong URL format</h1><p>There is no u1 account slot. The default account uses the normal URL.</p></main>",{status:400,headers:{"content-type":"text/html; charset=utf-8","cache-control":"no-store"}});url.pathname="/"+parts.slice(0,-1).join("/")}if(request.method==="OPTIONS"){const origin=request.headers.get("origin")||"";if(url.pathname==="/api/me"||url.pathname==="/api/account-slots"||url.pathname==="/api/tcadmin/role-preview"){if(!trustedTcOrigin(origin))return new Response(null,{status:403});return new Response(null,{status:204,headers:{"access-control-allow-origin":origin,"access-control-allow-credentials":"true","access-control-allow-methods":"GET, POST, OPTIONS","access-control-allow-headers":"authorization, content-type","access-control-max-age":"86400","vary":"Origin"}})}return new Response(null,{status:204,headers:{"access-control-allow-origin":origin||"*","access-control-allow-methods":"GET, POST, OPTIONS","access-control-allow-headers":"authorization, content-type","access-control-max-age":"86400","vary":"Origin"}});}
const startedAt=performance.now();
const observed=(clientId,endpoint,response)=>{
  const task=recordDeveloperApiRequest(env,clientId,endpoint,response,startedAt);
  if(ctx?.waitUntil)ctx.waitUntil(task);
  return response;
};
const accountHelpers={session,json,body,hash,verify,random,createSession,cookie,age:AGE,accountSlotFromRequest};
const passkeyResponse=await handlePasskeys(request,url,env,accountHelpers);
if(passkeyResponse)return passkeyResponse;
const securityResponse=await handleAccountSecurity(request,url,env,accountHelpers);
if(securityResponse)return securityResponse;
if(url.pathname==="/api/health"&&request.method==="GET"){try{const r=await env.TC.prepare("SELECT 1 AS ok").first();return json({service:"TCAccounts API",status:r?.ok===1?"ok":"database_unavailable",environment:env.APP_ENV||"unknown"},r?.ok===1?200:503)}catch{return json({status:"database_unavailable"},503)}}
if(url.pathname==="/api/register"&&request.method==="POST"){
const b=await body(request),username=typeof b?.username==="string"?b.username.trim():"",email=typeof b?.email==="string"?b.email.trim().toLowerCase():"",password=typeof b?.password==="string"?b.password:"";
if(username.length<3||username.length>32||!/^[a-zA-Z0-9_.-]+$/.test(username))return json({error:"invalid_username",message:"Use 3–32 letters, numbers, dots, underscores, or hyphens."},400);
if(email.length>254||!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email))return json({error:"invalid_email",message:"Enter a valid email address."},400);
if(password.length<12||password.length>128)return json({error:"invalid_password",message:"Password must be at least 12 characters."},400);
try{
const now=new Date().toISOString(),existing=await env.TC.prepare("SELECT id FROM users WHERE username=? COLLATE NOCASE OR email=? COLLATE NOCASE LIMIT 1").bind(username,email).first();
if(existing)return json({error:"account_exists",message:"That username or email is already in use."},409);
const pending=await env.TC.prepare("SELECT challenge_hash FROM pending_account_registrations WHERE username=? COLLATE NOCASE OR email=? COLLATE NOCASE LIMIT 1").bind(username,email).first();
if(pending)await env.TC.prepare("DELETE FROM pending_account_registrations WHERE challenge_hash=?").bind(pending.challenge_hash).run();
const challenge=random(32),code=String(crypto.getRandomValues(new Uint32Array(1))[0]%1000000).padStart(6,"0"),challengeHash=await hash(challenge),expires=new Date(Date.now()+10*60*1000).toISOString();
await env.TC.prepare("INSERT INTO pending_account_registrations(challenge_hash,username,email,password_hash,code_hash,attempts,expires_at,created_at) VALUES(?,?,?,?,?,0,?,?)").bind(challengeHash,username,email,await passwordHash(password),await hash(challenge+":"+code),expires,now).run();
try{await sendEventNotification(env,{email,username},"Verify your email for TC Accounts","Hello, "+username+"\r\n\r\nYour TC Accounts email verification code is: "+code+"\r\n\r\nEnter this six-digit code to finish creating your account. It expires in 10 minutes. If you did not request an account, you can ignore this email.\r\n\r\nBest, TC")}catch(e){await env.TC.prepare("DELETE FROM pending_account_registrations WHERE challenge_hash=?").bind(challengeHash).run();throw e}
return json({requires_email_verification:true,challenge_id:challenge,message:"A six-digit verification code has been sent to your email address."},202);
}catch(e){const detail=String(e?.message||e||"unknown_error");console.error("TC Accounts registration verification failed:",detail);if(/unique|constraint failed/i.test(detail))return json({error:"account_exists",message:"That username or email is already in use."},409);return json({error:"registration_failed",message:"The verification email could not be sent or the registration could not be started. Please try again."},503)}
}
if(url.pathname==="/api/register/verify"&&request.method==="POST"){
const b=await body(request),challenge=typeof b?.challenge_id==="string"?b.challenge_id:"",code=typeof b?.code==="string"?b.code.trim():"";
if(!challenge||challenge.length>128||!/^[0-9]{6}$/.test(code))return json({error:"invalid_verification_code",message:"Enter the six-digit code from your email."},400);
try{
const challengeHash=await hash(challenge),now=new Date().toISOString(),row=await env.TC.prepare("SELECT * FROM pending_account_registrations WHERE challenge_hash=?").bind(challengeHash).first();
if(!row||row.expires_at<=now){if(row)await env.TC.prepare("DELETE FROM pending_account_registrations WHERE challenge_hash=?").bind(challengeHash).run();return json({error:"verification_expired",message:"That code has expired. Start creating your account again."},400)}
if(Number(row.attempts)>=5){await env.TC.prepare("DELETE FROM pending_account_registrations WHERE challenge_hash=?").bind(challengeHash).run();return json({error:"too_many_attempts",message:"Too many incorrect codes. Start registration again."},429)}
if(await hash(challenge+":"+code)!==row.code_hash){const attempts=Number(row.attempts)+1;if(attempts>=5)await env.TC.prepare("DELETE FROM pending_account_registrations WHERE challenge_hash=?").bind(challengeHash).run();else await env.TC.prepare("UPDATE pending_account_registrations SET attempts=? WHERE challenge_hash=?").bind(attempts,challengeHash).run();return json({error:"invalid_verification_code",message:attempts>=5?"Too many incorrect codes. Start registration again.":"That code is incorrect. Check the email and try again."},401)}
const existing=await env.TC.prepare("SELECT id FROM users WHERE username=? COLLATE NOCASE OR email=? COLLATE NOCASE LIMIT 1").bind(row.username,row.email).first();
if(existing){await env.TC.prepare("DELETE FROM pending_account_registrations WHERE challenge_hash=?").bind(challengeHash).run();return json({error:"account_exists",message:"That username or email is already in use."},409)}
const user=await env.TC.prepare("INSERT INTO users(id,username,email,password_hash,status,created_at,updated_at) VALUES((SELECT COALESCE(MAX(id),0)+1 FROM users),?,?,?,?,?,?) RETURNING id,username,email,status,created_at").bind(row.username,row.email,row.password_hash,"active",now,now).first();
await env.TC.prepare("DELETE FROM pending_account_registrations WHERE challenge_hash=?").bind(challengeHash).run();
const token=await createSession(env,user.id,request);
try{const template=TC_NOTIFICATION_TEMPLATES.accountCreated;await sendEventNotification(env,user,template.subject,template.render({username:user.username}))}catch(e){console.error("TC account-created notification failed:",String(e?.message||e))}
return json({user},201,{"set-cookie":cookie(token,AGE,accountSlotFromRequest(request))});
}catch(e){console.error("TC registration email verification failed:",String(e?.message||e));return json({error:"verification_unavailable",message:"Email verification is temporarily unavailable. Please try again."},503)}
}

if(url.pathname==="/api/password-reset/request"&&request.method==="POST"){
const b=await body(request),email=typeof b?.email==="string"?b.email.trim().toLowerCase():"";
if(email.length>254||!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email))return json({error:"invalid_email",message:"Enter the email address on your TC account."},400);
try{
const u=await env.TC.prepare("SELECT id,email FROM users WHERE email=? COLLATE NOCASE AND status='active' LIMIT 1").bind(email).first();
if(u){
const now=new Date().toISOString(),token=random(32),expires=new Date(Date.now()+30*60*1000).toISOString(),tokenHash=await hash(token);
await env.TC.prepare("DELETE FROM password_reset_tokens WHERE user_id=?").bind(u.id).run();
await env.TC.prepare("INSERT INTO password_reset_tokens(token_hash,user_id,expires_at,created_at) VALUES(?,?,?,?)").bind(tokenHash,u.id,expires,now).run();
try{await sendResetEmail(env,u.email,token,url.origin)}catch(e){await env.TC.prepare("DELETE FROM password_reset_tokens WHERE token_hash=?").bind(tokenHash).run();console.error("TC Accounts reset email delivery failed:",String(e?.message||e));}
}
return json({success:true,message:"If an active TC account uses that email address, a password reset link will be sent shortly."});
}catch(e){console.error("TC Accounts password reset request failed:",String(e?.message||e));return json({error:"password_reset_unavailable",message:"Password recovery is temporarily unavailable. Please try again later."},503)}
}
if(url.pathname==="/api/password-reset/confirm"&&request.method==="POST"){
const b=await body(request),token=typeof b?.token==="string"?b.token:"",password=typeof b?.password==="string"?b.password:"";
if(!token||token.length>128)return json({error:"invalid_reset_token",message:"This password reset link is invalid or expired."},400);
if(password.length<12||password.length>128)return json({error:"invalid_password",message:"Password must be at least 12 characters."},400);
try{
const tokenHash=await hash(token),now=new Date().toISOString();
const row=await env.TC.prepare("SELECT t.user_id,u.username,u.email FROM password_reset_tokens t JOIN users u ON u.id=t.user_id WHERE t.token_hash=? AND t.expires_at>? AND u.status='active' LIMIT 1").bind(tokenHash,now).first();
if(!row)return json({error:"invalid_reset_token",message:"This password reset link is invalid or expired."},400);
const updated=await env.TC.prepare("UPDATE users SET password_hash=?,updated_at=? WHERE id=? AND status='active'").bind(await passwordHash(password),now,row.user_id).run();
if(!updated.meta?.changes)return json({error:"password_reset_failed",message:"The password could not be changed. Request a new reset link."},400);
await env.TC.prepare("DELETE FROM password_reset_tokens WHERE user_id=?").bind(row.user_id).run();
await env.TC.prepare("DELETE FROM sessions WHERE CAST(user_id AS INTEGER)=CAST(? AS INTEGER)").bind(row.user_id).run();
try{await sendPasswordChangedEmail(env,{username:row.username,email:row.email})}catch(e){console.error("TC Accounts password-change notification failed:",String(e?.message||e))}
return json({success:true,message:"Your password has been reset. Sign in with your new password."});
}catch(e){console.error("TC Accounts password reset confirmation failed:",String(e?.message||e));return json({error:"password_reset_unavailable",message:"Password recovery is temporarily unavailable. Please try again later."},503)}
}
if(url.pathname==="/api/password/change"&&request.method==="POST"){
const u=await session(request,env);if(!u)return json({error:"not_authenticated",message:"Sign in again before changing your password."},401);
const b=await body(request),currentPassword=typeof b?.currentPassword==="string"?b.currentPassword:"",newPassword=typeof b?.newPassword==="string"?b.newPassword:"";
if(!currentPassword||!newPassword)return json({error:"missing_password",message:"Enter your current password and a new password."},400);
if(newPassword.length<12||newPassword.length>128)return json({error:"invalid_password",message:"Your new password must be at least 12 characters."},400);
if(currentPassword===newPassword)return json({error:"same_password",message:"Choose a password different from your current password."},400);
try{
const account=await env.TC.prepare("SELECT id,username,email,password_hash FROM users WHERE id=? AND status='active'").bind(u.user_id).first();
if(!account||!(await verify(currentPassword,account.password_hash)))return json({error:"incorrect_password",message:"Your current password is incorrect."},401);
const now=new Date().toISOString();
const updated=await env.TC.prepare("UPDATE users SET password_hash=?,updated_at=? WHERE id=? AND status='active'").bind(await passwordHash(newPassword),now,u.user_id).run();
if(!updated.meta?.changes)return json({error:"password_change_failed",message:"Your password could not be changed. Please try again."},400);
await env.TC.prepare("DELETE FROM sessions WHERE CAST(user_id AS INTEGER)=CAST(? AS INTEGER) AND id_hash<>?").bind(u.user_id,u.id_hash).run();
try{await sendPasswordChangedEmail(env,{username:account.username,email:account.email})}catch(e){console.error("TC Accounts password-change notification failed:",String(e?.message||e))}
return json({success:true,message:"Your password has been changed. Other signed-in sessions have been signed out."});
}catch(e){console.error("TC Accounts authenticated password change failed:",String(e?.message||e));return json({error:"password_change_unavailable",message:"Password change is temporarily unavailable. Please try again later."},503)}
}
if(url.pathname==="/api/login"&&request.method==="POST"){const b=await body(request),id=typeof b?.identifier==="string"?b.identifier.trim():"",p=typeof b?.password==="string"?b.password:"";if(!id||!p)return json({error:"missing_credentials",message:"Enter your username/email and password."},400);try{const u=await env.TC.prepare("SELECT id,username,email,password_hash,status,email_2fa_enabled FROM users WHERE username=? COLLATE NOCASE OR email=? COLLATE NOCASE LIMIT 1").bind(id,id).first();if(!u||u.status!=="active"||!(await verify(p,u.password_hash)))return json({error:"invalid_credentials",message:"The username/email or password is incorrect."},401);if(b?.recovery_code!==undefined){
if(request.headers.get("origin")!==url.origin)return json({error:"invalid_origin"},403);
const code=typeof b.recovery_code==="string"&&normalizeRecoveryCode(b.recovery_code.trim());
if(!code||Number(u.email_2fa_enabled)!==1)return json({error:"invalid_recovery_code",message:"The recovery code is invalid or has already been used."},401);
const [consumed]=await env.TC.batch([
env.TC.prepare("DELETE FROM account_recovery_codes WHERE user_id=? AND code_hash=? AND EXISTS (SELECT 1 FROM users WHERE id=? AND status='active' AND email_2fa_enabled=1 AND password_hash=?)").bind(u.id,await hash("recovery:"+code),u.id,u.password_hash),
env.TC.prepare("INSERT INTO account_history(user_id,event,created_at) SELECT ?,'recovery_code_used',? WHERE changes()=1").bind(u.id,new Date().toISOString())
]);
if(!consumed.meta.changes)return json({error:"invalid_recovery_code",message:"The recovery code is invalid or has already been used."},401);
const token=await createSession(env,u.id,request);
return json({user:{id:u.id,username:u.username,email:u.email,status:u.status}},200,{"set-cookie":cookie(token,AGE,accountSlotFromRequest(request))});
}if(Number(u.email_2fa_enabled)===1){const challenge=random(32),code=String(crypto.getRandomValues(new Uint32Array(1))[0]%1000000).padStart(6,"0"),now=new Date().toISOString(),expires=new Date(Date.now()+10*60*1000).toISOString(),challengeHash=await hash(challenge);await env.TC.prepare("DELETE FROM email_2fa_challenges WHERE user_id=?").bind(u.id).run();await env.TC.prepare("INSERT INTO email_2fa_challenges(challenge_hash,user_id,code_hash,attempts,expires_at,created_at) VALUES(?,?,?,0,?,?)").bind(challengeHash,u.id,await hash(challenge+":"+code),expires,now).run();try{await sendEventNotification(env,{email:u.email,username:u.username},"Your TC sign-in verification code","Hello, "+u.username+"\r\n\r\nYour TC Accounts verification code is: "+code+"\r\n\r\nThis code expires in 10 minutes and can only be used once. If you did not attempt to sign in, you can ignore this email.\r\n\r\nBest, TC")}catch(e){await env.TC.prepare("DELETE FROM email_2fa_challenges WHERE challenge_hash=?").bind(challengeHash).run();console.error("TC email 2FA delivery failed:",String(e?.message||e));return json({error:"verification_email_failed",message:"The verification email could not be sent. Please try again later."},503)}return json({requires_email_2fa:true,challenge_id:challenge})}const token=await createSession(env,u.id,request);return json({user:{id:u.id,username:u.username,email:u.email,status:u.status}},200,{"set-cookie":cookie(token,AGE,accountSlotFromRequest(request))})}catch(e){console.error("TC Accounts login failed:",String(e?.message||e));return json({error:"login_unavailable",message:"Sign-in is unavailable. Please try again."},503)}}
if(url.pathname==="/api/login/verify"&&request.method==="POST"){const b=await body(request),challenge=typeof b?.challenge_id==="string"?b.challenge_id:"",code=typeof b?.code==="string"?b.code.trim():"";if(!challenge||challenge.length>128||!/^[0-9]{6}$/.test(code))return json({error:"invalid_verification_code",message:"Enter the six-digit code from your email."},400);try{const challengeHash=await hash(challenge),now=new Date().toISOString(),row=await env.TC.prepare("SELECT c.user_id,c.code_hash,c.attempts,c.expires_at,u.username,u.email,u.status FROM email_2fa_challenges c JOIN users u ON u.id=c.user_id WHERE c.challenge_hash=? LIMIT 1").bind(challengeHash).first();if(!row||row.expires_at<=now||row.status!=="active"){if(row)await env.TC.prepare("DELETE FROM email_2fa_challenges WHERE challenge_hash=?").bind(challengeHash).run();return json({error:"verification_expired",message:"That verification code has expired. Sign in again to request a new one."},400)}if(Number(row.attempts)>=5){await env.TC.prepare("DELETE FROM email_2fa_challenges WHERE challenge_hash=?").bind(challengeHash).run();return json({error:"too_many_attempts",message:"Too many incorrect codes. Sign in again to request another code."},429)}if(await hash(challenge+":"+code)!==row.code_hash){const attempts=Number(row.attempts)+1;if(attempts>=5)await env.TC.prepare("DELETE FROM email_2fa_challenges WHERE challenge_hash=?").bind(challengeHash).run();else await env.TC.prepare("UPDATE email_2fa_challenges SET attempts=? WHERE challenge_hash=?").bind(attempts,challengeHash).run();return json({error:"invalid_verification_code",message:attempts>=5?"Too many incorrect codes. Sign in again to request another code.":"That code is incorrect. Check the email and try again."},401)}await env.TC.prepare("DELETE FROM email_2fa_challenges WHERE challenge_hash=?").bind(challengeHash).run();const token=await createSession(env,row.user_id,request);return json({user:{id:row.user_id,username:row.username,email:row.email,status:row.status}},200,{"set-cookie":cookie(token,AGE,accountSlotFromRequest(request))})}catch(e){console.error("TC email 2FA verification failed:",String(e?.message||e));return json({error:"verification_unavailable",message:"Verification is temporarily unavailable. Please try again."},503)}}
if(url.pathname==="/api/email/change/request"&&request.method==="POST"){
const u=await session(request,env);if(!u)return json({error:"not_authenticated",message:"Sign in again before changing your email."},401);
const b=await body(request),newEmail=typeof b?.email==="string"?b.email.trim().toLowerCase():"",currentPassword=typeof b?.currentPassword==="string"?b.currentPassword:"";
if(newEmail.length>254||!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(newEmail))return json({error:"invalid_email",message:"Enter a valid new email address."},400);
if(!currentPassword)return json({error:"missing_password",message:"Enter your current password to request an email change."},400);
if(newEmail===String(u.email).toLowerCase())return json({error:"same_email",message:"That is already your current email address."},400);
try{
const account=await env.TC.prepare("SELECT id,username,email,password_hash FROM users WHERE id=? AND status='active'").bind(u.user_id).first();
if(!account||!(await verify(currentPassword,account.password_hash)))return json({error:"incorrect_password",message:"Your current password is incorrect."},401);
const existing=await env.TC.prepare("SELECT id FROM users WHERE email=? COLLATE NOCASE AND id<>? LIMIT 1").bind(newEmail,u.user_id).first();
if(existing)return json({error:"email_in_use",message:"That email address is already associated with another TC account."},409);
const now=new Date().toISOString(),challenge=random(32),challengeHash=await hash(challenge),code=String(crypto.getRandomValues(new Uint32Array(1))[0]%1000000).padStart(6,"0"),expires=new Date(Date.now()+10*60*1000).toISOString();
await env.TC.prepare("DELETE FROM email_change_challenges WHERE user_id=?").bind(u.user_id).run();
await env.TC.prepare("INSERT INTO email_change_challenges(challenge_hash,user_id,new_email,code_hash,attempts,expires_at,created_at) VALUES(?,?,?,?,0,?,?)").bind(challengeHash,u.user_id,newEmail,await hash(challenge+":"+code),expires,now).run();
try{await sendEventNotification(env,{email:newEmail,username:account.username},"Verify your new TC Accounts email","Hello, "+account.username+"\r\n\r\nYour TC Accounts email change verification code is: "+code+"\r\n\r\nEnter this six-digit code in TC Accounts to change your registered email address. It expires in 10 minutes. Your current email remains active until verification succeeds. If you did not request this change, you can ignore this email.\r\n\r\nBest, TC")}catch(e){await env.TC.prepare("DELETE FROM email_change_challenges WHERE challenge_hash=?").bind(challengeHash).run();throw e}
return json({success:true,challenge_id:challenge,message:"A verification code has been sent to your new email address."});
}catch(e){console.error("TC email-change verification request failed:",String(e?.message||e));return json({error:"email_change_unavailable",message:"The verification email could not be sent. Your current email address has not changed."},503)}
}
if(url.pathname==="/api/email/change/verify"&&request.method==="POST"){
const u=await session(request,env);if(!u)return json({error:"not_authenticated",message:"Sign in again before verifying your new email."},401);
const b=await body(request),challenge=typeof b?.challenge_id==="string"?b.challenge_id:"",code=typeof b?.code==="string"?b.code.trim():"";
if(!challenge||challenge.length>128||!/^[0-9]{6}$/.test(code))return json({error:"invalid_verification_code",message:"Enter the six-digit code from your new email address."},400);
try{
const challengeHash=await hash(challenge),now=new Date().toISOString(),row=await env.TC.prepare("SELECT * FROM email_change_challenges WHERE challenge_hash=? AND user_id=?").bind(challengeHash,u.user_id).first();
if(!row||row.expires_at<=now){if(row)await env.TC.prepare("DELETE FROM email_change_challenges WHERE challenge_hash=?").bind(challengeHash).run();return json({error:"verification_expired",message:"That code has expired. Request a new email change code."},400)}
if(Number(row.attempts)>=5){await env.TC.prepare("DELETE FROM email_change_challenges WHERE challenge_hash=?").bind(challengeHash).run();return json({error:"too_many_attempts",message:"Too many incorrect codes. Request a new email change code."},429)}
if(await hash(challenge+":"+code)!==row.code_hash){const attempts=Number(row.attempts)+1;if(attempts>=5)await env.TC.prepare("DELETE FROM email_change_challenges WHERE challenge_hash=?").bind(challengeHash).run();else await env.TC.prepare("UPDATE email_change_challenges SET attempts=? WHERE challenge_hash=?").bind(attempts,challengeHash).run();return json({error:"invalid_verification_code",message:attempts>=5?"Too many incorrect codes. Request a new code.":"That code is incorrect. Check the email and try again."},401)}
const existing=await env.TC.prepare("SELECT id FROM users WHERE email=? COLLATE NOCASE AND id<>? LIMIT 1").bind(row.new_email,u.user_id).first();
if(existing){await env.TC.prepare("DELETE FROM email_change_challenges WHERE challenge_hash=?").bind(challengeHash).run();return json({error:"email_in_use",message:"That email address is already associated with another TC account."},409)}
const changed=await env.TC.prepare("UPDATE users SET email=?,updated_at=? WHERE id=? AND status='active'").bind(row.new_email,now,u.user_id).run();
if(!changed.meta?.changes)return json({error:"email_change_failed",message:"Your email address could not be changed."},400);
await env.TC.prepare("DELETE FROM email_change_challenges WHERE user_id=?").bind(u.user_id).run();
return json({success:true,email:row.new_email,message:"Your email address has been verified and updated."});
}catch(e){console.error("TC email-change verification failed:",String(e?.message||e));return json({error:"email_change_unavailable",message:"Email verification is temporarily unavailable. Your current email remains unchanged."},503)}
}
if(url.pathname==="/api/security/email-2fa"&&request.method==="POST"){const u=await session(request,env);if(!u)return json({error:"not_authenticated",message:"Sign in again to update your security settings."},401);const b=await body(request),enabled=b?.enabled===true,currentPassword=typeof b?.currentPassword==="string"?b.currentPassword:"";if(typeof b?.enabled!=="boolean"||!currentPassword)return json({error:"missing_confirmation",message:"Enter your current password to change this setting."},400);try{const account=await env.TC.prepare("SELECT password_hash FROM users WHERE id=? AND status='active'").bind(u.user_id).first();if(!account||!(await verify(currentPassword,account.password_hash)))return json({error:"incorrect_password",message:"Your current password is incorrect."},401);await env.TC.prepare("UPDATE users SET email_2fa_enabled=?,updated_at=? WHERE id=?").bind(enabled?1:0,new Date().toISOString(),u.user_id).run();if(!enabled)await env.TC.prepare("DELETE FROM email_2fa_challenges WHERE user_id=?").bind(u.user_id).run();return json({success:true,email_2fa_enabled:enabled,message:enabled?"Email two-factor authentication is now enabled.":"Email two-factor authentication is now disabled."})}catch(e){console.error("TC email 2FA setting update failed:",String(e?.message||e));return json({error:"security_setting_unavailable",message:"Your security setting could not be updated. Apply the TCAccounts database migration and try again."},503)}}
if(url.pathname==="/api/tcadmin/role-preview"&&(request.method==="GET"||request.method==="POST")){
let userId=0;
const authorization=(request.headers.get("authorization")||"").replace(/^Bearer\s+/i,"").trim();
if(request.method==="POST"||!authorization){const u=await session(request,env);if(!u)return firstPartyJson(request,{error:"not_authenticated"},401);userId=Number(u.user_id)}
else{try{const tokenRow=await env.TC.prepare("SELECT user_id,client_id FROM oauth_tokens WHERE token_hash=? AND revoked_at IS NULL AND expires_at>?").bind(await hash(authorization),new Date().toISOString()).first();if(!tokenRow||tokenRow.client_id!=="tc_B5LqoZygi4pJcaM_y7YF_roDmGtjYUax")return corsJson(request,{error:"invalid_token"},401);userId=Number(tokenRow.user_id)}catch{return corsJson(request,{error:"preview_unavailable"},503)}}
if(userId!==1)return request.method==="GET"?firstPartyJson(request,{error:"forbidden"},403):json({error:"forbidden",message:"Only TC Accounts user ID 1 can change this setting."},403);
try{await env.TC.prepare("CREATE TABLE IF NOT EXISTS tcadmin_role_preview (user_id INTEGER PRIMARY KEY, preview_role INTEGER CHECK (preview_role BETWEEN 0 AND 4), updated_at TEXT NOT NULL)").run();
if(request.method==="POST"){const b=await body(request),value=b?.preview_role===null||b?.preview_role===""?null:Number(b?.preview_role);if(value!==null&&(!Number.isInteger(value)||value<0||value>4))return json({error:"invalid_role",message:"Choose a valid role preview."},400);if(value===null)await env.TC.prepare("DELETE FROM tcadmin_role_preview WHERE user_id=1").run();else await env.TC.prepare("INSERT INTO tcadmin_role_preview(user_id,preview_role,updated_at) VALUES(1,?,?) ON CONFLICT(user_id) DO UPDATE SET preview_role=excluded.preview_role,updated_at=excluded.updated_at").bind(value,new Date().toISOString()).run()}
const row=await env.TC.prepare("SELECT preview_role FROM tcadmin_role_preview WHERE user_id=1").first();const result={preview_role:row?.preview_role===null||row?.preview_role===undefined?"":String(row.preview_role)};return authorization?corsJson(request,result):firstPartyJson(request,result)
}catch(e){console.error("TC Admin role preview setting failed:",String(e?.message||e));return json({error:"preview_unavailable",message:"Could not load or save the role preview setting."},503)}
}
if(url.pathname==="/api/me"&&request.method==="GET"){try{const u=await session(request,env);if(!u)return firstPartyJson(request,{error:"not_authenticated"},401);await env.TC.prepare("CREATE TABLE IF NOT EXISTS tcadmin_bans (user_id INTEGER PRIMARY KEY, reason TEXT NOT NULL, actor_id INTEGER NOT NULL, created_at TEXT NOT NULL)").run();const account=await env.TC.prepare("SELECT u.role,u.email_2fa_enabled,u.bio,u.avatar_url,u.banner_url,u.display_name,u.locale,u.preferences_json,b.reason AS ban_reason FROM users u LEFT JOIN tcadmin_bans b ON b.user_id=u.id WHERE u.id=?").bind(u.user_id).first();return firstPartyJson(request,{account_slot:accountSlotFromRequest(request),user:{id:u.user_id,username:u.username,email:u.email,status:Number(account?.role??1)===0?"banned":u.status,role:Number(account?.role??1),ban_reason:account?.ban_reason||"",email_2fa_enabled:Number(account?.email_2fa_enabled??0)===1,bio:account?.bio||"",avatar_url:account?.avatar_url||"",banner_url:account?.banner_url||"",display_name:account?.display_name||"",locale:account?.locale||"en",preferences:JSON.parse(account?.preferences_json||"{}")}})}catch(e){console.error("TC Accounts session lookup failed:",String(e?.message||e));return firstPartyJson(request,{error:"session_unavailable"},503)}}
if(url.pathname==="/api/logout"&&request.method==="POST"){const t=getCookie(request);try{if(t){const idHash=await hash(t),now=new Date().toISOString();await env.TC.batch([env.TC.prepare("INSERT INTO account_history(user_id,event,created_at) SELECT user_id,'signed_out',? FROM sessions WHERE id_hash=? AND expires_at>?").bind(now,idHash,now),env.TC.prepare("DELETE FROM sessions WHERE id_hash=?").bind(idHash)])}return json({success:true},200,{"set-cookie":cookie("",0,accountSlotFromRequest(request))})}catch(e){console.error("TC Accounts logout failed:",String(e?.message||e));return json({error:"logout_failed"},503)}}
if(url.pathname==="/api/accounts"&&request.method==="GET"){try{const u=await session(request,env);return u?firstPartyJson(request,{user:{id:u.user_id,username:u.username,email:u.email,status:u.status},message:"Signed in to TC Accounts."}):firstPartyJson(request,{error:"not_authenticated"},401)}catch(e){console.error("TC Accounts accounts lookup failed:",String(e?.message||e));return firstPartyJson(request,{error:"accounts_unavailable"},503)}}
if(url.pathname==="/api/account-slots"&&request.method==="GET"){try{const values=new Map((request.headers.get("cookie")||"").split(";").map(v=>v.trim()).filter(Boolean).map(v=>{const i=v.indexOf("=");return i<0?["",""]:[v.slice(0,i),v.slice(i+1)]}));const candidates=[];const mainToken=values.get(COOKIE);if(mainToken)candidates.push({slot:0,token:mainToken});for(const [name,token] of values){const match=name.match(/^tc_session_u([0-9]+)$/);if(match){const slot=Number(match[1]);if(Number.isSafeInteger(slot)&&slot>=2)candidates.push({slot,token})}}candidates.sort((a,b)=>a.slot-b.slot);const slots=[];for(const candidate of candidates){const account=await env.TC.prepare("SELECT s.user_id,u.username,u.email,u.status FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.id_hash=? AND s.expires_at>? AND u.status=?").bind(await hash(candidate.token),new Date().toISOString(),"active").first();if(account)slots.push({slot:candidate.slot,user:{id:account.user_id,username:account.username,email:account.email,status:account.status}})}return firstPartyJson(request,{slots})}catch(e){console.error("TC account slot lookup failed:",String(e?.message||e));return firstPartyJson(request,{error:"account_slots_unavailable"},503)}}

if(url.pathname==="/.well-known/oauth-authorization-server"&&request.method==="GET"){return json({issuer:ACCOUNTS,authorization_response_iss_parameter_supported:true,token_endpoint_auth_methods_supported:["none"],authorization_endpoint:"https://accounts.theegget.com/oauth/authorize",token_endpoint:"https://accounts.theegget.com/oauth/token",userinfo_endpoint:"https://accounts.theegget.com/oauth/userinfo",revocation_endpoint:"https://accounts.theegget.com/oauth/revoke",response_types_supported:["code"],grant_types_supported:["authorization_code"],code_challenge_methods_supported:["S256"],scopes_supported:OAUTH_SCOPES})}
if(url.pathname==="/api/profile"&&request.method==="PATCH"){
const u=await session(request,env);if(!u)return firstPartyJson(request,{error:"not_authenticated"},401);
const b=await body(request)||{},bio=typeof b.bio==="string"?b.bio.trim():"",avatar=typeof b.avatar_url==="string"?b.avatar_url.trim():"",banner=typeof b.banner_url==="string"?b.banner_url.trim():"",display=typeof b.display_name==="string"?b.display_name.trim():"",locale=typeof b.locale==="string"?b.locale.trim():"en";
if(bio.length>500||display.length>80||avatar.length>2048||banner.length>2048||locale.length>20)return firstPartyJson(request,{error:"invalid_profile"},400);
for(const value of [avatar,banner])if(value){try{const x=new URL(value);if(x.protocol!=="https:"||x.username||x.password)return firstPartyJson(request,{error:"invalid_image_url"},400)}catch{return firstPartyJson(request,{error:"invalid_image_url"},400)}}
try{await env.TC.prepare("UPDATE users SET bio=?,avatar_url=?,banner_url=?,display_name=?,locale=?,updated_at=? WHERE id=? AND status='active'").bind(bio,avatar,banner,display,locale,new Date().toISOString(),u.user_id).run();return firstPartyJson(request,{success:true,profile:{bio,avatar_url:avatar,banner_url:banner,display_name:display,locale}})}catch(e){return firstPartyJson(request,{error:"profile_update_unavailable",message:"Apply migration 0013 and try again."},503)}
}
if(url.pathname==="/api/oauth/connected"&&request.method==="GET"){
const u=await session(request,env);if(!u)return firstPartyJson(request,{error:"not_authenticated"},401);
try{const rows=await env.TC.prepare("SELECT c.client_id,c.name,k.scopes_json AS scope,k.updated_at AS authorized_at,COALESCE(m.app_type,'application') AS app_type,COALESCE(m.verified,0) AS verified,COALESCE(l.access_level,'full') AS access_level FROM oauth_user_consents k JOIN oauth_clients c ON c.client_id=k.client_id LEFT JOIN oauth_client_metadata m ON m.client_id=c.client_id LEFT JOIN oauth_connection_levels l ON l.client_id=c.client_id AND l.user_id=k.user_id WHERE k.user_id=? ORDER BY k.updated_at DESC").bind(u.user_id).all();return firstPartyJson(request,{applications:rows.results||[]})}catch(e){return firstPartyJson(request,{error:"connected_apps_unavailable"},503)}
}
if(url.pathname.startsWith("/api/oauth/connected/")&&url.pathname.endsWith("/access")&&request.method==="PATCH"){
const u=await session(request,env);if(!u)return firstPartyJson(request,{error:"not_authenticated"},401);
if(request.headers.get("origin")&&request.headers.get("origin")!==ACCOUNTS)return firstPartyJson(request,{error:"invalid_origin"},403);
const id=decodeURIComponent(url.pathname.slice("/api/oauth/connected/".length,-"/access".length));
const b=await body(request),level=b?.access_level;
if(!["none","read","write","full"].includes(level))return firstPartyJson(request,{error:"invalid_access_level"},400);
try{
const app=await env.TC.prepare("SELECT m.app_type FROM oauth_client_metadata m JOIN oauth_clients c ON c.client_id=m.client_id WHERE c.client_id=?").bind(id).first();
if(app?.app_type!=="plugin")return firstPartyJson(request,{error:"not_a_plugin"},403);
const connected=await env.TC.prepare("SELECT 1 FROM oauth_tokens WHERE user_id=? AND client_id=? LIMIT 1").bind(u.user_id,id).first();
if(!connected)return firstPartyJson(request,{error:"not_connected"},404);
const now=new Date().toISOString();
const active=await env.TC.prepare("SELECT t.token_hash,t.scope,COALESCE(b.scopes,t.scope) AS baseline FROM oauth_tokens t LEFT JOIN oauth_token_scope_baselines b ON b.token_hash=t.token_hash WHERE t.user_id=? AND t.client_id=? AND t.revoked_at IS NULL").bind(u.user_id,id).all();
const commands=[env.TC.prepare("INSERT INTO oauth_connection_levels(user_id,client_id,access_level,updated_at) VALUES(?,?,?,?) ON CONFLICT(user_id,client_id) DO UPDATE SET access_level=excluded.access_level,updated_at=excluded.updated_at").bind(u.user_id,id,level,now)];
for(const t of active.results||[]){
  commands.push(env.TC.prepare("INSERT INTO oauth_token_scope_baselines(token_hash,scopes) VALUES(?,?) ON CONFLICT(token_hash) DO NOTHING").bind(t.token_hash,t.baseline));
  if(level==="none")commands.push(env.TC.prepare("UPDATE oauth_tokens SET revoked_at=? WHERE token_hash=? AND revoked_at IS NULL").bind(now,t.token_hash));
  else commands.push(env.TC.prepare("UPDATE oauth_tokens SET scope=? WHERE token_hash=? AND revoked_at IS NULL").bind(effectivePluginScopes(t.baseline.split(" "),"plugin",level).join(" "),t.token_hash));
}
await env.TC.batch(commands);
return firstPartyJson(request,{success:true,client_id:id,access_level:level,reconnect_required:level==="none"});
}catch(e){console.error("OAuth plugin access change failed:",String(e?.message||e));return firstPartyJson(request,{error:"access_update_failed"},503)}
}
if(url.pathname.startsWith("/api/oauth/connected/")&&request.method==="DELETE"){if(request.headers.get("origin")!==url.origin)return json({error:"invalid_origin"},403);const u=await session(request,env);if(!u)return firstPartyJson(request,{error:"not_authenticated"},401);
const id=decodeURIComponent(url.pathname.slice("/api/oauth/connected/".length));
try{const results=await env.TC.batch([
env.TC.prepare("UPDATE oauth_tokens SET revoked_at=? WHERE user_id=? AND client_id=? AND revoked_at IS NULL").bind(new Date().toISOString(),u.user_id,id),
env.TC.prepare("DELETE FROM oauth_user_consents WHERE user_id=? AND client_id=?").bind(u.user_id,id),
env.TC.prepare("DELETE FROM oauth_connection_levels WHERE user_id=? AND client_id=?").bind(u.user_id,id),
env.TC.prepare("DELETE FROM oauth_codes WHERE user_id=? AND client_id=?").bind(u.user_id,id)
]);return firstPartyJson(request,{success:true,revoked:Number(results[0]?.meta?.changes||0)})}catch(e){return firstPartyJson(request,{error:"revoke_unavailable"},503)}
}
if(url.pathname==="/api/oauth/clients"&&request.method==="GET"){
try{const u=await session(request,env);if(!u)return json({error:"not_authenticated"},401);if(Number(u.user_id)!==1)return json({error:"forbidden",message:"Connected application management is reserved for TC Accounts user ID 1."},403);const rows=await env.TC.prepare("SELECT c.client_id,c.name,c.redirect_uris_json,c.scopes_json,c.created_at,COALESCE(m.app_type,'application') AS app_type,COALESCE(m.verified,0) AS verified FROM oauth_clients c LEFT JOIN oauth_client_metadata m ON m.client_id=c.client_id WHERE c.owner_user_id=1 ORDER BY c.created_at DESC").all();return json({clients:(rows.results||[]).map(c=>({...c,redirect_uris:JSON.parse(c.redirect_uris_json),scopes:JSON.parse(c.scopes_json)}))})}catch(e){console.error("OAuth client list failed:",String(e?.message||e));return json({error:"oauth_not_ready",message:"OAuth database migration must be applied first."},503)}}
if(url.pathname==="/api/oauth/clients"&&request.method==="POST"){
const u=await session(request,env);if(!u)return json({error:"not_authenticated"},401);if(Number(u.user_id)!==1)return json({error:"forbidden",message:"Only TC Accounts user ID 1 can register applications."},403);const b=await body(request),name=typeof b?.name==="string"?b.name.trim():"",redirects=Array.isArray(b?.redirect_uris)?b.redirect_uris:[],scopes=Array.isArray(b?.scopes)?b.scopes:["profile"];
if(name.length<2||name.length>80||redirects.length<1||redirects.length>10||scopes.length<1||scopes.some(s=>!OAUTH_SCOPES.includes(s)))return json({error:"invalid_client_data",message:"Provide an app name, 1–10 redirect URLs, and supported scopes."},400);
for(const value of redirects){if(typeof value!=="string")return json({error:"invalid_redirect_uri"},400);try{const x=new URL(value);const isTacCallback=x.protocol==="tac:"&&x.hostname==="oauth"&&x.pathname==="/callback"&&!x.search;const isLocalhost=(x.protocol==="http:"||x.protocol==="https:")&&x.hostname==="localhost";if(x.protocol!=="https:"&&!isLocalhost&&!isTacCallback)return json({error:"invalid_redirect_uri",message:"Redirect URLs must use HTTPS, localhost for development, or the registered TAC application callback tac://oauth/callback."},400);if(x.username||x.password||x.hash)return json({error:"invalid_redirect_uri"},400)}catch{return json({error:"invalid_redirect_uri"},400)}}
const clientId="tc_"+random(24),now=new Date().toISOString();try{await env.TC.prepare("INSERT INTO oauth_clients(client_id,owner_user_id,name,redirect_uris_json,scopes_json,created_at) VALUES(?,?,?,?,?,?)").bind(clientId,u.user_id,name,JSON.stringify([...new Set(redirects)]),JSON.stringify([...new Set(scopes)]),now).run();const appType=pluginFromRedirects(redirects)?"plugin":"application";await env.TC.prepare("INSERT INTO oauth_client_metadata(client_id,app_type) VALUES(?,?)").bind(clientId,appType).run();return json({client:{client_id:clientId,name,redirect_uris:[...new Set(redirects)],scopes:[...new Set(scopes)],app_type:appType,verified:0,created_at:now}},201)}catch(e){console.error("OAuth client create failed:",String(e?.message||e));return json({error:"oauth_not_ready",message:"OAuth database migration must be applied first."},503)}}
if(url.pathname.startsWith("/api/oauth/clients/")&&request.method==="DELETE"){
const u=await session(request,env);if(!u)return json({error:"not_authenticated"},401);if(Number(u.user_id)!==1)return json({error:"forbidden",message:"Only TC Accounts user ID 1 can revoke applications."},403);const id=decodeURIComponent(url.pathname.slice("/api/oauth/clients/".length));try{const r=await env.TC.prepare("DELETE FROM oauth_clients WHERE client_id=? AND owner_user_id=1").bind(id).run();return r.meta?.changes?json({success:true}):json({error:"not_found"},404)}catch{return json({error:"oauth_not_ready"},503)}}
if(url.pathname==="/oauth/token"&&request.method==="POST"){
let p;try{p=new URLSearchParams(await request.text())}catch{return corsJson(request,{error:"invalid_request"},400)}
const grant=p.get("grant_type"),code=p.get("code")||"",clientId=p.get("client_id")||"",redirectUri=p.get("redirect_uri")||"",verifier=p.get("code_verifier")||"";
if(grant!=="authorization_code"||!code||!clientId||!redirectUri||!/^[A-Za-z0-9._~-]{43,128}$/.test(verifier))return corsJson(request,{error:"invalid_request"},400);
if(!validResource(p,clientId))return corsJson(request,{error:"invalid_target"},400);
try {
  const resource=p.get("resource"), access=random(32), now=new Date().toISOString();
  const codeHash=resource?await resourceHash("code",resource,code):await hash(code);
  const tokenHash=resource?await resourceHash("token",resource,access):await hash(access);
  const scope=await exchangeCode(env.TC,{codeHash,tokenHash,clientId,redirect:redirectUri,challenge:await hash(verifier),now,expires:new Date(Date.now()+3600000).toISOString()});
  if(!scope)return corsJson(request,{error:"invalid_grant"},400);
  return observed(clientId,"/oauth/token",corsJson(request,{access_token:access,token_type:"Bearer",expires_in:3600,scope}));
} catch {return corsJson(request,{error:"temporarily_unavailable"},503)}}

if((url.pathname||"").match(/^\/api\/public\/account-status\/\d+$/)&&request.method==="GET"){
const accountId=Number(url.pathname.split("/").pop());
if(!Number.isSafeInteger(accountId)||accountId<1)return json({error:"invalid_account_id"},400);
try{
await env.TC.prepare("CREATE TABLE IF NOT EXISTS tcadmin_bans (user_id INTEGER PRIMARY KEY, reason TEXT NOT NULL, actor_id INTEGER NOT NULL, created_at TEXT NOT NULL)").run();
const account=await env.TC.prepare("SELECT u.role,b.reason AS ban_reason FROM users u LEFT JOIN tcadmin_bans b ON b.user_id=u.id WHERE u.id=? AND u.status='active'").bind(accountId).first();
return json({is_banned:Boolean(account&&Number(account.role)===0),ban_reason:account&&Number(account.role)===0?String(account.ban_reason||"").slice(0,240):""});
}catch(e){console.error("Public account status lookup failed:",String(e?.message||e));return json({error:"account_status_unavailable"},503)}
}
if(url.pathname==="/oauth/userinfo"&&request.method==="GET"){
const auth=request.headers.get("authorization")||"",token=auth.startsWith("Bearer ")?auth.slice(7):"";if(!token)return corsJson(request,{error:"invalid_token"},401,{"www-authenticate":"Bearer"});try{const row=await env.TC.prepare("SELECT t.client_id,t.scope,COALESCE(m.app_type,'application') AS app_type,COALESCE(l.access_level,'full') AS access_level,u.id,u.username,u.email,u.status,u.created_at,u.verified,u.bio,u.avatar_url,u.banner_url,u.display_name,u.locale,u.preferences_json FROM oauth_tokens t JOIN users u ON u.id=t.user_id LEFT JOIN oauth_client_metadata m ON m.client_id=t.client_id LEFT JOIN oauth_connection_levels l ON l.client_id=t.client_id AND l.user_id=t.user_id WHERE t.token_hash=? AND t.revoked_at IS NULL AND t.expires_at>? AND u.status='active' AND COALESCE(u.role,1)<>0").bind(await hash(token),new Date().toISOString()).first();if(!row)return corsJson(request,{error:"invalid_token"},401,{"www-authenticate":"Bearer"});const scopes=new Set(effectivePluginScopes(row.scope.split(" "),row.app_type,row.access_level));if(!scopes.size)return observed(row.client_id,"/oauth/userinfo",corsJson(request,{error:"invalid_token"},401,{"www-authenticate":"Bearer"}));const data={sub:String(row.id)};if(scopes.has("account.id.read"))data.account_id=String(row.id);if(scopes.has("account.created_at.read"))data.created_at=row.created_at;if(scopes.has("account.verified.read"))data.verified=Number(row.verified)===1;if(scopes.has("profile")||scopes.has("profile.read")||scopes.has("profile.username.read"))data.preferred_username=row.username;if(scopes.has("profile.display_name.read"))data.name=row.display_name||row.username;if(scopes.has("profile.bio.read"))data.bio=row.bio||"";if(scopes.has("profile.avatar.read"))data.picture=row.avatar_url||"";if(scopes.has("profile.banner.read"))data.banner_url=row.banner_url||"";if(scopes.has("account.email.read")||scopes.has("email"))data.email=row.email;if(scopes.has("account.status.read"))data.account_status=row.status;if(scopes.has("account.locale.read"))data.locale=row.locale||"en";if(scopes.has("account.preferences.read"))data.preferences=JSON.parse(row.preferences_json||"{}");return observed(row.client_id,"/oauth/userinfo",corsJson(request,data))}catch{return corsJson(request,{error:"oauth_not_ready"},503)}}
if(url.pathname==="/oauth/preferences"&&request.method==="PUT"){
const auth=request.headers.get("authorization")||"",token=auth.startsWith("Bearer ")?auth.slice(7):"";
if(!token)return corsJson(request,{error:"invalid_token"},401,{"www-authenticate":"Bearer"});
const b=await body(request)||{},preferences=b.preferences;
if(!preferences||typeof preferences!=="object"||Array.isArray(preferences)||JSON.stringify(preferences).length>16384)return corsJson(request,{error:"invalid_preferences"},400);
try{
const row=await env.TC.prepare("SELECT t.client_id,t.scope,t.user_id,COALESCE(m.app_type,'application') AS app_type,COALESCE(l.access_level,'full') AS access_level FROM oauth_tokens t JOIN users u ON u.id=t.user_id LEFT JOIN oauth_client_metadata m ON m.client_id=t.client_id LEFT JOIN oauth_connection_levels l ON l.client_id=t.client_id AND l.user_id=t.user_id WHERE t.token_hash=? AND t.revoked_at IS NULL AND t.expires_at>? AND u.status='active' AND COALESCE(u.role,1)<>0").bind(await hash(token),new Date().toISOString()).first();
if(!row)return corsJson(request,{error:"invalid_token"},401,{"www-authenticate":"Bearer"});
if(!new Set(effectivePluginScopes(row.scope.split(" "),row.app_type,row.access_level)).has("account.preferences.write"))return observed(row.client_id,"/oauth/preferences",corsJson(request,{error:"insufficient_scope"},403,{"www-authenticate":'Bearer error="insufficient_scope", scope="account.preferences.write"'}));
await env.TC.prepare("UPDATE users SET preferences_json=?,updated_at=? WHERE id=? AND status='active'").bind(JSON.stringify(preferences),new Date().toISOString(),row.user_id).run();
return observed(row.client_id,"/oauth/preferences",corsJson(request,{success:true,preferences}));
}catch(e){console.error("OAuth preferences update failed:",String(e?.message||e));return corsJson(request,{error:"preferences_unavailable"},503)}
}
if(url.pathname==="/oauth/revoke"&&request.method==="POST"){
let p;try{p=new URLSearchParams(await request.text())}catch{return json({error:"invalid_request"},400)}const token=p.get("token")||"";if(token){try{await env.TC.prepare("UPDATE oauth_tokens SET revoked_at=? WHERE token_hash IN (?,?,?) AND revoked_at IS NULL").bind(new Date().toISOString(),await hash(token),await resourceHash("token",API,token),await resourceHash("token",MCP,token)).run()}catch{return json({error:"oauth_not_ready"},503)}}return new Response(null,{status:200,headers:{"cache-control":"no-store"}})}


if(url.pathname==="/oauth/authorize"&&request.method==="GET"){
const clientId=url.searchParams.get("client_id")||"",redirectUri=url.searchParams.get("redirect_uri")||"",responseType=url.searchParams.get("response_type")||"",state=url.searchParams.get("state")||"",challenge=url.searchParams.get("code_challenge")||"",method=url.searchParams.get("code_challenge_method")||"";let scope=[];
if(!validResource(url.searchParams,clientId))return json({error:"invalid_target"},400);
if(responseType!=="code"||!clientId||!redirectUri||!state||state.length>512||!challenge||method!=="S256"||!/^[A-Za-z0-9_-]{43,128}$/.test(challenge))return json({error:"invalid_request"},400);
let client;try{client=await env.TC.prepare("SELECT c.client_id,c.name,c.redirect_uris_json,c.scopes_json,COALESCE(m.app_type,'application') AS app_type,COALESCE(m.verified,0) AS verified FROM oauth_clients c LEFT JOIN oauth_client_metadata m ON m.client_id=c.client_id WHERE c.client_id=?").bind(clientId).first()}catch{return json({error:"oauth_not_ready"},503)}
if(!client)return json({error:"invalid_client"},400);
let redirects,allowed;try{redirects=JSON.parse(client.redirect_uris_json);allowed=JSON.parse(client.scopes_json)}catch{return json({error:"invalid_client"},400)}
if(!redirects.includes(redirectUri))return json({error:"invalid_redirect_uri"},400);
if(!Array.isArray(allowed)||allowed.some(s=>typeof s!=="string"||!OAUTH_SCOPES.includes(s)))return json({error:"invalid_client"},400);
scope=[...new Set(allowed)];if(!scope.length)return json({error:"invalid_client"},400);
const oauthStartedAt=/^\d{13}$/.test(url.searchParams.get("oauth_started_at")||"")?url.searchParams.get("oauth_started_at"):String(Date.now());const u=await session(request,env);if(!u){const slot=accountSlotFromRequest(request);const login=new URL("/login"+(slot>=2?"/u"+slot:""),url.origin);const returnTo=new URL(url.pathname+(slot>=2?"/u"+slot:"")+url.search,url.origin);returnTo.searchParams.set("oauth_started_at",oauthStartedAt);login.searchParams.set("return_to",returnTo.pathname+returnTo.search);return Response.redirect(login.toString(),302)}
const levelRow=await env.TC.prepare("SELECT access_level FROM oauth_connection_levels WHERE client_id=? AND user_id=?").bind(clientId,u.user_id).first();scope=effectivePluginScopes(scope,client.app_type,levelRow?.access_level||"full");if(!scope.length)return json({error:"access_disabled",message:"Plugin access is disabled in TC Accounts."},403);
const esc=s=>String(s).replace(/[&<>"']/g,x=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[x]));
const fields={client_id:clientId,redirect_uri:redirectUri,response_type:responseType,scope:scope.join(" "),state,code_challenge:challenge,code_challenge_method:method,oauth_started_at:oauthStartedAt};
if(url.searchParams.has("resource"))fields.resource=url.searchParams.get("resource");
const hidden=Object.entries(fields).map(([k,v])=>'<input type="hidden" name="'+k+'" value="'+esc(v)+'">').join("");
let firstPartyApplication=false;try{const destination=new URL(redirectUri);firstPartyApplication=(destination.protocol==="https:"&&(destination.hostname==="theegget.com"||destination.hostname.endsWith(".theegget.com")))||["tac:","eggsys:","tc:"].includes(destination.protocol)}catch{}if(firstPartyApplication&&!url.searchParams.has("resource")){return new Response('<!doctype html><html><meta charset="utf-8"><title>Continuing to TC service</title><body><form id="continue" method="post" action="'+url.origin+'/oauth/authorize/approve'+(accountSlotFromRequest(request)>=2?'/u'+accountSlotFromRequest(request):'')+'">'+hidden+'</form><p>Continuing to the TC service…</p><script>document.getElementById("continue").submit()</script></body></html>',{headers:{"content-type":"text/html; charset=utf-8","cache-control":"no-store","content-security-policy":"default-src \'none\'; form-action \'self\'; script-src \'unsafe-inline\'; base-uri \'none\'; frame-ancestors \'none\'"}})}
const html='<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Authorize '+esc(client.name)+' · TC Accounts</title><style>*{box-sizing:border-box}body{margin:0;min-height:100vh;display:grid;place-items:center;background:#080808;color:#f5f5f5;font:15px system-ui;padding:24px}.card{width:min(100%,440px);border:1px solid #303030;border-radius:18px;padding:28px;background:#111}h1{font-size:24px;margin:0 0 8px}p{color:#aaa;line-height:1.6}.app{padding:14px;border:1px solid #333;border-radius:10px;margin:20px 0}li{margin:8px 0;color:#ddd}button{width:100%;padding:13px;border:0;border-radius:9px;background:#fff;color:#111;font-weight:700;font-size:14px;cursor:pointer}.deny{display:block;text-align:center;margin-top:16px;color:#aaa}small{color:#777}</style><main class="card"><small>THEEGGET CREATIONS · TC ACCOUNTS</small><h1>Authorize application</h1><p>Review what this application will be allowed to access before continuing.</p><div class="app"><strong>'+esc(client.name)+'</strong>'+(client.verified?' <span style="color:#7bbaff" title="Verified by TC">✓ Verified by TC</span>':'')+'<small style="display:block;margin-top:6px">'+(client.app_type==='plugin'?'Plugin':'Application')+'</small><p>Requested permissions:</p><ul>'+scope.map(s=>'<li>'+({profile:"View your TC username and account ID",email:"View the email address on your TC account","profile.read":"Read your basic profile","profile.username.read":"Read your username","profile.display_name.read":"Read your display name","profile.bio.read":"Read your profile biography","profile.write":"Edit your display name, biography, avatar, and banner","profile.avatar.read":"Read your profile picture","profile.banner.read":"Read your profile banner","account.id.read":"Read your TC account ID","account.email.read":"Read your account email address","account.created_at.read":"Read your account creation date","account.status.read":"Read your account status","account.verified.read":"Read your account verification status","account.locale.read":"Read your language and locale preference","account.preferences.read":"Read your account preferences","account.preferences.write":"Update your account preferences"}[s]||("Access: "+esc(s)))+'</li>').join("")+'</ul></div><p>Only approve this if you trust the application. You can revoke access from your TC Accounts connected applications.</p><form method="post" action="'+url.origin+'/oauth/authorize/approve'+(accountSlotFromRequest(request)>=2?'/u'+accountSlotFromRequest(request):'')+'" accept-charset="UTF-8">'+hidden+'<button type="submit">Approve access</button></form><a class="deny" href="'+esc(redirectUri)+(redirectUri.includes("?")?"&":"?")+"error=access_denied&amp;iss="+encodeURIComponent(ACCOUNTS)+"&amp;state="+encodeURIComponent(state)+'">Cancel</a></main></html>';
return new Response(html,{headers:{"content-type":"text/html; charset=utf-8","cache-control":"no-store","content-security-policy":"default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'","x-frame-options":"DENY","referrer-policy":"same-origin"}})}
if(url.pathname==="/oauth/authorize/approve"&&request.method==="POST"){
const p=new URLSearchParams(await request.text()),clientId=p.get("client_id")||"",redirectUri=p.get("redirect_uri")||"",state=p.get("state")||"",challenge=p.get("code_challenge")||"",method=p.get("code_challenge_method")||"",scope=(p.get("scope")||"profile").split(/\s+/).filter(Boolean),oauthStartedAt=p.get("oauth_started_at")||"";
if(!validResource(p,clientId))return json({error:"invalid_target"},400);
if(p.has("resource")&&(request.headers.get("origin")!==ACCOUNTS||!/^[-_A-Za-z0-9]{43}$/.test(challenge)))return json({error:"invalid_request"},400);
if(!clientId||!redirectUri||!state||!challenge||method!=="S256")return json({error:"invalid_request"},400);
const u=await session(request,env);if(!u){console.log("OAuth approval: session missing; redirecting to sign-in");const original=new URL("/oauth/authorize",url.origin);const slot=accountSlotFromRequest(request);if(slot>=2)original.pathname+="/u"+slot;for(const key of ["client_id","redirect_uri","response_type","scope","state","code_challenge","code_challenge_method","oauth_started_at","resource"]){const value=p.get(key);if(value!==null)original.searchParams.set(key,value)}const login=new URL("/login"+(slot>=2?"/u"+slot:""),url.origin);login.searchParams.set("return_to",original.pathname+original.search);console.log("OAuth approval requires a fresh login");return Response.redirect(login.toString(),303);}
try{console.log("OAuth approval: session present; validating client and saving authorization code");const client=await env.TC.prepare("SELECT name,redirect_uris_json,scopes_json FROM oauth_clients WHERE client_id=?").bind(clientId).first();if(!client)return json({error:"invalid_client"},400);const configuredScopes=JSON.parse(client.scopes_json);const meta=await env.TC.prepare("SELECT app_type FROM oauth_client_metadata WHERE client_id=?").bind(clientId).first();const level=await env.TC.prepare("SELECT access_level FROM oauth_connection_levels WHERE user_id=? AND client_id=?").bind(u.user_id,clientId).first();const permitted=effectivePluginScopes(configuredScopes,meta?.app_type||"application",level?.access_level||"full");if(!JSON.parse(client.redirect_uris_json).includes(redirectUri)||!Array.isArray(configuredScopes)||!scope.length||scope.some(s=>!permitted.includes(s)||!OAUTH_SCOPES.includes(s)))return json({error:"invalid_request"},400);const code=random(32),now=new Date().toISOString(),expires=new Date(Date.now()+300000).toISOString();await env.TC.prepare("INSERT INTO oauth_codes(code_hash,client_id,user_id,redirect_uri,scope,code_challenge,code_challenge_method,expires_at,created_at) VALUES(?,?,?,?,?,?,?,?,?)").bind(p.has("resource")?await resourceHash("code",p.get("resource"),code):await hash(code),clientId,u.user_id,redirectUri,scope.join(" "),challenge,"S256",expires,now).run();await env.TC.prepare("INSERT INTO oauth_user_consents(user_id,client_id,scopes_json,created_at,updated_at) VALUES(?,?,?,?,?) ON CONFLICT(user_id,client_id) DO UPDATE SET scopes_json=excluded.scopes_json,updated_at=excluded.updated_at").bind(u.user_id,clientId,JSON.stringify(scope),now,now).run();let firstPartyApplication=false;try{const destination=new URL(redirectUri);firstPartyApplication=(destination.protocol==="https:"&&(destination.hostname==="theegget.com"||destination.hostname.endsWith(".theegget.com")))||["tac:","eggsys:","tc:"].includes(destination.protocol)}catch{}const sessionStartedAt=Date.parse(u.created_at||"");const authorizationStartedAt=/^\d{13}$/.test(oauthStartedAt)?Number(oauthStartedAt):NaN;const signedInDuringOAuth=Number.isFinite(sessionStartedAt)&&Number.isFinite(authorizationStartedAt)&&sessionStartedAt>authorizationStartedAt;if(!firstPartyApplication&&signedInDuringOAuth){try{const template=TC_NOTIFICATION_TEMPLATES.applicationAuthorized;await sendEventNotification(env,u,template.subject,template.render({username:u.username,application:client.name}))}catch(e){console.error("TC application-authorization notification failed:",String(e?.message||e))}}const target=new URL(redirectUri);target.searchParams.set("iss",ACCOUNTS);target.searchParams.set("code",code);target.searchParams.set("state",state);const destination=target.toString();const safeDestination=destination.replace(/&/g,"&amp;").replace(/"/g,"&quot;").replace(/</g,"&lt;");console.log("OAuth approval: authorization code saved; redirecting browser to "+target.origin+target.pathname);return new Response('<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta http-equiv="refresh" content="0;url='+safeDestination+'"><title>Continuing sign-in…</title></head><body style="margin:0;background:#080808;color:#f5f5f5;font:15px system-ui;display:grid;min-height:100vh;place-items:center"><main style="padding:24px;text-align:center"><p>Approval complete. Returning to the application…</p><a style="color:#fff" href="'+safeDestination+'">Continue</a></main><script>window.location.replace('+JSON.stringify(destination)+')</script></body></html>',{status:200,headers:{"content-type":"text/html; charset=utf-8","cache-control":"no-store","referrer-policy":"no-referrer","content-security-policy":"default-src \'none\'; script-src \'unsafe-inline\'; style-src \'unsafe-inline\'; base-uri \'none\'; frame-ancestors \'none\'"}})}catch(e){console.error("OAuth approval failed:",String(e?.stack||e?.message||e));return new Response('<!doctype html><meta charset="utf-8"><title>Authorization failed</title><main style="font:15px system-ui;max-width:520px;margin:12vh auto;padding:24px;color:#eee;background:#111;border:1px solid #333;border-radius:14px"><h1>Authorization could not be completed</h1><p>TC Accounts could not save this approval. Return to the application and try again.</p><a style="color:#fff" href="/login">Sign in again</a></main>',{status:503,headers:{"content-type":"text/html; charset=utf-8","cache-control":"no-store"}})}}


if(url.pathname.startsWith("/api/support/tickets/")){
const origin=request.headers.get("origin")||"";
if(request.method!=="POST")return supportJson(origin,{error:"method_not_allowed"},405);
const auth=await authorizeSupportMailbox(request,env);if(auth.error)return auth.error;
const b=await body(request)||{};
try{
if(url.pathname==="/api/support/tickets/list"){
const result=await env.TC.prepare("SELECT t.*,u.username AS assigned_username,(SELECT body FROM support_ticket_messages m WHERE m.ticket_id=t.id ORDER BY m.id DESC LIMIT 1) AS latest_message,(SELECT COUNT(*) FROM support_ticket_messages m WHERE m.ticket_id=t.id) AS message_count FROM support_tickets t LEFT JOIN users u ON u.id=t.assigned_admin_id ORDER BY CASE t.status WHEN 'Open' THEN 0 WHEN 'In Progress' THEN 1 WHEN 'Waiting for User' THEN 2 WHEN 'Resolved' THEN 3 ELSE 4 END,t.last_message_at DESC LIMIT 200").all();
return supportJson(auth.origin,{tickets:result.results||[]});
}
const ticketId=Number(b.ticket_id);
if(!Number.isSafeInteger(ticketId)||ticketId<1)return supportJson(auth.origin,{error:"invalid_ticket"},400);
const ticket=await env.TC.prepare("SELECT * FROM support_tickets WHERE id=?").bind(ticketId).first();
if(!ticket)return supportJson(auth.origin,{error:"ticket_not_found"},404);
if(url.pathname==="/api/support/tickets/messages"){
const messages=await env.TC.prepare("SELECT id,direction,sender_email,sender_name,body,created_at FROM support_ticket_messages WHERE ticket_id=? ORDER BY id ASC").bind(ticketId).all();
return supportJson(auth.origin,{ticket,messages:messages.results||[]});
}
if(url.pathname==="/api/support/tickets/claim"){
const now=new Date().toISOString();
const claimed=await env.TC.prepare("UPDATE support_tickets SET assigned_admin_id=?,assigned_admin_username=?,status=CASE WHEN status='Open' THEN 'In Progress' ELSE status END,updated_at=? WHERE id=? AND assigned_admin_id IS NULL").bind(auth.account.id,auth.account.username,now,ticketId).run();
if(!claimed.meta?.changes)return supportJson(auth.origin,{error:"already_assigned",message:"This ticket has already been claimed and cannot be reassigned."},409);
return supportJson(auth.origin,{success:true,message:"Ticket claimed by you."});
}
if(ticket.assigned_admin_id!==auth.account.id)return supportJson(auth.origin,{error:"not_assigned_to_you",message:"Only the admin assigned to this ticket can change its status or reply."},403);
if(url.pathname==="/api/support/tickets/status"){
const status=String(b.status||"");
if(!["Open","In Progress","Waiting for User","Resolved","Closed"].includes(status))return supportJson(auth.origin,{error:"invalid_status"},400);
await env.TC.prepare("UPDATE support_tickets SET status=?,updated_at=? WHERE id=? AND assigned_admin_id=?").bind(status,new Date().toISOString(),ticketId,auth.account.id).run();
return supportJson(auth.origin,{success:true,status});
}
if(url.pathname==="/api/support/tickets/reply"){
const message=typeof b.message==="string"?b.message.trim():"";
if(!message||message.length>20000)return supportJson(auth.origin,{error:"invalid_reply",message:"Enter a reply of up to 20,000 characters."},400);
if(!env.IONOS_SMTP_PASSWORD)return supportJson(auth.origin,{error:"mailbox_not_configured",message:"The support mailbox password has not been configured on the server."},503);
const latest=await env.TC.prepare("SELECT email_message_id FROM support_ticket_messages WHERE ticket_id=? AND direction='inbound' ORDER BY id DESC LIMIT 1").bind(ticketId).first();
const original={message_id:latest?.email_message_id||"",in_reply_to:""};
const subject="["+ticket.ticket_number+"] Re: "+ticket.subject;
const outgoing=message+"\n\nBest, TC";
await sendMailboxReply(SUPPORT_TICKET_MAILBOX,env.IONOS_SMTP_PASSWORD,ticket.sender_email,subject,outgoing,original,"Theegget Creations Support",env);
const now=new Date().toISOString();
await env.TC.prepare("INSERT INTO support_ticket_messages(ticket_id,direction,sender_email,sender_name,body,created_at) VALUES(?,'outbound',?,?,?,?)").bind(ticketId,SUPPORT_TICKET_MAILBOX,"Theegget Creations Support",outgoing,now).run();
await env.TC.prepare("UPDATE support_tickets SET status='Waiting for User',updated_at=?,last_message_at=? WHERE id=? AND assigned_admin_id=?").bind(now,now,ticketId,auth.account.id).run();
return supportJson(auth.origin,{success:true,message:"Reply sent."});
}
return supportJson(auth.origin,{error:"not_found"},404);
}catch(e){
console.error("Support ticket request failed:",String(e?.message||e));
return supportJson(auth.origin,{error:"ticket_operation_failed",message:"The ticket operation could not be completed. Try again."},503);
}
}

if(url.pathname.startsWith("/api/support/mailbox/")){
const origin=request.headers.get("origin")||"";
if(request.method==="OPTIONS")return origin==="https://admin.theegget.com"?new Response(null,{status:204,headers:{"access-control-allow-origin":origin,"access-control-allow-methods":"POST, OPTIONS","access-control-allow-headers":"authorization, content-type","access-control-max-age":"86400","vary":"Origin"}}):json({error:"origin_not_allowed"},403);
if(request.method!=="POST")return json({error:"method_not_allowed"},405);
const auth=await authorizeSupportMailbox(request,env);if(auth.error)return auth.error;
const b=await body(request),email=mailboxAddress(b?.email),password=typeof b?.password==="string"?b.password:"";
if(!email)return supportJson(auth.origin,{error:"tc_email_required",message:"Use a valid @theegget.com mailbox address."},400);
if(!password||password.length>1024||/[\r\n\0]/.test(password))return supportJson(auth.origin,{error:"missing_credentials",message:"Enter a valid mailbox password."},400);
try{
if(url.pathname==="/api/support/mailbox/login"){
const imap=await openImap(email,password,env);await imap.close();
return supportJson(auth.origin,{success:true,email,message:"Mailbox connected."});
}
if(url.pathname==="/api/support/mailbox/inbox"){
const result=await mailboxInbox(email,password,env);return supportJson(auth.origin,result);
}
if(url.pathname==="/api/support/mailbox/message"){
const uid=Number(b?.uid);if(!Number.isSafeInteger(uid)||uid<1)return supportJson(auth.origin,{error:"invalid_message"},400);
const result=await mailboxMessage(email,password,uid,env);return supportJson(auth.origin,result);
}
if(url.pathname==="/api/support/mailbox/reply"){
const uid=Number(b?.uid),reply=typeof b?.message==="string"?b.message.trim():"";
if(!Number.isSafeInteger(uid)||uid<1||!reply||reply.length>20000)return supportJson(auth.origin,{error:"invalid_reply",message:"Enter a reply of up to 20,000 characters."},400);
const original=await mailboxMessage(email,password,uid,env);
const match=original.from.match(/<([^<>]+)>/),recipient=(match?.[1]||original.from).trim();
if(!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(recipient)||recipient.toLowerCase()===email)return supportJson(auth.origin,{error:"invalid_recipient",message:"The original sender address could not be verified."},400);
const subject=/^re:/i.test(original.subject)?original.subject:"Re: "+original.subject;
const senderName=String(auth.account.username||"Support")+" From TC";
await sendMailboxReply(email,password,recipient,subject,reply,original,senderName,env);
return supportJson(auth.origin,{success:true,message:"Reply sent to the original sender."});
}
return supportJson(auth.origin,{error:"not_found"},404);
}catch(e){
const message=String(e?.message||"");
const status=/incorrect|authentication|login/i.test(message)?401:503;
console.error("Support mailbox request failed:",message);
return supportJson(auth.origin,{error:status===401?"invalid_credentials":"mailbox_unavailable",message:status===401?"The TC mailbox address or password is incorrect.":"The mailbox could not be reached or processed. Try again later."},status);
}
}
if(url.pathname.startsWith("/api/"))return json({error:"not_found"},404);return env.ASSETS.fetch(new Request(url,request))}};
