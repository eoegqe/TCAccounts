import { ACCOUNTS, API, MCP, READ_GRANTS, resourceHash } from "../worker/oauth-resources.js";

const editable = {display_name: 80, bio: 500, avatar_url: 2048, banner_url: 2048};
const supported = [...new Set([...Object.values(READ_GRANTS).flat(), "profile.write"])];
const supportedVersions = ["2025-11-25", "2025-06-18", "2025-03-26"];
const allowedOrigins = new Set([API, ACCOUNTS, "https://chatgpt.com", "https://platform.openai.com", "https://dev.theegget.com"]);
const emptySchema = {type: "object", properties: {}, additionalProperties: false};
const profileSchema = {type:"object", minProperties:1, additionalProperties:false, properties:
  Object.fromEntries(Object.entries(editable).map(([key, maxLength])=>[key, {type:"string",maxLength}]))};

const definitions = [
  ["get_my_permissions","View my permissions","List the permissions this TC connection currently has.",emptySchema,true,[]],
  ["get_my_account","Read my TC account","Read your own TC account fields covered by your permission grant.",emptySchema,true,[]],
  ["update_my_profile","Edit my TC profile","Set only the supplied display name, biography, avatar URL or banner URL on your own TC account. An empty string clears a field.",profileSchema,false,["profile.write"]]
].map(([name,title,description,inputSchema,readOnlyHint,scopes])=>({
  name,title,description,inputSchema,
  annotations:{readOnlyHint,destructiveHint:!readOnlyHint,idempotentHint:true,openWorldHint:false},
  securitySchemes:[{type:"oauth2",scopes}],
  _meta:{securitySchemes:[{type:"oauth2",scopes}]}
}));

function json(body, status=200, extra={}) {
  return Response.json(body,{status,headers:{"Cache-Control":"no-store","X-Content-Type-Options":"nosniff",...extra}});
}
function rpc(id,result){return json({jsonrpc:"2.0",id,result});}
function rpcError(id,code,message,status=200){return json({jsonrpc:"2.0",id,error:{code,message}},status);}
function fail(status,error){return json({error},status);}
function challenge(resource, tokenPresented, scope) {
  const meta=API+"/.well-known/oauth-protected-resource"+(resource===MCP?"/mcp":"");
  let header='Bearer resource_metadata="'+meta+'"';
  if(scope)header+=', error="insufficient_scope", scope="'+scope+'"';
  else if(tokenPresented)header+=', error="invalid_token"';
  return json({error:scope?"insufficient_scope":tokenPresented?"invalid_token":"authentication_required"},scope?403:401,{"WWW-Authenticate":header});
}

async function readBody(req) {
  if(!/^application\/json(?:\s*;|$)/i.test(req.headers.get("content-type")||"")) throw fail(415,"expected_application_json");
  const reader=req.body?.getReader();
  if(!reader)throw fail(400,"invalid_json");
  const decoder=new TextDecoder("utf-8",{fatal:true});
  let size=0, text="";
  try {
    while(true) {
      const {done,value}=await reader.read();
      if(done)break;
      size+=value.length;
      if(size>32768){await reader.cancel();throw fail(413,"request_too_large");}
      text+=decoder.decode(value,{stream:true});
    }
    return JSON.parse(text+decoder.decode());
  }catch(e){if(e instanceof Response)throw e;throw fail(400,"invalid_json");}
}
function record(x){return x!==null && typeof x==="object" && !Array.isArray(x);}

const activeGrant = ` FROM oauth_tokens t JOIN oauth_clients c ON c.client_id=t.client_id
  JOIN users u ON u.id=t.user_id
  LEFT JOIN oauth_client_metadata m ON m.client_id=t.client_id
  LEFT JOIN oauth_connection_levels l ON l.client_id=t.client_id AND l.user_id=t.user_id
  WHERE t.token_hash=? AND t.revoked_at IS NULL
  AND t.expires_at>? AND u.status='active' AND u.role<>0`;
async function authorize(req, db, resource) {
  const auth=req.headers.get("Authorization");
  const token=/^Bearer ([A-Za-z0-9_-]{43})$/i.exec(auth||"")?.[1];
  if(!token)throw challenge(resource,!!auth);
  const key=await resourceHash("token",resource,token);
  const row=await db.prepare(`SELECT t.scope,c.scopes_json,COALESCE(m.app_type,\'application\') AS app_type,COALESCE(l.access_level,\'full\') AS access_level,u.id AS account_id,u.username,u.display_name,
    u.bio,u.avatar_url,u.banner_url,u.email,u.created_at,u.status,u.verified,u.locale,
    u.preferences_json AS preferences`+activeGrant).bind(key,new Date().toISOString()).first();
  if(!row)throw challenge(resource,true);
  const configured=JSON.parse(row.scopes_json);
  let scopes=row.scope.split(" ").filter(s=>supported.includes(s)&&configured.includes(s));
  if(row.app_type==="plugin"){
    if(row.access_level==="none")scopes=[];
    else if(row.access_level==="read")scopes=scopes.filter(s=>!s.endsWith(".write"));
    else if(row.access_level==="write")scopes=scopes.filter(s=>s!=="account.preferences.write");
  }
  if(!scopes.length)throw challenge(resource,true);
  return {key,row,scopes};
}
function visibleFields(scopes) {
  return Object.keys(READ_GRANTS).filter(field=>READ_GRANTS[field].some(scope=>scopes.includes(scope)));
}
function profile({scopes,row}) {
  const data={};
  for(const field of visibleFields(scopes)){
    if(field==="account_id")data[field]=String(row[field]);
    else if(field==="verified")data[field]=Boolean(row[field]);
    else if(field==="preferences")data[field]=JSON.parse(row[field]||"{}");
    else data[field]=row[field]??"";
  }
  return data;
}
function validatePatch(args){
  if(!record(args)||!Object.keys(args).length)throw fail(400,"provide_profile_fields");
  const result={};
  for(const [field,input] of Object.entries(args)){
    if(!Object.hasOwn(editable,field)||typeof input!=="string"||input.length>editable[field])throw fail(400,"invalid_profile_field");
    const value=input.trim();
    if(value&&(field==="avatar_url"||field==="banner_url")){
      let url;
      try{url=new URL(value);}catch{throw fail(400,"invalid_image_url");}
      if(url.protocol!=="https:"||url.username||url.password)throw fail(400,"invalid_image_url");
    }
    result[field]=value;
  }
  return result;
}
async function operate(name,args,grant,db,resource){
  if(name==="update_my_profile"){
    if(!grant.scopes.includes("profile.write"))throw challenge(resource,true,"profile.write");
    const patch=validatePatch(args),fields=Object.keys(patch),now=new Date().toISOString();
    const where=activeGrant+` AND instr(' '||t.scope||' ',' profile.write ')>0
      AND EXISTS(SELECT 1 FROM json_each(c.scopes_json) WHERE value='profile.write')
      AND (COALESCE(m.app_type,'application')<>'plugin' OR COALESCE(l.access_level,'full') IN ('write','full'))`;
    const changes=await db.prepare("UPDATE users SET "+fields.map(f=>f+"=?").join(",")+
      ",updated_at=? WHERE id=(SELECT u.id"+where+")").bind(...Object.values(patch),now,grant.key,now).run();
    if(changes.meta.changes!==1)throw challenge(resource,true);
    return {updated_fields:fields};
  }
  if(!record(args)||Object.keys(args).length)throw fail(400,"unexpected_arguments");
  if(name==="get_my_permissions")return {scopes:grant.scopes,readable_fields:visibleFields(grant.scopes),editable_fields:grant.scopes.includes("profile.write")?Object.keys(editable):[]};
  return profile(grant);
}
async function mcp(req,db){
  if(req.method!=="POST")return json({error:"method_not_allowed"},405,{Allow:"POST, OPTIONS"});
  const version=req.headers.get("MCP-Protocol-Version");
  if(version&&!supportedVersions.includes(version))return fail(400,"unsupported_protocol_version");
  const msg=await readBody(req);
  if(!record(msg)||msg.jsonrpc!=="2.0"||typeof msg.method!=="string")return rpcError(null,-32600,"Invalid Request",400);
  if(!Object.hasOwn(msg,"id"))return msg.method.startsWith("notifications/")?new Response(null,{status:202}):rpcError(null,-32600,"Expected request ID",400);
  const {id,method,params}=msg;
  if(typeof id!=="string"&&!Number.isSafeInteger(id))return rpcError(null,-32600,"Invalid ID",400);
  if(method==="initialize")return rpc(id,{protocolVersion:supportedVersions.includes(params?.protocolVersion)?params.protocolVersion:supportedVersions[0],
    capabilities:{tools:{listChanged:false}},serverInfo:{name:"theegget-creations",version:"1.0.0"}});
  if(method==="ping")return rpc(id,{});
  if(method==="tools/list")return rpc(id,{tools:definitions});
  if(method!=="tools/call")return rpcError(id,-32601,"Method not found");
  if(!definitions.some(t=>t.name===params?.name))return rpcError(id,-32602,"Unknown tool");
  const grant=await authorize(req,db,MCP);
  try {
    const result=await operate(params.name,params.arguments??{},grant,db,MCP);
    return rpc(id,{content:[{type:"text",text:JSON.stringify(result)}],structuredContent:result});
  }catch(e){
    if(e instanceof Response && e.status===400)return rpcError(id,-32602,(await e.json()).error);
    throw e;
  }
}
async function handle(req,env) {
  const url=new URL(req.url), path=url.pathname;
  if(url.origin!==API)return fail(404,"not_found");
  const origin=req.headers.get("Origin");
  if(origin&&!allowedOrigins.has(origin))return fail(403,"origin_not_allowed");
  if(req.method==="OPTIONS")return new Response(null,{status:204});
  if(path==="/.well-known/oauth-protected-resource"||path==="/.well-known/oauth-protected-resource/mcp"){
    if(req.method!=="GET")return fail(405,"method_not_allowed");
    const resource=path.endsWith("/mcp")?MCP:API;
    return json({resource,authorization_servers:[ACCOUNTS],scopes_supported:supported,bearer_methods_supported:["header"],resource_name:"Theegget Creations™ account API"});
  }
  if(path==="/mcp")return mcp(req,env.TC);
  if(path!=="/v1/me"&&path!=="/v1/me/permissions")return fail(404,"not_found");
  const write=req.method==="PATCH"&&path==="/v1/me";
  if(req.method!=="GET"&&!write)return json({error:"method_not_allowed"},405,{Allow:path==="/v1/me"?"GET, PATCH, OPTIONS":"GET, OPTIONS"});
  const grant=await authorize(req,env.TC,API);
  return json(await operate(write?"update_my_profile":path.endsWith("/permissions")?"get_my_permissions":"get_my_account",
    write?await readBody(req):{},grant,env.TC,API));
}

export default {async fetch(req,env) {
  let res;
  try{res=await handle(req,env);}catch(e){res=e instanceof Response?e:fail(503,"service_unavailable");}
  const origin=req.headers.get("Origin");
  if(origin&&allowedOrigins.has(origin)){
    res.headers.set("Access-Control-Allow-Origin",origin);
    res.headers.set("Access-Control-Allow-Headers","Authorization, Content-Type, MCP-Protocol-Version, Accept");
    res.headers.set("Access-Control-Allow-Methods","GET, POST, PATCH, OPTIONS");
    res.headers.set("Access-Control-Expose-Headers","WWW-Authenticate");
    res.headers.set("Vary","Origin");
  }
  return res;
}};
