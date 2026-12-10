// Synthetic test fixture only. Not a production app and not included in the Relay bundle.
const base="/__relay-hardware-check/";
const ttl = 3600;
const hex = v => typeof v === "string" && /^[a-f0-9]{64}$/.test(v);
const subject = v => typeof v === "string" && /^[A-Za-z0-9_-]{1,128}$/.test(v);
const bytes = (v,min,max=min) => Array.isArray(v) && v.length>=min && v.length<=max &&
  v.every(n=>Number.isInteger(n) && n>=0 && n<=255);
const json = (value,status=200) => Response.json(value,{status,headers:{"cache-control":"no-store","x-content-type-options":"nosniff"}});
const notFound = () => json({error:"not found"},404);
const pick = (o,fields) => Object.fromEntries(fields.map(k=>[k,o[k]]));
async function boundedJson(req){
  if(req.headers.get("content-type")?.split(";")[0]!=="application/json"||!req.body) throw Error();
  const reader=req.body.getReader(), decoder=new TextDecoder("utf-8",{fatal:true});
  let size=0,text="";
  try {
    for(;;){
      const {done,value}=await reader.read();
      if(done)break;
      if((size+=value.byteLength)>16384){await reader.cancel();throw Error();}
      text+=decoder.decode(value,{stream:true});
    }
    return JSON.parse(text+decoder.decode());
  } finally {reader.releaseLock();}
}
export function createHardwareApp(assets = new Map()){
  return {async fetch(req,env){
    const url=new URL(req.url);
    if(url.origin!==env.APP_ORIGIN||!env.RELAY) return notFound();
    if(url.pathname.startsWith("/api/relay/")) return env.RELAY.fetch(req);
    const match=/^\/__relay-hardware-check\/records\/([a-f0-9]{64})$/.exec(url.pathname);
    if(!match&&!assets.has(url.pathname)) return notFound();
    const header=req.headers.get("Cf-Access-Jwt-Assertion");
    const me=await env.RELAY.fetch(new Request(new URL("/api/relay/me",url),{
      headers: header ? {"Cf-Access-Jwt-Assertion":header} : {}
    }));
    if(!me.ok)return json({error:"authentication required"},me.status);
    const actor=await me.json();
    if(!subject(actor?.subject))return json({error:"authentication required"},401);
    if(match){
      const db=env.APP_DB, id=match[1], now=Math.floor(Date.now()/1000);
      if(req.method==="POST"){
        if(req.headers.get("origin")!==url.origin||!actor.canApprove)return json({error:"not authorized"},403);
        let data;
        try{data=await boundedJson(req);}catch{return json({error:"invalid input"},400);}
        const {recipient,publicKey,record}=data??{};
        const box=record?.sealed;
        if(!subject(recipient)||recipient===actor.subject||!bytes(publicKey,422,550)||record?.version!==1||
          !hex(record.keyId)||!bytes(box?.iv,12)||!bytes(box?.key,384)||!bytes(box?.contents,16,1024)){
          return json({error:"invalid synthetic record"},400);
        }
        const payload=JSON.stringify({id,publicKey,record:{version:1,keyId:record.keyId,sealed:pick(box,["iv","key","contents"])}});
        const results=await db.batch([
          db.prepare("DELETE FROM app_fixture WHERE expires<=?").bind(now),
          db.prepare("INSERT OR IGNORE INTO app_fixture (id,owner,recipient,payload,expires) VALUES (?,?,?,?,?)")
            .bind(id,actor.subject,recipient,payload,now+ttl)
        ]);
        return results[1].meta.changes===1?json({id},201):json({error:"already exists"},409);
      }
      if(req.method==="GET"){
        const entry=await db.prepare("SELECT payload FROM app_fixture WHERE id=? AND expires>? AND (owner=? OR recipient=?)")
          .bind(id,now,actor.subject,actor.subject).first();
        return entry?json(JSON.parse(entry.payload)):notFound();
      }
      return new Response(null,{status:405,headers:{allow:"GET, POST","cache-control":"no-store"}});
    }
    if(!["GET","HEAD"].includes(req.method))return new Response(null,{status:405,headers:{allow:"GET, HEAD"}});
    const [mime,body]=assets.get(url.pathname);
    return new Response(req.method==="HEAD"?null:body,{headers:{
      "content-type":mime,"cache-control":"no-store","x-content-type-options":"nosniff","referrer-policy":"no-referrer",
      "content-security-policy":"default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'"}});
  },async scheduled(_,env){
    await env.APP_DB.prepare("DELETE FROM app_fixture WHERE expires<=?").bind(Math.floor(Date.now()/1000)).run();
  }};
}
export const hardwareAppRoute=base;
