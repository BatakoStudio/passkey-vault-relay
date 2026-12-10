import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { fileURLToPath } from "node:url";
import { test } from "node:test";
import { build } from "esbuild";
import { exportJWK,generateKeyPair,SignJWT } from "jose";
import { Miniflare,convertV4MiniflareOptions } from "miniflare";
import { createVaultVersion,encryptVaultRecord,seal } from "../packages/passkey-vault-sdk/src/index.mjs";

const root=fileURLToPath(new URL("..",import.meta.url));
async function compile(contents){
  const output=await build({stdin:{contents,resolveDir:root},write:false,bundle:true,format:"esm",platform:"browser"});
  return output.outputFiles[0].text;
}
test("separate App and Relay Workers share only signed identity through a binding",async t=>{
  const origin="https://app.example.invalid",issuer="https://relay-fixture.cloudflareaccess.com",aud="0".repeat(64);
  const signing=await generateKeyPair("RS256");
  const jwk=await exportJWK(signing.publicKey);
  const [relay,app]=await Promise.all([
    compile(`import {createWorker} from "./src/worker.mjs";import {createLocalJWKSet} from "jose";
      export default createWorker({resolveKeys:createLocalJWKSet({keys:[${JSON.stringify({...jwk,alg:"RS256",kid:"fixture"})}]})});`),
    compile('import {createHardwareApp} from "./scripts/fixtures/hardware-app.mjs"; export default createHardwareApp();')
  ]);
  const mf=new Miniflare(convertV4MiniflareOptions({workers:[
    {name:"app",modules:true,script:app,compatibilityDate:"2026-12-09",bindings:{APP_ORIGIN:origin},
      serviceBindings:{RELAY:"relay"},d1Databases:["APP_DB"]},
    {name:"relay",modules:true,script:relay,compatibilityDate:"2026-12-09",bindings:{RELAY_ACCESS_ORIGIN:origin,
      ACCESS_TEAM_ORIGIN:issuer,ACCESS_AUDIENCE:aud,RELAY_APPROVER_SUBJECTS:"manager-a",RELAY_AUTH_MODE:"access"},
      d1Databases:["RELAY_DB"]},
  ]}));
  t.after(()=>mf.dispose());
  const relayDb=await mf.getD1Database("RELAY_DB","relay"), appDb=await mf.getD1Database("APP_DB","app");
  for(const path of ["0001_relay","0002_server_key","0003_revocation","0004_identity","0005_expired_grants"]){
    const sql=await readFile(new URL("../migrations/"+path+".sql",import.meta.url),"utf8");
    for(const s of sql.trim().split(/;\n\s*(?=CREATE|ALTER)/))await relayDb.prepare(s).run();
  }
  await appDb.prepare(await readFile(new URL("./fixtures/hardware-app.sql",import.meta.url),"utf8")).run();
  const signed=async (sub,audience=aud)=>new SignJWT({type:"app",email:"fixture@example.invalid"})
    .setProtectedHeader({alg:"RS256",kid:"fixture"}).setSubject(sub).setIssuer(issuer).setAudience(audience)
    .setIssuedAt().setExpirationTime("5m").sign(signing.privateKey);
  const [a,b,c,bad]=await Promise.all([signed("manager-a"),signed("manager-b"),signed("manager-c"),signed("manager-a","wrong")]);
  const send=async(path,{jwt,body,requestOrigin=origin,host=origin}={})=>{
    const headers={"X-App-User":"manager-a"};
    if(jwt)headers["Cf-Access-Jwt-Assertion"]=jwt;
    if(body!==undefined){headers["Content-Type"]="application/json";if(requestOrigin)headers.Origin=requestOrigin;}
    const r=await mf.dispatchFetch(host+path,{headers,method:body===undefined?"GET":"POST",body:body===undefined?undefined:JSON.stringify(body)});
    return [r.status,await r.json()];
  };
  const relayPath="/api/relay/";
  assert.equal((await send(relayPath+"me"))[0],401);
  assert.equal((await send(relayPath+"me",{jwt:bad}))[0],401);
  assert.deepEqual(await send(relayPath+"me",{jwt:b}),[200,{subject:"manager-b",canApprove:false}]);
  const invite={mode:"device",recipientSubject:"manager-b"};
  assert.equal((await send(relayPath+"new",{jwt:a,body:invite,requestOrigin:"https://elsewhere.invalid"}))[0],403);
  const [made,{id}]=await send(relayPath+"new",{jwt:a,body:invite});
  assert.equal(made,201);
  const path="/__relay-hardware-check/records/"+id;
  const key=await createVaultVersion(), transit=await createVaultVersion();
  const record=await encryptVaultRecord(key,"fake:1","synthetic IP");
  const fixture={recipient:"manager-b",publicKey:key.publicKey,record,privateKey:[255]};
  assert.equal((await send(path,{jwt:b,body:fixture}))[0],403);
  assert.equal((await send(path,{jwt:a,body:fixture}))[0],201);
  assert.equal((await send(path,{jwt:a,body:fixture}))[0],409);
  assert.equal((await send(path,{jwt:c}))[0],404);
  assert.deepEqual(await send(path,{jwt:b}),[200,{id,publicKey:key.publicKey,record}]);
  const relayRoute=n=>relayPath+id+"/"+n;
  assert.equal((await send(relayRoute("apply"),{jwt:b,body:{publicKey:transit.publicKey}}))[0],201);
  const approval=await seal(transit.publicKey,"grant:"+id,JSON.stringify(key.privateKey));
  assert.equal((await send(relayRoute("approve"),{jwt:a,body:{approval}}))[0],200);
  assert.deepEqual(await send(relayRoute("collect"),{jwt:b}),[200,{approval,record:null}]);
  assert.equal(await relayDb.prepare("SELECT record FROM handoff WHERE id=?").bind(id).first("record"),null);
  assert.equal((await send(relayRoute("revoke"),{jwt:a,body:{}}))[0],200);
  assert.equal((await send(relayRoute("collect"),{jwt:b}))[0],403);
  assert.equal((await send(path,{jwt:b}))[0],200,"App and Relay data remain separate");
});
