import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { test } from "node:test";
import { createLocalJWKSet, exportJWK, generateKeyPair, SignJWT } from "jose";
import { Miniflare, convertV4MiniflareOptions } from "miniflare";
import { createWorker } from "../src/worker.mjs";

test("signed identities and the intended receiver are required for all access-preview relay steps", async t => {
  const origin = "https://relay.example.invalid";
  const issuer = "https://sample-tester.cloudflareaccess.com", audience = "a".repeat(64);
  const approver = "manager-a", receiver = "manager-b", unrelated = "manager-c", nonOwner = "manager-d";
  const pair = await generateKeyPair("RS256"), wrongKey = await generateKeyPair("RS256");
  const jwk = await exportJWK(pair.publicKey);
  const jwks = createLocalJWKSet({keys:[{ ...jwk,kid:"test",alg:"RS256" }]});
  const jwt = (sub, { aud=audience, exp="5m", key=pair.privateKey, iss=issuer } = {}) =>
    new SignJWT({ type:"app",email:"fixture@example.invalid" }).setProtectedHeader({alg:"RS256",kid:"test"})
      .setSubject(sub).setIssuer(iss).setAudience(aud).setIssuedAt().setExpirationTime(exp).sign(key);
  const mf = new Miniflare(convertV4MiniflareOptions({
    modules:true,script:"export default { fetch() { return new Response('test') } }",
    compatibilityDate:"2026-12-09",d1Databases:["RELAY_DB"],
  }));
  t.after(()=>mf.dispose());
  const db = await mf.getD1Database("RELAY_DB");
  for (const name of ["0001_relay","0002_server_key","0003_revocation","0004_identity"]) {
    const sql=await readFile(new URL("../migrations/"+name+".sql",import.meta.url),"utf8");
    for(const statement of sql.trim().split(/;\n\s*(?=CREATE|ALTER)/)) {
      await db.prepare(statement).run();
    }
  }
  const worker = createWorker({resolveKeys:jwks});
  const base = { RELAY_DB:db, RELAY_AUTH_MODE:"access-preview", ACCESS_TEAM_ORIGIN:issuer,
    ACCESS_AUDIENCE:audience, RELAY_ACCESS_ORIGIN:origin, RELAY_APPROVER_SUBJECTS:[approver,nonOwner].join(",") };
  async function send(path,{ method="GET",token,body,requestOrigin=origin, env=base, bearer }={}) {
    const headers = new Headers();
    if(token) headers.set("Cf-Access-Jwt-Assertion",token);
    if(bearer) headers.set("Authorization","Bearer "+bearer);
    if(requestOrigin) headers.set("Origin",requestOrigin);
    if(body!==undefined) headers.set("Content-Type","application/json");
    const response=await worker.fetch(new Request(origin+"/api/relay/"+path,
      {method,headers,body:body===undefined?undefined:JSON.stringify(body)}),env);
    return [response.status, await response.json()];
  }
  const [a,b,c,d]=await Promise.all([jwt(approver),jwt(receiver),jwt(unrelated),jwt(nonOwner)]);
  const invite={ mode:"device",recipientSubject:receiver };
  const bootstrap = { ...base, RELAY_DB:undefined, RELAY_APPROVER_SUBJECTS:undefined };
  assert.deepEqual(await send("me",{token:a,env:bootstrap}),[200,{subject:approver,canApprove:false}]);
  assert.equal((await send("me",{env:bootstrap}))[0],401);
  assert.equal((await send("new",{method:"POST",token:a,body:invite,env:bootstrap}))[0],403);
  assert.equal((await send("server/read-options",{method:"POST",token:a,env:bootstrap}))[0],403);
  assert.equal((await send("me",{token:a,env:{...bootstrap,RELAY_APPROVER_SUBJECTS:"manager-a,"}}))[0],500);
  assert.deepEqual(await send("me",{token:b}),[200,{subject:receiver,canApprove:false}]);
  assert.deepEqual(await send("me",{token:a}),[200,{subject:approver,canApprove:true}]);
  assert.equal((await send("me"))[0],401);
  for (const invalid of [undefined, await jwt(approver,{key:wrongKey.privateKey}), await jwt(approver,{aud:"b".repeat(64)}),
    await jwt(approver,{iss:"https://other.cloudflareaccess.com"}),await jwt(approver,{ exp:Math.floor(Date.now()/1000)-60 })]) {
    assert.equal((await send("new",{method:"POST",token:invalid,body:invite}))[0],401);
  }
  assert.equal((await send("new",{method:"POST",token:a,body:invite,requestOrigin:"https://elsewhere.invalid"}))[0],403);
  assert.equal((await send("new",{method:"POST",token:a,body:invite,requestOrigin:null}))[0],403);
  assert.equal((await send("new",{method:"POST",token:a,body:invite,env:{...base,LOCAL_RELAY:"1"}}))[0],404);
  assert.equal((await send("new",{method:"POST",token:b,body:invite}))[0],403);
  const [created, info]=await send("new",{method:"POST",token:a,body:invite});
  assert.equal(created,201);
  assert.equal(info.owner,undefined,"Preview never issues a bearer token");
  const path=action=>info.id+"/"+action;
  assert.equal((await send(path("mode"),{token:c}))[0],403);
  assert.equal((await send(path("registration-options"),{method:"POST",token:c}))[0],403);
  assert.equal((await send(path("mode"),{token:b}))[0],200);
  const keys=await crypto.subtle.generateKey({name:"RSA-OAEP",hash:"SHA-256",modulusLength:3072,
    publicExponent:new Uint8Array([1,0,1])},true,["encrypt","decrypt"]);
  const publicKey=Array.from(new Uint8Array(await crypto.subtle.exportKey("spki",keys.publicKey)));
  assert.equal((await send(path("apply"),{method:"POST",token:c,body:{publicKey}}))[0],403);
  assert.deepEqual(await send(path("apply"),{method:"POST",token:b,body:{publicKey}}),[201,{state:"requested"}]);
  const blob={iv:Array(12).fill(1),key:Array(384).fill(2),contents:Array(16).fill(3)};
  const body={approval:blob,record:blob};
  assert.equal((await send(path("approve"),{method:"POST",token:d,body}))[0],403,"another approver cannot take over");
  assert.equal((await send(path("approve"),{method:"POST",token:a,body}))[0],200);
  assert.equal((await send(path("collect"),{token:c}))[0],403);
  assert.equal((await send(path("collect"),{token:b}))[0],200);
  assert.equal((await send(path("receipt"),{method:"POST",token:b}))[0],200);
  assert.equal((await send(path("record"),{token:b}))[0],200);
  assert.equal((await send(path("revoke"),{method:"POST",token:a}))[0],200);
  assert.equal((await send(path("record"),{token:b}))[0],403);
  const [,history]=await send(path("history"),{token:a});
  assert.deepEqual(history.map(e=>[e.actor,e.recipient,e.action]),[
    [approver,receiver,"approved"],[receiver,receiver,"received"],[approver,receiver,"revoked"]
  ]);
  const [localStatus, local]=await send("new",{method:"POST",env:{RELAY_DB:db,LOCAL_RELAY:"1"}});
  assert.equal(localStatus,201);
  assert.equal((await send(local.id+"/history",{token:a,bearer:local.owner}))[0],403);
  assert.equal((await send(path("history"),{env:{RELAY_DB:db,LOCAL_RELAY:"1"},bearer:local.owner}))[0],403);
  const [started, challenge]=await send("server/read-options",{method:"POST",token:b});
  assert.equal(started,200);
  assert.equal((await send("server/read",{method:"POST",token:c,body:{challengeId:challenge.challengeId}}))[0],403);
  const saved=await db.prepare("SELECT handoff_id FROM passkey_challenge WHERE id=?").bind(challenge.challengeId).first();
  assert.equal(saved.handoff_id,receiver,"B's verification challenge must not be consumed by C");
});
