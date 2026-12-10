import assert from "node:assert/strict";
import { createHash, generateKeyPairSync, randomBytes, sign } from "node:crypto";
import { isoCBOR } from "@simplewebauthn/server/helpers";
import { readFile } from "node:fs/promises";
import { test } from "node:test";
import { createLocalJWKSet, exportJWK, generateKeyPair, SignJWT } from "jose";
import { Miniflare, convertV4MiniflareOptions } from "miniflare";
import { createWorker } from "../src/worker.mjs";

import {
  createVaultVersion, prepareVaultRotation, encryptVaultRecord, decryptVaultRecord,
  createRecoveryBackup, restoreRecoveryBackup, newRecoveryKey, newVault, grant, unlock, seal, read,
} from "../packages/passkey-vault-sdk/src/index.mjs";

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
  for (const name of ["0001_relay","0002_server_key","0003_revocation","0004_identity","0005_expired_grants"]) {
    const sql=await readFile(new URL("../migrations/"+name+".sql",import.meta.url),"utf8");
    for(const statement of sql.trim().split(/;\n\s*(?=CREATE|ALTER)/)) {
      await db.prepare(statement).run();
    }
  }
  const worker = createWorker({resolveKeys:jwks});
  const base = { RELAY_DB:db, RELAY_AUTH_MODE:"access", ACCESS_TEAM_ORIGIN:issuer,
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
  assert.deepEqual(await send("me",{token:a,env:{...base,RELAY_AUTH_MODE:"access-preview"}}),
    [200,{subject:approver,canApprove:true}]);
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
  const [serverCreated, serverInvite] = await send("new",{
    method:"POST",token:a,body:{mode:"server",recipientSubject:receiver}
  });
  assert.equal(serverCreated,201);
  const pathServer = action => serverInvite.id + "/" + action;
  assert.equal((await send(pathServer("registration-options"),{method:"POST",token:c}))[0],403);
  const [optionsStatus, registration] = await send(pathServer("registration-options"),{method:"POST",token:b});
  assert.equal(optionsStatus,200);

  // A disposable software authenticator, with a real signature verified by the Worker.
  const passkey = generateKeyPairSync("ec",{namedCurve:"prime256v1"});
  const jwkPasskey = passkey.publicKey.export({format:"jwk"});
  const fromURL = value => Buffer.from(value,"base64url");
  const toURL = value => Buffer.from(value).toString("base64url");
  const hash = value => createHash("sha256").update(value).digest();
  const idPasskey = randomBytes(32);
  const credentialId = toURL(idPasskey);
  const clientData = (type, challenge) => Buffer.from(JSON.stringify({type,challenge,origin,crossOrigin:false}));
  const flags = (value, counter) => {
    const bytes = Buffer.alloc(5);
    bytes[0] = value;
    bytes.writeUInt32BE(counter,1);
    return bytes;
  };
  const rpHash = hash(new URL(origin).hostname);
  const coseKey = isoCBOR.encode(new Map([[1,2],[3,-7],[-1,1],[-2,fromURL(jwkPasskey.x)],[-3,fromURL(jwkPasskey.y)]]));
  const attestedData = Buffer.concat([rpHash,flags(0x45,0),Buffer.alloc(16),Buffer.from([0,32]),idPasskey,coseKey]);
  const attestation = isoCBOR.encode(new Map([["fmt","none"],["attStmt",new Map()],["authData",attestedData]]));
  const registeredPasskey = {id:credentialId,rawId:credentialId,type:"public-key",clientExtensionResults:{},
    response:{clientDataJSON:toURL(clientData("webauthn.create",registration.options.challenge)),attestationObject:toURL(attestation)}};
  const transitBox = {salt:Array(32).fill(7),iv:Array(12).fill(8),blob:Array(48).fill(9)};
  const application = {publicKey:Array.from(new Uint8Array(await crypto.subtle.exportKey("spki",keys.publicKey))),
    server:{challengeId:registration.challengeId,registration:registeredPasskey,prfSalt:Array(32).fill(6),transitBox}};
  assert.equal((await send(pathServer("apply"),{method:"POST",token:b,body:application}))[0],201);
  const nextRecord = {...blob,iv:Array(12).fill(12)};
  assert.equal((await send(pathServer("approve"),{method:"POST",token:a,body:{...body,nextRecord:{}}}))[0],400);
  assert.equal((await send(pathServer("approve"),{method:"POST",token:a,body:{...body,nextRecord}}))[0],200);
  assert.deepEqual(await send(pathServer("collect"),{token:b}),[200,body]);
  assert.equal((await send(pathServer("record")+"?page=2",{token:b}))[0],403);
  assert.equal((await send(pathServer("receipt"),{method:"POST",token:b}))[0],200);
  const storedHandoff = await db.prepare("SELECT approval,request FROM handoff WHERE id=?").bind(serverInvite.id).first();
  assert.deepEqual(storedHandoff,{approval:null,request:null},"Temporary copies are removed");
  assert.equal((await send(pathServer("collect"),{token:b}))[0],409,"No access through the temporary endpoint after receipt");
  assert.deepEqual(await send(pathServer("record")+"?page=1",{token:b}),[200,{record:blob}]);
  assert.deepEqual(await send(pathServer("record")+"?page=2",{token:b}),[200,{record:nextRecord}]);
  assert.equal((await send(pathServer("record")+"?page=2",{token:c}))[0],403);
  assert.equal((await send(pathServer("record")+"?page=3",{token:b}))[0],404);

  const assertionFor = (options,counter) => {
    const client = clientData("webauthn.get",options.challenge);
    const auth = Buffer.concat([rpHash,flags(0x05,counter)]);
    const signature = sign("sha256",Buffer.concat([auth,hash(client)]),passkey.privateKey);
    return {id:credentialId,rawId:credentialId,type:"public-key",clientExtensionResults:{},
      response:{clientDataJSON:toURL(client),authenticatorData:toURL(auth),signature:toURL(signature)}};
  };
  // A distinct expired server handoff cannot leave a retained transit box.
  const expired = "e".repeat(64);
  await db.prepare("INSERT INTO handoff (id,owner_hash,expires,state,mode) VALUES (?,? ,0,'approved','server')")
    .bind(expired,"synthetic").run();
  await db.prepare("INSERT INTO server_key VALUES (?,?,?,0,?,?,?)")
    .bind(expired,"unused-credential","[]","[]","{}","{}").run();
  await worker.scheduled({},base);
  assert.equal(await db.prepare("SELECT 1 FROM server_key WHERE handoff_id=?").bind(expired).first(),null);
  assert.deepEqual(await db.prepare("SELECT state,approval,request FROM handoff WHERE id=?").bind(expired).first(),
    {state:"expired",approval:null,request:null});

  // Issue real SDK ciphertext through the Access-authorized API. App records stay outside D1.
  const oldVault = await createVaultVersion();
  const offline = newRecoveryKey();
  const backup = JSON.parse(JSON.stringify(await createRecoveryBackup(oldVault, offline)));
  const message = "架空の申込者";
  const id = "app:claim:private-name";
  const oldRecord = await encryptVaultRecord(oldVault, id, message);
  async function issue(target, session, vault) {
    const [created, keyOnly] = await send("new",{method:"POST",token:a,body:{...invite,recipientSubject:target}});
    assert.equal(created,201);
    const route = action => keyOnly.id + "/" + action;
    const transit = await newVault();
    assert.equal((await send(route("apply"),{method:"POST",token:session,body:{publicKey:transit.publicKey}}))[0],201);
    const [, pending] = await send(route("status"),{token:a});
    const approval = await seal(pending.request.publicKey,"grant:"+keyOnly.id,JSON.stringify(vault.privateKey));
    assert.equal((await send(route("approve"),{method:"POST",token:a,body:{approval,nextRecord:blob}}))[0],400);
    assert.equal((await send(route("approve"),{method:"POST",token:a,body:{approval}}))[0],200);
    assert.equal((await send(route("collect"),{token:target === receiver ? c : b}))[0],403);
    const [, collected] = await send(route("collect"),{token:session});
    assert.deepEqual(collected,{approval,record:null});
    const privateKey = JSON.parse(await read(transit.privateKey,"grant:"+keyOnly.id,collected.approval));
    // The software-authenticator PRF value stands in for a real local passkey PRF, not for Access.
    const prf = newRecoveryKey();
    const protectedKey = await grant(privateKey,prf,"standalone-test");
    assert.equal((await send(route("receipt"),{method:"POST",token:session}))[0],200);
    assert.equal((await send(route("record"),{token:session}))[0],404);
    return { route, opened:{ keyId:vault.keyId, publicKey:vault.publicKey,
      privateKey:await unlock(protectedKey,prf,"standalone-test") } };
  }
  const oldB = await issue(receiver,b,oldVault);
  assert.equal(await decryptVaultRecord(oldB.opened,id,oldRecord),message);
  assert.equal((await send(oldB.route("revoke"),{method:"POST",token:a}))[0],200);
  assert.equal((await send(oldB.route("collect"),{token:b}))[0],403);
  const restored = await restoreRecoveryBackup(backup,offline);
  const oldC = await issue(unrelated,c,restored);
  assert.equal(await decryptVaultRecord(oldC.opened,id,oldRecord),message);
  const { next } = await prepareVaultRotation(restored);
  const newRecord = await encryptVaultRecord(next,id,"更新後");
  const nextC = await issue(unrelated,c,next);
  assert.equal(await decryptVaultRecord(nextC.opened,id,newRecord),"更新後");
  await assert.rejects(decryptVaultRecord(oldB.opened,id,newRecord));
  assert.equal(await decryptVaultRecord(oldB.opened,id,oldRecord),message);

  const [, challengeB] = await send("server/read-options",{method:"POST",token:b});
  const lookup = {challengeId:challengeB.challengeId,assertion:assertionFor(challengeB.options,1)};
  const [, challengeC] = await send("server/read-options",{method:"POST",token:c});
  assert.equal((await send("server/read",{method:"POST",token:c,
    body:{challengeId:challengeC.challengeId,assertion:assertionFor(challengeC.options,1)}}))[0],403);
  const [readStatus, fromServer] = await send("server/read",{method:"POST",token:b,body:lookup});
  assert.equal(readStatus,200);
  assert.deepEqual(fromServer,{id:serverInvite.id,salt:application.server.prfSalt,transitBox,approval:blob,record:blob});
  assert.equal((await send("server/read",{method:"POST",token:b,body:lookup}))[0],403,"Challenge cannot be reused");
  assert.equal((await send(pathServer("revoke"),{method:"POST",token:a}))[0],200);
  assert.equal(await db.prepare("SELECT 1 FROM server_key WHERE handoff_id=?").bind(serverInvite.id).first(),null);
  assert.equal((await send(pathServer("record")+"?page=2",{token:b}))[0],403);
  const [, after] = await send("server/read-options",{method:"POST",token:b});
  assert.equal((await send("server/read",{method:"POST",token:b,
    body:{challengeId:after.challengeId,assertion:assertionFor(after.options,2)}}))[0],403);

  // Re-enroll with a distinct credential and store only an encrypted key (no record).
  const [, standalone] = await send("new",{method:"POST",token:a,body:{mode:"server",recipientSubject:receiver}});
  const serverRoute = name => standalone.id + "/" + name;
  const [, serverRegistration] = await send(serverRoute("registration-options"),{method:"POST",token:b});
  const standaloneId = randomBytes(32);
  const idWire = toURL(standaloneId);
  const authData = Buffer.concat([rpHash,flags(0x45,0),Buffer.alloc(16),Buffer.from([0,32]),standaloneId,coseKey]);
  const registered = { ...registeredPasskey,id:idWire,rawId:idWire,response:{
    clientDataJSON:toURL(clientData("webauthn.create",serverRegistration.options.challenge)),
    attestationObject:toURL(isoCBOR.encode(new Map([["fmt","none"],["attStmt",new Map()],["authData",authData]])))
  }};
  const secret = newRecoveryKey();
  const wrappedTransit = await grant(oldVault.privateKey,secret,"relay-server-transit");
  const standaloneApplication = {publicKey:oldVault.publicKey,server:{challengeId:serverRegistration.challengeId,
    registration:registered,prfSalt:Array(32).fill(6),transitBox:wrappedTransit}};
  assert.equal((await send(serverRoute("apply"),{method:"POST",token:b,body:standaloneApplication}))[0],201);
  const encryptedGrant = await seal(oldVault.publicKey,"grant:"+standalone.id,JSON.stringify(next.privateKey));
  assert.equal((await send(serverRoute("approve"),{method:"POST",token:a,body:{approval:encryptedGrant}}))[0],200);
  assert.deepEqual(await send(serverRoute("collect"),{token:b}),[200,{approval:encryptedGrant,record:null}]);
  assert.equal((await send(serverRoute("receipt"),{method:"POST",token:b}))[0],200);
  const readKey = async () => {
    const [, fresh] = await send("server/read-options",{method:"POST",token:b});
    const assertion = {...assertionFor(fresh.options,1),id:idWire,rawId:idWire};
    return send("server/read",{method:"POST",token:b,body:{challengeId:fresh.challengeId,assertion}});
  };
  const [keyStatus, keyOnlyRead] = await readKey();
  assert.equal(keyStatus,200);
  assert.equal(keyOnlyRead.record,null);
  const transitPriv = await unlock(keyOnlyRead.transitBox,secret,"relay-server-transit");
  const acquired = JSON.parse(await read(transitPriv,"grant:"+standalone.id,keyOnlyRead.approval));
  assert.equal(await decryptVaultRecord({...next,privateKey:acquired},id,newRecord),"更新後");
  assert.equal((await send(serverRoute("revoke"),{method:"POST",token:a}))[0],200);
  assert.equal((await readKey())[0],403);

});
