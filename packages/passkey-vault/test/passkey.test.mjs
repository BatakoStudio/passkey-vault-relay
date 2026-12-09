import assert from "node:assert/strict";
import { test } from "node:test";
import { authenticatePasskey, registerPasskey, readPasskeyPrf } from "../src/index.mjs";

const bytes = (...value) => Uint8Array.of(...value).buffer;
const prf = new Uint8Array(32).fill(72).buffer;
const credential = {
  id: "AQI", rawId: bytes(1, 2), type: "public-key",
  getClientExtensionResults: () => ({ prf: { results: { first: prf } } }),
  response: { clientDataJSON: bytes(3), attestationObject: bytes(4), authenticatorData: bytes(5),
    signature: bytes(6) },
};

test("server assertions and registrations never serialize local PRF results", async () => {
  const registration = await registerPasskey({ challenge: "-_8", user: { id: "Bw" } }, {
    create({publicKey}) {
      assert.deepEqual(publicKey.challenge, Uint8Array.of(251, 255));
      assert.deepEqual(publicKey.user.id, Uint8Array.of(7));
      return credential;
    }
  });
  const result = await authenticatePasskey({ challenge: "-_8", allowCredentials: [{id:"AQI",type:"public-key"}] }, {
    get({publicKey}) {
      assert.deepEqual(publicKey.allowCredentials[0].id,Uint8Array.of(1,2));
      return credential;
    }
  });
  assert.deepEqual(registration.registration.clientExtensionResults,{});
  assert.deepEqual(result.assertion.clientExtensionResults,{});
  assert.equal(result.assertion.rawId,"AQI");
  assert.equal(result.assertion.response.signature,"Bg");
});

test("the PRF operation selects the credential and requires local user verification", async () => {
  const salt = new Uint8Array(32);
  const input = {id:credential.rawId,salt};
  assert.equal(await readPasskeyPrf(input,{get({publicKey}) {
    assert.equal(publicKey.userVerification,"required");
    assert.equal(publicKey.allowCredentials[0].id,credential.rawId);
    assert.equal(publicKey.extensions.prf.eval.first,salt);
    return credential;
  }}),prf);
  await assert.rejects(readPasskeyPrf(input,{get:()=>({getClientExtensionResults:()=>({})})}),/did not return PRF/);
  await assert.rejects(readPasskeyPrf({...input,salt:new Uint8Array(31)},{get:()=>assert.fail("must not prompt")}),/Invalid PRF/);
});
