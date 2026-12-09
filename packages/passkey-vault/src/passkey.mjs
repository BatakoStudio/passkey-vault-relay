const from64 = (value) => Uint8Array.from(atob(value.replace(/-/g, "+").replace(/_/g, "/")),
  char => char.charCodeAt(0));
const to64 = (value) => {
  let binary = "";
  const bytes = new Uint8Array(value);
  for (let i = 0; i < bytes.length; i += 8192) {
    binary += String.fromCharCode(...bytes.subarray(i, i + 8192));
  }
  return btoa(binary).replace(/=/g, "").replace(/\+/g, "-").replace(/\//g, "_");
};
const descriptors = (list) => (list ?? []).map(c => ({ ...c, id: from64(c.id) }));

function provider(credentials) {
  if (!credentials) throw Error("Passkey operations require a secure browser context");
  return credentials;
}
function chooseFields(c, response) {
  return { id: c.id, rawId: to64(c.rawId), type: c.type, clientExtensionResults: {}, response };
}

/** Evaluate WebAuthn PRF locally. Do not send the result or expose it in logs. */
export async function readPasskeyPrf({ id, salt }, credentials = globalThis.navigator?.credentials) {
  if (salt?.byteLength !== 32 || !id?.byteLength) throw Error("Invalid PRF input");
  const assertion = await provider(credentials).get({ publicKey: {
    challenge: crypto.getRandomValues(new Uint8Array(32)),
    allowCredentials: [{ id, type: "public-key" }],
    userVerification: "required",
    extensions: { prf: { eval: { first: salt } } }
  } });
  const bytes = assertion?.getClientExtensionResults()?.prf?.results?.first;
  if (!bytes || bytes.byteLength !== 32) throw Error("This browser or passkey provider did not return PRF output");
  return bytes;
}

/** Passkey registration against a server-generated challenge. PRF bytes never enter the wire payload. */
export async function registerPasskey(options, credentials = globalThis.navigator?.credentials) {
  const c = await provider(credentials).create({ publicKey: {
    ...options, challenge: from64(options.challenge), user: { ...options.user, id: from64(options.user.id) },
    excludeCredentials: descriptors(options.excludeCredentials)
  } });
  if (!c) throw Error("Passkey registration interrupted");
  const r = c.response;
  return {
    rawId: c.rawId,
    registration: chooseFields(c, { clientDataJSON: to64(r.clientDataJSON), attestationObject: to64(r.attestationObject),
      transports: r.getTransports?.() })
  };
}

/** Make an assertion for server verification without sending PRF extension output. */
export async function authenticatePasskey(options, credentials = globalThis.navigator?.credentials) {
  const c = await provider(credentials).get({ publicKey: {
    ...options, challenge: from64(options.challenge), allowCredentials: descriptors(options.allowCredentials)
  } });
  if (!c) throw Error("Passkey authentication interrupted");
  const r = c.response;
  return {
    rawId: c.rawId,
    assertion: chooseFields(c, {
      clientDataJSON: to64(r.clientDataJSON), authenticatorData: to64(r.authenticatorData),
      signature: to64(r.signature), userHandle: r.userHandle ? to64(r.userHandle) : undefined
    })
  };
}
