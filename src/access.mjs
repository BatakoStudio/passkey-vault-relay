import { createRemoteJWKSet, jwtVerify } from "jose";

export const isSubject = id => typeof id === "string" && /^[A-Za-z0-9_-]{1,128}$/.test(id);
const remoteKeys = new Map();

export function accessConfig(env) {
  const issuer = new URL(env.ACCESS_TEAM_ORIGIN);
  const origin = new URL(env.RELAY_ACCESS_ORIGIN);
  const approverSetting = env.RELAY_APPROVER_SUBJECTS?.trim();
  const approvers = approverSetting ? approverSetting.split(",").map(s => s.trim()) : [];
  if (!/^https:\/\/[a-z0-9-]+\.cloudflareaccess\.com$/.test(issuer.origin) ||
      issuer.origin !== env.ACCESS_TEAM_ORIGIN ||
      origin.protocol !== "https:" || origin.origin !== env.RELAY_ACCESS_ORIGIN ||
      typeof env.ACCESS_AUDIENCE !== "string" || !/^[a-f0-9]{64}$/.test(env.ACCESS_AUDIENCE) ||
      !approvers.every(isSubject)) throw Error("Invalid Access settings");
  return { issuer: issuer.origin, origin: origin.origin, audience: env.ACCESS_AUDIENCE, approvers: new Set(approvers) };
}

export async function accessIdentity(request, config, resolveKeys) {
  const token = request.headers.get("Cf-Access-Jwt-Assertion");
  if (!token || token.length > 16384) return null;
  try {
    let jwks = resolveKeys;
    if (!jwks) {
      jwks = remoteKeys.get(config.issuer);
      if (!jwks) {
        jwks = createRemoteJWKSet(new URL("/cdn-cgi/access/certs", config.issuer));
        remoteKeys.set(config.issuer, jwks);
      }
    }
    const { payload } = await jwtVerify(token, jwks, {
      issuer: config.issuer, audience: config.audience, algorithms: ["RS256"],
      requiredClaims: ["sub", "iat", "exp"], clockTolerance: 5,
    });
    // Service credentials are not administrator identities.
    if (payload.type !== "app" || !isSubject(payload.sub) ||
        typeof payload.email !== "string" || !payload.email.includes("@")) return null;
    return { subject: payload.sub, canApprove: config.approvers.has(payload.sub) };
  } catch { return null; }
}
