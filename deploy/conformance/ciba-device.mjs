// Local SPIFFE issuer for the conformance tenant. Only the scoped access
// token reaches the approver container. The issuer key stays in this process.
import { generateKeyPairSync, randomUUID, sign } from "node:crypto";

const audience = "urn:hodor:administration";
const scope = "backchannel-authentication:answer";
const encode = (value) => Buffer.from(JSON.stringify(value)).toString("base64url");

export async function deviceCredentials(admin, issuer, application, account) {
  const servers = await admin("GET", "/resource-servers");
  if (!servers.items.some((server) => server.audience === audience)) {
    await admin("POST", "/resource-servers", {
      application_id: application, audience, name: "Administration",
      scopes: [{ name: scope, description: "Answer backchannel authentication requests" }],
    });
  }
  const { publicKey, privateKey } = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  const kid = randomUUID();
  const name = `device-${kid}.test`;
  const subject = `spiffe://${name}/ciba/approver`;
  await admin("POST", "/trust-domains", {
    name, source: "uploaded",
    bundle: { keys: [{ ...publicKey.export({ format: "jwk" }), kid, use: "jwt-svid" }] },
  });
  const client = await admin("POST", `/applications/${application}/clients`, {
    name: "Conformance device service", type: "confidential", grant_types: ["client_credentials"],
    allowed_scopes: [scope], principal: account, authentication_method: "spiffe_jwt", spiffe_id: subject,
  });
  return async () => {
    const now = Math.floor(Date.now() / 1000);
    const header = encode({ alg: "ES256", kid });
    const claims = encode({ aud: [issuer], sub: subject, iat: now, exp: now + 60, jti: randomUUID() });
    const input = `${header}.${claims}`;
    const signature = sign("sha256", Buffer.from(input), { key: privateKey, dsaEncoding: "ieee-p1363" });
    const response = await fetch(`${issuer}/oauth2/token`, {
      method: "POST",
      body: new URLSearchParams({
        grant_type: "client_credentials", client_id: client.id, resource: audience, scope,
        client_assertion_type: "urn:ietf:params:oauth:client-assertion-type:jwt-spiffe",
        client_assertion: `${input}.${signature.toString("base64url")}`,
      }),
    });
    if (!response.ok) throw new Error(`CIBA device token request failed (${response.status})`);
    const { access_token, expires_in } = await response.json();
    return { token: access_token, expires: now + expires_in };
  };
}
