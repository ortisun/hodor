// A development identity provider. NOT FOR ANYTHING REAL.
//
// It speaks enough OpenID Connect for Hodor to sign people in through it,
// and it lets anyone sign in as anyone: the "sign-in page" asks who you
// would like to be. It exists so that the development stack, the browser
// tests and the demonstration have a provider to talk to.
//
// It also answers as a self-managed GitLab instance under `/gitlab`, as
// LinkedIn under `/linkedin/oauth` and as Facebook under `/facebook`, in
// the shapes their documentation gives, quirks included.
//
// One file, no dependencies: Node.js and its standard library.
// See docs/development/local-setup.md.

import { createHash, createHmac, generateKeyPairSync, randomBytes, sign, timingSafeEqual } from "node:crypto";
import { createServer } from "node:http";

const PORT = Number(process.env.PORT ?? 9400);
// What the provider calls itself, and where Hodor reaches it.
const ISSUER = process.env.ISSUER ?? `http://provider:${PORT}`;
// Where a person's browser reaches it.
const BROWSER_URL = process.env.BROWSER_URL ?? `http://localhost:${PORT}`;
const CLIENT_ID = process.env.CLIENT_ID ?? "hodor";
const CLIENT_SECRET = process.env.CLIENT_SECRET ?? "development-client-secret";

const { publicKey, privateKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
const KEY_ID = "development-key";
const published = { ...publicKey.export({ format: "jwk" }), kid: KEY_ID, use: "sig", alg: "ES256" };

// GitLab and LinkedIn sign with RSA. GitLab's keys name `use` and `alg`;
// LinkedIn's name neither.
const rsa = generateKeyPairSync("rsa", { modulusLength: 2048 });
const RSA_KEY_ID = "development-rsa-key";
const rsaPublished = { ...rsa.publicKey.export({ format: "jwk" }), kid: RSA_KEY_ID };

/** Codes waiting to be exchanged: used once, good for a minute. */
const codes = new Map();
/** Facebook's access tokens, and the person each is for: good for a minute. */
const accessTokens = new Map();

const GRAPH_VERSION = "v27.0";

// The shapes it answers in: where each one's sign-in page is, and what
// its form asks for.
const SHAPES = {
  development: {
    title: "Development provider",
    authorize: "/authorize",
    subject: "development-subject",
    vouches: true,
  },
  gitlab: {
    title: "Development provider, as GitLab",
    authorize: "/gitlab/oauth/authorize",
    subject: "583231",
    vouches: true,
  },
  linkedin: {
    title: "Development provider, as LinkedIn",
    authorize: "/linkedin/oauth/v2/authorization",
    subject: "782bbtaQ",
    vouches: true,
  },
  facebook: {
    title: "Development provider, as Facebook",
    authorize: `/facebook/${GRAPH_VERSION}/dialog/oauth`,
    subject: "10158392012345678",
    // Facebook never says whether it checked an address.
    vouches: false,
  },
};

const base64url = (value) => Buffer.from(value).toString("base64url");

function idToken(claims) {
  const header = base64url(JSON.stringify({ alg: "ES256", typ: "JWT", kid: KEY_ID }));
  const body = base64url(JSON.stringify(claims));
  const signature = sign("sha256", Buffer.from(`${header}.${body}`), {
    key: privateKey,
    dsaEncoding: "ieee-p1363",
  });
  return `${header}.${body}.${signature.toString("base64url")}`;
}

/** An ID token signed with RS256, as GitLab and LinkedIn sign. */
function rsaToken(claims) {
  const header = base64url(JSON.stringify({ alg: "RS256", typ: "JWT", kid: RSA_KEY_ID }));
  const body = base64url(JSON.stringify(claims));
  const signature = sign("sha256", Buffer.from(`${header}.${body}`), rsa.privateKey);
  return `${header}.${body}.${signature.toString("base64url")}`;
}

const escape = (text) =>
  String(text ?? "").replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);

function page(title, body) {
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${escape(title)}</title>
<style>
  body { font: 16px/1.5 system-ui, sans-serif; margin: 3rem auto; max-width: 26rem; padding: 0 1rem; color: #1a1d23; background: #f6f7f9; }
  main { background: #fff; border: 1px solid #d5d9e0; border-radius: 8px; padding: 1.5rem; }
  h1 { font-size: 1.25rem; margin: 0 0 .25rem; }
  .warning { background: #fff4d6; border: 1px solid #e0b93a; border-radius: 6px; padding: .5rem .75rem; font-size: .875rem; }
  label { display: block; font-weight: 600; font-size: .875rem; margin-top: 1rem; }
  input[type=text], input[type=email] { box-sizing: border-box; width: 100%; padding: .5rem; font: inherit; border: 1px solid #8a93a3; border-radius: 4px; }
  .check { display: flex; align-items: center; gap: .5rem; font-weight: 400; }
  .actions { display: flex; gap: .5rem; margin-top: 1.5rem; }
  button { font: inherit; padding: .5rem 1rem; border-radius: 6px; border: 1px solid #8a93a3; background: #fff; cursor: pointer; }
  button[value=allow] { background: #0b6f8a; border-color: #0b6f8a; color: #fff; }
</style>
</head>
<body><main>${body}</main></body>
</html>`;
}

function send(response, status, headers, body) {
  response.writeHead(status, { "cache-control": "no-store", ...headers });
  response.end(body);
}

const json = (response, status, value) =>
  send(response, status, { "content-type": "application/json" }, JSON.stringify(value));

async function form(request) {
  let text = "";
  for await (const chunk of request) {
    text += chunk;
    if (text.length > 64 * 1024) {
      throw new Error("too large");
    }
  }
  return new URLSearchParams(text);
}

function authorize(url, response, shape) {
  const query = url.searchParams;
  if (query.get("client_id") !== CLIENT_ID || query.get("response_type") !== "code") {
    return send(response, 400, { "content-type": "text/plain" }, "unknown client or response type");
  }
  const { title, authorize: path, subject, vouches } = SHAPES[shape];
  const hidden = ["redirect_uri", "state", "nonce", "code_challenge", "code_challenge_method"]
    .map((name) => `<input type="hidden" name="${name}" value="${escape(query.get(name))}">`)
    .join("");
  const vouching = vouches
    ? `<label class="check"><input type="checkbox" name="email_verified" value="true" checked> The provider vouches for this address</label>`
    : "";
  send(
    response,
    200,
    { "content-type": "text/html; charset=utf-8" },
    page(
      title,
      `<h1>${escape(title)}</h1>
<p class="warning">This provider lets anyone sign in as anyone. It is for development only.</p>
<form method="post" action="${path}/decision">
${hidden}
<label for="subject">Subject</label>
<input type="text" id="subject" name="subject" value="${subject}" required>
<label for="email">Email address</label>
<input type="email" id="email" name="email" value="person@example.com">
${vouching}
<label for="name">Name</label>
<input type="text" id="name" name="name" value="Development Person">
<div class="actions">
<button type="submit" name="decision" value="allow">Sign in</button>
<button type="submit" name="decision" value="deny">Cancel</button>
</div>
</form>`,
    ),
  );
}

async function decide(request, response, shape) {
  const sent = await form(request);
  let back;
  try {
    back = new URL(sent.get("redirect_uri") ?? "");
  } catch {
    return send(response, 400, { "content-type": "text/plain" }, "no address to go back to");
  }
  if (sent.get("state")) {
    back.searchParams.set("state", sent.get("state"));
  }
  if (sent.get("decision") !== "allow") {
    back.searchParams.set("error", "access_denied");
    return send(response, 303, { location: back.toString() }, "");
  }
  const code = randomBytes(24).toString("base64url");
  const subject = sent.get("subject") || SHAPES[shape].subject;
  const email = sent.get("email") || undefined;
  const claims = {
    sub: subject,
    nonce: sent.get("nonce") || undefined,
    email,
    email_verified: email ? sent.get("email_verified") === "true" : undefined,
    name: sent.get("name") || undefined,
  };
  if (shape === "gitlab") {
    // GitLab's subject is the user's number; `sub_legacy` is a hash of it,
    // and the groups the person is directly in come with the token.
    Object.assign(claims, {
      sub_legacy: createHash("sha256").update(`legacy-${subject}`).digest("hex"),
      nickname: email?.split("@")[0],
      preferred_username: email?.split("@")[0],
      groups_direct: ["development", "development/identity"],
    });
  } else if (shape === "linkedin") {
    // LinkedIn puts no nonce in its ID token.
    delete claims.nonce;
    Object.assign(claims, { locale: "en-US" });
  } else if (shape === "facebook") {
    // Facebook answers who the person is from its Graph interface, by an
    // application-scoped identifier, and never says an address is checked.
    delete claims.nonce;
    delete claims.email_verified;
    claims.id = claims.sub;
    delete claims.sub;
  }
  codes.set(code, {
    shape,
    expires: Date.now() + 60_000,
    redirect_uri: sent.get("redirect_uri"),
    challenge: sent.get("code_challenge"),
    claims,
  });
  back.searchParams.set("code", code);
  send(response, 303, { location: back.toString() }, "");
}

function clientOf(request, sent) {
  const header = request.headers.authorization ?? "";
  if (header.startsWith("Basic ")) {
    const [id, secret] = Buffer.from(header.slice(6), "base64").toString().split(":");
    const plain = (part) => new URLSearchParams(`x=${part}`).get("x");
    return { id: plain(id), secret: plain(secret ?? "") };
  }
  return { id: sent.get("client_id"), secret: sent.get("client_secret") };
}

async function token(request, response, shape) {
  const sent = await form(request);
  // LinkedIn takes the secret only in the body.
  if (shape === "linkedin" && request.headers.authorization) {
    return json(response, 401, { error: "invalid_client", error_description: "Client authentication failed" });
  }
  const client = clientOf(request, sent);
  if (client.id !== CLIENT_ID || client.secret !== CLIENT_SECRET) {
    return json(response, 401, { error: "invalid_client" });
  }
  const code = sent.get("code") ?? "";
  const kept = codes.get(code);
  // Whatever happens next, the code is gone.
  codes.delete(code);
  const challenge = createHash("sha256").update(sent.get("code_verifier") ?? "").digest("base64url");
  // LinkedIn takes no PKCE from a site: the code is the proof.
  const proven = shape === "linkedin" ? !sent.get("code_verifier") : kept?.challenge === challenge;
  if (
    sent.get("grant_type") !== "authorization_code" ||
    kept === undefined ||
    kept.shape !== shape ||
    kept.expires < Date.now() ||
    kept.redirect_uri !== sent.get("redirect_uri") ||
    !proven
  ) {
    return json(response, 400, { error: "invalid_grant" });
  }
  const now = Math.floor(Date.now() / 1000);
  const claims = { aud: CLIENT_ID, iat: now, exp: now + 300, ...kept.claims };
  json(response, 200, {
    token_type: "Bearer",
    access_token: randomBytes(16).toString("base64url"),
    expires_in: 60,
    id_token:
      shape === "development"
        ? idToken({ iss: ISSUER, ...claims })
        : rsaToken({ iss: `${ISSUER}${shape === "gitlab" ? "/gitlab" : "/linkedin/oauth"}`, ...claims }),
  });
}

/** Facebook's errors, as its Graph interface writes them. */
const graphError = (response, status, message, code) =>
  json(response, status, { error: { message, type: "OAuthException", code } });

/** Facebook's exchange of a code for an access token. */
async function facebookToken(request, response) {
  const sent = await form(request);
  if (sent.get("client_id") !== CLIENT_ID || sent.get("client_secret") !== CLIENT_SECRET) {
    return graphError(response, 400, "Error validating client secret.", 1);
  }
  const code = sent.get("code") ?? "";
  const kept = codes.get(code);
  codes.delete(code);
  if (
    kept === undefined ||
    kept.shape !== "facebook" ||
    kept.expires < Date.now() ||
    kept.redirect_uri !== sent.get("redirect_uri")
  ) {
    return graphError(response, 400, "Invalid verification code format.", 100);
  }
  const accessToken = `EAA${randomBytes(24).toString("base64url")}`;
  accessTokens.set(accessToken, { expires: Date.now() + 60_000, person: kept.claims });
  json(response, 200, { access_token: accessToken, token_type: "bearer", expires_in: 5183944 });
}

/** Facebook's Graph interface asked who the person is. */
function facebookMe(request, url, response) {
  const header = request.headers.authorization ?? "";
  const accessToken = header.startsWith("Bearer ") ? header.slice(7) : url.searchParams.get("access_token") ?? "";
  const kept = accessTokens.get(accessToken);
  if (kept === undefined || kept.expires < Date.now()) {
    return graphError(response, 400, "Invalid OAuth access token data.", 190);
  }
  // As when the application turns on "Require App Secret".
  const proof = Buffer.from(createHmac("sha256", CLIENT_SECRET).update(accessToken).digest("hex"));
  const given = Buffer.from(url.searchParams.get("appsecret_proof") ?? "");
  if (given.length !== proof.length || !timingSafeEqual(given, proof)) {
    return graphError(response, 400, "Invalid appsecret_proof provided in the API argument", 100);
  }
  const fields = (url.searchParams.get("fields") ?? "id").split(",");
  const person = Object.fromEntries(
    fields.filter((field) => kept.person[field] !== undefined).map((field) => [field, kept.person[field]]),
  );
  json(response, 200, { ...person, id: kept.person.id });
}

/** GitLab's description of a self-managed instance under `/gitlab`. */
const gitlabDescription = () => ({
  issuer: `${ISSUER}/gitlab`,
  authorization_endpoint: `${BROWSER_URL}/gitlab/oauth/authorize`,
  token_endpoint: `${ISSUER}/gitlab/oauth/token`,
  revocation_endpoint: `${ISSUER}/gitlab/oauth/revoke`,
  introspection_endpoint: `${ISSUER}/gitlab/oauth/introspect`,
  userinfo_endpoint: `${ISSUER}/gitlab/oauth/userinfo`,
  jwks_uri: `${ISSUER}/gitlab/oauth/discovery/keys`,
  scopes_supported: ["api", "read_api", "read_user", "openid", "profile", "email"],
  response_types_supported: ["code"],
  response_modes_supported: ["query", "fragment", "form_post"],
  grant_types_supported: ["authorization_code", "password", "client_credentials", "device_code", "refresh_token"],
  token_endpoint_auth_methods_supported: ["client_secret_basic", "client_secret_post"],
  subject_types_supported: ["public"],
  id_token_signing_alg_values_supported: ["RS256"],
  claim_types_supported: ["normal"],
  claims_supported: [
    "iss", "sub", "aud", "exp", "iat", "sub_legacy", "name", "nickname", "preferred_username",
    "email", "email_verified", "website", "profile", "picture", "groups", "groups_direct",
  ],
  code_challenge_methods_supported: ["plain", "S256"],
});

/** LinkedIn's description: it names no way of presenting the secret. */
const linkedinDescription = () => ({
  issuer: `${ISSUER}/linkedin/oauth`,
  authorization_endpoint: `${BROWSER_URL}/linkedin/oauth/v2/authorization`,
  token_endpoint: `${ISSUER}/linkedin/oauth/v2/accessToken`,
  userinfo_endpoint: `${ISSUER}/linkedin/v2/userinfo`,
  jwks_uri: `${ISSUER}/linkedin/oauth/openid/jwks`,
  response_types_supported: ["code"],
  subject_types_supported: ["pairwise"],
  id_token_signing_alg_values_supported: ["RS256"],
  scopes_supported: ["openid", "profile", "email"],
  claims_supported: [
    "iss", "aud", "iat", "exp", "sub", "name", "given_name", "family_name", "picture",
    "email", "email_verified", "locale",
  ],
});

const server = createServer(async (request, response) => {
  const url = new URL(request.url ?? "/", "http://provider");
  try {
    const route = `${request.method} ${url.pathname}`;
    switch (route) {
      case "GET /health":
        return send(response, 200, { "content-type": "text/plain" }, "ok");
      case "GET /.well-known/openid-configuration":
        return json(response, 200, {
          issuer: ISSUER,
          authorization_endpoint: `${BROWSER_URL}/authorize`,
          token_endpoint: `${ISSUER}/token`,
          jwks_uri: `${ISSUER}/keys`,
          response_types_supported: ["code"],
          subject_types_supported: ["public"],
          id_token_signing_alg_values_supported: ["ES256"],
          token_endpoint_auth_methods_supported: ["client_secret_basic", "client_secret_post"],
          code_challenge_methods_supported: ["S256"],
        });
      case "GET /keys":
        return json(response, 200, { keys: [published] });
      case "GET /authorize":
        return authorize(url, response, "development");
      case "POST /authorize/decision":
        return await decide(request, response, "development");
      case "POST /token":
        return await token(request, response, "development");

      case "GET /gitlab/.well-known/openid-configuration":
        return json(response, 200, gitlabDescription());
      case "GET /gitlab/oauth/discovery/keys":
        return json(response, 200, { keys: [{ ...rsaPublished, use: "sig", alg: "RS256" }] });
      case "GET /gitlab/oauth/authorize":
        return authorize(url, response, "gitlab");
      case "POST /gitlab/oauth/authorize/decision":
        return await decide(request, response, "gitlab");
      case "POST /gitlab/oauth/token":
        return await token(request, response, "gitlab");

      case "GET /linkedin/oauth/.well-known/openid-configuration":
        return json(response, 200, linkedinDescription());
      case "GET /linkedin/oauth/openid/jwks":
        return json(response, 200, { keys: [rsaPublished] });
      case "GET /linkedin/oauth/v2/authorization":
        return authorize(url, response, "linkedin");
      case "POST /linkedin/oauth/v2/authorization/decision":
        return await decide(request, response, "linkedin");
      case "POST /linkedin/oauth/v2/accessToken":
        return await token(request, response, "linkedin");

      case `GET /facebook/${GRAPH_VERSION}/dialog/oauth`:
        return authorize(url, response, "facebook");
      case `POST /facebook/${GRAPH_VERSION}/dialog/oauth/decision`:
        return await decide(request, response, "facebook");
      case `POST /facebook/${GRAPH_VERSION}/oauth/access_token`:
        return await facebookToken(request, response);
      case `GET /facebook/${GRAPH_VERSION}/me`:
        return facebookMe(request, url, response);
      default:
        return send(response, 404, { "content-type": "text/plain" }, "not found");
    }
  } catch (error) {
    console.error(error);
    send(response, 500, { "content-type": "text/plain" }, "the development provider failed");
  }
});

for (const signal of ["SIGTERM", "SIGINT"]) {
  process.on(signal, () => server.close(() => process.exit(0)));
}

server.listen(PORT, () => {
  console.log(
    `development identity provider: issuer ${ISSUER}, browser ${BROWSER_URL}. It lets anyone sign in as anyone.`,
  );
});
