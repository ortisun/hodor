// Where the stack under test is, and a check that it is there before any
// test starts.

export const SERVER = process.env["HODOR_URL"] ?? "http://localhost:8080";
export const MAIL = process.env["HODOR_MAIL_URL"] ?? "http://localhost:8025";
/** The development receiver of text messages (docs/development/local-setup.md). */
export const TEXTS = process.env["HODOR_TEXT_MESSAGE_RECEIVER_URL"] ?? `http://localhost:${process.env["HODOR_TEXT_MESSAGE_RECEIVER_PORT"] ?? "9800"}`;
export const TENANT = process.env["HODOR_TENANT"] ?? "acme";
/** The alias of the development identity provider in that tenant. */
export const PROVIDER = process.env["HODOR_PROVIDER"] ?? "development";
/** The alias of the development directory in that tenant. */
export const DIRECTORY = process.env["HODOR_DIRECTORY"] ?? "directory";
/** The alias of the development SAML identity provider in that tenant. */
export const SAML_PROVIDER = process.env["HODOR_SAML_PROVIDER"] ?? "corp";

const HELP = `
The browser tests need the development stack and a tenant that accepts registrations:

  docker compose -f deploy/docker/compose.yaml up --build --wait
  docker compose -f deploy/docker/compose.yaml run --rm --no-deps --entrypoint /usr/local/bin/hodor-cli \\
    -e HODOR_DATABASE_URL=postgres://hodor_server:dev-server@postgres:5432/hodor \\
    server tenant create --slug ${TENANT} --name "Acme" --open-registration

and the development identity provider added to that tenant:

  docker compose -f deploy/docker/compose.yaml run --rm --no-deps --entrypoint /usr/local/bin/hodor-cli \\
    -e HODOR_DATABASE_URL=postgres://hodor_server:dev-server@postgres:5432/hodor \\
    -e HODOR_PROVIDER_CLIENT_SECRET=development-client-secret \\
    server provider add --tenant ${TENANT} --alias ${PROVIDER} --name "Development provider" \\
    --issuer http://provider:9400 --client-id hodor

and the development directory:

  docker compose -f deploy/docker/compose.yaml run --rm --no-deps --entrypoint /usr/local/bin/hodor-cli \\
    -e HODOR_DATABASE_URL=postgres://hodor_server:dev-server@postgres:5432/hodor \\
    -e HODOR_PROVIDER_CLIENT_SECRET=readonly-password \\
    server provider add --tenant ${TENANT} --alias ${DIRECTORY} --kind ldap --name "Company directory" \\
    --issuer ldap://directory:389 --client-id cn=readonly,dc=example,dc=org \\
    --base ou=people,dc=example,dc=org --filter "(uid={identifier})" --trust-email

and the development SAML identity provider:

  docker compose -f deploy/docker/compose.yaml run --rm --no-deps --entrypoint /usr/local/bin/hodor-cli \\
    -e HODOR_DATABASE_URL=postgres://hodor_server:dev-server@postgres:5432/hodor \\
    server provider add --tenant ${TENANT} --alias ${SAML_PROVIDER} --kind saml \\
    --name "Development SAML provider" --issuer urn:hodor:development-saml-provider \\
    --sign-on-address http://localhost:9500/sso \\
    --certificate "$(cat deploy/dev-saml-provider/certificate.pem)" --trust-email

Set HODOR_URL, HODOR_MAIL_URL, HODOR_TENANT, HODOR_PROVIDER, HODOR_DIRECTORY or HODOR_SAML_PROVIDER if yours are elsewhere.`;

export default async function checkTheStack(): Promise<void> {
  const page = `${SERVER}/tenants/${TENANT}/account/sign-in`;
  const answers = await Promise.all(
    [page, `${MAIL}/api/v1/info`].map((address) =>
      fetch(address).then(
        (response) => response.status,
        () => 0,
      ),
    ),
  );
  if (answers[0] !== 200) {
    throw new Error(`${page} answered ${answers[0]}, not 200.${HELP}`);
  }
  if (answers[1] !== 200) {
    throw new Error(`The development mail server at ${MAIL} did not answer.${HELP}`);
  }
  const offered = await fetch(`${SERVER}/tenants/${TENANT}/interaction/sign-in/providers`).then(
    (response) => response.json() as Promise<{ providers: { alias: string }[] }>,
    () => ({ providers: [] }),
  );
  for (const alias of [PROVIDER, DIRECTORY, SAML_PROVIDER]) {
    if (!offered.providers.some((provider) => provider.alias === alias)) {
      throw new Error(`The tenant ${TENANT} does not offer the identity provider ${alias}.${HELP}`);
    }
  }

  // Asking for links is limited by the address the requests come from,
  // and every run asks for about ten. Run after run, a tenant refuses.
  const asked = await fetch(`${SERVER}/tenants/${TENANT}/interaction/recovery`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ email: `nobody-${Date.now()}@example.com` }),
  });
  if (asked.status === 429) {
    throw new Error(
      `The tenant ${TENANT} is limiting requests from this address after too many runs in a row. ` +
        `Wait ${asked.headers.get("Retry-After") ?? "some"} seconds, or create another tenant ` +
        `with open registration and name it in HODOR_TENANT.`,
    );
  }
}
