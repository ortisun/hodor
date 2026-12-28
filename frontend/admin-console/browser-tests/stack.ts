// Where the stack under test is, and a check that it is there before any
// test starts.

export const SERVER = process.env["HODOR_URL"] ?? "http://localhost:8080";
export const MAIL = process.env["HODOR_MAIL_URL"] ?? "http://localhost:8025";

const HELP = `
The browser tests of the console need the development stack, with the console built into its image:

  docker compose -f deploy/docker/compose.yaml up --build --wait

Each test makes a tenant of its own and its first administrator with hodor-cli, in the stack.
Set HODOR_URL or HODOR_MAIL_URL if yours are elsewhere, and COMPOSE_FILE and COMPOSE_PROJECT_NAME
for a stack started under another project.`;

export default async function checkTheStack(): Promise<void> {
  // The system tenant is always there; its console page is served when the
  // server was told where the console is.
  const page = `${SERVER}/tenants/system/console`;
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
}
