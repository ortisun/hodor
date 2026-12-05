// Shows the console at an address, as a test of a screen needs it: the
// console with a scripted client, and what it sent. See testing.ts.

import { LayerProvider } from "@astryxdesign/core/Layer";
import { render } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { vi } from "vitest";
import { placeOf, type Screen } from "./address";
import { App } from "./App";
import { en } from "./messages/en";
import { scripted } from "./testing";

/** The console at `path`, its client answering from `script`. */
export function show(path: string, script: Parameters<typeof scripted>[0]) {
  const { client, sent } = scripted(script);
  const go = vi.fn<(screen: Screen) => void>();
  const leave = vi.fn<(path: string) => void>();
  const place = placeOf(path);
  if (place === null) {
    throw new Error(`${path} is not an address of the console`);
  }
  render(
    <LayerProvider>
      <App place={place} client={client} text={en} mode="dark" changeMode={() => undefined} go={go} leave={leave} />
    </LayerProvider>,
  );
  return { sent, go, leave, user: userEvent.setup() };
}

/** What the client's form sends for a client bound to no key, held to no profile and encrypted nothing. */
export const UNPROTECTED = {
  dpop_bound_access_tokens: false,
  require_pushed_authorization_requests: false,
  security_profile: null,
  id_token_encrypted_response_alg: null,
  userinfo_encrypted_response_alg: null,
  authorization_encrypted_response_alg: null,
  introspection_encrypted_response_alg: null,
  request_object_encryption_alg: null,
};
