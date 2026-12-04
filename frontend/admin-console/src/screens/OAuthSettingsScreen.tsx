import { Page, type ScreenProps } from "./shared";

/** The tenant's OAuth settings: pushed authorization requests, DPoP nonces, session management and backchannel authentication. */
export function OAuthSettingsScreen({ text }: ScreenProps) {
  return <Page title={text.oauthSettings}>{null}</Page>;
}
