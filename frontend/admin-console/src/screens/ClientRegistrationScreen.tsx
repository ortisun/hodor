import { Page, type ScreenProps } from "./shared";

/** Client registration: its settings, its initial access tokens and the issuers of software statements it trusts. */
export function ClientRegistrationScreen({ text }: ScreenProps) {
  return <Page title={text.clientRegistration}>{null}</Page>;
}
