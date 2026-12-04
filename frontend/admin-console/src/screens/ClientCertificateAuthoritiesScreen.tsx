import { Page, type ScreenProps } from "./shared";

export function ClientCertificateAuthoritiesScreen({ text }: ScreenProps) {
  return <Page title={text.clientCertificateAuthorities}>{null}</Page>;
}
