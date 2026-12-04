import { Page, type ScreenProps } from "./shared";

export function CertificateAuthorityScreen({ text }: ScreenProps) {
  return <Page title={text.certificateAuthority}>{null}</Page>;
}
