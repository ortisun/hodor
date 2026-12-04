// The copy of signing keys, the certificate authority and authorities for client certificates, in Brazilian Portuguese, spread into `pt-BR.ts` (Issue-175).

import type { enSecurity } from "./en-security";

export const ptBRSecurity: typeof enSecurity = {
  signingKeys: "Chaves de assinatura",
  certificateAuthority: "Autoridade certificadora",
  clientCertificateAuthorities: "Autoridades de certificados de clientes",
};

export const ptBRSecurityInvalid: Record<string, string> = {};
