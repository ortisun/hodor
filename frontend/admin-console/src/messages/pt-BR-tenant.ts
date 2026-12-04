// The copy of the tenant's settings, support grants and the audit log's export and chain, in Brazilian Portuguese, spread into `pt-BR.ts` (Issue-175).

import type { enTenant } from "./en-tenant";

export const ptBRTenant: typeof enTenant = {
  tenantSettings: "Configurações do tenant",
  supportGrants: "Concessões de suporte",
};

export const ptBRTenantInvalid: Record<string, string> = {};
