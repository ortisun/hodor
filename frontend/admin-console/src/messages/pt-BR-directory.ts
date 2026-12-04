// The copy of a person's page, the schema of custom attributes, break-glass accounts, choosing by name and identity providers of every kind, in Brazilian Portuguese, spread into `pt-BR.ts` (Issue-175).

import type { enDirectory } from "./en-directory";

export const ptBRDirectory: typeof enDirectory = {
  customAttributes: "Atributos personalizados",
  breakGlassAccounts: "Contas de emergência",
};

export const ptBRDirectoryInvalid: Record<string, string> = {};
