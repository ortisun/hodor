import { createContext, useContext } from "react";
import type { TenantDescription } from "../client";

/**
 * The tenant's description, read once when the page opens. Without it, as
 * in a test of one page or when it could not be read, the pages show the
 * slug, Hodor's colors and an offer to register, as before a brand.
 */
export const BrandContext = createContext<TenantDescription | null>(null);

/** The tenant's description, when the page has one. */
export function useBrand(): TenantDescription | null {
  return useContext(BrandContext);
}

/** Whether the pages offer to register: unless the tenant says it is closed. */
export function useRegistrationOpen(): boolean {
  return useBrand()?.registrationOpen ?? true;
}
