import { Page, type ScreenProps } from "./shared";

/** The page of a resource server: its permissions, roles, binding and access control list. */
export function ResourceServerScreen({ text }: ScreenProps & { id: string }) {
  return <Page title={text.rolesAndPermissions}>{null}</Page>;
}
