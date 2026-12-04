import { Page, type ScreenProps } from "./shared";

/** The tenant's policies for Open Policy Agent: what is published, and its versions. */
export function PoliciesScreen({ text }: ScreenProps) {
  return <Page title={text.policies}>{null}</Page>;
}
