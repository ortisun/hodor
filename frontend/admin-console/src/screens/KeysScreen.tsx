import { Page, type ScreenProps } from "./shared";

export function KeysScreen({ text }: ScreenProps) {
  return <Page title={text.signingKeys}>{null}</Page>;
}
