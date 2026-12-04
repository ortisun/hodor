import { Page, type ScreenProps } from "./shared";

export function SettingsScreen({ text }: ScreenProps) {
  return <Page title={text.tenantSettings}>{null}</Page>;
}
