import { Page, type ScreenProps } from "./shared";

export function CustomAttributesScreen({ text }: ScreenProps) {
  return <Page title={text.customAttributes}>{null}</Page>;
}
