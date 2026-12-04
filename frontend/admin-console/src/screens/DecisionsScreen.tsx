import { Page, type ScreenProps } from "./shared";

/** The record of decisions, filtered, with its settings. */
export function DecisionsScreen({ text }: ScreenProps) {
  return <Page title={text.decisions}>{null}</Page>;
}
