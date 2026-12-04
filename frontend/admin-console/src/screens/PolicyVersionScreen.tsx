import { Page, type ScreenProps } from "./shared";

/** A policy version: its files, its report, its simulations, and the command that publishes it. */
export function PolicyVersionScreen({ text }: ScreenProps & { number: number }) {
  return <Page title={text.policies}>{null}</Page>;
}
