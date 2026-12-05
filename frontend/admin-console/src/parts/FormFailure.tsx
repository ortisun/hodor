import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import type { Failure } from "../client";
import { describe, type Messages } from "../messages";

interface Props {
  failure: Failure | null;
  /**
   * Shows what is there now, when the change was refused because someone
   * changed it since it was read: the screen reads it again and the form
   * closes. Left out, the person closes the form and opens it again.
   */
  onLatest?: () => void;
  text: Messages;
}

/**
 * Why a form's change was refused. A change refused because someone else
 * changed what the form showed changed nothing, and offers to show the
 * latest (Decision 0118).
 */
export function FormFailure({ failure, onLatest, text }: Props) {
  if (failure === null) {
    return null;
  }
  return (
    <Banner
      status="error"
      title={describe(failure, text)}
      role="alert"
      endContent={failure.stale && onLatest !== undefined ? <Button label={text.showLatest} onClick={onLatest} /> : undefined}
    />
  );
}
