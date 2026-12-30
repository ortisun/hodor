import { Dialog as AstryxDialog, type DialogProps } from "@astryxdesign/core/Dialog";
import { useEffect, useRef, useState } from "react";

/** Astryx's dialog without `isOpen`: a dialog of the console is open while it is drawn. */
export type Props = Omit<DialogProps, "isOpen" | "ref">;

/**
 * Every dialog of the console (docs/architecture/admin-console.md, "How a
 * screen is built"). It is drawn only while it is open, and when it closes,
 * by Escape, by Cancel, by its close button or after its form was sent, it
 * gives the focus back to the element that had it when it opened, if that
 * element is still on the page.
 *
 * Astryx's dialog notes that element itself, but too late for a dialog drawn
 * open: a field that takes the focus as it appears, as the first field of
 * every form does, has it by then, and the dialog would give the focus back
 * to its own field, which is gone. This one reads it as the dialog is first
 * drawn, before anything of the dialog is on the page.
 */
export function Dialog(props: Props) {
  const [opener] = useState(focusedElement);
  const dialog = useRef<HTMLDialogElement>(null);

  useEffect(() => {
    const shown = dialog.current;
    return () => {
      // The dialog has left the page, and with it the focus it held. A
      // dialog only pretended to be removed is still there, and an element
      // that took the focus since, such as a field of the next dialog, keeps it.
      if (shown === null || shown.isConnected || !focusIsLost() || opener === null || !opener.isConnected) {
        return;
      }
      opener.focus({ preventScroll: true });
    };
  }, [opener]);

  return <AstryxDialog {...props} ref={dialog} isOpen />;
}

/** The element that has the focus, or `null` when nothing on the page has it. */
function focusedElement(): HTMLElement | null {
  const focused = document.activeElement;
  return focused instanceof HTMLElement && focused !== document.body ? focused : null;
}

/** Whether the focus is on nothing, as it is after the element that had it was removed. */
function focusIsLost(): boolean {
  const focused = document.activeElement;
  return focused === null || focused === document.body;
}
