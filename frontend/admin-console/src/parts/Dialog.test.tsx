import { Button } from "@astryxdesign/core/Button";
import { DialogHeader } from "@astryxdesign/core/Dialog";
import { LayerProvider } from "@astryxdesign/core/Layer";
import { TextInput } from "@astryxdesign/core/TextInput";
import { cleanup, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { type FormEvent, useState } from "react";
import { afterAll, afterEach, beforeAll, describe, expect, it } from "vitest";
import { Dialog } from "./Dialog";

afterEach(cleanup);

// In a browser, Astryx's style sheet lays out a dialog drawn open from its
// first render, before `showModal()`, so a field of the dialog that takes the
// focus as it appears takes it at once, before Astryx's dialog notes where
// the focus was. The unit tests load no style sheet, and a closed `<dialog>`
// is not laid out; this rule lays it out as the browser does. Every dialog of
// this file is open while it is drawn.
const layout = document.createElement("style");
layout.textContent = "dialog { display: flex; }";
beforeAll(() => {
  document.head.append(layout);
});
afterAll(() => {
  layout.remove();
});

/**
 * A button that opens a form in a dialog, drawn only while it is open, as
 * the console's screens do. Its first field takes the focus as it appears,
 * as the first field of every form of the console does.
 */
function Opener({ removesOpener = false }: { removesOpener?: boolean }) {
  const [open, setOpen] = useState(false);
  const [sent, setSent] = useState(false);
  const close = () => setOpen(false);
  function send(event: FormEvent) {
    event.preventDefault();
    setSent(true);
    close();
  }
  return (
    <LayerProvider>
      <Button label="Before" onClick={() => undefined} />
      {removesOpener && sent ? null : <Button label="Change" onClick={() => setOpen(true)} />}
      {open ? (
        <Dialog onOpenChange={close} purpose="form">
          <DialogHeader title="Change the group" onOpenChange={close} />
          <form noValidate onSubmit={send}>
            <TextInput label="Name" value="" onChange={() => undefined} hasAutoFocus />
            <Button label="Cancel" onClick={close} />
            <Button type="submit" label="Save" />
          </form>
        </Dialog>
      ) : null}
    </LayerProvider>
  );
}

/** Opens the dialog from its button, and checks that its field has the focus. */
async function openDialog(user: ReturnType<typeof userEvent.setup>) {
  const opener = screen.getByRole("button", { name: "Change" });
  await user.click(opener);
  const dialog = await screen.findByRole("dialog");
  await waitFor(() => expect(document.activeElement).toBe(within(dialog).getByLabelText("Name")));
  return { opener, dialog };
}

async function closed() {
  await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
}

describe("a dialog gives the focus back to the element that opened it", () => {
  it("when it is closed with Escape", async () => {
    const user = userEvent.setup();
    render(<Opener />);
    const { opener } = await openDialog(user);
    await user.keyboard("{Escape}");
    await closed();
    await waitFor(() => expect(document.activeElement).toBe(opener));
  });

  it("when it is closed with Cancel", async () => {
    const user = userEvent.setup();
    render(<Opener />);
    const { opener, dialog } = await openDialog(user);
    await user.click(within(dialog).getByRole("button", { name: "Cancel" }));
    await closed();
    await waitFor(() => expect(document.activeElement).toBe(opener));
  });

  it("when it is closed with its close button", async () => {
    const user = userEvent.setup();
    render(<Opener />);
    const { opener, dialog } = await openDialog(user);
    await user.click(within(dialog).getByRole("button", { name: /close/i }));
    await closed();
    await waitFor(() => expect(document.activeElement).toBe(opener));
  });

  it("after its form was sent", async () => {
    const user = userEvent.setup();
    render(<Opener />);
    const { opener } = await openDialog(user);
    await user.keyboard("{Enter}");
    await closed();
    await waitFor(() => expect(document.activeElement).toBe(opener));
  });

  it("each time it opens, with the keyboard alone", async () => {
    const user = userEvent.setup();
    render(<Opener />);
    await user.tab();
    await user.tab();
    const opener = screen.getByRole("button", { name: "Change" });
    expect(document.activeElement).toBe(opener);
    for (let time = 0; time < 2; time += 1) {
      await user.keyboard("{Enter}");
      await screen.findByRole("dialog");
      await user.keyboard("{Escape}");
      await closed();
      await waitFor(() => expect(document.activeElement).toBe(opener));
    }
  });

  it("and to nothing when that element is no longer on the page", async () => {
    const user = userEvent.setup();
    render(<Opener removesOpener />);
    await openDialog(user);
    await user.keyboard("{Enter}");
    await closed();
    expect(screen.queryByRole("button", { name: "Change" })).toBeNull();
    // The focus is not left on a field of the dialog that was removed.
    expect(screen.queryByLabelText("Name")).toBeNull();
    expect(document.activeElement?.isConnected).toBe(true);
  });
});
