import { Banner } from "@astryxdesign/core/Banner";
import { FileInput } from "@astryxdesign/core/FileInput";
import { HStack } from "@astryxdesign/core/HStack";
import { Text } from "@astryxdesign/core/Text";
import { useState } from "react";
import type { ActionName } from "../actions";
import type { Logo } from "../client";
import type { Messages } from "../messages";
import { Confirm } from "./Confirm";

/** The largest PNG file Hodor takes as a logo, in bytes: 256 kibibytes (Decision 0129). */
export const LARGEST_LOGO_BYTES = 262_144;

/** A color written `#rrggbb`, the one way a theme writes its colors. */
export const WRITTEN_COLOR = /^#[0-9a-fA-F]{6}$/;

/**
 * A sample of a color beside where it is written: a square drawn with the
 * color as its fill, which the Content Security Policy allows where it
 * allows no inline style. Nothing is drawn for a color not yet written.
 */
export function Swatch({ color }: { color: string }) {
  return (
    <svg className="console-swatch" width="20" height="20" viewBox="0 0 20 20" aria-hidden="true">
      {WRITTEN_COLOR.test(color) ? (
        <rect x="0.5" y="0.5" width="19" height="19" rx="3" fill={color} stroke="currentColor" strokeOpacity="0.4" />
      ) : (
        <rect x="0.5" y="0.5" width="19" height="19" rx="3" fill="none" stroke="currentColor" strokeDasharray="3 2" />
      )}
    </svg>
  );
}

/** A logo as Hodor serves it, with its size; or that there is none. */
export function LogoShown({ logo, owner, text }: { logo: Logo | null; owner: string; text: Messages }) {
  if (logo === null) {
    return <>{text.noLogo}</>;
  }
  return (
    <HStack gap={3} vAlign="center" wrap="wrap">
      <img className="console-logo" src={logo.address} alt={text.logoOf(owner)} />
      <Text type="supporting" color="secondary">
        {text.logoSize(logo.width, logo.height)}
      </Text>
    </HStack>
  );
}

interface ChooseLogoProps {
  action: ActionName;
  title: string;
  /** Sends the bytes of the file chosen. A failure it throws is shown in the dialog. */
  send: (png: Uint8Array<ArrayBuffer>) => Promise<void>;
  onClose: () => void;
  text: Messages;
}

/**
 * Sends a PNG file as a logo, at level 1. A file larger than Hodor takes
 * is refused here, before it is sent; anything else of the file the server
 * checks, as it decodes it and writes its pixels again.
 */
export function ChooseLogo({ action, title, send, onClose, text }: ChooseLogoProps) {
  const [file, setFile] = useState<File | null>(null);
  const tooLarge = file !== null && file.size > LARGEST_LOGO_BYTES;
  return (
    <Confirm
      action={action}
      title={title}
      confirmLabel={text.setLogo}
      ready={file !== null && !tooLarge}
      isDestructive={false}
      text={text}
      onClose={onClose}
      onConfirm={async () => {
        if (file !== null) {
          await send(new Uint8Array(await file.arrayBuffer()));
        }
      }}
    >
      <Text>{text.chooseLogoLead}</Text>
      <FileInput
        label={text.logoFileLabel}
        accept="image/png"
        value={file}
        onChange={(chosen: File | File[] | null) => setFile(Array.isArray(chosen) ? (chosen[0] ?? null) : chosen)}
        width="100%"
      />
      {tooLarge ? <Banner status="error" title={text.logoFileTooLarge} role="alert" /> : null}
      <Text type="supporting" color="secondary">
        {text.brandNextPage}
      </Text>
    </Confirm>
  );
}

/** Removes a logo, at level 1. */
export function RemoveLogo({
  action,
  title,
  remove,
  onClose,
  text,
}: {
  action: ActionName;
  title: string;
  remove: () => Promise<void>;
  onClose: () => void;
  text: Messages;
}) {
  return (
    <Confirm action={action} title={title} confirmLabel={text.removeLogo} text={text} onClose={onClose} onConfirm={remove}>
      <Text>{text.removeLogoLead}</Text>
    </Confirm>
  );
}
