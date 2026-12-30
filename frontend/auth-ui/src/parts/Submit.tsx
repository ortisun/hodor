import { ArrowRight, type LucideIcon } from "lucide-react";
import { Button } from "@astryxdesign/core/Button";
import type { Messages } from "../messages";

interface SubmitProps {
  label: string;
  busy: boolean;
  text: Messages;
  /** The form cannot be sent yet: what it asks for is not typed. */
  disabled?: boolean;
}

/**
 * The button that sends a form. While the request is on its way it stays
 * where it is and keeps focus, and says that work is going on.
 */
export function Submit({ label, busy, text, disabled = false }: SubmitProps) {
  return (
    <Button
      type="submit"
      endContent={label === text.continue && !busy ? <ArrowRight size={17} aria-hidden="true" /> : undefined}
      variant="primary"
      size="lg"
      width="100%"
      label={busy ? text.working : label}
      isLoading={busy}
      isDisabled={disabled}
    />
  );
}

interface ActionProps {
  icon?: LucideIcon;
  label: string;
  /** How much the action stands out. A page has one primary action at most. */
  variant?: "primary" | "secondary" | "ghost";
  busy?: boolean;
  onClick: () => void;
}

/** A button that does something other than sending the form. */
export function Action({ icon: Icon, label, variant = "secondary", busy = false, onClick }: ActionProps) {
  return (
    <Button
      icon={Icon ? <Icon aria-hidden="true" size={18} /> : undefined}
      className={variant === "secondary" ? "auth-alternative" : undefined}
      variant={variant}
      size="lg"
      width="100%"
      label={label}
      isLoading={busy}
      onClick={onClick}
    />
  );
}
