import { Building2 } from "lucide-react";
import { Heading } from "@astryxdesign/core/Heading";
import { VStack } from "@astryxdesign/core/VStack";
import { type ReactNode, useEffect, useId, useRef } from "react";
import type { Messages } from "../messages";
import { useBrand } from "./Brand";
import { PreferenceFields } from "./Preferences";

interface FrameProps {
  tenant: string;
  title: string;
  text: Messages;
  children: ReactNode;
}

/**
 * What every page has: the card, the tenant, the heading, and at its end
 * the language and the appearance to choose. The tenant is shown by the
 * name and the logo of its brand, when the page read them, and by its slug
 * otherwise. When the heading changes it takes focus, so that a screen
 * reader announces what is now shown.
 */
export function Frame({ tenant, title, text, children }: FrameProps) {
  const heading = useRef<HTMLHeadingElement>(null);
  const headingId = useId();
  const brand = useBrand();
  const name = brand?.name ?? tenant;

  useEffect(() => {
    document.title = `${title} · ${name}`;
    heading.current?.focus();
  }, [title, name]);

  return (
    <main className="auth-page">
      <div className="auth-layout">
        <div className="auth-art" aria-hidden="true">
          <div className="auth-wordmark">Hodor</div>
        </div>
        <section className="auth-card" aria-labelledby={headingId}>
          <VStack gap={5}>
            <header className="auth-header">
              <div className="auth-tenant">
                {brand?.logo ? (
                  <img className="auth-brand-logo" src={brand.logo} alt="" />
                ) : (
                  <Building2 size={16} aria-hidden="true" />
                )}
                <span>
                  {text.organization}: {name}
                </span>
              </div>
              <Heading level={1} id={headingId} ref={heading} tabIndex={-1} className="auth-title">
                {title}
              </Heading>
            </header>
            {children}
            <PreferenceFields text={text} />
          </VStack>
        </section>
      </div>
    </main>
  );
}
