import { Card } from "@astryxdesign/core/Card";
import { Heading } from "@astryxdesign/core/Heading";
import { Text } from "@astryxdesign/core/Text";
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
      <section className="auth-card" aria-labelledby={headingId}>
        <Card padding={6}>
          <VStack gap={5}>
            <VStack gap={1}>
              {brand?.logo ? (
                // The name beside it says the same: the logo is decoration.
                <img className="auth-brand-logo" src={brand.logo} alt="" />
              ) : null}
              <Text as="p" type="supporting" color="secondary">
                {text.organization}: {name}
              </Text>
              <Heading level={1} id={headingId} ref={heading} tabIndex={-1} className="auth-title">
                {title}
              </Heading>
            </VStack>
            {children}
            <PreferenceFields text={text} />
          </VStack>
        </Card>
      </section>
    </main>
  );
}
