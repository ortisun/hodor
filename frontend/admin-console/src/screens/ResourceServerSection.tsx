import { Card } from "@astryxdesign/core/Card";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { VStack } from "@astryxdesign/core/VStack";
import type { ReactNode } from "react";

/** A part of the page, named for those who read it with a screen reader. */
export function Section({ title, actions, children }: { title: string; actions?: ReactNode; children: ReactNode }) {
  return (
    <Card>
      <section aria-label={title}>
        <VStack gap={3}>
          <HStack justify="between" vAlign="center">
            <Heading level={2}>{title}</Heading>
            {actions === undefined ? null : <HStack gap={2}>{actions}</HStack>}
          </HStack>
          {children}
        </VStack>
      </section>
    </Card>
  );
}

