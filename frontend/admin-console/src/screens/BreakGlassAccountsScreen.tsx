import { Badge } from "@astryxdesign/core/Badge";
import { Button } from "@astryxdesign/core/Button";
import { Card } from "@astryxdesign/core/Card";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { HStack } from "@astryxdesign/core/HStack";
import { Link } from "@astryxdesign/core/Link";
import { Table } from "@astryxdesign/core/Table";
import { useCallback, useState } from "react";
import { may } from "../actions";
import type { BreakGlassMark } from "../client";
import { moment } from "../messages";
import { type Chosen, ChooseByName } from "../parts/ChooseByName";
import { Failed, useLoaded, Waiting } from "../parts/Loaded";
import { MarkDialog, type Marking } from "./PersonSections";
import { follow, Page, type ScreenProps } from "./shared";

// The tenant's break-glass accounts: every mark, oldest first, with its
// uses, and the changes of a mark. See docs/architecture/admin-console.md,
// "Break-glass accounts and support grants in the console".

type Row = { id: string; mark: BreakGlassMark };

/** What names a mark: the person's address or username, or their identifier. */
function nameOfMark(mark: BreakGlassMark): string {
  return mark.name ?? mark.userId;
}

export function BreakGlassAccountsScreen({ client, me, text, go, path, say }: ScreenProps) {
  const [marks, again] = useLoaded<BreakGlassMark[]>(useCallback(() => client.listBreakGlassAccounts(), [client]));
  const [open, setOpen] = useState<{ marking: Marking; mark: BreakGlassMark | null } | null>(null);
  const [chosen, setChosen] = useState<Chosen | null>(null);
  const mayMark = may(me.permissions, "markBreakGlass");
  const mayUnmark = may(me.permissions, "unmarkBreakGlass");

  function close() {
    setOpen(null);
    setChosen(null);
  }

  // A person chosen by name is typed by what names them: the start of their label, their address when it shows one.
  const chosenTyped = chosen === null ? null : (/\(([^()]+)\)$/.exec(chosen.label)?.[1] ?? chosen.label);
  const marked = open?.mark ?? null;

  return (
    <Page
      title={text.breakGlassAccounts}
      lead={text.breakGlassAccountsLead}
      actions={mayMark ? <Button variant="primary" label={text.markAPerson} onClick={() => setOpen({ marking: "mark", mark: null })} /> : null}
    >
      <Card>
        {marks.state === "loading" ? <Waiting text={text} /> : null}
        {marks.state === "failed" ? <Failed failure={marks.failure} again={again} text={text} /> : null}
        {marks.state === "loaded" ? (
          <Table<Row>
            data={marks.value.map((mark) => ({ id: mark.userId, mark }))}
            idKey="id"
            emptyState={<EmptyState title={text.noBreakGlass} description={text.noBreakGlassHint} isCompact />}
            columns={[
              {
                key: "person",
                header: text.columnPerson,
                renderCell: ({ mark }) => (
                  <Link
                    href={path({ name: "user", id: mark.userId })}
                    onClick={(event) => follow(event, go, { name: "user", id: mark.userId })}
                  >
                    {nameOfMark(mark)}
                  </Link>
                ),
              },
              { key: "reason", header: text.breakGlassReasonLabel, renderCell: ({ mark }) => mark.reason },
              { key: "marked", header: text.breakGlassMarkedAt, renderCell: ({ mark }) => moment(mark.markedAt, text) },
              {
                key: "uses",
                header: text.columnUses,
                renderCell: ({ mark }) =>
                  mark.uses > 0 ? <Badge variant="warning" label={String(mark.uses)} /> : String(mark.uses),
              },
              {
                key: "last",
                header: text.columnLastUse,
                renderCell: ({ mark }) => (mark.lastUsedAt === null ? text.never : moment(mark.lastUsedAt, text)),
              },
              {
                key: "actions",
                header: "",
                align: "end",
                renderCell: ({ mark }) => (
                  <HStack gap={2} justify="end">
                    {mark.uses > 0 && mayMark ? (
                      <Button size="sm" label={text.markAgain} onClick={() => setOpen({ marking: "again", mark })} />
                    ) : null}
                    {mayUnmark ? (
                      <Button size="sm" label={text.unmarkBreakGlass} onClick={() => setOpen({ marking: "unmark", mark })} />
                    ) : null}
                  </HStack>
                ),
              },
            ]}
          />
        ) : null}
      </Card>

      {open !== null ? (
        <MarkDialog
          marking={open.marking}
          userId={marked?.userId ?? chosen?.id ?? null}
          who={marked === null ? (chosen?.label ?? text.breakGlassPersonLabel) : nameOfMark(marked)}
          typed={marked === null ? chosenTyped : nameOfMark(marked)}
          client={client}
          reason={open.marking === "again" ? (marked?.reason ?? "") : ""}
          onClose={close}
          onDone={(done) => {
            const who = marked === null ? (chosenTyped ?? "") : nameOfMark(marked);
            close();
            say(done === null ? text.breakGlassUnmarked(who) : text.breakGlassMarked(who));
            again();
          }}
          text={text}
        >
          {marked === null ? (
            <ChooseByName
              kind="user"
              client={client}
              label={text.breakGlassPersonLabel}
              value={chosen}
              onChange={setChosen}
              text={text}
            />
          ) : null}
        </MarkDialog>
      ) : null}
    </Page>
  );
}
