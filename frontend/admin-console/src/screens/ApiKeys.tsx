import { Badge } from "@astryxdesign/core/Badge";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { Table } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { useCallback, useState } from "react";
import { may } from "../actions";
import type { ApiKey, Client, Me, Workload } from "../client";
import { moment, named, type Messages } from "../messages";
import { Confirm } from "../parts/Confirm";
import { Failed, useLoaded, Waiting } from "../parts/Loaded";
const tone = { active: "success", expired: "neutral", revoked: "error" } as const;
export function ApiKeys({
  workload,
  client,
  me,
  text,
  say,
}: {
  workload: Workload;
  client: Client;
  me: Me;
  text: Messages;
  say: (message: string) => void;
}) {
  const { kind, id } = workload;
  const load = useCallback(() => client.listApiKeys(kind, id), [client, kind, id]);
  const [keys, again] = useLoaded<ApiKey[]>(load);
  const [open, setOpen] = useState<ApiKey | null>(null);
  const close = () => setOpen(null);
  return (
    <VStack gap={3}>
      <HStack justify="between" vAlign="center">
        <VStack gap={1}>
          <Heading level={2}>{text.apiKeysTitle}</Heading>
          <Text type="supporting" color="secondary">
            {text.apiKeysLead}
          </Text>
        </VStack>
      </HStack>
      {keys.state === "loading" ? <Waiting text={text} /> : null}
      {keys.state === "failed" ? <Failed failure={keys.failure} again={again} text={text} /> : null}
      {keys.state === "loaded" ? (
        <Table<{ id: string; key: ApiKey }>
          data={keys.value.map((key) => ({ id: key.id, key }))}
          idKey="id"
          emptyState={<EmptyState title={text.noApiKeys} description={text.noApiKeysHint} isCompact />}
          columns={[
            {
              key: "name",
              header: text.columnName,
              renderCell: ({ key }) => (
                <VStack gap={0}>
                  <Text>{key.name}</Text>
                  <span className="console-mono">{text.apiKeyHint(key.hint)}</span>
                </VStack>
              ),
            },
            {
              key: "scopes",
              header: text.columnScopes,
              renderCell: ({ key }) => (
                <VStack gap={0}>
                  {key.scopes.map((scope) => (
                    <span key={scope} className="console-mono">
                      {scope}
                    </span>
                  ))}
                  {key.applicationId !== null ? (
                    <Text type="supporting" color="secondary">
                      {text.oneApplication(key.applicationId)}
                    </Text>
                  ) : null}
                </VStack>
              ),
            },
            {
              key: "status",
              header: text.columnStatus,
              renderCell: ({ key }) => (
                <VStack gap={0}>
                  <Badge
                    variant={tone[key.status as keyof typeof tone] ?? "neutral"}
                    label={named(text.apiKeyStatus, key.status)}
                  />
                  <Text type="supporting" color="secondary">
                    {key.status === "revoked" && key.revokedAt !== null
                      ? text.keyRevokedAt(moment(key.revokedAt, text))
                      : text.keyExpires(moment(key.expiresAt, text))}
                  </Text>
                  {key.replacedBy !== null ? (
                    <Text type="supporting" color="secondary">
                      {text.keyReplaced}
                    </Text>
                  ) : null}
                </VStack>
              ),
            },
            {
              key: "used",
              header: text.columnLastUsed,
              renderCell: ({ key }) => (
                <Text color="secondary">{key.lastUsedAt === null ? text.neverUsed : moment(key.lastUsedAt, text)}</Text>
              ),
            },
            {
              key: "actions",
              header: "",
              align: "end",
              renderCell: ({ key }) =>
                key.status === "active" ? (
                  <HStack gap={2} justify="end">
                    {may(me.permissions, "revokeApiKey") ? (
                      <Button
                        size="sm"
                        variant="destructive"
                        label={text.revokeApiKey}
                        onClick={() => setOpen(key)}
                      />
                    ) : null}
                  </HStack>
                ) : null,
            },
          ]}
        />
      ) : null}

      {open !== null ? (
        <Confirm
          action="revokeApiKey"
          title={text.revokeApiKeyTitle(open.name)}
          confirmLabel={text.revokeApiKey}
          typed={open.name}
          text={text}
          onClose={close}
          onConfirm={async () => {
            await client.revokeApiKey(kind, id, open.id);
            close();
            say(text.apiKeyRevoked(open.name));
            again();
          }}
        >
          <Text>{text.revokeApiKeyLead}</Text>
        </Confirm>
      ) : null}
    </VStack>
  );
}
