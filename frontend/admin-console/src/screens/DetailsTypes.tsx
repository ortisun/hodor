import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { HStack } from "@astryxdesign/core/HStack";
import { Table } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { TextArea } from "@astryxdesign/core/TextArea";
import { TextInput } from "@astryxdesign/core/TextInput";
import { VStack } from "@astryxdesign/core/VStack";
import { useCallback, useState } from "react";
import { may } from "../actions";
import {
  DETAIL_LANGUAGES,
  type DetailCheck,
  type DetailLanguage,
  type DetailsType,
  type DetailValue,
  type DetailWords,
  type Failure,
  type ResourceServer,
  type SummaryPart,
} from "../client";
import { named, type Messages } from "../messages";
import { Confirm, Consequence } from "../parts/Confirm";
import { FormFailure } from "../parts/FormFailure";
import { asFailure, Failed, useLoaded, Waiting } from "../parts/Loaded";
import { SettingsForm } from "../parts/SettingsForm";
import { Section } from "./ResourceServerSection";
import type { ScreenProps } from "./shared";

type PartProps = Pick<ScreenProps, "client" | "me" | "text" | "say"> & { server: ResourceServer };

type Open = { what: "register" } | { what: "change" | "check" | "remove"; type: DetailsType } | null;

/** JSON typed in a text area, read; `undefined` when it is not JSON. */
function parsed(typed: string): unknown {
  try {
    return JSON.parse(typed) as unknown;
  } catch {
    return undefined;
  }
}

function isObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

/** A value of a detail as text: a list joined with commas, anything else as JSON writes it. */
function valueText(value: DetailValue): string {
  return Array.isArray(value) ? value.map((each) => String(each)).join(", ") : String(value);
}

/**
 * A summary as the consent page shows it: the administrator's words as
 * text, each value of the detail quoted in a style of its own, and a value
 * the detail does not hold as "not given".
 */
function Summary({ parts, text }: { parts: SummaryPart[]; text: Messages }) {
  return (
    <p className="console-detail-summary">
      {parts.map((part, index) =>
        part.kind === "text" ? (
          <span key={index}>{part.text}</span>
        ) : part.kind === "value" ? (
          <q key={index} className="console-detail-value">
            {valueText(part.value)}
          </q>
        ) : (
          <em key={index} className="console-detail-missing">
            {text.detailNotGiven}
          </em>
        ),
      )}
    </p>
  );
}

/** The languages of a type's words, English first. */
function languagesOf(type: DetailsType): DetailLanguage[] {
  return DETAIL_LANGUAGES.filter((language) => type.display[language] !== undefined);
}

/**
 * The types of authorization details of a resource server: what a detail
 * of each may hold and how the consent page words it. A type is
 * registered, changed from what it reads when its form opens, checked
 * against a sample detail and removed. See
 * docs/architecture/admin-console.md, "Types of authorization details".
 */
export function DetailsTypes({ server, client, me, text, say }: PartProps) {
  const load = useCallback(() => client.listDetailsTypes(server.id), [client, server.id]);
  const [loading, again] = useLoaded<DetailsType[]>(load);
  const [open, setOpen] = useState<Open>(null);
  const [reading, setReading] = useState<string | null>(null);
  const [failure, setFailure] = useState<Failure | null>(null);
  const close = () => setOpen(null);

  /** Reads a type as it is now, then opens what was asked for it: its change and its removal carry this read's tag. */
  async function readThen(what: "change" | "remove", type: DetailsType) {
    setReading(type.id);
    setFailure(null);
    try {
      setOpen({ what, type: await client.getDetailsType(server.id, type.id) });
    } catch (thrown) {
      setFailure(asFailure(thrown));
    } finally {
      setReading(null);
    }
  }

  const latest = () => {
    close();
    again();
  };

  return (
    <Section
      title={text.detailsTypesTitle}
      actions={
        may(me.permissions, "registerDetailsType") ? (
          <Button label={text.registerDetailsType} onClick={() => setOpen({ what: "register" })} />
        ) : undefined
      }
    >
      <FormFailure failure={failure} text={text} />
      {loading.state === "loading" ? <Waiting text={text} /> : null}
      {loading.state === "failed" ? <Failed failure={loading.failure} again={again} text={text} /> : null}
      {loading.state === "loaded" ? (
        <Table<{ id: string; type: DetailsType }>
          data={loading.value.map((type) => ({ id: type.id, type }))}
          idKey="id"
          emptyState={<EmptyState title={text.noDetailsTypes} description={text.noDetailsTypesHint} isCompact />}
          columns={[
            {
              key: "type",
              header: text.detailsTypeLabel,
              renderCell: ({ type }) => <span className="console-mono console-wrap">{type.type}</span>,
            },
            {
              key: "words",
              header: text.detailsColumnWords,
              renderCell: ({ type }) => (
                <VStack gap={2}>
                  {languagesOf(type).map((language) => (
                    <VStack key={language} gap={0}>
                      <Text>{text.detailsWordsIn(named(text.detailsLanguages, language), type.display[language]?.name ?? "")}</Text>
                      <Text type="supporting" color="secondary">
                        <span className="console-wrap">{type.display[language]?.summary ?? ""}</span>
                      </Text>
                    </VStack>
                  ))}
                </VStack>
              ),
            },
            {
              key: "schema",
              header: text.detailsSchemaLabel,
              renderCell: ({ type }) => (
                <details className="console-detail-schema">
                  <summary>{text.detailsShowSchema}</summary>
                  <pre className="console-code">{JSON.stringify(type.schema, null, 2)}</pre>
                </details>
              ),
            },
            {
              key: "actions",
              header: "",
              align: "end",
              renderCell: ({ type }) => (
                <HStack gap={2} justify="end" wrap="wrap">
                  {may(me.permissions, "checkDetailsType") ? (
                    <Button size="sm" label={text.checkDetail} onClick={() => setOpen({ what: "check", type })} />
                  ) : null}
                  {may(me.permissions, "changeDetailsType") ? (
                    <Button
                      size="sm"
                      label={text.changeSection}
                      isLoading={reading === type.id && open === null}
                      onClick={() => void readThen("change", type)}
                    />
                  ) : null}
                  {may(me.permissions, "removeDetailsType") ? (
                    <Button size="sm" label={text.remove} onClick={() => void readThen("remove", type)} />
                  ) : null}
                </HStack>
              ),
            },
          ]}
        />
      ) : null}

      {open?.what === "register" || open?.what === "change" ? (
        <DetailsTypeForm
          server={server}
          current={open.what === "change" ? open.type : null}
          text={text}
          onClose={close}
          onLatest={latest}
          submit={async (type, settings) => {
            const saved =
              open.what === "change"
                ? await client.changeDetailsType(server.id, open.type.id, settings)
                : await client.registerDetailsType(server.id, type, settings);
            close();
            say(text.detailsTypeSaved(saved.type));
            again();
          }}
        />
      ) : null}

      {open?.what === "check" ? (
        <CheckForm
          type={open.type}
          text={text}
          onClose={close}
          check={(detail) => client.checkDetail(server.id, open.type.id, detail)}
        />
      ) : null}

      {open?.what === "remove" ? (
        <Confirm
          action="removeDetailsType"
          title={text.removeDetailsTypeTitle(open.type.type)}
          confirmLabel={text.removeTheDetailsType}
          text={text}
          onClose={close}
          onConfirm={async () => {
            await client.removeDetailsType(server.id, open.type.id);
            close();
            say(text.detailsTypeRemoved(open.type.type));
            again();
          }}
        >
          <ul className="console-facts">
            <Consequence what={text.removeDetailsTypeConsequence} value={text.removeDetailsTypeConsequenceValue} />
          </ul>
          <Text>{text.removeDetailsTypeTokens}</Text>
        </Confirm>
      ) : null}
    </Section>
  );
}

interface FormProps {
  server: ResourceServer;
  /** The type being changed, as read when the form opened; `null` to register one. */
  current: DetailsType | null;
  text: Messages;
  onClose: () => void;
  onLatest: () => void;
  /** Registers or changes; a failure it throws is shown in the form, with the place the server names. */
  submit: (type: string, settings: { display: Partial<Record<DetailLanguage, DetailWords>>; schema: unknown }) => Promise<void>;
}

/**
 * The form of a type: its type, only when it is registered; its name and
 * summary in English and, optionally, in Brazilian Portuguese; and its
 * schema, written as JSON. The server checks the schema and the
 * placeholders; the form only says when the schema is not JSON.
 */
function DetailsTypeForm({ server, current, text, onClose, onLatest, submit }: FormProps) {
  const [type, setType] = useState(current?.type ?? "");
  const [englishName, setEnglishName] = useState(current?.display.en?.name ?? "");
  const [englishSummary, setEnglishSummary] = useState(current?.display.en?.summary ?? "");
  const [portugueseName, setPortugueseName] = useState(current?.display["pt-BR"]?.name ?? "");
  const [portugueseSummary, setPortugueseSummary] = useState(current?.display["pt-BR"]?.summary ?? "");
  const [schema, setSchema] = useState(current === null ? "" : JSON.stringify(current.schema, null, 2));
  const [schemaProblem, setSchemaProblem] = useState<string | null>(null);
  const [halfGiven, setHalfGiven] = useState(false);
  const english = named(text.detailsLanguages, "en");
  const portuguese = named(text.detailsLanguages, "pt-BR");
  const ready =
    (current !== null || type.trim() !== "") &&
    englishName.trim() !== "" &&
    englishSummary.trim() !== "" &&
    schema.trim() !== "";

  return (
    <SettingsForm
      action={current === null ? "registerDetailsType" : "changeDetailsType"}
      title={current === null ? text.registerDetailsTypeTitle(server.audience) : text.changeDetailsTypeTitle(current.type)}
      submitLabel={text.saveDetailsType}
      ready={ready}
      text={text}
      width={720}
      onClose={onClose}
      onLatest={onLatest}
      onSubmit={async () => {
        const read = parsed(schema);
        const problem = read === undefined ? text.detailsNotJson : isObject(read) ? null : text.detailsSchemaNotObject;
        const half = (portugueseName.trim() === "") !== (portugueseSummary.trim() === "");
        setSchemaProblem(problem);
        setHalfGiven(half);
        if (problem !== null || half) {
          return;
        }
        const display: Partial<Record<DetailLanguage, DetailWords>> = {
          en: { name: englishName, summary: englishSummary },
        };
        if (portugueseName.trim() !== "") {
          display["pt-BR"] = { name: portugueseName, summary: portugueseSummary };
        }
        await submit(type, { display, schema: read });
      }}
    >
      {current === null ? (
        <TextInput
          label={text.detailsTypeLabel}
          description={text.detailsTypeHint}
          value={type}
          onChange={setType}
          autoComplete="off"
          autoCapitalize="none"
          hasSpellCheck={false}
          hasAutoFocus
          width="100%"
        />
      ) : (
        <VStack gap={1}>
          <Text>{text.detailsTypeLabel}</Text>
          <span className="console-mono console-wrap">{current.type}</span>
          <Text type="supporting" color="secondary">
            {text.detailsTypeFixed}
          </Text>
        </VStack>
      )}
      <TextInput
        label={text.detailsNameLabel(english)}
        description={text.detailsNameHint}
        value={englishName}
        onChange={setEnglishName}
        autoComplete="off"
        width="100%"
      />
      <TextArea
        label={text.detailsSummaryLabel(english)}
        description={text.detailsSummaryHint}
        value={englishSummary}
        onChange={setEnglishSummary}
        rows={2}
        width="100%"
      />
      <TextInput
        label={text.detailsNameLabel(portuguese)}
        description={text.detailsOptionalHint}
        value={portugueseName}
        onChange={(typed) => {
          setPortugueseName(typed);
          setHalfGiven(false);
        }}
        status={halfGiven ? { type: "error", message: text.detailsHalfGiven } : undefined}
        autoComplete="off"
        width="100%"
      />
      <TextArea
        label={text.detailsSummaryLabel(portuguese)}
        description={text.detailsOptionalHint}
        value={portugueseSummary}
        onChange={(typed) => {
          setPortugueseSummary(typed);
          setHalfGiven(false);
        }}
        rows={2}
        width="100%"
      />
      <TextArea
        label={text.detailsSchemaLabel}
        description={text.detailsSchemaHint}
        value={schema}
        onChange={(typed) => {
          setSchema(typed);
          setSchemaProblem(null);
        }}
        status={schemaProblem === null ? undefined : { type: "error", message: schemaProblem }}
        rows={14}
        width="100%"
      />
    </SettingsForm>
  );
}

/**
 * Checks a sample detail against a type, as a request would be checked,
 * and shows what the consent page would say of it in each language of the
 * type, or the first failure, by its place. Nothing is changed.
 */
function CheckForm({
  type,
  text,
  onClose,
  check,
}: {
  type: DetailsType;
  text: Messages;
  onClose: () => void;
  check: (detail: unknown) => Promise<DetailCheck>;
}) {
  const [sample, setSample] = useState(`{\n  "type": ${JSON.stringify(type.type)}\n}`);
  const [problem, setProblem] = useState<string | null>(null);
  const [result, setResult] = useState<DetailCheck | null>(null);

  return (
    <SettingsForm
      action="checkDetailsType"
      title={text.checkDetailTitle(type.type)}
      submitLabel={text.checkTheDetail}
      ready={sample.trim() !== ""}
      text={text}
      width={720}
      onClose={onClose}
      onSubmit={async () => {
        const read = parsed(sample);
        const found = read === undefined ? text.detailsNotJson : isObject(read) ? null : text.detailNotObject;
        setProblem(found);
        setResult(null);
        if (found !== null) {
          return;
        }
        setResult(await check(read));
      }}
    >
      <TextArea
        label={text.checkDetailLabel}
        description={text.checkDetailHint}
        value={sample}
        onChange={(typed) => {
          setSample(typed);
          setProblem(null);
        }}
        status={problem === null ? undefined : { type: "error", message: problem }}
        rows={10}
        width="100%"
      />
      {result === null ? null : result.valid ? (
        <VStack gap={3} role="status">
          <Text>{text.detailValid}</Text>
          {Object.entries(result.summaries)
            .sort(([one], [other]) => (one === "en" ? -1 : other === "en" ? 1 : one.localeCompare(other)))
            .map(([language, parts]) => (
              <VStack key={language} gap={1}>
                <Text type="supporting" color="secondary">
                  {named(text.detailsLanguages, language)}
                </Text>
                <Summary parts={parts ?? []} text={text} />
              </VStack>
            ))}
        </VStack>
      ) : (
        <Banner
          status="warning"
          role="status"
          title={text.detailRefused(result.pointer === "" ? text.detailTop : result.pointer, result.reason)}
        />
      )}
    </SettingsForm>
  );
}
