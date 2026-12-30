import { Badge } from "@astryxdesign/core/Badge";
import { Button } from "@astryxdesign/core/Button";
import { Card } from "@astryxdesign/core/Card";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { Icon } from "@astryxdesign/core/Icon";
import { Link } from "@astryxdesign/core/Link";
import { Table } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { TextArea } from "@astryxdesign/core/TextArea";
import { TextInput } from "@astryxdesign/core/TextInput";
import { VStack } from "@astryxdesign/core/VStack";
import { RefreshCw } from "lucide-react";
import { type ReactNode, useCallback, useState } from "react";
import { may } from "../actions";
import type { Screen } from "../address";
import type { Actor, AuditRecord, Finding, Permission, Posture, Severity, Signals } from "../client";
import { moment, named, type Messages } from "../messages";
import { Confirm } from "../parts/Confirm";
import { Identifier, shortened } from "../parts/Identifier";
import { Failed, useLoaded, Waiting } from "../parts/Loaded";
import { NameOf, type Names, useNames } from "./names";
import { follow, Page, type ScreenProps } from "./shared";

/** The days an acceptance lasts unless the person chooses others. */
const DEFAULT_DAYS = 7;
const MOST_DAYS = 90;
const LONGEST_REASON = 500;

const CIRCUMFERENCE = 2 * Math.PI * 54;

type Open = { what: "accept"; finding: Finding } | { what: "withdraw"; finding: Finding; acceptance: string } | null;

/**
 * The security posture, the landing screen of whoever may read the audit
 * log: the score with its trend, the findings, the live signals and the
 * latest administrative changes, all as the server computes them. Read
 * when the screen opens and when the person asks; never polled.
 */
export function PostureScreen({ client, me, text, go, path, say }: ScreenProps) {
  const loadPosture = useCallback(() => client.getPosture(), [client]);
  const [posture, againPosture] = useLoaded<Posture>(loadPosture);
  const loadFindings = useCallback(() => client.listFindings(), [client]);
  const [findings, againFindings] = useLoaded<Finding[]>(loadFindings);
  const loadSignals = useCallback(() => client.listSignals(), [client]);
  const [signals, againSignals] = useLoaded<Signals>(loadSignals);
  const loadChanges = useCallback(() => client.listChanges(), [client]);
  const [changes, againChanges] = useLoaded<AuditRecord[]>(loadChanges);
  const [open, setOpen] = useState<Open>(null);
  const known = useNames();
  const links = { client, me, text, go, path, known };

  function readAgain() {
    againPosture();
    againFindings();
    againSignals();
    againChanges();
  }

  function changed(message: string) {
    setOpen(null);
    say(message);
    againPosture();
    againFindings();
  }

  return (
    <Page
      title={text.posture}
      lead={text.postureLead}
      actions={<Button label={text.readAgain} icon={<Icon icon={RefreshCw} />} onClick={readAgain} />}
    >
      <Card>
        {posture.state === "loading" ? <Waiting text={text} /> : null}
        {posture.state === "failed" ? <Failed failure={posture.failure} again={againPosture} text={text} /> : null}
        {posture.state === "loaded" ? <Score posture={posture.value} text={text} /> : null}
      </Card>

      <Card padding={5}>
        <VStack gap={3}>
          <Heading level={2}>{text.findingsTitle}</Heading>
          {findings.state === "loading" ? <Waiting text={text} /> : null}
          {findings.state === "failed" ? <Failed failure={findings.failure} again={againFindings} text={text} /> : null}
          {findings.state === "loaded" && findings.value.length === 0 ? (
            <EmptyState title={text.noFindings} description={text.noFindingsHint} isCompact />
          ) : null}
          {findings.state === "loaded" && findings.value.length > 0 ? (
            <ul className="console-findings">
              {findings.value.map((finding) => (
                <FindingRow
                  key={`${finding.check} ${finding.object.id}`}
                  finding={finding}
                  links={links}
                  action={
                    finding.accepted !== null ? (
                      may(me.permissions, "withdrawAcceptance") ? (
                        <Button
                          size="sm"
                          label={text.withdrawAcceptance}
                          onClick={() => setOpen({ what: "withdraw", finding, acceptance: finding.accepted?.id ?? "" })}
                        />
                      ) : null
                    ) : may(me.permissions, "acceptFinding") ? (
                      <Button size="sm" label={text.acceptRisk} onClick={() => setOpen({ what: "accept", finding })} />
                    ) : null
                  }
                />
              ))}
            </ul>
          ) : null}
        </VStack>
      </Card>

      <VStack gap={3}>
        <HStack justify="between" vAlign="end" wrap="wrap" gap={2}>
          <Heading level={2}>{text.signalsTitle}</Heading>
          <Text type="supporting" color="secondary">
            {text.signalsLead}
          </Text>
        </HStack>
        {signals.state === "loading" ? <Waiting text={text} /> : null}
        {signals.state === "failed" ? <Failed failure={signals.failure} again={againSignals} text={text} /> : null}
        {signals.state === "loaded" ? <Tiles signals={signals.value} text={text} /> : null}
      </VStack>

      <Card>
        <VStack gap={3}>
          <Heading level={2}>{text.changesTitle}</Heading>
          {changes.state === "loading" ? <Waiting text={text} /> : null}
          {changes.state === "failed" ? <Failed failure={changes.failure} again={againChanges} text={text} /> : null}
          {changes.state === "loaded" ? (
            <Table<{ id: string; record: AuditRecord }>
              data={changes.value.map((record) => ({ id: String(record.sequence), record }))}
              idKey="id"
              density="compact"
              emptyState={<EmptyState title={text.noChanges} description={text.noChangesHint} isCompact />}
              columns={[
                {
                  key: "action",
                  header: text.columnAction,
                  renderCell: ({ record }) => <span className="console-mono console-whole">{record.action}</span>,
                },
                {
                  key: "actor",
                  header: text.columnActor,
                  renderCell: ({ record }) => <ActorOf actor={record.actor} links={links} />,
                },
                {
                  key: "occurred",
                  header: text.columnOccurred,
                  renderCell: ({ record }) => moment(record.occurredAt, text),
                },
                {
                  key: "open",
                  header: "",
                  align: "end",
                  renderCell: ({ record }) => {
                    const screen = { name: "auditRecord", number: record.sequence } as const;
                    return (
                      <Link href={path(screen)} onClick={(event) => follow(event, go, screen)}>
                        {text.openRecord}
                      </Link>
                    );
                  },
                },
              ]}
            />
          ) : null}
        </VStack>
      </Card>

      {open?.what === "accept" ? (
        <AcceptForm
          finding={open.finding}
          text={text}
          onClose={() => setOpen(null)}
          accept={async (reason, days) => {
            await client.acceptFinding(open.finding.check, open.finding.object.id, reason, days);
            changed(text.findingAccepted);
          }}
        />
      ) : null}

      {open?.what === "withdraw" ? (
        <Confirm
          action="withdrawAcceptance"
          title={text.withdrawAcceptanceTitle(named(text.postureChecks, open.finding.check))}
          confirmLabel={text.withdrawAcceptance}
          text={text}
          onClose={() => setOpen(null)}
          onConfirm={async () => {
            await client.withdrawAcceptance(open.acceptance);
            changed(text.acceptanceWithdrawn);
          }}
        >
          <Text>{text.withdrawAcceptanceLead}</Text>
          {open.finding.accepted !== null ? (
            <Text type="supporting" color="secondary">
              {open.finding.accepted.reason}
            </Text>
          ) : null}
        </Confirm>
      ) : null}
    </Page>
  );
}

/** What a finding or a change links with. */
interface Links extends Pick<ScreenProps, "client" | "me" | "text" | "go" | "path"> {
  known: Names;
}

/** A day the server writes as `2026-12-04`, a date of Coordinated Universal Time, as a person of this language reads it. */
function dayOf(day: string, text: Messages): string {
  const date = new Date(`${day}T00:00:00Z`);
  return Number.isNaN(date.getTime())
    ? day
    : new Intl.DateTimeFormat(text.locale, { dateStyle: "medium", timeZone: "UTC" }).format(date);
}

/**
 * A line of counts, oldest first, scaled to the highest or to `ceiling`.
 * With a label it is an image with that text; without, it is decoration
 * beside text that says the same.
 */
function Spark({ points, ceiling, label }: { points: number[]; ceiling?: number; label?: string }) {
  const highest = Math.max(1, ceiling ?? 0, ...points);
  const height = (value: number) => (30 - (value / highest) * 28).toFixed(2);
  const drawn =
    points.length === 1
      ? `M0 ${height(points[0] ?? 0)} L120 ${height(points[0] ?? 0)}`
      : points
          .map(
            (value, index) =>
              `${index === 0 ? "M" : "L"}${((index * 120) / (points.length - 1)).toFixed(2)} ${height(value)}`,
          )
          .join(" ");
  return (
    <svg
      className="console-spark"
      viewBox="0 0 120 32"
      preserveAspectRatio="none"
      {...(label === undefined ? { "aria-hidden": true } : { role: "img", "aria-label": label })}
    >
      {points.length > 0 ? <path d={drawn} /> : null}
    </svg>
  );
}

const SHAPES: Record<Severity, ReactNode> = {
  high: <path d="M6 1 12 11H0Z" />,
  medium: <rect x="1" y="1" width="10" height="10" />,
  low: <circle cx="6" cy="6" r="5" />,
};

/** The severity of a finding: a shape and a word, and a color with them. */
export function SeverityMark({ severity, text }: { severity: Severity; text: Messages }) {
  return (
    <span className={`console-severity console-severity--${severity}`}>
      <svg viewBox="0 0 12 12" aria-hidden="true">
        {SHAPES[severity]}
      </svg>
      {named(text.severities, severity)}
    </span>
  );
}

/** The score, its trend over 30 days, the counts of findings and when it was computed. */
function Score({ posture, text }: { posture: Posture; text: Messages }) {
  const { score, trend, findings } = posture;
  const first = trend[0];
  const last = trend[trend.length - 1];
  const summary =
    first === undefined || last === undefined
      ? null
      : trend.length === 1
        ? text.postureTrendOnlyToday(last.score)
        : text.postureTrendSummary(first.score, dayOf(first.day, text), last.score);
  return (
    <div className="console-overview">
      <div className="console-score" role="img" aria-label={text.postureScoreOf(score)}>
        <svg viewBox="0 0 120 120" aria-hidden="true">
          <circle className="console-score__track" cx="60" cy="60" r="54" strokeWidth="8" />
          <circle
            className="console-score__value"
            cx="60"
            cy="60"
            r="54"
            strokeWidth="8"
            strokeDasharray={`${(CIRCUMFERENCE * Math.min(100, Math.max(0, score))) / 100} ${CIRCUMFERENCE}`}
          />
        </svg>
        <div className="console-score__label" aria-hidden="true">
          <span className="console-figure">{score}</span>
          <span className="console-overline">{text.postureOutOf}</span>
        </div>
      </div>
      <div className="console-overview-summary">
        <strong>{text.postureScoreTitle}</strong>
        <Text type="supporting" color="secondary">
          {text.postureComputed(moment(posture.computedAt, text))}
        </Text>
      </div>
      <div className="console-history">
        {summary !== null ? (
          <VStack gap={1}>
            <span className="console-overline">{text.postureTrend}</span>
            <div className="console-trend">
              <Spark points={trend.map((day) => day.score)} ceiling={100} />
            </div>
            <Text type="supporting">{summary}</Text>
          </VStack>
        ) : null}
      </div>
      <ul className="console-counts" aria-label={text.postureCounts}>
        {(["high", "medium", "low"] as const).map((severity) => (
          <li key={severity}>
            <SeverityMark severity={severity} text={text} /> <strong>{findings[severity]}</strong>
          </li>
        ))}
        <li>
          <span className="console-overline">{text.findingsAccepted}</span> <strong>{findings.accepted}</strong>
        </li>
      </ul>
    </div>
  );
}

/** The screen of the object a finding names, and what opening it needs; `null` when the console has none. */
function screenOf(type: string, id: string): { screen: Screen; needs: Permission } | null {
  switch (type) {
    case "user":
      return { screen: { name: "user", id }, needs: "users:read" };
    case "client":
      return { screen: { name: "client", id }, needs: "applications:read" };
    case "identity_provider":
      return { screen: { name: "provider", id }, needs: "identity-providers:read" };
    case "flow_version":
      return { screen: { name: "flowVersion", number: id }, needs: "flows:read" };
    default:
      return null;
  }
}

/** The object a finding names, a link to its screen when the console has one the person may open. */
function ObjectOf({ finding, links }: { finding: Finding; links: Links }) {
  const { object } = finding;
  const target = screenOf(object.type, object.id);
  const shown = object.name ?? <span className="console-mono">{shortened(object.id)}</span>;
  if (target !== null && links.me.permissions.includes(target.needs)) {
    return (
      <Link href={links.path(target.screen)} onClick={(event) => follow(event, links.go, target.screen)}>
        {shown}
      </Link>
    );
  }
  return object.name !== null ? <Text>{object.name}</Text> : <Identifier value={object.id} text={links.text} />;
}

/** Who did something: a person by name, Hodor itself, or an identifier. */
function ActorOf({ actor, links }: { actor: Actor; links: Links }) {
  const { text } = links;
  if (actor.kind === "user" && actor.id !== null) {
    return <NameOf of="user" id={actor.id} {...links} />;
  }
  if (actor.id !== null) {
    return <Identifier value={actor.id} text={text} />;
  }
  const kinds: Record<string, string> = { system: text.actorSystem, anonymous: text.actorAnonymous };
  return <Text>{kinds[actor.kind] ?? actor.kind}</Text>;
}

function FindingRow({ finding, links, action }: { finding: Finding; links: Links; action: ReactNode }) {
  const { text } = links;
  const fix = text.postureFixes[finding.check];
  const { accepted } = finding;
  return (
    <li className={accepted !== null ? "console-finding console-finding--accepted" : "console-finding"}>
      <SeverityMark severity={finding.severity} text={text} />
      <VStack gap={2}>
        <Text weight="semibold">{named(text.postureChecks, finding.check)}</Text>
        <Text type="supporting" color="secondary">
          {finding.summary}
        </Text>
        {fix !== undefined ? (
          <Text type="supporting">
            {text.postureFixLabel}: {fix}
          </Text>
        ) : null}
        <HStack gap={3} wrap="wrap" vAlign="center">
          <HStack gap={1} vAlign="center">
            <Text type="supporting" color="secondary">
              {named(text.postureObjects, finding.object.type)}
            </Text>
            <ObjectOf finding={finding} links={links} />
          </HStack>
          {finding.since !== null ? (
            <Text type="supporting" color="secondary">
              {text.findingSince(moment(finding.since, text))}
            </Text>
          ) : null}
          {finding.setBy !== null ? (
            <HStack gap={1} vAlign="center">
              <Text type="supporting" color="secondary">
                {text.findingSetBy}
              </Text>
              <ActorOf actor={finding.setBy} links={links} />
            </HStack>
          ) : null}
        </HStack>
        {accepted !== null ? (
          <VStack gap={1} hAlign="start">
            <Badge label={text.findingAcceptedUntil(moment(accepted.expiresAt, text))} />
            <Text>{accepted.reason}</Text>
            <HStack gap={1} vAlign="center">
              <Text type="supporting" color="secondary">
                {text.findingAcceptedBy}
              </Text>
              <ActorOf actor={accepted.acceptedBy} links={links} />
            </HStack>
          </VStack>
        ) : null}
      </VStack>
      <div>{action}</div>
    </li>
  );
}

/** One tile for each live signal: its total of the last 24 hours and a line of its hours. */
function Tiles({ signals, text }: { signals: Signals; text: Messages }) {
  const totalOf = (name: string) => signals.signals.find((signal) => signal.signal === name)?.total ?? 0;
  const attempts = totalOf("sign_ins_succeeded") + totalOf("sign_ins_failed");
  const rate =
    attempts === 0
      ? null
      : new Intl.NumberFormat(text.locale, { style: "percent", maximumFractionDigits: 1 }).format(
          totalOf("sign_ins_failed") / attempts,
        );
  return (
    <div className="console-tiles">
      {signals.signals.map((signal) => (
        <Card key={signal.signal}>
          <VStack gap={2}>
            <Heading level={3}>
              <span className="console-overline">{named(text.postureSignals, signal.signal)}</span>
            </Heading>
            <span className="console-figure">{signal.total}</span>
            {signal.signal === "sign_ins_failed" && rate !== null ? (
              <Text type="supporting" color="secondary">
                {text.failureRate(rate)}
              </Text>
            ) : null}
            <Spark
              points={signal.hours}
              label={text.signalHours(Math.max(0, ...signal.hours), signal.hours[signal.hours.length - 1] ?? 0)}
            />
          </VStack>
        </Card>
      ))}
    </div>
  );
}

/**
 * Accepts a finding as a known risk: the reason, 1 to 500 characters, and
 * the days, 1 to 90, 7 unless changed. Level 2: the server asks for a
 * sign-in of the last five minutes, which the frame's step-up gives
 * before the request is sent again.
 */
function AcceptForm({
  finding,
  accept,
  onClose,
  text,
}: {
  finding: Finding;
  accept: (reason: string, days: number) => Promise<void>;
  onClose: () => void;
  text: Messages;
}) {
  const [reason, setReason] = useState("");
  const [days, setDays] = useState(String(DEFAULT_DAYS));
  const trimmed = reason.trim();
  const tooLong = trimmed.length > LONGEST_REASON;
  const written = days.trim();
  const wanted = /^[0-9]{1,2}$/.test(written) ? Number(written) : Number.NaN;
  const daysValid = wanted >= 1 && wanted <= MOST_DAYS;
  return (
    <Confirm
      action="acceptFinding"
      title={text.acceptRiskTitle(named(text.postureChecks, finding.check))}
      confirmLabel={text.acceptRisk}
      ready={trimmed !== "" && !tooLong && daysValid}
      isDestructive={false}
      text={text}
      onClose={onClose}
      onConfirm={() => accept(trimmed, wanted)}
    >
      <Text type="supporting" color="secondary">
        {named(text.postureObjects, finding.object.type)}: {finding.object.name ?? finding.object.id}
      </Text>
      <TextArea
        label={text.acceptReasonLabel}
        description={text.acceptReasonHint}
        value={reason}
        onChange={setReason}
        rows={3}
        hasAutoFocus
        width="100%"
        status={tooLong ? { type: "error", message: text.acceptReasonTooLong } : undefined}
      />
      <TextInput
        label={text.acceptDaysLabel}
        description={text.acceptDaysHint}
        value={days}
        onChange={setDays}
        inputMode="numeric"
        autoComplete="off"
        width="100%"
        status={written !== "" && !daysValid ? { type: "error", message: text.acceptDaysInvalid } : undefined}
      />
      {daysValid ? <Text>{text.acceptConsequence(text.days(wanted))}</Text> : null}
    </Confirm>
  );
}
