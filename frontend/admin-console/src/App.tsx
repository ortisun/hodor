import { AppShell } from "@astryxdesign/core/AppShell";
import { Avatar } from "@astryxdesign/core/Avatar";
import { Badge } from "@astryxdesign/core/Badge";
import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Card } from "@astryxdesign/core/Card";
import { CommandPalette } from "@astryxdesign/core/CommandPalette";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { Icon } from "@astryxdesign/core/Icon";
import { IconButton } from "@astryxdesign/core/IconButton";
import { Kbd } from "@astryxdesign/core/Kbd";
import { Link } from "@astryxdesign/core/Link";
import { SideNav, SideNavItem, SideNavSection } from "@astryxdesign/core/SideNav";
import { Text } from "@astryxdesign/core/Text";
import { useToast } from "@astryxdesign/core/Toast";
import { TopNav, TopNavHeading } from "@astryxdesign/core/TopNav";
import { VStack } from "@astryxdesign/core/VStack";
import { useHotkeys } from "@astryxdesign/core/hooks";
import {
  AppWindow,
  Award,
  BadgeCheck,
  BellRing,
  BookCheck,
  Bot,
  Building2,
  Clock,
  Cpu,
  DoorOpen,
  FileCode,
  FileText,
  Fingerprint,
  Gauge,
  Globe,
  Handshake,
  KeyRound,
  LifeBuoy,
  Link2,
  LogOut,
  type LucideIcon,
  Mail,
  Moon,
  Network,
  Radio,
  Search,
  ServerCog,
  ShieldCheck,
  Signpost,
  SlidersHorizontal,
  Sun,
  Tags,
  Users,
  UsersRound,
  Webhook,
  Workflow,
} from "lucide-react";
import { type MouseEvent, type ReactNode, useCallback, useEffect, useMemo, useRef, useState } from "react";
import { accountPath, isIdentifier, pathOf, type Place, type Screen, securityPath, signInPath } from "./address";
import type { Client, Me } from "./client";
import { moment, named, type Messages } from "./messages";
import { asFailure, Failed, type Loading, Waiting } from "./parts/Loaded";
import { reasonOf, StepUp, type StepUpReason } from "./parts/StepUp";
import { mayOpen, type Needs, needsOf, show, underOf } from "./screens/registry";
import { SETTINGS_READS } from "./screens/SettingsScreen";
import { nameOf } from "./screens/UsersScreen";

export type Mode = "dark" | "light";

export interface AppProps {
  place: Place;
  client: Client;
  text: Messages;
  mode: Mode;
  changeMode: (mode: Mode) => void;
  /** Opens another screen of the console, in this tab. */
  go: (screen: Screen) => void;
  /** Leaves the console for another page of the tenant. */
  leave: (path: string) => void;
}

interface Entry {
  screen: Screen;
  label: (text: Messages) => string;
  icon: LucideIcon;
  needs: Needs;
}

/**
 * The navigation: its sections and their entries, each with what a person
 * needs to see it. A screen of one item of a list, such as a user's page,
 * is selected under its list, as `screens/registry.tsx` says.
 */
const SECTIONS: { title: (text: Messages) => string; entries: Entry[] }[] = [
  {
    // First, so that the console starts on the posture for whoever may read it.
    title: (text) => text.overview,
    entries: [{ screen: { name: "posture" }, label: (text) => text.posture, icon: Gauge, needs: "audit:read" }],
  },
  {
    title: (text) => text.directory,
    entries: [
      { screen: { name: "users" }, label: (text) => text.users, icon: Users, needs: "users:read" },
      { screen: { name: "groups" }, label: (text) => text.groups, icon: UsersRound, needs: "groups:read" },
      {
        screen: { name: "organizations" },
        label: (text) => text.organizations,
        icon: Building2,
        needs: "organizations:read",
      },
      {
        screen: { name: "serviceAccounts" },
        label: (text) => text.serviceAccounts,
        icon: Cpu,
        needs: "workloads:read",
      },
      { screen: { name: "agents" }, label: (text) => text.agents, icon: Bot, needs: "workloads:read" },
      {
        screen: { name: "customAttributes" },
        label: (text) => text.customAttributes,
        icon: Tags,
        needs: "users:read",
      },
    ],
  },
  {
    title: (text) => text.access,
    entries: [
      {
        screen: { name: "providers" },
        label: (text) => text.providers,
        icon: Link2,
        needs: "identity-providers:read",
      },
      {
        screen: { name: "routingRules" },
        label: (text) => text.routingRules,
        icon: Signpost,
        needs: "identity-providers:read",
      },
      {
        screen: { name: "flow" },
        label: (text) => text.flowNavigation,
        icon: Workflow,
        needs: "flows:read",
      },
      {
        screen: { name: "applications" },
        label: (text) => text.applications,
        icon: AppWindow,
        needs: "applications:read",
      },
      {
        screen: { name: "oauthSettings" },
        label: (text) => text.oauthSettings,
        icon: ServerCog,
        needs: "applications:read",
      },
      {
        screen: { name: "clientRegistration" },
        label: (text) => text.clientRegistration,
        icon: KeyRound,
        needs: "applications:read",
      },
      {
        screen: { name: "clientCertificateAuthorities" },
        label: (text) => text.clientCertificateAuthorities,
        icon: BadgeCheck,
        needs: "applications:read",
      },
    ],
  },
  {
    title: (text) => text.authorization,
    entries: [
      {
        screen: { name: "authorization" },
        label: (text) => text.rolesAndPermissions,
        icon: ShieldCheck,
        needs: "roles:read",
      },
      { screen: { name: "policies" }, label: (text) => text.policies, icon: FileCode, needs: "policies:read" },
      { screen: { name: "decisions" }, label: (text) => text.decisions, icon: BookCheck, needs: "decisions:read" },
    ],
  },
  {
    title: (text) => text.security,
    entries: [
      { screen: { name: "keys" }, label: (text) => text.signingKeys, icon: Fingerprint, needs: "keys:read" },
      {
        screen: { name: "certificateAuthority" },
        label: (text) => text.certificateAuthority,
        icon: Award,
        needs: "certificate-authority:read",
      },
      {
        screen: { name: "trustDomains" },
        label: (text) => text.trustDomains,
        icon: Network,
        needs: "keys:read",
      },
      {
        screen: { name: "breakGlassAccounts" },
        label: (text) => text.breakGlassAccounts,
        icon: LifeBuoy,
        needs: "users:read",
      },
      {
        screen: { name: "supportGrants" },
        label: (text) => text.supportGrants,
        icon: Handshake,
        needs: "support-grants:read",
      },
    ],
  },
  {
    title: (text) => text.audit,
    entries: [
      { screen: { name: "audit" }, label: (text) => text.auditRecords, icon: FileText, needs: "audit:read" },
      { screen: { name: "webhooks" }, label: (text) => text.webhooks, icon: Webhook, needs: "webhooks:read" },
      { screen: { name: "alerts" }, label: (text) => text.securityAlerts, icon: BellRing, needs: "webhooks:read" },
      { screen: { name: "auditStreams" }, label: (text) => text.auditStreams, icon: Radio, needs: "webhooks:read" },
    ],
  },
  {
    title: (text) => text.settings,
    entries: [
      {
        screen: { name: "settings" },
        label: (text) => text.tenantSettings,
        icon: SlidersHorizontal,
        needs: SETTINGS_READS,
      },
      { screen: { name: "domains" }, label: (text) => text.domains, icon: Globe, needs: "domains:read" },
      { screen: { name: "messages" }, label: (text) => text.messagesTitle, icon: Mail, needs: "messages:read" },
    ],
  },
];

function entriesFor(me: Me): Entry[] {
  return SECTIONS.flatMap((section) => section.entries).filter((entry) => mayOpen(me.permissions, entry.needs));
}

/** A page that is all there is to show: nobody to show the console to. */
function Alone({ title, children }: { title: string; children: ReactNode }) {
  return (
    <main className="console-center">
      <div className="console-notice">
        <Card padding={6}>
          <VStack gap={4}>
            <Heading level={1}>{title}</Heading>
            {children}
          </VStack>
        </Card>
      </div>
    </main>
  );
}

/** Finds out who is using the console, and shows it to those who may use it. */
export function App(props: AppProps) {
  const { place, client, text, leave } = props;
  const [me, setMe] = useState<Loading<Me>>({ state: "loading" });
  const [turn, setTurn] = useState(0);
  const [proving, setProving] = useState(true);

  // A step-up, or "Stay signed in", answers `/me` again.
  useEffect(() => client.watchMe((found) => setMe({ state: "loaded", value: found })), [client]);

  useEffect(() => {
    let current = true;
    client.me().then(
      (found) => {
        if (!current) {
          return;
        }
        if (found === null) {
          // Nobody is signed in.
          leave(signInPath(place.base));
        } else {
          setMe({ state: "loaded", value: found });
        }
      },
      (thrown: unknown) => {
        if (current) {
          setMe({ state: "failed", failure: asFailure(thrown) });
        }
      },
    );
    return () => {
      current = false;
    };
  }, [client, leave, place.base, turn]);

  useEffect(() => {
    document.title = `${text.console} · ${place.tenant}`;
  }, [text, place.tenant]);

  if (me.state === "loading") {
    return (
      <main className="console-center">
        <Waiting text={text} />
      </main>
    );
  }
  if (me.state === "failed") {
    return (
      <Alone title={text.console}>
        <Failed
          failure={me.failure}
          again={() => {
            setMe({ state: "loading" });
            setTurn((count) => count + 1);
          }}
          text={text}
        />
      </Alone>
    );
  }
  const held = me.value.consoleSession;
  if (held.state === "enrollmentRequired") {
    return (
      <Alone title={text.enrollmentTitle}>
        <Text>{text.enrollment(place.tenant)}</Text>
        <Link href={securityPath(place.base)} hasUnderline>
          {text.goToSecurity}
        </Link>
        <Button
          label={text.backToConsole}
          onClick={() => {
            setMe({ state: "loading" });
            setTurn((count) => count + 1);
          }}
        />
      </Alone>
    );
  }
  if (held.state === "reauthenticationRequired") {
    return (
      <Alone title={text.reauthenticationTitle}>
        <Text>{text.reauthentication}</Text>
        <Button variant="primary" label={text.proveAgain} onClick={() => setProving(true)} />
        {proving ? (
          <StepUp
            client={client}
            text={text}
            reason={held.phishingResistant ? "key" : "idle"}
            onDone={(proven) => {
              setProving(false);
              if (proven) {
                setMe({ state: "loading" });
                setTurn((count) => count + 1);
              }
            }}
            onSignOut={() => void client.signOut().finally(() => leave(signInPath(place.base)))}
          />
        ) : null}
      </Alone>
    );
  }
  if (entriesFor(me.value).length === 0) {
    return (
      <Alone title={text.noAccessTitle}>
        <Text>{text.noAccess(place.tenant)}</Text>
        <Text type="supporting" color="secondary">
          {text.signedInAs(nameOf(me.value.user, text))}
        </Text>
        <Link href={accountPath(place.base)} hasUnderline>
          {text.goToAccount}
        </Link>
      </Alone>
    );
  }
  return <Frame {...props} me={me.value} />;
}

function Frame({ place, client, text, mode, changeMode, go, leave, me }: AppProps & { me: Me }) {
  const { tenant, base } = place;
  const [palette, setPalette] = useState(false);
  const [leaving, setLeaving] = useState(false);
  const [asking, setAsking] = useState<{ reason: StepUpReason; answer: (proven: boolean) => void } | null>(null);
  // When the console interface last answered the frame; 0 until then, and
  // then the first check counts from itself.
  const lastActivity = useRef(0);
  const [idlingOut, setIdlingOut] = useState(false);
  const showToast = useToast();

  // A request refused until the person proves who they are again waits
  // for the step-up dialog, then is sent once more.
  useEffect(() => {
    client.handleStepUps(
      (failure) => new Promise<boolean>((answer) => setAsking({ reason: reasonOf(failure), answer })),
    );
    return () => client.handleStepUps(null);
  }, [client]);

  // The console session idles out without a request of the console: warn
  // two minutes before, checking every 15 seconds. Nothing is sent while
  // nobody uses the console, and a request only moves the time it is
  // measured from.
  const session = me.consoleSession;
  const idleSeconds = session.state === "active" ? session.idleSeconds : null;
  useEffect(
    () =>
      client.watchActivity((at) => {
        lastActivity.current = at;
        setIdlingOut(false);
      }),
    [client],
  );
  useEffect(() => {
    if (idleSeconds === null) {
      return undefined;
    }
    const timer = setInterval(() => {
      const now = Date.now();
      if (lastActivity.current === 0) {
        lastActivity.current = now;
      }
      const left = lastActivity.current + idleSeconds * 1000 - now;
      setIdlingOut(left > 0 && left <= 120_000);
    }, 15_000);
    return () => clearInterval(timer);
  }, [idleSeconds]);
  const entries = useMemo(() => entriesFor(me), [me]);
  const path = useCallback((screen: Screen) => pathOf(base, screen), [base]);
  const say = useCallback((message: string) => void showToast({ body: message }), [showToast]);

  useHotkeys([{ keys: "mod+k", onPress: () => setPalette(true), allowInInputs: true }]);

  // The start of the console is the first screen the person may open.
  const first = entries[0]?.screen;
  useEffect(() => {
    if (place.screen?.name === "home" && first !== undefined) {
      go(first);
    }
  }, [place.screen, first, go]);

  // A pasted user identifier opens that user; anything else finds a screen.
  const source = useMemo(
    () => ({
      bootstrap: () => entries.map((entry) => ({ id: pathOf(base, entry.screen), label: text.goTo(entry.label(text)) })),
      search: (query: string) => {
        const wanted = query.trim().toLowerCase();
        const screens = entries
          .map((entry) => ({ id: pathOf(base, entry.screen), label: text.goTo(entry.label(text)) }))
          .filter((item) => item.label.toLowerCase().includes(wanted));
        return isIdentifier(wanted) && me.permissions.includes("users:read")
          ? [{ id: pathOf(base, { name: "user", id: wanted }), label: text.openUser(wanted) }, ...screens]
          : screens;
      },
    }),
    [entries, base, text, me.permissions],
  );

  function run(chosen: string) {
    setPalette(false);
    const entry = entries.find((candidate) => pathOf(base, candidate.screen) === chosen);
    const user = chosen.split("/").pop() ?? "";
    if (entry) {
      go(entry.screen);
    } else if (isIdentifier(user)) {
      go({ name: "user", id: user });
    }
  }

  async function signOut() {
    if (leaving) {
      return;
    }
    setLeaving(true);
    try {
      await client.signOut();
    } finally {
      // Signed out or not, the console is left: the sign-in page says where the person stands.
      leave(signInPath(base));
    }
  }

  function open(event: MouseEvent, screen: Screen) {
    if (event.metaKey || event.ctrlKey || event.shiftKey || event.button !== 0) {
      return;
    }
    event.preventDefault();
    go(screen);
  }

  const screen = place.screen;
  const props = { client, tenant, me, text, go, path, say };
  const allowed = (needs: Needs) => mayOpen(me.permissions, needs);
  // The start opens the first screen the person may; any other screen, only for those who may open it.
  const opens = (shown: Screen) => {
    const needs = needsOf(shown);
    return needs === null || allowed(needs);
  };
  const next: Mode = mode === "dark" ? "light" : "dark";

  return (
    <>
      <AppShell
        variant="section"
        topNav={
          <TopNav
            label={text.scope}
            heading={<TopNavHeading logo={<Icon icon={DoorOpen} color="accent" />} heading={text.product} />}
            startContent={
              <HStack gap={2} vAlign="center">
                <Text type="supporting" color="secondary">
                  {text.tenant}
                </Text>
                <Badge variant="cyan" label={<span className="console-mono">{tenant}</span>} />
              </HStack>
            }
            endContent={
              <HStack gap={3} vAlign="center">
                <Button
                  label={text.searchOrRun}
                  icon={<Icon icon={Search} />}
                  endContent={<Kbd keys="mod+k" />}
                  onClick={() => setPalette(true)}
                />
                {me.roles.map((role) => (
                  <Badge key={role} label={named(text.roles, role)} />
                ))}
                {session.state === "active" ? (
                  <HStack gap={1} vAlign="center">
                    <Icon icon={Clock} size="sm" color="secondary" />
                    <Text type="supporting" color="secondary">
                      <span title={text.sessionUntilHint(Math.round(session.idleSeconds / 60))}>
                        {text.sessionUntil(moment(session.until, text))}
                      </span>
                    </Text>
                  </HStack>
                ) : null}
                <IconButton
                  variant="ghost"
                  label={mode === "dark" ? text.switchToLight : text.switchToDark}
                  icon={<Icon icon={mode === "dark" ? Sun : Moon} />}
                  onClick={() => changeMode(next)}
                />
                <Avatar name={nameOf(me.user, text)} size="sm" />
                <IconButton
                  variant="ghost"
                  label={text.signOut}
                  tooltip={text.signOut}
                  icon={<Icon icon={LogOut} />}
                  isLoading={leaving}
                  onClick={() => void signOut()}
                />
              </HStack>
            }
          />
        }
        sideNav={
          <SideNav>
            {SECTIONS.map((section) => {
              const shown = section.entries.filter((entry) => allowed(entry.needs));
              return shown.length === 0 ? null : (
                <SideNavSection key={section.title(text)} title={section.title(text)}>
                  {shown.map((entry) => (
                    <SideNavItem
                      key={entry.screen.name}
                      label={entry.label(text)}
                      icon={entry.icon}
                      href={path(entry.screen)}
                      isSelected={screen !== null && underOf(screen) === entry.screen.name}
                      onClick={(event) => open(event, entry.screen)}
                    />
                  ))}
                </SideNavSection>
              );
            })}
          </SideNav>
        }
      >
        {idlingOut ? (
          <div className="console-page">
            <Banner
              status="warning"
              title={text.idleWarning}
              role="status"
              endContent={<Button label={text.staySignedIn} onClick={() => void client.me().catch(() => undefined)} />}
            />
          </div>
        ) : null}
        {screen !== null && opens(screen) ? show(screen, props) : null}
        {screen === null || !opens(screen) ? (
          <div className="console-page">
            <VStack gap={3} hAlign="start">
              <Heading level={1}>{text.notFoundTitle}</Heading>
              <Banner status="info" title={text.notFound} />
              <Link href={path({ name: "home" })} hasUnderline onClick={(event) => open(event, { name: "home" })}>
                {text.goToStart}
              </Link>
            </VStack>
          </div>
        ) : null}
      </AppShell>

      {asking !== null ? (
        <StepUp
          client={client}
          text={text}
          reason={asking.reason}
          onDone={(proven) => {
            asking.answer(proven);
            setAsking(null);
          }}
          onSignOut={() => void signOut()}
        />
      ) : null}

      <CommandPalette
        isOpen={palette}
        onOpenChange={setPalette}
        searchSource={source}
        onValueChange={run}
        emptyBootstrapText={text.paletteHint}
        emptySearchText={text.paletteHint}
        label={text.searchOrRun}
      />
    </>
  );
}
