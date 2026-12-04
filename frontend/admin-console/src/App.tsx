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
  Bot,
  Building2,
  Clock,
  Cpu,
  DoorOpen,
  FileText,
  Link2,
  LogOut,
  type LucideIcon,
  Moon,
  Network,
  Search,
  ShieldCheck,
  Sun,
  Users,
  UsersRound,
  Webhook,
} from "lucide-react";
import { type MouseEvent, type ReactNode, useCallback, useEffect, useMemo, useRef, useState } from "react";
import { accountPath, isIdentifier, pathOf, type Place, type Screen, securityPath, signInPath } from "./address";
import type { Client, Me, Permission } from "./client";
import { moment, named, type Messages } from "./messages";
import { asFailure, Failed, type Loading, Waiting } from "./parts/Loaded";
import { reasonOf, StepUp, type StepUpReason } from "./parts/StepUp";
import { ApplicationScreen } from "./screens/ApplicationScreen";
import { ApplicationsScreen } from "./screens/ApplicationsScreen";
import { AuditScreen } from "./screens/AuditScreen";
import { AuthorizationScreen } from "./screens/AuthorizationScreen";
import { ClientScreen } from "./screens/ClientScreen";
import { GroupScreen } from "./screens/GroupScreen";
import { GroupsScreen } from "./screens/GroupsScreen";
import { OrganizationScreen } from "./screens/OrganizationScreen";
import { OrganizationsScreen } from "./screens/OrganizationsScreen";
import { ProviderScreen } from "./screens/ProviderScreen";
import { ProvidersScreen } from "./screens/ProvidersScreen";
import { TrustDomainScreen } from "./screens/TrustDomainScreen";
import { TrustDomainsScreen } from "./screens/TrustDomainsScreen";
import { nameOf } from "./screens/UsersScreen";
import { UserScreen } from "./screens/UserScreen";
import { UsersScreen } from "./screens/UsersScreen";
import { WebhookScreen } from "./screens/WebhookScreen";
import { WebhooksScreen } from "./screens/WebhooksScreen";
import { WorkloadScreen } from "./screens/WorkloadScreen";
import { WorkloadsScreen } from "./screens/WorkloadsScreen";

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
  needs: Permission;
}

/** The screens of the console, each with what a person needs to open it. */
const SECTIONS: { title: (text: Messages) => string; entries: Entry[] }[] = [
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
        screen: { name: "applications" },
        label: (text) => text.applications,
        icon: AppWindow,
        needs: "applications:read",
      },
      {
        screen: { name: "authorization" },
        label: (text) => text.authorization,
        icon: ShieldCheck,
        needs: "roles:read",
      },
    ],
  },
  {
    title: (text) => text.security,
    entries: [
      {
        screen: { name: "trustDomains" },
        label: (text) => text.trustDomains,
        icon: Network,
        needs: "keys:read",
      },
    ],
  },
  {
    title: (text) => text.audit,
    entries: [
      { screen: { name: "audit" }, label: (text) => text.auditRecords, icon: FileText, needs: "audit:read" },
      { screen: { name: "webhooks" }, label: (text) => text.webhooks, icon: Webhook, needs: "webhooks:read" },
    ],
  },
];

function entriesFor(me: Me): Entry[] {
  return SECTIONS.flatMap((section) => section.entries).filter((entry) => me.permissions.includes(entry.needs));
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
          leave(signInPath(place.tenant));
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
  }, [client, leave, place.tenant, turn]);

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
        <Link href={securityPath(place.tenant)} hasUnderline>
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
            onSignOut={() => void client.signOut().finally(() => leave(signInPath(place.tenant)))}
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
        <Link href={accountPath(place.tenant)} hasUnderline>
          {text.goToAccount}
        </Link>
      </Alone>
    );
  }
  return <Frame {...props} me={me.value} />;
}

function Frame({ place, client, text, mode, changeMode, go, leave, me }: AppProps & { me: Me }) {
  const { tenant } = place;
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
  const path = useCallback((screen: Screen) => pathOf(tenant, screen), [tenant]);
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
      bootstrap: () => entries.map((entry) => ({ id: pathOf(tenant, entry.screen), label: text.goTo(entry.label(text)) })),
      search: (query: string) => {
        const wanted = query.trim().toLowerCase();
        const screens = entries
          .map((entry) => ({ id: pathOf(tenant, entry.screen), label: text.goTo(entry.label(text)) }))
          .filter((item) => item.label.toLowerCase().includes(wanted));
        return isIdentifier(wanted) && me.permissions.includes("users:read")
          ? [{ id: pathOf(tenant, { name: "user", id: wanted }), label: text.openUser(wanted) }, ...screens]
          : screens;
      },
    }),
    [entries, tenant, text, me.permissions],
  );

  function run(chosen: string) {
    setPalette(false);
    const entry = entries.find((candidate) => pathOf(tenant, candidate.screen) === chosen);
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
      leave(signInPath(tenant));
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
  const props = { client, me, text, go, path, say };
  const allowed = (needs: Permission) => me.permissions.includes(needs);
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
                      isSelected={
                        screen?.name === entry.screen.name ||
                        (screen?.name === "user" && entry.screen.name === "users") ||
                        (screen?.name === "provider" && entry.screen.name === "providers") ||
                        (screen?.name === "group" && entry.screen.name === "groups") ||
                        (screen?.name === "organization" && entry.screen.name === "organizations") ||
                        (screen?.name === "serviceAccount" && entry.screen.name === "serviceAccounts") ||
                        (screen?.name === "agent" && entry.screen.name === "agents") ||
                        (screen?.name === "webhook" && entry.screen.name === "webhooks") ||
                        (screen?.name === "trustDomain" && entry.screen.name === "trustDomains") ||
                        ((screen?.name === "application" || screen?.name === "client") &&
                          entry.screen.name === "applications")
                      }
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
        {screen?.name === "users" && allowed("users:read") ? <UsersScreen {...props} /> : null}
        {screen?.name === "user" && allowed("users:read") ? <UserScreen key={screen.id} id={screen.id} {...props} /> : null}
        {screen?.name === "audit" && allowed("audit:read") ? <AuditScreen {...props} /> : null}
        {screen?.name === "providers" && allowed("identity-providers:read") ? <ProvidersScreen {...props} /> : null}
        {screen?.name === "provider" && allowed("identity-providers:read") ? (
          <ProviderScreen key={screen.id} id={screen.id} {...props} />
        ) : null}
        {screen?.name === "applications" && allowed("applications:read") ? <ApplicationsScreen {...props} /> : null}
        {screen?.name === "application" && allowed("applications:read") ? (
          <ApplicationScreen key={screen.id} id={screen.id} {...props} />
        ) : null}
        {screen?.name === "client" && allowed("applications:read") ? (
          <ClientScreen key={screen.id} id={screen.id} {...props} />
        ) : null}
        {screen?.name === "authorization" && allowed("roles:read") ? <AuthorizationScreen {...props} /> : null}
        {screen?.name === "groups" && allowed("groups:read") ? <GroupsScreen {...props} /> : null}
        {screen?.name === "group" && allowed("groups:read") ? (
          <GroupScreen key={screen.id} id={screen.id} {...props} />
        ) : null}
        {screen?.name === "organizations" && allowed("organizations:read") ? <OrganizationsScreen {...props} /> : null}
        {screen?.name === "organization" && allowed("organizations:read") ? (
          <OrganizationScreen key={screen.id} id={screen.id} {...props} />
        ) : null}
        {screen?.name === "serviceAccounts" && allowed("workloads:read") ? (
          <WorkloadsScreen key="service_account" kind="service_account" {...props} />
        ) : null}
        {screen?.name === "serviceAccount" && allowed("workloads:read") ? (
          <WorkloadScreen key={screen.id} kind="service_account" id={screen.id} {...props} />
        ) : null}
        {screen?.name === "agents" && allowed("workloads:read") ? (
          <WorkloadsScreen key="agent" kind="agent" {...props} />
        ) : null}
        {screen?.name === "agent" && allowed("workloads:read") ? (
          <WorkloadScreen key={screen.id} kind="agent" id={screen.id} {...props} />
        ) : null}
        {screen?.name === "webhooks" && allowed("webhooks:read") ? <WebhooksScreen {...props} /> : null}
        {screen?.name === "webhook" && allowed("webhooks:read") ? (
          <WebhookScreen key={screen.id} id={screen.id} {...props} />
        ) : null}
        {screen?.name === "trustDomains" && allowed("keys:read") ? <TrustDomainsScreen {...props} /> : null}
        {screen?.name === "trustDomain" && allowed("keys:read") ? (
          <TrustDomainScreen key={screen.id} id={screen.id} {...props} />
        ) : null}
        {screen === null || (screen.name !== "home" && !allowed(needsOf(screen))) ? (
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

/** What a person needs to open a screen. A screen they may not open is, to them, not there. */
function needsOf(screen: Screen): Permission {
  switch (screen.name) {
    case "audit":
      return "audit:read";
    case "providers":
    case "provider":
      return "identity-providers:read";
    case "applications":
    case "application":
    case "client":
      return "applications:read";
    case "authorization":
      return "roles:read";
    case "groups":
    case "group":
      return "groups:read";
    case "organizations":
    case "organization":
      return "organizations:read";
    case "serviceAccounts":
    case "serviceAccount":
    case "agents":
    case "agent":
      return "workloads:read";
    case "webhooks":
    case "webhook":
      return "webhooks:read";
    case "trustDomains":
    case "trustDomain":
      return "keys:read";
    default:
      return "users:read";
  }
}
