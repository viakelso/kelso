import { IdleWarning } from "@kelso/ui";

import { maxBatch } from "./lib/approvals";
import { match, RouterProvider, useRouter } from "./lib/router";
import { SessionProvider, useSession } from "./lib/session";
import { Account } from "./screens/account";
import { AppDetail, Apps, NewApp } from "./screens/apps";
import { ApprovalDetail, Inbox } from "./screens/approvals";
import { Audit } from "./screens/audit";
import { SignIn } from "./screens/auth";
import { BrowserProfileDetail, BrowserProfiles } from "./screens/browser-profiles";
import { BrokerDetail, Brokers } from "./screens/brokers";
import { ConnectionDetail, Connections, NewConnection } from "./screens/connections";
import { ConfirmProvider } from "./screens/confirm";
import { ConnectionPolicy } from "./screens/connection-policy";
import { Consent } from "./screens/consent";
import { Content } from "./screens/content";
import { DataRules } from "./screens/data-rules";
import { ChangeSetDetail, ChangeSets } from "./screens/change-sets";
import { CliCodePage } from "./screens/cli-code";
import { Connect } from "./screens/connect";
import { Device } from "./screens/device";
import { Devices } from "./screens/devices";
import { Health } from "./screens/health";
import { Home } from "./screens/home";
import { InviteAccept } from "./screens/invite-accept";
import { Invites } from "./screens/invites";
import { ConnectionAccess, ConnectionMembers } from "./screens/members";
import { OAuthDone } from "./screens/oauth-done";
import { Permissions } from "./screens/permissions";
import { Policy } from "./screens/policy";
import { ConfirmConnectionPage } from "./screens/confirm-connection";
import { SettingsIdentity } from "./screens/settings-identity";
import { SetupMode } from "./screens/setup-mode";
import { StepUpHandOffPage } from "./screens/stepup";
import { Subscriptions } from "./screens/subscriptions";
import { UpstreamFailed } from "./screens/upstream-failed";
import { UpstreamReturn } from "./screens/upstream-return";
import { Users } from "./screens/users";
import { WorkspaceAgents } from "./screens/workspace-agents";
import { Watches } from "./screens/watches";
import { Shell } from "./shell";
import { Loading } from "./lib/ui";

function Routes() {
  const { loc } = useRouter();
  const path = loc.path;
  let m: Record<string, string> | null;
  if (path === "/" || path === "/enrol") return <Home />;
  if (path === "/approvals") return <Inbox />;
  if (path === "/approvals/batch") {
    const ids = (loc.query.get("ids") ?? "").split(",").filter(Boolean).slice(0, maxBatch);
    const of = Number(loc.query.get("of") ?? "") || undefined;
    return <ApprovalDetail key={ids.join(",")} ids={ids} of={of} />;
  }
  if ((m = match("/approvals/:id", path))) return <ApprovalDetail key={m.id} ids={[m.id!]} />;
  if ((m = match("/approve/:id", path))) return <ApprovalDetail key={m.id} ids={[m.id!]} returnTo={loc.query.get("return_to") ?? undefined} />;
  if (path === "/device") return <Device />;
  if (path === "/devices") return <Devices />;
  if (path === "/connect") return <Connect />;
  if (path === "/cli/code") return <CliCodePage />;
  if ((m = match("/step-up/:id", path))) return <StepUpHandOffPage key={m.id} id={m.id!} />;
  if ((m = match("/confirm-connection/:id", path))) return <ConfirmConnectionPage key={m.id} id={m.id!} />;
  if (path === "/authorize") return <Consent />;
  if (path === "/connections/website") return <BrowserProfiles website />;
  if (path === "/browser-profiles") return <BrowserProfiles />;
  if ((m = match("/browser-profiles/:id", path))) return <BrowserProfileDetail key={m.id} id={m.id!} />;
  if (path === "/connections") return <Connections />;
  if (path === "/connections/new") return <NewConnection />;
  if ((m = match("/connections/:id/members", path))) return <ConnectionMembers key={m.id} id={m.id!} />;
  if ((m = match("/connections/:id/policy", path))) return <ConnectionPolicy key={m.id} id={m.id!} />;
  if ((m = match("/connections/:id", path))) return <ConnectionDetail key={m.id} id={m.id!} />;
  if (path === "/health") return <Health />;
  if (path === "/brokers") return <Brokers />;
  if ((m = match("/brokers/:id", path))) return <BrokerDetail key={m.id} id={m.id!} />;
  if (path === "/settings/permissions") return <Permissions />;
  if (path === "/settings/identity") return <SettingsIdentity />;
  if (path === "/policy") return <Policy key={loc.query.toString()} />;
  if (path === "/change-sets") return <ChangeSets />;
  if ((m = match("/change-sets/:id", path))) return <ChangeSetDetail key={m.id} id={m.id!} />;
  if (path === "/setup-mode") return <SetupMode />;
  if (path === "/audit") return <Audit />;
  if (path === "/team") return <Users />;
  if (path === "/team/agents") return <WorkspaceAgents />;
  if (path === "/team/invites") return <Invites />;
  if (path === "/team/connections") return <ConnectionAccess />;
  if (path === "/content") return <Content />;
  if (path === "/content/rules") return <DataRules />;
  if (path === "/apps") return <Apps />;
  if (path === "/apps/new") return <NewApp />;
  if ((m = match("/apps/:id", path))) return <AppDetail key={m.id} id={m.id!} />;
  if (path === "/watches") return <Watches />;
  if (path === "/subscriptions") return <Subscriptions />;
  if (path === "/account") return <Account />;
  return (
    <div className="flex flex-col gap-2">
      <h1 className="text-2xl font-semibold">Not found</h1>
      <p className="text-sm text-muted-foreground">There is no page here.</p>
    </div>
  );
}

function Signed() {
  const s = useSession();
  const { loc } = useRouter();
  // The copy-the-code page calls no API and its code is useless without the CLI that asked for it: it must not wait
  // for a sign-in, which would outlast the code's minute.
  if (!s.me && loc.path === "/cli/code") return <CliCodePage />;
  // The end of a service sign-in calls no API either: it hands the result to the admin's tab, or goes on to the
  // connection's page, which signs in as usual.
  if (loc.path === "/oauth-done") return <OAuthDone />;
  // The invite page joins with a session of its own (it may be the visitor's first): it needs no sign-in, and reads
  // its token before anything else runs.
  if (loc.path === "/invite") return <InviteAccept />;
  if (s.restoring) return <Loading what="your session" />;
  if (!s.me) return <SignIn />;
  return (
    <ConfirmProvider>
      <Routes />
      <IdleWarning deadline={s.deadline} onStay={() => void s.refresh()} onExpired={s.expire} onSignOut={() => void s.signOut()} />
    </ConfirmProvider>
  );
}

/** Root keeps the return and failure pages of a round trip at the provider out of the session and the shell: they run
 * in the popup (or a tab not signed in), only tell the starting page, and call no API. */
function Root() {
  const { loc } = useRouter();
  if (loc.path === "/upstream/return") return <UpstreamReturn />;
  if (loc.path === "/upstream/failed") return <UpstreamFailed />;
  return (
    <SessionProvider>
      <Shell>
        <Signed />
      </Shell>
    </SessionProvider>
  );
}

export function App() {
  return (
    <RouterProvider>
      <Root />
    </RouterProvider>
  );
}
