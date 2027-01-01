// A real install, end to end (make e2e-install; scripts/e2e-install.sh starts the host). On a fresh Ubuntu LTS or
// Debian stable container with systemd as PID 1 and the distribution's own Postgres, as root, the way an operator
// does it: deploy/install.sh --mode binary --systemd system installs make dist's release (from an interactive root
// shell, and as a transient systemd-run unit with a minimal PATH), the owner enrols a passkey in the browser,
// has its broker approved by the installer, signs in the CLI, makes a connection and an agent call that waits for approval.
// GitHub is a fake on the test network (conformance/testkit/fakegithub) that the release broker reaches as a service on
// its network, with no test hook: the call's declared read runs before the hold and the write after the approval.
// Every host command the hints name (HOST_COMMANDS; conformance/e2e TestEveryHostCommandHintRunsInInstallE2E finds
// them in the sources) runs verbatim as root. File modes and owners of every secret are checked, the host reboots
// and everything comes back, a newer build upgrades it and the older one is refused. The upgrade is run as an
// operator would: without --origin, with lines the operator added to the env files, from a
// release directory that lacks another platform's CLI build; it keeps the origin, the listen address, the
// certificate and those lines.
//
// How the origin's name resolves on the host is the distro's KELSO_E2E_RESOLVE: dns (the host's own resolver, dnsmasq
// on 127.0.0.1, answers it, as MagicDNS does on a tailnet) or hosts (that resolver says NXDOMAIN: the installer
// refuses and prints the /etc/hosts line, which the test adds verbatim).
import { mkdir, readFile, writeFile } from "node:fs/promises";

import { type Browser, chromium, type Page } from "@playwright/test";

import { confirmStepUp, enrol, expect, go, test } from "../e2e/fixtures";
import { env, Host, Proc, type Result, shq, waitFor } from "./host";

const host = new Host(env("KELSO_E2E_CONTAINER"));
// The fake GitHub API on the test network (scripts/e2e-install.sh): the host's DNS names it api.github.com.
const github = new Host(env("KELSO_E2E_GITHUB_CONTAINER"));
/** githubSeen lists the requests the fake GitHub API answered so far, as "METHOD PATH". */
const githubSeen = async (): Promise<string[]> => (await github.root("cat /srv/requests.log")).split("\n").filter(Boolean);
const origin = env("KELSO_E2E_ORIGIN");
const originHost = new URL(origin).hostname;
const resolveBy = env("KELSO_E2E_RESOLVE");
const hostIP = env("KELSO_E2E_HOST_IP");
const current = env("KELSO_E2E_CURRENT");
const next = env("KELSO_E2E_NEXT");

const RELEASES = "/root/kelso-release";
const DB_ENV = "/root/kelso-db.env";
const DIR = "/var/lib/kelso";
const GW_USER = "kelso-gateway";
const BR_USER = "kelso-broker";

/**
 * HOST_COMMANDS: every host command a hint names, and how this suite runs it. The Go test fails when a hint names a
 * command missing here; the suite fails when one of these was never run (ran, below).
 */
const HOST_COMMANDS = [
  "kelso-gateway init", // as root, again, after the install (idempotent; must leave the state the service's)
  "kelso-gateway serve", // as root with the unit stopped: it drops to the gateway's user
  "kelso-gateway version",
  "kelso-gateway tls bind", // the gateway's own certificate
  "kelso-gateway identity rotate", // last: the broker and the CLI follow the rotation
  "kelso-gateway admin enrol-code", // the admin's sign-in page and the installer's hint; the code enrols a passkey
  "kelso-gateway admin approve-broker", // run by the installer for the broker it started; a wrong SAS is refused
  "kelso-gateway admin join-token", // its join command joins a second broker
  "kelso-gateway admin apps", // add, list, show and disable a registered app from the host
  "kelso-gateway admin managing-apps", // add (its key file is root's), list, show, stop and start one from the host
  "kelso-gateway admin managed-workspaces", // listed: the managing app has none
  "kelso-gateway admin broker-pools", // a token, listed and taken back; a pool that never joined isn't approved
  "kelso-gateway admin browser-gone", // the listing: no browser or worker holds a deletion up
  "kelso-gateway admin audit-pin", // the log can be signed: nothing to decide, so an adoption is refused
  "kelso-gateway admin audit-outbox", // the runbook's listing: every identity-side entry so far is in its log
  "kelso-gateway admin unreachable-accounts", // none: the only account is the owner's
  "kelso-gateway admin audit-export", // the log for offline verification, to standard output: entries and checkpoints
  "kelso-gateway admin upstream", // show and test with none set; set refused when discovery fails (nothing stored)
  "kelso-gateway admin confirmations", // show the per_person default; a switch to upstream with no provider is refused
  "kelso-gateway admin access-limits", // show the 30 days without use that hold when nobody set any; apply has nothing to do
  "kelso-gateway keys export", // sealed to the recovery key the owner set in the admin
  "kelso-gateway keys restore", // into an empty state directory, opened with that recovery key (its download, and stdin)
  "kelso-gateway keys rotate-root", // with the gateway stopped, before serve: every workspace's keys rewrapped
  "kelso-gateway keys prune-root", // after serve: kept within the retention, then the old root version retired
  "kelso-gateway keys rotate-signing", // every signing purpose, the gateway running; the previous keys verify through the overlap
  "kelso-gateway keys rotate-mac", // both MAC purposes, the gateway running; what the previous keys made checks through the overlap
  "kelso-gateway keys rotate-workspace", // every data key purpose, the gateway running; its sweep re-wraps the stored keys
  "kelso-gateway keys rewrap", // status of the jobs rotate-workspace started, and run (the host side)
  "kelso-gateway recovery-key show", // the fingerprint the admin set, then the one recovery-key new made
  "kelso-gateway recovery-key new", // refused off a terminal; on one, --replace makes a key new exports open with
  "kelso-broker join", // the join-token's command, verbatim, for a second broker approved by its SAS
  "kelso-broker run", // as root with the unit stopped: it drops to the broker's user
  "kelso-broker status",
  "kelso-broker resolve",
  "kelso-broker version", // after the upgrade: the new release, its commit and protocols
  "kelso-broker connection add",
  "kelso-broker connection set",
  "kelso-broker connection disable",
  "kelso-broker connection enable",
  "kelso-broker connection upgrade", // the local-mode hint for a connector update: same major, fence re-derived
  "kelso-broker connection list",
  "kelso-broker connection delete",
  "kelso-broker ceiling show",
  "kelso-broker ceiling apply",
  "kelso-broker settings show",
  "kelso-broker settings apply",
  "kelso-broker credential set",
  "kelso-broker credential delete", // the refusal of a new host for a connection that is signed in names it
  "kelso-broker consent list",
  "kelso-broker consent withdraw", // and the command it prints for a broker restored from an older copy
  "kelso-broker oauth start",
  "kelso-broker state log",
  "kelso-broker receipts export",
  "kelso-broker trust repin",
  "kelso-broker trust revoke-key", // on the second broker: a grant key it no longer accepts
  "kelso-broker approvers show", // the pins and the gateway's current offer with its digest
  "kelso-broker approvers clear",
  "kelso-broker approvers pin", // the gateway's offer of the owners' passkeys, again after the clear
  "kelso-broker manage show", // the mode and the locks (27)
  "kelso-broker manage set", // to local and back to remote
  "kelso-broker manage reset", // back to remote with no locks
  "kelso-broker lock set", // the host-created connection, at most read-only, then fully
  "kelso-broker lock clear",
  "kelso-broker limit reset", // refused: this broker's store is not a pool's
] as const;

const ran = new Set<string>();

// A registered app's public key set (an ES256 public key; no private key exists anywhere).
const APP_JWKS =
  '{"keys":[{"kty":"EC","crv":"P-256","kid":"e2e","use":"sig","alg":"ES256","x":"_HaYe5cKEi7v07Y2GkLaPsgRyS5v-BbbJRRulcUWbJs","y":"0uwkM_-A4XmRQ3CI_8MukRIK11PXnamCqnvQGaUuH-g"}]}';

// Credentials are canaries (CONTRIBUTING.md, Tests): they contain KELSOCANARY, which no log may.
const canary = (name: string) => `KELSOCANARY_${name}_${"0123456789abcdef01234567"}`;
const GITHUB_TOKEN = "ghp_KELSOCANARYe2einstall0000000000000";

/** asRoot runs a host command verbatim as root, notes which HOST_COMMANDS entry it is, and fails unless it exits 0. */
async function asRoot(cmd: string, stdin?: string): Promise<string> {
  note(cmd);
  return host.root(cmd, stdin);
}
async function asRootResult(cmd: string, stdin?: string): Promise<Result> {
  note(cmd);
  return host.sh(cmd, stdin);
}
/** asRootJSON is asRoot for a command that prints JSON: its standard output, parsed. */
async function asRootJSON<T = Record<string, unknown>>(cmd: string): Promise<T> {
  note(cmd);
  return host.json<T>(cmd);
}
function note(cmd: string) {
  // Without a variable assignment, sudo or the full path in front.
  const bare = cmd.replace(/^([A-Z_]+=\S+\s+)*/, "").replace(/^sudo /, "").replace(/^\/usr\/local\/bin\//, "");
  for (const c of HOST_COMMANDS) if (bare === c || bare.startsWith(c + " ")) ran.add(c);
}

const installArgs = (release: string, extra = "") =>
  `--mode binary --systemd system --origin ${origin} --release-url file://${RELEASES}/${release} --insecure-skip-verify${extra}`;

/** interactiveInstall: an operator at a root shell on a terminal, the database URLs exported from a file. */
function interactiveInstall(args: string): Proc {
  return host.interactive(`set -a; . ${DB_ENV}; set +a; sh /root/install.sh ${args}`);
}

/**
 * UnitInstall: the installer as a transient systemd unit (systemd-run), the way automation runs it: PATH without
 * the sbin directories, no terminal (--answers-from-stdin, standard input empty), its output to a log file that
 * systemd creates with the unit's umask 022.
 */
class UnitInstall {
  readonly proc: Proc;
  constructor(
    readonly log: string,
    args: string,
  ) {
    this.proc = host.spawn([
      "systemd-run", "--wait", "--collect", "--quiet", "-p", `EnvironmentFile=${DB_ENV}`, "-p", "UMask=0022",
      "-E", "PATH=/usr/bin:/bin", "-p", `StandardOutput=file:${log}`, "-p", "StandardError=inherit",
      "/bin/sh", "/root/install.sh", "--answers-from-stdin", ...args.split(" "),
    ]);
  }
  text = async () => (await host.sh(`cat ${this.log} 2>/dev/null`)).out;
  waitFor(re: RegExp, ms = 180_000) {
    return waitFor(this.text, re, ms, () => false);
  }
  async result(): Promise<Result> {
    const r = await this.proc.result();
    const log = await this.text();
    return { code: r.code, out: log + r.out, stdout: log };
  }
}

interface Installer {
  waitFor(re: RegExp, ms?: number): Promise<RegExpMatchArray>;
  result(): Promise<Result>;
}

/** answerPrompts answers the installer's first-connection prompt (skip) when it is on a terminal. */
/**
 * copied matches a value the installer prints to copy: its label, a blank line, then the value alone on an indented
 * line. On a terminal (the interactive install, a pty) the value is highlighted and lines end in CRLF.
 */
function copied(label: string): RegExp {
  return copiedAfter(new RegExp(label.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")));
}

/** copiedAfter is copied for a label given as a pattern. */
function copiedAfter(label: RegExp): RegExp {
  const sgr = "(?:\\x1b\\[[0-9;]*m)*";
  return new RegExp(`${label.source}\\r?\\n\\r?\\n {4}${sgr}(\\S.*?)${sgr}\\r?$`, "m");
}

async function finishInstall(i: Installer, p: Proc | null): Promise<string> {
  if (p) {
    await i.waitFor(/Connector \(github, google, slack; empty to skip\): $/m, 180_000);
    p.write("\n");
  }
  const r = await i.result();
  expect(r.code, `the installer:\n${r.out}`).toBe(0);
  expectOriginChecked(r.out);
  return r.out;
}

/**
 * expectOriginChecked: the installer checked that this host resolves the origin's name (by the release's broker, or
 * by getent when the broker can't run from the noexec /tmp, as here) and said nothing about not being able to.
 */
function expectOriginChecked(out: string) {
  expect(out, "the installer checked the origin's name").not.toContain("Could not check");
  expect(out, "the origin's name resolved without a DNS failure").not.toMatch(/The DNS lookup of \S+ failed/);
}

// --- the browser ------------------------------------------------------------------------------------------------

/** spki is the base64 SHA-256 of the gateway certificate's public key, which Chromium is told to accept. */
async function spki(): Promise<string> {
  return (
    await host.root(`openssl x509 -pubkey -noout -in ${DIR}/etc/gateway/tls_cert.pem | openssl pkey -pubin -outform der | openssl dgst -sha256 -binary | base64`)
  ).trim();
}

/** openAdmin starts Chromium with a virtual authenticator; the origin's name maps to the container's address. */
async function openAdmin(): Promise<{ browser: Browser; page: Page; errors: string[] }> {
  const browser = await chromium.launch({
    args: [`--ignore-certificate-errors-spki-list=${await spki()}`, `--host-resolver-rules=MAP ${originHost} ${hostIP}`],
  });
  const page = await (await browser.newContext({ baseURL: origin, serviceWorkers: "block" })).newPage();
  // Its own browser, so the config's use options don't apply: no action waits forever.
  page.setDefaultTimeout(30_000);
  const cdp = await page.context().newCDPSession(page);
  await cdp.send("WebAuthn.enable");
  await cdp.send("WebAuthn.addVirtualAuthenticator", {
    options: { protocol: "ctap2", transport: "internal", hasResidentKey: true, hasUserVerification: true, isUserVerified: true, automaticPresenceSimulation: true },
  });
  const errors: string[] = [];
  page.on("pageerror", (e) => errors.push(`pageerror: ${e.message}`));
  page.on("console", (m) => {
    if (m.type() === "error" && !/Failed to load resource: the server responded with a status of 4\d\d/.test(m.text())) errors.push(`console: ${m.text()}`);
  });
  return { browser, page, errors };
}

const nav = (page: Page, name: string) => page.getByRole("navigation", { name: "Main" }).getByRole("link", { name, exact: true }).click();

/** approveBroker types the SAS into the waiting broker's card and approves it with the passkey. */
async function approveBroker(page: Page, sas: string) {
  await expect(async () => {
    await nav(page, "Approvals");
    await nav(page, "Brokers");
    await expect(page.getByTestId("pending-broker").first()).toBeVisible({ timeout: 2000 });
  }).toPass({ timeout: 60_000 });
  const pending = page.getByTestId("pending-broker");
  await expect(pending).toHaveCount(1);
  await pending.getByLabel("Code printed on the broker host (SAS)").fill(sas);
  await expect(pending.getByTestId("pending-broker-status")).toContainText("Matches this broker.");
  await pending.getByRole("button", { name: "Approve with passkey" }).click();
  await confirmStepUp(page, "Approve this broker");
}

/** shownCommand is the first host command the admin page shows (a Command block) that matches re. */
async function shownCommand(page: Page, re: RegExp): Promise<string> {
  return (await page.locator("[data-command]").filter({ hasText: re }).first().innerText()).trim();
}

// --- checks on the host -----------------------------------------------------------------------------------------

/** expectStat checks a path's mode, owner and group. */
async function expectStat(path: string, mode: string, owner: string, group: string) {
  const s = await host.stat(path);
  expect(`${s.mode} ${s.owner}:${s.group}`, path).toBe(`${mode} ${owner}:${group}`);
}

/**
 * expectSecretsPrivate checks the mode and owner of every secret the install keeps: the service state (each file
 * its user's alone), the configuration (root-owned, readable by the service's group only), the local CA, the
 * installer's record, and no join token left behind.
 */
async function expectSecretsPrivate() {
  await expectStat(DIR, "755", "root", "root");
  await expectStat(`${DIR}/installed`, "600", "root", "root");
  for (const [dir, user] of [
    [`${DIR}/gateway`, GW_USER],
    [`${DIR}/broker`, BR_USER],
  ] as const) {
    await expectStat(dir, "700", user, user);
    // Every file and directory under a service's state: its user's, and nothing for group or others.
    const bad = await host.root(`find ${dir} \\( ! -user ${user} -o ! -group ${user} -o -perm /077 \\) -printf '%m %u:%g %p\\n'`);
    expect(bad, `files under ${dir} not private to ${user}`).toBe("");
  }
  await expectStat(`${DIR}/gateway/keyring.json`, "600", GW_USER, GW_USER);
  await expectStat(`${DIR}/etc`, "755", "root", "root");
  await expectStat(`${DIR}/etc/gateway`, "750", "root", GW_USER);
  await expectStat(`${DIR}/etc/broker`, "750", "root", BR_USER);
  for (const f of ["gateway.env", "database_url", "tls_cert.pem", "tls_key.pem"]) await expectStat(`${DIR}/etc/gateway/${f}`, "640", "root", GW_USER);
  await expectStat(`${DIR}/etc/broker/broker.env`, "640", "root", BR_USER);
  expect(await host.exists(`${DIR}/etc/broker/join_token`), "the join token file is removed after the join").toBe(false);
  await expectStat(`${DIR}/ca`, "700", "root", "root");
  await expectStat(`${DIR}/ca/kelso-ca.key`, "600", "root", "root");
  await expectStat(`${DIR}/ca/kelso-ca.pem`, "644", "root", "root");
  await expectStat("/etc/kelso", "755", "root", "root");
  for (const f of ["gateway.env", "broker.env"]) expect((await host.stat(`/etc/kelso/${f}`)).type).toBe("symbolic link");
  for (const u of ["kelso-gateway", "kelso-broker"]) await expectStat(`/etc/systemd/system/${u}.service`, "644", "root", "root");
  for (const b of ["kelso-gateway", "kelso-broker", "kelso"]) await expectStat(`/usr/local/bin/${b}`, "755", "root", "root");
}

/** expectServicesUp: both units active, each running as its own user, the gateway answering at its origin. */
async function expectServicesUp() {
  await expect
    .poll(async () => (await host.sh("systemctl is-active kelso-gateway kelso-broker")).out.trim().split("\n"), { timeout: 120_000, intervals: [1000] })
    .toEqual(["active", "active"]);
  // Before the users: a unit is active once systemd forked its process, which is root until it runs the binary.
  await gatewayAnswers();
  await brokerConnected();
  for (const [unit, user] of [
    ["kelso-gateway", GW_USER],
    ["kelso-broker", BR_USER],
  ] as const) {
    const pid = (await host.root(`systemctl show -p MainPID --value ${unit}`)).trim();
    expect((await host.root(`ps -o user= -p ${pid}`)).trim(), `${unit} runs as`).toBe(user);
  }
}

/**
 * gatewayAnswers waits until the gateway answers /.well-known/kelso at its origin over its own CA, failing after
 * timeout. The installer prints the enrol code before it starts the gateway, so a browser opened on the code alone
 * can find nothing listening yet.
 */
async function gatewayAnswers(timeout = 120_000) {
  await expect
    .poll(async () => (await host.sh(`curl -fsS --cacert ${DIR}/ca/kelso-ca.pem ${origin}/.well-known/kelso`)).code, {
      message: `the gateway answers ${origin}/.well-known/kelso`,
      timeout,
      intervals: [250, 500, 1000],
    })
    .toBe(0);
}

/**
 * brokerConnected waits until kelso-broker status says the broker is connected to its gateway. Its output is JSON,
 * so a text match on "connected" would pass on "connected": false; a call's declared reads need the broker before
 * the call can be held.
 */
async function brokerConnected(timeout = 120_000) {
  await expect
    .poll(async () => (await asRootJSON<{ connected?: boolean }>("kelso-broker status").catch(() => ({ connected: false }))).connected, {
      timeout,
      intervals: [1000],
    })
    .toBe(true);
}

/** journal is what the services logged. */
const journal = async () => (await host.root("journalctl --no-pager -o cat -u kelso-gateway -u kelso-broker")).trim();

/** step is test.step that also prints when it starts, so a long run shows where it is. */
async function step(title: string, body: () => Promise<void>) {
  console.log(`[${new Date().toISOString().slice(11, 19)}] ${title}`);
  await test.step(title, body);
}

// --- the browser worker -----------------------------------------------------------------------------------------

/**
 * browserWorker runs kelso browser setup for real on the machine that runs this suite, against the installed gateway:
 * its own Docker builds the images from this checkout, and the worker's container runs on its network, as on a
 * person's machine. scripts/e2e-install.sh asks for it only on CI and for one distribution, so that make
 * e2e-install leaves a developer's Docker alone; it also maps the origin's name to the host's address in the
 * machine's /etc/hosts, which the worker's container sees. The passkey is the browser's virtual authenticator.
 *
 * A session in a browser of the worker that opens a page of the suite's own, and setup again with that browser open,
 * are not here yet: nothing can open a browser on a worker so far. They come with the pull request that brings the
 * first route able to open one.
 */
async function browserWorker(page: Page, procs: Proc[], login: string) {
  const started = Date.now();
  const cli = env("KELSO_E2E_BROWSER_WORKER");
  const source = env("KELSO_E2E_SOURCE");
  const name = env("KELSO_E2E_WORKER_NAME");
  const container = `kelso-browserd-${name}`;
  const state = `${container}-state`;
  // Until the worker can open a profile, a volume with a profile's name and label stands in for one: remove keeps it
  // or deletes it as it would a profile's data.
  const profile = `kelso-browser-${name}-profile-test`;
  const kelso = (args: string[], more: Record<string, string> = {}) => {
    const p = new Proc([cli, ...args], { env: { KELSO_CONFIG_DIR: `${env("KELSO_E2E_WORK")}/cli`, NO_COLOR: "1", ...more } });
    procs.push(p);
    return p;
  };
  const ok = async (p: Proc) => {
    const r = await p.result(8 * 60_000);
    expect(r.code, r.out).toBe(0);
    return r.out;
  };
  /** record is the worker's row in the gateway's database: id, status, the number of its last connection. */
  const record = async (n = name) => {
    const sql = `SELECT id, status, connection FROM browser_hosts WHERE name = '${n}' AND status <> 'gone'`;
    const [id = "", status = "", connection = "0"] = (await host.root(`cd /tmp && runuser -u postgres -- psql -d kelso -AtF ' ' -c ${shq(sql)}`, undefined, true)).trim().split(" ");
    return { id, status, connection: Number(connection) };
  };
  /**
   * confirmHandOff confirms the join token's step-up that the CLI printed as <origin>/step-up/<id>, on the admin's
   * page, which shows the gateway's own summary of the request.
   */
  const confirmHandOff = async (p: Proc, n: string) => {
    const summary = new RegExp(`Create a join token for the browser worker ${n} on `);
    const link = (await p.waitFor(new RegExp(`Confirm with your passkey: ${summary.source}[^\\n]*\\n\\s+(\\S+/step-up/\\S+)`), 8 * 60_000))[1]!;
    await go(page, new URL(link).pathname);
    const card = page.getByTestId("step-up-hand-off");
    await expect(card).toContainText(`Create a join token for a browser host (name: "${n}", scope: "personal"`);
    await card.getByRole("button", { name: "Confirm with passkey" }).click();
    await expect(page.getByTestId("step-up-done")).toBeVisible();
  };
  const docker = async (args: string[]) => (await new Proc(["docker", ...args]).result()).stdout.trim();
  const running = () => docker(["inspect", "-f", "{{.State.Running}} {{.RestartCount}}", container]);
  const volumes = async () => (await docker(["volume", "ls", "-q", "--filter", `label=com.viakelso.browser.host=${name}`])).split("\n").filter(Boolean).sort();
  const containers = async () => (await docker(["ps", "-aq", "--filter", `label=com.viakelso.browser.host=${name}`])).split("\n").filter(Boolean);
  const setup = (...more: string[]) => kelso(["browser", "setup", "--source", source, "--name", name, "--yes", ...more]);
  const refused = async (p: Proc, said: string) => {
    const r = await p.result();
    expect(r.code, r.out).not.toBe(0);
    expect(r.out).toContain(said);
  };

  await step("the CLI on the machine that runs the suite signs in, then at the top level", async () => {
    const p = kelso(login.split(" ").slice(1));
    const code = (await p.waitFor(/confirm code (\S+) at/))[1]!;
    await go(page, `/device?user_code=${encodeURIComponent(code)}`);
    await page.getByRole("button", { name: "Look up" }).click();
    await page.getByTestId("device-request").getByRole("button", { name: "Approve with passkey" }).click();
    await confirmStepUp(page, "Sign in a device");
    await ok(p);
    // Without a terminal it can't sign in at the top level itself: it names the command, before it builds anything.
    await refused(setup(), "kelso browser setup needs the top-level sign-in");
    expect(await containers()).toEqual([]);
    // The browser comes back to the CLI's loopback port, which the suite's browser reaches: it runs on this machine.
    const top = kelso(["login", "--admin", "--ttl", "1h"]);
    await page.goto((await top.waitFor(/confirm with your passkey in the browser:\n\s+(\S+)/))[1]!);
    await page.getByTestId("consent-request").getByRole("button", { name: "Allow with passkey" }).click();
    await confirmStepUp(page, "Sign in a client");
    await page.waitForURL(/^http:\/\/127\.0\.0\.1:\d+\/callback/);
    await ok(top);
    await page.goto("/");
  });

  await step("kelso browser setup refuses, before it makes anything, too little memory and a Docker without buildx", async () => {
    await refused(setup("--browsers", "16", "--memory", "8g"), "16 browsers of 8.0 GiB need");
    // A docker command whose buildx plugin is missing, as with Ubuntu's docker.io alone.
    const real = (await new Proc(["sh", "-c", "command -v docker"]).result()).stdout.trim();
    const dir = `${env("KELSO_E2E_WORK")}/no-buildx`;
    await mkdir(dir, { recursive: true });
    await writeFile(`${dir}/docker`, `#!/bin/sh\n[ "$1" = buildx ] && { echo "docker: 'buildx' is not a docker command." >&2; exit 1; }\nexec ${real} "$@"\n`, { mode: 0o755 });
    const p = new Proc([cli, "browser", "setup", "--source", source, "--name", name, "--yes"], {
      env: { KELSO_CONFIG_DIR: `${env("KELSO_E2E_WORK")}/cli`, NO_COLOR: "1", PATH: `${dir}:${process.env.PATH}` },
    });
    procs.push(p);
    await refused(p, "Docker has no buildx");
    expect(await containers()).toEqual([]);
    expect(await volumes()).toEqual([]);
  });

  let id = "";
  await step("kelso browser setup builds the images, enrols the worker and starts it", async () => {
    const started = Date.now();
    const p = setup();
    await confirmHandOff(p, name);
    const out = await ok(p);
    console.log(`first setup took ${Math.round((Date.now() - started) / 1000)} s`);
    console.log((await docker(["image", "inspect", "--format", "{{.RepoTags}} {{.Size}} bytes", "kelso-browser", "kelso-browserd"])));
    id = out.match(/The worker is enrolled as (brh_[a-z0-9]+)\./)?.[1] ?? "";
    expect(id, out).not.toBe("");
    expect(await running()).toBe("true 0");
    // The worker's link reached the gateway: each connection takes the next number.
    await expect.poll(async () => (await record()).connection, { timeout: 120_000 }).toBeGreaterThan(0);
    expect(await record()).toMatchObject({ id, status: "active" });
    const made = await docker(["volume", "create", "--label", `com.viakelso.browser.host=${name}`, profile]);
    expect(made).toBe(profile);
  });

  await step("kelso browser setup again keeps the worker's enrolment and starts it anew", async () => {
    const before = (await record()).connection;
    const out = await ok(setup());
    expect(out).toContain(`The worker ${name} is here already, active in kelso as ${id}.`);
    expect(out, "no new join token").not.toContain("Create a join token");
    expect(await running()).toBe("true 0");
    await expect.poll(async () => (await record()).connection, { timeout: 120_000 }).toBeGreaterThan(before);
    expect((await record()).id).toBe(id);
  });

  await step("kelso browser remove keeps the key and the profiles; with --delete-profiles nothing stays", async () => {
    await ok(kelso(["browser", "remove", "--name", name, "--yes"]));
    expect(await containers()).toEqual([]);
    expect(await volumes()).toEqual([profile, state].sort());
    // Another container uses the profile's volume: it stays, and so does the key, until nothing uses it.
    const holder = `${name}-holder`;
    expect(
      await docker(["run", "-d", "--rm", "--name", holder, "--network", "none", "--read-only", "--memory", "32m", "--mount", `type=volume,src=${profile},dst=/p`, "--entrypoint", "sleep", "kelso-browserd", "600"]),
    ).not.toBe("");
    await refused(kelso(["browser", "remove", "--name", name, "--delete-profiles", "--yes"]), `these volumes stay: ${profile}`);
    expect(await volumes()).toEqual([profile, state].sort());
    await docker(["rm", "-f", holder]);
    await ok(kelso(["browser", "remove", "--name", name, "--delete-profiles", "--yes"]));
    expect(await volumes()).toEqual([]);
    // kelso still lists it: remove touches only this machine.
    expect((await record()).status).toBe("active");
  });

  console.log(`lasting browser-worker steps took ${Math.round((Date.now() - started) / 1000)} s`);
  console.log((await new Proc(["df", "-B1", "/"]).result()).stdout);
  console.log(await docker(["system", "df"]));
  if (process.env.KELSO_E2E_BROWSER_TRIAL) await browserWorkerTrial();

  /** browserWorkerTrial: what is tried once, on the trial branch only. */
  async function browserWorkerTrial() {
    const work = env("KELSO_E2E_WORK");
    const secs = (t: number) => `${Math.round((Date.now() - t) / 1000)} s`;
    const left = async (n: string) => docker(["ps", "-a", "--filter", `label=com.viakelso.browser.host=${n}`, "--format", "{{.Names}} {{.Status}}"]);
    const disk = async (when: string) => console.log(`disk ${when}:\n${(await new Proc(["df", "-h", "/"]).result()).stdout}${await docker(["system", "df"])}`);
    await disk("after the lasting steps");

    await step("trial: setup interrupted at each step, then run again to the end", async () => {
      await docker(["image", "rm", "kelso-browser", "kelso-browserd"]);
      await docker(["builder", "prune", "-af"]);
      const stages = ["build", "key", "step-up", "enrolment", "start"] as const;
      for (const [i, what] of stages.entries()) {
        // Each interruption starts with a fresh worker; a completed enrolment must not hide a later stage.
        const n = `${name}i${i}`;
        const t = Date.now();
        const suffix = what === "key" ? "-key" : what === "enrolment" ? "-enrol" : what === "start" ? "" : undefined;
        const events = suffix === undefined ? undefined : new Proc([
          "docker", "events", "--since", String(Math.floor(Date.now() / 1000)), "--filter", "type=container",
          "--filter", "event=create", "--filter", `container=kelso-browserd-${n}${suffix}`, "--format", "{{.Actor.Attributes.name}}",
        ]);
        if (events) procs.push(events);
        const p = kelso(["browser", "setup", "--source", source, "--name", n, "--yes"]);
        if (what === "build") {
          await p.waitFor(/Building the images from/);
          await new Promise((r) => setTimeout(r, 30_000));
        } else if (what === "step-up") {
          await p.waitFor(/Confirm with your passkey: Create a join token/, 8 * 60_000);
        } else {
          if (what !== "key") await confirmHandOff(p, n);
          await Promise.race([
            events!.waitFor(new RegExp(`^kelso-browserd-${n}${suffix}$`, "m"), 8 * 60_000),
            p.exited.then(() => { throw new Error(`setup ended before interruption at ${what}:\n${p.out}`); }),
          ]);
        }
        p.kill("SIGINT");
        events?.kill();
        const r = await p.result(90_000);
        console.log(`interrupted at ${what} after ${secs(t)}, exit ${r.code}; left on Docker:\n${await left(n)}\n--- what it said:\n${r.out}\n---`);
        const retryAt = Date.now();
        const retry = kelso(["browser", "setup", "--source", source, "--name", n, "--yes"]);
        const out = await retry.waitFor(/Confirm with your passkey: Create a join token[^\n]*\n\s+(\S+\/step-up\/\S+)|The worker \S+ runs/, 8 * 60_000);
        if (out[1]) await confirmHandOff(retry, n);
        console.log(`the run after interruption at ${what}:\n${await ok(retry)}\ntook ${secs(retryAt)}`);
        expect(await docker(["inspect", "-f", "{{.State.Running}} {{.RestartCount}}", `kelso-browserd-${n}`])).toBe("true 0");
        await expect.poll(async () => (await record(n)).connection, { timeout: 120_000 }).toBeGreaterThan(0);
        await ok(kelso(["browser", "remove", "--name", n, "--delete-profiles", "--yes"]));
        expect(await left(n)).toBe("");
      }
    });

    const caName = `${name}c`;
    await step("trial: a private CA, refused without --ca-file and taken with it", async () => {
      await writeFile(`${work}/ca.pem`, await host.root(`cat ${DIR}/ca/kelso-ca.pem`, undefined, true));
      const caEnv = { KELSO_CONFIG_DIR: `${work}/cli-ca`, SSL_CERT_FILE: `${work}/ca.pem` };
      const p = kelso(login.replace(" --tls-binding-only", "").split(" ").slice(1), caEnv);
      const code = (await p.waitFor(/confirm code (\S+) at/))[1]!;
      await go(page, `/device?user_code=${encodeURIComponent(code)}`);
      await page.getByRole("button", { name: "Look up" }).click();
      await page.getByTestId("device-request").getByRole("button", { name: "Approve with passkey" }).click();
      await confirmStepUp(page, "Sign in a device");
      await ok(p);
      const top = kelso(["login", "--admin", "--ttl", "1h"], caEnv);
      await page.goto((await top.waitFor(/confirm with your passkey in the browser:\n\s+(\S+)/))[1]!);
      await page.getByTestId("consent-request").getByRole("button", { name: "Allow with passkey" }).click();
      await confirmStepUp(page, "Sign in a client");
      await page.waitForURL(/^http:\/\/127\.0\.0\.1:\d+\/callback/);
      await ok(top);
      await page.goto("/");
      const without = kelso(["browser", "setup", "--source", source, "--name", caName, "--yes"], caEnv);
      await confirmHandOff(without, caName);
      const r = await without.result();
      console.log(`without --ca-file, exit ${r.code}:\n${r.out}`);
      expect(r.out).toContain("the gateway's TLS certificate is from a CA that the worker's container doesn't know");
      const t = Date.now();
      const withCA = kelso(["browser", "setup", "--source", source, "--name", caName, "--yes", "--ca-file", `${work}/ca.pem`], caEnv);
      await confirmHandOff(withCA, caName);
      console.log(`with --ca-file:\n${await ok(withCA)}\ntook ${secs(t)}`);
      await expect.poll(async () => (await record(caName)).connection, { timeout: 120_000 }).toBeGreaterThan(0);
    });

    await step("trial: Docker's service restarts; the worker comes back and connects again", async () => {
      console.log(`live restore: ${await docker(["info", "--format", "{{.LiveRestoreEnabled}}"])}`);
      const before = (await record(caName)).connection;
      // The installed host and the fake GitHub start again with Docker, as a server would after a restart.
      await docker(["update", "--restart", "unless-stopped", host.name, github.name]);
      const t = Date.now();
      const r = await new Proc(["sudo", "-n", "systemctl", "restart", "docker"]).result();
      expect(r.code, r.out).toBe(0);
      console.log(`Docker restarted in ${secs(t)}`);
      await expect.poll(async () => (await host.sh("systemctl is-system-running --wait")).out.trim(), { timeout: 180_000 }).toBe("running");
      await expectServicesUp();
      await expect.poll(async () => docker(["inspect", "-f", "{{.State.Running}}", `kelso-browserd-${caName}`]), { timeout: 120_000 }).toBe("true");
      await expect.poll(async () => (await record(caName)).connection, { timeout: 180_000 }).toBeGreaterThan(before);
      console.log(`the worker connected again ${secs(t)} after the restart began`);
      await ok(kelso(["browser", "remove", "--name", caName, "--delete-profiles", "--yes"], { KELSO_CONFIG_DIR: `${work}/cli-ca`, SSL_CERT_FILE: `${work}/ca.pem` }));
      expect(await left(caName)).toBe("");
      await disk("at the end of the trial");
    });
  }
}

// --- the run ----------------------------------------------------------------------------------------------------

test("a real install as root, first run to upgrade", async () => {
  // The browser worker's first build of its images takes minutes more.
  test.setTimeout(20 * 60_000);
  let browser: Browser | undefined;
  const procs: Proc[] = [];
  try {
    await step("the host is up: systemd running, Postgres from the distribution", async () => {
      await expect.poll(async () => (await host.sh("systemctl is-system-running --wait")).out.trim(), { timeout: 120_000 }).toBe("running");
      expect((await host.root("systemctl is-active postgresql")).trim()).toBe("active");
    });

    await step("Postgres roles as deploy/README.md says: the release's 10-kelso-roles.sh", async () => {
      await host.root(`set -e
umask 077
mkdir -p -m 0755 /run/secrets
for r in pg_owner pg_app pg_identity; do od -An -N24 -tx1 /dev/urandom | tr -d ' \\n' >/run/secrets/$r; done
chmod 0644 /run/secrets/pg_owner /run/secrets/pg_app /run/secrets/pg_identity
install -m 0755 ${RELEASES}/current/compose/initdb/10-kelso-roles.sh /tmp/10-kelso-roles.sh
runuser -u postgres -- createdb kelso
runuser -u postgres -- env POSTGRES_USER=postgres POSTGRES_DB=kelso sh /tmp/10-kelso-roles.sh
printf 'KELSO_DATABASE_URL=postgres://kelso_app:%s@127.0.0.1:5432/kelso?sslmode=disable\\n' "$(cat /run/secrets/pg_app)" >${DB_ENV}
printf 'KELSO_MIGRATE_DATABASE_URL=postgres://kelso_owner:%s@127.0.0.1:5432/kelso?sslmode=disable\\n' "$(cat /run/secrets/pg_owner)" >>${DB_ENV}
printf 'KELSO_IDENTITY_DATABASE_URL=postgres://public_identity:%s@127.0.0.1:5432/kelso?sslmode=disable\\n' "$(cat /run/secrets/pg_identity)" >>${DB_ENV}
rm -f /run/secrets/pg_owner /run/secrets/pg_app /run/secrets/pg_identity /tmp/10-kelso-roles.sh`);
    });

    await step("an origin name this host can't resolve is refused before anything is installed", async () => {
      // With DNS, a name nothing answers; without it, the origin itself.
      const name = resolveBy === "dns" ? "nodns.e2e.test" : originHost;
      const p = interactiveInstall(installArgs("current").replace(origin, origin.replace(originHost, name)));
      procs.push(p);
      const r = await p.result();
      expect(r.code, r.out).not.toBe(0);
      expect(r.out).toContain(`the origin's host name ${name} does not resolve on this host`);
      // The line to run follows the installer's "install.sh:" prefix.
      const hint = r.out.match(/^install\.sh:\s+(echo '[^']+' >>\/etc\/hosts)$/m);
      expect(hint, `the /etc/hosts line:\n${r.out}`).not.toBeNull();
      expect(hint![1]).toBe(`echo '127.0.0.1 ${name}' >>/etc/hosts`);
      expect((await host.sh("getent passwd kelso-gateway kelso-broker")).code, "no users created").not.toBe(0);
      expect(await host.exists("/usr/local/bin/kelso-gateway"), "no binaries installed").toBe(false);
      expect(await host.exists(`${DIR}/installed`), "nothing recorded").toBe(false);
      if (resolveBy === "hosts") {
        await host.root(hint![1]!);
        expect(await host.root(`getent hosts ${originHost}`)).toContain("127.0.0.1");
      }
    });

    let gid = "";
    let recoveryKey = "";
    let recoveryFile = "";
    let recoveryFingerprint = "";
    let login = "";
    let page!: Page;
    let errors: string[] = [];
    // The first install from a root terminal on one distribution and as a systemd-run unit on the other; the
    // upgrade the other way round.
    const firstViaUnit = resolveBy === "hosts";
    await step(`install ${current} as root (${firstViaUnit ? "systemd-run, minimal PATH" : "interactive root shell"}), enrol, approve the broker`, async () => {
      let installer: Installer;
      let tty: Proc | null = null;
      if (firstViaUnit) {
        installer = new UnitInstall("/root/kelso-install.log", installArgs("current"));
        procs.push((installer as UnitInstall).proc);
      } else {
        tty = interactiveInstall(installArgs("current"));
        procs.push(tty);
        installer = { waitFor: (re, ms) => tty!.waitFor(re, ms), result: () => tty!.result() };
      }
      if (tty) {
        // No answer means no: the connection made below starts read-only.
        await installer.waitFor(/May connections you add in the browser also change[^]*yes or no \[no\]: $/);
        tty.write("\n");
      }
      const enrolURL = (await installer.waitFor(copied("Open:")))[1]!;
      expect(enrolURL).toBe(`${origin}/enrol`);
      const enrolCode = (await installer.waitFor(copiedAfter(/Enrol code \(single use[^)]*\):/)))[1]!;
      // The code is printed before the gateway starts: open the page once the gateway answers.
      await gatewayAnswers();
      ({ browser, page, errors } = await openAdmin());
      await page.goto(enrolURL);
      await enrol(page, enrolCode);
      // The recovery key is handed over in the admin, never in the installer's output (ADR-0045): the home leads
      // there; the key is made in the browser, read from the card, saved after "I saved it" and the passkey.
      await page.getByTestId("home-recovery-key").getByRole("link", { name: "Save the recovery key" }).click();
      const card = page.getByTestId("recovery-key");
      await card.getByRole("button", { name: "Make a recovery key" }).click();
      recoveryKey = (await card.getByTestId("recovery-key-value").textContent())!.trim();
      expect(recoveryKey).toMatch(/^kelso-recovery-v1-[a-z2-7]{52}$/);
      recoveryFingerprint = (await card.getByTestId("recovery-key-new").locator("code").nth(1).textContent())!.trim();
      expect(recoveryFingerprint).toMatch(/^[a-z2-7]{4}(-[a-z2-7]{4}){3}$/);
      // The download, as the owner keeps it: keys restore reads it as it is, below.
      const [download] = await Promise.all([page.waitForEvent("download"), card.getByRole("button", { name: "Download" }).click()]);
      recoveryFile = await readFile((await download.path())!, "utf8");
      expect(recoveryFile).toContain(recoveryKey);
      await card.getByLabel(/I saved the recovery key somewhere safe/).check();
      await card.getByRole("button", { name: "Set the recovery key with passkey" }).click();
      await confirmStepUp(page, "Set the recovery key");
      await expect(card.getByTestId("recovery-key-done")).toBeVisible();
      // The installer approves the broker it started, by itself, now that the owner has enrolled.
      await installer.waitFor(/^Approved broker brk_[a-z0-9]+ in group default\.$/m);
      const out = await finishInstall(installer, tty);
      gid = out.match(copiedAfter(/Gateway identity \([^)]*\):/))![1]!;
      expect(gid).toMatch(/^kelso-gw:[a-z2-7]+$/);
      expect(out.includes(recoveryKey) || out.includes("kelso-recovery-v1-"), "the installer printed no recovery key").toBe(false);
      login = out.match(copied("Sign in with the CLI:"))![1]!;
      expect(login).toBe(`kelso login --gateway ${origin} --gateway-identity ${gid} --tls-binding-only`);
      expect(out.includes("May connections you add in the browser also change"), "only a terminal is asked").toBe(!firstViaUnit);
      expect(out).toContain("They can only read.");
      if (firstViaUnit) {
        // systemd made the log 0644 (UMask=0022); it holds the enrol code, so the installer made it 0600.
        await expectStat("/root/kelso-install.log", "600", "root", "root");
      }
    });

    await step("secret files: modes and owners; no secret in the services' logs", async () => {
      await expectSecretsPrivate();
      await expectServicesUp();
      const logs = await journal();
      expect(logs.includes(recoveryKey), "the recovery key is not in the journal").toBe(false);
      expect((await host.sh(`grep -rlF ${shq(recoveryKey)} /root /var/log /var/lib/kelso /etc /tmp 2>/dev/null`)).out.trim(), "no file on the host holds the recovery key").toBe("");
      expect(await asRoot("kelso-gateway recovery-key show"), "the host shows the fingerprint the admin set").toMatch(new RegExp(`^  fingerprint  ${recoveryFingerprint}$`, "m"));
    });

    // The CLI's own config directory: a sign-in without a terminal is only for a KELSO_CONFIG_DIR outside the user
    // config's profiles/ (the sandbox and CI path, 24 Signing in again); a person runs the printed command on a terminal.
    const cliEnv = "KELSO_CONFIG_DIR=/root/kelso-ci ";
    await step("the CLI signs in with the command the installer printed, approved in the admin", async () => {
      const p = host.spawn(["bash", "-lc", `${cliEnv}${login}`]);
      procs.push(p);
      const code = (await p.waitFor(/confirm code (\S+) at/))[1]!;
      await go(page, `/device?user_code=${encodeURIComponent(code)}`);
      await page.getByRole("button", { name: "Look up" }).click();
      await page.getByTestId("device-request").getByRole("button", { name: "Approve with passkey" }).click();
      await confirmStepUp(page, "Sign in a device");
      const r = await p.result();
      expect(r.code, r.out).toBe(0);
    });

    await step("the broker may reach api.github.com on this network: the operator lists it in outbound_allow_private", async () => {
      // A service on the broker's network resolves to a private address, which the broker refuses unless its own
      // config names the host (the fence must name it too, and api.github.com's does).
      const config = `${DIR}/broker/broker.json`;
      const c = await asRootJSON(`cat ${config}`);
      c.outbound_allow_private = ["api.github.com"];
      await host.root(`systemctl stop kelso-broker && runuser -u ${BR_USER} -- tee ${config} >/dev/null && systemctl start kelso-broker`, JSON.stringify(c, null, 2) + "\n");
      await brokerConnected();
    });

    let con = "";
    let appCommand = "";
    await step("a connection: created in the admin, its credential set on the host with the command the page shows", async () => {
      await expect(async () => {
        await nav(page, "Approvals");
        await nav(page, "Connections");
        await page.getByRole("link", { name: "New connection" }).click();
        await expect(page.getByLabel("Service").locator("option", { hasText: "github" })).toHaveCount(1, { timeout: 2000 });
      }).toPass({ timeout: 60_000 });
      await page.getByLabel("Service").selectOption({ label: (await page.getByLabel("Service").locator("option", { hasText: "github" }).innerText()).trim() });
      await page.getByLabel("Label").fill("work-github");
      await page.getByLabel("Permission shortcut").selectOption("approve-writes");
      await page.getByRole("button", { name: "Create connection" }).click();
      await confirmStepUp(page, "Create a connection");
      await expect(page.getByRole("heading", { level: 1, name: "work-github" })).toBeVisible();
      con = page.url().match(/con_[a-z2-7]+/)?.[0] ?? (await page.getByText(/con_[a-z2-7]{26}/).first().innerText()).match(/con_[a-z2-7]+/)![0];
      // The broker has to report the connection before the host can act on it.
      await expect.poll(async () => (await asRootResult("kelso-broker connection list")).out, { timeout: 60_000 }).toContain(con);
      // GitHub has an OAuth app wizard, so the page leads with the sign-in and folds the token form, with its host
      // command, under a disclosure.
      await page.getByText("Or paste a token instead").click();
      const credential = await shownCommand(page, /^kelso-broker credential set (?!.*--slot app)/);
      expect(credential).toBe(`kelso-broker credential set --connection ${con} --slot default`);
      // The broker checks the account with the token at the (fake) service before it stores it.
      const r = await asRootResult(credential, GITHUB_TOKEN);
      // It ran as the broker's user, reached the broker, and the service saw the account check.
      expect(r.out).toContain(`running as ${BR_USER}, the owner of ${DIR}/broker`);
      expect(r.code, `${credential}:\n${r.out}`).toBe(0);
      expect(await githubSeen()).toContain("GET /user");
      // The OAuth app's host command is in the setup wizard's step 2, which opens once step 1 (the app at the service) is done.
      await page.getByTestId("wizard-create").getByRole("button", { name: "I've created the app: continue" }).click();
      appCommand = await shownCommand(page, /^kelso-broker credential set .*--slot app/);
      // The command that opens the connection is there once the broker has reported the account.
      await expect(async () => {
        await page.reload();
        await expect(page.getByTestId("glance-widen")).toBeVisible({ timeout: 3000 });
      }).toPass({ timeout: 60_000 });
      const ceiling = await shownCommand(page, /^kelso-broker ceiling apply /);
      expect(ceiling).toBe(`kelso-broker ceiling apply --connection ${con} --allow-changes`);
      // The broker's creation cap made it read-only; the operator widens it on the host, as the page says.
      const shown = await asRootJSON(`kelso-broker ceiling show --connection ${con}`);
      const c = (shown.ceiling ?? shown) as { access: string };
      expect(c.access).toBe("read");
      await asRoot(ceiling);
      const after = await asRootJSON(`kelso-broker ceiling show --connection ${con}`);
      expect((after.ceiling ?? after) as object).toEqual({ ...c, access: "read_write", raw: "allow", mcp: "allow", files: "allow" });
    });

    await step("an agent call is held for approval and approved in the admin", async () => {
      const input = { owner: "acme", name: "api", number: 7, body: "from the install e2e" };
      const call = await host.sh(`${cliEnv}kelso call github.issue.comment.create --account work-github --input ${shq(JSON.stringify(input))}`);
      const approval = (call.out.match(/apr_[a-z2-7]{26}/) ?? [""])[0];
      expect(approval, `the call is held for approval:\n${call.out}`).not.toBe("");
      // The write resolved the repository's id through its declared read; the write itself waits for the approval.
      const held = await githubSeen();
      expect(held).toContain("GET /repos/acme/api");
      expect(held).not.toContain("POST /repos/acme/api/issues/7/comments");
      await nav(page, "Approvals");
      const list = page.getByRole("list", { name: "Approvals" });
      // One card (a card holds lists of its own: its risk and screening labels).
      await expect(list.getByTestId(/^approval-apr_/)).toHaveCount(1, { timeout: 30_000 });
      await list.getByTestId(`approval-${approval}`).getByRole("link").first().click();
      await expect(page.getByRole("region", { name: "What your passkey signs" })).toContainText("github.issue.comment.create@1");
      const decided = page.waitForResponse((r) => r.url().endsWith(`/v1/approvals/${approval}/decision`) && r.request().method() === "POST");
      await page.getByRole("button", { name: "Approve with passkey" }).click();
      expect((await decided).status()).toBe(200);
      await expect.poll(githubSeen, { timeout: 30_000 }).toContain("POST /repos/acme/api/issues/7/comments");
    });

    if (process.env.KELSO_E2E_BROWSER_WORKER) await browserWorker(page, procs, login);

    await step("host commands from the hints, verbatim as root", async () => {
      // The admin's sign-in page and the installer's hint for an owner without a passkey; the code enrols one.
      const enrolCode = await asRoot("kelso-gateway admin enrol-code --yes"); // a recovery: the owner has a passkey
      expect(enrolCode).toMatch(copied("Open:"));
      expect(enrolCode).toContain(`${origin}/enrol`);
      const sudo = await asRootJSON<{ enrol_url: string; enrol_code: string }>("sudo /usr/local/bin/kelso-gateway admin enrol-code --json --yes");
      expect(sudo.enrol_url).toBe(`${origin}/enrol`);
      const code = sudo.enrol_code;
      // Recovery: a passkey enrolled with it replaces the owner's others and ends their sessions (the first browser
      // is signed out); the suite goes on in the new one.
      const second = await openAdmin();
      await second.page.goto(`${origin}/enrol`);
      await enrol(second.page, code);
      await nav(page, "Approvals");
      await expect(page.getByText("Your session has ended. Sign in again.")).toBeVisible();
      expect(errors, "console errors and page errors in the first admin").toEqual([]);
      await browser!.close();
      ({ browser, page, errors } = second);

      expect((await asRoot("kelso-gateway version")).trim()).toBe(current);
      // The audit outbox runbook's listing (16 Operations): the enrolments and sign-ins so far all reached the log.
      expect((await asRootJSON<{ entries: unknown[] }>("kelso-gateway admin audit-outbox --json")).entries).toEqual([]);
      // No browser runs at a provider and no worker has profiles (38 Ending).
      expect(await asRoot("kelso-gateway admin browser-gone")).toContain("No browser of this workspace runs");
      // The log is as the gateway signed it, so there is nothing to adopt (11 Deletion and crypto-shredding).
      expect(await asRoot("kelso-gateway admin audit-pin")).toContain("nothing to decide");
      const adopted = await asRootResult("kelso-gateway admin audit-pin --adopt --by operator");
      expect(adopted.code).not.toBe(0);
      expect(adopted.out).toContain("nothing to decide");
      // No account is a candidate for removal (29 Accounts nobody can reach): the owner is a member.
      expect(await asRootJSON<unknown>("kelso-gateway admin unreachable-accounts --json")).toEqual({ accounts: [], total: 0 });
      // The audit export for offline verification (12 Export): JSON lines, the last one a checkpoint once one is signed.
      // Its summary goes to standard error.
      const exported = await asRootResult("kelso-gateway admin audit-export --out -");
      expect(exported.code, exported.out).toBe(0);
      for (const l of exported.stdout.trim().split("\n").filter(Boolean)) expect(() => JSON.parse(l) as unknown).not.toThrow();
      // The owner has a way in: the installer's check for what is left in the browser says so.
      expect(await asRoot("kelso-gateway admin enrol-code --check")).toContain("has a way in");
      expect(await asRoot(`kelso-broker resolve ${originHost}`)).toContain(resolveBy === "hosts" ? "127.0.0.1" : hostIP);
      await brokerConnected();

      // Connections created on the host.
      const added = await asRootJSON<{ id: string }>("kelso-broker connection add --connector slack --label local-slack");
      const local = added.id;
      expect(local).toMatch(/^con_/);
      expect(await asRoot("kelso-broker connection list")).toContain(local);
      await asRoot(`kelso-broker connection set ${local} --allow-shared-account=true`);
      await asRoot(`kelso-broker connection disable ${local}`);
      await asRoot(`kelso-broker connection enable ${local}`);
      // A connector update on the host (the hint a refresh shows in local mode): the same major, its fence and slots
      // derived again from the broker's manifest; the connection stays.
      await asRoot(`kelso-broker connection upgrade --connection ${local} --major 1`);
      expect(await asRoot("kelso-broker connection list")).toContain(local);
      // The OAuth app's secret, then the sign-in start (the browser would go to the service).
      // The OAuth app's client secret with the command the connection page shows (the client id filled in).
      expect(appCommand).toBe(`kelso-broker credential set --connection ${con} --slot app --kind app --client-id CLIENT_ID`);
      await asRoot(appCommand.replace("CLIENT_ID", "e2e-client"), canary("app-secret"));
      expect(await asRoot(`kelso-broker oauth start --connection ${con}`)).toContain("authorize_url");
      // A consent withdrawn, then once more with the command that this prints for after a restore.
      const withdrawn = await asRoot(`kelso-broker consent withdraw --connection ${local} --workspace`);
      const repeat = withdrawn.match(/kelso-broker consent withdraw --connection \S+ --slot \S+ --workspace --up-to \d+/)?.[0];
      expect(repeat, withdrawn).toBeTruthy();
      expect(await asRoot(repeat!)).toContain("withdrawn: the consent for the workspace");
      expect(await asRoot(`kelso-broker consent list --connection ${local}`)).toContain('"withdrawn"');
      // A slot's secret deleted: the second time there is none left.
      await asRoot(`kelso-broker credential set --connection ${local} --slot app --kind app --client-id e2e-client`, canary("deleted-secret"));
      const deletion = `kelso-broker credential delete --connection ${local} --slot app`;
      expect(await asRoot(deletion)).toContain(`deleted the app credential of ${local}`);
      const again = await asRootResult(deletion);
      expect(again.code, again.out).not.toBe(0);
      expect(again.out).toContain("no credential in this slot");
      // The broker's settings, as the Brokers page shows the command.
      const settings = await asRootJSON("kelso-broker settings show");
      await asRoot("kelso-broker settings apply", JSON.stringify((settings.settings ?? settings) as object));
      // The owners' passkeys the broker pins for owner-confirmed connections (26): shown, cleared, pinned again from
      // the gateway's current offer under the digest show printed. The offer is empty when no owner has a passkey.
      type Shown = { pinned: { approvers: unknown[] }; offer?: { approvers: unknown[]; digest?: string } };
      const approvers = await asRootJSON<Shown>("kelso-broker approvers show");
      expect(Array.isArray(approvers.pinned.approvers)).toBe(true);
      await asRoot("kelso-broker approvers clear");
      const cleared = await asRootJSON<Shown>("kelso-broker approvers show");
      expect(cleared.pinned.approvers).toEqual([]);
      note("kelso-broker approvers pin");
      const digest = cleared.offer?.digest;
      const pin = await host.sh(digest ? `kelso-broker approvers pin --expect ${digest}` : "kelso-broker approvers pin");
      expect(digest ? pin.code === 0 : /no owner passkeys/.test(pin.out), pin.out).toBe(true);
      // How much of this broker the gateway manages (27): the host-created connection locked at most read-only,
      // then fully, then cleared; the broker set to local, then reset to remote, the default.
      type Management = { mode: string; locks: { id: string; full: boolean; max: { access: string } }[] };
      expect((await asRootJSON<Management>("kelso-broker manage show")).mode).toBe("remote");
      await asRoot(`kelso-broker lock set ${local} --access read`);
      await asRoot("kelso-broker manage set local");
      let managed = await asRootJSON<Management>("kelso-broker manage show");
      expect(managed.mode).toBe("local");
      expect(managed.locks).toMatchObject([{ id: local, full: false, max: { access: "read" } }]);
      await asRoot(`kelso-broker lock set ${local} --frozen --full`);
      managed = await asRootJSON<Management>("kelso-broker manage show");
      expect(managed.locks).toMatchObject([{ id: local, full: true }]);
      await asRoot(`kelso-broker lock clear ${local}`);
      await asRoot(`kelso-broker lock set ${local} --full`);
      await asRoot("kelso-broker manage reset --mode remote");
      expect(await asRootJSON<Management>("kelso-broker manage show")).toMatchObject({ mode: "remote", locks: [] });
      const reset = await asRootResult("kelso-broker limit reset --all");
      expect(reset.code, reset.out).not.toBe(0);
      expect(reset.out).toContain("only in a broker pool");
      expect(await asRoot("kelso-broker state log")).not.toBe("");
      await asRoot("kelso-broker receipts export --out /root/receipts.cbor");
      await expectStat("/root/receipts.cbor", "600", "root", "root");
      // A mistyped export leaves no file behind (the retry would otherwise fail on "the file must not exist").
      const typo = await host.sh("kelso-broker receipts export --out /root/receipts-typo.cbor --sinse 24h");
      expect(typo.code, typo.out).toBe(2);
      expect(await host.exists("/root/receipts-typo.cbor"), "a failed export's file").toBe(false);
      await asRoot(`kelso-broker trust repin --gateway-identity ${gid}`);
      await asRoot(`kelso-broker connection delete --connection ${local}`);
      expect(await asRoot("kelso-broker connection list")).not.toContain(local);

      await asRoot(`kelso-gateway tls bind --cert ${DIR}/etc/gateway/tls_cert.pem`);
      // The keyring, sealed to the recovery key, opens with it into an empty state directory.
      await asRoot("kelso-gateway keys export --to-recovery-key --out /root/keyring.export");
      await expectStat("/root/keyring.export", "600", "root", "root");
      await host.root("install -d -m 0700 /root/restored");
      expect(await asRoot(`KELSO_STATE_DIR=/root/restored kelso-gateway keys restore --from /root/keyring.export`, `${recoveryKey}\n`)).toContain(
        `restored the keyring of gateway ${gid} into /root/restored; recovery key `,
      );
      await expectStat("/root/restored/keyring.json", "600", "root", "root");
      // The admin's download opens it as it is, through KELSO_RECOVERY_KEY_FILE (the restore its own text names).
      await host.root("umask 077; cat >/root/kelso-recovery-key.txt", recoveryFile);
      await host.root("install -d -m 0700 /root/restored-from-file");
      expect(await asRoot("KELSO_RECOVERY_KEY_FILE=/root/kelso-recovery-key.txt KELSO_STATE_DIR=/root/restored-from-file kelso-gateway keys restore --from /root/keyring.export")).toContain(
        `restored the keyring of gateway ${gid} into /root/restored-from-file; recovery key `,
      );
      await host.root("rm -f /root/kelso-recovery-key.txt");

      // recovery-key new prints the key only to a terminal: off one it refuses and prints none. On one (the operator's
      // shell, a pty here) --replace makes a new key; the host shows its fingerprint and new exports open with it.
      const before = await asRootJSON<{ set: boolean; fingerprint: string }>("kelso-gateway recovery-key show --json");
      expect(before.set).toBe(true);
      const piped = await asRootResult("kelso-gateway recovery-key new --replace");
      expect(piped.code, piped.out).not.toBe(0);
      expect(piped.out).toContain("only to a terminal");
      expect(piped.out).not.toContain("kelso-recovery-v1-");
      note("kelso-gateway recovery-key new --replace");
      const tty = host.interactive("kelso-gateway recovery-key new --replace");
      procs.push(tty);
      const replaced = (await tty.waitFor(/^(kelso-recovery-v1-[a-z2-7]{52})\r?$/m))[1]!;
      const tr = await tty.result();
      expect(tr.code, tr.out).toBe(0);
      const after = await asRootJSON<{ set: boolean; fingerprint: string }>("kelso-gateway recovery-key show --json");
      expect(after.fingerprint).not.toBe(before.fingerprint);
      expect(tr.out).toContain(after.fingerprint);
      await asRoot("kelso-gateway keys export --to-recovery-key --out /root/keyring-replaced.export");
      await host.root("install -d -m 0700 /root/restored-replaced");
      expect(await asRoot("KELSO_STATE_DIR=/root/restored-replaced kelso-gateway keys restore --from /root/keyring-replaced.export", `${replaced}\n`)).toContain(
        `recovery key ${after.fingerprint}`,
      );
      const old = await asRootResult("KELSO_STATE_DIR=/root/restored-old kelso-gateway keys restore --from /root/keyring-replaced.export", `${recoveryKey}\n`);
      expect(old.code, "the old key opens no export made after the replacement").not.toBe(0);

      // A second broker joins with the command admin join-token prints, and is approved by its SAS.
      const join = (await asRootJSON<{ join_command: string }>("kelso-gateway admin join-token --json")).join_command;
      expect(join).toMatch(/^kelso-broker join /);
      const p = host.spawn(["bash", "-lc", `install -d -m 0700 /root/broker2 && ${join.replace("kelso-broker join", "kelso-broker --state-dir /root/broker2 join")} --binding-only`]);
      note(join);
      procs.push(p);
      const secondID = (await p.waitFor(/^Broker:\s+(brk_[a-z0-9]+)/m))[1]!;
      const sas = (await p.waitFor(/^SAS:\s+(\S+)/m))[1]!;
      const wrong = await asRootResult(`kelso-gateway admin approve-broker --broker ${secondID} --sas 00000-00000-00000-00000`);
      expect(wrong.code, "the host approves no broker with another SAS").not.toBe(0);
      expect(wrong.out).toContain("does not match this broker");
      await approveBroker(page, sas);
      const jr = await p.result();
      expect(jr.code, jr.out).toBe(0);

      // Signing keys (ADR-0047), the gateway running: a new key for every purpose. Token and grant keys are active at
      // once and the previous ones verify through the overlap; the log key is staged until the next checkpoint.
      const signing = await asRoot("kelso-gateway keys rotate-signing --purpose all");
      expect(signing).toMatch(/^token-sign: new key \S+ \(version \d+\) active$/m);
      expect(signing).toMatch(/^token-sign: the previous key verifies until \S+$/m);
      const grantKid = signing.match(/^grant-sign: new key (\S+) \(version \d+\) active$/m)?.[1];
      expect(grantKid, signing).toBeTruthy();
      expect(signing).toMatch(/^log-sign: new key \S+ \(version \d+\) staged;/m);
      // The second broker (joined above, never run) refuses a grant key by its kid; a later keyset can't bring it back.
      note("kelso-broker trust revoke-key");
      expect(await host.root(`kelso-broker --state-dir /root/broker2 trust revoke-key ${grantKid}`)).toContain(`revoked grant key ${grantKid}`);

      // MAC and data keys (ADR-0053), the gateway running. The data keys' re-wrap jobs are the gateway's to finish;
      // the host can show them and run them (a data job then waits for the gateway to reseal its audit pin).
      const macs = await asRoot("kelso-gateway keys rotate-mac --purpose all");
      expect(macs).toMatch(/ mac: new key \S+ \(version \d+\) active/);
      expect(macs).toMatch(/ event-cursor: new key \S+ \(version \d+\) active/);
      const wrapped = await asRoot("kelso-gateway keys rotate-workspace --purpose all");
      for (const p of ["data", "event-queue", "file-handle"]) {
        expect(wrapped).toMatch(new RegExp(` ${p}: new key \\S+ \\(version \\d+\\) active`));
      }
      const jobs = await asRoot("kelso-gateway keys rewrap status");
      for (const p of ["data", "event-queue", "file-handle"]) {
        expect(jobs).toMatch(new RegExp(` ${p} → v\\d+: (rewrapping|rewrapped|retired),`));
      }
      expect(await asRoot("kelso-gateway keys rewrap run --json")).toContain('"state"');

      // A registered app from the host: add (an inline public key set), list, show and disable.
      await host.root(`umask 077; printf '%s' '${APP_JWKS}' >/root/app-jwks.json`);
      const appAdded = await asRoot(
        "kelso-gateway admin apps add --name Board --redirect-uri https://board.example/cb --jwks-file /root/app-jwks.json --scope ops:read --automation interactive",
      );
      const appID = appAdded.match(/^id\s+(app_\S+)$/m)![1]!;
      expect(await asRoot("kelso-gateway admin apps list")).toContain(appID);
      expect(await asRoot(`kelso-gateway admin apps show --app ${appID}`)).toMatch(/^status\s+active$/m);
      expect(await asRoot(`kelso-gateway admin apps disable --app ${appID}`)).toContain(`disabled ${appID}`);
      expect(await asRoot(`kelso-gateway admin apps show --app ${appID}`)).toMatch(/^status\s+disabled$/m);

      // An app that may run workspaces of its own, with the same key file, which only root can read.
      const managing = await asRoot(
        "kelso-gateway admin managing-apps add --name Rooms --automation interactive --mint-taint-floor none --users-per-hour 100 --destructions-per-hour none --scope ops:read --connector github --operation 'github.issue.*' --act-jwks-file /root/app-jwks.json",
      );
      const managingID = managing.match(/^id\s+(app_\S+)$/m)![1]!;
      expect(managing).toMatch(/^status\s+active$/m);
      expect(await asRoot("kelso-gateway admin managing-apps list")).toContain(managingID);
      expect(await asRoot(`kelso-gateway admin managing-apps stop --app ${managingID}`)).toMatch(/^status\s+stopped/m);
      expect(await asRoot(`kelso-gateway admin managing-apps start --app ${managingID}`)).toMatch(/^status\s+active$/m);
      expect(await asRoot(`kelso-gateway admin managing-apps show --app ${managingID}`)).toMatch(/^act key\s+/m);

      expect(await asRoot(`kelso-gateway admin managed-workspaces list --app ${managingID}`)).toContain("No workspaces");

      // A broker pool is paired on the host alone. A token that no pool used is listed by its id, without its secret, and taken back.
      expect(await asRoot("kelso-gateway admin broker-pools list")).toContain("No broker pools");
      const poolToken = (await asRoot("kelso-gateway admin broker-pools token")).match(/kelso-broker pool setup --gateway \S+ --token (kelso_join_\S+)/)![1]!;
      const pools = await asRoot("kelso-gateway admin broker-pools list");
      const poolTokenID = pools.match(/^(join_\S+)/m)![1]!;
      expect(pools).not.toContain(poolToken);
      const noPool = await asRootResult(`kelso-gateway admin broker-pools approve --pool brk_${"a".repeat(26)} --sas 00000-00000-00000-00000`);
      expect(noPool.code, noPool.out).not.toBe(0);
      expect(await asRoot(`kelso-gateway admin broker-pools revoke --pool ${poolTokenID} --yes`)).toContain(`Took back join token ${poolTokenID}`);

      // The upstream provider from the host. The test network has no OpenID provider (the Go tests run set, show
      // and test against the fake one), so: none is set, a provider whose discovery fails is refused and nothing is
      // stored, and test has nothing to reach.
      const noProvider = /the workspace has no upstream provider/;
      const shown = await asRootResult("kelso-gateway admin upstream show");
      expect(shown.code, shown.out).not.toBe(0);
      expect(shown.out).toMatch(noProvider);
      const refused = await asRootResult(
        "kelso-gateway admin upstream set --issuer https://idp.invalid --client-id kelso --client-auth private_key_jwt",
      );
      expect(refused.code, refused.out).not.toBe(0);
      expect((await asRootResult("kelso-gateway admin upstream test")).out).toMatch(noProvider);

      // The confirmation settings from the host: per_person by default (ADR-0027), and no switch to upstream without a provider.
      expect(await asRoot("kelso-gateway admin confirmations show")).toMatch(/^\s*method\s+per_person$/m);
      const toUpstream = await asRootResult("kelso-gateway admin confirmations set upstream --floor-passkey on");
      expect(toUpstream.code, toUpstream.out).not.toBe(0);
      expect(toUpstream.out).toMatch(/upstream provider/);

      // When an access ends by itself: the built-in limits hold from the first start, so nothing waits and apply ends nothing.
      const limits = await asRootJSON<{ holds: unknown; asked: unknown; ends: number }[]>("kelso-gateway admin access-limits show --json");
      const builtIn = { idle_default_s: 30 * 86400, idle_max_s: 0, age_max_s: 0 };
      expect(limits).toEqual([expect.objectContaining({ holds: builtIn, asked: builtIn, ends: 0 })]);
      expect(await asRoot("kelso-gateway admin access-limits apply")).toContain("Nothing waits.");

      // init again as root: idempotent, and the state stays the gateway user's.
      expect(await asRoot("kelso-gateway init")).toContain(gid);
      await expectSecretsPrivate();
    });

    await step("serve and run as root, with the units stopped: each drops to its service's user", async () => {
      await host.root("systemctl stop kelso-broker kelso-gateway");
      // The root key (ADR-0046), with the gateway stopped: init -> rotate-root -> serve -> prune-root. The rotation
      // rewraps every workspace's stored keys; the gateway then serves on them.
      const rotated = await asRoot("kelso-gateway keys rotate-root");
      expect(rotated).toMatch(/^new root key version 2$/m);
      expect(rotated).toMatch(/^1 workspaces: [1-9]\d* keys rewrapped, 0 already current, 0 destroyed$/m);
      const gw = host.spawn(["bash", "-lc", "exec kelso-gateway serve"]);
      note("kelso-gateway serve");
      procs.push(gw);
      await gatewayAnswers(60_000);
      expect((await host.root("ps -o user= -C kelso-gateway")).trim()).toBe(GW_USER);
      const br = host.spawn(["bash", "-lc", "exec kelso-broker run"]);
      note("kelso-broker run");
      procs.push(br);
      await brokerConnected();
      expect((await host.root("ps -o user= -C kelso-broker")).trim()).toBe(BR_USER);
      await host.root("pkill -TERM -x kelso-broker; pkill -TERM -x kelso-gateway; sleep 2");
      // The old root version: kept while a dump within the retention may need it, retired with none kept. The units
      // start on the pruned keyring below.
      const kept = await asRoot("kelso-gateway keys prune-root --backup-retention 30d");
      expect(kept).toContain("root key version 1: kept: a backup taken before");
      expect(kept).toContain("nothing to retire");
      const pruned = await asRoot("kelso-gateway keys prune-root --backup-retention 0");
      expect(pruned).toMatch(/^root key version 2: current; kept$/m);
      expect(pruned).toContain("retired 1 root key versions");
      // An export with no broker running reads the state itself, and root still gets its own private file.
      await asRoot("kelso-broker receipts export --out /root/receipts-down.cbor");
      await expectStat("/root/receipts-down.cbor", "600", "root", "root");
      expect(Number((await host.root("stat -c %s /root/receipts-down.cbor")).trim())).toBeGreaterThan(0);
      await expectSecretsPrivate();
      await host.root("systemctl start kelso-gateway kelso-broker");
      await expectServicesUp();
    });

    await step("reboot: everything comes back", async () => {
      await page.context().browser()?.close();
      const r = await host.exec(["true"]);
      expect(r.code).toBe(0);
      const restart = await new Proc(["docker", "restart", "-t", "60", host.name]).result();
      expect(restart.code, restart.out).toBe(0);
      await expect.poll(async () => (await host.sh("systemctl is-system-running --wait")).out.trim(), { timeout: 180_000 }).toBe("running");
      expect((await host.root(`getent hosts ${originHost}`)).trim()).toContain(resolveBy === "hosts" ? "127.0.0.1" : hostIP);
      await expectServicesUp();
      await expectSecretsPrivate();
      // The CLI's session survived; a call is held for approval again (expectServicesUp waited for the broker: the
      // call's declared read goes through it before the hold).
      const call = await host.sh(`${cliEnv}kelso call github.issue.comment.create --account work-github --input ${shq(JSON.stringify({ owner: "acme", name: "api", number: 8, body: "after the reboot" }))}`);
      expect(call.out).toMatch(/apr_[a-z2-7]{26}/);
    });

    await step(`upgrade to ${next} (${firstViaUnit ? "interactive root shell" : "systemd-run, minimal PATH"})`, async () => {
      // What the operator added by hand, and what the installer must keep: the origin (the upgrade doesn't name it),
      // where the gateway listens and its certificate.
      const gwEnv = `${DIR}/etc/gateway/gateway.env`;
      const brEnv = `${DIR}/etc/broker/broker.env`;
      const gwAdded = "# set by hand\nKELSO_ADMIN_SESSION_MAX='4h'\n";
      const brAdded = "KELSO_BROKER_LOG_LEVEL=debug\n";
      await host.root(`printf '%s' ${shq(gwAdded)} >>${gwEnv}; printf '%s' ${shq(brAdded)} >>${brEnv}`);
      const listen = (await host.root(`grep '^KELSO_LISTEN=' ${gwEnv}`)).trim();
      const cert = (await host.root(`sha256sum ${DIR}/etc/gateway/tls_cert.pem`)).trim();
      const args = installArgs("next").replace(` --origin ${origin}`, "");
      expect(args).not.toContain("--origin");
      let out: string;
      if (firstViaUnit) {
        const p = interactiveInstall(args);
        procs.push(p);
        const r = await p.result();
        expect(r.code, r.out).toBe(0);
        out = r.out;
      } else {
        const u = new UnitInstall("/root/kelso-upgrade.log", args);
        procs.push(u.proc);
        const r = await u.result();
        expect(r.code, r.out).toBe(0);
        out = r.out;
        await expectStat("/root/kelso-upgrade.log", "600", "root", "root");
      }
      expectOriginChecked(out);
      expect(out).toMatch(new RegExp(`Upgraded to kelso ${next.replaceAll(".", "\\.")}(?:\\x1b\\[[0-9;]*m)*\\r?\\nGateway identity: ${gid}`));
      expect(out).toContain(`Keeping the installed origin ${origin}`);
      // scripts/e2e-install.sh left another platform's CLI out of the release directory.
      expect(out).toMatch(/the release has no kelso CLI for linux\/(amd64|arm64) at \S+; skipped/);
      expect((await host.root("kelso-gateway version")).trim()).toBe(next);
      const version = await asRoot("kelso-broker version");
      expect(version).toContain(`kelso-broker ${next}\n`);
      expect(version).toMatch(/^commit [0-9a-f]{40}$/m);
      expect(version).toMatch(/^protocol tunnel 1, watch \d+, file \d+$/m);
      const gw = await host.root(`cat ${gwEnv}`);
      expect(gw).toContain(`KELSO_ORIGIN='${origin}'\n`);
      expect(gw).toContain(`${listen}\n`);
      expect(gw.split(gwAdded).length - 1, gw).toBe(1);
      const br = await host.root(`cat ${brEnv}`);
      expect(br.split(brAdded).length - 1, br).toBe(1);
      expect((await host.root(`sha256sum ${DIR}/etc/gateway/tls_cert.pem`)).trim()).toBe(cert);
      await expectServicesUp();
      await expectSecretsPrivate();
    });

    await step(`the older build ${current} is refused`, async () => {
      const p = interactiveInstall(installArgs("current"));
      procs.push(p);
      const r = await p.result();
      expect(r.code, r.out).not.toBe(0);
      expect(r.out).toContain(`kelso ${next} is installed and this release is ${current}, which is older; refusing to downgrade`);
      expect((await host.root("kelso-gateway version")).trim()).toBe(next);
      expect((await host.root(`awk '$1 == "version" { print $2 }' ${DIR}/installed`)).trim()).toBe(next);
      await expectServicesUp();
    });

    await step("identity rotate as root: the broker and the CLI follow", async () => {
      const rotated = await asRoot("kelso-gateway identity rotate --yes");
      const newGid = rotated.match(/kelso-gw:[a-z2-7]+/g)?.find((g) => g !== gid);
      expect(newGid, rotated).toBeTruthy();
      await host.root("systemctl restart kelso-gateway");
      await expectServicesUp();
      await expectSecretsPrivate();
      const call = await host.sh(`${cliEnv}kelso call github.issue.comment.create --account work-github --input ${shq(JSON.stringify({ owner: "acme", name: "api", number: 9, body: "after the rotation" }))}`);
      expect(call.out).toMatch(/apr_[a-z2-7]{26}/);
    });

    expect(await journal(), "no credential in the services' logs").not.toContain("KELSOCANARY");
    expect(errors, "console errors and page errors in the admin").toEqual([]);
    expect(HOST_COMMANDS.filter((c) => !ran.has(c)), "host commands never run").toEqual([]);
  } catch (e) {
    // The admin as it was when the run failed (the test launches its own browser, so no automatic screenshot).
    for (const [i, c] of (browser?.contexts() ?? []).entries())
      for (const [j, p] of c.pages().entries()) await p.screenshot({ path: test.info().outputPath(`admin-${i}-${j}.png`), fullPage: true }).catch(() => undefined);
    throw e;
  } finally {
    for (const p of procs) p.kill();
    await browser?.close().catch(() => undefined);
  }
});
