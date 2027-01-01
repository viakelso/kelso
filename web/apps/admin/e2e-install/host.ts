// The installed host: a container running systemd (scripts/e2e-install.sh starts it), driven with `docker exec` the
// way an operator drives a server over ssh, as root.
import { type ChildProcess, spawn } from "node:child_process";

export const env = (k: string): string => {
  const v = process.env[k];
  if (!v) throw new Error(`${k} is unset: run the suite with make e2e-install (scripts/e2e-install.sh sets it up)`);
  return v;
};

export interface Result {
  code: number;
  out: string; // standard output and error, as a terminal shows them
  stdout: string;
}

/** Proc is a running child with its combined output; write sends a line to its standard input. */
export class Proc {
  out = "";
  stdout = "";
  exited: Promise<number>;
  private readonly child: ChildProcess;
  private readonly program: string;
  private closed = false;

  constructor(argv: string[], opts: { stdin?: string; keepStdin?: boolean; env?: Record<string, string> } = {}) {
    this.program = argv[0]!;
    this.child = spawn(argv[0]!, argv.slice(1), { stdio: ["pipe", "pipe", "pipe"], env: opts.env ? { ...process.env, ...opts.env } : process.env });
    // A terminal ends lines with \r\n; the output is kept with \n alone.
    const add = (b: Buffer) => (this.out += b.toString("utf8").replaceAll("\r", ""));
    this.child.stdout!.on("data", (b: Buffer) => {
      add(b);
      this.stdout += b.toString("utf8");
    });
    this.child.stderr!.on("data", add);
    this.exited = new Promise((resolve) => {
      this.child.on("error", (e) => { this.out += `\n${e.message}\n`; });
      this.child.on("close", (code) => {
        this.closed = true;
        resolve(code ?? -1);
      });
    });
    // A child that exits before reading all its input closes the pipe, and the write fails with EPIPE: its exit code
    // and output already say what happened. Any other error on stdin is kept in the output.
    this.child.stdin!.on("error", (e: NodeJS.ErrnoException) => {
      if (e.code !== "EPIPE") this.out += `\n[stdin: ${e.message}]\n`;
    });
    if (opts.stdin !== undefined) this.child.stdin!.write(opts.stdin);
    if (!opts.keepStdin) this.child.stdin!.end();
  }

  write(s: string) {
    this.child.stdin!.write(s);
  }

  /** waitFor resolves with the first match of re in the output, or fails after ms (or when the process exits). */
  async waitFor(re: RegExp, ms = 120_000): Promise<RegExpMatchArray> {
    return waitFor(() => this.out, re, ms, () => this.closed);
  }

  /** result bounds a command's wait, including a Docker command whose service stopped answering. */
  async result(ms = 120_000): Promise<Result> {
    let timer: ReturnType<typeof setTimeout> | undefined;
    try {
      const code = await Promise.race([
        this.exited,
        new Promise<never>((_, reject) => {
          timer = setTimeout(() => {
            this.kill("SIGKILL");
            reject(new Error(`${this.program} did not exit within ${ms / 1000} seconds`));
          }, ms);
        }),
      ]);
      return { code, out: this.out, stdout: this.stdout };
    } finally {
      clearTimeout(timer);
    }
  }

  kill(signal: NodeJS.Signals = "SIGTERM") {
    this.child.kill(signal);
  }
}

/** waitFor polls text() until re matches; gone() ends the wait early (the output can't change any more). */
export async function waitFor(text: () => string | Promise<string>, re: RegExp, ms: number, gone: () => boolean = () => false): Promise<RegExpMatchArray> {
  const deadline = Date.now() + ms;
  for (;;) {
    const t = await text();
    const m = t.match(re);
    if (m) return m;
    if (gone()) throw new Error(`the process ended without printing ${re}:\n${t}`);
    if (Date.now() > deadline) throw new Error(`timed out waiting for ${re} in:\n${t}`);
    await new Promise((r) => setTimeout(r, 500));
  }
}

/** docker runs the docker CLI and collects its output. */
export async function docker(args: string[], stdin?: string): Promise<Result> {
  return new Proc(["docker", ...args], { stdin: stdin ?? "" }).result();
}

export interface Stat {
  mode: string;
  owner: string;
  group: string;
  type: string;
}

export class Host {
  constructor(readonly name: string) {}

  /** exec runs argv in the container as root, with stdin. */
  exec(argv: string[], stdin?: string): Promise<Result> {
    return docker(["exec", "-i", this.name, ...argv], stdin);
  }

  /**
   * sh runs cmd, verbatim, in a root login shell (what `sudo -i` or a root ssh session gives: root's profile and
   * PATH), and returns its exit code and combined output.
   */
  sh(cmd: string, stdin?: string): Promise<Result> {
    return this.exec(["bash", "-lc", cmd], stdin);
  }

  /** root is sh that fails unless cmd exits 0, and returns the output (standard output alone with stdoutOnly). */
  async root(cmd: string, stdin?: string, stdoutOnly = false): Promise<string> {
    const r = await this.sh(cmd, stdin);
    if (r.code !== 0) throw new Error(`as root: ${cmd}\nexited ${r.code}:\n${r.out}`);
    return stdoutOnly ? r.stdout : r.out;
  }

  /** json runs cmd as root and parses its standard output. */
  async json<T = Record<string, unknown>>(cmd: string): Promise<T> {
    return JSON.parse(await this.root(cmd, undefined, true)) as T;
  }

  /**
   * interactive runs cmd in an interactive root login shell on a terminal (script(1) gives it a pty, as an ssh
   * session would), so the installer's prompts read /dev/tty; write answers with Proc.write.
   */
  interactive(cmd: string): Proc {
    return new Proc(["docker", "exec", "-i", this.name, "script", "-qfec", `bash -lic ${shq(cmd)}`, "/dev/null"], { keepStdin: true });
  }

  /** spawn runs argv in the container in the background. */
  spawn(argv: string[]): Proc {
    return new Proc(["docker", "exec", "-i", this.name, ...argv]);
  }

  async stat(path: string): Promise<Stat> {
    const out = (await this.root(`stat -c '%a %U %G %F' ${shq(path)}`)).trim();
    const [mode, owner, group, ...type] = out.split(" ");
    return { mode: mode!, owner: owner!, group: group!, type: type.join(" ") };
  }

  async exists(path: string): Promise<boolean> {
    return (await this.sh(`test -e ${shq(path)}`)).code === 0;
  }
}

/** shq quotes s for a POSIX shell. */
export const shq = (s: string) => `'${s.replaceAll("'", `'\\''`)}'`;
