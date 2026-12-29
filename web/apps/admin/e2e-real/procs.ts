// Child processes for the real-gateway suite: the kelso-broker and kelso binaries TestWebAdminAgainstRealGateway
// built, with their output collected so a step can wait for a line.
import { type ChildProcess, spawn } from "node:child_process";
import { mkdirSync } from "node:fs";
import { join } from "node:path";

export const env = (k: string): string => {
  const v = process.env[k];
  if (!v) throw new Error(`${k} is unset: run the suite with make e2e-real`);
  return v;
};

/** Proc is a running child with its combined output. */
export class Proc {
  out = "";
  exited: Promise<number>;
  private readonly child: ChildProcess;

  constructor(bin: string, args: string[], opts: { env?: Record<string, string>; stdin?: string } = {}) {
    this.child = spawn(join(env("KELSO_E2E_BIN"), bin), args, { env: { ...process.env, ...opts.env }, stdio: ["pipe", "pipe", "pipe"] });
    const add = (b: Buffer) => (this.out += b.toString("utf8"));
    this.child.stdout!.on("data", add);
    this.child.stderr!.on("data", add);
    this.exited = new Promise((r) => this.child.on("exit", (code) => r(code ?? -1)));
    // A child that exits before reading all its input closes the pipe, and the write fails with EPIPE: its exit code
    // and output already say what happened. Any other error on stdin is kept in the output.
    this.child.stdin!.on("error", (e: NodeJS.ErrnoException) => {
      if (e.code !== "EPIPE") this.out += `\n[stdin: ${e.message}]\n`;
    });
    this.child.stdin!.end(opts.stdin ?? "");
  }

  /** waitFor resolves with the first match of re in the output, or fails after ms. */
  async waitFor(re: RegExp, ms = 60_000): Promise<RegExpMatchArray> {
    const deadline = Date.now() + ms;
    for (;;) {
      const m = this.out.match(re);
      if (m) return m;
      if (Date.now() > deadline) throw new Error(`timed out waiting for ${re} in:\n${this.out}`);
      await new Promise((r) => setTimeout(r, 100));
    }
  }

  /** done waits for the process to exit and fails unless it exited 0. */
  async done(): Promise<string> {
    const code = await this.exited;
    if (code !== 0) throw new Error(`exited ${code}:\n${this.out}`);
    return this.out;
  }

  kill() {
    this.child.kill("SIGTERM");
  }
}

/** workDir returns a fresh private directory for one program's state. */
export function workDir(name: string): string {
  const d = join(env("KELSO_E2E_WORK"), name);
  mkdirSync(d, { recursive: true, mode: 0o700 });
  return d;
}
