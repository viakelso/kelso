import { expect, test } from "vitest";

import { Proc } from "../e2e-install/host";

test("an install command that never exits has a deadline", async () => {
  const p = new Proc([process.execPath, "-e", "setInterval(() => {}, 1000)"]);
  try {
    await expect(p.result(50)).rejects.toThrow("did not exit within 0.05 seconds");
  } finally {
    p.kill("SIGKILL");
    await p.exited;
  }
});

test("a signal exit ends an output wait before its deadline", async () => {
  const p = new Proc([process.execPath, "-e", "console.log('ready'); setInterval(() => {}, 1000)"]);
  try {
    await p.waitFor(/ready/);
    p.kill();
    await expect(p.waitFor(/never printed/, 2000)).rejects.toThrow("the process ended without printing");
  } finally {
    p.kill("SIGKILL");
    await p.exited;
  }
});

test("result includes the output still in the pipes when a command exits", async () => {
  const p = new Proc([process.execPath, "-e", "process.stdout.write('x'.repeat(262144)); process.stderr.write('last line')"]);
  const r = await p.result();
  expect(r.code).toBe(0);
  expect(r.stdout).toBe("x".repeat(262144));
  expect(r.out).toContain("last line");
});
