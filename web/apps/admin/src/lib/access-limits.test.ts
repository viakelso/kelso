import { describe, expect, it } from "vitest";

import { accessLimitsText, daysOf, helps, inEffect, often, reachedLine, secondsOf, shortForAWeekend } from "./access-limits";

const t = accessLimitsText.en;
const own = (name: string) => ({ holder: "agt_x", name, access: { unless_used: true, soon: true, until_ended: false } });

describe("a limit in days", () => {
  it("is nothing when the field is empty, and refuses what is less than a day or no number", () => {
    expect(secondsOf("", 0)).toBe(0);
    expect(secondsOf(" 10 ", 0)).toBe(864000);
    for (const wrong of ["0", "-1", "1.5", "ten", "99999"]) expect(secondsOf(wrong, 0)).toBeUndefined();
  });
  it("leaves a time that was set in hours as it is", () => {
    expect(daysOf(36 * 3600)).toBe("36 hours");
    expect(secondsOf("36 hours", 36 * 3600)).toBe(36 * 3600);
    expect(secondsOf("36 hours", 0)).toBeUndefined();
  });
  it("warns of a weekend only for a short time without use", () => {
    expect(shortForAWeekend({ idle: 86400, age: 0 })).toBe(true);
    expect(shortForAWeekend({ idle: 3 * 86400, age: 0 })).toBe(false);
    expect(shortForAWeekend({ idle: 0, age: 86400 })).toBe(false);
  });
});

describe("whom limits reach", () => {
  it("names the reader's own and counts the others' for each member", () => {
    const p = { loosens: false, own: [own("quarterly")], others: [{ user: "usr_b", count: 2 }, { user: "usr_c", count: 1 }], workspace_agents: 0 };
    expect(reachedLine(t, p, new Map([["usr_b", "Bob"]]))).toBe("quarterly (yours); Bob: 2 accesses; 1 access of 1 other member");
    expect(reachedLine(t, p, new Map())).toBe("quarterly (yours); 3 accesses of 2 other members");
    expect(reachedLine(t, { loosens: false, own: [], others: [], workspace_agents: 0 }, new Map())).toBeUndefined();
  });
  it("counts the agents of the workspace apart from the members", () => {
    const p = { loosens: false, own: [], others: [{ user: "usr_b", count: 1 }], workspace_agents: 2 };
    expect(reachedLine(t, p, new Map())).toBe("1 access of 1 other member; 2 agents of the workspace");
  });
  it("says how many it leaves out", () => {
    const line = reachedLine(t, { loosens: false, own: Array.from({ length: 10 }, (_, i) => own(`a${i}`)), others: [], workspace_agents: 0 }, new Map());
    expect(line).toContain("a7, 2 more");
    expect(line).not.toContain("a8");
  });
});

describe("what a change means for whoever uses an access", () => {
  const day = 86400;
  const none = { idle: 0, age: 0 };
  it("says that use helps only against the time without use", () => {
    expect(helps(t, none, { idle: day, age: 0 })).toBe("Using it keeps it.");
    expect(helps(t, { idle: 9 * day, age: 0 }, { idle: 9 * day, age: day })).toMatch(/^Using it doesn't help/);
    expect(helps(t, none, { idle: day, age: day })).toMatch(/^Using it keeps it where/);
    expect(helps(t, { idle: day, age: day }, none)).toBeUndefined();
  });
  it("doesn't promise the workspace's time to those that whoever runs kelso ends sooner", () => {
    expect(often(t, 10 * day, 30 * day)).toMatch(/^One use isn't enough.*every 10 days/);
    expect(often(t, 60 * day, 0)).toMatch(/every 60 days/);
    expect(often(t, 60 * day, 30 * day)).toMatch(/^Those that somebody keeps.*60 days\. The others end after 30 days/);
  });
  it("finds the limit that really holds", () => {
    const host = { idle_default_s: 30 * day, idle_max_s: 0, age_max_s: 365 * day };
    expect(inEffect({ workspace: { idle_max_s: 0, age_max_s: 0 }, operator: host })).toEqual({ unused: 30 * day, kept: 0, age: 365 * day });
    expect(inEffect({ workspace: { idle_max_s: 10 * day, age_max_s: 90 * day }, operator: host })).toEqual({ unused: 10 * day, kept: 10 * day, age: 90 * day });
    expect(inEffect({ workspace: { idle_max_s: 60 * day, age_max_s: 0 }, operator: { ...host, age_max_s: 0 } })).toEqual({ unused: 30 * day, kept: 60 * day, age: 0 });
  });
});
