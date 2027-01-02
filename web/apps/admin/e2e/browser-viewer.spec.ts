import { readFileSync } from "node:fs";

import { expect, test } from "./fixtures";

test("the opaque viewer decodes pictures, clears admission and sends phone or desktop input without API access", async ({ page, violations }, testInfo) => {
  void violations;
  await page.goto("/");
  await page.waitForLoadState("networkidle");
  const historyLength = await page.evaluate(() => history.length);
  await page.addInitScript(() => { history.replaceState = () => { throw new DOMException("opaque history", "SecurityError"); }; });
  const id = "brv_viewerviewerviewerviewervi";
  const secret = "KELSOCANARY_viewer_first_message_only";
  const messages: { secret?: string; ack?: string; input?: { key?: { keysym: number; down: boolean }; pointer?: { button?: number; down?: boolean } } }[] = [];
  const apiRequests: string[] = [];
  page.on("request", (r) => { if (new URL(r.url()).pathname.startsWith("/v1/")) apiRequests.push(r.url()); });
  await page.routeWebSocket(`**/v1/browser-viewers/${id}/socket`, (socket) => {
    socket.onMessage((raw) => {
      const message = JSON.parse(String(raw)) as (typeof messages)[number];
      messages.push(message);
      if (message.secret) {
        expect(message.secret).toBe(secret);
        socket.send(JSON.stringify({ control: true, ends_at: "2030-01-01T00:15:00Z" }));
        const jpeg = Buffer.from(readFileSync(new URL("./viewer-picture.txt", import.meta.url), "utf8"), "base64");
        const picture = Buffer.alloc(16 + jpeg.length);
        picture.writeUInt32BE(2, 0); picture.writeUInt32BE(2, 4); picture.writeBigUInt64BE(1n, 8);
        jpeg.copy(picture, 16);
        socket.send(picture);
      }
    });
  });
  const response = await page.goto(`/browser-view/${id}#${secret}`);
  expect(response?.headers()["content-security-policy"]).toContain("sandbox allow-scripts;");
  await expect(page.getByRole("status")).toHaveText("Live. You control this browser.");
  await expect(page).toHaveURL(new RegExp(`/browser-view/${id}#?$`));
  expect(await page.evaluate(() => window.origin)).toBe("null");
  expect(await page.evaluate(() => history.length)).toBe(historyLength + 1);
  expect(await page.evaluate(() => { try { sessionStorage.setItem("viewer", "no"); return false; } catch { return true; } })).toBe(true);
  await expect.poll(() => messages.some((m) => m.ack === "1")).toBe(true);
  const screen = page.locator("#screen");
  await expect(screen).toHaveAttribute("width", "2");
  if (testInfo.project.name === "phone") await screen.tap();
  else await screen.click();
  await expect.poll(() => messages.some((m) => m.input?.pointer?.button === 1 && m.input.pointer.down)).toBe(true);
  await page.getByRole("button", { name: "Address", exact: true }).click();
  await expect.poll(() => messages.some((m) => m.input?.key?.keysym === 108 && m.input.key.down)).toBe(true);
  await expect(page.getByLabel("Type into the browser")).toHaveAttribute("inputmode", "url");
  await page.getByRole("button", { name: "Keyboard", exact: true }).click();
  await page.getByLabel("Type into the browser").fill("k");
  await expect.poll(() => messages.some((m) => m.input?.key?.keysym === 107 && m.input.key.down)).toBe(true);
  await expect(page.getByLabel("Type into the browser")).toHaveValue("");
  expect(messages.filter((m) => m.secret)).toHaveLength(1);
  expect(apiRequests).toEqual([]);
});

type InputMessage = { input?: { wheel?: { dx?: number; dy?: number }; key?: { keysym: number; down: boolean }; pointer?: { x: number; y: number; button?: number; down?: boolean } }; ack?: string; secret?: string };

/** openControls opens a viewer with control. anyCharacter is what the gateway says of the worker; an older one says nothing. */
async function openControls(page: import("@playwright/test").Page, anyCharacter?: boolean) {
  const messages: InputMessage[] = [];
  const id = "brv_controlscontrolscontrolsco";
  const jpeg = Buffer.from(readFileSync(new URL("./viewer-picture.txt", import.meta.url), "utf8"), "base64");
  let counter = 0;
  let draw = () => {}, say: (message: unknown) => void = () => {};
  await page.routeWebSocket(`**/v1/browser-viewers/${id}/socket`, (socket) => {
    say = (message) => socket.send(JSON.stringify(message));
    draw = () => {
      const picture = Buffer.alloc(16 + jpeg.length);
      picture.writeUInt32BE(2, 0); picture.writeUInt32BE(2, 4); picture.writeBigUInt64BE(BigInt(++counter), 8);
      jpeg.copy(picture, 16); socket.send(picture);
    };
    socket.onMessage((raw) => {
      const message = JSON.parse(String(raw)) as InputMessage;
      messages.push(message);
      if (message.secret) { socket.send(JSON.stringify({ control: true, any_character: anyCharacter, ends_at: "2030-01-01T00:15:00Z" })); draw(); }
    });
  });
  await page.goto(`/browser-view/${id}#KELSOCANARY_controls`);
  await expect(page.getByRole("status")).toHaveText("Live. You control this browser.");
  await expect.poll(() => messages.some((m) => m.ack === "1")).toBe(true);
  return { messages, draw: () => draw(), say: (message: unknown) => say(message) };
}

test("Ctrl and Cmd paste type plain text on the picture and Keyboard, with an explicit length refusal", async ({ page, violations }) => {
  void violations;
  const { messages } = await openControls(page);
  const screen = page.locator("#screen");
  for (const modifier of ["Control", "Meta"]) {
    await screen.focus();
    const before = messages.length;
    await page.keyboard.down(modifier);
    const nativePasteAllowed = await screen.evaluate((canvas, key) => {
      const down = new KeyboardEvent("keydown", { key: "v", ctrlKey: key === "Control", metaKey: key === "Meta", bubbles: true, cancelable: true });
      canvas.dispatchEvent(down);
      const data = new DataTransfer();
      data.setData("text/plain", "pasted text"); data.setData("text/html", "<b>never type this markup</b>");
      canvas.dispatchEvent(new ClipboardEvent("paste", { clipboardData: data, bubbles: true, cancelable: true }));
      return !down.defaultPrevented;
    }, modifier);
    expect(nativePasteAllowed).toBe(true);
    await page.keyboard.up(modifier);
    await expect.poll(() => messages.slice(before).filter((m) => m.input?.key?.down && m.input.key.keysym < 256).map((m) => String.fromCodePoint(m.input!.key!.keysym)).join("")).toBe("pasted text");
    const keys = messages.slice(before).filter((m) => m.input?.key).map((m) => m.input!.key!);
    expect(keys.findIndex((k) => !k.down && (k.keysym === 65507 || k.keysym === 65515))).toBeLessThan(keys.findIndex((k) => k.down && k.keysym === 112));
  }
  await page.getByRole("button", { name: "Keyboard", exact: true }).click();
  await expect(page.getByText(/Keyboard to type or paste/)).toBeVisible();
  for (const modifier of ["Control", "Meta"]) {
    const before = messages.length;
    await page.keyboard.down(modifier);
    await page.getByLabel("Type into the browser").evaluate((element) => {
      const text = element as HTMLTextAreaElement;
      text.value = "k".repeat(200);
      text.dispatchEvent(new InputEvent("input", { inputType: "insertFromPaste", bubbles: true }));
    });
    await page.keyboard.up(modifier);
    await expect.poll(() => messages.slice(before).filter((m) => m.input?.key?.down && m.input.key.keysym === 107).length).toBe(200);
    await expect(page.getByLabel("Type into the browser")).toHaveValue("");
  }
  const limitBefore = messages.length;
  await screen.evaluate((canvas) => {
    const data = new DataTransfer(); data.setData("text/plain", "x".repeat(2001));
    canvas.dispatchEvent(new ClipboardEvent("paste", { clipboardData: data, bubbles: true, cancelable: true }));
  });
  await expect(page.getByRole("alert")).toHaveText("Nothing was typed. Paste at most 2,000 characters at a time.");
  expect(messages).toHaveLength(limitBefore);
});

test("pointer moves coalesce into drawn frames and the last position precedes a press", async ({ page, violations }) => {
  void violations;
  const { messages, draw } = await openControls(page);
  const screen = page.locator("#screen");
  const moves = () => messages.filter((m) => m.input?.pointer && !m.input.pointer.button);
  const started = Date.now();
  for (let frame = 0; frame < 10; frame++) {
    await screen.evaluate((canvas, phase) => {
      const box = canvas.getBoundingClientRect();
      for (let i = 0; i < 12; i++) canvas.dispatchEvent(new PointerEvent("pointermove", { clientX: box.left + box.width * (i === 11 ? phase % 2 ? .25 : .75 : .5), clientY: box.top + box.height * .25, bubbles: true, cancelable: true }));
    }, frame);
    // Deliberate pacing: 120 offered moves/s and ten drawn frames/s.
    await page.waitForTimeout(100);
    draw();
    await expect.poll(() => messages.some((m) => m.ack === String(frame + 2))).toBe(true);
    expect(moves().length).toBeLessThanOrEqual(frame + 1);
    expect(moves().at(-1)?.input?.pointer?.x).toBe(frame % 2 ? 0 : 1);
  }
  console.info(`viewer pointer moves: 120 offered, ${moves().length} sent in ${Date.now() - started} ms`);
  const box = await screen.boundingBox();
  expect(box).not.toBeNull();
  await screen.click({ position: { x: box!.width * .25, y: box!.height * .25 } });
  await expect.poll(() => messages.some((m) => m.input?.pointer?.button === 1 && m.input.pointer.down)).toBe(true);
  const press = messages.findIndex((m) => m.input?.pointer?.button === 1 && m.input.pointer.down);
  expect(messages[press - 1]?.input?.pointer).toMatchObject({ x: 0, y: 0, button: 0 });
  expect(moves().length).toBeLessThanOrEqual(11);
});


test("held pointer moves precede later keys, wheels and scroll-button input", async ({ page, violations }) => {
  void violations;
  const { messages } = await openControls(page);
  const screen = page.locator("#screen");
  for (const kind of ["key", "wheel", "up", "down"]) {
    await screen.focus();
    const before = messages.length;
    await screen.evaluate((canvas) => {
      const box = canvas.getBoundingClientRect();
      canvas.dispatchEvent(new PointerEvent("pointermove", { clientX: box.left + box.width * .75, clientY: box.top + box.height * .25, bubbles: true }));
    });
    if (kind === "key") await page.keyboard.press("a");
    else if (kind === "wheel") await screen.dispatchEvent("wheel", { deltaY: 120 });
    else await page.getByRole("button", { name: kind === "up" ? "Scroll up" : "Scroll down", exact: true }).click();
    await expect.poll(() => messages.slice(before).filter((m) => m.input).length).toBeGreaterThanOrEqual(2);
    const inputs = messages.slice(before).filter((m) => m.input).map((m) => m.input!);
    expect(inputs[0]?.pointer).toMatchObject({ x: 1, y: 0, button: 0 });
    if (kind === "key") expect(inputs[1]?.key).toMatchObject({ keysym: 97, down: true });
    else expect(inputs[1]?.wheel?.dy).toBe(kind === "up" ? -120 : 120);
  }
});

test("generated text sets Shift only around shifted ASCII", async ({ page, violations }) => {
  void violations;
  const { messages } = await openControls(page);
  await page.getByRole("button", { name: "Keyboard", exact: true }).click();
  const before = messages.length;
  await page.getByLabel("Type into the browser").fill("A!az");
  await expect.poll(() => messages.slice(before).filter((m) => m.input?.key).length).toBe(12);
  expect(written(messages.slice(before).flatMap((m) => m.input?.key ? [m.input.key] : []))).toEqual({ out: "A!az", held: [] });
});

const older = /The worker of this browser is an older one .* Run kelso browser setup on its machine to update it\.$/;

test("with an older worker, text with other letters is refused whole and the reason says what to do", async ({ page, violations }) => {
  void violations;
  const { messages } = await openControls(page);
  await page.getByRole("button", { name: "Keyboard", exact: true }).click();
  for (const sample of ["Ж", "ü", "😀", "prefixЖ"]) {
    const before = messages.length;
    await page.getByLabel("Type into the browser").evaluate((element, value) => {
      (element as HTMLTextAreaElement).value = value;
      element.dispatchEvent(new InputEvent("input", { inputType: "insertFromPaste", bubbles: true }));
    }, sample);
    await expect(page.getByRole("alert")).toHaveText(older);
    await expect(page.getByRole("alert")).toContainText(`Nothing was typed, because of: ${sample.replace("prefix", "")}.`);
    expect(messages.slice(before).some((m) => m.input?.key)).toBe(false);
  }
});

const texts = ["Grüße 5€ ok", "Привет, мир", "Zażółć gęślą jaźń", "Καλημέρα", "日本語テスト", "مرحبا", "a👍🏽b👩🏽‍💻c", "é\u200f\u00a0"];

test("any text goes as one key for each character, in order, from paste, Keyboard and the picture", async ({ page, violations }) => {
  void violations;
  const { messages } = await openControls(page, true);
  const screen = page.locator("#screen"), field = page.getByLabel("Type into the browser"), notice = page.getByRole("alert");
  await page.getByRole("button", { name: "Keyboard", exact: true }).click();
  const since = (n: number) => written(messages.slice(n).flatMap((m) => m.input?.key ? [m.input.key] : []));
  for (const text of texts) {
    let before = messages.length;
    await screen.evaluate((canvas, value) => {
      const data = new DataTransfer(); data.setData("text/plain", value);
      canvas.dispatchEvent(new ClipboardEvent("paste", { clipboardData: data, bubbles: true, cancelable: true }));
    }, text);
    await expect.poll(() => since(before), text).toEqual({ out: text, held: [] });
    before = messages.length;
    await field.pressSequentially(text);
    await expect.poll(() => since(before), text).toEqual({ out: text, held: [] });
    expect(written(await strokes(page, messages, Array.from(text).flatMap((key) => tapOf({ key, code: "" })))), text).toEqual({ out: text, held: [] });
    await field.focus();
  }
  await expect(notice).toBeEmpty();
});

test("a character that no worker can type is named and the rest of what was typed arrives", async ({ page, violations }) => {
  void violations;
  const { messages } = await openControls(page, true);
  const notice = page.getByRole("alert"), field = page.getByLabel("Type into the browser");
  await page.getByRole("button", { name: "Keyboard", exact: true }).click();
  let before = messages.length;
  const since = () => written(messages.slice(before).flatMap((m) => m.input?.key ? [m.input.key] : [])).out;
  await field.pressSequentially("ü＠я\u{207ae}");
  await expect.poll(since).toBe("üя");
  await expect(notice).toHaveText("Left out: ＠ \u{207ae}. Check the text in the picture. These characters can't be typed here.");
  before = messages.length;
  await page.locator("#screen").evaluate((canvas) => {
    const data = new DataTransfer(); data.setData("text/plain", "a\u0007b\ud83d");
    canvas.dispatchEvent(new ClipboardEvent("paste", { clipboardData: data, bubbles: true, cancelable: true }));
  });
  await expect(notice).toHaveText(/^Nothing was typed, because of: U\+0007 (U\+D83D|\ufffd)\. These/);
  expect(since()).toBe("");
});

test("the relatives of such a character in every plane are named and not sent", async ({ page, violations }) => {
  void violations;
  const { messages } = await openControls(page, true);
  const paste = (value: string) => page.locator("#screen").evaluate((canvas, v) => {
    const data = new DataTransfer(); data.setData("text/plain", v);
    canvas.dispatchEvent(new ClipboardEvent("paste", { clipboardData: data, bubbles: true, cancelable: true }));
  }, value);
  const keys = () => messages.filter((m) => m.input?.key?.down).length;
  const refused = Array.from({ length: 17 }, (_, plane) => [0x7ae, 0xfe50, 0xfe5a, 0xfe8c, 0xff20].map((low) => plane * 0x10000 + low)).flat();
  await paste(String.fromCodePoint(...refused));
  await expect(page.getByRole("alert")).toHaveText(/^Nothing was typed, because of: (\S+ ){84}\S+\. These/);
  expect(keys()).toBe(0);
  await paste("\u{1fe4f}\u{1fe8d}\u{107ad}\u{107af}\u{1ff21}");
  await expect.poll(keys).toBe(5);
});

test("a notice names spaces, marks and fillers by their number", async ({ page, violations }) => {
  void violations;
  await openControls(page);
  await page.locator("#screen").evaluate((canvas) => {
    const data = new DataTransfer(); data.setData("text/plain", "\u00a0\u2003\u0301\u3164\ufe0f\u2800\u{e0101}ü");
    canvas.dispatchEvent(new ClipboardEvent("paste", { clipboardData: data, bubbles: true, cancelable: true }));
  });
  await expect(page.getByRole("alert")).toContainText("because of: U+00A0 U+2003 U+0301 U+3164 U+FE0F U+2800 U+E0101 ü. ");
});

test("a key that writes two characters types both, a named one types nothing", async ({ page, violations }) => {
  void violations;
  const { messages } = await openControls(page, true);
  const list = ["لا", "q\u0303", "C'h", "CH", "F13", "Fn", "TV", "OS", "CapsLock", "AudioVolumeUp", "Unidentified"].flatMap((key) => tapOf({ key, code: "" }));
  expect(written(await strokes(page, messages, [...list, ...tapOf({ key: "لا", code: "", ctrlKey: true })]))).toEqual({ out: "لاq\u0303C'hCH", held: [] });
});

test("a letter that the hanging browser didn't get is named, and a dead key keeps the notice", async ({ page, violations }) => {
  void violations;
  const { say } = await openControls(page, true);
  const notice = page.getByRole("alert"), screen = page.locator("#screen");
  say({ left_out: "ü" }); say({ left_out: "я" });
  const told = "Left out: ü я. Check the text in the picture. The browser didn't answer, so these weren't typed. Try again when it does.";
  await expect(notice).toHaveText(told);
  for (const key of ["Dead", "Process"]) await screen.dispatchEvent("keydown", { key, code: "Equal" });
  await expect(notice).toHaveText(told);
  await screen.evaluate((canvas) => {
    const data = new DataTransfer(); data.setData("text/plain", "＠");
    canvas.dispatchEvent(new ClipboardEvent("paste", { clipboardData: data, bubbles: true, cancelable: true }));
  });
  await expect(notice).toHaveText(/^Nothing was typed/);
  await screen.dispatchEvent("keydown", { key: "Dead", code: "Equal" });
  await expect(notice).toHaveText(/^Nothing was typed/);
});

test("a composition arrives once, when it is finished, whichever event the browser sends last", async ({ page, violations }) => {
  void violations;
  const { messages } = await openControls(page, true);
  const field = page.getByLabel("Type into the browser");
  await page.getByRole("button", { name: "Keyboard", exact: true }).click();
  for (const inputLast of [false, true]) {
    const before = messages.length;
    await field.evaluate((element, last) => {
      const text = element as HTMLTextAreaElement;
      const input = (isComposing: boolean) => text.dispatchEvent(new InputEvent("input", { inputType: "insertCompositionText", isComposing, bubbles: true }));
      text.dispatchEvent(new CompositionEvent("compositionstart", { bubbles: true }));
      for (const step of ["に", "にほ", "日本"]) { text.value = step; input(true); }
      text.dispatchEvent(new CompositionEvent("compositionend", { data: "日本", bubbles: true }));
      if (last) input(false);
    }, inputLast);
    await field.press("a");
    await expect.poll(() => written(messages.slice(before).flatMap((m) => m.input?.key ? [m.input.key] : [])).out).toBe("日本a");
    await expect(field).toHaveValue("");
  }
  await page.locator("#screen").focus();
  await page.locator("#screen").dispatchEvent("keydown", { key: "Dead", code: "Equal" });
  await expect(page.getByRole("alert")).toHaveText("If a letter made with several keys is missing, type it in Keyboard.");
});

test("Windows and lone carriage returns become Enter, and holding a key inside the picture does not release it", async ({ page, violations }) => {
  void violations;
  const { messages } = await openControls(page);
  await page.getByRole("button", { name: "Keyboard", exact: true }).click();
  const before = messages.length;
  await page.locator("#screen").evaluate((canvas) => {
    const data = new DataTransfer(); data.setData("text/plain", "a\r\nb\rc");
    canvas.dispatchEvent(new ClipboardEvent("paste", { clipboardData: data, bubbles: true, cancelable: true }));
  });
  await expect.poll(() => messages.slice(before).filter((m) => m.input?.key?.down && m.input.key.keysym === 65293).length).toBe(2);
  await expect(page.getByRole("alert")).toBeEmpty();
  const screen = page.locator("#screen");
  await screen.focus();
  const held = messages.length;
  await page.keyboard.down("a");
  await screen.hover();
  await page.waitForTimeout(250);
  expect(messages.slice(held).some((m) => m.input?.key?.keysym === 97 && !m.input.key.down)).toBe(false);
  await page.keyboard.up("a");
  await expect.poll(() => messages.slice(held).some((m) => m.input?.key?.keysym === 97 && !m.input.key.down)).toBe(true);
});

type Stroke = { key: string; code: string; shiftKey?: boolean; ctrlKey?: boolean; altKey?: boolean; metaKey?: boolean; modifierAltGraph?: boolean; modifierCapsLock?: boolean; repeat?: boolean; up?: boolean };

/** strokes sends key events as a keyboard with its own layout gives them, and returns what reached the worker. */
async function strokes(page: import("@playwright/test").Page, messages: InputMessage[], list: Stroke[]) {
  const before = messages.length;
  const screen = page.locator("#screen");
  await screen.focus();
  await screen.evaluate((canvas, all) => {
    for (const { up, ...init } of all) canvas.dispatchEvent(new KeyboardEvent(up ? "keyup" : "keydown", { ...init, bubbles: true, cancelable: true }));
  }, list);
  // A wheel marks the end: every key before it has arrived by then.
  await screen.dispatchEvent("wheel", { deltaY: 7 });
  await expect.poll(() => messages.slice(before).some((m) => m.input?.wheel?.dy === 7)).toBe(true);
  return messages.slice(before).flatMap((m) => m.input?.key ? [m.input.key] : []);
}

/** written reads keys as the worker's US keyboard does: a character counts with the Shift it needs and no other modifier. */
function written(keys: { keysym: number; down: boolean }[]) {
  const held = new Set<number>();
  let out = "";
  const character = (n: number) => String.fromCodePoint(n > 0x1000000 ? n - 0x1000000 : n);
  for (const k of keys) {
    if (k.down && (k.keysym < 65000 || k.keysym > 0x1000000) && ![65507, 65513, 65515].some((n) => held.has(n)))
      out += held.has(65505) === /[A-Z~!@#$%^&*()_+{}|:"<>?]/.test(character(k.keysym)) ? character(k.keysym) : "□";
    if (k.down) held.add(k.keysym); else held.delete(k.keysym);
  }
  return { out, held: [...held] };
}

const tapOf = (s: Stroke): Stroke[] => [s, { ...s, up: true }];
const shift = { key: "Shift", code: "ShiftLeft" };

test("own keys write the character that the person's keyboard names, whatever its Shift", async ({ page, violations }) => {
  void violations;
  const { messages } = await openControls(page);
  for (const [name, want, list] of [
    ["Caps Lock", "AB", [...tapOf({ key: "A", code: "KeyA", modifierCapsLock: true }), ...tapOf({ key: "B", code: "KeyB", modifierCapsLock: true })]],
    ["Caps Lock and Shift", "a", [{ ...shift, shiftKey: true }, ...tapOf({ key: "a", code: "KeyA", shiftKey: true, modifierCapsLock: true }), { ...shift, up: true }]],
    ["German Shift+7, Shift+comma and a plain star", "/;*", [{ ...shift, shiftKey: true }, ...tapOf({ key: "/", code: "Digit7", shiftKey: true }), ...tapOf({ key: ";", code: "Comma", shiftKey: true }), { ...shift, up: true }, ...tapOf({ key: "*", code: "BracketRight" })]],
    ["AltGr as Windows reports it", "@", [{ key: "Control", code: "ControlLeft", ctrlKey: true }, { key: "AltGraph", code: "AltRight", ctrlKey: true, altKey: true, modifierAltGraph: true }, ...tapOf({ key: "@", code: "KeyQ", ctrlKey: true, altKey: true, modifierAltGraph: true }), { key: "Control", code: "ControlLeft", up: true }, { key: "AltGraph", code: "AltRight", up: true }]],
    ["a key that repeats", "aaa", [{ key: "a", code: "KeyA" }, { key: "a", code: "KeyA" }, ...tapOf({ key: "a", code: "KeyA" })]],
    ["the next key before the first is let go, also on the same US key", "8*A", [{ key: "8", code: "Digit8" }, { key: "*", code: "BracketRight" }, { key: "8", code: "Digit8", up: true }, { key: "A", code: "KeyA", modifierCapsLock: true }, { key: "*", code: "BracketRight", up: true }, { key: "A", code: "KeyA", up: true }]],
    ["a dead key before its letter", "", [...tapOf({ key: "Dead", code: "Equal" })]],
  ] as [string, string, Stroke[]][]) expect(written(await strokes(page, messages, list)), name).toEqual({ out: want, held: [] });
});

test("shortcuts, named keys and a Shift that stays held keep their key-down and key-up", async ({ page, violations }) => {
  void violations;
  await page.addInitScript(() => Object.defineProperty(navigator, "platform", { get: () => "Win32" }));
  const { messages } = await openControls(page);
  const row = (keys: { keysym: number; down: boolean }[]) => keys.map((k) => `${k.down ? "+" : "-"}${k.keysym}`).join(" ");
  const ctrl = { key: "Control", code: "ControlLeft" };
  for (const [name, want, list] of [
    ["Ctrl+A", "+65507 +97 -97 -65507", [{ ...ctrl, ctrlKey: true }, ...tapOf({ key: "a", code: "KeyA", ctrlKey: true }), { ...ctrl, up: true }]],
    ["Ctrl let go before the letter", "+65507 +97 -65507 -97", [{ ...ctrl, ctrlKey: true }, { key: "a", code: "KeyA", ctrlKey: true }, { ...ctrl, up: true }, { key: "a", code: "KeyA", up: true }]],
    ["Ctrl+Shift+T, Shift let go first", "+65507 +65505 +84 -65505 -84 -65507", [{ ...ctrl, ctrlKey: true }, { ...shift, ctrlKey: true, shiftKey: true }, { key: "T", code: "KeyT", ctrlKey: true, shiftKey: true }, { ...shift, ctrlKey: true, up: true }, { key: "t", code: "KeyT", ctrlKey: true, up: true }, { ...ctrl, up: true }]],
    ["Alt+D", "+65513 +100 -100 -65513", [{ key: "Alt", code: "AltLeft", altKey: true }, ...tapOf({ key: "d", code: "KeyD", altKey: true }), { key: "Alt", code: "AltLeft", up: true }]],
    ["Meta+L", "+65515 +108 -108 -65515", [{ key: "Meta", code: "MetaLeft", metaKey: true }, ...tapOf({ key: "l", code: "KeyL", metaKey: true }), { key: "Meta", code: "MetaLeft", up: true }]],
    ["Enter, Tab and an arrow", "+65293 -65293 +65289 -65289 +65361 -65361", [...tapOf({ key: "Enter", code: "Enter" }), ...tapOf({ key: "Tab", code: "Tab" }), ...tapOf({ key: "ArrowLeft", code: "ArrowLeft" })]],
    ["a selection with the Shift of a capital", "+65505 -65505 +65505 +65 -65 +65361 -65361 -65505", [{ ...shift, shiftKey: true }, ...tapOf({ key: "A", code: "KeyA", shiftKey: true }), ...tapOf({ key: "ArrowLeft", code: "ArrowLeft", shiftKey: true }), { ...shift, up: true }]],
  ] as [string, string, Stroke[]][]) expect(row(await strokes(page, messages, list)), name).toBe(want);
  await expect(page.getByRole("alert")).toBeEmpty();
});

test("a Shift that only a character needed is gone before the next key, also when that comes before the key-up", async ({ page, violations }) => {
  void violations;
  await page.addInitScript(() => Object.defineProperty(navigator, "platform", { get: () => "Win32" }));
  const { messages } = await openControls(page);
  const star = { key: "*", code: "BracketRight" }, bang = { key: "!", code: "Digit8" }, caps = { key: "A", code: "KeyA", modifierCapsLock: true };
  const ctrl = { key: "Control", code: "ControlLeft" };
  const rolled = (first: Stroke, then: Stroke[]): Stroke[] => [first, ...then, { ...first, up: true }];
  /** with reads which modifiers are down when each other key goes down. */
  const withOf = (keys: { keysym: number; down: boolean }[]) => {
    const held = new Set<number>();
    return keys.flatMap((k) => {
      if (!k.down) { held.delete(k.keysym); return []; }
      if ([65505, 65507, 65513, 65515].includes(k.keysym)) { held.add(k.keysym); return []; }
      return [[...held, k.keysym].join("+")];
    });
  };
  for (const [name, want, list] of [
    ["* then Enter", ["65505+42", "65293"], rolled(star, tapOf({ key: "Enter", code: "Enter" }))],
    ["! then Backspace", ["65505+33", "65288"], rolled(bang, tapOf({ key: "Backspace", code: "Backspace" }))],
    ["Caps A then ArrowLeft", ["65505+65", "65361"], rolled(caps, tapOf({ key: "ArrowLeft", code: "ArrowLeft", modifierCapsLock: true }))],
    ["Caps A then Tab", ["65505+65", "65289"], rolled(caps, tapOf({ key: "Tab", code: "Tab", modifierCapsLock: true }))],
    ["Caps A then Ctrl+C", ["65505+65", "65507+99"], rolled(caps, [{ ...ctrl, ctrlKey: true }, ...tapOf({ key: "c", code: "KeyC", ctrlKey: true }), { ...ctrl, up: true }])],
    ["a held Shift still selects", ["65505+65", "65505+65361"], [{ ...shift, shiftKey: true }, { key: "A", code: "KeyA", shiftKey: true }, ...tapOf({ key: "ArrowLeft", code: "ArrowLeft", shiftKey: true }), { key: "A", code: "KeyA", shiftKey: true, up: true }, { ...shift, up: true }]],
  ] as [string, string[], Stroke[]][]) {
    const keys = await strokes(page, messages, list);
    expect(withOf(keys), name).toEqual(want);
    expect(written(keys).held, name).toEqual([]);
  }
});

test("a click is no Shift+click because of a character still down", async ({ page, violations }) => {
  void violations;
  const { messages } = await openControls(page);
  const before = messages.length;
  const screen = page.locator("#screen");
  await screen.focus();
  await screen.dispatchEvent("keydown", { key: "*", code: "BracketRight" });
  await screen.click();
  const after = () => messages.slice(before);
  await expect.poll(() => after().some((m) => m.input?.pointer?.down)).toBe(true);
  const shiftUp = after().findIndex((m) => m.input?.key?.keysym === 65505 && !m.input.key.down);
  expect(shiftUp).toBeGreaterThan(-1);
  expect(shiftUp).toBeLessThan(after().findIndex((m) => m.input?.pointer?.down));
});

test("a key-up that never comes and a Ctrl held before the picture had the focus leave nothing behind", async ({ page, violations }) => {
  void violations;
  await page.addInitScript(() => Object.defineProperty(navigator, "platform", { get: () => "MacIntel" }));
  const { messages } = await openControls(page);
  const row = (keys: { keysym: number; down: boolean }[]) => keys.map((k) => `${k.down ? "+" : "-"}${k.keysym}`).join(" ");
  const meta = { key: "Meta", code: "MetaLeft" }, ctrl = { key: "Control", code: "ControlRight" };
  const z = { key: "z", code: "KeyZ", metaKey: true }, c = { key: "c", code: "KeyC", ctrlKey: true };
  for (const [name, want, list] of [
    ["Cmd+Z twice, as a Mac reports it", "+65515 +122 -122 +122 -122 -65515", [{ ...meta, metaKey: true }, z, z, { ...meta, up: true }]],
    ["Ctrl was down before", "+65507 +99 -99 -65507", [...tapOf(c), { ...ctrl, up: true }]],
    ["Ctrl was down before and repeats", "+65507 +99 -99 +65507 -65507", [...tapOf(c), { ...ctrl, ctrlKey: true, repeat: true }, { ...ctrl, up: true }]],
  ] as [string, string, Stroke[]][]) expect(row(await strokes(page, messages, list)), name).toBe(want);
});

for (const [name, modifier] of [
  ["Ctrl held outside the picture", "ctrlKey"],
  ["Shift held outside the picture", "shiftKey"],
  ["a trackpad's pinch", "ctrlKey"],
] as const) {
  test(`a wheel presses nothing that no key-up would let go: ${name}`, async ({ page, violations }) => {
    void violations;
    const { messages } = await openControls(page);
    const before = messages.length;
    const screen = page.locator("#screen");
    // A pinch also comes while the picture has the focus; the others come before it.
    if (name.includes("pinch")) await screen.focus();
    await screen.dispatchEvent("wheel", { deltaY: 9, [modifier]: true });
    await screen.click();
    const after = () => messages.slice(before).flatMap((m) => m.input ? [m.input] : []);
    await expect.poll(() => after().some((i) => i.pointer?.button === 1 && !i.pointer.down)).toBe(true);
    expect(after().some((i) => i.wheel?.dy === 9)).toBe(true);
    expect(after().filter((i) => i.key)).toEqual([]);
  });
}

test("a modifier that the picture saw go down counts for a wheel, also after a character", async ({ page, violations }) => {
  void violations;
  const { messages } = await openControls(page);
  const before = messages.length;
  const screen = page.locator("#screen");
  await screen.focus();
  await screen.dispatchEvent("keydown", { ...shift, shiftKey: true });
  for (const type of ["keydown", "keyup"]) await screen.dispatchEvent(type, { key: "a", code: "KeyA", shiftKey: true, modifierCapsLock: true });
  await screen.dispatchEvent("wheel", { deltaY: 9, shiftKey: true });
  await screen.dispatchEvent("keyup", shift);
  await expect.poll(() => messages.slice(before).filter((m) => m.input?.key?.keysym === 65505 && !m.input.key.down).length).toBe(2);
  const held = new Set<number>();
  let during: number[] = [];
  for (const { input } of messages.slice(before)) {
    if (input?.key?.down) held.add(input.key.keysym);
    else if (input?.key) held.delete(input.key.keysym);
    if (input?.wheel) during = [...held];
  }
  expect(during).toEqual([65505]);
  expect([...held]).toEqual([]);
});

test("Enter while AltGr is still down is a plain Enter and leaves nothing pressed", async ({ page, violations }) => {
  void violations;
  await page.addInitScript(() => Object.defineProperty(navigator, "platform", { get: () => "Win32" }));
  const { messages } = await openControls(page);
  const graph = { ctrlKey: true, altKey: true, modifierAltGraph: true };
  const keys = await strokes(page, messages, [
    { key: "Control", code: "ControlLeft", ctrlKey: true }, { key: "AltGraph", code: "AltRight", ...graph },
    ...tapOf({ key: "@", code: "KeyQ", ...graph }), ...tapOf({ key: "Enter", code: "Enter", ...graph }),
    { key: "Control", code: "ControlLeft", up: true }, { key: "AltGraph", code: "AltRight", up: true },
  ]);
  const held = new Set<number>();
  let during: number[] | undefined;
  for (const k of keys) {
    if (k.down) held.add(k.keysym); else held.delete(k.keysym);
    if (k.down && k.keysym === 65293) during = [...held];
  }
  expect(during).toEqual([65293]);
  expect([...held]).toEqual([]);
});

test("a Mac's Option writes characters, elsewhere Alt is a shortcut", async ({ page, violations }) => {
  void violations;
  const list = [{ key: "Alt", code: "AltLeft", altKey: true }, ...tapOf({ key: "@", code: "KeyL", altKey: true }), { key: "Alt", code: "AltLeft", up: true }];
  for (const [platform, out] of [["MacIntel", "@"], ["Linux x86_64", ""]] as const) {
    await page.addInitScript((p) => Object.defineProperty(navigator, "platform", { configurable: true, get: () => p }), platform);
    const { messages } = await openControls(page);
    expect(written(await strokes(page, messages, list)), platform).toEqual({ out, held: [] });
    await page.goto("about:blank");
    await page.unrouteAll();
  }
});

test("a hundred letters that were left out are named, the rest is only told of", async ({ page, violations }) => {
  void violations;
  const { say } = await openControls(page, true);
  const notice = page.getByRole("alert"), letters = Array.from({ length: 130 }, (_, i) => String.fromCodePoint(0x4e00 + i));
  for (const c of letters) say({ left_out: c });
  await expect(notice).toHaveText(new RegExp(`^Left out: ${letters.slice(0, 100).join(" ")} and more\\. Check`));
  await page.getByRole("button", { name: "Keyboard", exact: true }).click();
  await expect(notice).toBeEmpty();
  say({ left_out: "ü" });
  await expect(notice).toHaveText(/^Left out: ü\. Check/);
});

test("letters without a US key are left out and named on the picture of an older worker", async ({ page, violations }) => {
  void violations;
  const { messages } = await openControls(page);
  const keys = await strokes(page, messages, [...tapOf({ key: "ü", code: "BracketLeft" }), ...tapOf({ key: "Ä", code: "Quote", modifierCapsLock: true }), ...tapOf({ key: "a", code: "KeyA" })]);
  expect(written(keys)).toEqual({ out: "a", held: [] });
  await expect(page.getByRole("alert")).toHaveText(/^Left out: ü Ä\. Check the text in the picture\./);
  await expect(page.getByRole("alert")).toHaveText(older);
});

test("a word typed into Keyboard names what was left out until the person goes on with something else", async ({ page, violations }) => {
  void violations;
  const { messages } = await openControls(page);
  await page.getByRole("button", { name: "Keyboard", exact: true }).click();
  const before = messages.length;
  const notice = page.getByRole("alert");
  for (const c of "Grüße 5€ ok") await page.getByLabel("Type into the browser").pressSequentially(c);
  await expect.poll(() => written(messages.slice(before).flatMap((m) => m.input?.key ? [m.input.key] : [])).out).toBe("Gre 5 ok");
  await expect(notice).toHaveText(/^Left out: ü ß €\. Check the text in the picture\./);
  await page.getByLabel("Type into the browser").press("Enter");
  await expect.poll(() => messages.slice(before).some((m) => m.input?.key?.keysym === 65293)).toBe(true);
  await expect(notice).toHaveText(/^Left out: ü ß €\./);
  await page.getByLabel("Type into the browser").evaluate((element) => {
    const text = element as HTMLTextAreaElement;
    text.value = "Grüße\u202e";
    text.dispatchEvent(new InputEvent("input", { inputType: "insertFromPaste", bubbles: true }));
  });
  await expect(notice).toHaveText(/^Nothing was typed, because of: ü ß U\+202E\./);
  await page.getByRole("button", { name: "Keyboard", exact: true }).click();
  await expect(notice).toBeEmpty();
});
