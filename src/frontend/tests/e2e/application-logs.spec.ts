import { once } from "node:events";
import { createServer, type ServerResponse } from "node:http";
import type { AddressInfo } from "node:net";
import { expect, test, type Page } from "@playwright/test";

import { openMobileNavigation } from "./fixtures/navigation";

const frame = (event: string, data: unknown) =>
  `event: ${event}\ndata: ${JSON.stringify(data)}\n\n`;
async function backend() {
  let enabled = false;
  let session = "";
  let generation = 0;
  let records: { bytes: Buffer; level: number }[] = [];
  let online = true;
  let streams = 0;
  let writes = 0;
  let dropped = "0";
  const peers = new Set<ServerResponse>();
  const capture = () => ({ enabled, session, through: String(records.length), dropped });
  const frames = (id: number, row: { bytes: Buffer; level: number }) => {
    const result: string[] = [];
    for (let offset = 0; offset < row.bytes.length; offset += 12288) {
      const bytes = row.bytes.subarray(offset, offset + 12288);
      result.push(
        frame("log", {
          session,
          id: String(id),
          offset,
          length: row.bytes.length,
          level: row.level,
          end: offset + bytes.length === row.bytes.length,
          data: bytes.toString("base64"),
        }),
      );
    }
    return result;
  };
  const set = (next: boolean) => {
    if (next === enabled) return;
    enabled = next;
    records = [];
    if (next) session = (++generation).toString(16).padStart(32, "0");
    for (const peer of peers) {
      peer.write(frame("capture", capture()));
      peer.write(frame("ready", { session, through: "0" }));
    }
  };
  const emit = (text: string, level = 2) => {
    if (!enabled) return;
    const tag = ["TRC", "DBG", "INF", "WRN", "ERR", "FTL", "PNC", "???"][level];
    const row = { bytes: Buffer.from(`2026-11-11T00:00:00Z ${tag} ${text}\n`), level };
    records.push(row);
    for (const peer of peers) for (const text of frames(records.length, row)) peer.write(text);
  };
  const server = createServer(async (req, res) => {
    res.setHeader("Access-Control-Allow-Origin", "*");
    res.setHeader("Access-Control-Allow-Headers", "Authorization, Content-Type");
    res.setHeader("Access-Control-Allow-Methods", "GET,PUT,OPTIONS");
    if (req.method === "OPTIONS") {
      res.writeHead(204).end();
      return;
    }
    if (!online) {
      res.writeHead(503).end();
      return;
    }
    if (req.method === "PUT") {
      let body = "";
      for await (const chunk of req) body += chunk;
      writes++;
      set(JSON.parse(body).enabled);
      res.writeHead(200, { "Content-Type": "application/json" }).end(JSON.stringify(capture()));
      return;
    }
    const url = new URL(req.url!, "http://localhost");
    if (!url.pathname.endsWith("/stream")) {
      res.writeHead(404).end();
      return;
    }
    streams++;
    peers.add(res);
    res.on("close", () => peers.delete(res));
    res.writeHead(200, { "Content-Type": "text/event-stream", "Cache-Control": "no-store" });
    try {
      const write = async (text: string) => {
        if (!res.write(text)) await once(res, "drain");
      };
      const after =
        url.searchParams.get("session") === session ? Number(url.searchParams.get("after")) : 0;
      await write(frame("capture", capture()));
      const through = records.length;
      for (let i = after; i < through; i++)
        for (const text of frames(i + 1, records[i])) await write(text);
      await write(frame("ready", { session, through: String(through) }));
    } catch {
      res.destroy();
    }
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  return {
    url: `http://127.0.0.1:${(server.address() as AddressInfo).port}`,
    set,
    emit,
    get streams() {
      return streams;
    },
    get writes() {
      return writes;
    },
    get enabled() {
      return enabled;
    },
    drop(count: string) {
      dropped = count;
      for (const peer of peers) peer.write(frame("capture", capture()));
    },
    disconnect() {
      online = false;
      for (const peer of peers) peer.destroy();
    },
    recover() {
      online = true;
    },
    async close() {
      for (const peer of peers) peer.destroy();
      server.closeAllConnections();
      await new Promise<void>((resolve) => server.close(() => resolve()));
    },
  };
}
async function setup(page: Page, url: string) {
  await page.route("**/api/v1/**", async (route) => {
    const request = new URL(route.request().url());
    const path = request.pathname.slice("/api/v1".length);
    if (path.startsWith("/logs/")) {
      await route.continue({ url: `${url}${path}${request.search}` });
      return;
    }
    const fixtures: Record<string, unknown> = {
      "/auth": { enabled: false },
      "/groups": { groups: [] },
      "/subscriptions": { subscriptions: [] },
      "/profiles": { profiles: [] },
      "/system/interfaces": { interfaces: [] },
      "/system/update/status": { stage: "idle" },
    };
    await route.fulfill({ json: fixtures[path.replace(/\/$/, "")] ?? {} });
  });
  await page.goto("/");
}
async function openLogs(page: Page) {
  await openMobileNavigation(page);
  await page.getByRole("tab", { name: "Settings", exact: true }).click();
  await page.getByRole("tab", { name: "Logs", exact: true }).click();
}

test("log recording is opt-in; stopping and tab changes keep received records", async ({
  page,
}) => {
  const api = await backend();
  try {
    await setup(page, api.url);
    await expect(page.getByRole("tab", { name: "Settings", exact: true })).toBeVisible();
    expect(api.streams).toBe(0);
    expect(api.writes).toBe(0);
    api.emit("before start must not be captured");
    await openLogs(page);
    const panel = page.locator(".application-logs");
    const rows = panel.locator(".line:not(.session)");
    await expect(
      page
        .locator(".settings-toolbar")
        .getByRole("button", { name: "Start log recording", exact: true }),
    ).toBeEnabled();
    await expect(panel.getByRole("combobox")).toHaveCount(0);
    await expect(panel.locator(".settings-description, .empty")).toHaveCount(0);
    await expect(panel.getByRole("status")).toHaveCount(0);
    await expect(
      page.locator(".settings-toolbar").getByRole("button", { name: "Import Config", exact: true }),
    ).toHaveCount(0);
    await expect(
      page.locator(".settings-toolbar").getByRole("button", { name: "Export Config", exact: true }),
    ).toHaveCount(0);
    await expect(
      page
        .locator(".settings-toolbar")
        .getByRole("button", { name: "Export application logs", exact: true }),
    ).toBeDisabled();
    expect(api.enabled).toBe(false);
    await page
      .locator(".settings-toolbar")
      .getByRole("button", { name: "Start log recording", exact: true })
      .click();
    await expect(
      page
        .locator(".settings-toolbar")
        .getByRole("button", { name: "Stop log recording", exact: true }),
    ).toBeEnabled();
    api.emit("captured after start");
    await expect(rows).toHaveCount(1);
    await expect(rows.first()).toContainText("captured after start");
    await page.getByRole("tab", { name: "Routing", exact: true }).click();
    await page.getByRole("tab", { name: "Groups", exact: true }).click();
    api.emit("captured on another tab");
    await openLogs(page);
    await expect(rows).toHaveCount(2);
    await page
      .locator(".settings-toolbar")
      .getByRole("button", { name: "Stop log recording", exact: true })
      .click();
    await expect(
      page
        .locator(".settings-toolbar")
        .getByRole("button", { name: "Start log recording", exact: true }),
    ).toBeEnabled();
    await expect(rows).toHaveCount(2);
    api.emit("not captured after stop");
    await page
      .locator(".settings-toolbar")
      .getByRole("button", { name: "Start log recording", exact: true })
      .click();
    await expect(
      page
        .locator(".settings-toolbar")
        .getByRole("button", { name: "Stop log recording", exact: true }),
    ).toBeEnabled();
    api.emit("new recording session");
    await expect(rows).toHaveCount(3);
    await expect(panel.locator(".line.session")).toHaveCount(2);
    await expect(panel).not.toContainText("before start must not be captured");
    await expect(panel).not.toContainText("not captured after stop");
    expect(api.writes).toBe(3);
  } finally {
    await api.close();
  }
});

test("replay, backend loss, offline export and resume do not erase or duplicate history", async ({
  page,
}) => {
  const api = await backend();
  try {
    api.set(true);
    api.emit("earliest recorded message");
    api.emit("Ж🙂".repeat(22000) + " LONG-END");
    await setup(page, api.url);
    await openLogs(page);
    const panel = page.locator(".application-logs");
    const rows = panel.locator(".line:not(.session)");
    await expect(rows).toHaveCount(2);
    api.disconnect();
    await expect(
      page
        .locator(".settings-toolbar")
        .getByRole("button", { name: "Stop log recording", exact: true }),
    ).toBeDisabled();
    await expect(panel.getByRole("status")).toHaveCount(0);
    await panel.getByRole("searchbox").fill("earliest");
    await expect(rows).toHaveCount(1);
    await expect(rows).toContainText("earliest recorded message");
    const downloadEvent = page.waitForEvent("download");
    const exportButton = page.locator(".settings-toolbar").getByRole("button", {
      name: "Export application logs",
      exact: true,
    });
    await expect(exportButton.locator("svg.lucide-download")).toHaveCount(1);
    await exportButton.click();
    const download = await downloadEvent;
    const stream = await download.createReadStream();
    expect(stream).toBeTruthy();
    const chunks: Buffer[] = [];
    for await (const chunk of stream!) chunks.push(Buffer.from(chunk));
    const content = Buffer.concat(chunks).toString("utf8");
    expect(content).toContain("earliest recorded message");
    expect(content).toContain("Ж🙂".repeat(22000) + " LONG-END\n");
    api.recover();
    await expect(
      page
        .locator(".settings-toolbar")
        .getByRole("button", { name: "Stop log recording", exact: true }),
    ).toBeEnabled({ timeout: 15000 });
    await expect(panel.getByRole("status")).toHaveCount(0);
    await panel.getByRole("searchbox").fill("");
    await expect(rows).toHaveCount(2);
    await panel.getByRole("button", { name: "Clear local logs", exact: true }).click();
    await expect(rows).toHaveCount(0);
    await expect(panel.locator(".empty")).toHaveCount(0);
    api.emit("after local clear");
    await expect(rows).toHaveCount(1);
    await expect(rows).toContainText("after local clear");
    await expect(panel).not.toContainText("earliest recorded message");
  } finally {
    await api.close();
  }
});

for (const locale of ["en", "ru"]) {
  test(`logs show every received severity without changing config (${locale})`, async ({
    page,
  }) => {
    const api = await backend();
    try {
      await page.addInitScript(
        (value) => localStorage.setItem("locale", JSON.stringify({ value })),
        locale,
      );
      let settingsWrites = 0;
      page.on("request", (request) => {
        if (request.url().includes("/system/settings") && request.method() !== "GET")
          settingsWrites++;
      });
      api.set(true);
      for (let level = 0; level < 8; level++) api.emit(`message-${level}`, level);
      await setup(page, api.url);
      await page
        .getByRole("tab", { name: locale === "ru" ? "Настройки" : "Settings", exact: true })
        .click();
      await page.getByRole("tab", { name: locale === "ru" ? "Логи" : "Logs", exact: true }).click();
      const panel = page.locator(".application-logs");
      const rows = panel.locator(".line:not(.session)");
      await expect(rows).toHaveCount(8);
      await expect(
        panel.getByRole("button", {
          name: locale === "ru" ? "Переносить строки" : "Wrap log lines",
          exact: true,
        }),
      ).toHaveAttribute("aria-pressed", "false");
      await expect(panel.getByRole("combobox")).toHaveCount(0);
      await expect(panel.locator(".settings-description, .status")).toHaveCount(0);
      await expect(panel.getByRole("status")).toHaveCount(0);
      const exportButton = page.locator(".settings-toolbar").getByRole("button", {
        name: locale === "ru" ? "Экспортировать логи" : "Export application logs",
        exact: true,
      });
      await expect(exportButton.locator("svg.lucide-download")).toHaveCount(1);
      await panel.getByRole("searchbox").fill("message-0");
      await expect(rows).toHaveCount(1);
      await expect(rows).toContainText("TRC");
      await panel.getByRole("searchbox").fill("no-such-message");
      await expect(panel.locator(".empty")).toHaveText(
        locale === "ru" ? "Нет подходящих записей" : "No matching application logs",
      );
      await panel.getByRole("searchbox").fill("");
      await expect(rows).toHaveCount(8);
      await expect(panel.locator(".empty")).toHaveCount(0);
      expect(settingsWrites).toBe(0);
      expect(api.writes).toBe(0);
    } finally {
      await api.close();
    }
  });
}

test("unsupported logs leave recording disabled without a warning", async ({ page }) => {
  const api = await backend();
  try {
    await setup(page, api.url);
    await page.route("**/api/v1/logs/**", (route) =>
      route.fulfill({ status: 404, json: { error: "not found" } }),
    );
    await openLogs(page);
    const panel = page.locator(".application-logs");
    await expect(panel.getByRole("status")).toHaveCount(0);
    await expect(panel.locator("svg.lucide-triangle-alert, svg.lucide-loader-circle")).toHaveCount(
      0,
    );
    await expect(
      page
        .locator(".settings-toolbar")
        .getByRole("button", { name: "Start log recording", exact: true }),
    ).toBeDisabled();
    await expect(panel.locator(".settings-description, .status, .empty")).toHaveCount(0);
    await expect(panel).not.toContainText("Received records");
    expect(api.writes).toBe(0);
  } finally {
    await api.close();
  }
});

test("capture losses do not add warnings or interrupt received logs", async ({ page }) => {
  const api = await backend();
  try {
    api.set(true);
    api.emit("retained message");
    await setup(page, api.url);
    await openLogs(page);
    const panel = page.locator(".application-logs");
    await expect(panel.locator(".line:not(.session)")).toHaveCount(1);
    api.drop("3");
    api.emit("message after capture loss");
    await expect(panel.locator(".line:not(.session)")).toHaveCount(2);
    await expect(panel.getByRole("status")).toHaveCount(0);
    await expect(
      page
        .locator(".settings-toolbar")
        .getByRole("button", { name: "Export application logs", exact: true }),
    ).toBeEnabled();
  } finally {
    await api.close();
  }
});

test("log highlighting preserves values, escapes markup and exports the original bytes", async ({
  page,
}) => {
  const api = await backend();
  const messages = [
    "routing addresses applied: kind=A addresses=142.251.150.119,142.251.153.119 " +
      "domain=www.google.com matched=www.google.com group=OpenAI, Gemini etc " +
      "interface=tun-us profile= ttl=3692 attempts=1 note=<svg/onload=window.__logInjection=true>",
    "routing addresses applied: kind=AAAA addresses=2001:db8::1,2001:db8::2 " +
      "domain=www.google.com group=OpenAI, Gemini etc interface=tun-us profile= ttl=3692 attempts=1",
  ];
  try {
    api.set(true);
    for (const message of messages) api.emit(message);
    await setup(page, api.url);
    await openLogs(page);
    const panel = page.locator(".application-logs");
    const rows = panel.locator(".line:not(.session)");
    await expect(rows).toHaveCount(2);
    await expect(rows.first()).toHaveText(`2026-11-11T00:00:00Z INF ${messages[0]}`);
    await expect(rows.first().locator(".key")).toHaveText([
      "kind=",
      "addresses=",
      "domain=",
      "matched=",
      "group=",
      "interface=",
      "profile=",
      "ttl=",
      "attempts=",
      "note=",
    ]);
    await expect(rows.first().locator(".ip")).toHaveText(["142.251.150.119", "142.251.153.119"]);
    await expect(rows.last().locator(".ip")).toHaveText(["2001:db8::1", "2001:db8::2"]);
    await expect(rows.locator("svg, img, script")).toHaveCount(0);
    expect(await page.evaluate(() => Reflect.get(window, "__logInjection"))).toBeUndefined();
    const keyColor = await rows
      .first()
      .locator(".key")
      .first()
      .evaluate((el) => getComputedStyle(el).color);
    const ipColor = await rows
      .first()
      .locator(".ip")
      .first()
      .evaluate((el) => getComputedStyle(el).color);
    const textColor = await rows.first().evaluate((el) => getComputedStyle(el).color);
    expect(keyColor).not.toBe(textColor);
    expect(ipColor).not.toBe(textColor);
    expect(ipColor).not.toBe(keyColor);

    await panel.getByRole("button", { name: "Wrap log lines", exact: true }).click();
    await panel.getByRole("searchbox").fill("profile= ttl=3692");
    await expect(rows).toHaveCount(2);
    await panel.getByRole("searchbox").fill("142.251.153.119");
    await expect(rows).toHaveCount(1);
    await expect(rows.first()).toHaveText(`2026-11-11T00:00:00Z INF ${messages[0]}`);
    const downloading = page.waitForEvent("download");
    await page
      .locator(".settings-toolbar")
      .getByRole("button", { name: "Export application logs", exact: true })
      .click();
    const stream = await (await downloading).createReadStream();
    expect(stream).toBeTruthy();
    const chunks: Buffer[] = [];
    for await (const chunk of stream!) chunks.push(Buffer.from(chunk));
    const content = Buffer.concat(chunks).toString("utf8");
    expect(content.replace(/^# Recording session [^\n]*\n/, "")).toBe(
      messages.map((message) => `2026-11-11T00:00:00Z INF ${message}\n`).join(""),
    );
  } finally {
    await api.close();
  }
});

for (const viewport of [
  { width: 1280, height: 900 },
  { width: 390, height: 844 },
]) {
  test(`log wrapping keeps rows readable and remembers the choice at ${viewport.width}px`, async ({
    page,
  }) => {
    const api = await backend();
    try {
      await page.setViewportSize(viewport);
      api.set(true);
      for (let i = 0; i < 120; i++) {
        api.emit(
          `wrap-${String(i).padStart(3, "0")} addresses=142.251.150.119,142.251.153.119 ` +
            `group=OpenAI, Gemini etc detail=${"unbroken".repeat(70)}`,
        );
      }
      await setup(page, api.url);
      await openLogs(page);
      const panel = page.locator(".application-logs");
      const region = panel.getByRole("region", { name: "Application log entries", exact: true });
      const rows = panel.locator(".line:not(.session)");
      const wrap = panel.getByRole("button", { name: "Wrap log lines", exact: true });
      const latest = rows.filter({ hasText: "wrap-119" });
      await expect(latest).toBeInViewport();
      await expect(wrap).toHaveAttribute("aria-pressed", "false");
      await expect
        .poll(() => region.evaluate((el) => el.scrollWidth - el.clientWidth))
        .toBeGreaterThan(0);
      await wrap.focus();
      await wrap.press("Space");
      await expect(wrap).toHaveAttribute("aria-pressed", "true");
      await expect(latest).toBeInViewport();
      await expect
        .poll(() => region.evaluate((el) => el.scrollWidth - el.clientWidth))
        .toBeLessThanOrEqual(1);
      await expect.poll(() => rows.count()).toBeLessThan(120);
      await expect
        .poll(() => page.evaluate(() => document.documentElement.scrollWidth - innerWidth))
        .toBeLessThanOrEqual(1);

      await region.evaluate((el) => {
        el.scrollTop = 0;
      });
      const first = rows.filter({ hasText: "wrap-000" });
      const second = rows.filter({ hasText: "wrap-001" });
      await expect(first).toBeInViewport();
      await expect(second).toBeAttached();
      await expect.poll(async () => (await first.boundingBox())?.height ?? 0).toBeGreaterThan(16);
      await expect
        .poll(async () => {
          const before = await first.boundingBox();
          const after = await second.boundingBox();
          return before && after ? after.y - before.y - before.height : -Infinity;
        })
        .toBeGreaterThanOrEqual(-1);
      const heightBeforeAppend = await region.evaluate((el) => el.scrollHeight);
      api.emit("arrived-while-reading-history addresses=192.0.2.1");
      await expect
        .poll(() => region.evaluate((el) => el.scrollHeight))
        .toBeGreaterThan(heightBeforeAppend);
      await expect(first).toBeInViewport();
      await expect.poll(() => region.evaluate((el) => el.scrollTop)).toBeLessThanOrEqual(1);
      await expect(rows.filter({ hasText: "arrived-while-reading-history" })).toHaveCount(0);
      await panel.getByRole("button", { name: "Scroll to latest log", exact: true }).click();
      await expect(rows.filter({ hasText: "arrived-while-reading-history" })).toBeInViewport();
      api.emit("newest-after-wrap addresses=2001:db8::1,2001:db8::2");
      await expect(rows.filter({ hasText: "newest-after-wrap" })).toBeInViewport();

      await page.reload();
      await openLogs(page);
      await expect(wrap).toHaveAttribute("aria-pressed", "true");
      await expect(rows.filter({ hasText: "newest-after-wrap" })).toBeInViewport();
      await expect
        .poll(() => region.evaluate((el) => el.scrollWidth - el.clientWidth))
        .toBeLessThanOrEqual(1);
      await wrap.click();
      await expect(wrap).toHaveAttribute("aria-pressed", "false");
      await expect
        .poll(() => region.evaluate((el) => el.scrollWidth - el.clientWidth))
        .toBeGreaterThan(0);
      expect(api.writes).toBe(0);
    } finally {
      await api.close();
    }
  });
}
