import { expect, test, type Locator } from "@playwright/test";

import { backend, openLogs, setup } from "./fixtures/application-logs";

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
      await expect(
        panel.getByRole("button", {
          name: locale === "ru" ? "Растянуть" : "Expand logs",
          exact: true,
        }),
      ).toHaveAttribute("aria-expanded", "false");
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

async function expectPageSized(viewport: Locator) {
  await expect
    .poll(() =>
      viewport.evaluate((el) => {
        const bounds = el.getBoundingClientRect();
        return Math.max(
          Math.abs(bounds.left),
          Math.abs(bounds.top),
          Math.abs(bounds.width - innerWidth),
          Math.abs(bounds.height - innerHeight),
        );
      }),
    )
    .toBeLessThanOrEqual(1);
}

async function visibleLogAnchor(region: Locator) {
  return region.evaluate((el) => {
    const bounds = el.getBoundingClientRect();
    const top = bounds.top + el.clientTop + 5;
    for (const row of el.querySelectorAll(".line:not(.session)")) {
      const rowBounds = row.getBoundingClientRect();
      const marker = row.textContent?.match(/expand-row-\d{3}/)?.[0];
      if (marker && rowBounds.bottom > top + 1 && rowBounds.top < bounds.bottom) {
        return { marker, offset: rowBounds.top - top };
      }
    }
    return null;
  });
}

for (const viewport of [
  { width: 1280, height: 900 },
  { width: 390, height: 844 },
]) {
  test(`expanding logs preserves the live panel and reading position at ${viewport.width}px`, async ({
    page,
  }) => {
    const api = await backend();
    try {
      await page.setViewportSize(viewport);
      api.set(true);
      for (let i = 0; i < 240; i++) {
        api.emit(
          `expand-row-${String(i).padStart(3, "0")} addresses=192.0.2.1,192.0.2.2 ` +
            `group=OpenAI, Gemini etc detail=${"long-value-".repeat(15)}`,
        );
      }
      await setup(page, api.url);
      await openLogs(page);
      const panel = page.locator(".application-logs");
      const view = panel.locator(".logs-viewport");
      const surface = panel.locator(".logs-panel");
      const region = panel.getByRole("region", { name: "Application log entries", exact: true });
      const search = panel.getByRole("searchbox");
      const rows = panel.locator(".line:not(.session)");
      const wrap = panel.getByRole("button", { name: "Wrap log lines", exact: true });
      const expand = panel.getByRole("button", { name: "Expand logs", exact: true });
      await expect(rows.filter({ hasText: "expand-row-239" })).toBeInViewport();
      await expect(
        panel.locator(".logs-controls-actions").getByRole("button").last(),
      ).toHaveAccessibleName("Expand logs");
      await wrap.click();
      await search.fill("expand-row-");
      await expect(rows.filter({ hasText: "expand-row-000" })).toBeInViewport();
      await region.evaluate((el) => {
        el.scrollTop = 1600;
      });
      await expect.poll(() => visibleLogAnchor(region)).not.toBeNull();
      const anchor = await visibleLogAnchor(region);
      expect(anchor).not.toBeNull();
      const originalNodes = [
        [view, await view.elementHandle()],
        [surface, await surface.elementHandle()],
        [search, await search.elementHandle()],
        [region, await region.elementHandle()],
      ] as const;
      const originalBounds = await view.boundingBox();
      const originalStreams = api.streams;
      const originalOverflow = await page.evaluate(() => [
        getComputedStyle(document.documentElement).overflowY,
        getComputedStyle(document.body).overflowY,
      ]);

      await expand.click();
      await expect(view).toHaveAttribute("data-expanded", "true");
      await expect(view).toHaveAttribute("data-motion", "true");
      const positionsWithinPanel = () =>
        view.evaluate((el) => {
          const panelBounds = el.getBoundingClientRect();
          return [
            el.querySelector<HTMLElement>('[role="region"]')!,
            el.querySelector<HTMLInputElement>('input[type="search"]')!,
          ].map((element) => {
            const bounds = element.getBoundingClientRect();
            return { left: bounds.left - panelBounds.left, top: bounds.top - panelBounds.top };
          });
        });
      const beforeFocus = await positionsWithinPanel();
      // Native shortcut focus must not scroll the moving reveal masks.
      await page.keyboard.press("Control+f");
      await expect(search).toBeFocused();
      const afterFocus = await positionsWithinPanel();
      for (const [index, before] of beforeFocus.entries()) {
        expect(Math.abs(afterFocus[index].left - before.left)).toBeLessThanOrEqual(1);
        expect(Math.abs(afterFocus[index].top - before.top)).toBeLessThanOrEqual(1);
      }
      expect(
        await search.evaluate((el: HTMLInputElement) => [el.selectionStart, el.selectionEnd]),
      ).toEqual([0, "expand-row-".length]);
      await expectPageSized(view);
      await expect(view).not.toHaveAttribute("data-motion", "true");
      await expect.poll(async () => (await visibleLogAnchor(region))?.marker).toBe(anchor!.marker);
      for (const [current, original] of originalNodes) {
        expect(await current.evaluate((el, before) => el === before, original)).toBe(true);
      }
      expect(await page.evaluate(() => document.fullscreenElement)).toBeNull();
      await expect(search).toHaveValue("expand-row-");
      await expect(wrap).toHaveAttribute("aria-pressed", "true");
      await expect
        .poll(() => region.evaluate((el) => el.scrollWidth - el.clientWidth))
        .toBeLessThanOrEqual(1);
      const expandedAnchor = await visibleLogAnchor(region);
      api.emit("expand-row-live received while reading older records addresses=2001:db8::1");
      await expect(region.getByRole("listitem").first()).toHaveAttribute("aria-setsize", "241");
      await expect.poll(async () => (await visibleLogAnchor(region))?.marker).toBe(anchor!.marker);
      await expect
        .poll(async () =>
          Math.abs((await visibleLogAnchor(region))!.offset - expandedAnchor!.offset),
        )
        .toBeLessThanOrEqual(1);

      await panel.getByRole("button", { name: "Collapse logs", exact: true }).click();
      await expect(view).toHaveAttribute("data-expanded", "false");
      await expect(view).not.toHaveAttribute("data-motion", "true");
      await expect.poll(async () => (await visibleLogAnchor(region))?.marker).toBe(anchor!.marker);
      const restoredBounds = await view.boundingBox();
      expect(restoredBounds).not.toBeNull();
      for (const key of ["x", "y", "width", "height"] as const) {
        expect(Math.abs(restoredBounds![key] - originalBounds![key])).toBeLessThanOrEqual(1);
      }
      for (const [current, original] of originalNodes) {
        expect(await current.evaluate((el, before) => el === before, original)).toBe(true);
      }
      await expect(expand).toBeFocused();
      await expect(search).toHaveValue("expand-row-");
      await expect(wrap).toHaveAttribute("aria-pressed", "true");
      expect(
        await page.evaluate(() => [
          getComputedStyle(document.documentElement).overflowY,
          getComputedStyle(document.body).overflowY,
        ]),
      ).toEqual(originalOverflow);
      expect(api.streams).toBe(originalStreams);
      expect(api.writes).toBe(0);
      await search.fill("expand-row-live");
      await expect(rows).toHaveCount(1);
      await expect(rows).toContainText("received while reading older records");
    } finally {
      await api.close();
    }
  });
}

test("log expansion reverses during motion and keeps following live records after resize", async ({
  page,
}) => {
  const api = await backend();
  const errors: string[] = [];
  page.on("pageerror", (error) => errors.push(error.message));
  try {
    await page.setViewportSize({ width: 1280, height: 900 });
    api.set(true);
    for (let i = 0; i < 300; i++) api.emit(`tail-${i} addresses=192.0.2.1,192.0.2.2`);
    await setup(page, api.url);
    await openLogs(page);
    const panel = page.locator(".application-logs");
    const view = panel.locator(".logs-viewport");
    const rows = panel.locator(".line:not(.session)");
    await expect(rows.filter({ hasText: "tail-299 " })).toBeInViewport();
    const originalStreams = api.streams;
    await panel.getByRole("button", { name: "Expand logs", exact: true }).focus();
    await page.keyboard.press("Enter");
    await expect(view).toHaveAttribute("data-motion", "true");
    api.emit("live-during-opening addresses=192.0.2.3");
    await page.keyboard.press("Enter");
    await expect(view).toHaveAttribute("data-expanded", "false");
    api.emit("live-during-reversal addresses=2001:db8::4");
    await page.keyboard.press("Enter");
    await expect(view).toHaveAttribute("data-expanded", "true");
    await page.setViewportSize({ width: 960, height: 720 });
    await expectPageSized(view);
    await expect(view).not.toHaveAttribute("data-motion", "true");
    await expect(rows.filter({ hasText: "live-during-reversal" })).toBeInViewport();
    await expect(rows.filter({ hasText: "live-during-opening" })).toBeInViewport();
    await expect.poll(() => rows.count()).toBeLessThan(300);
    api.emit("latest-after-resize addresses=192.0.2.5");
    await expect(rows.filter({ hasText: "latest-after-resize" })).toBeInViewport();
    await panel.getByRole("button", { name: "Collapse logs", exact: true }).click();
    await expect(view).toHaveAttribute("data-expanded", "false");
    await expect(view).not.toHaveAttribute("data-motion", "true");
    await expect(rows.filter({ hasText: "latest-after-resize" })).toBeInViewport();
    const collapsed = await view.boundingBox();
    expect(collapsed!.y).toBeGreaterThan(0);
    expect(collapsed!.height).toBeLessThan(720);
    expect(await page.evaluate(() => document.fullscreenElement)).toBeNull();
    expect(api.streams).toBe(originalStreams);
    expect(api.writes).toBe(0);
    expect(errors).toEqual([]);
  } finally {
    await api.close();
  }
});

test("reduced-motion expansion respects search Escape and restores button focus", async ({
  page,
}) => {
  const api = await backend();
  try {
    await page.setViewportSize({ width: 390, height: 844 });
    await page.emulateMedia({ reducedMotion: "reduce" });
    api.set(true);
    api.emit("motion-sample addresses=192.0.2.1");
    await setup(page, api.url);
    await openLogs(page);
    const panel = page.locator(".application-logs");
    const view = panel.locator(".logs-viewport");
    const region = panel.getByRole("region", { name: "Application log entries", exact: true });
    const search = panel.getByRole("searchbox");
    const expand = panel.getByRole("button", { name: "Expand logs", exact: true });
    const originalOverflow = await page.evaluate(() => [
      getComputedStyle(document.documentElement).overflowY,
      getComputedStyle(document.body).overflowY,
    ]);
    await search.fill("motion-sample");
    await expand.click();
    await expect(view).toHaveAttribute("data-expanded", "true");
    await expectPageSized(view);
    await expect(view).not.toHaveAttribute("data-motion", "true");
    expect(
      await view.evaluate(
        (el) => el.getAnimations().filter((animation) => animation.playState === "running").length,
      ),
    ).toBe(0);
    await search.press("Escape");
    await expect(search).toHaveValue("");
    await expect(view).toHaveAttribute("data-expanded", "true");
    await search.fill("motion-sample");
    await region.focus();
    await page.keyboard.press("Tab");
    await expect(search).toBeFocused();
    await region.focus();
    await page.keyboard.press("Shift+Tab");
    await expect(panel.getByRole("button", { name: "Collapse logs", exact: true })).toBeFocused();
    await region.focus();
    await page.keyboard.press("Escape");
    await expect(view).toHaveAttribute("data-expanded", "false");
    await expect(view).not.toHaveAttribute("data-motion", "true");
    await expect(expand).toBeFocused();
    await expect(search).toHaveValue("motion-sample");
    await expect(panel.locator(".line:not(.session)")).toContainText(
      "motion-sample addresses=192.0.2.1",
    );
    expect(
      await view.evaluate(
        (el) => el.getAnimations().filter((animation) => animation.playState === "running").length,
      ),
    ).toBe(0);
    expect(
      await page.evaluate(() => [
        getComputedStyle(document.documentElement).overflowY,
        getComputedStyle(document.body).overflowY,
      ]),
    ).toEqual(originalOverflow);
    expect(await page.evaluate(() => document.fullscreenElement)).toBeNull();
    expect(api.writes).toBe(0);
  } finally {
    await api.close();
  }
});

test("scrolling during log expansion interrupts position restoration", async ({ page }) => {
  const api = await backend();
  try {
    await page.setViewportSize({ width: 1280, height: 900 });
    api.set(true);
    for (let i = 0; i < 300; i++) api.emit(`wheel-row-${i} addresses=192.0.2.1`);
    await setup(page, api.url);
    await openLogs(page);
    const panel = page.locator(".application-logs");
    const view = panel.locator(".logs-viewport");
    const region = panel.getByRole("region", { name: "Application log entries", exact: true });
    await expect(panel.locator(".line").filter({ hasText: "wheel-row-299 " })).toBeInViewport();
    await region.evaluate((el) => {
      el.scrollTop = 640;
    });
    await expect(panel.locator(".line").filter({ hasText: "wheel-row-40 " })).toBeInViewport();
    const before = await region.evaluate((el) => el.scrollTop);
    const bounds = await region.boundingBox();
    await page.mouse.move(bounds!.x + bounds!.width / 2, bounds!.y + bounds!.height / 2);
    await panel.getByRole("button", { name: "Expand logs", exact: true }).focus();
    await page.keyboard.press("Enter");
    await expect(view).toHaveAttribute("data-motion", "true");
    await page.mouse.wheel(0, 320);
    await expect(view).not.toHaveAttribute("data-motion", "true");
    await expect
      .poll(() => region.evaluate((el) => el.scrollTop))
      .toBeGreaterThanOrEqual(before + 300);
    await expect.poll(() => region.evaluate((el) => el.scrollTop)).toBeLessThan(before + 500);
    await expect(panel.locator(".line").filter({ hasText: "wheel-row-299 " })).toHaveCount(0);
    await region.focus();
    await page.keyboard.press("Escape");
    await expect(view).toHaveAttribute("data-expanded", "false");
    await expect(view).not.toHaveAttribute("data-motion", "true");
    await expect
      .poll(() => region.evaluate((el) => el.scrollTop))
      .toBeGreaterThanOrEqual(before + 300);
    expect(api.writes).toBe(0);
  } finally {
    await api.close();
  }
});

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

test("log highlighting omits empty fields, escapes markup and exports the original bytes", async ({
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
  const displayed = messages[0].replace(" profile=", "");
  try {
    api.set(true);
    for (const message of messages) api.emit(message);
    await setup(page, api.url);
    await openLogs(page);
    const panel = page.locator(".application-logs");
    const rows = panel.locator(".line:not(.session)");
    await expect(rows).toHaveCount(2);
    await expect(rows.first()).toHaveText(`2026-11-11T00:00:00Z INF ${displayed}`);
    await expect(rows.first().locator(".key")).toHaveText([
      "kind=",
      "addresses=",
      "domain=",
      "matched=",
      "group=",
      "interface=",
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
    await expect(rows.first()).toHaveText(`2026-11-11T00:00:00Z INF ${displayed}`);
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

test("missing log fields disappear without removing meaningful values or raw diagnostics", async ({
  page,
}) => {
  const api = await backend();
  const records = [
    {
      raw:
        'diagnostic: profile= source=unknown client=undefined gateway=null quoted_empty="" ' +
        'quoted_unknown=\'unknown\' quoted_null="null" spaces="   " ttl=0 enabled=false ' +
        'domain=unknown.example interface=tun-null group=unknown artist note="literal selected=unknown profile=" ' +
        'uppercase=UNKNOWN quoted_false="false" suffix=undefined-value',
      display:
        "diagnostic: ttl=0 enabled=false domain=unknown.example interface=tun-null group=unknown artist " +
        'note="literal selected=unknown profile=" uppercase=UNKNOWN quoted_false="false" suffix=undefined-value',
      keys: [
        "ttl=",
        "enabled=",
        "domain=",
        "interface=",
        "group=",
        "note=",
        "uppercase=",
        "quoted_false=",
        "suffix=",
      ],
    },
    {
      raw:
        "names: message=\"unknown error\" location='null island' fallback=none missing=unknown-user " +
        "note=undefined is literal prose disabled=false count=0 trailing=",
      display:
        "names: message=\"unknown error\" location='null island' fallback=none missing=unknown-user " +
        "note=undefined is literal prose disabled=false count=0",
      keys: ["message=", "location=", "fallback=", "missing=", "note=", "disabled=", "count="],
    },
    {
      raw: "unknown response without key fields",
      display: "unknown response without key fields",
      keys: [],
    },
    {
      raw: 'blank fields: first=unknown second= third=""',
      display: "blank fields:",
      keys: [],
    },
  ];
  try {
    api.set(true);
    for (const record of records) api.emit(record.raw);
    await setup(page, api.url);
    await openLogs(page);
    const panel = page.locator(".application-logs");
    const rows = panel.locator(".line:not(.session)");
    await expect(rows).toHaveCount(records.length);
    for (const [index, record] of records.entries()) {
      await expect(rows.nth(index)).toHaveText(`2026-11-11T00:00:00Z INF ${record.display}`);
      await expect(rows.nth(index).locator(".key")).toHaveText(record.keys);
    }
    await panel.getByRole("button", { name: "Wrap log lines", exact: true }).click();
    await panel.getByRole("searchbox").fill("source=unknown");
    await expect(rows).toHaveCount(1);
    await expect(rows).toHaveText(`2026-11-11T00:00:00Z INF ${records[0].display}`);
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
      records.map(({ raw }) => `2026-11-11T00:00:00Z INF ${raw}\n`).join(""),
    );
    expect(api.writes).toBe(0);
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
