import { expect, test, type Locator, type Page } from "@playwright/test";

import type { Profile, Subscription } from "../../src/types";
import { mockBackgroundApi } from "./fixtures/background-api";

test.use({ viewport: { width: 1280, height: 900 } });

type SubscriptionMetadata = Pick<
  Subscription,
  "name" | "url" | "interface" | "profile" | "fetchInterface" | "enable" | "priority" | "interval"
>;
type SubscriptionUpdate = SubscriptionMetadata & { id: string; ruleChanges: unknown[] };
type SyncRequest = { url: string; fetchInterface: string };

const makeSubscription = (overrides: Partial<Subscription> = {}): Subscription => ({
  id: "aabbccdd",
  name: "Список доменов",
  url: "https://example.test/list.txt",
  interface: "tun0",
  fetchInterface: "eth0",
  enable: true,
  priority: 100,
  interval: 86400,
  lastUpdate: 1700000000,
  rules: [{ id: "00000001", rule: "example.test", type: "namespace", enable: true }],
  ...overrides,
});

async function backend(page: Page, initial: Subscription[]) {
  await page.addInitScript(() => localStorage.setItem("locale", JSON.stringify({ value: "ru" })));
  await mockBackgroundApi(page);
  const profiles: Profile[] = [
    {
      id: "vpn",
      name: "VPN с резервом",
      interfaces: ["tun0", "eth0"],
      on_unavailable: "blackhole",
    },
  ];
  const state = {
    subscriptions: structuredClone(initial),
    previews: [] as { url: string | null; summary: string | null; fetchInterface: string | null }[],
    creates: [] as { fetch: string | null; body: SubscriptionMetadata }[],
    saves: [] as SubscriptionUpdate[][],
    syncs: [] as SyncRequest[],
  };
  await page.route("**/api/v1/**", async (route) => {
    const request = route.request();
    const url = new URL(request.url());
    const path = url.pathname.replace("/api/v1", "");
    if (request.method() === "OPTIONS") {
      await route.fulfill({ status: 204 });
    } else if (path === "/auth") {
      await route.fulfill({ json: { enabled: false } });
    } else if (path === "/groups") {
      await route.fulfill({ json: { groups: [] } });
    } else if (path === "/system/interfaces") {
      await route.fulfill({
        json: {
          interfaces: ["blackhole", "eth0", "tun0", "wlan0"].map((id) => ({ id, name: "" })),
        },
      });
    } else if (path === "/profiles") {
      await route.fulfill({ json: { profiles } });
    } else if (path === "/subscriptions/rules") {
      state.previews.push({
        url: url.searchParams.get("url"),
        summary: url.searchParams.get("summary"),
        fetchInterface: url.searchParams.get("fetchInterface"),
      });
      await route.fulfill({ json: { count: 1, types: { namespace: 1 } } });
    } else if (path.endsWith("/sync")) {
      const body: SyncRequest = request.postDataJSON();
      state.syncs.push(body);
      const subscription = state.subscriptions.find((item) => item.id === path.split("/").at(-2));
      if (!subscription) throw new Error("Unknown subscription in sync request");
      // Sync persists fetched rules and URL, but its interface override is only for this request.
      subscription.url = body.url;
      subscription.lastUpdate = 1800000000;
      subscription.rules = [
        { id: "00000002", rule: "synced.example.test", type: "namespace", enable: true },
      ];
      await route.fulfill({
        json: {
          url: subscription.url,
          lastUpdate: subscription.lastUpdate,
          rules: subscription.rules,
        },
      });
    } else if (path === "/subscriptions") {
      if (request.method() === "POST") {
        const body: SubscriptionMetadata = request.postDataJSON();
        state.creates.push({ fetch: url.searchParams.get("fetch"), body });
        const subscription = makeSubscription(body);
        state.subscriptions.push(subscription);
        await route.fulfill({ json: { subscription } });
      } else if (request.method() === "PUT") {
        const body: { subscriptions: SubscriptionUpdate[] } = request.postDataJSON();
        state.saves.push(body.subscriptions);
        state.subscriptions = body.subscriptions.map(({ ruleChanges: _, ...metadata }) => {
          const previous = state.subscriptions.find((item) => item.id === metadata.id);
          if (!previous) throw new Error("Unknown subscription in save request");
          return { ...previous, ...metadata };
        });
        await route.fulfill({ json: { status: "ok" } });
      } else {
        await route.fulfill({ json: { subscriptions: state.subscriptions } });
      }
    } else {
      await route.fallback();
    }
  });
  return state;
}

async function openSubscriptions(page: Page) {
  const menu = page.locator(".mobile-dropdown-btn");
  if ((await menu.isVisible()) && (await menu.getAttribute("aria-expanded")) !== "true")
    await menu.click();
  await page.getByRole("tab", { name: "Маршрутизация", exact: true }).click();
  await page
    .getByRole("tablist", { name: "Маршрутизация", exact: true })
    .getByRole("tab", { name: "Подписки", exact: true })
    .click();
  await expect(page.getByRole("button", { name: "Добавить подписку", exact: true })).toBeVisible();
}

function downloadSelect(scope: Page | Locator) {
  return scope.getByRole("button", { name: "Скачивать через", exact: true });
}

async function selectDownload(page: Page, value: string) {
  const select = downloadSelect(page);
  await select.click();
  await page.getByRole("option", { name: value, exact: true }).click();
  await expect(select).toContainText(value);
}

test("create uses the chosen download interface in preview and metadata, independently of the route", async ({
  page,
}) => {
  const state = await backend(page, []);
  await page.goto("/");
  await openSubscriptions(page);
  await page.getByRole("button", { name: "Добавить подписку", exact: true }).click();
  await expect(downloadSelect(page)).toContainText("системный маршрут");
  await downloadSelect(page).click();
  await expect(page.getByRole("option", { name: "blackhole", exact: true })).toHaveCount(0);
  await expect(page.getByRole("option", { name: "VPN с резервом", exact: true })).toHaveCount(0);
  await page.getByRole("option", { name: "tun0", exact: true }).click();
  await page.locator("#sub-url").fill(" https://example.test/list.txt?key=a&format=plain ");
  await page.getByRole("button", { name: "Далее", exact: true }).click();
  await expect(page.locator("#sub-name")).toBeVisible();
  expect(state.previews).toEqual([
    {
      url: "https://example.test/list.txt?key=a&format=plain",
      summary: "true",
      fetchInterface: "tun0",
    },
  ]);
  await page.locator("#sub-name").fill("Новый список");
  await page.getByRole("button", { name: "Маршрут", exact: true }).click();
  await page.getByRole("option", { name: "eth0", exact: true }).click();
  await page.getByRole("button", { name: "Добавить", exact: true }).click();
  const panel = page.locator(".subscription-panel");
  await expect(panel).toHaveCount(1);
  expect(state.creates).toHaveLength(1);
  expect(state.creates[0]).toMatchObject({
    fetch: "true",
    body: {
      name: "Новый список",
      url: "https://example.test/list.txt?key=a&format=plain",
      fetchInterface: "tun0",
      interface: "eth0",
    },
  });
  expect(state.creates[0].body).not.toHaveProperty("rules");
  expect(state.creates[0].body).not.toHaveProperty("id");
  await expect(downloadSelect(panel)).toContainText("tun0");
  await expect(panel.getByRole("button", { name: "Маршрут", exact: true })).toContainText("eth0");
  await expect(page.locator("#save-subscriptions")).toHaveClass(/inactive/);
  await page.reload();
  await openSubscriptions(page);
  await expect(downloadSelect(panel)).toContainText("tun0");
});

test("saving a download interface preserves the routing profile and its primary interface", async ({
  page,
}) => {
  const state = await backend(page, [makeSubscription({ profile: "vpn" })]);
  await page.goto("/");
  await openSubscriptions(page);
  const routing = page.getByRole("button", { name: "Маршрут", exact: true });
  await expect(routing).toContainText("VPN с резервом");
  await selectDownload(page, "wlan0");
  await expect(page.locator("#save-subscriptions")).not.toHaveClass(/inactive/);
  await page.locator("#save-subscriptions").click();
  await expect(page.locator("#save-subscriptions")).toHaveClass(/inactive/);
  expect(state.saves).toHaveLength(1);
  expect(state.saves[0][0]).toMatchObject({
    fetchInterface: "wlan0",
    interface: "tun0",
    profile: "vpn",
    ruleChanges: [],
  });
  expect(state.saves[0][0]).not.toHaveProperty("rules");
  await page.reload();
  await openSubscriptions(page);
  await expect(downloadSelect(page)).toContainText("wlan0");
  await expect(routing).toContainText("VPN с резервом");
  await expect(page.locator("#save-subscriptions")).toHaveClass(/inactive/);
});

test("sync uses the unsaved download interface once and keeps that setting unsaved", async ({
  page,
}) => {
  const state = await backend(page, [makeSubscription()]);
  await page.goto("/");
  await openSubscriptions(page);
  await selectDownload(page, "wlan0");
  await page.locator(".action.sync button").click();
  await expect(page.getByText("Синхронизировано", { exact: true })).toBeVisible();
  expect(state.syncs).toEqual([{ url: "https://example.test/list.txt", fetchInterface: "wlan0" }]);
  expect(state.subscriptions[0].fetchInterface).toBe("eth0");
  expect(state.saves).toHaveLength(0);
  await expect(downloadSelect(page)).toContainText("wlan0");
  await expect(page.locator("#save-subscriptions")).not.toHaveClass(/inactive/);
  expect(
    await page.evaluate(() => {
      const event = new Event("beforeunload", { cancelable: true });
      window.dispatchEvent(event);
      return event.defaultPrevented;
    }),
  ).toBe(true);
  await page.reload();
  await openSubscriptions(page);
  await expect(downloadSelect(page)).toContainText("eth0");
  await expect(page.locator("#save-subscriptions")).toHaveClass(/inactive/);
  await page.locator(".action.sync button").click();
  await expect(page.getByText("Синхронизировано", { exact: true })).toBeVisible();
  expect(state.syncs).toEqual([
    { url: "https://example.test/list.txt", fetchInterface: "wlan0" },
    { url: "https://example.test/list.txt", fetchInterface: "eth0" },
  ]);
  await expect(page.locator("#save-subscriptions")).toHaveClass(/inactive/);
});

test("mobile can clear the download interface to system routing for sync and save", async ({
  page,
}) => {
  await page.setViewportSize({ width: 390, height: 844 });
  const state = await backend(page, [
    makeSubscription({ interface: "eth0", fetchInterface: "tun0" }),
  ]);
  await page.goto("/");
  await openSubscriptions(page);
  await selectDownload(page, "системный маршрут");
  await page.locator(".action.delete [data-dropdown-menu-trigger]").click();
  await page.getByRole("button", { name: "Синхронизировать", exact: true }).click();
  await expect(page.getByText("Синхронизировано", { exact: true })).toBeVisible();
  expect(state.syncs).toEqual([{ url: "https://example.test/list.txt", fetchInterface: "" }]);
  expect(state.subscriptions[0].fetchInterface).toBe("tun0");
  await expect(page.locator("#save-subscriptions")).not.toHaveClass(/inactive/);
  await page.locator("#save-subscriptions").click();
  await expect(page.locator("#save-subscriptions")).toHaveClass(/inactive/);
  expect(state.saves).toHaveLength(1);
  expect(state.saves[0][0]).toMatchObject({ fetchInterface: "", interface: "eth0" });
  await page.reload();
  await openSubscriptions(page);
  await expect(downloadSelect(page)).toContainText("системный маршрут");
  await expect(page.getByRole("button", { name: "Маршрут", exact: true })).toContainText("eth0");
  await expect(page.locator("#save-subscriptions")).toHaveClass(/inactive/);
});
