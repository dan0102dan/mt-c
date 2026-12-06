import { expect, test, type Locator, type Page } from "@playwright/test";

import {
  normalizeHostAddress,
  normalizeHostPattern,
  type HostGroup,
  type HostSubscription,
  type HostSubscriptionOverride,
  type HostSubscriptionRule,
} from "../../src/modules/hosts/hosts-data";
import type { Group, Subscription } from "../../src/types";
import { generalSettings } from "../mocks/general-settings";

type Failure = "server" | "conflict" | "network" | "malformed" | "persistence";
type RequestRecord = { method: string; path: string; body?: unknown };

const hostsUrl = "https://example.test/hosts.txt";
const sourceRules = (): HostSubscriptionRule[] => [
  { id: "c1000001", rule: "discord.com", address: "162.159.138.232", enable: true },
  { id: "c1000002", rule: "discord.com", address: "162.159.137.232", enable: true },
];
const hostGroup = (): HostGroup => ({
  id: "b0000001",
  name: "Telegram",
  color: "#42bdf9",
  enable: true,
  priority: 300,
  rules: [
    {
      id: "b1000001",
      address: "149.154.167.220",
      type: "domain",
      rule: "my.telegram.org",
      enable: true,
    },
  ],
});
const hostSubscription = (): HostSubscription => ({
  id: "c0000001",
  name: "Flowseal",
  url: hostsUrl,
  interval: 86400,
  lastUpdate: 1700000000,
  enable: true,
  priority: 100,
  rules: sourceRules(),
  overrides: [],
});

/** Browser assertions cover editor state and its API boundary. Native hosts
 * tests separately cover downloads, DNS resolution, configuration and disk I/O. */
async function backend(
  page: Page,
  options: { groups?: HostGroup[]; subscriptions?: HostSubscription[]; locale?: "en" | "ru" } = {},
) {
  const routingGroups: Group[] = [
    {
      id: "a0000001",
      name: "Routing group",
      color: "#ffffff",
      interface: "tun0",
      enable: true,
      priority: 300,
      rules: [
        { id: "a1000001", name: "Example", type: "domain", rule: "example.com", enable: true },
      ],
    },
  ];
  const routingSubscriptions: Subscription[] = [
    {
      id: "a0000002",
      name: "Routing subscription",
      interface: "tun0",
      enable: true,
      priority: 100,
      url: "https://example.test/routes.txt",
      interval: 86400,
      lastUpdate: 1700000000,
      rules: [{ id: "a1000002", rule: "routed.example", type: "domain", enable: true }],
    },
  ];
  const state = {
    groups: structuredClone(options.groups ?? [hostGroup()]),
    diskGroups: structuredClone(options.groups ?? [hostGroup()]),
    subscriptions: structuredClone(options.subscriptions ?? [hostSubscription()]),
    source: sourceRules(),
    requests: [] as RequestRecord[],
    unexpected: [] as string[],
    groupWrites: [] as { groups: HostGroup[] }[],
    subscriptionWrites: [] as { subscriptions: HostSubscription[] }[],
    previews: [] as string[],
    previewInterfaces: [] as string[],
    syncs: 0,
    syncInterfaces: [] as string[],
    downloadFailure: null as string | null,
    failure: null as Failure | null,
  };
  const pair = (rule: { rule: string; address: string }) => `${rule.rule}\n${rule.address}`;
  const canonicalGroup = (group: HostGroup): HostGroup => ({
    id: group.id,
    name: group.name.trim(),
    color: group.color,
    priority: group.priority,
    enable: group.enable,
    rules: group.rules.map((rule) => ({
      ...rule,
      address: normalizeHostAddress(rule.address),
      rule: normalizeHostPattern(rule.rule, rule.type),
    })),
  });
  const canonicalSubscription = (subscription: HostSubscription): HostSubscription => {
    const old = state.subscriptions.find((item) => item.id === subscription.id);
    const overrides = new Map<string, HostSubscriptionOverride>(
      (subscription.overrides ?? old?.overrides ?? [])
        .filter((rule) => !rule.enable)
        .map((rule) => [pair(rule), { ...rule }]),
    );
    for (const { rule, address, enable } of subscription.rules) {
      if (enable) overrides.delete(pair({ rule, address }));
      else overrides.set(pair({ rule, address }), { rule, address, enable });
    }
    const canonical = { ...structuredClone(subscription), overrides: [...overrides.values()] };
    if (!canonical.fetchInterface) delete canonical.fetchInterface;
    return canonical;
  };

  await page.addInitScript((locale) => {
    localStorage.setItem("locale", JSON.stringify({ value: locale }));
    localStorage.setItem("active_tab", JSON.stringify({ value: "routing" }));
    localStorage.setItem("routing_tab", JSON.stringify({ value: "groups" }));
    localStorage.setItem("hosts_tab", JSON.stringify({ value: "groups" }));
  }, options.locale ?? "en");
  await page.route("https://api.github.com/**", (route) => route.fulfill({ json: [] }));
  await page.route("**/api/v1/**", async (route) => {
    const request = route.request();
    const url = new URL(request.url());
    const path = url.pathname.replace("/api/v1", "");
    const method = request.method();
    if (method === "OPTIONS") return route.fulfill({ status: 204 });
    state.requests.push({
      method,
      path,
      ...(request.postData() ? { body: request.postDataJSON() as unknown } : {}),
    });
    if (path === "/auth" && method === "GET") return route.fulfill({ json: { enabled: false } });
    if (path === "/system/interfaces" && method === "GET")
      return route.fulfill({
        json: { interfaces: ["blackhole", "br0", "tun0"].map((id) => ({ id, name: "" })) },
      });
    if (path === "/profiles" && method === "GET") return route.fulfill({ json: { profiles: [] } });
    if (path === "/groups" && method === "GET")
      return route.fulfill({ json: { groups: routingGroups } });
    if (path === "/subscriptions" && method === "GET")
      return route.fulfill({ json: { subscriptions: routingSubscriptions } });
    if (path === "/system/settings" && method === "GET")
      return route.fulfill({
        json: { settings: generalSettings(), revision: "1".repeat(64), operation: null },
      });
    if (path === "/keenetic/policy" && method === "GET")
      return route.fulfill({
        json: {
          settings: { enabled: false, policy_id: "", mode: "include" },
          runtime: { state: "disabled" },
        },
      });
    if (path === "/keenetic/policies" && method === "GET")
      return route.fulfill({ json: { policies: [] } });
    if (path === "/system/update" && method === "GET")
      return route.fulfill({
        json: {
          installed_version: "1.0.0",
          installed_revision: 1,
          asset_suffix: "test.ipk",
          can_install: false,
          reason: "",
        },
      });
    if (path === "/system/update/status" && method === "GET")
      return route.fulfill({ json: { stage: "idle" } });

    if (path === "/hosts/groups") {
      if (method === "GET") return route.fulfill({ json: { groups: state.groups } });
      if (method === "PUT") {
        const body = request.postDataJSON() as { groups: HostGroup[] };
        state.groupWrites.push(structuredClone(body));
        const failure = state.failure;
        state.failure = null;
        if (failure === "network") return route.abort("failed");
        if (failure === "server" || failure === "conflict")
          return route.fulfill({
            status: failure === "server" ? 500 : 409,
            json: { error: "Changes were not applied" },
          });
        if (failure === "malformed") return route.fulfill({ json: { groups: [{}] } });
        state.groups = body.groups.map(canonicalGroup);
        if (failure === "persistence")
          return route.fulfill({
            status: 500,
            json: {
              code: "PERSISTENCE_FAILED",
              applied: true,
              error: "Changes are active only in memory",
              groups: state.groups,
            },
          });
        state.diskGroups = structuredClone(state.groups);
        return route.fulfill({ json: { groups: state.groups } });
      }
    }
    if (path === "/hosts/subscriptions/rules" && method === "GET") {
      state.previews.push(url.searchParams.get("url") ?? "");
      state.previewInterfaces.push(url.searchParams.get("fetchInterface") ?? "");
      if (state.downloadFailure) {
        const error = state.downloadFailure;
        state.downloadFailure = null;
        return route.fulfill({ status: 502, json: { error } });
      }
      return route.fulfill({ json: { rules: state.source } });
    }
    if (path === "/hosts/subscriptions") {
      if (method === "GET") return route.fulfill({ json: { subscriptions: state.subscriptions } });
      if (method === "PUT") {
        const body = request.postDataJSON() as { subscriptions: HostSubscription[] };
        state.subscriptionWrites.push(structuredClone(body));
        for (const subscription of body.subscriptions) {
          const saved = state.subscriptions.find((item) => item.id === subscription.id);
          if (saved?.url === subscription.url && saved.lastUpdate !== subscription.lastUpdate)
            return route.fulfill({
              status: 409,
              json: {
                code: "SUBSCRIPTION_CHANGED",
                error: "Subscription changed; reload before saving",
              },
            });
        }
        state.subscriptions = body.subscriptions.map(canonicalSubscription);
        return route.fulfill({ json: { subscriptions: state.subscriptions } });
      }
    }
    const sync = path.match(/^\/hosts\/subscriptions\/([0-9a-f]{8})\/sync$/);
    if (sync && method === "POST") {
      const body = (request.postData() ? request.postDataJSON() : {}) as {
        fetchInterface?: string | null;
      };
      const saved = state.subscriptions.find((item) => item.id === sync[1]);
      if (!saved) return route.fulfill({ status: 404, json: { error: "Unknown subscription" } });
      state.syncs++;
      state.syncInterfaces.push(body.fetchInterface ?? saved.fetchInterface ?? "");
      if (state.downloadFailure) {
        const error = state.downloadFailure;
        state.downloadFailure = null;
        return route.fulfill({ status: 502, json: { error } });
      }
      const previous = new Map(saved.rules.map((rule) => [pair(rule), rule]));
      const overrides = new Map((saved.overrides ?? []).map((rule) => [pair(rule), rule]));
      saved.rules = state.source.map((rule) => ({
        ...rule,
        id: previous.get(pair(rule))?.id ?? rule.id,
        enable: overrides.get(pair(rule))?.enable ?? true,
      }));
      saved.lastUpdate += 3600;
      return route.fulfill({ json: saved });
    }
    state.unexpected.push(`${method} ${path}`);
    return route.fulfill({ status: 404, json: { error: "Unexpected test request" } });
  });
  return state;
}

const mainTabs = (page: Page) => page.locator("main nav").getByRole("tablist");
const writesToRouting = (state: Awaited<ReturnType<typeof backend>>) =>
  state.requests.filter(
    ({ method, path }) => method !== "GET" && /^\/(groups|subscriptions)(\/|$)/.test(path),
  );

async function openMainTab(page: Page, name: string) {
  const menu = page.locator(".mobile-dropdown-btn");
  await expect(menu).toBeAttached();
  if ((await menu.isVisible()) && (await menu.getAttribute("aria-expanded")) !== "true")
    await menu.click();
  await mainTabs(page).getByRole("tab", { name, exact: true }).click();
}

async function openHosts(page: Page, section: "groups" | "subscriptions" = "groups") {
  await openMainTab(page, "Domain addresses");
  const navigation = page.getByRole("tablist", { name: "Domain address sources", exact: true });
  await navigation
    .getByRole("tab", { name: section === "groups" ? "Groups" : "Subscriptions", exact: true })
    .click();
  const hosts = page.getByRole("tabpanel", { name: "Domain addresses", exact: true });
  if (section === "groups") {
    await expect(
      hosts
        .locator(".group")
        .or(hosts.getByText("No groups yet", { exact: true }))
        .first(),
    ).toBeVisible();
    if (await hosts.locator(".group").count()) await expand(hosts.locator(".group").first());
  }
  return hosts;
}

async function expand(panel: Locator) {
  const toggle = panel.locator("[data-collapsible-trigger]").first();
  if ((await toggle.getAttribute("aria-expanded")) !== "true") await toggle.click();
}

async function openHostsRuleImport(page: Page, card: Locator) {
  const menu = card.locator(".group-actions [data-dropdown-menu-trigger]");
  if (await menu.isVisible()) {
    await menu.click();
    await page.getByRole("button", { name: "Import Rule List", exact: true }).click();
  } else {
    await card.locator('[data-value="Import Rule List"] button').click();
  }
  const dialog = page.getByRole("dialog", { name: "Import Rule List", exact: true });
  await expect(dialog).toBeVisible();
  return dialog;
}

const downloadSelect = (scope: Page | Locator) =>
  scope.getByRole("button", { name: "Download via", exact: true });

async function selectDownload(page: Page, scope: Page | Locator, option: string) {
  await downloadSelect(scope).click();
  await page.getByRole("option", { name: option, exact: true }).click();
  await expect(downloadSelect(scope)).toContainText(option);
}

test.use({ viewport: { width: 1280, height: 900 } });

test("three Russian top tabs contain separate routing and address source mini-tabs", async ({
  page,
}) => {
  const state = await backend(page, { locale: "ru" });
  await page.goto("/");
  await expect(mainTabs(page).getByRole("tab")).toHaveText([
    "Маршрутизация",
    "Адреса доменов",
    "Настройки",
  ]);
  const routing = page.getByRole("tablist", { name: "Маршрутизация", exact: true });
  await expect(routing.getByRole("tab")).toHaveText(["Группы", "Подписки"]);
  await expect(page.locator('.group[data-uuid="a0000001"]')).toBeVisible();
  expect(state.requests.filter(({ path }) => path.startsWith("/hosts/"))).toEqual([]);
  await routing.getByRole("tab", { name: "Подписки", exact: true }).click();
  await expect(page.locator('.subscription-panel[data-uuid="a0000002"]')).toBeVisible();

  await mainTabs(page).getByRole("tab", { name: "Адреса доменов", exact: true }).click();
  const addresses = page.getByRole("tablist", { name: "Источники адресов доменов", exact: true });
  await expect(addresses.getByRole("tab")).toHaveText(["Группы", "Подписки"]);
  await expand(page.locator('.group[data-uuid="b0000001"]'));
  await expect(page.getByRole("textbox", { name: "IP-адрес", exact: true })).toHaveValue(
    "149.154.167.220",
  );
  await expect(
    page.locator('.group[data-uuid="b0000001"] .group-header input[placeholder="IPv4 или IPv6"]'),
  ).toHaveCount(0);
  await addresses.getByRole("tab", { name: "Подписки", exact: true }).click();
  await expect(page.locator('.subscription-panel[data-uuid="c0000001"]')).toBeVisible();
  await mainTabs(page).getByRole("tab", { name: "Маршрутизация", exact: true }).click();
  await expect(routing.getByRole("tab", { name: "Подписки", exact: true })).toHaveAttribute(
    "aria-selected",
    "true",
  );
  expect(state.unexpected).toEqual([]);
});

test("one hosts address field detects IPv4 and replaces it with IPv6 only on explicit save", async ({
  page,
}) => {
  const state = await backend(page, { groups: [] });
  await page.goto("/");
  const hosts = await openHosts(page);
  await hosts.getByRole("button", { name: "Add Group", exact: true }).click();
  const card = hosts.locator(".group").first();
  await expect(card.getByPlaceholder("group name...", { exact: true })).toBeFocused();
  await card.getByPlaceholder("group name...", { exact: true }).fill("Home network");
  const address = card.getByRole("textbox", { name: "IP address", exact: true });
  await expect(card.locator(".name input")).toHaveCount(1);
  await expect(card.locator('.group-header input[placeholder="IPv4 or IPv6"]')).toHaveCount(0);
  await expect(address).toHaveAttribute("placeholder", "IPv4 or IPv6");
  await address.fill("192.168.1.999");
  await card.getByPlaceholder("rule pattern...", { exact: true }).fill("nas.home.arpa");
  await expect(address).toHaveValue("192.168.1.999");
  await expect(address).toHaveAttribute("aria-invalid", "true");
  await page.keyboard.press("Control+s");
  await expect(address).toBeFocused();
  expect(state.groupWrites).toHaveLength(0);
  await address.fill("192.168.1.10");
  await expect(address).toHaveAttribute("aria-invalid", "false");
  const type = card.locator(".rule .type [data-select-trigger]");
  await type.click();
  await expect(page.getByRole("option")).toHaveText(["Namespace", "Wildcard", "Regex", "Domain"]);
  await page.keyboard.press("Escape");
  expect(state.groupWrites).toHaveLength(0);
  expect(state.groups).toEqual([]);

  const save = page.locator("#save-host-groups");
  await expect(save).toBeEnabled();
  await save.click();
  await expect.poll(() => state.groupWrites.length).toBe(1);
  await expect(save).toBeDisabled();
  const sent = state.groupWrites[0].groups[0];
  expect(sent).toMatchObject({
    name: "Home network",
    enable: true,
    priority: 300,
    rules: [{ address: "192.168.1.10", type: "domain", rule: "nas.home.arpa", enable: true }],
  });
  expect(sent).not.toHaveProperty("interface");
  expect(sent).not.toHaveProperty("profile");
  await address.fill("fd12:3456:789a:");
  await expect(address).toHaveValue("fd12:3456:789a:");
  await expect(address).toHaveAttribute("aria-invalid", "true");
  // Invalid dirty forms keep Save clickable so it can reveal the error;
  // data-save-blocked distinguishes that action from a permitted write.
  await expect(save).toHaveAttribute("data-save-blocked", "true");
  await expect(save).toBeEnabled();
  await save.click();
  await expect(address).toBeFocused();
  await expect(address).toHaveValue("fd12:3456:789a:");
  expect(state.groupWrites).toHaveLength(1);
  await address.press("Home");
  await address.press("Delete");
  await expect(address).toHaveValue("d12:3456:789a:");
  expect(await address.evaluate((input: HTMLInputElement) => input.selectionStart)).toBe(0);
  expect(state.groupWrites).toHaveLength(1);
  expect(state.groups[0].rules[0].address).toBe("192.168.1.10");
  await address.fill("fd12:3456:789a::10");
  await expect(address).toHaveAttribute("aria-invalid", "false");
  await expect(save).not.toHaveAttribute("data-save-blocked", "true");
  await expect(save).toBeEnabled();
  await save.click();
  await expect.poll(() => state.groupWrites.length).toBe(2);
  await expect(save).toBeDisabled();
  expect(state.groupWrites[1].groups[0]).toMatchObject({
    name: "Home network",
    rules: [{ address: "fd12:3456:789a::10" }],
  });
  expect(writesToRouting(state)).toEqual([]);
  await page.reload();
  await openHosts(page);
  await expect(page.getByRole("textbox", { name: "IP address", exact: true })).toHaveValue(
    "fd12:3456:789a::10",
  );
  await expect(save).toBeDisabled();
  expect(state.unexpected).toEqual([]);
});

test("manual hosts rule types survive editing, navigation, save and reload", async ({ page }) => {
  const state = await backend(page);
  await page.goto("/");
  const hosts = await openHosts(page);
  const card = hosts.locator('.group[data-uuid="b0000001"]');
  await expand(card);
  const regex = "(?-i)API\\D{1,3}\\.";
  for (const [label, pattern] of [
    ["Namespace", "MY.Telegram.org."],
    ["Wildcard", "*.EXAMPLE.org"],
    ["Regex", regex],
  ]) {
    await card.locator(".group-actions button:has(.lucide-circle-plus)").click();
    const row = card.locator(".rule").first();
    await row.locator(".type [data-select-trigger]").click();
    await expect(page.getByRole("option")).toHaveText(["Namespace", "Wildcard", "Regex", "Domain"]);
    await page.getByRole("option", { name: label, exact: true }).click();
    await row.locator(".pattern-input").fill(pattern);
    await row.getByRole("textbox", { name: "IP address", exact: true }).fill("149.154.167.220");
  }
  expect(state.groupWrites).toHaveLength(0);
  await openMainTab(page, "Settings");
  await openHosts(page);
  await expect(card.locator(".rule").first().locator(".pattern-input")).toHaveValue(regex);
  const save = page.locator("#save-host-groups");
  await save.click();
  await expect.poll(() => state.groupWrites.length).toBe(1);
  await expect(save).toBeDisabled();
  const sent = state.groupWrites[0].groups[0];
  expect(sent.rules.map(({ type, rule }) => ({ type, rule }))).toEqual([
    { type: "regex", rule: regex },
    { type: "wildcard", rule: "*.example.org" },
    { type: "namespace", rule: "my.telegram.org" },
    { type: "domain", rule: "my.telegram.org" },
  ]);
  expect(sent.rules.every((rule) => rule.address === "149.154.167.220")).toBe(true);
  expect(sent).not.toHaveProperty("ipv4");
  expect(sent).not.toHaveProperty("ipv6");
  expect(sent.rules.every((rule) => !("name" in rule))).toBe(true);
  expect(sent).not.toHaveProperty("interface");
  await page.reload();
  await openHosts(page);
  await expand(card);
  for (const rule of sent.rules) {
    const row = card.locator(`.rule[data-uuid="${rule.id}"]`);
    await expect(row.locator(".pattern-input")).toHaveValue(rule.rule);
    await expect(row.locator(".type [data-select-trigger]")).toHaveText(
      rule.type[0].toUpperCase() + rule.type.slice(1),
    );
  }
  expect(writesToRouting(state)).toEqual([]);
  expect(state.unexpected).toEqual([]);
});

test("a PCRE rejection keeps the hosts regex draft available for correction", async ({ page }) => {
  const group = hostGroup();
  group.rules[0].type = "regex";
  group.rules[0].rule = "(?-i)API\\D+\\.";
  const state = await backend(page, { groups: [group] });
  let rejected: HostGroup[] | undefined;
  await page.route("**/api/v1/hosts/groups", (route) => {
    if (route.request().method() !== "PUT") return route.fallback();
    rejected = (route.request().postDataJSON() as { groups: HostGroup[] }).groups;
    return route.fulfill({ status: 400, json: { error: "Invalid regular expression" } });
  });
  await page.goto("/");
  const hosts = await openHosts(page);
  const card = hosts.locator('.group[data-uuid="b0000001"]');
  await expand(card);
  const pattern = card.locator(".pattern-input");
  await pattern.fill("(");
  const save = page.locator("#save-host-groups");
  await expect(save).toBeEnabled();
  await save.click();
  await expect.poll(() => rejected?.[0].rules[0].rule).toBe("(");
  await expect(
    page.getByText("Request failed: Invalid regular expression", { exact: true }),
  ).toBeVisible();
  await expect(pattern).toHaveValue("(");
  await expect(card.locator(".type [data-select-trigger]")).toHaveText("Regex");
  await expect(save).toBeEnabled();
  expect(state.groups[0].rules[0]).toMatchObject({ type: "regex", rule: "(?-i)API\\D+\\." });
  expect(writesToRouting(state)).toEqual([]);
  expect(state.unexpected).toEqual([]);
});

test("hosts list import honors the selected type for bare patterns and hosts-file rows", async ({
  page,
}) => {
  const state = await backend(page);
  await page.goto("/");
  const hosts = await openHosts(page);
  const card = hosts.locator('.group[data-uuid="b0000001"]');
  const expression = "(?-i)API\\D{1,3}#Example\\.";
  for (const [label, text] of [
    ["Namespace", "MY.Telegram.org."],
    ["Wildcard", "*.EXAMPLE.org"],
    ["Regex", expression],
    ["Namespace", "149.154.167.220 alias.telegram.org # hosts alias"],
  ]) {
    const dialog = await openHostsRuleImport(page, card);
    await dialog.getByRole("button", { name: "Type", exact: true }).click();
    await page.getByRole("option", { name: label, exact: true }).click();
    await dialog.getByRole("textbox", { name: "Rule list or hosts text", exact: true }).fill(text);
    await dialog.getByRole("button", { name: "Import", exact: true }).click();
    await expect(dialog).toBeHidden();
  }
  await expect(card.locator(".rule")).toHaveCount(5);
  await expect(page.locator("#save-host-groups")).toHaveAttribute("data-save-blocked", "true");
  for (const input of await card.getByRole("textbox", { name: "IP address", exact: true }).all()) {
    if (!(await input.inputValue())) await input.fill("149.154.167.220");
  }
  expect(state.groupWrites).toHaveLength(0);
  await page.locator("#save-host-groups").click();
  await expect.poll(() => state.groupWrites.length).toBe(1);
  const rules = state.groupWrites[0].groups[0].rules.map(({ type, rule }) => ({ type, rule }));
  expect(rules).toEqual(
    expect.arrayContaining([
      { type: "domain", rule: "my.telegram.org" },
      { type: "namespace", rule: "my.telegram.org" },
      { type: "wildcard", rule: "*.example.org" },
      { type: "regex", rule: expression },
      { type: "namespace", rule: "alias.telegram.org" },
    ]),
  );
  expect(rules).toHaveLength(5);
  expect(writesToRouting(state)).toEqual([]);
  expect(state.unexpected).toEqual([]);
});

for (const viewport of [
  { width: 1280, height: 900 },
  { width: 390, height: 844 },
]) {
  test(`hosts pasted lists preview automatically and apply Namespace at ${viewport.width}px`, async ({
    page,
    browserName,
  }) => {
    test.skip(browserName !== "chromium", "Clipboard permission automation requires Chromium");
    await page.setViewportSize(viewport);
    await page.context().grantPermissions(["clipboard-read", "clipboard-write"]);
    const state = await backend(page, { groups: [{ ...hostGroup(), rules: [] }] });
    await page.goto("/");
    const hosts = await openHosts(page);
    const card = hosts.locator('.group[data-uuid="b0000001"]');
    const dialog = await openHostsRuleImport(page, card);
    const type = dialog.getByRole("button", { name: "Type", exact: true });
    await expect(type).toHaveText("Auto");
    const addresses = ["162.159.138.232", "162.159.137.232", "162.159.128.233", "162.159.135.232"];
    const text = addresses.map((address) => `${address} discordapp.com`).join("\n");
    const textarea = dialog.getByRole("textbox", { name: "Rule list or hosts text", exact: true });
    await page.evaluate((value) => navigator.clipboard.writeText(value), text);
    await textarea.focus();
    await page.keyboard.press("Control+V");
    const preview = dialog.locator(".results-view");
    await expect(preview).toBeVisible();
    await expect(preview.locator(".badge")).toHaveText(["domain", "domain", "domain", "domain"]);
    await expect(dialog.locator(".count-badge", { hasText: "domain" })).toContainText("4");

    await type.click();
    await page.getByRole("option", { name: "Namespace", exact: true }).click();
    await expect(preview.locator(".badge")).toHaveText([
      "namespace",
      "namespace",
      "namespace",
      "namespace",
    ]);
    await preview.click();
    await expect(textarea).toBeFocused();
    await expect(textarea).toHaveValue(text);
    await textarea.blur();
    await expect(preview).toBeVisible();
    await dialog.getByRole("button", { name: "Import", exact: true }).click();
    await expect(dialog).toBeHidden();
    await expect(card.locator(".group-rules-header-column.total")).toHaveText("#4");
    expect(state.groupWrites).toEqual([]);
    expect(state.groups[0].rules).toEqual([]);

    const save = page.locator("#save-host-groups");
    await save.click();
    await expect.poll(() => state.groupWrites.length).toBe(1);
    await expect(save).toBeDisabled();
    expect(state.groupWrites[0].groups[0].rules.map(({ id: _id, ...rule }) => rule)).toEqual(
      addresses.map((address) => ({
        address,
        type: "namespace",
        rule: "discordapp.com",
        enable: true,
      })),
    );
    expect(writesToRouting(state)).toEqual([]);
    expect(state.unexpected).toEqual([]);
  });
}

test("hosts Auto preview preserves mixed addresses and metadata after invalid input and cancellation", async ({
  page,
}) => {
  const state = await backend(page, { groups: [{ ...hostGroup(), rules: [] }] });
  await page.goto("/");
  const hosts = await openHosts(page);
  const card = hosts.locator('.group[data-uuid="b0000001"]');
  let dialog = await openHostsRuleImport(page, card);
  let textarea = dialog.getByRole("textbox", { name: "Rule list or hosts text", exact: true });
  const invalid = "192.0.2.1 pending.example\n999.1.1.1 broken.example";
  await textarea.fill(invalid);
  await textarea.blur();
  await expect(dialog.locator(".line-row.invalid")).toContainText("999.1.1.1 broken.example");
  await expect(dialog.getByRole("alert")).toHaveCount(0);
  const invalidCount = dialog.locator(".count-badge", { hasText: "INVALID" });
  await expect(invalidCount).toContainText("1");
  await expect(invalidCount).toHaveRole("button");
  await expect(dialog.getByRole("button", { name: "Import", exact: true })).toBeDisabled();
  await page.keyboard.press("Control+Enter");
  await expect(dialog).toBeVisible();
  await expect(card.locator(".rule")).toHaveCount(0);
  expect(state.groupWrites).toEqual([]);
  await invalidCount.click();
  await expect(textarea).toBeFocused();
  await expect(textarea).toHaveValue(invalid);
  await expect(textarea).toHaveAttribute("aria-invalid", "true");
  await expect
    .poll(() =>
      textarea.evaluate((node: HTMLTextAreaElement) => [node.selectionStart, node.selectionEnd]),
    )
    .toEqual([invalid.lastIndexOf("\n") + 1, invalid.length]);
  await page.keyboard.insertText("192.0.2.2 broken.example");
  await expect(textarea).toHaveValue(invalid.replace("999.1.1.1", "192.0.2.2"));
  await textarea.blur();
  await expect(dialog.getByRole("alert")).toHaveCount(0);
  await expect(dialog.getByRole("button", { name: "Import", exact: true })).toBeEnabled();
  await page.keyboard.press("Escape");
  await expect(dialog).toBeHidden();
  await expect(card.locator(".rule")).toHaveCount(0);
  await expect(page.locator("#save-host-groups")).toBeDisabled();
  expect(state.groupWrites).toEqual([]);

  dialog = await openHostsRuleImport(page, card);
  textarea = dialog.getByRole("textbox", { name: "Rule list or hosts text", exact: true });
  await expect(textarea).toHaveValue("");
  await expect(dialog.getByRole("button", { name: "Type", exact: true })).toHaveText("Auto");
  const expression = "(?i)^API\\D{1,3}#Example\\.$";
  const text = [
    "192.0.2.10 Example.org Alias.example.org # aliases",
    "2001:0DB8::10 example.org",
    "192.0.2.20 *.EXAMPLE.net",
    `192.0.2.30 ${expression}`,
    '# mt-c: {"type":"namespace","address":"2001:db8::40","rule":"Internal.Example.","enable":false}',
  ].join("\n");
  await textarea.fill(text);
  await textarea.blur();
  await expect(dialog.locator(".results-view")).toBeVisible();
  await expect(dialog.getByRole("alert")).toHaveCount(0);
  for (const [type, count] of [
    ["domain", 3],
    ["wildcard", 1],
    ["regex", 1],
    ["namespace", 1],
  ] as const)
    await expect(
      dialog.locator(".count-badge", { hasText: type }).locator(".count-val"),
    ).toHaveText(String(count));
  await dialog.getByRole("button", { name: "Import", exact: true }).click();
  await expect(dialog).toBeHidden();
  await expect(card.locator(".group-rules-header-column.total")).toHaveText("#6");
  expect(state.groupWrites).toEqual([]);
  expect(state.groups[0].rules).toEqual([]);
  await page.locator("#save-host-groups").click();
  await expect.poll(() => state.groupWrites.length).toBe(1);
  expect(state.groupWrites[0].groups[0].rules.map(({ id: _id, ...rule }) => rule)).toEqual([
    { address: "192.0.2.10", type: "domain", rule: "example.org", enable: true },
    { address: "192.0.2.10", type: "domain", rule: "alias.example.org", enable: true },
    { address: "2001:db8::10", type: "domain", rule: "example.org", enable: true },
    { address: "192.0.2.20", type: "wildcard", rule: "*.example.net", enable: true },
    { address: "192.0.2.30", type: "regex", rule: expression, enable: true },
    { address: "2001:db8::40", type: "namespace", rule: "internal.example", enable: false },
  ]);
  expect(writesToRouting(state)).toEqual([]);
  expect(state.unexpected).toEqual([]);
});

test("Russian mobile hosts INVALID count supports keyboard correction, undo and the next source error", async ({
  page,
}) => {
  await page.setViewportSize({ width: 390, height: 844 });
  const state = await backend(page, { locale: "ru", groups: [{ ...hostGroup(), rules: [] }] });
  await page.goto("/");
  await openMainTab(page, "Адреса доменов");
  const hosts = page.getByRole("tabpanel", { name: "Адреса доменов", exact: true });
  await page
    .getByRole("tablist", { name: "Источники адресов доменов", exact: true })
    .getByRole("tab", { name: "Группы", exact: true })
    .click();
  const card = hosts.locator('.group[data-uuid="b0000001"]');
  await expand(card);
  await card.locator(".group-actions [data-dropdown-menu-trigger]").click();
  await page.getByRole("button", { name: "Импортировать список", exact: true }).click();
  const dialog = page.getByRole("dialog", { name: "Импортировать список", exact: true });
  const textarea = dialog.getByRole("textbox", {
    name: "Список правил или текст hosts",
    exact: true,
  });
  const firstInvalid = "  999.1.1.1 first.example # сохранить комментарий";
  const secondInvalid = "\t999.2.2.2 second.example";
  const text = [
    "# Исходные строки",
    "",
    "192.0.2.10 valid.example alias-one.example alias-two.example # aliases",
    "# Перед первой ошибкой",
    "",
    firstInvalid,
    "",
    "192.0.2.20 other.example another-alias.example",
    secondInvalid,
    "# Конец списка",
  ].join("\n");
  await textarea.fill(text);
  await textarea.blur();
  const preview = dialog.locator(".results-view");
  const invalidCount = dialog.getByRole("button", {
    name: /^INVALID \d+: Перейти к первой ошибочной строке$/,
  });
  await expect(preview).toBeVisible();
  await expect(invalidCount).toHaveAccessibleName("INVALID 2: Перейти к первой ошибочной строке");
  await expect(invalidCount).toBeInViewport();
  await expect(dialog.getByRole("alert")).toHaveCount(0);
  await expect(dialog.getByRole("button", { name: "Импортировать", exact: true })).toBeDisabled();
  await preview.focus();
  await page.keyboard.press("Tab");
  await expect(invalidCount).toBeFocused();
  await page.keyboard.press("Enter");
  await expect(textarea).toBeFocused();
  await expect(textarea).toHaveValue(text);
  await expect
    .poll(() =>
      textarea.evaluate((node: HTMLTextAreaElement) => [node.selectionStart, node.selectionEnd]),
    )
    .toEqual([text.indexOf(firstInvalid), text.indexOf(firstInvalid) + firstInvalid.length]);

  const correctedLine = firstInvalid.replace("999.1.1.1", "192.0.2.11");
  const corrected = text.replace(firstInvalid, correctedLine);
  await page.keyboard.insertText(correctedLine);
  await expect(textarea).toHaveValue(corrected);
  await textarea.press("Control+Z");
  await expect(textarea).toHaveValue(text);
  await textarea.press("Control+Shift+Z");
  await expect(textarea).toHaveValue(corrected);
  await textarea.blur();
  await expect(invalidCount).toHaveAccessibleName("INVALID 1: Перейти к первой ошибочной строке");
  await expect(dialog.getByRole("alert")).toHaveCount(0);
  await expect(dialog.getByRole("button", { name: "Импортировать", exact: true })).toBeDisabled();
  await invalidCount.click();
  await expect(textarea).toBeFocused();
  await expect(textarea).toHaveValue(corrected);
  await expect
    .poll(() =>
      textarea.evaluate((node: HTMLTextAreaElement) => [node.selectionStart, node.selectionEnd]),
    )
    .toEqual([
      corrected.indexOf(secondInvalid),
      corrected.indexOf(secondInvalid) + secondInvalid.length,
    ]);
  await page.keyboard.press("Escape");
  await expect(dialog).toBeHidden();
  await expect(card.locator(".rule")).toHaveCount(0);
  await expect(page.locator("#save-host-groups")).toBeDisabled();
  expect(state.groups[0].rules).toEqual([]);
  expect(state.groupWrites).toEqual([]);
  expect(state.subscriptionWrites).toEqual([]);
  expect(writesToRouting(state)).toEqual([]);
  expect(state.unexpected).toEqual([]);
});

for (const { limit, rowCount, lastPreview, suffix } of [
  { limit: "500-row", rowCount: 500, lastPreview: 499, suffix: "example.test" },
  {
    limit: "32 KiB text",
    rowCount: 160,
    lastPreview: 127,
    // A 246-character DNS name makes each hosts line 256 characters: 128 fit.
    suffix: ["a".repeat(63), "b".repeat(63), "c".repeat(63), "d".repeat(46)].join("."),
  },
]) {
  test(`hosts INVALID count selects source lines beyond the ${limit} preview limit`, async ({
    page,
  }) => {
    const state = await backend(page, { groups: [{ ...hostGroup(), rules: [] }] });
    const names = Array.from(
      { length: rowCount },
      (_, index) => `host${String(index).padStart(3, "0")}.${suffix}`,
    );
    const lines = names.map((name) => `192.0.2.1 ${name}`);
    const invalid = [...lines, "999.1.1.1 broken.example"].join("\n");
    await page.goto("/");
    const hosts = await openHosts(page);
    const card = hosts.locator('.group[data-uuid="b0000001"]');
    const save = page.locator("#save-host-groups");
    const dialog = await openHostsRuleImport(page, card);
    const textarea = dialog.getByRole("textbox", { name: "Rule list or hosts text", exact: true });
    const importButton = dialog.getByRole("button", { name: "Import", exact: true });
    await textarea.fill(invalid);
    await textarea.blur();
    const preview = dialog.locator(".results-view");
    await expect(preview).toBeVisible();
    await expect(preview.locator(".line-text").first()).toHaveText(lines[0]);
    await expect(preview.locator(".line-row.invalid")).toHaveCount(0);
    await expect(
      dialog.locator(".count-badge", { hasText: "domain" }).locator(".count-val"),
    ).toHaveText(String(rowCount));
    const invalidCount = dialog.locator(".count-badge", { hasText: "INVALID" });
    await expect(invalidCount.locator(".count-val")).toHaveText("1");
    await expect(invalidCount).toHaveRole("button");
    await expect(dialog.getByRole("alert")).toHaveCount(0);
    await preview.evaluate((node) => node.scrollTo(0, node.scrollHeight));
    await expect(preview.locator(".line-text").last()).toHaveText(lines[lastPreview]);
    await expect(preview.locator(".line-row.invalid")).toHaveCount(0);
    await expect(preview.locator(".ellipsis-row")).toBeVisible();
    await expect(importButton).toBeDisabled();
    await page.keyboard.press("Control+Enter");
    await expect(dialog).toBeVisible();
    await expect(card.locator(".rule")).toHaveCount(0);
    await expect(save).toBeDisabled();
    expect(state.groups[0].rules).toEqual([]);
    expect(state.groupWrites).toEqual([]);

    await invalidCount.click();
    await expect(textarea).toBeFocused();
    await expect(textarea).toHaveValue(invalid);
    await expect(textarea).toHaveAttribute("aria-invalid", "true");
    await expect
      .poll(() =>
        textarea.evaluate((node: HTMLTextAreaElement) => [node.selectionStart, node.selectionEnd]),
      )
      .toEqual([invalid.lastIndexOf("\n") + 1, invalid.length]);
    await expect
      .poll(() =>
        textarea.evaluate((node: HTMLTextAreaElement) => {
          const { lineHeight, paddingTop } = getComputedStyle(node);
          const sourceRow = node.value.slice(0, node.selectionStart).split("\n").length - 1;
          const top = parseFloat(paddingTop) + sourceRow * parseFloat(lineHeight);
          return (
            top < node.scrollTop + node.clientHeight &&
            top + parseFloat(lineHeight) > node.scrollTop
          );
        }),
      )
      .toBe(true);
    await page.keyboard.insertText("192.0.2.2 broken.example");
    await expect(textarea).toHaveValue(invalid.replace("999.1.1.1", "192.0.2.2"));
    await textarea.blur();
    await expect(preview).toBeVisible();
    await expect(dialog.getByRole("alert")).toHaveCount(0);
    await expect(dialog.locator(".count-badge", { hasText: "INVALID" })).toHaveCount(0);
    await expect(
      dialog.locator(".count-badge", { hasText: "domain" }).locator(".count-val"),
    ).toHaveText(String(rowCount + 1));
    await expect(importButton).toBeEnabled();
    await importButton.click();
    await expect(dialog).toBeHidden();
    await expect(card.locator(".group-rules-header-column.total")).toHaveText(`#${rowCount + 1}`);
    expect(state.groups[0].rules).toEqual([]);
    expect(state.groupWrites).toEqual([]);

    await save.click();
    await expect.poll(() => state.groupWrites.length).toBe(1);
    await expect(save).toBeDisabled();
    expect(state.groupWrites[0].groups[0].rules.map(({ id: _id, ...rule }) => rule)).toEqual([
      ...names.map((rule) => ({ address: "192.0.2.1", type: "domain", rule, enable: true })),
      { address: "192.0.2.2", type: "domain", rule: "broken.example", enable: true },
    ]);
    expect(state.diskGroups[0].rules).toEqual(state.groupWrites[0].groups[0].rules);
    expect(writesToRouting(state)).toEqual([]);
    expect(state.unexpected).toEqual([]);
  });
}

test("hosts URL preview and Add remain a draft until the explicit Save button", async ({
  page,
}) => {
  const state = await backend(page, { subscriptions: [] });
  await page.goto("/");
  const hosts = await openHosts(page, "subscriptions");
  await hosts.getByRole("button", { name: "Add Subscription", exact: true }).click();
  const dialog = page.getByRole("dialog");
  await dialog.getByLabel("URL", { exact: true }).fill(hostsUrl);
  await expect(downloadSelect(dialog)).toContainText("System routing");
  await downloadSelect(dialog).click();
  await expect(page.getByRole("option", { name: "blackhole", exact: true })).toHaveCount(0);
  await page.getByRole("option", { name: "tun0", exact: true }).click();
  await dialog.getByRole("button", { name: "Next", exact: true }).click();
  await expect(dialog.getByText("Found rules: 2", { exact: true })).toBeVisible();
  expect(state.previews).toEqual([hostsUrl]);
  expect(state.previewInterfaces).toEqual(["tun0"]);
  expect(state.subscriptionWrites).toEqual([]);
  await expect(dialog.locator('[data-select-trigger][aria-label="Route"]')).toHaveCount(0);
  await expect(dialog.getByRole("button", { name: "Add", exact: true })).toBeDisabled();
  await dialog.getByLabel("Name", { exact: true }).fill("Flowseal");
  await dialog.getByRole("button", { name: "Add", exact: true }).click();
  await expect(dialog).toBeHidden();
  const card = hosts.locator(".subscription-panel");
  await expect(card.getByPlaceholder("subscription name...", { exact: true })).toHaveValue(
    "Flowseal",
  );
  await expect(card.locator(".subscription-rule")).toHaveCount(2);
  await expect(downloadSelect(card)).toContainText("tun0");
  expect(state.subscriptions).toEqual([]);
  expect(state.subscriptionWrites).toEqual([]);
  expect(writesToRouting(state)).toEqual([]);

  const save = page.locator("#save-host-subscriptions");
  await save.click();
  await expect.poll(() => state.subscriptionWrites.length).toBe(1);
  await expect(save).toHaveAttribute("aria-busy", "false");
  await expect(save).toBeDisabled();
  const sent = state.subscriptionWrites[0].subscriptions[0];
  expect(sent).toMatchObject({
    name: "Flowseal",
    url: hostsUrl,
    fetchInterface: "tun0",
    interval: 86400,
    priority: 100,
    rules: sourceRules(),
  });
  expect(sent).not.toHaveProperty("interface");
  expect(sent).not.toHaveProperty("profile");
  expect(sent.rules.every((rule) => !("type" in rule))).toBe(true);
  await page.reload();
  const reloaded = await openHosts(page, "subscriptions");
  await expect(downloadSelect(reloaded)).toContainText("tun0");
  await expect(page.locator("#save-host-subscriptions")).toBeDisabled();
  expect(writesToRouting(state)).toEqual([]);
  expect(state.unexpected).toEqual([]);
});

test("hosts sync uses a one-off interface and keeps it unsaved until Save", async ({ page }) => {
  const state = await backend(page, {
    subscriptions: [{ ...hostSubscription(), fetchInterface: "tun0" }],
  });
  await page.goto("/");
  const hosts = await openHosts(page, "subscriptions");
  const card = hosts.locator('.subscription-panel[data-uuid="c0000001"]');
  await expand(card);
  const save = page.locator("#save-host-subscriptions");
  await expect(save).toBeDisabled();
  await selectDownload(page, card, "br0");
  await expect(save).toBeEnabled();
  state.source.push({
    id: "c1000003",
    rule: "updated.example",
    address: "192.0.2.10",
    enable: true,
  });
  await card.locator(".action.sync button").click();
  await expect.poll(() => state.syncs).toBe(1);
  expect(state.syncInterfaces).toEqual(["br0"]);
  expect(state.requests.find(({ path }) => path.endsWith("/sync"))?.body).toEqual({
    fetchInterface: "br0",
  });
  await expect(card.locator(".subscription-rule")).toHaveCount(3);
  await expect(downloadSelect(card)).toContainText("br0");
  await expect(save).toBeEnabled();
  expect(state.subscriptions[0].fetchInterface).toBe("tun0");
  expect(state.subscriptionWrites).toEqual([]);

  await save.click();
  await expect.poll(() => state.subscriptionWrites.length).toBe(1);
  await expect(save).toHaveAttribute("aria-busy", "false");
  await expect(save).toBeDisabled();
  expect(state.subscriptionWrites[0].subscriptions[0].fetchInterface).toBe("br0");
  expect(state.subscriptions[0].fetchInterface).toBe("br0");
  await page.reload();
  const reloaded = await openHosts(page, "subscriptions");
  await expect(downloadSelect(reloaded)).toContainText("br0");
  await expect(page.locator("#save-host-subscriptions")).toBeDisabled();
  expect(writesToRouting(state)).toEqual([]);
  expect(state.unexpected).toEqual([]);
});

test("hosts mobile download failure keeps cached addresses and draft before clearing to system", async ({
  page,
}) => {
  await page.setViewportSize({ width: 390, height: 844 });
  const state = await backend(page, {
    subscriptions: [{ ...hostSubscription(), fetchInterface: "tun0" }],
  });
  await page.goto("/");
  const hosts = await openHosts(page, "subscriptions");
  const card = hosts.locator('.subscription-panel[data-uuid="c0000001"]');
  await expand(card);
  await selectDownload(page, card, "br0");
  const save = page.locator("#save-host-subscriptions");
  const sync = async () => {
    await card.locator(".action.delete [data-dropdown-menu-trigger]").click();
    await page.getByRole("button", { name: "Sync", exact: true }).click();
  };
  const previousUpdate = state.subscriptions[0].lastUpdate;
  state.downloadFailure = "Could not download through interface br0";
  await sync();
  await expect(
    page.getByText("Request failed: Could not download through interface br0", { exact: true }),
  ).toBeVisible();
  await expect(card.locator(".subscription-rule")).toHaveCount(2);
  await expect(downloadSelect(card)).toContainText("br0");
  await expect(save).toBeEnabled();
  expect(state.subscriptions[0].lastUpdate).toBe(previousUpdate);
  expect(state.subscriptions[0].fetchInterface).toBe("tun0");
  expect(state.subscriptionWrites).toEqual([]);

  await selectDownload(page, card, "System routing");
  state.source = [sourceRules()[1]];
  await sync();
  await expect.poll(() => state.syncs).toBe(2);
  await expect(card.locator(".subscription-rule")).toHaveCount(1);
  expect(state.syncInterfaces).toEqual(["br0", ""]);
  expect(state.requests.filter(({ path }) => path.endsWith("/sync")).at(-1)?.body).toEqual({
    fetchInterface: "",
  });
  await expect(downloadSelect(card)).toContainText("System routing");
  await expect(save).toBeEnabled();
  expect(state.subscriptions[0].fetchInterface).toBe("tun0");
  await save.click();
  await expect.poll(() => state.subscriptionWrites.length).toBe(1);
  expect(state.subscriptionWrites[0].subscriptions[0].fetchInterface).toBe("");
  await expect(save).toHaveAttribute("aria-busy", "false");
  await expect(save).toBeDisabled();
  await page.reload();
  const reloaded = await openHosts(page, "subscriptions");
  await expect(downloadSelect(reloaded)).toContainText("System routing");
  await expect(page.locator("#save-host-subscriptions")).toBeDisabled();
  expect(writesToRouting(state)).toEqual([]);
  expect(state.unexpected).toEqual([]);
});

test("hosts subscription types stay separate from complete addresses on desktop and mobile", async ({
  page,
}) => {
  const addresses = [
    "149.154.167.220",
    "255.255.255.255",
    "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
    "ffff:ffff:ffff:ffff:ffff:ffff:255.255.255.255",
  ];
  const rules = addresses.map((address, index) => ({
    id: `c100000${index + 1}`,
    rule: index === 0 ? "my.telegram.org" : `address-${index}.example`,
    address,
    enable: true,
  }));
  const state = await backend(page, { subscriptions: [{ ...hostSubscription(), rules }] });
  await page.goto("/");
  const hosts = await openHosts(page, "subscriptions");
  const card = hosts.locator('.subscription-panel[data-uuid="c0000001"]');
  await expand(card);
  const header = card.locator(".subscription-rules-header");
  const rows = card.locator(".subscription-rule-row");
  const addressCells = rows.locator(".subscription-rule-address .host-rule-address");
  const scroll = card.locator(".subscription-rules-scroll");
  await expect(rows).toHaveCount(4);
  await expect(header.locator(".subscription-rules-header-column")).toHaveText([
    "#4",
    "IP address",
    "Type",
    "Pattern",
    "Enabled",
  ]);
  await expect(addressCells).toHaveText(addresses);
  await expect(rows.locator(".subscription-rule-type [data-select-trigger]")).toHaveCount(0);
  for (const row of await rows.all())
    await expect(row.locator(".subscription-rule-type")).toContainText("Domain");
  await page.evaluate(async () => {
    await document.fonts.ready;
  });

  const columns = await card.evaluate((panel) => {
    const boxes = (element: Element) =>
      Array.from(element.children).map((cell) => {
        const { x, width } = cell.getBoundingClientRect();
        return { x, width };
      });
    return {
      header: boxes(panel.querySelector(".subscription-rules-header")!),
      rows: Array.from(panel.querySelectorAll(".subscription-rule-row")).map(boxes),
    };
  });
  for (const row of columns.rows) {
    expect(row).toHaveLength(5);
    row.forEach((cell, index) => {
      expect(Math.abs(cell.x - columns.header[index].x)).toBeLessThanOrEqual(1);
      expect(Math.abs(cell.width - columns.header[index].width)).toBeLessThanOrEqual(1);
    });
  }

  async function expectWholeAddresses() {
    const measured = await addressCells.evaluateAll((cells) =>
      cells.map((span) => {
        const range = document.createRange();
        range.selectNodeContents(span);
        const text = range.getBoundingClientRect();
        const cell = span.closest(".subscription-rule-address")!;
        const box = cell.getBoundingClientRect();
        const style = getComputedStyle(cell);
        return {
          lines: new Set(Array.from(range.getClientRects(), (rect) => Math.round(rect.y))).size,
          fits:
            text.left >= box.left + parseFloat(style.paddingLeft) - 1 &&
            text.right <= box.right - parseFloat(style.paddingRight) + 1,
        };
      }),
    );
    expect(measured).toEqual(addresses.map(() => ({ lines: 1, fits: true })));
  }
  await expectWholeAddresses();

  await page.setViewportSize({ width: 390, height: 844 });
  await expect(header).toBeHidden();
  await expect(rows.first().locator(".label")).toHaveText(["IP address", "Type", "Pattern"]);
  await expect
    .poll(() => page.evaluate(() => document.documentElement.scrollWidth))
    .toBeLessThanOrEqual(390);
  await expectWholeAddresses();
  await expect
    .poll(() => scroll.evaluate((element) => element.scrollWidth - element.clientWidth))
    .toBeGreaterThan(0);
  expect(await scroll.evaluate((element) => getComputedStyle(element).overflowX)).toMatch(
    /^(auto|scroll)$/,
  );
  const beforeScroll = await rows.first().evaluate((row) => row.getBoundingClientRect().x);
  await scroll.evaluate((element) => {
    element.scrollLeft = element.scrollWidth;
  });
  await expect.poll(() => scroll.evaluate((element) => element.scrollLeft)).toBeGreaterThan(0);
  expect(await rows.first().evaluate((row) => row.getBoundingClientRect().x)).toBeLessThan(
    beforeScroll,
  );
  expect(await page.evaluate(() => window.scrollX)).toBe(0);
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(390);

  // A short IPv4 retains the existing stacked mobile layout without forcing a
  // wide table merely to reserve room for addresses this subscription lacks.
  state.subscriptions[0].rules = [rules[0]];
  await page.reload();
  await openHosts(page, "subscriptions");
  await expand(card);
  await expect(addressCells).toHaveText([addresses[0]]);
  await expect
    .poll(() => scroll.evaluate((element) => element.scrollWidth - element.clientWidth))
    .toBeLessThanOrEqual(1);
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(390);

  await openMainTab(page, "Routing");
  await page
    .getByRole("tablist", { name: "Routing", exact: true })
    .getByRole("tab", { name: "Subscriptions", exact: true })
    .click();
  const routing = page.locator('.subscription-panel[data-uuid="a0000002"]');
  await expand(routing);
  await expect(routing.locator(".subscription-rule-address")).toHaveCount(0);
  const type = routing.locator(".subscription-rule-type [data-select-trigger]");
  await expect(type).toHaveCount(1);
  await type.click();
  await expect(page.getByRole("option", { name: "Domain", exact: true })).toBeVisible();
  await page.keyboard.press("Escape");
  await page.setViewportSize({ width: 1280, height: 900 });
  await expect(routing.locator(".subscription-rules-header-column")).toHaveText([
    "#1",
    "Pattern",
    "Type",
    "Enabled",
  ]);
  expect(state.subscriptionWrites).toEqual([]);
  expect(writesToRouting(state)).toEqual([]);
  expect(state.unexpected).toEqual([]);
});

test("per-address disabling survives save, disappearance from the source, and later sync", async ({
  page,
}) => {
  const state = await backend(page);
  await page.goto("/");
  const hosts = await openHosts(page, "subscriptions");
  const card = hosts.locator('.subscription-panel[data-uuid="c0000001"]');
  await expand(card);
  const first = card.locator(".subscription-rule").filter({ hasText: "162.159.138.232" });
  const second = card.locator(".subscription-rule").filter({ hasText: "162.159.137.232" });
  await expect(first.getByRole("switch")).toBeChecked();
  await first.getByRole("switch").click();
  await expect(first.getByRole("switch")).not.toBeChecked();
  await expect(second.getByRole("switch")).toBeChecked();
  expect(state.subscriptionWrites).toEqual([]);
  const save = page.locator("#save-host-subscriptions");
  await save.click();
  await expect.poll(() => state.subscriptionWrites.length).toBe(1);
  await expect(save).toBeDisabled();
  expect(
    state.subscriptionWrites[0].subscriptions[0].rules.map(({ address, enable }) => ({
      address,
      enable,
    })),
  ).toEqual([
    { address: "162.159.138.232", enable: false },
    { address: "162.159.137.232", enable: true },
  ]);

  state.source = [sourceRules()[1]];
  const sync = card.locator(".action.sync button");
  await sync.click();
  await expect.poll(() => state.syncs).toBe(1);
  await expect(first).toHaveCount(0);
  expect(state.subscriptions[0].overrides).toContainEqual({
    rule: "discord.com",
    address: "162.159.138.232",
    enable: false,
  });
  state.source = sourceRules();
  await sync.click();
  await expect.poll(() => state.syncs).toBe(2);
  await expect(first.getByRole("switch")).not.toBeChecked();
  await expect(second.getByRole("switch")).toBeChecked();
  await expect(save).toBeDisabled();
  expect(state.subscriptionWrites).toHaveLength(1);
  expect(writesToRouting(state)).toEqual([]);
  expect(state.unexpected).toEqual([]);
});

test("a subscription background-update conflict reloads canonical rows without discarding local edits", async ({
  page,
}) => {
  const state = await backend(page);
  await page.goto("/");
  const hosts = await openHosts(page, "subscriptions");
  const card = hosts.locator('.subscription-panel[data-uuid="c0000001"]');
  await expand(card);
  const name = card.getByPlaceholder("subscription name...", { exact: true });
  const first = card.locator(".subscription-rule").filter({ hasText: "162.159.138.232" });
  await name.fill("Flowseal local draft");
  await first.getByRole("switch").click();
  const originalTimestamp = state.subscriptions[0].lastUpdate;
  state.subscriptions[0].lastUpdate += 3600;
  state.subscriptions[0].rules.push({
    id: "c1000003",
    rule: "added.example",
    address: "192.0.2.10",
    enable: true,
  });
  const save = page.locator("#save-host-subscriptions");
  await save.click();
  await expect.poll(() => state.subscriptionWrites.length).toBe(1);
  await expect(name).toHaveValue("Flowseal local draft");
  await expect(first.getByRole("switch")).not.toBeChecked();
  expect(state.subscriptionWrites[0].subscriptions[0].lastUpdate).toBe(originalTimestamp);
  expect(state.subscriptions[0].name).toBe("Flowseal");
  expect(state.subscriptions[0].rules[0].enable).toBe(true);

  await hosts.getByRole("button", { name: "Retry", exact: true }).click();
  await expect(card.locator(".subscription-rule")).toHaveCount(3);
  await expect(card.getByText("added.example", { exact: true })).toBeVisible();
  await expect(name).toHaveValue("Flowseal local draft");
  await expect(first.getByRole("switch")).not.toBeChecked();
  await expect(save).toBeEnabled();
  await save.click();
  await expect.poll(() => state.subscriptionWrites.length).toBe(2);
  await expect(save).toBeDisabled();
  expect(state.subscriptionWrites[1].subscriptions[0].lastUpdate).toBe(originalTimestamp + 3600);
  expect(state.subscriptionWrites[1].subscriptions[0].rules).toHaveLength(3);
  expect(state.subscriptions[0].name).toBe("Flowseal local draft");
  expect(state.subscriptions[0].rules[0].enable).toBe(false);
  expect(writesToRouting(state)).toEqual([]);
  expect(state.unexpected).toEqual([]);
});

for (const failure of ["server", "conflict", "network", "malformed"] as const) {
  test(`hosts ${failure} save failure retains the editable draft for retry`, async ({ page }) => {
    const state = await backend(page);
    state.failure = failure;
    await page.goto("/");
    const hosts = await openHosts(page);
    const field = hosts.getByRole("textbox", { name: "IP address", exact: true });
    const save = page.locator("#save-host-groups");
    await field.fill("149.154.167.221");
    await save.click();
    await expect.poll(() => state.groupWrites.length).toBe(1);
    await expect(save).toBeEnabled();
    await expect(field).toHaveValue("149.154.167.221");
    expect(state.groups[0].rules[0].address).toBe("149.154.167.220");
    await expect(page.getByText("Saved", { exact: true })).toHaveCount(0);
    await save.click();
    await expect.poll(() => state.groupWrites.length).toBe(2);
    await expect(save).toBeDisabled();
    expect(state.groupWrites[1]).toEqual(state.groupWrites[0]);
    expect(state.diskGroups[0].rules[0].address).toBe("149.154.167.221");
    expect(writesToRouting(state)).toEqual([]);
    expect(state.unexpected).toEqual([]);
  });
}

test("an applied hosts disk failure remains retryable until persistence succeeds", async ({
  page,
}) => {
  const state = await backend(page);
  state.failure = "persistence";
  await page.goto("/");
  const hosts = await openHosts(page);
  await hosts.getByRole("textbox", { name: "IP address", exact: true }).fill("149.154.167.221");
  const save = page.locator("#save-host-groups");
  await save.click();
  await expect.poll(() => state.groupWrites.length).toBe(1);
  await expect(save).toBeEnabled();
  expect(state.groups[0].rules[0].address).toBe("149.154.167.221");
  expect(state.diskGroups[0].rules[0].address).toBe("149.154.167.220");
  await save.click();
  await expect.poll(() => state.groupWrites.length).toBe(2);
  await expect(save).toBeDisabled();
  expect(state.diskGroups[0].rules[0].address).toBe("149.154.167.221");
  expect(state.unexpected).toEqual([]);
});

test("routing drafts survive nested and top-tab switches and an unrelated hosts save", async ({
  page,
}) => {
  const state = await backend(page);
  await page.goto("/");
  const routingCard = page.locator('.group[data-uuid="a0000001"]');
  await routingCard.getByPlaceholder("group name...", { exact: true }).fill("Routing draft");
  await expand(routingCard);
  await routingCard.getByPlaceholder("rule pattern...", { exact: true }).fill("draft.example");
  const routingTabs = page.getByRole("tablist", { name: "Routing", exact: true });
  await routingTabs.getByRole("tab", { name: "Subscriptions", exact: true }).click();
  await expect(page.locator('.subscription-panel[data-uuid="a0000002"]')).toBeVisible();
  const hosts = await openHosts(page);
  await hosts.getByRole("textbox", { name: "IP address", exact: true }).fill("149.154.167.221");
  await page.locator("#save-host-groups").click();
  await expect(page.locator("#save-host-groups")).toBeDisabled();
  await mainTabs(page).getByRole("tab", { name: "Settings", exact: true }).click();
  await expect(page.getByRole("button", { name: "Add profile", exact: true })).toBeVisible();
  await mainTabs(page).getByRole("tab", { name: "Routing", exact: true }).click();
  await expect(
    routingTabs.getByRole("tab", { name: "Subscriptions", exact: true }),
  ).toHaveAttribute("aria-selected", "true");
  await routingTabs.getByRole("tab", { name: "Groups", exact: true }).click();
  await expect(routingCard.getByPlaceholder("group name...", { exact: true })).toHaveValue(
    "Routing draft",
  );
  await expect(routingCard.getByPlaceholder("rule pattern...", { exact: true })).toHaveValue(
    "draft.example",
  );
  await expect(page.locator("#save-changes")).toBeEnabled();
  expect(state.groupWrites).toHaveLength(1);
  expect(writesToRouting(state)).toEqual([]);
  expect(state.unexpected).toEqual([]);
});

test("a standard Discord hosts list imports 24 independent address rows and copies unchanged", async ({
  page,
}) => {
  const state = await backend(page, { groups: [] });
  const names = [
    "discord.com",
    "updates.discord.com",
    "media.discordapp.net",
    "images-ext-1.discordapp.net",
    "images-ext-2.discordapp.net",
    "cdn.discordapp.com",
  ];
  const addresses = ["162.159.138.232", "162.159.137.232", "162.159.128.233", "162.159.135.232"];
  const text = names.flatMap((name) => addresses.map((address) => `${address} ${name}`)).join("\n");
  await page.goto("/");
  const hosts = await openHosts(page);
  await hosts.getByRole("button", { name: "Add Group", exact: true }).click();
  const card = hosts.locator(".group").first();
  await card.getByPlaceholder("group name...", { exact: true }).fill("Discord");
  await card.locator(".group-actions button:has(.lucide-list-plus)").click();
  const dialog = page.getByRole("dialog", { name: "Import Rule List", exact: true });
  await dialog.getByRole("textbox", { name: "Rule list or hosts text", exact: true }).fill(text);
  await dialog.getByRole("button", { name: "Import", exact: true }).click();
  await expect(dialog).toBeHidden();
  await expect(card.locator(".group-rules-header-column.total")).toHaveText("#24");
  await expect(card.locator(".duplicate-indicator")).toHaveCount(0);
  await expect(card.locator(".group-rules-header-column")).toHaveText([
    "#24",
    "IP address",
    "Type",
    "Pattern",
    "Enabled",
  ]);
  await expect(
    card.locator(".group-header").getByRole("textbox", { name: "IP address", exact: true }),
  ).toHaveCount(0);
  expect(state.groupWrites).toHaveLength(0);

  await page.evaluate(() => {
    document.execCommand = (command: string) => {
      if (command !== "copy") return false;
      const textarea = document.activeElement;
      if (!(textarea instanceof HTMLTextAreaElement)) return false;
      document.documentElement.dataset.hostsClipboard = textarea.value;
      return true;
    };
  });
  await card.locator(".group-actions button:has(.lucide-copy)").click();
  expect(await page.evaluate(() => document.documentElement.dataset.hostsClipboard)).toBe(text);
  const save = page.locator("#save-host-groups");
  await expect(save).not.toHaveAttribute("data-save-blocked", "true");
  await save.click();
  await expect.poll(() => state.groupWrites.length).toBe(1);
  await expect(save).toBeDisabled();
  const saved = state.groups[0];
  expect(saved.rules).toHaveLength(24);
  for (const name of names)
    expect(saved.rules.filter((rule) => rule.rule === name).map((rule) => rule.address)).toEqual(
      addresses,
    );
  expect(saved).not.toHaveProperty("ipv4");
  expect(saved.rules.every((rule) => !("name" in rule))).toBe(true);

  // Disable one pair, without disabling the other addresses for the same name.
  const row = card.locator(`.rule[data-uuid="${saved.rules[0].id}"]`);
  await row.getByRole("switch").click();
  await save.click();
  await expect.poll(() => state.groupWrites.length).toBe(2);
  expect(state.groups[0].rules.slice(0, 4).map((rule) => rule.enable)).toEqual([
    false,
    true,
    true,
    true,
  ]);
  await page.reload();
  await openHosts(page);
  await expect(card.locator(".group-rules-header-column.total")).toHaveText("#24");
  await expect(row.getByRole("switch")).toHaveAttribute("aria-checked", "false");
  expect(writesToRouting(state)).toEqual([]);
  expect(state.unexpected).toEqual([]);
});

test("per-rule IP fields fit full IPv6 and keep column geometry on desktop and mobile", async ({
  page,
}) => {
  const group = hostGroup();
  const longest = "ffff:ffff:ffff:ffff:ffff:ffff:255.255.255.255";
  expect(longest).toHaveLength(45);
  const short = "149.154.167.220";
  group.rules[0].address = short;
  const state = await backend(page, { groups: [group] });
  await page.goto("/");
  const hosts = await openHosts(page);
  const card = hosts.locator(".group").first();
  const field = card.getByRole("textbox", { name: "IP address", exact: true });
  await page.evaluate(async () => {
    await document.fonts.ready;
  });
  const headers = card.locator(".group-rules-header-column");
  await expect(headers).toHaveText(["#1", "IP address", "Type", "Pattern", "Enabled"]);
  const shortWidth = await headers.nth(1).evaluate((node) => node.getBoundingClientRect().width);
  await field.fill(longest);
  await expect
    .poll(() => headers.nth(1).evaluate((node) => node.getBoundingClientRect().width))
    .toBeGreaterThan(shortWidth);
  for (const width of [1280, 390]) {
    await page.setViewportSize({ width, height: 900 });
    await expect(field).toHaveValue(longest);
    await expect
      .poll(() => field.evaluate((node: HTMLInputElement) => node.scrollWidth <= node.clientWidth))
      .toBe(true);
    expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth + 1)).toBe(
      true,
    );
    const scroll = card.locator(".wide-name-column").first();
    if (width === 1280) {
      const offsets = await card.evaluate((node) => {
        const headers = [...node.querySelectorAll(".group-rules-header-column")].slice(1, 4);
        const cells = [".name", ".type", ".pattern"].map(
          (selector) => node.querySelector(`.rule-row ${selector}`)!,
        );
        return headers.map((header, index) =>
          Math.abs(header.getBoundingClientRect().left - cells[index].getBoundingClientRect().left),
        );
      });
      expect(offsets.every((offset) => offset < 2)).toBe(true);
    } else {
      await expect(card.locator(".rule-row .label")).toHaveText(["IP address", "Type", "Pattern"]);
      expect(await scroll.evaluate((node) => node.scrollWidth > node.clientWidth)).toBe(true);
      await scroll.evaluate((node) => {
        node.scrollLeft = node.scrollWidth;
      });
      const actions = card.locator(".rule .actions");
      const enabled = actions.getByRole("switch");
      const remove = actions.getByRole("button");
      await expect(enabled).toBeVisible();
      await expect(remove).toBeVisible();
      await expect(enabled).toBeInViewport({ ratio: 1 });
      await expect(remove).toBeInViewport({ ratio: 1 });
      await scroll.evaluate((node) => {
        node.scrollLeft = 0;
      });
    }
  }
  // Removing the long address releases the reserved width again. The
  // ordinary IPv4 list should fit a phone without horizontal page scrolling.
  await field.fill(short);
  await expect
    .poll(() =>
      card
        .locator(".wide-name-column")
        .first()
        .evaluate((node) => node.scrollWidth - node.clientWidth),
    )
    .toBeLessThanOrEqual(1);
  await expect
    .poll(() => field.evaluate((node: HTMLInputElement) => node.scrollWidth <= node.clientWidth))
    .toBe(true);
  await page.setViewportSize({ width: 1280, height: 900 });
  await expect
    .poll(() => headers.nth(1).evaluate((node) => node.getBoundingClientRect().width))
    .toBeCloseTo(shortWidth, 0);
  expect(state.groupWrites).toHaveLength(0);
  expect(state.unexpected).toEqual([]);
});
