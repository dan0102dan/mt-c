import fs from "fs";
import path from "path";
import { expect, test, type Locator, type Page } from "@playwright/test";

import type { HostGroup, HostsConfig, HostSubscription } from "../../src/modules/hosts/hosts-data";
import type { buildSubscriptionUpdate } from "../../src/modules/subscriptions/subscription-payload";
import type { Group } from "../../src/types";
import { GroupsPage } from "./pages/GroupsPage";

const makeGroup = (id: string, name: string) => ({
  id,
  name,
  rules: [],
  color: "#123456",
  enable: true,
  interface: "wg0",
  priority: 100,
});
const makeSubscription = (id: string, name: string) => ({
  id,
  name,
  url: `https://example.org/${id}`,
  interface: "wg0",
  enable: true,
  priority: 100,
  interval: 86400,
  lastUpdate: 1,
  overrides: [],
  rules: [],
});
const makeHostGroup = (id: string, name: string): HostGroup => ({
  id,
  name,
  color: "#123456",
  enable: true,
  priority: 300,
  rules: [
    {
      id: `${id[0]}1${id.slice(2)}`,
      rule: "example.org",
      address: "192.0.2.10",
      type: "namespace",
      enable: true,
    },
  ],
});
const makeHostSubscription = (id: string, name: string): HostSubscription => ({
  id,
  name,
  url: `https://example.org/${id}/hosts`,
  fetchInterface: "wg0",
  enable: true,
  priority: 100,
  interval: 86400,
  lastUpdate: 0,
  rules: [
    { id: `${id[0]}1${id.slice(2)}`, rule: "example.net", address: "2001:db8::10", enable: true },
  ],
  overrides: [],
});
async function openTransfer(page: Page, payload: unknown, label = "Import Config") {
  const chooser = page.waitForEvent("filechooser");
  await page.getByRole("button", { name: label, exact: true }).click();
  await (
    await chooser
  ).setFiles({
    name: "config.mtrickle",
    mimeType: "application/json",
    buffer: Buffer.from(JSON.stringify(payload)),
  });
  const dialog = page.getByRole("dialog");
  await expect(dialog).toBeVisible();
  return dialog;
}
async function expectInputValues(inputs: Locator, values: string[]) {
  await expect(inputs).toHaveCount(values.length);
  for (const [index, value] of values.entries()) await expect(inputs.nth(index)).toHaveValue(value);
}

async function showPage(page: Page, name: string) {
  const menu = page.locator(".mobile-dropdown-btn");
  await expect(menu).toBeAttached();
  if ((await menu.isVisible()) && (await menu.getAttribute("aria-expanded")) !== "true")
    await menu.click();
  if (["Groups", "Subscriptions", "Группы", "Подписки"].includes(name))
    await page
      .getByRole("tab", {
        name: name === "Группы" || name === "Подписки" ? "Маршрутизация" : "Routing",
        exact: true,
      })
      .click();
  await page.getByRole("tab", { name, exact: true }).click();
}

async function showImportRouting(dialog: Locator, section: "Groups" | "Subscriptions") {
  await dialog
    .getByRole("tablist", { name: "Import sections", exact: true })
    .getByRole("tab", { name: "Routing", exact: true })
    .click();
  await dialog
    .getByRole("tablist", { name: "Routing", exact: true })
    .getByRole("tab", { name: section, exact: true })
    .click();
}

async function saveImported(page: Page) {
  const save = page.locator(
    "#save-changes:visible, #save-subscriptions:visible, #save-settings:visible, #save-host-groups:visible, #save-host-subscriptions:visible",
  );
  await expect(save).toBeEnabled();
  await save.click();
  await expect(save).toHaveAttribute("aria-busy", "false");
  await expect(save).toBeDisabled();
}

test.afterEach(async ({ page }) => {
  expect((await page.pageErrors({ filter: "all" })).map((error) => error.message)).toEqual([]);
});

test.describe("Import/Export", () => {
  let groupsPage: GroupsPage;
  let serverGroups: any[];
  let serverSubs: any[];
  let serverProfiles: any[];
  let serverHosts: HostsConfig;
  let applied = 0;

  test.beforeEach(async ({ page }) => {
    serverGroups = [];
    applied = 0;
    groupsPage = new GroupsPage(page);
    const app = {
      httpWeb: {
        enabled: true,
        auth: { enabled: false },
        host: { address: "127.0.0.1", port: 6969 },
        skin: "",
      },
      dnsProxy: {
        host: { address: "0.0.0.0", port: 53 },
        upstream: { address: "8.8.8.8", port: 53 },
        disableRemap53: false,
        disableFakePTR: false,
        disableDropAAAA: false,
        maxIdleConns: 128,
        maxConcurrent: 128,
        timeout: "10s",
      },
      netfilter: {
        iptables: { chainPrefix: "MT_" },
        ipset: { tablePrefix: "mt_", additionalTTL: "30s" },
        disableIPv4: false,
        disableIPv6: false,
        startMarkTableIndex: 150,
      },
      link: [],
      showAllInterfaces: false,
      logLevel: "info",
    };
    serverSubs = [];
    serverProfiles = [];
    serverHosts = { groups: [], subscriptions: [] };
    await page.route("**/auth", async (route) => route.fulfill({ json: { enabled: false } }));
    await page.route("**/groups?with_rules=true", async (route) =>
      route.fulfill({ json: { groups: serverGroups } }),
    );
    await page.route("**/subscriptions", async (route) => {
      if (route.request().method() === "PUT") {
        serverSubs = route
          .request()
          .postDataJSON()
          .subscriptions.map((item: ReturnType<typeof buildSubscriptionUpdate>) => {
            const old = serverSubs.find((sub) => sub.id === item.id);
            const overrides = new Map<string, { rule: string; type?: string; enable?: boolean }>(
              (old?.overrides ?? []).map((entry: { rule: string }) => [entry.rule, entry]),
            );
            for (const change of item.ruleChanges ?? [])
              overrides.set(change.rule, {
                ...overrides.get(change.rule),
                rule: change.rule,
                ...(change.type !== change.previousType ? { type: change.type } : {}),
                ...(change.enable !== change.previousEnable ? { enable: change.enable } : {}),
              });
            return {
              ...old,
              ...item,
              overrides: [...overrides.values()],
              rules: (old?.rules ?? []).map((rule: { id: string }) => {
                const change = item.ruleChanges?.find(
                  (entry: { id: string }) => entry.id === rule.id,
                );
                return change ? { ...rule, type: change.type, enable: change.enable } : rule;
              }),
            };
          });
      }
      await route.fulfill({ json: { subscriptions: serverSubs } });
    });
    await page.route("**/profiles", async (route) => {
      if (route.request().method() === "PUT")
        serverProfiles = route.request().postDataJSON().profiles;
      await route.fulfill({ json: { profiles: serverProfiles } });
    });
    await page.route("**/hosts/groups", (route) =>
      route.fulfill({ json: { groups: serverHosts.groups } }),
    );
    await page.route("**/hosts/subscriptions", (route) =>
      route.fulfill({ json: { subscriptions: serverHosts.subscriptions } }),
    );
    await page.route("**/system/interfaces", async (route) =>
      route.fulfill({ json: { interfaces: [{ id: "wg0" }, { id: "blackhole" }] } }),
    );
    await page.route("**/system/config/snapshot", async (route) =>
      route.fulfill({
        json: {
          revision: String(applied),
          config: {
            configVersion: "0.8.5",
            app,
            groups: serverGroups.map((group) => ({ ...group, priority: group.priority ?? 300 })),
            profiles: serverProfiles.map((profile) => ({
              on_unavailable: "blackhole",
              ...profile,
            })),
            subscriptions: serverSubs.map(({ lastUpdate, ...subscription }) => ({
              ...subscription,
              last_update: subscription.last_update ?? lastUpdate ?? 0,
            })),
            hosts: {
              groups: serverHosts.groups,
              subscriptions: serverHosts.subscriptions.map(
                ({ lastUpdate, fetchInterface, ...subscription }) => ({
                  ...subscription,
                  last_update: lastUpdate,
                  fetch_interface: fetchInterface,
                }),
              ),
            },
          },
        },
      }),
    );
    await page.route("**/system/config/apply", async (route) => {
      const body = route.request().postDataJSON();
      if (body.revision !== String(applied)) {
        await route.fulfill({ status: 409, json: { error: "preview stale" } });
        return;
      }
      serverGroups = body.config.groups;
      serverProfiles = body.config.profiles;
      serverSubs = body.config.subscriptions.map((s: any) => ({
        ...s,
        lastUpdate: s.last_update ?? 0,
        rules: (
          s.rules ??
          serverSubs.find((old) => old.id === s.id && old.url === s.url)?.rules ??
          []
        ).map((rule: { rule: string }) => ({
          ...rule,
          ...(s.overrides ?? []).find((override: { rule: string }) => override.rule === rule.rule),
        })),
      }));
      if (body.config.hosts) {
        serverHosts = {
          groups: body.config.hosts.groups,
          subscriptions: body.config.hosts.subscriptions.map(
            ({
              last_update,
              fetch_interface,
              ...subscription
            }: {
              last_update: number;
              fetch_interface?: string;
            } & Omit<HostSubscription, "lastUpdate" | "fetchInterface">) => ({
              ...subscription,
              lastUpdate: last_update,
              ...(fetch_interface ? { fetchInterface: fetch_interface } : {}),
            }),
          ),
        };
      }
      Object.assign(app, body.config.app);
      applied++;
      await route.fulfill({ json: { ok: true } });
    });
    await groupsPage.goto();
  });

  for (const width of [1280, 390]) {
    test(`Import reports an unchanged selection without claiming success at ${width}px`, async ({
      page,
    }) => {
      await page.setViewportSize({ width, height: width === 390 ? 844 : 900 });
      serverGroups = [makeGroup("11223344", "Existing")];
      await page.reload();
      await showPage(page, "Settings");
      const dialog = await openTransfer(page, { profiles: [] });
      const apply = dialog.getByRole("button", { name: "Import", exact: true });
      await expect(apply).toBeEnabled();
      await apply.click();
      await expect(dialog).toHaveCount(0);
      await expect(page.getByText("No changes to import", { exact: true })).toBeVisible();
      await expect(page.getByText("Configuration imported", { exact: true })).toHaveCount(0);
      expect(applied).toBe(0);
      expect(serverGroups[0].name).toBe("Existing");
    });

    test(`a rejected save retains the imported draft and reports the error at ${width}px`, async ({
      page,
    }) => {
      await page.setViewportSize({ width, height: width === 390 ? 844 : 900 });
      await page.route("**/system/config/apply", (route) =>
        route.fulfill({ status: 409, json: { error: "stale config preview" } }),
      );
      const dialog = await openTransfer(page, { groups: [makeGroup("11223344", "Imported")] });
      await dialog.getByRole("button", { name: "Import", exact: true }).click();
      await expect(dialog).toHaveCount(0);
      expect(applied).toBe(0);
      await groupsPage.save();
      const error = page.getByText(
        "Configuration changed on the server. Reload before saving; your draft is unchanged.",
        { exact: true },
      );
      await expect(error).toBeVisible();
      await expect(page.locator("input.group-name")).toHaveValue("Imported");
      await expect(groupsPage.saveButton).toBeEnabled();
      expect(applied).toBe(0);
    });

    test(`unselected broken references do not block import and long hints fit at ${width}px`, async ({
      page,
    }) => {
      await page.setViewportSize({ width, height: width === 390 ? 844 : 900 });
      serverGroups = [{ ...makeGroup("11223344", "Existing broken group"), profile: "missing" }];
      const existingProfile = {
        id: "existing",
        name: "Unchanged VPN",
        interfaces: ["wg0"],
        on_unavailable: "blackhole",
      };
      serverProfiles = [existingProfile];
      await page.reload();
      await showPage(page, "Settings");
      const groups = Array.from({ length: 20 }, (_, index) => ({
        ...makeGroup(
          (0x20000000 + index).toString(16),
          `Imported group ${index} ${"long name ".repeat(8)}`,
        ),
        profile: "missing",
      }));
      const dialog = await openTransfer(page, { groups, profiles: [existingProfile] });
      const apply = dialog.getByRole("button", { name: "Import", exact: true });
      // Settings is selected; neither the imported groups nor existing broken
      // references are being changed by the identical profile definition.
      await expect(apply).not.toHaveAttribute("aria-description");
      await dialog.getByRole("button", { name: "Reset", exact: true }).click();
      await expect(apply).not.toHaveAttribute("aria-description");
      await expect(apply).toBeDisabled();
      await showImportRouting(dialog, "Groups");
      await dialog.getByRole("button", { name: "All", exact: true }).click();
      await expect(apply).toHaveAccessibleDescription(/Routing profiles are missing/);
      const trigger = dialog.locator('[role="tooltip"]').filter({
        has: page.getByRole("button", { name: "Import", exact: true }),
      });
      await trigger.hover();
      const tooltip = page.locator("#global-tooltip");
      await expect(tooltip).toBeVisible();
      await expect(tooltip).toContainText("Routing profiles are missing");
      await expect(tooltip).not.toContainText("Existing broken group");
      const box = (await tooltip.boundingBox())!;
      expect(box.x).toBeGreaterThanOrEqual(0);
      expect(box.y).toBeGreaterThanOrEqual(0);
      expect(box.x + box.width).toBeLessThanOrEqual(width);
      expect(box.y + box.height).toBeLessThanOrEqual(width === 390 ? 844 : 900);
      expect(
        await tooltip.evaluate((element) => element.scrollWidth - element.clientWidth),
      ).toBeLessThanOrEqual(1);
      expect(
        await tooltip.evaluate((element) => +getComputedStyle(element).zIndex),
      ).toBeGreaterThan(await dialog.evaluate((element) => +getComputedStyle(element).zIndex));
      await page.screenshot({ path: test.info().outputPath("long-import-tooltip.png") });
      await dialog.getByRole("button", { name: "Reset", exact: true }).click();
      await expect(apply).not.toHaveAttribute("aria-description");
      await trigger.hover();
      await expect(tooltip).toHaveText("Import");
      expect(applied).toBe(0);
    });

    for (const section of ["groups", "subscriptions", "profiles"] as const) {
      test(`replace clears only the selected empty ${section} section at ${width}px`, async ({
        page,
      }) => {
        await page.setViewportSize({ width, height: width === 390 ? 844 : 900 });
        serverGroups = [makeGroup("11223344", "Existing group")];
        serverSubs = [makeSubscription("22334455", "Existing subscription")];
        serverProfiles = [{ id: "vpn", name: "VPN", interfaces: ["wg0"] }];
        await page.reload();
        const tab =
          section === "profiles" ? "Settings" : section === "groups" ? "Groups" : "Subscriptions";
        await showPage(page, tab);
        const dialog = await openTransfer(page, { groups: [], subscriptions: [], profiles: [] });
        const name = section === "profiles" ? "Profiles" : tab;
        const empty = dialog.getByRole("checkbox", { name, exact: true });
        const apply = dialog.getByRole("button", { name: "Import", exact: true });
        await expect(empty).toBeChecked();
        await expect(apply).toBeEnabled(); // A valid no-op can still complete the dialog.
        await dialog.getByRole("switch", { name: "Replace", exact: true }).click();
        await expect(apply).toBeEnabled();
        await dialog.getByRole("button", { name: "Reset", exact: true }).click();
        await expect(empty).not.toBeChecked();
        await expect(apply).toBeDisabled();
        await dialog.getByRole("button", { name: "All", exact: true }).click();
        await expect(empty).toBeChecked();
        await expect(apply).toBeEnabled();
        await apply.click();
        await expect(dialog).toHaveCount(0);
        expect(applied).toBe(0);
        expect(serverGroups).toHaveLength(1);
        expect(serverSubs).toHaveLength(1);
        expect(serverProfiles).toHaveLength(1);
        await saveImported(page);
        expect(applied).toBe(1);
        expect(serverGroups).toHaveLength(section === "groups" ? 0 : 1);
        expect(serverSubs).toHaveLength(section === "subscriptions" ? 0 : 1);
        expect(serverProfiles).toHaveLength(section === "profiles" ? 0 : 1);
        await page.reload();
        expect(applied).toBe(1);
      });
    }
    for (const source of ["groups", "subscriptions"] as const) {
      for (const empty of [false, true]) {
        test(`Hosts Replace imports only selected ${empty ? "empty " : ""}${source} at ${width}px`, async ({
          page,
        }) => {
          await page.setViewportSize({ width, height: width === 390 ? 844 : 900 });
          serverGroups = [makeGroup("11223344", "Routing group")];
          serverHosts = {
            groups: [makeHostGroup("b0000001", "Existing hosts group")],
            subscriptions: [
              { ...makeHostSubscription("c0000001", "Existing hosts subscription"), lastUpdate: 1 },
            ],
          };
          const before = structuredClone(serverHosts);
          const incoming: HostsConfig = empty
            ? { groups: [], subscriptions: [] }
            : {
                groups: [makeHostGroup("b0000002", "Imported hosts group")],
                subscriptions: [makeHostSubscription("c0000002", "Imported hosts subscription")],
              };
          await page.reload();
          await showPage(page, "Domain addresses");
          const sourceName = source === "groups" ? "Groups" : "Subscriptions";
          const other = source === "groups" ? "subscriptions" : "groups";
          const otherName = source === "groups" ? "Subscriptions" : "Groups";
          await page
            .getByRole("tablist", { name: "Domain address sources", exact: true })
            .getByRole("tab", { name: sourceName, exact: true })
            .click();
          const dialog = await openTransfer(page, { hosts: incoming });
          const sections = dialog.getByRole("tablist", { name: "Import sections", exact: true });
          const hostsTab = sections.getByRole("tab", { name: "Domain addresses", exact: true });
          const sources = dialog.getByRole("tablist", {
            name: "Domain address sources",
            exact: true,
          });
          await expect(hostsTab).toHaveAttribute("aria-selected", "true");
          await expect(sources.getByRole("tab", { name: sourceName, exact: true })).toHaveAttribute(
            "aria-selected",
            "true",
          );
          const selected = dialog.getByRole("checkbox", {
            name: empty ? sourceName : incoming[source][0].name,
            exact: true,
          });
          await expect(selected).toBeChecked();
          await expect(dialog.getByText("1 / 1", { exact: true })).toBeVisible();
          await dialog.getByRole("button", { name: "Reset", exact: true }).click();
          await expect(dialog.getByRole("button", { name: "Import", exact: true })).toBeDisabled();
          await dialog.getByRole("button", { name: "All", exact: true }).click();
          await expect(selected).toBeChecked();
          await sources.getByRole("tab", { name: otherName, exact: true }).click();
          const unselected = dialog.getByRole("checkbox", {
            name: empty ? otherName : incoming[other][0].name,
            exact: true,
          });
          await expect(unselected).not.toBeChecked();
          await dialog.getByRole("button", { name: "All", exact: true }).click();
          await expect(hostsTab).toContainText("2");
          await dialog.getByRole("button", { name: "Reset", exact: true }).click();
          await expect(unselected).not.toBeChecked();
          await expect(hostsTab).toContainText("1");
          await sections.getByRole("tab", { name: "Routing", exact: true }).click();
          await expect(
            dialog.getByText("This file has no data for this section", { exact: true }),
          ).toBeVisible();
          await hostsTab.click();
          await expect(sources.getByRole("tab", { name: otherName, exact: true })).toHaveAttribute(
            "aria-selected",
            "true",
          );
          await sources.getByRole("tab", { name: sourceName, exact: true }).click();
          await expect(selected).toBeChecked();
          await dialog.getByRole("switch", { name: "Replace", exact: true }).click();
          await dialog.getByRole("button", { name: "Import", exact: true }).click();
          await expect(dialog).toHaveCount(0);
          expect(applied).toBe(0);
          expect(serverHosts).toEqual(before);
          await saveImported(page);
          expect(applied).toBe(1);
          expect(serverHosts[source]).toEqual(incoming[source]);
          expect(serverHosts[other]).toEqual(before[other]);
          expect(serverGroups.map((group) => group.name)).toEqual(["Routing group"]);
          await page.reload();
          expect(serverHosts[source]).toEqual(incoming[source]);
          expect(serverHosts[other]).toEqual(before[other]);
          expect(applied).toBe(1);
        });
      }
    }
    test(`Hosts subscription import falls back from an empty groups subtab at ${width}px`, async ({
      page,
    }) => {
      await page.setViewportSize({ width, height: width === 390 ? 844 : 900 });
      await showPage(page, "Domain addresses");
      await page
        .getByRole("tablist", { name: "Domain address sources", exact: true })
        .getByRole("tab", { name: "Groups", exact: true })
        .click();
      const dialog = await openTransfer(page, {
        hosts: {
          groups: [],
          subscriptions: [makeHostSubscription("c0000001", "Hosts subscription")],
        },
      });
      const sources = dialog.getByRole("tablist", {
        name: "Domain address sources",
        exact: true,
      });
      await expect(
        sources.getByRole("tab", { name: "Subscriptions", exact: true }),
      ).toHaveAttribute("aria-selected", "true");
      await expect(
        dialog.getByRole("checkbox", { name: "Hosts subscription", exact: true }),
      ).toBeChecked();
      await sources.getByRole("tab", { name: "Groups", exact: true }).click();
      await expect(dialog.getByRole("checkbox", { name: "Groups", exact: true })).not.toBeChecked();
      await dialog.getByRole("button", { name: "Cancel", exact: true }).click();
      expect(applied).toBe(0);
    });
    for (const language of ["en", "ru"] as const) {
      test(`transfer controls and notifications use ${language} at ${width}px`, async ({
        page,
      }) => {
        await page.setViewportSize({ width, height: width === 390 ? 844 : 900 });
        await page.evaluate(
          (language) => localStorage.setItem("locale", JSON.stringify({ value: language })),
          language,
        );
        await page.reload();
        const ru = language === "ru";
        const exportLabel = ru ? "Экспортировать конфиг" : "Export Config";
        const importLabel = ru ? "Импортировать конфиг" : "Import Config";
        for (const tab of ru
          ? ["Группы", "Подписки", "Настройки"]
          : ["Groups", "Subscriptions", "Settings"]) {
          await showPage(page, tab);
          await expect(page.getByRole("button", { name: exportLabel, exact: true })).toBeVisible();
          await expect(page.getByRole("button", { name: importLabel, exact: true })).toBeVisible();
        }
        await showPage(page, ru ? "Группы" : "Groups");
        await page.route("**/system/config/snapshot", (route) => route.fulfill({ json: {} }));
        await page.getByRole("button", { name: exportLabel, exact: true }).click();
        await expect(
          page.getByText(
            ru
              ? "Не удалось экспортировать текущую конфигурацию"
              : "Failed to export current configuration",
            { exact: true },
          ),
        ).toBeVisible();
        await page.unroute("**/system/config/snapshot");
        // Restore the existing snapshot mock after removing the failure override.
        await page.route("**/system/config/snapshot", (route) =>
          route.fulfill({
            json: {
              revision: String(applied),
              config: {
                configVersion: "0.8.5",
                app: {},
                groups: serverGroups,
                subscriptions: serverSubs,
                profiles: serverProfiles,
              },
            },
          }),
        );
        const chooser = page.waitForEvent("filechooser");
        await page.getByRole("button", { name: importLabel, exact: true }).click();
        await (
          await chooser
        ).setFiles({
          name: "invalid.mtrickle",
          mimeType: "application/json",
          buffer: Buffer.from('{"schemaVersion":2,"groups":[]}'),
        });
        await expect(
          page.getByText(ru ? "Некорректный файл конфигурации" : "Invalid config file", {
            exact: true,
          }),
        ).toBeVisible();
        const dialog = await openTransfer(
          page,
          { groups: [makeGroup("11223344", "Imported")] },
          importLabel,
        );
        const sections = dialog.getByRole("tablist", {
          name: ru ? "Разделы импорта" : "Import sections",
          exact: true,
        });
        const names = ru
          ? ["Маршрутизация", "Адреса доменов", "Настройки"]
          : ["Routing", "Domain addresses", "Settings"];
        await expect(sections.getByRole("tab")).toHaveCount(3);
        for (const [index, name] of names.entries())
          await expect(sections.getByRole("tab").nth(index)).toHaveAccessibleName(name);
        const routing = dialog.getByRole("tablist", {
          name: ru ? "Маршрутизация" : "Routing",
          exact: true,
        });
        await expect(routing.getByRole("tab")).toHaveCount(2);
        await expect(
          routing.getByRole("tab", { name: ru ? "Группы" : "Groups", exact: true }),
        ).toHaveAttribute("aria-selected", "true");
        await expect(
          routing.getByRole("tab", { name: ru ? "Подписки" : "Subscriptions", exact: true }),
        ).toBeVisible();
        await dialog
          .getByRole("button", { name: ru ? "Импортировать" : "Import", exact: true })
          .click();
        await expect(dialog).toHaveCount(0);
        await expect(
          page.getByText(ru ? "Конфигурация импортирована" : "Configuration imported", {
            exact: true,
          }),
        ).toBeVisible();
        expect(applied).toBe(0);
        await saveImported(page);
        expect(serverGroups[0].name).toBe("Imported");
      });
    }
  }

  test("exports unsaved group draft immediately, without confirmation", async ({ page }) => {
    await groupsPage.createGroup();
    const downloadPromise = page.waitForEvent("download");
    await page.locator(".group-controls-actions button").nth(2).click();
    const download = await downloadPromise;
    expect(download.suggestedFilename()).toBe("config.mtrickle");
    const payload = JSON.parse(fs.readFileSync(await download.path(), "utf8"));
    expect(payload.format).toBe("mt-c-config");
    expect(payload.groups.length).toBe(1);
    expect(payload).toHaveProperty("profiles");
    expect(payload).toHaveProperty("subscriptions");
    expect(payload).not.toHaveProperty("settings");
    expect(payload.subscriptions).toEqual([]);
    expect(payload.profiles).toEqual([]);
    expect(applied).toBe(0);
    await expect(page.getByRole("dialog")).toHaveCount(0);
  });

  test("append preserves group and nested rule drafts and saves against the new baseline", async ({
    page,
  }) => {
    serverGroups = [
      {
        ...makeGroup("11223344", "Existing"),
        rules: [
          {
            id: "22334455",
            name: "Saved rule",
            rule: "example.org",
            type: "namespace",
            enable: true,
          },
        ],
      },
    ];
    await page.reload();
    await groupsPage.setGroupName(0, "Unsaved name");
    await page.locator(".group-header [data-collapsible-trigger]").click();
    await groupsPage.setRuleName(0, 0, "Unsaved rule");
    const dialog = await openTransfer(page, { groups: [makeGroup("55667788", "Imported")] });
    await dialog.getByRole("button", { name: "Import", exact: true }).click();
    await expect(dialog).toHaveCount(0);
    await expect(page.locator(".groups-page .group-list")).toBeVisible();
    await expectInputValues(page.locator("input.group-name"), ["Unsaved name", "Imported"]);
    await expect(page.locator(".rule .name input")).toHaveValue("Unsaved rule");
    expect(serverGroups[0].name).toBe("Existing");
    expect(serverGroups[0].rules[0].name).toBe("Saved rule");
    await expect(groupsPage.saveButton).toBeEnabled();

    const saved = page.waitForRequest(
      (request) => request.method() === "POST" && request.url().endsWith("/system/config/apply"),
    );
    await saveImported(page);
    const payload = (await saved).postDataJSON();
    expect(payload.config.groups.map((group: { name: string }) => group.name)).toEqual([
      "Unsaved name",
      "Imported",
    ]);
    expect(payload.config.groups[0].rules[0]).toMatchObject({
      id: "22334455",
      name: "Unsaved rule",
      rule: "example.org",
      type: "namespace",
      enable: true,
    });
    expect(payload.config.groups[1].rules).toEqual([]);
    expect(applied).toBe(1);
    await page.reload();
    await expectInputValues(page.locator("input.group-name"), ["Unsaved name", "Imported"]);
  });

  test("explicit Replace overwrites an overlapping local draft without writing until Save", async ({
    page,
  }) => {
    serverGroups = [makeGroup("11223344", "Existing")];
    await page.reload();
    await groupsPage.setGroupName(0, "Unsaved name");
    const dialog = await openTransfer(page, {
      groups: [makeGroup("11223344", "Imported replacement")],
    });
    await dialog.getByRole("switch", { name: "Replace", exact: true }).click();
    await dialog.getByRole("button", { name: "Import", exact: true }).click();
    await expect(dialog).toHaveCount(0);
    expect(applied).toBe(0);
    expect(serverGroups[0].name).toBe("Existing");
    await expect(page.locator("input.group-name")).toHaveValue("Imported replacement");
    await expect(groupsPage.saveButton).toBeEnabled();
    await saveImported(page);
    expect(serverGroups[0].name).toBe("Imported replacement");
    await page.reload();
    await expect(page.locator("input.group-name")).toHaveValue("Imported replacement");
  });

  test("copied groups keep independent rule drafts and dirty indicators", async ({ page }) => {
    serverGroups = [
      {
        ...makeGroup("11223344", "Existing"),
        rules: [
          {
            id: "22334455",
            name: "Saved rule",
            rule: "example.org",
            type: "namespace",
            enable: true,
          },
        ],
      },
    ];
    await page.reload();
    const dialog = await openTransfer(page, {
      groups: [{ ...serverGroups[0], name: "Imported copy" }],
    });
    await dialog
      .locator('[data-select-trigger][aria-label="Resolve conflict for Imported copy"]')
      .click();
    await page.getByRole("option", { name: "Create a copy", exact: true }).click();
    await dialog.getByRole("button", { name: "Import", exact: true }).click();
    await expect(dialog).toHaveCount(0);
    await expect(page.locator(".groups-page .group-list")).toBeVisible();
    expect(serverGroups).toHaveLength(1);
    expect(applied).toBe(0);
    const pendingExport = page.waitForEvent("download");
    await page.getByRole("button", { name: "Export Config", exact: true }).click();
    const exported = JSON.parse(fs.readFileSync(await (await pendingExport).path(), "utf8"));
    expect(exported.groups).toHaveLength(2);
    expect(exported.groups[0].rules[0].id).not.toBe(exported.groups[1].rules[0].id);
    await page.locator(".group-header [data-collapsible-trigger]").nth(0).click();
    await page.locator(".group-header [data-collapsible-trigger]").nth(1).click();
    await groupsPage.setRuleName(0, 0, "Original draft");
    await groupsPage.setRuleName(1, 0, "Copied draft");
    await groupsPage.setRuleName(1, 0, "Saved rule");
    await expect(groupsPage.saveButton).toBeEnabled();
    await expect((await groupsPage.getRule(0, 0)).locator(".name input")).toHaveValue(
      "Original draft",
    );
  });

  test("an imported copy remaps IDs that belong to an unsaved local rule", async ({ page }) => {
    serverGroups = [makeGroup("11223344", "Existing")];
    await page.reload();
    await groupsPage.addRuleToGroup(0);
    await groupsPage.setRuleName(0, 0, "Local rule");
    await groupsPage.setRulePattern(0, 0, "local.example");
    const downloadPromise = page.waitForEvent("download");
    await page.locator(".group-controls-actions button[aria-label='Export Config']").click();
    const download = await downloadPromise;
    const exported = JSON.parse(fs.readFileSync(await download.path(), "utf8"));
    exported.groups[0].name = "Copy of Existing";
    const dialog = await openTransfer(page, exported);
    await dialog
      .locator('[data-select-trigger][aria-label="Resolve conflict for Copy of Existing"]')
      .click();
    await page.getByRole("option", { name: "Create a copy", exact: true }).click();
    await dialog.getByRole("button", { name: "Import", exact: true }).click();
    await expect(dialog).toHaveCount(0);
    expect(applied).toBe(0);
    expect(serverGroups).toHaveLength(1);
    expect(serverGroups[0].rules).toEqual([]);
    const copyExport = page.waitForEvent("download");
    await page.getByRole("button", { name: "Export Config", exact: true }).click();
    const copied = JSON.parse(fs.readFileSync(await (await copyExport).path(), "utf8"));
    expect(copied.groups).toHaveLength(2);
    const ruleIds = copied.groups.flatMap((entry: { rules: { id: string }[] }) =>
      entry.rules.map((rule) => rule.id),
    );
    expect(new Set(ruleIds).size).toBe(ruleIds.length);
    await expect((await groupsPage.getRule(0, 0)).locator(".name input")).toHaveValue("Local rule");
    await expect(groupsPage.saveButton).toBeEnabled();
    await saveImported(page);
    expect(serverGroups).toHaveLength(2);
    expect(serverGroups.every((entry) => entry.rules[0].name === "Local rule")).toBe(true);
  });

  test("append preserves subscription rule drafts without saving them in the import request", async ({
    page,
  }) => {
    serverSubs = [
      {
        ...makeSubscription("11223344", "Existing subscription"),
        rules: [{ id: "22334455", rule: "example.org", type: "namespace", enable: true }],
      },
    ];
    await page.reload();
    await page.getByRole("tab", { name: "Subscriptions", exact: true }).click();
    await page.locator(".subscription-name").fill("Unsaved subscription");
    await page.locator(".subscription-panel [data-collapsible-trigger]").click();
    await page.locator(".subscription-rule").getByRole("switch").click();
    const dialog = await openTransfer(page, {
      subscriptions: [makeSubscription("55667788", "Imported subscription")],
    });
    await dialog.getByRole("button", { name: "Import", exact: true }).click();
    await expect(dialog).toHaveCount(0);
    await expect(page.locator(".subscription-list:visible")).toBeVisible();
    await expectInputValues(page.locator(".subscription-name"), [
      "Unsaved subscription",
      "Imported subscription",
    ]);
    await expect(page.locator(".subscription-rule").getByRole("switch")).not.toBeChecked();
    expect(serverSubs[0].name).toBe("Existing subscription");
    expect(serverSubs[0].rules[0].enable).toBe(true);
    const saved = page.waitForRequest(
      (request) => request.method() === "POST" && request.url().endsWith("/system/config/apply"),
    );
    await saveImported(page);
    const payload = (await saved).postDataJSON();
    expect(payload.config.subscriptions.map((sub: { name: string }) => sub.name)).toEqual([
      "Unsaved subscription",
      "Imported subscription",
    ]);
    expect(payload.config.subscriptions[0].overrides).toEqual([
      { rule: "example.org", enable: false },
    ]);
    expect(payload.config.subscriptions[0]).not.toHaveProperty("rules");
    expect(payload.config.subscriptions[1].rules).toEqual([]);
    await expect(page.locator("#save-subscriptions")).toBeDisabled();
    const downloadPromise = page.waitForEvent("download");
    await page.locator(".subscription-controls-actions button[aria-label='Export Config']").click();
    const download = await downloadPromise;
    const exported = JSON.parse(fs.readFileSync(await download.path(), "utf8"));
    expect(exported.subscriptions[0].overrides).toEqual([{ rule: "example.org", enable: false }]);
  });

  test("append preserves an unrelated profile draft and its save baseline", async ({ page }) => {
    serverProfiles = [
      {
        id: "existing",
        name: "Existing profile",
        interfaces: ["wg0"],
        on_unavailable: "blackhole",
      },
    ];
    await page.reload();
    await page.getByRole("tab", { name: "Settings", exact: true }).click();
    await page.getByLabel("Profile name", { exact: true }).fill("Unsaved profile");
    const dialog = await openTransfer(page, {
      profiles: [
        {
          id: "imported",
          name: "Imported profile",
          interfaces: ["wg0"],
          on_unavailable: "blackhole",
        },
      ],
    });
    await dialog.getByRole("button", { name: "Import", exact: true }).click();
    await expect(dialog).toHaveCount(0);
    await expectInputValues(page.getByLabel("Profile name", { exact: true }), [
      "Unsaved profile",
      "Imported profile",
    ]);
    expect(serverProfiles.map((profile) => profile.name)).toEqual(["Existing profile"]);
    expect(applied).toBe(0);
    await expect(page.locator("#save-settings")).toBeEnabled();
    await page.locator("#save-settings").click();
    await expect(page.locator("#save-settings")).toBeDisabled();
    expect(serverProfiles.map((profile) => profile.name)).toEqual([
      "Unsaved profile",
      "Imported profile",
    ]);
  });

  test("export with an unfinished profile opens and lets the user import its valid groups", async ({
    page,
  }) => {
    serverGroups = [makeGroup("11223344", "Portable group")];
    await page.reload();
    await page.getByRole("tab", { name: "Settings", exact: true }).click();
    await page.getByRole("button", { name: "Add profile", exact: true }).click();
    const downloadPromise = page.waitForEvent("download");
    await page.locator(".settings-toolbar button[aria-label='Export Config']").click();
    const download = await downloadPromise;
    const payload = JSON.parse(fs.readFileSync(await download.path(), "utf8"));
    expect(payload.profiles).toEqual([expect.objectContaining({ name: "", interfaces: [] })]);

    serverGroups = [];
    await page.reload();
    await showPage(page, "Groups");
    const dialog = await openTransfer(page, payload);
    await expect(dialog.getByRole("button", { name: "Import", exact: true })).toBeEnabled();
    await dialog.getByRole("tab", { name: "Settings", exact: true }).click();
    const unfinished = dialog.getByRole("checkbox", { name: "Profiles 1", exact: true });
    await expect(unfinished).not.toBeChecked();
    await unfinished.check();
    await expect(dialog.getByRole("button", { name: "Import", exact: true })).toBeDisabled();
    await expect(
      dialog.getByRole("button", { name: "Import", exact: true }),
    ).toHaveAccessibleDescription(/Enter a profile name/);
    await unfinished.uncheck();
    await dialog.getByRole("button", { name: "Import", exact: true }).click();
    await expect(dialog).toHaveCount(0);
    expect(serverGroups).toEqual([]);
    expect(applied).toBe(0);
    await saveImported(page);
    expect(serverGroups[0].name).toBe("Portable group");
    expect(serverProfiles).toEqual([]);
  });

  test("an unfinished profile required by a selected group blocks apply", async ({ page }) => {
    const dialog = await openTransfer(page, {
      groups: [{ ...makeGroup("11223344", "Dependent group"), profile: "unfinished" }],
      profiles: [{ id: "unfinished", name: "", interfaces: [], on_unavailable: "blackhole" }],
    });
    await expect(dialog.getByRole("button", { name: "Import", exact: true })).toBeDisabled();
    await expect(
      dialog.getByRole("button", { name: "Import", exact: true }),
    ).toHaveAccessibleDescription(/Profile unfinished: Enter a profile name/);
    await dialog.getByRole("tab", { name: "Settings", exact: true }).click();
    await expect(
      dialog.getByRole("checkbox", { name: "Profiles 1", exact: true }),
    ).not.toBeChecked();
    expect(applied).toBe(0);
  });

  test("previews and applies legacy group-only import without erasing other sections", async ({
    page,
  }) => {
    const configData = {
      groups: [
        {
          id: "12345678",
          name: "Imported Group",
          rules: [],
          color: "#123456",
          enable: true,
          interface: "wg0",
        },
      ],
    };
    const filePath = path.join("tests", "e2e", "fixtures", "config.mtrickle");
    const fileChooserPromise = page.waitForEvent("filechooser");
    await page.locator(".group-controls-actions button").nth(1).click();
    const fileChooser = await fileChooserPromise;
    await fileChooser.setFiles({
      name: path.basename(filePath),
      mimeType: "application/json",
      buffer: Buffer.from(JSON.stringify(configData)),
    });

    const dialog = page.getByRole("dialog");
    await expect(dialog).toBeVisible();
    await expect(dialog.getByRole("heading", { name: "Import Config" })).toBeVisible();
    await expect(dialog.getByRole("tab", { name: "Groups", exact: true })).toBeVisible();
    await expect(dialog.getByText("Imported Group", { exact: true })).toBeVisible();
    expect(applied).toBe(0);
    await dialog.getByRole("button", { name: "Import", exact: true }).click();
    await expect(dialog).toHaveCount(0);
    await expect(page.locator(".group-wrapper")).toHaveCount(1);
    await expect(page.locator("input.group-name")).toHaveValue("Imported Group");
    expect(applied).toBe(0);
    await saveImported(page);
    expect(applied).toBe(1);
  });

  test("shows identical transfer actions on all three tabs", async ({ page }) => {
    for (const tab of ["groups", "subscriptions", "settings"]) {
      await page.locator(`[data-tabs-trigger][data-value="${tab}"]`).count();
    }
    await expect(
      page.locator(".group-controls-actions button[aria-label='Export Config']"),
    ).toHaveCount(1);
    await page.getByRole("tab", { name: /Подписки|Subscriptions/ }).click();
    await expect(
      page.locator(".subscription-controls-actions button[aria-label='Export Config']"),
    ).toBeVisible();
    await page.getByRole("tab", { name: /Настройки|Settings/ }).click();
    await expect(
      page.locator(".settings-toolbar button[aria-label='Export Config']"),
    ).toBeVisible();
  });

  for (const source of ["subscriptions", "settings"] as const) {
    test(`defaults to ${source} and preserves other server data and drafts`, async ({ page }) => {
      serverGroups = [
        {
          id: "33445566",
          name: "Existing",
          rules: [],
          color: "#123456",
          enable: true,
          interface: "wg0",
        },
      ];
      await page.reload();
      await page.locator("input.group-name").fill("Unsaved name");
      await page
        .getByRole("tab", {
          name: source === "settings" ? "Settings" : "Subscriptions",
          exact: true,
        })
        .click();
      const chooser = page.waitForEvent("filechooser");
      await page.getByRole("button", { name: "Import Config", exact: true }).click();
      await (
        await chooser
      ).setFiles({
        name: "config.mtrickle",
        mimeType: "application/json",
        buffer: Buffer.from(
          JSON.stringify({
            groups: [
              {
                id: "11223344",
                name: "Do not import",
                rules: [],
                color: "#123456",
                enable: true,
                interface: "wg0",
                profile: "p_missing",
              },
            ],
            subscriptions: [
              {
                id: "55667788",
                name: "Clouds",
                url: "https://example.org/list",
                interface: "wg0",
                enable: true,
                priority: 100,
                interval: 86400,
              },
            ],
            profiles: [
              { id: "vpn", name: "VPN", interfaces: ["wg0"], on_unavailable: "blackhole" },
            ],
            settings: { logLevel: "debug" },
          }),
        ),
      });
      const dialog = page.getByRole("dialog");
      const name = source === "settings" ? "Settings" : "Subscriptions";
      await expect(
        dialog.getByRole("tablist", { name: "Import sections", exact: true }).getByRole("tab", {
          name: source === "settings" ? "Settings" : "Routing",
          exact: true,
        }),
      ).toHaveAttribute("aria-selected", "true");
      await expect(dialog.getByRole("tab", { name, exact: true })).toHaveAttribute(
        "aria-selected",
        "true",
      );
      await expect(
        dialog.getByRole("checkbox", {
          name: source === "settings" ? "VPN" : "Clouds",
          exact: true,
        }),
      ).toBeChecked();
      await showImportRouting(dialog, "Groups");
      await expect(
        dialog.getByRole("checkbox", { name: "Do not import", exact: true }),
      ).not.toBeChecked();
      if (source === "settings") await dialog.getByRole("tab", { name, exact: true }).click();
      else await showImportRouting(dialog, "Subscriptions");
      await expect(dialog.getByRole("button", { name: "Import", exact: true })).toBeEnabled();
      const request = page.waitForRequest((req) => req.url().endsWith("/system/config/apply"));
      await dialog.getByRole("button", { name: "Import", exact: true }).click();
      await expect(dialog).toHaveCount(0);
      expect(applied).toBe(0);
      await saveImported(page);
      const payload = (await request).postDataJSON();
      expect(payload.config.groups.map((group: { name: string }) => group.name)).toEqual([
        "Existing",
      ]);
      expect(payload.config.subscriptions).toHaveLength(source === "subscriptions" ? 1 : 0);
      expect(payload.config.app.logLevel).toBe("info");
      expect(payload.config.profiles).toHaveLength(source === "settings" ? 1 : 0);
      await expect(dialog).toHaveCount(0);
      await showPage(page, "Groups");
      await expect(page.locator("input.group-name")).toHaveValue("Unsaved name");
    });
  }
  for (const width of [1280, 390]) {
    test(`selects individual objects from every section at ${width}px`, async ({ page }) => {
      await page.setViewportSize({ width, height: width === 390 ? 844 : 900 });
      serverGroups = [
        {
          id: "33445566",
          name: "Existing",
          rules: [],
          color: "#123456",
          enable: true,
          interface: "wg0",
        },
      ];
      await page.reload();
      const chooser = page.waitForEvent("filechooser");
      await page.locator(".group-controls-actions button").nth(1).click();
      await (
        await chooser
      ).setFiles({
        name: "config.mtrickle",
        mimeType: "application/json",
        buffer: Buffer.from(
          JSON.stringify({
            groups: [
              {
                id: "11223344",
                name: "Video",
                rules: [],
                color: "#123456",
                enable: true,
                interface: "wg0",
                profile: "vpn",
              },
              {
                id: "22334455",
                name: "Skip group",
                rules: [],
                color: "#123456",
                enable: true,
                interface: "wg0",
              },
            ],
            subscriptions: [
              {
                id: "55667788",
                name: "Clouds",
                url: "https://example.org/list",
                interface: "wg0",
                enable: true,
                priority: 100,
                interval: 86400,
              },
            ],
            profiles: [
              { id: "vpn", name: "VPN", interfaces: ["wg0"], on_unavailable: "blackhole" },
              { id: "spare", name: "Spare", interfaces: ["wg0"], on_unavailable: "blackhole" },
            ],
            settings: { logLevel: "debug" },
          }),
        ),
      });
      const dialog = page.getByRole("dialog");
      await expect(dialog.getByText("config.mtrickle", { exact: false })).toHaveCount(0);
      await expect(dialog.getByText("Will import:", { exact: false })).toHaveCount(0);
      await expect(dialog.getByRole("tablist").getByRole("checkbox")).toHaveCount(0);
      const sections = dialog.getByRole("tablist", { name: "Import sections", exact: true });
      await expect(sections.getByRole("tab")).toHaveCount(3);
      const routingTab = sections.getByRole("tab", { name: "Routing", exact: true });
      await expect(routingTab).toContainText("2");
      await routingTab.focus();
      const settingsTab = sections.getByRole("tab", { name: "Settings", exact: true });
      await page.keyboard.press("End");
      await expect(settingsTab).toHaveAttribute("aria-selected", "true");
      await expect(settingsTab).toBeFocused();
      await page.keyboard.press("Home");
      await expect(routingTab).toHaveAttribute("aria-selected", "true");
      await page.keyboard.press("ArrowLeft");
      await expect(settingsTab).toHaveAttribute("aria-selected", "true");
      await expect(settingsTab).toBeFocused();
      await page.keyboard.press("Home");
      await expect(routingTab).toHaveAttribute("aria-selected", "true");
      await page.keyboard.press("ArrowRight");
      await expect(
        sections.getByRole("tab", { name: "Domain addresses", exact: true }),
      ).toHaveAttribute("aria-selected", "true");
      await expect(
        dialog.getByText("This file has no data for this section", { exact: true }),
      ).toBeVisible();
      await page.keyboard.press("ArrowRight");
      await expect(settingsTab).toHaveAttribute("aria-selected", "true");
      await page.keyboard.press("Home");
      await expect(routingTab).toHaveAttribute("aria-selected", "true");
      const routing = dialog.getByRole("tablist", { name: "Routing", exact: true });
      const groupsTab = routing.getByRole("tab", { name: "Groups", exact: true });
      const subscriptionsTab = routing.getByRole("tab", { name: "Subscriptions", exact: true });
      await groupsTab.focus();
      await page.keyboard.press("ArrowRight");
      await expect(subscriptionsTab).toHaveAttribute("aria-selected", "true");
      await expect(routingTab).toHaveAttribute("aria-selected", "true");
      await expect(dialog.getByRole("checkbox", { name: "Clouds", exact: true })).not.toBeChecked();
      await page.keyboard.press("ArrowLeft");
      await expect(dialog.getByRole("checkbox", { name: "Video", exact: true })).toBeChecked();
      await expect(dialog.getByText("2 / 2", { exact: true })).toBeVisible();
      await dialog.getByRole("button", { name: "Reset", exact: true }).click();
      await expect(dialog.getByRole("checkbox", { name: "Video", exact: true })).not.toBeChecked();
      await expect(dialog.getByRole("button", { name: "Import", exact: true })).toBeDisabled();
      await dialog.getByRole("button", { name: "All", exact: true }).click();
      await dialog.getByRole("checkbox", { name: "Skip group", exact: true }).uncheck();
      await dialog.getByRole("tab", { name: "Settings", exact: true }).click();
      for (const name of ["VPN", "Spare"]) {
        await expect(dialog.getByRole("checkbox", { name, exact: true })).not.toBeChecked();
      }
      await expect(dialog.getByRole("checkbox", { name: "Log level", exact: true })).toHaveCount(0);
      await routingTab.click();
      await subscriptionsTab.click({ position: { x: 2, y: 2 } });
      await expect(dialog.getByRole("checkbox", { name: "Clouds", exact: true })).not.toBeChecked();
      await dialog.getByText("Clouds", { exact: true }).click();
      await expect(dialog.getByRole("checkbox", { name: "Clouds", exact: true })).toBeChecked();
      await dialog.getByRole("button", { name: "Reset", exact: true }).click();
      await expect(subscriptionsTab).toHaveAttribute("aria-selected", "true");
      await groupsTab.click();
      await expect(dialog.getByRole("checkbox", { name: "Video", exact: true })).toBeChecked();
      await expect(
        dialog.getByRole("checkbox", { name: "Skip group", exact: true }),
      ).not.toBeChecked();
      await subscriptionsTab.click();
      await expect(dialog.getByRole("checkbox", { name: "Clouds", exact: true })).not.toBeChecked();
      await dialog.getByRole("button", { name: "All", exact: true }).click();
      await expect(routingTab).toContainText("2");
      await dialog.getByRole("tab", { name: "Settings", exact: true }).click();
      await dialog.getByRole("button", { name: "All", exact: true }).click();
      await dialog.getByRole("button", { name: "Reset", exact: true }).click();
      await routingTab.click();
      await expect(subscriptionsTab).toHaveAttribute("aria-selected", "true");
      await expect(dialog.getByRole("checkbox", { name: "Clouds", exact: true })).toBeChecked();
      await groupsTab.click();
      await expect(dialog.getByRole("checkbox", { name: "Video", exact: true })).toBeChecked();
      await expect(
        dialog.getByRole("checkbox", { name: "Skip group", exact: true }),
      ).not.toBeChecked();
      for (const region of [
        dialog,
        dialog.locator(".import-config"),
        ...(await dialog.getByRole("tablist").all()),
      ]) {
        expect(
          await region.evaluate((element) => element.scrollWidth - element.clientWidth),
        ).toBeLessThanOrEqual(1);
      }
      if (width === 390) await dialog.getByRole("switch", { name: "Replace", exact: true }).click();
      // The selected group still brings its required profile, even when unchecked separately.
      const request = page.waitForRequest((req) => req.url().endsWith("/system/config/apply"));
      await dialog.getByRole("button", { name: "Import", exact: true }).click();
      await expect(dialog).toHaveCount(0);
      expect(applied).toBe(0);
      await saveImported(page);
      const payload = (await request).postDataJSON();
      expect(payload.config.groups.map((item: { name: string }) => item.name)).toEqual(
        width === 390 ? ["Video"] : ["Existing", "Video"],
      );
      expect(payload.config.subscriptions.map((item: { name: string }) => item.name)).toEqual([
        "Clouds",
      ]);
      expect(payload.config.profiles.map((item: { name: string }) => item.name)).toEqual(["VPN"]);
      expect(payload.config.app.logLevel).toBe("info");
      await expect(dialog).toHaveCount(0);
      expect(applied).toBe(1);
    });
  }
  for (const width of [1280, 390]) {
    test(`imports unavailable interfaces unchanged and allows editing at ${width}px`, async ({
      page,
    }) => {
      await page.setViewportSize({ width, height: width === 390 ? 844 : 900 });
      const chooser = page.waitForEvent("filechooser");
      await page.locator(".group-controls-actions button").nth(1).click();
      await (
        await chooser
      ).setFiles({
        name: "config.mtrickle",
        mimeType: "application/json",
        buffer: Buffer.from(
          JSON.stringify({
            groups: [
              {
                id: "12345678",
                name: "Imported Group",
                rules: [],
                color: "#123456",
                enable: true,
                interface: "mitun0",
              },
            ],
            subscriptions: [
              {
                id: "22334455",
                name: "Imported Subscription",
                url: "https://example.org/list",
                interface: "offline0",
                enable: true,
                priority: 100,
                interval: 86400,
              },
            ],
            profiles: [
              {
                id: "vpn",
                name: "Imported Profile",
                interfaces: ["missing0", "missing1"],
                on_unavailable: "blackhole",
              },
            ],
          }),
        ),
      });
      const dialog = page.getByRole("dialog");
      await dialog.getByRole("tab", { name: "Subscriptions", exact: true }).click();
      await dialog.getByRole("button", { name: "All", exact: true }).click();
      await dialog.getByRole("tab", { name: "Settings", exact: true }).click();
      await dialog.getByRole("button", { name: "All", exact: true }).click();
      await expect(dialog.getByRole("region", { name: "Interface mapping" })).toHaveCount(0);
      await expect(
        dialog.getByText("Interface not found on this device", { exact: false }),
      ).toHaveCount(0);
      await expect(dialog.getByRole("button", { name: "Import", exact: true })).toBeEnabled();
      const request = page.waitForRequest((req) => req.url().endsWith("/system/config/apply"));
      await dialog.getByRole("button", { name: "Import", exact: true }).click();
      await expect(dialog).toHaveCount(0);
      expect(applied).toBe(0);
      await saveImported(page);
      const payload = (await request).postDataJSON();
      expect(payload.config.groups[0].interface).toBe("mitun0");
      expect(payload.config.subscriptions[0].interface).toBe("offline0");
      expect(payload.config.profiles[0].interfaces).toEqual(["missing0", "missing1"]);
      await expect(dialog).toHaveCount(0);
      expect(applied).toBe(1);
      const route = page
        .locator(".group-wrapper")
        .locator('[data-select-trigger][aria-label="Route"]');
      await expect(route).toHaveText("mitun0");
      await route.click();
      await page.getByRole("option", { name: "wg0", exact: true }).click();
      await expect(route).toHaveText("wg0");
    });
  }
  for (const width of [1280, 390]) {
    test(`ignores daemon settings from old files and preserves device settings at ${width}px`, async ({
      page,
    }) => {
      await page.setViewportSize({ width, height: width === 390 ? 844 : 900 });
      const chooser = page.waitForEvent("filechooser");
      const snapshot = page.waitForResponse((response) =>
        response.url().endsWith("/system/config/snapshot"),
      );
      await page.locator(".group-controls-actions button").nth(1).click();
      await (
        await chooser
      ).setFiles({
        name: "config.mtrickle",
        mimeType: "application/json",
        buffer: Buffer.from(
          JSON.stringify({
            groups: [
              {
                id: "12345678",
                name: "Imported Group",
                interface: "wg0",
                enable: true,
                rules: [],
                color: "#123456",
              },
            ],
            profiles: [],
            settings: {
              logLevel: "debug",
              showAllInterfaces: true,
              dnsProxy: { timeout: "15s" },
              httpWeb: { host: { address: "0.0.0.0", port: 9999 } },
              netfilter: { disableIPv4: true },
            },
          }),
        ),
      });
      const originalSettings = (await (await snapshot).json()).config.app;
      const dialog = page.getByRole("dialog");
      await dialog.getByRole("tab", { name: "Settings", exact: true }).click();
      // The explicit empty profiles collection remains selectable; discarded
      // daemon settings must not create any additional controls.
      await expect(dialog.getByRole("checkbox")).toHaveCount(1);
      await expect(
        dialog.getByRole("checkbox", { name: "Profiles", exact: true }),
      ).not.toBeChecked();
      await expect(dialog.getByText("0 / 1", { exact: true })).toBeVisible();
      const request = page.waitForRequest((req) => req.url().endsWith("/system/config/apply"));
      await dialog.getByRole("button", { name: "Import", exact: true }).click();
      await expect(dialog).toHaveCount(0);
      expect(applied).toBe(0);
      await saveImported(page);
      const payload = (await request).postDataJSON();
      expect(payload.config.app).toEqual(originalSettings);
      expect(payload.config.groups[0].name).toBe("Imported Group");
      await expect(dialog).toHaveCount(0);
      expect(applied).toBe(1);
      const downloadPromise = page.waitForEvent("download");
      await page.locator(".group-controls-actions button").nth(2).click();
      const download = await downloadPromise;
      const exported = JSON.parse(fs.readFileSync(await download.path(), "utf8"));
      expect(exported).not.toHaveProperty("settings");
      expect(exported.groups[0].name).toBe("Imported Group");
    });
  }
  for (const width of [1280, 390]) {
    test(`explains a blocked import and keeps controls usable at ${width}px`, async ({ page }) => {
      await page.addInitScript(() =>
        localStorage.setItem("locale", JSON.stringify({ value: "ru" })),
      );
      await page.reload();
      await page.setViewportSize({ width, height: width === 390 ? 844 : 900 });
      const chooser = page.waitForEvent("filechooser");
      await page.locator(".group-controls-actions button").nth(1).click();
      await (
        await chooser
      ).setFiles({
        name: "config.mtrickle",
        mimeType: "application/json",
        buffer: Buffer.from(
          JSON.stringify({
            profiles: [],
            settings: { logLevel: "debug" },
            groups: [
              {
                id: "12345678",
                name: "Imported Group",
                rules: [],
                color: "#123456",
                enable: true,
                interface: "wg0",
                profile: "p_missing",
              },
              {
                id: "22334455",
                name: "Missing interface",
                rules: [],
                color: "#123456",
                enable: true,
                interface: "tun0",
              },
            ],
          }),
        ),
      });
      const dialog = page.getByRole("dialog");
      await expect(dialog.getByRole("checkbox", { name: "Imported Group" })).toBeChecked();
      await expect(dialog.getByRole("alert")).toHaveCount(0);
      await expect(dialog.getByText("p_missing", { exact: false })).toHaveCount(0);
      await expect(
        dialog.getByRole("button", { name: "Импортировать", exact: true }),
      ).toHaveAccessibleDescription(/В файле нет профилей маршрутизации для: Imported Group/);
      await dialog.getByRole("checkbox", { name: "Imported Group" }).uncheck();
      await expect(
        dialog.getByRole("button", { name: "Импортировать", exact: true }),
      ).toBeEnabled();
      await dialog.getByRole("checkbox", { name: "Imported Group" }).check();
      await expect(
        dialog.getByRole("button", { name: "Импортировать", exact: true }),
      ).toBeDisabled();
      await dialog.getByRole("switch", { name: "Заменить" }).click();
      await expect(dialog.getByRole("switch", { name: "Заменить" })).toBeChecked();
      for (const region of [
        dialog,
        dialog.locator(".import-config"),
        ...(await dialog.getByRole("tablist").all()),
      ]) {
        expect(
          await region.evaluate((element) => element.scrollWidth - element.clientWidth),
        ).toBeLessThanOrEqual(1);
      }
      await dialog.getByRole("tab", { name: "Настройки", exact: true }).click();
      await expect(dialog.getByRole("heading", { name: "Профили", exact: true })).toBeVisible();
      await expect(dialog.getByRole("checkbox", { name: "Настройки", exact: true })).toHaveCount(0);
      await expect(dialog.getByRole("checkbox")).toHaveCount(1);
      await expect(
        dialog.getByRole("checkbox", { name: "Профили", exact: true }),
      ).not.toBeChecked();
      const bounds = await dialog.boundingBox();
      expect(bounds!.x).toBeGreaterThanOrEqual(0);
      expect(bounds!.x + bounds!.width).toBeLessThanOrEqual(width);
      await dialog.getByRole("button", { name: "Отмена" }).click();
      await expect(dialog).toHaveCount(0);
      expect(applied).toBe(0);
    });
  }
  for (const width of [1280, 390]) {
    test(`full subscription URL is shown below its name at ${width}px`, async ({ page }) => {
      await page.setViewportSize({ width, height: width === 390 ? 844 : 900 });
      const url = "https://services.should.be.blocked.com/" + "long-subscription-path/".repeat(6);
      const dialog = await openTransfer(page, {
        subscriptions: [{ ...makeSubscription("55667788", "Bad Bad Services"), url }],
      });
      await dialog.getByRole("tab", { name: "Subscriptions", exact: true }).click();
      await expect(dialog.getByText(url, { exact: true })).toBeVisible();
      const nameBounds = await dialog.getByText("Bad Bad Services", { exact: true }).boundingBox();
      const urlBounds = await dialog.getByText(url, { exact: true }).boundingBox();
      expect(urlBounds!.y).toBeGreaterThanOrEqual(nameBounds!.y + nameBounds!.height);
      expect(
        await dialog.evaluate((element) => element.scrollWidth - element.clientWidth),
      ).toBeLessThanOrEqual(1);
    });
  }

  for (const change of ["clear enable", "clear and edit enable", "clear type"] as const) {
    test(`subscription import ${change} preserves the source cache and accepts server normalization`, async ({
      page,
    }) => {
      const sourceRule = { id: "22334455", rule: "example.org", type: "namespace", enable: true };
      const oldOverride =
        change === "clear type"
          ? { rule: sourceRule.rule, type: "domain" }
          : { rule: sourceRule.rule, enable: false };
      serverSubs = [
        {
          ...makeSubscription("11223344", "Source cache"),
          rules: [{ ...sourceRule, ...oldOverride }],
          overrides: [oldOverride],
        },
      ];
      await page.reload();
      await showPage(page, "Subscriptions");
      await page.locator(".subscription-panel [data-collapsible-trigger]").click();
      const before = structuredClone(serverSubs);
      const dialog = await openTransfer(page, {
        subscriptions: [{ ...makeSubscription("11223344", "Source cache"), overrides: [] }],
      });
      await dialog.getByRole("switch", { name: "Replace", exact: true }).click();
      await dialog.getByRole("button", { name: "Import", exact: true }).click();
      await expect(dialog).toHaveCount(0);
      const rows = page.locator(".subscription-rule");
      if (change === "clear type") {
        // The effective cache cannot reveal its original source type. Keep it
        // out of the draft until Save confirms the server's retained source.
        await expect(rows).toHaveCount(0);
      } else {
        await expect(rows.getByRole("switch")).toBeChecked();
        if (change === "clear and edit enable") await rows.getByRole("switch").click();
      }
      expect(applied).toBe(0);
      expect(serverSubs).toEqual(before);
      let saved:
        | { subscriptions: { overrides: unknown[]; rules?: unknown[]; last_update: number }[] }
        | undefined;
      await page.route("**/system/config/apply", async (route) => {
        const body = route.request().postDataJSON();
        expect(body.revision).toBe(String(applied));
        saved = body.config;
        // Model the C backend's separate source cache explicitly. Applying
        // overrides to an already overridden cache would hide this regression.
        serverSubs = body.config.subscriptions.map(
          (subscription: {
            overrides: { rule: string; type?: string; enable?: boolean }[];
            last_update: number;
          }) => ({
            ...subscription,
            lastUpdate: subscription.last_update,
            rules: [
              {
                ...sourceRule,
                ...subscription.overrides.find((override) => override.rule === sourceRule.rule),
              },
            ],
          }),
        );
        applied++;
        await route.fulfill({ json: { ok: true } });
      });
      await saveImported(page);
      expect(saved?.subscriptions[0]).not.toHaveProperty("rules");
      expect(saved?.subscriptions[0].last_update).toBe(1);
      expect(saved?.subscriptions[0].overrides).toEqual(
        change === "clear and edit enable" ? [{ rule: sourceRule.rule, enable: false }] : [],
      );
      await expect(rows).toHaveCount(1);
      await expect(rows.locator(".subscription-rule-type [data-select-trigger]")).toHaveText(
        "Namespace",
      );
      if (change === "clear and edit enable")
        await expect(rows.getByRole("switch")).not.toBeChecked();
      else await expect(rows.getByRole("switch")).toBeChecked();
      await expect(page.locator("#save-subscriptions")).toBeDisabled();
      expect(applied).toBe(1);
      await page.reload();
      await expect(page.locator("#save-subscriptions")).toBeDisabled();
      expect(serverSubs[0].rules[0].id).toBe(sourceRule.id);
    });
  }

  test("a partial import saves only its required local profile drafts and their edited primary", async ({
    page,
  }) => {
    serverProfiles = [
      {
        id: "existing",
        name: "Saved profile",
        interfaces: ["wg0"],
        on_unavailable: "blackhole",
      },
    ];
    await page.route("**/system/interfaces", (route) =>
      route.fulfill({ json: { interfaces: [{ id: "wg0" }, { id: "wg1" }, { id: "blackhole" }] } }),
    );
    const writes: string[] = [];
    page.on("request", (request) => {
      if (
        request.url().includes("/api/v1/") &&
        !["GET", "HEAD", "OPTIONS"].includes(request.method())
      )
        writes.push(new URL(request.url()).pathname);
    });
    await page.reload();
    await showPage(page, "Settings");
    const existing = page.locator('.profile[data-profile-id="existing"]');
    await existing.getByLabel("Profile name", { exact: true }).fill("Edited required profile");
    await existing.locator('[data-select-trigger][aria-label="Add interface"]').click();
    await existing.getByRole("option", { name: "wg1", exact: true }).click();
    await existing
      .getByRole("button", { name: "Drag interface: wg1", exact: true })
      .press("Alt+ArrowUp");
    await expect(existing.locator("[data-interface]").first()).toHaveAttribute(
      "data-interface",
      "wg1",
    );

    const localIds: string[] = [];
    for (const [name, iface] of [
      ["Required local profile", "wg1"],
      ["Unrelated local profile", "wg0"],
    ]) {
      await page.getByRole("button", { name: "Add profile", exact: true }).click();
      const card = page.locator(".profile").first();
      await card.getByLabel("Profile name", { exact: true }).fill(name);
      await card.locator('[data-select-trigger][aria-label="Add interface"]').click();
      await card.getByRole("option", { name: iface, exact: true }).click();
      localIds.push((await card.getAttribute("data-profile-id"))!);
    }
    const [requiredId, unrelatedId] = localIds;
    await showPage(page, "Groups");
    const dialog = await openTransfer(page, {
      groups: [{ ...makeGroup("11223344", "Local profile group"), profile: requiredId }],
      subscriptions: [
        { ...makeSubscription("22334455", "Edited profile subscription"), profile: "existing" },
      ],
    });
    await dialog.getByRole("tab", { name: "Subscriptions", exact: true }).click();
    await dialog
      .getByRole("checkbox", { name: "Edited profile subscription", exact: true })
      .check();
    await dialog.getByRole("button", { name: "Import", exact: true }).click();
    await expect(dialog).toHaveCount(0);
    expect(writes).toEqual([]);
    expect(serverProfiles.map((profile) => profile.name)).toEqual(["Saved profile"]);
    expect(serverGroups).toEqual([]);
    expect(serverSubs).toEqual([]);

    await saveImported(page);
    expect(writes).toEqual(["/api/v1/system/config/apply"]);
    expect(applied).toBe(1);
    expect(serverProfiles).toHaveLength(2);
    expect(serverProfiles).toEqual(
      expect.arrayContaining([
        {
          id: requiredId,
          name: "Required local profile",
          interfaces: ["wg1"],
          on_unavailable: "blackhole",
        },
        {
          id: "existing",
          name: "Edited required profile",
          interfaces: ["wg1", "wg0"],
          on_unavailable: "blackhole",
        },
      ]),
    );
    expect(serverProfiles.some((profile) => profile.id === unrelatedId)).toBe(false);
    expect(serverGroups[0]).toMatchObject({ profile: requiredId, interface: "wg1" });
    expect(serverSubs[0]).toMatchObject({ profile: "existing", interface: "wg1" });
    await showPage(page, "Settings");
    await expect(page.getByLabel("Profile name", { exact: true })).toHaveCount(3);
    await expect(page.locator(`.profile[data-profile-id="${unrelatedId}"] input`)).toHaveValue(
      "Unrelated local profile",
    );
    await expect(page.locator("#save-settings")).toBeEnabled();
    await page.reload();
    await showPage(page, "Settings");
    await expect(page.getByLabel("Profile name", { exact: true })).toHaveCount(2);
    await expect(page.locator(`.profile[data-profile-id="${unrelatedId}"]`)).toHaveCount(0);
    await expect(page.locator("#save-settings")).toBeDisabled();
    expect(writes).toEqual(["/api/v1/system/config/apply"]);
  });

  test("server color and empty profile normalization confirms Save and makes repeat import a no-op", async ({
    page,
  }) => {
    const file = {
      groups: [
        { ...makeGroup("11223344", "Uppercase color"), color: "#AABBCC", profile: "" },
        { ...makeGroup("22334455", "Default color"), color: "", profile: "" },
      ],
    };
    await page.route("**/system/config/apply", async (route) => {
      const body = route.request().postDataJSON();
      expect(body.revision).toBe(String(applied));
      // Match the production C response: colors are canonical hex values and
      // an empty optional profile is serialized as an absent field.
      serverGroups = body.config.groups.map(({ profile, ...group }: Group) => ({
        ...group,
        color: group.color ? group.color.toLowerCase() : "#ffffff",
        ...(profile ? { profile } : {}),
      }));
      applied++;
      await route.fulfill({ json: { ok: true } });
    });
    let dialog = await openTransfer(page, file);
    await dialog.getByRole("switch", { name: "Replace", exact: true }).click();
    await dialog.getByRole("button", { name: "Import", exact: true }).click();
    await expect(dialog).toHaveCount(0);
    expect(applied).toBe(0);
    expect(serverGroups).toEqual([]);
    await saveImported(page);
    expect(applied).toBe(1);
    expect(serverGroups.map((group) => group.color)).toEqual(["#aabbcc", "#ffffff"]);
    for (const group of serverGroups) expect(group).not.toHaveProperty("profile");
    await expectInputValues(page.locator("input.group-name"), ["Uppercase color", "Default color"]);
    dialog = await openTransfer(page, file);
    await dialog.getByRole("switch", { name: "Replace", exact: true }).click();
    await dialog.getByRole("button", { name: "Import", exact: true }).click();
    await expect(dialog).toHaveCount(0);
    await expect(page.getByText("No changes to import", { exact: true })).toBeVisible();
    await expect(groupsPage.saveButton).toBeDisabled();
    expect(applied).toBe(1);
    await page.reload();
    await expectInputValues(page.locator("input.group-name"), ["Uppercase color", "Default color"]);
    await expect(groupsPage.saveButton).toBeDisabled();
    expect(applied).toBe(1);
  });
});
