import { expect, test, type Page } from "@playwright/test";



import { mockRequiresDnsRestart, type MockGeneralSettings } from "../../dev/settings-mock";
import type { Profile } from "../../src/types";
import { generalServerConfig, generalSettings } from "../mocks/general-settings";
import { openMobileNavigation } from "./fixtures/navigation";





type Operation = {
  id: string;
  state: "applying" | "succeeded" | "failed" | "rollback_failed";
  target_revision: string;
  error?: string;
};
type SettingsWrite = {
  settings: MockGeneralSettings;
  revision: string;
  allow_dns_restart?: boolean;
};
type PutFailure = "validation" | "server" | "lost-ack" | "malformed";

function object(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

/** Model confirmed settings and asynchronous application independently of the
 * browser. Native lifecycle tests own actual listeners, routing and disk writes. */
async function backend(page: Page) {
  const config = generalServerConfig();
  const state = {
    settings: generalSettings(),
    interfaces: ["blackhole", "br0", "tun0", "tun1"].map((id) => ({ id, name: "" })),
    version: 1,
    operation: null as Operation | null,
    pending: null as { settings: MockGeneralSettings; version: number } | null,
    holdApplying: false,
    applyFailure: null as "failed" | "rollback_failed" | null,
    putFailure: null as PutFailure | null,
    readFailure: null as "network" | "malformed" | null,
    previewFailure: null as "network" | "malformed" | "server" | "not-found" | null,
    runtimeActive: true,
    previews: [] as SettingsWrite[],
    checkOperationId: null as string | null,
    checkReads: 0,
    writes: [] as SettingsWrite[],
    actions: [] as string[],
    requests: [] as { path: string; url: string; method: string; authorization?: string }[],
    structuredWrites: [] as string[],
    profileFailure: null as "server" | "persistence" | null,
    groups: config.groups,
    profiles: config.profiles as Profile[],
    subscriptions: config.subscriptions.map(({ last_update, ...sub }) => ({
      ...sub,
      lastUpdate: last_update,
    })),
    acceptedToken: "initial-token",
    logins: 0,
  };
  const revision = (version = state.version) => version.toString(16).padStart(64, "0");
  const complete = () => {
    if (!state.pending || !state.operation) return;
    if (state.applyFailure) {
      state.operation = {
        ...state.operation,
        state: state.applyFailure,
        error: "Could not start the requested DNS listener",
      };
      if (state.applyFailure === "rollback_failed") state.runtimeActive = false;
    } else {
      state.settings = structuredClone(state.pending.settings);
      state.version = state.pending.version;
      state.operation = { ...state.operation, state: "succeeded" };
      state.runtimeActive = true;
    }
    state.pending = null;
  };
  const snapshot = () => ({
    settings: structuredClone(state.settings),
    revision: revision(),
    operation: state.operation && {
      ...state.operation,
      ...(state.checkOperationId ? { id: state.checkOperationId } : {}),
    },
  });

  await page.route("**/api/v1/**", async (route) => {
    const request = route.request();
    const path = new URL(request.url()).pathname.replace("/api/v1", "");
    const authorization = request.headers().authorization;
    state.requests.push({ path, url: request.url(), method: request.method(), authorization });
    if (request.method() === "OPTIONS") return route.fulfill({ status: 204 });
    if (path === "/auth") {
      if (request.method() === "POST") {
        state.logins++;
        return route.fulfill({ json: { token: state.acceptedToken } });
      }
      return route.fulfill({ json: { enabled: state.settings.httpWeb.auth.enabled } });
    }
    if (state.settings.httpWeb.auth.enabled && authorization !== `Bearer ${state.acceptedToken}`)
      return route.fulfill({ status: 401, json: { error: "Unauthorized" } });
    if (path === "/system/interfaces")
      return route.fulfill({ json: { interfaces: state.interfaces } });
    if (path === "/system/settings/preview") {
      state.previews.push(request.postDataJSON() as SettingsWrite);
      if (state.previewFailure === "network") return route.abort("failed");
      if (state.previewFailure === "not-found")
        return route.fulfill({ status: 404, json: { error: "Not found" } });
      if (state.previewFailure === "malformed")
        return route.fulfill({ json: { dns_restart_required: "false" } });
      // No browser save may depend on this API, including when it is unavailable.
      return route.fulfill({
        status: 503,
        json: { code: "SETTINGS_UNAVAILABLE", error: "Preview must not be requested" },
      });
    }
    if (path === "/system/settings") {
      if (request.method() === "GET") {
        if (state.operation) state.checkReads++;
        if (state.readFailure === "network") return route.abort("failed");
        if (state.readFailure === "malformed")
          return route.fulfill({ json: { settings: null, revision: 5 } });
        if (!state.holdApplying) complete();
        return route.fulfill({ json: snapshot() });
      }
      const body: unknown = request.postDataJSON();
      if (!object(body) || !object(body.settings) || typeof body.revision !== "string")
        throw new Error("Invalid General settings request");
      state.actions.push("settings");
      state.writes.push(structuredClone(body) as SettingsWrite);
      if (body.revision !== revision())
        return route.fulfill({
          status: 409,
          json: {
            code: "SETTINGS_CONFLICT",
            error: "General settings changed; reload before saving",
          },
        });
      if (state.putFailure === "validation")
        return route.fulfill({
          status: 400,
          json: {
            code: "SETTINGS_INVALID",
            field: "dnsProxy.timeoutMs",
            error: "Timeout rejected by server",
          },
        });
      if (state.putFailure === "server")
        return route.fulfill({
          status: 503,
          json: { code: "SETTINGS_UNAVAILABLE", error: "Settings application is unavailable" },
        });
      const settings = structuredClone(body.settings) as MockGeneralSettings;
      if (
        body.allow_dns_restart === false &&
        (!state.runtimeActive || mockRequiresDnsRestart(state.settings, settings))
      )
        return route.fulfill({
          status: 409,
          json: { code: "SETTINGS_RESTART_REQUIRED", error: "A DNS restart must be confirmed" },
        });
      const unchanged =
        state.runtimeActive && JSON.stringify(settings) === JSON.stringify(state.settings);
      const targetVersion = unchanged ? state.version : state.version + 1;
      state.operation = {
        id: `operation-${state.writes.length}`,
        state: unchanged ? "succeeded" : "applying",
        target_revision: revision(targetVersion),
      };
      state.pending = unchanged ? null : { settings, version: targetVersion };
      if (state.putFailure === "lost-ack") return route.abort("failed");
      if (state.putFailure === "malformed")
        return route.fulfill({ status: 202, json: { operation: { id: 7, state: "applying" } } });
      return route.fulfill({
        status: unchanged ? 200 : 202,
        json: {
          operation: state.operation,
          target_revision: revision(targetVersion),
          next_web: {
            enabled: settings.httpWeb.enabled,
            ...settings.httpWeb.host,
            auth_enabled: settings.httpWeb.auth.enabled,
          },
        },
      });
    }
    if (request.method() === "PUT") state.structuredWrites.push(path);
    if (path === "/profiles") {
      if (request.method() === "PUT") {
        state.actions.push("profiles");
        const body: unknown = request.postDataJSON();
        if (!object(body) || !Array.isArray(body.profiles))
          throw new Error("Invalid profiles request");
        if (state.profileFailure === "server")
          return route.fulfill({ status: 500, json: { error: "Cannot save profiles" } });
        state.profiles = structuredClone(body.profiles) as Profile[];
        if (state.profileFailure === "persistence")
          return route.fulfill({
            status: 500,
            json: {
              code: "PERSISTENCE_FAILED",
              applied: true,
              error: "Disk is full",
              profiles: state.profiles,
            },
          });
      }
      return route.fulfill({
        json: {
          profiles: state.profiles.map((profile) => ({
            ...profile,
            usage: { groups: 0, subscriptions: 0 },
          })),
        },
      });
    }
    if (path === "/groups") return route.fulfill({ json: { groups: state.groups } });
    if (path === "/subscriptions")
      return route.fulfill({ json: { subscriptions: state.subscriptions } });
    if (path === "/system/update/status") return route.fulfill({ json: { stage: "idle" } });
    if (path === "/keenetic/policy")
      return route.fulfill({
        json: {
          settings: { enabled: false, policy_id: "", mode: "include" },
          runtime: { state: "disabled" },
        },
      });
    if (path === "/keenetic/policies") return route.fulfill({ json: { policies: [] } });
    return route.fulfill({ json: { version: "test" } });
  });
  return { state, revision, complete };
}

async function showPage(page: Page, name: "Groups" | "Subscriptions" | "Settings") {
  await openMobileNavigation(page);
  if (name !== "Settings") await page.getByRole("tab", { name: "Routing", exact: true }).click();
  await page.getByRole("tab", { name, exact: true }).click();
}

async function openGeneral(page: Page) {
  await showPage(page, "Settings");
  await expect(page.locator(".settings-tabs").getByRole("tab").first()).toHaveText("General");
  await page.getByRole("tab", { name: "General", exact: true }).click();
  await expect(
    page.getByRole("textbox", { name: "Upstream DNS server", exact: true }),
  ).toBeVisible();
  const timeout = page.getByRole("spinbutton", { name: "Response timeout (ms)", exact: true });
  if (!(await timeout.isVisible()))
    await page.getByText("Timeout and limits", { exact: true }).click();
  await expect(timeout).toBeVisible();
  return timeout;
}

async function confirmSave(page: Page) {
  await page.locator("#save-settings").click();
  const dialog = page.getByRole("dialog", { name: "Apply general settings?", exact: true });
  await expect(dialog).toBeVisible();
  await dialog.getByRole("button", { name: "Apply", exact: true }).click();
}

async function openFeedback(page: Page) {
  const trigger = page.getByRole("button", { name: "Settings need attention", exact: true });
  await expect(trigger).toBeVisible();
  await trigger.click();
  await expect(
    page.getByRole("dialog", { name: "Settings need attention", exact: true }),
  ).toBeVisible();
  await expect(
    page.locator(
      ".settings-toolbar .application-error, .settings-toolbar .connection-notice, .settings-toolbar .notice",
    ),
  ).toHaveCount(0);
}

async function closeFeedback(page: Page) {
  await page.keyboard.press("Escape");
  await expect(
    page.getByRole("dialog", { name: "Settings need attention", exact: true }),
  ).toHaveCount(0);
}

async function applied(page: Page) {
  await expect(page.locator("#general")).toHaveAttribute("data-application-state", "succeeded");
  await expect(page.locator("#general")).toHaveAttribute("aria-busy", "false");
  await expect(page.locator("#save-settings")).toHaveAttribute("aria-busy", "false");
  await expect(page.getByText("Settings applied", { exact: true })).toHaveCount(0);
  await expect(page.getByText("Settings saved", { exact: true })).toHaveCount(0);
}

async function hasUnloadWarning(page: Page) {
  return page.evaluate(() => {
    const event = new Event("beforeunload", { cancelable: true });
    window.dispatchEvent(event);
    return event.defaultPrevented;
  });
}

async function geometry(page: Page) {
  return page.evaluate(() => {
    const toolbar = document.querySelector(".settings-toolbar")!.getBoundingClientRect();
    const save = document.querySelector("#save-settings")!.getBoundingClientRect();
    const form = document.querySelector("#general")!.getBoundingClientRect();
    return {
      toolbarHeight: toolbar.height,
      saveWidth: save.width,
      saveHeight: save.height,
      formTop: form.top + window.scrollY,
      pageHeight: document.documentElement.scrollHeight,
    };
  });
}

function expectStableGeometry(before: Awaited<ReturnType<typeof geometry>>, after: Awaited<ReturnType<typeof geometry>>) {
  for (const key of Object.keys(before) as (keyof typeof before)[])
    expect(Math.abs(after[key] - before[key]), key).toBeLessThanOrEqual(1);
}

test("General edits typed settings, saves and reloads without exposing YAML or internal fields", async ({
  page,
}) => {
  const { state, revision } = await backend(page);
  await page.goto("/");
  const timeout = await openGeneral(page);
  await expect(
    page.getByText("Configure DNS, network interfaces and access to the web interface.", {
      exact: true,
    }),
  ).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Reload settings", exact: true })).toHaveCount(0);
  await expect(timeout).toHaveValue("5000");
  await expect(page.getByRole("tab", { name: "YAML", exact: true })).toHaveCount(0);
  await expect(page.getByRole("textbox", { name: "YAML configuration", exact: true })).toHaveCount(0);
  await expect(page.getByLabel(/chain prefix|table prefix|skin|mark table/i)).toHaveCount(0);
  const baseline = revision();
  await timeout.fill("7500");
  await expect(page.getByText("Unsaved changes", { exact: true })).toHaveCount(0);
  await page.getByRole("textbox", { name: "Upstream DNS server", exact: true }).fill("8.8.8.8");
  await page.getByRole("spinbutton", { name: "Additional IP address TTL (seconds)", exact: true }).fill("0");
  await page.getByRole("textbox", { name: "DNS interception interfaces", exact: true }).fill("br0, tun1");
  await page.locator('[data-select-trigger][aria-label="Log detail level"]').click();
  await page.getByRole("option", { name: "Debug", exact: true }).click();
  const expected = generalSettings();
  expected.dnsProxy.timeoutMs = 7500;
  expected.dnsProxy.upstream.address = "8.8.8.8";
  expected.netfilter.ipset.additionalTTLSeconds = 0;
  expected.link = ["br0", "tun1"];
  expected.logLevel = "debug";
  await confirmSave(page);
  await applied(page);
  expect(state.settings).toEqual(expected);
  expect(state.writes).toEqual([{ settings: expected, revision: baseline, allow_dns_restart: true }]);
  expect(state.previews).toEqual([]);
  expect(state.structuredWrites).toEqual([]);
  expect(state.requests.some(({ path }) => path === "/system/config/yaml")).toBe(false);
  expect(await hasUnloadWarning(page)).toBe(false);
  await page.reload();
  await openGeneral(page);
  await expect(timeout).toHaveValue("7500");
  await expect(page.getByRole("textbox", { name: "Upstream DNS server", exact: true })).toHaveValue("8.8.8.8");
});

for (const field of ["logging", "interface visibility", "PTR", "AAAA", "TTL"] as const) {
  test(`saving live ${field} settings applies without a DNS warning or empty dialog`, async ({ page }) => {
    const { state } = await backend(page);
    const expected = generalSettings();
    await page.goto("/");
    await openGeneral(page);
    if (field === "logging") {
      await page.locator('[data-select-trigger][aria-label="Log detail level"]').click();
      await page.getByRole("option", { name: "Debug", exact: true }).click();
      expected.logLevel = "debug";
    } else if (field === "interface visibility") {
      await page.getByRole("switch", { name: "Show all interfaces in selectors", exact: true }).click();
      expected.showAllInterfaces = true;
    } else if (field === "PTR") {
      await page.getByRole("switch", { name: "Block reverse lookups (PTR)", exact: true }).click();
      expected.dnsProxy.disableFakePTR = true;
    } else if (field === "AAAA") {
      await page.getByRole("switch", { name: "Filter IPv6 answers (AAAA)", exact: true }).click();
      expected.dnsProxy.disableDropAAAA = true;
    } else {
      await page.getByRole("spinbutton", { name: "Additional IP address TTL (seconds)", exact: true }).fill("120");
      expected.netfilter.ipset.additionalTTLSeconds = 120;
    }
    const requestStart = state.requests.length;
    await page.locator("#save-settings").click();
    await applied(page);
    await expect(page.getByRole("dialog", { name: "Apply general settings?", exact: true })).toHaveCount(0);
    expect(state.settings).toEqual(expected);
    expect(state.previews).toEqual([]);
    expect(state.requests.slice(requestStart).filter(({ path }) => path.startsWith("/system/settings"))[0].method).toBe("PUT");
    expect(state.writes).toHaveLength(1);
    expect(state.writes[0].allow_dns_restart).toBe(false);
    await expect(page.locator("#save-settings")).toBeDisabled();
  });
}

test("General preserves escaped interface IDs when saving an unrelated field", async ({ page }) => {
  const { state } = await backend(page);
  state.settings.link = ["br0", "vpn,corp", "tun\\edge"];
  state.interfaces.push({ id: "vpn,corp", name: "Company VPN" });
  await page.goto("/");
  await openGeneral(page);
  const links = page.getByRole("textbox", {
    name: "DNS interception interfaces",
    exact: true,
  });
  await expect(links).toHaveValue("br0, vpn\\,corp, tun\\\\edge");
  await expect(page.locator("#save-settings")).toBeDisabled();
  await page.locator('[data-select-trigger][aria-label="Log detail level"]').click();
  await page.getByRole("option", { name: "Debug", exact: true }).click();
  await page.locator("#save-settings").click();
  await applied(page);
  expect(state.settings.link).toEqual(["br0", "vpn,corp", "tun\\edge"]);
  expect(state.settings.logLevel).toBe("debug");
  expect(state.writes[0].allow_dns_restart).toBe(false);
});

test("reverted DNS fields do not trigger a warning for a later live edit", async ({ page }) => {
  const { state } = await backend(page);
  await page.goto("/");
  const timeout = await openGeneral(page);
  await timeout.fill("7500");
  await timeout.fill("05000");
  await expect(page.locator("#save-settings")).toBeDisabled();
  expect(state.previews).toEqual([]);
  await page.getByRole("switch", { name: "Show all interfaces in selectors", exact: true }).click();
  await page.locator("#save-settings").click();
  await applied(page);
  await expect(page.getByRole("dialog", { name: "Apply general settings?", exact: true })).toHaveCount(0);
  expect(state.settings.dnsProxy.timeoutMs).toBe(5000);
  expect(state.settings.showAllInterfaces).toBe(true);
  expect(state.writes[0].allow_dns_restart).toBe(false);
  expect(state.previews).toEqual([]);
});

test("live General edits save from Profiles without a DNS confirmation", async ({ page }) => {
  const { state } = await backend(page);
  await page.goto("/");
  await openGeneral(page);
  await page.getByRole("switch", { name: "Show all interfaces in selectors", exact: true }).click();
  await page.getByRole("tab", { name: "Profiles", exact: true }).click();
  await page.getByRole("textbox", { name: "Profile name", exact: true }).first().fill("Live save");
  await page.locator("#save-settings").click();
  await applied(page);
  await expect(page.getByRole("dialog", { name: "Apply general settings?", exact: true })).toHaveCount(0);
  expect(state.actions).toEqual(["profiles", "settings"]);
  expect(state.profiles[0].name).toBe("Live save");
  expect(state.settings.showAllInterfaces).toBe(true);
  expect(state.writes[0].allow_dns_restart).toBe(false);
  expect(state.previews).toEqual([]);
});

test("an authentication-only edit keeps its web warning without a DNS interruption warning", async ({ page }) => {
  await page.addInitScript(() => localStorage.setItem("auth", JSON.stringify({ value: "initial-token" })));
  const { state } = await backend(page);
  state.settings.httpWeb.auth.enabled = true;
  await page.goto("/");
  await openGeneral(page);
  await page.getByRole("switch", { name: "Enable authentication", exact: true }).click();
  await page.locator("#save-settings").click();
  const dialog = page.getByRole("dialog", { name: "Apply general settings?", exact: true });
  await expect(dialog).toBeVisible();
  await expect(dialog).toContainText("Sign-in will no longer be required for the web interface.");
  await expect(dialog).not.toContainText("DNS routing");
  expect(state.writes).toEqual([]);
  expect(state.previews).toEqual([]);
  await dialog.getByRole("button", { name: "Apply", exact: true }).click();
  await applied(page);
  expect(state.settings.httpWeb.auth.enabled).toBe(false);
  expect(state.writes[0].allow_dns_restart).toBe(false);
});

test("mixed live and DNS changes still require the DNS warning without a preflight", async ({ page }) => {
  const { state } = await backend(page);
  await page.goto("/");
  const timeout = await openGeneral(page);
  await timeout.fill("7500");
  await page.getByRole("switch", { name: "Show all interfaces in selectors", exact: true }).click();
  const requestStart = state.requests.length;
  await page.locator("#save-settings").click();
  const dialog = page.getByRole("dialog", { name: "Apply general settings?", exact: true });
  await expect(dialog).toContainText("DNS routing may be temporarily unavailable");
  expect(state.requests.slice(requestStart).filter(({ path }) => path.startsWith("/system/settings"))).toEqual([]);
  expect(state.writes).toEqual([]);
  await dialog.getByRole("button", { name: "Apply", exact: true }).click();
  await applied(page);
  expect(state.writes[0].allow_dns_restart).toBe(true);
  expect(state.previews).toEqual([]);
});

for (const failure of ["network", "malformed", "server"] as const) {
  test(`a ${failure} preview endpoint does not delay or block a direct Settings save`, async ({ page }) => {
    const { state } = await backend(page);
    state.previewFailure = failure;
    await page.goto("/");
    await openGeneral(page);
    await page.getByRole("switch", { name: "Show all interfaces in selectors", exact: true }).click();
    await page.getByRole("tab", { name: "Profiles", exact: true }).click();
    const name = page.getByRole("textbox", { name: "Profile name", exact: true }).first();
    await name.fill("No preflight needed");
    await page.locator("#save-settings").click();
    await applied(page);
    await expect(name).toHaveValue("No preflight needed");
    await expect(page.getByRole("dialog", { name: "Apply general settings?", exact: true })).toHaveCount(0);
    expect(state.actions).toEqual(["profiles", "settings"]);
    expect(state.writes).toHaveLength(1);
    expect(state.settings.showAllInterfaces).toBe(true);
    expect(state.previews).toEqual([]);
  });
}

test("a server restart refusal preserves the draft without another confirmation or automatic retry", async ({ page }) => {
  const { state } = await backend(page);
  await page.goto("/");
  await openGeneral(page);
  const toggle = page.getByRole("switch", { name: "Show all interfaces in selectors", exact: true });
  await toggle.click();
  state.runtimeActive = false;
  await page.locator("#save-settings").click();
  await openFeedback(page);
  await expect(page.getByRole("alert")).toContainText(
    "Applying these settings now requires a DNS restart. Nothing was saved; check the service before retrying.",
  );
  await closeFeedback(page);
  await expect(toggle).toBeChecked();
  await expect(page.locator("#save-settings")).toBeEnabled();
  await expect(page.getByRole("dialog", { name: "Apply general settings?", exact: true })).toHaveCount(0);
  expect(state.writes).toHaveLength(1);
  expect(state.writes[0].allow_dns_restart).toBe(false);
  expect(state.settings.showAllInterfaces).toBe(false);
  expect(state.operation).toBeNull();
  expect(state.previews).toEqual([]);
  expect(await hasUnloadWarning(page)).toBe(true);
  // An explicit retry after runtime recovery is still live; no automatic
  // escalation to a destructive operation or second confirmation flow.
  state.runtimeActive = true;
  await page.locator("#save-settings").click();
  await applied(page);
  expect(state.writes).toHaveLength(2);
  expect(state.writes[1].allow_dns_restart).toBe(false);
  expect(state.settings.showAllInterfaces).toBe(true);
  expect(state.previews).toEqual([]);
});

test("a backend without preview is not probed and a live PUT keeps restart permission false", async ({ page }) => {
  const { state } = await backend(page);
  state.previewFailure = "not-found";
  await page.goto("/");
  await openGeneral(page);
  await page.getByRole("switch", { name: "Show all interfaces in selectors", exact: true }).click();
  await page.locator("#save-settings").click();
  await applied(page);
  await expect(page.getByRole("dialog", { name: "Apply general settings?", exact: true })).toHaveCount(0);
  expect(state.writes).toHaveLength(1);
  expect(state.writes[0].allow_dns_restart).toBe(false);
  expect(state.previews).toEqual([]);
});

for (const width of [1280, 390]) {
  for (const russian of [false, true]) {
    test(`quiet save keeps header and form geometry at ${width}px in ${russian ? "Russian" : "English"}`, async ({ page }) => {
      await page.setViewportSize({ width, height: 900 });
      if (russian)
        await page.addInitScript(() => localStorage.setItem("locale", JSON.stringify({ value: "ru" })));
      const { state, complete } = await backend(page);
      state.holdApplying = true;
      await page.goto("/");
      await openMobileNavigation(page);
      await page.getByRole("tab", { name: russian ? "Настройки" : "Settings", exact: true }).click();
      await page.getByRole("tab", { name: russian ? "Общие" : "General", exact: true }).click();
      await expect(page.locator("#general-additionalTTLSeconds")).toHaveValue("3600");
      await page.locator("#general-additionalTTLSeconds").fill("120");
      const save = page.locator("#save-settings");
      await save.scrollIntoViewIfNeeded();
      const before = await geometry(page);
      expect(state.previews).toEqual([]);
      await save.click();
      await expect.poll(() => state.checkReads).toBeGreaterThan(0);
      await expect(save).toHaveAttribute("aria-busy", "true");
      await expect(save).toBeDisabled();
      await expect(page.locator("#general")).toHaveAttribute("data-application-state", "applying");
      await expect(page.locator(".application-status")).toHaveCount(0);
      await expect(page.getByRole("button", { name: russian ? "Проверить применение" : "Check application", exact: true })).toHaveCount(0);
      for (const text of ["Checking settings…", "Applying settings…", "Settings applied", "Settings saved", "Проверка настроек…", "Применение настроек…", "Настройки применены", "Настройки сохранены"])
        await expect(page.getByText(text, { exact: true })).toHaveCount(0);
      expectStableGeometry(before, await geometry(page));
      expect(state.writes).toHaveLength(1);
      expect(state.previews).toEqual([]);
      complete();
      await applied(page);
      expectStableGeometry(before, await geometry(page));
      expect(state.settings.netfilter.ipset.additionalTTLSeconds).toBe(120);
      await expect(save).toBeDisabled();
      await expect(page.locator(".application-status")).toHaveCount(0);
      expect(state.previews).toEqual([]);
    });
  }
}

test("enabling WebUI alone saves without an empty confirmation or DNS warning", async ({ page }) => {
  const { state } = await backend(page);
  state.settings.httpWeb.enabled = false;
  await page.goto("/");
  await openGeneral(page);
  await page.getByRole("switch", { name: "Enable web interface", exact: true }).click();
  await page.locator("#save-settings").click();
  await applied(page);
  await expect(page.getByRole("dialog", { name: "Apply general settings?", exact: true })).toHaveCount(0);
  expect(state.writes).toHaveLength(1);
  expect(state.writes[0].allow_dns_restart).toBe(false);
  expect(state.settings.httpWeb.enabled).toBe(true);
  expect(state.previews).toEqual([]);
});

test("cancelling the DNS interruption warning starts no General or profile writes", async ({ page }) => {
  const { state } = await backend(page);
  await page.goto("/");
  const timeout = await openGeneral(page);
  await timeout.fill("7500");
  await page.getByRole("tab", { name: "Profiles", exact: true }).click();
  await page.getByRole("textbox", { name: "Profile name", exact: true }).first().fill("Pending profile");
  await page.getByRole("tab", { name: "General", exact: true }).click();
  await page.locator("#save-settings").click();
  const dialog = page.getByRole("dialog", { name: "Apply general settings?", exact: true });
  await expect(dialog).toContainText(/DNS/i);
  await expect(dialog).toContainText(/temporarily unavailable/i);
  await dialog.getByRole("button", { name: "Cancel", exact: true }).click();
  await expect(timeout).toHaveValue("7500");
  expect(state.actions).toEqual([]);
  expect(state.previews).toEqual([]);
  expect(await hasUnloadWarning(page)).toBe(true);
  await page.getByRole("tab", { name: "Profiles", exact: true }).click();
  await expect(page.getByRole("textbox", { name: "Profile name", exact: true }).first()).toHaveValue("Pending profile");
});

test("a fast General save keeps the overlay visible", async ({ page }) => {
  const { state } = await backend(page);
  await page.goto("/");
  await openGeneral(page);
  await page.getByRole("switch", { name: "Show all interfaces in selectors", exact: true }).click();

  // Don't hold the PUT. A fast 202 used to hide the overlay before its first paint.
  const visibleMs = await page.evaluate(async () => {
    const save = document.querySelector<HTMLButtonElement>("#save-settings")!;
    const overlay = document.querySelector<HTMLElement>(".overlay")!;
    let first = 0;
    let last = 0;
    const start = performance.now();
    save.click();
    do {
      const now = await new Promise<number>((resolve) => requestAnimationFrame(resolve));
      const style = getComputedStyle(overlay);
      if (style.visibility === "visible" && style.opacity === "1") {
        first ||= now;
        last = now;
      }
    } while (performance.now() - start < 2000 && save.getAttribute("aria-busy") === "true");
    return last - first;
  });
  expect(visibleMs).toBeGreaterThan(150);
  await applied(page);
  await expect(page.locator(".overlay")).toBeHidden();
  expect(state.writes).toHaveLength(1);
});

test("Settings shows one saving overlay after confirmation and releases it for background checks", async ({
  page,
}) => {
  const { state, complete } = await backend(page);
  state.holdApplying = true;
  const profiles = Promise.withResolvers<void>();
  const general = Promise.withResolvers<void>();
  const writes: string[] = [];
  await page.route("**/api/v1/**", async (route) => {
    if (route.request().method() === "PUT") {
      const path = new URL(route.request().url()).pathname;
      writes.push(path);
      await (path.endsWith("/profiles") ? profiles : general).promise;
    }
    await route.fallback();
  });
  await page.goto("/");
  const timeout = await openGeneral(page);
  await timeout.fill("7500");
  await page.getByRole("tab", { name: "Profiles", exact: true }).click();
  await page.getByRole("textbox", { name: "Profile name", exact: true }).first().fill("Office");
  const overlay = page.locator(".overlay");
  const save = page.locator("#save-settings");
  await save.click();
  const dialog = page.getByRole("dialog", { name: "Apply general settings?", exact: true });
  await expect(dialog).toBeVisible();
  await expect(overlay).toBeHidden();
  expect(writes).toEqual([]);
  await dialog.getByRole("button", { name: "Apply", exact: true }).click();
  try {
    await expect.poll(() => writes).toEqual(["/api/v1/profiles"]);
    await expect(overlay).toBeVisible();
    await expect(overlay).toHaveText("saving changes...");
    await expect(overlay).toHaveAttribute("aria-busy", "true");
    await page.keyboard.press("Control+s");
    profiles.resolve();
    await expect.poll(() => writes).toEqual(["/api/v1/profiles", "/api/v1/system/settings"]);
    await expect(overlay).toBeVisible();
    await expect(save).toBeDisabled();
  } finally {
    profiles.resolve();
    general.resolve();
  }
  await expect.poll(() => state.checkReads).toBeGreaterThan(0);
  await expect(overlay).toBeHidden();
  await expect(save).toHaveAttribute("aria-busy", "true");
  complete();
  await applied(page);
  expect(state.actions).toEqual(["profiles", "settings"]);
});

test("Save applies General only after other changed Settings sections have succeeded", async ({ page }) => {
  const { state } = await backend(page);
  await page.goto("/");
  const timeout = await openGeneral(page);
  await timeout.fill("7500");
  await page.getByRole("tab", { name: "Profiles", exact: true }).click();
  await page.getByRole("textbox", { name: "Profile name", exact: true }).first().fill("Saved before restart");
  await confirmSave(page);
  await expect.poll(() => state.settings.dnsProxy.timeoutMs).toBe(7500);
  await page.getByRole("tab", { name: "General", exact: true }).click();
  await expect(timeout).toHaveValue("7500");
  expect(state.actions).toEqual(["profiles", "settings"]);
  expect(state.profiles[0].name).toBe("Saved before restart");
  expect(state.settings.dnsProxy.timeoutMs).toBe(7500);
  expect(await hasUnloadWarning(page)).toBe(false);
  expect(state.previews).toEqual([]);
});

for (const failure of ["server", "persistence"] as const) {
  test(`${failure} failure in Profiles prevents General apply and keeps both drafts retryable`, async ({ page }) => {
    const { state } = await backend(page);
    state.profileFailure = failure;
    await page.goto("/");
    const timeout = await openGeneral(page);
    await timeout.fill("7500");
    await page.getByRole("tab", { name: "Profiles", exact: true }).click();
    const profileName = page.getByRole("textbox", { name: "Profile name", exact: true }).first();
    await profileName.fill("Profile draft");
    await confirmSave(page);
    await expect.poll(() => state.actions).toEqual(["profiles"]);
    await expect(page.locator("#save-settings")).toBeEnabled();
    await expect(profileName).toHaveValue("Profile draft");
    await page.getByRole("tab", { name: "General", exact: true }).click();
    await expect(timeout).toHaveValue("7500");
    expect(state.writes).toEqual([]);
    expect(state.settings.dnsProxy.timeoutMs).toBe(5000);
    expect(await hasUnloadWarning(page)).toBe(true);
    state.profileFailure = null;
    await confirmSave(page);
    await applied(page);
    expect(state.actions).toEqual(["profiles", "profiles", "settings"]);
    expect(state.settings.dnsProxy.timeoutMs).toBe(7500);
  });
}

test("a 202 response and unrelated operation never produce a premature success", async ({ page }) => {
  const { state, complete } = await backend(page);
  state.holdApplying = true;
  await page.goto("/");
  const timeout = await openGeneral(page);
  await timeout.fill("7500");
  await confirmSave(page);
  await expect.poll(() => state.checkReads).toBeGreaterThan(0);
  await expect(page.locator("#general")).toHaveAttribute("data-application-state", "applying");
  await expect(page.getByText("Settings applied", { exact: true })).toHaveCount(0);
  await expect(page.getByText("Settings saved", { exact: true })).toHaveCount(0);
  expect(state.settings.dnsProxy.timeoutMs).toBe(5000);
  expect(state.writes).toHaveLength(1);
  state.checkOperationId = "another-operation";
  complete();
  const checks = state.checkReads;
  await expect.poll(() => state.checkReads).toBeGreaterThan(checks);
  await expect(page.locator("#general")).not.toHaveAttribute("data-application-state", "succeeded");
  await openFeedback(page);
  const check = page.getByRole("button", { name: "Check application", exact: true });
  await expect(check).toBeEnabled();
  state.checkOperationId = null;
  await check.click();
  await applied(page);
  expect(state.writes).toHaveLength(1);
});

test("a DNS restart refusal is a single actionable error without another confirmation", async ({ page }) => {
  const { state } = await backend(page);
  await page.goto("/");
  await openGeneral(page);
  const toggle = page.getByRole("switch", {
    name: "Show all interfaces in selectors",
    exact: true,
  });
  await toggle.click();
  state.runtimeActive = false;
  await page.locator("#save-settings").click();
  await openFeedback(page);
  const message = "Applying these settings now requires a DNS restart. Nothing was saved; check the service before retrying.";
  await expect(page.getByText(message, { exact: true })).toBeVisible();
  await expect(page.locator(".application-error p")).toHaveCount(1);
  await expect(page.getByRole("dialog", { name: "Apply general settings?" })).toHaveCount(0);
  await closeFeedback(page);
  await expect(toggle).toBeChecked();
  expect(state.writes).toHaveLength(1);
  expect(state.writes[0].allow_dns_restart).toBe(false);
  state.runtimeActive = true;
  await page.locator("#save-settings").click();
  await applied(page);
  expect(state.writes).toHaveLength(2);
  expect(state.settings.showAllInterfaces).toBe(true);
});

test("a stale settings revision preserves the General draft and never starts an operation", async ({ page }) => {
  const { state, revision } = await backend(page);
  await page.goto("/");
  const timeout = await openGeneral(page);
  const baseline = revision();
  await timeout.fill("7500");
  state.settings.dnsProxy.timeoutMs = 9000;
  state.version++;
  await confirmSave(page);
  await openFeedback(page);
  await expect(page.getByText("General settings changed elsewhere. Your draft is preserved. Reload the page before saving again.", { exact: true })).toBeVisible();
  await expect(page.locator(".application-error p")).toHaveCount(1);
  await expect(timeout).toHaveValue("7500");
  expect(state.previews).toEqual([]);
  expect(state.writes).toHaveLength(1);
  expect(state.writes[0].revision).toBe(baseline);
  expect(state.operation).toBeNull();
  expect(state.settings.dnsProxy.timeoutMs).toBe(9000);
  expect(await hasUnloadWarning(page)).toBe(true);
});

for (const failure of ["validation", "server"] as const) {
  test(`${failure} rejection retains the form and permits an explicit corrected save`, async ({ page }) => {
    const { state } = await backend(page);
    state.putFailure = failure;
    await page.goto("/");
    const timeout = await openGeneral(page);
    await timeout.fill("7500");
    await confirmSave(page);
    if (failure === "server") await openFeedback(page);
    await expect(page.getByText(failure === "validation" ? "Timeout rejected by server" : "Settings application is unavailable", { exact: false }).first()).toBeVisible();
    await expect(timeout).toHaveValue("7500");
    expect(state.settings.dnsProxy.timeoutMs).toBe(5000);
    expect(state.operation).toBeNull();
    expect(await hasUnloadWarning(page)).toBe(true);
    if (failure === "server") await closeFeedback(page);
    state.putFailure = null;
    await timeout.fill("8000");
    await confirmSave(page);
    await applied(page);
    expect(state.settings.dnsProxy.timeoutMs).toBe(8000);
    expect(state.writes).toHaveLength(2);
  });
}

for (const failure of ["lost-ack", "malformed"] as const) {
  test(`${failure} acknowledgement keeps the draft and checking does not repeat PUT`, async ({ page }) => {
    await page.clock.install();
    const { state, complete } = await backend(page);
    state.putFailure = failure;
    state.holdApplying = true;
    await page.goto("/");
    const timeout = await openGeneral(page);
    await timeout.fill("7500");
    await confirmSave(page);
    await expect.poll(() => state.checkReads).toBeGreaterThan(0);
    await page.clock.fastForward(30000);
    await openFeedback(page);
    const check = page.getByRole("button", { name: "Check application", exact: true });
    await expect(check).toBeVisible();
    await expect(check).toBeEnabled();
    await expect(timeout).toHaveValue("7500");
    expect(state.writes).toHaveLength(1);
    expect(await hasUnloadWarning(page)).toBe(true);
    complete();
    await check.click();
    await applied(page);
    expect(state.settings.dnsProxy.timeoutMs).toBe(7500);
    expect(state.writes).toHaveLength(1);
  });
}

for (const failure of ["failed", "rollback_failed"] as const) {
  test(`${failure} application outcome is visible and preserves the requested values`, async ({ page }) => {
    const { state } = await backend(page);
    state.applyFailure = failure;
    await page.goto("/");
    const timeout = await openGeneral(page);
    await timeout.fill("7500");
    await confirmSave(page);
    await openFeedback(page);
    await expect(page.getByText("Could not start the requested DNS listener", { exact: false }).first()).toBeVisible();
    await closeFeedback(page);
    await expect(timeout).toHaveValue("7500");
    await expect(page.locator("#general")).toHaveAttribute("data-application-state", failure);
    await expect(page.getByText("Settings applied", { exact: true })).toHaveCount(0);
    expect(state.settings.dnsProxy.timeoutMs).toBe(5000);
    expect(await hasUnloadWarning(page)).toBe(true);
    if (failure === "failed") {
      state.applyFailure = null;
      await confirmSave(page);
      await applied(page);
      expect(state.settings.dnsProxy.timeoutMs).toBe(7500);
    }
  });
}

test("General drafts survive tab changes and saving retains unrelated group and subscription drafts", async ({ page }) => {
  const { state } = await backend(page);
  await page.goto("/");
  const timeout = await openGeneral(page);
  await timeout.fill("7500");
  await showPage(page, "Groups");
  await page.locator(".group-name").first().fill("Unsaved group");
  await showPage(page, "Subscriptions");
  await page.locator(".subscription-name").first().fill("Unsaved subscription");
  await openGeneral(page);
  await expect(timeout).toHaveValue("7500");
  await confirmSave(page);
  await applied(page);
  await showPage(page, "Groups");
  await expect(page.locator(".group-name").first()).toHaveValue("Unsaved group");
  await expect(page.locator("#save-changes")).toBeEnabled();
  await showPage(page, "Subscriptions");
  await expect(page.locator(".subscription-name").first()).toHaveValue("Unsaved subscription");
  await expect(page.locator("#save-subscriptions")).toBeEnabled();
  expect(state.structuredWrites).toEqual([]);
  expect(state.groups[0].name).toBe("Routing group");
  expect(state.subscriptions[0].name).toBe("Domain subscription");
  expect(await hasUnloadWarning(page)).toBe(true);
});

test("edits made in another section during General application survive completion", async ({ page }) => {
  const { state, complete } = await backend(page);
  state.holdApplying = true;
  await page.goto("/");
  const timeout = await openGeneral(page);
  await timeout.fill("7500");
  await confirmSave(page);
  await expect.poll(() => state.checkReads).toBeGreaterThan(0);
  await showPage(page, "Groups");
  const name = page.locator(".group-name").first();
  await name.fill("Typed during application");
  complete();
  await openGeneral(page);
  await applied(page);
  await showPage(page, "Groups");
  await expect(name).toHaveValue("Typed during application");
  await expect(page.locator("#save-changes")).toBeEnabled();
  expect(state.structuredWrites).toEqual([]);
  expect(state.writes).toHaveLength(1);
});

for (const shortcut of ["Control+s", "Meta+s"]) {
  test(`${shortcut} in General cannot save hidden groups or subscriptions`, async ({ page }) => {
    const { state } = await backend(page);
    await page.goto("/");
    await showPage(page, "Groups");
    await page.locator(".group-name").first().fill("Group draft");
    await showPage(page, "Subscriptions");
    await page.locator(".subscription-name").first().fill("Subscription draft");
    const timeout = await openGeneral(page);
    await timeout.fill("7500");
    await timeout.press(shortcut);
    const confirmation = page.getByRole("dialog", { name: "Apply general settings?", exact: true });
    await expect(confirmation).toBeVisible();
    await confirmation.getByRole("button", { name: "Cancel", exact: true }).click();
    await showPage(page, "Groups");
    await expect(page.locator("#save-changes")).toBeEnabled();
    await expect(page.locator(".group-name").first()).toHaveValue("Group draft");
    await showPage(page, "Subscriptions");
    await expect(page.locator("#save-subscriptions")).toBeEnabled();
    await expect(page.locator(".subscription-name").first()).toHaveValue("Subscription draft");
    expect(state.structuredWrites).toEqual([]);
    expect(state.writes).toEqual([]);
    expect(state.previews).toEqual([]);
  });
}

test("a changed web port offers a clean destination without sending credentials to it", async ({ page }) => {
  await page.addInitScript(() => localStorage.setItem("auth", JSON.stringify({ value: "initial-token" })));
  const { state } = await backend(page);
  state.settings.httpWeb.auth.enabled = true;
  await page.goto("/");
  await openGeneral(page);
  const originalUrl = page.url();
  await page.getByRole("spinbutton", { name: "Web port", exact: true }).fill("8081");
  await confirmSave(page);
  await openFeedback(page);
  const destination = page.getByRole("link", { name: /^Open new web address/ });
  await expect(destination).toHaveAttribute("href", /:8081\/$/);
  const href = await destination.getAttribute("href");
  expect(href).not.toContain("initial-token");
  expect(href).not.toContain("?");
  expect(page.url()).toBe(originalUrl);
  expect(state.requests.filter(({ url }) => new URL(url).port === "8081")).toEqual([]);
  expect(state.writes[0].settings.httpWeb.host.port).toBe(8081);
  expect(state.writes[0].allow_dns_restart).toBe(true);
  expect(state.previews).toEqual([]);
});

test("disabling the web interface explains only the expected loss of web access", async ({ page }) => {
  const { state } = await backend(page);
  await page.goto("/");
  await openGeneral(page);
  await page.getByRole("switch", { name: "Enable web interface", exact: true }).click();
  await page.locator("#save-settings").click();
  const warning = page.getByRole("dialog", { name: "Apply general settings?", exact: true });
  await expect(warning).toBeVisible();
  await expect(warning).not.toContainText("DNS routing may be temporarily unavailable");
  await expect(warning).toContainText("The web interface will be disabled");
  expect(state.previews).toEqual([]);
  expect(state.writes).toHaveLength(0);
  await warning.getByRole("button", { name: "Apply", exact: true }).click();
  await openFeedback(page);
  await expect(page.getByText("If web access is disabled, this page cannot confirm the result. Your draft is preserved.", { exact: true })).toBeVisible();
  expect(state.writes).toHaveLength(1);
  expect(state.writes[0].settings.httpWeb.enabled).toBe(false);
  expect(state.writes[0].allow_dns_restart).toBe(false);
  await expect(page.getByRole("link", { name: /^Open new web address/ })).toHaveCount(0);
});

test("enabling sign-in preserves the accepted General save through authentication and verification", async ({ page }) => {
  const { state, complete } = await backend(page);
  state.holdApplying = true;
  await page.goto("/");
  const timeout = await openGeneral(page);
  await timeout.fill("7500");
  await page.getByRole("switch", { name: "Enable authentication", exact: true }).click();
  await confirmSave(page);
  await expect.poll(() => state.checkReads).toBeGreaterThan(0);
  expect(state.writes).toHaveLength(1);
  expect(state.writes[0].settings.httpWeb.auth.enabled).toBe(true);
  const operationId = state.operation?.id;
  const unauthorized = page.waitForResponse((response) => new URL(response.url()).pathname.endsWith("/system/settings") && response.status() === 401);
  complete();
  await unauthorized;
  const login = page.getByRole("dialog", { name: "Sign In", exact: true });
  await expect(login).toBeVisible();
  expect(await hasUnloadWarning(page)).toBe(true);
  await login.locator("#login").fill("root");
  await login.locator("#login").press("Control+s");
  expect(state.writes).toHaveLength(1);
  expect(state.structuredWrites).toEqual([]);
  await login.locator("#password").fill("correct-password");
  await login.getByRole("button", { name: "Sign In", exact: true }).click();
  await expect(login).toHaveCount(0);
  await expect(timeout).toHaveValue("7500");
  await expect(page.getByRole("switch", { name: "Enable authentication", exact: true })).toBeChecked();
  await expect(page.locator("#general")).not.toHaveAttribute("data-application-state", "succeeded");
  await openFeedback(page);
  const check = page.getByRole("button", { name: "Check application", exact: true });
  await expect(check).toBeEnabled();
  await check.click();
  await applied(page);
  expect(state.logins).toBe(1);
  expect(state.operation?.id).toBe(operationId);
  expect(state.writes).toHaveLength(1);
  expect(state.requests.filter(({ path, method }) => path === "/system/settings" && method === "PUT")[0].authorization).toBeUndefined();
  expect(state.requests.some(({ path, method, authorization }) => path === "/system/settings" && method === "GET" && authorization === "Bearer initial-token")).toBe(true);
  expect(await hasUnloadWarning(page)).toBe(false);
});

test("expired authentication preserves General, group and subscription drafts through login", async ({ page }) => {
  await page.addInitScript(() => localStorage.setItem("auth", JSON.stringify({ value: "initial-token" })));
  const { state } = await backend(page);
  state.settings.httpWeb.auth.enabled = true;
  await page.goto("/");
  const timeout = await openGeneral(page);
  await timeout.fill("7500");
  await showPage(page, "Groups");
  await page.locator(".group-name").first().fill("Group survives login");
  await showPage(page, "Subscriptions");
  await page.locator(".subscription-name").first().fill("Subscription survives login");
  state.acceptedToken = "renewed-token";
  await showPage(page, "Settings");
  const login = page.getByRole("dialog", { name: "Sign In", exact: true });
  await expect(login).toBeVisible();
  await login.locator("#login").fill("root");
  await login.locator("#login").press("Control+s");
  expect(state.structuredWrites).toEqual([]);
  expect(state.writes).toEqual([]);
  await login.locator("#password").fill("correct-password");
  await login.getByRole("button", { name: "Sign In", exact: true }).click();
  await expect(login).toHaveCount(0);
  expect(state.logins).toBe(1);
  await openGeneral(page);
  await expect(timeout).toHaveValue("7500");
  await showPage(page, "Groups");
  await expect(page.locator(".group-name").first()).toHaveValue("Group survives login");
  await expect(page.locator("#save-changes")).toBeEnabled();
  await showPage(page, "Subscriptions");
  await expect(page.locator(".subscription-name").first()).toHaveValue("Subscription survives login");
  await expect(page.locator("#save-subscriptions")).toBeEnabled();
  expect(state.structuredWrites).toEqual([]);
  expect(await hasUnloadWarning(page)).toBe(true);
});

test("invalid numeric and interface fields block Save until corrected", async ({ page }) => {
  const { state } = await backend(page);
  await page.goto("/");
  const timeout = await openGeneral(page);
  for (const invalid of ["", "0", "1.5", "4294967296"]) {
    await timeout.fill(invalid);
    await expect(page.locator("#save-settings")).toBeDisabled();
    expect(state.writes).toEqual([]);
  }
  await timeout.fill("7500");
  const port = page.getByRole("spinbutton", { name: "Web port", exact: true });
  await port.fill("65536");
  await expect(page.locator("#save-settings")).toBeDisabled();
  await port.fill("8080");
  const links = page.getByRole("textbox", { name: "DNS interception interfaces", exact: true });
  await links.fill("br0, br0");
  await expect(page.locator("#save-settings")).toBeDisabled();
  await links.fill("br0");
  await expect(page.locator("#save-settings")).toBeEnabled();
  expect(state.writes).toEqual([]);
});

test("a failed application check preserves the pending save and retry only reads its result", async ({ page }) => {
  await page.clock.install();
  const { state, complete } = await backend(page);
  state.holdApplying = true;
  await page.goto("/");
  const timeout = await openGeneral(page);
  await timeout.fill("7500");
  state.readFailure = "network";
  await confirmSave(page);
  await expect.poll(() => state.checkReads).toBeGreaterThan(0);
  await page.clock.fastForward(30000);
  await openFeedback(page);
  const check = page.getByRole("button", { name: "Check application", exact: true });
  await expect(check).toBeEnabled();
  await expect(page.getByText("Could not confirm whether the settings were applied. Your draft is preserved.", { exact: true })).toBeVisible();
  await expect(timeout).toHaveValue("7500");
  expect(state.writes).toHaveLength(1);
  expect(await hasUnloadWarning(page)).toBe(true);
  state.readFailure = null;
  complete();
  await check.click();
  await applied(page);
  expect(state.writes).toHaveLength(1);
});

test("web access changes cannot discard unrelated drafts through navigation", async ({ page }) => {
  const { state } = await backend(page);
  await page.goto("/");
  await openGeneral(page);
  await page.getByRole("spinbutton", { name: "Web port", exact: true }).fill("8081");
  await showPage(page, "Groups");
  await page.locator(".group-name").first().fill("Keep this draft");
  await openGeneral(page);
  await expect(page.locator("#save-settings")).toBeDisabled();
  await openFeedback(page);
  await expect(page.getByText("Save changes in Groups and Subscriptions before changing web access.", { exact: true })).toBeVisible();
  await expect(page.getByRole("spinbutton", { name: "Web port", exact: true })).toHaveValue("8081");
  expect(state.writes).toEqual([]);
  expect(state.structuredWrites).toEqual([]);
  expect(await hasUnloadWarning(page)).toBe(true);
});

for (const russian of [false, true]) {
  test(`General controls and confirmation remain accessible on a narrow ${russian ? "Russian" : "English"} page`, async ({ page }) => {
    await page.setViewportSize({ width: 390, height: 844 });
    if (russian)
      await page.addInitScript(() => localStorage.setItem("locale", JSON.stringify({ value: "ru" })));
    const { state } = await backend(page);
    await page.goto("/");
    await page.getByRole("button", { name: "Open menu", exact: true }).click();
    await page.getByRole("tab", { name: russian ? "Настройки" : "Settings", exact: true }).click();
    const tab = page.getByRole("tab", { name: russian ? "Общие" : "General", exact: true });
    await tab.click();
    const web = page.locator(".settings-group").filter({
      has: page.getByRole("heading", { name: russian ? "Веб-интерфейс" : "Web interface", exact: true }),
    });
    await expect(web.locator("label")).toHaveText(russian ? ["Включить", "Включить авторизацию", "Адрес", "Порт"] : ["Enable", "Enable authentication", "Address", "Port"]);
    await page.getByText(russian ? "Таймаут и лимиты" : "Timeout and limits", { exact: true }).click();
    const timeout = page.getByRole("spinbutton", { name: russian ? "Таймаут ответа (мс)" : "Response timeout (ms)", exact: true });
    await timeout.fill("7500");
    await expect(page.getByRole("button", { name: russian ? "Загрузить настройки заново" : "Reload settings", exact: true })).toHaveCount(0);
    await expect(page.getByText(russian ? "Несохранённые изменения" : "Unsaved changes", { exact: true })).toHaveCount(0);
    const save = page.getByRole("button", { name: russian ? "Сохранить изменения" : "Save Changes", exact: true });
    for (const control of [tab, save]) {
      await expect(control).toBeInViewport();
      const box = await control.boundingBox();
      expect(box).not.toBeNull();
      expect(box!.x).toBeGreaterThanOrEqual(0);
      expect(box!.x + box!.width).toBeLessThanOrEqual(390);
    }
    expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(390);
    await save.click();
    const dialog = page.getByRole("dialog", { name: russian ? "Применить общие настройки?" : "Apply general settings?", exact: true });
    await expect(dialog).toBeVisible();
    const cancel = dialog.getByRole("button", { name: russian ? "Отмена" : "Cancel", exact: true });
    await expect(cancel).toBeInViewport();
    await expect(dialog.getByRole("button", { name: russian ? "Применить" : "Apply", exact: true })).toBeInViewport();
    await cancel.click();
    await expect(timeout).toHaveValue("7500");
    expect(state.writes).toEqual([]);
    expect(state.previews).toEqual([]);
  });
}

for (const width of [1280, 390, 320]) {
  test(`General uses the shared interface picker and keeps custom names at ${width}px`, async ({ page }) => {
    await page.setViewportSize({ width, height: 900 });
    const { state } = await backend(page);
    state.interfaces.find((item) => item.id === "tun1")!.name = "A long interface description ".repeat(8);
    await page.goto("/");
    await openGeneral(page);
    const links = page.getByRole("textbox", { name: "DNS interception interfaces", exact: true });
    await expect(links).not.toHaveAttribute("list");
    await expect(page.locator("#general datalist")).toHaveCount(0);
    await links.fill("br0, custom0");
    const picker = page.getByRole("button", { name: "Add interface", exact: true });
    await picker.click();
    await expect(page.getByRole("option", { name: "blackhole", exact: true })).toHaveCount(0);
    await expect(page.getByRole("option", { name: "br0", exact: true })).toHaveCount(0);
    const option = page.getByRole("option", { name: /^tun1/ });
    const box = await option.boundingBox();
    expect(box!.x).toBeGreaterThanOrEqual(0);
    expect(box!.x + box!.width).toBeLessThanOrEqual(width);
    await page.keyboard.press("Escape");
    await expect(picker).toBeFocused();
    await picker.click();
    await option.click();
    await expect(links).toHaveValue("br0, custom0, tun1");
    await picker.click();
    await expect(page.getByRole("option", { name: /^tun1/ })).toHaveCount(0);
    await page.keyboard.press("Escape");
    await links.fill("br0, custom0");
    await picker.click();
    await page.getByRole("option", { name: /^tun1/ }).click();
    await expect(links).toHaveValue("br0, custom0, tun1");
    expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(width);
    await confirmSave(page);
    await applied(page);
    expect(state.settings.link).toEqual(["br0", "custom0", "tun1"]);
  });
}

for (const failure of ["network", "malformed"] as const) {
  test(`General shows one load error and Retry recovers after ${failure}`, async ({ page }) => {
    const { state } = await backend(page);
    state.readFailure = failure;
    await page.goto("/");
    await showPage(page, "Settings");
    await page.getByRole("tab", { name: "General", exact: true }).click();
    await expect(page.getByRole("alert")).toHaveCount(1);
    await expect(page.getByRole("button", { name: "Settings need attention" })).toHaveCount(0);
    await expect(page.getByText("Failed to load general settings", { exact: true })).toBeVisible();
    state.readFailure = null;
    await page.getByRole("button", { name: "Retry", exact: true }).click();
    await expect(page.getByRole("textbox", { name: "Upstream DNS server", exact: true })).toHaveValue("127.0.0.1");
    await expect(page.getByRole("alert")).toHaveCount(0);
    expect(state.writes).toHaveLength(0);
  });
}

test("General shows a server field error once and clears it after correcting that field", async ({ page }) => {
  const { state } = await backend(page);
  state.putFailure = "validation";
  await page.goto("/");
  const timeout = await openGeneral(page);
  await timeout.fill("7500");
  await confirmSave(page);
  await expect(page.getByText("Timeout rejected by server", { exact: true })).toHaveCount(1);
  await expect(timeout).toHaveAttribute("aria-invalid", "true");
  await expect(timeout).toHaveAttribute("aria-describedby", "general-timeoutMs-error");
  await expect(page.getByRole("button", { name: "Settings need attention" })).toHaveCount(0);
  await timeout.fill("8000");
  await expect(page.getByText("Timeout rejected by server", { exact: true })).toHaveCount(0);
  await expect(timeout).toHaveAttribute("aria-invalid", "false");
  state.putFailure = null;
  await confirmSave(page);
  await applied(page);
  expect(state.settings.dnsProxy.timeoutMs).toBe(8000);
});

test("General disables shared controls during application and restores them afterwards", async ({ page }) => {
  const { state, complete } = await backend(page);
  state.holdApplying = true;
  await page.goto("/");
  const timeout = await openGeneral(page);
  await timeout.fill("7500");
  await confirmSave(page);
  await expect.poll(() => state.pending).not.toBeNull();
  const controls = [
    timeout,
    page.getByRole("button", { name: "Add interface", exact: true }),
    page.getByRole("button", { name: "Log detail level", exact: true }),
    page.getByRole("switch", { name: "Intercept queries on port 53", exact: true }),
    page.getByRole("button", { name: "Timeout and limits", exact: true }),
  ];
  for (const control of controls) await expect(control).toBeDisabled();
  complete();
  await applied(page);
  for (const control of controls) await expect(control).toBeEnabled();
});

test("General fields and sections support keyboard focus without native suggestion popups", async ({ page }) => {
  await backend(page);
  await page.goto("/");
  const timeout = await openGeneral(page);
  const disclosure = page.getByRole("button", { name: "Timeout and limits", exact: true });
  await disclosure.focus();
  await page.keyboard.press("Space");
  await expect(disclosure).toHaveAttribute("aria-expanded", "false");
  await expect(timeout).not.toBeVisible();
  await page.keyboard.press("Space");
  await expect(timeout).toBeVisible();
  const logLevel = page.getByRole("button", { name: "Log detail level", exact: true });
  await logLevel.focus();
  await expect(logLevel).toBeFocused();
  await page.keyboard.press("Enter");
  await expect(page.getByRole("option", { name: "Debug", exact: true })).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(logLevel).toBeFocused();
  await page.getByRole("switch", { name: "Enable web interface", exact: true }).click();
  await expect(page.getByRole("switch", { name: "Enable authentication", exact: true })).toBeDisabled();
  await expect(page.getByRole("spinbutton", { name: "Web port", exact: true })).toBeDisabled();
});

test("a delayed unauthorized response cannot discard a renewed login or the General draft", async ({ page }) => {
  await page.addInitScript(() => localStorage.setItem("auth", JSON.stringify({ value: "initial-token" })));
  const { state } = await backend(page);
  state.settings.httpWeb.auth.enabled = true;
  await page.goto("/");
  const timeout = await openGeneral(page);
  await timeout.fill("7500");
  let release: () => void = () => {};
  const delayed = new Promise<void>((resolve) => { release = resolve; });
  let entered: () => void = () => {};
  const captured = new Promise<void>((resolve) => { entered = resolve; });
  let held = false;
  await page.route("**/api/v1/profiles", async (route) => {
    if (!held && route.request().method() === "GET") {
      held = true;
      entered();
      await delayed;
      return route.fulfill({ status: 401, json: { error: "Expired credentials" } });
    }
    return route.fallback();
  });
  await showPage(page, "Groups");
  state.acceptedToken = "renewed-token";
  await showPage(page, "Settings");
  await captured;
  await confirmSave(page);
  const login = page.getByRole("dialog", { name: "Sign In", exact: true });
  await expect(login).toBeVisible();
  await login.locator("#login").fill("root");
  await login.locator("#password").fill("correct-password");
  await login.getByRole("button", { name: "Sign In", exact: true }).click();
  await expect(login).toHaveCount(0);
  const response = page.waitForResponse((response) => response.url().endsWith("/profiles") && response.status() === 401);
  release();
  await response;
  await page.evaluate(() => new Promise<void>((resolve) => requestAnimationFrame(() => resolve())));
  expect(await page.evaluate(() => JSON.parse(localStorage.getItem("auth") ?? "{}").value)).toBe("renewed-token");
  await expect(login).toHaveCount(0);
  await expect(timeout).toHaveValue("7500");
  await confirmSave(page);
  await applied(page);
  expect(state.logins).toBe(1);
  expect(state.settings.dnsProxy.timeoutMs).toBe(7500);
  expect(state.previews).toEqual([]);
});


for (const russian of [false, true]) {
  test(`settings failures do not create under-tab banners (${russian ? "ru" : "en"})`, async ({
    page,
  }) => {
    await page.setViewportSize({ width: 390, height: 844 });
    if (russian)
      await page.addInitScript(() =>
        localStorage.setItem("locale", JSON.stringify({ value: "ru" })),
      );
    const { state, revision } = await backend(page);
    // An external operation exposes the explicit refresh action. Tab changes
    // intentionally reuse the accepted snapshot and must not induce a read.
    state.operation = { id: "external", state: "applying", target_revision: revision() };
    await page.goto("/");
    await page.getByRole("button", { name: "Open menu", exact: true }).click();
    await page.getByRole("tab", { name: russian ? "Настройки" : "Settings", exact: true }).click();
    await page.getByRole("tab", { name: russian ? "Общие" : "General", exact: true }).click();
    await expect(page.locator("#general-additionalTTLSeconds")).toHaveValue("3600");
    const header = page.locator(".settings-toolbar");
    const before = (await header.boundingBox())!;
    expect(state.checkReads).toBe(1);
    state.readFailure = "network";
    await page.getByRole("tab", { name: russian ? "Профили" : "Profiles", exact: true }).click();
    await page.getByRole("tab", { name: russian ? "Общие" : "General", exact: true }).click();
    const attention = page.getByRole("button", {
      name: russian ? "Настройки требуют внимания" : "Settings need attention",
      exact: true,
    });
    await expect(attention).toBeVisible();
    expect(state.checkReads).toBe(1);
    const details = page.getByRole("dialog", {
      name: russian ? "Настройки требуют внимания" : "Settings need attention",
      exact: true,
    });
    const check = details.getByRole("button", {
      name: russian ? "Проверить применение" : "Check application",
      exact: true,
    });
    await attention.click();
    await expect(details.getByRole("alert")).toHaveCount(0);
    await check.click();
    await expect.poll(() => state.checkReads).toBe(2);
    await expect(page.locator("#general")).toHaveAttribute("aria-busy", "false");
    // Starting a request closes the feedback popover; reopen the resulting error.
    await expect(details).toHaveCount(0);
    await expect(attention).toBeVisible();
    await attention.click();
    await expect(details.getByRole("alert")).toBeVisible();
    await expect(page.locator("#general-additionalTTLSeconds")).toHaveValue("3600");
    await page.keyboard.press("Escape");
    await expect(details).toHaveCount(0);
    await expect(header.locator(".application-error, .connection-notice, .notice")).toHaveCount(0);
    expect(Math.abs((await header.boundingBox())!.height - before.height)).toBeLessThanOrEqual(1);
    await page.getByRole("tab", { name: russian ? "Профили" : "Profiles", exact: true }).click();
    await expect(page.getByRole("alert")).toHaveCount(0);
    await attention.focus();
    await page.keyboard.press("Enter");
    await expect(details.getByRole("alert")).toBeVisible();
    await page.keyboard.press("Escape");
    await expect(details).toHaveCount(0);
    await expect(attention).toBeFocused();
    await expect(header.locator(".application-error, .connection-notice, .notice")).toHaveCount(0);
    expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(
      390,
    );
    // A successful explicit retry clears the error without saving or losing
    // the accepted form. Returning to General still does not refetch it.
    state.readFailure = null;
    state.operation = { ...state.operation, state: "succeeded" };
    await attention.click();
    await check.click();
    await expect.poll(() => state.checkReads).toBe(3);
    await expect(details.getByRole("alert")).toHaveCount(0);
    await page.keyboard.press("Escape");
    await expect(details).toHaveCount(0);
    await page.getByRole("tab", { name: russian ? "Общие" : "General", exact: true }).click();
    await expect(page.locator("#general-additionalTTLSeconds")).toHaveValue("3600");
    await expect(page.locator("#general-additionalTTLSeconds")).toBeEnabled();
    await expect(attention).toBeHidden();
    expect(state.checkReads).toBe(3);
    expect(state.writes).toEqual([]);
  });
}

test("NFQUEUE settings validate, save, reload and preserve the proxy configuration", async ({
  page,
}) => {
  const { state } = await backend(page);
  await page.goto("/");
  await openGeneral(page);
  await page.getByRole("textbox", { name: "Upstream DNS server", exact: true }).fill("8.8.8.8");
  await page.getByLabel("DNS processing mode", { exact: true }).click();
  await page.getByRole("option", { name: "NFQUEUE (experimental)", exact: true }).click();
  await expect(page.getByRole("textbox", { name: "Upstream DNS server", exact: true })).toHaveCount(
    0,
  );
  await expect(
    page.getByRole("switch", { name: "Filter IPv6 answers (AAAA)", exact: true }),
  ).toHaveCount(0);
  const queue = page.getByRole("spinbutton", { name: "Queue number", exact: true });
  await queue.fill("65536");
  await expect(queue).toHaveAttribute("aria-invalid", "true");
  await expect(page.locator("#save-settings")).toBeDisabled();
  await queue.fill("0");
  await confirmSave(page);
  await applied(page);
  expect(state.settings.dnsProxy.mode).toBe("nfqueue");
  expect(state.settings.dnsProxy.nfqueue.queueNum).toBe(0);
  expect(state.settings.dnsProxy.upstream.address).toBe("8.8.8.8");
  expect(state.settings.dnsProxy.disableDropAAAA).toBe(false);
  expect(state.writes).toHaveLength(1);
  expect(state.writes[0].allow_dns_restart).toBe(true);
  await page.reload();
  await showPage(page, "Settings");
  await page.getByRole("tab", { name: "General", exact: true }).click();
  await expect(queue).toHaveValue("0");
  await page.getByLabel("DNS processing mode", { exact: true }).click();
  await page.getByRole("option", { name: "DNS proxy", exact: true }).click();
  await expect(page.getByRole("textbox", { name: "Upstream DNS server", exact: true })).toHaveValue(
    "8.8.8.8",
  );
  await expect(
    page.getByRole("switch", { name: "Filter IPv6 answers (AAAA)", exact: true }),
  ).toHaveAttribute("aria-checked", "true");
  await confirmSave(page);
  await applied(page);
  expect(state.settings.dnsProxy.mode).toBe("proxy");
});

test("NFQUEUE activation failure preserves the draft and allows an explicit retry", async ({
  page,
}) => {
  const { state } = await backend(page);
  state.applyFailure = "failed";
  await page.goto("/");
  await openGeneral(page);
  await page.getByLabel("DNS processing mode", { exact: true }).click();
  await page.getByRole("option", { name: "NFQUEUE (experimental)", exact: true }).click();
  await page.getByRole("spinbutton", { name: "Queue number", exact: true }).fill("1234");
  await confirmSave(page);
  await expect(page.locator("#general")).toHaveAttribute("data-application-state", "failed");
  expect(state.settings.dnsProxy.mode).toBe("proxy");
  await expect(page.getByRole("spinbutton", { name: "Queue number", exact: true })).toHaveValue(
    "1234",
  );
  expect(state.writes).toHaveLength(1);
  state.applyFailure = null;
  await confirmSave(page);
  await applied(page);
  expect(state.writes).toHaveLength(2);
  expect(state.settings.dnsProxy.nfqueue.queueNum).toBe(1234);
});

for (const russian of [false, true]) {
  for (const width of [1280, 390]) {
    test(`DNS modes fit ${width}px and preserve field spacing (${russian ? "ru" : "en"})`, async ({
      page,
    }, testInfo) => {
      await page.setViewportSize({ width, height: width === 390 ? 844 : 900 });
      if (russian)
        await page.addInitScript(() =>
          localStorage.setItem("locale", JSON.stringify({ value: "ru" })),
        );
      const { state } = await backend(page);
      state.settings.dnsProxy.mode = "nfqueue";
      await page.goto("/");
      await openMobileNavigation(page);
      await page
        .getByRole("tab", { name: russian ? "Настройки" : "Settings", exact: true })
        .click();
      await page.getByRole("tab", { name: russian ? "Общие" : "General", exact: true }).click();
      await expect(
        page.getByRole("spinbutton", {
          name: russian ? "Номер очереди" : "Queue number",
          exact: true,
        }),
      ).toHaveValue("3553");
      await expect(
        page.getByLabel(russian ? "Режим обработки DNS" : "DNS processing mode", { exact: true }),
      ).toBeVisible();
      expect(
        await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth),
      ).toBe(true);
      await page.screenshot({ path: testInfo.outputPath("nfqueue-controls.png"), fullPage: true });

      await page.getByLabel(russian ? "Режим обработки DNS" : "DNS processing mode", { exact: true }).click();
      await page.getByRole("option", { name: russian ? "DNS-прокси" : "DNS proxy", exact: true }).click();
      const upstream = page.locator('label[for="general-upstreamAddress"]');
      await expect(upstream).toBeVisible();
      await expect.poll(async () =>
        upstream.evaluate((label) => {
          const endpoints = label.closest(".endpoint-grid")!;
          const mode = document.getElementById("general-dnsMode")!.closest(".field-grid")!;
          const gap = label.getBoundingClientRect().top - mode.getBoundingClientRect().bottom;
          const rowGap = parseFloat(getComputedStyle(endpoints).rowGap);
          // The gap between grids must match the normal vertical field spacing.
          return rowGap > 0 && Math.abs(gap - rowGap) <= 1;
        }),
      ).toBe(true);
      expect(
        await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth),
      ).toBe(true);
      await page.screenshot({ path: testInfo.outputPath("dns-proxy-controls.png"), fullPage: true });
      expect(state.writes).toHaveLength(0);
    });
  }
}
