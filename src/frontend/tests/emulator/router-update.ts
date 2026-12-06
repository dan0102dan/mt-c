/** Run against an actual router emulator; only browser GitHub metadata is routed
 * to the local release fixture. Router APIs and both package managers stay real. */
import { strict as assert } from "node:assert";
import { mkdir, writeFile } from "node:fs/promises";
import { resolve } from "node:path";
import { parseArgs } from "node:util";
import { chromium, expect, type Page } from "@playwright/test";

import { parseBuildInfo, parseStatus, RELEASE_API } from "../../src/modules/updates/releases";

const { values } = parseArgs({
  args: process.argv.slice(2),
  options: {
    "router-url": { type: "string" },
    "fixture-url": { type: "string" },
    "output-dir": { type: "string" },
    "browser-path": { type: "string" },
  },
  strict: true,
});
if (!values["router-url"] || !values["fixture-url"] || !values["output-dir"]) {
  throw new Error("Required: --router-url URL --fixture-url URL --output-dir PATH");
}

const router = new URL(values["router-url"]);
const fixture = new URL(values["fixture-url"]);
const output = resolve(values["output-dir"]);
await mkdir(output, { recursive: true });

const browser = await chromium.launch({ headless: true, executablePath: values["browser-path"] });
const context = await browser.newContext({
  viewport: { width: 1280, height: 900 },
  locale: "en-US",
});
await context.tracing.start({ screenshots: true, snapshots: true, sources: true });
const page = await context.newPage();
const browserErrors: string[] = [];
page.on("pageerror", (error) => browserErrors.push(error.message));

await page.route(`${RELEASE_API}?per_page=100`, async (route) => {
  const response = await fetch(new URL("/releases", fixture));
  assert.equal(response.status, 200, "release fixture must be reachable");
  await route.fulfill({ contentType: "application/json", body: await response.text() });
});

async function info() {
  const response = await context.request.get(new URL("/api/v1/system/update", router).href, {
    timeout: 5000,
  });
  assert.equal(response.status(), 200);
  return parseBuildInfo(await response.json());
}

async function status() {
  const response = await context.request.get(new URL("/api/v1/system/update/status", router).href, {
    timeout: 5000,
  });
  assert.equal(response.status(), 200);
  return parseStatus(await response.json());
}

async function openPopup(target: Page) {
  await target.getByRole("button", { name: /Software update:/ }).click();
  const popup = target.getByRole("dialog", { name: "Software update", exact: true });
  await expect(popup).toBeVisible();
  return popup;
}

async function record(name: string) {
  const evidence = {
    info: await info().catch((error: unknown) => String(error)),
    status: await status().catch((error: unknown) => String(error)),
    browserErrors,
  };
  await writeFile(resolve(output, `${name}.json`), JSON.stringify(evidence, null, 2) + "\n");
  await page.screenshot({ path: resolve(output, `${name}.png`), fullPage: true });
}

try {
  await page.goto(router.href, { waitUntil: "domcontentloaded" });
  const previous = await info();
  assert.equal(previous.can_install, true, previous.reason);
  assert.notEqual(
    previous.installed_version,
    "999.999.999",
    "start with the actual previous release",
  );
  let popup = await openPopup(page);
  await expect(popup.getByRole("button", { name: "Update", exact: true })).toBeEnabled();
  await record("before-update");
  await popup.getByRole("button", { name: "Update", exact: true }).click();

  await expect
    .poll(
      async () => {
        const current = await info().catch(() => null);
        return { version: current?.installed_version, revision: current?.installed_revision };
      },
      {
        timeout: 180000,
        intervals: [500, 1000, 2000],
        message: "the real package manager installs the new router binary",
      },
    )
    .toEqual({ version: "999.999.999", revision: 1 });
  await expect(popup.getByRole("button", { name: "Up to date", exact: true })).toBeDisabled({
    timeout: 60000,
  });
  assert.equal(await page.evaluate(() => sessionStorage.getItem("mt-c.update-pending.v1")), null);
  await record("update-succeeded");

  // Load the UI which was installed by the real first update, then publish an
  // invalid package archive with a valid digest to reach opkg/apk itself.
  await page.reload({ waitUntil: "domcontentloaded" });
  const changed = await fetch(new URL("/scenario/failure", fixture), { method: "POST" });
  assert.equal(changed.status, 200);
  await page.reload({ waitUntil: "domcontentloaded" });
  popup = await openPopup(page);
  await expect(popup.getByRole("button", { name: "Update", exact: true })).toBeEnabled();
  await popup.getByRole("button", { name: "Update", exact: true }).click();
  await expect
    .poll(async () => (await status().catch(() => null))?.stage, {
      timeout: 180000,
      intervals: [500, 1000, 2000],
      message: "the invalid archive produces a persistent package-manager failure",
    })
    .toBe("failed");

  const failed = await status();
  const diagnostics = failed.output;
  assert.equal(failed.target_version, "999.999.1000");
  assert.ok(failed.error, "a failed package manager supplies an error summary");
  assert.ok(
    typeof diagnostics === "string" && diagnostics.trim(),
    "the real package manager's diagnostic output is preserved",
  );
  assert.ok(failed.exit_code !== undefined && failed.exit_code > 0);
  assert.ok(new TextEncoder().encode(diagnostics).length <= 8192);
  assert.equal((await info()).installed_version, "999.999.999");
  await expect(popup.getByRole("alert")).toContainText(diagnostics.trim(), { timeout: 15000 });
  await expect(popup.getByRole("button", { name: "Up to date", exact: true })).toHaveCount(0);
  assert.equal(await popup.locator(".update-output").textContent(), diagnostics);
  await record("update-failed");

  await page.reload({ waitUntil: "domcontentloaded" });
  popup = await openPopup(page);
  await expect(popup.getByRole("alert")).toContainText(diagnostics.trim());
  await expect(popup.getByRole("button", { name: "Up to date", exact: true })).toHaveCount(0);
  const restored = await status();
  assert.equal(restored.job_id, failed.job_id);
  assert.equal(restored.exit_code, failed.exit_code);
  assert.equal(restored.output, failed.output);
  await record("failure-after-reload");

  // Publishing the same failure again also lets the host check that the
  // preceding attempt removed its temporary package before this explicit retry.
  const retryScenario = await fetch(new URL("/scenario/failure", fixture), { method: "POST" });
  assert.equal(retryScenario.status, 200);
  await expect(popup.getByRole("button", { name: "Update", exact: true })).toBeEnabled();
  const [acceptedRetry] = await Promise.all([
    page.waitForResponse(
      (response) =>
        response.request().method() === "POST" &&
        response.url() === new URL("/api/v1/system/update/install", router).href,
    ),
    popup.getByRole("button", { name: "Update", exact: true }).click(),
  ]);
  assert.equal(acceptedRetry.status(), 202);
  const retryAck = parseStatus(await acceptedRetry.json());
  assert.equal(retryAck.stage, "queued");
  assert.ok(retryAck.job_id);
  assert.notEqual(retryAck.job_id, restored.job_id, "the explicit retry reserves a new job");
  await expect
    .poll(
      async () => {
        const current = await status().catch(() => null);
        return {
          stage: current?.stage,
          target: current?.target_version,
          jobId: current?.job_id,
        };
      },
      {
        timeout: 180000,
        intervals: [500, 1000, 2000],
        message: "an explicit retry produces a new persistent package-manager failure",
      },
    )
    .toEqual({ stage: "failed", target: "999.999.1000", jobId: retryAck.job_id });
  const retried = await status();
  const retryOutput = retried.output;
  assert.ok(retried.error);
  assert.ok(typeof retryOutput === "string" && retryOutput.trim());
  assert.ok(retried.exit_code !== undefined && retried.exit_code > 0);
  assert.ok(new TextEncoder().encode(retryOutput).length <= 8192);
  assert.equal((await info()).installed_version, "999.999.999");
  await expect(popup.getByRole("alert")).toContainText(retryOutput.trim(), { timeout: 15000 });
  await expect(popup.getByRole("alert")).toContainText(`Exit code: ${retried.exit_code}`);
  await expect(popup.getByRole("button", { name: "Up to date", exact: true })).toHaveCount(0);
  assert.equal(await popup.locator(".update-output").textContent(), retryOutput);
  await record("invalid-retry-failed");

  await page.reload({ waitUntil: "domcontentloaded" });
  popup = await openPopup(page);
  await expect(popup.getByRole("alert")).toContainText(retryOutput.trim());
  await expect(popup.getByRole("alert")).toContainText(`Exit code: ${retried.exit_code}`);
  await expect(popup.getByRole("button", { name: "Up to date", exact: true })).toHaveCount(0);
  const restoredRetry = await status();
  assert.equal(restoredRetry.job_id, retried.job_id);
  assert.equal(restoredRetry.error, retried.error);
  assert.equal(restoredRetry.exit_code, retried.exit_code);
  assert.equal(restoredRetry.output, retryOutput);
  await record("invalid-retry-after-reload");

  // The next valid archive fails its actual pre-install hook after stopping
  // the daemon. The detached installer must bring HTTP back without help.
  const hookScenario = await fetch(new URL("/scenario/hook-failure", fixture), { method: "POST" });
  assert.equal(hookScenario.status, 200);
  await page.reload({ waitUntil: "domcontentloaded" });
  popup = await openPopup(page);
  await expect(popup.getByRole("button", { name: "Update", exact: true })).toBeEnabled();
  await popup.getByRole("button", { name: "Update", exact: true }).click();
  await expect
    .poll(
      async () => {
        const current = await status().catch(() => null);
        return { stage: current?.stage, target: current?.target_version };
      },
      {
        timeout: 180000,
        intervals: [500, 1000, 2000],
        message: "HTTP recovers and reports the actual failed package hook",
      },
    )
    .toEqual({ stage: "failed", target: "999.999.1001" });
  const hookFailure = await status();
  const hookOutput = hookFailure.output;
  const marker = "MT_CI_UPGRADE_HOOK_FAILURE <script>window.mtciUnsafe=true</script>";
  assert.notEqual(
    hookFailure.job_id,
    restoredRetry.job_id,
    "the new attempt replaces the old result",
  );
  assert.ok(hookFailure.error);
  assert.ok(typeof hookOutput === "string" && hookOutput.includes(marker));
  assert.ok(hookFailure.exit_code !== undefined && hookFailure.exit_code > 0);
  assert.ok(new TextEncoder().encode(hookOutput).length <= 8192);
  assert.equal((await info()).installed_version, "999.999.999");
  await expect(popup.getByRole("alert")).toContainText(marker, { timeout: 15000 });
  await expect(popup.getByRole("alert")).toContainText(`Exit code: ${hookFailure.exit_code}`);
  await expect(popup.getByRole("button", { name: "Up to date", exact: true })).toHaveCount(0);
  assert.equal(await popup.locator(".update-output").textContent(), hookOutput);
  await expect(popup.locator("script")).toHaveCount(0);
  assert.equal(await page.evaluate(() => Reflect.get(window, "mtciUnsafe")), undefined);
  await record("hook-failed-http-restored");

  await page.reload({ waitUntil: "domcontentloaded" });
  popup = await openPopup(page);
  await expect(popup.getByRole("alert")).toContainText(marker);
  await expect(popup.getByRole("alert")).toContainText(`Exit code: ${hookFailure.exit_code}`);
  await expect(popup.getByRole("button", { name: "Up to date", exact: true })).toHaveCount(0);
  assert.equal(await popup.locator(".update-output").textContent(), hookOutput);
  const restoredHook = await status();
  assert.equal(restoredHook.job_id, hookFailure.job_id);
  assert.equal(restoredHook.exit_code, hookFailure.exit_code);
  assert.equal(restoredHook.output, hookOutput);
  assert.equal(await page.evaluate(() => Reflect.get(window, "mtciUnsafe")), undefined);
  await record("hook-failure-after-reload");
  assert.deepEqual(browserErrors, [], "the update UI must remain usable");
} catch (error) {
  await record("test-failed").catch(() => undefined);
  throw error;
} finally {
  await context.tracing.stop({ path: resolve(output, "router-update-trace.zip") });
  await browser.close();
}
