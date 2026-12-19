#!/usr/bin/env bun
// Production log-panel motion diagnostics; synthetic SSE, no router writes.
// Build src/frontend first, then:
// bun tools/bench/frontend-log-expand.mjs --serve --out /tmp/log-expand.json
// Optional: --executable /path/to/chromium --cycles 4 --records 10000 --cpu 4
// rAF intervals describe main-thread cadence, not physical display presentation.
import { createRequire } from "node:module";
import { mkdir, writeFile } from "node:fs/promises";
import { dirname } from "node:path";
import { fileURLToPath } from "node:url";
import {
  backend,
  openLogs,
  setup,
} from "../../src/frontend/tests/e2e/mt-c/fixtures/application-logs.ts";

const root = fileURLToPath(new URL("../../", import.meta.url));
const require = createRequire(`${root}src/frontend/package.json`);
const { chromium, expect } = require("@playwright/test");
const arg = (name, fallback) => {
  const index = process.argv.indexOf(name);
  return index < 0 ? fallback : process.argv[index + 1];
};
const url = arg("--url", "http://127.0.0.1:5173");
const output = arg("--out", `${root}.build/bench/log-expand.json`);
const cycles = Number(arg("--cycles", "4"));
const records = Number(arg("--records", "10000"));
const cpu = Number(arg("--cpu", "1"));
const executablePath = arg("--executable", undefined);
const previewDirectory = arg("--preview-dir", undefined);
const tracing = process.argv.includes("--trace");
const widths = arg("--widths", "1280,390").split(",").map(Number);
const modes = arg("--modes", "nowrap-tail,wrap-tail,wrap-middle").split(",");
if (
  ![cycles, records, cpu].every((value) => Number.isInteger(value) && value > 0)
)
  throw new Error("--cycles, --records and --cpu must be positive integers");
if (!widths.every((width) => [1280, 390].includes(width)))
  throw new Error("--widths accepts 1280 and/or 390");
if (
  !modes.every((mode) =>
    ["nowrap-tail", "wrap-tail", "wrap-middle"].includes(mode),
  )
)
  throw new Error("--modes accepts nowrap-tail, wrap-tail and/or wrap-middle");

let server;
let browser;
const report = {
  browser: "",
  production: true,
  initialRecords: records,
  liveRecordsPerSecond: 20,
  cycles,
  cpuThrottle: cpu,
  tracing,
  note: "Headless Chromium, synthetic SSE. rAF gaps are main-thread diagnostics, not physical screen frame counts. Background effects are left at application defaults.",
  scenarios: [],
};
const save = async () => {
  await mkdir(dirname(output), { recursive: true });
  await writeFile(output, JSON.stringify(report, null, 2) + "\n");
};
const line = (index) =>
  `record-${String(index).padStart(6, "0")} routing addresses applied: kind=A ` +
  "addresses=142.251.150.119,142.251.153.119,142.251.157.119,142.251.156.119 " +
  "domain=www.google.com matched=www.google.com group=OpenAI, Gemini etc " +
  "interface=tun-us ttl=3692 attempts=1";

function instrument() {
  const state = {
    active: false,
    start: 0,
    frames: [],
    tasks: [],
    longTasksSupported:
      PerformanceObserver.supportedEntryTypes.includes("longtask"),
  };
  let previous;
  let panel;
  let container;
  window.__logMotion = {
    start() {
      panel = document.querySelector(".logs-viewport");
      container = panel.querySelector(".container");
      state.frames = [];
      state.tasks = [];
      state.start = performance.now();
      previous = undefined;
      state.active = true;
    },
    stop() {
      state.active = false;
      return { ...state, end: performance.now() };
    },
  };
  function sample(now) {
    if (state.active) {
      const rect = panel.getBoundingClientRect();
      const region = container.getBoundingClientRect();
      let top = Math.max(0, region.top);
      let bottom = Math.min(innerHeight, region.bottom);
      // Count only the exposed area for both the original clip-path animation
      // and transform-driven wrappers with static overflow clipping.
      for (
        let node = container.parentElement;
        node;
        node = node.parentElement
      ) {
        const style = getComputedStyle(node);
        const bounds = node.getBoundingClientRect();
        if (["hidden", "clip", "auto", "scroll"].includes(style.overflowY)) {
          top = Math.max(top, bounds.top);
          bottom = Math.min(bottom, bounds.bottom);
        }
        const clip = style.clipPath;
        if (clip.startsWith("inset(")) {
          const insets =
            clip
              .slice(6)
              .split("round")[0]
              .match(/-?[\d.]+px/g)
              ?.map(parseFloat) ?? [];
          const clipTop = insets[0] ?? 0;
          const clipBottom = insets[2] ?? clipTop;
          top = Math.max(top, bounds.top + clipTop);
          bottom = Math.min(bottom, bounds.bottom - clipBottom);
        }
        if (node === panel) break;
      }
      const rows = container.querySelectorAll(".line");
      const first = rows[0]?.getBoundingClientRect();
      const last = rows[rows.length - 1]?.getBoundingClientRect();
      // Ignore padding and the fraction of one line at the viewport edges.
      const blank =
        bottom > top + 32
          ? first && last
            ? Math.max(0, first.top - top - 18) +
              Math.max(0, bottom - last.bottom - 18)
            : bottom - top
          : 0;
      state.frames.push({
        t: now - state.start,
        dt: previous === undefined ? 0 : now - previous,
        moving: panel.dataset.motion === "true",
        expanded: panel.dataset.expanded === "true",
        x: rect.x,
        y: rect.y,
        rows: rows.length,
        blank,
      });
      previous = now;
    }
    requestAnimationFrame(sample);
  }
  requestAnimationFrame(sample);
  if (state.longTasksSupported)
    new PerformanceObserver((list) => {
      if (state.active)
        state.tasks.push(
          ...list
            .getEntries()
            .filter((entry) => entry.startTime >= state.start)
            .map(({ startTime, duration }) => ({ startTime, duration })),
        );
    }).observe({ type: "longtask" });
}

function summarize(metrics) {
  const gaps = metrics.frames
    .slice(1)
    .map((frame) => frame.dt)
    .sort((a, b) => a - b);
  return {
    durationMs: metrics.end - metrics.start,
    frames: metrics.frames.length,
    animatedFrames: metrics.frames.filter((frame) => frame.moving).length,
    p95FrameMs: gaps[Math.floor(gaps.length * 0.95)] ?? 0,
    maxFrameMs: gaps.at(-1) ?? 0,
    gapsOver25Ms: gaps.filter((gap) => gap > 25).length,
    gapsOver50Ms: gaps.filter((gap) => gap > 50).length,
    longTasks: metrics.longTasksSupported ? metrics.tasks : null,
    maxRowsInDOM: Math.max(0, ...metrics.frames.map((frame) => frame.rows)),
    uncoveredFrames: metrics.frames.filter((frame) => frame.blank > 1).length,
    maxUncoveredPixels: Math.max(
      0,
      ...metrics.frames.map((frame) => frame.blank),
    ),
  };
}

try {
  await mkdir(dirname(output), { recursive: true });
  if (process.argv.includes("--serve")) {
    const address = new URL(url);
    server = Bun.spawn(
      [
        process.execPath,
        "--bun",
        "run",
        "preview",
        "--host",
        address.hostname,
        "--port",
        address.port || "5173",
        "--strictPort",
        ...(previewDirectory ? ["--outDir", previewDirectory] : []),
      ],
      {
        cwd: `${root}src/frontend`,
        env: { ...process.env, WEBUI_TARGET: "mt-c" },
        stdout: "ignore",
        stderr: "inherit",
      },
    );
    let ready = false;
    for (let attempt = 0; attempt < 100; attempt++) {
      try {
        ready = (await fetch(url)).ok;
      } catch {}
      if (ready) break;
      await Bun.sleep(100);
    }
    if (!ready) throw new Error("Production preview did not start");
  }
  browser = await chromium.launch({
    headless: true,
    ...(executablePath ? { executablePath } : {}),
  });
  report.browser = browser.version();
  for (const width of widths) {
    for (const mode of modes) {
      const api = await backend();
      const context = await browser.newContext({
        baseURL: url,
        viewport: { width, height: width === 390 ? 844 : 900 },
      });
      const page = await context.newPage();
      const errors = [];
      page.on("pageerror", (error) => errors.push(error.message));
      let live;
      try {
        api.set(true);
        for (let index = 0; index < records; index++) api.emit(line(index));
        await page.addInitScript(instrument);
        await setup(page, api.url);
        await openLogs(page);
        await expect(
          page.locator(".line").filter({
            hasText: `record-${String(records - 1).padStart(6, "0")}`,
          }),
        ).toBeInViewport({ timeout: 20000 });
        await page.evaluate(() => document.fonts.ready);
        if (mode.startsWith("wrap"))
          await page
            .getByRole("button", { name: "Wrap log lines", exact: true })
            .click();
        const region = page.locator(".application-logs .container");
        if (mode.endsWith("middle"))
          await region.evaluate((element) => {
            element.scrollTop = element.scrollHeight / 2;
          });
        let index = records;
        live = setInterval(() => api.emit(line(index++)), 50);
        await page.waitForTimeout(300);
        const cdp = await context.newCDPSession(page);
        if (cpu > 1)
          await cdp.send("Emulation.setCPUThrottlingRate", { rate: cpu });
        await cdp.send("Performance.enable");
        const traceEvents = [];
        if (tracing) {
          cdp.on("Tracing.dataCollected", (event) =>
            traceEvents.push(...event.value),
          );
          await cdp.send("Tracing.start", {
            categories:
              "devtools.timeline,disabled-by-default-devtools.timeline,blink.user_timing",
            transferMode: "ReportEvents",
          });
        }
        async function measure(name, action) {
          const before = (await cdp.send("Performance.getMetrics")).metrics;
          await page.evaluate(() => window.__logMotion.start());
          await action();
          await page.evaluate(
            () =>
              new Promise((resolve) =>
                requestAnimationFrame(() => requestAnimationFrame(resolve)),
              ),
          );
          const metrics = await page.evaluate(() => window.__logMotion.stop());
          const after = (await cdp.send("Performance.getMetrics")).metrics;
          const deltas = Object.fromEntries(
            [
              "LayoutCount",
              "RecalcStyleCount",
              "LayoutDuration",
              "ScriptDuration",
              "TaskDuration",
            ].map((key) => [
              key,
              after.find((item) => item.name === key)?.value -
                before.find((item) => item.name === key)?.value,
            ]),
          );
          const summary = { name, ...summarize(metrics), ...deltas };
          await writeFile(
            `${output}.${width}.${mode}.${name}.frames.json`,
            JSON.stringify(metrics),
          );
          return summary;
        }
        async function settle(expanded) {
          await page.waitForFunction(
            (value) => {
              const panel = document.querySelector(".logs-viewport");
              return (
                panel?.dataset.expanded === String(value) &&
                panel.dataset.motion !== "true"
              );
            },
            expanded,
            { polling: "raf", timeout: 10000 },
          );
        }
        const phases = [];
        phases.push(await measure("idle", () => page.waitForTimeout(800)));
        phases.push(
          await measure("expand-collapse", async () => {
            for (let cycle = 0; cycle < cycles; cycle++) {
              await page
                .getByRole("button", { name: "Expand logs", exact: true })
                .click();
              await settle(true);
              await page
                .getByRole("button", { name: "Collapse logs", exact: true })
                .click();
              await settle(false);
            }
          }),
        );
        phases.push(
          await measure("rapid-reverse", async () => {
            await page
              .getByRole("button", { name: "Expand logs", exact: true })
              .focus();
            for (let click = 0; click < 6; click++) {
              await page.keyboard.press("Space");
              await page.waitForTimeout(55);
            }
            await settle(false);
          }),
        );
        if (tracing) {
          const traceDone = new Promise((resolve) =>
            cdp.once("Tracing.tracingComplete", resolve),
          );
          await cdp.send("Tracing.end");
          await traceDone;
          await writeFile(
            `${output}.${width}.${mode}.trace.json`,
            JSON.stringify({ traceEvents }),
          );
        }
        const result = {
          width,
          mode,
          liveRecords: index - records,
          errors,
          phases,
        };
        report.scenarios.push(result);
        await save();
        console.log(JSON.stringify(result));
      } finally {
        clearInterval(live);
        await context.close();
        await api.close();
      }
    }
  }
} finally {
  await save();
  await browser?.close();
  server?.kill();
  if (server) await server.exited;
}
