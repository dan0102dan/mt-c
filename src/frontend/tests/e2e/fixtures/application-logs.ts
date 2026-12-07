import { once } from "node:events";
import { createServer, type ServerResponse } from "node:http";
import type { AddressInfo } from "node:net";
import type { Page } from "@playwright/test";

import { openMobileNavigation } from "./navigation";

export const frame = (event: string, data: unknown) =>
  `event: ${event}\ndata: ${JSON.stringify(data)}\n\n`;
export async function backend() {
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
export async function setup(page: Page, url: string) {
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
export async function openLogs(page: Page) {
  await openMobileNavigation(page);
  await page.getByRole("tab", { name: "Settings", exact: true }).click();
  await page.getByRole("tab", { name: "Logs", exact: true }).click();
}
