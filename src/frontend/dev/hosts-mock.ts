import type { Hono } from "hono";

import {
  buildHostGroups,
  buildHostSubscriptions,
  decodeHostsConfig,
  hostGroupToEditor,
  hostSubscriptionToEditor,
  parseHostsText,
  validHostsUrl,
  type HostsConfig,
  type HostSubscription,
  type HostSubscriptionRule,
} from "../src/modules/hosts/hosts-data.ts";
import { isFetchInterface } from "../src/utils/fetch-interface.ts";

const API_BASE = "/api/v1/hosts";
const SOURCE = `149.154.167.220 my.telegram.org
192.0.2.10 example.org
192.0.2.11 example.org
2001:db8::10 example.org`;

function sourceRules(): HostSubscriptionRule[] {
  return parseHostsText(SOURCE).map(({ domain, address }, index) => ({
    id: (0x71000000 + index).toString(16),
    rule: domain,
    address,
    enable: true,
  }));
}

function canonicalSubscription(next: HostSubscription, previous?: HostSubscription) {
  const overrides = new Map<string, NonNullable<HostSubscription["overrides"]>[number]>(
    (next.overrides ?? previous?.overrides ?? []).map(
      (entry) => [`${entry.rule}\n${entry.address}`, { ...entry }] as const,
    ),
  );
  for (const rule of next.rules) {
    const key = `${rule.rule}\n${rule.address}`;
    if (rule.enable) overrides.delete(key);
    else overrides.set(key, { rule: rule.rule, address: rule.address, enable: false });
  }
  const { fetchInterface, ...metadata } = next;
  return {
    ...metadata,
    ...(fetchInterface ? { fetchInterface } : {}),
    overrides: [...overrides.values()].filter((entry) => !entry.enable),
  };
}

/** Deterministic fixtures; this development mock never downloads external URLs. */
export function registerMockHostsRoutes(app: Hono) {
  let hosts: HostsConfig = {
    groups: [
      {
        id: "61000000",
        name: "Telegram",
        color: "#5b337f",
        priority: 300,
        enable: true,
        rules: [
          {
            id: "61000001",
            address: "149.154.167.220",
            type: "domain",
            rule: "my.telegram.org",
            enable: true,
          },
        ],
      },
    ],
    subscriptions: [
      {
        id: "710000ff",
        name: "Example hosts",
        url: "https://example.org/hosts",
        priority: 100,
        enable: true,
        interval: 86400,
        lastUpdate: 0,
        rules: sourceRules(),
        overrides: [],
      },
    ],
  };

  function prepare(value: unknown): HostsConfig {
    const data = decodeHostsConfig(value);
    return {
      groups: buildHostGroups(data.groups.map(hostGroupToEditor)),
      subscriptions: buildHostSubscriptions(data.subscriptions.map(hostSubscriptionToEditor)).map(
        (item) => canonicalSubscription(item),
      ),
    };
  }
  app.get(`${API_BASE}/groups`, (c) => c.json({ groups: hosts.groups }));
  app.get(`${API_BASE}/subscriptions`, (c) => c.json({ subscriptions: hosts.subscriptions }));
  app.put(`${API_BASE}/groups`, async (c) => {
    try {
      const body = await c.req.json();
      const next = prepare({ groups: body.groups, subscriptions: hosts.subscriptions });
      hosts = next;
      return c.json({ groups: hosts.groups });
    } catch (error) {
      return c.json({ error: error instanceof Error ? error.message : "Invalid groups" }, 400);
    }
  });
  app.put(`${API_BASE}/subscriptions`, async (c) => {
    try {
      const body = await c.req.json();
      const decoded = decodeHostsConfig({
        groups: hosts.groups,
        subscriptions: body.subscriptions,
      });
      for (const item of decoded.subscriptions) {
        const previous = hosts.subscriptions.find(
          (old) => old.id === item.id && old.url === item.url,
        );
        if (previous && previous.lastUpdate !== item.lastUpdate)
          return c.json({ error: "Subscription changed; reload before saving" }, 409);
      }
      hosts = {
        ...hosts,
        subscriptions: buildHostSubscriptions(
          decoded.subscriptions.map(hostSubscriptionToEditor),
        ).map((item) =>
          canonicalSubscription(
            item,
            hosts.subscriptions.find((old) => old.id === item.id && old.url === item.url),
          ),
        ),
      };
      return c.json({ subscriptions: hosts.subscriptions });
    } catch (error) {
      return c.json(
        { error: error instanceof Error ? error.message : "Invalid subscriptions" },
        400,
      );
    }
  });
  app.get(`${API_BASE}/subscriptions/rules`, (c) => {
    if (!validHostsUrl(c.req.query("url") ?? ""))
      return c.json({ error: "Invalid hosts URL" }, 400);
    if (!isFetchInterface(c.req.query("fetchInterface") ?? ""))
      return c.json({ error: "Invalid download interface" }, 400);
    return c.json({ rules: sourceRules() });
  });
  app.post(`${API_BASE}/subscriptions/:id/sync`, async (c) => {
    let body: unknown;
    try {
      const text = await c.req.text();
      body = text ? JSON.parse(text) : {};
    } catch {
      return c.json({ error: "Invalid sync request" }, 400);
    }
    if (!body || typeof body !== "object" || Array.isArray(body))
      return c.json({ error: "Invalid sync request" }, 400);
    if (Object.keys(body).some((key) => key !== "fetchInterface"))
      return c.json({ error: "Invalid sync request" }, 400);
    if (
      "fetchInterface" in body &&
      body.fetchInterface !== null &&
      !isFetchInterface(body.fetchInterface)
    )
      return c.json({ error: "Invalid download interface" }, 400);
    const index = hosts.subscriptions.findIndex((sub) => sub.id === c.req.param("id"));
    if (index < 0) return c.json({ error: "Subscription not found" }, 404);
    const previous = hosts.subscriptions[index];
    const overrides = new Map(
      (previous.overrides ?? []).map((entry) => [`${entry.rule}\n${entry.address}`, entry.enable]),
    );
    const used = new Set(
      hosts.subscriptions.flatMap((item) => [item.id, ...item.rules.map((rule) => rule.id)]),
    );
    const rules = sourceRules().map((entry) => {
      const old = previous.rules.find(
        (rule) => rule.rule === entry.rule && rule.address === entry.address,
      );
      let id = old?.id ?? entry.id;
      while (!old && used.has(id)) id = crypto.randomUUID().replaceAll("-", "").slice(0, 8);
      used.add(id);
      return {
        ...entry,
        id,
        enable: overrides.get(`${entry.rule}\n${entry.address}`) ?? old?.enable ?? true,
      };
    });
    const canonical = canonicalSubscription(
      { ...previous, lastUpdate: Math.floor(Date.now() / 1000), rules },
      previous,
    );
    hosts.subscriptions[index] = canonical;
    return c.json(canonical);
  });
  return {
    get: () => structuredClone(hosts),
    prepare,
    replace: (value: HostsConfig) => {
      hosts = structuredClone(value);
    },
  };
}
