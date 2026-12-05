import { Hono } from "hono";
import { cors } from "hono/cors";
import { serveStatic } from "hono/deno";
import { logger } from "hono/logger";

import type { ServerConfig } from "../src/modules/config-transfer/adapter.ts";
import { applyRuleOverrides, type RuleOverride } from "../src/modules/config-transfer/model.ts";
import { cleanProfiles, profileError } from "../src/modules/settings/profiles-data.ts";
import type { RuleChange } from "../src/modules/subscriptions/subscription-payload.ts";
import type { Group, Interfaces, Profile, Subscription } from "../src/types.ts";
import {
  DEFAULT_GROUP_PRIORITY,
  DEFAULT_SUBSCRIPTION_PRIORITY,
  isValidPriority,
  withPriorityDefault,
} from "../src/utils/priority.ts";
import { registerMockDnsRoutes } from "./dns-mock.ts";
import { registerMockHostsRoutes } from "./hosts-mock.ts";
import { registerMockPolicyRoutes } from "./keenetic-policy-mock.ts";
import { registerMockLogRoutes } from "./logs-mock.ts";
import { registerMockSettingsRoutes } from "./settings-mock.ts";
import { registerMockUpdateRoutes } from "./update-mock.ts";

const API_BASE = "/api/v1";

const INTERFACES: Interfaces = {
  interfaces: [
    { id: "nwg0" },
    { id: "longinterf" },
    { id: "eth1" },
    { id: "wg0", name: "WireGuard Interface" },
  ],
};

const DATA: { groups: Group[]; profiles: Profile[] } = {
  groups: [
    {
      id: "11223344",
      name: "Example group",
      color: "#5b337f",
      interface: "wg0",
      profile: "mock_vpn",
      enable: true,
      priority: DEFAULT_GROUP_PRIORITY,
      rules: [
        { id: "aabbccdd", name: "Example", rule: "example.org", type: "namespace", enable: true },
      ],
    },
  ],
  profiles: [
    {
      id: "mock_vpn",
      name: "Example VPN",
      interfaces: ["wg0", "nwg0"],
      on_unavailable: "blackhole",
    },
  ],
};
const SUBSCRIPTIONS: Subscription[] = [
  {
    id: "a1b2c3d4",
    name: "Bad Bad Services",
    interface: "blackhole",
    enable: true,
    priority: DEFAULT_SUBSCRIPTION_PRIORITY,
    url: "https://services.should.be.blocked.com",
    lastUpdate: Math.floor(Date.now() / 1000),
    interval: 86400,
    rules: [
      { enable: true, id: "11223344", rule: "google.com", type: "domain" },
      { enable: true, id: "55667788", rule: "facebook.com", type: "domain" },
    ],
  },
];

const PORT = Number(Deno.env.get("MOCK_PORT") ?? 6969);
const STATIC_TOKEN = "magitrickle_mock_token_2026";
const AUTH_ENABLED = Deno.env.get("MOCK_AUTH_ENABLED") !== "false";

const app = new Hono();

app.use(logger());
app.use(cors());

// Auth Middleware
app.use(`${API_BASE}/*`, async (c, next) => {
  if (c.req.path === `${API_BASE}/auth` || !mockAuthEnabled()) {
    await next();
    return;
  }

  const authHeader = c.req.header("Authorization");
  if (authHeader !== `Bearer ${STATIC_TOKEN}` && authHeader !== `Bearer disabled`) {
    return c.json({ error: "Unauthorized" }, 401);
  }

  await next();
});

registerMockDnsRoutes(app);
const mockHosts = registerMockHostsRoutes(app);

app.get(`${API_BASE}/auth`, async (c) => {
  return c.json({ enabled: mockAuthEnabled() }, 200);
});

app.post(`${API_BASE}/auth`, async (c) => {
  if (!mockAuthEnabled()) return c.json({ error: "Authentication is disabled" }, 404);
  const body = await c.req.json();
  if (body.login === "root" && body.password === "keenetic") {
    return c.json({ token: STATIC_TOKEN });
  }
  return c.json({ error: "Invalid credentials" }, 403);
});

let PROFILES: Profile[] = structuredClone(DATA.profiles ?? []);
function profileResponse() {
  return {
    profiles: PROFILES.map((profile) => ({
      ...profile,
      usage: {
        groups: DATA.groups.filter((g: Group) => g.profile === profile.id).length,
        subscriptions: SUBSCRIPTIONS.filter((s) => s.profile === profile.id).length,
      },
    })),
  };
}
function applyProfile<T extends { interface: string; profile?: string }>(item: T): T {
  const profile = PROFILES.find((p) => p.id === item.profile);
  return profile ? { ...item, interface: profile.interfaces[0] } : item;
}
app.get(`${API_BASE}/profiles`, (c) => c.json(profileResponse()));
app.put(`${API_BASE}/profiles`, async (c) => {
  const body = await c.req.json();
  if (!Array.isArray(body.profiles)) return c.json({ error: "profiles must be an array" }, 400);
  let next: Profile[];
  try {
    next = cleanProfiles(body.profiles);
  } catch {
    return c.json({ error: "Invalid profiles" }, 400);
  }
  const error = profileError(next);
  if (error) return c.json({ error }, 400);
  const ids = new Set(next.map((p) => p.id));
  if ([...DATA.groups, ...SUBSCRIPTIONS].some((item) => item.profile && !ids.has(item.profile))) {
    return c.json({ error: "Reassign groups and subscriptions before deleting this profile" }, 409);
  }
  PROFILES = next;
  DATA.groups = DATA.groups.map(applyProfile);
  for (let i = 0; i < SUBSCRIPTIONS.length; i++) SUBSCRIPTIONS[i] = applyProfile(SUBSCRIPTIONS[i]);
  return c.json(profileResponse());
});

app.get(`${API_BASE}/groups`, (c) => c.json(DATA));
app.put(`${API_BASE}/groups`, async (c) => {
  const body = await c.req.json();
  const replacement: Group[] = [];
  for (const incoming of body.groups) {
    if (incoming.priority !== undefined && !isValidPriority(incoming.priority))
      return c.json({ error: "priority must be an integer from 1 to 1000" }, 400);
    const previous: Group | undefined = DATA.groups.find(
      (group: Group) => group.id === incoming.id,
    );
    if (incoming.ruleChanges && !previous)
      return c.json({ error: "group changed; reload before saving" }, 409);
    const rules = structuredClone(incoming.rules ?? previous?.rules ?? []);
    const byId = new Map<string, Group["rules"][number]>(
      rules.map((rule: Group["rules"][number]) => [rule.id, rule]),
    );
    for (const change of incoming.ruleChanges ?? []) {
      const rule = byId.get(change.id);
      if (
        !rule ||
        ["name", "type", "rule", "enable"].some(
          (key) => rule[key as keyof typeof rule] !== change.previous?.[key],
        )
      )
        return c.json({ error: "group changed; reload before saving" }, 409);
      Object.assign(rule, {
        name: change.name,
        type: change.type,
        rule: change.rule,
        enable: change.enable,
      });
    }
    const { ruleChanges: _, ...metadata } = incoming;
    if (metadata.profile && !PROFILES.some((p) => p.id === metadata.profile)) {
      return c.json({ error: "Missing routing profile" }, 400);
    }
    replacement.push(
      withPriorityDefault(
        applyProfile({ ...previous, ...metadata, profile: metadata.profile, rules }),
        DEFAULT_GROUP_PRIORITY,
      ),
    );
  }
  DATA.groups = replacement;
  return c.json({ groups: DATA.groups });
});

app.get(`${API_BASE}/subscriptions`, (c) => c.json({ subscriptions: SUBSCRIPTIONS }));

function mockRules() {
  return Array.from({ length: 50 }, (_, i) => ({
    enable: true,
    id: (i + 1).toString(16).padStart(8, "0"),
    rule: `mock.rule.${i}.com`,
    type: "namespace",
  }));
}

app.put(`${API_BASE}/subscriptions`, async (c) => {
  const body = await c.req.json();
  const replacement: Subscription[] = [];
  for (const incoming of body.subscriptions) {
    if (incoming.priority !== undefined && !isValidPriority(incoming.priority))
      return c.json({ error: "priority must be an integer from 1 to 1000" }, 400);
    const previous = SUBSCRIPTIONS.find((s) => s.id === incoming.id);
    if (incoming.ruleChanges && !previous)
      return c.json({ error: "subscription changed; reload before saving" }, 409);
    const rules = structuredClone(incoming.rules ?? previous?.rules ?? []);
    const overrides = new Map<string, RuleOverride>(
      (incoming.overrides ?? previous?.overrides ?? []).map((entry: RuleOverride) => [
        entry.rule,
        { ...entry },
      ]),
    );
    const byId = new Map<string, Subscription["rules"][number]>(
      rules.map((r: Subscription["rules"][number]) => [r.id, r]),
    );
    for (const change of (incoming.ruleChanges ?? []) as RuleChange[]) {
      const rule = byId.get(change.id);
      if (
        !rule ||
        rule.rule !== change.rule ||
        rule.type !== change.previousType ||
        rule.enable !== change.previousEnable
      ) {
        return c.json({ error: "subscription rules changed; reload before saving" }, 409);
      }
      rule.type = change.type;
      rule.enable = change.enable;
      if (change.type !== change.previousType || change.enable !== change.previousEnable)
        overrides.set(change.rule, {
          ...overrides.get(change.rule),
          rule: change.rule,
          ...(change.type !== change.previousType ? { type: change.type } : {}),
          ...(change.enable !== change.previousEnable ? { enable: change.enable } : {}),
        });
    }
    const { ruleChanges: _, ...metadata } = incoming;
    if (metadata.profile && !PROFILES.some((p) => p.id === metadata.profile)) {
      return c.json({ error: "Missing routing profile" }, 400);
    }
    replacement.push(
      withPriorityDefault(
        applyProfile({
          ...previous,
          ...metadata,
          profile: metadata.profile,
          rules,
          overrides: [...overrides.values()],
        }),
        DEFAULT_SUBSCRIPTION_PRIORITY,
      ),
    );
  }
  SUBSCRIPTIONS.splice(0, SUBSCRIPTIONS.length, ...replacement);
  return c.json({ status: "ok" });
});

app.post(`${API_BASE}/subscriptions`, async (c) => {
  const body = applyProfile(await c.req.json());
  if (body.profile && !PROFILES.some((p) => p.id === body.profile))
    return c.json({ error: "Missing routing profile" }, 400);
  if (body.priority !== undefined && !isValidPriority(body.priority))
    return c.json({ error: "priority must be an integer from 1 to 1000" }, 400);
  body.priority ??= DEFAULT_SUBSCRIPTION_PRIORITY;
  if (c.req.query("fetch") === "true") {
    const subscription = {
      ...body,
      id: crypto.randomUUID().replaceAll("-", "").slice(0, 8),
      rules: mockRules(),
      lastUpdate: Math.floor(Date.now() / 1000),
    };
    SUBSCRIPTIONS.unshift(subscription);
    return c.json({ subscription });
  }
  SUBSCRIPTIONS.unshift(body);
  return c.json({ status: "ok" });
});

app.get(`${API_BASE}/subscriptions/rules`, (c) => {
  const rules = mockRules();
  if (c.req.query("summary") === "true") {
    return c.json({ count: rules.length, types: { namespace: rules.length } });
  }
  return c.json({ rules });
});

app.post(`${API_BASE}/subscriptions/:id/sync`, async (c) => {
  const id = c.req.param("id");
  const body = await c.req.json();
  console.debug("updated subscription, syncing rules", id, body);
  const index = SUBSCRIPTIONS.findIndex((s) => s.id === id);

  if (index !== -1) {
    const count = Math.floor(Math.random() * 70) + 5;
    const rules = Array.from({ length: count }).map(() => ({
      enable: true,
      id: Math.random().toString(16).substring(2, 10),
      rule: `mock.rule.${Math.random().toString(36).substring(7)}.com`,
      type: Math.random() < 0.5 ? "namespace" : "domain",
    }));

    const updatedSub = {
      ...SUBSCRIPTIONS[index],
      url: body.url ?? SUBSCRIPTIONS[index].url,
      rules: rules,
      lastUpdate: Math.floor(Date.now() / 1000),
    };

    SUBSCRIPTIONS[index] = updatedSub;
    return c.json({ rules: updatedSub.rules, lastUpdate: updatedSub.lastUpdate });
  }
  return c.json({ error: "Subscription not found" }, 404);
});

app.delete(`${API_BASE}/subscriptions/:id`, async (c) => {
  const id = c.req.param("id");
  console.debug("deleting subscription", id);
  const index = SUBSCRIPTIONS.findIndex((s) => s.id === id);
  if (index !== -1) {
    SUBSCRIPTIONS.splice(index, 1);
    return c.json({ status: "ok" });
  }
  return c.json({ error: "Subscription not found" }, 404);
});

// The on-device updater has no side effects in local development.
registerMockUpdateRoutes(app);
registerMockPolicyRoutes(app, {
  get: () => {
    const value = appSettings.keeneticPolicy;
    if (!value || typeof value !== "object" || Array.isArray(value))
      return { enabled: false, policy_id: "", mode: "include" };
    return {
      enabled: value.enabled === true,
      policy_id: typeof value.policyId === "string" ? value.policyId : "",
      mode: value.mode === "exclude" ? "exclude" : "include",
    };
  },
  set: (value) => {
    appSettings.keeneticPolicy = {
      enabled: value.enabled,
      policyId: value.policy_id,
      mode: value.mode,
    };
  },
});

/* Mirror the live-config endpoints during frontend development and E2E tests.
 * Existing group/subscription handlers above remain authoritative. */
let appSettings: ServerConfig["app"] = {
  httpWeb: {
    enabled: true,
    auth: { enabled: AUTH_ENABLED },
    host: { address: "0.0.0.0", port: 6969 },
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
  keeneticPolicy: { enabled: false, policyId: "", mode: "include" },
  link: [],
  showAllInterfaces: false,
  logLevel: "info",
};
function mockAuthEnabled() {
  const http = appSettings.httpWeb;
  if (!http || typeof http !== "object" || Array.isArray(http)) return AUTH_ENABLED;
  const auth = http.auth;
  return !!auth && typeof auth === "object" && !Array.isArray(auth) && auth.enabled === true;
}
function mockConfig(): ServerConfig {
  const hosts = mockHosts.get();
  return {
    configVersion: "0.8.5",
    app: structuredClone(appSettings),
    groups: structuredClone(DATA.groups),
    profiles: structuredClone(PROFILES),
    hosts: {
      groups: hosts.groups,
      subscriptions: hosts.subscriptions.map(({ lastUpdate, fetchInterface, ...item }) => ({
        ...item,
        ...(fetchInterface ? { fetch_interface: fetchInterface } : {}),
        last_update: lastUpdate,
      })),
    },
    subscriptions: SUBSCRIPTIONS.map(({ fetchInterface, ...sub }) => ({
      ...structuredClone(sub),
      ...(fetchInterface ? { fetch_interface: fetchInterface } : {}),
      priority: sub.priority ?? DEFAULT_SUBSCRIPTION_PRIORITY,
      interval: sub.interval ?? 86400,
      last_update: sub.lastUpdate ?? 0,
    })),
  };
}
function mockRevision() {
  return JSON.stringify(mockConfig());
}
function isConfigObject(value: unknown): value is Record<string, unknown> {
  return !!value && typeof value === "object" && !Array.isArray(value);
}
function applyMockConfig(value: unknown) {
  // Keep the existing mock's shallow validation shared by import and settings.
  // The production C endpoint remains authoritative for the full config schema.
  if (
    !isConfigObject(value) ||
    !isConfigObject(value.app) ||
    !Array.isArray(value.groups) ||
    !Array.isArray(value.profiles) ||
    !Array.isArray(value.subscriptions) ||
    ![...value.groups, ...value.profiles, ...value.subscriptions].every(isConfigObject)
  )
    throw new Error("invalid config");
  const candidate = value as ServerConfig;
  const ids = new Set(candidate.profiles.map((p) => p.id));
  if (
    [...candidate.groups, ...candidate.subscriptions].some(
      (route) => route.profile && !ids.has(route.profile),
    )
  )
    throw new Error("missing profile");
  const before = new Map(SUBSCRIPTIONS.map((sub) => [sub.id, sub]));
  const hosts = candidate.hosts
    ? mockHosts.prepare({
        groups: candidate.hosts.groups,
        subscriptions: candidate.hosts.subscriptions.map(
          ({ last_update, fetch_interface, ...item }) => ({
            ...item,
            fetchInterface: fetch_interface ?? "",
            lastUpdate: last_update ?? 0,
          }),
        ),
      })
    : mockHosts.get();
  const subscriptions = candidate.subscriptions.map((sub) => {
    const cached = before.get(sub.id);
    const retained = cached?.url === sub.url ? cached : undefined;
    const originalRules = sub.rules ?? retained?.rules ?? [];
    const rules = applyRuleOverrides(originalRules, sub.overrides ?? []).rules;
    const { fetch_interface, ...metadata } = sub;
    return {
      ...metadata,
      fetchInterface: fetch_interface ?? "",
      rules,
      lastUpdate: retained?.lastUpdate ?? sub.last_update ?? 0,
    };
  });
  PROFILES = structuredClone(candidate.profiles);
  DATA.groups = structuredClone(candidate.groups);
  SUBSCRIPTIONS.splice(0, SUBSCRIPTIONS.length, ...subscriptions);
  appSettings = structuredClone(candidate.app);
  mockHosts.replace(hosts);
}
app.get(`${API_BASE}/system/config/snapshot`, (c) =>
  c.json({ revision: mockRevision(), config: mockConfig() }),
);
app.post(`${API_BASE}/system/config/apply`, async (c) => {
  const body = await c.req.json();
  if (body.revision !== mockRevision()) return c.json({ error: "stale config preview" }, 409);
  try {
    applyMockConfig(body.config);
  } catch (error) {
    return c.json({ error: error instanceof Error ? error.message : "invalid config" }, 400);
  }
  return c.json({ ok: true });
});
registerMockSettingsRoutes(app, { get: mockConfig, apply: applyMockConfig });

app.get(`${API_BASE}/system/interfaces`, (c) => c.json(INTERFACES));
registerMockLogRoutes(app, {
  getLogLevel: () => appSettings.logLevel,
  getRoutes: () => DATA.groups,
});

app.get("*", serveStatic({ root: "./dist" }));

Deno.serve(
  { port: PORT, onListen: ({ port }) => console.log(`running mock server on port ${port}...`) },
  app.fetch,
);
