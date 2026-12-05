import { parse } from "valibot";

import {
  GroupSchema,
  ProfileSchema,
  type Group,
  type Profile,
  type Subscription,
} from "../../types";
import { randomId } from "../../utils/defaults";
import { isFetchInterface } from "../../utils/fetch-interface";
import { groupForSave } from "../groups/group-payload";
import {
  buildHostGroups,
  buildHostSubscriptions,
  decodeHostsConfig,
  hostGroupToEditor,
  hostSubscriptionToEditor,
  type HostsConfig,
  type HostSubscription,
} from "../hosts/hosts-data";
import { cleanProfiles } from "../settings/profiles-data";
import {
  comparableItem,
  copy,
  exportSnapshot,
  fingerprint,
  type Json,
  type PortableConfig,
  type ProfileDefinition,
  type RuleOverride,
  type Settings,
  type Snapshot,
  type SubscriptionDefinition,
} from "./model";
import { applyWebSettings, webSettings } from "./web-settings";

export type SavedSubscription = {
  id: string;
  name: string;
  url: string;
  fetch_interface?: string;
  interface: string;
  profile?: string;
  enable: boolean;
  priority: number;
  interval: number;
  last_update: number;
  rules?: { id: string; rule: string; type: string; enable: boolean }[];
  overrides?: RuleOverride[];
};
export type ServerConfig = {
  configVersion: string;
  app: Settings;
  groups: Group[];
  profiles?: ProfileDefinition[];
  subscriptions: SavedSubscription[];
  hosts?: {
    groups: HostsConfig["groups"];
    subscriptions: (Omit<HostSubscription, "lastUpdate" | "fetchInterface"> & {
      fetch_interface?: string;
      last_update?: number;
      lastUpdate?: number;
    })[];
  };
};
export type ServerSnapshot = { revision: string; config: ServerConfig };
export type TransferPolicy = { enabled: boolean; policy_id: string; mode: "include" | "exclude" };

/** Import snapshots contain definitions without runtime usage. Restore the
 * counts from their actual consumers before exposing them to the profile UI. */
export function profilesWithUsage(
  definitions: readonly Profile[],
  snapshot: Pick<Snapshot, "groups" | "subscriptions">,
): Profile[] {
  const counts = new Map<string, NonNullable<Profile["usage"]>>();
  for (const { id } of definitions) counts.set(id, { groups: 0, subscriptions: 0 });
  for (const { profile } of snapshot.groups) {
    const usage = counts.get(profile ?? "");
    if (usage) usage.groups++;
  }
  for (const { profile } of snapshot.subscriptions) {
    const usage = counts.get(profile ?? "");
    if (usage) usage.subscriptions++;
  }
  return definitions.map((definition) => ({
    ...copy(definition),
    usage: { ...counts.get(definition.id)! },
  }));
}

function object(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function checkJson(value: unknown, depth = 0): asserts value is Json {
  if (depth > 24) throw new Error("Configuration nesting is too deep");
  if (value === null || typeof value === "string" || typeof value === "boolean") return;
  if (typeof value === "number" && Number.isFinite(value)) return;
  if (Array.isArray(value)) {
    for (const item of value) checkJson(item, depth + 1);
    return;
  }
  if (!object(value)) throw new Error("Unsupported configuration value");
  for (const [key, child] of Object.entries(value)) {
    if (["__proto__", "prototype", "constructor"].includes(key))
      throw new Error("Invalid configuration setting");
    checkJson(child, depth + 1);
  }
}

function subscription(value: unknown): SubscriptionDefinition {
  if (!object(value)) throw new Error("Invalid subscription");
  const id = value.id;
  if (
    typeof id !== "string" ||
    !/^[a-f\d]{8}$/i.test(id) ||
    typeof value.name !== "string" ||
    typeof value.url !== "string" ||
    (value.fetchInterface !== undefined && !isFetchInterface(value.fetchInterface)) ||
    typeof value.interface !== "string" ||
    (value.profile !== undefined && typeof value.profile !== "string") ||
    typeof value.enable !== "boolean" ||
    !Number.isInteger(value.priority) ||
    (value.priority as number) < 1 ||
    (value.priority as number) > 999 ||
    !Number.isInteger(value.interval) ||
    (value.interval as number) < 0 ||
    (value.interval as number) > 4294967295
  )
    throw new Error("Invalid subscription metadata");
  if (value.overrides !== undefined && !Array.isArray(value.overrides))
    throw new Error("Invalid overrides");
  const overrides: RuleOverride[] = [];
  const seen = new Set<string>();
  for (const entry of (value.overrides ?? []) as unknown[]) {
    if (
      !object(entry) ||
      typeof entry.rule !== "string" ||
      !entry.rule ||
      new TextEncoder().encode(entry.rule).byteLength > 4096 ||
      (entry.type !== undefined && typeof entry.type !== "string") ||
      (entry.enable !== undefined && typeof entry.enable !== "boolean") ||
      (entry.type === undefined && entry.enable === undefined) ||
      seen.has(entry.rule)
    )
      throw new Error("Invalid or duplicate rule override");
    seen.add(entry.rule);
    overrides.push({
      rule: entry.rule,
      ...(entry.type !== undefined ? { type: entry.type as string } : {}),
      ...(entry.enable !== undefined ? { enable: entry.enable as boolean } : {}),
    });
  }
  return {
    id: id.toLowerCase(),
    name: value.name as string,
    url: value.url as string,
    ...(value.fetchInterface !== undefined
      ? { fetchInterface: value.fetchInterface as string }
      : {}),
    interface: value.interface as string,
    ...(value.profile !== undefined ? { profile: value.profile as string } : {}),
    enable: value.enable as boolean,
    priority: value.priority as number,
    interval: value.interval as number,
    ...(value.overrides ? { overrides } : {}),
  };
}

/** List settings that a given target build cannot import without data loss. */
export function unsupportedSettings(
  settings: Settings,
  reference: Settings,
  prefix = "",
): string[] {
  const missing: string[] = [];
  for (const [key, value] of Object.entries(settings)) {
    const name = prefix ? prefix + "." + key : key;
    if (!Object.hasOwn(reference, key)) {
      missing.push(name);
      continue;
    }
    const known = reference[key];
    if (object(value) && object(known)) missing.push(...unsupportedSettings(value, known, name));
  }
  return missing;
}

export function decodePortable(text: string): PortableConfig {
  const value: unknown = JSON.parse(text);
  if (!object(value)) throw new Error("Not a configuration object");
  if (value.format !== undefined && value.format !== "mt-c-config")
    throw new Error("Unsupported configuration format");
  if (value.schemaVersion !== undefined && value.schemaVersion !== 1)
    throw new Error("Unsupported configuration version");
  for (const key of Object.keys(value)) {
    if (
      ![
        "format",
        "schemaVersion",
        "exportedAt",
        "source",
        "groups",
        "subscriptions",
        "profiles",
        "hosts",
        "settings",
      ].includes(key)
    )
      throw new Error("Unsupported configuration field: " + key);
  }
  if (!["groups", "subscriptions", "profiles", "hosts", "settings"].some((key) => key in value))
    throw new Error("Configuration has no sections");
  // Schema fallbacks are for editor defaults, not portable object identity:
  // their default ID is shared by every parse of that schema. Legacy files
  // may omit IDs; generate a distinct one without colliding with later items.
  const reservedIds = new Set<string>();
  function reserve(item: unknown) {
    if (object(item) && typeof item.id === "string") reservedIds.add(item.id.toLowerCase());
  }
  for (const section of ["groups", "subscriptions", "profiles"]) {
    const items = value[section];
    if (!Array.isArray(items)) continue;
    for (const item of items) {
      reserve(item);
      if (section === "groups" && object(item) && Array.isArray(item.rules)) {
        for (const rule of item.rules) reserve(rule);
      }
    }
  }
  const legacy = value.format === undefined && value.schemaVersion === undefined;
  function identity(item: Record<string, unknown>, kind: "group" | "rule"): string {
    if (legacy && !Object.hasOwn(item, "id")) {
      let id: string;
      do {
        id = randomId();
      } while (reservedIds.has(id));
      reservedIds.add(id);
      return id;
    }
    if (typeof item.id !== "string" || !/^[a-f\d]{8}$/i.test(item.id))
      throw new Error(`Invalid ${kind} ID`);
    // The backend stores four bytes and returns lower-case hex. Match that
    // identity before duplicate/conflict detection in the import planner.
    return item.id.toLowerCase();
  }
  const result: PortableConfig = {};
  if (value.groups !== undefined) {
    if (!Array.isArray(value.groups)) throw new Error("Invalid groups list");
    result.groups = value.groups.map((group) => {
      if (!object(group) || !Array.isArray(group.rules)) throw new Error("Invalid group");
      return parse(GroupSchema, {
        ...group,
        id: identity(group, "group"),
        rules: group.rules.map((rule) => {
          if (!object(rule)) throw new Error("Invalid rule");
          return { ...rule, id: identity(rule, "rule") };
        }),
      });
    });
  }
  if (value.subscriptions !== undefined) {
    if (!Array.isArray(value.subscriptions)) throw new Error("Invalid subscriptions list");
    result.subscriptions = value.subscriptions.map(subscription);
  }
  if (value.profiles !== undefined) {
    if (!Array.isArray(value.profiles)) throw new Error("Invalid profiles list");
    result.profiles = value.profiles.map((p) => parse(ProfileSchema, p));
    // Preserve unfinished editor values so an unrelated valid section can be
    // selected. Shapes and identities must still be safe before opening the dialog.
    const ids = new Set<string>();
    for (const profile of result.profiles) {
      if (!/^[a-zA-Z0-9_-]{1,64}$/.test(profile.id) || ids.has(profile.id))
        throw new Error("Invalid profile ID");
      ids.add(profile.id);
    }
  }
  if (value.hosts !== undefined) result.hosts = decodeHostsConfig(value.hosts);
  if (value.settings !== undefined) {
    if (!object(value.settings)) throw new Error("Invalid settings");
    checkJson(value.settings);
    result.settings = copy(webSettings(value.settings as Settings));
  }
  return result;
}

export function fromSaved(s: SavedSubscription): SubscriptionDefinition {
  return {
    id: s.id,
    name: s.name,
    url: s.url,
    ...(s.fetch_interface ? { fetchInterface: s.fetch_interface } : {}),
    interface: s.interface,
    ...(s.profile ? { profile: s.profile } : {}),
    enable: s.enable,
    priority: s.priority,
    interval: s.interval,
    ...(s.overrides?.length ? { overrides: copy(s.overrides) } : {}),
  };
}

export function fromEditor(s: Subscription): SubscriptionDefinition {
  const data = s as Subscription & { overrides?: RuleOverride[] };
  return {
    id: s.id,
    name: s.name,
    url: s.url,
    ...(s.fetchInterface !== undefined ? { fetchInterface: s.fetchInterface } : {}),
    interface: s.interface,
    ...(s.profile ? { profile: s.profile } : {}),
    enable: s.enable,
    priority: s.priority ?? 100,
    interval: s.interval ?? 86400,
    ...(data.overrides !== undefined ? { overrides: copy(data.overrides) } : {}),
  };
}

/** Stage portable subscription definitions using only cache data from the same
 * source. The backend restores source defaults (enabled=true) before applying
 * authoritative overrides. Without source type provenance, removing a type
 * override invalidates the browser cache until Save confirms fresh rules; the
 * backend cache is still retained by configForApply. */
export function subscriptionEditorsForImport(
  definitions: readonly SubscriptionDefinition[],
  saved: readonly Subscription[],
  current: readonly Subscription[] = [],
): Subscription[] {
  const savedById = new Map(saved.map((item) => [item.id, item]));
  const currentById = new Map(current.map((item) => [item.id, item]));
  return definitions.map((definition) => {
    const accepted = savedById.get(definition.id);
    const edited = currentById.get(definition.id);
    const retained =
      accepted?.url === definition.url
        ? accepted
        : edited?.url === definition.url
          ? edited
          : undefined;
    const overrides = copy(definition.overrides ?? []);
    const previous = new Map(
      (retained?.overrides ?? []).map((override) => [override.rule, override]),
    );
    const incoming = new Map(overrides.map((override) => [override.rule, override]));
    const sourceTypeMissing = retained?.rules.some(
      (rule) =>
        previous.get(rule.rule)?.type !== undefined && incoming.get(rule.rule)?.type === undefined,
    );
    const unknownChangedSource =
      retained?.overrides === undefined &&
      retained !== undefined &&
      fingerprint({ ...fromEditor(retained), overrides: [] }) !==
        fingerprint({ ...definition, overrides });
    const rules =
      sourceTypeMissing || unknownChangedSource
        ? []
        : (retained?.rules ?? []).map((rule) => ({
            ...copy(rule),
            enable: incoming.get(rule.rule)?.enable ?? true,
            type: incoming.get(rule.rule)?.type ?? rule.type,
          }));
    return {
      ...copy(definition),
      interval: definition.interval ?? 86400,
      overrides,
      lastUpdate: retained?.lastUpdate ?? 0,
      rules,
    };
  });
}

export function snapshotFromServer(
  server: ServerConfig,
  drafts: {
    groups?: readonly Group[];
    subscriptions?: readonly Subscription[];
    subscriptionRuleBaseline?: readonly Subscription[];
    profiles?: readonly Profile[];
    policy?: TransferPolicy;
    hosts?: Partial<HostsConfig>;
  } = {},
): Snapshot {
  const app = copy(server.app);
  if (drafts.policy && object(app.keeneticPolicy)) {
    app.keeneticPolicy = {
      enabled: drafts.policy.enabled,
      policyId: drafts.policy.policy_id,
      mode: drafts.policy.mode,
    };
  }
  return {
    groups: copy([...(drafts.groups ?? server.groups)]),
    subscriptions: drafts.subscriptions
      ? drafts.subscriptions.map((sub) => {
          const definition = fromEditor(sub);
          const existing = server.subscriptions.find((item) => item.id === sub.id);
          const merged = new Map(
            (definition.overrides ?? existing?.overrides ?? []).map((o) => [o.rule, { ...o }]),
          );
          const staged = drafts.subscriptionRuleBaseline?.find(
            (item) => item.id === sub.id && item.url === sub.url,
          );
          const oldRules = new Map(
            (staged?.rules ?? existing?.rules ?? []).map((rule) => [rule.rule, rule]),
          );
          for (const rule of sub.rules) {
            const old = oldRules.get(rule.rule);
            if (!old || (old.type === rule.type && old.enable === rule.enable)) continue;
            merged.set(rule.rule, {
              ...merged.get(rule.rule),
              rule: rule.rule,
              ...(old.type !== rule.type ? { type: rule.type } : {}),
              ...(old.enable !== rule.enable ? { enable: rule.enable } : {}),
            });
          }
          return { ...definition, ...(merged.size ? { overrides: [...merged.values()] } : {}) };
        })
      : server.subscriptions.map(fromSaved),
    profiles: copy(drafts.profiles ?? server.profiles ?? []).map(
      ({ id, name, interfaces, on_unavailable }) => ({
        id,
        name,
        interfaces: [...interfaces],
        on_unavailable,
      }),
    ),
    settings: app,
    ...(drafts.hosts || server.hosts
      ? {
          hosts: decodeHostsConfig({
            groups: drafts.hosts?.groups ?? server.hosts?.groups ?? [],
            subscriptions:
              drafts.hosts?.subscriptions ??
              server.hosts?.subscriptions.map(({ fetch_interface, ...item }) => ({
                ...item,
                fetchInterface: fetch_interface ?? "",
                lastUpdate: item.last_update ?? item.lastUpdate ?? 0,
              })) ??
              [],
          }),
        }
      : {}),
  };
}

/** Restore download caches ONLY for the same source (same ID and URL).
 * Newly added subscriptions have no rules until their first synchronization. */
export function configForApply(server: ServerConfig, target: Snapshot): ServerConfig {
  const previous = new Map(server.subscriptions.map((s) => [s.id, s]));
  return {
    configVersion: server.configVersion,
    ...(target.hosts || server.hosts
      ? {
          hosts: target.hosts
            ? {
                groups: buildHostGroups(target.hosts.groups.map(hostGroupToEditor)),
                subscriptions: buildHostSubscriptions(
                  target.hosts.subscriptions.map(hostSubscriptionToEditor),
                ).map(({ lastUpdate, fetchInterface, ...item }) => ({
                  ...item,
                  ...(fetchInterface ? { fetch_interface: fetchInterface } : {}),
                  last_update:
                    server.hosts?.subscriptions.find(
                      (old) => old.id === item.id && old.url === item.url,
                    )?.last_update ?? lastUpdate,
                })),
              }
            : copy(server.hosts!),
        }
      : {}),
    app: copy(applyWebSettings(server.app, target.settings)),
    groups: copy(target.groups.map(groupForSave)),
    profiles: copy(target.profiles),
    subscriptions: target.subscriptions.map((s) => {
      const old = previous.get(s.id);
      const retained = old?.url === s.url ? old : undefined;
      const overrides = s.overrides ?? [];
      return {
        id: s.id,
        name: s.name,
        url: s.url,
        ...(s.fetchInterface ? { fetch_interface: s.fetchInterface } : {}),
        interface: s.interface,
        ...(s.profile ? { profile: s.profile } : {}),
        enable: s.enable,
        priority: s.priority,
        interval: s.interval ?? 86400,
        last_update: retained?.last_update ?? 0,
        // Existing download caches remain on the server if ID and URL match.
        // An explicit [] resets the cache for a new or changed source.
        ...(!retained ? { rules: [] } : {}),
        // An explicit empty list removes overrides. Absence is reserved for
        // legacy YAML whose cached edits still need migration by the backend.
        overrides: copy(overrides),
      };
    }),
  };
}

/** Confirm portable editor values, ignoring download caches and runtime fields.
 * A 200/ok acknowledgement alone must not be presented as an applied import. */
export function assertImportApplied(expected: Snapshot, actual: ServerConfig): void {
  function comparable(snapshot: Snapshot) {
    // inet_ntop and browser URL formatting differ for IPv4-mapped IPv6.
    // Normalize both sides before comparing equivalent configured addresses.
    const normalized = {
      ...snapshot,
      ...(snapshot.hosts
        ? {
            hosts: {
              groups: buildHostGroups(snapshot.hosts.groups.map(hostGroupToEditor)),
              subscriptions: buildHostSubscriptions(
                snapshot.hosts.subscriptions.map(hostSubscriptionToEditor),
              ),
            },
          }
        : {}),
    };
    const portable = exportSnapshot(normalized, { application: "mt-c" }, "");
    return {
      ...portable,
      profiles: cleanProfiles(snapshot.profiles),
      groups: portable.groups?.map((group) => comparableItem("groups", group)),
      subscriptions: portable.subscriptions?.map((subscription) =>
        comparableItem("subscriptions", subscription),
      ),
      ...(portable.hosts
        ? {
            hosts: {
              ...portable.hosts,
              subscriptions: portable.hosts.subscriptions.map((subscription) => {
                // The backend stores disabled pairs as exceptions, including those
                // absent from the source. Enabled rows remove prior exceptions.
                const overrides = new Map<
                  string,
                  NonNullable<HostSubscription["overrides"]>[number]
                >(
                  (subscription.overrides ?? []).map(
                    (entry) => [`${entry.rule}\n${entry.address}`, entry] as const,
                  ),
                );
                for (const rule of subscription.rules) {
                  const key = `${rule.rule}\n${rule.address}`;
                  if (rule.enable) overrides.delete(key);
                  else
                    overrides.set(key, { rule: rule.rule, address: rule.address, enable: false });
                }
                return {
                  ...subscription,
                  overrides: [...overrides.values()]
                    .filter((entry) => !entry.enable)
                    .sort((a, b) =>
                      `${a.rule}\n${a.address}`.localeCompare(`${b.rule}\n${b.address}`),
                    ),
                };
              }),
            },
          }
        : {}),
    };
  }
  const submitted = {
    ...expected,
    groups: expected.groups.map(groupForSave),
  };
  if (fingerprint(comparable(submitted)) !== fingerprint(comparable(snapshotFromServer(actual))))
    throw new Error("Imported configuration was not confirmed by the server");
}
