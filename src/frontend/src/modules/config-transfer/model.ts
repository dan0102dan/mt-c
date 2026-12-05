import type { Group, Profile, Subscription } from "../../types";
import {
  decodeHostsConfig,
  hostsValidationError,
  type HostGroup,
  type HostsConfig,
  type HostSubscription,
} from "../hosts/hosts-data";
import { profileError } from "../settings/profiles-data";
import { webSettings } from "./web-settings";

export type Json = null | boolean | number | string | Json[] | { [key: string]: Json };
export type Settings = { [key: string]: Json };
export type RuleOverride = { rule: string; enable?: boolean; type?: string };
export type SubscriptionDefinition = Pick<
  Subscription,
  | "id"
  | "name"
  | "url"
  | "fetchInterface"
  | "interface"
  | "profile"
  | "enable"
  | "priority"
  | "interval"
> & { overrides?: RuleOverride[] };
export type ProfileDefinition = Omit<Profile, "usage">;
export type Section = "groups" | "subscriptions" | "profiles" | "hosts" | "settings";
export const sections: readonly Section[] = [
  "groups",
  "subscriptions",
  "profiles",
  "hosts",
  "settings",
];
export type Collections = {
  groups: Group[];
  subscriptions: SubscriptionDefinition[];
  profiles: ProfileDefinition[];
};
export type Snapshot = Collections & { settings: Settings; hosts?: HostsConfig };
export type ImportCollection = keyof Collections | "hosts";
export type PortableConfig = Partial<Snapshot> & {
  format?: "mt-c-config";
  schemaVersion?: 1;
  exportedAt?: string;
  source?: { application: string; version?: string; platform?: string };
};
export type PolicySettings = { enabled: boolean; policy_id: string; mode: "include" | "exclude" };

/** Copy only configuration fields. Do not validate, normalize, save or fetch here:
 * exporting an unfinished draft must preserve exactly what the user is editing. */
export function exportSnapshot(
  snapshot: Snapshot,
  source: NonNullable<PortableConfig["source"]>,
  exportedAt = new Date().toISOString(),
): PortableConfig {
  const settings = webSettings(snapshot.settings);
  return {
    format: "mt-c-config",
    schemaVersion: 1,
    exportedAt,
    source: { ...source },
    groups: snapshot.groups.map((g) => ({
      id: g.id,
      name: g.name,
      color: g.color,
      interface: g.interface,
      ...(g.profile !== undefined ? { profile: g.profile } : {}),
      enable: g.enable,
      priority: g.priority,
      rules: g.rules.map(({ id, name, rule, type, enable }) => ({ id, name, rule, type, enable })),
    })),
    subscriptions: snapshot.subscriptions.map((s) => ({
      id: s.id,
      name: s.name,
      url: s.url,
      ...(s.fetchInterface !== undefined ? { fetchInterface: s.fetchInterface } : {}),
      interface: s.interface,
      ...(s.profile !== undefined ? { profile: s.profile } : {}),
      enable: s.enable,
      priority: s.priority,
      interval: s.interval,
      ...(s.overrides
        ? {
            overrides: s.overrides.map(({ rule, enable, type }) => ({
              rule,
              ...(enable !== undefined ? { enable } : {}),
              ...(type !== undefined ? { type } : {}),
            })),
          }
        : {}),
    })),
    profiles: snapshot.profiles.map(({ id, name, interfaces, on_unavailable }) => ({
      id,
      name,
      interfaces: [...interfaces],
      on_unavailable,
    })),
    ...(snapshot.hosts ? { hosts: portableHosts(snapshot.hosts) } : {}),
    ...(Object.keys(settings).length ? { settings: copy(settings) } : {}),
  };
}

export function portableHosts(config: HostsConfig): HostsConfig {
  return {
    groups: copy(config.groups),
    subscriptions: config.subscriptions.map((item) => ({ ...copy(item), lastUpdate: 0 })),
  };
}

export type HostsImportItem = {
  id: string;
  name: string;
  kind: "group" | "subscription";
  value: HostGroup | HostSubscription;
};

export function hostsImportItems(config?: HostsConfig): HostsImportItem[] {
  if (!config) return [];
  const data = portableHosts(config);
  return [
    ...data.groups.map((value) => ({
      id: `group:${value.id}`,
      name: value.name,
      kind: "group" as const,
      value,
    })),
    ...data.subscriptions.map((value) => ({
      id: `subscription:${value.id}`,
      name: value.name,
      kind: "subscription" as const,
      value,
    })),
  ];
}

export function selectedHosts(
  config: HostsConfig | undefined,
  excluded: ReadonlySet<string>,
): HostsConfig | undefined {
  if (!config) return;
  return {
    groups: config.groups.filter((_, index) => !excluded.has(`hosts:${index}`)),
    subscriptions: config.subscriptions.filter(
      (_, index) => !excluded.has(`hosts:${config.groups.length + index}`),
    ),
  };
}

function hostsItemId(item: HostsImportItem): string {
  return item.id.includes(":") ? item.id.slice(item.id.indexOf(":") + 1) : item.id;
}

function hostsFromImportItems(
  items: HostsImportItem[],
  newId: ImportOptions["newId"],
): HostsConfig {
  const result: HostsConfig = { groups: [], subscriptions: [] };
  for (const item of items) {
    const value = copy(item.value);
    const id = hostsItemId(item);
    if (id !== value.id) {
      value.id = id;
      for (const rule of value.rules) rule.id = newId("hosts", `rule:${id}:${rule.id}`);
    }
    if (item.kind === "group") result.groups.push(value as HostGroup);
    else result.subscriptions.push(value as HostSubscription);
  }
  return result;
}

export function copy<T>(value: T): T {
  // structuredClone cannot clone Svelte proxies. All inputs are JSON-shaped.
  return JSON.parse(JSON.stringify(value)) as T;
}

/** Object property order is irrelevant; array order (especially failover) is not. */
export function fingerprint(value: unknown): string {
  if (value === undefined) return "undefined";
  if (value === null || typeof value !== "object") return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map(fingerprint).join(",")}]`;
  const record = value as Record<string, unknown>;
  return `{${Object.keys(record)
    .filter((key) => record[key] !== undefined)
    .sort()
    .map((key) => `${JSON.stringify(key)}:${fingerprint(record[key])}`)
    .join(",")}}`;
}

/** Compare JSON configuration without allocating full canonical strings.
 * Object key order/undefined fields are ignored; collection order is retained. */
export function sameConfiguration(left: unknown, right: unknown): boolean {
  if (left === right) return true;
  if (!left || !right || typeof left !== "object" || typeof right !== "object") return false;
  if (Array.isArray(left) || Array.isArray(right)) {
    if (!Array.isArray(left) || !Array.isArray(right) || left.length !== right.length) return false;
    for (let index = 0; index < left.length; index++)
      if (!sameConfiguration(left[index], right[index])) return false;
    return true;
  }
  const a = left as Record<string, unknown>,
    b = right as Record<string, unknown>;
  const keys = Object.keys(a).filter((key) => a[key] !== undefined);
  if (keys.length !== Object.keys(b).filter((key) => b[key] !== undefined).length) return false;
  return keys.every((key) => sameConfiguration(a[key], b[key]));
}

function assertSafeSettings(value: Json): void {
  if (value === null || typeof value !== "object") return;
  for (const [key, child] of Object.entries(value)) {
    if (["__proto__", "prototype", "constructor"].includes(key)) {
      throw new Error(`Invalid settings key: ${key}`);
    }
    assertSafeSettings(child);
  }
}

function overlaySettings(current: Settings, incoming: Settings): Settings {
  assertSafeSettings(incoming);
  const result = copy(current);
  for (const [key, value] of Object.entries(incoming)) {
    const old = result[key];
    result[key] =
      value &&
      typeof value === "object" &&
      !Array.isArray(value) &&
      old &&
      typeof old === "object" &&
      !Array.isArray(old)
        ? overlaySettings(old, value)
        : copy(value);
  }
  return result;
}

export type FieldChange = { field: string; before: unknown; after: unknown };
export type Change = {
  section: Section;
  id: string;
  name: string;
  kind: "add" | "update" | "remove" | "unchanged";
  fields: FieldChange[];
};
export type Conflict = { section: ImportCollection; id: string; name: string };
export type Choice = "keep" | "replace" | "copy";
export type ImportOptions = {
  mode: "merge" | "replace";
  selected: ReadonlySet<Section>;
  /** The dialog selects Hosts groups and subscriptions independently. Omission
   * imports both collections, as a complete Hosts config does. */
  hostsCollections?: ReadonlySet<keyof HostsConfig>;
  choices?: ReadonlyMap<string, Choice>;
  interfaceMap?: ReadonlyMap<string, string>;
  policyId?: string;
  /** IDs are allocated by the import session, not on every reactive preview.
   * Rule identities use `rule:<group ID>:<rule ID>:<occurrence>` in groups. */
  newId: (section: ImportCollection, originalId: string) => string;
};
export type ImportPlan = {
  baseline: string;
  selected: readonly Section[];
  next: Snapshot;
  changes: Change[];
  conflicts: Conflict[];
  problems: string[];
  includedDependencies: string[];
};
export const conflictKey = (section: ImportCollection, id: string) => `${section}:${id}`;

function avoidImportedRuleIdCollisions(
  current: { id: string; rules: { id: string }[] }[],
  next: { id: string; rules: { id: string }[] }[],
  acceptedIds: ReadonlySet<string>,
  newId: ImportOptions["newId"],
  problems: string[],
): void {
  if (!acceptedIds.size) return;
  // The group editor indexes both groups and rules in one ID map. Preserve
  // existing objects; only accepted incoming rules may need a new identity.
  const currentRoots = new Set(current.map((group) => group.id));
  const roots = new Set(next.map((group) => group.id));
  const owners = new Map<string, string | null>([...roots].map((id) => [id, null]));
  const retainedRules = new Map(
    next.map((group) => [group.id, new Set(group.rules.map((rule) => rule.id))]),
  );
  for (const group of current) {
    for (const rule of group.rules) {
      // A replaced/deleted object no longer owns its old IDs. Reserving those
      // IDs would rewrite a valid replacement and change it again on reimport.
      if (!retainedRules.get(group.id)?.has(rule.id)) continue;
      if (!owners.has(rule.id)) owners.set(rule.id, group.id);
      else if (owners.get(rule.id) !== group.id) owners.set(rule.id, null);
    }
  }
  const reserved = new Set(owners.keys());
  for (const group of next) {
    for (const rule of group.rules) {
      reserved.add(rule.id);
      if (!acceptedIds.has(group.id) && roots.has(rule.id) && !currentRoots.has(rule.id)) {
        problems.push(`Group/rule ID collision: ${rule.id}`);
      }
    }
  }
  for (const group of next) {
    if (!acceptedIds.has(group.id)) continue;
    const occurrences = new Map<string, number>();
    for (const rule of group.rules) {
      const originalId = rule.id;
      const occurrence = occurrences.get(originalId) ?? 0;
      occurrences.set(originalId, occurrence + 1);
      if (occurrence > 0 || (owners.has(originalId) && owners.get(originalId) !== group.id)) {
        const allocated = newId("groups", `rule:${group.id}:${originalId}:${occurrence}`);
        if (reserved.has(allocated)) {
          problems.push(`Allocated rule ID already exists: ${allocated}`);
          continue;
        }
        rule.id = allocated;
        reserved.add(allocated);
      }
      owners.set(rule.id, group.id);
    }
  }
}

function changedFields(before: object, after: object): FieldChange[] {
  const a = before as Record<string, unknown>;
  const b = after as Record<string, unknown>;
  return [...new Set([...Object.keys(a), ...Object.keys(b)])]
    .filter((field) => fingerprint(a[field]) !== fingerprint(b[field]))
    .map((field) => ({ field, before: a[field], after: b[field] }));
}

/** These spellings describe the same backend values. Keep raw editor/export
 * data untouched while avoiding conflicts with older portable files. */
export function comparableItem(section: ImportCollection, item: object): object {
  if (section === "hosts") {
    const host = item as HostsImportItem;
    if (host.kind !== "subscription") return item;
    const subscription = host.value as HostSubscription;
    return {
      ...host,
      value: { ...subscription, fetchInterface: subscription.fetchInterface || undefined },
    };
  }
  if (section === "groups") {
    const group = item as Group;
    return {
      ...group,
      // Match mt_group_normalize_color; missing or invalid colors become white.
      color:
        group.color?.length === 7 && /^#[0-9a-f]{6}$/i.test(group.color)
          ? group.color.toLowerCase()
          : "#ffffff",
      profile: group.profile || undefined,
      rules: group.rules.map((rule) => ({ ...rule, name: rule.name ?? "" })),
    };
  }
  if (section === "subscriptions") {
    const subscription = item as SubscriptionDefinition;
    return {
      ...subscription,
      profile: subscription.profile || undefined,
      fetchInterface: subscription.fetchInterface || undefined,
      overrides: [...(subscription.overrides ?? [])].sort((a, b) => a.rule.localeCompare(b.rule)),
    };
  }
  const profile = item as ProfileDefinition;
  return { ...profile, on_unavailable: profile.on_unavailable ?? "blackhole" };
}

function changedSettings(before: Settings, after: Settings, prefix = ""): FieldChange[] {
  return changedFields(before, after).flatMap((change) => {
    const field = prefix + change.field;
    const a = change.before;
    const b = change.after;
    if (
      a &&
      b &&
      typeof a === "object" &&
      typeof b === "object" &&
      !Array.isArray(a) &&
      !Array.isArray(b)
    ) {
      return changedSettings(a as Settings, b as Settings, `${field}.`);
    }
    return [{ ...change, field }];
  });
}

export function diffSnapshots(before: Snapshot, after: Snapshot): Change[] {
  const changes: Change[] = [];
  for (const section of ["groups", "subscriptions", "profiles"] as const) {
    const previous = new Map(before[section].map((item, index) => [item.id, { item, index }]));
    for (const [index, item] of after[section].entries()) {
      const old = previous.get(item.id)?.item;
      const fields = old
        ? changedFields(comparableItem(section, old), comparableItem(section, item))
        : [];
      if (old && previous.get(item.id)!.index !== index) {
        fields.push({ field: "position", before: previous.get(item.id)!.index, after: index });
      }
      changes.push({
        section,
        id: item.id,
        name: item.name,
        kind: old ? (fields.length ? "update" : "unchanged") : "add",
        fields,
      });
      previous.delete(item.id);
    }
    for (const { item } of previous.values()) {
      changes.push({ section, id: item.id, name: item.name, kind: "remove", fields: [] });
    }
  }
  const previousHosts = new Map(
    hostsImportItems(before.hosts).map((item, index) => [item.id, { item, index }]),
  );
  for (const [index, item] of hostsImportItems(after.hosts).entries()) {
    const old = previousHosts.get(item.id);
    const fields = old
      ? changedFields(comparableItem("hosts", old.item), comparableItem("hosts", item))
      : [];
    if (old && old.index !== index)
      fields.push({ field: "position", before: old.index, after: index });
    changes.push({
      section: "hosts",
      id: item.id,
      name: item.name,
      kind: old ? (fields.length ? "update" : "unchanged") : "add",
      fields,
    });
    previousHosts.delete(item.id);
  }
  for (const { item } of previousHosts.values())
    changes.push({ section: "hosts", id: item.id, name: item.name, kind: "remove", fields: [] });
  for (const field of changedSettings(before.settings, after.settings)) {
    changes.push({
      section: "settings",
      id: field.field,
      name: field.field,
      kind: field.after === undefined ? "remove" : field.before === undefined ? "add" : "update",
      fields: [field],
    });
  }
  return changes;
}

/** A plan has no I/O and never modifies either input. Absence is not emptiness.
 * Inputs must already be structurally decoded by the adapter. Validate accepted
 * profile definitions here so unfinished, unselected drafts do not block import.
 * The planner does not establish platform support, available interfaces or an
 * authoritative server revision. */
export function planImport(
  current: Snapshot,
  incoming: PortableConfig,
  options: ImportOptions,
): ImportPlan {
  const next = copy(current);
  const problems: string[] = [];
  const conflicts: Conflict[] = [];
  const includedDependencies = new Set<string>();
  const profileIds = new Map<string, string>();
  const acceptedGroupIds = new Set<string>();
  const acceptedHostsIds = new Set<string>();
  const selectedRouteIds = { groups: new Set<string>(), subscriptions: new Set<string>() };
  const definitionIds = new Set<string>();
  const remap = (name: string) => options.interfaceMap?.get(name) ?? name;
  const selected = <K extends Section>(section: K) =>
    options.selected.has(section) && incoming[section] !== undefined;
  const importedProfiles = copy(incoming.profiles ?? []);
  const referenced = new Set<string>();
  for (const section of ["groups", "subscriptions"] as const) {
    if (!selected(section)) continue;
    for (const item of incoming[section] ?? []) {
      if (item.profile) referenced.add(item.profile);
    }
  }

  function merge<T extends { id: string; name: string }>(
    section: ImportCollection,
    previous: T[],
    imported: T[],
    replaceSection: boolean,
  ): T[] {
    // Preserve order and identity on merge. Matching URL/name alone is not identity.
    const result = replaceSection ? [] : [...previous];
    const seen = new Set<string>();
    for (const raw of imported) {
      // Imported objects were detached before routing/profile remapping.
      const item = raw;
      if (seen.has(item.id)) {
        problems.push(`Duplicate ${section} ID: ${item.id}`);
        continue;
      }
      seen.add(item.id);
      const index = result.findIndex((entry) => entry.id === item.id);
      if (index < 0) {
        result.push(item);
        if (section === "groups") acceptedGroupIds.add(item.id);
        if (section === "hosts") acceptedHostsIds.add(item.id);
      } else if (
        fingerprint(comparableItem(section, result[index])) !==
        fingerprint(comparableItem(section, item))
      ) {
        conflicts.push({ section, id: item.id, name: item.name });
        const choice = options.choices?.get(conflictKey(section, item.id)) ?? "keep";
        if (choice === "replace") {
          result[index] = item;
          if (section === "groups") acceptedGroupIds.add(item.id);
          if (section === "hosts") acceptedHostsIds.add(item.id);
        }
        if (choice === "copy") {
          const oldId = item.id;
          const allocatedId = options.newId(section, oldId);
          const collision = [...previous, ...result, ...imported].some((p) => p.id === allocatedId);
          if (collision) {
            problems.push(`Allocated ${section} ID already exists: ${allocatedId}`);
            continue;
          }
          item.id = allocatedId;
          if (section === "profiles") profileIds.set(oldId, item.id);
          result.push(item);
          if (section === "groups") acceptedGroupIds.add(item.id);
          if (section === "hosts") acceptedHostsIds.add(item.id);
        }
      }
      if (section === "groups" || section === "subscriptions")
        selectedRouteIds[section].add(item.id);
    }
    return result;
  }

  const chosenProfiles = importedProfiles.filter(
    (p) => selected("profiles") || referenced.has(p.id),
  );
  for (const p of chosenProfiles) {
    if (definitionIds.has(p.id)) problems.push(`Duplicate profiles ID: ${p.id}`);
    definitionIds.add(p.id);
    p.interfaces = p.interfaces.map(remap);
    if (new Set(p.interfaces).size !== p.interfaces.length) {
      problems.push(`Profile contains duplicate interfaces after mapping: ${p.name}`);
    }
  }
  next.profiles = merge(
    "profiles",
    next.profiles,
    chosenProfiles,
    selected("profiles") && options.mode === "replace",
  );
  if (!selected("profiles")) {
    for (const profile of chosenProfiles)
      includedDependencies.add(profileIds.get(profile.id) ?? profile.id);
  }
  const oldProfilesById = new Map(current.profiles.map((p) => [p.id, p]));
  const profilesById = new Map(next.profiles.map((p) => [p.id, p]));
  for (const section of ["groups", "subscriptions"] as const) {
    if (!selected(section)) continue;
    const imported = (incoming[section] ?? []).map((raw) => {
      const item = copy(raw);
      item.interface = remap(item.interface);
      if ("fetchInterface" in item && item.fetchInterface) {
        item.fetchInterface = remap(item.fetchInterface);
      }
      if (item.profile) {
        item.profile = profileIds.get(item.profile) ?? item.profile;
        const profile = profilesById.get(item.profile);
        if (profile?.interfaces.length) item.interface = profile.interfaces[0];
      }
      return item;
    });
    // Keep the collections independently typed: rules belong only to user groups.
    if (section === "groups") {
      next.groups = merge("groups", next.groups, imported as Group[], options.mode === "replace");
    } else {
      next.subscriptions = merge(
        "subscriptions",
        next.subscriptions,
        imported as SubscriptionDefinition[],
        options.mode === "replace",
      );
    }
  }
  if (selected("hosts")) {
    const collections =
      options.hostsCollections ?? new Set<keyof HostsConfig>(["groups", "subscriptions"]);
    const isSelected = (item: HostsImportItem) =>
      collections.has(item.kind === "group" ? "groups" : "subscriptions");
    const imported = hostsImportItems(incoming.hosts)
      .filter(isSelected)
      .map((item) => {
        if (item.kind === "subscription") {
          const subscription = item.value as HostSubscription;
          if (subscription.fetchInterface) {
            subscription.fetchInterface = remap(subscription.fetchInterface);
          }
        }
        return item;
      });
    const items = merge(
      "hosts",
      hostsImportItems(current.hosts).filter(isSelected),
      imported,
      options.mode === "replace",
    );
    const importedHosts = hostsFromImportItems(items, options.newId);
    next.hosts ??= { groups: [], subscriptions: [] };
    // Retain unselected sources verbatim, including their downloaded cache and
    // last update. Replace applies only to collections with selected entries.
    if (collections.has("groups")) next.hosts.groups = importedHosts.groups;
    if (collections.has("subscriptions")) next.hosts.subscriptions = importedHosts.subscriptions;
    for (const kind of ["group", "subscription"] as const) {
      const collection = kind === "group" ? "groups" : "subscriptions";
      if (!collections.has(collection)) continue;
      const accepted = new Set(
        items
          .filter((item) => item.kind === kind && acceptedHostsIds.has(item.id))
          .map(hostsItemId),
      );
      // The reused editor tracker owns one identity map for each collection.
      // Keep existing rows stable and repair only accepted incoming collisions.
      avoidImportedRuleIdCollisions(
        current.hosts?.[collection] ?? [],
        next.hosts[collection],
        accepted,
        (_, originalId) => options.newId("hosts", `${kind}:${originalId}`),
        problems,
      );
    }
    try {
      decodeHostsConfig(next.hosts);
    } catch {
      problems.push("Duplicate or invalid hosts identifiers");
    }
    const error = hostsValidationError(next.hosts);
    if (error) problems.push(error);
  }
  // A partial file may reference a definition supplied only by the editor.
  // Follow the resolved keep/replace/copy result, so a discarded incoming
  // reference never authorizes saving an unrelated local profile draft.
  const requiredProfiles = new Set<string>();
  for (const section of ["groups", "subscriptions"] as const) {
    for (const route of next[section]) {
      if (!selectedRouteIds[section].has(route.id) || !route.profile) continue;
      requiredProfiles.add(route.profile);
      if (!selected("profiles") && profilesById.has(route.profile))
        includedDependencies.add(route.profile);
    }
  }
  for (const profile of next.profiles) {
    if (
      !requiredProfiles.has(profile.id) &&
      fingerprint(oldProfilesById.get(profile.id)) === fingerprint(profile)
    )
      continue;
    const error = profileError([profile]);
    if (error) problems.push(`Invalid routing profile: ${profile.id}: ${error}`);
  }
  avoidImportedRuleIdCollisions(
    current.groups,
    next.groups,
    acceptedGroupIds,
    options.newId,
    problems,
  );
  if (selected("settings")) {
    // Missing fields, including fields introduced after an older export, survive.
    next.settings = overlaySettings(current.settings, incoming.settings ?? {});
    if (options.policyId !== undefined) {
      const policy = next.settings.keeneticPolicy;
      if (policy && typeof policy === "object" && !Array.isArray(policy)) {
        policy.policyId = options.policyId;
      }
    }
    const policy = next.settings.keeneticPolicy;
    if (
      incoming.settings?.keeneticPolicy !== undefined &&
      policy &&
      typeof policy === "object" &&
      !Array.isArray(policy)
    ) {
      // Match yaml_load.c and mt_kn_policy_config_valid after applying the mapping.
      const id = policy.policyId;
      if (
        typeof id !== "string" ||
        new TextEncoder().encode(id).length >= 128 ||
        /[\x00-\x1f\x7f]/.test(id)
      ) {
        problems.push(
          "Policy ID must be shorter than 128 UTF-8 bytes and contain no control characters",
        );
      }
    }
  }

  // Do not normalize unrelated drafts. Only a changed definition updates retained consumers.
  const previousRoutes = new Map(
    [...current.groups, ...current.subscriptions].map((route) => [route.id, route]),
  );
  for (const route of [...next.groups, ...next.subscriptions]) {
    if (!route.profile) continue;
    const profile = profilesById.get(route.profile);
    // Existing broken references are not introduced by an unrelated import.
    // Changed routes and deletion of a previously available profile still fail.
    if (!profile) {
      if (
        requiredProfiles.has(route.profile) ||
        oldProfilesById.has(route.profile) ||
        fingerprint(previousRoutes.get(route.id)) !== fingerprint(route)
      )
        problems.push(`Missing routing profile: ${route.profile}`);
    } else if (
      profile.interfaces.length &&
      oldProfilesById.get(profile.id)?.interfaces[0] !== profile.interfaces[0]
    ) {
      route.interface = profile.interfaces[0];
    }
  }
  const routeIds = new Set<string>();
  for (const route of [...next.groups, ...next.subscriptions]) {
    if (routeIds.has(route.id)) problems.push(`Group/subscription ID collision: ${route.id}`);
    routeIds.add(route.id);
  }
  return {
    baseline: fingerprint(current),
    selected: sections.filter(selected),
    next,
    changes: diffSnapshots(current, next),
    conflicts,
    problems: [...new Set(problems)],
    includedDependencies: [...includedDependencies],
  };
}

export function assertPlanCurrent(plan: ImportPlan, current: Snapshot): void {
  if (plan.baseline !== fingerprint(current)) {
    throw new Error("Configuration changed; refresh the import preview");
  }
  if (plan.problems.length) throw new Error(plan.problems.join("\n"));
}

/** Overlay fresh source rules by pattern, never by device-local rule IDs.
 * Unmatched overrides stay separate and never recreate a removed source rule. */
export function applyRuleOverrides<T extends { rule: string; type: string; enable: boolean }>(
  rules: readonly T[],
  overrides: readonly RuleOverride[],
): { rules: T[]; unmatched: RuleOverride[] } {
  const byPattern = new Map<string, RuleOverride>();
  for (const override of overrides) {
    if (byPattern.has(override.rule)) throw new Error(`Duplicate override: ${override.rule}`);
    byPattern.set(override.rule, override);
  }
  const result = rules.map((rule) => {
    const override = byPattern.get(rule.rule);
    if (!override) return { ...rule };
    return {
      ...rule,
      ...(override.type !== undefined ? { type: override.type } : {}),
      ...(override.enable !== undefined ? { enable: override.enable } : {}),
    };
  });
  const present = new Set(rules.map((rule) => rule.rule));
  return {
    rules: result,
    unmatched: overrides.filter((r) => !present.has(r.rule)).map((r) => ({ ...r })),
  };
}
