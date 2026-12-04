import {
  array,
  boolean,
  literal,
  number,
  object,
  optional,
  parse,
  pipe,
  regex,
  string,
  type InferOutput,
} from "valibot";

import type { Group, Rule, Subscription, SubscriptionRule } from "../../types";
import { HttpError } from "../../utils/http-error";
import {
  DEFAULT_GROUP_PRIORITY,
  DEFAULT_SUBSCRIPTION_PRIORITY,
  isValidPriority,
} from "../../utils/priority";

const IdSchema = pipe(string(), regex(/^[0-9a-f]{8}$/));
const HostRuleSchema = object({
  id: IdSchema,
  name: optional(string(), ""),
  type: literal("domain"),
  rule: string(),
  enable: boolean(),
});
const HostGroupSchema = object({
  id: IdSchema,
  name: string(),
  color: optional(string(), "#ffffff"),
  enable: boolean(),
  priority: optional(number(), DEFAULT_GROUP_PRIORITY),
  ipv4: optional(string(), ""),
  ipv6: optional(string(), ""),
  rules: array(HostRuleSchema),
});
const HostSubscriptionRuleSchema = object({
  id: IdSchema,
  rule: string(),
  address: string(),
  enable: boolean(),
});
const HostSubscriptionOverrideSchema = object({
  rule: string(),
  address: string(),
  enable: boolean(),
});
const HostSubscriptionSchema = object({
  id: IdSchema,
  name: string(),
  url: string(),
  interval: number(),
  lastUpdate: optional(number(), 0),
  enable: boolean(),
  priority: optional(number(), DEFAULT_SUBSCRIPTION_PRIORITY),
  rules: array(HostSubscriptionRuleSchema),
  overrides: optional(array(HostSubscriptionOverrideSchema)),
});
const HostsConfigSchema = object({
  groups: array(HostGroupSchema),
  subscriptions: array(HostSubscriptionSchema),
});

export type HostRule = InferOutput<typeof HostRuleSchema>;
export type HostGroup = InferOutput<typeof HostGroupSchema>;
export type HostSubscriptionRule = InferOutput<typeof HostSubscriptionRuleSchema>;
export type HostSubscriptionOverride = InferOutput<typeof HostSubscriptionOverrideSchema>;
export type HostSubscription = InferOutput<typeof HostSubscriptionSchema>;
export type HostsConfig = InferOutput<typeof HostsConfigSchema>;

// The existing panels use routing-shaped editors. The adapter's empty interface
// is never serialized into the independent hosts API or portable config.
export type HostGroupEditor = Group & { ipv4: string; ipv6: string };
export type HostSubscriptionRuleEditor = SubscriptionRule & { address: string };
export type HostSubscriptionEditor = Omit<Subscription, "rules" | "overrides"> & {
  rules: HostSubscriptionRuleEditor[];
  overrides?: HostSubscriptionOverride[];
};

export class HostsDataError extends Error {
  constructor(
    message: string,
    readonly line?: number,
  ) {
    super(message);
  }
}

function uniqueIdentities<T extends { id: string; rules: { id: string }[] }>(items: T[]) {
  const used = new Set<string>();
  for (const item of items) {
    for (const value of [item, ...item.rules]) {
      if (used.has(value.id)) throw new HostsDataError("Duplicate hosts identifiers");
      used.add(value.id);
    }
  }
}

/** Structural validation also accepts unfinished editor values for export. */
export function decodeHostsConfig(value: unknown): HostsConfig {
  try {
    const result = parse(HostsConfigSchema, value);
    uniqueIdentities(result.groups);
    uniqueIdentities(result.subscriptions);
    return result;
  } catch (error) {
    if (error instanceof HostsDataError) throw error;
    throw new HostsDataError("Invalid domain addresses data");
  }
}

const byteLength = (value: string) => new TextEncoder().encode(value).length;

export function normalizeHostDomain(value: string) {
  return value.trim().toLowerCase().replace(/\.$/, "");
}

export function validHostDomain(value: string) {
  const name = normalizeHostDomain(value);
  return (
    name.length > 0 &&
    name.length <= 253 &&
    name
      .split(".")
      .every(
        (label) =>
          label.length > 0 && label.length <= 63 && /^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/.test(label),
      )
  );
}

export function validHostIPv4(value: string) {
  const parts = value.trim().split(".");
  return (
    parts.length === 4 &&
    parts.every((part) => /^(?:0|[1-9][0-9]{0,2})$/.test(part) && Number(part) <= 255)
  );
}

export function validHostIPv6(value: string) {
  const address = value.trim();
  if (!address.includes(":") || !/^[a-fA-F0-9:.]+$/.test(address)) return false;
  try {
    const url = new URL(`http://[${address}]/`);
    return url.hostname.startsWith("[") && url.hostname.endsWith("]");
  } catch {
    return false;
  }
}

type HostAddresses = Pick<HostGroup, "ipv4" | "ipv6">;

export function hostAddressInputValue(addresses: HostAddresses): string {
  return [addresses.ipv4, addresses.ipv6].filter(Boolean).join(", ");
}

/** A new single address replaces both families. Keep incomplete input intact in
 * the draft so validation can explain it without dropping text as users type.
 * Existing dual-stack groups round-trip through the same field. */
export function hostAddressesFromInput(value: string): HostAddresses {
  const parts = value.split(",").map((part) => part.trim());
  if (parts.length === 2) {
    if (validHostIPv4(parts[0]) && validHostIPv6(parts[1]))
      return { ipv4: parts[0], ipv6: parts[1] };
    if (validHostIPv6(parts[0]) && validHostIPv4(parts[1]))
      return { ipv4: parts[1], ipv6: parts[0] };
  }
  return value.includes(":") ? { ipv4: "", ipv6: value } : { ipv4: value, ipv6: "" };
}

export function normalizeHostAddress(value: string): string {
  const address = value.trim();
  if (validHostIPv4(address)) return address;
  if (!validHostIPv6(address)) throw new HostsDataError("Enter a valid IPv4 or IPv6 address");
  return new URL(`http://[${address}]/`).hostname.slice(1, -1);
}

export function validHostsUrl(value: string) {
  const text = value.trim();
  if (!text || byteLength(text) > 4096) return false;
  try {
    const url = new URL(text);
    return ["http:", "https:"].includes(url.protocol);
  } catch {
    return false;
  }
}

function nameError(name: string, required: boolean) {
  return (required && !name.trim()) || byteLength(name.trim()) > 255;
}

export function hostGroupValidationError(group: HostGroup | HostGroupEditor): string | undefined {
  if (nameError(group.name, true)) return "Enter a group name of up to 255 bytes";
  if (!isValidPriority(group.priority)) return "Invalid priority";
  if (!/^#[a-fA-F0-9]{6}$/.test(group.color ?? "")) return "Invalid group color";
  if (!group.ipv4.trim() && !group.ipv6.trim()) return "Enter at least one IPv4 or IPv6 address";
  if (group.ipv4.trim() && !validHostIPv4(group.ipv4)) return "Enter a valid IPv4 address";
  if (group.ipv6.trim() && !validHostIPv6(group.ipv6)) return "Enter a valid IPv6 address";
  const domains = new Set<string>();
  for (const rule of group.rules) {
    if (!rule.name.trim() && !rule.rule.trim()) continue;
    if (nameError(rule.name, false)) return "Rule name is longer than 255 bytes";
    if (rule.type !== "domain" || !validHostDomain(rule.rule)) return "Enter an exact domain name";
    const domain = normalizeHostDomain(rule.rule);
    if (domains.has(domain)) return "Duplicate domain in a group";
    domains.add(domain);
  }
}

export function hostSubscriptionValidationError(
  subscription: HostSubscription | HostSubscriptionEditor,
): string | undefined {
  if (nameError(subscription.name, true)) return "Enter a subscription name of up to 255 bytes";
  if (!isValidPriority(subscription.priority)) return "Invalid priority";
  if (!validHostsUrl(subscription.url)) return "Enter an HTTP or HTTPS hosts file URL";
  if (
    !Number.isSafeInteger(subscription.interval) ||
    (subscription.interval ?? -1) < 0 ||
    (subscription.interval ?? 0) > 0xffffffff
  )
    return "Invalid update interval";
  if (
    !Number.isSafeInteger(subscription.lastUpdate) ||
    (subscription.lastUpdate ?? -1) < 0 ||
    (subscription.lastUpdate ?? 0) > 0xffffffff
  )
    return "Invalid last update time";
  for (const entries of [subscription.rules, subscription.overrides ?? []]) {
    const pairs = new Set<string>();
    for (const rule of entries) {
      if (!validHostDomain(rule.rule)) return "Enter an exact domain name";
      if (!validHostIPv4(rule.address) && !validHostIPv6(rule.address))
        return "Enter a valid IPv4 or IPv6 address";
      const key = `${normalizeHostDomain(rule.rule)}\n${normalizeHostAddress(rule.address)}`;
      if (pairs.has(key)) return "Duplicate domain and address in a subscription";
      pairs.add(key);
    }
  }
}

export function hostsValidationError(config: HostsConfig): string | undefined {
  for (const group of config.groups) {
    const error = hostGroupValidationError(group);
    if (error) return error;
  }
  const urls = new Set<string>();
  for (const subscription of config.subscriptions) {
    const error = hostSubscriptionValidationError(subscription);
    if (error) return error;
    const url = subscription.url.trim();
    if (urls.has(url)) return "Subscription already exists";
    urls.add(url);
  }
}

export function hostGroupToEditor(group: HostGroup): HostGroupEditor {
  return { ...group, interface: "", rules: group.rules.map((rule) => ({ ...rule })) };
}

export function hostSubscriptionToEditor(subscription: HostSubscription): HostSubscriptionEditor {
  return {
    ...subscription,
    interface: "",
    rules: subscription.rules.map((rule) => ({ ...rule, type: "domain" })),
    ...(subscription.overrides !== undefined
      ? { overrides: subscription.overrides.map((override) => ({ ...override })) }
      : {}),
  };
}

/** Pick only API fields; editor-only routing fields can never leak into hosts. */
export function hostGroupsSnapshot(groups: readonly HostGroupEditor[]): HostGroup[] {
  return groups.map(({ id, name, color, enable, priority, ipv4, ipv6, rules }) => ({
    id,
    name,
    color: color ?? "#ffffff",
    enable,
    priority: priority ?? DEFAULT_GROUP_PRIORITY,
    ipv4,
    ipv6,
    rules: rules.map(({ id, name, rule, enable }) => ({ id, name, rule, enable, type: "domain" })),
  }));
}

export function hostSubscriptionsSnapshot(
  subscriptions: readonly HostSubscriptionEditor[],
): HostSubscription[] {
  return subscriptions.map(
    ({ id, name, url, interval, lastUpdate, enable, priority, rules, overrides }) => ({
      id,
      name,
      url,
      interval: interval ?? 86400,
      lastUpdate: lastUpdate ?? 0,
      enable,
      priority: priority ?? DEFAULT_SUBSCRIPTION_PRIORITY,
      rules: rules.map(({ id, rule, address, enable }) => ({ id, rule, address, enable })),
      ...(overrides !== undefined
        ? { overrides: overrides.map(({ rule, address, enable }) => ({ rule, address, enable })) }
        : {}),
    }),
  );
}

export function buildHostGroups(groups: readonly HostGroupEditor[]): HostGroup[] {
  if (
    groups.some((group) =>
      group.rules.some((rule) => (rule.name.trim() || rule.rule.trim()) && rule.type !== "domain"),
    )
  )
    throw new HostsDataError("Enter an exact domain name");
  const snapshot = hostGroupsSnapshot(groups);
  const error = hostsValidationError({ groups: snapshot, subscriptions: [] });
  if (error) throw new HostsDataError(error);
  return snapshot.map((group) => ({
    ...group,
    name: group.name.trim(),
    color: group.color.toLowerCase(),
    ipv4: group.ipv4.trim() ? normalizeHostAddress(group.ipv4) : "",
    ipv6: group.ipv6.trim() ? normalizeHostAddress(group.ipv6) : "",
    rules: group.rules
      .filter((rule) => rule.name.trim() || rule.rule.trim())
      .map((rule) => ({
        ...rule,
        name: rule.name.trim(),
        rule: normalizeHostDomain(rule.rule),
      })),
  }));
}

export function buildHostSubscriptions(
  subscriptions: readonly HostSubscriptionEditor[],
): HostSubscription[] {
  const snapshot = hostSubscriptionsSnapshot(subscriptions);
  const error = hostsValidationError({ groups: [], subscriptions: snapshot });
  if (error) throw new HostsDataError(error);
  return snapshot.map((subscription) => ({
    ...subscription,
    name: subscription.name.trim(),
    url: subscription.url.trim(),
    rules: subscription.rules.map((rule) => ({
      ...rule,
      rule: normalizeHostDomain(rule.rule),
      address: normalizeHostAddress(rule.address),
    })),
    ...(subscription.overrides !== undefined
      ? {
          overrides: subscription.overrides.map((override) => ({
            ...override,
            rule: normalizeHostDomain(override.rule),
            address: normalizeHostAddress(override.address),
          })),
        }
      : {}),
  }));
}

export function readHostGroups(value: unknown) {
  const groups = decodeHostsConfig({ groups: value, subscriptions: [] }).groups;
  const error = hostsValidationError({ groups, subscriptions: [] });
  if (error) throw new HostsDataError("Invalid domain addresses response");
  return groups;
}

export function readHostSubscriptions(value: unknown) {
  const subscriptions = decodeHostsConfig({ groups: [], subscriptions: value }).subscriptions;
  const error = hostsValidationError({ groups: [], subscriptions });
  if (error) throw new HostsDataError("Invalid domain addresses response");
  return subscriptions;
}

export function readHostSubscriptionRules(value: unknown): HostSubscriptionRule[] {
  try {
    const rules = parse(array(HostSubscriptionRuleSchema), value);
    const ids = new Set<string>();
    const pairs = new Set<string>();
    for (const rule of rules) {
      const key = `${normalizeHostDomain(rule.rule)}\n${normalizeHostAddress(rule.address)}`;
      if (!validHostDomain(rule.rule) || ids.has(rule.id) || pairs.has(key)) throw new Error();
      ids.add(rule.id);
      pairs.add(key);
    }
    return rules;
  } catch {
    throw new HostsDataError("Invalid domain addresses response");
  }
}

export function appliedHostsConfig(error: unknown): Partial<HostsConfig> | undefined {
  if (
    !(error instanceof HttpError) ||
    error.status !== 500 ||
    !error.data ||
    typeof error.data !== "object"
  )
    return;
  const data = error.data as Record<string, unknown>;
  if (data.code !== "PERSISTENCE_FAILED" || data.applied !== true) return;
  try {
    return {
      ...(data.groups !== undefined ? { groups: readHostGroups(data.groups) } : {}),
      ...(data.subscriptions !== undefined
        ? { subscriptions: readHostSubscriptions(data.subscriptions) }
        : {}),
    };
  } catch {
    return;
  }
}

export function isHostSubscriptionConflict(error: unknown) {
  return (
    error instanceof HttpError &&
    error.status === 409 &&
    error.data !== null &&
    typeof error.data === "object" &&
    "code" in error.data &&
    error.data.code === "SUBSCRIPTION_CHANGED"
  );
}

export type HostsTextEntry = { domain: string; address: string; line: number };

/** /etc/hosts syntax: comments, whitespace and several aliases per line. */
export function parseHostsText(text: string): HostsTextEntry[] {
  const result: HostsTextEntry[] = [];
  const seen = new Set<string>();
  const lines = text.replace(/^\uFEFF/, "").split(/\r?\n/);
  for (let index = 0; index < lines.length; index++) {
    const content = lines[index].split("#", 1)[0].trim();
    if (!content) continue;
    const [ip, ...domains] = content.split(/\s+/);
    if (!domains.length || (!validHostIPv4(ip) && !validHostIPv6(ip)))
      throw new HostsDataError("Invalid hosts line", index + 1);
    const address = normalizeHostAddress(ip);
    for (const value of domains) {
      if (!validHostDomain(value)) throw new HostsDataError("Invalid hosts line", index + 1);
      const domain = normalizeHostDomain(value);
      const key = `${domain}\n${address}`;
      if (seen.has(key)) continue;
      seen.add(key);
      result.push({ domain, address, line: index + 1 });
    }
  }
  return result;
}

export function parseHostGroupImport(text: string, current: { ipv4: string; ipv6: string }) {
  const lines = text
    .replace(/^\uFEFF/, "")
    .split(/\r?\n/)
    .map((line) => line.split("#", 1)[0].trim())
    .filter(Boolean);
  if (!lines.length) throw new HostsDataError("Enter at least one domain");
  // A plain domain list inherits this group's addresses, just like its manual rows.
  if (lines.every((line) => !/\s/.test(line) && validHostDomain(line))) {
    return {
      ipv4: current.ipv4,
      ipv6: current.ipv6,
      domains: [...new Set(lines.map(normalizeHostDomain))],
    };
  }
  const byDomain = new Map<string, { ipv4: string; ipv6: string }>();
  for (const entry of parseHostsText(text)) {
    const target = byDomain.get(entry.domain) ?? { ipv4: "", ipv6: "" };
    const family = validHostIPv4(entry.address) ? "ipv4" : "ipv6";
    if (target[family] && target[family] !== entry.address)
      throw new HostsDataError("Use a subscription for several addresses of the same family");
    target[family] = entry.address;
    byDomain.set(entry.domain, target);
  }
  const targets = [...byDomain.values()];
  const first = targets[0];
  if (!first) throw new HostsDataError("Enter at least one domain");
  if (targets.some((target) => target.ipv4 !== first.ipv4 || target.ipv6 !== first.ipv6))
    throw new HostsDataError("Use separate groups for different IP addresses");
  for (const family of ["ipv4", "ipv6"] as const) {
    if (current[family].trim() && normalizeHostAddress(current[family]) !== first[family])
      throw new HostsDataError("Imported addresses do not match this group");
  }
  return { ...first, domains: [...byDomain.keys()] };
}

export function makeHostRule(domain: string, id: string): Rule {
  return { id, name: "", rule: normalizeHostDomain(domain), type: "domain", enable: true };
}
