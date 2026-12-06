import {
  array,
  boolean,
  number,
  object,
  optional,
  parse,
  picklist,
  pipe,
  regex,
  string,
  type InferOutput,
} from "valibot";

import type { Group, Rule, Subscription, SubscriptionRule } from "../../types";
import { isFetchInterface } from "../../utils/fetch-interface";
import { HttpError } from "../../utils/http-error";
import {
  DEFAULT_GROUP_PRIORITY,
  DEFAULT_SUBSCRIPTION_PRIORITY,
  isValidPriority,
} from "../../utils/priority";
import { isValidWildcard } from "../../utils/rule-validators";

export const HOST_RULE_TYPES = ["domain", "namespace", "wildcard", "regex"] as const;
export type HostRuleType = (typeof HOST_RULE_TYPES)[number];
export type HostRuleListType = HostRuleType | "auto";
export const HOST_RULE_PATTERN_MAX_BYTES = 4096;

export function isHostRuleType(value: string): value is HostRuleType {
  return HOST_RULE_TYPES.some((type) => type === value);
}

const IdSchema = pipe(string(), regex(/^[0-9a-f]{8}$/));
const HostRuleSchema = object({
  id: IdSchema,
  address: string(),
  type: optional(picklist(HOST_RULE_TYPES), "domain"),
  rule: string(),
  enable: boolean(),
});
const HostGroupSchema = object({
  id: IdSchema,
  name: string(),
  color: optional(string(), "#ffffff"),
  enable: boolean(),
  priority: optional(number(), DEFAULT_GROUP_PRIORITY),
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
  fetchInterface: optional(string()),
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

// The existing Name cell edits the single IP in Hosts. Mapping address to name
// reuses the same search, sorting, DnD and draft machinery without two copies of
// the field. The adapter's routing fields never enter the Hosts API/config.
export type HostGroupEditor = Group;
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
const asciiLower = (value: string) => value.replace(/[A-Z]/g, (letter) => letter.toLowerCase());
const trimPattern = (value: string) => value.replace(/^[\t-\r ]+|[\t-\r ]+$/g, "");

export function normalizeHostDomain(value: string) {
  return asciiLower(trimPattern(value)).replace(/\.$/, "");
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

export function normalizeHostPattern(value: string, type: string) {
  if (type === "domain" || type === "namespace") return normalizeHostDomain(value);
  const pattern = trimPattern(value);
  return type === "wildcard" ? asciiLower(pattern) : pattern;
}

type HostRuleFields = Pick<Rule, "type" | "rule"> & { address?: string; name?: string };

function ruleAddress(rule: HostRuleFields) {
  return rule.address ?? rule.name ?? "";
}

export function hostRuleKey(rule: HostRuleFields) {
  const address = ruleAddress(rule);
  const normalized =
    validHostIPv4(address) || validHostIPv6(address)
      ? normalizeHostAddress(address)
      : address.trim();
  return `${rule.type}\n${normalizeHostPattern(rule.rule, rule.type)}\n${normalized}`;
}

export function validHostRulePattern(value: string, type: string) {
  if (!isHostRuleType(type)) return false;
  const maxBytes = type === "domain" || type === "namespace" ? 255 : HOST_RULE_PATTERN_MAX_BYTES;
  if (byteLength(value) > maxBytes) return false;
  if (type === "domain" || type === "namespace") return validHostDomain(value);
  const pattern = normalizeHostPattern(value, type);
  if (!pattern || pattern.includes("\0")) return false;
  if (type === "wildcard") return isValidWildcard(pattern);
  // The backend compiles PCRE2. JavaScript RegExp rejects valid PCRE patterns
  // such as (?i), possessive quantifiers and \A, so it cannot validate this type.
  return true;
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

export function hostRuleValidationError(rule: HostRuleFields) {
  if (!isHostRuleType(rule.type)) return "Unsupported hosts rule type";
  const address = ruleAddress(rule);
  if (!address.trim() && !normalizeHostPattern(rule.rule, rule.type)) return;
  if (!validHostIPv4(address) && !validHostIPv6(address))
    return "Enter a valid IPv4 or IPv6 address";
  if (!validHostRulePattern(rule.rule, rule.type)) return "Enter a valid hosts rule pattern";
}

export function hostGroupValidationError(group: HostGroup | HostGroupEditor): string | undefined {
  if (nameError(group.name, true)) return "Enter a group name of up to 255 bytes";
  if (!isValidPriority(group.priority)) return "Invalid priority";
  if (!/^#[a-fA-F0-9]{6}$/.test(group.color ?? "")) return "Invalid group color";
  const patterns = new Set<string>();
  for (const rule of group.rules) {
    const error = hostRuleValidationError(rule);
    if (error) return error;
    if (!ruleAddress(rule).trim() && !normalizeHostPattern(rule.rule, rule.type)) continue;
    const key = hostRuleKey(rule);
    if (patterns.has(key)) return "Duplicate hosts rule in a group";
    patterns.add(key);
  }
}

export function hostSubscriptionValidationError(
  subscription: HostSubscription | HostSubscriptionEditor,
): string | undefined {
  if (nameError(subscription.name, true)) return "Enter a subscription name of up to 255 bytes";
  if (!isValidPriority(subscription.priority)) return "Invalid priority";
  if (!validHostsUrl(subscription.url)) return "Enter an HTTP or HTTPS hosts file URL";
  if (!isFetchInterface(subscription.fetchInterface ?? "")) return "Invalid download interface";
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
  return {
    ...group,
    interface: "",
    rules: group.rules.map(({ address, ...rule }) => ({ ...rule, name: address })),
  };
}

export function hostSubscriptionToEditor(subscription: HostSubscription): HostSubscriptionEditor {
  return {
    ...subscription,
    fetchInterface: subscription.fetchInterface ?? "",
    interface: "",
    rules: subscription.rules.map((rule) => ({ ...rule, type: "domain" })),
    ...(subscription.overrides !== undefined
      ? { overrides: subscription.overrides.map((override) => ({ ...override })) }
      : {}),
  };
}

/** Pick only API fields; editor-only routing fields can never leak into hosts. */
export function hostGroupsSnapshot(groups: readonly HostGroupEditor[]): HostGroup[] {
  return groups.map(({ id, name, color, enable, priority, rules }) => ({
    id,
    name,
    color: color ?? "#ffffff",
    enable,
    priority: priority ?? DEFAULT_GROUP_PRIORITY,
    rules: rules.map(({ id, name, rule, enable, type }) => {
      if (!isHostRuleType(type)) throw new HostsDataError("Unsupported hosts rule type");
      return { id, address: name, rule, enable, type };
    }),
  }));
}

export function hostSubscriptionsSnapshot(
  subscriptions: readonly HostSubscriptionEditor[],
): HostSubscription[] {
  return subscriptions.map(
    ({
      id,
      name,
      url,
      fetchInterface,
      interval,
      lastUpdate,
      enable,
      priority,
      rules,
      overrides,
    }) => ({
      id,
      name,
      url,
      fetchInterface: fetchInterface ?? "",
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

/** Only the download device can be used once without saving the subscription.
 * Compare API fields at the sync boundary, not on each editor keystroke. */
export function hostSubscriptionNeedsSaveForSync(
  saved: HostSubscription | undefined,
  draft: HostSubscriptionEditor,
) {
  if (!saved) return true;
  const withoutFetchInterface = (item: HostSubscriptionEditor) => {
    const [{ fetchInterface: _fetchInterface, ...fields }] = hostSubscriptionsSnapshot([item]);
    return fields;
  };
  return (
    JSON.stringify(withoutFetchInterface(hostSubscriptionToEditor(saved))) !==
    JSON.stringify(withoutFetchInterface(draft))
  );
}

export function buildHostGroups(groups: readonly HostGroupEditor[]): HostGroup[] {
  const snapshot = hostGroupsSnapshot(groups);
  const error = hostsValidationError({ groups: snapshot, subscriptions: [] });
  if (error) throw new HostsDataError(error);
  return snapshot.map((group) => ({
    ...group,
    name: group.name.trim(),
    color: group.color.toLowerCase(),
    rules: group.rules
      .filter((rule) => rule.address.trim() || normalizeHostPattern(rule.rule, rule.type))
      .map((rule) => ({
        ...rule,
        address: normalizeHostAddress(rule.address),
        rule: normalizeHostPattern(rule.rule, rule.type),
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

export type HostGroupImport = {
  rules: Pick<HostRule, "type" | "rule" | "address" | "enable">[];
};

const HOSTS_RULE_COMMENT = "# mt-c:";

/** Enabled exact names use plain hosts syntax. Comments keep patterns and
 * disabled records lossless without making them active in ordinary hosts files. */
export function serializeHostRules(rules: readonly Rule[]): string {
  return rules
    .filter((rule) => rule.name.trim() || normalizeHostPattern(rule.rule, rule.type))
    .map((rule) => {
      const error = hostRuleValidationError(rule);
      if (error) throw new HostsDataError(error);
      const address = normalizeHostAddress(rule.name);
      const pattern = normalizeHostPattern(rule.rule, rule.type);
      return rule.type === "domain" && rule.enable
        ? `${address} ${pattern}`
        : `${HOSTS_RULE_COMMENT} ${JSON.stringify({ type: rule.type, address, rule: pattern, enable: rule.enable })}`;
    })
    .join("\n");
}

type ImportedHostRule = HostGroupImport["rules"][number];
export type HostImportLine = {
  text: string;
  rule?: ImportedHostRule;
  error?: HostsDataError;
};

/** A plain DNS name cannot distinguish Domain from Namespace. Hosts Auto
 * preserves exact-name semantics; wider matching is an explicit selection. */
function detectHostRuleType(value: string): HostRuleType | undefined {
  if (validHostRulePattern(value, "domain")) return "domain";
  if (/[?*]/.test(value) && validHostRulePattern(value, "wildcard")) return "wildcard";
  // Recognize regex syntax without using JavaScript's incompatible PCRE parser.
  // Unmarked malformed names must not silently turn into regex rules.
  if (/[\\^$()[\]{}|+]/.test(value) && validHostRulePattern(value, "regex")) return "regex";
}

function addressLike(value: string) {
  return /^\d+(?:\.\d+)+(?:[:/].*)?$/.test(value) || /^[\[a-f\d]*:/i.test(value);
}

function parseHostImportLine(content: string, type: HostRuleListType): ImportedHostRule[] {
  if (content.startsWith(HOSTS_RULE_COMMENT)) {
    const value: unknown = JSON.parse(content.slice(HOSTS_RULE_COMMENT.length));
    const rule = parse(
      object({
        type: picklist(HOST_RULE_TYPES),
        address: string(),
        rule: string(),
        enable: boolean(),
      }),
      value,
    );
    const error = hostRuleValidationError(rule);
    if (error || !rule.address.trim() || !rule.rule) throw new Error();
    return [
      {
        ...rule,
        address: normalizeHostAddress(rule.address),
        rule: normalizeHostPattern(rule.rule, rule.type),
      },
    ];
  }

  const [first] = content.split(/[\t-\r ]/, 1);
  const hasAddress = validHostIPv4(first) || validHostIPv6(first);
  const tail = trimPattern(content.slice(first.length));
  if ((!hasAddress && tail && addressLike(first)) || (hasAddress && !tail))
    throw new HostsDataError("Invalid hosts line");
  const address = hasAddress ? normalizeHostAddress(first) : "";
  const patternText = hasAddress ? tail : content;
  const withoutComment = patternText.split("#", 1)[0];
  const [firstPattern] = trimPattern(withoutComment).split(/[\t-\r ]/, 1);
  const regexLine =
    type === "regex" || (type === "auto" && detectHostRuleType(firstPattern) === "regex");
  // Regex is one whole pattern. Its commas, spaces and # are significant;
  // aliases and trailing comments belong to name/wildcard hosts lines only.
  const values = regexLine
    ? [patternText]
    : hasAddress
      ? trimPattern(withoutComment).split(/[\t-\r ]+/)
      : withoutComment.split(",");
  const rules: ImportedHostRule[] = [];
  for (const value of values) {
    if (!trimPattern(value)) continue;
    const ruleType = type === "auto" ? detectHostRuleType(value) : type;
    if (!ruleType || !validHostRulePattern(value, ruleType))
      throw new HostsDataError(
        hasAddress ? "Invalid hosts line" : "Enter a valid hosts rule pattern",
      );
    rules.push({
      type: ruleType,
      rule: normalizeHostPattern(value, ruleType),
      address,
      enable: true,
    });
  }
  if (hasAddress && !rules.length) throw new HostsDataError("Invalid hosts line");
  return rules;
}

/** Shared scanner for the strict import and its bounded preview. Invalid
 * source lines remain visible; callers never need to reparse preview text. */
export function* parseHostImportLines(
  text: string,
  type: HostRuleListType = "auto",
): Generator<HostImportLine> {
  if (type !== "auto" && !isHostRuleType(type))
    throw new HostsDataError("Unsupported hosts rule type");
  const lines = text.replace(/^\uFEFF/, "").split(/\r?\n/);
  const hostsFile = lines.some((line) => {
    const content = trimPattern(line);
    const [first] = content.split(/[\t-\r ]/, 1);
    return content.startsWith(HOSTS_RULE_COMMENT) || validHostIPv4(first) || validHostIPv6(first);
  });
  for (let index = 0; index < lines.length; index++) {
    const raw = lines[index];
    const content = trimPattern(raw);
    if (
      !content ||
      (content.startsWith("#") &&
        !content.startsWith(HOSTS_RULE_COMMENT) &&
        (type !== "regex" || hostsFile))
    ) {
      yield { text: raw };
      continue;
    }
    try {
      const rules = parseHostImportLine(content, type);
      if (!rules.length) yield { text: raw };
      for (const rule of rules)
        yield { text: rule.address ? `${rule.address} ${rule.rule}` : rule.rule, rule };
    } catch (error) {
      yield {
        text: raw,
        error: new HostsDataError(
          error instanceof HostsDataError ? error.message : "Invalid hosts line",
          index + 1,
        ),
      };
    }
  }
}

export function parseHostGroupImport(
  text: string,
  type: HostRuleListType = "auto",
): HostGroupImport {
  const rules: HostGroupImport["rules"] = [];
  const seen = new Set<string>();
  for (const line of parseHostImportLines(text, type)) {
    if (line.error) throw line.error;
    if (!line.rule) continue;
    const key = hostRuleKey(line.rule);
    if (seen.has(key)) continue;
    seen.add(key);
    rules.push(line.rule);
  }
  if (!rules.length) throw new HostsDataError("Enter at least one rule");
  return { rules };
}

export function makeHostRule(
  pattern: string,
  id: string,
  type: HostRuleType = "domain",
  address = "",
  enable = true,
): Rule {
  return { id, name: address, rule: normalizeHostPattern(pattern, type), type, enable };
}
