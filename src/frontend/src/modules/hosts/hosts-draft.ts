import {
  normalizeHostAddress,
  normalizeHostDomain,
  validHostIPv4,
  validHostIPv6,
  type HostSubscription,
  type HostSubscriptionOverride,
} from "./hosts-data";

const same = (a: unknown, b: unknown) => JSON.stringify(a) === JSON.stringify(b);
const record = (value: unknown): value is Record<string, unknown> =>
  value !== null && typeof value === "object" && !Array.isArray(value);
const identified = (value: unknown): value is { id: string } & Record<string, unknown> =>
  record(value) && typeof value.id === "string";

/** Accept canonical server fields while retaining edits made during a request.
 * Only runs at load/save boundaries; never serializes a collection on input. */
export function retainHostsDraft<T>(submitted: T, current: T, confirmed: T): T {
  if (same(submitted, current)) return structuredClone(confirmed);
  if (Array.isArray(submitted) && Array.isArray(current) && Array.isArray(confirmed)) {
    if (![...submitted, ...current, ...confirmed].every(identified))
      return structuredClone(current);
    const before = new Map(submitted.map((item) => [item.id, item]));
    const after = new Map(current.map((item) => [item.id, item]));
    const result = new Map(
      confirmed
        .filter((item) => !before.has(item.id) || after.has(item.id))
        .map((item) => [item.id, structuredClone(item)]),
    );
    for (const item of current) {
      const original = before.get(item.id);
      const saved = result.get(item.id);
      if (!original) result.set(item.id, structuredClone(item));
      else if (saved) result.set(item.id, retainHostsDraft(original, item, saved));
      // A blank row omitted by the save may have been filled while awaiting it.
      else if (!same(original, item)) result.set(item.id, structuredClone(item));
    }
    const reordered = !same(
      submitted.map((item) => item.id),
      current.map((item) => item.id),
    );
    const order = reordered
      ? new Set([...current.map((item) => item.id), ...result.keys()])
      : new Set([...result.keys()]);
    return [...order].flatMap((id) => (result.has(id) ? [result.get(id)] : [])) as T;
  }
  if (record(submitted) && record(current) && record(confirmed)) {
    const result: Record<string, unknown> = structuredClone(confirmed);
    for (const key of new Set([...Object.keys(submitted), ...Object.keys(current)])) {
      if (same(submitted[key], current[key])) continue;
      if (!Object.hasOwn(current, key)) delete result[key];
      else result[key] = retainHostsDraft(submitted[key], current[key], confirmed[key]);
    }
    return result as T;
  }
  return structuredClone(current);
}

function pair(rule: { rule: string; address: string }) {
  const address =
    validHostIPv4(rule.address) || validHostIPv6(rule.address)
      ? normalizeHostAddress(rule.address)
      : rule.address.trim();
  return `${normalizeHostDomain(rule.rule)}\n${address}`;
}

/** Downloaded rows belong to the fresh source. A local toggle follows its
 * domain/address pair even if the row disappears or receives a new ID. */
export function retainHostSubscriptionsDraft(
  submitted: readonly HostSubscription[],
  current: readonly HostSubscription[],
  confirmed: readonly HostSubscription[],
): HostSubscription[] {
  const retained = retainHostsDraft([...submitted], [...current], [...confirmed]);
  const before = new Map(submitted.map((item) => [item.id, item]));
  const after = new Map(current.map((item) => [item.id, item]));
  const fresh = new Map(confirmed.map((item) => [item.id, item]));
  const shape = (item: HostSubscription) =>
    item.rules
      .map((rule) => [rule.id, pair(rule)])
      .sort(([left], [right]) => left.localeCompare(right));
  for (const item of retained) {
    const original = before.get(item.id),
      draft = after.get(item.id),
      saved = fresh.get(item.id);
    if (!original || !draft || !saved || original.url !== draft.url || original.url !== saved.url)
      continue;
    // A configuration import may intentionally replace the downloaded cache.
    // Ordinary editor controls change only headers and per-address enable state.
    if (!same(shape(original), shape(draft))) {
      item.rules = structuredClone(draft.rules);
      continue;
    }
    const oldRules = new Map(original.rules.map((rule) => [pair(rule), rule]));
    const toggles = new Map<string, HostSubscriptionOverride>();
    for (const rule of draft.rules) {
      const key = pair(rule);
      if (oldRules.get(key)?.enable !== rule.enable)
        toggles.set(key, {
          rule: normalizeHostDomain(rule.rule),
          address: normalizeHostAddress(rule.address),
          enable: rule.enable,
        });
    }
    item.rules = saved.rules.map((rule) => ({
      ...rule,
      enable: toggles.get(pair(rule))?.enable ?? rule.enable,
    }));
    item.lastUpdate = saved.lastUpdate;
    if (toggles.size) {
      const overrides = new Map(
        (item.overrides ?? []).map((override) => [pair(override), override]),
      );
      for (const [key, toggle] of toggles) {
        if (toggle.enable) overrides.delete(key);
        else overrides.set(key, toggle);
      }
      item.overrides = [...overrides.values()];
    }
  }
  return retained;
}
