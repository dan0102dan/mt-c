import assert from "node:assert/strict";

import {
  appliedHostsConfig,
  buildHostGroups,
  buildHostSubscriptions,
  decodeHostsConfig,
  hostGroupsSnapshot,
  hostGroupToEditor,
  hostGroupValidationError,
  hostRuleKey,
  HostsDataError,
  hostSubscriptionNeedsSaveForSync,
  hostSubscriptionsSnapshot,
  hostSubscriptionToEditor,
  hostsValidationError,
  isHostSubscriptionConflict,
  normalizeHostAddress,
  normalizeHostDomain,
  normalizeHostPattern,
  parseHostGroupImport,
  parseHostsText,
  readHostGroups,
  readHostSubscriptionRules,
  readHostSubscriptions,
  serializeHostRules,
  validHostDomain,
  validHostIPv4,
  validHostIPv6,
  validHostRulePattern,
  validHostsUrl,
  type HostGroup,
  type HostSubscription,
} from "../../src/modules/hosts/hosts-data.ts";
import { HttpError } from "../../src/utils/http-error.ts";
import { ipAddressColumnWidth } from "../../src/utils/ip-address-column.ts";

Deno.test("hosts address columns use the longest address and bound invalid drafts", () => {
  const width = (addresses: string[]) => ipAddressColumnWidth(addresses, (address) => address);
  assert.equal(width([]), "calc(15 * 1.1ch + 1rem)");
  assert.equal(width(["192.0.2.1", "255.255.255.255"]), "calc(15 * 1.1ch + 1rem)");
  assert.equal(width(["ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"]), "calc(39 * 1.1ch + 1rem)");
  assert.equal(
    width(["192.0.2.1", "ffff:ffff:ffff:ffff:ffff:ffff:255.255.255.255"]),
    "calc(45 * 1.1ch + 1rem)",
  );
  assert.equal(width(["x".repeat(1024)]), "calc(45 * 1.1ch + 1rem)");
});

const group = (): HostGroup => ({
  id: "a0000001",
  name: "Telegram",
  color: "#42bdf9",
  enable: true,
  priority: 300,
  rules: [
    {
      id: "a1000001",
      address: "149.154.167.220",
      type: "domain",
      rule: "my.telegram.org",
      enable: true,
    },
  ],
});
const subscription = (): HostSubscription => ({
  id: "b0000001",
  name: "Hosts",
  url: "https://example.org/hosts",
  interval: 86400,
  lastUpdate: 0,
  enable: true,
  priority: 100,
  rules: [
    { id: "b1000001", rule: "discord.com", address: "162.159.138.232", enable: true },
    { id: "b1000002", rule: "discord.com", address: "162.159.137.232", enable: false },
  ],
});

Deno.test("hosts IPv4 requires an unambiguous literal without CIDR, ports or octal", () => {
  for (const address of ["0.0.0.0", "149.154.167.220", "255.255.255.255", " 192.168.1.10 "])
    assert(validHostIPv4(address));
  for (const address of [
    "1.2.3",
    "256.1.2.3",
    "01.2.3.4",
    "1.2.3.4/24",
    "1.2.3.4:53",
    "0x7f000001",
    "1.2.3.-1",
    "",
  ])
    assert(!validHostIPv4(address), address);
});

Deno.test("hosts IPv6 validates compression and supports embedded IPv4", () => {
  for (const address of ["::", "::1", "2001:db8::1", "fd12:3456:789a::10", "::ffff:192.0.2.1"])
    assert(validHostIPv6(address), address);
  for (const address of [
    "1:2:3",
    "1::2::3",
    "fe80::1%eth0",
    "[::1]",
    "::1/128",
    "::gg",
    "1:2:3:4:5:6:7:8:9",
    "",
  ])
    assert(!validHostIPv6(address), address);
  assert.equal(normalizeHostAddress("2001:0DB8:0000:0000:0000:0000:0000:0001"), "2001:db8::1");
});

Deno.test("a single rule address accepts either family without changing sibling rows", () => {
  const editor = hostGroupToEditor(group());
  editor.rules.push({ ...editor.rules[0], id: "a1000002", name: "192.0.2.1" });
  editor.rules[0].name = " 2001:0DB8::10 ";
  assert.deepEqual(
    buildHostGroups([editor])[0].rules.map((rule) => rule.address),
    ["2001:db8::10", "192.0.2.1"],
  );
  editor.rules[0].name = "192.168.1.10";
  assert.equal(hostGroupValidationError(editor), undefined);
  assert.equal(buildHostGroups([editor])[0].rules[0].address, "192.168.1.10");
});

Deno.test("incomplete or invalid rule addresses survive draft serialization unchanged", () => {
  for (const value of [
    "",
    "  ",
    "192.168.",
    "192.168.1.999",
    "2001:0DB8:",
    "::gg",
    "192.168.1.10, ",
    "192.168.1.10, 192.168.1.11",
    "::1, ::2",
    "192.168.1.10, ::1, ::2",
  ]) {
    const editor = hostGroupToEditor(group());
    editor.rules[0].name = value;
    const draft = hostGroupsSnapshot([editor]);
    assert(hostGroupValidationError(editor), value);
    assert.throws(() => buildHostGroups([editor]), HostsDataError);
    const restored = decodeHostsConfig({ groups: draft, subscriptions: [] });
    assert.equal(restored.groups[0].rules[0].address, value);
  }
});

Deno.test("manual Hosts decode requires per-rule addresses and intact collection shapes", () => {
  const valid = group();
  const { address: _address, ...missingAddress } = valid.rules[0];
  for (const invalid of [
    { ...valid, rules: [missingAddress] },
    { ...valid, ipv4: "192.0.2.1", rules: [missingAddress] },
    { ...valid, rules: [{ ...valid.rules[0], address: 123 }] },
    { ...valid, rules: null },
  ]) {
    const value = { groups: [invalid], subscriptions: [] };
    const before = structuredClone(value);
    assert.throws(() => decodeHostsConfig(value), HostsDataError);
    assert.deepEqual(value, before);
  }
});

Deno.test("hosts names are exact normalized ASCII names with DNS label limits", () => {
  assert.equal(normalizeHostDomain(" My.Telegram.ORG. "), "my.telegram.org");
  for (const name of [
    "nas.home.arpa",
    "localhost",
    "xn--e1afmkfd.xn--p1ai",
    `${"a".repeat(63)}.org`,
  ])
    assert(validHostDomain(name), name);
  for (const name of [
    "*.example.com",
    "example..com",
    "-bad.example",
    "bad-.example",
    "пример.рф",
    "K.example",
    "https://example.com",
    "example.com/path",
    `${"a".repeat(64)}.org`,
    `${"a".repeat(63)}.${"a".repeat(63)}.${"a".repeat(63)}.${"a".repeat(63)}`,
  ])
    assert(!validHostDomain(name), name);
});

Deno.test("manual hosts patterns use four DNS types and preserve PCRE syntax", () => {
  assert.equal(normalizeHostPattern(" Example.ORG. ", "namespace"), "example.org");
  assert.equal(normalizeHostPattern(" API?.EXAMPLE.* ", "wildcard"), "api?.example.*");
  assert.equal(normalizeHostPattern("*.Example.org.", "wildcard"), "*.example.org.");
  const expression = "(?i)\\AAPI\\D{1,3}#Example\\.\\z";
  assert.equal(normalizeHostPattern(` \t${expression}\r\n`, "regex"), expression);
  assert.equal(normalizeHostPattern("^Example.", "regex"), "^Example.");
  assert.equal(normalizeHostPattern("\u00a0Example\u00a0", "regex"), "\u00a0Example\u00a0");
  for (const type of ["domain", "namespace"]) {
    assert(validHostRulePattern(" Example.ORG. ", type));
    assert(!validHostRulePattern("example.org..", type));
  }
  assert(validHostRulePattern("*.Example.ORG", "wildcard"));
  assert(validHostRulePattern(expression, "regex"));
  assert(validHostRulePattern("a*+", "regex"));
  // PCRE compilation belongs to the backend, including rejection of bad syntax.
  assert(validHostRulePattern("[", "regex"));
  for (const pattern of [".example.org", "*.example.org", "bad-.example"])
    assert(!validHostRulePattern(pattern, "namespace"), pattern);
  for (const pattern of [".example.org", "*.example.org.", "**.org", "a..b", "@mtc:test", "K.*"])
    assert(!validHostRulePattern(pattern, "wildcard"), pattern);
  for (const type of ["subnet", "subnet6", "other"])
    assert(!validHostRulePattern("example.org", type));
  assert(!validHostRulePattern("abc\0def", "regex"));
});

Deno.test("manual hosts pattern limits count raw UTF-8 bytes before ASCII trimming", () => {
  const name = ["a".repeat(63), "b".repeat(63), "c".repeat(63), "d".repeat(61)].join(".");
  assert.equal(name.length, 253);
  for (const type of ["domain", "namespace"]) {
    assert(validHostRulePattern(` ${name}.`, type));
    assert(!validHostRulePattern(`  ${name}.`, type));
  }
  assert(validHostRulePattern("a".repeat(4096), "wildcard"));
  assert(!validHostRulePattern(` ${"a".repeat(4096)}`, "wildcard"));
  assert(validHostRulePattern("é".repeat(2048), "regex"));
  assert(!validHostRulePattern(`${"é".repeat(2048)} `, "regex"));
});

Deno.test(
  "hosts duplicate identities combine type, canonical pattern and canonical address",
  () => {
    const value = group();
    value.rules.push({ ...value.rules[0], id: "a1000002", type: "namespace" });
    value.rules.push({ ...value.rules[0], id: "a1000003", type: "regex", rule: "\\D" });
    value.rules.push({ ...value.rules[0], id: "a1000004", type: "regex", rule: "\\d" });
    assert.equal(hostGroupValidationError(value), undefined);
    assert.notEqual(hostRuleKey(value.rules[0]), hostRuleKey(value.rules[1]));
    assert.notEqual(hostRuleKey(value.rules[2]), hostRuleKey(value.rules[3]));
    const firstV6 = { ...value.rules[0], id: "a1000006", address: "2001:db8::1" };
    assert.notEqual(hostRuleKey(value.rules[0]), hostRuleKey(firstV6));
    assert.equal(hostRuleKey(firstV6), hostRuleKey({ ...firstV6, address: "2001:0db8:0000::1" }));
    value.rules.push({ ...value.rules[0], id: "a1000005", rule: " MY.TELEGRAM.ORG. " });
    assert.match(hostGroupValidationError(value)!, /Duplicate hosts rule/);
  },
);

Deno.test(
  "hosts text parser accepts comments aliases CRLF and deduplicates equivalent pairs",
  () => {
    const rows = parseHostsText(
      "\uFEFF# comment\r\n149.154.167.220\tMY.telegram.org. desktop.telegram.org # aliases\r\n2001:db8::1 nas.home.arpa\n2001:0db8:0:0::1 nas.home.arpa\n",
    );
    assert.deepEqual(
      rows.map(({ domain, address }) => ({ domain, address })),
      [
        { domain: "my.telegram.org", address: "149.154.167.220" },
        { domain: "desktop.telegram.org", address: "149.154.167.220" },
        { domain: "nas.home.arpa", address: "2001:db8::1" },
      ],
    );
    assert.throws(
      () => parseHostsText("# header\n1.2.3.4 good.example\n1.2.3.999 bad.example"),
      (error: unknown) => error instanceof HostsDataError && error.line === 3,
    );
  },
);

Deno.test("hosts import creates one row per address and domain, expanding aliases", () => {
  assert.deepEqual(
    parseHostGroupImport(
      "192.0.2.1 a.example b.example\n192.0.2.2 a.example\n2001:db8::1 a.example",
    ).rules,
    [
      { type: "domain", rule: "a.example", address: "192.0.2.1", enable: true },
      { type: "domain", rule: "b.example", address: "192.0.2.1", enable: true },
      { type: "domain", rule: "a.example", address: "192.0.2.2", enable: true },
      { type: "domain", rule: "a.example", address: "2001:db8::1", enable: true },
    ],
  );
  assert.throws(
    () => parseHostGroupImport("1.2.3.4 a.example\n1.2.3.999 b.example", "regex"),
    (error: unknown) => error instanceof HostsDataError && error.line === 2,
  );
});

Deno.test("the Discord hosts sample imports and copies all 24 distinct pairs", () => {
  const names = [
    "discord.com",
    "updates.discord.com",
    "media.discordapp.net",
    "images-ext-1.discordapp.net",
    "images-ext-2.discordapp.net",
    "cdn.discordapp.com",
  ];
  const addresses = ["162.159.138.232", "162.159.137.232", "162.159.128.233", "162.159.135.232"];
  const text = names.flatMap((name) => addresses.map((address) => `${address} ${name}`)).join("\n");
  const imported = parseHostGroupImport(text);
  assert.equal(imported.rules.length, 24);
  const value = {
    ...group(),
    rules: imported.rules.map((rule, index) => ({
      ...rule,
      id: (index + 1).toString(16).padStart(8, "0"),
    })),
  };
  assert.equal(hostGroupValidationError(value), undefined);
  assert.equal(serializeHostRules(hostGroupToEditor(value).rules), text);
  assert.equal(parseHostGroupImport(text + "\n" + text).rules.length, 24);
});

Deno.test("bare pattern imports remain typed drafts; actual hosts lines always stay Domain", () => {
  assert.deepEqual(parseHostGroupImport("Example.org.,EXAMPLE.org\nother.org", "namespace"), {
    rules: [
      { type: "namespace", rule: "example.org", address: "", enable: true },
      { type: "namespace", rule: "other.org", address: "", enable: true },
    ],
  });
  assert.deepEqual(parseHostGroupImport("*.EXAMPLE.org\n*.example.org", "wildcard").rules, [
    { type: "wildcard", rule: "*.example.org", address: "", enable: true },
  ]);
  const expressions = [
    "(?-i)^API\\D{1,3}#Example\\.$",
    "(?#comment)Foo\\S+",
    "^Example.",
    "#literal$",
  ];
  assert.deepEqual(
    parseHostGroupImport(expressions.join("\n"), "regex").rules,
    expressions.map((rule) => ({ rule, type: "regex", address: "", enable: true })),
  );
  assert.deepEqual(parseHostGroupImport("# hosts\n192.0.2.1 Example.org # hosts", "regex").rules, [
    { type: "domain", rule: "example.org", address: "192.0.2.1", enable: true },
  ]);
  assert.throws(
    () => parseHostGroupImport("good.org\n.bad.org", "namespace"),
    (error: unknown) => error instanceof HostsDataError && error.line === 2,
  );
  assert.throws(() => parseHostGroupImport("*.example.org.", "wildcard"), /valid hosts/);
});

Deno.test("copy comments preserve typed and disabled rules including regex delimiters", () => {
  const value = group();
  value.rules.push(
    { ...value.rules[0], id: "a1000002", type: "namespace", rule: "example.org" },
    { ...value.rules[0], id: "a1000003", type: "wildcard", rule: "*.example.org" },
    {
      ...value.rules[0],
      id: "a1000004",
      type: "regex",
      rule: "(?-i)^API\\D{1,3} #Comment\\.\n(?x) Next",
    },
    { ...value.rules[0], id: "a1000005", address: "::1", enable: false },
  );
  const text = serializeHostRules(hostGroupToEditor(value).rules);
  assert.equal(text.split("\n")[0], "149.154.167.220 my.telegram.org");
  assert(
    text
      .split("\n")
      .slice(1)
      .every((line) => line.startsWith("# mt-c: ")),
  );
  assert.deepEqual(
    parseHostGroupImport(text).rules,
    value.rules.map(({ id: _id, ...rule }) => rule),
  );
  assert.throws(
    () =>
      parseHostGroupImport(
        text +
          '\n# mt-c: {"type":"namespace","rule":"bad..name","address":"192.0.2.1","enable":true}',
      ),
    /Invalid hosts line/,
  );
  assert.throws(
    () =>
      parseHostGroupImport(
        '# mt-c: {"type":"regex","rule":"abc","address":"not-ip","enable":true}',
      ),
    /Invalid hosts line/,
  );
  const draft = hostGroupToEditor(value);
  draft.rules[0].name = "192.0.";
  assert.throws(() => serializeHostRules(draft.rules), /IPv4 or IPv6/);
});

Deno.test(
  "hosts payloads isolate routing fields, normalize values and leave drafts untouched",
  () => {
    const editor = hostGroupToEditor(group());
    editor.interface = "wg0";
    editor.profile = "routing-profile";
    editor.name = " Telegram ";
    editor.rules[0].name = " 149.154.167.220 ";
    editor.color = "#42BDF9";
    editor.rules[0].rule = " MY.Telegram.org. ";
    editor.rules.push({ id: "a1000002", name: " ", rule: " ", type: "domain", enable: true });
    const before = structuredClone(editor);
    const [payload] = buildHostGroups([editor]);
    assert.deepEqual(editor, before);
    assert.equal(payload.name, "Telegram");
    assert.equal(payload.color, "#42bdf9");
    assert.equal(payload.rules[0].rule, "my.telegram.org");
    assert.equal(payload.rules.length, 1);
    assert(!("interface" in payload));
    assert(!("profile" in payload));
    editor.rules[0].type = "namespace";
    assert.equal(buildHostGroups([editor])[0].rules[0].type, "namespace");
    editor.rules[0].type = "subnet";
    assert.throws(() => buildHostGroups([editor]), /Unsupported hosts rule type/);
  },
);

Deno.test(
  "typed hosts drafts and payloads round-trip without lowering regex or downgrading types",
  () => {
    const value = group();
    value.rules = [
      { ...value.rules[0], type: "namespace", rule: " Example.ORG. " },
      {
        id: "a1000002",
        address: "149.154.167.220",
        type: "wildcard",
        rule: " *.EXAMPLE.ORG ",
        enable: true,
      },
      {
        id: "a1000003",
        address: "149.154.167.220",
        type: "regex",
        rule: " (?i)\\AAPI\\D{1,3}\\. ",
        enable: false,
      },
    ];
    const editor = hostGroupToEditor(value);
    assert.deepEqual(hostGroupsSnapshot([editor]), [value]);
    assert.deepEqual(decodeHostsConfig({ groups: [value], subscriptions: [] }).groups, [value]);
    const expected = [
      { ...value.rules[0], rule: "example.org" },
      { ...value.rules[1], rule: "*.example.org" },
      { ...value.rules[2], rule: "(?i)\\AAPI\\D{1,3}\\." },
    ];
    const payload = buildHostGroups([editor]);
    assert.deepEqual(payload[0].rules, expected);
    assert.deepEqual(readHostGroups(payload)[0].rules, expected);
    assert.deepEqual(hostGroupsSnapshot([editor])[0].rules, value.rules);

    const withoutType = group();
    const { type: _type, ...untypedRule } = withoutType.rules[0];
    assert.equal(
      decodeHostsConfig({ groups: [{ ...withoutType, rules: [untypedRule] }], subscriptions: [] })
        .groups[0].rules[0].type,
      "domain",
    );
    assert.throws(() =>
      decodeHostsConfig({
        groups: [{ ...withoutType, rules: [{ ...untypedRule, type: "subnet" }] }],
        subscriptions: [],
      }),
    );
  },
);

Deno.test("hosts subscriptions retain several IPv4 addresses and disabled rows", () => {
  const editor = hostSubscriptionToEditor(subscription());
  editor.interface = "wg0";
  editor.profile = "profile";
  const [payload] = buildHostSubscriptions([editor]);
  assert.deepEqual(payload.rules, subscription().rules);
  assert(!("interface" in payload));
  assert(!("profile" in payload));
  assert(payload.rules.every((rule) => !("type" in rule)));
});

Deno.test(
  "hosts download interfaces survive API drafts, validation, save and explicit clearing",
  () => {
    const source = { ...subscription(), fetchInterface: "wg0" };
    const [decoded] = readHostSubscriptions([source]);
    const editor = hostSubscriptionToEditor(decoded);
    assert.equal(editor.fetchInterface, "wg0");
    assert.equal(hostSubscriptionsSnapshot([editor])[0].fetchInterface, "wg0");
    assert.equal(buildHostSubscriptions([editor])[0].fetchInterface, "wg0");
    editor.fetchInterface = "";
    assert.equal(buildHostSubscriptions([editor])[0].fetchInterface, "");
    assert.equal(source.fetchInterface, "wg0");
    const system = hostSubscriptionToEditor(subscription());
    assert.equal(system.fetchInterface, "");
    assert.equal(buildHostSubscriptions([system])[0].fetchInterface, "");

    for (const fetchInterface of [
      "blackhole",
      "profile/test",
      "eth 0",
      "a".repeat(16),
      ".",
      "..",
    ]) {
      editor.fetchInterface = fetchInterface;
      const draft = hostSubscriptionsSnapshot([editor]);
      assert.equal(
        decodeHostsConfig({ groups: [], subscriptions: draft }).subscriptions[0].fetchInterface,
        fetchInterface,
      );
      assert.throws(() => buildHostSubscriptions([editor]), /download interface/);
      assert.throws(() => readHostSubscriptions([{ ...source, fetchInterface }]), /response/);
    }
  },
);

Deno.test("hosts one-off sync permits only unsaved download interface changes", () => {
  const saved = subscription();
  const draft = hostSubscriptionToEditor(saved);
  assert(!hostSubscriptionNeedsSaveForSync(saved, draft));
  draft.fetchInterface = "wg0";
  assert(!hostSubscriptionNeedsSaveForSync(saved, draft));
  assert(
    !hostSubscriptionNeedsSaveForSync(
      { ...saved, fetchInterface: "wg0" },
      hostSubscriptionToEditor(saved),
    ),
  );
  assert(hostSubscriptionNeedsSaveForSync(undefined, draft));
  for (const change of [
    { name: "Edited" },
    { url: "https://example.org/new-hosts" },
    { interval: 0 },
    { enable: false },
    { priority: 200 },
    { rules: draft.rules.map((rule) => ({ ...rule, enable: !rule.enable })) },
    { rules: [...draft.rules].reverse() },
    { overrides: [] },
  ]) {
    assert(
      hostSubscriptionNeedsSaveForSync(saved, { ...draft, ...change }),
      JSON.stringify(change),
    );
  }
  assert.equal(saved.fetchInterface, undefined);
  assert.equal(draft.fetchInterface, "wg0");
});

Deno.test(
  "hosts subscription overrides preserve absent rows and absent versus empty arrays",
  () => {
    const source = subscription();
    source.overrides = [{ rule: " Missing.Example. ", address: "2001:0DB8::1", enable: false }];
    const decoded = decodeHostsConfig({ groups: [], subscriptions: [source] });
    const editor = hostSubscriptionToEditor(decoded.subscriptions[0]);
    assert.deepEqual(hostSubscriptionsSnapshot([editor])[0].overrides, source.overrides);
    const [payload] = buildHostSubscriptions([editor]);
    assert.deepEqual(payload.overrides, [
      { rule: "missing.example", address: "2001:db8::1", enable: false },
    ]);
    assert.deepEqual(source.overrides, [
      { rule: " Missing.Example. ", address: "2001:0DB8::1", enable: false },
    ]);
    editor.overrides![0].enable = true;
    assert.equal(decoded.subscriptions[0].overrides![0].enable, false);

    const missing = hostSubscriptionToEditor(subscription());
    assert(!("overrides" in hostSubscriptionsSnapshot([missing])[0]));
    assert(!("overrides" in buildHostSubscriptions([missing])[0]));
    missing.overrides = [];
    assert.deepEqual(buildHostSubscriptions([missing])[0].overrides, []);

    source.overrides[0].address = "invalid";
    assert.throws(() => buildHostSubscriptions([hostSubscriptionToEditor(source)]), /IPv4 or IPv6/);
  },
);

Deno.test("portable hosts decoding permits drafts, save validation rejects incomplete data", () => {
  const draft = group();
  draft.name = "";
  draft.rules[0].address = "";
  draft.rules[0].rule = "";
  const decoded = decodeHostsConfig({ groups: [draft], subscriptions: [] });
  assert.deepEqual(decoded.groups[0], draft);
  assert(hostsValidationError(decoded));
  assert.throws(() => readHostGroups([draft]), /response/);
  assert.deepEqual(hostGroupsSnapshot([hostGroupToEditor(draft)])[0], draft);
});

Deno.test("hosts identities are never repaired or reused within a tracker", () => {
  const first = group();
  const duplicate = { ...group(), id: "a0000002" };
  assert.throws(
    () => decodeHostsConfig({ groups: [first, duplicate], subscriptions: [] }),
    /identifiers/,
  );
  assert.throws(
    () => decodeHostsConfig({ groups: [{ ...first, id: "bad" }], subscriptions: [] }),
    /data/,
  );
  assert.throws(
    () =>
      readHostSubscriptionRules([
        { id: "b1000001", rule: "example.com", address: "no-ip", enable: true },
      ]),
    /response/,
  );
});

Deno.test("only a validated explicit persistence failure can advance hosts state", () => {
  const body = { code: "PERSISTENCE_FAILED", applied: true, groups: [group()] };
  assert.deepEqual(appliedHostsConfig(new HttpError(500, JSON.stringify(body)))?.groups, [group()]);
  for (const error of [
    new Error("network"),
    new HttpError(409, JSON.stringify(body)),
    new HttpError(500, JSON.stringify({ ...body, applied: false })),
    new HttpError(500, JSON.stringify({ ...body, groups: [{}] })),
  ])
    assert.equal(appliedHostsConfig(error), undefined);
});

Deno.test("only a typed stale-subscription response prompts a hosts reload", () => {
  assert(
    isHostSubscriptionConflict(
      new HttpError(409, JSON.stringify({ code: "SUBSCRIPTION_CHANGED" })),
    ),
  );
  assert(
    !isHostSubscriptionConflict(
      new HttpError(409, JSON.stringify({ error: "NFQUEUE is passive" })),
    ),
  );
  assert(
    !isHostSubscriptionConflict(new HttpError(409, JSON.stringify({ error: "Duplicate ID" }))),
  );
  assert(
    !isHostSubscriptionConflict(
      new HttpError(500, JSON.stringify({ code: "SUBSCRIPTION_CHANGED" })),
    ),
  );
});

Deno.test(
  "hosts validation enforces IP families, priority, UTF-8 names and subscription URLs",
  () => {
    const invalid = group();
    invalid.rules[0].address = "";
    assert(hostGroupValidationError(invalid));
    invalid.rules[0].address = "::gg";
    assert(hostGroupValidationError(invalid));
    assert(hostGroupValidationError({ ...group(), name: "я".repeat(128) }));
    assert(hostGroupValidationError({ ...group(), priority: 1000 }));
    assert(validHostsUrl("https://example.org/hosts"));
    for (const url of [
      "file:///etc/hosts",
      "ftp://example.org/hosts",
      "not-a-url",
      `https://example.org/${"x".repeat(4096)}`,
    ])
      assert(!validHostsUrl(url));
    assert(
      hostsValidationError({ groups: [], subscriptions: [{ ...subscription(), interval: -1 }] }),
    );
    assert.equal(
      hostsValidationError({ groups: [], subscriptions: [{ ...subscription(), interval: 0 }] }),
      undefined,
    );
    assert(
      hostsValidationError({
        groups: [],
        subscriptions: [{ ...subscription(), interval: 0x100000000 }],
      }),
    );
    for (const lastUpdate of [-1, 1.5, NaN, 0x100000000])
      assert(
        hostsValidationError({ groups: [], subscriptions: [{ ...subscription(), lastUpdate }] }),
      );
  },
);
