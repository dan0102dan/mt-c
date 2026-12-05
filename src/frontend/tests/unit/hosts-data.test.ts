import assert from "node:assert/strict";

import {
  appliedHostsConfig,
  buildHostGroups,
  buildHostSubscriptions,
  decodeHostsConfig,
  hostAddressesFromInput,
  hostAddressInputValue,
  hostGroupsSnapshot,
  hostGroupToEditor,
  hostGroupValidationError,
  hostRuleKey,
  HostsDataError,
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
  validHostDomain,
  validHostIPv4,
  validHostIPv6,
  validHostRulePattern,
  validHostsUrl,
  type HostGroup,
  type HostSubscription,
} from "../../src/modules/hosts/hosts-data.ts";
import { HttpError } from "../../src/utils/http-error.ts";

const group = (): HostGroup => ({
  id: "a0000001",
  name: "Telegram",
  color: "#42bdf9",
  enable: true,
  priority: 300,
  ipv4: "149.154.167.220",
  ipv6: "",
  rules: [{ id: "a1000001", name: "", type: "domain", rule: "my.telegram.org", enable: true }],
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

Deno.test("a single hosts address selects its family and replaces the previous family", () => {
  const editor = hostGroupToEditor(group());
  Object.assign(editor, hostAddressesFromInput(" 2001:0DB8::10 "));
  assert.equal(editor.ipv4, "");
  assert.equal(editor.ipv6, " 2001:0DB8::10 ");
  assert.equal(hostAddressInputValue(editor), " 2001:0DB8::10 ");
  assert.deepEqual(
    buildHostGroups([editor]).map(({ ipv4, ipv6 }) => ({ ipv4, ipv6 })),
    [{ ipv4: "", ipv6: "2001:db8::10" }],
  );
  Object.assign(editor, hostAddressesFromInput("192.168.1.10"));
  assert.equal(editor.ipv4, "192.168.1.10");
  assert.equal(editor.ipv6, "");
  assert.equal(hostGroupValidationError(editor), undefined);
});

Deno.test(
  "incomplete or invalid hosts address input survives draft serialization unchanged",
  () => {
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
      Object.assign(editor, hostAddressesFromInput(value));
      const draft = hostGroupsSnapshot([editor]);
      assert.notDeepEqual(draft, [group()]);
      assert(hostGroupValidationError(editor), value);
      assert.throws(() => buildHostGroups([editor]), HostsDataError);
      const restored = decodeHostsConfig({ groups: draft, subscriptions: [] });
      assert.equal(hostAddressInputValue(restored.groups[0]), value);
    }
  },
);

Deno.test("existing dual-stack hosts groups round-trip through one comma-separated field", () => {
  const addresses = { ipv4: "192.168.1.10", ipv6: "fd12:3456:789a::10" };
  assert.equal(hostAddressInputValue(addresses), "192.168.1.10, fd12:3456:789a::10");
  assert.deepEqual(hostAddressesFromInput(hostAddressInputValue(addresses)), addresses);
  assert.deepEqual(hostAddressesFromInput("fd12:3456:789a::10,192.168.1.10"), addresses);
  const editor = hostGroupToEditor({ ...group(), ...addresses });
  Object.assign(editor, hostAddressesFromInput(hostAddressInputValue(editor)));
  assert.equal(hostGroupValidationError(editor), undefined);
  assert.deepEqual(
    buildHostGroups([editor]).map(({ ipv4, ipv6 }) => ({ ipv4, ipv6 })),
    [addresses],
  );
  Object.assign(editor, hostAddressesFromInput("::ffff:192.0.2.1"));
  assert.equal(editor.ipv4, "");
  assert.equal(editor.ipv6, "::ffff:192.0.2.1");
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

Deno.test("hosts duplicate identities combine type and canonical pattern", () => {
  const value = group();
  value.rules.push({ ...value.rules[0], id: "a1000002", type: "namespace" });
  value.rules.push({ ...value.rules[0], id: "a1000003", type: "regex", rule: "\\D" });
  value.rules.push({ ...value.rules[0], id: "a1000004", type: "regex", rule: "\\d" });
  assert.equal(hostGroupValidationError(value), undefined);
  assert.notEqual(hostRuleKey(value.rules[0]), hostRuleKey(value.rules[1]));
  assert.notEqual(hostRuleKey(value.rules[2]), hostRuleKey(value.rules[3]));
  value.rules.push({ ...value.rules[0], id: "a1000005", rule: " MY.TELEGRAM.ORG. " });
  assert.match(hostGroupValidationError(value)!, /Duplicate hosts rule/);
});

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

Deno.test("group hosts import preserves each domain's address families", () => {
  assert.deepEqual(
    parseHostGroupImport("MY.telegram.org.\nmy.telegram.org\ndesktop.telegram.org", {
      ipv4: "149.154.167.220",
      ipv6: "",
    }),
    {
      ipv4: "149.154.167.220",
      ipv6: "",
      rules: [
        { type: "domain", rule: "my.telegram.org" },
        { type: "domain", rule: "desktop.telegram.org" },
      ],
    },
  );
  assert.deepEqual(
    parseHostGroupImport("192.168.1.10 nas.home.arpa\nfd12:3456:789a::10 nas.home.arpa", {
      ipv4: "",
      ipv6: "",
    }),
    {
      ipv4: "192.168.1.10",
      ipv6: "fd12:3456:789a::10",
      rules: [{ type: "domain", rule: "nas.home.arpa" }],
    },
  );
  assert.throws(
    () => parseHostGroupImport("1.2.3.4 a.example\n2001:db8::1 b.example", { ipv4: "", ipv6: "" }),
    /separate groups/,
  );
  assert.throws(
    () => parseHostGroupImport("1.2.3.4 a.example\n1.2.3.5 a.example", { ipv4: "", ipv6: "" }),
    /subscription/,
  );
  assert.throws(
    () => parseHostGroupImport("1.2.3.4 a.example", { ipv4: "1.2.3.5", ipv6: "" }),
    /do not match/,
  );
});

Deno.test(
  "manual pattern imports keep the selected type and regex commas, hashes and escapes",
  () => {
    const current = { ipv4: "192.0.2.1", ipv6: "" };
    assert.deepEqual(
      parseHostGroupImport("Example.org.,EXAMPLE.org\nother.org", current, "namespace"),
      {
        ...current,
        rules: [
          { type: "namespace", rule: "example.org" },
          { type: "namespace", rule: "other.org" },
        ],
      },
    );
    assert.deepEqual(
      parseHostGroupImport("*.EXAMPLE.org\n*.example.org", current, "wildcard").rules,
      [{ type: "wildcard", rule: "*.example.org" }],
    );
    const expressions = ["(?-i)^API\\D{1,3}#Example\\.$", "(?#comment)Foo\\S+", "^Example."];
    assert.deepEqual(parseHostGroupImport(expressions.join("\n"), current, "regex"), {
      ...current,
      rules: expressions.map((rule) => ({ rule, type: "regex" })),
    });
    assert.deepEqual(parseHostGroupImport("192.0.2.1 Example.org # hosts", current, "regex"), {
      ...current,
      rules: [{ type: "domain", rule: "example.org" }],
    });
    assert.throws(
      () => parseHostGroupImport("good.org\n.bad.org", current, "namespace"),
      (error: unknown) => error instanceof HostsDataError && error.line === 2,
    );
    assert.throws(() => parseHostGroupImport("*.example.org.", current, "wildcard"), /valid hosts/);
  },
);

Deno.test(
  "hosts payloads isolate routing fields, normalize values and leave drafts untouched",
  () => {
    const editor = hostGroupToEditor(group());
    editor.interface = "wg0";
    editor.profile = "routing-profile";
    editor.name = " Telegram ";
    editor.ipv4 = " 149.154.167.220 ";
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
      { id: "a1000002", name: "", type: "wildcard", rule: " *.EXAMPLE.ORG ", enable: true },
      { id: "a1000003", name: "", type: "regex", rule: " (?i)\\AAPI\\D{1,3}\\. ", enable: false },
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
    assert.deepEqual(editor.rules, value.rules);

    const legacy = group();
    const { type: _type, ...oldRule } = legacy.rules[0];
    assert.equal(
      decodeHostsConfig({ groups: [{ ...legacy, rules: [oldRule] }], subscriptions: [] }).groups[0]
        .rules[0].type,
      "domain",
    );
    assert.throws(() =>
      decodeHostsConfig({
        groups: [{ ...legacy, rules: [{ ...oldRule, type: "subnet" }] }],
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
  draft.ipv4 = "";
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
    assert(hostGroupValidationError({ ...group(), ipv4: "", ipv6: "" }));
    assert(hostGroupValidationError({ ...group(), ipv4: "::1" }));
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
