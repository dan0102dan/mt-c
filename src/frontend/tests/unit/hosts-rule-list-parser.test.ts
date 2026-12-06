import assert from "node:assert/strict";
import { test } from "bun:test";

import {
  buildImportedRules,
  RULE_LIST_TEXT_LIMIT,
  RuleListParserSession,
  ruleListPreview,
  type RuleListType,
} from "../../src/modules/groups/rule-list-parser";
import {
  hostGroupToEditor,
  HostsDataError,
  parseHostGroupImport,
  serializeHostRules,
  type HostRuleListType,
} from "../../src/modules/hosts/hosts-data";
import { parseHostRuleList } from "../../src/modules/hosts/hosts-rule-list-parser";

function imported(text: string, type: HostRuleListType = "auto") {
  const parsed = parseHostRuleList(text, type);
  assert.equal(parsed.error, undefined);
  let id = 0;
  const rules = buildImportedRules(parsed, () => (++id).toString(16).padStart(8, "0"));
  const value = rules.map(({ type, rule, name, enable }) => ({
    type,
    rule,
    address: name,
    enable,
  }));
  assert.deepEqual(value, parseHostGroupImport(text, type).rules);
  return { parsed, rules: value };
}

test("Hosts Auto recognizes exact names, wildcards and PCRE without losing addresses", () => {
  const expression = "(?-i)^API\\D{1,3}#Example\\.$";
  const { parsed, rules } = imported(
    [
      "\uFEFF# hosts aliases",
      "192.0.2.1 Example.ORG. alias.example.org # comment [not a regex]",
      "2001:0DB8::1 example.org",
      "192.0.2.2 *.EXAMPLE.org",
      "192.0.2.3 api?.example.org",
      `2001:db8::2 ${expression}`,
      "bare.example.org",
      "",
    ].join("\r\n"),
  );
  assert.deepEqual(rules, [
    { type: "domain", rule: "example.org", address: "192.0.2.1", enable: true },
    { type: "domain", rule: "alias.example.org", address: "192.0.2.1", enable: true },
    { type: "domain", rule: "example.org", address: "2001:db8::1", enable: true },
    { type: "wildcard", rule: "*.example.org", address: "192.0.2.2", enable: true },
    { type: "wildcard", rule: "api?.example.org", address: "192.0.2.3", enable: true },
    { type: "regex", rule: expression, address: "2001:db8::2", enable: true },
    { type: "domain", rule: "bare.example.org", address: "", enable: true },
  ]);
  assert.deepEqual(parsed.stats, { domain: 4, wildcard: 2, regex: 1 });
  assert.equal(parsed.lines[0].type, null);
  assert.equal(parsed.lines.at(-1)?.type, null);
});

test("an explicit Namespace selection changes every pasted IP/domain alias", () => {
  const text = [
    "162.159.138.232 discordapp.com cdn.discordapp.com",
    "162.159.137.232 discordapp.com",
    "162.159.128.233 discordapp.com",
    "162.159.135.232 discordapp.com",
  ].join("\n");
  for (const type of ["namespace", "domain", "wildcard"] as const) {
    const { parsed, rules } = imported(text, type);
    assert.equal(rules.length, 5);
    assert(rules.every((rule) => rule.type === type));
    assert.equal(parsed.stats[type], 5);
    assert.deepEqual(
      rules.filter((rule) => rule.rule === "discordapp.com").map((rule) => rule.address),
      ["162.159.138.232", "162.159.137.232", "162.159.128.233", "162.159.135.232"],
    );
  }
});

test("explicit and inferred regex keep PCRE commas, hashes, spaces and case", () => {
  const expressions = [
    "(?i)\\AAPI\\D{1,3}#Example\\.\\z",
    "(?x)^Foo\\S+ #comment with spaces",
    "a*+",
  ];
  for (const type of ["auto", "regex"] as const) {
    const { rules } = imported(
      expressions.map((expression) => `2001:db8::1 ${expression}`).join("\n"),
      type,
    );
    assert.deepEqual(
      rules.map((rule) => rule.rule),
      expressions,
    );
    assert(rules.every((rule) => rule.type === "regex" && rule.address === "2001:db8::1"));
  }
  const literal = "a literal, with # delimiters";
  assert.equal(imported(`192.0.2.1 ${literal}`, "regex").rules[0].rule, literal);
  assert.equal(imported("#literal$", "regex").rules[0].rule, "#literal$");
  // JavaScript syntax validation cannot replace the backend's PCRE compiler.
  assert.equal(imported("192.0.2.1 [", "regex").rules[0].rule, "[");
});

test("typed copy metadata overrides detection and preserves disabled rows losslessly", () => {
  const group = {
    id: "a0000001",
    name: "Copied",
    color: "#ffffff",
    enable: true,
    priority: 300,
    rules: [
      { id: "a0000002", address: "192.0.2.1", rule: "example.org", type: "domain", enable: true },
      {
        id: "a0000003",
        address: "2001:db8::1",
        rule: "example.org",
        type: "namespace",
        enable: false,
      },
      {
        id: "a0000004",
        address: "192.0.2.3",
        rule: "(?-i)API\\D{1,3} #Comment\n(?x) Next",
        type: "regex",
        enable: false,
      },
    ],
  } as const;
  const text = serializeHostRules(hostGroupToEditor({ ...group, rules: [...group.rules] }).rules);
  const { rules } = imported(text);
  assert.deepEqual(
    rules,
    group.rules.map(({ id: _id, ...rule }) => rule),
  );
  const forced = imported(text, "wildcard").rules;
  assert.equal(forced[0].type, "wildcard");
  assert.deepEqual(forced.slice(1), rules.slice(1));
});

test("deduplication uses type, normalized pattern and canonical IP while drafts stay editable", () => {
  const { parsed, rules } = imported(
    [
      "2001:db8::1 EXAMPLE.org.",
      "2001:0DB8:0000::1 example.org",
      "192.0.2.1 example.org",
      "example.org,example.org.,other.org",
    ].join("\n"),
  );
  assert.deepEqual(parsed.stats, { domain: 6 });
  assert.deepEqual(
    rules.map(({ rule, address }) => ({ rule, address })),
    [
      { rule: "example.org", address: "2001:db8::1" },
      { rule: "example.org", address: "192.0.2.1" },
      { rule: "example.org", address: "" },
      { rule: "other.org", address: "" },
    ],
  );
});

test("invalid Hosts lines stay in the preview and block the entire worker Apply", () => {
  const text = [
    "# comment",
    "192.0.2.1 good.example",
    "192.0.2.999 broken.example",
    "192.0.2.2 another.example",
    "192.0.2.3 bad..name",
  ].join("\n");
  const parsed = parseHostRuleList(text, "auto");
  assert.deepEqual(parsed.error, { message: "Invalid hosts line", line: 3 });
  assert.equal(parsed.lines[2].text, "192.0.2.999 broken.example");
  assert.equal(parsed.lines[2].type, "INVALID");
  assert.equal(parsed.lines[2].isValid, false);
  assert.deepEqual(parsed.stats, { domain: 2, INVALID: 2 });
  assert.deepEqual(ruleListPreview(parsed).error, parsed.error);
  assert.throws(
    () => parseHostGroupImport(text),
    (error: unknown) => error instanceof HostsDataError && error.line === 3,
  );
  let allocated = 0;
  const session = new RuleListParserSession(() => String(++allocated), parseHostRuleList);
  const preview = session.handle({ id: 1, type: "parse", version: 1, text, ruleType: "auto" });
  assert.equal(preview.type, "preview");
  const apply = session.handle({ id: 2, type: "apply", version: 1 });
  assert.equal(apply.type, "error");
  assert.equal(allocated, 0);
});

test("malformed addresses and unmarked DNS typos do not become Auto regex rules", () => {
  for (const text of [
    "192.0.2.999 bad.example",
    "192.0.2.1/24 bad.example",
    "[2001:db8::1] bad.example",
    "fe80::1%eth0 bad.example",
    "2001::db8::1 bad.example",
    "192.0.2.1",
    "192.0.2.1 # missing hostname",
    "192.0.2.1 bad..name",
    "192.0.2.1 -bad.example",
    "192.0.2.1 https://example.org",
    "bad..name",
    "*.example.org.",
    "\u0000",
    '# mt-c: {"type":"namespace","rule":"example.org","address":"bad","enable":true}',
  ]) {
    const parsed = parseHostRuleList(text, "auto");
    assert(parsed.error, text);
    assert.equal(parsed.stats.INVALID, 1, text);
    assert.equal(parsed.entries.length, 0, text);
  }
  for (const type of ["subnet", "subnet6"] satisfies RuleListType[])
    assert.equal(
      parseHostRuleList("example.org", type).error?.message,
      "Unsupported hosts rule type",
    );
});

test("Hosts preview remains bounded while later rules and errors are still parsed", () => {
  const count = 10000;
  const text = Array.from(
    { length: count },
    (_, index) => `192.0.2.1 item${index}.example.org`,
  ).join("\n");
  const parsed = parseHostRuleList(text, "auto");
  assert.equal(parsed.error, undefined);
  assert.equal(parsed.lines.length, 500);
  assert(parsed.lines.reduce((size, line) => size + line.text.length, 0) <= RULE_LIST_TEXT_LIMIT);
  assert.equal(parsed.totalLines, count);
  assert.equal(parsed.entries.length, count);
  assert.equal(parsed.entries.at(-1)?.rule, "item9999.example.org");
  const bad = parseHostRuleList(`${text}\n192.0.2.999 broken.example`, "auto");
  assert.deepEqual(bad.error, { message: "Invalid hosts line", line: count + 1 });
  assert.equal(bad.stats.INVALID, 1);
  assert.equal(bad.lines.length, 500);
  const long = parseHostRuleList("x".repeat(RULE_LIST_TEXT_LIMIT * 2), "auto");
  assert.equal(long.lines[0].text.length, RULE_LIST_TEXT_LIMIT);
  assert(long.lines[0].text.endsWith("…"));
  assert.equal(long.error?.line, 1);
});

test("Hosts errors retain source locations at both sides of the preview row limit", () => {
  for (const validLines of [499, 500]) {
    const text = [
      ...Array.from({ length: validLines }, (_, index) => `192.0.2.1 item${index}.example.org`),
      "192.0.2.999 broken.example",
    ].join("\n");
    const session = new RuleListParserSession(undefined, parseHostRuleList);
    const response = session.handle({ id: 1, type: "parse", version: 1, text, ruleType: "auto" });
    assert.equal(response.type, "preview");
    if (response.type !== "preview") throw new Error("Expected preview");
    assert.equal(response.preview.lines.length, 500);
    assert.deepEqual(response.preview.error, {
      message: "Invalid hosts line",
      line: validLines + 1,
    });
    assert.equal(response.preview.stats.INVALID, 1);
    assert.equal(
      response.preview.lines.some((line) => line.type === "INVALID"),
      validLines === 499,
    );
    assert.equal(session.handle({ id: 2, type: "apply", version: 1 }).type, "error");
  }
});

test("Hosts errors retain source locations when preview text is omitted or truncated", () => {
  const invalid = "192.0.2.999 broken.example";
  for (const remaining of [0, invalid.length - 1, invalid.length]) {
    const comment = `#${"x".repeat(RULE_LIST_TEXT_LIMIT - remaining - 1)}`;
    const parsed = parseHostRuleList(`${comment}\n${invalid}`, "auto");
    assert.deepEqual(parsed.error, {
      message: "Invalid hosts line",
      line: 2,
    });
    assert.equal(
      parsed.lines.reduce((length, line) => length + line.text.length, 0),
      RULE_LIST_TEXT_LIMIT,
    );
    assert.equal(parsed.stats.INVALID, 1);
    assert.equal(parsed.totalLines, 2);
    assert.equal(parsed.lines.length, remaining ? 2 : 1);
    if (remaining) assert.equal(parsed.lines.at(-1)?.type, "INVALID");
  }
});

test("Hosts error source lines are independent of expanded aliases and later errors", () => {
  const aliases = Array.from({ length: 500 }, (_, index) => `alias${index}.example.org`);
  const invalid = "192.0.2.999 broken.example";
  const omitted = parseHostRuleList(`192.0.2.1 ${aliases.join(" ")}\n${invalid}`, "auto");
  assert.equal(omitted.lines.length, 500);
  assert.deepEqual(omitted.error, { message: "Invalid hosts line", line: 2 });
  assert.equal(
    omitted.lines.some((line) => line.type === "INVALID"),
    false,
  );

  const visible = parseHostRuleList(
    `${invalid}\n192.0.2.1 ${aliases.join(" ")}\n${invalid}`,
    "auto",
  );
  assert.equal(visible.lines.length, 500);
  assert.deepEqual(visible.error, { message: "Invalid hosts line", line: 1 });
  assert.equal(visible.stats.INVALID, 2);
});

test("empty or comments-only imports have no applicable rules", () => {
  for (const text of ["", " \n\t", "# heading\n# another comment"]) {
    const parsed = parseHostRuleList(text, "auto");
    assert.equal(parsed.error?.message, "Enter at least one rule");
    assert.equal(parsed.entries.length, 0);
    assert.deepEqual(parsed.stats, {});
    assert.throws(() => parseHostGroupImport(text), /Enter at least one rule/);
  }
});
