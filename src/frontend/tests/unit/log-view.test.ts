import { test } from "bun:test";

import {
  formatLogs,
  logExportParts,
  logLevel,
  logText,
  logTokens,
  matchesLog,
  visibleLogFields,
  type LogEntry,
} from "../../src/modules/logs/log-view.ts";

function equal(actual: unknown, expected: unknown) {
  if (JSON.stringify(actual) !== JSON.stringify(expected)) {
    throw new Error(`Expected ${JSON.stringify(expected)}, received ${JSON.stringify(actual)}`);
  }
}

function display(value: string, keys = true): string {
  return logTokens(value, keys)
    .map((token) => token.text)
    .join("");
}

const row: LogEntry = {
  id: "boot-a:1",
  level: "info",
  message: "DNS ready",
  fields: { time: "2026-11-11T00:00:00Z", client: "192.168.1.2", domain: "Example.org" },
};

test("log levels retain upstream order and labels", () => {
  equal(logLevel("trace"), [-1, "TRC"]);
  equal(logLevel("info"), [1, "INF"]);
  equal(logLevel("panic"), [5, "PNC"]);
});
test("unknown and prototype-named levels cannot crash the viewer", () => {
  for (const level of ["nolevel", "unexpected", "__proto__", "constructor", "toString"]) {
    equal(logLevel(level), [6, "???"]);
    equal(matchesLog({ ...row, level }, ""), true);
  }
});
test("all received severities remain visible without a second minimum", () => {
  for (const level of ["trace", "debug", "info", "warn", "error", "fatal", "panic", "nolevel"]) {
    equal(matchesLog({ ...row, level }, ""), true);
    equal(matchesLog({ ...row, level }, "ready"), true);
    equal(matchesLog({ ...row, level }, "missing"), false);
  }
});
test("search covers message, field names and values without case sensitivity", () => {
  for (const filter of [" READY ", "CLIENT=192.168", "example.ORG"]) {
    equal(matchesLog(row, filter), true);
  }
  equal(matchesLog(row, "missing"), false);
});
test("exports available rows without a server or DOM", () => {
  equal(
    formatLogs([row]),
    '2026-11-11T00:00:00Z INF DNS ready client="192.168.1.2" domain="Example.org"',
  );
  equal(formatLogs([]), "");
});
test("embedded line breaks and control characters cannot forge exported rows", () => {
  const text = formatLogs([
    {
      ...row,
      message: "first\nsecond\r\t\u001b",
      fields: { time: "now", value: "a\nb" },
    },
  ]);
  equal(text.split("\n").length, 1);
  equal(text, 'now INF first\\nsecond\\r\\t\\u001b value="a\\nb"');
  equal(logText("а\u2028б\u2029в"), "а\\u2028б\\u2029в");
});
test("export does not mutate retained data", () => {
  const before = JSON.stringify(row);
  formatLogs([row]);
  equal(JSON.stringify(row), before);
});
test("routing fields retain their text and address colors while omitting an empty profile", () => {
  const message =
    "routing addresses applied: kind=A addresses=142.251.150.119,142.251.153.119 domain=www.google.com group=OpenAI, Gemini etc interface=tun-us profile= ttl=3692 attempts=1";
  const tokens = logTokens(message);
  equal(tokens.map((token) => token.text).join(""), message.replace(" profile=", ""));
  equal(
    tokens.filter((token) => token.kind === "key").map((token) => token.text),
    ["kind=", "addresses=", "domain=", "group=", "interface=", "ttl=", "attempts="],
  );
  equal(
    tokens.filter((token) => token.kind === "ip").map((token) => token.text),
    ["142.251.150.119", "142.251.153.119"],
  );
});
test("IPv6, IPv4 endpoints and subnets are recognized without coloring ports or prefixes", () => {
  const message =
    "addresses=2001:db8::1,::1,::ffff:192.0.2.1 gateway=fe80::1%eth0 upstream=[2001:db8::2]:53 client=192.0.2.1:5300 subnet=198.51.100.0/24";
  const tokens = logTokens(message);
  equal(tokens.map((token) => token.text).join(""), message);
  equal(
    tokens.filter((token) => token.kind === "ip").map((token) => token.text),
    [
      "2001:db8::1",
      "::1",
      "::ffff:192.0.2.1",
      "fe80::1%eth0",
      "2001:db8::2",
      "192.0.2.1",
      "198.51.100.0",
    ],
  );
});
test("invalid addresses, MAC addresses, timestamps and address-like domain names stay plain", () => {
  const message =
    "invalid=999.1.2.3 domain=192.0.2.1.example invalid6=2001:::1 mac=aa:bb:cc:dd:ee:ff time=06:27:56 endpoint=999.1.2.3:53";
  const tokens = logTokens(message);
  equal(tokens.map((token) => token.text).join(""), message);
  equal(
    tokens.filter((token) => token.kind === "ip"),
    [],
  );
});
test("highlighting preserves spaces, literal markup and display-only escaping", () => {
  const message =
    'group="OpenAI,  Gemini" profile= note=<svg/onload=alert(1)> path=C:\\temp\nend\u0000';
  equal(
    logTokens(message)
      .map((token) => token.text)
      .join(""),
    logText(message.replace(" profile=", "")),
  );
  equal(logTokens("value=a=b", false), [{ kind: "text", text: "value=a=b" }]);
  equal(logTokens(""), []);
});

test("only entire empty or exact lowercase absent values are omitted", () => {
  for (const value of [
    "",
    " \t ",
    "unknown",
    "undefined",
    "null",
    '""',
    "''",
    '" \t "',
    "'  '",
    '"unknown"',
    "'undefined'",
    '"null"',
    "' unknown '",
  ]) {
    equal(display("ready: profile=" + value + " ttl=0"), "ready: ttl=0");
    equal(display("profile=" + value + " ttl=0"), "ttl=0");
    equal(display("ttl=0 profile=" + value), "ttl=0");
    equal(display("profile=" + value), "");
  }
  equal(display("ready: profile= selected=unknown other=null"), "ready:");
  equal(display("profile= selected=unknown other=null"), "");
});

test("meaningful zero, false, names, phrases and literal sentinel fragments are retained", () => {
  for (const value of [
    "0",
    "false",
    '"0"',
    '"false"',
    "UNKNOWN",
    "Undefined",
    "none",
    "unknown-user",
    "unknown.example",
    "undefined-value",
    "tun-null",
    "unknown artist",
    "undefined route",
    "null device",
    "OpenAI, Gemini etc",
    '" unknown artist "',
    '"\\t"',
    '"\\u0020"',
  ]) {
    const message = "ready: group=" + value + " ttl=0";
    equal(display(message), logText(message));
  }
  equal(display("   group=OpenAI,  Gemini   ttl=0 "), "   group=OpenAI,  Gemini   ttl=0 ");
});

test("quoted and escaped key-like text stays inside its value", () => {
  for (const value of [
    '"literal selected=unknown profile="',
    "'literal selected=unknown profile='",
    '"escaped \\" profile= selected=unknown"',
    "literal\\ selected=unknown\\ profile=",
  ]) {
    const message = "note=" + value + " selected=unknown ttl=0";
    equal(display(message), logText("note=" + value + " ttl=0"));
    equal(
      logTokens(message)
        .filter((token) => token.kind === "key")
        .map((token) => token.text),
      ["note=", "ttl="],
    );
  }
  equal(
    display("can't resolve: group=O'Reilly selected=unknown ttl=0"),
    "can't resolve: group=O'Reilly ttl=0",
  );
});

test("free prose, unfinished quotes and non-field boundaries are not deleted", () => {
  for (const message of [
    "unknown undefined null",
    'literal "profile= selected=unknown" text',
    "'selected=unknown' in quoted prose",
    "ready: selected=unknown interface failed",
    'note="unfinished profile= selected=unknown',
    "note='unfinished profile= selected=unknown",
    "literal\\ profile=unknown",
    "path/profile=unknown",
    "prefix:profile=unknown",
    "selected = unknown",
  ]) {
    equal(display(message), logText(message));
  }
});

test("structured values use the same absence rules without changing meaningful values", () => {
  const fields = Object.freeze({
    time: "now",
    profile: "",
    whitespace: "\t \n",
    selected: "unknown",
    absent: "undefined",
    empty: "null",
    quoted_empty: '""',
    quoted_whitespace: "' \t '",
    quoted_absent: '" unknown "',
    ttl: "0",
    enabled: "false",
    uppercase: "UNKNOWN",
    group: "unknown artist",
    note: '"literal selected=unknown profile="',
    escaped: '"\\t"',
    literal: "profile=",
    addresses: "192.0.2.1,2001:db8::1",
  });
  equal(visibleLogFields(fields), [
    ["ttl", "0"],
    ["enabled", "false"],
    ["uppercase", "UNKNOWN"],
    ["group", "unknown artist"],
    ["note", '"literal selected=unknown profile="'],
    ["escaped", '"\\t"'],
    ["literal", "profile="],
    ["addresses", "192.0.2.1,2001:db8::1"],
  ]);
  equal(visibleLogFields({ time: "now", profile: "", selected: "unknown" }), []);
  for (const value of ["", "unknown", "undefined", "null", '""', "profile=", "selected=unknown"]) {
    equal(display(value, false), logText(value));
  }
});

test("display omissions leave the source immutable, searchable and exported byte-for-byte", async () => {
  const message = "routing: profile= selected=unknown ttl=0";
  const raw = new TextEncoder().encode("now INF " + message + "\n");
  const entry: LogEntry = Object.freeze({
    ...row,
    message,
    fields: Object.freeze({ time: "now", profile: "", reserved: "undefined", enabled: "false" }),
    raw: Object.freeze([raw]),
  });
  const before = JSON.stringify(entry);
  equal(display(entry.message), "routing: ttl=0");
  equal(visibleLogFields(entry.fields), [["enabled", "false"]]);
  for (const filter of ["profile=", "selected=unknown", "reserved=undefined"]) {
    equal(matchesLog(entry, filter), true);
  }
  equal(await new Blob(logExportParts([entry])).text(), "now INF " + message + "\n");
  equal(
    await new Blob(logExportParts([{ ...entry, raw: undefined }])).text(),
    'now INF routing: profile= selected=unknown ttl=0 profile="" reserved="undefined" enabled="false"\n',
  );
  equal(JSON.stringify(entry), before);
});
