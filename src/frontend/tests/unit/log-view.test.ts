import { test } from "bun:test";

import {
  formatLogs,
  logLevel,
  logText,
  logTokens,
  matchesLog,
  type LogEntry,
} from "../../src/modules/logs/log-view.ts";

function equal(actual: unknown, expected: unknown) {
  if (JSON.stringify(actual) !== JSON.stringify(expected)) {
    throw new Error(`Expected ${JSON.stringify(expected)}, received ${JSON.stringify(actual)}`);
  }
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
test("routing fields and comma-separated addresses retain exact display text", () => {
  const message =
    "routing addresses applied: kind=A addresses=142.251.150.119,142.251.153.119 domain=www.google.com group=OpenAI, Gemini etc interface=tun-us profile= ttl=3692 attempts=1";
  const tokens = logTokens(message);
  equal(tokens.map((token) => token.text).join(""), message);
  equal(
    tokens.filter((token) => token.kind === "key").map((token) => token.text),
    ["kind=", "addresses=", "domain=", "group=", "interface=", "profile=", "ttl=", "attempts="],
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
    logText(message),
  );
  equal(logTokens("value=a=b", false), [{ kind: "text", text: "value=a=b" }]);
  equal(logTokens(""), []);
});
