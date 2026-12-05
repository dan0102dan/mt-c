import { strict as assert } from "node:assert";

import type { ServerConfig } from "../../src/modules/config-transfer/adapter";
import {
  projectImportDraft,
  rebaseImportDraft,
  stageImportDraft,
} from "../../src/modules/config-transfer/draft";
import { ImportPlannerSession } from "../../src/modules/config-transfer/import-planner";
import {
  copy,
  exportSnapshot,
  planImport,
  type ImportOptions,
  type Snapshot,
} from "../../src/modules/config-transfer/model";
import type { HostsConfig } from "../../src/modules/hosts/hosts-data";
import { installSvelteRunesMocks } from "../mocks/setup-svelte-runes";

installSvelteRunesMocks();
const { assertImportApplied, configForApply, decodePortable, snapshotFromServer } =
  await import("../../src/modules/config-transfer/adapter");

const hosts = (): HostsConfig => ({
  groups: [
    {
      id: "11111111",
      name: "Telegram",
      color: "#42bdf9",
      enable: true,
      priority: 300,
      rules: [
        {
          id: "22222222",
          address: "149.154.167.220",
          type: "domain",
          rule: "my.telegram.org",
          enable: true,
        },
      ],
    },
  ],
  subscriptions: [
    {
      id: "33333333",
      name: "Hosts",
      url: "https://example.org/hosts",
      enable: true,
      priority: 100,
      interval: 86400,
      lastUpdate: 1700000000,
      rules: [{ id: "44444444", rule: "example.org", address: "2001:db8::1", enable: false }],
      overrides: [{ rule: "absent.example.org", address: "192.0.2.1", enable: false }],
    },
  ],
});
const snapshot = (): Snapshot => ({
  groups: [],
  subscriptions: [],
  profiles: [],
  settings: {},
  hosts: hosts(),
});
const options = (extra: Partial<ImportOptions> = {}): ImportOptions => {
  let id = 0xaaaaaa00;
  return {
    mode: "merge",
    selected: new Set(["hosts"]),
    newId: () => (++id).toString(16),
    ...extra,
  };
};
const server = (): ServerConfig => ({
  configVersion: "test",
  app: {},
  groups: [],
  profiles: [],
  subscriptions: [],
  hosts: {
    groups: hosts().groups,
    subscriptions: hosts().subscriptions.map(({ lastUpdate, ...item }) => ({
      ...item,
      last_update: lastUpdate,
    })),
  },
});

Deno.test(
  "hosts portable export preserves IPv6, all domain addresses and missing-source overrides",
  () => {
    const current = snapshot();
    current.hosts!.subscriptions[0].rules.push({
      id: "55555555",
      rule: "example.org",
      address: "192.0.2.2",
      enable: true,
    });
    const imported = decodePortable(
      JSON.stringify(exportSnapshot(current, { application: "mt-c" })),
    );
    assert.equal(imported.hosts!.subscriptions[0].lastUpdate, 0);
    assert.equal(imported.hosts!.subscriptions[0].rules.length, 2);
    assert.deepEqual(
      imported.hosts!.subscriptions[0].overrides,
      current.hosts!.subscriptions[0].overrides,
    );
    assert.equal(imported.hosts!.groups[0].rules[0].address, "149.154.167.220");
    assert.equal("interface" in imported.hosts!.groups[0], false);
    assert.equal(current.hosts!.subscriptions[0].lastUpdate, 1700000000);
  },
);

Deno.test(
  "older routing-only imports preserve hosts and do not save unrelated hosts drafts",
  () => {
    const before = snapshot();
    const plan = planImport(
      before,
      { groups: [] },
      options({ mode: "replace", selected: new Set(["groups"]) }),
    );
    assert.deepEqual(plan.next.hosts, before.hosts);
    const staged = stageImportDraft(before, before, plan);
    const draft = copy(plan.next);
    draft.hosts!.groups[0].rules[0].address = "192.0.2.50";
    assert.deepEqual(projectImportDraft(staged, draft, ["groups"]).hosts, before.hosts);
    assert.equal(
      projectImportDraft(staged, draft, ["hosts"]).hosts!.groups[0].rules[0].address,
      "192.0.2.50",
    );
  },
);

Deno.test("hosts typed patterns survive portable transfer and canonical acknowledgement", () => {
  const current = snapshot();
  current.hosts!.groups[0].rules = [
    { id: "22222221", address: "192.0.2.1", type: "domain", rule: "example.org", enable: true },
    { id: "22222222", address: "192.0.2.1", type: "namespace", rule: "example.org", enable: true },
    { id: "22222223", address: "192.0.2.1", type: "wildcard", rule: "*.EXAMPLE.ORG", enable: true },
    {
      id: "22222224",
      address: "192.0.2.1",
      type: "regex",
      rule: "(?-i)API\\D{1,3}#Example\\.",
      enable: false,
    },
  ];
  const original = copy(current.hosts!.groups[0].rules);
  const imported = decodePortable(JSON.stringify(exportSnapshot(current, { application: "mt-c" })));
  assert.deepEqual(imported.hosts!.groups[0].rules, original);
  const empty = { ...snapshot(), hosts: { groups: [], subscriptions: [] } };
  const plan = planImport(empty, imported, options());
  assert.deepEqual(plan.problems, []);
  assert.deepEqual(plan.next.hosts!.groups[0].rules, original);
  const payload = configForApply(server(), plan.next);
  assert.deepEqual(
    payload.hosts!.groups[0].rules.map(({ type }) => type),
    ["domain", "namespace", "wildcard", "regex"],
  );
  assert.equal(payload.hosts!.groups[0].rules[2].rule, "*.example.org");
  assert.equal(payload.hosts!.groups[0].rules[3].rule, "(?-i)API\\D{1,3}#Example\\.");
  const canonical = snapshotFromServer(payload);
  assert.deepEqual(canonical.hosts!.groups, payload.hosts!.groups);
  assert.doesNotThrow(() => assertImportApplied(plan.next, payload));
  const downgraded = copy(payload);
  downgraded.hosts!.groups[0].rules[1].type = "domain";
  assert.throws(() => assertImportApplied(plan.next, downgraded));
});

Deno.test("hosts portable transfer keeps every address row for repeated domains", () => {
  const current = snapshot();
  const names = [
    "discord.com",
    "updates.discord.com",
    "media.discordapp.net",
    "images-ext-1.discordapp.net",
    "images-ext-2.discordapp.net",
    "cdn.discordapp.com",
  ];
  const addresses = ["162.159.138.232", "162.159.137.232", "162.159.128.233", "162.159.135.232"];
  let id = 0x22000000;
  current.hosts!.groups[0].rules = names.flatMap((rule) =>
    addresses.map((address) => ({
      id: (++id).toString(16),
      type: "domain" as const,
      rule,
      address,
      enable: true,
    })),
  );
  current.hosts!.groups[0].rules[3].enable = false;
  const imported = decodePortable(JSON.stringify(exportSnapshot(current, { application: "mt-c" })));
  const plan = planImport(
    { ...snapshot(), hosts: { groups: [], subscriptions: [] } },
    imported,
    options(),
  );
  assert.deepEqual(plan.problems, []);
  assert.deepEqual(plan.next.hosts!.groups[0].rules, current.hosts!.groups[0].rules);
  const payload = configForApply(server(), plan.next);
  assert.equal(payload.hosts!.groups[0].rules.length, 24);
  assert.equal(payload.hosts!.groups[0].rules[3].enable, false);
  assert.equal("ipv4" in payload.hosts!.groups[0], false);
  assert.equal("ipv6" in payload.hosts!.groups[0], false);
  assert.equal("name" in payload.hosts!.groups[0].rules[0], false);
  assertImportApplied(plan.next, payload);
  const incomplete = copy(payload);
  incomplete.hosts!.groups[0].rules.splice(3, 1);
  assert.throws(() => assertImportApplied(plan.next, incomplete), /not confirmed/);
  const wrongAddress = copy(payload);
  wrongAddress.hosts!.groups[0].rules[3].address = "192.0.2.99";
  assert.throws(() => assertImportApplied(plan.next, wrongAddress), /not confirmed/);
});

Deno.test("hosts import keeps, replaces and copies sources with separate child identities", () => {
  const current = snapshot();
  const incoming = hosts();
  incoming.groups[0].rules[0].address = "192.0.2.10";
  const keep = planImport(current, { hosts: incoming }, options());
  assert.equal(keep.conflicts.length, 1);
  assert.equal(keep.next.hosts!.groups[0].rules[0].address, "149.154.167.220");
  const replace = planImport(
    current,
    { hosts: incoming },
    options({ choices: new Map([["hosts:group:11111111", "replace"]]) }),
  );
  assert.equal(replace.next.hosts!.groups[0].rules[0].address, "192.0.2.10");
  const copied = planImport(
    current,
    { hosts: incoming },
    options({ choices: new Map([["hosts:group:11111111", "copy"]]) }),
  );
  assert.deepEqual(copied.problems, []);
  assert.equal(copied.next.hosts!.groups.length, 2);
  assert.equal(copied.next.hosts!.groups[0].rules[0].id, "22222222");
  assert.notEqual(copied.next.hosts!.groups[0].id, copied.next.hosts!.groups[1].id);
  assert.notEqual(
    copied.next.hosts!.groups[0].rules[0].id,
    copied.next.hosts!.groups[1].rules[0].id,
  );
  assert.deepEqual(current, snapshot());
});

for (const collection of ["groups", "subscriptions"] as const) {
  Deno.test(
    `hosts merge allocates stable incoming ${collection} row IDs without changing retained rows`,
    () => {
      const current = snapshot();
      const incoming: HostsConfig = { groups: [], subscriptions: [] };
      if (collection === "groups") {
        const item = copy(current.hosts!.groups[0]);
        item.id = "55555555";
        item.rules[0].rule = "imported.example";
        incoming.groups.push(item);
      } else {
        const item = copy(current.hosts!.subscriptions[0]);
        item.id = "55555555";
        item.url = "https://example.org/another-hosts";
        item.rules[0].rule = "imported.example";
        incoming.subscriptions.push(item);
      }
      const planner = new ImportPlannerSession(current, { hosts: incoming });
      const selection = { version: 1, mode: "merge" as const, excluded: [], choices: [] };
      assert.deepEqual(planner.preview(selection).problems, []);
      const first = planner.apply(1).next.hosts![collection];
      assert.equal(first.length, 2);
      assert.deepEqual(first[0].rules, current.hosts![collection][0].rules);
      assert.notEqual(first[1].rules[0].id, first[0].rules[0].id);
      assert.equal(first[1].id, "55555555");
      assert.equal(first[1].rules[0].rule, "imported.example");
      planner.preview({ ...selection, version: 2 });
      assert.equal(planner.apply(2).next.hosts![collection][1].rules[0].id, first[1].rules[0].id);
      assert.equal(incoming[collection][0].rules[0].id, current.hosts![collection][0].rules[0].id);
      assert.deepEqual(current, snapshot());
    },
  );
}

Deno.test(
  "hosts replacing a source repairs collisions with retained sources and preserves its own IDs",
  () => {
    const current = snapshot();
    const retained = copy(current.hosts!.groups[0]);
    retained.id = "55555555";
    retained.rules[0].id = "66666666";
    retained.rules[0].rule = "retained.example";
    current.hosts!.groups.push(retained);
    const incoming = hosts();
    incoming.groups[0].rules.push({
      id: "66666666",
      address: "192.0.2.1",
      type: "domain",
      rule: "imported.example",
      enable: true,
    });
    const plan = planImport(
      current,
      { hosts: incoming },
      options({ choices: new Map([["hosts:group:11111111", "replace"]]) }),
    );
    assert.deepEqual(plan.problems, []);
    assert.equal(plan.next.hosts!.groups[0].id, "11111111");
    assert.equal(plan.next.hosts!.groups[0].rules[0].id, "22222222");
    assert.notEqual(plan.next.hosts!.groups[0].rules[1].id, "66666666");
    assert.deepEqual(plan.next.hosts!.groups[1], retained);
  },
);

Deno.test("hosts copying a subscription remaps both root and reused child identities", () => {
  const current = snapshot();
  const incoming = hosts();
  incoming.subscriptions[0].url = "https://example.org/copied-hosts";
  const plan = planImport(
    current,
    { hosts: incoming },
    options({ choices: new Map([["hosts:subscription:33333333", "copy"]]) }),
  );
  assert.deepEqual(plan.problems, []);
  const subscriptions = plan.next.hosts!.subscriptions;
  assert.equal(subscriptions.length, 2);
  assert.equal(subscriptions[0].id, "33333333");
  assert.equal(subscriptions[0].rules[0].id, "44444444");
  assert.notEqual(subscriptions[1].id, subscriptions[0].id);
  assert.notEqual(subscriptions[1].rules[0].id, subscriptions[0].rules[0].id);
});

Deno.test("hosts download interface round-trips through portable files and server config", () => {
  const current = snapshot();
  current.hosts!.subscriptions[0].fetchInterface = "wg0";
  const portable = decodePortable(JSON.stringify(exportSnapshot(current, { application: "mt-c" })));
  assert.equal(portable.hosts!.subscriptions[0].fetchInterface, "wg0");
  const payload = configForApply(server(), current);
  assert.equal(payload.hosts!.subscriptions[0].fetch_interface, "wg0");
  assert.equal("fetchInterface" in payload.hosts!.subscriptions[0], false);
  const restored = snapshotFromServer(payload);
  assert.equal(restored.hosts!.subscriptions[0].fetchInterface, "wg0");
  assertImportApplied(current, payload);
  const incorrect = copy(payload);
  incorrect.hosts!.subscriptions[0].fetch_interface = "eth0";
  assert.throws(() => assertImportApplied(current, incorrect), /not confirmed/);

  restored.hosts!.subscriptions[0].fetchInterface = "";
  const cleared = configForApply(payload, restored);
  assert.equal("fetch_interface" in cleared.hosts!.subscriptions[0], false);
  assert.equal("fetchInterface" in cleared.hosts!.subscriptions[0], false);
  assert.equal(snapshotFromServer(cleared).hosts!.subscriptions[0].fetchInterface, "");
  assertImportApplied(restored, cleared);

  current.hosts!.subscriptions[0].fetchInterface = "unfinished interface";
  const draft = decodePortable(JSON.stringify(exportSnapshot(current, { application: "mt-c" })));
  assert.equal(draft.hosts!.subscriptions[0].fetchInterface, "unfinished interface");
  assert.throws(() => configForApply(server(), current), /download interface/);
});

Deno.test("hosts import remaps incoming download interfaces without changing kept sources", () => {
  const current = snapshot();
  current.hosts!.subscriptions[0].fetchInterface = "old0";
  const incoming = copy(current.hosts!);
  incoming.subscriptions.push({
    ...copy(incoming.subscriptions[0]),
    id: "55555555",
    url: "https://example.org/other-hosts",
    rules: [],
  });
  const before = copy(incoming);
  const plan = planImport(
    current,
    { hosts: incoming },
    options({ interfaceMap: new Map([["old0", "wg0"]]) }),
  );
  assert.deepEqual(plan.problems, []);
  assert.equal(plan.conflicts.length, 1);
  assert.equal(plan.next.hosts!.subscriptions[0].fetchInterface, "old0");
  assert.equal(plan.next.hosts!.subscriptions[1].fetchInterface, "wg0");
  assert.equal("interface" in plan.next.hosts!.subscriptions[1], false);
  assert.equal("profile" in plan.next.hosts!.subscriptions[1], false);
  assert.deepEqual(incoming, before);
  assert.equal(current.hosts!.subscriptions[0].fetchInterface, "old0");
});

Deno.test(
  "hosts import treats missing and empty download interfaces as the same system route",
  () => {
    const current = snapshot();
    const incoming = hosts();
    incoming.subscriptions[0].fetchInterface = "";
    for (const mode of ["merge", "replace"] as const) {
      const plan = planImport(current, { hosts: incoming }, options({ mode }));
      assert.deepEqual(plan.conflicts, []);
      assert.deepEqual(plan.problems, []);
      assert(
        plan.changes
          .filter((item) => item.section === "hosts")
          .every((item) => item.kind === "unchanged"),
      );
    }
  },
);

Deno.test("explicit empty hosts replace clears only hosts", () => {
  const current = snapshot();
  const planner = new ImportPlannerSession(current, { hosts: { groups: [], subscriptions: [] } });
  planner.preview({ version: 1, mode: "replace", excluded: [], choices: [] });
  const plan = planner.apply(1);
  assert.deepEqual(plan.selected, ["hosts"]);
  assert.deepEqual(plan.next.hosts, { groups: [], subscriptions: [] });
  assert.equal(
    plan.changes.filter((change) => change.section === "hosts" && change.kind === "remove").length,
    2,
  );
});

Deno.test("hosts planner respects individual group and subscription selection", () => {
  const planner = new ImportPlannerSession(
    { groups: [], subscriptions: [], profiles: [], settings: {} },
    { hosts: hosts() },
  );
  planner.preview({ version: 1, mode: "merge", excluded: ["hosts:1"], choices: [] });
  const plan = planner.apply(1);
  assert.equal(plan.next.hosts!.groups.length, 1);
  assert.equal(plan.next.hosts!.subscriptions.length, 0);
});

for (const collection of ["groups", "subscriptions"] as const) {
  const other = collection === "groups" ? "subscriptions" : "groups";

  Deno.test(`hosts Replace preserves unselected ${other} when importing ${collection}`, () => {
    const current = snapshot();
    current.hosts!.subscriptions[0].fetchInterface = "wg0";
    const incoming = hosts();
    incoming.groups[0].id = "55555555";
    incoming.groups[0].name = "Imported group";
    incoming.subscriptions[0].id = "66666666";
    incoming.subscriptions[0].name = "Imported subscription";
    const before = copy({ current, incoming });
    const planner = new ImportPlannerSession(current, { hosts: incoming });
    const preview = planner.preview({
      version: 1,
      mode: "replace",
      excluded: [collection === "groups" ? "hosts:1" : "hosts:0"],
      choices: [],
    });
    assert.deepEqual(preview.problems, []);
    const plan = planner.apply(1);
    assert.deepEqual(plan.selected, ["hosts"]);
    assert.equal(plan.next.hosts![collection].length, 1);
    assert.equal(plan.next.hosts![collection][0].id, incoming[collection][0].id);
    assert.deepEqual(plan.next.hosts![other], current.hosts![other]);
    assert.equal(
      plan.changes.some((change) => change.id.endsWith(incoming[other][0].id)),
      false,
    );
    assert.deepEqual({ current, incoming }, before);
  });

  Deno.test(`empty hosts ${collection} Replace clears only the selected subtab`, () => {
    const current = snapshot();
    const incoming: HostsConfig = { groups: [], subscriptions: [] };
    const planner = new ImportPlannerSession(current, { hosts: incoming });
    planner.preview({
      version: 1,
      mode: "replace",
      excluded: [`hosts:${other}:empty`],
      choices: [],
    });
    const plan = planner.apply(1);
    assert.deepEqual(plan.selected, ["hosts"]);
    assert.deepEqual(plan.next.hosts![collection], []);
    assert.deepEqual(plan.next.hosts![other], current.hosts![other]);

    planner.preview({
      version: 2,
      mode: "replace",
      excluded: ["hosts:groups:empty", "hosts:subscriptions:empty"],
      choices: [],
    });
    const reset = planner.apply(2);
    assert.deepEqual(reset.selected, []);
    assert.deepEqual(reset.next, current);
  });

  Deno.test(`unselected empty hosts ${other} does not clear saved sources`, () => {
    const current = snapshot();
    const incoming = hosts();
    incoming[other] = [];
    const planner = new ImportPlannerSession(current, { hosts: incoming });
    planner.preview({
      version: 1,
      mode: "replace",
      excluded: [`hosts:${other}:empty`],
      choices: [],
    });
    const plan = planner.apply(1);
    assert.deepEqual(plan.problems, []);
    assert.deepEqual(plan.next.hosts![other], current.hosts![other]);
    assert.equal(plan.next.hosts![collection][0].id, incoming[collection][0].id);
    assert.equal(
      plan.changes.some((change) => change.kind === "remove"),
      false,
    );
  });
}

Deno.test("hosts snapshot adapter preserves cache metadata and absent-source overrides", () => {
  const saved = server();
  const editor = snapshotFromServer(saved);
  assert.equal(editor.hosts!.subscriptions[0].lastUpdate, 1700000000);
  const imported = decodePortable(JSON.stringify(exportSnapshot(editor, { application: "mt-c" })));
  const plan = planImport(editor, imported, options({ mode: "replace" }));
  const applied = configForApply(saved, plan.next);
  assert.equal(applied.hosts!.subscriptions[0].last_update, 1700000000);
  assert.deepEqual(
    applied.hosts!.subscriptions[0].overrides,
    saved.hosts!.subscriptions[0].overrides,
  );
  assertImportApplied(plan.next, applied);
  assert.deepEqual(saved, server());
});

Deno.test("hosts acknowledgement retains edits made while saving", () => {
  const submitted = snapshot();
  const editor = copy(submitted);
  editor.hosts!.groups[0].rules[0].address = "192.0.2.90";
  const confirmed = copy(submitted);
  confirmed.hosts!.groups[0].name = "Canonical name";
  const retained = rebaseImportDraft(submitted, editor, confirmed);
  assert.equal(retained.hosts!.groups[0].name, "Canonical name");
  assert.equal(retained.hosts!.groups[0].rules[0].address, "192.0.2.90");
  assert.equal(confirmed.hosts!.groups[0].rules[0].address, "149.154.167.220");
});

Deno.test(
  "hosts acknowledgement accepts canonical exceptions and rejects a lost disabled pair",
  () => {
    const expected = snapshot();
    const canonical = configForApply(server(), expected);
    canonical.hosts!.subscriptions[0].overrides!.push({
      rule: "example.org",
      address: "2001:db8::1",
      enable: false,
    });
    canonical.hosts!.subscriptions[0].overrides!.reverse();
    assertImportApplied(expected, canonical);
    canonical.hosts!.subscriptions[0].rules[0].enable = true;
    assert.throws(() => assertImportApplied(expected, canonical), /not confirmed/);

    const noExceptions = snapshot();
    noExceptions.hosts!.subscriptions[0].rules[0].enable = true;
    delete noExceptions.hosts!.subscriptions[0].overrides;
    const acknowledged = configForApply(server(), noExceptions);
    acknowledged.hosts!.subscriptions[0].overrides = [];
    assertImportApplied(noExceptions, acknowledged);
  },
);

Deno.test("hosts acknowledgement treats libc and browser IPv4-mapped IPv6 formats equally", () => {
  const expected = snapshot();
  expected.hosts!.groups[0].rules[0].address = "::ffff:c000:201";
  expected.hosts!.subscriptions[0].rules[0].address = "::ffff:c000:201";
  const canonical = configForApply(server(), expected);
  canonical.hosts!.groups[0].rules[0].address = "::ffff:192.0.2.1";
  canonical.hosts!.subscriptions[0].rules[0].address = "::ffff:192.0.2.1";
  canonical.hosts!.subscriptions[0].overrides!.push({
    rule: "example.org",
    address: "::ffff:192.0.2.1",
    enable: false,
  });
  assertImportApplied(expected, canonical);
});

Deno.test(
  "a partial Hosts editor preserves drafts when the other collection has not loaded",
  () => {
    const saved = server();
    const groups = hosts().groups;
    groups[0].name = "Unsaved local edit";
    const editor = snapshotFromServer(saved, { hosts: { groups } });
    const subscriptions = hosts().subscriptions.map((item) => ({ ...item, fetchInterface: "" }));
    assert.equal(editor.hosts!.groups[0].name, "Unsaved local edit");
    assert.deepEqual(editor.hosts!.subscriptions, subscriptions);
    const expected = snapshotFromServer(saved);
    const retained = rebaseImportDraft(expected, editor, expected, editor);
    assert.equal(retained.hosts!.groups[0].name, "Unsaved local edit");
    assert.deepEqual(retained.hosts!.subscriptions, subscriptions);
    assert.equal(saved.hosts!.groups[0].name, "Telegram");
  },
);
