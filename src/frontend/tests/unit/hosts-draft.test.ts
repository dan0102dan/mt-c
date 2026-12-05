import assert from "node:assert/strict";

import type { HostSubscription } from "../../src/modules/hosts/hosts-data.ts";
import {
  retainHostsDraft,
  retainHostSubscriptionsDraft,
} from "../../src/modules/hosts/hosts-draft.ts";

const source = (): HostSubscription => ({
  id: "10000001",
  name: "Source",
  url: "https://example.org/hosts",
  interval: 3600,
  lastUpdate: 100,
  enable: true,
  priority: 100,
  rules: [{ id: "20000001", rule: "old.example", address: "192.0.2.1", enable: true }],
  overrides: [],
});

Deno.test(
  "hosts save retains late field changes while accepting canonical timestamps and addresses",
  () => {
    const submitted = [
      {
        id: "10000001",
        name: "Hosts",
        lastUpdate: 0,
        rules: [
          { id: "20000001", rule: "DOMAIN.Example.", address: "2001:0db8::1", enable: true },
          { id: "20000002", rule: "second.example", address: "192.0.2.1", enable: true },
        ],
        overrides: [] as { rule: string; address: string; enable: boolean }[],
      },
    ];
    const current = structuredClone(submitted);
    current[0].name = "New name";
    current[0].rules[1].enable = false;
    const confirmed = structuredClone(submitted);
    confirmed[0].lastUpdate = 1234;
    confirmed[0].rules[0].rule = "domain.example";
    confirmed[0].rules[0].address = "2001:db8::1";
    confirmed[0].overrides = [{ rule: "absent.example", address: "192.0.2.2", enable: false }];
    const retained = retainHostsDraft(submitted, current, confirmed);
    assert.equal(retained[0].name, "New name");
    assert.equal(retained[0].lastUpdate, 1234);
    assert.equal(retained[0].rules[0].address, "2001:db8::1");
    assert.equal(retained[0].rules[0].rule, "domain.example");
    assert.equal(retained[0].rules[1].enable, false);
    assert.deepEqual(retained[0].overrides, confirmed[0].overrides);
    retained[0].overrides[0].enable = true;
    assert.equal(confirmed[0].overrides[0].enable, false);
  },
);

Deno.test(
  "hosts save preserves additions, deletions and manual order made during a request",
  () => {
    const before = [
      { id: "1", name: "one" },
      { id: "2", name: "two" },
      { id: "3", name: "three" },
    ];
    const current = [
      { id: "3", name: "three" },
      { id: "4", name: "four" },
      { id: "1", name: "one" },
    ];
    const saved = [...before, { id: "5", name: "server addition" }];
    assert.deepEqual(
      retainHostsDraft(before, current, saved).map((item) => item.id),
      ["3", "4", "1", "5"],
    );
  },
);

Deno.test("late hosts type and regex edits survive a canonical group save", () => {
  const submitted = [
    {
      id: "10000001",
      rules: [{ id: "20000001", type: "domain", rule: "EXAMPLE.ORG.", enable: true }],
    },
  ];
  const current = structuredClone(submitted);
  current[0].rules[0].type = "regex";
  current[0].rules[0].rule = "(?-i)API\\D{1,3}#Example\\.";
  const confirmed = structuredClone(submitted);
  confirmed[0].rules[0].rule = "example.org";
  assert.deepEqual(retainHostsDraft(submitted, current, confirmed), current);
  assert.equal(confirmed[0].rules[0].type, "domain");
  assert.equal(confirmed[0].rules[0].rule, "example.org");
});

Deno.test(
  "a late edit to a blank group row survives the server dropping the submitted blank row",
  () => {
    const before = [{ id: "10000001", rules: [{ id: "20000001", rule: "" }] }];
    const current = [{ id: "10000001", rules: [{ id: "20000001", rule: "my.telegram.org" }] }];
    const saved = [{ id: "10000001", rules: [] }];
    assert.deepEqual(retainHostsDraft(before, current, saved), current);
    assert.deepEqual(retainHostsDraft(before, before, saved), saved);
  },
);

Deno.test(
  "an explicit reset of subscription overrides stays distinct from missing overrides",
  () => {
    const before = {
      id: "1",
      overrides: [{ rule: "a.example", address: "192.0.2.1", enable: false }],
    };
    assert.deepEqual(retainHostsDraft(before, { ...before, overrides: [] }, before).overrides, []);
    const absent: { id: string; overrides?: typeof before.overrides } = { id: "1" };
    assert(!("overrides" in retainHostsDraft(before, absent, before)));
  },
);

Deno.test(
  "a fresh import snapshot retains downloaded rows while applying a dirty subscription name",
  () => {
    const baseline = [
      {
        id: "10000001",
        name: "Before",
        lastUpdate: 100,
        rules: [{ id: "20000001", rule: "old.example", address: "192.0.2.1", enable: true }],
      },
    ];
    const draft = structuredClone(baseline);
    draft[0].name = "My draft";
    const fresh = [
      {
        id: "10000001",
        name: "Before",
        lastUpdate: 200,
        rules: [{ id: "20000002", rule: "new.example", address: "192.0.2.2", enable: true }],
      },
    ];
    const current = retainHostsDraft(baseline, draft, fresh);
    assert.equal(current[0].name, "My draft");
    assert.equal(current[0].lastUpdate, 200);
    assert.deepEqual(current[0].rules, fresh[0].rules);
    assert.deepEqual(draft[0].rules, baseline[0].rules);
  },
);

Deno.test(
  "a disabled disappearing source row becomes an exception without resurrecting its cache entry",
  () => {
    const before = source();
    const draft = structuredClone(before);
    draft.name = "My name";
    draft.rules[0].enable = false;
    const fresh = source();
    fresh.lastUpdate = 200;
    fresh.rules = [{ id: "20000002", rule: "new.example", address: "192.0.2.2", enable: true }];
    const [retained] = retainHostSubscriptionsDraft([before], [draft], [fresh]);
    assert.equal(retained.name, "My name");
    assert.equal(retained.lastUpdate, 200);
    assert.deepEqual(retained.rules, fresh.rules);
    assert.deepEqual(retained.overrides, [
      { rule: "old.example", address: "192.0.2.1", enable: false },
    ]);
    assert.deepEqual(fresh.overrides, []);

    const enabledDraft = structuredClone(before);
    const [nameOnly] = retainHostSubscriptionsDraft(
      [before],
      [{ ...enabledDraft, name: "Only name" }],
      [fresh],
    );
    assert.deepEqual(nameOnly.rules, fresh.rules);
    assert.deepEqual(nameOnly.overrides, []);
  },
);

Deno.test(
  "source toggles follow normalized pairs across new IDs and clear vanished disabled exceptions",
  () => {
    const before = source();
    before.rules[0].address = "::ffff:192.0.2.1";
    const draft = structuredClone(before);
    draft.rules[0].enable = false;
    const fresh = structuredClone(before);
    fresh.lastUpdate = 200;
    fresh.rules[0].id = "20000002";
    fresh.rules[0].address = "::ffff:c000:201";
    const [retained] = retainHostSubscriptionsDraft([before], [draft], [fresh]);
    assert.equal(retained.rules.length, 1);
    assert.equal(retained.rules[0].id, "20000002");
    assert.equal(retained.rules[0].enable, false);

    const disabled = source();
    disabled.rules[0].enable = false;
    disabled.overrides = [{ rule: "old.example", address: "192.0.2.1", enable: false }];
    const reenabling = structuredClone(disabled);
    reenabling.rules[0].enable = true;
    const vanished = structuredClone(disabled);
    vanished.rules = [];
    const [reenabled] = retainHostSubscriptionsDraft([disabled], [reenabling], [vanished]);
    assert.deepEqual(reenabled.rules, []);
    assert.deepEqual(reenabled.overrides, []);
  },
);

Deno.test("an explicit imported subscription cache remains the requested target", () => {
  const before = source();
  const imported = structuredClone(before);
  imported.rules = [
    { id: "20000003", rule: "imported.example", address: "192.0.2.3", enable: true },
  ];
  const fresh = structuredClone(before);
  fresh.rules = [{ id: "20000002", rule: "new.example", address: "192.0.2.2", enable: true }];
  const [retained] = retainHostSubscriptionsDraft([before], [imported], [fresh]);
  assert.deepEqual(retained.rules, imported.rules);
  assert.deepEqual(before, source());
});

Deno.test(
  "hosts sync retains the unsaved download interface and late edits while refreshing its cache",
  () => {
    const before = { ...source(), fetchInterface: "" };
    const draft = { ...structuredClone(before), fetchInterface: "wg0" };
    const fresh = source();
    fresh.lastUpdate = 200;
    fresh.rules = [{ id: "20000002", rule: "new.example", address: "192.0.2.2", enable: true }];
    const [retained] = retainHostSubscriptionsDraft([before], [draft], [fresh]);
    assert.equal(retained.fetchInterface, "wg0");
    assert.equal(retained.lastUpdate, 200);
    assert.deepEqual(retained.rules, fresh.rules);
    assert.equal(fresh.fetchInterface, undefined);

    // A callback or another owner can edit the draft while the request is pending.
    draft.fetchInterface = "br0";
    draft.name = "Late name";
    const [late] = retainHostSubscriptionsDraft([before], [draft], [fresh]);
    assert.equal(late.fetchInterface, "br0");
    assert.equal(late.name, "Late name");
    assert.deepEqual(late.rules, fresh.rules);
    assert.equal(before.fetchInterface, "");

    const saved = { ...source(), fetchInterface: "wg0" };
    const [cleared] = retainHostSubscriptionsDraft(
      [saved],
      [{ ...saved, fetchInterface: "" }],
      [saved],
    );
    assert.equal(cleared.fetchInterface, "");
  },
);

Deno.test(
  "reordering cached rows and editing a header does not replace freshly downloaded membership",
  () => {
    const before = source();
    before.rules.push({
      id: "20000003",
      rule: "second.example",
      address: "192.0.2.3",
      enable: true,
    });
    const draft = structuredClone(before);
    draft.rules.reverse();
    draft.name = "Edited header";
    const fresh = source();
    fresh.lastUpdate = 200;
    fresh.rules = [{ id: "20000002", rule: "new.example", address: "192.0.2.2", enable: true }];
    const [retained] = retainHostSubscriptionsDraft([before], [draft], [fresh]);
    assert.equal(retained.name, "Edited header");
    assert.equal(retained.lastUpdate, 200);
    assert.deepEqual(retained.rules, fresh.rules);
    assert.deepEqual(retained.overrides, []);
  },
);

Deno.test("late per-rule IP edits retain siblings and canonical addresses independently", () => {
  const submitted = [
    {
      id: "10000001",
      rules: [
        { id: "20000001", name: "2001:0db8::1", type: "domain", rule: "example.org", enable: true },
        { id: "20000002", name: "192.0.2.1", type: "domain", rule: "example.org", enable: true },
      ],
    },
  ];
  const current = structuredClone(submitted);
  current[0].rules[1].name = "192.0.2.";
  const confirmed = structuredClone(submitted);
  confirmed[0].rules[0].name = "2001:db8::1";
  const retained = retainHostsDraft(submitted, current, confirmed);
  assert.equal(retained[0].rules[0].name, "2001:db8::1");
  assert.equal(retained[0].rules[1].name, "192.0.2.");
  assert.equal(confirmed[0].rules[1].name, "192.0.2.1");
});
