import { test } from "bun:test";
import assert from "node:assert/strict";

import {
  candidate,
  compareVersions,
  parseBuildInfo,
  parseRelease,
  parseStatus,
  parseVersion,
  pickRelease,
  RELEASE_API,
  RELEASE_WEB,
  ReleaseClient,
  type BuildInfo,
  type Release,
  type UpdateStatus,
} from "../../src/modules/updates/releases.ts";

const info: BuildInfo = {
  installed_version: "0.8.2.2",
  installed_revision: 1,
  asset_suffix: "entware_aarch64-3.10_kn.ipk",
  can_install: true,
  reason: "",
};
function release(tag = "0.8.3"): Release {
  const name = `mt-c_${tag}-1_${info.asset_suffix}`;
  return {
    id: 123,
    tag_name: tag,
    name: "Release",
    body: "Notes",
    published_at: "2026-10-10T12:00:00Z",
    draft: false,
    prerelease: false,
    assets: [
      {
        name,
        browser_download_url: `${RELEASE_WEB}/download/${tag}/${name}`,
        state: "uploaded",
        size: 300000,
        digest: `sha256:${"a".repeat(64)}`,
      },
    ],
  };
}
test("numeric versions, package revisions and snapshots never imply a downgrade", () => {
  assert.equal(compareVersions("0.8.10", "0.8.9"), 1);
  assert.equal(compareVersions("0.8.3", "0.8.2.2"), 1);
  assert.equal(compareVersions("0.8.3", "0.8.3", 1, 2), -1);
  assert.equal(compareVersions("0.8.3-rev2", "0.8.3", 1, 1), 1);
  assert.equal(compareVersions("0.8.3", "0.8.3~git20261010120000.abcdef0"), 1);
  assert.equal(compareVersions("0.8.3", "0.8.4~git20261010120000.abcdef0"), -1);
  assert.equal(parseVersion("0.8.4_pre20261010140000")?.development, true);
  assert.equal(compareVersions("0.8.4", "0.8.4_pre20261010140000"), 1);
  assert.equal(compareVersions("0.8.3", "0.8.4_pre20261010140000"), -1);
  assert.equal(compareVersions("0.8.4_pre20261010140000", "0.8.4~git20261010140000.abcdef0"), 0);
  for (const invalid of [
    "0.8.4_pre2026101014000",
    "0.8.4_pre202610101400000",
    "0.8.4_pre20261010140000.abcdef0",
    "0.8.4_pre20261010140000-rev1",
  ]) {
    assert.equal(parseVersion(invalid), null);
  }
  assert.equal(compareVersions("0.8.3", "unattached"), null);
  assert.equal(compareVersions("0.8.3/../../evil", "0.8.2"), null);
  assert.equal(compareVersions("0.8.3-rev0", "0.8.2"), null);
});

test("stable excludes prereleases; preview selects latest published rather than array order", () => {
  const newer = { ...release(), prerelease: true };
  const old = { ...release("0.8.2.2"), published_at: "2026-10-01T12:00:00Z" };
  assert.equal(pickRelease([newer], false), null);
  assert.equal(pickRelease([old, newer], false)?.tag_name, "0.8.2.2");
  assert.equal(pickRelease([old, newer], true)?.tag_name, "0.8.3");
  assert.equal(pickRelease([{ ...newer, draft: true }, old], true)?.tag_name, "0.8.2.2");
  assert.equal(pickRelease([], true), null);
});

test("exact asset, checksum and official URL required", () => {
  assert.ok(candidate(release(), info).asset);
  for (const patch of [
    { name: "mt-c_0.8.3-1_entware_aarch64-3.10.ipk" },
    { browser_download_url: "https://evil.example/package.ipk" },
    { state: "new" },
    { digest: null },
    { digest: `sha256:${"z".repeat(64)}` },
    { size: 65 * 1024 * 1024 },
  ]) {
    const item = release();
    Object.assign(item.assets[0], patch);
    assert.equal(candidate(item, info).asset, null);
  }
  const duplicate = release();
  duplicate.assets.push({ ...duplicate.assets[0] });
  assert.equal(candidate(duplicate, info).reason, "Ambiguous package assets");
});

test("OpenWrt ABI/firmware and APK revision spelling are explicit", () => {
  const build = { ...info, asset_suffix: "openwrt-25.12.5_aarch64_cortex-a53.apk" };
  for (const revision of ["1", "r1"]) {
    const item = release();
    item.assets[0].name = `mt-c_0.8.3-${revision}_${build.asset_suffix}`;
    item.assets[0].browser_download_url = `${RELEASE_WEB}/download/0.8.3/${item.assets[0].name}`;
    assert.ok(candidate(item, build).asset);
    assert.equal(
      candidate(item, { ...build, asset_suffix: "openwrt-24.10.4_aarch64_cortex-a53.ipk" }).asset,
      null,
    );
  }
});

test("installation capability is not inferred from finding a release", () => {
  assert.equal(
    candidate(release(), {
      ...info,
      can_install: false,
      reason: "Installer unavailable",
    }).reason,
    "Installer unavailable",
  );
  assert.equal(candidate(release(), { ...info, installed_version: "0.9.0" }).newer, false);
  assert.equal(candidate(release(), { ...info, asset_suffix: "" }).asset, null);
});

test("runtime responses are validated, not merely cast", () => {
  assert.deepEqual(parseBuildInfo(info), info);
  assert.throws(() => parseBuildInfo({ ...info, installed_revision: 0 }));
  assert.throws(() => parseStatus({ stage: "installing" }));
  assert.equal(parseStatus({ stage: "installing", external: true }).external, true);
  assert.throws(() => parseStatus({ stage: "queued", external: true }));
  assert.equal(parseStatus({ stage: "queued", job_id: "a".repeat(32) }).stage, "queued");
  const recovery = { stage: "failed", error: "Service is running in recovery mode" };
  assert.equal(parseStatus(recovery).error, recovery.error);
  assert.equal(parseStatus(recovery).job_id, undefined);
  assert.throws(() => parseStatus({ stage: "failed", error: "Package installation failed" }));
  assert.throws(() => parseStatus({ ...recovery, job_id: "" }));
  assert.throws(() => parseStatus({ ...recovery, stage: "interrupted" }));
  assert.throws(() => parseRelease({ ...release(), assets: null }));
});

test("terminal diagnostics preserve raw text and validate byte and exit-code limits", () => {
  const status = {
    stage: "failed",
    job_id: "a".repeat(32),
    error: "Package installation failed",
    output: 'opkg: <img src="x" onerror="alert(1)">\nНе найден пакет iptables\n',
    exit_code: 255,
  };
  assert.equal(parseStatus(status).output, status.output);
  assert.equal(parseStatus(status).exit_code, 255);
  assert.equal(parseStatus({ ...status, exit_code: 0 }).exit_code, 0);
  for (const exit_code of [-1, 256, 1.5, "1", null, NaN, Infinity]) {
    assert.equal(parseStatus({ ...status, exit_code }).exit_code, undefined);
  }
  for (const output of [42, null, "x".repeat(8193), "я".repeat(4097)]) {
    assert.equal(parseStatus({ ...status, output }).output, undefined);
  }
  assert.equal(parseStatus({ ...status, output: "я".repeat(4096) }).output?.length, 4096);
  assert.equal(parseStatus({ ...status, output: "x".repeat(8192) }).output?.length, 8192);
  assert.equal(parseStatus({ stage: "idle" }).output, undefined);
  assert.equal(parseStatus({ stage: "idle" }).exit_code, undefined);
});

test("only an exact failed target permits retrying an already replaced binary", () => {
  const installed = { ...info, installed_version: "0.8.3" };
  const failed: UpdateStatus = {
    stage: "failed",
    job_id: "a".repeat(32),
    tag: "0.8.3",
    target_version: "0.8.3",
    target_revision: 1,
    error: "Package installation failed",
    exit_code: 1,
  };
  const retry = candidate(release(), installed, failed);
  assert.ok(retry.asset);
  assert.equal(retry.newer, false);
  assert.equal(retry.reason, "");
  assert.equal(candidate(release(), installed).asset, null);
  for (const patch of [
    { stage: "idle" },
    { stage: "succeeded" },
    { stage: "interrupted" },
    { tag: "0.8.3-rev1" },
    { target_version: "0.8.2.2" },
    { target_revision: 2 },
    { target_revision: undefined },
  ] satisfies Partial<UpdateStatus>[]) {
    assert.equal(candidate(release(), installed, { ...failed, ...patch }).asset, null);
  }
  assert.equal(
    candidate(release(), { ...installed, installed_version: "0.8.4" }, failed).asset,
    null,
  );
  assert.equal(candidate(release(), { ...installed, installed_revision: 2 }, failed).asset, null);
  const unverified = release();
  unverified.assets[0].digest = null;
  assert.equal(candidate(unverified, installed, failed).asset, null);
  assert.equal(
    candidate(
      release(),
      { ...installed, can_install: false, reason: "Installer unavailable" },
      failed,
    ).reason,
    "Installer unavailable",
  );
});

test("page-load fetch is shared by both channels and never sends router credentials", async () => {
  let calls = 0;
  let tag = "0.8.3";
  const client = new ReleaseClient(async (url, options) => {
    calls++;
    assert.equal(String(url), `${RELEASE_API}?per_page=100`);
    assert.equal(options?.credentials, "omit");
    assert.equal(options?.cache, "no-store");
    assert.equal(new Headers(options?.headers).has("Authorization"), false);
    assert.equal(new Headers(options?.headers).has("If-None-Match"), false);
    return new Response(JSON.stringify([release(tag)]));
  });
  assert.equal((await client.latest(false)).release?.tag_name, "0.8.3");
  assert.equal(client.cached(true)?.release?.tag_name, "0.8.3");
  tag = "0.8.4";
  assert.equal((await client.latest(false)).release?.tag_name, "0.8.3");
  assert.equal((await client.latest(true)).release?.tag_name, "0.8.3");
  assert.equal(calls, 1);
  // Explicit Retry is the only refresh within the current page.
  assert.equal((await client.latest(false, true)).release?.tag_name, "0.8.4");
  assert.equal(client.cached(true)?.release?.tag_name, "0.8.4");
  assert.equal(calls, 2);
});

test("new client does not reuse a previous tab's release metadata", async () => {
  let requests = 0;
  const request = async () => {
    requests++;
    return new Response(JSON.stringify([release(requests === 1 ? "0.8.3" : "0.8.4")]));
  };
  const first = new ReleaseClient(request);
  assert.equal((await first.latest(true)).release?.tag_name, "0.8.3");
  const second = new ReleaseClient(request);
  assert.equal((await second.latest(true)).release?.tag_name, "0.8.4");
  assert.equal(requests, 2);
});

test("empty and failed release checks never reuse the previous selection", async () => {
  let calls = 0;
  const client = new ReleaseClient(async () => {
    calls++;
    if (calls === 1) return new Response(JSON.stringify([release()]));
    if (calls === 2) return new Response(JSON.stringify([]));
    if (calls === 3) throw new TypeError("offline");
    return new Response(null, { status: 404 });
  });
  assert.equal((await client.latest(false)).release?.tag_name, "0.8.3");
  assert.equal((await client.latest(false, true)).release, null);
  assert.equal(client.cached(false)?.release, null);
  await assert.rejects(client.latest(false, true), /offline/);
  assert.equal(client.cached(false), null);
  await assert.rejects(client.latest(false, true), /Cannot check GitHub releases/);
  assert.equal(calls, 4);
});

test("rate-limit backoff prevents repeated blocked requests", async () => {
  let calls = 0;
  const client = new ReleaseClient(async () => {
    calls++;
    return new Response(null, { status: 403, headers: { "Retry-After": "60" } });
  });
  await assert.rejects(client.latest(false), /rate limit/);
  await assert.rejects(client.latest(true), /rate limit/);
  assert.equal(calls, 1);
});

test("simultaneous stable/dev requests share a fetch; channel switching stays local", async () => {
  const stable = release("0.8.2.2");
  const preview = { ...release(), prerelease: true, published_at: "2026-10-11T12:00:00Z" };
  let calls = 0;
  const client = new ReleaseClient(async () => {
    calls++;
    await Promise.resolve();
    return new Response(JSON.stringify([stable, preview]));
  });
  const [stableResult, previewResult] = await Promise.all([
    client.latest(false),
    client.latest(true),
  ]);
  assert.equal(stableResult.release?.tag_name, "0.8.2.2");
  assert.equal(previewResult.release?.tag_name, "0.8.3");
  assert.equal(calls, 1);
  assert.equal(client.cached(true)?.release?.tag_name, "0.8.3");
  assert.equal(client.cached(false)?.release?.tag_name, "0.8.2.2");
  assert.equal((await client.latest(true)).release?.tag_name, "0.8.3");
  assert.equal((await client.latest(false)).release?.tag_name, "0.8.2.2");
  assert.equal(calls, 1);
});

test("the shared fetch selects by published date beyond the first 20 entries", async () => {
  const older = { ...release("2.0.0"), published_at: "2026-10-01T00:00:00Z" };
  const later = { ...release("1.1.0"), published_at: "2026-10-03T00:00:00Z" };
  const preview = {
    ...release("3.0.0"),
    prerelease: true,
    published_at: "2026-10-04T00:00:00Z",
  };
  assert.equal(pickRelease([older, later, preview], false)?.tag_name, "1.1.0");
  assert.equal(pickRelease([older, later, preview], true)?.tag_name, "3.0.0");

  const list = Array.from({ length: 30 }, () => ({ ...older, prerelease: true }));
  list.push(later);
  let calls = 0;
  const client = new ReleaseClient(async (url) => {
    assert.equal(String(url), `${RELEASE_API}?per_page=100`);
    calls++;
    return new Response(JSON.stringify(list));
  });
  assert.equal((await client.latest(false)).release?.tag_name, "1.1.0");
  assert.equal((await client.latest(true)).release?.tag_name, "1.1.0");
  assert.equal(calls, 1);
});
