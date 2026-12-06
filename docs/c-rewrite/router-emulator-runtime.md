# Router Emulator host runtime compatibility

The latest stable release is still resolved by `router_emulator_release.py`.
Both release assets must pass their published SHA256 and size checks. There
is no version downgrade and no substitution of a distribution's unpatched QEMU.

## Why a version check alone was insufficient

On 2026-11-01 the v4.1 x86-64 package required GLIBC_2.42/GLIBC_2.43, while
our Ubuntu 24.04 runners provided an older glibc. The archive and preset
checks passed and NAND creation succeeded, but QEMU exited before OpenWrt
booted. Both #31 and its stacked #32 inherited this CI problem. The failed
run's `work/ci-emulator-launch.log` contains the dynamic-loader errors.

The upstream Linux build guide documents this constraint: the x86-64
package bundles its non-libc dependencies, but not glibc. Updating the NAND
capacity argument did not fix this separate runtime compatibility problem.

## Preparation path

The existing `router_emulator_preset.py` CLI now checks the **actual QEMU
binary** with `--version` and `-machine help` before preparing flash. Merely
running `emulator.sh -V` does not load QEMU and cannot validate compatibility.

When the packaged binary runs and exposes `mt7981-router`, it is used as-is.
Otherwise `router_emulator_runtime.py` checks out the **same selected release
tag**, verifies that the checkout's commit and VERSION agree, and executes
upstream `build.sh` against the host libraries, with headless configure options.
The rebuilt binary must pass the same executable/machine checks before it is
published at the source-build path already supported by upstream `emulator.sh`.
It does not inherit the release's incompatible bundled libraries.

Build-tool installation is enabled by default only inside GitHub Actions;
local invocation needs `--install-build-deps` to authorize apt installation.
`--no-install-build-deps` explicitly disables that behavior. No host glibc
replacement, global LD_LIBRARY_PATH override, runtime dependency in mt-c,
new daemon configuration field, skipped routing test or continue-on-error is
introduced. A failed build or runtime probe fails the job.

`work/ci-emulator-runtime-build.log` and `work/ci-emulator-runtime.log` are
included by the existing smoke-log artifact glob. They record the failing
prebuilt probe, build output, source commit, selected release, actual binary
SHA256 and readiness status. Reuse requires matching provenance and a new
executable probe. Guest boot/package/DNS/LAN checks still run afterwards and
remain mandatory: passing a host preflight is not a guest-test pass.

## Scope of validation

`test_router_emulator_runtime.py` uses real executable subprocess fixtures
and controlled source checkout fixtures without network access. It covers
loader failure, same-release rebuild, failure cleanup, provenance, reuse,
unsupported machine, and the actual preset CLI integration. It is **not**
a QEMU boot test; the OpenWrt 24.10/IPK and 25.12/APK smoke jobs provide
that integration coverage.

A host rebuild is not the release's PGO binary. Historical timing results
remain tied to their recorded QEMU hashes and must not be attributed to a
new build; benchmark both application variants on the same recorded runtime.

## Real WebUI upgrade gate

The reusable `build.yml` workflow runs the integration gate in exactly the two
`aarch64_cortex-a53` package jobs selected from the declared target matrix:
OpenWrt 24.10.8/IPK and 25.12.6/APK at the time of this change. Its caller is
`ci.yml` (`CI - Tests and packages`). Both pull requests and pushes to the
maintained branches run the gate. Release/manual publication remains separate.

`router_emulator_updates.py` downloads the latest published numeric mt-c release
older than the real CI candidate, with an exact firmware/architecture/format
asset match. Prereleases are included; drafts are excluded. GitHub's published
size and SHA256 must match the unchanged downloaded package. A missing compatible
release fails the gate instead of using a fabricated baseline or another firmware.

The already prepared SDK then compiles the current source once with the explicit
test identity `999.999.999-1`. The high numeric version is needed by the previous installed
WebUI's release discovery and post-restart identity check. The primary production
artifact is untouched and remains downloadable. The extra build reuses staged
dependencies with `NO_DEPS=1`, runs only in these two jobs, and is never published.
The helper's explicit `--config-version` preserves the real production package
version (`PKG_VERSION` for IPK, `PKG_VERSION_APK` for APK) when saving configuration.
It rejects a high test identity without a safe `0.x` configuration version before
building. `MAGITRICKLE_CONFIG_VERSION` passes this through the normal SDK recipe
to `MT_CONFIG_VERSION`; the default remains `MT_VERSION` for all normal builds.
Only these two compile-time strings differ. Compiler/runtime flags and the
production loader's `0.x` validation remain unchanged, and the test never rewrites
the guest's saved YAML. Build metadata records `effective_config_version`.

On fresh flash the harness first proves that `iptables-save`/`iptables-restore`
are absent, installs the real previous package through the guest package manager,
and checks all four IPv4/IPv6 save/restore commands before installing test tools.
It seeds a real group with a domain rule and a UCI conffile marker. Bun/Playwright
then clicks the installed old WebUI's Update button. Browser routing substitutes
only the GitHub release listing; all router APIs, package downloads, manager
commands, init hooks and process replacement are real.

A host HTTPS fixture uses a disposable CA trusted only inside this guest, with
`api.github.com`/`github.com` host mappings and an isolated guest nft output rule.
The test demonstrates rejection before installing that CA. Production URLs,
peer/hostname checks, size/digest verification and daemon code have no test bypass.
Guest trust/hosts/rules are restored afterwards; private test keys are excluded
from uploaded evidence.

After the successful update, the current installed WebUI exercises two failures:

1. `999.999.1000` has an invalid archive with a correct advertised size and hash. The
   real package manager must reject it, and its bounded raw diagnostics, nonzero
   exit status and failed state must remain visible after a page reload. A second
   click retries the same invalid release and must produce a new job/result.
2. `999.999.1001` is a valid test package with the current payload left byte-for-byte
   unchanged and a lifecycle script that stops the daemon, prints a unique marker
   containing literal HTML, and exits 7. IPK uses `preinst`. APK also fails its
   post-install/post-upgrade hooks because apk continues installation after a
   failing pre-hook. No harness restart is allowed to restore HTTP: the production
   updater must do that. The recovered process must have a new PID and the same
   executable hash; settings and rules must remain intact. The UI shows the marker
   as text and persists the failed result. This is a failed-install recovery test,
   not a package rollback claim: apk may commit the fixture's package DB metadata.

The failing package is created with `build-upgrade-fixture.py --hook-failure`;
APK uses the same SDK's host `apk mkpkg` and its matching fakeroot, with no third
daemon build. A system fakeroot can fail to preload into the SDK's host executable;
mixing those runtimes would make the fixture's ownership unreliable.
The standalone fakeroot invocation sets `STAGING_DIR_HOST` to this SDK's relocated
host directory, matching the environment which SDK make normally supplies.
The legacy synthetic-baseline mode is retained for standalone comparison tooling
and is not used by this WebUI gate. The relevant apk behavior is visible in the
[upstream database installer](https://github.com/alpinelinux/apk-tools/blob/v3.0.0/src/database.c)
(`apk_db_run_pending_script`, `apk_db_install_pkg`).

After every completed attempt (success, invalid archive, retry and failed hook),
the host reads the real guest `/tmp/mt-c-update-*` entries and requires none to
remain, including empty directories or dangling symlinks. It never deletes them
to satisfy the assertion. A bounded wait allows the detached installer's EXIT
trap to finish after the restarted daemon answers. The observations are saved in
`update-package-cleanup.json`; any residue fails the gate before the next attempt.
The bounded persistent attempt/result/output records are kept for UI diagnostics.
This gate does not claim cleanup after SIGKILL or loss of power.

The guest then tests administrative recovery with a genuinely missing
`iptables-save`, restores it, and runs the existing DHCP, DNS, all six rule types,
IPv4/IPv6 and real LAN forwarding checks. Startup recovery requires a new PID,
the actual routing-initialization error in settings, a live WebUI/update API and
unready routing; healthy routing must return after restoration.

## Reviewing CI evidence

Both smoke jobs retain evidence for seven days on success and failure. Download
artifacts named `router-emulator-smoke-24.10.8-aarch64_cortex-a53` and
`router-emulator-smoke-25.12.6-aarch64_cortex-a53` (the versions follow the matrix).
They contain baseline release provenance, current SDK source/package hashes,
failing-package provenance, TLS request paths, real serial output, Playwright
trace/screenshots/status JSON, `update-package-cleanup.json`, and `daemon-size.json` recording actual running ELF
sizes and hashes before/after the upgrade. They contain no CA private keys.

For a PR branch and its run ID:

```sh
gh run list --repo dan0102dan/mt-c --workflow ci.yml --branch BRANCH \
  --event pull_request --json databaseId,headSha,status,conclusion
gh run view RUN_ID --repo dan0102dan/mt-c --json jobs \
  --jq '.jobs[] | select(.name | contains("Build packages (aarch64_cortex-a53 / OpenWrt ")) | {name,databaseId,status,conclusion}'
gh run download RUN_ID --repo dan0102dan/mt-c \
  --pattern 'router-emulator-smoke-*-aarch64_cortex-a53' --dir emulator-evidence
```

On 2026-12-06 a local probe of the verified official v4.1 binary failed on
glibc 2.41 with GLIBC_2.42/GLIBC_2.43 loader errors. This is the same compatibility
case handled above: CI's normal same-release source build is required on Ubuntu
24.04 as well. Host helper tests and a successful asset download do not establish
that these real guest scenarios passed; only the completed integration jobs do.
