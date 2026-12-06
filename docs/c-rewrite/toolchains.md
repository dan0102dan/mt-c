# Toolchains and ABI matrix

The authoritative target list is **generated from `config/entware/*.config`
and `config/openwrt/*.config`** — never hand-maintained. Regenerate with:

```sh
python3 tools/ci/build-matrix.py
```

Current coverage and device examples are documented in
[package compatibility](../package-compatibility.md). The release matrix is
validated from the config files; each declared combination must produce a
package. The ABI tables below retain historical Go-port reference values,
not a second list of enabled CI targets.

## Entware (glibc)

Rules (spec §9.1): use the Entware glibc toolchain/sysroot for each target;
never musl, never host headers/libs, never static glibc.
Toolchains: Entware builds with its own GCC toolchains
(http://bin.entware.net / entware/toolchain-* docker images provide
`toolchain-<arch>` tarballs with sysroot).

| TARGET | Historical GOARCH | C triplet (Entware toolchain) | Endian | Float ABI | Min kernel | libc | Notes |
|---|---|---|---|---|---|---|---|
| aarch64-3.10 | arm64 | aarch64-openwrt-linux-gnu | LE | hard (fp default) | 3.10 | glibc 2.27 (Entware std) | |
| aarch64-3.10_kn | arm64 | aarch64-openwrt-linux-gnu | LE | hard | 3.10 | glibc | + `entware_kn`: Keenetic RCI, ignored ifaces, ndm hook, dep socat |
| armv7-3.2 | arm GOARM=7,softfloat | arm-openwrt-linux-gnueabi | LE | **soft-float** (GOARM softfloat ⇒ `-mfloat-abi=soft` expected — verify against Entware armv7sf toolchain) | 3.2 | glibc | |
| mips-3.4 | mips softfloat | mips-openwrt-linux-gnu | **BE** | soft | 3.4 | glibc | big-endian! |
| mips-3.4_kn | mips softfloat | mips-openwrt-linux-gnu | BE | soft | 3.4 | glibc | `_kn` |
| mipsel-3.4 | mipsle softfloat | mipsel-openwrt-linux-gnu | LE | soft | 3.4 | glibc | |
| mipsel-3.4_kn | mipsle softfloat | mipsel-openwrt-linux-gnu | LE | soft | 3.4 | glibc | `_kn`; default `.config.example` target |

Action items (Phase 1): pin exact Entware toolchain tarball versions +
sysroot glibc version per target and record dynamic linker paths
(`/opt/lib/ld-*`); Entware userspace lives under `/opt`, binaries link with
`-Wl,--dynamic-linker=/opt/lib/ld-…` and rpath `/opt/lib` (verify against an
existing Entware C package, e.g. how Entware builds `iptables`).
Kernel 3.2/3.4 floors: avoid post-3.4 syscalls or provide fallbacks —
epoll ✓ (2.6), timerfd ✓ (2.6.25), signalfd ✓, eventfd ✓,
`getrandom` ✗ (3.17+ — need /dev/urandom fallback),
`renameat2`/`copy_file_range` — do not use.

`_kn` differences are **software** (build tag features + socat dep), same
ABI as the non-`_kn` sibling.

## OpenWrt (musl)

Rules (spec §9.2): official OpenWrt SDK per release/target; use
`TARGET_CC/TARGET_CFLAGS/TARGET_LDFLAGS` + staging sysroot; never host
glibc. OpenWrt arch names below are package-arch names, each maps to an SDK
(target/subtarget). Each config pins the supported releases and SDK mapping.
The binary must match the firmware's architecture and dependency ABI;
compilation alone does not prove every device's runtime compatibility.

| TARGET (pkg arch) | GOARCH/GOARM | Triplet (musl) | Endian | FPU | Notes |
|---|---|---|---|---|---|
| aarch64_cortex-a53 | arm64 | aarch64-openwrt-linux-musl | LE | fp | mt7622/ipq etc. |
| aarch64_cortex-a72 | arm64 | aarch64-openwrt-linux-musl | LE | fp | |
| aarch64_cortex-a76 | arm64 | aarch64-openwrt-linux-musl | LE | fp | newer SDKs only |
| aarch64_generic | arm64 | aarch64-openwrt-linux-musl | LE | fp | |
| arm_arm1176jzf-s_vfp | arm GOARM=6 | arm-openwrt-linux-muslgnueabi | LE | vfp | armv6 |
| arm_arm926ej-s | arm GOARM=5 | arm-openwrt-linux-muslgnueabi | LE | soft | armv5te |
| arm_cortex-a15_neon-vfpv4 | arm GOARM=7 | …-muslgnueabihf-like (per SDK) | LE | neon-vfpv4 | |
| arm_cortex-a5_vfpv4 | arm GOARM=7 | | LE | vfpv4 | |
| arm_cortex-a7 | arm GOARM=5 | | LE | soft (no FPU variant) | note: Go uses GOARM=5 here |
| arm_cortex-a7_neon-vfpv4 | arm GOARM=7 | | LE | neon | most common (mt7620-class successors) |
| arm_cortex-a7_vfpv4 | arm GOARM=7 | | LE | vfpv4 | |
| arm_cortex-a8_vfpv3 | arm GOARM=7 | | LE | vfpv3 | |
| arm_cortex-a9 | arm GOARM=5 | | LE | soft | |
| arm_cortex-a9_neon | arm GOARM=7 | | LE | neon | |
| arm_cortex-a9_vfpv3-d16 | arm GOARM=7 | | LE | vfpv3-d16 | |
| arm_fa526 | arm GOARM=5 | | LE | soft | armv4! oldest ARM — check compiler min arch |
| arm_xscale | arm GOARM=5 | | LE | soft | armv5 |
| i386_pentium-mmx | 386 | i486-openwrt-linux-musl | LE | x87 | 32-bit x86 |
| i386_pentium4 | 386 | | LE | sse2 | |
| loongarch64_generic | loong64 | loongarch64-openwrt-linux-musl | LE | fp | newest SDKs; no UPX today |
| mips64_mips64r2 | mips64 | mips64-openwrt-linux-musl | **BE** | | n64 ABI; no UPX today |
| mips64_octeonplus | mips64 | | BE | | |
| mips64el_mips64r2 | mips64le | | LE | | |
| mips_24kc | mips softfloat | mips-openwrt-linux-musl | **BE** | soft | ath79 etc. — very common |
| mips_4kec | mips softfloat | | BE | soft | |
| mips_mips32 | mips softfloat | | BE | soft | |
| mipsel_24kc | mipsle softfloat | mipsel-openwrt-linux-musl | LE | soft | mt76x8 — very common |
| mipsel_24kc_24kf | mipsle softfloat | | LE | 24kf FPU | |
| mipsel_74kc | mipsle softfloat | | LE | soft | |
| mipsel_mips32 | mipsle softfloat | | LE | soft | |
| riscv64_generic | riscv64 | riscv64-openwrt-linux-musl | LE | fp | no UPX today |
| x86_64 | amd64 | x86_64-openwrt-linux-musl | LE | | |

Init system: procd (all OpenWrt). Package formats: `.ipk` (≤24.10, opkg)
**and** `.apk` (≥25.12) built from the same rootfs — unchanged by the C port.

## Cross-cutting ABI/portability requirements for C code

- Endianness: mips/mips64 are big-endian — all wire I/O via explicit
  byte-order helpers (`be16toh`/manual shifts); no struct-cast onto DNS or
  netlink payloads (netlink headers via libmnl handle alignment).
- 32-bit: `time_t` is 32-bit on some targets (musl 32-bit uses 64-bit
  time_t since musl 1.2 — OpenWrt ≥21 yes; Entware glibc 32-bit is
  **32-bit time_t** — avoid storing epoch in `long`, use `int64_t`).
- Unaligned access: fatal/slow on mips/armv5 — no unaligned loads
  (memcpy for multi-byte reads).
- Softfloat: avoid double-heavy hot paths (TTL math in integers).
- Syscalls: floor = kernel 3.2/3.4 (Entware); guard `getrandom`,
  `SO_REUSEPORT` (3.9 — ok), `TCP_FASTOPEN` (don't use), `epoll` fine.
- No `-march=native`; per-target flags come from the SDK/toolchain.
- Dynamic linking against feed libs; `-O2`; LTO optional per-target after
  validation; `-Werror` only in CI after warning cleanup.

## Build-matrix policy

`config/` is the only enabled-target list. `tools/ci/build-matrix.py` checks
literal platform/target identity, required OpenWrt metadata, pinned releases
and duplicate combinations. Unsupported release/architecture combinations are
not scheduled. A declared SDK that disappears or reports a different package
architecture fails the build, as does a missing output package.

Entware uses `ownik/gh-action-entware-sdk`, pinned by commit in
`.github/workflows/build.yml`. Its selected SDK archive is digest-verified
and cached by the action. These are unofficial builds of the Entware GCC
8.4.0/glibc 2.27 SDK. Both generic and Keenetic variants are compiled through
the same temporary feed recipe. The ELF check requires the target's class,
machine, byte order and exact `/opt/lib` interpreter. ARMv7 uses
`ld-linux.so.3`; x64 uses `ld-linux-x86-64.so.2`.

OpenWrt uses the declared release SDK, its target compiler flags and staging
sysroot. Its package architecture, resolved from `CONFIG_TARGET_ARCH_PACKAGES`
or the SDK staging directory, must exactly match the config.
Package formats follow the release family: 24.10 uses IPK/opkg; 25.12 and
snapshots use APK. Stable Malta SDKs exist without a `profiles.json` file;
its absence is not evidence that an SDK or package architecture is missing.
See D-96 for the correction to the earlier discovery policy.

OpenWrt dependency recipes are installed and compiled explicitly (`yaml`,
`pcre2`, `libmnl`, `curl`). cJSON remains an in-tree SDK package pinned to its
source tag and linked privately; the other feed libraries remain shared.
No host-glibc binary is substituted for an SDK build. Each package must pass
its package metadata and ELF checks before it is uploaded. Release and manual
release builds attach each completed package immediately, without waiting for
other architectures or independent test jobs. A failed job keeps CI red but
does not cancel the other package builds or remove already uploaded assets.
PR and maintained-branch push builds also run the two OpenWrt installation
and upgrade checks in Router Emulator; their packages remain Actions artifacts.

## UPX

The C backend does not use UPX. The measurements below record the Phase 8
decision; references to the former Go build describe that historical audit.
Package size remains a non-goal.

**Measured (Phase 8, host x86_64, `magitrickled-c`, 266,520 → 98,652 bytes,
37.01% ratio with `upx -9 --lzma`)**: 30-run average wall-clock startup
(exec → daemon's early-exit path, identical workload both variants) was
**13.4 ms plain vs 21.6 ms UPX-compressed — UPX adds ~8 ms (~62%) to every
process start**, consistent across two independent 20/30-run batches.
Peak RSS was statistically indistinguishable (10.84 MB plain vs 10.83 MB
UPX, 10-run average each) — at this binary size (hundreds of KB, not the Go
binary's ~10 MB), RSS is dominated by the dynamically-linked shared
libraries (libc, libyaml, PCRE2, libmnl, cJSON, libcurl + libcurl's own
TLS/auth dependency chain), not by the executable's own resident image, so
UPX's "whole image resident" cost barely registers against that baseline —
but the decompression-at-exec cost is pure, unconditional latency with **no
offsetting benefit**: 168 KB of on-disk savings is noise against a package
already dominated by the frontend's `dist/` assets. **Decision: drop UPX
for the C backend** — confirmed by measurement, not just the a priori
expectation above. The root Makefile already reflects this: `BACKEND=c`'s
build step (`Makefile`'s `build-backend-$(UNIQUE_NAME)` recipe) has never
invoked `upx` — only the `BACKEND=go` branch does — so no Makefile change
was needed to act on this decision, only to confirm it was the right one.
