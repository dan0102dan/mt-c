#!/usr/bin/env python3
"""Verify an extracted package executable's ELF identity and dynamic loader.

This checks the packaged ELF without executing it or requiring target hardware.
Entware uses its /opt glibc loaders; OpenWrt uses architecture-specific musl
loaders. The SDK's CONFIG_TARGET_ARCH_PACKAGES check still owns CPU subtype
selection: ELF Machine alone cannot distinguish Cortex, MIPS or PowerPC cores.
"""

import argparse
import os
from pathlib import Path
import re
import subprocess
import sys
from typing import NamedTuple


class ELFError(RuntimeError):
    pass


class ABI(NamedTuple):
    elf_class: str
    endian: str
    machine: str
    interpreter: str
    arm_float: str | None = None


# These are ABI expectations, not the build matrix. Enabled targets live in
# config/. _kn adds Keenetic integration without changing the ELF ABI.
# Entware loader names: https://github.com/Entware/installer.sh/blob/master/generic.sh
ENTWARE_ABIS = {
    "aarch64-3.10": ABI("ELF64", "little", "AArch64", "/opt/lib/ld-linux-aarch64.so.1"),
    "armv7-3.2": ABI("ELF32", "little", "ARM", "/opt/lib/ld-linux.so.3", "soft"),
    "mips-3.4": ABI("ELF32", "big", "MIPS R3000", "/opt/lib/ld.so.1"),
    "mipsel-3.4": ABI("ELF32", "little", "MIPS R3000", "/opt/lib/ld.so.1"),
    "x64-3.2": ABI("ELF64", "little", "Advanced Micro Devices X86-64",
                   "/opt/lib/ld-linux-x86-64.so.2"),
}


# Loader names were checked against real OpenWrt package ELFs/libc IPKs, not
# inferred from package-name spelling. In particular Octeon/Malta64 are ELF64
# (n64), Pistachio uses hard-float mipsel, and e500 PowerPC uses powerpc-sf.
OPENWRT_ABIS = {
    "aarch64": ABI("ELF64", "little", "AArch64", "/lib/ld-musl-aarch64.so.1"),
    "arm": ABI("ELF32", "little", "ARM", "/lib/ld-musl-arm.so.1", "soft"),
    "armhf": ABI("ELF32", "little", "ARM", "/lib/ld-musl-armhf.so.1", "hard"),
    "armeb": ABI("ELF32", "big", "ARM", "/lib/ld-musl-armeb.so.1", "soft"),
    "i386": ABI("ELF32", "little", "Intel 80386", "/lib/ld-musl-i386.so.1"),
    "mips": ABI("ELF32", "big", "MIPS R3000", "/lib/ld-musl-mips-sf.so.1"),
    "mipsel": ABI("ELF32", "little", "MIPS R3000", "/lib/ld-musl-mipsel-sf.so.1"),
    "mipsel-hf": ABI("ELF32", "little", "MIPS R3000", "/lib/ld-musl-mipsel.so.1"),
    "mips64": ABI("ELF64", "big", "MIPS R3000", "/lib/ld-musl-mips64-sf.so.1"),
    "mips64el": ABI("ELF64", "little", "MIPS R3000", "/lib/ld-musl-mips64el-sf.so.1"),
    "powerpc": ABI("ELF32", "big", "PowerPC", "/lib/ld-musl-powerpc.so.1"),
    "powerpc-sf": ABI("ELF32", "big", "PowerPC", "/lib/ld-musl-powerpc-sf.so.1"),
    "powerpc64": ABI("ELF64", "big", "PowerPC64", "/lib/ld-musl-powerpc64.so.1"),
    "riscv64": ABI("ELF64", "little", "RISC-V", "/lib/ld-musl-riscv64.so.1"),
    "loongarch64": ABI("ELF64", "little", "LoongArch", "/lib/ld-musl-loongarch64.so.1"),
    "x86_64": ABI("ELF64", "little", "Advanced Micro Devices X86-64",
                  "/lib/ld-musl-x86_64.so.1"),
}


def abi_for(platform, target):
    if platform == "entware":
        abi = ENTWARE_ABIS.get(target.removesuffix("_kn"))
    elif platform == "openwrt":
        family = target.split("_", 1)[0]
        if target == "x86_64":
            family = "x86_64"
        elif family == "arm" and ("_neon" in target or "_vfp" in target):
            family = "armhf"
        elif target == "mipsel_24kc_24kf":
            family = "mipsel-hf"
        elif family in ("armeb", "powerpc", "powerpc64"):
            # Only confirmed new ABIs are accepted; other PowerPC/ARM variants
            # may change byte order, float convention or loader name.
            family = {
                "armeb_xscale": "armeb",
                "powerpc_464fp": "powerpc",
                "powerpc_8548": "powerpc-sf",
                "powerpc64_e5500": "powerpc64",
            }.get(target)
        abi = OPENWRT_ABIS.get(family) if "_" in target else None
    else:
        raise ELFError(f"unknown package platform: {platform}")
    if abi is None:
        raise ELFError(f"unknown {platform} target: {target}")
    return abi


def read_elf(binary):
    result = subprocess.run(
        ["readelf", "--wide", "--file-header", "--program-headers", "--", str(binary)],
        env={**os.environ, "LC_ALL": "C"}, capture_output=True, text=True,
    )
    if result.returncode:
        raise ELFError(f"readelf failed for {binary}: {result.stderr.strip()}")
    fields = {}
    for field in ("Class", "Data", "Machine", "Flags"):
        values = re.findall(rf"^\s*{field}:\s*(.+)$", result.stdout, re.MULTILINE)
        if len(values) != 1:
            raise ELFError(f"{binary}: expected one ELF {field} field, found {values!r}")
        fields[field] = values[0]
    interpreters = re.findall(
        r"^\s*\[Requesting program interpreter: ([^\]]+)\]\s*$",
        result.stdout, re.MULTILINE,
    )
    return fields, interpreters


def check_elf(binary, platform, target):
    abi = abi_for(platform, target)
    fields, interpreters = read_elf(binary)
    for field, expected in (
        ("Class", abi.elf_class),
        ("Data", f"2's complement, {abi.endian} endian"),
        ("Machine", abi.machine),
    ):
        if fields[field] != expected:
            raise ELFError(f"{target}: expected {field}={expected!r}, found {fields[field]!r}")
    if interpreters != [abi.interpreter]:
        raise ELFError(f"{target}: expected one PT_INTERP={abi.interpreter!r}, "
                       f"found {interpreters!r}")
    if abi.arm_float is not None:
        flags = int(fields["Flags"].split(",", 1)[0], 16)
        # AAELF32: HARD=0x400, SOFT=0x200. Both clear also means the base
        # (soft-float) calling convention, so requiring SOFT would reject it.
        hard, soft = bool(flags & 0x400), bool(flags & 0x200)
        if (hard and soft) or hard != (abi.arm_float == "hard"):
            raise ELFError(f"{target}: expected ARM {abi.arm_float}-float calling convention, "
                           f"found Flags={fields['Flags']!r}")
    return f"{abi.elf_class}, {abi.machine}, {abi.endian} endian, {abi.interpreter}"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--platform", choices=("entware", "openwrt"), required=True)
    parser.add_argument("--binary", type=Path, required=True)
    parser.add_argument("--target", required=True)
    args = parser.parse_args()
    try:
        identity = check_elf(args.binary, args.platform, args.target)
        print(f"PASS: {args.platform}/{args.target}: {identity}")
    except (ELFError, OSError, ValueError) as error:
        print(f"FAIL: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
