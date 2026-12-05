#!/usr/bin/env python3
"""Check package ABI gates with real readelf and the evaluated Entware recipe.

The foreign ELF fixtures are data, never executed. A native compiler smoke
also checks an ordinary linked executable; no target SDK or download is needed.
"""

import importlib.util
from pathlib import Path
import platform
import re
import shlex
import struct
import subprocess
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[3]
SCRIPT = ROOT / "tools/ci/check-package-elf.py"
SPEC = importlib.util.spec_from_file_location("package_elf", SCRIPT)
elf = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(elf)

# Independent ELF fixtures use the standard ELF numeric identifiers. readelf,
# rather than the checker, decodes these bytes and their PT_INTERP segments.
TARGETS = (
    ("aarch64-3.10", 2, 1, 183, "/opt/lib/ld-linux-aarch64.so.1"),
    ("armv7-3.2", 1, 1, 40, "/opt/lib/ld-linux.so.3"),
    ("mips-3.4", 1, 2, 8, "/opt/lib/ld.so.1"),
    ("mipsel-3.4", 1, 1, 8, "/opt/lib/ld.so.1"),
    ("x64-3.2", 2, 1, 62, "/opt/lib/ld-linux-x86-64.so.2"),
)
KEENETIC = {"aarch64-3.10", "mips-3.4", "mipsel-3.4"}

OPENWRT_TARGETS = (
    ("aarch64_cortex-a53", 2, 1, 183, "/lib/ld-musl-aarch64.so.1", 0),
    ("arm_cortex-a7", 1, 1, 40, "/lib/ld-musl-arm.so.1", 0x5000200),
    ("arm_cortex-a9_neon", 1, 1, 40, "/lib/ld-musl-armhf.so.1", 0x5000400),
    ("armeb_xscale", 1, 2, 40, "/lib/ld-musl-armeb.so.1", 0x5000200),
    ("i386_pentium4", 1, 1, 3, "/lib/ld-musl-i386.so.1", 0),
    ("mips_24kc", 1, 2, 8, "/lib/ld-musl-mips-sf.so.1", 0),
    ("mipsel_24kc", 1, 1, 8, "/lib/ld-musl-mipsel-sf.so.1", 0),
    ("mipsel_24kc_24kf", 1, 1, 8, "/lib/ld-musl-mipsel.so.1", 0),
    ("mips64_mips64r2", 2, 2, 8, "/lib/ld-musl-mips64-sf.so.1", 0),
    ("mips64_octeonplus", 2, 2, 8, "/lib/ld-musl-mips64-sf.so.1", 0),
    ("mips64el_mips64r2", 2, 1, 8, "/lib/ld-musl-mips64el-sf.so.1", 0),
    ("powerpc_464fp", 1, 2, 20, "/lib/ld-musl-powerpc.so.1", 0),
    ("powerpc_8548", 1, 2, 20, "/lib/ld-musl-powerpc-sf.so.1", 0),
    ("powerpc64_e5500", 2, 2, 21, "/lib/ld-musl-powerpc64.so.1", 2),
    ("riscv64_generic", 2, 1, 243, "/lib/ld-musl-riscv64.so.1", 0),
    ("loongarch64_generic", 2, 1, 258, "/lib/ld-musl-loongarch64.so.1", 0),
    ("x86_64", 2, 1, 62, "/lib/ld-musl-x86_64.so.1", 0),
)


def executable(elf_class, endian, machine, interpreters, flags=0):
    order = "<" if endian == 1 else ">"
    header_format = order + ("HHIIIIIHHHHHH" if elf_class == 1 else "HHIQQQIHHHHHH")
    program_format = order + ("IIIIIIII" if elf_class == 1 else "IIQQQQQQ")
    header_size = 16 + struct.calcsize(header_format)
    program_size = struct.calcsize(program_format)
    identity = b"\x7fELF" + bytes([elf_class, endian, 1]) + bytes(9)
    header = struct.pack(header_format, 2, machine, 1, 0, header_size, 0, flags,
                         header_size, program_size, len(interpreters), 0, 0, 0)
    offset = header_size + program_size * len(interpreters)
    programs, contents = bytearray(), bytearray()
    for interpreter in interpreters:
        body = interpreter.encode("ascii") + b"\0"
        fields = ((3, offset, 0, 0, len(body), len(body), 4, 1) if elf_class == 1
                  else (3, 4, offset, 0, 0, len(body), len(body), 1))
        programs.extend(struct.pack(program_format, *fields))
        contents.extend(body)
        offset += len(body)
    return identity + header + programs + contents


class PackageELFTest(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="mt-c-package-elf-")
        self.addCleanup(temporary.cleanup)
        self.directory = Path(temporary.name)
        self.binary = self.directory / "magitrickled"

    def write_elf(self, elf_class=1, endian=1, machine=40,
                  interpreters=("/opt/lib/ld-linux.so.3",), flags=0):
        self.binary.write_bytes(executable(elf_class, endian, machine, interpreters, flags))

    def test_all_five_abis_and_existing_keenetic_variants(self):
        for target, elf_class, endian, machine, interpreter in TARGETS:
            self.write_elf(elf_class, endian, machine, (interpreter,))
            variants = (target, target + "_kn") if target in KEENETIC else (target,)
            for variant in variants:
                with self.subTest(target=variant):
                    identity = elf.check_elf(self.binary, "entware", variant)
                    self.assertIn(interpreter, identity)

    def test_class_machine_and_byte_order_are_independently_required(self):
        for field, settings in (
            ("Class", {"elf_class": 2}),
            ("Machine", {"machine": 62}),
            ("Data", {"endian": 2}),
        ):
            with self.subTest(field=field):
                self.write_elf(**settings)
                with self.assertRaisesRegex(elf.ELFError, f"expected {field}="):
                    elf.check_elf(self.binary, "entware", "armv7-3.2")

    def test_mips_endianness_is_not_interchangeable(self):
        self.write_elf(1, 2, 8, ("/opt/lib/ld.so.1",))
        with self.assertRaisesRegex(elf.ELFError, "expected Data="):
            elf.check_elf(self.binary, "entware", "mipsel-3.4")

    def test_arm_and_x64_reject_the_former_mips_loader(self):
        for target, elf_class, endian, machine, _ in (TARGETS[1], TARGETS[4]):
            with self.subTest(target=target):
                self.write_elf(elf_class, endian, machine, ("/opt/lib/ld.so.1",))
                with self.assertRaisesRegex(elf.ELFError, "expected one PT_INTERP="):
                    elf.check_elf(self.binary, "entware", target)

    def test_host_glibc_and_openwrt_musl_loaders_are_rejected(self):
        for interpreter in ("/lib/ld-linux.so.3", "/lib/ld-musl-arm.so.1",
                            "/opt/lib/ld-linux.so.3.wrong"):
            with self.subTest(interpreter=interpreter):
                self.write_elf(interpreters=(interpreter,))
                with self.assertRaisesRegex(elf.ELFError, "expected one PT_INTERP="):
                    elf.check_elf(self.binary, "entware", "armv7-3.2")

    def test_static_or_duplicate_interpreters_are_rejected(self):
        for interpreters in ((), ("/opt/lib/ld-linux.so.3",) * 2):
            with self.subTest(interpreters=interpreters):
                self.write_elf(interpreters=interpreters)
                with self.assertRaisesRegex(elf.ELFError, "expected one PT_INTERP="):
                    elf.check_elf(self.binary, "entware", "armv7-3.2")

    def test_unknown_and_openwrt_architectures_fail_closed(self):
        self.write_elf()
        for target in ("armv5-3.2", "x86_64", "armv7-3.2_unknown", ""):
            with self.subTest(target=target):
                with self.assertRaisesRegex(elf.ELFError, "unknown entware target"):
                    elf.check_elf(self.binary, "entware", target)

    def test_non_elf_and_truncated_files_are_rejected(self):
        for payload in (b"not an ELF", b"\x7fELF\x01\x01\x01"):
            with self.subTest(payload=payload):
                self.binary.write_bytes(payload)
                with self.assertRaisesRegex(elf.ELFError, "readelf failed"):
                    elf.check_elf(self.binary, "entware", "armv7-3.2")

    def test_cli_reports_a_useful_failure_and_success(self):
        self.write_elf()
        command = [sys.executable, str(SCRIPT), "--platform", "entware",
                   "--binary", str(self.binary), "--target"]
        good = subprocess.run(command + ["armv7-3.2"], capture_output=True, text=True)
        self.assertEqual(good.returncode, 0, good.stderr)
        self.assertIn("PASS: entware/armv7-3.2", good.stdout)
        bad = subprocess.run(command + ["x64-3.2"], capture_output=True, text=True)
        self.assertEqual(bad.returncode, 1, bad.stdout)
        self.assertIn("FAIL: x64-3.2: expected Class=", bad.stderr)
        self.assertNotIn("Traceback", bad.stderr)

    @unittest.skipUnless(platform.machine() == "x86_64", "native compiler smoke needs an x64 host")
    def test_native_compiler_executable_uses_the_requested_entware_loader(self):
        result = subprocess.run(
            ["cc", "-x", "c", "-", "-o", str(self.binary),
             "-Wl,--dynamic-linker=/opt/lib/ld-linux-x86-64.so.2"],
            input="int main(void) { return 0; }\n", capture_output=True, text=True,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("ELF64", elf.check_elf(self.binary, "entware", "x64-3.2"))

    def test_every_enabled_package_target_has_an_elf_policy(self):
        for platform_name in ("entware", "openwrt"):
            for config in (ROOT / "config" / platform_name).glob("*.config"):
                with self.subTest(config=config.name):
                    target = re.findall(r"^TARGET=(\S+)$", config.read_text(), re.MULTILINE)
                    self.assertEqual(1, len(target))
                    self.assertTrue(elf.abi_for(platform_name, target[0]).interpreter)

    def test_openwrt_abis_use_their_exact_musl_loader(self):
        for target, elf_class, endian, machine, interpreter, flags in OPENWRT_TARGETS:
            with self.subTest(target=target):
                self.write_elf(elf_class, endian, machine, (interpreter,), flags)
                self.assertIn(interpreter, elf.check_elf(self.binary, "openwrt", target))

    def test_openwrt_rejects_a_musl_loader_for_another_abi(self):
        for target, elf_class, endian, machine, _, flags in OPENWRT_TARGETS:
            with self.subTest(target=target):
                self.write_elf(elf_class, endian, machine,
                               ("/lib/ld-musl-wrong.so.1",), flags)
                with self.assertRaisesRegex(elf.ELFError, "expected one PT_INTERP="):
                    elf.check_elf(self.binary, "openwrt", target)

    def test_new_openwrt_big_endian_families_reject_little_endian(self):
        for target, elf_class, endian, machine, interpreter, flags in OPENWRT_TARGETS:
            if target not in ("armeb_xscale", "powerpc_464fp", "powerpc_8548",
                               "powerpc64_e5500"):
                continue
            with self.subTest(target=target):
                self.write_elf(elf_class, 1, machine, (interpreter,), flags)
                with self.assertRaisesRegex(elf.ELFError, "expected Data="):
                    elf.check_elf(self.binary, "openwrt", target)

    def test_octeon_does_not_accept_the_n32_abi(self):
        for elf_class, interpreter in (
            (1, "/lib/ld-musl-mips64-sf.so.1"),
            (2, "/lib/ld-musl-mipsn32-sf.so.1"),
        ):
            with self.subTest(elf_class=elf_class, interpreter=interpreter):
                self.write_elf(elf_class, 2, 8, (interpreter,))
                with self.assertRaises(elf.ELFError):
                    elf.check_elf(self.binary, "openwrt", "mips64_octeonplus")

    def test_arm_float_calling_convention_is_checked_independently_of_the_loader(self):
        for platform_name, target, interpreter, bad_flags in (
            ("entware", "armv7-3.2", "/opt/lib/ld-linux.so.3", 0x5000400),
            ("entware", "armv7-3.2", "/opt/lib/ld-linux.so.3", 0x5000600),
            ("openwrt", "arm_cortex-a7", "/lib/ld-musl-arm.so.1", 0x5000400),
            ("openwrt", "arm_cortex-a9_neon", "/lib/ld-musl-armhf.so.1", 0x5000200),
            ("openwrt", "arm_cortex-a9_neon", "/lib/ld-musl-armhf.so.1", 0x5000000),
        ):
            with self.subTest(platform=platform_name, target=target, flags=bad_flags):
                self.write_elf(interpreters=(interpreter,), flags=bad_flags)
                with self.assertRaisesRegex(elf.ELFError, "expected ARM .* calling convention"):
                    elf.check_elf(self.binary, platform_name, target)
        # AAELF32 explicitly allows an implicit base convention (neither bit).
        self.write_elf(flags=0x5000000)
        self.assertIn("ARM", elf.check_elf(self.binary, "entware", "armv7-3.2"))

    def test_unknown_openwrt_abis_and_platforms_fail_closed(self):
        self.write_elf()
        for target in ("powerpc_8540", "powerpc64le_power10", "sparc_generic", "armv7-3.2"):
            with self.subTest(target=target):
                with self.assertRaisesRegex(elf.ELFError, "unknown openwrt target"):
                    elf.check_elf(self.binary, "openwrt", target)
        with self.assertRaisesRegex(elf.ELFError, "unknown package platform"):
            elf.check_elf(self.binary, "linux", "armv7-3.2")

    def test_sdk_recipe_passes_the_loader_to_the_backend_for_every_target(self):
        sdk = self.directory / "sdk"
        sdk.mkdir()
        (sdk / "rules.mk").write_text(
            "INCLUDE_DIR:=$(CURDIR)\nBUILD_DIR:=$(CURDIR)/build\n"
            "STAGING_DIR:=$(CURDIR)/staging\n"
        )
        (sdk / "package.mk").write_text("")
        recipe = (ROOT / "tools/ci/entware-package/Makefile").read_text()
        (sdk / "Makefile").write_text(recipe + "\nfixture-compile:\n\t$(Build/Compile)\n"
                                     "\t@printf '%s\\n' '$(PKGARCH)' > package-arch\n")
        backend = sdk / "build/mt-c-1.2.3/src/backend-c"
        backend.mkdir(parents=True)
        (backend / "Makefile").write_text(
            "all:\n\t@printf '%s\\n' '$(LDFLAGS_EXTRA)' > link-flags\n"
            "\t@printf '%s\\n' '$(ENTWARE_KN)' > keenetic\n"
        )
        for target, _, _, _, interpreter in TARGETS:
            variants = (target, target + "_kn") if target in KEENETIC else (target,)
            for variant in variants:
                with self.subTest(target=variant):
                    (sdk / "version.mk").write_text(
                        "MAGITRICKLE_VERSION:=1.2.3\nMAGITRICKLE_RELEASE:=1\n"
                        f"MAGITRICKLE_TARGET:={variant}\n"
                    )
                    result = subprocess.run(
                        ["make", "-s", "fixture-compile", f"TOPDIR={sdk}"], cwd=sdk,
                        capture_output=True, text=True,
                    )
                    self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                    flags = shlex.split((backend / "link-flags").read_text())
                    self.assertEqual([f"-Wl,--dynamic-linker={interpreter}"],
                                     [flag for flag in flags if "--dynamic-linker=" in flag])
                    self.assertIn("-Wl,-rpath,/opt/lib", flags)
                    self.assertEqual(variant, (sdk / "package-arch").read_text().strip())
                    self.assertEqual("1" if variant.endswith("_kn") else "",
                                     (backend / "keenetic").read_text().strip())


if __name__ == "__main__":
    unittest.main()
