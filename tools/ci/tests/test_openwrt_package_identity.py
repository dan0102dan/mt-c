#!/usr/bin/env python3
"""Package metadata must agree with the declared architecture before upload."""

import importlib.util
import io
import json
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[3]
IPK_CHECK = ROOT / "tools/ci/check-openwrt-ipk-scripts.sh"
APK_CHECK = ROOT / "tools/ci/check-openwrt-apk.py"
SPEC = importlib.util.spec_from_file_location("check_openwrt_apk", APK_CHECK)
APK = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(APK)


def tar_bytes(files):
    result = io.BytesIO()
    with tarfile.open(fileobj=result, mode="w:gz") as archive:
        for name, payload in files:
            entry = tarfile.TarInfo(name)
            entry.size = len(payload)
            entry.mode = 0o755 if "postinst" in name else 0o644
            archive.addfile(entry, io.BytesIO(payload))
    return result.getvalue()


def ar_bytes(files):
    result = bytearray(b"!<arch>\n")
    for name, payload in files:
        result.extend(f"{name + '/':<16}{0:<12}{0:<6}{0:<6}{100644:<8}{len(payload):<10}`\n".encode())
        result.extend(payload)
        if len(payload) % 2:
            result.extend(b"\n")
    return result


class PackageIdentityTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="package-identity-")
        self.addCleanup(temporary.cleanup)
        self.directory = Path(temporary.name)

    def ipk(self, architecture="powerpc_8548", container="tar", extra="", control_count=1,
            hook=b"#!/bin/sh\ndefault_postinst \"$@\"\n"):
        control = ("Package: mt-c\nVersion: 1.0-1\n"
                   + (f"Architecture: {architecture}\n" if architecture is not None else "")
                   + extra).encode()
        control_files = [("./control", control)] * control_count + [("./postinst", hook)]
        files = [("debian-binary", b"2.0\n"), ("control.tar.gz", tar_bytes(control_files)),
                 ("data.tar.gz", tar_bytes([]))]
        package = self.directory / "mt-c_1.0-1_powerpc_8548.ipk"
        package.write_bytes(ar_bytes(files) if container == "ar" else tar_bytes(files))
        return package

    def check_ipk(self, package, expected="powerpc_8548"):
        command = ["sh", str(IPK_CHECK), str(package)]
        if expected is not None:
            command.append(expected)
        return subprocess.run(command, capture_output=True, text=True, timeout=10)

    def apk_tool(self, metadata, failure=False):
        info = self.directory / "metadata.json"
        info.write_text(metadata if isinstance(metadata, str) else json.dumps(metadata))
        tool = self.directory / "apk"
        tool.write_text(
            f"#!{sys.executable}\n"
            "import pathlib, sys\n"
            "assert sys.argv[1:4] == ['adbdump', '--format', 'json']\n"
            "assert pathlib.Path(sys.argv[4]).read_bytes() == b'candidate APK bytes'\n"
            f"sys.exit(9) if {failure!r} else None\n"
            f"print(pathlib.Path({str(info)!r}).read_text())\n"
        )
        tool.chmod(0o755)
        package = self.directory / "mt-c-1.0-r1.apk"
        package.write_bytes(b"candidate APK bytes")
        return package, tool

    def test_ipk_accepts_exact_metadata_in_ar_and_tar_containers(self):
        for container in ("ar", "tar"):
            with self.subTest(container=container):
                result = self.check_ipk(self.ipk(container=container))
                self.assertEqual(result.returncode, 0, result.stderr)

    def test_ipk_rejects_mislabeled_payload_despite_a_matching_filename(self):
        result = self.check_ipk(self.ipk(architecture="mips_24kc"))
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("expected 'powerpc_8548'", result.stderr)

    def test_ipk_requires_one_unambiguous_nonempty_architecture_field(self):
        for architecture, extra in ((None, ""), ("", ""),
                                    ("powerpc_8548", "Architecture: powerpc_8548\n")):
            with self.subTest(architecture=architecture, extra=extra):
                result = self.check_ipk(self.ipk(architecture=architecture, extra=extra))
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("exactly one nonempty Architecture", result.stderr)

    def test_ipk_rejects_missing_or_duplicate_control_file(self):
        for count in (0, 2):
            with self.subTest(count=count):
                result = self.check_ipk(self.ipk(control_count=count))
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("exactly one control file", result.stderr)

    def test_ipk_keeps_existing_maintainer_script_checks(self):
        result = self.check_ipk(self.ipk(hook=b"#!/bin/sh\ndefault_postinst\ndefault_postinst\n"))
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("default_postinst exactly once", result.stderr)
        result = self.check_ipk(self.ipk(), expected=None)
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_apk_uses_the_sdk_tool_and_accepts_exact_architecture(self):
        package, tool = self.apk_tool({"info": {"name": "mt-c", "arch": "powerpc64_e5500"}})
        APK.check_package(package, tool, "powerpc64_e5500")
        self.assertEqual(package.read_bytes(), b"candidate APK bytes")

    def test_apk_rejects_missing_wrong_or_non_string_architecture(self):
        for architecture in (None, "powerpc_8548", [], ""):
            with self.subTest(architecture=architecture):
                package, tool = self.apk_tool({"info": {"name": "mt-c", "arch": architecture}})
                with self.assertRaisesRegex(APK.PackageError, "APK architecture"):
                    APK.check_package(package, tool, "powerpc64_e5500")

    def test_apk_rejects_another_package_or_missing_info(self):
        for metadata in ({}, [], {"info": {"name": "other", "arch": "powerpc64_e5500"}}):
            with self.subTest(metadata=metadata):
                package, tool = self.apk_tool(metadata)
                with self.assertRaisesRegex(APK.PackageError, "expected an mt-c APK"):
                    APK.check_package(package, tool, "powerpc64_e5500")

    def test_apk_decode_failure_is_an_error(self):
        package, tool = self.apk_tool({"info": {"name": "mt-c", "arch": "powerpc64_e5500"}}, failure=True)
        with self.assertRaises(subprocess.CalledProcessError):
            APK.check_package(package, tool, "powerpc64_e5500")
        package, tool = self.apk_tool("not json")
        with self.assertRaises(ValueError):
            APK.check_package(package, tool, "powerpc64_e5500")

    def test_apk_cli_propagates_metadata_mismatch(self):
        package, tool = self.apk_tool({"info": {"name": "mt-c", "arch": "aarch64_generic"}})
        result = subprocess.run(
            [sys.executable, str(APK_CHECK), "--package", str(package), "--apk-tool", str(tool),
             "--expected-architecture", "powerpc64_e5500"],
            capture_output=True, text=True, timeout=10,
        )
        self.assertEqual(result.returncode, 1)
        self.assertIn("FAIL:", result.stderr)


if __name__ == "__main__":
    unittest.main(verbosity=2)
