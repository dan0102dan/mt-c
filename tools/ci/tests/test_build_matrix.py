#!/usr/bin/env python3
"""A declared package must either appear in the matrix or fail preparation."""

import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[3]
SCRIPT = ROOT / "tools/ci/build-matrix.py"
SPEC = importlib.util.spec_from_file_location("build_matrix", SCRIPT)
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)


class MatrixTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="build-matrix-")
        self.addCleanup(temporary.cleanup)
        self.configs = Path(temporary.name) / "config"

    def config(self, name, platform="openwrt", releases="24.10.8 25.12.6",
               target="fixture", subtarget="generic", extra=""):
        directory = self.configs / platform
        directory.mkdir(parents=True, exist_ok=True)
        path = directory / f"{name}.config"
        contents = f"PLATFORM={platform}\nTARGET={name}\n"
        if platform == "openwrt":
            contents += (f'OPENWRT_RELEASES="{releases}"\n'
                         f"OPENWRT_TARGET={target}\nOPENWRT_SUBTARGET={subtarget}\n")
        path.write_text(contents + extra)
        return path

    def test_only_explicit_pairs_are_built_with_their_mapping(self):
        self.config("old_arch", releases="24.10.8", target="old", subtarget="board")
        self.config("new_arch", releases="25.12.6", target="new")
        self.config("shared_arch")
        matrix = MODULE.build_matrix(self.configs)
        pairs = {(item["name"], item["openwrt_version"], item["package_ext"]) for item in matrix}
        self.assertEqual(pairs, {
            ("old_arch", "24.10.8", "ipk"), ("new_arch", "25.12.6", "apk"),
            ("shared_arch", "24.10.8", "ipk"), ("shared_arch", "25.12.6", "apk"),
        })
        old = next(item for item in matrix if item["name"] == "old_arch")
        self.assertEqual((old["openwrt_target"], old["openwrt_subtarget"]), ("old", "board"))

    def test_new_target_needs_no_second_hardcoded_arch_list(self):
        self.config("new_cpu_family", releases="25.12.6", target="new-soc", subtarget="board_2")
        matrix = MODULE.build_matrix(self.configs)
        self.assertEqual(len(matrix), 1)
        self.assertEqual(matrix[0]["name"], "new_cpu_family")
        self.assertEqual(matrix[0]["openwrt_target"], "new-soc")

    def test_snapshot_priority_does_not_remove_stable_variants(self):
        self.config("expensive_arch", releases="24.10.8 25.12.6 snapshot")
        self.config("another_arch", releases="25.12.6")
        matrix = MODULE.build_matrix(self.configs)
        self.assertEqual(len(matrix), 4)
        self.assertEqual(matrix[0]["openwrt_version"], "snapshot")
        self.assertEqual(matrix[0]["package_ext"], "apk")
        self.assertEqual({row["openwrt_version"] for row in matrix
                          if row["name"] == "expensive_arch"}, {"24.10.8", "25.12.6", "snapshot"})

    def test_entware_flavor_reuses_its_base_sdk(self):
        self.config("mipsel-3.4_kn", platform="entware")
        self.config("x64-3.2", platform="entware")
        matrix = MODULE.build_matrix(self.configs)
        self.assertEqual({row["entware_arch"] for row in matrix}, {"mipsel-3.4", "x64-3.2"})
        self.assertTrue(all(row["package_ext"] == "ipk" and not row["openwrt_version"] for row in matrix))
        self.assertIn("mipsel-3.4_kn", {row["name"] for row in matrix})

    def test_missing_mapping_fails_instead_of_dropping_new_config(self):
        self.config("x64-3.2", platform="entware")
        path = self.config("new_arch")
        path.write_text("PLATFORM=openwrt\nTARGET=new_arch\n")
        with self.assertRaisesRegex(MODULE.ConfigError, "missing .*OPENWRT_RELEASES"):
            MODULE.build_matrix(self.configs)

    def test_duplicate_releases_and_unknown_release_lines_fail(self):
        for releases in ("24.10.8 24.10.8", "latest", "25.12", "26.01.0", ""):
            with self.subTest(releases=releases):
                self.config("arch", releases=releases)
                with self.assertRaises(MODULE.ConfigError):
                    MODULE.build_matrix(self.configs)

    def test_unsafe_or_incomplete_sdk_mapping_fails(self):
        for target, subtarget in (("../target", "generic"), ("target", "../generic"),
                                  ("target", ""), ("target;false", "generic")):
            with self.subTest(target=target, subtarget=subtarget):
                self.config("arch", target=target, subtarget=subtarget)
                with self.assertRaisesRegex(MODULE.ConfigError, "SDK mapping|missing"):
                    MODULE.build_matrix(self.configs)

    def test_duplicate_fields_or_shell_commands_cannot_change_metadata(self):
        for extra in ("TARGET=other\n", "echo surprise\n", "OPENWRT_RELESES=24.10.8\n"):
            with self.subTest(extra=extra):
                self.config("arch", extra=extra)
                with self.assertRaises(MODULE.ConfigError):
                    MODULE.build_matrix(self.configs)

    def test_filename_and_declared_identity_must_agree(self):
        path = self.config("arch")
        for field, wrong in (("TARGET", "other"), ("PLATFORM", "entware")):
            self.config("arch")
            current = "arch" if field == "TARGET" else "openwrt"
            path.write_text(path.read_text().replace(f"{field}={current}", f"{field}={wrong}"))
            with self.subTest(field=field), self.assertRaisesRegex(MODULE.ConfigError, "PLATFORM/TARGET"):
                MODULE.build_matrix(self.configs)

    def test_unknown_platform_and_empty_catalog_fail(self):
        with self.assertRaisesRegex(MODULE.ConfigError, "No build configs"):
            MODULE.build_matrix(self.configs)
        self.config("arch", platform="unmapped")
        with self.assertRaisesRegex(MODULE.ConfigError, "unsupported platform"):
            MODULE.build_matrix(self.configs)

    def test_github_output_and_summary_describe_the_same_complete_matrix(self):
        self.config("arch", releases="25.12.6")
        output = self.configs.parent / "output"
        summary = self.configs.parent / "summary"
        result = subprocess.run(
            [sys.executable, str(SCRIPT), "--config-dir", str(self.configs),
             "--github-output", str(output), "--summary", str(summary)],
            capture_output=True, text=True, timeout=10,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        key, value = output.read_text().strip().split("=", 1)
        self.assertEqual(key, "configs")
        self.assertEqual(json.loads(value), MODULE.build_matrix(self.configs))
        self.assertIn("1 declared combinations", summary.read_text())
        self.assertIn("`fixture/generic`", summary.read_text())

    def test_failure_never_emits_a_partial_github_matrix(self):
        self.config("x64-3.2", platform="entware")
        self.config("broken", releases="latest")
        output = self.configs.parent / "output"
        result = subprocess.run(
            [sys.executable, str(SCRIPT), "--config-dir", str(self.configs), "--github-output", str(output)],
            capture_output=True, text=True, timeout=10,
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse(output.exists())

    def test_every_repository_config_is_present_and_renamed_archs_are_scoped(self):
        matrix = MODULE.build_matrix()
        expected = {(path.parent.name, path.stem) for path in (ROOT / "config").glob("*/*.config")}
        self.assertEqual({(row["platform"], row["name"]) for row in matrix}, expected)
        identities = [(row["platform"], row["name"], row["openwrt_version"]) for row in matrix]
        self.assertEqual(len(identities), len(set(identities)))
        for arch, family in (("mips_4kec", "24.10."), ("riscv64_riscv64", "24.10."),
                             ("riscv64_generic", "25.12.")):
            rows = [row for row in matrix if row["platform"] == "openwrt" and row["name"] == arch]
            self.assertTrue(rows, arch)
            self.assertTrue(all(row["openwrt_version"].startswith(family) for row in rows), rows)


if __name__ == "__main__":
    unittest.main(verbosity=2)
