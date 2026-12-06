#!/usr/bin/env python3
"""Source staging/verification gates only: no SDK compiler or network."""
import hashlib
import importlib.util
import io
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch


SCRIPT = Path(__file__).resolve().parents[1] / "build-emulator-package.py"
SPEC = importlib.util.spec_from_file_location("emulator_package", SCRIPT)
package = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(package)

BENCH = SCRIPT.parents[1] / "bench"
HOST_SPEC = importlib.util.spec_from_file_location("dns_host_compare", BENCH / "run_dns_host_compare.py")
host = importlib.util.module_from_spec(HOST_SPEC)
with patch.object(sys, "path", [str(BENCH), *sys.path]):
    HOST_SPEC.loader.exec_module(host)


class PreparedSourceTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.sdk = self.root / "sdk"; self.sdk.mkdir()
        self.archive = self.root / "fresh.tar.gz"; self.archive.write_bytes(b"fresh candidate source archive")
        self.cache = self.sdk / "dl/mt-c-source.tar.gz"
        self.cache.parent.mkdir(); self.cache.write_bytes(b"previous baseline source archive")
        self.version = "0.8.5.3"
        self.unpacked = self.sdk / "build_dir/target-aarch64_musl" / ("mt-c-" + self.version)
        self.files = {
            "src/backend-c/src/main/main.c": b"int main(void) { return 0; }\n",
            "src/backend-c/src/netfilter/ruleset.c": b"/* current candidate */\n",
            "src/backend-c/include/magitrickle/ruleset.h": b"/* matching header */\n",
            "src/backend-c/Makefile": b"CFLAGS += -O2\n",
        }
        self.expected = {name: hashlib.sha256(data).hexdigest() for name, data in self.files.items()}
        self.calls = []
        self.log, self.env = io.BytesIO(), {"BUILD_FIXTURE": "1"}

    def write_unpacked(self, files=None, root=None):
        for name, data in (self.files if files is None else files).items():
            path = (self.unpacked if root is None else root) / name
            path.parent.mkdir(parents=True, exist_ok=True); path.write_bytes(data)

    def fake_run(self, prepare):
        def run(command, cwd, log, env):
            self.assertEqual(cwd, self.sdk); self.assertIs(log, self.log); self.assertIs(env, self.env)
            self.calls.append(list(command))
            if "package/mt-c/clean" in command:
                # Simulate the observed SDK behavior: clean restores the old
                # fixed-name cached archive, even if a caller removed it first.
                self.cache.write_bytes(b"stale cache recreated by clean")
            elif "package/mt-c/prepare" in command:
                self.assertEqual(self.cache.read_bytes(), self.archive.read_bytes())
                prepare()
            else:
                self.fail("unexpected SDK operation: " + repr(command))
        return run

    def prepare(self):
        return package.prepare_sources(self.sdk, self.archive, self.version,
                                       self.expected, self.log, self.env)

    def test_clean_recreated_cache_is_replaced_before_prepare(self):
        with patch.object(package, "run", side_effect=self.fake_run(self.write_unpacked)):
            unpacked, cache = self.prepare()
        self.assertEqual((unpacked, cache), (self.unpacked, self.cache))
        self.assertEqual(self.cache.read_bytes(), self.archive.read_bytes())
        self.assertEqual(package.source_hashes(unpacked), self.expected)
        self.assertEqual([command[1] for command in self.calls],
                         ["package/mt-c/clean", "package/mt-c/prepare"])

    def test_corrupt_copy_fails_before_sdk_prepare(self):
        def stale_copy(source, destination):
            Path(destination).write_bytes(b"copy did not stage fresh bytes")
        with patch.object(package, "run", side_effect=self.fake_run(self.write_unpacked)), \
                patch.object(package.shutil, "copyfile", side_effect=stale_copy):
            with self.assertRaisesRegex(ValueError, "archive differs"):
                self.prepare()
        self.assertEqual([command[1] for command in self.calls], ["package/mt-c/clean"])
        self.assertFalse(self.unpacked.exists())

    def test_source_header_makefile_missing_and_extra_changes_fail_hash_gate(self):
        mutations = []
        for name in self.files:
            changed = dict(self.files); changed[name] += b"changed\n"; mutations.append(changed)
        missing = dict(self.files); del missing["src/backend-c/include/magitrickle/ruleset.h"]
        mutations.append(missing)
        extra = dict(self.files); extra["src/backend-c/src/unexpected.c"] = b"/* stale object source */\n"
        mutations.append(extra)
        for files in mutations:
            with self.subTest(files=files):
                shutil.rmtree(self.sdk / "build_dir", ignore_errors=True)
                self.calls.clear()
                stale = self.unpacked / "src/backend-c/build/generic/src/platform/loop.o"
                def prepare_mismatch():
                    self.write_unpacked(files)
                    stale.parent.mkdir(parents=True, exist_ok=True)
                    stale.write_bytes(b"unverified existing output")
                with patch.object(package, "run", side_effect=self.fake_run(prepare_mismatch)):
                    with self.assertRaisesRegex(ValueError, "unpacked sources"):
                        self.prepare()
                self.assertEqual([command[1] for command in self.calls],
                                 ["package/mt-c/clean", "package/mt-c/prepare"])
                self.assertEqual(stale.read_bytes(), b"unverified existing output")

    def test_missing_or_ambiguous_unpack_root_is_rejected(self):
        def duplicate():
            self.write_unpacked()
            self.write_unpacked(root=self.sdk / "build_dir/target-other_musl" / ("mt-c-" + self.version))
        for action in (lambda: None, duplicate):
            with self.subTest(action=action):
                shutil.rmtree(self.sdk / "build_dir", ignore_errors=True)
                with patch.object(package, "run", side_effect=self.fake_run(action)):
                    with self.assertRaisesRegex(ValueError, "unpacked sources"):
                        self.prepare()

    def test_verified_prepare_clears_stale_objects_but_preserves_other_files(self):
        build = self.unpacked / "src/backend-c/build"
        source_sibling = self.unpacked / "src/backend-c/keep.txt"
        target_sibling = self.unpacked.parent / "other-package/keep.o"
        def prepare_outputs():
            self.write_unpacked()
            stale = build / "openwrt/src/platform/loop.o"
            stale.parent.mkdir(parents=True); stale.write_bytes(b"stale baseline object")
            source_sibling.write_bytes(b"source sibling")
            target_sibling.parent.mkdir(); target_sibling.write_bytes(b"other package output")
        with patch.object(package, "run", side_effect=self.fake_run(prepare_outputs)):
            self.assertEqual(self.prepare(), (self.unpacked, self.cache))
        self.assertFalse(build.exists())
        self.assertEqual(package.source_hashes(self.unpacked), self.expected)
        self.assertEqual(source_sibling.read_bytes(), b"source sibling")
        self.assertEqual(target_sibling.read_bytes(), b"other package output")

    def test_build_leaf_symlink_is_unlinked_without_touching_its_target(self):
        external = self.root / "external-output"; external.mkdir()
        sentinel = external / "loop.o"; sentinel.write_bytes(b"external output")
        build = self.unpacked / "src/backend-c/build"
        def prepare_link():
            self.write_unpacked(); build.symlink_to(external, target_is_directory=True)
        with patch.object(package, "run", side_effect=self.fake_run(prepare_link)):
            self.prepare()
        self.assertFalse(build.is_symlink())
        self.assertEqual(sentinel.read_bytes(), b"external output")

    def test_unpack_root_and_backend_parent_cannot_escape_sdk_build_tree(self):
        # Both trees contain the exact expected C/H/Makefile bytes. A source
        # hash match must not authorize removal outside the disposable tree.
        external = self.root / "external-source"
        self.write_unpacked(root=external)
        sentinel = external / "src/backend-c/build/loop.o"
        sentinel.parent.mkdir(); sentinel.write_bytes(b"external source build")
        for escape in ("sdk-build-root", "unpack-root", "backend-parent"):
            with self.subTest(escape=escape):
                sdk_build = self.sdk / "build_dir"
                if sdk_build.is_symlink():
                    sdk_build.unlink()
                else:
                    shutil.rmtree(sdk_build, ignore_errors=True)
                def prepare_link():
                    if escape == "sdk-build-root":
                        outside = self.root / "external-build-tree"
                        target = outside / "target-aarch64_musl" / ("mt-c-" + self.version)
                        target.parent.mkdir(parents=True)
                        target.symlink_to(external, target_is_directory=True)
                        sdk_build.symlink_to(outside, target_is_directory=True)
                    elif escape == "unpack-root":
                        self.unpacked.parent.mkdir(parents=True)
                        self.unpacked.symlink_to(external, target_is_directory=True)
                    else:
                        (self.unpacked / "src").mkdir(parents=True)
                        (self.unpacked / "src/backend-c").symlink_to(
                            external / "src/backend-c", target_is_directory=True)
                    self.assertEqual(package.source_hashes(self.unpacked), self.expected)
                with patch.object(package, "run", side_effect=self.fake_run(prepare_link)):
                    with self.assertRaisesRegex(ValueError, "escapes|disposable"):
                        self.prepare()
                self.assertEqual(sentinel.read_bytes(), b"external source build")


class SDKArtifactTests(unittest.TestCase):
    def test_real_sdk_apk_basename_is_found_and_output_uses_release_style(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            sdk, output = root / "sdk", root / "output"
            packages = sdk / "bin/packages/aarch64_cortex-a53/base"
            packages.mkdir(parents=True)
            output.mkdir()
            for name in ("mt-c-0.8.8_pre20261206120000-r1.apk", "mt-c-999.999.999-r2.apk",
                         "mt-c-999.999.999-r1.apk"):
                (packages / name).write_bytes(name.encode() + b"\x00unchanged SDK payload")
            original, copied = package.collect_artifact(sdk, output, "999.999.999", "1")
            self.assertEqual(original.name, "mt-c-999.999.999-r1.apk")
            self.assertEqual(copied.name, "mt-c_999.999.999-1_aarch64_cortex-a53.apk")
            self.assertEqual(copied.read_bytes(), original.read_bytes())
            self.assertEqual(list(output.glob("mt-c_999.999.999-*.apk")), [copied])

    def test_ipk_selection_ignores_previous_versions_and_revisions(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            sdk, output = root / "sdk", root / "output"
            packages = sdk / "bin/packages/aarch64_cortex-a53/base"
            packages.mkdir(parents=True)
            output.mkdir()
            for name in ("mt-c_0.8.8-1_aarch64_cortex-a53.ipk", "mt-c_999.999.999-2_aarch64_cortex-a53.ipk",
                         "mt-c_999.999.999-1_aarch64_cortex-a53.ipk"):
                (packages / name).write_bytes(name.encode())
            original, copied = package.collect_artifact(sdk, output, "999.999.999", "1")
            self.assertEqual(copied.name, "mt-c_999.999.999-1_aarch64_cortex-a53.ipk")
            self.assertEqual(copied.read_bytes(), original.read_bytes())
            with self.assertRaisesRegex(ValueError, "expected one built package"):
                package.collect_artifact(sdk, output, "999.999.1000", "1")

    def test_current_opkg_sdk_r_revision_is_selected_without_relaxing_identity(self):
        # Observed in the real OpenWrt 24.10.8 SDK's ipkg-build output.
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            sdk, output = root / "sdk", root / "output"
            packages = sdk / "bin/packages/aarch64_cortex-a53/base"
            packages.mkdir(parents=True)
            output.mkdir()
            for name in ("mt-c_0.8.8-r1_aarch64_cortex-a53.ipk", "mt-c_999.999.999-r2_aarch64_cortex-a53.ipk",
                         "mt-c_999.999.999-r1_aarch64_cortex-a53.ipk"):
                (packages / name).write_bytes(name.encode())
            original, copied = package.collect_artifact(sdk, output, "999.999.999", "1")
            self.assertEqual(original.name, "mt-c_999.999.999-r1_aarch64_cortex-a53.ipk")
            self.assertEqual(copied.read_bytes(), original.read_bytes())
            self.assertEqual(list(output.glob("mt-c_999.999.999-*.ipk")), [copied])
            # Both spellings for one identity are ambiguous, never a reason to
            # arbitrarily select an archive from a reused SDK.
            (packages / "mt-c_999.999.999-1_aarch64_cortex-a53.ipk").write_bytes(b"other package")
            with self.assertRaisesRegex(ValueError, "expected one built package"):
                package.collect_artifact(sdk, output, "999.999.999", "1")


class SDKVersionTests(unittest.TestCase):
    def test_package_identity_accepts_major_release_and_high_test_version(self):
        for identity in ("0.8.8", "1.0.0", "999.999.999", "0.8.8_pre20261206120000"):
            with self.subTest(identity=identity):
                self.assertEqual(package.version_makefile(identity, "1"),
                                 f"MAGITRICKLE_VERSION:={identity}\nMAGITRICKLE_RELEASE:=1\n")
        for identity, revision in (("999;echo bad", "1"), ("999.999.999", "1\nEXTRA:=1")):
            with self.subTest(identity=identity, revision=revision), self.assertRaises(ValueError):
                package.version_makefile(identity, revision)

    def test_real_sdk_recipe_does_not_override_configuration_version(self):
        # Exercise the real recipe's nested make invocation. The same fixed
        # YAML format must be used for ordinary, major and synthetic releases.
        with tempfile.TemporaryDirectory() as directory:
            sdk = Path(directory)
            (sdk / "rules.mk").write_text(
                "INCLUDE_DIR:=$(CURDIR)\nBUILD_DIR:=$(CURDIR)/build\n"
                "STAGING_DIR:=$(CURDIR)/staging\nPKGARCH:=aarch64_cortex-a53\n"
                "TARGET_CFLAGS:=-Os -fno-common\nTARGET_LDFLAGS:=-Wl,--gc-sections\n")
            (sdk / "package.mk").write_text("")
            recipe = (SCRIPT.parent / "openwrt-package/Makefile").read_text()
            (sdk / "Makefile").write_text(recipe + "\nfixture-compile:\n\t$(Build/Compile)\n")
            for identity in ("0.8.8", "1.0.0", "999.999.999", "0.8.8_pre20261206120000"):
                with self.subTest(identity=identity):
                    (sdk / "version.mk").write_text(package.version_makefile(identity, "1"))
                    backend = sdk / f"build/mt-c-{identity}/src/backend-c"
                    backend.mkdir(parents=True, exist_ok=True)
                    (backend / "Makefile").write_text(
                        "all:\n\t@printf '%s\\n' '$(MT_VERSION)' '$(origin MT_CONFIG_VERSION)' "
                        "'$(CFLAGS_EXTRA)' '$(LDFLAGS_EXTRA)' > observed\n")
                    result = subprocess.run(["make", "-s", "fixture-compile", f"TOPDIR={sdk}"],
                                            cwd=sdk, capture_output=True, text=True)
                    self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                    self.assertEqual((backend / "observed").read_text().splitlines(),
                                     [identity, "undefined", "-Os -fno-common", "-Wl,--gc-sections"])

    def test_compiled_configuration_version_is_independent_of_application_identity(self):
        # Compile the actual production header, including the dev default.
        include = SCRIPT.parents[2] / "src/backend-c/include"
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source, binary = root / "version.c", root / "version"
            source.write_text('#include <stdio.h>\n#include "magitrickle/version.h"\n'
                              'int main(void) { puts(MT_VERSION); puts(MT_CONFIG_VERSION); }\n')
            for identity in (None, "0.8.7.6", "1.0.0", "999.999.999"):
                with self.subTest(identity=identity):
                    command = ["cc", "-std=c11", "-Wall", "-Werror", "-I", str(include)]
                    if identity is not None:
                        command.append(f'-DMT_VERSION="{identity}"')
                    subprocess.run([*command, str(source), "-o", str(binary)], check=True)
                    self.assertEqual(subprocess.check_output([str(binary)], text=True).splitlines(),
                                     [identity or "unattached", "0.8.8"])


class HostBuildCleanupTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.backend = self.root / "source/src/backend-c"
        self.backend.mkdir(parents=True)

    def test_object_selection_excludes_sync_copies_and_program_entrypoints(self):
        output = self.backend / "build/perf-compare/src"
        wanted = ("dns/proxy.o", "platform/loop.o", "rules/nested/match.v1.o")
        unwanted = (".sync/proxy.o", "dns/.sync-123/proxy.o", "platform/.loop.o",
                    "main/main.o", "tools/cli.o", "dns/proxy.d", "dns/proxy.o.tmp",
                    "dns/unrelated.o")
        for name in (*reversed(wanted), *unwanted):
            path = output / name
            path.parent.mkdir(parents=True, exist_ok=True); path.write_bytes(b"fixture output")
        other = self.backend / "build/generic/src/dns/proxy.o"
        other.parent.mkdir(parents=True); other.write_bytes(b"other build")
        (self.backend / "Makefile").write_text("LIB_OBJS = " + " ".join(
            "build/$(BUILD)/src/" + name for name in reversed(wanted)) + "\n")
        self.assertEqual(host.production_objects(self.backend, "perf-compare"),
                         sorted(output / name for name in wanted))

    def test_makefile_objects_must_exist_and_stay_inside_expected_variant(self):
        valid = "build/perf-compare/src/dns/proxy.o"
        outside = "build/generic/src/dns/proxy.o"
        entrypoint = "build/perf-compare/src/main/main.o"
        for name in (valid, outside, entrypoint):
            path = self.backend / name
            path.parent.mkdir(parents=True, exist_ok=True); path.write_bytes(b"fixture object")
        for objects in ("build/perf-compare/src/missing.o", outside, entrypoint,
                        valid + " " + valid, ""):
            with self.subTest(objects=objects):
                (self.backend / "Makefile").write_text("LIB_OBJS := " + objects + "\n")
                with self.assertRaises(ValueError):
                    host.production_objects(self.backend, "perf-compare")

    def test_removes_only_owned_outputs_and_is_idempotent(self):
        directory = self.backend / "build/perf-compare"
        stale = directory / "src/platform/loop.o"
        stale.parent.mkdir(parents=True); stale.write_bytes(b"old variant")
        sibling = self.backend / "build/generic/keep.o"
        sibling.parent.mkdir(); sibling.write_bytes(b"unrelated build")
        source = self.backend / "Makefile"; source.write_bytes(b"unchanged build recipe")
        self.assertEqual(host.clear_host_build(self.backend, "perf-compare"), directory)
        self.assertFalse(directory.exists())
        self.assertEqual(host.clear_host_build(self.backend, "perf-compare"), directory)
        self.assertEqual(sibling.read_bytes(), b"unrelated build")
        self.assertEqual(source.read_bytes(), b"unchanged build recipe")

    def test_output_leaf_symlink_never_removes_external_target(self):
        external = self.root / "external-output"; external.mkdir()
        sentinel = external / "loop.o"; sentinel.write_bytes(b"external object")
        directory = self.backend / "build/perf-compare"
        directory.parent.mkdir(); directory.symlink_to(external, target_is_directory=True)
        host.clear_host_build(self.backend, "perf-compare")
        self.assertFalse(directory.is_symlink())
        self.assertEqual(sentinel.read_bytes(), b"external object")

    def test_non_owned_names_and_symlinked_build_parent_are_rejected(self):
        external = self.root / "external-build"
        sentinel = external / "perf-compare/loop.o"
        sentinel.parent.mkdir(parents=True); sentinel.write_bytes(b"external object")
        for name in ("generic", "../outside", "/tmp", "perf-compare/../generic", ""):
            with self.subTest(name=name):
                with self.assertRaisesRegex(ValueError, "non-owned"):
                    host.clear_host_build(self.backend, name)
        (self.backend / "build").symlink_to(external, target_is_directory=True)
        with self.assertRaisesRegex(ValueError, "non-owned"):
            host.clear_host_build(self.backend, "perf-compare")
        self.assertEqual(sentinel.read_bytes(), b"external object")
        self.assertTrue((self.backend / "build").is_symlink())


if __name__ == "__main__":
    unittest.main()
