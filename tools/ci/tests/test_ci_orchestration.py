#!/usr/bin/env python3
"""Guard parallel builds, complete test coverage and gated publication."""
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import textwrap
import unittest

ROOT = Path(__file__).resolve().parents[3]
WORKFLOWS = ROOT / ".github" / "workflows"


def workflow(name):
    return (WORKFLOWS / name).read_text(encoding="utf-8")


class TestCIOrchestration(unittest.TestCase):
    def test_every_check_gates_publication_but_not_package_compilation(self):
        ci = workflow("ci.yml")
        jobs = (
            ("frontend_assets", "build-frontend.yml"),
            ("frontend", "check.yml"),
            ("browser_tests", "check-e2e.yml"),
            ("backend", "check-c.yml"),
            ("netfilter", "check-netfilter.yml"),
            ("package_contracts", "check-packaging.yml"),
            ("packages", "build.yml"),
        )
        publish = ci.split("  publish:\n", 1)[1]
        packages = ci.split("  packages:\n", 1)[1].split("  publish:\n", 1)[0]
        for job, source in jobs:
            self.assertIn(f"  {job}:\n", ci)
            self.assertIn(f"uses: ./.github/workflows/{source}", ci)
            self.assertIn(f"needs.{job}.result == 'success'", publish)
        self.assertIn("needs: frontend_assets", packages)
        self.assertNotIn("needs.frontend.result", packages)
        self.assertIn("contents: read", packages)
        self.assertIn("gh release upload", publish)
        self.assertNotIn("gh release upload", workflow("build.yml"))
        self.assertIn("  pull_request:", ci)
        self.assertIn("  release:", ci)
        self.assertIn("  workflow_dispatch:", ci)

    def test_children_do_not_race_or_cancel_their_caller(self):
        ci = workflow("ci.yml")
        self.assertIn("cancel-in-progress: true", ci)
        for name in (
            "check.yml", "check-c.yml", "check-netfilter.yml",
            "check-packaging.yml", "build.yml", "build-frontend.yml", "check-e2e.yml",
        ):
            content = workflow(name)
            self.assertIn("  workflow_call:", content)
            self.assertNotIn("  pull_request:", content)
            self.assertNotIn("  push:", content)
            self.assertNotIn("cancel-in-progress: true", content)
        self.assertNotIn("  release:", workflow("build.yml"))
        self.assertNotIn("  workflow_dispatch:", workflow("build.yml"))

    def test_packages_remain_downloadable_from_pr(self):
        build = workflow("build.yml")
        self.assertIn("Upload package artifact 1", build)
        self.assertIn("actions/upload-artifact@v6", build)
        upload = build.split("      - name: Upload package artifact 1\n", 1)[1].split("\n      - name:", 1)[0]
        self.assertNotIn("github.event_name", upload)
        self.assertIn("steps.package_outputs.outputs.package_1_path != ''", upload)
        self.assertIn("if-no-files-found: error", build)

    def test_real_emulator_runs_for_pr_and_push(self):
        build = workflow("build.yml")
        mode = "(github.event_name == 'push' || github.event_name == 'pull_request')"
        self.assertEqual(build.count(mode), 4)
        self.assertIn("--baseline-package", build)
        self.assertIn("tools/ci/router-emulator-smoke.py", build)
        self.assertIn("Prepare lower-version package for upgrade test", build)
        for family in ("24.10.", "25.12."):
            self.assertEqual(build.count(f"startsWith(matrix.openwrt_version, '{family}')"),
                             6 if family == "24.10." else 4)
        self.assertNotIn("matrix.openwrt_version ==", build)
        self.assertIn("Upload router-emulator smoke logs", build)

    def test_declared_matrix_cannot_succeed_without_a_package(self):
        build = workflow("build.yml")
        self.assertIn("tools/ci/build-matrix.py", build)
        self.assertIn('--summary "$GITHUB_STEP_SUMMARY"', build)
        self.assertNotIn("  discover:", build)
        self.assertNotIn("expected_absent", build)
        self.assertNotIn("sdk_available=false", build)
        self.assertNotIn("SNAPSHOT_ONLY_ARCHS", build)
        self.assertIn("a supported combination must produce the correct package", build)
        self.assertIn("No SDK selected for the declared target", build)

    def test_each_platform_checks_binary_and_package_identity(self):
        build = workflow("build.yml")
        for platform in ("entware", "openwrt"):
            self.assertIn(f"tools/ci/check-package-elf.py --platform {platform}", build)
        self.assertIn('--expected-architecture "${{ matrix.entware_arch }}"', build)
        self.assertEqual(build.count('--expected-architecture "${{ matrix.name }}"'), 1)
        self.assertIn('tools/ci/check-openwrt-ipk-scripts.sh "$package" "${{ matrix.name }}"', build)
        self.assertIn('--apk-tool "$sdk_dir/staging_dir/host/bin/apk"', build)
        contracts = workflow("check-packaging.yml")
        for test in ("test_package_elf.py", "test_build_matrix.py", "test_openwrt_package_identity.py"):
            self.assertIn(test, contracts)

    def test_keenetic_matrix_rows_validate_native_package_architecture(self):
        # Real SDK results keep the native package Architecture even though
        # the artifact name and compiled feature selection use the _kn flavor.
        # Execute the workflow's actual checker call on IPK fixtures with
        # that observed metadata, rather than only asserting a YAML string.
        spec = importlib.util.spec_from_file_location(
            "entware_ipk_fixture", ROOT / "tools/ci/tests/test_entware_ipk.py"
        )
        fixture_module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(fixture_module)
        fixture = fixture_module.EntwareIPKTest()
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        matrix = json.loads(subprocess.check_output(
            [sys.executable, str(ROOT / "tools/ci/build-matrix.py")], text=True,
        ))
        keenetic = [row for row in matrix if row["platform"] == "entware" and row["name"].endswith("_kn")]
        self.assertTrue(keenetic)
        build = workflow("build.yml")
        start = build.index("            python3 tools/ci/check-entware-ipk.py")
        command = textwrap.dedent(build[start:build.index("\n\n", start)])
        for row in keenetic:
            with self.subTest(target=row["name"]):
                self.assertEqual(row["entware_arch"], row["name"].removesuffix("_kn"))
                fixture.create_package(architecture=row["entware_arch"])
                original = fixture.input.read_bytes()
                script = command
                for key, value in row.items():
                    script = script.replace("${{ matrix." + key + " }}", value)
                result = subprocess.run(
                    ["bash", "-eu", "-c", script], cwd=ROOT,
                    env={**os.environ, "package": str(fixture.input)},
                    capture_output=True, text=True, timeout=10,
                )
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertEqual(fixture.input.read_bytes(), original)


    def test_diagnostics_are_failure_only_but_packages_remain_downloadable(self):
        netfilter = workflow("check-netfilter.yml")
        nf_upload = netfilter.split(
            "      - name: Preserve failing test logs\n", 1
        )[1]
        self.assertIn("        if: failure()\n", nf_upload)
        self.assertIn("name: netfilter-recovery-legacy-nft", nf_upload)
        self.assertIn("path: src/backend-c/recovery-*.log", nf_upload)

        build = workflow("build.yml")
        em_upload = build.split(
            "      - name: Upload router-emulator smoke logs on failure\n", 1
        )[1].split("\n      - name:", 1)[0]
        self.assertIn("        if: failure() &&", em_upload)
        self.assertIn("router-emulator-smoke-", em_upload)
        self.assertIn("retention-days: 7", em_upload)

        package_upload = build.split(
            "      - name: Upload package artifact 1\n", 1
        )[1].split("\n      - name:", 1)[0]
        self.assertNotIn("if: failure()", package_upload)
        self.assertIn("actions/upload-artifact@v6", package_upload)
        self.assertIn("if-no-files-found: error", package_upload)

    def test_entware_registry_contract_is_still_checked(self):
        self.assertIn("test_ghcr_login.py", workflow("check-packaging.yml"))
        self.assertIn("Authenticate Entware builder registry", workflow("build.yml"))

    def test_release_uploads_still_available(self):
        ci = workflow("ci.yml")
        self.assertIn("Existing release tag to rebuild and populate", ci)
        self.assertIn("inputs.release_tag", ci)
        self.assertIn("gh release upload", ci)
        self.assertIn("github.event.release.tag_name || inputs.release_tag", ci)
        self.assertIn("pattern: mt-c_*", ci)
        self.assertIn("No verified packages to publish", ci)


    def test_every_package_uses_the_shared_platform_bundle(self):
        build = workflow("build.yml")
        self.assertNotIn("make build_frontend", build)
        self.assertIn("frontend-${{ endsWith(matrix.name, '_kn') && 'keenetic' || 'generic' }}", build)
        self.assertIn("name: frontend-version", build)
        self.assertIn("test -s src/frontend/dist/index.html", build)
        self.assertIn(". .build/package.env", build)
        assets = workflow("build-frontend.yml")
        self.assertIn("--${{ matrix.variant }}-frontend", assets)
        self.assertIn("_return_export_dynamic_env", assets)

    def test_browser_shards_cover_generic_and_keenetic_tags(self):
        browser = workflow("check-e2e.yml")
        for shard in ("1/4", "2/4", "3/4", "4/4"):
            self.assertIn(f"shard: {shard}", browser)
        self.assertEqual(browser.count("grep: --grep-invert @entware_kn"), 4)
        self.assertEqual(browser.count("grep: --grep @entware_kn"), 1)
        self.assertIn("PW_PREVIEW_DIR: dist", browser)
        self.assertIn("fail-fast: false", browser)

    def test_frontend_setup_has_one_runtime_without_package_download_fallback(self):
        setup = (ROOT / ".github/actions/setup-frontend/action.yml").read_text()
        self.assertIn("bun install --frozen-lockfile", setup)
        self.assertIn("oven-sh/setup-bun", setup)
        for name in ("check.yml", "build.yml", "build-frontend.yml", "check-e2e.yml"):
            content = workflow(name)
            for old_runtime in ("setup-node", "setup-deno", "npm ci", "npm run", "npx "):
                self.assertNotIn(old_runtime, content)
        self.assertIn("bun x --bun --no-install playwright", workflow("check-e2e.yml"))


    def test_release_source_guard_rejects_a_different_or_missing_tag(self):
        assets = workflow("build-frontend.yml")
        step = assets.split("      - name: Verify release source\n", 1)[1].split(
            "      - name: Resolve shared build metadata", 1
        )[0]
        script = textwrap.dedent(step.split("        run: |\n", 1)[1])
        self.assertIn("github.event.release.tag_name || inputs.release_tag", step)
        self.assertIn("release_tag: ${{ inputs.release_tag || '' }}", workflow("ci.yml"))
        with tempfile.TemporaryDirectory(prefix="release-source-") as directory:
            def git(*args):
                return subprocess.run(
                    ["git", "-c", "user.name=CI test", "-c", "user.email=ci@example.invalid", *args],
                    cwd=directory, check=True, capture_output=True, text=True
                )
            git("init", "--quiet")
            git("commit", "--allow-empty", "--quiet", "-m", "tagged source")
            git("tag", "old-release")
            git("commit", "--allow-empty", "--quiet", "-m", "current source")
            git("tag", "current-release")
            for tag, succeeds in (("current-release", True), ("old-release", False), ("missing-release", False), ("", False)):
                with self.subTest(tag=tag):
                    result = subprocess.run(
                        ["bash", "-e", "-c", script], cwd=directory,
                        env={**os.environ, "RELEASE_TAG": tag}, capture_output=True, text=True,
                    )
                    self.assertEqual(result.returncode == 0, succeeds, result.stdout + result.stderr)


if __name__ == "__main__":
    unittest.main()
