#!/usr/bin/env python3
"""Release-selection and real local TLS checks; these do not boot a router."""

import copy
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import socket
import ssl
import tempfile
import unittest
from unittest.mock import Mock, call, patch
import urllib.error
import urllib.request


SCRIPT = Path(__file__).resolve().parents[1] / "router_emulator_updates.py"
SPEC = importlib.util.spec_from_file_location("emulator_updates", SCRIPT)
updates = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(updates)
SUFFIX = "openwrt-24.10.8_aarch64_cortex-a53.ipk"


def release(tag="0.8.7.6", suffix=SUFFIX, published="2026-12-06T00:00:00Z"):
    name = f"mt-c_{tag}-1_{suffix}"
    payload = b"real published package bytes"
    return {"id": 123, "tag_name": tag, "draft": False, "prerelease": False,
            "published_at": published, "assets": [{
                "name": name, "state": "uploaded", "size": len(payload),
                "digest": "sha256:" + hashlib.sha256(payload).hexdigest(),
                "browser_download_url": "https://github.com/MagiTrickle/mt-c/releases/download/" + tag + "/" + name}]}


class BaselineTests(unittest.TestCase):
    def test_newest_compatible_published_release_older_than_candidate_is_selected(self):
        older = release("0.8.7.5", published="2026-12-05T00:00:00Z")
        newest = release()
        preview = release("0.9.0", published="2026-12-07T00:00:00Z")
        preview["prerelease"] = True
        wrong_firmware = release("0.8.7.7", suffix=SUFFIX.replace("24.10.8", "24.10.4"),
                                 published="2026-12-08T00:00:00Z")
        wrong_arch = release("0.8.7.7", suffix=SUFFIX.replace("aarch64_cortex-a53", "x86_64"),
                             published="2026-12-08T00:00:00Z")
        selected = updates.select_baseline([older, newest, preview, wrong_firmware, wrong_arch],
                                           SUFFIX, "0.8.8~git20261206120000.abcdef0")
        self.assertEqual(selected["tag"], "0.8.7.6")
        self.assertEqual(selected["url"], newest["assets"][0]["browser_download_url"])

    def test_same_version_or_future_release_cannot_be_baseline(self):
        for candidate in ("0.8.7.6", "0.8.7.6~git20261206120000.abcdef0", "0.8.7.6_pre20261206120000"):
            with self.subTest(candidate=candidate), self.assertRaisesRegex(updates.UpdateTestError, "no published compatible"):
                updates.select_baseline([release()], SUFFIX, candidate)
        self.assertEqual(updates.select_baseline([release()], SUFFIX, "0.8.7.6", 2)["revision"], 1)

    def test_missing_exact_compatible_baseline_fails_instead_of_repacking(self):
        with self.assertRaisesRegex(updates.UpdateTestError, "no published compatible"):
            updates.select_baseline([release(suffix=SUFFIX.replace("24.10.8", "24.10.4"))], SUFFIX, "0.8.8")

    def test_latest_prerelease_is_real_baseline_but_draft_is_never_installed(self):
        stable = release("0.8.7.3", published="2026-11-25T00:00:00Z")
        preview = release()
        preview["prerelease"] = True
        draft = release("0.8.7.7", published="2026-12-07T00:00:00Z")
        draft["draft"] = True
        selected = updates.select_baseline([stable, preview, draft], SUFFIX, "0.8.8")
        self.assertEqual(selected["tag"], "0.8.7.6")
        self.assertTrue(selected["prerelease"])

    def test_apk_accepts_published_r_revision_spelling(self):
        suffix = "openwrt-25.12.6_aarch64_cortex-a53.apk"
        data = release(suffix=suffix)
        for key in ("name", "browser_download_url"):
            data["assets"][0][key] = data["assets"][0][key].replace("0.8.7.6-1_", "0.8.7.6-r1_")
        self.assertEqual(updates.select_baseline([data], suffix, "0.8.8")["tag"], "0.8.7.6")

    def test_invalid_latest_metadata_never_silently_selects_older_release(self):
        old = release("0.8.7.5", published="2026-12-05T00:00:00Z")
        for field, value in (("digest", ""), ("size", 0), ("size", True), ("state", "new"),
                             ("browser_download_url", "https://example.com/package.ipk")):
            with self.subTest(field=field, value=value):
                new = release()
                new["assets"][0][field] = value
                with self.assertRaises(updates.UpdateTestError):
                    updates.select_baseline([new, old], SUFFIX, "0.8.8")

    def test_duplicate_compatible_assets_are_rejected(self):
        data = release()
        data["assets"].append(copy.deepcopy(data["assets"][0]))
        with self.assertRaisesRegex(updates.UpdateTestError, "ambiguous"):
            updates.select_baseline([data], SUFFIX, "0.8.8")

    def test_downloaded_baseline_is_hash_verified_before_publication(self):
        data = release()
        for payload in (b"real published package bytes", b"corrupt", b"oversized" * 100):
            with self.subTest(payload=payload), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                responses = [io.BytesIO(json.dumps([data]).encode()), io.BytesIO(payload)]
                with patch.object(updates, "request_with_retries", side_effect=responses):
                    if payload == b"real published package bytes":
                        result = updates.fetch_baseline(root, SUFFIX, "0.8.8")
                        self.assertEqual((root / "baseline.ipk").read_bytes(), payload)
                        self.assertEqual(json.loads((root / "baseline-release.json").read_text()), result)
                    else:
                        with self.assertRaises(updates.UpdateTestError):
                            updates.fetch_baseline(root, SUFFIX, "0.8.8")
                        self.assertFalse((root / "baseline.ipk").exists())
                        self.assertFalse((root / "baseline-release.json").exists())


class HTTPSFixtureTests(unittest.TestCase):
    def test_production_hostnames_tls_digests_and_real_invalid_archive(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            package = root / "candidate.ipk"
            package.write_bytes(b"unchanged current SDK package bytes")
            hook_package = root / "hook-failure.ipk"
            hook_package.write_bytes(b"valid test package with deliberate failing lifecycle hooks")
            before_hook = Mock()
            checkpoint = Mock()
            fixture = updates.GitHubFixture(package, SUFFIX, root / "fixture", hook_package, before_hook,
                                            before_scenario_change=checkpoint)
            with fixture.serve():
                def get(path, host, context):
                    with socket.create_connection(("127.0.0.1", fixture.tls_port), timeout=5) as raw:
                        with context.wrap_socket(raw, server_hostname=host) as conn:
                            conn.sendall(f"GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode())
                            response = bytearray()
                            while chunk := conn.recv(65536):
                                response.extend(chunk)
                    header, body = bytes(response).split(b"\r\n\r\n", 1)
                    self.assertIn(b" 200 ", header.splitlines()[0])
                    return body

                with self.assertRaises(ssl.SSLCertVerificationError):
                    get("/", "api.github.com", ssl.create_default_context())
                trusted = ssl.create_default_context(cafile=str(fixture.ca))
                with self.assertRaises(ssl.SSLCertVerificationError):
                    get("/", "wrong.example", trusted)
                current_path = "/repos/MagiTrickle/mt-c/releases?per_page=100"
                old_path = "/repos/dan0102dan/mt-c/releases?per_page=100"
                control = f"http://127.0.0.1:{fixture.control_port}"
                with urllib.request.urlopen(control + current_path) as response:
                    self.assertEqual(json.load(response), fixture.metadata("success"))
                for scenario in ("success", "failure", "failure", "hook-failure"):
                    if scenario != "success":
                        request = urllib.request.Request(f"http://127.0.0.1:{fixture.control_port}/scenario/{scenario}", data=b"")
                        with urllib.request.urlopen(request) as response:
                            self.assertEqual(json.load(response), {"scenario": scenario})
                    metadata_path = old_path if scenario == "success" else current_path
                    data = json.loads(get(metadata_path, "api.github.com", trusted))
                    with urllib.request.urlopen(control + metadata_path) as response:
                        self.assertEqual(json.load(response), data)
                    asset = data[0]["assets"][0]
                    repo = "dan0102dan/mt-c" if scenario == "success" else "MagiTrickle/mt-c"
                    self.assertTrue(asset["browser_download_url"].startswith(f"https://github.com/{repo}/releases/download/"))
                    path = urllib.parse.urlsplit(asset["browser_download_url"]).path
                    payload = get(path, "github.com", trusted)
                    self.assertEqual(asset["digest"], "sha256:" + hashlib.sha256(payload).hexdigest())
                    self.assertEqual(asset["size"], len(payload))
                    self.assertEqual(payload, {"success": package.read_bytes(), "failure": updates.BROKEN_PACKAGE,
                                               "hook-failure": hook_package.read_bytes()}[scenario])
                with self.assertRaises(urllib.error.HTTPError) as old_endpoint:
                    urllib.request.urlopen(control + old_path)
                self.assertEqual(old_endpoint.exception.code, 404)
                before_hook.assert_called_once_with()
                self.assertEqual(checkpoint.call_args_list, [call("success", "failure"),
                                 call("failure", "failure"), call("failure", "hook-failure")])
                fixture.require_backend_downloads()
                checkpoint.side_effect = RuntimeError("guest download remains")
                request = urllib.request.Request(f"http://127.0.0.1:{fixture.control_port}/scenario/failure", data=b"")
                with self.assertRaises(urllib.error.HTTPError) as failed:
                    urllib.request.urlopen(request)
                self.assertEqual(failed.exception.code, 500)
                self.assertEqual(json.load(failed.exception), {"error": "guest download remains"})
                self.assertEqual(fixture.scenario, "hook-failure")
                with self.assertRaises(urllib.error.HTTPError):
                    urllib.request.urlopen(f"http://127.0.0.1:{fixture.control_port}/arbitrary-file")
            self.assertEqual(package.read_bytes(), b"unchanged current SDK package bytes")


if __name__ == "__main__":
    unittest.main()
