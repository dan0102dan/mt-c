#!/usr/bin/env python3
"""Real GitHub baseline and an HTTPS release fixture for disposable routers.

The release package is downloaded unchanged and checked against GitHub's digest.
The fixture changes only the emulated router's DNS/CA trust: production update
code still validates HTTPS, its fixed GitHub URLs, package size and SHA-256.
Neither the router binary nor its package-manager executable is substituted.
"""

import argparse
from contextlib import contextmanager
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import re
import ssl
import subprocess
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request


REPOSITORY = "MagiTrickle/mt-c"
RELEASE_PATH = f"/repos/{REPOSITORY}/releases?per_page=100"
RELEASE_API = "https://api.github.com" + RELEASE_PATH
DOWNLOAD_ROOT = f"https://github.com/{REPOSITORY}/releases/download/"
# The SDK build keeps the real configuration-writer version separately;
# these deliberately high values identify only disposable update packages.
TEST_VERSION = "999.999.999"
FAILURE_VERSION = "999.999.1000"
HOOK_FAILURE_VERSION = "999.999.1001"
BROKEN_PACKAGE = b"mt-c emulator fixture: intentionally invalid package archive\n"


class UpdateTestError(RuntimeError):
    pass


def version_key(text):
    match = re.fullmatch(
        r"v?([0-9]+(?:\.[0-9]+){1,3})(?:(-rev)([1-9][0-9]*)|"
        r"(~git)[0-9]{14}\.[0-9a-f]{7,40}|(_pre)[0-9]{14})?", text
    )
    if not match:
        raise UpdateTestError(f"unsupported version: {text!r}")
    numbers = tuple(int(part) for part in match[1].split("."))
    return numbers + (0,) * (4 - len(numbers)) + (
        0 if match[4] or match[5] else 1, int(match[3] or 1)
    )


def select_baseline(releases, suffix, before_version, before_revision=1):
    """Newest published release older than the real candidate build.

    Match the exact firmware/architecture suffix. An unavailable compatible
    baseline is a test failure, never an excuse to use a repacked current binary.
    Include prereleases: the previous installed version may use that channel,
    and the user's reported 0.8.7.5 -> 0.8.7.6 transition did so.
    """
    if not isinstance(releases, list):
        raise UpdateTestError("GitHub releases response is not a list")
    before = version_key(before_version)
    if type(before_revision) is not int or before_revision < 1:
        raise UpdateTestError("candidate revision must be a positive integer")
    if "-rev" not in before_version:
        before = before[:-1] + (before_revision,)
    choices = []
    for release in releases:
        if not isinstance(release, dict) or release.get("draft") is not False or type(release.get("prerelease")) is not bool:
            continue
        tag, published = release.get("tag_name"), release.get("published_at")
        if not isinstance(tag, str) or not re.fullmatch(r"v?[0-9]+(?:\.[0-9]+){1,3}(?:-rev[1-9][0-9]*)?", tag):
            continue
        if not isinstance(published, str) or not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z", published):
            continue
        if version_key(tag) >= before:
            continue
        base = tag.removeprefix("v").split("-rev", 1)[0]
        revision = version_key(tag)[-1]
        names = {f"mt-c_{base}-{revision}_{suffix}"}
        if suffix.endswith(".apk"):
            names.add(f"mt-c_{base}-r{revision}_{suffix}")
        assets = [asset for asset in release.get("assets", [])
                  if isinstance(asset, dict) and asset.get("name") in names]
        if len(assets) > 1:
            raise UpdateTestError(f"{tag}: ambiguous compatible baseline packages")
        if assets:
            choices.append((published, release, assets[0], base, revision))
    if not choices:
        raise UpdateTestError(f"no published compatible package older than {before_version} matches {suffix}")
    _, release, asset, base, revision = max(choices, key=lambda item: item[0])
    tag, name = release["tag_name"], asset["name"]
    if type(release.get("id")) is not int or not 0 < release["id"] <= 9007199254740991:
        raise UpdateTestError(f"{tag}: invalid GitHub release ID")
    expected_url = DOWNLOAD_ROOT + tag + "/" + name
    digest = asset.get("digest", "")
    size = asset.get("size")
    if asset.get("browser_download_url") != expected_url or asset.get("state") != "uploaded":
        raise UpdateTestError(f"{tag}: baseline package URL/state is invalid")
    if not isinstance(digest, str) or not re.fullmatch(r"sha256:[0-9a-f]{64}", digest):
        raise UpdateTestError(f"{tag}: baseline lacks a published SHA-256 digest")
    if type(size) is not int or not 0 < size <= 64 * 1024 * 1024:
        raise UpdateTestError(f"{tag}: invalid baseline package size")
    return dict(tag=tag, release_id=release["id"], published_at=release["published_at"], prerelease=release["prerelease"],
                version=base, revision=revision, name=name, suffix=suffix,
                url=expected_url, sha256=digest[7:], size=size)


def request_with_retries(request):
    for attempt in range(3):
        try:
            return urllib.request.urlopen(request, timeout=90)
        except (OSError, urllib.error.URLError) as error:
            if attempt == 2:
                raise UpdateTestError(f"cannot download mt-c release: {error}") from error
            time.sleep(2 ** attempt)


def fetch_baseline(destination, suffix, before_version, token=None, before_revision=1):
    headers = {"User-Agent": "mt-c-emulator-update-test", "Accept": "application/vnd.github+json"}
    if token:
        headers["Authorization"] = "Bearer " + token
    with request_with_retries(urllib.request.Request(RELEASE_API, headers=headers)) as response:
        release = select_baseline(json.load(response), suffix, before_version, before_revision)
    destination.mkdir(parents=True, exist_ok=True)
    extension = Path(release["name"]).suffix
    with tempfile.TemporaryDirectory(prefix=".baseline-", dir=destination) as temporary:
        path = Path(temporary) / ("baseline" + extension)
        digest, count = hashlib.sha256(), 0
        request = urllib.request.Request(release["url"], headers={"User-Agent": "mt-c-emulator-update-test"})
        with request_with_retries(request) as response, path.open("wb") as output:
            while block := response.read(1024 * 1024):
                count += len(block)
                if count > release["size"]:
                    raise UpdateTestError("baseline package exceeds its published size")
                digest.update(block)
                output.write(block)
        if count != release["size"] or digest.hexdigest() != release["sha256"]:
            raise UpdateTestError("baseline package size/SHA-256 differs from GitHub")
        path.replace(destination / path.name)
    (destination / "baseline-release.json").write_text(json.dumps(release, indent=2) + "\n")
    return release


class GitHubFixture:
    """Host-only HTTPS endpoint and loopback control for the browser test."""

    def __init__(self, package, suffix, directory, hook_failure_package=None,
                 before_hook_failure=None, before_scenario_change=None):
        self.package = Path(package)
        self.suffix = suffix
        self.directory = Path(directory)
        self.directory.mkdir(parents=True, exist_ok=True)
        self.hook_failure_package = Path(hook_failure_package) if hook_failure_package else None
        self.before_hook_failure = before_hook_failure
        self.before_scenario_change = before_scenario_change
        self.scenario = "success"
        self.events = []
        self.lock = threading.Lock()
        self.ca = self.directory / "ca.pem"
        self.certificate = self.directory / "server.pem"
        self.key = self.directory / "server.key"

    def scenarios(self):
        return ("success", "failure", "hook-failure") if self.hook_failure_package else ("success", "failure")

    def payload(self, scenario):
        if scenario == "success":
            return self.package.read_bytes()
        if scenario == "failure":
            return BROKEN_PACKAGE
        if scenario == "hook-failure" and self.hook_failure_package:
            return self.hook_failure_package.read_bytes()
        raise UpdateTestError(f"unsupported fixture scenario: {scenario}")

    @staticmethod
    def repositories(scenario):
        # Only the already-installed baseline can predate the repository move.
        if scenario == "success":
            return (REPOSITORY, "dan0102dan/mt-c")
        return (REPOSITORY,)

    def metadata(self, scenario=None, repository=REPOSITORY):
        scenario = scenario or self.scenario
        version = {"success": TEST_VERSION, "failure": FAILURE_VERSION,
                   "hook-failure": HOOK_FAILURE_VERSION}[scenario]
        payload = self.payload(scenario)
        separator = "-r" if self.suffix.endswith(".apk") else "-"
        name = f"mt-c_{version}{separator}1_{self.suffix}"
        return [{"id": 999000 + self.scenarios().index(scenario),
                 "tag_name": version, "draft": False, "prerelease": False,
                 "published_at": "2099-01-01T00:00:00Z", "assets": [{
                     "name": name, "state": "uploaded", "size": len(payload),
                     "digest": "sha256:" + hashlib.sha256(payload).hexdigest(),
                     "browser_download_url": f"https://github.com/{repository}/releases/download/{version}/{name}"}]}]

    def record(self, transport, method, path, status):
        with self.lock:
            self.events.append(dict(transport=transport, method=method, path=path, status=status))
            (self.directory / "requests.json").write_text(json.dumps(self.events, indent=2) + "\n")

    def require_backend_downloads(self):
        fetched = {event["path"] for event in self.events
                   if event["transport"] == "https" and event["status"] == 200}
        for scenario in self.scenarios():
            expected = {urllib.parse.urlsplit(self.metadata(scenario, repo)[0]["assets"][0]["browser_download_url"]).path
                        for repo in self.repositories(scenario)}
            if not expected.intersection(fetched):
                raise UpdateTestError(f"production updater did not download the {scenario} package over HTTPS")
        if RELEASE_PATH not in fetched:
            raise UpdateTestError("production updater did not verify GitHub release metadata")

    def make_certificates(self):
        def openssl(*args):
            subprocess.run(["openssl", *map(str, args)], check=True, stdout=subprocess.DEVNULL,
                           stderr=subprocess.PIPE, timeout=30)
        openssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                "-keyout", self.directory / "ca.key", "-out", self.ca,
                "-subj", "/CN=mt-c disposable emulator test CA",
                "-addext", "basicConstraints=critical,CA:TRUE")
        openssl("req", "-newkey", "rsa:2048", "-nodes", "-keyout", self.key,
                "-out", self.directory / "server.csr", "-subj", "/CN=api.github.com")
        extensions = self.directory / "server.ext"
        extensions.write_text("subjectAltName=DNS:api.github.com,DNS:github.com\n"
                              "basicConstraints=critical,CA:FALSE\nextendedKeyUsage=serverAuth\n")
        openssl("x509", "-req", "-in", self.directory / "server.csr", "-CA", self.ca,
                "-CAkey", self.directory / "ca.key", "-CAcreateserial", "-days", "1",
                "-extfile", extensions, "-out", self.certificate)

    def handler(self, transport):
        fixture = self

        class Handler(BaseHTTPRequestHandler):
            def send_payload(self, payload, content_type="application/json", status=200):
                self.send_response(status)
                self.send_header("Content-Type", content_type)
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)
                fixture.record(transport, self.command, self.path, status)

            def do_GET(self):
                if transport == "http" and self.path == "/ca.pem":
                    self.send_payload(fixture.ca.read_bytes(), "application/x-pem-file")
                    return
                if transport == "http" or self.headers.get("Host") == "api.github.com":
                    for repo in fixture.repositories(fixture.scenario):
                        if self.path == f"/repos/{repo}/releases?per_page=100":
                            self.send_payload(json.dumps(fixture.metadata(repository=repo)).encode())
                            return
                if transport == "https" and self.headers.get("Host") == "github.com":
                    for scenario in fixture.scenarios():
                        for repo in fixture.repositories(scenario):
                            asset = fixture.metadata(scenario, repo)[0]["assets"][0]
                            if self.path == urllib.parse.urlsplit(asset["browser_download_url"]).path:
                                self.send_payload(fixture.payload(scenario), "application/octet-stream")
                                return
                self.send_payload(b'{"error":"unknown fixture path"}', status=404)

            def do_POST(self):
                scenario = self.path.removeprefix("/scenario/")
                if (transport == "http" and self.path.startswith("/scenario/") and
                        scenario in fixture.scenarios() and scenario != "success"):
                    try:
                        if fixture.before_scenario_change:
                            fixture.before_scenario_change(fixture.scenario, scenario)
                        if scenario == "hook-failure" and fixture.before_hook_failure:
                            fixture.before_hook_failure()
                    except Exception as error:
                        self.send_payload(json.dumps({"error": str(error)}).encode(), status=500)
                        return
                    fixture.scenario = scenario
                    self.send_payload(json.dumps({"scenario": scenario}).encode())
                    return
                self.send_payload(b'{"error":"unknown fixture action"}', status=404)

            def log_message(self, *_):
                pass

        return Handler

    @contextmanager
    def serve(self):
        self.make_certificates()
        tls = ThreadingHTTPServer(("127.0.0.1", 0), self.handler("https"))
        control = ThreadingHTTPServer(("127.0.0.1", 0), self.handler("http"))
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(self.certificate, self.key)
        tls.socket = context.wrap_socket(tls.socket, server_side=True)
        threads = [threading.Thread(target=server.serve_forever, daemon=True) for server in (tls, control)]
        for thread in threads:
            thread.start()
        self.tls_port = tls.server_address[1]
        self.control_port = control.server_address[1]
        try:
            yield self
        finally:
            for server in (tls, control):
                server.shutdown()
                server.server_close()
            for thread in threads:
                thread.join(timeout=5)

    def configure_guest(self, serial):
        # Guest-only trust and DNS overrides. Never disable peer/hostname checks
        # or add fixture URLs/keys to production code or published packages.
        serial.run("cp /etc/hosts /tmp/mtci-update-hosts && "
                   "cp /etc/ssl/certs/ca-certificates.crt /tmp/mtci-update-ca")
        serial.run(f"wget -T 30 -O /tmp/mtci-update-ca.pem http://10.0.2.2:{self.control_port}/ca.pem")
        serial.run("printf '\\n10.0.2.2 api.github.com github.com\\n' >> /etc/hosts")
        serial.run("nft add table ip mtci_github && "
                   "nft 'add chain ip mtci_github output { type nat hook output priority -101; }' && "
                   f"nft add rule ip mtci_github output ip daddr 10.0.2.2 tcp dport 443 dnat to 10.0.2.2:{self.tls_port}")
        # Prove that the fixture would be rejected without its test CA.
        serial.run(f"! curl --silent --fail --connect-timeout 5 --max-time 10 '{RELEASE_API}' >/dev/null 2>&1",
                   timeout=20)
        serial.run("cat /tmp/mtci-update-ca.pem >> /etc/ssl/certs/ca-certificates.crt")
        serial.run(f"curl --silent --show-error --fail --connect-timeout 5 --max-time 10 '{RELEASE_API}' "
                   f"| grep -q '{TEST_VERSION}'", timeout=20)

    def restore_guest(self, serial):
        serial.run("nft delete table ip mtci_github; "
                   "cp /tmp/mtci-update-hosts /etc/hosts; "
                   "cp /tmp/mtci-update-ca /etc/ssl/certs/ca-certificates.crt", check=False)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--destination", type=Path, required=True)
    parser.add_argument("--suffix", required=True)
    parser.add_argument("--before-version", required=True)
    parser.add_argument("--before-revision", type=int, default=1)
    args = parser.parse_args()
    try:
        release = fetch_baseline(args.destination, args.suffix, args.before_version,
                                 os.environ.get("GITHUB_TOKEN"), args.before_revision)
    except (UpdateTestError, OSError, ValueError) as error:
        parser.exit(1, f"FAIL: {error}\n")
    print(f"Verified real baseline {release['tag']}: {release['name']} (SHA-256 {release['sha256']})")


if __name__ == "__main__":
    main()
