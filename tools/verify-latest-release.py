#!/usr/bin/env python3
"""Verify that GitHub's "latest release" resolves to the expected published build.

The in-app updater reads
https://github.com/<owner/repo>/releases/latest/download/latest.json.
That URL follows GitHub's mutable "latest release" pointer, which is NOT
updated automatically when a draft release is published in the same PATCH
that flips draft=false. A release can therefore be published while
/releases/latest still points at the previous tag. This tool fails loudly
unless the latest pointer, the attached manifest, the APK asset metadata and
(optionally) the local APK all agree with the expected release.
"""

import argparse
import hashlib
import json
import os
import re
import sys
import urllib.error
import urllib.request


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser()
    parser.add_argument("--repository", required=True, help="owner/repo")
    parser.add_argument("--expected-tag", required=True, help="e.g. v1.0.86")
    parser.add_argument("--expected-version-code", type=int, default=0)
    parser.add_argument("--apk", default="", help="Optional local APK to checksum")
    return parser.parse_args()


def request(url: str, accept: str = "application/json", timeout: int = 30):
    headers = {
        "Accept": accept,
        "Cache-Control": "no-cache",
        "User-Agent": "bd-all-net-release-verifier",
    }
    token = os.environ.get("GITHUB_TOKEN", "").strip()
    if token and url.startswith("https://api.github.com/"):
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(url, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, resp.read(), resp.geturl()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read(), url
    except Exception as exc:  # noqa: BLE001 - report as verification failure
        return None, str(exc).encode(), url


def sha256_file(path: str) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def main() -> int:
    args = parse_args()
    repo = args.repository
    tag = args.expected_tag
    version = tag.removeprefix("v")
    results = []

    def check(name: str, ok: bool, detail: str = "") -> None:
        results.append((name, ok))
        suffix = f" :: {detail}" if detail else ""
        print(("PASS " if ok else "FAIL ") + name + suffix)

    api_url = f"https://api.github.com/repos/{repo}/releases/latest"
    status, body, _ = request(api_url)
    latest = {}
    if status == 200:
        try:
            latest = json.loads(body)
        except Exception:  # noqa: BLE001
            latest = {}
    check(
        "releases/latest HTTP 200",
        status == 200,
        f"status={status}",
    )
    check(
        "releases/latest tag matches expected",
        latest.get("tag_name") == tag,
        f"latest={latest.get('tag_name')!r} expected={tag!r}",
    )
    check(
        "releases/latest is published stable",
        latest.get("draft") is False and latest.get("prerelease") is False,
    )

    assets = {item.get("name"): item for item in latest.get("assets", [])}
    expected_apk_name = f"bd-all-net-{version}-release.apk"
    apk_asset = assets.get(expected_apk_name)
    manifest_asset = assets.get("latest.json")
    check(
        "latest release has expected APK asset",
        apk_asset is not None and apk_asset.get("state", "uploaded") == "uploaded",
        str(sorted(assets)),
    )
    check(
        "latest release has uploaded latest.json asset",
        manifest_asset is not None and manifest_asset.get("state", "uploaded") == "uploaded",
    )

    manifest_url = f"https://github.com/{repo}/releases/latest/download/latest.json"
    status, body, final_url = request(manifest_url)
    check(
        "releases/latest/download/latest.json HTTP 200",
        status == 200,
        f"status={status} final={final_url[:100]}",
    )
    manifest_body = body
    manifest = {}
    if status == 200:
        try:
            manifest = json.loads(body)
        except Exception:  # noqa: BLE001
            manifest = {}
    check("manifest is valid JSON", isinstance(manifest, dict) and bool(manifest))
    check("manifest schema is 1", manifest.get("schema") == 1)
    check(
        "manifest versionName matches expected tag",
        manifest.get("versionName") == version,
        f"manifest={manifest.get('versionName')!r} expected={version!r}",
    )
    code = manifest.get("versionCode")
    check(
        "manifest versionCode is a positive int",
        isinstance(code, int) and code > 0,
        str(code),
    )
    if args.expected_version_code:
        check(
            "manifest versionCode matches expected",
            code == args.expected_version_code,
            f"manifest={code} expected={args.expected_version_code}",
        )
    manifest_sha = str(manifest.get("sha256", "")).lower()
    check(
        "manifest sha256 is 64 lowercase hex",
        bool(re.fullmatch(r"[0-9a-f]{64}", manifest_sha)),
        manifest_sha,
    )
    manifest_size = manifest.get("size")
    check(
        "manifest size is valid",
        isinstance(manifest_size, int) and 0 < manifest_size < 200 * 1024 * 1024,
        str(manifest_size),
    )
    apk_url = str(manifest.get("apkUrl", ""))
    check(
        "manifest apkUrl points at expected release APK",
        apk_url == f"https://github.com/{repo}/releases/download/{tag}/{expected_apk_name}",
        apk_url,
    )

    if apk_asset is not None:
        asset_size = apk_asset.get("size")
        asset_digest = str(apk_asset.get("digest") or "")
        check(
            "manifest size matches attached APK asset size",
            manifest_size == asset_size,
            f"manifest={manifest_size} asset={asset_size}",
        )
        check(
            "manifest sha256 matches attached APK asset digest",
            asset_digest.lower() == f"sha256:{manifest_sha}",
            f"asset={asset_digest} manifest={manifest_sha}",
        )
        check(
            "manifest apkUrl matches attached APK asset URL",
            apk_url == str(apk_asset.get("browser_download_url", "")),
            f"asset={apk_asset.get('browser_download_url')}",
        )
    if manifest_asset is not None and manifest_body:
        manifest_digest = str(manifest_asset.get("digest") or "")
        actual_manifest_sha = hashlib.sha256(manifest_body).hexdigest()
        check(
            "attached latest.json digest matches downloaded manifest bytes",
            manifest_digest.lower() == f"sha256:{actual_manifest_sha}",
            f"asset={manifest_digest} downloaded=sha256:{actual_manifest_sha}",
        )

    if args.apk:
        local_sha = sha256_file(args.apk)
        check(
            "manifest sha256 matches local APK",
            local_sha == manifest_sha,
            f"local={local_sha} manifest={manifest_sha}",
        )
        if apk_asset is not None:
            check(
                "local APK size matches manifest",
                os.path.getsize(args.apk) == manifest_size,
                f"local={os.path.getsize(args.apk)} manifest={manifest_size}",
            )

    failures = [name for name, ok in results if not ok]
    print(f"SUMMARY pass={len(results) - len(failures)} fail={len(failures)}")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
