#!/usr/bin/env python3
"""Create release assets: signed APK copy, SHA-256 checksums and latest.json."""

import argparse
import datetime as dt
import hashlib
import json
import re
import shutil
import sys
from pathlib import Path


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser()
    parser.add_argument("--apk", required=True, help="Signed release APK path")
    parser.add_argument("--version-name", required=True)
    parser.add_argument("--version-code", required=True, type=int)
    parser.add_argument("--tag", required=True, help="Git tag, e.g. v1.0.1")
    parser.add_argument("--repository", required=True, help="owner/repo")
    parser.add_argument("--min-sdk", type=int, default=24)
    parser.add_argument("--notes", default="")
    parser.add_argument("--out-dir", required=True)
    return parser.parse_args()


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def main() -> int:
    args = parse_args()
    apk = Path(args.apk)
    if not apk.is_file():
        print(f"APK not found: {apk}", file=sys.stderr)
        return 1
    if not re.fullmatch(r"[0-9A-Za-z._-]+", args.version_name):
        print("Invalid version name", file=sys.stderr)
        return 1
    if args.version_code <= 0:
        print("version-code must be positive", file=sys.stderr)
        return 1
    if not re.fullmatch(r"v[0-9A-Za-z._-]+", args.tag):
        print("Invalid tag", file=sys.stderr)
        return 1
    if not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", args.repository):
        print("Invalid repository", file=sys.stderr)
        return 1

    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    apk_name = f"bd-all-net-{args.version_name}-release.apk"
    out_apk = out_dir / apk_name
    shutil.copyfile(apk, out_apk)

    digest = sha256_file(out_apk)
    size = out_apk.stat().st_size
    checksum_line = f"{digest}  {apk_name}\n"
    (out_dir / f"{apk_name}.sha256").write_text(checksum_line, encoding="utf-8")
    (out_dir / "SHA256SUMS").write_text(checksum_line, encoding="utf-8")

    encoded_tag = args.tag
    apk_url = (
        f"https://github.com/{args.repository}/releases/download/"
        f"{encoded_tag}/{apk_name}"
    )
    now = dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")
    notes = args.notes.strip() or f"BD All Net {args.version_name} signed release."
    manifest = {
        "schema": 1,
        "versionName": args.version_name,
        "versionCode": args.version_code,
        "apkUrl": apk_url,
        "sha256": digest,
        "size": size,
        "minSdk": args.min_sdk,
        "publishedAt": now,
        "releaseNotes": notes,
    }
    (out_dir / "latest.json").write_text(
        json.dumps(manifest, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    print(f"APK: {apk_name} ({size} bytes)")
    print(f"SHA-256: {digest}")
    print(f"Manifest: {out_dir / 'latest.json'} -> {apk_url}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
