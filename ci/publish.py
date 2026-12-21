# SPDX-License-Identifier: Apache-2.0
"""Publish checked release images or a chart from the same protected tag."""

import argparse
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import sys
import tarfile
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from ci import chart, registry
from scripts import build_release as build
from scripts.build_release import require

LIMIT = 1536 << 20


def identity(name, source, version):
    build.validate(name, source, version)
    expected = {
        "GITHUB_EVENT_NAME": "push",
        "GITHUB_REPOSITORY": f"{build.ORG}/{name}",
        "GITHUB_SHA": source,
        "GITHUB_REF": "refs/tags/v" + version,
        "GITHUB_REF_PROTECTED": "true",
    }
    require(all(os.getenv(key) == value for key, value in expected.items())
            and build.SHA.fullmatch(os.environ["WORKFLOW_COMMIT"]), "Unexpected tag or release workflow")


def extract(path, destination, expected):
    """Check the build digest, then accept only bounded, unique, regular files."""
    require(registry.HEX.fullmatch(expected) and path.is_file() and not path.is_symlink()
            and 0 < path.stat().st_size <= LIMIT and build.hex_sha(path) == expected,
            "Release archive differs from the build output")
    seen = set()
    size = 0
    with tarfile.open(path, mode="r|gz") as bundle:
        for entry in bundle:
            name = entry.name
            relative = PurePosixPath(name)
            size += entry.size
            require(entry.type == tarfile.REGTYPE and not entry.pax_headers and not entry.linkname
                    and re.fullmatch(r"[A-Za-z0-9._/-]{1,240}", name)
                    and relative.as_posix() == name and not relative.is_absolute()
                    and all(p not in {".", "..", ".git", ".github"} for p in relative.parts)
                    and name not in seen and len(seen) < 192 and 0 <= entry.size <= LIMIT and size <= LIMIT,
                    "Invalid release archive entry")
            seen.add(name)
            require(re.fullmatch(r"(runtime|symbols)/(index\.json|oci-layout|blobs/sha256/[0-9a-f]{64})", name),
                    "Unexpected platform file")
            if "/blobs/sha256/" not in name:
                require(entry.size <= registry.MAX_JSON, "Oversized release metadata")
            target = destination / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            with target.open("xb") as output:
                shutil.copyfileobj(bundle.extractfile(entry), output)
            require(target.stat().st_size == entry.size, "Truncated artifact")


def read_platform(root):
    def leaf(role):
        index = registry.decode((root / role / "index.json").read_bytes())
        item, = index["manifests"]
        return item
    runtime = leaf("runtime")
    return {"digest": runtime["digest"], "size": runtime["size"], "symbolsDigest": leaf("symbols")["digest"]}


def receipt(src, info, platforms, run_id, assets):
    index = build.image_index(platforms)
    name = info["name"]
    record = dict(info, schemaVersion=2, platforms=platforms,
                  image=registry.repository(name, info["version"]) + "@" + registry.digest(index),
                  signingKeyId=registry.key_id(name), workflowCommit=os.environ["WORKFLOW_COMMIT"], runId=run_id)
    if name in build.PROVIDERS:
        record["descriptorDigest"] = chart.descriptor(src, record, assets)
    (assets / "release.json").write_bytes(registry.canonical(record) + b"\n")
    return record


def credential(path):
    return registry.decode(Path(path).read_bytes())


def publish_images(src, info, download, output, temp):
    platforms = {}
    for arch in build.ARCHES:
        extract(download / f"{arch}.tar.gz", temp / arch, os.environ[arch.upper() + "_SHA256"])
        platforms[arch] = read_platform(temp / arch)
    assets = temp / "assets"
    assets.mkdir()
    record = receipt(src, info, platforms, os.environ["GITHUB_RUN_ID"], assets)
    images = registry.layouts(temp, record)
    auth = credential(os.environ["HARBOR_AUTH_FILE"])
    target = registry.Registry(record["name"], record["version"], auth)
    debug = registry.Registry(record["name"], record["version"], auth, kind="symbols")
    target.publish(record, images, Path(os.environ["SIGNING_KEY_FILE"]).read_bytes(), debug)
    for asset in assets.iterdir():
        shutil.copyfile(asset, output / asset.name)


def publish_chart(src, info, download, output, temp):
    raw = (download / "release.json").read_bytes()
    saved = registry.decode(raw)
    require(re.fullmatch(r"[1-9][0-9]*", saved["runId"]), "Invalid build run")
    expected = temp / "expected"
    expected.mkdir()
    record = receipt(src, info, saved["platforms"], saved["runId"], expected)
    require(raw == (expected / "release.json").read_bytes(), "Release receipt does not match the tagged source")
    if info["name"] in build.PROVIDERS:
        for name in build.FILES:
            require((download / name).read_bytes() == (expected / name).read_bytes(),
                    "Provider assets differ from the released image")
    auth = credential(os.environ["IMAGE_AUTH_FILE"])
    target = registry.Registry(info["name"], info["version"], auth, readonly=True)
    debug = registry.Registry(info["name"], info["version"], auth, kind="symbols", readonly=True)
    target.verify_images(record, debug)
    # Validate both packages before publishing either. Installable CRDs go first.
    runtime = chart.package(src, record, expected, temp)
    publisher = credential(os.environ["HARBOR_AUTH_FILE"])
    receipt_sha = registry.digest(raw)[7:]
    if info["name"] in build.PROVIDERS:
        crds = chart.package(src, record, expected, temp, crds=True)
        result = chart.publish(crds, record, receipt_sha, publisher, crds=True)
        (output / "crds.json").write_bytes(registry.canonical(result) + b"\n")
    result = chart.publish(runtime, record, receipt_sha, publisher)
    (output / "chart.json").write_bytes(registry.canonical(result) + b"\n")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("stage", choices=["images", "chart"])
    parser.add_argument("product", choices=sorted(build.PRODUCTS))
    parser.add_argument("source")
    parser.add_argument("version")
    parser.add_argument("checkout", type=Path)
    parser.add_argument("download", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    os.umask(0o077)
    identity(args.product, args.source, args.version)
    with tempfile.TemporaryDirectory() as directory:
        temp = Path(directory)
        src = temp / "source"
        build.snapshot(args.checkout, args.source, src)
        info = build.inputs(src, args.product, args.source, args.version)
        args.output.mkdir(exist_ok=True)
        require(not any(args.output.iterdir()), "Use an empty receipt directory")
        stage = publish_images if args.stage == "images" else publish_chart
        stage(src, info, args.download, args.output, temp)


if __name__ == "__main__":
    main()
