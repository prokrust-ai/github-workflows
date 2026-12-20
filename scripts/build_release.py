#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Build an unsigned, content-addressed release from a tagged checkout."""

import argparse
import hashlib
import io
import json
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import tarfile
import tempfile
import tomllib
import zlib

PROVIDERS = {"connector-" + slug for slug in ("synthetic", "gcs", "s3", "bigquery", "iceberg", "paimon", "github", "snowflake", "databricks", "postgres", "adls", "redshift")}
PRODUCTS = PROVIDERS | {"web-api"}
ORG = "prokrust-ai"
SDK = f"https://github.com/{ORG}/connector-sdk"
SHA = re.compile(r"[0-9a-f]{40}")
VERSION = re.compile(r"(?:0|[1-9][0-9]{0,8})\.(?:0|[1-9][0-9]{0,8})\.(?:0|[1-9][0-9]{0,8})(?:-rc\.[1-9][0-9]{0,8})?")
INDEX = "application/vnd.oci.image.index.v1+json"
MANIFEST = "application/vnd.oci.image.manifest.v1+json"
CONFIG = "application/vnd.oci.image.config.v1+json"
LAYER = "application/vnd.oci.image.layer.v1.tar+gzip"
ARCHES = ("amd64", "arm64")
REGISTRY = "ar.prokrust.io/prokrust/"
FILES = {"descriptor.json", "connection-v1.json", "selector-v1.json"}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def compact(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def hex_sha(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def digest(path):
    return "sha256:" + hex_sha(path)


def run(*args, cwd=None):
    return subprocess.check_output(args, cwd=cwd, text=True).strip()


def validate(name, source, version):
    require(name in PRODUCTS, "Unknown product")
    require(SHA.fullmatch(source) and source != "0" * 40, "Use a full lowercase Git commit SHA")
    require(VERSION.fullmatch(version) and (name == "web-api" or not version.startswith("0.")),
            "Expected MAJOR.MINOR.PATCH or MAJOR.MINOR.PATCH-rc.N")


def snapshot(checkout, source, destination):
    """Read only tracked, regular files from the selected Git object."""
    require(run("git", "rev-parse", "HEAD", cwd=checkout) == source, "Wrong tagged source")
    files = run("git", "ls-tree", "-rz", source, cwd=checkout).split("\0")
    require(all(f.startswith(("100644 blob ", "100755 blob ")) for f in files if f),
            "Release source includes links or submodules")
    data = subprocess.check_output(["git", "archive", "--format=tar", source], cwd=checkout)
    with tarfile.open(fileobj=io.BytesIO(data)) as archive:
        archive.extractall(destination, filter="data")


def version_cargo(src, name, version):
    """Change only the product package and its local lock entry. Docker runs Cargo --locked."""
    manifest, lock = src / "Cargo.toml", src / "Cargo.lock"
    package = "prokrust-" + name
    section = "workspace.package" if name == "web-api" else "package"
    cargo = tomllib.loads(manifest.read_text())
    if name == "web-api":
        app = tomllib.loads((src / "crates/web-api/Cargo.toml").read_text())["package"]
        require(app["name"] == package and app["version"] == {"workspace": True}, "Wrong Web API package")
        selected = cargo["workspace"]["package"]
    else:
        selected = cargo["package"]
        require(selected["name"] == package, "Wrong connector package")
    old = selected["version"]
    selected["version"] = version
    before, header, rest = manifest.read_text().partition("[" + section + "]")
    manifest.write_text(before + header + rest.replace(f'version = "{old}"', f'version = "{version}"', 1))
    require(tomllib.loads(manifest.read_text()) == cargo, "Unexpected Cargo manifest change")

    locked = tomllib.loads(lock.read_text())
    entry, = (p for p in locked["package"] if p["name"] == package and "source" not in p)
    require(entry["version"] == old, "Stale product lockfile")
    entry["version"] = version
    prefix = f'[[package]]\nname = "{package}"\nversion = '
    lock.write_text(lock.read_text().replace(prefix + f'"{old}"', prefix + f'"{version}"', 1))
    require(tomllib.loads(lock.read_text()) == locked, "Unexpected Cargo dependency change")


def inputs(src, name, source, version):
    validate(name, source, version)
    info = {"name": name, "sourceCommit": source, "version": version,
            "repository": f"https://github.com/{ORG}/{name}",
            "cargoLockSha256": hex_sha(src / "Cargo.lock"),
            "rustToolchainSha256": hex_sha(src / "rust-toolchain.toml")}
    version_cargo(src, name, version)
    if name in PROVIDERS:
        info["sdkCommit"] = sdk_pin(src)
    return info


def labels(info):
    return {"org.opencontainers.image.source": info["repository"],
            "org.opencontainers.image.revision": info["sourceCommit"],
            "org.opencontainers.image.version": info["version"],
            "io.prokrust.cargo-lock.sha256": info["cargoLockSha256"],
            "io.prokrust.toolchain.sha256": info["rustToolchainSha256"]}


def bake(info, arch):
    """One solve for both outputs. Only the product's own cache is writable."""
    name = info["name"]
    own = f"ar.prokrust.io/ci-cache-{name}/build:{arch}"
    shared = "ar.prokrust.io/ci-public-cache/"
    reads = os.environ.get("CACHE_FROM", "").splitlines()
    write = os.environ.get("CACHE_TO", "")
    require(not write or write == own, "Unexpected cache destination")
    require(all(ref == own or re.fullmatch(re.escape(shared) + r"[a-z0-9.-]+:[a-zA-Z0-9_.-]+-" + arch, ref)
                for ref in reads), "Unexpected cache source")
    spec = {"context": "source", "platforms": ["linux/" + arch],
            # A changing BuildKit epoch invalidates WORKDIR and every following dependency layer.
            "args": {"PROKRUST_BUILD_VERSION": info["version"], "SOURCE_DATE_EPOCH": "0"},
            "cache-from": [{"type": "registry", "ref": ref} for ref in reads],
            "labels": labels(info)}
    targets = {}
    for role, stage in (("runtime", "web-api" if name == "web-api" else "runtime"), ("symbols", "debug-symbols")):
        targets[role] = dict(spec, target=stage, output=[{
            "type": "oci", "tar": "false", "oci-mediatypes": "true", "rewrite-timestamp": "true",
            "dest": "output/" + role}])
    if write:
        targets["runtime"]["cache-to"] = [{"type": "registry", "ref": write, "mode": "max"}]
    targets["symbols"]["labels"] = {**spec["labels"], "io.prokrust.artifact.kind": "debug-symbols"}
    return {"target": targets}


def finalize_layout(directory, labels, arch, runtime=None):
    """Keep exactly one platform and only the blobs reachable from that manifest."""

    def read(descriptor, media_type):
        hexdigest = descriptor["digest"].removeprefix("sha256:")
        require(
            descriptor["mediaType"] == media_type
            and re.fullmatch("[a-f0-9]{64}", hexdigest)
            and not {"urls", "data"} & descriptor.keys(),
            "Unexpected OCI descriptor",
        )
        path = blobs / hexdigest
        require(
            path.is_file()
            and not path.is_symlink()
            and path.stat().st_size == descriptor["size"]
            and digest(path) == descriptor["digest"],
            "Invalid OCI blob",
        )
        expected.add(path)
        if media_type != LAYER:
            return json.loads(path.read_bytes())

    blobs = directory / "blobs/sha256"
    index = directory / "index.json"
    layout = directory / "oci-layout"
    expected = {layout, index}
    require(json.loads(layout.read_bytes()) == {"imageLayoutVersion": "1.0.0"}, "Invalid OCI layout")
    raw = json.loads(index.read_bytes())
    require(raw["schemaVersion"] == 2 and raw["mediaType"] == INDEX, "Expected an OCI image index")
    (leaf,) = raw["manifests"]
    platform = {"architecture": arch, "os": "linux"}
    require(arch in ARCHES and leaf["platform"] == platform, f"Expected Linux {arch}")
    manifest = read(leaf, MANIFEST)
    require(
        manifest["schemaVersion"] == 2 and manifest["mediaType"] == MANIFEST and manifest["layers"],
        "Invalid OCI manifest",
    )
    config = read(manifest["config"], CONFIG)
    require(
        all(config[k] == v for k, v in platform.items())
        and all(config["config"]["Labels"].get(k) == v for k, v in labels.items()),
        "Unexpected image identity",
    )
    for layer in manifest["layers"]:
        read(layer, LAYER)
    require(
        all(not p.is_symlink() for p in directory.rglob("*"))
        and {p for p in directory.rglob("*") if not p.is_dir()} == expected,
        "Unexpected OCI files",
    )
    if runtime:
        # Bake exports both targets concurrently. Bind the symbol config after the runtime digest exists.
        def replace(descriptor, value):
            path = blobs / descriptor["digest"][7:]
            data = compact(value)
            sha = hashlib.sha256(data).hexdigest()
            if path.name != sha:
                (blobs / sha).write_bytes(data)
                path.unlink()
            descriptor.update(digest="sha256:" + sha, size=len(data))

        config["config"]["Labels"]["io.prokrust.runtime.digest"] = runtime
        replace(manifest["config"], config)
        replace(leaf, manifest)
    # Drop transient exporter annotations before computing the published index digest.
    entry = {key: leaf[key] for key in ("mediaType", "digest", "size", "platform")}
    index.write_bytes(compact({"schemaVersion": 2, "mediaType": INDEX, "manifests": [entry]}))
    return entry


def check_binaries(root, name, arch):
    """Check the actual ELF files without executing or unpacking the layers."""
    binary = "usr/local/bin/" + ("prokrust-web-api" if name == "web-api" else "connector")
    stem = "prokrust-" + name
    files = {}
    for role in ("runtime", "symbols"):
        base = root / role
        blobs = base / "blobs/sha256"
        entry, = json.loads((base / "index.json").read_bytes())["manifests"]
        manifest = json.loads((blobs / entry["digest"][7:]).read_bytes())
        for layer in manifest["layers"]:
            with tarfile.open(blobs / layer["digest"][7:], "r|gz") as archive:
                for item in archive:
                    path = item.name
                    require(not Path(path).name.startswith(".wh.") and ".." not in Path(path).parts
                            and (item.isfile() or item.isdir()), "Unexpected file in scratch image")
                    if item.isdir():
                        continue
                    if (role == "runtime" and path == binary) or (role == "symbols" and
                            (path == stem + ".json" or path.endswith(".debug"))):
                        require(path not in files and len(files) < 3 and item.size <= 512 << 20,
                                "Unexpected executable or symbol data")
                        require(path != binary or item.mode & 0o111, "Runtime is not executable")
                        files[path] = archive.extractfile(item).read()

    require(binary in files and stem + ".json" in files, "Missing runtime or debug metadata")
    info = json.loads(files[stem + ".json"])
    build_id = info["buildId"]
    require(re.fullmatch("[0-9a-f]{40}", build_id) and info["schemaVersion"] == 1
            and info["name"] == stem and info["linkage"] == "static", "Invalid debug metadata")
    debug = f".build-id/{build_id[:2]}/{build_id[2:]}.debug"
    require(info["debugPath"] == debug and debug in files, "Missing matching debug symbols")
    for path, kind in ((binary, "binary"), (debug, "debug")):
        data = files[path]
        machine = {"amd64": 62, "arm64": 183}[arch]
        require(data[:6] == b"\x7fELF\x02\x01" and int.from_bytes(data[18:20], "little") == machine,
                "Wrong ELF architecture")
        require(bytes.fromhex("040000001400000003000000474e5500" + build_id) in data
                and hashlib.sha256(data).hexdigest() == info[kind + "Sha256"]
                and len(data) == info[kind + "Bytes"], "Debug symbol binding mismatch")
    link = Path(debug).name.encode() + b"\0"
    link += b"\0" * (-len(link) % 4) + zlib.crc32(files[debug]).to_bytes(4, "little")
    require(link in files[binary], "Mismatched GNU debug link")


def image_index(platforms):
    """Use stable platform order regardless of which runner finished first."""
    require(set(platforms) == set(ARCHES), "Expected both Linux platforms")
    manifests = []
    for arch in ARCHES:
        item = platforms[arch]
        require(set(item) == {"digest", "size", "symbolsDigest"}
                and all(re.fullmatch("sha256:[0-9a-f]{64}", item[k]) for k in ("digest", "symbolsDigest"))
                and type(item["size"]) is int and item["size"] > 0, "Invalid platform descriptor")
        manifests.append({"mediaType": MANIFEST, "platform": {"architecture": arch, "os": "linux"},
                          "digest": item["digest"], "size": item["size"]})
    require(len({m["digest"] for m in manifests}) == len(ARCHES), "Duplicate platform manifest")
    return compact({"schemaVersion": 2, "mediaType": INDEX, "manifests": manifests})


def sdk_pin(src):
    dep = tomllib.loads((src / "Cargo.toml").read_text())["dependencies"]["prokrust-connector-sdk"]
    revision = dep["rev"]
    require(dep["git"] == SDK and SHA.fullmatch(revision), "Expected pinned public SDK")
    source = f"git+{SDK}?rev={revision}#{revision}"
    packages = tomllib.loads((src / "Cargo.lock").read_text())["package"]
    (sdk,) = (p for p in packages if p["name"] == "prokrust-connector-sdk")
    (proto,) = (p for p in packages if p["name"] == "prokrust-connector-proto")
    require(sdk["source"] == source, "SDK lock does not match its revision")
    # Before SDK 0.4.1 the protocol crate was part of the SDK checkout.
    protocol = re.escape(f"git+https://github.com/{ORG}/connector-proto?rev=")
    require(proto["source"] == source or re.fullmatch(protocol + r"([0-9a-f]{40})#\1", proto["source"]),
            "Expected the SDK's bundled protocol or a pinned public connector-proto")
    return revision


def pack(source, destination):
    """Send only regular files, without runner-specific permissions or owner names."""
    with tarfile.open(destination, "x:gz", format=tarfile.USTAR_FORMAT, compresslevel=1) as archive:
        for path in sorted(source.rglob("*")):
            require(not path.is_symlink(), "Symlink in release bundle")
            if path.is_dir():
                continue
            require(path.is_file() and path.stat().st_nlink == 1, "Expected a single regular file")
            entry = tarfile.TarInfo(path.relative_to(source).as_posix())
            entry.size = path.stat().st_size
            with path.open("rb") as data:
                archive.addfile(entry, data)


def build(checkout, name, source, version, arch, destination, archive):
    validate(name, source, version)
    require(platform.machine() in {"amd64": ("x86_64", "amd64"), "arm64": ("aarch64", "arm64")}[arch],
            "Use the matching native runner")
    require(not destination.exists(), "Build output already exists")
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp)
        src = work / "source"
        snapshot(checkout, source, src)
        info = inputs(src, name, source, version)
        targets = bake(info, arch)
        out = work / "output"
        out.mkdir()
        subprocess.run(["docker", "buildx", "bake", "--file", "-", "--provenance=false", "--sbom=false",
                        "runtime", "symbols"], cwd=work, input=compact(targets), check=True)
        runtime = finalize_layout(out / "runtime", labels(info), arch)
        finalize_layout(out / "symbols", targets["target"]["symbols"]["labels"], arch, runtime["digest"])
        if archive:
            # The publisher validates both binary pairs after extracting the archives.
            pack(out, destination)
        else:
            check_binaries(out, name, arch)
            shutil.copytree(out, destination)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--arch", required=True, choices=ARCHES)
    parser.add_argument("--archive", action="store_true")
    parser.add_argument("--source-dir", required=True, type=Path)
    parser.add_argument("product", choices=sorted(PRODUCTS))
    parser.add_argument("source")
    parser.add_argument("version")
    parser.add_argument("destination", type=Path)
    args = parser.parse_args()
    os.umask(0o022)
    build(args.source_dir, args.product, args.source, args.version, args.arch, args.destination, args.archive)
