# SPDX-License-Identifier: Apache-2.0
"""Test the privilege boundary using ephemeral keys and an in-memory registry."""
import io
import os
from pathlib import Path
import subprocess
import tarfile
import tempfile
import unittest
import zlib
from unittest.mock import patch

from ci import publish, registry as r


class MemoryRegistry(r.Registry):
    def __init__(self, version, kind):
        self.name = "connector-synthetic"
        self.repo = r.repository(self.name, version, kind)
        self.items = {}

    def get(self, ref, blob=False):
        return self.items.get(ref)

    def put_blob(self, sha, data):
        if not isinstance(data, bytes):
            data = data.read_bytes()
        assert r.digest(data) == sha
        self.items[sha] = data

    def put(self, ref, data, media):
        assert ref not in self.items or self.items[ref] == data
        self.items[ref] = data


class Publishing(unittest.TestCase):
    def test_production_root(self):
        self.assertEqual(len(r.public_key("connector-synthetic")), 91)
        self.assertEqual(r.key_id("web-api"), "web-api-1")
        self.assertEqual(r.key_id("connector-s3"), "connector-1")
        for slug in ("github", "snowflake", "databricks", "postgres", "adls", "redshift"):
            product = f"connector-{slug}"
            self.assertEqual(r.key_id(product), "connector-1")
            self.assertEqual(r.CRD_CHARTS[product], f"prokrust-{slug}-crds")
        with self.assertRaises(ValueError):
            r.public_key("operator")

    def test_claim(self):
        repo = "ar.prokrust.io/connectors/connector-s3"
        sha = r.digest(b"oci")
        doc = r.image_claim(repo, sha)
        self.assertEqual(r.decode(doc)["critical"]["image"], {"docker-manifest-digest": sha})
        self.assertTrue(doc.endswith(b"\n"))
        self.assertEqual(r.decode(doc)["critical"]["identity"]["docker-reference"], repo)
        for wrong in (repo.replace("connector-s3", "operator"), repo + "/connector-s3", repo + ":latest",
                      "ar.prokrust.io/connectors/web-api", "ar.prokrust.io/prokrust/connector-s3"):
            with self.assertRaises(ValueError):
                r.image_claim(wrong, sha)

    def test_sign_readback_and_conflict(self):
        pem = subprocess.check_output(["openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout"])
        public = r.openssl("pkey", "-pubout", "-outform", "DER", data=pem)
        for version in ("1.2.0", "1.2.0-rc.1"):
            with self.subTest(version=version):
                self.check_publication(version, pem, public)

    def check_publication(self, version, pem, public):
        repo = MemoryRegistry(version, "image")
        debug = MemoryRegistry(version, "symbols")
        manifests = {"arm64": b"arm", "amd64": b"x86"}
        symbols = {"arm64": b"arm-debug", "amd64": b"x86-debug"}
        platforms = {a: dict(digest=r.digest(m), size=len(m), symbolsDigest=r.digest(symbols[a]))
                     for a, m in manifests.items()}
        index = r.image_index(platforms)
        self.assertEqual([entry["platform"]["architecture"] for entry in r.decode(index)["manifests"]],
                         ["amd64", "arm64"])
        record = dict(name=repo.name, version=version, image=repo.repo + "@" + r.digest(index), platforms=platforms)
        runtime_blob = r.digest(b"runtime data")
        symbols_blob = r.digest(b"debug data")
        images = (index, manifests, symbols, {runtime_blob: b"runtime data"}, {symbols_blob: b"debug data"})
        with patch.object(r, "public_key", return_value=public):
            with self.assertRaises(ValueError):
                repo.publish(record, images, b"wrong key", debug)
            self.assertEqual(repo.items, {})
            repo.publish(record, images, pem, debug)
            before, private = dict(repo.items), dict(debug.items)
            self.assertNotIn(symbols_blob, before)
            self.assertNotIn(runtime_blob, private)
            self.assertFalse(any(k.endswith("-symbols") for k in before))
            self.assertIn(symbols_blob, private)
            self.assertIn(runtime_blob, before)
            repo.publish(record, images, pem, debug)
            self.assertEqual(repo.items, before)
            self.assertEqual(len([k for k in before if k.endswith(".sig")]), 3)
            self.assertEqual(len([k for k in private if k.endswith(".sig")]), 2)
            self.assertEqual(debug.items, private)
            with self.assertRaisesRegex(ValueError, "publication targets"):
                repo.publish(record, images, pem, repo)
            repo.verify_images(record, debug)
            sig = r.digest(symbols["amd64"]).replace(":", "-") + ".sig"
            del debug.items[sig]
            with self.assertRaisesRegex(ValueError, "Missing published signature"):
                repo.verify_images(record, debug)
            debug.items = dict(private)
            for arch in manifests:
                self.assertEqual(private[version + "-" + arch + "-symbols"], symbols[arch])
                self.assertIn(r.digest(manifests[arch]).replace(":", "-") + ".sig", before)
            for ref in (version + "-amd64-symbols", version + "-arm64-symbols"):
                debug.items = {ref: b"previous"}
                with self.assertRaisesRegex(ValueError, "already bound"):
                    repo.publish(record, images, pem, debug)
                self.assertEqual(debug.items, {ref: b"previous"})
            debug.items = private
            repo.items = dict(before)
            repo.items[record["version"]] = b"old version"
            with self.assertRaises(ValueError):
                repo.publish(record, images, pem, debug)
            repo.items = before
            tag = r.digest(b"x86").replace(":", "-") + ".sig"
            repo.items[tag] = repo.items[r.digest(index).replace(":", "-") + ".sig"]
            with self.assertRaises(ValueError):
                repo.publish(record, images, pem, debug)

    @patch.object(r, "call")
    def test_repository_scopes(self, call):
        call.return_value = 200, b'{"token":"test"}', {}
        auth = {"username":"test", "password":"test"}
        for version, projects in (("1.0.0", ("prokrust", "symbols", "charts")),
                                  ("1.0.0-rc.2", ("prerelease", "prerelease-symbols", "prerelease/charts"))):
            for kind, prefix in zip(("image", "symbols", "chart"), projects):
                for name in r.PRODUCTS | (set(r.CRD_CHARTS.values()) if kind == "chart" else set()):
                    target = r.Registry(name, version, auth, kind=kind, readonly=True)
                    public = kind == "image" and version == "1.0.0" and name in r.PROVIDERS
                    expected = ("connectors" if public else prefix) + "/" + name
                    self.assertEqual(target.path, expected)
                    self.assertEqual("Authorization" in call.call_args.kwargs["headers"], not public)
                    query = r.parse.parse_qs(r.parse.urlsplit(call.call_args.args[0]).query)
                    self.assertEqual(query["scope"], [f"repository:{expected}:pull"])
                    r.Registry(name, version, auth, kind=kind)
                    self.assertIn("Authorization", call.call_args.kwargs["headers"])
                    query = r.parse.parse_qs(r.parse.urlsplit(call.call_args.args[0]).query)
                    self.assertEqual(query["scope"], [f"repository:{expected}:pull,push"])
        for invalid in ("latest", "1.0.0-rc.0", "1.0.0-beta.1", "v1.0.0"):
            with self.assertRaises(ValueError):
                r.Registry("web-api", invalid, auth)

    def test_layouts_and_bound_symbols(self):
        def layout(arch, runtime=None, *, machine=None, binding=None):
            base = root / arch / ("symbols" if runtime else "runtime")
            blobs = base / "blobs/sha256"
            blobs.mkdir(parents=True, exist_ok=True)

            def blob(media, data):
                sha = r.digest(data)
                (blobs / sha[7:]).write_bytes(data)
                return dict(mediaType=media, digest=sha, size=len(data))

            labels = r.labels(record)
            if runtime:
                labels.update({"io.prokrust.artifact.kind": "debug-symbols",
                               "io.prokrust.runtime.digest": binding or runtime["digest"]})
            config = blob(r.CONFIG, r.canonical(dict(os="linux", architecture=machine or arch,
                                                     config=dict(Labels=labels, Entrypoint=["/usr/local/bin/connector"]))))
            manifest = blob(r.MANIFEST, r.canonical(dict(mediaType=r.MANIFEST, schemaVersion=2,
                            config=config, layers=[blob(r.LAYER, layer(arch, bool(runtime), fault))])))
            manifest["platform"] = dict(os="linux", architecture=arch)
            (base / "index.json").write_bytes(r.canonical(dict(schemaVersion=2, mediaType=r.INDEX,
                                                               manifests=[manifest])))
            (base / "oci-layout").write_bytes(b'{"imageLayoutVersion":"1.0.0"}')
            return manifest

        def layer(arch, symbols, fault):
            machine = {"arm64": 183, "amd64": 62}[arch]
            if fault == "bad-elf":
                machine = 245
            build_id = "d" * 40
            header = b"\x7fELF\x02\x01" + bytes(12) + machine.to_bytes(2, "little")
            note = bytes.fromhex("040000001400000003000000474e5500" + build_id)
            path = ".build-id/dd/" + build_id[2:] + ".debug"
            debug = header + note
            crc = zlib.crc32(debug) ^ (fault == "bad-crc")
            exe = header + note + Path(path).name.encode() + bytes(4) + crc.to_bytes(4, "little")
            info = dict(schemaVersion=1, name="prokrust-connector-s3", buildId=build_id, linkage="static",
                        binarySha256=r.digest(exe)[7:], binaryBytes=len(exe), debugPath=path,
                        debugSha256=r.digest(debug)[7:], debugBytes=len(debug))
            if fault == "bad-digest":
                info["debugSha256"] = "0" * 64
            files = {path: debug, info["name"] + ".json": r.canonical(info)} if symbols else {
                "usr/local/bin/connector": exe, "usr/share/licenses/LICENSE": b"license"}
            if fault == "whiteout":
                files["usr/local/bin/.wh.connector"] = b""
            body = io.BytesIO()
            with tarfile.open(fileobj=body, mode="w:gz") as tar:
                for path, data in files.items():
                    entry = tarfile.TarInfo(path)
                    entry.mode = 0o555
                    entry.size = len(data)
                    tar.addfile(entry, io.BytesIO(data))
            return body.getvalue()

        for fault in ("none", "swapped", "size", "foreign", "missing", "extra", "duplicate", "index",
                      "bad-elf", "bad-crc", "bad-digest", "whiteout"):
            with self.subTest(fault=fault), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                record = dict(repository="https://github.com/prokrust-ai/connector-s3", sourceCommit="a"*40,
                              version="1.6.0", name="connector-s3", cargoLockSha256="d"*64,
                              rustToolchainSha256="e"*64)
                pins = {}
                for arch in ("arm64", "amd64"):
                    runtime = layout(arch, machine="s390x" if fault == "foreign" and arch == "amd64" else None)
                    debug = layout(arch, runtime, binding=pins["arm64"]["digest"]
                                   if fault == "swapped" and arch == "amd64" else None)
                    pins[arch] = dict(digest=runtime["digest"], size=runtime["size"], symbolsDigest=debug["digest"])
                if fault == "size":
                    pins["amd64"]["size"] += 1
                record["image"] = "ar.prokrust.io/connectors/connector-s3@" + r.digest(r.image_index(pins))
                record["platforms"] = pins
                if fault == "none":
                    index, manifests, debug, blobs, symbols = r.layouts(root, record)
                    self.assertEqual(set(manifests), {"amd64", "arm64"})
                    self.assertEqual(set(debug), set(manifests))
                    self.assertEqual((len(blobs), len(symbols)), (4, 4))
                    self.assertTrue(record["image"].endswith(r.digest(index)))
                    continue
                if fault == "missing":
                    del pins["amd64"]
                if fault == "extra":
                    pins["other"] = pins["amd64"]
                if fault == "duplicate":
                    pins["amd64"] = pins["arm64"]
                if fault == "index":
                    record["image"] = record["image"].split("@")[0] + "@" + pins["arm64"]["digest"]
                with self.assertRaises(ValueError):
                    r.layouts(root, record)

    def test_handoff(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source = root / "source"
            source.mkdir()
            (source / "runtime").mkdir()
            (source / "runtime/index.json").write_bytes(b"{}")
            bundle = root / "candidate.tar.gz"
            publish.build.pack(source, bundle)
            expected = publish.build.hex_sha(bundle)
            publish.extract(bundle, root / "unpacked", expected)
            self.assertEqual((root / "unpacked/runtime/index.json").read_bytes(), b"{}")
            with bundle.open("ab") as changed:
                changed.write(b"changed")
            with self.assertRaisesRegex(ValueError, "differs from the build output"):
                publish.extract(bundle, root / "changed", expected)
            self.assertFalse((root / "changed").exists())

    def test_invalid_archive(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "candidate"
            for name in ("../escape", "/etc/test", "chart/../secret", "chart/.git/config",
                         "extra.py", "runtime/not-an-oci-layout"):
                with tarfile.open(path, "w:gz") as tf:
                    entry = tarfile.TarInfo(name)
                    entry.size = 1
                    tf.addfile(entry, io.BytesIO(b"a"))
                with self.assertRaises(ValueError):
                    publish.extract(path, Path(tmp) / "scratch", publish.build.hex_sha(path))

    def test_protected_tag_context(self):
        name, source, version = "web-api", "d" * 40, "0.4.0-rc.1"
        valid = dict(GITHUB_EVENT_NAME="push", GITHUB_REPOSITORY="prokrust-ai/web-api",
                     GITHUB_REF="refs/tags/v" + version, GITHUB_REF_PROTECTED="true",
                     GITHUB_SHA=source, WORKFLOW_COMMIT="c" * 40)
        with patch.dict(os.environ, valid):
            publish.identity(name, source, version)
            for field, value in [("GITHUB_REF", "refs/heads/main"), ("GITHUB_EVENT_NAME", "workflow_dispatch"),
                                 ("GITHUB_REPOSITORY", "prokrust-ai/connector-s3"), ("GITHUB_SHA", "a"*40),
                                 ("GITHUB_REF_PROTECTED", "false"), ("WORKFLOW_COMMIT", "main")]:
                with patch.dict(os.environ, {field: value}), self.assertRaises(ValueError):
                    publish.identity(name, source, version)

    def test_chart_retry_rejects_modified_receipt(self):
        info = dict(name="web-api", sourceCommit="a"*40, version="0.3.1",
                    repository="https://github.com/prokrust-ai/web-api", cargoLockSha256="d"*64,
                    rustToolchainSha256="e"*64)
        pins = {arch: dict(digest="sha256:"+digit*64, size=4, symbolsDigest="sha256:"+sym*64)
                for arch, digit, sym in (("arm64","a","b"), ("amd64","c","d"))}
        with tempfile.TemporaryDirectory() as tmp, patch.dict(os.environ, WORKFLOW_COMMIT="b"*40):
            root = Path(tmp)
            rec = publish.receipt(root, info, pins, "123", root)
            self.assertEqual(rec["signingKeyId"], "web-api-1")
            self.assertNotIn("descriptorDigest", rec)
            rec["version"] = "9.9.9"
            (root / "release.json").write_bytes(r.canonical(rec) + b"\n")
            with self.assertRaisesRegex(ValueError, "does not match"):
                publish.publish_chart(root, info, root, root, root)
