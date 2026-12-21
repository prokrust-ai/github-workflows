"""Validate and publish immutable Linux layouts and their delegated signatures."""
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import time
from urllib import error, parse, request

from scripts.build_release import (
    ARCHES, CONFIG, INDEX, LAYER, MANIFEST, PRODUCTS, PROVIDERS, VERSION, check_binaries, image_index, labels, require,
)

HOST = "https://ar.prokrust.io"
SIGNATURE = "dev.cosignproject.cosign/signature"
KEY = "ai.prokrust.release.key-id"
SIMPLE = "application/vnd.dev.cosign.simplesigning.v1+json"
SPKI = bytes.fromhex("3059301306072a8648ce3d020106082a8648ce3d030107034200")
HEX = re.compile("[a-f0-9]{64}")
MAX_JSON = 4 << 20
CRD_CHARTS = {name: f"prokrust-{name.removeprefix('connector-')}-crds" for name in PROVIDERS}


def channels(name):
    return {
        "image": ("connectors" if name in PROVIDERS else "prokrust", "prerelease"),
        "symbols": ("symbols", "prerelease-symbols"),
        "chart": ("charts", "prerelease/charts"),
    }


def repository(name, version, kind="image"):
    projects = channels(name)
    require(kind in projects and (name in PRODUCTS or (kind == "chart" and name in CRD_CHARTS.values())),
            "Unexpected registry repository")
    require(VERSION.fullmatch(version), "Invalid release version")
    return f"{HOST[8:]}/{projects[kind]['-rc.' in version]}/{name}"


def role(name):
    require(name in PRODUCTS, "Unknown image repository")
    return "web-api" if name == "web-api" else "connector"


def key_id(name):
    return role(name) + "-1"


def canonical(value):
    return json.dumps(value, ensure_ascii=True, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def unique(items):
    obj = dict(items)
    require(len(items) == len(obj), "Duplicate JSON key")
    return obj


def decode(body):
    require(len(body) <= MAX_JSON, "Metadata too large")
    return json.loads(body.decode("utf-8"), object_pairs_hook=unique)


def b64(body):
    return base64.b64encode(body).decode("ascii")


def digest(body):
    return "sha256:" + hashlib.sha256(body).hexdigest()


def openssl(*args, data):
    # No job environment in subprocesses. Private input only on stdin.
    result = subprocess.run(["/usr/bin/openssl", *map(str, args)], input=data, capture_output=True,
                            env={"PATH": os.defpath}, cwd="/", timeout=60)
    require(result.returncode == 0, "Cryptographic operation failed")
    return result.stdout


def verify(public, message, signature):
    require(len(signature) in range(8, 73), "Expected ECDSA signature")
    with tempfile.TemporaryDirectory() as directory:
        key, sig = Path(directory, "public.der"), Path(directory, "signature.der")
        key.write_bytes(public)
        sig.write_bytes(signature)
        openssl("dgst", "-sha256", "-keyform", "DER", "-verify", key, "-signature", sig, data=message)


def public_key(name):
    directory = Path(__file__).resolve().parent
    root = base64.b64decode((directory / "root.b64").read_text().strip(), validate=True)
    require(digest(SPKI + root) == "sha256:1454d3fd1fed062672df4f8414768a20cc1b0858ab53d78804c25c8a84660e85",
            "Wrong release root")
    signed = decode((directory / "trust.json").read_bytes())
    require(signed["keyId"] == "root", "Wrong trust issuer")
    body = base64.b64decode(signed["payload"], validate=True)
    verify(SPKI + root, body, base64.b64decode(signed["signature"], validate=True))
    trust = decode(body)
    require(trust["schemaVersion"] == 1 and trust["revision"] >= 1 and trust["expires"] > time.time(),
            "Expired or invalid release trust")
    key, = [k for k in trust["keys"] if k["id"] == key_id(name)]
    require(key["role"] == role(name), "Wrong signing delegation")
    point = base64.b64decode(key["publicKey"], validate=True)
    require(len(point) == 65 and point[0] == 4, "Invalid P-256 delegation")
    return SPKI + point


def image_claim(repo, sha):
    project, _, name = repo.rpartition("/")
    projects = channels(name)
    require(project in {HOST[8:] + "/" + p for p in projects["image"] + projects["symbols"]} and name in PRODUCTS
            and re.fullmatch(r"sha256:[a-f0-9]{64}", sha), "Unexpected image")
    return canonical({"critical": {"identity": {"docker-reference": repo},
                                   "image": {"docker-manifest-digest": sha},
                                   "type": "cosign container image signature"}, "optional": None}) + b"\n"


def check_key(public, pem):
    derived = openssl("pkey", "-in", "/dev/stdin", "-passin", "pass:", "-pubout", "-outform", "DER", data=pem)
    require(derived == public, "Unexpected private key")


def sign(public, pem, payload):
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory, "claim")
        path.write_bytes(payload)
        sig = openssl("dgst", "-sha256", "-sign", "/dev/stdin", "-passin", "pass:", path, data=pem)
    verify(public, payload, sig)
    return sig


def layout(root, record, arch, symbols):
    blobs = {}
    name = "symbols" if symbols else "runtime"
    base = root / arch / name
    require(decode((base / "oci-layout").read_bytes()) == {"imageLayoutVersion": "1.0.0"}, "Wrong OCI layout")
    index = (base / "index.json").read_bytes()
    entry, = decode(index)["manifests"]
    platform = {"architecture": arch, "os": "linux"}
    pins = record["platforms"][arch]
    expected = pins["symbolsDigest" if symbols else "digest"]
    require(index == canonical({"schemaVersion": 2, "mediaType": INDEX,
                                "manifests": [{"digest": expected, "size": entry["size"],
                                               "mediaType": MANIFEST, "platform": platform}]}), "Wrong image index")

    def blob(desc, media, limit):
        sha = desc["digest"]
        require(set(desc) <= {"mediaType", "size", "digest", "platform", "annotations"} and
                desc["mediaType"] == media and re.fullmatch("sha256:[a-f0-9]{64}", sha), "Unexpected blob")
        path = base / "blobs" / "sha256" / sha[7:]
        require(type(desc["size"]) is int and 0 < desc["size"] == path.stat().st_size <= limit, "Blob size mismatch")
        with path.open("rb") as stream:
            require(hashlib.file_digest(stream, "sha256").hexdigest() == sha[7:], "Blob hash mismatch")
        return path

    manifest = blob(entry, MANIFEST, MAX_JSON).read_bytes()
    doc = decode(manifest)
    require(set(doc) == {"schemaVersion", "mediaType", "config", "layers"} and doc["schemaVersion"] == 2
            and doc["mediaType"] == MANIFEST and 0 < len(doc["layers"]) <= 32, "Invalid manifest")
    config = blob(doc["config"], CONFIG, MAX_JSON)
    image = decode(config.read_bytes())
    require(all(image[k] == v for k, v in platform.items()), f"Expected Linux {arch} image")
    expected_labels = labels(record)
    if symbols:
        expected_labels.update({"io.prokrust.artifact.kind": "debug-symbols",
                                "io.prokrust.runtime.digest": pins["digest"]})
    else:
        exe = "prokrust-web-api" if record["name"] == "web-api" else "connector"
        require(pins["size"] == len(manifest)
                and image["config"]["Entrypoint"] == ["/usr/local/bin/" + exe], "Wrong runtime executable")
    require(all(image["config"]["Labels"].get(k) == v for k, v in expected_labels.items()), "Unbound image labels")
    blobs[doc["config"]["digest"]] = config
    for layer in doc["layers"]:
        blobs[layer["digest"]] = blob(layer, LAYER, 768 << 20)
    require({path for path in base.rglob("*") if path.is_file()} == {
        base / "oci-layout", base / "index.json", base / "blobs/sha256" / expected[7:], *blobs.values()
    }, "Unexpected OCI files")
    return manifest, blobs


def layouts(root, record):
    index = image_index(record["platforms"])
    require(record["image"] == repository(record["name"], record["version"]) + "@" + digest(index),
            "Runtime index mismatch")
    manifests, symbols, images, debug = {}, {}, {}, {}
    for arch in ARCHES:
        manifests[arch], runtime_blobs = layout(root, record, arch, False)
        symbols[arch], debug_blobs = layout(root, record, arch, True)
        check_binaries(root / arch, record["name"], arch)
        images.update(runtime_blobs)
        debug.update(debug_blobs)
    return index, manifests, symbols, images, debug


class NoRedirect(request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        raise ValueError("Unexpected service redirect")


def call(url, method="GET", headers=None, data=None, accept=(200,)):
    client = request.build_opener(request.ProxyHandler({}), NoRedirect())
    req = request.Request(url, data=data, headers=headers or {}, method=method)
    try:
        response = client.open(req, timeout=240)
    except error.HTTPError as exc:
        response = exc
    with response:
        require(response.status in accept, "Unexpected response from " + parse.urlsplit(url).hostname +
                " (" + str(response.status) + ")")
        body = response.read(MAX_JSON + 1)
        require(len(body) <= MAX_JSON, "Response too large")
        return response.status, body, response.headers


class Registry:
    def __init__(self, name, version, auth, *, kind="image", readonly=False):
        self.name = name
        self.repo = repository(name, version, kind)
        self.path = self.repo.split("/", 1)[1]
        self.base = HOST + "/v2/" + self.path
        # Stable connector verification must succeed for anonymous consumers.
        headers = {}
        if not (readonly and self.path.startswith("connectors/")):
            basic = b64((auth["username"] + ":" + auth["password"]).encode())
            headers["Authorization"] = "Basic " + basic
        scope = "repository:" + self.path + (":pull" if readonly else ":pull,push")
        query = parse.urlencode({"service": "harbor-registry", "scope": scope})
        _, body, _ = call(HOST + "/service/token?" + query, headers=headers)
        info = decode(body)
        token = info.get("token") or info["access_token"]
        self.headers = {"Authorization": "Bearer " + token}

    def get(self, ref, blob=False):
        require(re.fullmatch(r"(sha256:[0-9a-f]{64}|[a-zA-Z0-9][a-zA-Z0-9._-]{0,127})", ref), "Invalid reference")
        status, raw, _ = call(self.base + ("/blobs/" if blob else "/manifests/") + ref,
                              headers={**self.headers, "Accept": INDEX + ", " + MANIFEST + ", */*"},
                              accept=(200, 404))
        if status == 404:
            return None
        if ref.startswith("sha256:"):
            require(digest(raw) == ref, "Registry digest mismatch")
        return raw

    def put_blob(self, sha, src):
        require(re.fullmatch("sha256:[a-f0-9]{64}", sha), "Invalid upload")
        status, _, _ = call(self.base + "/blobs/" + sha, "HEAD", self.headers, accept=(200, 404))
        if status == 200:
            return
        _, _, headers = call(self.base + "/blobs/uploads/", "POST", self.headers, b"", (202,))
        url = parse.urljoin(self.base + "/", headers["Location"])
        prefix = self.base + "/blobs/uploads/"
        require(url.startswith(prefix) and re.fullmatch("[a-zA-Z0-9_-]+", parse.urlsplit(url).path.split("/")[-1])
                and "digest" not in parse.parse_qs(parse.urlsplit(url).query) and "#" not in url, "Invalid upload URL")
        data = src if isinstance(src, bytes) else src.read_bytes()
        require(digest(data) == sha, "Unexpected blob data")
        call(url + ("&" if "?" in url else "?") + "digest=" + parse.quote(sha), "PUT",
             {**self.headers, "Content-Type": "application/octet-stream"}, data, (201,))

    def put(self, ref, data, media):
        old = self.get(ref)
        if old is None:
            call(self.base + "/manifests/" + ref, "PUT", {**self.headers, "Content-Type": media}, data, (201,))
            old = self.get(ref)
        require(old == data, "Immutable manifest conflict")

    def signature(self, sha, public, pem=None):
        payload = image_claim(self.repo, sha)
        tag = sha.replace(":", "-") + ".sig"
        signed = self.get(tag)
        if signed is None:
            require(pem, "Missing published signature")
            signature = sign(public, pem, payload)
            self.put_blob(digest(b"{}"), b"{}")
            self.put_blob(digest(payload), payload)
            doc = {"schemaVersion": 2, "mediaType": MANIFEST,
                   "config": {"mediaType": CONFIG, "size": 2, "digest": digest(b"{}")},
                   "layers": [{"mediaType": SIMPLE, "size": len(payload), "digest": digest(payload),
                               "annotations": {KEY: key_id(self.name), SIGNATURE: b64(signature)}}]}
            self.put(tag, canonical(doc) + b"\n", MANIFEST)
            signed = self.get(tag)
        doc = decode(signed)
        layer, = doc["layers"]
        require(doc["schemaVersion"] == 2 and doc["mediaType"] == MANIFEST and layer["mediaType"] == SIMPLE
                and layer["size"] == len(payload) and layer["digest"] == digest(payload)
                and self.get(layer["digest"], blob=True) == payload and layer["annotations"][KEY] == key_id(self.name),
                "Signature readback mismatch")
        verify(public, payload, base64.b64decode(layer["annotations"][SIGNATURE], validate=True))

    def check_targets(self, record, debug):
        version = record["version"]
        require(record["name"] == self.name == debug.name and self.repo == repository(self.name, version)
                and debug.repo == repository(self.name, version, "symbols"), "Unexpected publication targets")

    def verify_images(self, record, debug):
        """Check the published tag, content and all five signatures before releasing Helm."""
        self.check_targets(record, debug)
        public = public_key(self.name)
        version = record["version"]
        index = image_index(record["platforms"])
        require(record["image"] == self.repo + "@" + digest(index)
                and self.get(version) == index, "Published image index mismatch")
        self.signature(digest(index), public)
        for arch, pins in record["platforms"].items():
            manifest = self.get(pins["digest"])
            symbols = debug.get(f"{version}-{arch}-symbols")
            require(manifest and len(manifest) == pins["size"] and digest(manifest) == pins["digest"]
                    and symbols and digest(symbols) == pins["symbolsDigest"], "Published artifact mismatch")
            self.signature(pins["digest"], public)
            debug.signature(pins["symbolsDigest"], public)

    def publish(self, record, images, pem, debug):
        self.check_targets(record, debug)
        public = public_key(self.name)
        check_key(public, pem)
        index, manifests, symbols, runtime_blobs, debug_blobs = images
        version = record["version"]
        require(record["name"] == self.name and record["image"] == self.repo + "@" + digest(index)
                and index == image_index(record["platforms"]), "Release mismatch")
        tags = [(self, version, index)]
        for arch in ARCHES:
            pins = record["platforms"][arch]
            require(digest(manifests[arch]) == pins["digest"] and len(manifests[arch]) == pins["size"]
                    and digest(symbols[arch]) == pins["symbolsDigest"], "Platform mismatch")
            tags.append((debug, f"{version}-{arch}-symbols", symbols[arch]))
        for target, ref, data in tags:
            require(target.get(ref) in (None, data), "Version already bound to a different digest")
        for target, blobs in ((self, runtime_blobs), (debug, debug_blobs)):
            for sha, path in blobs.items():
                target.put_blob(sha, path)
        for arch in ARCHES:
            debug.put(f"{version}-{arch}-symbols", symbols[arch], MANIFEST)
            self.put(digest(manifests[arch]), manifests[arch], MANIFEST)
            self.signature(digest(manifests[arch]), public, pem)
            debug.signature(digest(symbols[arch]), public, pem)
        self.put(version, index, INDEX)
        self.signature(digest(index), public, pem)
