# SPDX-License-Identifier: Apache-2.0
"""Create the tagged product's Helm package and publish the signed OCI digest."""

import gzip
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tarfile
import tempfile

from ci import registry
from scripts.build_release import FILES, ORG, PROVIDERS, SDK, hex_sha, require

HOST = "ar.prokrust.io"
ISSUER = "https://token.actions.githubusercontent.com"
WORKFLOW = f"{ORG}/github-workflows/.github/workflows/publish.yml@refs/tags/"


def signer_identity():
    ref = os.environ["WORKFLOW_REF"]
    require(ref.startswith(WORKFLOW) and re.fullmatch(r"v[0-9]+\.[0-9]+\.[0-9]+", ref[len(WORKFLOW):]),
            "Expected the tagged release workflow")
    return "https://github.com/" + ref


def descriptor(src, record, output):
    """Generate release assets as data, without executing a product script in the signer."""
    name, version = record["name"], record["version"]
    files = src / "charts" / name / "files"
    image = record["image"].split("@")[1]
    template = (files / "registry/descriptor.json.tpl").read_text()
    replacements = {
        '{{ first (splitList "." .Chart.AppVersion) | int }}': version.split(".")[0],
        "{{ .Chart.AppVersion }}": version,
        '{{ last (splitList "@" .Values.controllerImage) }}': image,
        '{{ last (splitList "@" .Values.runtimeImage) }}': image,
    }
    for schema in FILES - {"descriptor.json"}:
        data = (src / "descriptor" / schema).read_bytes()
        require(data == (files / "registry" / schema).read_bytes(), "Schema differs from chart")
        (output / schema).write_bytes(data)
        replacements['{{ .Files.Get "files/registry/' + schema + '" | sha256sum }}'] = hashlib.sha256(data).hexdigest()
    for expression, value in replacements.items():
        require(template.count(expression) == 1, "Unexpected descriptor template")
        template = template.replace(expression, value)
    doc = registry.decode(template.encode())
    images = [{"role": role, "digest": image} for role in ("runtime", "controller")]
    require(doc["providerId"] == "prokrust.ai/" + name.removeprefix("connector-")
            and doc["release"] == version and doc["runtimeImages"] == images, "Descriptor mismatch")
    reference, = (files / "reference").glob("*.json")
    catalog = registry.decode(reference.read_bytes())
    sdk = catalog.pop("sdk")
    kind, = doc["connectionKinds"]
    for field in ("apiVersion", "kind"):
        require(catalog.pop(field) == kind[field], "Status reference identity mismatch")
    payload = (json.dumps(catalog, sort_keys=True, indent=2, ensure_ascii=False) + "\n").encode()
    require(sdk["repository"] == SDK and sdk["revision"] == record["sdkCommit"]
            and sdk["catalogSha256"] == hashlib.sha256(payload).hexdigest(), "Wrong SDK status reference")
    data = (json.dumps(doc, sort_keys=True, separators=(",", ":"), ensure_ascii=False) + "\n").encode()
    (output / "descriptor.json").write_bytes(data)
    return registry.digest(data)


def chart_name(record, crds):
    product = record["name"]
    require(not crds or product in PROVIDERS, "Only connectors have a CRD chart")
    return registry.CRD_CHARTS[product] if crds else product


def provenance(record):
    return {"org.opencontainers.image.source": record["repository"],
            "org.opencontainers.image.revision": record["sourceCommit"],
            "org.opencontainers.image.version": record["version"]}


def prepare(src, record, *, crds=False):
    name, version = chart_name(record, crds), record["version"]
    root = src / "charts" / name
    definition = root / "Chart.yaml"
    values = root / "values.yaml"
    meta = definition.read_text()
    require(meta.splitlines().count(f"name: {name}") == 1 and "dependencies:" not in meta, "Unexpected product chart")
    for key, value in [("version", version), ("appVersion", f'"{version}"')]:
        meta, count = re.subn(rf"(?m)^{key}: .+$", f"{key}: {value}", meta)
        require(count == 1, "Missing or repeated chart version")
    url = record["repository"]
    if record["name"] in PROVIDERS:
        meta += f"home: {url}\nsources:\n- {url}\n"
    else:
        meta = meta.replace(url + "/tree/main/charts/web-api", url)
    require(meta.count(f"home: {url}\n") == 1 and meta.count(f"sources:\n- {url}\n") == 1,
            "Unexpected chart repository")
    if crds:
        require("annotations:" not in meta, "Unexpected CRD chart annotations")
        meta += "annotations:\n" + "".join(f'  {key}: "{value}"\n' for key, value in provenance(record).items())
        definition.write_text(meta)
        return root

    settings = values.read_text()
    if name in PROVIDERS:
        for key, value in [("controllerImage", record["image"]), ("runtimeImage", record["image"]),
                           ("descriptorDigest", record["descriptorDigest"])]:
            placeholder = f'{key}: ""\n'
            require(settings.count(placeholder) == 1, "Unexpected connector chart values")
            settings = settings.replace(placeholder, f"{key}: {value}\n")
    else:
        repository, digest = record["image"].split("@")
        placeholder = "    digest: sha256:" + "0" * 64
        original = f"    repository: {HOST}/prokrust/web-api\n"
        require(settings.count(placeholder) == 1 and settings.count(original) == 1
                and repository == registry.repository(name, version),
                "Unexpected Web API chart values")
        settings = settings.replace(original, f"    repository: {repository}\n")
        settings = settings.replace(placeholder, "    digest: " + digest)
    definition.write_text(meta)
    values.write_text(settings)
    return root


def normalize(package):
    """Helm records its wall clock in every tar header. A retry must produce identical bytes."""
    output = package.with_suffix(".normalized")
    with (tarfile.open(package, "r:gz") as src,
          output.open("wb") as raw,
          gzip.GzipFile(filename="", fileobj=raw, mode="wb", mtime=0) as stream,
          tarfile.open(fileobj=stream, mode="w", format=tarfile.USTAR_FORMAT) as dst):
        for item in sorted(src, key=lambda m: m.name):
            require(item.isfile(), "Unexpected Helm package entry")
            item.mtime = 0
            dst.addfile(item, src.extractfile(item))
    output.replace(package)


def check_crd(helm, rendered, assets, temp):
    # Decode the packaged resource with Helm's YAML parser, without a new signer dependency.
    require(rendered.startswith("---\n") and "\n---" not in rendered, "Expected one connector CRD")
    reader = temp / "reader"
    (reader / "templates").mkdir(parents=True)
    (reader / "Chart.yaml").write_text("apiVersion: v2\nname: reader\nversion: 1.0.0\n")
    (reader / "manifest.yaml").write_text(rendered)
    (reader / "templates/resource.yaml").write_text('{{ .Files.Get "manifest.yaml" | fromYaml | toJson }}')
    resource = json.loads(helm("template", "reader", reader).splitlines()[-1])
    require(resource.get("kind") == "CustomResourceDefinition"
            and resource.get("apiVersion") == "apiextensions.k8s.io/v1", "Expected a connector CRD")
    expected, = registry.decode((assets / "descriptor.json").read_bytes())["connectionKinds"]
    spec = resource["spec"]
    group, version = expected["apiVersion"].split("/")
    require(resource["metadata"]["name"] == expected["plural"] + "." + group
            and spec["group"] == group and spec["scope"] == expected["scope"]
            and spec["names"]["kind"] == expected["kind"] and spec["names"]["plural"] == expected["plural"]
            and [v["name"] for v in spec["versions"] if v["served"] is True] == [version],
            "CRD differs from the released connector descriptor")


def package(src, record, assets, temp, *, crds=False):
    chart = prepare(src, record, crds=crds)
    name = chart.name
    flags = ["--set", "webApi.enabled=true"] if name == "web-api" else []

    def helm(*args):
        return subprocess.check_output(["helm", *args], text=True, cwd=temp,
                                       env={"HOME": str(temp), "PATH": os.environ["PATH"], "HELM_NO_PLUGINS": "1"})

    helm("lint", "--strict", chart, *flags)
    helm("package", chart, "--destination", temp)
    archive = temp / f"{name}-{record['version']}.tgz"
    normalize(archive)
    if crds:
        check_crd(helm, helm("template", name, archive, "--include-crds"), assets, temp)
        return archive

    rendered = helm("template", name, archive, *flags)
    images = [line.strip().removeprefix("image: ").strip('"') for line in rendered.splitlines()
              if line.strip().startswith("image: ")]
    require(images == [record["image"]], "Rendered image mismatch")
    if name in PROVIDERS:
        def field(key):
            prefix = f"  {key}: "
            value, = (line.removeprefix(prefix) for line in rendered.splitlines() if line.startswith(prefix))
            return json.loads(value).encode()

        require(all(field(key) == (assets / key).read_bytes() for key in FILES), "Registry assets differ")
        registration = registry.decode(field("registration.json"))
        require(registration["release"] == record["version"]
                and registration["id"] == "prokrust.ai/" + name.removeprefix("connector-")
                and registration["descriptor"] == {"file": "descriptor.json", "sha256": record["descriptorDigest"]},
                "Registration mismatch")
    return archive


def stored(target, record, archive):
    version = record["version"]
    raw = target.get(version)
    if raw is None:
        return None
    doc = registry.decode(raw)
    layer, = doc["layers"]
    # Helm 3.19 supplies this media type in the HTTP header only.
    require(doc.get("mediaType", registry.MANIFEST) == registry.MANIFEST and doc["schemaVersion"] == 2
            and layer == {"mediaType": "application/vnd.cncf.helm.chart.content.v1.tar+gzip",
                          "digest": "sha256:" + hex_sha(archive), "size": archive.stat().st_size}
            and target.get(layer["digest"], blob=True) == archive.read_bytes(), "Existing chart conflicts with source")
    config = doc["config"]
    require(config["mediaType"] == "application/vnd.cncf.helm.config.v1+json", "Unexpected chart configuration")
    info = registry.decode(target.get(config["digest"], blob=True))
    require(info["name"] == target.name and info["version"] == version and info["appVersion"] == version
            and info["sources"] == [record["repository"]] and info["home"] == record["repository"]
            and not info.get("dependencies"), "Published chart identity mismatch")
    if target.name in registry.CRD_CHARTS.values():
        require(info.get("annotations") == provenance(record), "Published CRD provenance mismatch")
    return registry.digest(raw)


def publish(archive, record, receipt_sha, auth, *, crds=False):
    name, version = chart_name(record, crds), record["version"]
    signer = signer_identity()
    target = registry.Registry(name, version, auth, kind="chart")
    repository = registry.repository(name, version, "chart")
    with tempfile.TemporaryDirectory() as directory:
        config = Path(directory, "config.json")
        credentials = registry.b64((auth["username"] + ":" + auth["password"]).encode())
        config.write_bytes(registry.canonical({"auths": {HOST: {"auth": credentials}}}))
        env = dict(os.environ, DOCKER_CONFIG=directory, HELM_REGISTRY_CONFIG=str(config), HELM_NO_PLUGINS="1")
        digest = stored(target, record, archive)
        if not digest:
            subprocess.run(["helm", "push", archive, "oci://" + repository.rsplit("/", 1)[0]], env=env, check=True)
            digest = stored(target, record, archive)
        require(digest, "Published chart missing")
        reference = f"{repository}@{digest}"
        claims = {"sourceCommit": record["sourceCommit"], "workflowCommit": record["workflowCommit"],
                  "receiptSha256": receipt_sha, "imageDigest": record["image"].split("@")[1], "version": version}
        annotations = [item for key, value in claims.items() for item in ("-a", f"{key}={value}")]
        verify = ["cosign", "verify", "--certificate-identity", signer, "--certificate-oidc-issuer", ISSUER,
                  "--certificate-github-workflow-repository", f"{ORG}/{record['name']}",
                  "--certificate-github-workflow-ref", "refs/tags/v" + version,
                  "--certificate-github-workflow-sha", record["sourceCommit"], *annotations, reference]
        if subprocess.run(verify, env=env, capture_output=True).returncode:
            subprocess.run(["cosign", "sign", "--yes", "--oidc-provider", "github-actions", *annotations, reference],
                           env=env, check=True)
            subprocess.run(verify, env=env, check=True, stdout=subprocess.DEVNULL)
        require(stored(target, record, archive) == digest, "Chart changed during signing")
        return {"reference": "oci://" + reference, "ociDigest": digest, "archiveSha256": hex_sha(archive),
                "version": version, "receiptSha256": receipt_sha}
