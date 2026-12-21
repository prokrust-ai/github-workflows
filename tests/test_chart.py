# SPDX-License-Identifier: Apache-2.0
"""Offline checks for direct publication and recovery from interrupted signing."""

import hashlib
import io
import json
import os
from pathlib import Path
import subprocess
import tarfile
import tempfile
import unittest
from unittest.mock import patch

from ci import chart
from ci.registry import canonical, digest


RELEASE_REF = "prokrust-ai/github-workflows/.github/workflows/publish.yml@refs/tags/v1.1.0"


class Charts(unittest.TestCase):
    def test_signer_follows_only_the_tagged_release_workflow(self):
        for tag in ("v1.0.5", "v2.14.10"):
            ref = RELEASE_REF.replace("v1.1.0", tag)
            with patch.dict(os.environ, WORKFLOW_REF=ref):
                self.assertEqual(chart.signer_identity(), "https://github.com/" + ref)
        for ref in (RELEASE_REF.replace("github-workflows", "connector-releases"),
                    RELEASE_REF.replace("prokrust-ai", "other"), RELEASE_REF.replace("publish", "promote"),
                    RELEASE_REF.replace("tags", "heads"), RELEASE_REF + "/extra", RELEASE_REF.replace("v1.1.0", "v1")):
            with patch.dict(os.environ, WORKFLOW_REF=ref), self.assertRaises(ValueError):
                chart.signer_identity()

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.record = dict(name="web-api", repository="https://github.com/prokrust-ai/web-api",
                           sourceCommit="a"*40, workflowCommit="b"*40, version="0.39.0-rc.1",
                           image="ar.prokrust.io/prerelease/web-api@sha256:"+"c"*64)
        self.archive = self.root / "web-api-0.39.0-rc.1.tgz"
        self.archive.write_bytes(b"approved archive")
        self.config = canonical(dict(name="web-api", home=self.record["repository"],
                                     sources=[self.record["repository"]], version=self.record["version"],
                                     appVersion=self.record["version"]))
        self.manifest = canonical(dict(schemaVersion=2,
            config=dict(mediaType="application/vnd.cncf.helm.config.v1+json", digest=digest(self.config),
                        size=len(self.config)),
            layers=[dict(mediaType="application/vnd.cncf.helm.chart.content.v1.tar+gzip",
                         digest=digest(self.archive.read_bytes()), size=self.archive.stat().st_size)]))

    def test_provider_descriptor_and_pins(self):
        rec = dict(self.record, name="connector-s3", version="1.6.0-rc.3", sdkCommit="d"*40,
                   repository="https://github.com/prokrust-ai/connector-s3",
                   image="ar.prokrust.io/prerelease/connector-s3@sha256:"+"f"*64)
        root = self.root / "charts/connector-s3"
        files = root / "files"
        (files / "registry").mkdir(parents=True)
        (files / "reference").mkdir()
        (self.root / "descriptor").mkdir()
        (root / "Chart.yaml").write_text('name: connector-s3\nversion: 1.0.0\nappVersion: "1.0.0"\n')
        (root / "values.yaml").write_text('controllerImage: ""\nruntimeImage: ""\ndescriptorDigest: ""\n')
        data = {"sdk": {"repository": chart.SDK, "revision": rec["sdkCommit"],
                        "catalogSha256": hashlib.sha256(b"{}\n").hexdigest()},
                "apiVersion": "v1", "kind": "S3Connection"}
        (files / "reference/status.json").write_bytes(canonical(data))
        for name in ("connection-v1.json", "selector-v1.json"):
            (self.root / "descriptor" / name).write_text("{}")
            (files / "registry" / name).write_text("{}")
        (files / "registry/descriptor.json.tpl").write_text('''{
          "providerId":"prokrust.ai/s3","release":"{{ .Chart.AppVersion }}",
          "providerMajor":{{ first (splitList "." .Chart.AppVersion) | int }},
          "connectionKinds":[{"apiVersion":"v1","kind":"S3Connection"}],
          "connection":"{{ .Files.Get "files/registry/connection-v1.json" | sha256sum }}",
          "selector":"{{ .Files.Get "files/registry/selector-v1.json" | sha256sum }}",
          "runtimeImages":[
            {"role":"runtime","digest":"{{ last (splitList "@" .Values.runtimeImage) }}"},
            {"role":"controller","digest":"{{ last (splitList "@" .Values.controllerImage) }}"}
          ]}''')
        rec["descriptorDigest"] = chart.descriptor(self.root, rec, self.root)
        self.assertEqual(rec["descriptorDigest"], digest((self.root/"descriptor.json").read_bytes()))
        chart.prepare(self.root, rec)
        self.assertEqual((root / "values.yaml").read_text().count(rec["image"]), 2)
        self.assertIn(rec["descriptorDigest"], (root / "values.yaml").read_text())
        self.assertIn('appVersion: "1.6.0-rc.3"', (root / "Chart.yaml").read_text())
        (files / "registry/selector-v1.json").write_text("changed")
        with self.assertRaisesRegex(ValueError, "Schema"):
            chart.descriptor(self.root, rec, self.root)

    def test_package_connector_crd_against_descriptor(self):
        rec = dict(self.record, name="connector-s3", version="1.7.0-rc.1",
                   repository="https://github.com/prokrust-ai/connector-s3")
        crds = self.root / "charts/prokrust-s3-crds"
        (crds / "templates").mkdir(parents=True)
        definition = 'apiVersion: v2\nname: prokrust-s3-crds\nversion: 1.0.0\nappVersion: "1.0.0"\n'
        template = """apiVersion: apiextensions.k8s.io/v1
kind: CustomResourceDefinition
metadata:
  name: s3connections.aws.sources.prokrust.ai
  annotations: {helm.sh/resource-policy: keep}
spec:
  group: aws.sources.prokrust.ai
  names: {kind: S3Connection, plural: s3connections}
  scope: Namespaced
  versions: [{name: v1beta1, served: true, storage: true}]
"""
        identity = dict(kind="S3Connection", plural="s3connections", scope="Namespaced",
                        apiVersion="aws.sources.prokrust.ai/v1beta1")
        (self.root / "descriptor.json").write_bytes(canonical({"connectionKinds": [identity]}))

        def package(source):
            (crds / "Chart.yaml").write_text(definition)
            (crds / "templates/connection.yaml").write_text(source)
            with tempfile.TemporaryDirectory() as directory:
                archive = chart.package(self.root, rec, self.root, Path(directory), crds=True)
                self.assertEqual(archive.name, "prokrust-s3-crds-1.7.0-rc.1.tgz")
                return archive.read_bytes()

        self.assertEqual(package(template), package(template))
        meta = (crds / "Chart.yaml").read_text()
        self.assertIn('appVersion: "1.7.0-rc.1"', meta)
        self.assertIn("home: " + rec["repository"], meta)
        for key, value in chart.provenance(rec).items():
            self.assertIn(f'{key}: "{value}"', meta)
        with self.assertRaisesRegex(ValueError, "CRD differs"):
            package(template.replace("S3Connection", "AnotherConnection"))
        with self.assertRaisesRegex(ValueError, "one connector CRD"):
            package(template + "---\napiVersion: v1\nkind: ConfigMap\nmetadata: {name: extra}\n")

    @patch.object(chart.registry, "call")
    def test_crd_registry_is_limited_to_connector_charts(self, call):
        with self.assertRaisesRegex(ValueError, "Only connectors"):
            chart.chart_name(self.record, True)
        with self.assertRaisesRegex(ValueError, "registry repository"):
            chart.registry.Registry("prokrust-s3-crds", "1.0.0", {})
        with self.assertRaisesRegex(ValueError, "registry repository"):
            chart.registry.Registry("prokrust-web-api-crds", "1.0.0", {}, kind="chart")
        call.assert_not_called()

    @patch.object(chart.registry, "Registry")
    @patch.object(chart.subprocess, "run")
    @patch.dict(os.environ, WORKFLOW_REF=RELEASE_REF)
    def test_crd_signs_its_own_digest_under_the_provider_tag(self, command, reg):
        rec = dict(self.record, name="connector-s3", version="1.6.0",
                   repository="https://github.com/prokrust-ai/connector-s3",
                   image="ar.prokrust.io/connectors/connector-s3@sha256:"+"c"*64)
        name = "prokrust-s3-crds"
        reg.return_value.name = name
        auth = {"username": "test", "password": "test"}
        info = dict(name=name, home=rec["repository"], sources=[rec["repository"]], version="1.6.0",
                    appVersion="1.6.0", annotations=chart.provenance(rec))
        def stored():
            config = canonical(info)
            manifest = json.loads(self.manifest)
            manifest["config"].update(digest=digest(config), size=len(config))
            return [canonical(manifest), self.archive.read_bytes(), config]

        reg.return_value.get.side_effect = stored() * 2
        command.side_effect = [subprocess.CompletedProcess([], code) for code in [1, 0, 0]]
        result = chart.publish(self.archive, rec, "d"*64, auth, crds=True)
        reg.assert_called_once_with(name, "1.6.0", auth, kind="chart")
        ref = "ar.prokrust.io/charts/prokrust-s3-crds@" + digest(stored()[0])
        self.assertEqual(result["reference"], "oci://" + ref)
        verify, sign, retry = [call.args[0] for call in command.call_args_list]
        self.assertEqual(verify, retry)
        self.assertEqual(sign[:2], ["cosign", "sign"])
        self.assertEqual(sign[-1], ref)
        self.assertIn("prokrust-ai/connector-s3", verify)
        self.assertIn("refs/tags/v1.6.0", verify)
        self.assertIn("receiptSha256="+"d"*64, verify)
        info["annotations"]["org.opencontainers.image.revision"] = "e"*40
        reg.return_value.get.side_effect = stored()
        with self.assertRaisesRegex(ValueError, "provenance"):
            chart.publish(self.archive, rec, "d"*64, auth, crds=True)
        self.assertEqual(command.call_count, 3)

    def test_web_pins(self):
        root = self.root / "charts/web-api"
        root.mkdir(parents=True)
        url = self.record["repository"] + "/tree/main/charts/web-api"
        (root / "Chart.yaml").write_text(f"name: web-api\nversion: 0.1.0\nappVersion: 0.1.0\nhome: {url}\nsources:\n- {url}\n")
        (root / "values.yaml").write_text("images:\n  webApi:\n    repository: ar.prokrust.io/prokrust/web-api\n"
                                         + "    digest: sha256:" + "0"*64 + "\n")
        chart.prepare(self.root, self.record)
        self.assertIn(self.record["image"].split("@")[1], (root/"values.yaml").read_text())
        self.assertIn("repository: ar.prokrust.io/prerelease/web-api", (root/"values.yaml").read_text())
        self.assertEqual((root/"Chart.yaml").read_text().count(self.record["version"]), 2)
        self.assertNotIn("/tree/", (root/"Chart.yaml").read_text())

    def test_stable_archive(self):
        hashes = set()
        for timestamp in (123, 9999999):
            with tarfile.open(self.archive, "w:gz") as output:
                entry = tarfile.TarInfo("web-api/Chart.yaml")
                entry.mtime = timestamp
                entry.size = 2
                output.addfile(entry, io.BytesIO(b"{}"))
            chart.normalize(self.archive)
            hashes.add(digest(self.archive.read_bytes()))
        self.assertEqual(len(hashes), 1)

    @patch.object(chart.registry, "Registry")
    @patch.object(chart.subprocess, "run")
    @patch.dict(os.environ, WORKFLOW_REF=RELEASE_REF)
    def test_retry_reuses_chart_and_existing_signature(self, command, reg):
        reg.return_value.name = self.record["name"]
        stored = {digest(self.config): self.config, digest(self.archive.read_bytes()): self.archive.read_bytes()}
        reg.return_value.get.side_effect = lambda ref, **kw: stored.get(ref)
        signed = False
        def execute(args, **kwargs):
            nonlocal signed
            if args[:2] == ["helm", "push"]:
                self.assertEqual(args[-1], "oci://ar.prokrust.io/prerelease/charts")
                stored[self.record["version"]] = self.manifest
            elif args[:2] == ["cosign", "sign"]:
                signed = True
            elif args[:2] == ["cosign", "verify"]:
                self.assertEqual(args[args.index("--certificate-identity") + 1], "https://github.com/" + RELEASE_REF)
                self.assertIn("prokrust-ai/web-api", args)
                self.assertIn("refs/tags/v0.39.0-rc.1", args)
                self.assertIn("receiptSha256="+"e"*64, args)
                self.assertIn("sourceCommit="+"a"*40, args)
                self.assertIn("workflowCommit="+"b"*40, args)
                self.assertIn("imageDigest=sha256:"+"c"*64, args)
                self.assertTrue(args[-1].endswith("@"+digest(self.manifest)))
                if not signed:
                    return subprocess.CompletedProcess(args, 1)
            else:
                self.fail(str(args[:2]))
            return subprocess.CompletedProcess(args, 0)
        command.side_effect = execute
        def publish():
            return chart.publish(self.archive, self.record, "e"*64, {"username":"test", "password":"test"})
        first = publish()
        self.assertEqual(first["reference"], "oci://ar.prokrust.io/prerelease/charts/web-api@" + digest(self.manifest))
        self.assertEqual(first["ociDigest"], digest(self.manifest))
        self.assertEqual(first, publish())
        self.assertEqual([call.args[0][1] for call in command.call_args_list], ["push", "verify", "sign", "verify", "verify"])
        self.archive.write_bytes(b"mutated")
        with self.assertRaisesRegex(ValueError, "conflict"):
            publish()
        self.assertEqual(command.call_count, 5)
