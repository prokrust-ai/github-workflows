# SPDX-License-Identifier: Apache-2.0
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from scripts import promotion as p


class PromotionTest(unittest.TestCase):
    def setUp(self):
        repo = tempfile.TemporaryDirectory()
        self.addCleanup(repo.cleanup)
        self.addCleanup(os.chdir, os.getcwd())
        os.chdir(repo.name)
        p.git("init", "-q", "-b", "main")
        p.git("config", "user.name", "Example")
        p.git("config", "user.email", "example@example.com")
        p.git("config", "commit.gpgsign", "false")
        p.git("config", "tag.gpgsign", "false")
        p.git("commit", "--allow-empty", "-m", "feat: initial release")
        self.old = p.git("rev-parse", "HEAD")
        p.git("branch", "pre-release")
        self.repo = "prokrust-ai/connector-synthetic"
        p.git("commit", "--allow-empty", "-m", "fix: resolve issue")
        self.source = p.git("rev-parse", "HEAD")
        p.git("switch", "-q", "pre-release")
        p.git("merge", "--no-ff", "-m", "Promote main", "main")
        self.merge = p.git("rev-parse", "HEAD")
        p.git("update-ref", "refs/remotes/origin/pre-release", self.merge)
        p.git("switch", "-q", "main")
        p.git("commit", "--allow-empty", "-m", "feat: later push")
        p.git("update-ref", "refs/remotes/origin/main", "HEAD")
        self.pr = dict(number=1, merge_commit_sha=self.merge, merged_at="2026-01-01",
                       head=dict(ref="main", sha=self.source, repo=dict(full_name=self.repo)),
                       base=dict(ref="pre-release"))
        self.main_pr = dict(merged_at="2026-01-01", merge_commit_sha=self.source,
                            base=dict(ref="main", repo=dict(full_name=self.repo)))
        env = patch.dict(os.environ, GITHUB_REPOSITORY=self.repo, GITHUB_SHA=self.merge,
                         GITHUB_EVENT_NAME="push", GITHUB_REF_PROTECTED="true",
                         GITHUB_REF="refs/heads/pre-release", GITHUB_OUTPUT="out", GITHUB_EVENT_PATH="event",
                         GITHUB_ACTOR_ID="1234", RELEASE_BOT_ID="1234")
        env.start()
        self.addCleanup(env.stop)
        responses = {f"commits/{self.merge}/pulls": [self.pr], f"commits/{self.source}/pulls": [self.main_pr]}
        mock = patch.object(p, "api", side_effect=responses.__getitem__)
        mock.start()
        self.addCleanup(mock.stop)

    def event(self, created=False):
        Path("event").write_text(json.dumps(dict(ref=os.environ["GITHUB_REF"], before=self.old, created=created,
                                                 deleted=False, forced=False)))

    def test_requires_exact_parents_and_merged_main_pr(self):
        self.assertEqual(p.promotion(self.merge, "pre-release", self.old)[0], self.source)
        for sha, before in [(self.merge, self.source), (self.source, self.old)]:
            with self.assertRaises(ValueError):
                p.promotion(sha, "pre-release", before)
        for change in (dict(merged_at=None), dict(merge_commit_sha=self.old), dict(base={"ref": "release"})):
            with patch.dict(self.main_pr, change), self.assertRaisesRegex(ValueError, "merged main"):
                p.promotion(self.merge, "pre-release")
        self.pr["head"]["repo"]["full_name"] = "fork/connector-synthetic"
        with self.assertRaises(ValueError):
            p.promotion(self.merge, "pre-release")

    def test_tag_roundtrip_rejects_wrong_actor_or_source(self):
        self.event()
        tag = "v1.6.0-rc.3"
        with patch.object(p, "allocate", return_value=(tag, True)):
            p.main()
        self.assertEqual(p.git("rev-parse", tag + "^{commit}"), self.source)
        os.environ.update(GITHUB_REF="refs/tags/" + tag, GITHUB_SHA=self.source)
        self.event(True)
        p.main()
        self.assertIn("version=1.6.0-rc.3", Path("out").read_text())
        self.assertIn("kind=container", Path("out").read_text())
        for change in [dict(GITHUB_SHA=self.merge), dict(GITHUB_ACTOR_ID="1"), dict(GITHUB_REF_PROTECTED="false")]:
            with patch.dict(os.environ, **change), self.assertRaises(ValueError):
                p.main()

    def test_retry_and_backward_source(self):
        p.git("tag", "v1.6.0-rc.2", self.source)
        self.assertEqual(p.allocate(self.source, "pre-release", None), ("v1.6.0-rc.2", False))
        with self.assertRaises(subprocess.CalledProcessError):
            p.allocate(self.old, "pre-release", None)

    def test_svu_rc_stable_and_explicit_bump(self):
        p.git("tag", "v1.6.0-rc.2", self.old)
        for channel, bump, expected in [("pre-release", None, "v1.6.0-rc.3"), ("release", None, "v1.6.0"),
                                        ("pre-release", "patch", "v1.6.1-rc.1"), ("release", "major", "v2.0.0")]:
            self.assertEqual(p.allocate(self.source, channel, bump), (expected, True))

    def test_missing_history_does_not_seed_a_tag(self):
        with self.assertRaisesRegex(ValueError, "Missing release history"):
            p.allocate(self.source, "pre-release", None)
        self.assertEqual(p.git("tag"), "")

    def test_first_github_connector_release(self):
        product = "connector-github"
        self.assertEqual(p.allocate(self.source, "pre-release", None, product=product), ("v1.0.0-rc.1", True))
        with self.assertRaisesRegex(ValueError, "fixed"):
            p.allocate(self.source, "release", "minor", product=product)
        for provider in p.INITIAL_CONNECTORS:
            with self.subTest(provider=provider):
                self.assertIn(provider, p.PRODUCTS)
                self.assertEqual(p.allocate(self.source, "release", None, product=provider), ("v1.0.0", True))
                with self.assertRaisesRegex(ValueError, "fixed"):
                    p.allocate(self.source, "pre-release", "major", product=provider)
        for other in p.PRODUCTS - p.INITIAL_CONNECTORS:
            with self.assertRaisesRegex(ValueError, "Missing release history"):
                p.allocate(self.source, "release", None, product=other)

        repo = "prokrust-ai/" + product
        self.pr["base"]["ref"] = "release"
        self.pr["head"]["repo"]["full_name"] = repo
        self.main_pr["base"]["repo"]["full_name"] = repo
        p.git("update-ref", "refs/remotes/origin/release", self.merge)
        os.environ.update(GITHUB_REPOSITORY=repo, GITHUB_REF="refs/heads/release")
        self.event()
        p.main()
        self.assertEqual(p.git("rev-parse", "v1.0.0^{commit}"), self.source)
        os.environ.update(GITHUB_REF="refs/tags/v1.0.0", GITHUB_SHA=self.source)
        self.event(True)
        p.main()
        self.assertEqual(Path("out").read_text().splitlines(),
                         ["tag=v1.0.0", "version=1.0.0", "kind=container"])
        self.assertEqual(p.allocate(self.source, "release", None, product=product), ("v1.0.0", False))
        later = p.git("rev-parse", "origin/main")
        self.assertEqual(p.allocate(later, "release", None, product=product), ("v1.1.0", True))

    def test_first_control_sdk_versions(self):
        sdks = {"prokrust-python", "prokrust-go", "prokrust-java", "prokrust-rust", "prokrust-typescript"}
        self.assertEqual(p.CONTROL_SDKS, sdks)
        self.assertEqual(p.LIBRARIES, sdks | {"connector-sdk"})
        self.assertTrue(p.LIBRARIES.isdisjoint(p.PRODUCTS))
        for product in sdks:
            for channel, tag in [("pre-release", "v0.1.0-rc.1"), ("release", "v0.1.0")]:
                with self.subTest(product=product, channel=channel):
                    self.assertEqual(p.allocate(self.source, channel, None, product=product), (tag, True))
        with self.assertRaisesRegex(ValueError, "fixed"):
            p.allocate(self.source, "release", "major", product="prokrust-go")
        for product in ["connector-sdk", "connector-s3", "web-api"]:
            with self.assertRaisesRegex(ValueError, "Missing release history"):
                p.allocate(self.source, "release", None, product=product)

    def test_control_sdk_tag_roundtrip_and_later_versions(self):
        product = "prokrust-go"
        repo = "prokrust-ai/" + product
        os.environ["GITHUB_REPOSITORY"] = repo
        self.pr["head"]["repo"]["full_name"] = repo
        self.main_pr["base"]["repo"]["full_name"] = repo
        self.event()
        p.main()
        tag = "v0.1.0-rc.1"
        self.assertEqual(p.git("rev-parse", tag + "^{commit}"), self.source)
        os.environ.update(GITHUB_REF="refs/tags/" + tag, GITHUB_SHA=self.source)
        self.event(True)
        p.main()
        self.assertEqual(Path("out").read_text().splitlines(),
                         ["tag=" + tag, "version=0.1.0-rc.1", "kind=library"])
        self.assertEqual(p.allocate(self.source, "pre-release", None, product=product), (tag, False))
        self.assertEqual(p.allocate(self.source, "release", None, product=product), ("v0.1.0", True))
        p.git("tag", "v0.1.0", self.source)
        later = p.git("rev-parse", "origin/main")
        self.assertEqual(p.allocate(later, "release", None, product=product), ("v0.2.0", True))

    def test_unknown_and_foreign_repositories_rejected(self):
        self.event()
        for repo in ("prokrust-ai/prokrust-swift", "another-org/prokrust-go", "prokrust-ai/prokrust-go-fork"):
            with patch.dict(os.environ, GITHUB_REPOSITORY=repo), self.assertRaisesRegex(ValueError, "protected product"):
                p.main()

    def test_stable_sdk_uses_the_promoted_manifest(self):
        Path("Cargo.toml").write_text('[package]\nversion = "1.6.0"\n')
        p.git("add", "Cargo.toml")
        p.git("commit", "-qm", "chore: prepare SDK")
        source = p.git("rev-parse", "HEAD")
        with patch.dict(os.environ, GITHUB_REPOSITORY="prokrust-ai/connector-sdk",
                        GITHUB_REF="refs/heads/release"), patch.object(p, "promotion", return_value=(source, self.pr)):
            self.event()
            with patch.object(p, "allocate", return_value=("v1.6.1", True)):
                with self.assertRaisesRegex(ValueError, "SDK manifest"):
                    p.main()
            self.assertEqual(p.git("tag"), "")
            with patch.object(p, "allocate", return_value=("v1.6.0", True)):
                p.main()
            self.assertEqual(p.git("tag"), "v1.6.0")
