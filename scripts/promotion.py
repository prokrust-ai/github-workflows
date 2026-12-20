#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Select a reviewed main commit, allocate its tag and verify the tag on push."""

import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tomllib

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from scripts.build_release import PRODUCTS, SHA, VERSION, require, run

INITIAL_CONNECTORS = {"connector-" + name for name in ("github", "snowflake", "databricks", "postgres", "adls", "redshift")}
CHANNELS = {"pre-release", "release"}
CONTROL_SDKS = {"prokrust-python", "prokrust-go", "prokrust-java", "prokrust-rust", "prokrust-typescript"}
LIBRARIES = CONTROL_SDKS | {"connector-sdk"}


def git(*args):
    return run("git", *args)


def ancestor(commit, ref):
    subprocess.run(["git", "merge-base", "--is-ancestor", commit, ref], check=True)


def api(path):
    return json.loads(run("gh", "api", f"repos/{os.environ['GITHUB_REPOSITORY']}/{path}"))


def promotion(merge, channel, before=None):
    require(channel in CHANNELS and SHA.fullmatch(merge), "Invalid promotion")
    parents = git("rev-list", "--parents", "-n1", merge).split()
    require(len(parents) == 3 and (before is None or parents[1] == before),
            "Expected a two-parent merge onto the previous channel tip")
    source = parents[2]
    ancestor(merge, "origin/" + channel)
    ancestor(source, "origin/main")
    pr, = [pr for pr in api(f"commits/{merge}/pulls") if pr["merged_at"] and pr["merge_commit_sha"] == merge
           and pr["base"]["ref"] == channel and pr["head"]["ref"] == "main" and pr["head"]["sha"] == source
           and pr["head"]["repo"]["full_name"] == os.environ["GITHUB_REPOSITORY"]]
    # Protected main enforces the required PR check, including its path selection.
    # Ensure this exact commit landed by PR instead of requiring another build.
    require(any(item["merged_at"] and item["merge_commit_sha"] == source
                and item["base"]["ref"] == "main"
                and item["base"]["repo"]["full_name"] == os.environ["GITHUB_REPOSITORY"]
                for item in api(f"commits/{source}/pulls")), "Expected a merged main pull request")
    return source, pr


def version_key(tag):
    require(tag.startswith("v") and VERSION.fullmatch(tag[1:]), "Unexpected version tag")
    base, _, rc = tag[1:].partition("-rc.")
    return (*map(int, base.split(".")), not rc, int(rc or 0))


def allocate(source, channel, bump, *, product=None):
    stable = channel == "release"
    tags = sorted(git("tag", "--list", "v*").splitlines(), key=version_key)
    for tag in reversed(tags):
        if ("-rc." not in tag) == stable and git("rev-parse", tag + "^{commit}") == source:
            return tag, False
    if not tags and product in CONTROL_SDKS:
        require(not bump, "The first control SDK version is fixed at 0.1.0")
        return ("v0.1.0" if stable else "v0.1.0-rc.1"), True
    if not tags and product in INITIAL_CONNECTORS:
        require(not bump, "The first connector version is fixed at 1.0.0")
        return ("v1.0.0" if stable else "v1.0.0-rc.1"), True
    require(tags, "Missing release history")
    previous = tags[-1]
    ancestor(previous + "^{commit}", source)
    if bump:
        index = ["major", "minor", "patch"].index(bump)
        numbers = list(version_key(previous)[:3])
        numbers[index] += 1
        numbers[index + 1:] = [0] * (2 - index)
        version = "v" + ".".join(map(str, numbers)) + ("" if stable else "-rc.1")
    else:
        git("switch", "--detach", source)
        command = ["svu", "next" if stable else "prerelease", "--tag.mode", "all", "--tag.pattern", "v[0-9]*"]
        if not stable:
            command.extend(["--prerelease", "rc"])
        version = run(*command)
        if version.endswith("-rc.0"):
            version = version[:-1] + "1"
    if stable and version == previous and "-rc." not in previous:
        return version, False
    require(("-rc." not in version) == stable and version_key(version) > version_key(previous),
            "Expected an advancing version for this channel")
    return version, True


def main():
    env = os.environ
    repo = env["GITHUB_REPOSITORY"]
    product = repo.removeprefix("prokrust-ai/")
    require(repo == "prokrust-ai/" + product and product in PRODUCTS | LIBRARIES
            and env["GITHUB_EVENT_NAME"] == "push" and env["GITHUB_REF_PROTECTED"] == "true",
            "Expected a protected product push")
    event = json.loads(Path(env["GITHUB_EVENT_PATH"]).read_text())
    sha, ref = env["GITHUB_SHA"], env["GITHUB_REF"]
    require(not event["deleted"] and not event["forced"] and event["ref"] == ref, "Invalid push")
    if ref.startswith("refs/heads/"):
        require(not event["created"], "Cannot promote branch creation")
        channel = ref.removeprefix("refs/heads/")
        source, pr = promotion(sha, channel, event["before"])
        bumps = re.findall(r"(?im)^release-bump:[ \t]*(\S+)[ \t]*\r?$", git("show", "-s", "--format=%B", sha))
        require(len(bumps) <= 1, "Ambiguous version override")
        tag, create = allocate(source, channel, bumps[0] if bumps else None, product=product)
        print(f"PR #{pr['number']} selects {source} for {tag}, create={create}")
        if create:
            if product == "connector-sdk" and channel == "release":
                package = tomllib.loads(git("show", source + ":Cargo.toml"))["package"]
                require(package["version"] == tag[1:], "SDK manifest differs from the stable tag")
            git("-c", "user.name=Prokrust release tags", "-c", "user.email=release-tags@users.noreply.github.com",
                "tag", "-a", tag, source, "-m", f"Promoted {channel} {sha}")
            with open(env["GITHUB_OUTPUT"], "a") as output:
                print("tag=" + tag, file=output)
    else:
        tag = ref.removeprefix("refs/tags/")
        version_key(tag)
        require(event["created"] and env["GITHUB_ACTOR_ID"] == env["RELEASE_BOT_ID"] and env["RELEASE_BOT_ID"]
                and git("cat-file", "-t", ref) == "tag" and git("rev-parse", ref + "^{commit}") == sha,
                "Expected an annotated tag from the release App")
        channel = "pre-release" if "-rc." in tag else "release"
        note = git("for-each-ref", "--format=%(contents)", ref)
        match = re.fullmatch(f"Promoted {channel} ([0-9a-f]{{40}})", note)
        require(match and promotion(match[1], channel)[0] == sha, "Tag differs from promoted source")
        print(f"Verified {tag} at {sha}")
        with open(env["GITHUB_OUTPUT"], "a") as output:
            print("version=" + tag[1:], file=output)
            print("kind=library" if product in LIBRARIES else "kind=container", file=output)


if __name__ == "__main__":
    main()
