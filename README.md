# Prokrust release workflows

Connectors, SDKs and Web API run releases in their own GitHub Actions history.
Both protocol repositories use the shared Buf publisher.
This repository supplies the reusable workflows and tests. It has no manual publisher.

## Promote a commit

Open a PR from the product’s `main` branch to `pre-release` for an RC or
`release` for a stable release. Use a merge commit.
For PRs into `main`, a maintainer reviews the diff and adds `ci/run` to check
the affected files. After a new commit, review it and remove and reapply
the label. The promotion workflow validates
the original main PR, the promotion PR and the previous channel tip.
It selects the merge’s second parent even if main advances. SVU 3.4.4 assigns
the version. An explicit `release-bump: patch`, `minor` or `major` line in
the merge message advances the last numeric version. A retry reuses the tag.
For a stable `connector-sdk` release, commit the matching Cargo version on
main before promotion. Run the tests locally with SVU 3.4.4 on PATH.

The release App pushes an annotated tag to the selected source commit.
Only the tag fires the publishing workflow. Connectors and Web API build
and sign Linux AMD64 and ARM64 images, then publish a GitHub Release and
signed Helm charts at the same version. Connectors publish a separate
`prokrust-<provider>-crds` chart before the `connector-<provider>` runtime
chart. The Web API publishes its runtime chart only.
See [BUILD.md](BUILD.md) for cache, verification and retry details.

## First standalone connector release

The first promotion of `connector-github`, `connector-snowflake`,
`connector-databricks`, `connector-postgres`, `connector-adls` or
`connector-redshift` selects `v1.0.0` on `release` or
`v1.0.0-rc.1` on `pre-release`. Omit the version override. The same protected
merge, tag and publication checks apply to all twelve connectors. Subsequent
promotions use the existing tag history.

## SDK releases

The control SDKs are `prokrust-python`, `prokrust-go`, `prokrust-java`,
`prokrust-rust` and `prokrust-typescript`. When a control SDK has no
version tags, the first promotion selects `v0.1.0-rc.1` on `pre-release`
or `v0.1.0` on `release`. Omit version overrides for that first tag.
Later promotions follow the same SVU rules as `connector-sdk`.
The other six connectors, Web API and `connector-sdk` require existing version tags.

After the usual tag and PR checks, the SDKs publish a GitHub Release only.
They skip the image, signing and chart jobs. Package registry publication
is separate from this workflow.

## Protocol tags

The schema repositories call [buf.yml](.github/workflows/buf.yml) for
protected version tags. It compares the tagged files with a pinned public
Buf commit before granting the label. Each module uses its own publisher.
Replaying an existing tag verifies the label without moving it.

## Trust

The calling repo grants the tag job read access and OIDC. Its short-lived
App token can write contents in the calling repository only. Rulesets
restrict creation of version tags to the App and prevent updates and deletion.
The release workflow checks the bot identity, annotated tag, promotion and CI.

Each protected environment has separate Secret Manager grants through OIDC.
Builds can write only their own cache. Image jobs use the appropriate
delegate and publisher on fresh runners. Chart jobs have image read access,
chart publishing access and keyless signing. Only the GitHub Release job
requests contents write. The signed public delegation is in `ci/trust.json`.
Signing keys and App credentials stay out of GitHub secrets.

Call the workflows by full SemVer tag. Dependabot proposes updates weekly.
Before adopting a new tag, review its resolved commit, signing identity and
OIDC policy. Workflows check out their own code at the exact resolved commit.
Historical tags and releases stay immutable.

## License

[Apache License 2.0](LICENSE)
