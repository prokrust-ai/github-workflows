# Build and publish a tagged product

The tag workflow checks out the product at the promoted commit. The
version is the tag without its leading `v`. The image and chart jobs use
the same commit and version. SDKs publish a [GitHub Release only](README.md#sdk-releases).

## Native image builds

Use Docker Buildx with OCI directory export, Git and Python 3.12 or later.
On native Linux AMD64 and ARM64 runners, set `ARCH` to `amd64` or
`arm64`. Set `SRC` to the product checkout, `PRODUCT` to its repository
name (for example `connector-synthetic` or `web-api`), `SOURCE` to the full
Git SHA and `VERSION` to the release version. Use an empty directory for
`OUT`. Run from this repository.

```sh
python3 -I -B scripts/build_release.py --arch "$ARCH" --archive \
  --source-dir "$SRC" "$PRODUCT" "$SOURCE" "$VERSION" "$OUT/$ARCH.tar.gz"
```

The command exports the commit to a disposable directory. It changes
only the selected package version and its local lockfile entry. Docker
runs Cargo with `--locked` and sets `PROKRUST_BUILD_VERSION`. Buildx Bake
builds the runtime and debug symbols together. BuildKit uses a fixed epoch
so a later commit can reuse dependency layers for the same toolchain,
architecture and lock. Cargo keeps that same epoch for every crate. Both
output layouts carry
the source, version and original tagged dependency and toolchain hashes.
The symbol manifest also identifies its runtime manifest.

The publisher checks executables and symbols after unpacking the archives.
For local binary verification, omit `--archive` and pass a directory path
such as `"$OUT/$ARCH"` for the extracted layout.

Local checks need no registry login. The protected build may import
newline-separated Harbor references from `CACHE_FROM` and export a
`mode=max` cache to `CACHE_TO`. Use the shared read-only dependency cache
and the product's own architecture-specific cache. Give the build access
only to caches. Keep signing and publication credentials off build runners.

## Image and chart receipts

A fresh publisher checks both archive hashes, the exact source and image
labels, OCI descriptors and layer hashes. It checks each Linux executable's
architecture, ELF build ID, debug link and matching debug data. It publishes
and signs both runtime manifests, the two `VERSION-ARCH-symbols` manifests
and the AMD64-first OCI image index.

The verified version selects the repositories on `ar.prokrust.io`.

| Version | Runtime images | Detached symbols | Helm charts |
| --- | --- | --- | --- |
| Stable connector | `connectors/connector-<provider>` | `symbols/connector-<provider>` | `charts/<chart>` |
| Stable Web API | `prokrust/web-api` | `symbols/web-api` | `charts/web-api` |
| `-rc.N` | `prerelease/<product>` | `prerelease-symbols/<product>` | `prerelease/charts/<chart>` |

Image jobs use a separate writer for each product and channel. The writer
needs pull and push on that channel's runtime and symbols projects.
Starting with workflow v1.6.0, stable connector chart jobs verify public
images and their signatures anonymously. Only symbols require a reader
credential. Historical releases keep their original repositories, signatures
and pinned workflows. Web API and candidate chart jobs use a read-only
credential for both private projects. Chart publishing uses a separate
writer. Release candidates cannot use stable writers. The build
cache and SDK release paths stay independent of publication credentials.

The GitHub Release carries `release.json`. Its `cargoLockSha256` is the hash
of the tagged lockfile before the local version change. Connector releases
also carry `descriptor.json`, `connection-v1.json` and `selector-v1.json`.

The Helm job checks the image receipt, image signatures and tag again.
It pins the verified index and connector descriptor in a temporary chart,
sets `version` and `appVersion`, lints and renders the package. It normalizes
archive timestamps so the same release can be retried. It pushes to
the matching chart repository, signs the immutable digest with Cosign and
verifies the workflow identity, product, tag and receipt annotations.

Each connector also packages `charts/prokrust-<provider>-crds` from the same
tag. Its chart metadata records the public provider repository, version and
source commit. The rendered CRD must match the signed release's connection
type and served version. Both packages pass validation before the job
publishes the CRD chart, then the runtime chart. Both signatures bind the
provider tag, source commit, image index and release receipt.

The chart artifact contains `chart.json` for the runtime and, for connectors,
`crds.json` for the CRD chart. Each records the OCI digest and archive SHA-256.
Retry a failed chart job with the same GitHub Release assets. A content conflict stops
publication and requires a new version.

## Offline tests

Use Python 3.12 or later, Git, OpenSSL, Helm 3.19.0 and SVU 3.4.4.

```sh
python3 -B -m unittest discover -s tests -v
```
