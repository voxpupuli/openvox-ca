# Installation

For operators installing vx-cadno. Back to [vx-cadno](../README.md).

These pages and the README describe the `main` branch, which can be ahead of the
newest release. The tarball download and checksum steps below work for every
published release, v1.0.0-alpha1 included, but releases up to 1.0.0-beta1 name
their files `openvox-ca_*`: for those, use `openvox-ca` in place of `vx-cadno`
in each file name. For what a release's features do,
read the docs at its tag: pick it on the
[tags page](https://github.com/voxpupuli/vx-cadno/tags), or browse
`https://github.com/voxpupuli/vx-cadno/tree/v<version>/`.

## Container images (recommended)

Prebuilt, multi-arch images are published to the GitHub Container Registry for
every release:

```console
$ docker pull ghcr.io/voxpupuli/vx-cadno:latest
```

`latest` is the newest final release. A pre-release never moves it, so it first
appears with 1.0.0: pull a pre-release by its full version, such as
`1.0.0-beta2`, or pull `edge`. Releases up to 1.0.0-beta1 were published as
`ghcr.io/voxpupuli/openvox-ca` and stay there, but nothing new is published there: see [upgrading](upgrading/kubernetes.md#container-images-renamed-to-vx-cadno). `edge` moves with every merge to `main` and
carries changes no release has yet, so pin the digest you tested rather than the tag, and read what changed on `main`
before you move it (each image's `org.opencontainers.image.revision` label names
the commit it was built from):

```console
$ docker image inspect --format '{{index .RepoDigests 0}}' ghcr.io/voxpupuli/vx-cadno:edge
ghcr.io/voxpupuli/vx-cadno@sha256:…
```

Read the digest straight after the pull, since the local tag moves with every
later one, and verify it before you pin it. `edge` is signed from `main`, so its
identity ends `@refs/heads/main` and the release pattern under [verifying what
you downloaded](#verifying-what-you-downloaded) rejects it. To verify
`edge`, see [container images](container-images.md#pulling).

Every tag comes in two variants: distroless (the unsuffixed tags, also
published with a `-distroless` suffix) and Alpine (`-alpine`). See [container
images](container-images.md) for how they differ, the available tags and
a `docker run` example, or use the [compose.yml](https://github.com/voxpupuli/vx-cadno/blob/main/compose.yml) at the repository
root for a Docker or Podman Compose deployment.

## Release tarballs

Each release publishes four tarballs — `linux_amd64` and `linux_arm64`, each in a standard and a
FIPS (`_fips`) build — plus a `.deb` and an `.rpm` for each of the two non-FIPS architectures, an
SBOM pair per tarball, `checksums.txt`, and a signed provenance
bundle (see [verifying what you downloaded](#verifying-what-you-downloaded)). Every archive
contains both binaries (`vx-cadno`, `vx-cadno-ctl`) and the systemd unit
`vx-cadno.service`.

Asset names carry the release version, so set `VERSION` to the release you
want and download by tag. The first command below asks the GitHub API for the newest
final release through the GitHub CLI, which must be signed in
(`gh auth login`, or `GH_TOKEN` set) even though the repository is public; the second says so
if that produced no version. It skips pre-releases, as the `latest` link on the [releases
page](https://github.com/voxpupuli/vx-cadno/releases) does, so a pre-release
is only ever downloaded by name: set `VERSION` to it by hand (`VERSION=1.0.0-beta2`). Until
1.0.0 every release is a pre-release, so the first command finds none and the second stops
there. Without the CLI, take a version from the releases page.

```console
$ VERSION=$(gh api repos/voxpupuli/vx-cadno/releases --jq '([.[] | select((.draft or .prerelease) | not)][0].tag_name // empty) | ltrimstr("v")')
$ : "${VERSION:?no release found, or gh failed (see above); set VERSION by hand}"
$ curl -fLO https://github.com/voxpupuli/vx-cadno/releases/download/v${VERSION}/vx-cadno_${VERSION}_linux_amd64.tar.gz
$ curl -fLO https://github.com/voxpupuli/vx-cadno/releases/download/v${VERSION}/checksums.txt
$ sha256sum --ignore-missing -c checksums.txt
$ tar xzf vx-cadno_${VERSION}_linux_amd64.tar.gz
```

A package downloads and checks the same way, with one difference in its name for a
pre-release. The version inside the package has a tilde (`1.0.0~beta2`), which sorts it
before `1.0.0` in both `apt` and `dnf`. GitHub does not keep a `~` in an asset name, so the
published filename has a dot there instead, and that is the name `checksums.txt` lists:
`vx-cadno_1.0.0.beta2-1_amd64.deb`, `vx-cadno-1.0.0.beta2-1.x86_64.rpm`. A final
release has no tilde to replace: `vx-cadno_1.0.0-1_amd64.deb`.

v1.0.0-alpha1 is the exception: its `checksums.txt` lists the packages under their tilde
names, so `sha256sum -c` cannot find them. For that release, compare a package's hash with
its line by hand. Later releases list the names they publish. Either way, check that
`sha256sum` printed `OK` for the file you downloaded, because `--ignore-missing` skips a
listed file it cannot find without saying so.

See [running under systemd](systemd.md) for the rest of a VM install.

## Packages (`.deb`, `.rpm`)

A `.deb` and an `.rpm` per architecture install the binaries, a unit rendered
for `/usr/bin`, a working `/etc/vx-cadno/config.yaml`, and a `Type=oneshot`
that provisions vx-cadno the first time the service starts, with no
configuration to write first.

Each follows its distribution's convention. On
Debian and Ubuntu, `apt install` enables and starts it, so vx-cadno is serving
when the install returns; the package may first ask which name to issue this
host's certificate under (debconf), and it does not start where `policy-rc.d` forbids
it, or on a host that already holds a CA or has OpenVox Server installed. On EL, `dnf
install` installs and nothing else; `systemctl enable --now vx-cadno` creates
the CA certificate and key.

Both packages create the `puppet`
service account and use the OpenVox or Puppet layout
(`/etc/puppetlabs/puppet/ssl`), so they coexist with an openvox-agent or
OpenVox Server on the same host; that is also why they listen on **8141**
rather than 8140, which Server binds itself.

**A host already enrolled against another CA has one choice to make first.** If
this machine holds an agent certificate signed elsewhere, provisioning stops
rather than serve it from a CA that did not issue it, and asks which CA this
service should serve — see [installing from a
package](systemd.md#installing-from-a-package). Sharing the account and
the layout is not the same as having no decision to make.

Each release publishes them as assets beside the tarballs, and they can also be
built from a checkout. For the
commands, and what an uninstall leaves behind, see [installing from a
package](systemd.md#installing-from-a-package).

## Verifying what you downloaded

`checksums.txt` establishes that a download arrived intact. Provenance establishes
where it came from: every tarball, package, container image and chart published
from a release tag carries a [SLSA v1.0](https://slsa.dev/spec/v1.0/provenance) build
provenance attestation, signed through [Sigstore](https://www.sigstore.dev/) with a
short-lived certificate — there is no long-lived signing key to trust or rotate.

### Tarballs and packages with the GitHub CLI

With the GitHub CLI, verification is one command per artefact:

```console
$ gh attestation verify vx-cadno_${VERSION}_linux_amd64.tar.gz \
    --repo voxpupuli/vx-cadno \
    --signer-workflow voxpupuli/vx-cadno/.github/workflows/release.yml \
    --source-ref refs/tags/v${VERSION}
```

All three flags matter, and they do different jobs. `--repo` on its own accepts any
attestation this repository produced — and the container image workflow signs
pull-request builds too, so repository-scoped verification is weaker than it
looks. `--signer-workflow` pins *which* workflow signed; it has no ref
component, so it does not on its own separate a release from a pull request.
`--source-ref` is what pins the ref. The cosign commands below pin all three
with one certificate identity.

Releases up to 1.0.0-beta1 were published and signed under the old name, so
verify those with `openvox-ca` in place of `vx-cadno` throughout this section:
in the file names and the image and chart references as well as in each
identity. See [upgrading](upgrading.md#repository-and-signing-identities).

### Tarballs and packages offline with cosign

The provenance bundle is also published as a release asset, so verification needs
nothing but `cosign` and `curl` — no GitHub API call, and it works air-gapped.
It is a Sigstore-format bundle, so it wants cosign v3 or newer (on cosign v2.4
and later, add `--new-bundle-format`; earlier v2 releases cannot read it):

```console
$ curl -fLO https://github.com/voxpupuli/vx-cadno/releases/download/v${VERSION}/provenance.sigstore.json
$ cosign verify-blob-attestation vx-cadno_${VERSION}_linux_amd64.tar.gz \
    --bundle provenance.sigstore.json \
    --type slsaprovenance1 \
    --certificate-identity https://github.com/voxpupuli/vx-cadno/.github/workflows/release.yml@refs/tags/v${VERSION} \
    --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

The bundle covers every file listed in `checksums.txt` — each tarball, each SBOM and
each `.deb`/`.rpm` — so the same bundle verifies any of them. **Neither the `.deb` nor the
`.rpm` carries a signature that `apt`, `dpkg` or `dnf` checks when you install it from a
downloaded file** — `apt` verifies a repository index, and a release asset is not a
repository. So for packages the bundle is the only provenance check available: verify it
before installing either format.

### Container images

Container images and the Helm chart are both attested and signed. Because images are
also built for pull requests, whose certificates name `refs/pull/N/merge`, pin the
identity to the release shape rather than accepting any identity from this repository:

```console
$ cosign verify ghcr.io/voxpupuli/vx-cadno:${VERSION} \
    --certificate-oidc-issuer https://token.actions.githubusercontent.com \
    --certificate-identity-regexp '^https://github\.com/voxpupuli/vx-cadno/\.github/workflows/container-images\.yml@refs/tags/v'
```

### SBOMs

Each tarball ships an SBOM in both SPDX-JSON (`.spdx.json`, ISO/IEC 5962)
and CycloneDX-JSON (`.cdx.json`, ECMA-424), generated from the built binaries rather
than from `go.mod`, so they record what actually linked.

Container images carry the equivalent pair as registry attestations, catalogued from
the image so the base-layer packages are included too. These are attached to each
**per-architecture** image rather than to the multi-arch index, because that is where
they differ — so resolve a child digest first; a tag resolves to the index, which
carries provenance only:

```console
$ digest="$(docker buildx imagetools inspect ghcr.io/voxpupuli/vx-cadno:${VERSION} \
    --format '{{range .Manifest.Manifests}}{{if eq .Platform.Architecture "amd64"}}{{.Digest}}{{end}}{{end}}')"
$ gh attestation verify oci://ghcr.io/voxpupuli/vx-cadno@${digest} \
    --repo voxpupuli/vx-cadno \
    --signer-workflow voxpupuli/vx-cadno/.github/workflows/container-images.yml \
    --source-ref refs/tags/v${VERSION} \
    --predicate-type https://spdx.dev/Document/v2.3
```

Select the child by architecture rather than by position — the order the index
lists them in is not meaningful, so `index … 0` would verify whichever image
happened to sort first. Substitute `arm64` for the other architecture, and
`--predicate-type https://cyclonedx.org/bom` for the CycloneDX document.

The SPDX predicate type carries the document's own SPDX version, so it moves if
the generator's output version does: check the `spdxVersion` field of the
published `.spdx.json` if `v2.3` stops matching. CycloneDX's is unversioned.
The Helm chart carries provenance and a signature but no SBOM: it declares no
dependencies, so there would be nothing to catalogue.

## Kubernetes (Helm)

A chart is published as an OCI artefact for every release, versioned in lockstep
with the server:

```console
$ helm install vx-cadno \
    oci://ghcr.io/voxpupuli/vx-cadno-charts/vx-cadno \
    --namespace puppet --create-namespace \
    --set tls.existingSecret=vx-cadno-server-tls
```

`tls.existingSecret` names a `kubernetes.io/tls` Secret that must already exist
in the `puppet` namespace, holding a serving certificate signed by the CA
certificate. If you have none yet, the
[TLS settings](helm-chart.md#tls-the-charts-most-important-setting)
include `config.serving_cert`, with which vx-cadno issues its own.

Without `--version`, Helm installs the newest final release, and a pre-release only
when it is named: `--version 1.0.0-beta2`. Charts up to 1.0.0-beta1 were
published as `oci://ghcr.io/voxpupuli/openvox-ca-charts/openvox-ca`: see
[upgrading](upgrading/kubernetes.md#helm-chart-renamed-to-vx-cadno). See
[installing](helm-chart.md#installing).

See [deploying with Helm](helm-chart.md) for the guide and the
[chart README](https://github.com/voxpupuli/vx-cadno/blob/main/charts/vx-cadno/README.md) for the values reference. The chart is
signed and attested like the images:

```console
$ cosign verify ghcr.io/voxpupuli/vx-cadno-charts/vx-cadno:${VERSION} \
    --certificate-oidc-issuer https://token.actions.githubusercontent.com \
    --certificate-identity-regexp '^https://github\.com/voxpupuli/vx-cadno/\.github/workflows/helm-chart\.yml@refs/tags/v'
```

## Building from source

Requires the Go release named by the `go` directive in [`go.mod`](../go.mod), or
newer. The build runs on [Mage](https://magefile.org/), but installing it is
optional: `go run mage.go <target>` runs any target with the version `go.mod`
pins. An older Go from 1.21 onwards fetches
that toolchain itself under its default `GOTOOLCHAIN=auto`; one before 1.21, or a
distribution package that sets `GOTOOLCHAIN=local`, fails to build instead.

```bash
git clone https://github.com/voxpupuli/vx-cadno.git
cd vx-cadno
mage build:all      # → bin/vx-cadno and bin/vx-cadno-ctl
# or, without mage installed:
go run mage.go build:all
```

Full build instructions (including the FIPS build) are in
[`CONTRIBUTING.md`](https://github.com/voxpupuli/vx-cadno/blob/main/CONTRIBUTING.md#building).
