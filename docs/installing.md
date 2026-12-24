# Installation

For operators installing vx-cadno. Back to [vx-cadno](../README.md).

Once it is running, [connect an agent](getting-started.md#connect-an-agent).

These pages describe the `main` branch, which can be ahead of the newest
release. For a release, read the docs at its
[tag](https://github.com/voxpupuli/vx-cadno/tags).

## Container images (recommended)

```console
$ docker run -d --name vx-cadno \
    -p 8140:8140 \
    -v vx-cadno-ssl:/etc/puppetlabs/puppet/ssl \
    ghcr.io/voxpupuli/vx-cadno:edge
```

The first start creates the CA certificate and key, and a serving certificate
for the names `puppet` and `localhost`. The volume keeps them. Next, [create your
first administrator](container-images.md#create-your-first-administrator). For
Docker or Podman Compose, use
[compose.yml](https://github.com/voxpupuli/vx-cadno/blob/main/compose.yml).

`edge` is unreleased code from `main`. For anything that lasts, use a release by
its full version, such as `1.0.0-beta2`, or [pin a digest](container-images.md#pinning-edge).
`latest` first appears with 1.0.0. Releases up to 1.0.0-beta1 are at
`ghcr.io/voxpupuli/openvox-ca`: see [upgrading](upgrading/kubernetes.md#container-images-renamed-to-vx-cadno).

## Kubernetes (Helm)

A chart is published as an OCI artefact for every release, versioned in lockstep
with the server:

```console
$ helm install vx-cadno \
    oci://ghcr.io/voxpupuli/vx-cadno-charts/vx-cadno \
    --version <version> \
    --namespace puppet --create-namespace \
    --set tls.existingSecret=vx-cadno-server-tls
```

`tls.existingSecret` names a `kubernetes.io/tls` Secret that must already exist
in the `puppet` namespace, holding a serving certificate signed by the CA
certificate. If you have none yet, the
[TLS settings](helm-chart.md#tls-the-charts-most-important-setting)
include `config.serving_cert`, with which vx-cadno issues its own.

`--version` is required until 1.0.0, because Helm installs a pre-release only
when it is named, such as `1.0.0-beta2`. Charts up to 1.0.0-beta1 were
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

## Packages (`.deb`, `.rpm`)

Download the package for your architecture from the
[releases page](https://github.com/voxpupuli/vx-cadno/releases), and
[verify it](#verifying-what-you-downloaded).

**If this host runs OpenVox Server or Puppet Server, or already holds a CA
certificate and key, follow the
[migration guide](migrating-from-puppet-server.md) instead.** Starting vx-cadno
while the other server's CA is still enabled can put two programs on one CA
directory, and on EL nothing stops the `systemctl enable --now` below from doing
that.

Otherwise, install it:

```console
$ sudo apt install ./vx-cadno_<version>-1_amd64.deb   # Debian, Ubuntu: installs and starts
$ sudo dnf install ./vx-cadno-<version>-1.x86_64.rpm  # EL: installs only
$ sudo systemctl enable --now vx-cadno                # EL: creates the CA certificate and key, and starts
```

Check that it answers:

```console
$ sudo vx-cadno-ctl list --all
```

The packages install the binaries, a unit rendered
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
service should serve.

For what provisioning does and what an uninstall leaves behind, see [installing
from a package](systemd.md#installing-from-a-package).

## Release tarballs

Each release publishes four tarballs (`linux_amd64` and `linux_arm64`, each in a standard and a
FIPS (`_fips`) build), plus a `.deb` and an `.rpm` for each of the two non-FIPS architectures, an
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

Releases up to 1.0.0-beta1 name their files `openvox-ca_*`, so use `openvox-ca`
in place of `vx-cadno` in each file name.

See [running under systemd](systemd.md) for the rest of a VM install.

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

## Verifying what you downloaded

`checksums.txt` establishes that a download arrived intact. Provenance establishes
where it came from: every tarball, package, container image and chart published
from a release tag carries a [SLSA v1.0](https://slsa.dev/spec/v1.0/provenance) build
provenance attestation, signed through [Sigstore](https://www.sigstore.dev/) with a
short-lived certificate, so there is no long-lived signing key to trust or rotate.

### Checksums for a package

Check a package against `checksums.txt` as for a [tarball](#release-tarballs). A
pre-release has one difference in its name. The version inside the package has a tilde (`1.0.0~beta2`), which sorts it
before `1.0.0` in both `apt` and `dnf`. GitHub does not keep a `~` in an asset name, so the
published filename has a dot there instead, and that is the name `checksums.txt` lists:
`vx-cadno_1.0.0.beta2-1_amd64.deb`, `vx-cadno-1.0.0.beta2-1.x86_64.rpm`. A final
release has no tilde to replace: `vx-cadno_1.0.0-1_amd64.deb`.

v1.0.0-alpha1 is the exception: its `checksums.txt` lists the packages under their tilde
names, so `sha256sum -c` cannot find them. For that release, compare a package's hash with
its line by hand. Later releases list the names they publish. Either way, check that
`sha256sum` printed `OK` for the file you downloaded, because `--ignore-missing` skips a
listed file it cannot find without saying so.

### Tarballs and packages with the GitHub CLI

With the GitHub CLI, verification is one command per artefact:

```console
$ gh attestation verify vx-cadno_${VERSION}_linux_amd64.tar.gz \
    --repo voxpupuli/vx-cadno \
    --signer-workflow voxpupuli/vx-cadno/.github/workflows/release.yml \
    --source-ref refs/tags/v${VERSION}
```

All three flags matter, and they do different jobs. `--repo` on its own accepts any
attestation this repository produced. The container image workflow signs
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
nothing but `cosign` and `curl`. It makes no GitHub API call and works air-gapped.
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

The bundle covers every file listed in `checksums.txt` (each tarball, each SBOM and
each `.deb`/`.rpm`), so the same bundle verifies any of them. **Neither the `.deb` nor the
`.rpm` carries a signature that `apt`, `dpkg` or `dnf` checks when you install it from a
downloaded file**: `apt` verifies a repository index, and a release asset is not a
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
they differ. Resolve a child digest first; a tag resolves to the index, which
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

Select the child by architecture rather than by position. The order the index
lists them in is not meaningful, so `index … 0` would verify whichever image
happened to sort first. Substitute `arm64` for the other architecture, and
`--predicate-type https://cyclonedx.org/bom` for the CycloneDX document.

The SPDX predicate type carries the document's own SPDX version, so it moves if
the generator's output version does: check the `spdxVersion` field of the
published `.spdx.json` if `v2.3` stops matching. CycloneDX's is unversioned.
The Helm chart carries provenance and a signature but no SBOM: it declares no
dependencies, so there would be nothing to catalogue.
