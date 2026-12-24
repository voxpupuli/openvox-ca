# vx-cadno

**Status:** beta; help is offered on a best-effort basis. To work on vx-cadno
rather than run it, see
[`CONTRIBUTING.md`](https://github.com/voxpupuli/vx-cadno/blob/main/CONTRIBUTING.md).

> [!NOTE]
> vx-cadno is in beta. From v1.0.0-beta2, releases follow
> [semantic versioning](https://semver.org/) over the public API
> [declared here](docs/development/releasing.md#what-the-version-number-promises):
> no release before 2.0.0 will break it, except under the one reservation for
> security fixes. Until 1.0.0 is tagged, releases carry fixes only.
> v1.0.0-alpha1 predates this promise. v1.0.0-beta1 made it, but it was
> withdrawn for the [rename](docs/upgrading.md#from-v100-beta1); beta2's
> release notes list every name that changed. As with any beta, test it before
> you rely on it for your production fleet.
>
> If you are trying it out, and especially if you are adopting it early, come
> and find us in the `#vx-cadno` channel on the
> [Vox Pupuli Slack](https://voxpupuli.org/connect/). Help may be on offer
> there, but there are no guarantees.

<!-- Keeps the two alerts separate: markdownlint MD028 rejects adjacent blockquotes, and some renderers merge them. -->

> [!NOTE]
> vx-cadno is developed with substantial help from LLMs. Every change is
> reviewed by a human and tested before it is merged.

vx-cadno was called openvox-ca until v1.0.0-beta2. That name suggested it was
OpenVox's own certificate service, or soon would be, and was easily confused
with [openvoxserver-ca](https://github.com/openVoxProject/openvoxserver-ca),
which provides the `puppetserver ca` commands. Cadno is
[Welsh for "fox"](https://en.wiktionary.org/wiki/cadno), a nod to Vox
Pupuli's fox. The `vx-` prefix is meant to be shared by Vox Pupuli's
next-generation replacement tools, so that they group and tab-complete
together. [Upgrading](docs/upgrading.md) covers what you need to do about the
changed names.

**vx-cadno** is a drop-in replacement for the certificate authority built into
[OpenVox Server](https://voxpupuli.org/openvox/) (and its upstream, Puppet
Server), written in Go. It issues and revokes the X.509 certificates that
OpenVox and Puppet agents and servers use to authenticate to each other. It
speaks the same HTTP API that OpenVox and Puppet agents — and the
`puppetserver ca` / `puppet ssl` tooling — already use, and reads and writes a
certificate store compatible with the existing Puppet CA directory layout, so
it can start on OpenVox Server's own CA directory as it stands. Agents keep
their certificates; whether they need `ca_server` changed depends on where
vx-cadno runs (see [agent
configuration](docs/migrating-from-puppet-server.md#agent-configuration)).

Run it instead of OpenVox Server's built-in (Clojure) CA when you want a small,
self-contained process that scales out across replicas, keeps its key in
OpenBao, exports to Kubernetes, or exposes Prometheus metrics — while remaining
wire-compatible with your existing Puppet or OpenVox fleet.

> **Migrating from OpenVox Server or Puppet Server?** See the
> [migration guide](docs/migrating-from-puppet-server.md) for step-by-step
> instructions, directory layout mapping, and CLI command translation, and
> [authorisation behaviour worth knowing](#authorisation-behaviour-worth-knowing)
> for the two rules that differ from a relaxed `auth.conf`.

## Features

- **Puppet CA API compatibility:** the endpoints agents and OpenVox Server use, checked against responses recorded from OpenVox Server itself. The few remaining differences, including the unimplemented CRL upload, are listed in the [HTTP API reference](docs/api.md#differences-from-openvox-server)
- **Pluggable storage:** filesystem (default; drop-in compatible with the OpenVox or Puppet Server CA layout), SQLite (single database file), or PostgreSQL / MySQL (MariaDB) / etcd / Redis (Valkey) for HA clusters; CA cert/key can be pinned to local files independently. See the [storage backends guide](docs/storage-backends.md)
- **Pluggable CA key custody:** keep the CA private key as a local file (default) or delegate it entirely to an OpenBao Transit secrets engine key, which never leaves OpenBao — works identically on a VM (AppRole or token) or in Kubernetes (native ServiceAccount auth, no sidecar). See [OpenBao Transit-engine CA key](docs/openbao-transit.md)
- **Autosigning:** `true`, glob-pattern file, or executable plugin modes
- **mTLS support:** optional HTTPS with per-endpoint, tier-based authorization of client certificates
- **CA import:** replace a bootstrapped CA certificate and key with an external pair offline
- **External root:** the CA certificate can be an intermediate signed by an external root, with `vx-cadno csr` emitting a signing request for a parent CA and `vx-cadno import-ca-cert` installing the signed chain. No key material is ever supplied on the command line, so it works identically for every `ca_key_provider` including an OpenBao Transit key that never leaves the vault. See the [operator CLI reference](docs/operator-cli.md)
- **Server-side key generation:** issue cert+key pairs without a node-submitted CSR; configurable RSA (2048/3072/4096) or ECDSA (P-256/P-384/P-521)
- **Offline certificate minting:** `vx-cadno generate` issues a certificate directly against storage with no running server and no API — the only way to mint a *new* `pp_cli_auth` administrator credential, and the way to mint before a server exists
- **Online renewal by an operator:** `vx-cadno-ctl renew` renews a certificate whose holder runs no agent to renew it, through the running server. It re-keys by default with a key that never leaves the operator's machine, and the certificate it replaces stays valid for the server's overlap window. See the [operator CLI reference](docs/operator-cli.md#subcommands)
- **Inventory verification:** every replica re-checks the inventory against its integrity value on a timer (`inventory_verify_interval_sec`, 5m by default), on every backend, so an inventory edited outside vx-cadno is reported while vx-cadno runs rather than at its next start. A mismatch raises the critical `VxCadnoInventoryTampered` alert from the shipped mixin. See [inventory verification](docs/configuration.md#inventory-verification)
- **Inventory integrity repair:** `vx-cadno rebuild-inventory-hmac` is the supported way back when vx-cadno will not start because its inventory integrity value no longer verifies — a state in which, on the `filesystem` backend, revocation fails for every subject. It reports without changing anything by default, and re-asserts integrity only on an explicit confirmation. See the [operator CLI reference](docs/operator-cli.md#rebuild-inventory-hmac-re-asserting-inventory-integrity)
- **Configurable key algorithms:** CA and leaf certificates can use RSA or ECDSA; ECDSA support for both bootstrapped CAs and generated leaf certs
- **Random serial numbers:** every issued leaf certificate gets a cryptographically random 128-bit serial (CA/Browser Forum guidance)
- **CRL Distribution Points:** optionally embed a CRL URL in every issued certificate (`--crl-url`) so verifiers can automatically fetch the CRL
- **Configurable CRL validity:** control how long each published CRL is valid (`crl_validity_days`)
- **Automatic CRL refresh:** a background job re-signs the CA certificate's own CRL before its validity lapses, so a low-churn deployment never serves an expired CRL; safe across replicas (serialised on the shared CRL lock) and tunable or disablable. Operators can also force a refresh on demand via `vx-cadno-ctl reissue-crl`. Imported ancestor CRLs are preserved but cannot be re-signed here, so keeping them current is the job of `crl_chain` (below) or, failing that, a re-import before they expire
- **Revocation that propagates:** on the HA backends every replica reloads the stored CRL on a short timer (`crl_sync_interval_sec`, 60s by default), so a certificate revoked on one replica stops being accepted by the others within that window rather than whenever they next happen to re-sign. Renewal re-reads the CRL from storage, so a revoked certificate cannot renew itself into a fresh one on a replica that has yet to catch up. See [Revocation across replicas](docs/configuration.md#revocation-across-replicas)
- **Upstream CRL chain (opt-in):** keeps a sub-CA's ancestors' CRLs current without anyone remembering to re-import before each `nextUpdate`
  - List the *ancestors'* CRL URLs in `crl_chain.urls` and vx-cadno fetches them on a timer and republishes them alongside the CA certificate's own CRL, or point `crl_chain.file` at a PEM bundle that something else keeps current
  - An upstream that cannot be reached never blocks a revocation or shrinks the chain. An ancestor's CRL can never move backwards
  - It is the only mechanism that does not require stopping vx-cadno, on every storage backend: `vx-cadno-ctl import` refuses to run beside a running vx-cadno, and under `ca_key_provider: openbao` cannot re-import at all
  - See [configuration](docs/configuration.md#publishing-an-upstream-crl-chain)
- **Client trust domains (opt-in):** by default vx-cadno trusts exactly one issuer for client authentication — the CA certificate. `client_ca` adds others
  - Each entry has its own admin allow list, its own `allow_pp_cli_auth` setting, and its own CRLs — per *entry*, so give each issuer its own entry where the grants should differ
  - A foreign client is checked against *its own issuer's* CRLs, chain-wide
  - Grants default to off, and `client_revocation_policy` defaults to `require`, which refuses a client whose issuer has no currently valid CRL
  - See [trusting client certificates from another CA](docs/configuration.md#trusting-client-certificates-from-another-ca)
- **Subject alternative name policy:** `allow_subject_alt_names` (default `false`, matching OpenVox Server) decides whether a submitted CSR may request Subject Alternative Names of its own
  - With it off, a CSR asking for any SAN beyond a DNS entry equal to its own certname is refused at signing time rather than trimmed
  - A renewal keeps whatever SANs its certificate already holds
  - The admin-only generate paths (`vx-cadno generate --dns` and `POST /generate/{subject}?dns=`) are unaffected, since their names come from an administrator rather than from an agent's CSR
  - See [subject alternative names requested by a CSR](docs/configuration.md#subject-alternative-names-requested-by-a-csr)
- **Duplicate certificate requests:** as in OpenVox Server, a CSR for a subject that already has a pending CSR, a signed certificate or a revoked one is refused with `400` until the subject is cleaned; `allow_duplicate_certs` (default `false`) instead lets the new CSR replace a pending one, or queue beside an existing certificate until it is signed over. See [duplicate certificate requests](docs/configuration.md#duplicate-certificate-requests)
- **Expired-certificate cleanup (opt-in):** a background job removes certificates that expired more than a configurable grace period ago from the inventory and the CRL (and deletes their stored signed certificate), keeping both from growing without bound as nodes are decommissioned; safe across replicas (serialised on the shared CRL lock)
- **Delayed supersession:** a renewal records the certificate it replaced rather than revoking it inside the call, and a background job revokes it once an overlap window elapses (`superseded_cert_revoke_after_sec`, 24h by default)
  - A certificate other parties are actively verifying needs that overlap in order to be replaced without a gap
  - The window is a deliberate weakening, so it is bounded at both ends: a superseded certificate cannot renew itself into a fresh one, and revoking a subject retires anything of its own still inside a window
  - Set `0` to revoke inside the renewal instead
  - Safe across replicas (serialised on the shared CRL lock). See [delayed supersession](docs/configuration.md#delayed-supersession)
- **OCSP responder (opt-in):** built-in RFC 6960 OCSP responder, served when `enable_ocsp` is set and rate-limited per client address (`ocsp_rate_limit`); AIA extension embedded in issued certs when `--ocsp-url` is set, which does not serve it; in-memory cache with nonce bypass. On the HA backends each replica reloads the set of serials it recognises on a timer (`ocsp_index_sync_interval_sec`, 5m by default), so a certificate signed on one replica is not reported `unknown` by the others. See [serving OCSP](docs/configuration.md#serving-ocsp)
- **Health probes:** `/healthz/live`, `/healthz/ready`, and `/healthz/startup` endpoints for Kubernetes-style liveness and readiness checks, and a `vx-cadno healthcheck` subcommand that the container images declare as their `HEALTHCHECK`. See [health check](docs/container-images.md#health-check)
- **Prometheus exporter:** optional `/metrics` listener (`--metrics-listen`) exposing Go runtime, process and HTTP metrics plus CA certificate, CRL, and per–leaf-certificate expiry and issuance-status series; ships with a [Jsonnet alerting mixin](https://github.com/voxpupuli/vx-cadno/tree/main/mixin). See [metrics & monitoring](docs/metrics.md)
- **Managed certificates (opt-in):** `managed_certs` names certificates vx-cadno issues and renews on behalf of OpenVox components, writing each into a Kubernetes Secret or a local file pair and superseding its predecessor with an overlap window. Nothing submits a CSR: the configuration is the request, and vx-cadno keeps each name alive for as long as it is configured. A certname listed in `puppet_server` makes that certificate a vx-cadno admin credential, which vx-cadno says at startup. See [managed certificates](docs/configuration.md#managed-certificates)
- **vx-cadno's own serving certificate (opt-in):** `serving_cert` makes vx-cadno issue and renew the certificate its own listener presents, into a Kubernetes Secret or a local file pair, instead of being handed one through `tls_cert` and `tls_key` — the two are mutually exclusive
  - It is the only way to have that certificate renewed unattended once the CA key is held at a provider: there, cert-manager needs the key to act as a CA issuer, and `vx-cadno-ctl generate` needs an admin certificate, which exists only once vx-cadno is serving
  - See [vx-cadno's own serving certificate](docs/configuration.md#vx-cadnos-own-serving-certificate)
- **Kubernetes export (opt-in):** publish the CA certificate, the CRL or both into any number of Kubernetes Secrets and ConfigMaps via in-cluster server-side apply, with configurable names, namespaces, data keys, labels, annotations, Secret `type`, and how much of the chain to publish (`cert_scope`/`crl_scope`, which publish the whole stored chain by default — set them to `self` on a target whose consumer wants the CA certificate alone); CRL-bearing objects are refreshed whenever the CRL changes. See [Kubernetes export](docs/kubernetes-export.md)
- **File export (opt-in):** keep local copies of the CA certificate, the CRL or both current on disk — the stored chain, the CA certificate alone, or the root — for a consumer on the same host, such as an OpenVox Server, whose `hostcrl` then holds a revocation within a minute, where the host's agent would take up to a day by default
  - Every instance compares its files with storage each minute by default and rewrites only what differs, atomically
  - A file it cannot write is kept rather than removed, and the mixin alerts once one goes stale
  - See [file export](docs/file-export.md)
- **Helm chart:** an OCI-published chart, versioned in lockstep with the server, covering dual-stack Services, TLS-passthrough Ingress and Gateway API routes, an opt-in ServiceMonitor and network policies; it derives the RBAC for managed certificates kept in Secrets from the server's own configuration; and the server's settings pass straight through to its config file, so the whole configuration reference is reachable. See [deploying with Helm](docs/helm-chart.md)
- **Graceful shutdown:** `SIGTERM`/`SIGINT` drains in-flight requests with a configurable window (25s default) before exiting; background jobs are stopped and waited for, then deferred storage and signer cleanup always runs
- **Configuration reload:** `SIGHUP` (or `systemctl reload`) re-reads the TLS keypair and the admin allow list without dropping connections, so renewing vx-cadno's server certificate or decommissioning a compile server needs no restart. See [reloading configuration](docs/configuration.md#reloading-configuration)
- **systemd integration:** `Type=notify` readiness (`systemctl start` returns once the listener is actually accepting), a live status line covering the listener, CA certificate expiry and CRL freshness, watchdog keep-alives, and `systemctl reload` for TLS certificate renewal and admin allow-list changes; ships a hardened unit, rendered per channel from [one template](https://github.com/voxpupuli/vx-cadno/blob/main/packaging/systemd/vx-cadno.service) — installed by the packages, and in every release tarball ready to use. See [running under systemd](docs/systemd.md)
- **FIPS-compatible:** no CGO by default; FIPS build available via `GOEXPERIMENT=boringcrypto`
  - Certificate and TLS handling build on Go's standard library (`crypto/x509`, `net/http`), with `golang.org/x/crypto` for OCSP and Argon2 key derivation, and third-party libraries for the CLI, configuration, metrics and storage
  - The Kubernetes features (the optional export, and a managed or serving certificate stored in a Secret) use `client-go`
- **`vx-cadno-ctl`:** operator CLI modelled on `puppetserver ca`; the [CLI command mapping](docs/migrating-from-puppet-server.md#cli-command-mapping) lists where it differs. See the [operator CLI reference](docs/operator-cli.md)

## Installation

This README and `docs/` describe the `main` branch, which can be ahead of the
newest release. The tarball download and checksum steps below work for every
published release, v1.0.0-alpha1 included, but releases up to 1.0.0-beta1 name
their files `openvox-ca_*`: for those, use `openvox-ca` in place of `vx-cadno`
in each file name. For what a release's features do,
read the docs at its tag: pick it on the
[tags page](https://github.com/voxpupuli/vx-cadno/tags), or browse
`https://github.com/voxpupuli/vx-cadno/tree/v<version>/`.

### Container images (recommended)

Prebuilt, multi-arch images are published to the GitHub Container Registry for
every release:

```console
$ docker pull ghcr.io/voxpupuli/vx-cadno:latest
```

`latest` is the newest final release. A pre-release never moves it, so it first
appears with 1.0.0: pull a pre-release by its full version, such as
`1.0.0-beta2`, or pull `edge`. Releases up to 1.0.0-beta1 were published as
`ghcr.io/voxpupuli/openvox-ca` and stay there, but nothing new is published there: see [upgrading](docs/upgrading.md#container-images-renamed-to-vx-cadno). `edge` moves with every merge to `main` and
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
you downloaded](#verifying-what-you-downloaded) rejects it; [container
images](docs/container-images.md#pulling) has the command for `edge`.

Every tag comes in two variants: distroless (the unsuffixed tags, also
published with a `-distroless` suffix) and Alpine (`-alpine`). See [container
images](docs/container-images.md) for how they differ, the available tags and
a `docker run` example, or use the [compose.yml](https://github.com/voxpupuli/vx-cadno/blob/main/compose.yml) at the repository
root for a Docker or Podman Compose deployment.

### Release tarballs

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

See [running under systemd](docs/systemd.md) for the rest of a VM install.

### Packages (`.deb`, `.rpm`)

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
package](docs/systemd.md#installing-from-a-package). Sharing the account and
the layout is not the same as having no decision to make.

Each release publishes them as assets beside the tarballs, and they can also be
built from a checkout. [Installing from a
package](docs/systemd.md#installing-from-a-package) has the commands, and what
provisioning does, what an uninstall deliberately leaves behind, and the cost of
sharing the `puppet` account.

### Verifying what you downloaded

`checksums.txt` establishes that a download arrived intact. Provenance establishes
where it came from: every tarball, package, container image and chart published
from a release tag carries a [SLSA v1.0](https://slsa.dev/spec/v1.0/provenance) build
provenance attestation, signed through [Sigstore](https://www.sigstore.dev/) with a
short-lived certificate — there is no long-lived signing key to trust or rotate.

#### Tarballs and packages with the GitHub CLI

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
identity. See [upgrading](docs/upgrading.md#repository-and-signing-identities).

#### Tarballs and packages offline with cosign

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

#### Container images

Container images and the Helm chart are both attested and signed. Because images are
also built for pull requests, whose certificates name `refs/pull/N/merge`, pin the
identity to the release shape rather than accepting any identity from this repository:

```console
$ cosign verify ghcr.io/voxpupuli/vx-cadno:${VERSION} \
    --certificate-oidc-issuer https://token.actions.githubusercontent.com \
    --certificate-identity-regexp '^https://github\.com/voxpupuli/vx-cadno/\.github/workflows/container-images\.yml@refs/tags/v'
```

#### SBOMs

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

### Kubernetes (Helm)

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
[TLS settings](docs/helm-chart.md#tls-the-charts-most-important-setting)
include `config.serving_cert`, with which vx-cadno issues its own.

Without `--version`, Helm installs the newest final release, and a pre-release only
when it is named: `--version 1.0.0-beta2`. Charts up to 1.0.0-beta1 were
published as `oci://ghcr.io/voxpupuli/openvox-ca-charts/openvox-ca`: see
[upgrading](docs/upgrading.md#helm-chart-renamed-to-vx-cadno). See
[installing](docs/helm-chart.md#installing).

See [deploying with Helm](docs/helm-chart.md) for the guide and the
[chart README](https://github.com/voxpupuli/vx-cadno/blob/main/charts/vx-cadno/README.md) for the values reference. The chart is
signed and attested like the images:

```console
$ cosign verify ghcr.io/voxpupuli/vx-cadno-charts/vx-cadno:${VERSION} \
    --certificate-oidc-issuer https://token.actions.githubusercontent.com \
    --certificate-identity-regexp '^https://github\.com/voxpupuli/vx-cadno/\.github/workflows/helm-chart\.yml@refs/tags/v'
```

### Building from source

Requires the Go release named by the `go` directive in [`go.mod`](go.mod), or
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

## Quick start

These commands keep everything they write, private keys included, under `tmp/`
in the current directory, which the repository's `.gitignore` already excludes,
so they run as an ordinary user. On a host with vx-cadno's package installed they
do not: vx-cadno reads `/etc/vx-cadno/config.yaml` by default, which only
root and the `puppet` group can read. A real deployment's CA directory is
usually OpenVox Server's, `/etc/puppetlabs/puppet/ssl/ca`, which an ordinary
user cannot write: see [running under systemd](docs/systemd.md) and the
[migration guide](docs/migrating-from-puppet-server.md).

The commands run `./bin/vx-cadno` and `./bin/vx-cadno-ctl` from the root of a
source checkout, after [building from source](#building-from-source). With a
release tarball, run `./vx-cadno` and `./vx-cadno-ctl` from where you unpacked
it instead.

### Local demo: plain HTTP on loopback, auto-bootstrap CA

```bash
./bin/vx-cadno --cadir "$PWD/tmp/ca-demo" --host 127.0.0.1 --hostname puppet.example.com
```

On first run vx-cadno bootstraps a new CA under `--cadir` and begins serving
plain HTTP on port 8140. vx-cadno refuses plain HTTP on a non-loopback
address unless `--no-tls-required` is set — only do that behind a trusted
TLS-terminating proxy or in test environments. For anything reachable from the
network, serve HTTPS as below.

Without TLS the admin API is unauthenticated, even on loopback: any local
process can sign, revoke and clean certificates, and the server logs a warning
saying so at every start.

### HTTPS with mTLS

Serving HTTPS needs a serving certificate signed by the CA certificate and issued
to this host. The CA certificate, `ca_crt.pem`, is not one — its `keyUsage` is
`certSign, cRLSign` and it carries no `subjectAltName`, so a server presenting
it completes the handshake and is then rejected by every agent, and vx-cadno
says so at startup. Issue one by starting vx-cadno on loopback with TLS off
and asking it for a certificate, then restart it with TLS.

#### 1. Issue a serving certificate

Stop the local demo above, then run:

```bash
# Stop anything already listening on 8140 first, or this one cannot bind.
./bin/vx-cadno --tls-cert= --tls-key= --insecure-allow-plain-http-generate \
  --cadir "$PWD/tmp/ca-demo" --host 127.0.0.1 --hostname puppet.example.com &
PCA_PID=$!

# Wait for it to serve: a cold cadir generates an RSA-4096 key first. Stop
# waiting if it exits instead, or is still not serving after five minutes.
wait_for_ca() {
  for _ in $(seq 1 300); do
    curl -sf http://127.0.0.1:8140/puppet-ca/v1/certificate/ca >/dev/null && return 0
    kill -0 "$PCA_PID" 2>/dev/null || { echo "vx-cadno has exited; see its output above" >&2; return 1; }
    sleep 1
  done
  echo "vx-cadno is still not serving after 300 seconds" >&2
  return 1
}

wait_for_ca && ./bin/vx-cadno-ctl generate \
  --server-url http://127.0.0.1:8140 \
  --certname   puppet.example.com \
  --dns        puppet.example.com \
  --out-dir    "$PWD/tmp/ca-demo/private"

kill $PCA_PID; wait $PCA_PID 2>/dev/null
```

**While that server is up its whole admin API is unauthenticated**:
authorisation is only enforced when TLS is configured (`tls_cert` and
`tls_key`, their environment equivalents, or `serving_cert`). That
includes `POST /generate/<subject>`, which hands back a
signed certificate and its private key. `--host 127.0.0.1` is required rather
than advisable, and the `kill` above is part of the procedure, not tidying.
`--insecure-allow-plain-http-generate` is what lets that route answer at all
without TLS; keep it to this one start.

`--server-url` is needed because it defaults to HTTPS while that server speaks
plain HTTP, and the empty `--tls-cert=`/`--tls-key=` keep this start in plain
HTTP even if a `tls_cert` is configured elsewhere, such as in
`/etc/vx-cadno/config.yaml`.

`--out-dir` points at the directory vx-cadno
writes the key to anyway, so no second copy of it is left lying around; omit it
and one lands in the current directory. The certificate is printed on stdout,
and with the default filesystem backend vx-cadno also writes both halves under
`cadir`, at the two paths `--tls-cert` and `--tls-key` point at in step 2, so
once the temporary server is stopped you can start again with the TLS flags. [Serving
certificate](docs/configuration.md#serving-certificate) has the full procedure,
including the other storage backends and running it under systemd.

#### 2. Restart with TLS

```bash
./bin/vx-cadno \
  --cadir "$PWD/tmp/ca-demo" \
  --tls-cert "$PWD/tmp/ca-demo/signed/puppet.example.com.pem" \
  --tls-key  "$PWD/tmp/ca-demo/private/puppet.example.com_key.pem" \
  --puppet-server puppet.example.com
```

When TLS is configured — `--tls-cert` and `--tls-key`, their environment
equivalents, or `serving_cert` — the server:

1. Presents those certs to connecting clients
2. Requests (but does not require) a client certificate from every connection,
   and does not verify it at the TLS layer
3. Enforces endpoint-level authorization, which is where a presented
   certificate is verified against the CA certificate and checked against the
   CRL (see [Authorization tiers](docs/api.md#authorization-tiers))

The flag, environment-variable, and config-file reference is in
[configuring the server](docs/configuration.md). OpenBao settings are in
[OpenBao Transit-engine CA key](docs/openbao-transit.md#configuration), and
storage-backend settings in [storage backends](docs/storage-backends.md).

### Submitting, listing and signing a request

An agent submits its own certificate request on its first run, or with `puppet
ssl bootstrap`. Without one to hand, OpenSSL and `curl` can stand in for it.
Against the local demo above:

#### Submit a request

```bash
openssl req -new -newkey rsa:2048 -nodes -subj /CN=agent.example.com \
  -keyout tmp/agent.example.com_key.pem -out tmp/agent.example.com_csr.pem
curl -fsS -X PUT -H 'Content-Type: text/plain' --data-binary @tmp/agent.example.com_csr.pem \
  http://127.0.0.1:8140/puppet-ca/v1/certificate_request/agent.example.com
```

#### List and sign it

```bash
./bin/vx-cadno-ctl list --server-url http://127.0.0.1:8140
./bin/vx-cadno-ctl sign --server-url http://127.0.0.1:8140 --certname agent.example.com
./bin/vx-cadno-ctl list --server-url http://127.0.0.1:8140 --all
```

Every `vx-cadno-ctl` command here needs `--server-url`, because it defaults to
`https://localhost:8140` and the demo speaks plain HTTP. `list` prints each
name, quoted, beside its state: `"agent.example.com"  requested` before the
`sign` and `"agent.example.com"  signed` after it.

#### Against the HTTPS server

`puppet.example.com` has to resolve to this machine: for the demo, add
`127.0.0.1 puppet.example.com` to `/etc/hosts`.

Against the HTTPS server, `vx-cadno-ctl` has to verify the server against the
CA certificate and present an admin certificate. The serving certificate issued
above is one, because that server names it in `--puppet-server`. The name in the
URL has to be one the serving certificate carries, so `puppet.example.com` must
resolve to this machine: on a test machine, add the line
`127.0.0.1 puppet.example.com` to `/etc/hosts`. Then, from another terminal:

```bash
./bin/vx-cadno-ctl list \
  --server-url  https://puppet.example.com:8140 \
  --ca-cert     "$PWD/tmp/ca-demo/ca_crt.pem" \
  --client-cert "$PWD/tmp/ca-demo/signed/puppet.example.com.pem" \
  --client-key  "$PWD/tmp/ca-demo/private/puppet.example.com_key.pem"
```

`sign` takes the same four flags. Submitting a request needs no client
certificate: add `--cacert "$PWD/tmp/ca-demo/ca_crt.pem"` to the
`curl` command and change its URL. To stop repeating the flags, export
`VX_CADNO_CTL_SERVER_URL`, `VX_CADNO_CTL_CA_CERT`, `VX_CADNO_CTL_CLIENT_CERT`
and `VX_CADNO_CTL_CLIENT_KEY`; a deployment sets them in
`/etc/vx-cadno/ctl.yaml` (see [configuration](docs/operator-cli.md#configuration)).
The [operator CLI reference](docs/operator-cli.md) covers the other subcommands.

## Documentation

| Guide | What it covers |
| --- | --- |
| [Configuring the server](docs/configuration.md) | Flags, environment variables and config-file keys (OpenBao and storage-backend settings have their own guides); the serving certificate, supplied or issued by vx-cadno itself; autosigning; directory layout; the memory budget; log output; graceful shutdown; reloading configuration; trusting client certificates from another CA |
| [HTTP API reference](docs/api.md) | All endpoints, authorization tiers, admin credential resolution, and where vx-cadno differs from OpenVox Server |
| [Operator CLI (`vx-cadno-ctl`)](docs/operator-cli.md) | The `vx-cadno-ctl` command reference, and the offline `vx-cadno` subcommands (`csr`, `import-ca-cert`, `generate`, `rebuild-inventory-hmac`) that read the server's configuration file |
| [Storage backends](docs/storage-backends.md) | filesystem, SQLite, PostgreSQL, MySQL, etcd, Redis/Valkey; migrating between them |
| [CA key security](docs/ca-key-security.md) | Process isolation and the signer handshake, key encryption at rest, key-custody options, PKCS#11 plans, destructive-op monitoring, and where the inventory-integrity key lives |
| [OpenBao Transit-engine CA key](docs/openbao-transit.md) | Delegating CA key custody to OpenBao |
| [Deploying with Helm](docs/helm-chart.md) | The `vx-cadno` chart: installation, TLS passthrough, ingress and Gateway API, monitoring |
| [Kubernetes export](docs/kubernetes-export.md) | Publishing the CA cert and CRL into Secrets and ConfigMaps |
| [File export](docs/file-export.md) | Keeping local copies of the CA cert and CRL current on disk |
| [Metrics & monitoring](docs/metrics.md) | The Prometheus exporter and the alerting [mixin](https://github.com/voxpupuli/vx-cadno/tree/main/mixin) |
| [Running under systemd](docs/systemd.md) | The `Type=notify` unit, status text, `systemctl reload`, watchdog, hardening, and installing from a package with its first-boot provisioning |
| [Container images](docs/container-images.md) | Pulling and running the published images |
| [Migration guide](docs/migrating-from-puppet-server.md) | Replacing an OpenVox or Puppet Server built-in CA |
| [Upgrading](docs/upgrading.md) | What changes between releases that needs something from you, and what to do |

## Authorisation behaviour worth knowing

Two rules catch operators out, neither of which changes a stock deployment.

`GET /certificate_status/{subject}` is admin-only. That matches OpenVox and Puppet
Server's shipped `auth.conf`, so only a configuration that had been relaxed to
let ordinary agent certificates read statuses loses that access. It can be
granted back two ways, both of which confer the whole admin tier — signing and
revocation included — plus an escape hatch that makes the route public rather
than authenticated. Denials are logged, with the string to grep for, in
[authorisation parity](docs/migrating-from-puppet-server.md#authorisation-parity).

`POST /certificate_renewal` accepts only certificates signed by the CA
certificate that have not been revoked. A certificate from another issuer is
refused with `403 access denied`, including one issued by a `client_ca` entry,
because renewal stays scoped to the CA certificate's own namespace.

A revoked certificate is refused too: on a replica that has not yet reloaded the
CRL, the middleware lets it through and renewal refuses it, with the same `403`.

There is no opt-out: an agent holding a certificate from a replaced CA must
re-enrol. See [renewal
eligibility](docs/migrating-from-puppet-server.md#renewal-eligibility) and [HTTPS
with mTLS](#https-with-mtls).

## Getting help

vx-cadno is a [Vox Pupuli](https://voxpupuli.org/) project, and the
community's channels are listed on the
[Vox Pupuli connect page](https://voxpupuli.org/connect/):

- **Slack:** questions about vx-cadno go in `#vx-cadno` on the
  [Vox Pupuli Slack](https://voxpupuli.org/connect/#-slack). Early adopters are
  especially welcome there. Broader OpenVox questions go in `#openvox`.
- **IRC:** [`#voxpupuli` on Libera.Chat](https://web.libera.chat/?#voxpupuli).
  Some Slack channels are bridged to IRC; the connect page lists which.
- **Mailing list:** [voxpupuli on groups.io](https://groups.io/g/voxpupuli/topics),
  for announcements and project decisions.
- **Bugs and feature requests:**
  [GitHub issues](https://github.com/voxpupuli/vx-cadno/issues).
- **Security vulnerabilities:** report these privately, following the
  [Vox Pupuli security policy](https://voxpupuli.org/security/), not in a
  public channel or issue.

Help is offered on a best-effort basis, with no guarantees. The Vox Pupuli
[Code of Conduct](https://voxpupuli.org/coc/) applies in all of these spaces.

## Contributing

Contributions are welcome. See [`CONTRIBUTING.md`](https://github.com/voxpupuli/vx-cadno/blob/main/CONTRIBUTING.md) for how to
build, test, and submit changes, [`AGENTS.md`](https://github.com/voxpupuli/vx-cadno/blob/main/AGENTS.md) for the repository
conventions, and the [development documentation](docs/development/) for internal
design notes and the test suites.

## License

See [LICENSE](LICENSE).
