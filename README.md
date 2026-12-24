# vx-cadno

**Status:** beta; help is offered on a best-effort basis. To work on vx-cadno
rather than run it, see
[`CONTRIBUTING.md`](https://github.com/voxpupuli/vx-cadno/blob/main/CONTRIBUTING.md).

> [!NOTE]
> vx-cadno is in beta. From v1.0.0-beta2, releases follow
> [semantic versioning](https://semver.org/) over the public API
> [declared here](docs/development/releasing/versioning.md#what-the-version-number-promises):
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

`vx-cadno` was `openvox-ca` until v1.0.0-beta2. See
[upgrading](docs/upgrading.md) for details.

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
configuration](docs/migrating-from-puppet-server/differences.md#agent-configuration)).

Run it instead of OpenVox Server's built-in (Clojure) CA when you want a small,
self-contained process that scales out across replicas, keeps its key in
OpenBao, exports to Kubernetes, or exposes Prometheus metrics — while remaining
wire-compatible with your existing Puppet or OpenVox fleet.

> **Migrating from OpenVox Server or Puppet Server?** See the
> [migration guide](docs/migrating-from-puppet-server.md) for step-by-step
> instructions, directory layout mapping, and CLI command translation, and
> [authorisation behaviour worth knowing](#authorisation-behaviour-worth-knowing)
> for the two rules that differ from a relaxed `auth.conf`.

<a id="container-images-recommended"></a>
<a id="release-tarballs"></a>
<a id="packages-deb-rpm"></a>
<a id="verifying-what-you-downloaded"></a>
<a id="kubernetes-helm"></a>
<a id="building-from-source"></a>

## Installation

| To install | Start with |
| --- | --- |
| [Container image](docs/installing.md#container-images-recommended) (recommended) | `docker pull ghcr.io/voxpupuli/vx-cadno:edge` |
| [Kubernetes, with Helm](docs/installing.md#kubernetes-helm) | the chart at `oci://ghcr.io/voxpupuli/vx-cadno-charts/vx-cadno` |
| [Debian, Ubuntu or EL package](docs/installing.md#packages-deb-rpm) | the `.deb` or `.rpm` on the [releases page](https://github.com/voxpupuli/vx-cadno/releases) |
| [Release tarball](docs/installing.md#release-tarballs) | the archive for your architecture on the same page |
| [Source](docs/installing.md#building-from-source) | `go run mage.go build:all` in a checkout |

`edge` follows `main`; `latest` appears with the first final release, 1.0.0.
See [installing](docs/installing.md) for the full steps, and
[verify what you downloaded](docs/installing.md#verifying-what-you-downloaded).

## Quick start

This starts a throwaway vx-cadno over plain HTTP and signs one certificate. It
keeps everything it writes under `tmp/`. Do not run it on a host with
vx-cadno's package installed: vx-cadno would read `/etc/vx-cadno/config.yaml`
too.

1. Build it from a source checkout, and start it:

   ```bash
   go run mage.go build:all
   ./bin/vx-cadno --cadir "$PWD/tmp/ca-demo" --host 127.0.0.1 --hostname puppet.example.com
   ```

   The first start generates an RSA-4096 key, which can take a while. In a
   second terminal, in the same directory, repeat this until it prints a
   certificate:

   ```bash
   curl -fsS http://127.0.0.1:8140/puppet-ca/v1/certificate/ca
   ```

2. In that second terminal, submit a certificate request as an agent would:

   ```bash
   openssl req -new -newkey rsa:2048 -nodes -subj /CN=agent.example.com \
     -keyout tmp/agent.example.com_key.pem -out tmp/agent.example.com_csr.pem
   curl -fsS -X PUT -H 'Content-Type: text/plain' --data-binary @tmp/agent.example.com_csr.pem \
     http://127.0.0.1:8140/puppet-ca/v1/certificate_request/agent.example.com
   ```

3. Sign it, and see it listed as signed:

   ```bash
   ./bin/vx-cadno-ctl sign --server-url http://127.0.0.1:8140 --certname agent.example.com
   ./bin/vx-cadno-ctl list --server-url http://127.0.0.1:8140 --all
   ```

Without TLS, any local process can sign and revoke certificates, so keep this to
a demo. For HTTPS with client certificates, see
[getting started](docs/getting-started.md#https-with-mtls).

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
- **`vx-cadno-ctl`:** operator CLI modelled on `puppetserver ca`, with [some differences](docs/migrating-from-puppet-server/differences.md#cli-command-mapping). See the [operator CLI reference](docs/operator-cli.md)

<a id="local-demo-plain-http-on-loopback-auto-bootstrap-ca"></a>
<a id="https-with-mtls"></a>
<a id="submitting-listing-and-signing-a-request"></a>

## Documentation

| Guide | What it covers |
| --- | --- |
| [Installing](docs/installing.md) | Container images, packages, tarballs, Helm and source builds, and verifying a download |
| [Getting started](docs/getting-started.md) | A local demo, then HTTPS with client certificates |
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
[authorisation parity](docs/migrating-from-puppet-server/differences.md#authorisation-parity).

`POST /certificate_renewal` accepts only certificates signed by the CA
certificate that have not been revoked. A certificate from another issuer is
refused with `403 access denied`, including one issued by a `client_ca` entry,
because renewal stays scoped to the CA certificate's own namespace.

A revoked certificate is refused too: on a replica that has not yet reloaded the
CRL, the middleware lets it through and renewal refuses it, with the same `403`.

There is no opt-out: an agent holding a certificate from a replaced CA must
re-enrol. See [renewal
eligibility](docs/migrating-from-puppet-server/differences.md#renewal-eligibility) and [HTTPS
with mTLS](docs/getting-started.md#https-with-mtls).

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
