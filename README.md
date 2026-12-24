# vx-cadno

**Status:** beta; help is offered on a best-effort basis. To work on vx-cadno
rather than run it, see
[`CONTRIBUTING.md`](https://github.com/voxpupuli/vx-cadno/blob/main/CONTRIBUTING.md).

**vx-cadno** is a drop-in replacement for the certificate authority built into
[OpenVox Server](https://voxpupuli.org/openvox/) (and its upstream, Puppet
Server), written in Go. It issues and revokes the X.509 certificates that
OpenVox and Puppet agents and servers use to authenticate to each other. It
speaks the HTTP API that OpenVox and Puppet agents, `puppetserver ca` and
`puppet ssl` already use, and reads and writes a
certificate store compatible with the existing Puppet CA directory layout, so
it can start on OpenVox Server's own CA directory as it stands. Agents keep
their certificates; whether they need `ca_server` changed depends on where
vx-cadno runs (see [agent
configuration](docs/migrating-from-puppet-server/differences.md#agent-configuration)).

Run it instead of OpenVox Server's built-in (Clojure) CA when you want a small,
self-contained process that scales out across replicas, keeps its key in
OpenBao, exports to Kubernetes, or exposes Prometheus metrics, while remaining
wire-compatible with your existing Puppet or OpenVox fleet.

> [!NOTE]
> vx-cadno is in beta: test it before you rely on it for a production fleet. See
> [what the version number promises](docs/development/releasing/versioning.md#what-the-version-number-promises).

`vx-cadno` was `openvox-ca` until v1.0.0-beta2. See
[upgrading](docs/upgrading.md) for details.

vx-cadno is developed with substantial help from LLMs. Every change is reviewed
by a human and tested before it is merged.

<a id="authorisation-behaviour-worth-knowing"></a>

**Migrating from OpenVox Server or Puppet Server?** Follow the
[migration guide](docs/migrating-from-puppet-server.md). If your `auth.conf` is
customised, read
[authorisation parity](docs/migrating-from-puppet-server/differences.md#authorisation-parity)
first.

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

This runs a throwaway vx-cadno in a container and gets one certificate from it.
It signs every request it receives, so use it only as a demo. Run the commands
in an empty directory. They work with `podman` in place of `docker` too.

1. Start it:

   ```bash
   docker run -d --name vx-cadno-demo -p 127.0.0.1:8140:8140 \
     ghcr.io/voxpupuli/vx-cadno:edge \
     --cadir=/etc/puppetlabs/puppet/ssl/ca --autosign-config=true
   ```

2. Fetch the CA certificate. This retries for about two minutes while vx-cadno
   creates it, and needs curl 7.71 or newer:

   ```bash
   curl -fsSk --retry 120 --retry-delay 1 --retry-all-errors \
     https://localhost:8140/puppet-ca/v1/certificate/ca -o ca.pem
   ```

   If it fails, `docker logs vx-cadno-demo` shows why.

3. Request a certificate as an agent would, and collect it:

   ```bash
   openssl req -new -newkey rsa:2048 -nodes -subj /CN=agent.example.com \
     -keyout agent_key.pem -out agent_csr.pem
   curl -fsS --cacert ca.pem -X PUT -H 'Content-Type: text/plain' --data-binary @agent_csr.pem \
     https://localhost:8140/puppet-ca/v1/certificate_request/agent.example.com
   curl -fsS --cacert ca.pem https://localhost:8140/puppet-ca/v1/certificate/agent.example.com
   ```

4. Remove the container and its data:

   ```bash
   docker rm -f vx-cadno-demo
   ```

Next, [install it](docs/installing.md) and
[connect an agent](docs/getting-started.md#connect-an-agent).

## Features

### Compatible with OpenVox and Puppet

- The [HTTP API](docs/api.md) agents and OpenVox Server use, checked against responses recorded from OpenVox Server. See the [few differences](docs/api.md#differences-from-openvox-server).
- [`vx-cadno-ctl`](docs/operator-cli.md), an operator CLI modelled on `puppetserver ca`.
- [Autosigning](docs/configuration.md#autosigning) of everything, by name pattern, or by your own script.

### Storage and keys

- [Storage](docs/storage-backends.md) on the filesystem or SQLite for one instance, or PostgreSQL, MySQL, etcd or Redis for several.
- The CA key in a local file, [encrypted](docs/ca-key-security.md) if you choose, or held in [OpenBao](docs/openbao-transit.md) and never exported.
- RSA or ECDSA keys, and a CA certificate that is self-signed or [signed by an external root](docs/operator-cli.md#offline-subcommands-on-the-server-binary).
- A tamper check on the [certificate inventory](docs/configuration.md#inventory-verification).

### Certificates and revocation

- [Mutual TLS](docs/api.md#authorization-tiers), with access decided per endpoint, and optional trust in [client certificates from another CA](docs/configuration.md#trusting-client-certificates-from-another-ca).
- [Revocation](docs/configuration.md#revocation-across-replicas) that reaches every replica, automatic CRL renewal, and an optional [OCSP responder](docs/configuration.md#serving-ocsp).
- [Upstream CRLs](docs/configuration.md#publishing-an-upstream-crl-chain) fetched and republished when the CA certificate has a parent.
- [An overlap period](docs/configuration.md#delayed-supersession) after renewal, so a certificate can be replaced without a gap.
- Issue and renew [certificates for other components](docs/configuration.md#managed-certificates), and [vx-cadno's own](docs/configuration.md#vx-cadnos-own-serving-certificate).

### Running it

- [Container images](docs/container-images.md), a [Helm chart](docs/helm-chart.md), and `.deb` and `.rpm` packages with a hardened [systemd unit](docs/systemd.md).
- [Prometheus metrics](docs/metrics.md) and alerts, and [health checks](docs/container-images.md#health-check).
- The CA certificate and CRL copied to [Kubernetes Secrets and ConfigMaps](docs/kubernetes-export.md) or to [local files](docs/file-export.md).
- [Configuration reload](docs/configuration.md#reloading-configuration) without dropping connections, and a FIPS build.

<a id="local-demo-plain-http-on-loopback-auto-bootstrap-ca"></a>
<a id="https-with-mtls"></a>
<a id="submitting-listing-and-signing-a-request"></a>

## Documentation

| Guide | What it covers |
| --- | --- |
| [Installing](docs/installing.md) | Container images, packages, tarballs, Helm and source builds, and verifying a download |
| [Getting started](docs/getting-started.md) | A local demo, HTTPS with client certificates, and connecting an agent |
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
