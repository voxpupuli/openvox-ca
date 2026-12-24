# Container images

Prebuilt, multi-arch container images are published to the GitHub Container
Registry (GHCR) for every release and every push to `main`. Two variants are
built, differing in base image:

| Variant | Base image | Tag suffix | Runs as |
| --- | --- | --- | --- |
| Distroless (the default) | `gcr.io/distroless/static-debian13:nonroot` | *(none)*, or `-distroless` | `65532:65532` |
| Alpine | `alpine` | `-alpine` | `65532:65532` |

Every variant is built for `linux/amd64` and `linux/arm64` and published as a
single multi-arch manifest per variant, so `docker`/`podman` pulls the right
architecture automatically. The images are published as
`ghcr.io/voxpupuli/vx-cadno`. Releases up to 1.0.0-beta1 were published as
`ghcr.io/voxpupuli/openvox-ca` and stay there, but nothing new is published
under that name: see [upgrading](upgrading.md#container-images-renamed-to-vx-cadno).

The distroless variant holds the two binaries, a CA trust store and little
else: no shell, no package manager, no `curl` or `kill`. It has the least in it
to patch or to exploit, and what that costs is listed under [the distroless
variant](#the-distroless-variant). Its tags carry no suffix, and each is
published again with `-distroless` appended, for anyone who wants to name the
variant. The Alpine variant adds a shell and busybox. Both run as the same uid,
so either can take over data the other wrote.

## Pulling

`latest` names the most recent final release. A pre-release never moves it, so
a pre-release is pulled by its full version (`1.0.0-beta2`), and `latest` first
appears with 1.0.0: until then, pull a pre-release or `edge`, and use that tag
in place of `latest` in the examples on this page.

```console
$ docker pull ghcr.io/voxpupuli/vx-cadno:latest          # distroless
$ docker pull ghcr.io/voxpupuli/vx-cadno:latest-alpine   # Alpine
```

v1.0.0-alpha1 predates the configuration the examples below rely on, so its
own documentation applies to it.

### Pinning `edge`

`edge` moves with every merge to `main`, so pin it by digest. Each time you move
the pin:

1. Pull the image and print its digest reference
   (`ghcr.io/voxpupuli/vx-cadno@sha256:…`):

   ```console
   $ docker pull ghcr.io/voxpupuli/vx-cadno:edge
   $ docker image inspect --format '{{index .RepoDigests 0}}' ghcr.io/voxpupuli/vx-cadno:edge
   ```

2. Read the commits on `main` up to the one the image was built from, which its
   `org.opencontainers.image.revision` label names.
3. Verify the digest with the command below. `edge` is built from `main`, not a
   tag, so its certificate identity ends `@refs/heads/main` rather than matching
   the [release pattern](#verifying-an-image).
4. Pin the digest.

```console
$ cosign verify ghcr.io/voxpupuli/vx-cadno@sha256:… \
    --certificate-oidc-issuer https://token.actions.githubusercontent.com \
    --certificate-identity https://github.com/voxpupuli/vx-cadno/.github/workflows/container-images.yml@refs/heads/main
```

## Available tags

| Tag | Points at |
| --- | --- |
| `latest` / `latest-distroless` / `latest-alpine` | The most recent final release; pre-releases never move it, so it does not exist before 1.0.0 |
| `1.2.3`, `1.2`, `1` (+ `-distroless`, `-alpine`) | A specific release and its semver aliases; the major-only tag (`1`) is published for v1+ releases only, so `0.x` releases have no `0` tag. A pre-release such as `1.0.0-beta2` gets only its full version tag |
| `edge` / `edge-distroless` / `edge-alpine` | The latest build from the default branch (`main`) |
| `main` / `main-distroless` / `main-alpine` | Same as `edge`; the head of `main` |
| `pr-<n>` / `pr-<n>-distroless` / `pr-<n>-alpine` | A throwaway build of pull request `<n>`, published for pull requests from branches of this repository; do not deploy it |

Pin to a specific semver tag (e.g. `1.2.3`) for reproducible deployments;
`edge` tracks unreleased changes, so pin it by digest instead.

## Verifying an image

Every published image is signed and carries SLSA v1.0 build provenance, through
Sigstore — there is no long-lived signing key involved. Pin the identity to the
release shape rather than accepting anything this repository signed, because
pull-request builds are signed too:

```console
$ cosign verify ghcr.io/voxpupuli/vx-cadno:1.2.3 \
    --certificate-oidc-issuer https://token.actions.githubusercontent.com \
    --certificate-identity-regexp '^https://github\.com/voxpupuli/vx-cadno/\.github/workflows/container-images\.yml@refs/tags/v'
```

Images up to 1.0.0-beta1 were published and signed under the old name, so
verify those as `ghcr.io/voxpupuli/openvox-ca:X.Y.Z`, with `voxpupuli/openvox-ca`
in place of `voxpupuli/vx-cadno` in the identity. See
[upgrading](upgrading.md#repository-and-signing-identities).

Each per-architecture image also carries an SBOM in both SPDX-JSON and
CycloneDX-JSON, catalogued from the image itself so the base-layer packages are
included as well as the Go modules. Those are attached to the architecture
digests, not to the multi-arch index a tag resolves to; see [verifying what you
downloaded](../README.md#verifying-what-you-downloaded) for the two-step form,
and [verifying a release](development/releasing.md#verifying-a-release) for what
each check does and does not prove.

## Running

The image's entrypoint is `vx-cadno`, and its default command is
`--cadir=/etc/puppetlabs/puppet/ssl/ca --verbosity=1`. Any arguments you pass
are appended to the entrypoint, exactly like running the binary, and replace
that command entirely, so restate `--cadir` in them. While the default command
runs, its `--cadir` also outranks a `cadir` set in a configuration file.

Mount a volume at `/etc/puppetlabs/puppet/ssl` so vx-cadno's state survives
container restarts, and publish port 8140:

```console
$ docker run -d --name vx-cadno \
    -p 8140:8140 \
    -v vx-cadno-ssl:/etc/puppetlabs/puppet/ssl \
    ghcr.io/voxpupuli/vx-cadno:latest
```

A deployment started from an earlier version of this example keeps its CA in a
volume named `openvox-ca-ssl`, so keep that name: a new one starts a new, empty
CA. See [upgrading](upgrading.md#container-images-renamed-to-vx-cadno).

On first run this bootstraps a new CA under `/etc/puppetlabs/puppet/ssl/ca`, and
vx-cadno issues its own serving certificate, for the names `puppet` and
`localhost`, into `/etc/puppetlabs/puppet/ssl` beside it. Its certname, the
inventory slot it occupies, is `vx-cadno` rather than `puppet`, so on a CA
directory carried over from Puppet it does not displace an existing `puppet`
certificate. The volume keeps both, and vx-cadno renews the certificate before
it expires. A volume mounted somewhere else, with `--cadir` pointed into it,
keeps the CA directory but not the certificate, which the baked configuration
always writes to `/etc/puppetlabs/puppet/ssl`: vx-cadno issues a new one
whenever the container is recreated. Give such a deployment its own
configuration, with the `store` paths on that volume. An agent left at its
default server name, `puppet`, verifies that certificate as it stands, and the
CA's private key stays in the signer process rather than on the listener (see
[process isolation](ca-key-security.md#process-isolation)).

### Create your first administrator

A new deployment has no administrator. Listing, signing and revoking
certificates with `vx-cadno-ctl` needs a client certificate that carries
administrator access, and the API cannot issue the first one. Mint it offline
instead, with [`vx-cadno
generate`](operator-cli.md#generate-minting-a-certificate-offline) in a one-shot
container on the same volume. Wait until `docker ps` reports vx-cadno healthy,
because `generate` needs the CA certificate and key that the first start
creates, then stop it: the default storage backend allows one running process at
a time.

```console
$ docker stop vx-cadno
$ docker run --rm \
    -v vx-cadno-ssl:/etc/puppetlabs/puppet/ssl \
    "$(docker inspect --format '{{.Image}}' vx-cadno)" \
    generate --cadir /etc/puppetlabs/puppet/ssl/ca \
    --certname admin-cli --ttl 8760h --pp-cli-auth \
    --key-out /etc/puppetlabs/puppet/ssl/admin-cli_key.pem \
    --cert-out /etc/puppetlabs/puppet/ssl/admin-cli_crt.pem
$ docker start vx-cadno
```

`docker inspect` names the image the stopped container runs, so the same version
writes to the volume both times. If you mounted your own configuration or set
`VX_CADNO_*` variables, give this container the same ones.

`vx-cadno-ctl` in the running container can then use the certificate, and lists
`"admin-cli"` as `signed`:

```console
$ docker exec vx-cadno vx-cadno-ctl list --all \
    --ca-cert /etc/puppetlabs/puppet/ssl/ca/ca_crt.pem \
    --client-cert /etc/puppetlabs/puppet/ssl/admin-cli_crt.pem \
    --client-key /etc/puppetlabs/puppet/ssl/admin-cli_key.pem
```

To stop repeating the three flags, set `VX_CADNO_CTL_CA_CERT`,
`VX_CADNO_CTL_CLIENT_CERT` and `VX_CADNO_CTL_CLIENT_KEY` to those paths with
`-e` when you create the container.

With [`compose.yml`](#compose), put the same `generate` arguments after `docker
compose run --rm openvox-ca`, between `docker compose stop` and `docker compose
up -d`, and use `docker compose exec openvox-ca` in place of `docker exec
vx-cadno`. `up -d` rather than `start`, because it recreates the container if
the tag has been pulled again since, so that the version that ran `generate` is
the one that serves.

Whoever holds that key has full administrator access. Here it stays on the
volume, beside the CA key. To keep it elsewhere, write it to a
bind mount. See [running alongside a live
server](operator-cli.md#running-alongside-a-live-server) for the recipe, the file
ownership it needs, and the storage backends that do not need vx-cadno stopped.
To withdraw one, see [administrator
credentials](operator-cli.md#administrator-credentials).

### Configuring the container

The serving certificate comes from the configuration baked into the image at
`/etc/vx-cadno/config.yaml`
([its source](https://github.com/voxpupuli/vx-cadno/blob/main/packaging/container/config.yaml)),
which sets [`serving_cert`](configuration.md#vx-cadnos-own-serving-certificate)
and nothing else. To serve another name, or to configure anything else (mTLS,
a storage backend, autosigning), mount your own file over it, or set
`VX_CADNO_CONFIG` to where you mounted it. The [health check](#health-check)
reads the same file. Yours replaces the baked one entirely, so keep a
`serving_cert` block in it unless you supply the certificate yourself:

```yaml
serving_cert:
  certname: ca.example.com
  names: [ca.example.com, puppet]
  ttl: 2160h
  renew_before: 720h
  usages: [serverAuth]   # as the baked file; leaving it out adds clientAuth
  store:
    files:
      cert: /etc/puppetlabs/puppet/ssl/serving_crt.pem
      key: /etc/puppetlabs/puppet/ssl/serving_key.pem
```

Give it a certname nothing else enrols under, as the baked file does: issuing
under the certname of an existing certificate displaces it from its inventory
slot.

**`--tls-cert` and `--tls-key` do not combine with the baked configuration.**
`serving_cert` and `tls_cert`/`tls_key` are two answers to which certificate
the listener presents, and the server refuses to start with both. To supply
your own certificate, put `tls_cert` and `tls_key` in the file you mount, or
run the server with no configuration file at all and pass the flags, restating
`--cadir` with them:

```console
$ docker run -d --name vx-cadno -p 8140:8140 \
    -v vx-cadno-ssl:/etc/puppetlabs/puppet/ssl \
    -e VX_CADNO_CONFIG=/dev/null \
    ghcr.io/voxpupuli/vx-cadno:latest \
    --cadir=/etc/puppetlabs/puppet/ssl/ca \
    --tls-cert=/etc/puppetlabs/puppet/ssl/tls.crt \
    --tls-key=/etc/puppetlabs/puppet/ssl/tls.key
```

Before running that, the volume must hold `tls.crt` and `tls.key`, readable by
uid 65532, which must also own the volume's top directory so that vx-cadno can
write its state. The image has no shell, so copy them in with another one, here
from the current directory:

```console
$ docker run --rm -v vx-cadno-ssl:/ssl -v "$PWD":/src:ro alpine sh -c \
    'umask 077 && cp /src/tls.crt /src/tls.key /ssl/ && chmod 0600 /ssl/tls.key &&
     chown 65532:65532 /ssl /ssl/tls.crt /ssl/tls.key'
```

**Behind a TLS-terminating proxy**, the same applies to `--no-tls-required`:
the baked configuration always serves TLS, so the flag has no effect while it is
in place, and the server says so at startup. Run with
`-e VX_CADNO_CONFIG=/dev/null`, `--cadir=/etc/puppetlabs/puppet/ssl/ca` and
`--no-tls-required`, or mount a configuration without `serving_cert` that sets
`no_tls_required: true`. Only do this behind a trusted proxy, or in a test
environment. Without TLS the server installs no authorisation at all, so
anything that can reach port 8140 can use the administrative endpoints, signing,
revocation and cleaning included (see [the HTTP API reference](api.md)). Only
handlers with a check of their own still refuse: `POST /certificate_renewal`,
which needs a client certificate, and `POST /generate/{subject}`, unless
`insecure_allow_plain_http_generate` is set. Publish the port to the proxy
alone, on a private network or bound to loopback with
`-p 127.0.0.1:8140:8140`, never with the `-p 8140:8140` the examples above use.
See [configuring the
server](configuration.md) for the full reference, and the [HTTP API
reference](api.md) for the endpoints agents use.

### Memory limits

If you set a memory limit — `--memory`, podman's `-m`, or a compose `mem_limit`
— the launcher reads it from the container's **cgroup v2** ceiling and divides
it across the three processes it runs (a supervisor, an isolated signer and the
frontend), rather than letting each apply the whole of it. On a cgroup v1 host
nothing is derived; set `GOMEMLIMIT` on the container instead. `GOMEMLIMIT` set
on the container likewise names the budget for the whole tree, not for one
process. See [memory budget](configuration.md#memory-budget).

### Runtime user

Both variants run as uid and gid **65532**: the distroless base image's own
`nonroot` user, and a `puppet` user created with that uid in the Alpine image.
Each declares its user numerically, so under
Kubernetes a pod that sets `runAsNonRoot` needs no `runAsUser`.

A named volume like the one above is created with the right ownership
automatically. A bind mount is not, so `chown` the host directory to
`65532:65532` before starting the container, or vx-cadno cannot write its state. Under rootless Podman
the container's uid maps to a subordinate uid on the host, so a plain `chown`
leaves the directory unwritable — use `podman unshare chown 65532:65532 <dir>`,
or mount with the `:U` suffix. Under Kubernetes, `fsGroup` on the pod covers
PersistentVolumeClaims and `emptyDir`, but the kubelet does not apply it to a
`hostPath`, which needs the same treatment as a bind mount.

**Data written by a container that ran as another uid** does not follow by
itself. The private keys are written `0600`, readable by their owner alone, and
vx-cadno never changes the owner or mode of an existing file in place; only a
file it rewrites is replaced by one it owns. Re-own a Docker
or Podman volume or bind mount to `65532:65532` before starting the container,
and do it for every volume vx-cadno reads, not only its `--cadir`: a
`crl_chain.file` kept on another volume and left unreadable fails every chain
refresh. Under Kubernetes the Helm chart runs the pod as `65532:65532` through
`podSecurityContext`. Where the kubelet applies `fsGroup` to the volume, as it
does to most PersistentVolumeClaims and to `emptyDir`, it re-groups data another
uid wrote and adds group read and write, so the pod can take it over; a
`hostPath`, or a driver without `fsGroup` support, needs re-owning like a bind
mount. See [choosing an image](helm-chart.md#choosing-an-image).

### The distroless variant

With no shell in the image, anything that runs one inside the container does
not work, and needs another route:

- **Running `vx-cadno-ctl`.** Exec the binary directly, which needs no shell:
  `docker exec <container> vx-cadno-ctl …`, or `kubectl exec <pod> --
  vx-cadno-ctl …`. `sh -c '…'` fails. Most commands need an administrator's
  certificate: see [create your first
  administrator](#create-your-first-administrator).
- **Reloading on `SIGHUP`.** There is no `kill` to exec. Send the signal from
  outside instead: `docker kill --signal=HUP <container>`, or `podman kill
  --signal=HUP`.
  - Under Kubernetes, `kubectl rollout restart` works for every variant.
  - To signal without a restart, run `kill` from an ephemeral container that
    joins vx-cadno's process namespace: `kubectl debug -it <pod>
    --profile=restricted --image=docker.io/library/busybox:1.37@sha256:<digest>
    --target=vx-cadno -- kill -HUP 1`, where `vx-cadno` is the chart's container
    name.
  - That container must run as vx-cadno's uid, which a pod-level `runAsUser`
    gives it, and `--profile=restricted` lets a namespace that enforces the
    `restricted` Pod Security standard admit it.
  - It can read vx-cadno's private keys through its `/proc/1/root`, so pin the
    image by digest, and trust it as much as you trust the vx-cadno image
    itself.
- **Healthchecks.** A Docker or Compose healthcheck that runs `curl` or `wget`
  cannot run here. The image's own [health check](#health-check), `vx-cadno
  healthcheck`, needs neither, and Kubernetes `httpGet` probes are unaffected,
  because the kubelet sends each request from outside the container.
- **A policy-based autosign executable** written as a script needs its
  interpreter, which the image does not have. Use a statically linked
  executable, or another variant.

### Health check

Every image declares a `HEALTHCHECK` that runs `vx-cadno healthcheck`, so
`docker ps` reports the container's health without any configuration. Podman
does not: it reads no `HEALTHCHECK` from an OCI-format image, and the images
are published in that format, so `podman ps` shows health only once you pass
the same check yourself:

```console
$ podman run -d --name vx-cadno \
    --health-cmd '["/usr/local/bin/vx-cadno", "healthcheck"]' \
    --health-interval 30s --health-timeout 5s \
    --health-start-period 120s --health-retries 3 \
    … ghcr.io/voxpupuli/vx-cadno:latest
```

The check requests `/healthz/ready` every 30 seconds and marks the container
unhealthy after three failures in a row. The first two minutes are a grace
period, because the first start generates the CA key; the first check that
passes ends it. With [`crl_chain.urls`](configuration.md#fetching-upstream-crls)
set on a store holding no upstream CRL at all (or one whose stored chain cannot
be read), readiness also waits for a fetch round to store one, so an upstream
that cannot be reached shows here as an unhealthy container. The check's output,
in `docker inspect`, then ends `answered HTTP 503 (reason
"waiting_for_upstream_crl_chain")`.

The check is its own process. It sees the container's environment and the
server's config file, but not the arguments the server was started with:

- **Port.** It reads `port` from the config file that `VX_CADNO_CONFIG`
  names, or else `/etc/vx-cadno/config.yaml`, and from `VX_CADNO_PORT`, as
  the server does, and defaults to 8140. A file passed to the server with
  `--config` is invisible to it. To move the port, set `VX_CADNO_PORT` on the
  container rather than passing `--port`, so the server and the check agree. A
  server listening on every address is checked over loopback; one bound with
  `host` to a specific address is checked there.
- **Scheme.** It tries HTTPS first and falls back to plain HTTP only when the
  server answers in plain HTTP, so TLS enabled anywhere the check cannot see,
  such as `--tls-cert` on the command line under `VX_CADNO_CONFIG=/dev/null`,
  needs nothing repeated.
- **Certificate.** It does not verify the certificate vx-cadno serves. It
  sends no credentials, and reads only the status code and, on a failure, the
  `not_ready` reason, which it prints quoted and which cannot change its
  result. It also has no way to know which name or CA a deployment's
  certificate should verify against: vx-cadno serving its CA certificate as
  its TLS certificate, which no verifying client accepts, is still reported
  healthy.

It exits 0 when the endpoint answers 200, and 1 otherwise with a one-line
reason, which `docker inspect --format '{{json .State.Health}}' vx-cadno`
shows. To change what it checks, override it with the exec form, which works in
an image without a shell:

```yaml
    healthcheck:
      test: ["CMD", "/usr/local/bin/vx-cadno", "healthcheck", "--port", "8141"]
```

| Flag | Default | Meaning |
| --- | --- | --- |
| `--probe` | `ready` | `live`, `ready` or `startup`: which `/healthz/` endpoint to request |
| `--port` | from configuration | Port to check |
| `--host` | from configuration | Address to check |
| `--config` | `VX_CADNO_CONFIG`, else `/etc/vx-cadno/config.yaml` | The server's config file |
| `--timeout` | `3s` | Give up and report unhealthy after this long |

Kubernetes ignores an image's `HEALTHCHECK`. The [Helm chart](helm-chart.md)
uses the kubelet's own HTTP probes on the same three endpoints instead, which
cost the pod nothing between checks.

### Compose

The [`compose.yml`](https://github.com/voxpupuli/vx-cadno/blob/main/compose.yml) at the repository root is the equivalent
Docker or Podman Compose deployment: `docker compose up -d` (or `podman-compose
up -d`). It restates the image's [health check](#health-check) as its own, so
the service reports its health under Podman as well as Docker. The
`test/compose*.yml` files, by contrast,
are for testing and are not deployment examples: some build throwaway images
from the working tree, others only run the database or OpenBao images that an
integration suite needs.

> **Autosigning is off by default.** Only enable it in dev/test environments,
> with `autosign_config: "true"` in a configuration you mount or
> `VX_CADNO_AUTOSIGN_CONFIG=true` under the service's `environment:`: it lets
> any CSR submitter obtain a signed certificate without operator review.

## Publishing

How these images are built and published is documented in [publishing container
images](development/publishing-images.md).
