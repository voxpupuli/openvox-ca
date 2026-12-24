# Deploying with Helm

For operators deploying vx-cadno on Kubernetes; the project overview is the
[README](../README.md).

The `vx-cadno` Helm chart deploys vx-cadno on Kubernetes. It is maintained in
this repository under [`charts/vx-cadno`](https://github.com/voxpupuli/vx-cadno/tree/main/charts/vx-cadno) and released
in lockstep with vx-cadno: the chart's `version` and `appVersion` are always
the release version, so chart `0.9.0` deploys vx-cadno `0.9.0` and defaults
to that release's image.

This is the narrative guide. The exhaustive values table is the
[chart's own README](https://github.com/voxpupuli/vx-cadno/blob/main/charts/vx-cadno/README.md); the settings you place in
`config` are documented in [configuring the server](configuration.md).

## Installing

The chart is distributed as an **OCI artefact only** — there is no HTTP chart
repository and no `helm repo add` step. The commands below omit `--version`, so
Helm resolves the newest final release; add `--version X.Y.Z` to pin one (the
chart version is the vx-cadno version).

The chart needs Kubernetes 1.34 or newer (`kubeVersion` in `Chart.yaml`), and
Helm refuses to install it on an older cluster. `my-values.yaml` must also say
how vx-cadno gets its TLS certificate, or the install is refused: see
[TLS](#tls-the-charts-most-important-setting). To check the chart's signature
first, see [verifying the chart](#verifying-the-chart).

Inspect it before installing:

```console
$ helm show values oci://ghcr.io/voxpupuli/vx-cadno-charts/vx-cadno
$ helm template vx-cadno oci://ghcr.io/voxpupuli/vx-cadno-charts/vx-cadno \
    --values my-values.yaml
```

Then install it:

```console
$ helm install vx-cadno \
    oci://ghcr.io/voxpupuli/vx-cadno-charts/vx-cadno \
    --namespace puppet --create-namespace \
    --values my-values.yaml
```

Helm never chooses a pre-release by itself. A chart whose version has a hyphen,
such as `1.0.0-beta2`, is installed, shown or rendered only when `--version`
names it. So while every published chart is a pre-release, as before 1.0.0,
each command above fails with `could not locate a version matching provided
version string` until you add one. `--devel` is not a substitute: it takes the
highest version published, pre-releases included, which is usually the rolling
development chart described below rather than the release you meant.

The chart lives in a GHCR package of its own, separate from the container
images:

| Artefact | Reference |
| --- | --- |
| Container images | `ghcr.io/voxpupuli/vx-cadno` |
| Helm chart | `ghcr.io/voxpupuli/vx-cadno-charts/vx-cadno` |

Alongside the releases, a push to `main` republishes a **rolling development
chart** while the chart version there ends in `-dev` (e.g. `0.9.0-dev`). A push
to `main` while it holds any other version, such as between preparing a release
and the next `-dev` bump, publishes no chart; that version is published from its
release tag. The development tag is mutable — each publish overwrites it — and
its `appVersion` resolves to the rolling `edge` image, so the two stay
consistent. Use it to try unreleased changes; never pin production to it.

## Verifying the chart

The chart is signed and carries SLSA v1.0 build provenance, like the images.
Pin the identity to the release shape rather than accepting anything this
repository signed:

```console
$ cosign verify ghcr.io/voxpupuli/vx-cadno-charts/vx-cadno:X.Y.Z \
    --certificate-oidc-issuer https://token.actions.githubusercontent.com \
    --certificate-identity-regexp '^https://github\.com/voxpupuli/vx-cadno/\.github/workflows/helm-chart\.yml@refs/tags/v'
```

Charts up to 1.0.0-beta1 were published and signed under the old name, so
verify those as `ghcr.io/voxpupuli/openvox-ca-charts/openvox-ca:X.Y.Z`, with
`voxpupuli/openvox-ca` in place of `voxpupuli/vx-cadno` in the identity. See
[upgrading](upgrading.md#repository-and-signing-identities).

The rolling development chart is signed too, but from `main` rather than from a
tag, so its certificate identity ends `@refs/heads/main` and the pattern above
will not match it. Substitute that suffix if you are deliberately verifying a
development chart.

There is no `.prov` file, so `helm verify` has nothing to check; use
`cosign verify` as above. The chart carries no SBOM either: it declares no
dependencies, so there would be nothing to catalogue. The
software it installs is the container image, which carries its own — see
[verifying an image](container-images.md#verifying-an-image).

## How the chart is configured

vx-cadno has a large configuration surface, and the chart deliberately does
**not** mirror it key by key. Instead:

- **`config`** is written verbatim to `config.yaml` under `configMount`,
  `/etc/vx-cadno` by default. That is the binaries' default path, but
  `configMount` can move it, so the chart names the file anyway: with
  `--config` to vx-cadno itself, and with `VX_CADNO_CONFIG` to a subcommand run in
  the container with `kubectl exec`.
  - The variable is set only while vx-cadno reads that file, so not under `args`
    or with a `--config` in `extraArgs`. To replace it, set it in `env` or
    `extraEnv`: a value from `envFrom` loses to the chart's.
  - Every key in [configuring the server](configuration.md) is valid there,
    including the nested `kubernetes_export` and `openbao` blocks — except a
    backend credential, which the install refuses (see below).
- **Convenience blocks** — `tls`, `ca`, `caKeyPassphrase`, `puppetServers`,
  `autosign`, `metrics`, `kubernetesExport`, `persistence` — do the Kubernetes
  half of a feature (mount the Secret, open the port, create the RBAC) *and*
  set the config keys pointing at whatever they mounted. `managedCerts` is the
  one exception: it creates RBAC and sets nothing, because the certificates it
  grants access to are declared under `config.managed_certs` and
  `config.serving_cert` rather than in values.
- **`config` always wins**, with three exceptions. The two are deep-merged with
  your `config` on top — except `port`, `cadir` and `metrics_listen`, which also
  shape a Kubernetes object (the container port and Service, the volume mount,
  the exporter's port and any ServiceMonitor).
  - An override of one of those that would move the server and leave the object
    behind is refused at install, with the value to set named instead: a `port`
    other than `listen.port`, a `cadir` outside `persistence.mountPath` (a
    directory under it is fine), or a `metrics_listen` without
    `metrics.enabled` or on a port other than `metrics.port`.
  - These refusals, and the TLS and `serving_cert` ones below, apply only where
    the chart can see the whole configuration: `existingConfigMap`, `args`,
    `envFrom` and a `--config` in `extraArgs` each put settings where it cannot
    read them, and it then skips the check rather than refuse an install it
    cannot judge.

  This is why `verbosity` is written into the config file rather than passed as
  `--verbosity`: a flag would outrank the file unconditionally, leaving
  `config.verbosity` silently ineffective. The only argument the chart passes is
  `--config`.

So this:

```yaml
tls:
  existingSecret: vx-cadno-tls
```

mounts that Secret read-only and produces `tls_cert: /run/secrets/vx-cadno-tls/tls.crt`
and the matching `tls_key`. If you would rather point them somewhere else, set
`config.tls_cert` and `config.tls_key` and they take precedence.

Run `helm template` to see exactly what the merge produced — the rendered
`config.yaml` is right there in the ConfigMap.

Settings that must come from a Secret at runtime, such as a database DSN, can
go through the environment instead:

```yaml
extraEnv:
  - name: POSTGRES_PASSWORD
    valueFrom:
      secretKeyRef:
        name: vx-cadno-db
        key: password
  - name: VX_CADNO_SQL_DSN
    value: postgres://vx-cadno:$(POSTGRES_PASSWORD)@db-rw:5432/vx-cadno?sslmode=verify-full&sslrootcert=/run/secrets/vx-cadno-db-ca/ca.crt
extraVolumes:
  - name: db-ca
    secret:
      secretName: vx-cadno-db-ca
      items:
        - key: ca.crt
          path: ca.crt
extraVolumeMounts:
  - name: db-ca
    mountPath: /run/secrets/vx-cadno-db-ca
    readOnly: true
```

Environment variables take precedence over the config file, which is what makes
this work. A DSN alone does not select the backend: set
`config.storage_backend` too (`postgres` for this example), or vx-cadno refuses
to start.

`sslmode=verify-full` checks that the database's certificate was issued by the
CA in `sslrootcert` and names the host in the DSN, so mount that CA alongside.
`sslmode=require` would encrypt the connection without verifying the server; see
[the PostgreSQL backend](storage-backends.md#postgresql-backend).

Mount only `ca.crt`, with an `items:` selector as above. CloudNativePG's
`<cluster>-ca` Secret also holds `ca.key`, the private key of the CA that
issues the database's certificates. Mounting the whole Secret would put that
key in every vx-cadno pod.

With CloudNativePG, a DSN pointing at the cluster's `<cluster>-rw` service
already names a host its server certificate covers, so moving from `require` to
`verify-full` needs only `sslrootcert` pointed at `ca.crt` from the operator's
`<cluster>-ca` Secret.

The CA is read once, when vx-cadno opens the database, and `SIGHUP` does not
reopen it (see [reloading configuration](configuration.md#reloading-configuration)).
CloudNativePG's cluster CA is short-lived and rotated automatically. After a
rotation, connections a pod already holds keep working but new ones fail, so
its pool slowly stops refilling. Restart the pods whenever the CA changes; the
Reloader annotation described under [TLS](#tls-the-charts-most-important-setting)
restarts them automatically when the mounted Secret changes.

The simplest route for a DSN is to keep all of it in the Secret and set
`VX_CADNO_SQL_DSN` itself with `valueFrom.secretKeyRef`. If you splice a
password in as above, Kubernetes substitutes `$(POSTGRES_PASSWORD)` verbatim,
so for a URL DSN like this one the Secret must hold the password
percent-encoded: every character other than a letter, a digit or `-._~`. A
character URL parsing refuses outright stops the server at startup, with an
error that says the DSN is malformed without repeating it.
go-sql-driver's `user:password@tcp(…)` form takes the password raw, so leave
it unencoded there.

If the Secret already holds the whole DSN, mount it as a file and point
`sql_dsn_file` at it instead. That keeps the password out of the environment as
well; see [keeping the database password private](storage-backends.md#keeping-the-database-password-private).
If the DSN names an `sslrootcert`, keep the `db-ca` volume from the first
example too. Set `config.storage_backend` here as well.

```yaml
config:
  sql_dsn_file: /run/secrets/vx-cadno-db/dsn
extraVolumes:
  - name: db-dsn
    secret:
      secretName: vx-cadno-db
      defaultMode: 0600
      items:
        - key: uri
          path: dsn
extraVolumeMounts:
  - name: db-dsn
    mountPath: /run/secrets/vx-cadno-db
    readOnly: true
```

Backend credentials must come from a Secret, through the environment or, for a
DSN, a mounted file, as in the examples above. `config` is rendered into a
ConfigMap, which anyone allowed to read ConfigMaps in the namespace can read, and which
Secret RBAC and Secret encryption at rest do not cover. So the install is
refused, naming each key and the variable that replaces it, when `config`
carries any of these:

| In `config` | Set instead, from a Secret |
| --- | --- |
| `etcd_password` | `VX_CADNO_ETCD_PASSWORD` |
| `redis_password` | `VX_CADNO_REDIS_PASSWORD` |
| `redis_sentinel_password` | `VX_CADNO_REDIS_SENTINEL_PASSWORD` |
| `sql_dsn`, when it carries a password | `VX_CADNO_SQL_DSN` or `sql_dsn_file`, as above |

A `sql_dsn` carries a password when its user part has one
(`postgres://user:password@…`, `user:password@tcp(…)/…`) or when it has a
`password=` parameter, spaces around the `=` included. The chart errs towards
refusal: it refuses any colon followed by text before the DSN's last `@`,
after setting a `postgres://`, `postgresql://` or `unix://` scheme aside
unless `storage_backend` is `mysql` or `mariadb`. That also catches a password
containing `/`, `?` or `#`, which a URL DSN cannot carry unescaped. It also
refuses a working DSN with an `@` after its host, in a database name or a
query value, when a port or other colon comes before it; move that one to
`extraEnv` as well.

One without a password can stay in `config`. Under a `sqlite` backend, a
`file:` DSN faces only the `password=` check, since a SQLite path may hold an
`@`. The chart reads `storage_backend` from `config`, which
`VX_CADNO_STORAGE_BACKEND` can override, so any other DSN is still judged as a
network one.

With `existingConfigMap` set the chart renders no ConfigMap, so nothing is
refused, and what goes into yours is your own decision.

The check reads only the merged `config`. It does not see a password written
literally into an `extraEnv` `value:` rather than fed from
`valueFrom.secretKeyRef`, nor anything inside an `existingConfigMap`, so a
render that passes proves only that `config` holds no credential.

## Choosing an image

The chart defaults to the **distroless** image. With `image.tag` empty it
resolves to `<appVersion>`, the unsuffixed tag, e.g.
`ghcr.io/voxpupuli/vx-cadno:0.9.0`. That image has no shell, which the chart
does not need: its probes are `httpGet`, made by the kubelet from outside the
container. What it does change is anything run inside the container. `kubectl
exec <pod> -- kill -HUP 1` has no `kill` to run, and an
[autosign plugin](#autosigning) written as a script has no interpreter to run
it; see [the distroless variant](container-images.md#the-distroless-variant) for
other ways to signal it, and use the `-alpine` image (which has `sh` but not
`bash`) or a statically linked plugin.

An explicit tag is used verbatim — the chart never appends a suffix to it — so
the Alpine variant, which has a shell and busybox, is:

```yaml
image:
  tag: "0.9.0-alpine"
```

`podSecurityContext` runs the pod as `65532:65532`, the user both images run as.
Data another uid wrote stays readable where the kubelet applies `fsGroup` to the
volume, as it does to most PersistentVolumeClaims and to `emptyDir`: it
re-groups the files to 65532 and adds group read and write (see [server-side key
generation and the
uid](storage-backends.md#server-side-key-generation-and-the-uid)). Where it does
not — a `hostPath`, or a volume driver without `fsGroup` support — re-own the
data on every volume vx-cadno reads to `65532:65532` before the pod starts,
because its private keys are readable by their owner alone and vx-cadno
never changes the owner of an existing file.

To pin by digest (which is what you want if you are reconciling with Flux or
Argo CD and letting an image automation update it):

```yaml
image:
  digest: sha256:78f5a09763…
```

The digest wins over the tag, and the reference becomes
`repository@sha256:…`.

## TLS: the chart's most important setting

Puppet agents speak HTTPS, and vx-cadno authenticates administrative
operations by **client certificate**. Serving plain HTTP on a non-loopback
address would let an on-path host inject forged certificates, so the server
does not offer it as a fallback: it **refuses to start**.

The chart therefore refuses to render an install that would hit that, rather
than handing you a pod that crash-loops. `helm install` with no TLS
configuration fails immediately, naming the ways out. The usual one is to point
`tls.existingSecret` at a `kubernetes.io/tls` Secret — cert-manager produces one
readily. The certificate in it must be a
[serving certificate](configuration.md#serving-certificate) signed by the CA
certificate vx-cadno serves to agents; agents do not trust one from an unrelated
issuer. On a fresh install that CA does not exist yet, so either supply it with
`ca.existingSecret` and have the same CA issue the serving certificate, or use
`config.serving_cert` (below) and let vx-cadno issue its own:

```yaml
tls:
  existingSecret: vx-cadno-server-tls
```

The alternatives, in the same message:

| Setting | When |
| --- | --- |
| `config.tls_cert` / `config.tls_key` | A certificate you mount yourself, via `extraVolumes` |
| `config.serving_cert` | vx-cadno issues and renews its own, into a Secret or a file pair. The way out of the bootstrap deadlock when the CA key is held at a provider, and the only route that also renews it unattended. Mutually exclusive with every route that sets `tls_cert`/`tls_key` — the two rows around this one, `tls.existingSecret`, and `--tls-cert`/`--tls-key` in `extraArgs` — and the chart refuses the combination at install time. A file store must live under `persistence.mountPath` and outside `config.cadir` (both refused at install), in a directory that already exists (discovered at startup, and fatal) — see [Managed certificates](#managed-certificates). The install-time refusals need a configuration the chart can see whole — see [How the chart is configured](#how-the-chart-is-configured) |
| `env` / `extraEnv` — `VX_CADNO_TLS_CERT` and `VX_CADNO_TLS_KEY` | The paths come from a Secret at runtime. Environment variables outrank the config file, and the chart counts them |
| `config.no_tls_required: true` | Only behind a trusted proxy that terminates TLS, and only with every certificate route above, `tls.existingSecret`, and any `--tls-cert`/`--tls-key` in `extraArgs`, removed: while a certificate is still configured the listener keeps serving HTTPS and vx-cadno only warns at startup, and half a `tls_cert`/`tls_key` pair is refused. Without them the pod serves plain HTTP, and without TLS the server installs no client authentication at all: the admin API, signing and revocation included, answers anything that reaches the pod's port. The proxy and a [network policy](#network-policy) are the only gate |
| `listen.host: 127.0.0.1` or `localhost` | A sidecar-only deployment. Any address in `127.0.0.0/8`, or `localhost`, and no IPv6 spelling: the server tests `net.ParseIP(host).IsLoopback()`, which rejects the bracketed `[::1]`, and it builds its listen address as `host + ":" + port`, which turns a bare `::1` into the unparseable `::1:8140` |

With no certificate configured the chart switches the health probes to HTTP,
since the kubelet has to speak whatever the server speaks. Set `httpGet.scheme`
on a probe explicitly to override that.

`POST /generate` refuses under `no_tls_required`, as it does wherever the
server has no TLS of its own, unless `config.insecure_allow_plain_http_generate`
is also set — see [server-side key generation without
TLS](configuration.md#server-side-key-generation-without-tls).

**The check only runs when the chart can see the whole configuration.**
`existingConfigMap`, `args`, `envFrom` and a `--config` in `extraArgs` each put
settings somewhere the chart does not read — someone else's ConfigMap, a replaced
argv, a Secret, a config file it never rendered — so it stops asserting rather
than refusing an install it cannot judge. In those modes
the probes assume HTTPS, and it is on you to set `httpGet.scheme` if the server
is actually serving cleartext.

**A renewed `tls.existingSecret` certificate needs a signal or a restart — nothing sends one.** (A `config.serving_cert` certificate needs neither: the reconcile loop installs it on the listener itself. See [vx-cadno's own serving certificate](configuration.md#vx-cadnos-own-serving-certificate).)

vx-cadno re-reads the keypair on `SIGHUP` and serves it to new handshakes
without dropping connections in flight (see
[reloading configuration](configuration.md#reloading-configuration)), and the
chart mounts `tls.existingSecret` as an ordinary Secret volume with no
`subPath`, so the kubelet refreshes the files in place when cert-manager rotates
them. What nothing does is signal the pod, so the running process keeps serving
the old certificate until something acts. The probes talk to that same listener,
so readiness stays green right up to expiry, at which point every agent fails at
once.

Three ways to act, cheapest first:

- Signal it: PID 1 is the supervisor, which forwards `SIGHUP` to the frontend.
  No restart, no dropped connections. The default distroless image has no
  `kill`, so send it from an ephemeral container: `kubectl debug -it <pod>
  --profile=restricted --image=docker.io/library/busybox:1.37@sha256:<digest>
  --target=vx-cadno -- kill -HUP 1`. That container can read vx-cadno's
  private keys, so pin its image by digest; see [the distroless
  variant](container-images.md#the-distroless-variant). On the `-alpine` image,
  `kubectl exec <pod> -- kill -HUP 1` does the same.
- `kubectl rollout restart deployment/<name>`, where `<name>` is
  `<release>-vx-cadno`, or just the release name when that already contains
  `vx-cadno` (so `deployment/vx-cadno` for the install above). A release that
  kept `nameOverride: openvox-ca` when it moved from the old chart follows the
  same rule with that name.
- Let a controller restart it:
  [`charts/vx-cadno/ci/postgres-ha-values.yaml`](https://github.com/voxpupuli/vx-cadno/blob/main/charts/vx-cadno/ci/postgres-ha-values.yaml) sets
  `reloader.stakater.com/auto: "true"` under `podAnnotations`, which has
  [Reloader](https://github.com/stakater/Reloader) watch every Secret and
  ConfigMap the pod mounts. Reloader restarts the pod; neither it nor
  the chart sends `SIGHUP`.

Two further consequences follow from vx-cadno terminating its own TLS:

- **Ingress must pass TLS through**, not terminate it (see below).
- **The pod's `fsGroup` must match its `runAsGroup`.** Mounted Secrets are
  written mode `0600` owned by `root:fsGroup`; the kubelet grants group access
  when `fsGroup` is set, which is how the container user reads them. The chart's
  default `podSecurityContext` already does this — if you replace it wholesale,
  keep `fsGroup` aligned with `runAsUser`/`runAsGroup`.

Replacing `podSecurityContext` so that the platform assigns the uid has a further
consequence, for server-side key generation rather than TLS: unless group access
to the volume is restored at every mount, a later uid cannot write keys into
`<cadir>/private/`. See [server-side key generation and the
uid](storage-backends.md#server-side-key-generation-and-the-uid).

## Storage and replicas

The default is the **filesystem** backend on a PersistentVolumeClaim. That is
the simplest correct deployment, and the one restriction is that it does not
scale out: the CA's private key and inventory live on that volume.

```yaml
persistence:
  enabled: true
  storageClass: fast-ssd
  size: 2Gi
```

The PVC carries `helm.sh/resource-policy: keep`, so `helm uninstall` does not
take the CA's private key with it. Set `persistence.retain: false` if you
genuinely want it removed with the release.

The volume is mounted at `persistence.mountPath`, `/var/lib/vx-cadno` by
default, and the chart points `cadir` at that mount point. vx-cadno's files are
at the root of the volume wherever it is mounted, so the mount point itself is
not stored anywhere. A path in `config` that names somewhere on the volume is a
different matter: a `cadir` subdirectory, a serving pair under
`serving_cert.store.files`, a SQLite `sql_dsn`. Each of those spells out the
mount point. A release whose `config` names paths under another mount point
pins `persistence.mountPath` to it, for example:

```yaml
persistence:
  enabled: true
  mountPath: /var/lib/puppet-ca
```

The same holds for the configuration mount. `configMount`, `/etc/vx-cadno` by
default, is where the chart mounts `config.yaml` and every `extraConfigFiles`
entry, and the paths it derives follow it. A path written into `config` by hand
does not. A release whose `config` names a file under another configuration
mount, such as `puppet_server_file` or `autosign_config` pointing at an
`extraConfigFiles` entry, pins `configMount` to it the same way.

Files you mount yourself, such as an upstream CRL bundle or a client CA, are
best kept outside vx-cadno's own directories, for example under `/run`. A path
there names nothing the chart owns, so a change to the chart's defaults never
moves it.

The filesystem and sqlite backends support exactly one running instance, so the
chart refuses `replicaCount` above 1 with either of them, and an autoscaler
whose `maxReplicas` is above 1.

It judges the backend the server will run with —
`config.storage_backend`, then `VX_CADNO_STORAGE_BACKEND` in `env` or
`extraEnv`, then `--storage-backend` in `extraArgs` — and when it cannot see
that (an `existingConfigMap`, `args`, `envFrom`, a `--config` in `extraArgs`,
the variable fed in from a Secret or ConfigMap or through a `$(NAME)` reference,
or the flag with its value as a separate argument) it installs and warns in the
notes instead. A backend a `command` wrapper exports is invisible to it as well,
but reads as the unset default and is refused as filesystem; set
`config.storage_backend` to match.

To run more than one replica, move the state into a shared backend — see
[storage backends](storage-backends.md) — and turn persistence off: the
state is then no longer in `cadir`. A release that sets the backend's settings
but not `storage_backend` is refused at startup rather than run on that empty
`cadir`.

**`cadir` still holds private keys from
[server-side key generation](storage-backends.md#server-side-key-generation-and-the-uid),
on every backend.** `POST /generate`, and the offline `vx-cadno generate`
without `--key-out`, write them to `<cadir>/private/`. With persistence off that
is an `emptyDir`, and the keys are lost with the pod.

Before you scale out: a revocation reaches the other
replicas within `crl_sync_interval_sec` (60s by
default) rather than instantly, since each answers revocation checks from its own
copy of the CRL — see
[revocation across replicas](configuration.md#revocation-across-replicas).
With `config.enable_ocsp` set, a certificate signed on one replica is likewise
reported `unknown` by the others until they reload the inventory into the index
their OCSP responder
answers from, within `ocsp_index_sync_interval_sec` (5m by default) — see
[OCSP status across replicas](configuration.md#ocsp-status-across-replicas).

```yaml
replicaCount: 2

persistence:
  enabled: false
emptyDir:
  medium: Memory

strategy:
  type: RollingUpdate
  rollingUpdate:
    maxUnavailable: 0
    maxSurge: 1

config:
  storage_backend: postgres
```

The `strategy` block above is redundant, and shown only to be explicit: an
unset `strategy` already follows `persistence.enabled`, so turning persistence
off selects RollingUpdate on its own. Recreate applies while the cadir is a
ReadWriteOnce PVC that a surging replacement pod could not mount; once the
state is external there is nothing left to serialise on. `podDisruptionBudget` and
`autoscaling` become meaningful at that point too.

### Sizing

The default memory limit is 128Mi, and it is a hard cap. The server's footprint
grows with the size of the fleet: it keeps a serial index and a cache of
pre-signed OCSP responses, one entry per known certificate for each hash
algorithm OCSP clients ask with (at most four, and usually one), pruned only on
revocation or expired-certificate cleanup. Crossing the limit is an OOMKill, and
with the Recreate strategy that persistence-enabled installs default to, that is
vx-cadno downtime. Raise `resources.limits.memory` before a growing inventory
reaches it: `sum by (pod) (process_resident_memory_bytes)` shows how close the
pod runs (see [one series per process](metrics.md#one-series-per-process)).

You do not normally need to set `GOMEMLIMIT`. The server runs as three
processes — a launcher supervising an isolated signer and the frontend, see
[CA key security](ca-key-security.md#process-isolation) — and the launcher reads
the pod's **cgroup v2** memory ceiling and divides it between them, so the Go
runtimes collect harder instead of hitting the cgroup wall with no configuration
at all. On a cgroup v1 node nothing is derived and each process runs with no
Go memory limit; set `GOMEMLIMIT` explicitly there.

It does not claim the whole ceiling. `GOMEMLIMIT` bounds Go runtime memory only,
while the binary's resident text, kernel memory charged to the cgroup and a
memory-backed cadir all count against the same limit from outside it, so the
launcher claims `config.memory_budget_percent` of the ceiling (default 90%) and leaves
the rest as headroom. **With `persistence.enabled: false` and the default
`emptyDir.medium: Memory` the cadir tmpfs shares that headroom**, and tmpfs pages
can be reclaimed only by swapping them out; on a small limit with a busy cadir, lower
`config.memory_budget_percent` or set `GOMEMLIMIT` explicitly.

If you do set it, **`GOMEMLIMIT` names the budget for the whole process tree**,
not for one process. An explicit value takes precedence over the cgroup ceiling
and is taken at face value — no headroom is withheld, because naming a number is
choosing your own — so set it at or just under `resources.limits.memory`, never
above it and never to a per-process share:

```yaml
resources:
  limits:
    memory: 256Mi
env:
  GOMEMLIMIT: 240MiB
```

The launcher and signer take fixed shares (`config.memory_reserve_launcher`,
`config.memory_reserve_signer`) and the frontend takes the remainder. The
signer's share is the one you can outgrow: its startup peak is
fleet-proportional at roughly 420 bytes per certificate, or about 1,000 with
`config.status_fingerprint_algorithms` listing `SHA1` and `SHA512`, and
**raising `resources.limits.memory` does not reach it**. The share also carries
the Go runtime's own footprint, so the usable headroom in the 24MiB default is
nearer 16MiB: past roughly 40,000 certificates, or 16,000 with both those
digests, raise `config.memory_reserve_signer` as well.
`go_memstats_heap_inuse_bytes{role="signer"}` against
`go_gc_gomemlimit_bytes{role="signer"}` shows how close it runs (see
[one series per process](metrics.md#one-series-per-process)):

```yaml
resources:
  limits:
    memory: 256Mi
config:
  memory_reserve_signer: 128Mi
```

The raised limit is not optional. The ceiling has to leave the frontend at least
**24Mi** after both reservations, and a derived ceiling is scaled to 90% first,
so a 128Mi signer reserve needs roughly 178Mi before anything divides at all —
at the shipped 128Mi limit this setting alone would switch the whole mechanism
off.

A budget too small to leave the frontend a workable share is left undivided
rather than split into shares that would cause continuous GC. That case is
logged as a warning; a host that states no ceiling at all is logged at debug
level, since there is nothing to act on. `--single-process`
divides nothing either, because there is no tree to divide. A `GOMEMLIMIT` the Go
runtime cannot parse is not one of these cases: the runtime rejects it during
startup, before any of this runs, and the process dies with `fatal error:
malformed GOMEMLIMIT`.

Where `resources.limits.memory` is the ceiling, **63Mi** is the smallest whole
MiB that divides under the default reservations (the exact floor is 65244729
bytes), because a derived ceiling is scaled to 90% first. An explicit
`GOMEMLIMIT` is taken at face value, so its floor is lower; see
[memory budget](configuration.md#memory-budget). A ceiling too small to divide
is left undivided, and what that leaves depends on where it came from. Derived
from `resources.limits.memory`, no process gets a limit at all, so the cliff is
back. Taken from an explicit `GOMEMLIMIT`, it stays in force and all three
processes apply the whole of it, each — a limit that looks as though it is
working and is counted three times over.

At the shipped 128Mi default the tree budget is 115.2Mi and the frontend's share
is **83.2Mi**, the launcher's 8Mi and the signer's 24Mi; the startup log line
reports all four. If that is tighter than your fleet needs, raise
`resources.limits.memory` — every byte above the two fixed reservations goes to
the frontend.

These three keys go under `config`; see
[memory budget](configuration.md#memory-budget) for their grammar and defaults.

### Shutdown and drain

The 30-second default `terminationGracePeriodSeconds` nests the server's
25-second drain plus the supervisor's 3-second headroom. If you raise
`shutdown_timeout_sec`, raise the grace period to at least that plus three —
see [graceful shutdown](configuration.md#graceful-shutdown).

<a id="exposing-the-ca"></a>

## Exposing vx-cadno

### Service

```yaml
service:
  type: ClusterIP
  port: 443
```

For dual stack, set the Service policy. The default listen address, `0.0.0.0`,
also accepts IPv6 where the host supports IPv4-mapped addresses, as Linux
normally does; `[::]` below says the same explicitly:

```yaml
service:
  ipFamilyPolicy: RequireDualStack

listen:
  host: "[::]"

metrics:
  host: "[::]"
```

`ipFamilies` pins the families and their order (the first is primary), so
`[IPv6, IPv4]` gives an IPv6-primary Service. Leave both unset to inherit the
cluster default.

### Ingress

**The controller must pass TLS through.** A controller that terminates TLS
strips the client certificate, and every administrative endpoint stops
authenticating.

```yaml
ingress:
  enabled: true
  className: haproxy
  annotations:
    ingress.kubernetes.io/ssl-passthrough: "true"
  hosts:
    - host: ca.example.com
      paths:
        - path: /
          pathType: Prefix
```

The annotation is controller-specific: HAProxy uses
`ingress.kubernetes.io/ssl-passthrough`, ingress-nginx uses
`nginx.ingress.kubernetes.io/ssl-passthrough` (and needs the controller started
with `--enable-ssl-passthrough`). `ingress.tls` is *not* how you
serve TLS here — the serving certificate vx-cadno presents does that, from
the `tls` Secret, from `config.tls_cert`/`config.tls_key`, or from
`config.serving_cert` where vx-cadno issues its own. Only set it if
your controller needs a certificate for SNI routing.

Through a passthrough controller vx-cadno sees every connection come from the
controller's address, so `csr_rate_limit` and `ocsp_rate_limit` become one
budget shared by every client, and `rate_limit_ipv6_prefix_length` has no
effect; see [Rate limit](configuration.md#rate-limit) to size them.

If you deliberately terminate TLS at the edge, set `config.no_tls_required:
true` and remove every TLS source: `tls.existingSecret`,
`config.tls_cert`/`config.tls_key`, `config.serving_cert`, the
`VX_CADNO_TLS_CERT`/`VX_CADNO_TLS_KEY` variables and any
`--tls-cert`/`--tls-key` in `extraArgs`. While a certificate
is still configured the listener keeps serving HTTPS and vx-cadno only warns, so
every plain-HTTP request from the proxy fails; half a `tls_cert`/`tls_key` pair
is refused. Understand what it costs: the pod serves plain HTTP with no client
authentication, so the admin API answers anything that reaches the pod's port.
Restrict that with a [network policy](#network-policy).

### Gateway API

Use a **TLSRoute** — the Gateway API equivalent of ssl-passthrough. It forwards
the TLS connection without terminating it, so client certificates arrive
intact:

```yaml
gateway:
  tlsRoute:
    enabled: true
    parentRefs:
      - name: external
        namespace: gateway-system
        sectionName: tls-passthrough
    hostnames:
      - ca.example.com
```

The Gateway listener it attaches to needs `tls.mode: Passthrough`. TLSRoute is
in the Gateway API **experimental** channel (`v1alpha2`), so the CRD must be
installed from that channel; `gateway.tlsRoute.apiVersion` is available if your
implementation serves it elsewhere.

An **HTTPRoute** (`gateway.httpRoute`) is also available, but it makes the
Gateway terminate TLS. Reserve it for the anonymous endpoints, where no client
certificate is involved: CRL distribution, OCSP, health, certificate fetch
(`GET /certificate/{subject}`), CSR submission
(`PUT /certificate_request/{subject}`), `GET /expirations` and, with
`allow_public_status` set, `GET /certificate_status/` (see
[authorisation tiers](api.md#authorization-tiers)). OCSP is
served only with `config.enable_ocsp` set; see
[serving OCSP](configuration.md#serving-ocsp). Through an HTTPRoute every
verifier arrives from the Gateway's address and shares one `ocsp_rate_limit`
budget on each vx-cadno replica it reaches, 300 a minute by default, so size
it for the whole fleet behind the Gateway, or
set it to `0` and limit at the Gateway; see
[rate limit](configuration.md#rate-limit):

```yaml
gateway:
  httpRoute:
    enabled: true
    parentRefs:
      - name: internal
        namespace: gateway-system
    hostnames:
      - crl.example.com
    rules:
      - matches:
          - path:
              type: PathPrefix
              value: /puppet-ca/v1/certificate_revocation_list
        backendRefs:
          - name: vx-cadno
            port: 443
```

Both may be enabled at once if you want passthrough for agents and a plain-HTTP
CRL endpoint for verifiers.

## Admin access

Compilers that need to sign, revoke, or list certificates must be named:

```yaml
puppetServers:
  - openvoxserver.example.com
  - compile-1.example.com
```

The chart renders these into the config ConfigMap and sets
`puppet_server_file`. Without them no CN has admin access, and the chart says
so on install.

By default a client certificate carrying the `pp_cli_auth` extension is also
accepted as an admin credential. Set `config.no_pp_cli_auth: true` to require
the CN allow list alone.

## Autosigning

Off by default, which is the right default: autosigning lets any CSR submitter
obtain a signed certificate without operator review.

A glob allowlist is rendered into the config ConfigMap for you:

```yaml
autosign:
  patterns:
    - "*.agent.example.com"
    - "compile-*.internal"
```

`autosign.mode` takes the raw `autosign_config` setting instead:

- `"false"` or empty: off, the default.
- `"true"`: sign everything; development only, and the chart warns.
- The path to a non-executable file holding a glob allowlist, mounted via
  `extraVolumes`.
- The path to an executable policy plugin, mounted the same way.

The default image has no shell, so
a plugin written as a script needs the `-alpine` image (see [choosing an
image](#choosing-an-image)); a statically linked plugin runs in either.

vx-cadno refuses to run a plugin that anyone but root or its own user could
replace (see [the autosign executable's path](configuration.md#the-autosign-executables-path)).
A ConfigMap or Secret volume of its own passes, provided the plugin file is not
group- or world-writable: the kubelet owns the volume as root and mounts it
read-only, and vx-cadno recognises the volume's root by the kubelet's own
`..data` symlink (on Linux 5.8 or later).

Give the file a `defaultMode` (or
per-item `mode`) of `0555`, not `0775` or `0777`. Every directory above the
mount point is checked too, so mount the volume somewhere root owns and
nobody else can write. Under `persistence.mountPath`, which the default
`fsGroup` makes group-writable, or under an `emptyDir`, it is refused, and an
`emptyDir` shared read-write with another container gets no trust of its own.

A ConfigMap update reaches vx-cadno without a restart, unless the plugin is
mounted with `subPath`, which the kubelet never updates. On a node kernel older
than 5.8, a `subPath` mount into a root-owned directory (not under
`configMount`, itself a ConfigMap volume root) is what keeps the check on: see
[the autosign executable's path](configuration.md#the-autosign-executables-path).

A plugin does not hold up the readiness probe, the agents' authenticated
requests or the metrics scrape while it runs, but each CSR it is deciding waits
for it, and each vx-cadno process runs at most 8 at once, so a slow plugin
delays enrolment for every node that submits behind it. vx-cadno kills a
plugin after 30 seconds, along with anything it started that has not left its
process group.
Keep it fast, and read standard input to the end first; see
[autosigning](configuration.md#autosigning) and
[concurrent autosign runs](configuration.md#concurrent-autosign-runs).

## Monitoring

The Prometheus exporter is off by default. Enabling it opens a second,
plain-HTTP listener and adds the port to the pod and the Service:

```yaml
metrics:
  enabled: true
  serviceMonitor:
    enabled: true
    labels:
      release: kube-prometheus-stack
```

The `ServiceMonitor` is opt-in on top of that, because it needs the Prometheus
Operator CRDs; the chart refuses the combination of a ServiceMonitor with the
exporter disabled rather than creating a monitor for a port that does not
exist. Its `labels` usually need whatever label your Prometheus selects
monitors on.

**Leaf-certificate metrics carry node hostnames as label values.** Restrict who
can scrape them:

```yaml
networkPolicy:
  enabled: true
  metricsNamespaces:
    - monitoring
```

A [Jsonnet alerting mixin](https://github.com/voxpupuli/vx-cadno/tree/main/mixin) ships with the project, with alerts for
certificate and CRL expiry, export failures, availability, revocation data and
more. Its selector is a fixed `job="vx-cadno"`, and the
chart leaves `metrics.serviceMonitor.jobLabel` empty so the Prometheus Operator
derives `job` from the Service name.

Those two only line up when the Service is named `vx-cadno`. **Set the
mixin's `vxCadnoSelector` to match your deployment** rather than reaching for
`jobLabel` to force the job name: `job` has to stay distinct per release,
because two releases of this chart may run side by side while a fleet migrates
from one release to the other, and an alert that cannot say which one is failing
is worth little. Pointing `jobLabel` at `app.kubernetes.io/name` in particular
would give every release of the chart the same job, since that label carries the
chart name rather than the release name.

## Network policy

Disabled by default. When enabled, the API port admits the whole cluster —
Puppet agents live in any namespace — and the metrics port only the namespaces
you list:

```yaml
networkPolicy:
  enabled: true
  apiAccess: any          # or "namespace", or "none" to define it yourself
  metricsNamespaces:
    - monitoring
  egress:
    enabled: true
    rules:
      - to:
          - podSelector:
              matchLabels:
                cnpg.io/cluster: vx-cadno-cnpg
        ports:
          - port: 5432
            protocol: TCP
```

**No `apiAccess` mode admits agents outside the cluster.** `any` matches every
pod in every namespace, and a connection from a VM or another cluster does not
come from a pod, so the policy drops it: the agents time out, and vx-cadno logs
nothing because nothing reaches it. Admit them with an `ipBlock`:

```yaml
networkPolicy:
  enabled: true
  extraIngress:
    - from:
        - ipBlock:
            cidr: 192.0.2.0/24   # the agents' network
      ports:
        - port: https
          protocol: TCP
```

The block has to cover the address the pod sees, and that depends on how the
connection arrives. Through a LoadBalancer or NodePort Service with
`service.externalTrafficPolicy: Local` it is the agent's own. With the default,
`Cluster`, it is usually the address of whichever node forwarded it, so the block
has to cover the nodes — and then it admits every client the Service forwards,
and narrows nothing. Filter the source at the Service instead, with
`service.loadBalancerSourceRanges`, or use `Local`. Through a TLS-passthrough Ingress or Gateway it comes
from the controller's pods, which `apiAccess: any` admits already and
`namespace` admits only when the controller runs in this namespace. The same
holds for a Prometheus outside the cluster, with `port: metrics`.

Turning egress on means you must enumerate everything **the pod** talks to. DNS
to the cluster's resolvers is always allowed; everything else is yours to list.
Four things about that are easy to get wrong:

- **DNS goes only to the resolvers in `egress.dns.to`.** By default that is
  the pods labelled `k8s-app: kube-dns` in `kube-system`, which is what CoreDNS
  carries on most distributions.
  - A DNS rule with no destination admits any traffic to any host on port 53,
    and queries straight to a resolver outside the cluster. The default closes
    both.
  - The default does not stop data leaving as queries the cluster's resolver
    recurses on: that needs a policy on the resolver itself, such as a CoreDNS
    forward allowlist.

  If your resolver is elsewhere — a node-local cache, a provider's resolver, the node's
  own for `dnsPolicy: Default`, or DNS pods labelled differently — list it
  instead:

  ```yaml
  networkPolicy:
    egress:
      enabled: true
      dns:
        to:
          - ipBlock:
              cidr: 169.254.20.10/32   # NodeLocal DNSCache
  ```

  The chart refuses `dnsPolicy: Default` while `dns.to` names only the
  kube-dns pods, since every lookup would then be dropped.

  The rule allows port 53, and network plugins generally match it after the
  DNS Service's address has been translated to a pod's: that is why a pod
  selector can name CoreDNS at all, and why a resolver listening on another
  port needs an `egress.rules` entry for that port too. A resolver on the host
  network, such as a node-local cache or DNS served by the node itself, is not
  a pod, so no pod selector matches it and it needs an `ipBlock`. An empty
  list allows DNS to any destination.

- **The policy governs the whole pod, not the server container.** A
  `NetworkPolicy` selects pods, so every `initContainers` and `extraContainers`
  entry you add is bound by the same rules. A sidecar that fetches something
  over the network needs its own destination listed, or it fails with a
  timeout and no file, which several of these features read as "nothing to
  say" rather than as an error. vx-cadno's own fetches for
  [`crl_chain.urls`](#fetching-with-crl_chainurls) come from the server
  container itself, and need their hosts listed the same way.
- **OpenBao's Kubernetes auth needs no egress to the Kubernetes API.** The pod
  presents its own projected ServiceAccount token, which it reads from a mounted
  file, and OpenBao performs the `TokenReview` itself — so the API server is
  OpenBao's peer here, not vx-cadno's. Egress to the API is needed for
  [Kubernetes export](#kubernetes-export), for
  [managed certificates](#managed-certificates) kept in a Secret, and for
  [vx-cadno's own serving certificate](configuration.md#vx-cadnos-own-serving-certificate)
  kept in one, all of which really do call it. Listing it unconditionally opens
  a hole the deployment does not use.
- **A certificate in a Secret needs that egress; one in local files does not.**
  The distinction is the same one the
  [token-mount table](#kubernetes-export) below draws. Getting it
  wrong for a managed certificate fails quietly: the reconcile pass cannot
  write, logs it per entry, and retries — so readiness stays green and the
  certificate never appears. Getting it wrong for the serving
  certificate does not fail quietly at all: vx-cadno cannot read the Secret
  holding the certificate its listener presents, so it refuses to start.

So the list is: your storage backend, OpenBao if the key lives there, each
http(s) host in `config.crl_chain.urls` (or the proxy instead, when
`http_config.proxy_url` or the proxy environment is in effect), anything your
sidecars fetch, and the Kubernetes API if you export, or keep a managed
certificate or vx-cadno's own serving certificate in a Secret.

## Kubernetes export

Publishing the CA certificate and CRL into Secrets and ConfigMaps for other
workloads (see [Kubernetes export](kubernetes-export.md)) needs three things,
all of which the chart handles from one block: the config, the RBAC, and a
mounted ServiceAccount token.

```yaml
kubernetesExport:
  enabled: true
  targets:
    - kind: Secret
      metadata:
        name: vx-cadno-trust
      cert: true
      crl: true
    - kind: ConfigMap
      metadata:
        name: vx-cadno-crl
        namespace: monitoring
      crl: true
      crl_key: ca_crl.pem
  rbac:
    namespaces:
      - monitoring
```

`rbac.namespaces` lists the *extra* namespaces to bind the Role into; the
release namespace is always included. Every namespace you export into needs a
binding.

The grant is `create` and `patch` on Secrets and ConfigMaps. `patch` is narrowed
to the target names when the chart can read them, but `create` cannot be
narrowed by name at all, because the object has no name when the API server
authorises the request. `create` on Secrets is a wider permission than it
looks: it lets the holder create a `kubernetes.io/service-account-token` Secret
for any ServiceAccount in the namespace, and the token controller fills that
Secret with a token for the account. With the default `rbac.scope: Role` that
reach is limited to the release namespace and the ones you list.

`rbac.scope: ClusterRole` grants the same rules cluster-wide, so the vx-cadno
ServiceAccount could mint a token for any ServiceAccount in the cluster,
`kube-system` included. The chart therefore refuses to create that ClusterRole
unless you accept it explicitly:

```yaml
kubernetesExport:
  rbac:
    scope: ClusterRole
    allowClusterWideSecretCreate: true
```

Prefer `Role`. Nothing needs `ClusterRole`: a target either names its namespace
or defaults to the release namespace, which the Role always covers, so listing
the named ones under `rbac.namespaces` covers every export the server can make.

The refusal applies only when the chart creates the export RBAC. With
`rbac.create: false` it creates none, so neither the scope nor the opt-in has
any effect, and the Role or ClusterRole you bind yourself is yours to scope.

The refusal is a precondition rather than a NOTES warning because
`helm template`, Argo CD and Flux never show NOTES; an install that allows the
grant still prints one.

The chart mounts the ServiceAccount token automatically when the pod needs the
Kubernetes API, and leaves it unmounted otherwise. These are the
inputs it counts as enabled — some because it can see the setting, the rest
because it cannot see far enough to rule it out:

| Input | Why it mounts |
| --- | --- |
| `kubernetesExport.enabled`, or `config.kubernetes_export.targets` | Export is configured, so the exporter needs the API |
| `config.managed_certs` with a `store.secret` | A managed certificate is kept in a Secret, so vx-cadno reads and writes it. A file store needs nothing and mounts nothing |
| `config.serving_cert` with a `store.secret` | vx-cadno's own serving certificate is kept in a Secret, read and written the same way |
| `config.openbao.auth_method: kubernetes` | The key provider authenticates with the pod's own token |
| `VX_CADNO_OPENBAO_AUTH_METHOD: kubernetes` in `env` or `extraEnv` | Environment variables outrank the config file, so the chart reads those two values too. An empty value is ignored, as the server ignores it |
| `--openbao-auth-method=kubernetes` in `extraArgs` | Arguments outrank both, and `extraArgs` is appended to the argv the chart builds, so it is readable |
| An `extraEnv` entry for that variable fed by `valueFrom` | The chart cannot read which method the Secret names, so it assumes the one needing a token |
| A bare `--openbao-auth-method` in `extraArgs`, with the value in the next element | The chart does not reassemble the separated form, so it assumes the same |
| `existingConfigMap`, `args` or `envFrom` | Each can configure either feature somewhere the chart does not read at all |
| A `--config` in `extraArgs` | The chart renders its own `--config` and appends `extraArgs` after it, so a second one wins and the server reads a file the chart never saw |

`automountServiceAccountToken` forces the decision either way.

## Managed certificates

`config.managed_certs` makes vx-cadno issue and renew certificates for OpenVox
components — see [managed certificates](configuration.md#managed-certificates)
for the entries themselves, which are server configuration rather than chart
values.

The chart's part in it is derived from those entries rather than repeated in
values. A Secret store also makes the chart mount the ServiceAccount token (see
[Kubernetes export](#kubernetes-export)) and print notes after the install. The
RBAC is one Role and RoleBinding per namespace some
entry's Secret lives in, granting `get` and `patch` narrowed by `resourceNames`
plus an unnarrowable `create`. That is a separate Role from the export's,
because the export needs neither `get` nor those namespaces.

**`config.serving_cert` feeds the same Role.** vx-cadno's own serving
certificate is a second source of Secret targets — see [vx-cadno's own serving
certificate](configuration.md#vx-cadnos-own-serving-certificate) — and it needs
the same grant for the same reason, so its Secret joins the list rather than
getting a Role of its own. Two entries whose Secrets share a namespace share one
Role. The difference is what a refusal costs: a component certificate vx-cadno
cannot write is retried on the next pass, while the serving certificate is what
the listener presents, so vx-cadno needs it to start.

**Those namespaces must already exist.** They come out of `config.managed_certs`
and `config.serving_cert` rather than from a values key, so the chart has no
list to create them from and does not try; an install naming a namespace that
does not exist fails on the Role. Create them first, or point the entries at
namespaces the release already owns.

A `files` store needs something from the chart too, though not RBAC: the pod
runs with `readOnlyRootFilesystem: true`, so the directory a file store writes
to must be a writable volume you mount yourself through `extraVolumes` and
`extraVolumeMounts`. In Kubernetes a Secret store is almost always the better
fit — it needs no volume, and something else in the cluster can consume it.

**That paragraph is about `config.managed_certs` only.** A `config.serving_cert`
file store is checked at install time and has to satisfy three rules — and the
chart can enforce only the first two, and those only where it can see the whole
configuration (see [How the chart is configured](#how-the-chart-is-configured)).

1. **Under `persistence.mountPath`**, which is the volume it can see. Refused at
   install.
2. **Outside `config.cadir`**, which vx-cadno reserves against every file
   store. Refused at install. The chart sets `cadir` to the mount by default, so
   the first two collide until `config.cadir` is narrowed.
3. **In a directory that already exists**, because vx-cadno will not create
   one. The chart cannot check this — it does not know whether an
   `initContainer` of yours creates the directory — so it is discovered at
   startup, and there it is fatal rather than retried.

The layout that satisfies all three with no `initContainer` is
`config.cadir: /var/lib/vx-cadno/ca` with the pair at the mount root,
`/var/lib/vx-cadno/tls.crt`, since only the mount point is guaranteed to exist
on a fresh volume. A subdirectory works too if something creates it first.

**On an existing release this is a migration, not a settings change.** Narrowing
`config.cadir` points vx-cadno at a directory that does not hold the CA tree,
and nothing notices: finding no CA there, it bootstraps a new one, and every
agent that trusts the old CA stops trusting it.

With `ca.existingSecret` it
keeps its key but starts from an empty inventory and an empty CRL, so every
certificate revoked under the old `cadir`, administrator credentials included,
authenticates again. Either stop vx-cadno and move the tree into the new
`cadir` on the volume before changing the setting, or leave `cadir` alone and
put the pair in another directory under `persistence.mountPath` that something
creates — rule 3 still applies to it. The same caveat, with the non-Kubernetes
wording, is under [vx-cadno's own serving
certificate](configuration.md#vx-cadnos-own-serving-certificate).

```yaml
managedCerts:
  rbac:
    create: true
```

Nothing is rendered when no entry uses a Secret store — a file store talks to
nothing — or when the chart cannot read the configuration. Under
`existingConfigMap`, `args`, or a `--config` in `extraArgs` the chart knows
neither that a managed certificate exists nor what its Secret is called, and
unlike the export there is no chart value that would tell it, so it creates
nothing rather than granting `get` and `patch` on every Secret in scope. The
post-install notes say so, and say what to create by hand.

> **The Secret holding OpenVox Server's key is a vx-cadno admin credential**,
> because its certname is listed in `puppetServers` and a component certificate
> carries `clientAuth`. Give that Secret's namespace and RBAC the care you would
> give the CA key. The chart refuses to bind this Role to the namespace's
> default ServiceAccount for the same reason — it carries `get`, so every pod in
> the namespace could read those keys.
>
> **`create` reaches further than the Secrets it is for.** It cannot be narrowed
> by `resourceNames`, so it permits creating *any* Secret in those namespaces —
> including one of type `kubernetes.io/service-account-token` annotated for a
> ServiceAccount there, which the token controller then fills in. The Role is
> therefore bounded by its namespaces rather than by the names in its `get` and
> `patch` rules: put managed certificates in namespaces vx-cadno is already
> trusted in, or pre-create every Secret, set `managedCerts.rbac.create: false`
> and bind a Role with `get` and `patch` alone.

## Running under an external root

vx-cadno can sign with an intermediate CA certificate under a parent root,
using the offline `vx-cadno csr` and `vx-cadno import-ca-cert` subcommands.
No chart value enables it.

**Follow [running under an external root CA](openbao-transit.md#running-under-an-external-root-ca).**
That is the canonical procedure — the flags, the ordering, the re-issuance case —
and despite living in the OpenBao guide it applies to every `ca_key_provider`,
including the default. It already covers Kubernetes: a one-shot Job carrying the
same ServiceAccount, image and mounts as the Deployment, and the three details
that are easy to get wrong there. Use it rather than improvising from this page.

What that guide cannot know is what this chart names things, and the rest of this
section is only that:

- **Substitute the chart's names into its Job.** Its example names the
  ConfigMap, the ServiceAccount and the PVC `vx-cadno` and puts `cadir` at
  `/etc/puppetlabs/puppet/ssl/ca`.
  - The chart renders those three as `vx-cadno.fullname` —
    `<release>-vx-cadno`, or just `vx-cadno` when the release name already
    contains it, and the same with `openvox-ca` in place of `vx-cadno` for a
    release that kept `nameOverride: openvox-ca` when it moved from the old
    chart.
  - It takes `cadir` from `persistence.mountPath`, `/var/lib/vx-cadno` by
    default.

  The cadir one matters most: the Job reads the chart's own `config.yaml`, so a mount at the
  example's path leaves the command looking somewhere else and quietly reproducing
  the wrong CA rather than failing.
- **The server refuses to start between the two steps**, which under a Deployment
  is a crash-loop, so do not begin a rollout inside that window — see
  [the server will not start between steps 1 and 3](openbao-transit.md#the-server-will-not-start-between-steps-1-and-3).
  Scaling to zero is the obvious answer and is wrong under OpenBao Kubernetes auth,
  where the pod's own token is the credential; that guide's Job route exists for
  exactly this.
- **A restart is required, not a signal.** `SIGHUP` covers the TLS keypair and the
  admin allow list; the CA certificate is read at startup, so a signalled process
  carries on issuing under the certificate you just replaced.
- **Re-issuing later needs vx-cadno stopped, on any backend.** The `--force`
  re-issuance is a read-modify-write across the certificate and the CRL, and it
  takes the bootstrap and CRL locks. On `filesystem` and `sqlite` — the chart's
  default — a second process against the store is not supported at all, so the
  import is refused outright while vx-cadno is running, naming the process that
  holds the store. Scale the release to zero, or run the import before the
  rollout. See [running a second process against a live
  store](storage-backends.md#running-a-second-process-against-a-live-store).
- **With `ca.existingSecret` the CA certificate is mounted read-only**, so the
  import cannot write it back. That is the `--out` route in the procedure, which
  cannot be combined with `--force`, and which ends in `vx-cadno-ctl
  reissue-crl` — an admin API call needing a client certificate signed by the CA
  certificate whose CN is in `puppetServers`, or which carries `pp_cli_auth`
  (unless `config.no_pp_cli_auth` is set). The chart neither mounts nor creates
  one, so plan that credential before you start: [create your first
  administrator](container-images.md#create-your-first-administrator) shows
  how to mint one, and [running alongside a live
  server](operator-cli.md#running-alongside-a-live-server) what differs on
  Kubernetes.

Everything else about the resulting deployment — storage, TLS, export — is
unchanged; only the certificate's issuer differs.

## Trust and revocation across CAs

Running under an external root brings two more features into scope, and the
chart models neither with a value of its own. Both are `config`, plus a mount
for the forms that read a file, and they are documented together because a
deployment under a shared root usually wants both:

| Feature | Direction | What it is for |
| --- | --- | --- |
| `crl_chain.urls` or `crl_chain.file` | **outbound** — published to agents | Serving the ancestors' CRLs alongside the CA certificate's own, so agents on Puppet's default `certificate_revocation = chain` can complete the walk |
| `client_ca` | **inbound** — consulted by the authorisation middleware, never served | Authenticating clients that a *different* CA issued, typically a sibling intermediate under the same root |

Both are about CRLs and they point in opposite directions, which is what makes
them easy to confuse. The canonical
descriptions are [publishing an upstream CRL
chain](configuration.md#publishing-an-upstream-crl-chain) and [trusting client
certificates from another CA](configuration.md#trusting-client-certificates-from-another-ca);
read those for the semantics. This section is only what changes in Kubernetes.

The two directions, for a vx-cadno CA certificate and a Server CA under one root:

```mermaid
%%{init: {'theme': 'base', 'themeVariables': {
  'primaryColor': '#2f6dab',
  'primaryTextColor': '#1e1e1e',
  'primaryBorderColor': '#7c8ba1',
  'lineColor': '#7c8ba1',
  'edgeLabelBackground': '#eef2f8',
  'tertiaryColor': 'transparent',
  'tertiaryTextColor': '#7c8ba1',
  'tertiaryBorderColor': '#7c8ba1',
  'clusterBkg': 'transparent',
  'clusterBorder': '#7c8ba1',
  'titleColor': '#7c8ba1',
  'noteBkgColor': '#eef2f8',
  'noteTextColor': '#1e1e1e',
  'fontFamily': 'system-ui, sans-serif'
}, 'themeCSS': '.node .nodeLabel{color:#ffffff!important;fill:#ffffff!important;}'}}%%
flowchart LR
  root["Root CA"] -->|issues| server["Server CA"]
  root -->|"issues its CA certificate"| vx["vx-cadno"]
  root -->|"its CRL, through crl_chain"| vx
  vx -->|"outbound: root's CRL and its own"| agents["Agents"]
  server -->|"inbound: its CRL, through client_ca"| vx
  server -->|issues| clients["OpenVox Server and operators"]
  clients -->|"authenticate"| vx
  classDef sysA fill:#2f6dab,color:#ffffff,stroke:#7c8ba1
  classDef sysB fill:#1d7848,color:#ffffff,stroke:#7c8ba1
  classDef sysC fill:#7457b8,color:#ffffff,stroke:#7c8ba1
  class vx sysA
  class agents,clients sysB
  class root,server sysC
```

Two chart facts apply to both:

- **`/etc/vx-cadno` is not yours to write into.** It is `configMount`, where
  the chart projects its rendered ConfigMap read-only. The standalone examples
  in [configuration.md](configuration.md) put these files in `/etc/vx-cadno`,
  the conventional config directory outside Kubernetes; under the chart you
  must give them a path of their own. `/run/secrets/...` is the idiom the chart
  already uses for `tls`, `ca` and the OpenBao credentials.
- **`extraConfigFiles` is the wrong escape hatch for either file**
  (`crl_chain.file` or a `client_ca` entry's `crl_file`). It writes into that
  same ConfigMap, so the content would live in your values and refresh only on
  `helm upgrade` — and both files exist precisely to carry revocation data that
  must stay current between upgrades.

`crl_chain.urls` and `crl_chain.file` can alternatively be fed in as
`VX_CADNO_CRL_CHAIN_URLS` (comma-separated) and `VX_CADNO_CRL_CHAIN_FILE`
through `env` or `extraEnv`, as can `client_revocation_policy` and
`client_crl_refresh_interval_sec`. The `client_ca` list itself has no
environment encoding at all — it is a list of structures, file-only like
`kubernetes_export` — so it has to come through `config`.

### Publishing an upstream CRL chain

Before either route, one decision that is not a chart decision at all: a CRL is
only published if a certificate in vx-cadno's **stored bundle** signed it, so
publishing an ancestor's CRL means adding that ancestor to the bundle — and the
bundle is what `GET /certificate/ca` serves every agent. Choose that with
[the bundle note in the operator CLI
guide](operator-cli.md#offline-subcommands-on-the-server-binary) in front of
you; it is the authoritative statement and it covers the case that catches
people, which is that ending the bundle at a root admits every sibling sub-CA
beneath it. Nothing about it changes under Helm.

#### Fetching with `crl_chain.urls`

vx-cadno can fetch each ancestor's CRL itself, which needs no sidecar, no extra
image and no ordering at startup. List the URLs in `config`, and the trust
bundle for an upstream on a private CA under `http_config`:

```yaml
config:
  crl_chain:
    urls:
      - https://openbao-active.openbao.svc:8200/v1/pki-root/issuer/root/crl/pem
      - https://openbao-active.openbao.svc:8200/v1/pki-sub/issuer/sub/crl/pem
    http_config:
      tls_config:
        ca_file: /run/secrets/openbao-ca/ca.crt

extraVolumes:
  - name: openbao-ca
    configMap:
      name: openbao-ca
extraVolumeMounts:
  - name: openbao-ca
    mountPath: /run/secrets/openbao-ca
    readOnly: true
```

Replacing a sidecar that fed `crl_chain.file`? Revisit `refresh_interval_sec`
as well. It used to set how often vx-cadno re-read the file, while the sidecar
fetched on its own schedule; it now sets how often vx-cadno fetches. See
[choosing the interval](configuration.md#fetching-upstream-crls).

**With `networkPolicy.egress` enabled, list the upstream in `egress.rules`.**
The chart cannot derive a NetworkPolicy peer from a URL, so it does not try.
A blocked fetch is reported, not silent: the entry fails, readiness is held on
a store with no upstream CRL, and `VxCadnoUpstreamCRLNeverFetched` or
`VxCadnoUpstreamCRLFetchFailing` names the URL. A held pod retries on a
backoff that grows to `refresh_interval_sec`, and a changed `NetworkPolicy`
does not roll the pods, so after adding the rule either wait for the next
round or `kubectl rollout restart` the deployment.

```yaml
networkPolicy:
  egress:
    enabled: true
    rules:
      - to:
          - namespaceSelector:
              matchLabels:
                kubernetes.io/metadata.name: openbao
        ports:
          - port: 8200
            protocol: TCP
```

On a fresh store the pod becomes ready only once a fetch round has stored an
upstream CRL, and is ready at once on a store that already holds one (see
[the readiness rules](configuration.md#fetching-upstream-crls) for a stored
chain that cannot be read or decoded); the
startup probe never waits for it, so a pod that cannot reach its upstream keeps
running and retrying rather than restarting. `http_config` takes the proxy from
`HTTP_PROXY` / `HTTPS_PROXY` by default — unlike Prometheus's block of the same
shape — so on a cluster that injects proxy variables, set
`proxy_from_environment: false` to keep the fetches direct. The rest is in
[fetching upstream CRLs](configuration.md#fetching-upstream-crls).

#### From a file

Where the CRLs reach the cluster some other way — a Secret that another
controller keeps current, say — mount the bundle from its own volume and point
`config.crl_chain.file` at it:

```yaml
extraVolumes:
  - name: upstream-crls
    secret:
      secretName: vx-cadno-upstream-crls
extraVolumeMounts:
  - name: upstream-crls
    mountPath: /run/secrets/upstream-crls
    readOnly: true

config:
  crl_chain:
    file: /run/secrets/upstream-crls/upstream-crls.pem
```

Nothing in vx-cadno writes that Secret. Refresh it with whatever already
fetches your root's CRL — a CronJob, a config-management run, cert-manager — and
the `crl-chain-refresh` job picks the change up within
`crl_chain.refresh_interval_sec` (an hour by default).

> **Never mount it with `subPath`.** A `subPath`-mounted ConfigMap or Secret
> never receives updates: the file reads successfully forever and never changes,
> so the whole feature becomes a silent no-op while every metric reports health.
> `vx_cadno_crl_chain_last_read_timestamp_seconds` advances exactly as it does on
> a healthy file, because the read genuinely does succeed — it is the *content*
> that is frozen, and no metric distinguishes that from a file that is not
> changing yet. What eventually catches it is the consequence:
> `VxCadnoUpstreamCRLExpiringSoon` firing where `crl_chain.file` *is*
> configured is the `subPath` signature. By then the ancestors' CRLs are already
> close to expiry: the warning comes when a tenth of a CRL's life is left, unless
> you raise the mixin's `upstreamCRLExpiryWarningSeconds` floor.
>
> This is the single most likely way to get this feature wrong from a values
> file, because `subPath` is the reflex for mounting one file without hiding the
> rest of a directory — and here the volume has a directory to itself, so there
> is nothing to hide and no reason to reach for it.
>
> **`subPath` is the sharpest instance of a wider rule: whatever delivers this
> file must refresh on the *CRL's* schedule, not on yours.** A ConfigMap of CRLs
> committed to Git and applied with the release has the same silent ending
> without `subPath` anywhere in sight — it is perfectly current the day you
> apply it and goes stale on the upstream's publication interval thereafter,
> reading successfully the whole time. Choosing a mount shape here means taking
> ownership of a refresh mechanism; the shapes below differ mainly in who owns
> it.

You need not set `defaultMode`. With `fsGroup` in play the kubelet chowns a
projected volume to `root:fsGroup` and **ORs** a read mask into whatever mode is
there, so the container reads the file whether you set a restrictive mode or
leave the default alone — the same mechanism [the TLS section](#tls-the-charts-most-important-setting)
describes, and the one the chart's own `0600` key-material Secrets rely on.

Where that does bite is if you replace `podSecurityContext` wholesale and drop
`fsGroup`: the projection is then root-owned with no group access and vx-cadno
cannot read it, which is the **present but unreadable** row of [what each
failure to read the file
does](configuration.md#what-each-failure-to-read-the-file-does) — the refresh
fails, and revocation is blocked with it. Keep `fsGroup` aligned with
`runAsUser`/`runAsGroup`, as that section already says.

#### Order the writer before the server

**Whatever populates the file must be ordered before the server starts**, not
merely started alongside it — see [order the writer before the
server](configuration.md#order-the-writer-before-the-server) for why the timer
does not rescue the window. A Secret that some other controller populates is
already subject to this: if it is not there at startup, vx-cadno publishes the
CA certificate's own CRL alone and does not look again for an hour, and every agent on the default
`certificate_revocation = chain` rejects the CRL it is served for that whole
interval.

If what you were going to run is a sidecar that fetches the CRLs over HTTP, use
[`crl_chain.urls`](#fetching-with-crl_chainurls) instead: vx-cadno then does
the fetching itself, holds readiness until it has a chain on a fresh store, and
names a failing URL in its metrics, which is everything a sidecar had to be
arranged around.

Otherwise, gate the server on the file: an `initContainer` that waits for it to
be non-empty (`test -s`, not `test -f` — an empty file is a deliberate
"publish nothing extra"), or, for a writer that keeps running, a native sidecar
whose `startupProbe` runs the same test. Give such a sidecar no
`readinessProbe`: a sidecar's readiness feeds the pod's, so a later failure would
take a healthy pod out of the Service. With `networkPolicy.egress` enabled,
whatever the writer reaches must be listed in it; the policy binds the whole pod,
and a writer it blocks leaves no file at all, which this feature reads as "no
statement" rather than as a failure, so no failure counter moves. What shows it
is `vx_cadno_crl_chain_last_read_timestamp_seconds` staying at 0, which the
mixin's `VxCadnoUpstreamCRLNeverRead` alerts on. See [network
policy](#network-policy).

### Trusting client certificates from another CA

`client_ca` is the topology where the servers and operators administering
vx-cadno hold certificates from a sibling intermediate rather than ones
signed by the CA certificate.
Without it they cannot authenticate at all. It is a mount plus an entry plus a
deliberate decision about authority, in that order.

**1. Choose the anchor: the issuing CA, not the root.** Take the certificate of
the intermediate that actually signs the client certificates. Anchoring on the
root above it silently extends this entry's authority — `admin_cns` included —
to every intermediate that root has issued or ever will, and under
`client_revocation_policy: require` it also [locks everyone
out](configuration.md#trusting-client-certificates-from-another-ca), because an
intermediate's own CRL is signed by that intermediate rather than by the root
and so is discarded. The server warns at startup on a self-signed anchor.

**2. Obtain that CA's CRL.** vx-cadno is handed a file; it never fetches a
distribution point. Read the CDP out of a certificate that CA issued —
`openssl x509 -noout -text -in client.pem | grep -A2 'CRL Distribution'` — and
fetch from there. A delta CRL or one scoped to an issuing distribution point
does not count as coverage, so fetch the full list.

**3. One entry per issuer.** `admin_cns` and `allow_pp_cli_auth` belong to the
*entry*, while its `file` may hold any number of anchors — so two issuers
bundled into one entry share one admin list, and a CN you meant for one is
honoured from the other. The server warns at startup when an entry that grants
anything has more than one anchor. Entries are cheap; give each issuer its own,
with its own `crl_file`.

**4. Put the anchor and the CRL in a Secret, and mount it.** Both files, one
volume, no `subPath` — `crl_file` is re-read on a timer exactly as
`crl_chain.file` is, so the trap above applies to it identically.

> **`crl_file` does not cover the CA named beside it.** An operator who has
> carefully wired up a `crl_file` will reasonably assume it covers the issuer in
> the same block. It does not: it covers what that CA **issued**, never that CA
> itself. The anchor is never revocation-checked, because it is trusted by
> configuration rather than by anything it presents, and it has no issuer inside
> the chain to attest for it. So **revoking a trusted domain is an operator
> action** — remove or replace the `client_ca` entry and roll — and no CRL you
> can put in that file will do it for you.

This is also why the two features do not share a delivery path, despite both
being "a file of CRLs". `crl_chain.file` publishes ancestors' CRLs outbound and
accepts only CRLs signed by a certificate in vx-cadno's own bundle;
`client_ca[].crl_file` is a separate inbound mechanism, verified per entry
against that entry's own anchors. Neither file can stand in for the other, and
adding an issuer to one has no effect on the other.

**5. Write the entry, and grant deliberately.** Both foreign grants default to
off, so an entry with neither adds an issuer that can authenticate and do
nothing:

```yaml
extraVolumes:
  - name: server-ca-trust
    secret:
      secretName: vx-cadno-server-ca-trust
extraVolumeMounts:
  - name: server-ca-trust
    mountPath: /run/secrets/server-ca
    readOnly: true

config:
  client_ca:
    - name: server-ca                                       # required, unique; the metric and log label
      file: /run/secrets/server-ca/server-ca.pem            # the ISSUING CA, not the root
      crl_file: /run/secrets/server-ca/server-ca-crls.pem   # mandatory under `require`
      admin_cns:
        - openvox-server.example.com
      allow_pp_cli_auth: false
  client_revocation_policy: require
  client_crl_refresh_interval_sec: 900
```

Choose `name` for the operator who will meet it in an alert: it is the
`client_ca` label on `vx_cadno_client_crl_usable`,
`vx_cadno_client_crl_refusals_total` and
`vx_cadno_client_crl_last_reload_timestamp_seconds`, and the `client_ca` field
on every log line about the entry. Startup refuses a duplicate.

`allow_pp_cli_auth: true` **delegates admin admission to that CA** — every
certificate it chooses to stamp with the extension becomes an administrator
here. Correct for a Server CA under the same operators; a full delegation for a
CA you do not control. Enabling it warns at startup.

**6. Keep the CRL current.** Refresh the Secret by whatever already delivers it;
each entry's `crl_file` is re-read every `client_crl_refresh_interval_sec` (an
hour by default) and vx-cadno only notices.

Not every reload is applied: four
conditions make one untrustworthy enough to refuse, and [the revocation
section](configuration.md#revocation) lists them. What matters here is the shape
they share — the previous set is kept, which is right for availability and
invisible on every other series, because the retained CRLs are still being
served. The signal is `vx_cadno_client_crl_last_reload_timestamp_seconds` going
stale, which `VxCadnoClientCRLStale` alerts on. Alert on `VxCadnoClientCRLUnusable` and
`VxCadnoClientCRLRefusals` too: under `require` an entry with no current CRL
rejects every one of its clients, and the first symptom is otherwise an
agent-side 403 three layers away.

#### Two failure modes specific to the chart

**A bad `crl_file` is a crash-loop, not a warning.** Under *every* policy the
server refuses to start when a `crl_file` that is set cannot be read or holds a
CRL that does not parse, and under `require` configuration validation rejects an
entry without one at all. In Kubernetes that is `CrashLoopBackOff` on a rollout
that looked routine. Render the values and check the paths against the mounts
before you apply — `helm template` shows both the `config.yaml` and the pod's
`volumeMounts`.

**Editing the anchor Secret in place does nothing.** Anchors are read once at
startup and deliberately never reload, because a half-applied anchor reload
locks out every client of a domain. A Secret's contents changing does not roll
the pods either — `configChecksumAnnotation` hashes the ConfigMap the chart
renders, not Secrets you mount yourself — so the new anchor sits on disk,
unread, until something else restarts the pod, and the old one goes on being
trusted. Nothing reports this.

To rotate an anchor, use the supported procedure: **add the new anchor as a
second `client_ca` entry, roll the fleet, then remove the old entry and roll
again.** Both halves are `config` changes, so on a default install each `helm
upgrade` moves the checksum annotation and rolls the pods for you. Changing
`admin_cns` is a restart-shaped change for the same reason, and gets the same
treatment — only the admin allow list for certificates signed by the CA
certificate can be reloaded through `SIGHUP`, not a `client_ca` entry's
`admin_cns`.

> **Confirm the pods actually rolled before you treat the old anchor as
> untrusted.** The annotation is rendered only when `configChecksumAnnotation`
> is true *and* `existingConfigMap` is unset, and turning the first off or setting
> the second are both supported configurations. With
> `configChecksumAnnotation: false` the `helm upgrade` that removes an entry
> updates the ConfigMap and leaves the running pods alone. With
> `existingConfigMap` the chart renders no ConfigMap, so that upgrade does not
> change the file the pods read: edit your own ConfigMap, then restart them.
> Until then the issuer you
> just withdrew, and every CN in its `admin_cns`, goes on authenticating
> administrators until something else restarts them. Nothing reports this: the
> release succeeded, and the pods are healthy on the trust configuration you
> meant to delete. Roll them yourself (`kubectl rollout restart deployment/...`,
> or whatever reloader you run in place of the annotation), and treat the
> withdrawal as complete only once they have.

## OpenBao CA key custody

Keeping the CA private key in an OpenBao Transit engine (see
[OpenBao Transit-engine CA key](openbao-transit.md)) is config plus, for the
non-Kubernetes auth methods, a mounted Secret:

```yaml
config:
  ca_key_provider: openbao
  openbao:
    addr: https://openbao.example.com:8200
    transit_mount: transit
    key_name: vx-cadno
    auth_method: kubernetes
    kubernetes_role: vx-cadno
```

If you also pin the CA *certificate* to a Secret, set `ca.certificateOnly`. By
default the `ca` block sets both `ca_cert_file` and `ca_key_file`, and under
this provider there is no key file to point at; with `certificateOnly` it sets
`ca_cert_file` alone and ignores `ca.keyKey`:

```yaml
ca:
  existingSecret: vx-cadno-cert
  certificateOnly: true
config:
  ca_key_provider: openbao
```

With `auth_method: kubernetes` the pod authenticates with its own projected
ServiceAccount token — the chart detects this and mounts the token for you, so
there is nothing else to configure. For `approle` or `token`, mount the
credential files and point at them:

```yaml
extraVolumes:
  - name: openbao-approle
    secret:
      secretName: vx-cadno-openbao
extraVolumeMounts:
  - name: openbao-approle
    mountPath: /run/secrets/openbao
    readOnly: true

config:
  openbao:
    auth_method: approle
    approle_role_id_file: /run/secrets/openbao/role_id
    approle_secret_id_file: /run/secrets/openbao/secret_id
```

## Bringing your own objects

Several escape hatches exist for things the chart does not model:

| Value | Use for |
| --- | --- |
| `existingConfigMap` | A `config.yaml` you generate elsewhere |
| `persistence.existingClaim` | A PVC you provision yourself |
| `serviceAccount.create: false` + `serviceAccount.name` | An account managed outside the release |
| `extraVolumes` / `extraVolumeMounts` | etcd/Redis/SQL client certificates, passphrase files, autosign plugins, an upstream CRL chain or a `client_ca` anchor and its CRL (see [trust and revocation across CAs](#trust-and-revocation-across-cas)) |
| `initContainers` / `extraContainers` | Waiting on a dependency, sidecars |
| `command` / `args` | Full control of the container's invocation |
| `extraObjects` | Arbitrary manifests rendered with the release |

`extraVolumes`, `initContainers`, `extraContainers`, `extraObjects`, the
ingress and route fields, and `networkPolicy.extraIngress`,
`networkPolicy.egress.dns.to` and `networkPolicy.egress.rules` are all run
through `tpl`, so they can reference
`.Values` and the chart's helpers:

```yaml
extraObjects:
  - apiVersion: v1
    kind: Secret
    metadata:
      name: '{{ include "vx-cadno.fullname" . }}-extra'
    type: Opaque
    stringData:
      note: templated
```

## Upgrading

Chart and application versions move together, so upgrading the chart upgrades
vx-cadno:

```console
$ helm upgrade vx-cadno \
    oci://ghcr.io/voxpupuli/vx-cadno-charts/vx-cadno \
    --version X.Y.Z --namespace puppet --reset-then-reuse-values
```

`--reset-then-reuse-values` rather than `--reuse-values`: the latter rebuilds
the previous release's values by coalescing your overrides with *the chart
version you installed from*, and lays that over the upgrade, so a default the
new chart changed is masked by the old chart's copy of it and never takes
effect. `--reset-then-reuse-values` starts from the new chart's defaults and
reapplies your overrides on top, which is almost always what an upgrade is for.
Pass `-f values.yaml` instead if you keep your values in a file.

Before you upgrade:

- Some releases need a step of their own before or after the upgrade. See
  [upgrading](upgrading.md). From v1.0.0-beta1 to v1.0.0-beta2, a
  release that did not set `nameOverride` needs
  [`nameOverride: openvox-ca`](upgrading.md#helm-chart-renamed-to-vx-cadno),
  since the chart was called that, or it starts on a new, empty volume; one
  that set its own keeps it. With PostgreSQL or MySQL every replica must also stop before the new
  release starts, so set `strategy: {type: Recreate}` for that upgrade.
- While `persistence.enabled` is true the derived strategy is Recreate, so
  there is a brief outage as the old pod releases the volume. External-backend
  deployments (`persistence.enabled: false`) derive RollingUpdate and roll
  without one. To keep Recreate there, set `strategy: {type: Recreate}`
  explicitly.
- The pods carry a checksum of the rendered config, so a change to `config`
  restarts them even though the Deployment's pod template is otherwise
  unchanged. Set `configChecksumAnnotation: false` if you would rather manage
  restarts yourself (with Reloader, say).
- **`existingConfigMap` turns that off**, necessarily: the chart cannot
  checksum a ConfigMap it did not render. vx-cadno does not re-read
  `config.yaml`, so editing your own ConfigMap leaves the running pods on the
  old config until you restart them — `kubectl rollout restart`, or an
  annotation-based reloader watching that ConfigMap.
  - Some files your config points at behave differently, even in that same
    ConfigMap. An autosign allowlist named by `autosign_config`, for example, is
    read on every CSR, so editing it takes effect without a restart.
  - The admin allow list is narrower than it looks: *if your own config.yaml
    sets `puppet_server_file`* at a path in that ConfigMap, that file is re-read
    on `SIGHUP` (see
    [reloading configuration](configuration.md#reloading-configuration)) — the
    chart renders neither the file nor the setting in this mode, so it depends
    entirely on your config.
  - Even then a signal only withdraws CNs that came from the file: one listed in
    `puppet_server` is frozen at startup, and a certificate carrying
    `pp_cli_auth` is an admin regardless of the allow list.

## Uninstalling

### Removing the release

```console
$ helm uninstall vx-cadno --namespace puppet
```

### Deleting the volume claim (optional)

The PersistentVolumeClaim **survives** by default, because it holds the CA's
private key. Remove it deliberately:

```console
$ kubectl delete pvc vx-cadno --namespace puppet
```

A release that kept `nameOverride: openvox-ca` when it moved from the old chart
has its claim under that name instead: `openvox-ca` for a release installed as
`openvox-ca`.

### Deleting exported objects (optional)

Objects created by [Kubernetes export](kubernetes-export.md) also survive —
vx-cadno does not delete what it exported. They carry
`app.kubernetes.io/managed-by=vx-cadno`, or `=openvox-ca` if v1.0.0-beta1 was the
last release to export them (see
[upgrading](upgrading.md#kubernetes-the-managed-by-label-and-field-managers)) —
and *only* that: the exporter sets no per-release label, so the selector cannot
tell one release's exports from another's. Find them cluster-wide:

```console
$ kubectl get secret,configmap -A -l 'app.kubernetes.io/managed-by in (vx-cadno,openvox-ca)'
```

> **Read that listing before deleting anything from it.** A
> [managed certificate](#managed-certificates) carries the same label by design,
> so the selector also matches Secrets holding **component private keys** — and
> a `store.secret` that omits its namespace lives in the release namespace,
> alongside the exported copies. Those are not republished copies of the CA
> certificate: they are the only copy of that component's key, and once
> vx-cadno is uninstalled nothing reissues them. By this page's own reckoning
> the OpenVox Server one is a vx-cadno admin credential.

Delete by namespace, and exclude anything `config.managed_certs` or
`config.serving_cert` names — either
by naming the exported objects explicitly, or by adding your own label to the
export targets under `kubernetesExport.targets[].metadata.labels` and selecting
on that:

```console
$ kubectl delete secret,configmap --namespace puppet \
    -l app.kubernetes.io/managed-by=vx-cadno,example.com/vx-cadno-export=true
```

That extra label is worth setting anyway if you run more than one vx-cadno and
export into shared namespaces — otherwise a cluster-wide delete takes the other
deployment's CA certificate and CRL with it, as well as every component
certificate.
