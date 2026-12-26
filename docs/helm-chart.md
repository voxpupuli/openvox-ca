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

The chart is distributed as an **OCI artefact only**. There is no HTTP chart
repository and no `helm repo add` step. The chart version is the vx-cadno version.

The chart needs Kubernetes 1.34 or newer (`kubeVersion` in `Chart.yaml`), and
Helm refuses to install it on an older cluster. To check the chart's signature
first, see [verifying the chart](#verifying-the-chart).

The chart also needs to know how vx-cadno gets its serving certificate. The
simplest `my-values.yaml` has vx-cadno issue and renew its own:

```yaml
config:
  serving_cert:
    certname: vx-cadno
    names: [vx-cadno.example.com]   # the name agents use for ca_server
    store:
      secret:
        name: vx-cadno-serving-tls
```

For the other ways, see [TLS](#tls-the-charts-most-important-setting).

Inspect it before installing:

```console
$ helm show values oci://ghcr.io/voxpupuli/vx-cadno-charts/vx-cadno --version <version>
$ helm template vx-cadno oci://ghcr.io/voxpupuli/vx-cadno-charts/vx-cadno \
    --version <version> \
    --values my-values.yaml
```

Then install it:

```console
$ helm install vx-cadno \
    oci://ghcr.io/voxpupuli/vx-cadno-charts/vx-cadno \
    --version <version> \
    --namespace puppet --create-namespace \
    --values my-values.yaml
```

Helm never chooses a pre-release by itself. A chart whose version has a hyphen,
such as `1.0.0-beta2`, is installed, shown or rendered only when `--version`
names it. Without it, each command above fails with `could not locate a version
matching provided version string` until 1.0.0 is published. `--devel` is not a
substitute. It takes the highest version published, pre-releases included, which
is usually the rolling development chart described below rather than the release
you meant.

The chart lives in a GHCR package of its own, separate from the container
images:

| Artefact | Reference |
| --- | --- |
| Container images | `ghcr.io/voxpupuli/vx-cadno` |
| Helm chart | `ghcr.io/voxpupuli/vx-cadno-charts/vx-cadno` |

Alongside the releases, a push to `main` republishes a **rolling development
chart** while the chart version there ends in `-dev` (e.g. `0.9.0-dev`). A push
to `main` while it holds any other version publishes no chart. This happens, for
example, between preparing a release and the next `-dev` bump. That version is
published from its release tag. The development tag is mutable (each publish
overwrites it), and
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
software it installs is the container image, which carries its own. See
[verifying an image](container-images.md#verifying-an-image).

## How the chart is configured

vx-cadno has a large configuration surface, and the chart deliberately does
**not** mirror it key by key. Instead:

- **`config`** is written verbatim to `config.yaml` under `configMount`,
  `/etc/vx-cadno` by default. That is the binaries' default path, but
  `configMount` can move it, so the chart names the file anyway. It passes
  `--config` to vx-cadno itself, and sets `VX_CADNO_CONFIG` for a subcommand run
  in the container with `kubectl exec`.
  - The variable is set only while vx-cadno reads that file, so not under `args`
    or with a `--config` in `extraArgs`. To replace it, set it in `env` or
    `extraEnv`: a value from `envFrom` loses to the chart's.
  - Every key in [configuring the server](configuration.md) is valid there,
    including the nested `kubernetes_export` and `openbao` blocks. The exception
    is a backend credential, which the install refuses (see below).
- **Convenience blocks** (`tls`, `ca`, `caKeyPassphrase`, `puppetServers`,
  `autosign`, `metrics`, `kubernetesExport`, `persistence`) do the Kubernetes
  half of a feature (mount the Secret, open the port, create the RBAC) *and*
  set the config keys pointing at whatever they mounted. `managedCerts` is the
  one exception: it creates RBAC and sets nothing, because the certificates it
  grants access to are declared under `config.managed_certs` and
  `config.serving_cert` rather than in values.
- **`config` always wins**, with three exceptions. Whatever the convenience
  blocks set is deep-merged with your `config` on top. The exceptions are `port`,
  `cadir` and `metrics_listen`, which also shape a Kubernetes object (the
  container port and Service, the volume mount, the exporter's port and any
  ServiceMonitor).
  - An override of one of those that would move vx-cadno and leave the object
    behind is refused at install, with the value to set named instead. That means
    a `port` other than `listen.port`, a `cadir` outside `persistence.mountPath` (a
    directory under it is fine), or a `metrics_listen` without
    `metrics.enabled` or on a port other than `metrics.port`.
  - These refusals, and the TLS and `serving_cert` ones below, apply only where
    the chart can see the whole configuration. `existingConfigMap`, `args`,
    `envFrom` and a `--config` in `extraArgs` each put settings where it cannot
    read them. It then skips the check rather than refuse an install it cannot
    judge.

  The only argument the chart passes is `--config`, so `config.verbosity`
  takes effect
  ([why](development/design-notes.md#verbosity-in-the-charts-rendered-configuration)).

So this:

```yaml
tls:
  existingSecret: vx-cadno-tls
```

mounts that Secret read-only and produces `tls_cert: /run/secrets/vx-cadno-tls/tls.crt`
and the matching `tls_key`. If you would rather point them somewhere else, set
`config.tls_cert` and `config.tls_key` and they take precedence.

Run `helm template` to see exactly what the merge produced: the rendered
`config.yaml` is in the ConfigMap.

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
[the PostgreSQL backend](storage-backends/sql.md#postgresql-backend).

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
password in as above, Kubernetes substitutes `$(POSTGRES_PASSWORD)` verbatim.
For a URL DSN like this one, the Secret must therefore hold the password
percent-encoded: every character other than a letter, a digit or `-._~`. A
character URL parsing refuses outright stops vx-cadno at startup, with an
error that says the DSN is malformed without repeating it.
go-sql-driver's `user:password@tcp(…)` form takes the password raw, so leave
it unencoded there.

If the Secret already holds the whole DSN, mount it as a file and point
`sql_dsn_file` at it instead. That keeps the password out of the environment as
well; see [keeping the database password private](storage-backends/sql.md#keeping-the-database-password-private).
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
ConfigMap. Anyone allowed to read ConfigMaps in the namespace can read it, and
Secret RBAC and Secret encryption at rest do not cover it. So the install is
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
refusal. It refuses any colon followed by text before the DSN's last `@`.
It first sets a `postgres://`, `postgresql://` or `unix://` scheme aside,
unless `storage_backend` is `mysql` or `mariadb`. The refusal rule also catches
a password containing `/`, `?` or `#`, which a URL DSN cannot carry unescaped. It also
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
[autosign plugin](helm-chart/certificates.md#autosigning) written as a script has no interpreter to run
it. See [the distroless variant](container-images/runtime.md#the-distroless-variant) for
other ways to signal vx-cadno. For a plugin, use the `-alpine` image (which has
`sh` but not `bash`) or a statically linked plugin.

An explicit tag is used verbatim (the chart never appends a suffix to it), so
the Alpine variant, which has a shell and busybox, is:

```yaml
image:
  tag: "0.9.0-alpine"
```

`podSecurityContext` runs the pod as `65532:65532`, the user both images run as.
Data another uid wrote stays readable where the kubelet applies `fsGroup` to the
volume, as it does to most PersistentVolumeClaims and to `emptyDir`: it
re-groups the files to 65532 and adds group read and write. See [server-side key
generation and the
uid](storage-backends/server-side-keys.md#server-side-key-generation-and-the-uid).

Where the kubelet does not apply it (a `hostPath`, or a volume driver without
`fsGroup` support), re-own the data on every volume vx-cadno reads to
`65532:65532` before the pod starts. Its private keys are readable by their owner
alone, and vx-cadno never changes the owner of an existing file.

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
address would let an on-path host inject forged certificates, so vx-cadno
does not offer it as a fallback: it **refuses to start**.

The chart therefore refuses to render an install that would hit that, rather
than handing you a pod that crash-loops. `helm install` with no TLS
configuration fails immediately, naming the ways out. The usual one is to point
`tls.existingSecret` at a `kubernetes.io/tls` Secret; cert-manager produces one
readily. The certificate in it must be a
[serving certificate](configuration.md#serving-certificate) signed by the CA
certificate vx-cadno serves to agents; agents do not trust one from an unrelated
issuer. On a fresh install that CA does not exist yet. Either supply it with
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
| `config.serving_cert` | vx-cadno issues and renews its own, into a Secret or a file pair. The way out of the bootstrap deadlock when the CA key is held at a provider, and the only route that also renews it unattended. Mutually exclusive with every route that sets `tls_cert`/`tls_key` (the two rows around this one, `tls.existingSecret`, and `--tls-cert`/`--tls-key` in `extraArgs`), and the chart refuses the combination at install time. A file store must live under `persistence.mountPath` and outside `config.cadir` (both refused at install). It must also be in a directory that already exists (discovered at startup, and fatal). See [Managed certificates](helm-chart/certificates.md#managed-certificates). The install-time refusals need a configuration the chart can see whole; see [How the chart is configured](#how-the-chart-is-configured) |
| `env` / `extraEnv`: `VX_CADNO_TLS_CERT` and `VX_CADNO_TLS_KEY` | The paths come from a Secret at runtime. Environment variables outrank the config file, and the chart counts them |
| `config.no_tls_required: true` | Only behind a trusted proxy that terminates TLS, and only with every certificate route above, `tls.existingSecret`, and any `--tls-cert`/`--tls-key` in `extraArgs`, removed. While a certificate is still configured the listener keeps serving HTTPS and vx-cadno only warns at startup. Half a `tls_cert`/`tls_key` pair is refused. Without them the pod serves plain HTTP, and without TLS vx-cadno installs no client authentication at all: the admin API, signing and revocation included, answers anything that reaches the pod's port. The proxy and a [network policy](helm-chart/networking.md#network-policy) are the only gate |
| `listen.host: 127.0.0.1` or `localhost` | A sidecar-only deployment. Any address in `127.0.0.0/8`, or `localhost`, and no IPv6 spelling: vx-cadno does not start with `[::1]` or `::1` ([why](development/design-notes.md#loopback-spellings-for-a-plain-http-listener)) |

With no certificate configured the chart switches the health probes to HTTP,
since the kubelet has to speak whatever vx-cadno speaks. Set `httpGet.scheme`
on a probe explicitly to override that.

`POST /generate` refuses under `no_tls_required`, as it does wherever
vx-cadno has no TLS of its own, unless `config.insecure_allow_plain_http_generate`
is also set. See [server-side key generation without
TLS](configuration.md#server-side-key-generation-without-tls).

**The check only runs when the chart can see the whole configuration.**
`existingConfigMap`, `args`, `envFrom` and a `--config` in `extraArgs` each put
settings somewhere the chart does not read: someone else's ConfigMap, a replaced
argv, a Secret, or a config file it never rendered. It then stops asserting
rather than refusing an install it cannot judge. In those modes the probes
assume HTTPS, and it is on you to set `httpGet.scheme` if vx-cadno is actually
serving cleartext.

**A renewed `tls.existingSecret` certificate needs a signal or a restart, and nothing sends one.** (A `config.serving_cert` certificate needs neither: the reconcile loop installs it on the listener itself. See [vx-cadno's own serving certificate](configuration.md#vx-cadnos-own-serving-certificate).)

vx-cadno re-reads the keypair on `SIGHUP` and serves it to new handshakes
without dropping connections in flight (see
[reloading configuration](configuration.md#reloading-configuration)). The chart
mounts `tls.existingSecret` as an ordinary Secret volume with no `subPath`, so
the kubelet refreshes the files in place when cert-manager rotates them. What
nothing does is signal the pod, so the running process keeps serving the old
certificate until something acts. The probes talk to that same listener, so
readiness stays green right up to expiry, at which point every agent fails at
once.

Three ways to act, cheapest first:

- Signal it: PID 1 is the supervisor, which forwards `SIGHUP` to the frontend.
  No restart, no dropped connections. The default distroless image has no
  `kill`, so send it from an ephemeral container: `kubectl debug -it <pod>
  --profile=restricted --image=docker.io/library/busybox:1.37@sha256:<digest>
  --target=vx-cadno -- kill -HUP 1`. That container can read vx-cadno's
  private keys, so pin its image by digest; see [the distroless
  variant](container-images/runtime.md#the-distroless-variant). On the `-alpine` image,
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

- **Ingress must pass TLS through**, not terminate it (see [Ingress](helm-chart/networking.md#ingress)).
- **The pod's `fsGroup` must match its `runAsGroup`.** Mounted Secrets are
  written mode `0600` owned by `root:fsGroup`; the kubelet grants group access
  when `fsGroup` is set, which is how the container user reads them. The chart's
  default `podSecurityContext` already does this. If you replace it wholesale,
  keep `fsGroup` aligned with `runAsUser`/`runAsGroup`.

Replacing `podSecurityContext` so that the platform assigns the uid also affects
server-side key generation. Unless group access to the volume is restored at
every mount, a later uid cannot write keys into `<cadir>/private/`. See [server-side key generation and the
uid](storage-backends/server-side-keys.md#server-side-key-generation-and-the-uid).

<a id="sizing"></a>
<a id="shutdown-and-drain"></a>

## Storage and replicas

Persistence for each backend, how many replicas each one allows, sizing, and shutdown. See
[Storage and replicas](helm-chart/storage-and-replicas.md).

<a id="exposing-the-ca"></a>
<a id="service"></a>
<a id="ingress"></a>
<a id="gateway-api"></a>

## Exposing vx-cadno

The Service, Ingress and Gateway API routes. See
[Exposing vx-cadno](helm-chart/networking.md#exposing-vx-cadno).

## Admin access

Who may administer vx-cadno. See
[Admin access](helm-chart/certificates.md#admin-access).

## Autosigning

Supplying an allowlist or a policy executable. See
[Autosigning](helm-chart/certificates.md#autosigning).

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
Operator CRDs. The chart refuses the combination of a ServiceMonitor with the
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
`jobLabel` to force the job name. `job` has to stay distinct per release,
because two releases of this chart may run side by side while a fleet migrates
from one to the other, and an alert that cannot say which one is failing is
worth little. Pointing
`jobLabel` at `app.kubernetes.io/name` in particular would give every release of
the chart the same job, since that label carries the chart name rather than the
release name.

## Network policy

What the chart's NetworkPolicy admits, and what to add for egress. See
[Network policy](helm-chart/networking.md#network-policy).

## Kubernetes export

Publishing the CA certificate and CRL into the cluster. See
[Kubernetes export](helm-chart/certificates.md#kubernetes-export).

## Managed certificates

Having vx-cadno issue certificates into Secrets. See
[Managed certificates](helm-chart/certificates.md#managed-certificates).

## Running under an external root

Supplying a CA certificate that another CA signed. See
[Running under an external root](helm-chart/trust.md#running-under-an-external-root).

<a id="publishing-an-upstream-crl-chain"></a>
<a id="fetching-with-crl_chainurls"></a>
<a id="from-a-file"></a>
<a id="order-the-writer-before-the-server"></a>
<a id="trusting-client-certificates-from-another-ca"></a>
<a id="two-failure-modes-specific-to-the-chart"></a>

## Trust and revocation across CAs

Publishing ancestors' CRLs, and accepting clients that another CA issued. See
[Trust and revocation across CAs](helm-chart/trust.md#trust-and-revocation-across-cas).

## OpenBao CA key custody

Keeping the CA key in OpenBao. See
[OpenBao CA key custody](helm-chart/trust.md#openbao-ca-key-custody).

## Bringing your own objects

Several escape hatches exist for things the chart does not model:

| Value | Use for |
| --- | --- |
| `existingConfigMap` | A `config.yaml` you generate elsewhere |
| `persistence.existingClaim` | A PVC you provision yourself |
| `serviceAccount.create: false` + `serviceAccount.name` | An account managed outside the release |
| `extraVolumes` / `extraVolumeMounts` | etcd/Redis/SQL client certificates, passphrase files, autosign plugins, an upstream CRL chain or a `client_ca` anchor and its CRL (see [trust and revocation across CAs](helm-chart/trust.md#trust-and-revocation-across-cas)) |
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

Use `--reset-then-reuse-values` rather than `--reuse-values`. The latter
rebuilds the previous release's values by coalescing your overrides with *the
chart version you installed from*, and lays that over the upgrade. A default the
new chart changed is then masked by the old chart's copy of it and never takes
effect. `--reset-then-reuse-values` starts from the new chart's defaults and
reapplies your overrides on top, which is almost always what an upgrade is for.
Pass `-f values.yaml` instead if you keep your values in a file.

Before you upgrade:

- Some releases need a step of their own before or after the upgrade. See
  [upgrading](upgrading.md).
- From v1.0.0-beta1 to v1.0.0-beta2, a release that did not set `nameOverride`
  needs
  [`nameOverride: openvox-ca`](upgrading/kubernetes.md#helm-chart-renamed-to-vx-cadno),
  since the chart was called that, or it starts on a new, empty volume. One that
  set its own keeps it. With PostgreSQL or MySQL every replica must also stop
  before the new release starts, so set `strategy: {type: Recreate}` for that
  upgrade.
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
  old config until you restart them, with `kubectl rollout restart` or an
  annotation-based reloader watching that ConfigMap.
  - Some files your config points at behave differently, even in that same
    ConfigMap. An autosign allowlist named by `autosign_config`, for example, is
    read on every CSR, so editing it takes effect without a restart.
  - The admin allow list is narrower than it looks. *If your own config.yaml
    sets `puppet_server_file`* at a path in that ConfigMap, that file is re-read
    on `SIGHUP` (see
    [reloading configuration](configuration.md#reloading-configuration)). The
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

Objects created by [Kubernetes export](kubernetes-export.md) also survive:
vx-cadno does not delete what it exported. They carry
`app.kubernetes.io/managed-by=vx-cadno`, or `=openvox-ca` if v1.0.0-beta1 was the
last release to export them (see
[upgrading](upgrading/kubernetes.md#kubernetes-the-managed-by-label-and-field-managers)).
They carry *only* that: the exporter sets no per-release label, so the selector
cannot tell one release's exports from another's. Find them cluster-wide:

```console
$ kubectl get secret,configmap -A -l 'app.kubernetes.io/managed-by in (vx-cadno,openvox-ca)'
```

> **Read that listing before deleting anything from it.** A
> [managed certificate](helm-chart/certificates.md#managed-certificates) carries the same label by design,
> so the selector also matches Secrets holding **component private keys**. A
> `store.secret` that omits its namespace lives in the release namespace,
> alongside the exported copies. Those Secrets are not republished copies of the
> CA certificate: they are the only copy of that component's key, and once
> vx-cadno is uninstalled nothing reissues them. By [the reckoning for managed certificates](helm-chart/certificates.md#managed-certificates)
> the OpenVox Server one is a vx-cadno admin credential.

Delete by namespace, and exclude anything `config.managed_certs` or
`config.serving_cert` names. Either name the exported objects explicitly, or add
your own label to the export targets under
`kubernetesExport.targets[].metadata.labels` and select on that:

```console
$ kubectl delete secret,configmap --namespace puppet \
    -l app.kubernetes.io/managed-by=vx-cadno,example.com/vx-cadno-export=true
```

Set that extra label anyway if you run more than one vx-cadno and export into
shared namespaces. Otherwise a cluster-wide delete takes the other deployment's
CA certificate and CRL with it, as well as every component certificate.
