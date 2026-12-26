# vx-cadno Helm chart

Deploys [vx-cadno](https://github.com/voxpupuli/vx-cadno), which issues and
revokes the X.509 certificates that OpenVox and Puppet agents and servers use to
authenticate to each other. It is a drop-in replacement for the CA built into
OpenVox/Puppet Server.

The chart is released in lockstep with vx-cadno itself: its `version` and
`appVersion` are always the release version, so chart `X.Y.Z` deploys
vx-cadno `X.Y.Z`. It is published as an OCI artefact only; there is no HTTP
chart repository to add. Omitting `--version` installs the newest final
release; pass `--version X.Y.Z` to pin one. A pre-release, such as
`1.0.0-beta2`, is installed only when `--version` names it, so before 1.0.0,
while every published chart is a pre-release, `--version` is required. `--devel`
is not a substitute: it takes the highest version published, which is usually
the development chart (a `-dev` version) that every push to `main` overwrites.

A server TLS certificate is **required**: vx-cadno refuses to serve plain
HTTP on a non-loopback address. So, wherever the chart can see the whole
configuration (see [How configuration works](#how-configuration-works)), it
refuses to render an install that has none rather than handing you a
crash-looping pod.

The simplest `my-values.yaml` has vx-cadno issue and renew its own:

```yaml
config:
  serving_cert:
    certname: vx-cadno
    names: [vx-cadno.example.com]   # the name agents use for ca_server
    store:
      secret:
        name: vx-cadno-serving-tls
```

```console
$ helm install vx-cadno \
    oci://ghcr.io/voxpupuli/vx-cadno-charts/vx-cadno \
    --version <version> \
    --namespace puppet --create-namespace \
    --values my-values.yaml
```

To supply the certificate yourself with `tls.existingSecret`, it must be signed
by the CA certificate vx-cadno serves to agents, so a fresh install needs
`ca.existingSecret` as well.

For TLS termination, storage backends, ingress and Gateway API, monitoring and
Kubernetes export, see the narrative guide,
[docs/helm-chart.md](https://github.com/voxpupuli/vx-cadno/blob/main/docs/helm-chart.md). This file is the values
reference.

## How configuration works

vx-cadno has a large configuration surface (see
[docs/configuration.md](https://github.com/voxpupuli/vx-cadno/blob/main/docs/configuration.md)), and the chart does not
mirror it key by key. Instead:

- **`config`** is written verbatim to `/etc/vx-cadno/config.yaml`, which
  vx-cadno reads. Every documented setting, including the nested
  `kubernetes_export` and `openbao` blocks, is valid there. The exception is a
  backend credential, which the install refuses (see `env` below).
- **Convenience blocks** (`tls`, `ca`, `caKeyPassphrase`, `puppetServers`,
  `autosign`, `metrics`, `kubernetesExport`, `persistence`) do the Kubernetes
  side of a feature (mount the Secret, open the port, create the RBAC) *and*
  set the config keys that point at what they mounted. `managedCerts` is the one
  exception: it creates RBAC and sets nothing, because the certificates are
  declared under `config.managed_certs` and `config.serving_cert`.
- **`config` always wins.** The two are deep-merged with your `config` on top,
  so you can override anything a convenience block computed. There are three
  exceptions, because they also shape a Kubernetes object. The install refuses
  an override that would leave that object behind. That means a `port` other than
  `listen.port`, a `cadir` outside `persistence.mountPath` (the mount point or
  any directory under it is fine), or a `metrics_listen` without
  `metrics.enabled` or on a port other than `metrics.port`. These refusals, and
  the TLS and `serving_cert` ones, apply only where the chart can see the whole
  configuration. `existingConfigMap`, `args`, `envFrom` and a `--config` in
  `extraArgs` each put settings where it cannot read them. It then skips the
  check rather than refuse an install it cannot judge.
- **`env`, `extraEnv` and `envFrom`** are the escape hatch for settings that
  must come from a Secret at runtime, such as a database DSN. Backend
  credentials have to come from a Secret, this way or, for a DSN, as a mounted
  file. `config` is rendered into a ConfigMap, so the install refuses
  `etcd_password`, `redis_password`, `redis_sentinel_password`, or a `sql_dsn`
  carrying a password, set there. To keep a DSN out of the environment as well,
  mount its Secret through `extraVolumes` and `extraVolumeMounts` and point
  `config.sql_dsn_file` at the file (see [the guide](https://github.com/voxpupuli/vx-cadno/blob/main/docs/helm-chart.md)).

`helm template` shows exactly what the merge produced.

## Requirements

Kubernetes **1.34 or newer** (the `kubeVersion` floor in `Chart.yaml`, checked
against the 1.34 schemas in CI). Every value the chart offers works at that
floor. Rendering without a cluster (`helm template`, `helm lint`) checks the
floor against the Kubernetes version Helm was built with rather than your
cluster's, so with a Helm built against an older one pass
`--kube-version 1.34` (or your cluster's version).

Helm 3 or 4. CI validates the chart against one pinned version of each major;
see the chart matrix in
[`.github/workflows/ci.yml`](https://github.com/voxpupuli/vx-cadno/blob/main/.github/workflows/ci.yml).
Renovate moves those pins forward within each major, so treat them as the
tested floor rather than a ceiling.

## Values

### Image

| Key | Default | Description |
| --- | --- | --- |
| `image.registry` | `ghcr.io` | Registry hosting the image |
| `image.repository` | `voxpupuli/vx-cadno` | Image repository. `voxpupuli/openvox-ca` before v1.0.0-beta2, where nothing newer is published, and the install is refused while it names that repository, on any registry or behind a mirror prefix, with no `image.tag` or `image.digest`: see [upgrading](https://github.com/voxpupuli/vx-cadno/blob/main/docs/upgrading/kubernetes.md#helm-chart-renamed-to-vx-cadno) |
| `image.tag` | `""` | Empty resolves to `<appVersion>`, the unsuffixed tag: the distroless image, which has no shell. A development chart (a `-dev` appVersion) resolves it to the rolling `edge` tag instead. An explicit tag is used verbatim. This is how you select the Alpine variant (`tag: "0.9.0-alpine"`), which has a shell |
| `image.digest` | `""` | `sha256:…` digest; takes precedence over `tag` |
| `image.pullPolicy` | `IfNotPresent` | |
| `imagePullSecrets` | `[]` | |

### Naming and metadata

| Key | Default | Description |
| --- | --- | --- |
| `nameOverride` | `""` | Overrides the chart name in generated names and labels. Before v1.0.0-beta2 the chart was named `openvox-ca`. To upgrade a release installed then without a `nameOverride`, set it to `openvox-ca`; a release that had one keeps it. The install is refused without it only for a release that had none: see [upgrading](https://github.com/voxpupuli/vx-cadno/blob/main/docs/upgrading/kubernetes.md#helm-chart-renamed-to-vx-cadno) |
| `fullnameOverride` | `""` | Overrides the generated resource name outright |
| `namespaceOverride` | `""` | Deploy into a namespace other than the release namespace |
| `commonLabels` | `{}` | Added to every object the chart creates |
| `commonAnnotations` | `{}` | Added to every object the chart creates |

### Server configuration

| Key | Default | Description |
| --- | --- | --- |
| `config` | `{}` | Written verbatim to `config.yaml`; the full [configuration reference](https://github.com/voxpupuli/vx-cadno/blob/main/docs/configuration.md) applies, but the install is refused if it holds `etcd_password`, `redis_password`, `redis_sentinel_password` or a `sql_dsn` with a password: set those through `extraEnv` from a Secret |
| `existingConfigMap` | `""` | Use a ConfigMap you manage instead of rendering one. The chart cannot checksum what it did not render, so `configChecksumAnnotation` has no effect and editing that ConfigMap will **not** restart the pods. `config.yaml` is fixed at startup, so roll them yourself. Of this ConfigMap's contents a `SIGHUP` re-reads only the allow-list file, and only if your own config sets `puppet_server_file` at a path in it. `config`, `verbosity`, `listen.host`, `puppetServers`, `autosign`, `extraConfigFiles` and `kubernetesExport.targets` stop being written anywhere in this mode. Carry the ones you need into your own ConfigMap, a `listen.host` you changed included, or vx-cadno listens on its default, `0.0.0.0`. Nothing writes `persistence.mountPath` as `cadir` either, and vx-cadno does not start without one: set `cadir` in your `config.yaml` to the mount point or a directory under it |
| `configMount` | `/etc/vx-cadno` | Where the config ConfigMap is mounted. `/etc/openvox-ca` before v1.0.0-beta2, and the install is refused while a value names a path left under it: see [upgrading](https://github.com/voxpupuli/vx-cadno/blob/main/docs/upgrading/kubernetes.md#helm-chart-renamed-to-vx-cadno) |
| `extraConfigFiles` | `{}` | Extra `filename: contents` entries placed alongside `config.yaml`. Refused when the chart is rendering that file itself, since yours would take its place: `config.yaml` always, `puppet-server` with `puppetServers`, `autosign.conf` with `autosign.patterns`. None of these is refused under `existingConfigMap`, where the chart renders no ConfigMap and these entries go nowhere. Keys must look like ConfigMap keys (letters, digits, `-`, `_`, `.`) |
| `listen.host` | `0.0.0.0` | API listen address. Also accepts IPv6 on a normal Linux host; `[::]` says so explicitly |
| `listen.port` | `8140` | API listen port |
| `verbosity` | `0` | `0`=Info, `1`=Debug, `2`=Trace. Written into `config.yaml`, so `config.verbosity` overrides it |
| `puppetServers` | `[]` | CNs granted admin API access over mTLS; rendered into a file and wired to `puppet_server_file`. One entry per line: an entry containing a newline is refused |
| `autosign.mode` | `""` | `"false"`, `"true"`, or a path inside the container |
| `autosign.patterns` | `[]` | Glob allowlist rendered into the config ConfigMap; sets `autosign_config` |

### TLS and CA material

| Key | Default | Description |
| --- | --- | --- |
| `tls.existingSecret` | `""` | Secret holding the server certificate; sets `tls_cert`/`tls_key`. vx-cadno re-reads the keypair on `SIGHUP`, but nothing sends one. A renewal therefore needs a signal (`kubectl debug --target` running `kill -HUP 1`, since the default image has no `kill`; `kubectl exec <pod> -- kill -HUP 1` on `-alpine`) or a restart. Mutually exclusive with `config.serving_cert`, which the chart refuses at install time where it can see the whole configuration ([How configuration works](#how-configuration-works)). See [the guide](https://github.com/voxpupuli/vx-cadno/blob/main/docs/helm-chart.md) |
| `tls.certKey` / `tls.keyKey` | `tls.crt` / `tls.key` | Data keys within that Secret |
| `tls.mountPath` | `/run/secrets/vx-cadno-tls` | Where that Secret is mounted. `/run/secrets/openvox-ca-tls` before v1.0.0-beta2, and the install is refused while a value names a path left under it: see [upgrading](https://github.com/voxpupuli/vx-cadno/blob/main/docs/upgrading/kubernetes.md#helm-chart-renamed-to-vx-cadno) |
| `ca.existingSecret` | `""` | Secret holding the CA certificate and key; sets `ca_cert_file`/`ca_key_file` |
| `ca.certificateOnly` | `false` | The Secret holds only the certificate: set `ca_cert_file` alone and ignore `ca.keyKey`. For a provider that holds the key (`config.ca_key_provider: openbao`). An explicit `config.ca_key_file` still wins |
| `ca.certKey` / `ca.keyKey` | `tls.crt` / `tls.key` | Data keys within that Secret |
| `ca.mountPath` | `/run/secrets/vx-cadno-ca` | Where that Secret is mounted. `/run/secrets/openvox-ca-ca` before v1.0.0-beta2, and the install is refused while a value names a path left under it: see [upgrading](https://github.com/voxpupuli/vx-cadno/blob/main/docs/upgrading/kubernetes.md#helm-chart-renamed-to-vx-cadno) |
| `caKeyPassphrase.existingSecret` | `""` | Secret holding the CA key passphrase; sets `encrypt_ca_key` and `ca_key_passphrase_file` |
| `caKeyPassphrase.key` | `passphrase` | Data key within that Secret |
| `caKeyPassphrase.mountPath` | `/run/secrets/vx-cadno-passphrase` | Where that Secret is mounted. `/run/secrets/openvox-ca-passphrase` before v1.0.0-beta2, and the install is refused while a value names a path left under it: see [upgrading](https://github.com/voxpupuli/vx-cadno/blob/main/docs/upgrading/kubernetes.md#helm-chart-renamed-to-vx-cadno) |

### Storage

| Key | Default | Description |
| --- | --- | --- |
| `persistence.enabled` | `true` | Back `cadir` with a PersistentVolumeClaim. **Required** for the filesystem and sqlite backends. On any other, turning it off loses private keys from server-side generation with the pod, because every backend keeps those in `cadir` |
| `persistence.mountPath` | `/var/lib/vx-cadno` | vx-cadno's `cadir`. `/var/lib/openvox-ca` before v1.0.0-beta2, and the install is refused while a value names a path left under it: see [upgrading](https://github.com/voxpupuli/vx-cadno/blob/main/docs/upgrading/kubernetes.md#helm-chart-renamed-to-vx-cadno) |
| `persistence.existingClaim` | `""` | Use a PVC you created yourself |
| `persistence.storageClass` | `""` | |
| `persistence.accessModes` | `[ReadWriteOnce]` | |
| `persistence.size` | `1Gi` | |
| `persistence.annotations` / `.labels` / `.selector` | `{}` | |
| `persistence.retain` | `true` | Keep the PVC on `helm uninstall` |
| `emptyDir.medium` | `Memory` | emptyDir spec used when `persistence.enabled` is false |
| `emptyDir.sizeLimit` | `""` | |

### Metrics

| Key | Default | Description |
| --- | --- | --- |
| `metrics.enabled` | `false` | Enable the Prometheus exporter and its port |
| `metrics.host` | `0.0.0.0` | Exporter listen address |
| `metrics.port` | `9140` | Exporter listen port |
| `metrics.serviceMonitor.enabled` | `false` | Create a ServiceMonitor (needs the Prometheus Operator CRDs) |
| `metrics.serviceMonitor.namespace` | `""` | Defaults to the release namespace |
| `metrics.serviceMonitor.labels` / `.annotations` | `{}` | |
| `metrics.serviceMonitor.interval` | `60s` | |
| `metrics.serviceMonitor.scrapeTimeout` | `""` | |
| `metrics.serviceMonitor.path` | `/metrics` | |
| `metrics.serviceMonitor.scheme` | `http` | |
| `metrics.serviceMonitor.honorLabels` | `false` | |
| `metrics.serviceMonitor.jobLabel` | `""` | Which Service label supplies the Prometheus `job` value. Empty leaves it to the Operator, which uses the Service name, keeping `job` distinct per release. Do not point it at `app.kubernetes.io/name`: that is the chart name, so concurrent releases would collide. Match the mixin's `vxCadnoSelector` to your deployment instead |
| `metrics.serviceMonitor.targetLabels` | `[]` | |
| `metrics.serviceMonitor.relabelings` / `.metricRelabelings` | `[]` | |

### Kubernetes export

| Key | Default | Description |
| --- | --- | --- |
| `kubernetesExport.enabled` | `false` | Publish the CA cert and/or CRL into Secrets and ConfigMaps |
| `kubernetesExport.fieldManager` | `""` | Server-side apply field manager |
| `kubernetesExport.targets` | `[]` | Passed through to `kubernetes_export.targets` |
| `kubernetesExport.rbac.create` | `true` | Create the `create`/`patch` Role and binding |
| `kubernetesExport.rbac.scope` | `Role` | `Role` or `ClusterRole`. `ClusterRole` grants cluster-wide Secret `create`, and the chart refuses to create it unless allowed below |
| `kubernetesExport.rbac.namespaces` | `[]` | Extra namespaces to bind the Role into |
| `kubernetesExport.rbac.allowClusterWideSecretCreate` | `false` | Allow the cluster-wide Secret `create` that `scope: ClusterRole` grants; without it the install fails whenever the chart would create that ClusterRole (export configured and `rbac.create` on). No effect under `Role` or with `rbac.create: false` |

### Managed certificates

The certificates themselves live under `config.managed_certs` and
`config.serving_cert`; this block only creates the RBAC for the ones kept in a
Secret. See
[managed certificates](https://github.com/voxpupuli/vx-cadno/blob/main/docs/configuration.md#managed-certificates)
and [vx-cadno's own serving certificate](https://github.com/voxpupuli/vx-cadno/blob/main/docs/configuration.md#vx-cadnos-own-serving-certificate).

| Key | Default | Description |
| --- | --- | --- |
| `managedCerts.rbac.create` | `true` | Create the Role and binding for `config.managed_certs` and `config.serving_cert`: one pair per namespace those Secrets live in. The namespaces are derived from the entries rather than from values, so each must already exist at install time. `get` and `patch` are narrowed by `resourceNames`; `create` cannot be. Nothing is rendered when no entry uses a Secret store, or when the chart cannot read the configuration |

### Workload

| Key | Default | Description |
| --- | --- | --- |
| `replicaCount` | `1` | More than one requires an external storage backend; the chart refuses it on filesystem or sqlite where it can see the backend, and warns in the notes where it cannot (see [Storage and replicas](https://github.com/voxpupuli/vx-cadno/blob/main/docs/helm-chart/storage-and-replicas.md#storage-and-replicas)) |
| `strategy` | `{}` | Empty follows `persistence.enabled`: Recreate while the cadir is a ReadWriteOnce PVC, RollingUpdate (maxUnavailable 0, maxSurge 1) once the state is external. Set it explicitly to override either way. A map without `type` is refused, because Kubernetes would read it as RollingUpdate |
| `revisionHistoryLimit` | `10` | |
| `command` | `[]` | Overrides the container entrypoint |
| `args` | `[]` | Overrides the generated argument list outright |
| `extraArgs` | `[]` | Appended to the generated arguments |
| `env` | `{}` | Literal environment variables, as a map |
| `extraEnv` | `[]` | Environment variables in list form, for `valueFrom` |
| `envFrom` | `[]` | `configMapRef`/`secretRef` sources, verbatim |
| `resources` | 10m CPU / 96–128Mi | The memory limit is a hard cap and the footprint grows with the certificate count; raise it before a growing inventory reaches it. The launcher also divides this ceiling across the three vx-cadno processes. It claims 90%, giving the launcher 8Mi, the signer 24Mi and the frontend the remainder (83.2Mi at the 128Mi default). Where this limit is the ceiling, 63Mi is the smallest whole MiB that divides: **below it nothing is divided and no process gets a memory limit at all**, so lowering this value past the default disables the mechanism rather than tightening it. A `GOMEMLIMIT` set via `env`, by contrast, replaces this limit as the ceiling, and one too small to divide stays in force on all three processes, the whole of it each. See [sizing](https://github.com/voxpupuli/vx-cadno/blob/main/docs/helm-chart/storage-and-replicas.md#sizing) |
| `configChecksumAnnotation` | `true` | Roll the pods when the rendered config changes. Inert when `existingConfigMap` is set |
| `podAnnotations` / `podLabels` | `{}` | |
| `deploymentAnnotations` | `{}` | Annotations on the Deployment rather than the pods |
| `podSecurityContext` | non-root uid/gid 65532, `fsGroup` 65532, `RuntimeDefault` | |
| `securityContext` | no privilege escalation, read-only rootfs, all capabilities dropped | |
| `livenessProbe` / `readinessProbe` / `startupProbe` | probes on `/healthz/*` | Set `enabled: false` to drop one; other keys are the probe spec. `httpGet.scheme` defaults to HTTPS or HTTP to match whether vx-cadno has a certificate. `startupProbe.failureThreshold x periodSeconds` is the entire budget vx-cadno gets before the probe path is served. The default 60s does not cover `CA.Init`'s worst case (two `internal/ca.LockTimeout` waits plus CA key generation); raise it if you run several replicas against a fresh shared backend, where both locks can be contended. **With `config.serving_cert` the window also has to cover issuing that certificate.** Issuing runs after Init and before the listener binds. It is bounded at one further `LockTimeout` plus the store read that follows it (up to 30s for a Secret store). So raise the window when self-provisioning, particularly against a remote key provider or a Secret store. **On a SQL backend the window also contains the schema migration**, bounded at `config.sql_migration_timeout_sec` (600s by default) and spent in milliseconds when the schema is current. For the first start of an upgrade that adds a migration on a large inventory, raise the window past that bound, or a migration that runs longer is cut off and restarted. **Two starts also rewrite every stored certificate's index row inside Init**: the first after a backend migration, and the first after adding a digest to `config.status_fingerprint_algorithms`. Raise the window for that start on a large fleet; see [Status fingerprints](https://github.com/voxpupuli/vx-cadno/blob/main/docs/configuration.md#status-fingerprints) |
| `lifecycle` | `{}` | |
| `terminationGracePeriodSeconds` | `30` | Must exceed `shutdown_timeout_sec` by ≥ 3s |
| `nodeSelector` / `tolerations` / `affinity` | `{}` / `[]` / `{}` | |
| `topologySpreadConstraints` | one soft constraint per hostname | A constraint with no `labelSelector` gets this release's own selector, and `matchLabelKeys: [pod-template-hash]` so a rollout counts only the incoming ReplicaSet. Set `matchLabelKeys` on the constraint, even to `[]`, to keep your own |
| `priorityClassName` / `runtimeClassName` / `schedulerName` | `""` | |
| `dnsPolicy` / `dnsConfig` / `hostAliases` | `""` / `{}` / `[]` | |
| `enableServiceLinks` | `false` | Keep false: a Service named `vx-cadno` would set `VX_CADNO_PORT=tcp://…`, which vx-cadno refuses as a port. Refused at install when it is this release's own Service |
| `automountServiceAccountToken` | `null` | `null` mounts the token when the pod needs the API, and whenever the chart cannot tell. The pod needs the API for Kubernetes export (`kubernetesExport.enabled` or `config.kubernetes_export.targets`), for a managed certificate or vx-cadno's own serving certificate in a Secret (`config.managed_certs` or `config.serving_cert` with a `store.secret`), or for OpenBao Kubernetes auth (`config.openbao.auth_method`, `VX_CADNO_OPENBAO_AUTH_METHOD` in `env`/`extraEnv`, or `--openbao-auth-method=kubernetes` in `extraArgs`). The chart cannot tell with `existingConfigMap`, `args`, `envFrom`, a `--config` in `extraArgs`, an `extraEnv` `valueFrom` for that variable, or a bare `--openbao-auth-method` in `extraArgs`. See [the guide](https://github.com/voxpupuli/vx-cadno/blob/main/docs/helm-chart.md) for the full table |
| `initContainers` / `extraContainers` | `[]` | Templated, so they can reference `.Values` |
| `extraVolumes` | `[]` | Templated |
| `extraVolumeMounts` | `[]` | Passed through as written |
| `serviceAccount.create` | `true` | |
| `serviceAccount.name` | `""` | Required when `create` is false and the chart renders the export Role (export configured, with `kubernetesExport.rbac.create`) or the managed-certificate Role (a Secret store, with `managedCerts.rbac.create`). The chart refuses to bind either Role to the namespace's `default` account |
| `serviceAccount.annotations` / `.labels` | `{}` | |

### Service

| Key | Default | Description |
| --- | --- | --- |
| `service.type` | `ClusterIP` | |
| `service.port` | `443` | Service port mapped to the container's `https` port |
| `service.annotations` / `.labels` | `{}` | |
| `service.ipFamilyPolicy` | `""` | `SingleStack`, `PreferDualStack`, or `RequireDualStack` |
| `service.ipFamilies` | `[]` | e.g. `[IPv6, IPv4]` to make IPv6 primary |
| `service.clusterIP` / `.externalIPs` | `""` / `[]` | |
| `service.externalTrafficPolicy` / `.internalTrafficPolicy` | `""` | |
| `service.trafficDistribution` | `""` | e.g. `PreferClose` |
| `service.sessionAffinity` / `.sessionAffinityConfig` | `""` / `{}` | |
| `service.publishNotReadyAddresses` | `false` | |
| `service.loadBalancerIP` / `.loadBalancerClass` / `.loadBalancerSourceRanges` | `""` / `""` / `[]` | LoadBalancer only |
| `service.allocateLoadBalancerNodePorts` | `null` | LoadBalancer only |
| `service.nodePort` / `.metricsNodePort` | `""` | NodePort/LoadBalancer only |
| `service.appProtocol` | `""` | |
| `service.extraPorts` | `[]` | |

### Ingress

vx-cadno terminates TLS itself and authenticates agents by client
certificate, so the controller **must** pass TLS through untouched.

| Key | Default | Description |
| --- | --- | --- |
| `ingress.enabled` | `false` | |
| `ingress.className` | `""` | |
| `ingress.annotations` / `.labels` | `{}` | Where the controller's ssl-passthrough annotation goes |
| `ingress.backendPort` | `https` | `https` or `metrics`; `metrics` requires `metrics.enabled` |
| `ingress.hosts` | one example host | `[{host, paths: [{path, pathType}]}]`; `host` is templated |
| `ingress.tls` | `[]` | Templated |

### Gateway API

| Key | Default | Description |
| --- | --- | --- |
| `gateway.tlsRoute.enabled` | `false` | TLS passthrough: preserves client certificates, and the right choice for vx-cadno |
| `gateway.tlsRoute.apiVersion` | `gateway.networking.k8s.io/v1` | Served by Gateway API 1.5.0 and later. Set `gateway.networking.k8s.io/v1alpha2` for 1.4 and earlier |
| `gateway.tlsRoute.parentRefs` | `[]` | Templated |
| `gateway.tlsRoute.hostnames` | `[]` | Templated. Required when the route is enabled, except with `v1alpha2` |
| `gateway.tlsRoute.backendPort` | `https` | `https` or `metrics`; `metrics` requires `metrics.enabled` |
| `gateway.tlsRoute.rules` | `[]` | Replaces the generated rule |
| `gateway.tlsRoute.annotations` / `.labels` | `{}` | |
| `gateway.httpRoute.*` | as above | Terminates TLS at the Gateway, so mTLS endpoints stop authenticating; `apiVersion` defaults to `gateway.networking.k8s.io/v1` |

### Network policy

| Key | Default | Description |
| --- | --- | --- |
| `networkPolicy.enabled` | `false` | |
| `networkPolicy.apiAccess` | `any` | `any` (every pod in the cluster), `namespace`, or `none`. No mode admits agents outside the cluster: add an `ipBlock` rule to `extraIngress` for them |
| `networkPolicy.metricsNamespaces` | `[monitoring]` | Namespaces allowed to scrape the exporter |
| `networkPolicy.egress.enabled` | `false` | Adds an Egress policy; DNS to `egress.dns.to` is always allowed |
| `networkPolicy.egress.dns.to` | the `k8s-app: kube-dns` pods in `kube-system` | NetworkPolicy peers that DNS (port 53, UDP and TCP) may reach. Change it when the resolver is elsewhere: a node-local cache, a provider's resolver, `dnsPolicy: Default` (refused while this names only kube-dns), or DNS pods labelled otherwise. An empty list allows any destination |
| `networkPolicy.egress.rules` | `[]` | Everything the **pod** reaches, sidecars included. That is your storage backend, OpenBao if the key lives there, anything `initContainers`/`extraContainers` fetch, and the API server when `kubernetesExport` is in use or a managed certificate or `config.serving_cert` uses a Secret store (OpenBao's kubernetes auth needs no API egress). DNS is covered by `egress.dns.to` |
| `networkPolicy.extraIngress` | `[]` | Further ingress rules, templated: an `ipBlock` for off-cluster agents, for instance |

### Availability

| Key | Default | Description |
| --- | --- | --- |
| `podDisruptionBudget.enabled` | `false` | |
| `podDisruptionBudget.minAvailable` | `1` | Ignored when `maxUnavailable` is set |
| `podDisruptionBudget.maxUnavailable` | `""` | `0` is honoured (block every voluntary eviction), not treated as unset |
| `podDisruptionBudget.unhealthyPodEvictionPolicy` | `""` | `IfHealthyBudget` or `AlwaysAllow` |
| `autoscaling.enabled` | `false` | Requires an external storage backend: the chart refuses a `maxReplicas` above 1 on filesystem or sqlite where it can see the backend, and warns in the notes where it cannot. Also requires at least one of `targetCPUUtilizationPercentage`, `targetMemoryUtilizationPercentage` or `metrics`; the chart refuses an install with none set |
| `autoscaling.minReplicas` / `.maxReplicas` | `2` / `6` | The chart refuses a `minReplicas` above `maxReplicas` |
| `autoscaling.targetCPUUtilizationPercentage` | `80` | |
| `autoscaling.targetMemoryUtilizationPercentage` | `""` | |
| `autoscaling.metrics` / `.behavior` | `[]` / `{}` | |

### Extra objects

| Key | Default | Description |
| --- | --- | --- |
| `extraObjects` | `[]` | Arbitrary manifests rendered with the release; each is templated |

## Development

The fixtures in `ci/` are rendered and schema-checked on every pull
request, and the `config.yaml` each renders is strict-decoded against the
server's schema, which refuses an unknown key. They are excluded from the
packaged chart.

```console
$ mage chart:version    # Chart.yaml tracks internal/version
$ mage chart:lint       # helm lint, once per fixture
$ mage chart:validate   # render everything, check against Kubernetes schemas and the server's config keys
$ mage chart:test       # assert what it renders, and that the guards refuse
$ mage chart:package    # write dist/vx-cadno-<version>.tgz
```

`chart:validate` needs `helm` and
[`kubeconform`](https://github.com/yannh/kubeconform) on `PATH`.
