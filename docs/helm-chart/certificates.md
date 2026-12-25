# Admin access, autosigning and certificates

For operators running the Helm chart. Back to [Deploying with Helm](../helm-chart.md).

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
image](../helm-chart.md#choosing-an-image)); a statically linked plugin runs in either.

vx-cadno refuses to run a plugin that anyone but root or its own user could
replace (see [the autosign executable's path](../configuration.md#the-autosign-executables-path)).
A ConfigMap or Secret volume of its own passes, provided the plugin file is not
group- or world-writable. The kubelet owns the volume as root and mounts it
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
than 5.8, vx-cadno cannot recognise the volume's root, so it refuses a plugin
mounted as a whole volume. Mount the plugin with `subPath` into a root-owned
directory instead (not under `configMount`, itself a ConfigMap volume root),
which passes the check without turning it off: see
[the autosign executable's path](../configuration.md#the-autosign-executables-path).

A plugin does not hold up the readiness probe, the agents' authenticated
requests or the metrics scrape while it runs. Each CSR it is deciding does wait
for it, and each vx-cadno process runs at most 8 at once, so a slow plugin
delays enrolment for every node that submits behind it. vx-cadno kills a
plugin after 30 seconds, along with anything it started that has not left its
process group.
Keep it fast, and read standard input to the end first; see
[autosigning](../configuration.md#autosigning) and
[concurrent autosign runs](../configuration.md#concurrent-autosign-runs).

## Kubernetes export

Publishing the CA certificate and CRL into Secrets and ConfigMaps for other
workloads (see [Kubernetes export](../kubernetes-export.md)) needs three things:
the config, the RBAC, and a mounted ServiceAccount token. The chart handles all
of them from one block.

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
to the target names when the chart can read them. `create` cannot be narrowed by
name at all, because the object has no name when the API server authorises the
request. `create` on Secrets is a wider permission than it looks: it lets the holder create a `kubernetes.io/service-account-token` Secret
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
or defaults to the release namespace, which the Role always covers. Listing the
named ones under `rbac.namespaces` therefore covers every export vx-cadno can
make.

The refusal applies only when the chart creates the export RBAC. With
`rbac.create: false` it creates none, so neither the scope nor the opt-in has
any effect, and the Role or ClusterRole you bind yourself is yours to scope.

An install that allows the grant prints a warning in the post-install notes,
which `helm template`, Argo CD and Flux never show
([why the refusal is separate](../development/design-notes.md#cluster-wide-secret-creation-refused-at-install)).

The chart mounts the ServiceAccount token automatically when the pod needs the
Kubernetes API, and leaves it unmounted otherwise. These are the inputs it counts
as enabled, some because it can see the setting and the rest because it cannot
see far enough to rule it out:

| Input | Why it mounts |
| --- | --- |
| `kubernetesExport.enabled`, or `config.kubernetes_export.targets` | Export is configured, so the exporter needs the API |
| `config.managed_certs` with a `store.secret` | A managed certificate is kept in a Secret, so vx-cadno reads and writes it. A file store needs nothing and mounts nothing |
| `config.serving_cert` with a `store.secret` | vx-cadno's own serving certificate is kept in a Secret, read and written the same way |
| `config.openbao.auth_method: kubernetes` | The key provider authenticates with the pod's own token |
| `VX_CADNO_OPENBAO_AUTH_METHOD: kubernetes` in `env` or `extraEnv` | Environment variables outrank the config file, so the chart reads those two values too. An empty value is ignored, as vx-cadno ignores it |
| `--openbao-auth-method=kubernetes` in `extraArgs` | Arguments outrank both, and `extraArgs` is appended to the argv the chart builds, so it is readable |
| An `extraEnv` entry for that variable fed by `valueFrom` | The chart cannot read which method the Secret names, so it assumes the one needing a token |
| A bare `--openbao-auth-method` in `extraArgs`, with the value in the next element | The chart does not reassemble the separated form, so it assumes the same |
| `existingConfigMap`, `args` or `envFrom` | Each can configure either feature somewhere the chart does not read at all |
| A `--config` in `extraArgs` | The chart renders its own `--config` and appends `extraArgs` after it, so a second one wins and vx-cadno reads a file the chart never saw |

`automountServiceAccountToken` forces the decision either way.

## Managed certificates

`config.managed_certs` makes vx-cadno issue and renew certificates for OpenVox
components. The entries themselves are server configuration rather than chart
values; see [managed certificates](../configuration.md#managed-certificates).

The chart's part in it is derived from those entries rather than repeated in
values. A Secret store also makes the chart mount the ServiceAccount token (see
[Kubernetes export](#kubernetes-export)) and print notes after the install. The
RBAC is one Role and RoleBinding per namespace some
entry's Secret lives in, granting `get` and `patch` narrowed by `resourceNames`
plus an unnarrowable `create`. That is a separate Role from the export's,
because the export needs neither `get` nor those namespaces.

**`config.serving_cert` feeds the same Role.** vx-cadno's own serving
certificate (see [vx-cadno's own serving
certificate](../configuration.md#vx-cadnos-own-serving-certificate)) is a second
source of Secret targets. It needs the same grant for the same reason, so its
Secret joins the list rather than getting a Role of its own. Two entries whose
Secrets share a namespace share one Role. The difference is what a refusal costs: a component certificate vx-cadno
cannot write is retried on the next pass, while the serving certificate is what
the listener presents, so vx-cadno needs it to start.

**Those namespaces must already exist.** They come out of `config.managed_certs`
and `config.serving_cert` rather than from a values key, so the chart has no
list to create them from and does not try. An install naming a namespace that
does not exist fails on the Role. Create them first, or point the entries at
namespaces the release already owns.

A `files` store needs something from the chart too, though not RBAC: the pod
runs with `readOnlyRootFilesystem: true`, so the directory a file store writes
to must be a writable volume you mount yourself through `extraVolumes` and
`extraVolumeMounts`. In Kubernetes a Secret store is almost always the better
fit: it needs no volume, and something else in the cluster can consume it.

**That paragraph is about `config.managed_certs` only.** A `config.serving_cert`
file store is checked at install time and has to satisfy three rules. The chart
can enforce only the first two, and those only where it can see the whole
configuration (see [How the chart is configured](../helm-chart.md#how-the-chart-is-configured)).

1. **Under `persistence.mountPath`**, which is the volume it can see. Refused at
   install.
2. **Outside `config.cadir`**, which vx-cadno reserves against every file
   store. Refused at install. The chart sets `cadir` to the mount by default, so
   the first two collide until `config.cadir` is narrowed.
3. **In a directory that already exists**, because vx-cadno will not create
   one. The chart cannot check this, because it does not know whether an
   `initContainer` of yours creates the directory. It is therefore discovered at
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
creates (rule 3 still applies to it). The same caveat, with the non-Kubernetes
wording, is under [vx-cadno's own serving
certificate](../configuration.md#vx-cadnos-own-serving-certificate).

```yaml
managedCerts:
  rbac:
    create: true
```

Nothing is rendered when no entry uses a Secret store (a file store talks to
nothing) or when the chart cannot read the configuration. Under
`existingConfigMap`, `args`, or a `--config` in `extraArgs` the chart knows
neither that a managed certificate exists nor what its Secret is called. Unlike
the export, no chart value would tell it, so it creates nothing rather than
granting `get` and `patch` on every Secret in scope. The
post-install notes say so, and say what to create by hand.

> **The Secret holding OpenVox Server's key is a vx-cadno admin credential**,
> because its certname is listed in `puppetServers` and a component certificate
> carries `clientAuth`. Give that Secret's namespace and RBAC the care you would
> give the CA key. The chart refuses to bind this Role to the namespace's
> default ServiceAccount for the same reason: it carries `get`, so every pod in
> the namespace could read those keys.
>
> **`create` reaches further than the Secrets it is for.** It cannot be narrowed
> by `resourceNames`, so it permits creating *any* Secret in those namespaces,
> including one of type `kubernetes.io/service-account-token` annotated for a
> ServiceAccount there, which the token controller then fills in. The Role is
> therefore bounded by its namespaces rather than by the names in its `get` and
> `patch` rules. Put managed certificates in namespaces vx-cadno is already
> trusted in, or pre-create every Secret, set `managedCerts.rbac.create: false`
> and bind a Role with `get` and `patch` alone.
