# Kubernetes export

For operators running vx-cadno inside Kubernetes. Back to the
[README](../README.md).

vx-cadno can optionally publish the CA certificate, the CRL or both into one or
more Kubernetes Secrets and ConfigMaps. Other workloads in the cluster can then
mount them directly (e.g. as a trust bundle or for CRL distribution) instead of
fetching them over the HTTP API or sharing a storage volume.

- Any number of targets, each a Secret or a ConfigMap.
- Each target may carry the CA cert, the CRL, or both (PEM only).
- The data keys, name, namespace, labels, annotations, and a Secret's `type`
  field are all configurable.
- CRL-bearing targets are re-exported whenever the CRL changes (revoke,
  delayed supersession, reissue, background refresh, expired-cert cleanup, and
  a change to the upstream chain from `crl_chain.urls` or `crl_chain.file`).
  The [delayed-supersession](configuration.md#delayed-supersession) sweep
  revokes a large backlog in steps of up to 100 certificates and changes the CRL
  once per step, so it re-exports once per step too.
  All targets are also reconciled once at startup.

The feature is disabled by default; it activates only when at least one
target is configured.

## How it works

The exporter runs inside the vx-cadno pod and talks to the Kubernetes API
using the pod's in-cluster ServiceAccount credentials. It is therefore only
available when vx-cadno itself runs inside a Kubernetes cluster.

Objects are reconciled with **server-side apply** (field manager `vx-cadno` by
default), which makes every export idempotent: each one creates the object if it
is missing or updates it. It also lets
vx-cadno co-exist with other managers of the same object. Apply uses `force`,
so fields owned by the exporter are reclaimed if something else overwrites them.

Every managed object carries the label `app.kubernetes.io/managed-by: vx-cadno`
so you can find the objects vx-cadno owns. **It does not
distinguish them from a [managed certificate](configuration.md#managed-certificates)
Secret, nor from the Secret holding [vx-cadno's own serving
certificate](configuration.md#vx-cadnos-own-serving-certificate)**. Both carry the
same label, and both hold a private key nothing else has a copy of (a
component's, or the one vx-cadno's listener presents). So this is a safe
selector to list with and not to delete
with:

```sh
kubectl get secret,configmap -A -l app.kubernetes.io/managed-by=vx-cadno
```

Each replica runs its own exporter; because writes go through server-side apply,
concurrent exports from multiple replicas are safe.

## Configuration

Kubernetes export is YAML-file only: its nested structure (a list of targets,
each with labels and annotations) does not map cleanly onto flags or environment
variables. Add a `kubernetes_export` block to the config file. With
the Helm chart, set its [`kubernetesExport` values](helm-chart/certificates.md#kubernetes-export)
instead, which write this block, the RBAC and the ServiceAccount token mount.
However you deploy, the pod needs its ServiceAccount token mounted.

```yaml
kubernetes_export:
  # Server-side apply field manager. Optional; default "vx-cadno".
  field_manager: vx-cadno

  targets:
    # A Secret holding both the CA cert and the CRL.
    - kind: Secret              # "Secret" or "ConfigMap" (required; case-insensitive)
      metadata:
        name: vx-cadno-trust    # required
        namespace: puppet       # optional; defaults to the pod's own namespace
        labels:
          app.kubernetes.io/part-of: puppet
        annotations:
          example.com/owner: platform-team
      type: Opaque              # Secret only; optional (see "Secret type" below)
      cert: true                # include the CA certificate (default false)
      crl: true                 # include the CRL (default false)
      cert_key: ca.crt          # data key for the cert; default "ca.crt"
      crl_key: ca.crl           # data key for the CRL; default "ca.crl"
      cert_scope: chain         # "chain" (default), "self" or "root"
      crl_scope: chain          # "chain" (default) or "self"

    # A ConfigMap holding only the CRL, in a namespace of its own.
    - kind: ConfigMap
      metadata:
        name: vx-cadno-crl
        namespace: monitoring
      crl: true
      crl_key: ca_crl.pem
```

### Target fields

| Field | Applies to | Default | Notes |
| --- | --- | --- | --- |
| `kind` | both | none | `Secret` or `ConfigMap` (required; matched case-insensitively) |
| `metadata.name` | both | none | Object name (required) |
| `metadata.namespace` | both | pod's namespace | Resolved from the ServiceAccount mount when empty |
| `metadata.labels` | both | none | Merged with the mandatory `managed-by` label |
| `metadata.annotations` | both | none | Applied verbatim |
| `cert` | both | `false` | Include the CA certificate |
| `crl` | both | `false` | Include the CRL (at least one of `cert`/`crl` must be true) |
| `cert_key` | both | `ca.crt` | Data key for the cert |
| `crl_key` | both | `ca.crl` | Data key for the CRL (must differ from `cert_key`) |
| `cert_scope` | both | `chain` | `chain`, `self` or `root` (see below) |
| `crl_scope` | both | `chain` | `chain` or `self` |
| `type` | Secret | unmanaged | Secret `type` field; unset means the exporter does not own it (see below); rejected on ConfigMaps |

### Scopes

Once the CA certificate and the CRL can both be chains, a target has to say how
much of one it wants:

| Scope | Publishes |
| --- | --- |
| `chain` (default) | The stored bundle or CRL chain verbatim |
| `self` | Only the CA certificate, or the CA certificate's own CRL |
| `root` | The last certificate in the bundle, which is the trust anchor. Certificates only |

`root` publishes the last certificate in the stored bundle without inspecting
it, so it is only a *trust anchor* if the bundle you imported was a complete
chain ending at a self-signed root. `vx-cadno-ctl import` and `vx-cadno
import-ca-cert` both refuse a bundle that does not. A bundle placed in storage
by another route (`ca_cert_file`, or a cadir adopted as it is) is not checked,
and `root` on one that stops at an intermediate publishes that intermediate.

That fails closed rather than open (an intermediate grants strictly less trust
than the real root, and consumers trusting it fail to verify), but it fails, so
import the whole chain. For a Puppet agent that failure is not subtle and is not
confined to revocation. With `certificate_revocation = chain`, OpenSSL will not
end a path at a non-self-signed anchor at all, so the agent stops connecting
rather than checking less. See the note under
[Offline subcommands on the server binary](operator-cli.md#offline-subcommands-on-the-server-binary).

There is no `root` for CRLs, because a chain has no single anchor CRL: the
root's own is one of its members.

The default is `chain`: an unset scope publishes the stored blobs verbatim.
Narrowing is something you opt into, per target.

Opt in where a consumer wants exactly one block, such as a trust bundle that
should carry the CA certificate alone, or a CRL a consumer expects to parse as a
single list. The two scopes are applied independently, to different material, so
the number of certificates in the bundle governs `cert_scope` and tells you
nothing about `crl_scope`. For example, a deployment whose CA certificate is a
self-signed root has one certificate in its bundle, where `cert_scope` is a
no-op. That deployment can still hold a multi-block CRL blob from `import --crl-chain` or
from the `crl_chain` block (`crl_chain.urls` or `crl_chain.file`), where
`crl_scope` is not a no-op.

Setting `crl_scope: self` on a target that feeds agents doing full-chain
revocation checking drops every ancestor CRL from what they receive, which is
the material the `crl_chain` block exists to distribute. Under `chain` the value
is a multi-block PEM, which a consumer expecting exactly one CRL has to handle.

Exports and the HTTP endpoints therefore agree by default. `/certificate/ca` and
`/certificate_revocation_list/ca` always serve the full chain, because Puppet
agents need it, and an export target publishes the same thing until you narrow
it.

### Secret type

When `type` is set, the exporter owns the Secret's `type` field. When it is
omitted, the exporter does not manage `type` at all: the API server defaults a
newly-created Secret to `Opaque`, and the type of an existing Secret is left
untouched.

This lets vx-cadno co-maintain a Secret owned by another tool, for example a
`kubernetes.io/tls` Secret whose `tls.crt`/`tls.key` are pushed by Flux.
vx-cadno applies only the CRL (or cert) into a data key of its own and leaves
the type, and the other manager's keys, alone.

Do not set `type: kubernetes.io/tls` on a target that only carries the CA cert
or CRL: such a Secret must also contain `tls.crt` and `tls.key`, so the API
server would reject the apply.

Secret data is written under `data` (base64-encoded by the client), and
ConfigMap data as plain text under `data`. Re-exporting unchanged material is a no-op
([why](development/design-notes.md#exported-secret-data-under-data)).

## RBAC

The pod's ServiceAccount needs permission to create and server-side-apply the
target objects in each target namespace. The exporter only ever creates or
applies objects and never reads them, so `create` and `patch` are the only verbs
required (server-side apply is a `patch`):

```yaml
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: vx-cadno-export
  namespace: puppet
rules:
  - apiGroups: [""]
    resources: ["secrets", "configmaps"]
    verbs: ["create", "patch"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata:
  name: vx-cadno-export
  namespace: puppet
subjects:
  - kind: ServiceAccount
    name: vx-cadno             # the SA your vx-cadno pod runs as
    namespace: puppet
roleRef:
  kind: Role
  name: vx-cadno-export
  apiGroup: rbac.authorization.k8s.io
```

Create a `Role`/`RoleBinding` pair in **each** namespace you export into, or use
a `ClusterRole` with per-namespace `RoleBinding`s. Restrict the verbs and
resources to the minimum above.

The example covers only `puppet`, and the configuration above also exports to
`monitoring`. For that namespace, set `metadata.namespace: monitoring` on both
objects, but leave the subject's `namespace` as the one the vx-cadno pod runs
in.

Avoid binding these rules cluster-wide with a `ClusterRoleBinding`. `create`
cannot be restricted with `resourceNames`, and `create` on Secrets lets the
holder create a `kubernetes.io/service-account-token` Secret for any
ServiceAccount in scope, which the token controller then fills with a token for
that account. Bound cluster-wide, that is every ServiceAccount in the cluster,
`kube-system` included. The [Helm chart](helm-chart/certificates.md#kubernetes-export)
refuses to create its `rbac.scope: ClusterRole` grant for this reason unless
`kubernetesExport.rbac.allowClusterWideSecretCreate` is `true`.

## Behaviour and failure handling

- The export is auxiliary: if the Kubernetes client cannot be constructed
  (e.g. vx-cadno is not running in a cluster, or the namespace cannot be
  resolved), the error is logged and vx-cadno continues serving normally.
  - **This is true of the export alone.** A
    [managed certificate](configuration.md#managed-certificates) with a
    `store.secret` makes the same failure fatal at startup, because a component
    is waiting on a certificate that would never be issued.
  - So does [vx-cadno's own serving
    certificate](configuration.md#vx-cadnos-own-serving-certificate) with a
    `store.secret`, for a stronger reason still: vx-cadno has no certificate to
    present.
  - So with exports configured alongside either of those, vx-cadno refuses to
    start where it cannot build a client, rather than logging and carrying on.
- A failure applying one target is logged, and the other targets are still
  applied.
- A cert or CRL that cannot be read from storage fails only the targets that
  asked for that material: a CRL-only target is still applied when the CA
  certificate read fails, and vice versa. Every target still gets a result
  recorded either way, which is what the alerting below depends on.
- A cycle in which any target failed is retried two minutes later, and keeps
  being retried until one succeeds completely. Without that, the next attempt
  would wait for the next CRL update, which on a low-churn deployment can be
  weeks. That is long enough for a momentary storage blip to leave every target
  holding a stale CA certificate or CRL. The interval is fixed and not
  configurable.
- Because two minutes sits inside the fifteen-minute debounce on the mixin's
  alerts, a failure that clears on the first retry or two never pages. One that
  takes longer than the debounce to clear still does. The deliberate gap is a
  target that fails its first attempt but succeeds on retry *every* cycle. It
  never pages, because `last_success` always overtakes `last_error` within two
  minutes. Watch `vx_cadno_k8s_export_applies_total{result="error"}`, which
  counts every failed attempt whether or not a retry rescued it; see
  [metrics](metrics.md) for the query.
- Configuration is validated at startup; an invalid `kubernetes_export` block
  (bad `kind`, a `type` on a ConfigMap, neither `cert` nor `crl`, colliding
  keys, …) stops the server with a clear error.

## Metrics

When the [Prometheus exporter](metrics.md) is enabled, each apply attempt is
counted in `vx_cadno_k8s_export_applies_total{kind,namespace,name,result}`, and
per-target `last_success` / `last_error` timestamp gauges record the most
recent outcomes. Because export failures are only logged, alerting on these
series is the recommended way to catch a target that persistently fails. The
[monitoring mixin](https://github.com/voxpupuli/vx-cadno/tree/main/mixin) ships a `VxCadnoKubernetesExportFailing` alert
that fires while a target's most recent apply attempt failed.

That alert matches on the `last_error` gauge, so it can only report on a target
vx-cadno has recorded a result for. The mixin pairs it with
`VxCadnoKubernetesExportNotRunning`, which fires when a configured target's
`applies_total` has stayed at zero for thirty minutes. That means the export job
wedged before attempting anything, or never started at all.

"Never started" is covered because vx-cadno publishes those counters at zero
even when it gives up on the export. If the in-cluster client cannot be built,
or the pod namespace cannot be resolved, vx-cadno logs the error, carries on
serving, and still exports the zeroed counters. In that case readiness stays
green and the exported objects stop being updated. Only the alerts report it, so
deploy both
([why the zeros matter](development/design-notes.md#zeroed-export-counters)).

When the export never started, a target that relies on the pod namespace has an
empty `namespace` label on its counters. Whether the alert shows it blank depends
on the scrape. Under the chart's default ServiceMonitor (`honorLabels: false`),
`namespace` in the alert is the vx-cadno pod's own namespace. A started export's
target namespace appears in `exported_namespace`, which a never-started target
that relies on the pod namespace does not have. The alert's description prints
`namespace`, so read the `exported_namespace` label to find the export
namespace. The alert shows a blank namespace only where the scrape adds no
`namespace` label of its own.

A missing export namespace does *not* say which startup failure occurred: the
empty placeholder is used for both, including the case where the client could not
be built and the namespace file was never read. RBAC and the API server are
ruled out, since nothing was attempted. To tell the remaining causes apart, read
the `Kubernetes export disabled: failed to initialise client` line in vx-cadno's
log, which names the actual error.

## Limitations

- In-cluster ServiceAccount authentication only (no external kubeconfig).
- PEM encoding only (no DER).
- Objects are not deleted when a target is removed from the config; delete them
  manually.
  - They carry the `app.kubernetes.io/managed-by=vx-cadno` label, or
    `=openvox-ca` if v1.0.0-beta1 was the last release to export them (see
    [upgrading](upgrading/kubernetes.md#kubernetes-the-managed-by-label-and-field-managers)).
  - **That label alone is not a safe delete selector**: a
    [managed certificate](configuration.md#managed-certificates) Secret, and the
    one holding [vx-cadno's own serving
    certificate](configuration.md#vx-cadnos-own-serving-certificate), each carry
    the identical label. Each also holds a private key nothing else has a copy
    of.
  - Name the exported objects, or give them a label of your own under
    `metadata.labels` and select on that. See
    [uninstalling](helm-chart.md#uninstalling).
