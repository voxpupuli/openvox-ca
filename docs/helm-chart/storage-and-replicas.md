# Storage and replicas

For operators running the Helm chart. Back to [Deploying with Helm](../helm-chart.md).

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
not stored anywhere.

A path in `config` that names somewhere on the volume does spell out the mount
point: a `cadir` subdirectory, a serving pair under `serving_cert.store.files`,
or a SQLite `sql_dsn`. A release whose `config` names paths under another mount point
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

It judges the backend vx-cadno will run with: `config.storage_backend`, then
`VX_CADNO_STORAGE_BACKEND` in `env` or `extraEnv`, then `--storage-backend` in
`extraArgs`. It cannot see that backend in these cases, and then installs and
warns in the notes instead:

- an `existingConfigMap`, `args`, `envFrom`, or a `--config` in `extraArgs`;
- the variable fed in from a Secret or ConfigMap, or through a `$(NAME)`
  reference;
- the flag with its value as a separate argument.

A backend a `command` wrapper exports is invisible to it as well,
but reads as the unset default and is refused as filesystem; set
`config.storage_backend` to match.

To run more than one replica, move the state into a shared backend (see
[storage backends](../storage-backends.md)) and turn persistence off: the
state is then no longer in `cadir`. A release that sets the backend's settings
but not `storage_backend` is refused at startup rather than run on that empty
`cadir`.

**`cadir` still holds private keys from
[server-side key generation](../storage-backends/server-side-keys.md#server-side-key-generation-and-the-uid),
on every backend.** `POST /generate`, and the offline `vx-cadno generate`
without `--key-out`, write them to `<cadir>/private/`. With persistence off that
is an `emptyDir`, and the keys are lost with the pod.

Before you scale out: a revocation reaches the other
replicas within `crl_sync_interval_sec` (60s by
default) rather than instantly, since each answers revocation checks from its own
copy of the CRL. See
[revocation across replicas](../configuration.md#revocation-across-replicas).
With `config.enable_ocsp` set, a certificate signed on one replica is likewise
reported `unknown` by the others until they reload the inventory into the index
their OCSP responder
answers from, within `ocsp_index_sync_interval_sec` (5m by default). See
[OCSP status across replicas](../configuration.md#ocsp-status-across-replicas).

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

## Sizing

The default memory limit is 128Mi, and it is a hard cap. vx-cadno's footprint
grows with the size of the fleet. It keeps a serial index and a cache of
pre-signed OCSP responses: one entry per known certificate for each hash
algorithm OCSP clients ask with (at most four, and usually one). Entries are
pruned only on revocation or expired-certificate cleanup. Crossing the limit is an OOMKill, and
with the Recreate strategy that persistence-enabled installs default to, that is
vx-cadno downtime. Raise `resources.limits.memory` before a growing inventory
reaches it: `sum by (pod) (process_resident_memory_bytes)` shows how close the
pod runs (see [one series per process](../metrics.md#one-series-per-process)).

You do not normally need to set `GOMEMLIMIT`. vx-cadno runs as three
processes: a launcher supervising an isolated signer and the frontend (see
[CA key security](../ca-key-security.md#process-isolation)). The launcher reads
the pod's **cgroup v2** memory ceiling and divides it between them with no
configuration at all, so the Go runtimes collect harder instead of hitting the
cgroup wall. On a cgroup v1 node nothing is derived and each process runs with no
Go memory limit; set `GOMEMLIMIT` explicitly there.

It does not claim the whole ceiling. `GOMEMLIMIT` bounds Go runtime memory only.
The binary's resident text, kernel memory charged to the cgroup and a
memory-backed cadir all count against the same limit from outside it. So the
launcher claims `config.memory_budget_percent` of the ceiling (default 90%) and
leaves the rest as headroom. **With `persistence.enabled: false` and the default
`emptyDir.medium: Memory` the cadir tmpfs shares that headroom**, and tmpfs pages
can be reclaimed only by swapping them out. On a small limit with a busy cadir, lower
`config.memory_budget_percent` or set `GOMEMLIMIT` explicitly.

If you do set it, **`GOMEMLIMIT` names the budget for the whole process tree**,
not for one process. An explicit value takes precedence over the cgroup ceiling
and is taken at face value: no headroom is withheld, because naming a number is
choosing your own. So set it at or just under `resources.limits.memory`, never
above it and never to a per-process share:

```yaml
resources:
  limits:
    memory: 256Mi
env:
  GOMEMLIMIT: 240MiB
```

The launcher and signer take fixed shares (`config.memory_reserve_launcher`,
`config.memory_reserve_signer`) and the frontend takes the remainder.

The signer's share is the one you can outgrow. Its startup peak is
fleet-proportional at roughly 420 bytes per certificate, or about 1,000 with
`config.status_fingerprint_algorithms` listing `SHA1` and `SHA512`, and
**raising `resources.limits.memory` does not reach it**. The share also carries
the Go runtime's own footprint, so the usable headroom in the 24MiB default is
nearer 16MiB. Past roughly 40,000 certificates, or 16,000 with both those
digests, raise `config.memory_reserve_signer` as well.
`go_memstats_heap_inuse_bytes{role="signer"}` against
`go_gc_gomemlimit_bytes{role="signer"}` shows how close it runs (see
[one series per process](../metrics.md#one-series-per-process)):

```yaml
resources:
  limits:
    memory: 256Mi
config:
  memory_reserve_signer: 128Mi
```

The raised limit is not optional. The ceiling has to leave the frontend at least
**24Mi** after both reservations, and a derived ceiling is scaled to 90% first.
A 128Mi signer reserve therefore needs roughly 178Mi before anything divides at
all. At the shipped 128Mi limit this setting alone would switch the whole
mechanism off.

A budget too small to leave the frontend a workable share is left undivided
rather than split into shares that would cause continuous GC. That case is
logged as a warning; a host that states no ceiling at all is logged at debug
level, since there is nothing to act on. `--single-process`
divides nothing either, because there is no tree to divide.

A `GOMEMLIMIT` the Go runtime cannot parse is not one of these cases: the runtime rejects it during
startup, before any of this runs, and the process dies with `fatal error:
malformed GOMEMLIMIT`.

Where `resources.limits.memory` is the ceiling, **63Mi** is the smallest whole
MiB that divides under the default reservations (the exact floor is 65244729
bytes), because a derived ceiling is scaled to 90% first. An explicit
`GOMEMLIMIT` is taken at face value, so its floor is lower; see
[memory budget](../configuration.md#memory-budget).

A ceiling too small to divide is left undivided, and what that leaves depends on
where it came from:

- Derived from `resources.limits.memory`, no process gets a limit at all, so the
  cliff is back.
- Taken from an explicit `GOMEMLIMIT`, it stays in force and all three processes
  apply the whole of it, each. The limit looks as though it is working and is
  counted three times over.

At the shipped 128Mi default the tree budget is 115.2Mi and the frontend's share
is **83.2Mi**, the launcher's 8Mi and the signer's 24Mi; the startup log line
reports all four. If that is tighter than your fleet needs, raise
`resources.limits.memory`: every byte above the two fixed reservations goes to
the frontend.

These three keys go under `config`; see
[memory budget](../configuration.md#memory-budget) for their grammar and defaults.

## Shutdown and drain

The 30-second default `terminationGracePeriodSeconds` nests vx-cadno's
25-second drain plus the supervisor's 3-second headroom. If you raise
`shutdown_timeout_sec`, raise the grace period to at least that plus three.
See [graceful shutdown](../configuration.md#graceful-shutdown).
