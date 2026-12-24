# File export

For operators who need the CA certificate and CRL as files on a host. Part of the [vx-cadno documentation](../README.md#documentation).

vx-cadno can keep local copies of its **CA certificate** and **CRL** current
on disk, for a consumer on the same host that reads them from a file: an
OpenVox Server compiler's `localcacert` and `hostcrl`, a trust bundle for
client-certificate checks held by a reverse proxy, or anything else that wants
a PEM file rather than an HTTP request.

- Any number of targets, each a file holding **one** material: the CA
  certificate or the CRL.
- Each target can hold the stored chain verbatim (the default), the CA
  certificate alone or the CA certificate's own CRL alone, or (for the
  certificate) the root alone.
- Every target is compared with storage on an interval (**every minute** by
  default, configurable up to five minutes) and rewritten only when it differs.

The feature is **disabled by default**; it activates only when at least one
target is configured.

## When you need it

**Where OpenVox Server runs on the same host as vx-cadno, export the CRL**,
whatever the backend. If that host also runs an agent, OpenVox Server gets the
CRL without an export, but a revocation can take about a day to reach it, and
the export makes that a minute. If the host runs no agent, OpenVox Server does
not see a revocation without the export. To set it up, follow [step 8 of the
migration guide](migrating-from-puppet-server.md#step-8-keep-openvox-servers-crl-current).

### How OpenVox Server gets its CRL

OpenVox Server checks the agents that connect to it against a file on its own
host, `/etc/puppetlabs/puppet/ssl/crl.pem` (Puppet's `hostcrl` setting), and not
against the CRL in the CA directory. An agent on that host uses the same file,
for its own connections. OpenVox Server picks up a change to the file without a
restart, but not a change behind a symbolic link. Three things can write it:

- **OpenVox Server's built-in CA** copied the CRL there each time it changed, on
  its own host only. It no longer does once you turn that CA off to use
  vx-cadno.
- **An agent on that host** fetches the CRL from vx-cadno, if its `ca_server`
  names vx-cadno. It does so on its first run after the file is older than
  `crl_refresh_interval`, which is one day by default. Set to `0`, it does so on
  every run.
- **A file export** writes it within a minute of a change, on vx-cadno's own host
  only.

What that means for a certificate you revoke depends on the host OpenVox Server
runs on:

| OpenVox Server runs on | With an agent on that host | Without one |
| --- | --- | --- |
| The same host as vx-cadno | Refused within about a day. An export makes it a minute; `crl_refresh_interval = 0` makes it the next agent run | Not refused, unless you export the CRL |
| Another host, such as a compiler | Refused within about a day, or after the next agent run with `crl_refresh_interval = 0`. An export cannot reach it | Not refused. Run an agent there, or fetch the CRL to that path yourself over the [HTTP API](api.md) |

The second row is not new with vx-cadno: the built-in CA never updated another
host either.

The packages' own links do not change this. On the **filesystem** backend the
packages link `/etc/puppetlabs/puppet/ssl/crl.pem` and
`/etc/puppetlabs/puppet/ssl/certs/ca.pem` into the CA directory, where nothing is
there already:

- An agent on the host keeps the same two files. On its first run after the CA
  certificate is a day old it replaces the links with copies, and refreshes those
  once a day by default (`crl_refresh_interval` and `ca_refresh_interval`).
- Without an agent the links stay, and lead to the current CRL, but OpenVox
  Server reads it again only when it restarts (checked with OpenVox Server
  9.3.0).

On a host that has OpenVox Server installed, the packages' provisioning warns at
each boot until a target names `crl.pem`.

A host with an agent and no OpenVox Server needs no export: the agent uses the
files only for its own connections, as it does on any other host.

`certs/ca.pem` matters less. It changes only when the CA certificate itself is
replaced, and the agent on that host then picks the new one up within a day.
Export it as well if no agent runs there.

An export and an agent can share a path. Both write what vx-cadno serves, so
neither undoes the other's work.

With **SQLite, PostgreSQL, MySQL, etcd or Redis** the CA certificate and CRL
live in the store, with no such files. Without this feature, the only way to
get a current CA certificate and CRL onto disk is to fetch them over the [HTTP
API](api.md) on a schedule of your own.

## Configuration

File export is **YAML-file only**: a list of targets has no flag or
environment-variable spelling. Add a `file_export` block to the config file:

```yaml
file_export:
  # How often every target is compared with storage, in seconds.
  # Optional; 0 or unset means 60. At most 300.
  interval_sec: 60

  targets:
    # The CRL chain, where OpenVox Server's hostcrl expects it.
    - path: /etc/puppetlabs/puppet/ssl/crl.pem
      material: crl

    # The CA bundle, where localcacert expects it.
    - path: /etc/puppetlabs/puppet/ssl/certs/ca.pem
      material: cert

    # The CA certificate alone, without its ancestors.
    - path: /srv/trust/vx-cadno.pem
      material: cert
      scope: self
```

| Key | Required | Meaning |
| --- | --- | --- |
| `interval_sec` | no | Seconds between syncs. `0` or unset means 60, which matches `crl_sync_interval_sec`'s default. Refused when negative or above 300 (see [alerting](#metrics-and-alerting)). |
| `targets[].path` | yes | Absolute path of the file. Its directory must already exist. |
| `targets[].material` | yes | `cert` or `crl`, in lower case. |
| `targets[].scope` | no | `chain` (default): the stored bundle or CRL chain verbatim, which is what the HTTP endpoints serve. `self`: the CA certificate alone, or the CA certificate's own CRL. `root`: the last certificate in the bundle, the trust anchor; certificates only. The same words mean the same blocks as `cert_scope` and `crl_scope` in the [Kubernetes export](kubernetes-export.md). |

The block is validated before the server starts serving, and before it forks
under `--daemon`, so a mistake is refused where you can see it. Besides the
checks the table implies, a configuration is refused when:

- two targets name the same file (after cleaning the path);
- a target is inside `cadir`, or is one of vx-cadno's own files (`ca_cert_file`,
  `ca_key_file`, `crl_chain.file`, `tls_cert`, `tls_key`, a `client_ca` anchor or
  CRL, the config file itself, and the rest of the set the
  [managed-certificate path check](configuration.md#managed-certificates)
  reserves);
- a target is a file a managed certificate or vx-cadno's
  [serving certificate](configuration.md#vx-cadnos-own-serving-certificate)
  writes. Two writers on one file would undo each other on every pass.

That check compares paths as written, not the files they resolve to, so a
target reached through a symlinked directory is not caught. It is a guard
against typos, not a sandbox; directory permissions are what keep the export
out of places it should not be.

The block is read at startup. Changing it needs a restart; `SIGHUP` does not
reload it.

## How it works

Every running instance syncs its own configured files. That includes every
replica on a shared backend, because each host needs its own copy. Only the
process that serves HTTP runs the export. By default vx-cadno runs as separate
processes (see [process isolation](ca-key-security.md#process-isolation)): the
export runs in the frontend, which serves HTTP, never in the signer, which holds
the CA key. No lock is taken. Two instances on one host writing the same path
converge, since each write atomically renames the same content into place.

A sync reads the CA certificate and CRL from storage and, for each target,
compares the selected material with the file:

- **A regular file that already holds it** is left alone. It is not rewritten,
  and its mode, owner and timestamps stay whatever you made them.
- **A missing file, or one that differs,** is replaced: the new content goes to
  a temporary file beside it, created with mode `0644`, flushed to disk, and
  renamed over the path. A reader sees the old file or the new one, never a
  partial one. The replacement is a new file, so a mode or owner you set by hand
  on the old one does not carry over. The CA certificate and CRL are public;
  `0644` reflects that, and the export never writes key material.
- **A symbolic link** is replaced by a regular file, and a warning names where
  it pointed. Nothing is ever written *through* a link, dangling or not: the
  rename replaces the link itself. This is the expected case when you point the
  export at a path the packages had linked into the CA directory.
- **Anything else** at the path (a directory, a FIFO, a device) is refused and
  left in place. A FIFO is never read, since reading one would block the export,
  and the comparison judges the file it actually opened, so a FIFO or link
  swapped in after the check is refused too.

The export does not create directories, change the mode or owner of an existing
file, or remove a file.

A revocation therefore reaches the file within one interval, whichever replica
made it: the same bound `crl_sync_interval_sec` puts on a revocation reaching
another replica's own checks
([why it polls](development/design-notes.md#polling-in-the-file-export)).

### When a write fails

**The previous file is kept**
([why](development/design-notes.md#keeping-a-stale-exported-file)). A stale CRL copy is a problem, because Puppet's
default `certificate_revocation = chain` fails closed once the copy passes its
NextUpdate. On the default `crl_validity_days` (30, re-signed when 10 remain) a
copy that stops updating still has days of validity left. The export logs the
failure at `WARN` (`File export failed for target`, naming the path), counts
it, and tries again on the next interval. vx-cadno keeps serving.

The same applies when the material cannot be read from storage: a CRL that
cannot be read fails only the CRL targets, and an empty material is never
written.

A write that the kernel does not return from (a network filesystem that has
stopped answering, for example) blocks the export until it does, and holds up
shutdown with it. The alert below reports the first, because nothing is
confirmed current while it lasts. The second ends when the launcher kills the
serving process, after the drain budget plus 3 seconds (28 seconds by default),
or at the service manager's stop timeout if that comes first or under
`--single-process`.

### Under systemd

The shipped unit runs with `ProtectSystem=strict`, which makes everything
outside the CA directory read-only to vx-cadno. Grant each target's directory
with a drop-in, as [running under systemd](systemd.md#installing-the-unit)
describes for `cadir`:

```ini
# /etc/systemd/system/vx-cadno.service.d/file-export.conf
[Service]
ReadWritePaths=-/etc/puppetlabs/puppet/ssl -/srv/trust
ReadOnlyPaths=-/etc/puppetlabs/puppet/ssl/private_keys
```

That covers all three targets in the example above: `/etc/puppetlabs/puppet/ssl`
holds `crl.pem` and, below it, `certs/ca.pem`. If you export only `crl.pem`, add
`-/etc/puppetlabs/puppet/ssl/certs` to the `ReadOnlyPaths=` line, so that the CA
certificate this host's agent trusts stays read-only to vx-cadno.

The writable path has to be the
**directory**, not the file: each write creates a temporary file beside the
target and renames it into place. Then apply the drop-in; the running service
keeps its old mounts until it is restarted:

```console
$ sudo systemctl daemon-reload
$ sudo systemctl restart vx-cadno
```

Without the drop-in every sync that needs to write fails with a read-only
filesystem error, and the alert below fires. A target whose file already holds
the current material still counts as a success until the material changes.

Keep the `-` in front of each path. It tells systemd to skip a path that does
not exist, so a directory missing on one host fails only the export that
needed it. Without it, systemd refuses to start vx-cadno at all (status
`226/NAMESPACE`), which is a much larger failure than the one the export is
designed to have (systemd 257).

The drop-in lifts systemd's read-only mount and nothing more. The shipped unit
runs as `User=puppet`, so each target's directory must also let that user
create files in it, as a [managed certificate's `files`
store](configuration.md#managed-certificates) does. A write needs both the
drop-in and that permission, and fails if either is missing. On a host where
openvox-agent created `/etc/puppetlabs/puppet/ssl` and `certs/` as root, making
them writable by `puppet` hands that account the agent's own trust anchor,
which is a decision to take knowingly (see [why `puppet` and not a private
account](systemd.md#why-puppet-and-not-a-private-account)). A directory of
vx-cadno's own avoids the question.

`ReadWritePaths=` lifts the read-only mount for the whole tree below each path,
so granting `/etc/puppetlabs/puppet/ssl` alone would leave only file
permissions between vx-cadno's user and everything else in it, the host's own
agent key included. The `ReadOnlyPaths=` line puts `private_keys/` back under
the read-only mount: systemd applies the deeper path, whichever order the two
lines are in (systemd 257). If a
[`serving_cert`](configuration.md#vx-cadnos-own-serving-certificate) or managed
certificate `files` store writes under `private_keys/` or `certs/`, leave that
directory out of the line, or the store cannot be written. For `serving_cert`,
vx-cadno then refuses to start. Where your consumer allows it, a directory that holds
nothing else is simpler still.

### Under Kubernetes

The chart runs vx-cadno with `readOnlyRootFilesystem: true`, so a target's
directory must be a writable volume: add it with `extraVolumes` and
`extraVolumeMounts`, as a managed certificate's `files` store needs (see
[deploying with Helm](helm-chart.md)). Mount the same volume in whichever
container reads the file. Inside a cluster the
[Kubernetes export](kubernetes-export.md) is usually the better fit: it puts the
material in a Secret or ConfigMap that any pod can mount.

## Metrics and alerting

When the [Prometheus exporter](metrics.md) is enabled, each sync of each target
is counted in `vx_cadno_file_export_syncs_total{path,result}`, and per-target
`last_success_timestamp_seconds` and `last_error_timestamp_seconds` gauges
record the most recent outcomes. A success means the file was confirmed to
hold the current material, whether or not it had to be rewritten, so
`time() - vx_cadno_file_export_last_success_timestamp_seconds` is how stale
the file may be.

The [monitoring mixin](https://github.com/voxpupuli/vx-cadno/tree/main/mixin)
ships one alert, `VxCadnoFileExportStale` (warning). It fires when a target
has not been confirmed current for more than ten minutes and stays so for five
more, or when a target has not succeeded once in the five minutes since vx-cadno
started. It covers failed writes, failed storage reads and a write that never
returns alike, because all three stop `last_success` from moving. vx-cadno
publishes `syncs_total` at zero for every target before the first sync, which
is what lets the alert see a target that has never succeeded.

`interval_sec` is capped at 300 so that the ten-minute threshold always spans
at least two attempts.

## Operational notes

- **Each host is its own case.** A replica that cannot write its files says so
  on its own `instance` label; the others are unaffected.
- **A hand edit is undone** on the next sync, and so is a copy restored from a
  backup that differs from storage. That is the point: the export makes the
  file match storage, and storage is the source of truth.
- **Removing a target from the configuration leaves its file in place.** The
  export never deletes. Remove the file yourself if nothing should read it, or
  it will go stale without anything reporting it.
