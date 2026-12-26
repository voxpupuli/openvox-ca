# Running under systemd

`vx-cadno` speaks the systemd notification protocol ([`sd_notify(3)`](https://www.freedesktop.org/software/systemd/man/sd_notify.html)), so a unit can be `Type=notify` rather than `Type=simple`. That gives you four things:

- **`systemctl start` blocks until vx-cadno is actually serving**. That means storage is reachable, the CA certificate and key are loaded (bootstrapped on a first run) and the listener is accepting. Units ordered `After=vx-cadno.service` no longer race a cold start.
- **`systemctl status` says what vx-cadno is doing**, both during startup and while it runs.
- **`systemctl reload` re-reads the TLS keypair and the admin allow list** without dropping connections.
- **An optional watchdog** restarts vx-cadno if it has stopped making progress.

None of it needs configuration. The protocol is driven entirely by `$NOTIFY_SOCKET`, which systemd sets; without it every notification is a no-op, so the same binary behaves normally under a shell, another supervisor, or in a container.

## Installing the unit

A ready-to-use unit ships in every [release tarball](installing.md#release-tarballs), alongside the two binaries.

The copy in the repository, [`packaging/systemd/vx-cadno.service`](https://github.com/voxpupuli/vx-cadno/blob/main/packaging/systemd/vx-cadno.service), is a **template** rather than an installable file: its `ExecStart` carries a placeholder that is substituted per channel, because a tarball is extracted by hand into `/usr/local` and a package owns `/usr/bin`.

If you build from source, `mage build:unit /usr/local/bin` renders the unit to `dist/vx-cadno.service` and `mage build:all` puts the binaries in `bin/`. Install from those two paths instead of from an extracted tarball.

Download, verify and extract a tarball as [release tarballs](installing.md#release-tarballs) describes, then work through these steps from the extracted directory.

1. Create the `puppet` account, and install the binaries and the unit:

   ```console
   $ getent group puppet >/dev/null || sudo groupadd --system puppet
   $ getent passwd puppet >/dev/null || sudo useradd --system --gid puppet --home-dir /etc/puppetlabs/puppet --shell /usr/sbin/nologin puppet
   $ sudo install -m 0755 vx-cadno vx-cadno-ctl /usr/local/bin/
   $ sudo install -m 0644 vx-cadno.service /etc/systemd/system/
   ```

   The first two lines create the `puppet` account only where it does not exist yet, so they are safe on a host where OpenVox Server or an earlier run of this recipe already created it.

2. Write the configuration file and create the CA directory:

   ```console
   $ sudo install -d -m 0755 /etc/vx-cadno
   $ sudoedit /etc/vx-cadno/config.yaml   # your own file; see configuration.md
   $ sudo chown root:puppet /etc/vx-cadno/config.yaml && sudo chmod 0640 /etc/vx-cadno/config.yaml
   $ sudo test -e /etc/puppetlabs/puppet/ssl/ca || sudo install -d -o puppet -g puppet -m 0770 /etc/puppetlabs/puppet/ssl/ca
   ```

   **The `ssl/ca` line does nothing where that path already exists.** OpenVox Server makes it a symlink to its own CA directory, `/etc/puppetlabs/puppetserver/ca`. `install` would follow the symlink and change the owner and mode of the directory behind it. On such a host vx-cadno takes that CA over, so [disable OpenVox Server's own CA service](migrating-from-puppet-server.md#step-6-disable-the-built-in-ca) before step 4 starts vx-cadno. [The two must not both write to one CA directory](#one-instance-per-ca-directory).

   The tarball has no configuration file, so write one (see the [example](configuration.md#config-file)). Make it **0640 root:puppet**, because the service only needs to read it and it can hold credentials: `etcd_password`, `redis_password`, `redis_sentinel_password`, or a `sql_dsn` with a password in it. vx-cadno auto-detects that path, so the unit passes no `--config` and `VX_CADNO_CONFIG` still works in a drop-in.

   **Set `cadir` to `/etc/puppetlabs/puppet/ssl/ca`**, which is the one writable path the unit grants (`ReadWritePaths=`), or vx-cadno will not be able to write. `ProtectSystem=strict` makes the rest of the filesystem read-only, and on the filesystem backend vx-cadno has to write a signed certificate, a serial and a CRL. That path is also the Clojure CA's own layout, so a CA directory migrated from OpenVox Server or Puppet Server is already there. To use a different directory, make it writable too: see [using a different CA directory](#using-a-different-ca-directory). If OpenVox Server's CA may take that directory back, vx-cadno must run as OpenVox Server's user, which the shipped unit already does (`User=puppet`); see [sharing the cadir with OpenVox Server](storage-backends.md#sharing-the-cadir-with-openvox-server).

3. Give vx-cadno a serving certificate. It refuses to serve plain HTTP on a non-loopback address, so without one the unit does not start. Either:

   - follow [issuing one](configuration.md#issuing-one), running its commands as `puppet` (`sudo -u puppet`) before the service is started, then set `tls_cert` and `tls_key` to the files it produced; or
   - set [`serving_cert`](configuration.md#vx-cadnos-own-serving-certificate) and let vx-cadno issue its own. A file store for it needs a `ReadWritePaths=` drop-in (see [hardening](#hardening)).

4. Start the service:

   ```console
   $ sudo systemctl daemon-reload
   $ sudo systemctl enable --now vx-cadno.service
   ```

The unit as rendered for a tarball expects the binary at `/usr/local/bin/vx-cadno` (the packages' copy names `/usr/bin`) and its configuration at `/etc/vx-cadno/config.yaml`. See [configuring the server](configuration.md). It also reads `/etc/sysconfig/vx-cadno` if that exists; nothing creates it on a tarball install, but a variable set there outranks the same variable set with `Environment=` in a drop-in (see [the environment file on EL](#the-environment-file-on-el)).

The unit also names the default CA directory, `/etc/puppetlabs/puppet/ssl/ca`, in `BindPaths=-`, so that vx-cadno can write to it where `ssl/ca` is a link, as `puppetserver ca setup` makes it, even with a drop-in that grants the directory above. If the directory is missing, or the link is broken, vx-cadno exits with an error naming the path; systemd does not stop the unit at `226/NAMESPACE`, as it does when a missing directory is named in `ReadWritePaths=` alone.

### Using a different CA directory

`cadir` and the writable paths the units grant must always cover the same place. Grant a new one with a **drop-in**, not by editing a unit file:

```console
$ sudo systemctl edit vx-cadno
$ sudo systemctl edit vx-cadno-first-boot   # packaged installs only
```

and in each, add:

```ini
[Service]
ReadWritePaths=/srv/vx-cadno
```

A drop-in survives an upgrade; an edit does not. The packages install their units under `/usr/lib/systemd/system`, and every package upgrade replaces those files. An edited `ReadWritePaths=` is therefore reverted. The upgrade then restarts the running vx-cadno, which comes back unable to write its own store, while the upgrade itself reports success. The same applies to a tarball's unit the next time you install a newer one over it. `ReadWritePaths=` in a drop-in adds to the unit's own rather than replacing it, so nothing else needs restating.

On a packaged install it is **both** units: the provisioning oneshot writes into `cadir` as well, under its own `ProtectSystem=strict`.

Provisioning reads `cadir` and `storage_backend` from `config.yaml` line by line, not with vx-cadno's YAML parser, so write each at the start of a line with a plain or quoted value on that line: `cadir: /srv/vx-cadno`. It reads `tls_cert` the same way, only to keep the old serving-credential link names (step 5 of [first boot](#installing-from-a-package)) on a host whose `config.yaml` still names them; a `tls_cert` value it cannot read does not stop provisioning, which then uses the `vx-cadno-server` names.

Each of `cadir` and `storage_backend` is judged on its own. If a key has no such line but the file mentions it anywhere outside a full-line comment, provisioning stops and names the line, by number, rather than assume the shipped default. That includes a mention in a flow mapping, as an explicit `? cadir` key, behind a tag or an anchor, or only as a word in some other value or an inline comment. Provisioning prints the `sed -n` command that shows the line rather than the line itself, because `config.yaml` can hold credentials and the refusal goes to the journal.

Writing that key out plainly, even at its default, is the way past it. The exceptions are a flow mapping that starts a line (`{cadir: /srv/ca}`) and a merge key (`<<: *base`). Provisioning refuses a file with either of those whatever else it says, so rewrite that structure itself as plain entries.

The shipped file already writes `cadir` that way, so on a packaged install it is a stray mention of `storage_backend` that is likelier to trip this.

The check runs every time `vx-cadno-first-boot.service` starts, including on a host that already has a CA. A refusal stops `vx-cadno.service` with it, which is why the refusal asks you to restart both units once the line is fixed. So after an upgrade, check before the next reboot. `grep -nwE 'cadir|storage_backend' /etc/vx-cadno/config.yaml` lists every line that mentions either key, comments included.

### Why `puppet` and not a private account

vx-cadno runs as `puppet`, the account OpenVox Server creates and gives `/etc/puppetlabs/puppet/ssl` to ([why](development/design-notes.md#the-puppet-service-account)). openvox-agent creates no account and runs as root. vx-cadno needs neither installed: the packages create the account, and the recipe above does it by hand. Installing OpenVox Server afterwards resets the account's home directory and shell to Server's values rather than creating a second account.

**What sharing the account costs.** On a host that also runs OpenVox Server, the CA's private key is now readable by Server's own uid, because the two are the same account. Anything running as `puppet` can read the key that signs every certificate in the estate, so a compromise of Server is a compromise of the CA key on that host, without a privilege boundary in between.

The `puppet` account can also put a root-running agent on the same host at risk, which is why **the package does not take the ssl root on a host where something else already keeps files in it.** Owning a directory is owning the right to rename what is in it. Renaming an entry within one directory needs write permission on that directory alone. So an account that owns `/etc/puppetlabs/puppet/ssl` can move a root-owned `certs/` aside, create its own, and supply the `certs/ca.pem` a root-running agent trusts. It never needs to be able to write inside the original. Leaving `certs/` itself root-owned protects nothing while its parent changes hands.

So the install gives `puppet` the CA directory, `ssl/ca`, unless that is a symlink. It gives `puppet` the ssl root only when everything already there is `puppet`'s. That means a fresh host, a host where vx-cadno has already provisioned, or a host where OpenVox Server's own install has already handed the tree over. On a host where an agent created that tree as root, the root is left alone, and the install says so.

That does not make sharing a host with a root-running agent free. If provisioning there needs to write in the ssl tree, it stops and prints the `chown` that would let it. That `chown` grants exactly what the install declined to: anything running as `puppet` could then choose which CA that agent believes in. It is your decision to take, knowing that.

**It is not only the CA key.** Anything the service reads as `puppet` is readable by everything else running as `puppet`. That includes the configuration file and credentials such as `etcd_password` and the `role_id` and `secret_id` files for the OpenBao AppRole. On a filesystem backend it includes the whole cadir.

**Encrypting the CA key at rest does not reduce this.** [Encryption at rest](ca-key-security.md) protects a key that leaves the host (in a backup, a snapshot, a stolen disk), because whoever holds the file does not hold the passphrase. It does nothing against an attacker who *is* the `puppet` uid, because that account reads whatever decrypts the key as readily as the key itself. vx-cadno has to read its passphrase unattended to sign. Wherever it reads it from (a `ca_key_passphrase_file`, or `VX_CADNO_KEY_PASSPHRASE` in its environment), that account can read it too.

That is the price of fitting the layout Server already establishes. What actually removes it is not sharing the host: where the CA key matters, vx-cadno should not live beside the server it issues for, and a dedicated vx-cadno host has no `puppet` account but its own, so the question does not arise.

### The two settings you must not drop

```ini
Type=notify
NotifyAccess=all
```

`NotifyAccess=all` is required, not optional hardening slack. In the default deployment `vx-cadno` runs as three processes: a launcher supervising an isolated signer that holds the CA key, and a frontend that serves the API. `--single-process` collapses them; see [CA key security](ca-key-security.md#process-isolation). Readiness is reported by the frontend child, because only it knows when the listener is accepting. systemd's default (`NotifyAccess=main`) accepts notifications only from the launcher, silently discards the frontend's, and the start job then fails on `TimeoutStartSec`.

The notification socket is withheld from the signer process, so it never notifies in normal operation. Treat that as hygiene rather than as an access control: `NotifyAccess=all` authorises every process in the unit's cgroup, and the socket path is well known. The isolation is therefore defence in depth, which is the residual cost of the multi-process design.

Running with `--single-process` collapses this to one process and `NotifyAccess=main` is then sufficient. The shipped unit keeps `all` so it works either way.

### `--daemon` is for something else

Do not add `--daemon` to `ExecStart`. It forks and exits, which under `Type=notify` looks exactly like the service dying the moment it started. vx-cadno logs a warning if you try. Running in the foreground is what a service manager wants; journald captures stderr.

### Telling the processes apart in the journal

Run in the foreground, the launcher, the signer and the frontend all write to the unit's journal, and each line's `role=` names the one that wrote it, so `journalctl -u vx-cadno | grep 'role=signer'` follows the signer alone. See [log output](configuration.md#log-output).

## What the status text shows

During startup, each phase reports what it is waiting on. That is usually all you need to diagnose a start that hangs:

```console
$ systemctl status vx-cadno
     Active: activating (start) since Sat 2026-08-01 21:02:38 BST; 3s ago
     Status: "Waiting for the signer process to initialise"
```

That wait is bounded. The frontend gives up after [`sql_migration_timeout_sec`](storage-backends/sql.md#how-long-startup-may-wait) plus 60 seconds, 11 minutes by default and never less than 3, logs `Gave up waiting for the signer process`, and the service stops. The bound is longer than most steps inside the signer's initialisation, so a step that sticks normally fails first and reports itself in the signer's own lines.

Two steps have no ceiling of their own and can outlast the wait:

- CA key generation on a first start;
- on the SQL, etcd and Redis backends, the certificate index backfill on the first start after a migration between backends or after adding a status fingerprint digest.

If a large fleet makes that backfill slow, [raise the settings](storage-backends/sql.md#how-long-startup-may-wait) for that start, as below. Either way, `journalctl -u vx-cadno | grep 'role=signer'` shows the last thing it did; in a [`logfile`](configuration.md#log-output), which is JSON, search for `"role":"signer"` instead. A healthy start never comes near the bound.

The unit's `TimeoutStartSec=900s` is ordered above that bound, so the frontend's message, or the signer's own, arrives before systemd's kill. Raise both together: if you raise `sql_migration_timeout_sec`, raise `TimeoutStartSec` by the same amount in a drop-in. On the filesystem backend, which the packages configure, `sql_migration_timeout_sec` is refused, so the wait stays at 11 minutes; that backend runs no migration and no index backfill, so nothing in the signer's initialisation needs longer.

A start that wedges holds whatever started it until one of those bounds fires, and the package manager is one of them. `apt install` starts the service, and an upgrade restarts it, so either can sit silent for up to 11 minutes. On a first install, the provisioning step before the start can sit silent for up to 15. `systemctl status vx-cadno vx-cadno-first-boot` from another shell shows what the start is waiting on. See [how long startup may wait](storage-backends/sql.md#how-long-startup-may-wait).

Once serving, the status summarises the listener, the CA certificate and the CRL:

```text
Status: "Serving HTTPS on 0.0.0.0:8140 | CA \"Puppet CA: puppet.example.com\" expires in 1824d | CRL #7 (3 revoked) expires in 29d"
```

It is refreshed on a timer, so the countdowns stay true. An elapsed deadline is spelled in capitals, so an expired CA certificate or a lapsed CRL is visible at a glance:

```text
Status: "Serving HTTPS on 0.0.0.0:8140 | CA \"Puppet CA: puppet.example.com\" expires in 1824d | CRL #7 (3 revoked) EXPIRED 2d ago"
```

Everything in the line is read from memory. Certificate counts are deliberately absent; they belong in the [Prometheus exporter](metrics.md). The status line is refreshed on a timer: every minute with no watchdog, or at half `WatchdogSec=` when one is set (45 seconds for the shipped unit).

## Reloading

`systemctl reload vx-cadno` re-reads the two file-backed inputs that can be swapped safely under live traffic:

| Input | Why it changes |
| --- | --- |
| `--tls-cert` / `--tls-key` | vx-cadno's own server certificate expires like any other and has to be renewed |
| `--puppet-server-file` | A compile server is added, or a decommissioned one must stop being an admin |

`--puppet-server` itself is frozen at startup: reload re-reads only the file. A certificate carrying `pp_cli_auth` stays an admin whatever the allow list says, so decommissioning a host means revoking its certificate too. See [admin credential resolution](api.md#admin-credential-resolution).

Connections in flight keep the certificate they negotiated with; the next TLS handshake picks up the new one. The allow list is swapped atomically with respect to in-flight requests: each request sees either the whole old list or the whole new one, and any CN that gained or lost admin rights is named in the log so the change is auditable.

Everything else needs a restart: the listen address, the storage backend, CA key custody, CA certificate properties, and which autosign configuration is in use. Those are bound to state established at startup.

Some files are re-read while vx-cadno runs, and need neither a reload nor a restart, although the settings that name them are fixed at startup:

- the autosign allowlist or script, and the credential files for the OpenBao AppRole auth method, on every use;
- each `client_ca` entry's `crl_file`, on a timer (`client_crl_refresh_interval_sec`);
- [`crl_chain.file`](configuration.md#publishing-from-a-file), by a refresh job and whenever the CRL is amended.

When vx-cadno issues its own serving certificate through [`serving_cert`](configuration.md#vx-cadnos-own-serving-certificate), it needs no reload for it either. That setting is the only way to have the serving certificate renewed unattended once the CA key is held at a provider. The reconcile loop renews the certificate and installs it on the listener, so `systemctl reload` is a no-op for that certificate and the row above applies only to an operator-supplied `tls_cert` / `tls_key` pair. The two are mutually exclusive.

A reload that fails (a half-written certificate, a deleted allow-list file) leaves the previous configuration in place and vx-cadno serving. The failure is logged and stays in the status text until a reload succeeds:

```text
Status: "Serving HTTPS on 0.0.0.0:8140 | ... | last reload FAILED, see the logs"
```

Check for that line after rotating a certificate. `systemctl reload` itself reports success either way, because the only way the notification protocol offers to fail a reload is to hang the job.

### systemd 253 and later

The shipped unit uses `ExecReload=/bin/kill -HUP $MAINPID`, which works everywhere. On systemd 253+ you can instead drop `ExecReload` and use:

```ini
Type=notify-reload
```

systemd then sends `SIGHUP` itself and waits for the new configuration to be in effect before `systemctl reload` returns.

## Watchdog

```ini
WatchdogSec=90s
Restart=on-failure
```

The shipped unit uses 90 seconds, not 60: composing the status text takes an in-memory read lock, and a storage operation holding the write lock is bounded by a 60-second cluster-lock timeout. An equal budget would leave no headroom between a slow backend and a kill.

The keep-alive is sent by the frontend process on a timer at half the configured interval. The launcher does not send it, because that would only ever prove the supervisor was alive.

The keep-alive stops arriving if the frontend dies outright, if the Go runtime deadlocks, or if the heartbeat goroutine itself stalls. The last case includes a storage operation wedged while holding the matching write lock, since composing the status text takes that read lock. It keeps arriving if the API is unresponsive for a reason that leaves that goroutine scheduling normally, such as request handlers blocked on a read-only backend call.

The watchdog is a backstop, not a health check. Nor is `/healthz/ready`: it reports that vx-cadno has finished initialising, does not touch storage, and stays `200` while every request that needs storage is failing. To check end to end, have your monitoring fetch something vx-cadno reads from storage each time, such as `/puppet-ca/v1/certificate_revocation_list/ca`, which answers `503` when [storage cannot be read](api.md#when-storage-fails).

Remove `WatchdogSec=` to disable it. A watchdog restart is a hard kill: it does not drain in-flight requests, and a `WatchdogSec=` under 200ms is logged as too short to feed reliably. It is still fed at half the deadline down to 20ms. Below that vx-cadno stops shortening the ticker at 10ms, which first costs the twice-per-interval margin `sd_watchdog_enabled(3)` recommends and, below about 10ms, stops beating the deadline at all, at which point the service manager kills vx-cadno.

## Shutdown

On `SIGTERM` vx-cadno reports `STOPPING=1` before draining, so a graceful shutdown is not mistaken for a crash, and the status names the budget:

```text
Status: "Shutting down: draining connections (up to 25s)"
```

`TimeoutStopSec` must exceed the drain budget (`shutdown_timeout_sec`, 25 seconds by default) plus the supervisor's 3-second headroom, or systemd will `SIGKILL` vx-cadno part-way through the drain it asked for. The shipped unit uses 35 seconds. If you raise `shutdown_timeout_sec`, raise `TimeoutStopSec` with it: see [graceful shutdown](configuration.md#graceful-shutdown).

## Memory budget

`vx-cadno` runs as three processes under this unit, and `GOMEMLIMIT` is a
per-process knob, so the launcher treats one budget as belonging to the whole
tree and divides it between itself, the isolated signer and the frontend. A
`GOMEMLIMIT` set in the unit environment therefore caps the tree, not each
process.

With no `GOMEMLIMIT`, the launcher reads this unit's own cgroup v2 memory
ceiling, so a `MemoryMax=` in a drop-in is honoured:

```ini
[Service]
MemoryMax=512M
```

It claims 90% of that by default (`memory_budget_percent`), leaving headroom for
the memory the Go runtime does not account for. The shipped unit sets no
`MemoryMax=`, so out of the box nothing is derived and the runtimes are
unlimited, which is the right default for a host that is not memory-constrained.

The launcher and signer take fixed shares (`memory_reserve_launcher`,
`memory_reserve_signer`) and the frontend takes the remainder. The signer's share
does not grow with the ceiling, and it carries the Go runtime's own footprint
before any inventory, so a fleet beyond roughly 40,000 certificates (16,000 with
`status_fingerprint_algorithms` listing `SHA1` and `SHA512`) should raise
`memory_reserve_signer`. Raising `MemoryMax=` alone will not reach it.

A `MemoryMax=` set on a parent slice rather than on this unit is not derived
either. `MemoryHigh=` is not read at all: only `memory.max` is consulted.
Set `MemoryMax=` on the unit itself, or set `GOMEMLIMIT` explicitly.

See [configuration](configuration.md#memory-budget).

## Hardening

The shipped unit runs vx-cadno as the `puppet` user with `ProtectSystem=strict`, an empty capability set (the API port, 8140 by default and 8141 in the packages, and the exporter's 9140 are all unprivileged), and a `@system-service` syscall filter. `RestrictAddressFamilies` includes `AF_UNIX`, which is needed for both the notification socket and the launcher's socketpair to the isolated signer.

`LimitCORE=0` is deliberate and worth keeping: the signer holds the decrypted CA private key in memory for its whole life, so a core dump would write that key to `/var/lib/systemd/coredump`. That would undo [key encryption at rest](ca-key-security.md) for anything that ships crash dumps off the host.

The service also sets `MemoryDenyWriteExecute=yes` and `UMask=0077`, and on a packaged install so does the first-boot oneshot. The first changes nothing you can observe, because Go needs no memory that is both writable and executable. The second masks group and world bits from the mode anything is created with. Apart from the lock files, the files in [file permissions](configuration.md#file-permissions) keep their modes, because most get theirs set after creation, where a umask does not reach, and the rest are `0600` already.

What changes is the directories `vx-cadno` creates under the CA directory, `0700` rather than `0750`, and an SQLite database with its sidecars and the lock files under `locks/` (or, on SQLite, `.<database>.locks/`), `0600` rather than the `0640` systemd's default umask gives. The CA directory itself exists before the service starts (the package or you created it) and keeps its mode.

`vx-cadno-ctl` and the offline subcommands you run yourself are outside the unit, under your shell's umask; the oneshot's own `vx-cadno-ctl setup` and `vx-cadno generate` run under its `UMask=0077`.

`ProcSubset=pid` is left off; it is in the unit, commented out. Hiding the system-wide part of `/proc` would cost two things. Go sizes a listener's backlog from `/proc/sys/net/core/somaxconn`, and without it the API and exporter sockets get 128 rather than the host's setting (4096 by default). And the exporter's `process_start_time_seconds` needs the boot time from `/proc/stat`, so that series would disappear without an error.

`ProtectSystem=strict` is the directive most likely to bite: see [installing the unit](#installing-the-unit) for the `cadir` / `ReadWritePaths=` choice it forces. The same applies to `--logfile`, though logging to stderr and letting journald handle it is simpler.

It applies a third time, and there the consequence is worse. A [`serving_cert`](configuration.md#vx-cadnos-own-serving-certificate) file store always needs the same `ReadWritePaths=` drop-in: it must sit outside the `cadir`, which vx-cadno reserves against every file store, and the CA directory is the only path the unit makes writable. An unwritable serving store is **fatal**: vx-cadno refuses to start rather than logging and retrying, because the listener has nothing to present. A managed certificate in the same position is not fatal: the first failed write is retried on the next pass, and after consecutive failures vx-cadno waits longer before each new attempt, from 15 minutes, doubling up to 24 hours.

A [file export](file-export.md) target needs the drop-in too, for the directory that holds it. Without it every sync that needs to write fails and `VxCadnoFileExportStale` then fires, but vx-cadno keeps serving.

Check your changes with:

```console
$ systemd-analyze security vx-cadno.service
```

## Installing from a package

Each release publishes a `.deb` and an `.rpm` for amd64 and arm64 as release assets; see [release tarballs](installing.md#release-tarballs) for downloading and checking them. To build them yourself, see [building the packages](#building-the-packages).

### Installing

The two packages differ here on purpose, each following its own distribution's convention:

```console
$ sudo apt install ./vx-cadno_<version>-1_amd64.deb   # Debian, Ubuntu: installs and starts
$ sudo dnf install ./vx-cadno-<version>-1.x86_64.rpm  # RHEL, Rocky, Fedora: installs only
$ sudo systemctl enable --now vx-cadno                # EL: creates the CA certificate and key, and starts
```

**On Debian, installing starts vx-cadno**, as installing a daemon does there. The postinst enables `vx-cadno.service` and starts it, which pulls in provisioning, so vx-cadno is serving when `apt install` returns. The start goes through `deb-systemd-invoke`, which honours `policy-rc.d`: a chroot, a container or an image build that forbids starting daemons gets the package installed and enabled but not started, and the install still succeeds. The official Debian container images ship such a `policy-rc.d`. Because the unit is enabled, a machine booted from such an image creates its CA certificate and key at its first boot.

**It does not start on a takeover, and nor does the rpm suggest it.** On both formats, a first install leaves the unit neither enabled nor started, and says so, in either of these cases:

- the host already holds a CA: a `ca_crt.pem` in `/etc/puppetlabs/puppet/ssl/ca`, in the CA directory `config.yaml` names, or in OpenVox Server's `/etc/puppetlabs/puppetserver/ca`;
- the host has OpenVox Server installed, running or not.

Starting could let a second process write to Server's live CA directory, which [the filesystem backend does not allow](#one-instance-per-ca-directory). Disable Server's CA first, as the [migration guide](migrating-from-puppet-server.md) describes, then `systemctl enable --now vx-cadno`.

An upgrade, or a reinstall after `apt remove`, finds the package's own CA and starts as usual, and so does installing over openvox-ca, the package's name before v1.0.0-beta2, which [the upgrade guide](upgrading/packages.md#packages-vx-cadno-replaces-openvox-ca) describes. A reinstall after an `apt purge` that kept the CA key, certificate and issuance records does not. dpkg has forgotten the package by then, and nothing on disk says whose the CA is. It is therefore treated as a takeover too, and `systemctl enable --now vx-cadno` is all it needs. On EL that is every reinstall that finds a CA, because rpm forgets a package as soon as it is removed.

The deb may also ask one question first, the name to issue this host's certificate under; see [the debconf question and /etc/default on Debian](#the-debconf-question-and-etcdefault-on-debian).

**On EL, `enable --now`, not `start`.** The rpm deliberately leaves `vx-cadno.service` disabled, because an install is not consent to create a CA certificate and key. So `start` alone gives you a running service that does not come back after a reboot. Enabling is the step that says yes.

On EL the rpm applies the systemd preset for `vx-cadno.service` on its first install, as an rpm built with `%systemd_post` would. The distribution's default policy disables a third-party unit, so on most hosts this changes nothing; a site or image whose own preset enables `vx-cadno.service` gets it enabled, which is what presets are for. It is not applied on a takeover, where starting at the next boot could put a second writer on OpenVox Server's CA directory, nor again on upgrade, so whatever you enable or disable yourself stays in place. Installing it over openvox-ca is not a first install either: it carries over openvox-ca's own enablement instead, as [the upgrade guide](upgrading/packages.md#packages-vx-cadno-replaces-openvox-ca) describes. The first install also prints the command above, where to find this page, and `journalctl -u vx-cadno-first-boot` for a start that fails.

The `.deb` and `.rpm` install the same unit, rendered for `/usr/bin`, and add a second one: `vx-cadno-first-boot.service`, a `Type=oneshot` that provisions vx-cadno the first time you start the service. They also install this documentation tree at `/usr/share/doc/vx-cadno`, which is where the shipped configuration file points you when it says to read the full reference.

It is pulled in by `vx-cadno.service` and runs nowhere else. There is no `WantedBy=multi-user.target` on it, so the oneshot is never what provisions on its own: the CA certificate and key are created the first time `vx-cadno` starts. On Debian that is the install's own start, or the next boot where `policy-rc.d` declined it, because the unit is enabled. On EL it is your `systemctl enable --now`, or the next boot on a host whose own systemd preset enables `vx-cadno.service`, because the rpm applies presets. It is ordered `Before=vx-cadno.service` and is required by it, so provisioning that fails stops the service rather than letting it start against a half-provisioned directory.

**You do not have to write a configuration file first.** The package ships `/etc/vx-cadno/config.yaml` already set up: the CA directory, the serving certificate and key, and the port. A default install needs no edit to start. The file is marked as a configuration file, so your edits survive upgrades.

Every step it takes is guarded on absence, so it **adopts rather than replaces**: nothing already on disk is overwritten, moved or re-signed. Running it twice does nothing the second time, and on a host that already has a CA it leaves that CA alone. It does still fill in whatever is missing around it, which is what makes such an install produce a service that starts:

1. Create the `certs/`, `private_keys/` and `public_keys/` directories under `/etc/puppetlabs/puppet/ssl` if they are absent.
2. Bootstrap a CA in `/etc/puppetlabs/puppet/ssl/ca` unless one is already there. If there is none there but OpenVox Server's is in `/etc/puppetlabs/puppetserver/ca`, it stops instead, and says how to put back the symlink that should join the two. To run a separate CA on that host on purpose, set `cadir` to a directory of its own.
3. Adopt this host's node certificate if `certs/$NAME.pem` and `private_keys/$NAME.pem` both exist; if neither does, mint one. Adoption requires **the CA in the CA directory to have issued that certificate**: its own copy, `signed/$NAME.pem`, must exist and match. Otherwise serving it would fail verification against that CA, so provisioning stops instead, and says which two ways out there are.
4. Create `certs/ca.pem` and `crl.pem` in the ssl tree as symlinks pointing into the CA directory (`../ca/ca_crt.pem` and `ca/ca_crl.pem`), if nothing is there already. On a host with an agent the links last about a day, until the agent replaces them with copies of its own, which it refreshes about once a day. That matters where OpenVox Server runs on the same host, because it checks agents against `crl.pem`: this step then warns, on every run, until a `file_export` target names that file. See [how OpenVox Server gets its CRL](file-export.md#how-openvox-server-gets-its-crl).
5. Link the serving credential the shipped configuration names (`certs/vx-cadno-server.pem` and `private_keys/vx-cadno-server.pem`) to the certificate step 3 produced. On a host the openvox-ca package provisioned, whose `config.yaml` still names `openvox-ca-server.pem`, it links those names instead.

Step 5 is what makes the service able to start at all: it binds `0.0.0.0` and refuses plain HTTP on a non-loopback address, so it needs `tls_cert` and `tls_key`.

Those name fixed paths because a file shipped in a package cannot know this host's certificate name, and provisioning points them at the credential it just adopted or minted.

Re-minting under a corrected name is then a matter of replacing those two links rather than editing configuration. The exception is where an environment file records the name (`/etc/sysconfig/vx-cadno` on [EL](#the-environment-file-on-el) or `/etc/default/vx-cadno` on [Debian](#the-debconf-question-and-etcdefault-on-debian)). There it has to change too. `/etc/vx-cadno/ctl.yaml` names it as well: delete it with the old links and provisioning writes a fresh one.

Like every other step it is guarded on absence, so pointing `tls_cert` at your own certificate keeps it.

Provisioning can stop at step 2, when OpenVox Server's CA is the only one present, and at step 3, in three cases. It also stops on configuration it cannot read or does not support, a server variable still set under the old `OPENVOX_CA_` prefix, a reserved certificate name, an unusable `VX_CADNO_CERTNAME`, or a directory it cannot write.

The first two cases at step 3 are these. If **one half of a credential** is present (a certificate with no key, or the reverse), it refuses to guess and says which file to move aside. If the binary has **no `generate` subcommand** it stops too, because a build that cannot mint leaves the service with no certificate to serve and `vx-cadno` refuses to start without TLS on a non-loopback address. Failing here names the cause, where failing at the service would only report that TLS is not configured.

The third is the one that bites a host you are adding vx-cadno to rather than building from nothing: **a complete credential for `$NAME` already exists, but the CA in the CA directory has no record of issuing it**. That is the ordinary state of a machine already enrolled with an estate's CA: an agent certificate under `certs/`, signed by a CA elsewhere, and no local CA directory. Serving it from a CA that did not issue it would fail verification for every client, so provisioning stops and lets you choose. Either point `cadir` at the estate's existing CA (and [grant that directory to both units](#using-a-different-ca-directory)), or move the credential aside and let vx-cadno mint one from the CA in the CA directory.

There is one exception, where there is no choice to make: the estate's CA is OpenVox Server's on this same host, and the one in `ssl/ca` is a second CA created there after the symlink was lost. The message then says how to move the second CA aside and put the symlink back, and [upgrading](upgrading/packages.md#packages-symlinks-under-etcpuppetlabs) says what to check afterwards.

All three stop after step 2, so a CA certificate and key are already in the CA directory.

`$NAME` is resolved first-usable-wins, in this order:

1. `VX_CADNO_CERTNAME` from the environment file ([EL](#the-environment-file-on-el), [Debian](#the-debconf-question-and-etcdefault-on-debian)) or a systemd drop-in. The file wins over a drop-in's `Environment=` where both set it; a drop-in's own `EnvironmentFile=` is read after it and wins. An unusable name here stops provisioning rather than falling through to the next source.
2. `certname` from `/etc/puppetlabs/puppet/puppet.conf`.
3. `hostname -f`, if it is dotted and not a localhost form.
4. The short hostname.
5. `localhost`.

Every source is also checked against an allow-list of characters that cannot express a path, because the name is joined to one.

**Three names are reserved and provisioning refuses them: `ca`, `vx-cadno-server` and `openvox-ca-server`.** Each is a basename this script maintains as an alias under `certs/`; for example, `certs/ca.pem` is where every agent on this host looks for the CA certificate. A node certificate written under any of those names would take the alias's place and hold the wrong thing, with nothing to say so.

`ca` is not contrived: it is what the short-hostname tier yields for a host called `ca.example.com`. If this host is genuinely named that, set an explicit `certname`. The fully qualified name is the right answer where there is one.

**The last two resolution tiers (the short hostname and `localhost`) are failure states that still produce a running service**; both warn, naming what will not work and how to re-mint. (The reserved names above are not among them: those stop provisioning outright, and because the oneshot is required by the service, the service does not start.)

The `localhost` case also writes `/etc/puppetlabs/puppet/ssl/vx-cadno-certname-unresolved`, because a service nothing can reach still looks healthy in `systemctl status`. It does so only when that run created the CA. On a takeover the marker would be describing a CA this run did not issue, and its recovery steps begin by deleting one.

The oneshot runs under the same hardening directives as the service, with two differences:

- `ReadWritePaths=` covers the whole ssl tree rather than the CA directory alone, because the oneshot links `certs/ca.pem` and `crl.pem` above the CA directory.
- `ExecStartPost=+` steps run as root after it: one writes [the CLI's configuration](#the-clis-configuration-ctlyaml) on both formats and, on EL, one records [the environment file](#the-environment-file-on-el).

`BindPaths=` is the same in both units: it lets each write to the directory `ssl/ca` points at when it is a symlink.

A failure shows in `systemctl status`.

It re-runs after the CA directory is wiped **on the next boot, or on an explicit `systemctl restart vx-cadno-first-boot`**, not on a restart of `vx-cadno` alone. `RemainAfterExit=yes` leaves it active once it has succeeded, and a requirement on an already-active unit does nothing.

**That `Requires=` edge runs both ways.** Stopping or restarting the oneshot stops or restarts `vx-cadno` with it, so `systemctl stop vx-cadno-first-boot` on a unit that has visibly finished its job takes vx-cadno down.

**The mint step prints a warning, and on a first boot it is expected.** `vx-cadno generate` reports that the `filesystem` backend coordinates no writes across processes and says to stop vx-cadno before running it. That is the right warning in general and it is why this unit is ordered `Before=vx-cadno.service`: at the moment it runs there is no running vx-cadno to stop. Seeing it in `journalctl -u vx-cadno-first-boot` after a first boot is not a fault. Seeing it after starting the oneshot by hand while vx-cadno is **running** is a fault: stop the service first.

**Installing takes ownership of the CA directory, and of the ssl root only when nothing else lives there.** The postinstall gives `puppet:puppet` the CA directory `ssl/ca`. It gives it the ssl root `/etc/puppetlabs/puppet/ssl` only when every entry already in it is owned by `puppet`, and otherwise leaves the root as it is and prints a warning naming what it found. Never recursively, and never following symlinks: where `ssl/ca` or the ssl root is itself a symlink, neither it nor the directory it points at changes owner.

**It never takes `certs/`, `private_keys/` or `public_keys/`,** and on a host where openvox-agent created that tree as root it does not take the root above them either. Owning the parent would hand `puppet` the agent's `certs/ca.pem` just as surely as owning `certs/` would (see [Why `puppet` and not a private account](#why-puppet-and-not-a-private-account)).

If provisioning needs to write in a directory it cannot, it stops and tells you so by name, with the exact `chown` to run and what running it grants. That is for you to decide while looking at it.

**The packages make these two directories, and do not own them.** A package manager removes what a package lists, and both dpkg and rpm delete a symlink they find where a package lists a directory. OpenVox Server makes `ssl/ca` a symlink to `/etc/puppetlabs/puppetserver/ca`, and you may have linked the ssl root somewhere yourself, so neither format lists anything under `/etc/puppetlabs`: `rpm -qf` and `dpkg -S` name no package for them. The postinstall makes each one only where there is nothing, `ssl` at `0771` and `ssl/ca` at `0770`, and never changes the mode of one it finds.

**It puts OpenVox Server's symlink back if it has been lost.** Where `ssl/ca` is missing or an empty directory, and `/etc/puppetlabs/puppetserver/ca` holds a CA certificate, the postinstall makes `ssl/ca` the symlink OpenVox Server makes it, and says so. OpenVox Server uses `ssl/ca` in preference to its own directory whenever it is a real directory, and creates a new CA certificate and key in an empty one the next time it starts.

### Building the packages

To build them from a checkout instead of downloading them:

```console
$ mage build:distVariant linux_amd64
$ mage build:distVariant linux_arm64
$ mage build:packages      # reads those tarballs; builds no binaries
```

Both variants, because `build:packages` builds the packages for every variant
marked packaged. It checks all of their tarballs before writing anything, so a
missing one fails with nothing in `dist/` rather than leaving a partial set.

`mage build:dist` produces both in one command and also works, but it builds
all four release tarballs including the two FIPS ones, which need a cgo cross
toolchain the packages never use.

They land in `dist/`, one `.deb` and one `.rpm` per non-FIPS architecture. A FIPS deployment uses the `_fips` tarball and the unit it ships; the packages carry the pure-Go build only.

### The packages listen on 8141

The binary's own default is 8140, and the packages ship `/etc/vx-cadno/config.yaml` setting `port: 8141`. The reason is collision: 8140 is right for a release tarball, a container and a host running nothing but vx-cadno. A *package*, however, is what gets installed alongside OpenVox Server, and Server binds 8140 itself. So agents talking to a packaged vx-cadno are configured with `ca_port = 8141`.

The release tarballs are unaffected and stay on 8140, since they ship no configuration file at all.

It is set in the configuration file rather than as `--port` in the unit or `VX_CADNO_PORT` in the environment, and that is deliberate. vx-cadno resolves the port as **file, then environment, then flag**, so a value in either of those would outrank the file and silently ignore an operator who edited it. A default has to sit at the layer an operator can override. Edit the file, and neither `apt upgrade` nor `dnf update` will overwrite you, because it is marked as a configuration file in both formats. On a host that has already been provisioned, change `server_url` in [`/etc/vx-cadno/ctl.yaml`](#the-clis-configuration-ctlyaml) to match, because provisioning does not rewrite it.

### The CLI's configuration, ctl.yaml

Provisioning also writes `/etc/vx-cadno/ctl.yaml`, so that `vx-cadno-ctl` on this host reaches the local vx-cadno with no flags:

```yaml
server_url: https://ca.example.com:8141
ca_cert: /etc/puppetlabs/puppet/ssl/certs/ca.pem
client_cert: /etc/puppetlabs/puppet/ssl/certs/vx-cadno-server.pem
client_key: /etc/puppetlabs/puppet/ssl/private_keys/vx-cadno-server.pem
```

Without it the CLI uses its built-in `https://localhost:8140`, which is wrong three ways on a packaged host. The packages listen on 8141, the serving certificate is issued for this host's name rather than `localhost`, and the CA that issued it is in no system trust store.

The name is the one the serving certificate was issued for, so it has to resolve to this host. The port is the one the service will listen on, resolved as vx-cadno resolves it. Provisioning takes `VX_CADNO_PORT` from the environment file, then `VX_CADNO_PORT` from an `Environment=` line in a drop-in for `vx-cadno.service`, which it asks systemd for, then `port` from `config.yaml`, and `8140` if none of them sets one. Where it cannot know the port it writes no file at all, with a warning, rather than guess. That happens with:

- a `port` it cannot read as a plain number;
- a drop-in that points the service at another configuration file with `VX_CADNO_CONFIG`;
- a drop-in that sets `OPENVOX_CA_PORT` or `OPENVOX_CA_CONFIG` (the retired prefix);
- a host where systemd cannot be asked.

Two routes are not seen, as for [the environment file on EL](#the-environment-file-on-el): a drop-in's own `EnvironmentFile=`, and an `ExecStart=` override passing `--port` or `--config`. If you set the port either way, write `ctl.yaml` yourself.

The client certificate is this host's node certificate, through the same serving-credential links vx-cadno uses, so it can sign, revoke and clean for as long as the admin allow-list names it. Provisioning arranges that on a default install, on [EL](#the-environment-file-on-el) and on [Debian](#the-debconf-question-and-etcdefault-on-debian). Its key is readable by `puppet` and root only, so run the CLI as root: `sudo vx-cadno-ctl list`.

**It is written on the run that links the serving credential, by the same rule as the environment file:** not for a fallback name, and not when something else already occupies `certs/vx-cadno-server.pem`. A file already at the path is left alone, so one you write before the first start is yours. It is never rewritten. Delete it, and the next run that relinks the serving credential (a re-mint) writes a fresh one, which is what a re-mint under a different name needs. Flags and `VX_CADNO_CTL_*` variables outrank it, as they outrank any configuration file the CLI reads.

It is written by `/usr/libexec/vx-cadno/write-ctl-config`, an `ExecStartPost=+` step on the oneshot, on both formats. It runs as root because `/etc/vx-cadno` is root's, and because the file tells root's CLI which key to load, so `puppet` must not be able to write it. Like `record-environment`, it reads only provisioning's marker and the serving link's text from the tree `puppet` writes, and it never fails the unit. The file is `0644 root:root`: it holds paths, not secrets.

It is not part of the package, so neither format compares it on upgrade. `apt remove` and `dnf remove` leave it; `apt purge` deletes it.

**One kind of host gets no `ctl.yaml`**, because no run of provisioning on it links the serving credential: a Debian host reinstalled after an `apt purge` that kept the CA key, certificate and issuance records. Write the four lines above yourself, with this host's name, or delete the two serving-credential links and run `systemctl restart vx-cadno-first-boot vx-cadno`, which relinks them and writes it.

### The environment file on EL

Both units read `/etc/sysconfig/vx-cadno` if it exists (`EnvironmentFile=-`, so a host without one starts as before). On EL, provisioning writes it for you, once:

```sh
VX_CADNO_CERTNAME=ca.example.com
VX_CADNO_PUPPET_SERVER=ca.example.com
```

`VX_CADNO_PUPPET_SERVER` is the admin allow-list, so this host's own certificate (the one provisioning just minted or adopted) can sign, revoke and clean through the API without further setup. `VX_CADNO_CERTNAME` is the first tier of the name provisioning resolves, so a later re-provision mints under the same name even if the host's name has changed since.

**It is written once per host, and never again.** A step on the oneshot writes it on the first run that links the serving credential (step 5 above), then records at `/var/lib/vx-cadno/environment-recorded` that it has done so. From then on it writes nothing: not on later boots, not on a re-mint or CA rebuild, and not after you delete the file. Edit it and the edit stands; delete it and that stays deleted too, so the admin list goes back to `puppet_server` in `config.yaml` and the name to `puppet.conf` and then the host's own name.

To have provisioning write a fresh one:

1. Delete the file, `/etc/sysconfig/vx-cadno`.
2. Delete the record, `/var/lib/vx-cadno/environment-recorded`.
3. Delete the two serving-credential links, `certs/vx-cadno-server.pem` and `private_keys/vx-cadno-server.pem` (or the `openvox-ca-server.pem` pair on a host the openvox-ca package provisioned).
4. Run `systemctl restart vx-cadno-first-boot vx-cadno`.

Writing the two lines yourself comes to the same thing.

Neither the file nor the record is part of the package, so rpm never compares them, the file never produces an `.rpmnew`, and `dnf remove` leaves both. [Why the values are not in `config.yaml`](development/design-notes.md#install-time-values-outside-configyaml).

The file is root-owned and mode `0600`. systemd reads it as root before starting either unit as `puppet`, so nothing else needs to read it. It is also the natural place on EL for credentials vx-cadno reads from its environment, such as `VX_CADNO_SQL_DSN`. Keep it that way if you add any.

**It outranks `config.yaml`, and `Environment=` in any drop-in.** The environment takes precedence over the configuration file, and `VX_CADNO_PUPPET_SERVER` *replaces* `puppet_server` rather than adding to it. So while that line is in the file, a `puppet_server` list in `config.yaml` is ignored; the shipped `config.yaml` says so at `puppet_server`.

systemd also lets a value from `EnvironmentFile=` override the same variable set with `Environment=`, wherever that line sits, so once the file sets a variable, an `Environment=` line in a drop-in cannot change it. Edit the file instead. (A drop-in's own `EnvironmentFile=` is read after this one, so that does override it.)

An edit takes effect on `systemctl restart vx-cadno`; `systemctl reload` does not re-read the environment.

**It does not override what you have already set.** When it comes to write the file, provisioning leaves out `VX_CADNO_PUPPET_SERVER` if any of these is true:

- `config.yaml` mentions `puppet_server` or `puppet_server_file` anywhere outside a comment. Any spelling vx-cadno would read counts, a flow mapping included, and so does a `config.yaml` it cannot read.
- A drop-in for `vx-cadno.service` sets `VX_CADNO_PUPPET_SERVER`, `VX_CADNO_PUPPET_SERVER_FILE` or `VX_CADNO_CONFIG` (a configuration file whose admin list it cannot see).
- It cannot ask systemd. It leaves the line out rather than grant administration on a guess.

If a drop-in for `vx-cadno-first-boot.service` already sets `VX_CADNO_CERTNAME`, the file is written without that line. If both, nothing is written, and that counts as its one decision. So an admin list you set in `config.yaml` before the first start is the one that applies.

Only those routes are checked: a drop-in `EnvironmentFile=` for `vx-cadno.service`, or an `ExecStart=` override passing `--config`, `--puppet-server` or `--puppet-server-file`, is not seen. If you choose the admin list or the configuration file that way, delete `VX_CADNO_PUPPET_SERVER` from `/etc/sysconfig/vx-cadno` after the first start, or create the file yourself before it. Creating `/etc/sysconfig/vx-cadno` yourself beforehand, even empty, opts out altogether: a file already there is yours, and is left alone.

It is written by a small root-privileged step, `/usr/libexec/vx-cadno/record-environment`, run as the oneshot's `ExecStartPost=+` after provisioning succeeds.

It needs root because `/etc/sysconfig` is root's, and because a file that grants administration of vx-cadno must not be writable by `puppet`, the account it grants it to. Provisioning itself stays confined as `puppet`. From the tree `puppet` writes, the step reads only that provisioning's marker exists and the text of the serving link, never a file's content. It applies provisioning's own allow-list to that text, so `puppet` can influence which well-formed name is recorded but cannot write anything else into the file.

It never fails the unit: where it cannot write, it warns in `journalctl -u vx-cadno-first-boot` and vx-cadno serves without the file.

**It is not written for a fallback name.** If the name came from the short hostname or fell back to `localhost`, the file is left unwritten and nothing is recorded, so the run that follows your fix can still write it. Both are failure states whose warnings tell you to set the right name in `puppet.conf`, and a recorded `VX_CADNO_CERTNAME` would outrank that fix. Nor is it written on Debian, where the package renders the same values from debconf instead (see [the debconf question and /etc/default on Debian](#the-debconf-question-and-etcdefault-on-debian)). Nor is it written when something already occupies `certs/vx-cadno-server.pem`, such as your own certificate placed there.

Pointing `tls_cert` at a different path does *not* prevent it: provisioning still links the alias, so the file is still written, and its `VX_CADNO_PUPPET_SERVER` still applies. Delete that line, or create the file first, if that is not what you want.

**To re-mint under a different name** on a host that has the file:

1. Set both `VX_CADNO_CERTNAME` and `VX_CADNO_PUPPET_SERVER` in the file to the new name first. (Deleting the lines instead also works for the name, but then the new certificate is an admin only if `puppet_server` in `config.yaml` names it.)
2. Remove `certs/<old>.pem`, `private_keys/<old>.pem`, the two serving-credential links and [`/etc/vx-cadno/ctl.yaml`](#the-clis-configuration-ctlyaml).
3. Run `systemctl restart vx-cadno-first-boot vx-cadno`.

The file is not rewritten, so without step 1 provisioning mints under the recorded name again, or the new certificate is not an admin.

### The debconf question and /etc/default on Debian

The deb's counterpart of [the environment file on EL](#the-environment-file-on-el) holds the same two variables, `VX_CADNO_CERTNAME` and `VX_CADNO_PUPPET_SERVER`, in `/etc/default/vx-cadno`. It gets there differently, because Debian packages may ask: the value comes from a debconf question, and the package renders the file at install time and hands it to `ucf`.

**The question is `vx-cadno/ca-name`**, the name this host's certificate is issued under. Its default is what provisioning would choose anyway: `certname` from `puppet.conf`, else `hostname -f`. If that default is a usable fully qualified name, the question is asked at medium priority, below debconf's default threshold, so an ordinary install is silent and takes it. If it is not (a short hostname, a `localhost` form), it is asked at high priority, because the alternative is a certificate no agent will accept and only you know the right name. An answer is checked against the same rules provisioning applies, and an unusable one is asked again. To set it unattended, preseed it:

```console
$ echo 'vx-cadno vx-cadno/ca-name string ca.example.com' | sudo debconf-set-selections
```

A non-interactive install keeps the default where there is one, which includes a `certname` from `puppet.conf` that is a short name or a `localhost` form. With no default (no `certname`, and `hostname -f` not fully qualified), it records no name, and provisioning falls back to its own chain, as on EL.

So does an image build: with no running systemd, or inside a chroot, the question gets no default at all, because the name it would find is the builder's and every machine booted from the image would mint under it. Each instance then resolves its own name at first boot. Unlike EL, where `record-environment` writes that name into the environment file, nothing on Debian records it. `/etc/default/vx-cadno` is rendered only at configure time, from the answer. So **an empty answer (an image build's included) writes no admin line**, and the instance's own certificate becomes a vx-cadno administrator only once `puppet_server` in `config.yaml` names it or `dpkg-reconfigure vx-cadno` is run on the instance. Preseed the question to give an image one name, and one admin, on purpose.

**`ucf` owns `/etc/default/vx-cadno`, not dpkg.** The postinst renders it on every configure and hands that to `ucf`, which keeps your edits. If the rendering changes too, it asks what to do: keep yours, take the new one, or merge the two. The merge is three-way, because `ucf` keeps the previous rendering. A non-interactive upgrade keeps yours and leaves the new rendering beside it as `/etc/default/vx-cadno.ucf-dist`. It is root-only (`0600`) when created, and keeps whatever mode you give it.

It is not a dpkg conffile (`dpkg-query -W -f='${Conffiles}' vx-cadno` lists only `/etc/vx-cadno/config.yaml`), so the two are never managed twice.

To change the name, run `dpkg-reconfigure vx-cadno`. As on EL, the new name takes effect at the next provisioning, which means removing the old certificate and the serving-credential links (see the re-mint steps under [the environment file on EL](#the-environment-file-on-el)). `ucf` replaces a file you have not edited without asking, and `dpkg-reconfigure` then restarts vx-cadno. So the new `VX_CADNO_PUPPET_SERVER` applies at once, while vx-cadno still serves the old name's certificate, which is no longer an admin. Follow it with the re-mint straight away.

**It leaves out what you have already chosen, more cautiously than EL.** The rendering omits `VX_CADNO_PUPPET_SERVER` in either of these cases:

- As on EL, `config.yaml` mentions `puppet_server` or `puppet_server_file` anywhere outside a comment, or cannot be read.
- Any drop-in for `vx-cadno.service` mentions `VX_CADNO_PUPPET_SERVER`, `VX_CADNO_PUPPET_SERVER_FILE` or `VX_CADNO_CONFIG` anywhere outside a comment. This covers its own directory, a prefix directory such as `vx-.service.d`, or `service.d`, under `/etc`, `/run` or `/usr/lib`.

It omits `VX_CADNO_CERTNAME` when a drop-in for the oneshot mentions that. On an install that replaces openvox-ca, a drop-in its units left behind counts in the same way, under either prefix (`OPENVOX_CA_PUPPET_SERVER` as well as `VX_CADNO_PUPPET_SERVER`, and so on). vx-cadno does not read that drop-in, but the install tells you to move it to vx-cadno's units, where this file would outrank it. The check matches a mention, not a parsed setting, so, unlike EL, an `EnvironmentFile=` drop-in counts too, provided it names the variable.

It re-checks at every configure, so moving the admin list into `config.yaml` removes the line at the next upgrade. To drop the admin line yourself, delete it: `ucf` keeps your edit. To opt out of both values, leave `vx-cadno/ca-name` empty (`dpkg-reconfigure vx-cadno`, or a preseed); the file is then rendered with no assignments.

Its precedence is EL's for a drop-in named the usual way. It outranks `config.yaml` and `Environment=` in any drop-in. A drop-in's own `EnvironmentFile=` outranks it, provided the drop-in's name sorts after `00-debian.conf`, the name of the deb's. That is because systemd reads drop-ins in filename order and a later `EnvironmentFile=` wins.

`systemctl edit`'s `override.conf` and a `50-*.conf` both sort after it. A `00-a*.conf` or a `0-*.conf` does not, and `/etc/default/vx-cadno` would then win over it. That matters when that file holds the admin list under a name the check above cannot see.

The units find it through vendor drop-ins the deb ships, `/usr/lib/systemd/system/vx-cadno.service.d/00-debian.conf` and its counterpart for the oneshot. The oneshot's also clears `ExecStartPost=`, so `record-environment`, which the deb does not ship, never runs on Debian; it then adds back [`write-ctl-config`](#the-clis-configuration-ctlyaml), which both formats run.

### What removing the package does not do

Neither `apt remove` nor `dnf remove` deletes **the CA private key, anything else under `/etc/puppetlabs/puppet/ssl`, a symlink there or in place of it, the `puppet` account, `/etc/sysconfig/vx-cadno`, the record that it was written, or `/etc/vx-cadno/ctl.yaml`.**

On EL the service is stopped and disabled; on Debian it is stopped and masked, as `dh_installsystemd` does, and its enablement is kept, so a reinstall enables and starts it again while a disable you made yourself still holds. The shipped files go, and the CA's material stays exactly where it was. The one thing that goes with them under `/etc/puppetlabs` is a directory nobody used: `ssl/ca`, and then `ssl`, if it is empty. OpenVox Server would take an empty `ssl/ca` for its CA directory and create a new CA certificate and key in it.

The openvox-ca v1.0.0-beta1 packages did not leave symlinks alone: removing one deletes a symlink at `ssl` or `ssl/ca`. See [the upgrade guide](upgrading/packages.md#packages-symlinks-under-etcpuppetlabs) before you remove or upgrade it beside OpenVox Server.

Keeping the CA material and the account is deliberate. `/etc/puppetlabs/puppet/ssl` holds the key that signs every certificate in the estate, and the account may be shared with openvox-agent or OpenVox Server. Removing either on what an operator meant as an uninstall could take an estate's trust root or another product's account with it. `apt purge` asks before changing this; see below.

The other consequence: **removing the package does not decommission the CA.** Reinstalling adopts the existing directory rather than provisioning a new one, and the key remains on disk and readable by anything running as `puppet` until someone deletes it. To actually retire a CA, remove `/etc/puppetlabs/puppet/ssl/ca` yourself, having first understood that every certificate it issued stops being verifiable. Where that path is a symlink, as OpenVox Server makes it, removing it leaves the key behind: the CA is in the directory it points at, normally `/etc/puppetlabs/puppetserver/ca`, and that is what to remove, once nothing uses it, OpenVox Server included.

**On Debian, `apt purge` asks whether to delete the CA key, certificate and issuance records**, at high priority and defaulting to no: `vx-cadno/purge_ca_data`, the shape `mariadb-server` uses for its databases. The data is irreplaceable and the package cannot know whether you mean it, so a purge nobody answers (non-interactive, or with nothing preseeded) keeps it.

Answer yes, or preseed `vx-cadno vx-cadno/purge_ca_data boolean true`, and the purge removes `/etc/puppetlabs/puppet/ssl/ca`, the links provisioning made, and the unresolved-certname marker. Those links are `certs/ca.pem` and `crl.pem`, which point into that directory, and the serving-credential links, which point at this host's node certificate and key. Each is removed only if it is still the link provisioning would have made. The serving links and the marker go under either name: `vx-cadno-server.pem` and `vx-cadno-certname-unresolved`, or `openvox-ca-server.pem` and `openvox-ca-certname-unresolved` on a host the openvox-ca package provisioned.

If `ssl/ca` is a symlink, as OpenVox Server makes it, the purge leaves it alone, along with the directory it points at, `certs/ca.pem` and `crl.pem`, and says so.

The purge removes nothing else from the ssl tree, which may belong to openvox-agent or OpenVox Server, and it removes the default CA directory only: by the time a purge asks, dpkg has already removed the `config.yaml` that could have named another.

Either way a purge removes `/etc/default/vx-cadno`, `/etc/vx-cadno/ctl.yaml` and the debconf answers. Because it also makes dpkg forget the package, a later install onto a CA the purge kept is [treated as a takeover](#installing-from-a-package) and needs `systemctl enable --now vx-cadno`. The EL package never offers this; on EL, you always remove a CA yourself, as above.

**An upgrade restarts a running vx-cadno**, so the new binary is the one
serving rather than the old process continuing on the superseded image. On EL the postinstall issues
`systemctl try-restart vx-cadno.service`: a service you have deliberately
left stopped stays stopped. On Debian it is `deb-systemd-invoke restart`, as
`dh_installsystemd` generates, which honours `policy-rc.d`. That restarts a
running service and also starts one that is enabled but stopped; a disabled,
stopped service stays as it is.

The one file an upgrade will not overwrite is `/etc/vx-cadno/config.yaml`: it is marked as a configuration file in both formats, so your edits survive and a changed default arrives beside it as `.dpkg-dist` or `.rpmnew`.

### One instance per CA directory

The packages configure the `filesystem` storage backend, and first-boot provisioning **supports that backend only**. See [configuring another backend](#configuring-another-backend). The filesystem backend coordinates no writes between hosts and cannot append to its inventory atomically. **Exactly one `vx-cadno` may run against a given CA directory.** Running two, on one host or two, can leave an integrity record covering a state that never existed, after which vx-cadno refuses to start.

That is also why provisioning is ordered before the service rather than beside it: the oneshot writes to storage directly, and doing so while vx-cadno is running would make it the second writer. Only a backend that reports distributed locking may run more than one instance; see [configuring the server](configuration.md).

### Configuring another backend

[The storage backends](storage-backends.md) are configured in the same `/etc/vx-cadno/config.yaml` the packages ship, so its examples apply to a packaged install. **The exception is that provisioning refuses to run against any of them.** `vx-cadno-ctl setup` is filesystem-only, while `vx-cadno generate` mints through whatever backend the configuration names, so bootstrapping here would write one CA to disk while the service reads another from the store. It would then point `certs/ca.pem`, where every agent on this host reads the CA certificate, at the wrong one.

Because `vx-cadno-first-boot.service` is `RequiredBy=vx-cadno.service`, that refusal stops the service as well. Moving a packaged install to another backend therefore means provisioning it yourself. `vx-cadno-ctl setup` cannot do it: it requires `--cadir` and writes only to that local directory, whatever `storage_backend` says.

1. Stop vx-cadno and disable the oneshot. Leaving it enabled blocks the service at the next boot.

   ```console
   $ sudo systemctl stop vx-cadno
   $ sudo systemctl disable --now vx-cadno-first-boot
   ```

   Stop vx-cadno explicitly: disabling the oneshot removes the link between the two units, so it cannot be relied on to stop vx-cadno, which would go on running on the old configuration.

2. Set `storage_backend` and its settings in `/etc/vx-cadno/config.yaml`. For a new CA, set `hostname` too if you want it in the CA certificate's name (`Puppet CA: <hostname>`, default `puppet`); it cannot be changed afterwards.

3. Decide which CA the new store holds. vx-cadno bootstraps a new one on its first start against an empty store. To keep an existing one, [copy it into the store](storage-backends/migrating.md#migrating-between-backends) with `vx-cadno-ctl migrate` before that start. That includes one provisioning has already created in `cadir`, as installing on Debian does.

4. Provide the serving certificate. A certificate that provisioning linked stays valid only under the CA that issued it. To issue one, follow [issuing one](configuration.md#issuing-one), running its commands as `puppet` (`sudo -u puppet`); its temporary start bootstraps the CA if the store is still empty. Then point `tls_cert` and `tls_key` at the results, or place them at the paths the shipped configuration names, `certs/vx-cadno-server.pem` and `private_keys/vx-cadno-server.pem`.

5. If provisioning never ran on this host, which is usual on EL, set up the administrator and the CLI yourself, because the oneshot is what would have done both:

   - Set `puppet_server` in `/etc/vx-cadno/config.yaml` to the certname of the certificate from step 4, which makes it a vx-cadno administrator.
   - Write `/etc/vx-cadno/ctl.yaml` as [the CLI's configuration](#the-clis-configuration-ctlyaml) shows, with `client_cert` and `client_key` naming that certificate and its key, and `ca_cert` naming a file that holds the CA certificate. The file export described below can keep one at `certs/ca.pem`.

6. Start the service:

   ```console
   $ sudo systemctl enable --now vx-cadno
   ```

On the filesystem backend the oneshot links `certs/ca.pem` and `crl.pem` into the CA directory; on another backend the CA certificate and CRL live in the store, so there is nothing there to link to. To keep those two paths current, on any backend, configure a [file export](file-export.md) to them: it writes each as a regular file, replacing any link already there, and rewrites it whenever storage changes. It needs a `ReadWritePaths=` drop-in for `/etc/puppetlabs/puppet/ssl`, best paired with `ReadOnlyPaths=-/etc/puppetlabs/puppet/ssl/private_keys` so the keys under it stay read-only. For the drop-in, see [file export](file-export.md#under-systemd).

Every spelling of the filesystem backend that `vx-cadno` itself accepts is accepted here too, in any case: `filesystem`, `file`, `fs`, `disk`, `local`. Write `storage_backend` the way [provisioning reads it](#using-a-different-ca-directory): at the start of a line, with its value on that line.

### The first-boot enable, and making a disable stick

Installing the package enables `vx-cadno-first-boot.service`, except over openvox-ca, where it follows `openvox-ca-first-boot.service` (on the deb, judged from the storage backend) and records the marker below either way: see [the upgrade guide](upgrading/packages.md#packages-vx-cadno-replaces-openvox-ca). That is symlink work on disk only. The unit has no `WantedBy=multi-user.target`, so nothing is provisioned by the install or by the next reboot, and it still runs at nothing but the first start of `vx-cadno.service`. That start is the install's own on Debian, or the next boot where `policy-rc.d` declined it. On an EL host whose own preset enables `vx-cadno.service`, it is the next boot. See [installing from a package](#installing-from-a-package).

The package enables `vx-cadno-first-boot.service` only once, and records that it has done so at `/var/lib/vx-cadno/first-boot-enabled`. So a later `systemctl disable vx-cadno-first-boot` is not undone by the next upgrade. The marker is what tells the upgrade that `vx-cadno-first-boot.service` has already been enabled. Removing the package deletes the marker, and the directory if nothing else is in it, so a subsequent reinstall enables again. On EL the directory usually also holds `environment-recorded`, which is left on purpose: see [the environment file on EL](#the-environment-file-on-el).

That directory is the packages' own state directory; on Debian, `ucf`, `deb-systemd-helper` and debconf also keep records of their own about the package. If the postinstall cannot write the marker it says so and carries on, and creating the file by hand is enough to keep the service disabled.

## Verifying

```console
$ systemctl show vx-cadno -p Type,NotifyAccess,StatusText,WatchdogUSec,NRestarts
```

A start that times out with `StatusText` still reading `Waiting for the frontend process to become ready` means the frontend's notifications are not arriving. The cause is nearly always `NotifyAccess` left at its default, `main`. systemd logs a warning in that case:

```text
Got notification message from PID 1234, but reception only permitted for main PID
```
