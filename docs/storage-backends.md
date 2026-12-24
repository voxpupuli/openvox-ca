# Storage backends

For operators choosing and configuring where vx-cadno keeps its state. Back to
the [README](../README.md).

`vx-cadno` keeps its state — the CA certificate, private key, CRL,
certificate inventory, pending CSRs and issued certificates — in a pluggable
storage backend. Pick the one that matches how you want to run vx-cadno:

| Kind | Status | Best for |
| --- | --- | --- |
| `filesystem` | default | single-node installs; drop-in compatibility with the OpenVox/Puppet Server CA layout |
| `etcd` | stable | HA clusters where multiple `vx-cadno` replicas share a single store |
| `redis` (incl. Valkey) | stable | clusters that already run Redis/Valkey (direct or Sentinel-managed) |
| `sqlite` | stable | single-node installs that prefer a single database file over a cadir tree |
| `postgres` | stable | HA clusters that already run PostgreSQL; shared state across replicas |
| `mysql` (incl. MariaDB) | stable | HA clusters that already run MySQL/MariaDB; shared state across replicas |

`sqlite`, `postgres` and `mysql` share one SQL implementation and differ only in
driver. All drivers are pure Go, so the default `CGO_ENABLED=0` and FIPS
(`GOEXPERIMENT=boringcrypto`) builds work with every backend.

Two things are true regardless of backend:

- **Private keys that
  [`/generate`](api.md#server-side-key-generation) creates for a subject always
  live on local disk** (under `cadir`). They are issued once, handed back to the
  requester, and kept locally for operator convenience only; they are never
  written to a remote store. The offline `vx-cadno generate` keeps its key there
  too, unless `--key-out` names another file. The keys of [managed
  certificates](configuration.md#managed-certificates) are the exception: each
  goes to its own store, such as a Kubernetes Secret.
- The **CA certificate, the CA private key, or both can be pinned to a local
  file** (e.g. a mounted secret volume) independent of the chosen backend — see
  [CA cert/key as local files](storage-backends/ca-files.md#ca-certkey-as-local-files).

Because those per-subject keys are local files, generating them on a platform
that may start vx-cadno as a different uid from one run to the next needs a
stable uid or some preparation: see [Server-side key generation and the
uid](storage-backends/server-side-keys.md#server-side-key-generation-and-the-uid).

In the HA backends (`etcd`, `redis`, `postgres`, `mysql`), any replica can sign,
revoke, or refresh the CRL, and everything it writes lands in shared storage and
is immediately visible to the others; `vx-cadno` coordinates the replicas and
recovers automatically if one crashes. You don't need to configure any of that.
The CRL an agent downloads is served straight from storage, so it is current on
whichever replica answers.

What is not instant is a replica's *own* revocation verdicts — the client
certificates it will accept, the OCSP responses it signs, and the `revoked`
state that `certificate_status` and `certificate_statuses` report. Those are
answered from a CRL it holds in memory and reloads on a timer, so a certificate
revoked on one replica stops working against the others, and is reported
`revoked` by them, within `crl_sync_interval_sec` (60s by default) rather than
at once. See
[Revocation across replicas](configuration.md#revocation-across-replicas).

While [`enable_ocsp`](configuration.md#serving-ocsp) serves it, the responder
keeps a second such copy: the set of serials in the inventory, which
decides whether it will speak about a certificate at all. On the shared backends
it is reloaded on its own timer, so a certificate signed on one replica
stops being reported `unknown` by the others within `ocsp_index_sync_interval_sec`
(5m by default). `filesystem` and `sqlite` do not run that job — they
support a single running instance, so nothing else should be writing
certificates there — so on those two the set is what it was at startup. See [OCSP status across
replicas](configuration.md#ocsp-status-across-replicas).

---

## Running a second process against a live store

**Running more than one `vx-cadno` against a `filesystem` or `sqlite` store is
not supported.** Those two have no distributed locking, and a backend without it
permits exactly one running instance. Stop the server before running any command
that reaches storage directly.

This is a property of the backend's locking rather than of its name. The HA
backends — `etcd`, `redis`, `postgres` and `mysql` — coordinate writers across
processes *and* hosts, so on those you may run as many instances as you like, on
as many machines as you like, and the one-instance rule does not apply to them.
Of the `vx-cadno-ctl` commands that reach storage directly, only `migrate` can
reach these backends (`setup` and `import` take a filesystem cadir only), and it
still needs every replica stopped, since nothing detects one that is running
(see [migrating between backends](storage-backends/migrating.md#migrating-between-backends)). Of the
offline `vx-cadno` subcommands, `generate` is safe beside running replicas on
these backends (see [running alongside a live
server](operator-cli.md#running-alongside-a-live-server)), and
`rebuild-inventory-hmac --yes-re-bless` needs them stopped, which you confirm
with `--replicas-stopped` (see
[`rebuild-inventory-hmac`](operator-cli.md#rebuild-inventory-hmac-re-asserting-inventory-integrity)).

### Why only one

Not because of what lands on disk, but because of what does not. Each running
instance answers from state held in its own memory and reconciled through shared
storage: the index of serials it has issued, its OCSP cache, and the CRL its
revocation checks read. On a backend with distributed locking, storage is what
the replicas reconcile that state through. `filesystem` and `sqlite` have no
such mechanism, by design — so a second instance issues certificates the first
never hears of, and **a certificate revoked on one goes on being accepted by the
other**. No amount of finer-grained locking fixes that; only running one
instance does.

### What the server does about it

At startup the server takes an exclusive `flock(2)` on the store and holds it
until it exits — under `<cadir>/locks/` for `filesystem`, and in the hidden
directory beside the database file for `sqlite`. So:

- **A second `vx-cadno` fails to start**, naming the process that holds the
  store: `another vx-cadno or vx-cadno-ctl process is already running against
  this store: vx-cadno (pid 1234) on ca1.example.com since …`. It is a refusal rather than
  a wait, because waiting would only postpone the same answer.
- **The commands that reach storage directly are refused the same way:**
  - `vx-cadno-ctl setup`, `import` and `migrate`;
  - the offline `vx-cadno` subcommands: `csr`, `generate`, `import-ca-cert`,
    and `rebuild-inventory-hmac` on its `--yes-re-bless` path (reporting takes
    no store-wide instance lock).

  Every other `vx-cadno-ctl` subcommand works through the admin API over HTTP
  instead, never opens the store, and is unaffected — asking a running
  instance to sign, revoke or list remains an ordinary thing to do.
- **`migrate` fails at once when both ends are the same store**, rather than
  waiting for ever on a lock it has already taken itself. Migrating a store
  onto itself is not supported.
- **Nothing to clean up after a crash.** The kernel releases an `flock` when the
  holding process dies, however it dies. There is no stale lock to remove and no
  lock file that needs deleting — see the note on `locks/` under
  [the filesystem backend](#filesystem-backend-default). There can be leftover
  processes to stop, if [only the launcher was
  killed](#what-the-lock-cannot-do-and-why-the-rule-matters-more-than-it-does).
- **Under `--daemon` the refusal comes before the fork.**
  - That flag re-execs vx-cadno and discards the child's output, so a refusal
    raised there would reach nobody: you would be told vx-cadno had started,
    get a zero exit, and have the child die in silence.
  - The check therefore runs in the process you started, which fails with a
    non-zero exit and names the holder.
  - It is a pre-flight — it takes the lock and releases it again, and the child
    takes the real one — so a third process that wins the moment between them
    still produces the silent failure. A server that is already running does
    not, which is the case this exists for.

By default vx-cadno runs as [isolated
processes](ca-key-security.md#process-isolation): a launcher, which you start,
and two children it starts, a signer (holds the CA key) and a frontend (serves
requests). The launcher holds the lock, once, on behalf of both children. One
instance means one `vx-cadno` service, not one operating-system process.

### What the lock cannot do, and why the rule matters more than it does

The lock is a backstop, not a licence. It reduces the damage when the
unsupported thing is attempted on one host. It cannot do more than that:

- **`flock(2)` says nothing useful over NFS**, so a cadir or SQLite file shared
  between hosts is not protected at all, and sharing one was never supported.
- **A second process on another host cannot be excluded**, by this or by
  anything else we could build.
- **Absolute paths matter.** Two processes exclude each other only if they
  resolve the same lock directory, so `cadir` and `sql_dsn` should be absolute.
  A relative path used from two different working directories gives two
  independent locks and no mutual exclusion.
- **A lock file that is not a plain file is refused.** The lock directory can
  be group-writable (see [group access on
  SQLite](storage-backends/sql.md#sqlite-group-access)), so a symbolic link, a hard link or
  any other special file found at a lock file's name stops the acquisition with
  an error naming it, and nothing is followed or changed. `vx-cadno` only
  ever creates lock files as plain files, so remove it by hand and find out who
  put it there.
- **Killing the launcher releases the lock while vx-cadno is still serving.**
  The launcher holds the lock for the signer and frontend processes it starts.
  If the launcher alone is killed with `SIGKILL`, by `kill -9` or by the
  kernel's out-of-memory killer, those two keep running and answering requests
  with no lock held. A second `vx-cadno` on another port then starts normally on
  the same store. One on the same port cannot bind it and exits, but under
  `--daemon` nobody sees that: the command reports success and the leftover
  processes go on answering. systemd and container runtimes stop the leftovers
  themselves, so this matters when vx-cadno runs from a shell or with
  `--daemon`. Before starting it again, look for them with `pgrep -ax vx-cadno`
  and stop them with `pkill -x vx-cadno`, which stops every `vx-cadno` on the
  host.
- **Where the store cannot be locked at all** — a filesystem without `flock(2)`,
  a read-only mount — the server logs a warning and starts anyway, because
  refusing over a lock that is unavailable rather than held would stop an
  instance that is otherwise able to run. The rule still holds; only the
  enforcement is missing.

So the rule is not "the lock will stop you". It is that these backends support
one instance, and the lock catches the case it can.

### Running `vx-cadno-ctl` as the service user

- **Run `vx-cadno-ctl` as the user the server runs as**, not as root.
  - The lock files are group-accessible at most, but a command run as root
    still leaves a root-owned lock file the service account cannot open, and
    the server's next acquisition of that name fails.
  - It fails deliberately and loudly, with an error naming the file, its owner
    and `chown -R`, because the alternative is it quietly giving up on locking
    while the root process believes it holds an exclusive one.
  - Under systemd that means `sudo -u puppet vx-cadno-ctl …` (or
    `runuser -u puppet --`), matching the `User=` in the unit.
  - It applies even to commands that only read, such as `migrate` from a live
    source, since taking the lock is what creates the file.

Within a single instance the per-lock-name `flock(2)` coordination added for
`filesystem` and `sqlite` still applies: a command that is not refused outright
waits for the named lock it needs, logging
`Waiting for the vx-cadno lock: another process on this host holds it` the
first time it is refused, so a command that pauses is distinguishable from one
that has hung. A command with a time limit fails when that runs out;
`vx-cadno-ctl migrate` sets none, so it waits until you interrupt it.

### If you run two anyway

The damage is not limited to the stale caches above. On `filesystem`, the
same-host lock excludes another process one lock *name* at a time, and appending
to the inventory takes no cluster-wide lock of its own — only a mutex inside
each process serialises it. Two processes issuing for **different** subjects
therefore hold different `subject:<name>` locks, and can still interleave an
append with its integrity update, leaving an integrity value covering an
inventory that never existed — which the *next* start rejects, and which a
running server's [inventory verification](configuration.md#inventory-verification)
reports within `inventory_verify_interval_sec` as `reason="tampered"`, paging
`VxCadnoInventoryTampered`. On this backend that page may mean this rather than
an edit made from outside.

`sqlite` is not exposed to this interleave, because it writes the inventory entry
and its integrity value in one database transaction. It still supports only one
instance, for the reasons above.

This is an unsupported configuration, and nothing makes the interleave
impossible on `filesystem`: the one-instance rule, and the store lock that holds
operators to it, are the whole of the protection. Stop the server before issuing
certificates from a second process.

A deployment that genuinely needs concurrent writers wants `postgres`, `mysql`,
`redis` or `etcd`, where the entry and its integrity head are written in one
step: SQL in one transaction, redis in one atomic script, etcd in one
transaction. On those backends concurrent writers are the supported case, and
this whole section is moot.

---

## Server-side key generation and the uid

Why a changed uid can stop vx-cadno writing private keys, and what to set. See
[Server-side key generation and the uid](storage-backends/server-side-keys.md).

## Filesystem backend (default)

All state lives under `--cadir`. The on-disk layout matches the OpenVox or
Puppet Server CA, so you can swap in `vx-cadno` without reorganising your SSL tree:

```text
<cadir>/
├── ca_crt.pem              CA certificate
├── ca_key.pem              CA private key (see note)          0600
├── ca_pub.pem              CA public key
├── ca_crl.pem              Certificate Revocation List (see note)
├── inventory.txt           Issued certificate log, in
│                           OpenVox Server's format            0600
├── .inventory.hmac         Inventory integrity value          0600
├── serial                  Kept for OpenVox Server's layout;
│                           unread, since serials are random
├── superseded.json         Certificates awaiting delayed
│                           revocation (see note)              0600
├── private/
│   ├── .inventory_hmac_key inventory integrity key            0600
│   └── <subject>_key.pem   server-generated private keys     0600
├── requests/
│   └── <subject>.pem       pending CSRs
├── signed/
│   └── <subject>.pem       issued certificates
└── locks/
    └── <hash>.lock         same-host lock files              0660
```

> **`ca_key.pem` is where OpenVox Server keeps its CA key**, so a cadir either
> implementation has used has the key where the other looks.
>
> **`superseded.json` is absent until the first supersession.** It appears only
> where [`superseded_cert_revoke_after_sec`](configuration.md#delayed-supersession),
> or a [managed certificate](configuration.md#managed-certificates)'s
> `revoke_after`, grants a replaced certificate an overlap window, and it holds the serials — with their
> subjects and due times — of certificates that have been replaced but not yet
> revoked. Deleting it does not revoke anything; it strands every certificate it
> named, each of which stays valid until it expires. If you must remove it, take
> the serials first and retire them with `vx-cadno-ctl revoke --serial <hex>`.
>
> **`ca_crl.pem` may hold more than one CRL.** Once a chain has been imported
> with `--crl-chain`, the blob is the CA certificate's own CRL followed
> by its ancestors', so agents can check revocation across the full chain. Every backend
> stores it as one logical value — a single file here, a single key elsewhere —
> so nothing below changes; only the number of PEM blocks inside it does. See
> [storage internals](development/storage-internals.md).

(`.inventory.hmac` and `private/.inventory_hmac_key` are integrity data; leave
them in place.)
File permissions are fixed: `0600` for `ca_key.pem`, `inventory.txt`, the
integrity files and `superseded.json`, and for anything under `private/`;
`0660` for the lock files under `locks/`, and `0770` for `locks/` itself;
`0644` for certificates, CSRs, `ca_crt.pem`, `ca_pub.pem`, `ca_crl.pem` and
`serial`. Group access to the lock files lets a member of the cadir's group
hold a lock, and so stop vx-cadno starting or stall signing and revocation;
a umask of `0077` removes it (see [group access on
SQLite](storage-backends/sql.md#sqlite-group-access) for the detail, which applies here too). The CRL is world-readable because it is
public: it is served without authentication, and OpenVox Server writes it
`0644` too. The inventory is not, because it names every subject signed
by the CA certificate. A file vx-cadno rewrites gets its mode, so a cleanup that drops
expired lines from an `inventory.txt` OpenVox Server created leaves it `0600`
where it was `0640`. The blob modes are set on each file as it is created and
your umask cannot widen them; the lock files and the directories are created at
these modes and a tighter umask narrows them further.

`vx-cadno` never changes the mode of an existing file in place, so a file it
does not rewrite is left as you have it. A file it rewrites is replaced by a new
one, with the mode listed above and owned by the user running `vx-cadno`. It
does check its key material at startup. That is `ca_key.pem`, every file under `private/` — the per-subject
`*_key.pem` keys and the inventory-integrity key alike, because that directory
holds secrets by construction — and a `ca_key_passphrase_file` you point it at.
A file readable by every local account
makes it **refuse to start**, naming the file and the `chmod` that fixes it; one
readable only by its group is reported at `Info` and does not stop vx-cadno.

Group access here is not something `vx-cadno` created. Every key it writes on
this backend is `0600`, so a group-readable key in a filesystem cadir came from
outside it — a Kubernetes `fsGroup` ORing group access into the mounted volume
at every mount, somebody's `chmod`, or the OpenVox Server that created the
cadir. It is
tolerated rather than expected, because those are legitimate deployments and
vx-cadno cannot tell from the inside whether that group has members other than
itself. (On the SQLite backend the store genuinely is created group-accessible;
that is described [below](storage-backends/sql.md#sqlite-backend).)
`insecure_allow_world_readable_keys` downgrades the refusal to a loud warning if
you need vx-cadno running to fix the thing it is refusing over.

There is a second refusal, and the opt-out does not cover it: a path holding key
material whose permissions could not be read **at all**. vx-cadno names the
path and the underlying error and stops. The usual cause is a parent directory
the vx-cadno user cannot search. It is separate because it is a different
condition with a different remedy — `chmod o-rwx` clears nothing here — and the
opt-out says "I have weighed this risk", which nobody can have done for a mode
nobody knows.

`locks/` holds lock files, not stored state — named after a hash of the lock
rather than anything readable. They are how a second process on the same host is
kept from writing behind a running server's back; see [Running a second process
against a live store](#running-a-second-process-against-a-live-store).

Two things to expect of them. There is one per distinct lock name, and that
**includes one per subject**, so on a large fleet the directory holds roughly as
many files as `signed/` and never shrinks — retiring a node with
`vx-cadno-ctl clean` removes its certificate, not its lock file.

And with one exception their contents tell you nothing: the per-name lock files
are empty whether the lock is held or not, and whether one is held is visible
only to `fuser`/`lsof`. The exception is the store-wide instance lock, which
records the process holding it — binary name, pid, host and the time it started
— so that a refused second instance can name it. A non-empty lock file is
therefore normal and is **not** a sign of corruption; the record may equally
well name a process that has since exited, because the file outlives every
holder and the kernel releases the lock without erasing it.

Do not delete them while anything may be using the store — see the deletion
hazard in [locking and concurrency](development/locking.md). Sweeping them while
everything is stopped is safe, and backing them up is harmless.

### Configuration

Default. Nothing to set.

```yaml
# /etc/vx-cadno/config.yaml
storage_backend: filesystem   # optional; this is the default
cadir: /etc/puppetlabs/puppet/ssl/ca
```

The server refuses to start on the filesystem backend while any setting only
another backend reads is set: an `etcd_*`, `redis_*` or `sql_*` key, or its
environment variable or flag. That holds whether `storage_backend` is left out
or set to `filesystem`. The offline `vx-cadno` subcommands (`csr`,
`generate`, `import-ca-cert` and `rebuild-inventory-hmac`) refuse the same
configuration, and `vx-cadno-ctl migrate` refuses such a config file on
either side. Without the refusal, a configuration that sets a DSN but has
lost its `storage_backend` would start on whatever is under `cadir`. Where
`cadir` is not persistent that is an empty store, and its empty CRL would accept
every revoked certificate. The error names the settings it found, and from the
server their environment variables too: set `storage_backend` to the backend
they configure, or remove them.

### Sharing the cadir with OpenVox Server

A cadir works with either vx-cadno or OpenVox Server's own CA, as it stands.
vx-cadno keeps the CA key where OpenVox Server does, and writes each
`inventory.txt` line in OpenVox Server's format: a `0x` serial zero-padded to
four hex digits, and `/CN=<certname>`. It also reads the shorter
`<serial> ... /<certname>` form, in the same file. The only change it makes to
an existing line is to drop an expired one during cleanup.

That covers a cadir either OpenVox Server or vx-cadno created.

- **To start vx-cadno on OpenVox Server's cadir**, stop OpenVox Server's CA
  and point `cadir` at the directory. There is no import step. The first start
  logs `No inventory HMAC found on an established store` at `WARN`, once, as it
  establishes the integrity value over an inventory nothing has verified. If
  OpenVox Server still serves agents, also [keep its own copy of the CRL
  current](migrating-from-puppet-server.md#step-8-keep-openvox-servers-crl-current):
  its CA no longer does, and an agent on that host does so only about once a day.
- **To go back to OpenVox Server**, stop vx-cadno (and disable its unit, or
  it starts again at the next boot) and start OpenVox Server's CA on the same
  directory. Nothing in it needs changing first.
  - Keep a copy of `inventory.txt` somewhere outside it if you may come back:
    it is what lets you check, before returning, that OpenVox Server only
    appended.
  - One thing does not carry over: a [delayed
    revocation](configuration.md#delayed-supersession) still pending in
    `superseded.json`. OpenVox Server ignores that file, so a certificate
    vx-cadno replaced whose overlap window is still open stays valid until it
    expires, or until vx-cadno takes the directory back and its sweep resumes.
  - To have those revocations in force under OpenVox Server, retire them first
    with `vx-cadno-ctl revoke --serial <hex>`, or let the sweep empty the file.
- **To return to vx-cadno after OpenVox Server has signed anything**, rebuild
  the inventory integrity value first. OpenVox Server appends to
  `inventory.txt` without updating `.inventory.hmac`, so vx-cadno refuses to
  start while that value is stale; see
  [`rebuild-inventory-hmac`](operator-cli.md#rebuild-inventory-hmac-re-asserting-inventory-integrity).
  That is the only preparation.

Two conditions apply, and neither is about the directory's contents.

1. **Both must run as the same user.**
   - vx-cadno cannot read a key OpenVox Server created group-readable for
     `puppet`. In the other direction, vx-cadno creates the CA key, the
     inventory and the other private files `0600`, so only its own user can
     read them.
   - This is already satisfied: OpenVox Server runs as `puppet`, and so does
     the shipped systemd unit, so no drop-in and no group change is needed.
   - The configuration is `0640 root:puppet`, so `sudo -u puppet vx-cadno …`
     can read it as well.
   - The cost is the one [sharing the `puppet`
     account](systemd.md#why-puppet-and-not-a-private-account) describes:
     OpenVox Server can read vx-cadno's `private/` files, including the
     inventory integrity key.
2. **The CA key must be a plain PEM file in the cadir**, because that is the
   only kind OpenVox Server can use. With `encrypt_ca_key`, `ca_key_file`
   pointing elsewhere, or the [OpenBao Transit](openbao-transit.md) key
   provider, the cadir does not hold a key OpenVox Server can sign with.

The other backends do not share a format with OpenVox Server. Moving to one
converts the data, which you do with
[`vx-cadno-ctl migrate`](storage-backends/migrating.md#migrating-between-backends).

---

<a id="configuration-1"></a>
<a id="cli-flags"></a>
<a id="environment-variables"></a>
<a id="operational-notes"></a>

## etcd backend

Configuration, flags, environment variables and operational notes. See
[etcd backend](storage-backends/etcd.md).

<a id="configuration--direct-connection"></a>
<a id="configuration--sentinel-managed-failover"></a>
<a id="cli-flags-1"></a>
<a id="environment-variables-1"></a>
<a id="operational-notes-1"></a>

## Redis / Valkey backend

Direct and Sentinel configuration, flags, environment variables and operational notes. See
[Redis / Valkey backend](storage-backends/redis.md).

<a id="sqlite-backend"></a>
<a id="postgresql-backend"></a>
<a id="mysql--mariadb-backend"></a>
<a id="database-rights-for-schema-migrations"></a>
<a id="how-long-startup-may-wait"></a>
<a id="keeping-the-database-password-private"></a>
<a id="sql-environment-variables"></a>

## SQL backends

SQLite, PostgreSQL, MySQL and MariaDB: configuration, database rights, startup waits and passwords. See
[SQL backends](storage-backends/sql.md).

<a id="configuration-2"></a>
<a id="cli-flags-2"></a>
<a id="environment-variables-2"></a>
<a id="behaviour"></a>
<a id="removing-an-orphaned-ca-key"></a>
<a id="with-the-ca-key-at-a-provider"></a>

## CA cert/key as local files

Reading the CA certificate and key from files beside any backend. See
[CA cert/key as local files](storage-backends/ca-files.md).

## Migrating between backends

Copying a store to another backend with `vx-cadno-ctl migrate`. See
[Migrating between backends](storage-backends/migrating.md).

## Choosing a backend

| | `filesystem` | `sqlite` | `postgres` / `mysql` | `etcd` | `redis` / `valkey` |
| --- | --- | --- | --- | --- | --- |
| Replicas | one active | one active | many (active/active) | many (active/active) | many (active/active) |
| Operational dependencies | none | none (single file) | SQL server | healthy etcd cluster | Redis/Valkey primary (+ Sentinel) |
| CA key exposure | local file | in DB unless `ca_key_file` set | in DB unless `ca_key_file` set | in etcd unless `ca_key_file` set | in Redis unless `ca_key_file` set |
| Backup/restore | tar `<cadir>/` | copy `.db` (+ WAL) + local dirs | DB dump + local dirs | etcd snapshot + local dirs | RDB/AOF + local dirs |
| Cross-node consistency | single node | single node | strong | strongest | strong (narrow failover window) |
| Second instance, same store | refused (`flock`) | refused (`flock`) | supported | supported | supported |
| Drop-in for OpenVox or Puppet Server CA | yes | no (key paths change) | no (key paths change) | no (key paths change) | no (key paths change) |

> **If you publish an upstream CRL chain:** `vx-cadno-ctl import`
> writes to a local filesystem directory only, and on `filesystem` too it takes
> the instance lock, so it refuses to run beside a server. On every backend,
> then — and on any backend under `ca_key_provider: openbao` — the
> [`crl_chain`](configuration.md#publishing-an-upstream-crl-chain) block
> (`crl_chain.urls` or `crl_chain.file`) is not merely the better way to keep
> ancestor CRLs current, it is the only one that does not require stopping
> vx-cadno. On a non-`filesystem` backend there is a `migrate` round trip if
> you can neither fetch the CRLs nor deliver a file to the pod — see
> [re-importing a chain](migrating-from-puppet-server/refreshing-crls.md#refreshing-ancestor-crls)
> for it, and for the limits. Under `ca_key_provider: openbao` there is **no**
> fallback: there is no exportable key at all.

Use `filesystem` for single-node installs or migrating from an OpenVox or
Puppet Server CA. Use `sqlite` for a single-node install that prefers one database file
over a cadir tree (e.g. simpler backups). Use `postgres` or `mysql` when you
want multiple `vx-cadno` replicas backed by a database you already operate.
Use `etcd` when you need multiple replicas and want the strongest cross-node
guarantees. Use `redis` (or its alias `valkey`) when you already run Redis or
Valkey and are
willing to accept the narrower failover window in exchange for reusing existing
infrastructure.

---

## Internals

The key layout for each backend (on disk and in the store), the cross-node
coordination mechanisms, the SQL schema, and the inventory integrity design are
documented in
[storage internals](development/storage-internals.md) and
[the inventory store](development/inventory-store.md) — reference material for
contributors, not needed to deploy.
