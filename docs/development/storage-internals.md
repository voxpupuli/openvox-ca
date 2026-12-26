# Storage backend internals

Reference material for contributors working on the storage layer. Deploying
`vx-cadno` needs none of this — see the user-facing
[storage backends](../storage-backends.md) guide instead. The inventory
integrity design has its own document, [the inventory store](inventory-store.md).
Back to the [development documentation](README.md).

## Backend contract

`vx-cadno` abstracts its persistent state behind a pluggable **Backend**
interface. Every backend serves the following logical keys:

| Logical key | Purpose | Writer |
| --- | --- | --- |
| `ca_cert` | CA certificate (PEM) | bootstrap / import |
| `ca_pubkey` | CA public key (PEM, PKIX in a `PUBLIC KEY` block, companion to `ca_cert`). Read only by `import-ca-cert --force`, to recognise the stored CRL when finishing an import that stopped after it wrote `ca_cert`; an import therefore writes it last | bootstrap / import / seed |
| `ca_key` | CA private key (PEM, optionally AES-256-GCM encrypted) | bootstrap / import / `vx-cadno csr --create-key` |
| `crl` | Certificate Revocation List (PEM). May hold several concatenated CRLs when a chain has been imported: this CA's own first, ancestors after it. The re-sign path (`readStoredCRL`) takes block 0; the whole-blob consumers are `GET`/`PUT /certificate_revocation_list/ca`, `/expirations` (block 0 as `ca_crl`, every block keyed by issuer CN as `crls`, and neither if any block fails to parse), the Kubernetes and file exporters (the whole chain by default), `loadCRLCache` and `SyncCRLCache` (which search every block for the one signed by the CA certificate), `storedCRLChain` on the import path, `ResignStoredCRL` (`import-ca-cert --force`, which finds our CRL by signature and keeps those of the CAs in the new bundle), `publishedUpstream` and `RefreshCRLChainFile` (the `crl_chain.file` job), the metrics collector's per-issuer freshness series (`UpstreamCRLStatuses`, alongside its block-0 reads), `crlChainLocked` on the re-sign path — which preserves the stored ancestor blocks when `crl_chain.file` is unset, or names a file that does not exist; a file that is read and accepted is authoritative and the stored ancestors are replaced by what it names, and any other read or decode error fails the re-sign — and `MergeFetchedUpstreamCRLs`, the `crl_chain.urls` merge, which reads the stored ancestors and writes back the merged set through the re-sign path; and `HoldReadinessForUpstreamChain`, the `crl_chain.urls` readiness hold, which decodes the whole chain once at startup to decide whether any upstream CRL is stored. Revocation questions are answered from `cachedCRL`, which `loadCRLCache` fills with the block this CA signed — the newest block it signed, wherever it sits, so a stale copy of ours at block 0 is passed over as readily as an ancestor's | bootstrap, revoke, rotate, import, seed |
| `serial` | Kept for OpenVox Server's layout, written as `0001` only when absent, so a store adopted from OpenVox Server keeps its own; never read, since serials are random | seed / import |
| `inventory` | Log of issued certificates | sign / import / cleanup prune; created empty by bootstrap, CA import and seed |
| `inventory_hmac` | Inventory integrity head (blob HMAC, or hash chain on the structured backends: SQL, etcd, redis) | sign / import / cleanup prune / startup baseline / `rebuild-inventory-hmac` / migrate |
| `hmac_key` | Integrity key for `inventory_hmac` | first run |
| `superseded` | JSON list of certificates a renewal has replaced and that are awaiting delayed revocation: `{serial, subject, revoke_at}` per entry. Absent until the first supersession: a renewal that retires the certificate it replaced records one unless `superseded_cert_revoke_after_sec` is 0 (unset means 24 hours), and a `managed_certs` entry's `revoke_after` sets its own window. Read-modify-written whole, under the cluster `crl` lock so an append and the sweep's rewrite exclude each other | renew / auto-renew / managed reconcile / revoke / supersession sweep |
| `csr/<subject>` | Pending certificate signing request (PEM), per subject | CSR submission |
| `cert/<subject>` | Issued certificate (PEM), per subject | sign / import |

`inventory` is the only key that is appended to; all other keys are whole-blob
read/write/delete. `Backend.AppendLine` itself accepts any key, and its contract
guarantees an atomic append within one process only.

*seed* above is `seedSupportingState` (`internal/ca/init.go`): a start that
finds a certificate and key but not the supporting state writes it then, rather
than at bootstrap. It covers a CA mounted into an empty backend via an overlay,
and a bootstrap that failed partway — including one that failed on `ca_pubkey`
itself, which nothing else would write again.

## Filesystem layout (full)

```text
<cadir>/
├── ca_crt.pem                      (KeyCACert)
├── ca_key.pem                      (KeyCAKey)          0600
├── ca_pub.pem                      (KeyCAPubKey)
├── ca_crl.pem                      (KeyCRL)
├── serial                          (KeySerial)
├── inventory.txt                   (KeyInventory)      0600
├── .inventory.hmac                 (KeyInventoryHMAC)  0600
├── superseded.json                 (KeySuperseded)     0600
├── private/
│   ├── .inventory_hmac_key         (KeyHMACKey)        0600
│   └── <subject>_key.pem           server-gen keys     0600
├── requests/
│   └── <subject>.pem               (csr/<subject>)
├── signed/
│   └── <subject>.pem               (cert/<subject>)
└── locks/
    └── <sha256(name)>.lock         not a logical key   0660
```

`ca_key` is `ca_key.pem`, where OpenVox Server keeps it. `Exists` and the
startup permission check (`CAKeyFile` in `internal/storage/filesystem.go`)
decide from the file's existence alone and never read the key, which the
frontend process must not hold. A `ca_key.pem` that is a symlink leading nowhere
is `ErrCAKeyLinkBroken` from `Get`, `Put`, `Delete` and `Exists`, never "no
key": read as absent, it would have `migrate` skip the key and `Init` take the
no-key branches.

`locks/` is the exception to the mapping above: its files are not blobs and have
no logical key, so `Get`/`Put`/`List`/`Migrate` never touch them. They are the
same-host `flock(2)` targets described under
[cross-node coordination](#cross-node-coordination) below.

## etcd backend

### Key layout

With the default prefix `/puppet-ca`:

| Logical key | etcd key |
| --- | --- |
| `ca_cert` | `/puppet-ca/ca/cert` |
| `ca_pubkey` | `/puppet-ca/ca/pubkey` |
| `ca_key` | `/puppet-ca/ca/key` |
| `crl` | `/puppet-ca/ca/crl` |
| `serial` | `/puppet-ca/serial` |
| `inventory` | `/puppet-ca/inventory/data` (presence marker only; see below) |
| `inventory_hmac` | `/puppet-ca/inventory/hmac` |
| `hmac_key` | `/puppet-ca/private/hmac_key` |
| `superseded` | `/puppet-ca/superseded` |
| `csr/<subject>` | `/puppet-ca/requests/<subject>` |
| `cert/<subject>` | `/puppet-ca/signed/<subject>` |

Stored values carry an 8-byte big-endian `time.UnixNano` mtime prefix so
`GET /puppet-ca/v1/certificate_revocation_list/ca` still answers
`If-Modified-Since` without a second round-trip.

The certificate inventory is not stored at `inventory/data` — that key is only
a presence marker, with an empty payload. A non-empty payload is refused at
startup (see [the inventory store](inventory-store/key-value-stores.md#the-etcd-decomposition)).
The inventory itself is decomposed into one key per issued certificate under
`inventory/entries/<seq>`, with `inventory/seq` acting as sequence allocator
and mutation fence and `inventory/by-serial/<serial>` /
`inventory/by-subject/<subject>` as index keys. Appends are transactions
guarded on the fence's `ModRevision` with bounded retry, so concurrent
appends across replicas lose nothing and duplicate serials are rejected
cluster-wide. See
[the inventory store](inventory-store/key-value-stores.md#the-etcd-decomposition) for the full
key family and the rules that keep it coherent. When two replicas race to
bootstrap, the distributed `bootstrap` lock (see
[locking and concurrency](locking.md)) prevents double-writes of `ca/cert` and
`ca/key`: the loser, once it holds the lock, loads the winner's certificate and
key and continues. The two keys themselves are written by plain `Put`s.

### Cross-node coordination

Operations that read, modify, and write shared state — CA
bootstrap, CRL rotation during revocation, CSR-then-autosign sequencing — are
serialised across replicas by distributed locks implemented on top of etcd's
`concurrency.Mutex`. The backend keeps a lease-backed session (30s TTL) and
grabs per-name mutexes under `<prefix>/locks/<name>`. This section owns the
per-backend *mechanism*; the lock *names*, every operation that holds each one,
are documented in
[the three tiers](locking/tiers.md#tier-1-cluster-wide-named-locks-withlock), and
the ordering invariant in [lock ordering](locking.md#lock-ordering). Those are
authoritative,
so they are not duplicated here (the backend table in the three tiers is only a summary of the
mechanism detail below).

The session belongs to the backend, not to the request that happens to create
it ([tier 1](locking/tiers.md#tier-1-cluster-wide-named-locks-withlock) has the
rule and why). `ensureSession` grants the lease under the
caller's context, bounded by the request timeout, then starts the session with
`concurrency.WithLease` on a context the backend owns and only `Close` cancels.
`Close` revokes the lease before cancelling that context, so locks the backend
still holds free at once, and gives up after the request timeout if etcd cannot
be reached. That wait comes after the HTTP drain, so during an outage it can
outlast the launcher's shutdown headroom; the lease then lapses on its TTL.

`AcquireLock` checks the session's `Done()` channel after `Mutex.Lock` returns,
and refuses with `concurrency.ErrSessionExpired` if the keepalive has stopped.
`Lock` only checks that its key exists, which it does until the lease expires on
the server, so it would otherwise grant a lock that another replica can take
within seconds. The refused key is deleted.

A key the backend fails to delete stays on a lease it goes on renewing, so
every other replica would wait for it until this one next took the same name.
Two paths can leave one. A release can fail to delete (an etcd stall longer than
the request timeout, say). And `Lock` can fail with its key on the server: a
commit whose answer is lost to the caller's deadline leaves the key without a
revision for `Mutex.Unlock` to act on, so `AcquireLock` deletes this session's
key directly whenever `Lock` fails. That key is
`<prefix>/locks/<name>/<lease ID in hex>`, the one the library writes. Both
paths go through `etcdUnlocker`, which retries the delete in the background
every 500ms until it succeeds or the session stops renewing, at which point the
lease and the key lapse within the TTL. It holds the per-name process-local
mutex until then, because a re-acquisition by the same backend reuses the very
same key, and a retry landing after it would delete a live lock. It logs the
outcome, naming the key. A put still in flight when the delete lands can strand
the key regardless; that needs a lost commit and a stall together, and it ends
when this replica next takes the name.

If a replica holding a lock crashes without calling Unlock, the etcd lease
expires after 30s and the lock is released automatically. For the filesystem
backend (single-node), the same call path falls through to a same-host lock: an
exclusive `flock(2)` on `<cadir>/locks/<sha256 of the name>.lock`, taken behind
a per-name process-local `sync.Mutex` and released when the descriptor closes.
That excludes another process on the host and nothing beyond it — see
[the three tiers](locking/tiers.md#tier-1-cluster-wide-named-locks-withlock) for why
the two capabilities are separate interfaces.

## Redis / Valkey backend

### Key layout

With the default prefix `puppet-ca` (Redis convention uses `:` as a
separator):

| Logical key | Redis key |
| --- | --- |
| `ca_cert` | `puppet-ca:ca:cert` |
| `ca_pubkey` | `puppet-ca:ca:pubkey` |
| `ca_key` | `puppet-ca:ca:key` |
| `crl` | `puppet-ca:ca:crl` |
| `serial` | `puppet-ca:serial` |
| `inventory` | `puppet-ca:inventory:data` (presence marker only; see below) |
| `inventory_hmac` | `puppet-ca:inventory:hmac` |
| `hmac_key` | `puppet-ca:private:hmac_key` |
| `superseded` | `puppet-ca:superseded` |
| `csr/<subject>` | `puppet-ca:requests:<subject>` |
| `cert/<subject>` | `puppet-ca:signed:<subject>` |

Stored values carry an 8-byte big-endian `time.UnixNano` mtime prefix so
`ModTime` is answered from the same round-trip as the value.

The certificate inventory is not stored at `inventory:data` — that key is only
a presence marker, with an empty payload. A non-empty payload is refused at
startup (see
[the inventory store](inventory-store/key-value-stores.md#the-redis-decomposition)).
The inventory itself is decomposed into one hash field per issued certificate
in `inventory:entries`, with `inventory:seq` acting as sequence allocator and
mutation fence and `inventory:by-serial` / `inventory:by-subject` as index
hashes. Each append, prune, delete, record update or line append is one
server-side Lua script — atomic by construction, so an append either applies
whole or not at all, and duplicate serials are rejected cluster-wide. A
whole-inventory replace or import (`Put` of the `inventory` key) is several
scripts (a wipe, one per 512 records, then a finish), so it is not atomic as a
whole. A script's atomicity is the primary's: unlike etcd's
consensus-backed writes above, Redis replication under Sentinel is
asynchronous, so a failover can still lose an entry the primary had
acknowledged but not yet replicated. Decomposition does not change that — it
is the same caveat `AcquireLock` documents for locks. See
[the inventory store](inventory-store/key-value-stores.md#the-redis-decomposition) for the full
key family and the rules that keep it coherent.

### Cross-node coordination

Cross-replica locks are implemented with `SET NX PX` using a per-acquisition
random token. A background heartbeat extends the TTL (default 30s) while the
lock is held; `Unlock` runs a Lua script that deletes the key only when the
stored value still matches the caller's token. Lock names and their holders
are shared across every backend and documented in
[the three tiers](locking/tiers.md#tier-1-cluster-wide-named-locks-withlock). If
a replica holding a lock
crashes, the lock releases automatically when the TTL elapses.

Redis replication under Sentinel is asynchronous, so an in-flight failover
could in theory hand a lock to a new holder while the old primary briefly keeps
the prior entry. The resulting window is narrow and bounded by the lock TTL;
operators who need strict cross-node linearizability should prefer the etcd
backend.

## SQL backends

A single shared backend stores every logical key as one row in a key-value
table, with the certificate inventory broken out into its own structured table.
Server-generated per-subject private keys are not logical keys: they stay on
local disk, in the `private/` directory shown in the
[filesystem layout](#filesystem-layout-full). The same implementation drives every
dialect; only the driver, a few SQL clauses, and the cross-node lock mechanism
differ. SQLite uses [`modernc.org/sqlite`](https://pkg.go.dev/modernc.org/sqlite)
(a pure-Go translation, no CGO), so the default `CGO_ENABLED=0` and
`GOEXPERIMENT=boringcrypto` (FIPS) builds are unaffected.

### Schema and migrations

Most logical keys live in a key-value table, `puppet_ca_blobs`:

| Column | Purpose |
| --- | --- |
| `blob_key` | logical key (primary key) — e.g. `ca_cert`, `cert/<subject>` |
| `data` | blob payload |
| `kind` | visibility hint (public/private); recorded, not enforced |
| `modified_at` | last-write timestamp, used to answer `ModTime` |

Migrations are managed by [bun](https://bun.uptrace.dev/)'s migrator. On every
start the backend runs any pending migrations and records applied versions in
its own `bun_migrations` table. Migrations are defined as Go functions, so one
definition emits dialect-correct DDL across SQLite, PostgreSQL, MySQL and
MariaDB.

bun does **not** serialise concurrent migration runners on its own. It creates a
`bun_migration_locks` table and exposes `Migrator.Lock`/`Unlock`, but `Migrate`
never calls them, and it records a migration as applied *before* running it. Two
processes starting together — separate replicas, or the signer and frontend of
one replica — will therefore both see a version as unapplied, both record it,
and both run its DDL; the loser fails on work the winner already did, and the
version stays recorded and is never retried. `EnsureReady` closes that hole with
four measures:

- It holds the backend's own distributed lock (`sql-schema-migrate`) across the
  whole run, taken before any migration state is read.
- It passes `WithMarkAppliedOnSuccess`, so a failed migration is retried on the
  next start rather than remembered as done.
- Each migration's DDL runs in a transaction where the dialect has transactional
  DDL (PostgreSQL and SQLite), and every statement is idempotent, so MySQL —
  which commits implicitly on each DDL statement — recovers by re-running.
- The run gets its own timeout rather than the per-statement request timeout, so
  a slow index build cannot be cut off part-way.

SQLite has no distributed lock, so `EnsureReady` walks the same tiers
`WithLock` does — by hand, since the migration budget and the "waiting for the
lock" announcement belong to it — and takes the same-host `flock` instead. Two
processes sharing one file therefore do not race here. Where even that is
unavailable (an in-memory database, a platform without `flock(2)`) the fallback
is the process-local mutex, and the transactional, idempotent migrations mean a
loser fails cleanly and succeeds on its next start rather than leaving the
schema half-changed.

On MySQL or MariaDB, the first-run migration widens the `data` column to `LONGBLOB`
(MySQL's default `BLOB` caps at 64 KiB, too small for large blobs such as the
CRL).

### Structured inventory

The SQL backends do not store the inventory as one growing `inventory` blob.
Each issued certificate is a row in a dedicated `puppet_ca_inventory` table,
indexed by subject:

| Column | Purpose |
| --- | --- |
| `id` | autoincrement key; also defines issuance order |
| `serial` | certificate serial (unique) |
| `subject` | certificate subject (indexed) |
| `not_before` / `not_after` | validity window, stored as the inventory.txt strings |
| `fingerprint_sha256` | SHA-256 fingerprint; `NULL` means "no projection, read the PEM" |
| `dns_alt_names` | DNS subject alternative names, JSON array; `NULL` when empty |
| `ip_alt_names` | IP address subject alternative names, JSON array; `[]` when empty, `NULL` only when there is no projection |
| `auth_extensions` | Puppet auth extensions, JSON object; `NULL` when empty |
| `fingerprints` | fingerprints in digests other than SHA-256, JSON object keyed by digest; `NULL` when there are none |
| `state` | `signed` or `revoked`, projected from the signed CRL (indexed) |
| `revoked_at` | revocation time; `NULL` unless revoked |

The last seven columns make the table double as the certificate index; see
[the inventory store](inventory-store.md) for what reads them and how a missing
projection falls back to the stored PEM. `not_after` is indexed alongside
`state` ahead of the queries that would use it (see the note in
[the certificate-index migration](../../internal/storage/20260725000000_certindex.go)).

This turns appends and revocation lookups (`LatestSerialForSubject`) into
single-row operations instead of scanning the whole inventory. Integrity uses a
**hash chain** rather than a whole-blob HMAC. See
[the inventory store](inventory-store.md) for the full design.

### Cross-node coordination

Lock names and holders are documented in
[the three tiers](locking/tiers.md#tier-1-cluster-wide-named-locks-withlock), and
ordering in [lock ordering](locking.md#lock-ordering); only the per-dialect
mechanism differs:

- **SQLite** is single-node: `AcquireLock` reports
  `ErrDistributedLockingUnsupported` and `WithLock` falls through to the
  same-host `flock`, exactly as the filesystem backend does.
  - The lock files live in a hidden `.<database>.locks/` directory beside the
    database, alongside the `-wal` and `-shm` files SQLite maintains itself; the
    database file is never flocked, because SQLite locks that.
  - Beside the *resolved* database: the backend decodes the DSN's
    percent-escapes and follows a chain of symlinks, bounded the way the kernel
    bounds its own (`resolveSQLitePath`), and the sidecar names, the lock
    directory and the paths the permission check judges all derive from that one
    path, so every spelling of one database shares one lock directory.
  - The backend also creates the database file itself, with `O_EXCL` at
    `sqliteFilePermCreate`, before the driver opens it — so its mode, and
    through SQLite the sidecars', is chosen rather than inherited from the
    umask.
  - A lock *table* was rejected rather than merely not chosen: the pool is
    pinned to one connection, so a `BEGIN IMMEDIATE` held for the duration of
    the critical section would own the only connection the work inside it needs.
  - The backend also appends `_txlock=immediate`, `busy_timeout`, and
    `journal_mode=WAL` to the DSN unless already set.
- **PostgreSQL** uses session-level advisory locks.
  - The lock name is mapped to the `bigint` key `pg_advisory_lock` requires
    through a *partitioned* key space, not a uniform hash: a reserved singleton
    name (`bootstrap`, `crl`, `sql-schema-migrate`, `hmac-key`; the
    authoritative list is `reservedLockOrdinals`) takes a namespaced base plus
    its hand-assigned ordinal, with bit 63 clear.
  - Every other name (each `subject:<name>` lock, and the `capability-probe`
    lock that `SupportsDistributedLocking` takes) takes the leading 64 bits of
    SHA-256 over the domain-separated name with bit 63 set. The two halves
    cannot meet, so no subject name can reach a singleton's key; see rule 11 of
    [locking](locking.md#rules-for-new-or-changed-code) for why.
  - The lock is taken on a dedicated connection and released with
    `pg_advisory_unlock` on that same connection. A crashed replica's session
    ends and the lock releases automatically.
  - A process-local mutex serialises in-process callers first so they don't each
    tie up a blocked connection.
- **MySQL or MariaDB** uses named locks via `GET_LOCK` / `RELEASE_LOCK` on a
  dedicated connection. The lock name is mapped to a stable identifier within
  MySQL's 64-character `GET_LOCK` limit, partitioned on the same principle:
  `vx-cadno:0:<name>` for a reserved singleton, `vx-cadno:1:<128-bit hex>`
  for everything else; acquisition polls with a one-second
  server-side wait so caller-context cancellation is honoured. Concurrent
  inventory appends serialise on a `FOR UPDATE` transaction; an InnoDB deadlock
  (the expected outcome when two replicas race to create the same not-yet-
  existing row) is retried transparently.

## Optional capabilities

Two properties vary by backend and are not visible from the `Backend` interface
alone: whether named locks coordinate across processes and hosts
(`SupportsDistributedLocking`), and whether an inventory append and its
integrity-head update commit together (`SupportsAtomicInventory`).
`StorageService` answers both, because callers that need to know cannot
determine them for themselves. `vx-cadno generate` uses them to decide
whether it is safe to write to storage a live server is also using, and
`vx-cadno rebuild-inventory-hmac` uses them to decide whether it can refuse
at all — on a backend that coordinates across hosts the single-instance rule
does not apply, so it requires an explicit `--replicas-stopped` assertion
instead. See the `capability-probe` row in
[tier 1: cluster-wide named locks](locking/tiers.md#tier-1-cluster-wide-named-locks-withlock).

A third question sits beside them without belonging in the table, because it is
not a property of a backend: `storage.LockIsEnforced` is a package-level
predicate over an `Unlocker`, answering whether an instance lock that was
successfully taken actually excludes anybody.
`AcquireInstanceLock` returns a working no-op — nil error, usable `Unlocker` —
on every backend it has nothing to enforce for, and the difference is invisible
to the caller. It matters to `rebuild-inventory-hmac`, whose correctness depends
on the store being quiet: where the lock excludes nobody it requires an explicit
`--yes-re-bless` plus `--replicas-stopped` assertion instead of relying on a
refusal that will not come.

It asserts the safe condition positively — an `Unlocker` it does not recognise
reads as unenforced — because the failure direction of the negative form is to
convert "cannot be shown to be quiet" into "proceed". It keys on which lock was
taken rather than on the unlocker's type: every named lock (`crl`, `bootstrap`,
`hmac-key`, `subject:<name>`) is implemented the same way, and holding one of
those says
nothing about being the only instance.

| Backend | `SupportsDistributedLocking` | `SupportsAtomicInventory` |
| --- | --- | --- |
| `postgres`, `mysql` | yes | yes |
| `sqlite` | no | yes |
| `etcd`, `redis` | yes | yes |
| `filesystem` | no | no |

**"Atomic" here covers the line append *and* the integrity-head update
together**, which is narrower than the word's use in the backend sections above.
Only the filesystem backend now answers `false`: it reads the whole inventory,
appends, and writes a recomputed whole-blob HMAC as a separate step, and it is
that pair being non-atomic which lets a concurrent appender leave an integrity
value covering a state that never existed. etcd and Redis advance the
chain head inside the CAS append and the Lua script respectively.

`SupportsAtomicInventory` wraps `asInventoryStore`, so it is true exactly for
backends implementing `InventoryStore` — the SQL backends including SQLite, plus
etcd and Redis.
It is a method rather than a caller-side type assertion because
`asInventoryStore` unwraps `OverlayBackend`, and a caller asserting on the
wrapper would answer "no" for a SQL backend that happens to be overlaid by
`ca_cert_file`.

`SupportsDistributedLocking` deliberately does **not** answer
`_, ok := backend.(Locker)`. That assertion is true for two backends that need
not provide any lock across hosts: `SQLBackend` implements `Locker` but returns
`ErrDistributedLockingUnsupported` for SQLite, and `OverlayBackend` implements
it but delegates to a base that may not. Those configurations can at most
exclude other processes on the same host (`SameHostLocker`, an `flock(2)`, which
an in-memory database or a platform without `flock` does not have). A caller
using the assertion to decide whether another replica is safe would be told the
opposite of the truth in exactly the configurations where it matters. So the
method reproduces `WithLock`'s decision instead — same `AcquireLock` call, same
classification of the result, lock released immediately.

It returns three outcomes, not two. A non-sentinel `AcquireLock` failure means
the lock service is unreachable, which `WithLock` treats as fatal; reporting
that as `false` would tell an operator their backend does not do distributed
locking when the truth is that it is temporarily unavailable.

The probe cannot be folded into `WithLock` — that would add a lock round trip
to every `Sign` — so the two necessarily duplicate the classification. A
`DescribeTable` in
[internal/storage/capability_test.go](../../internal/storage/capability_test.go)
runs the backends constructible without a live service — `filesystem`, `sqlite`
and a stub `Locker` — through both and asserts they agree. That spec is what
keeps the probe and `WithLock` from drifting, not the type system.

That agreement table covers the *locking* column only: `postgres`, `mysql`,
`etcd` and `redis` are classified there by the code above rather than by a spec,
because the probe needs a live service to answer. `SupportsAtomicInventory` has
no such constraint — it is a pure type probe, so the same file covers `etcd` and
`redis` in-process alongside `filesystem`, in two further tables (one per
answer). **Add a new backend to the locking agreement table and to the matching
`SupportsAtomicInventory` table wherever each can construct it in-process**, and
otherwise state its classification here.

## Extending

The `Backend` interface is defined in
[internal/storage/backend.go](../../internal/storage/backend.go). To add a new
backend:

1. Implement the interface.
2. Declare its optional capabilities (see above), including the
   `capability_test.go` tables **and the operator-facing table in
   [operator-cli.md](../operator-cli.md#running-alongside-a-live-server)**, which
   tells operators whether it is safe to mint against a running server.
3. Register it in
   [internal/storage/spec.go](../../internal/storage/spec.go)'s
   `NewServiceFromSpec`.
4. Add any backend-specific config fields to
   [internal/config/storage.go](../../internal/config/storage.go)'s
   `StorageConfig` (shared by the server and `vx-cadno-ctl migrate`, and mapped
   to a `BackendSpec` by `ToBackendSpec`).

The `OverlayBackend` wrapper (overlay.go) shows how to compose a backend with
local-file overrides. A new backend is automatically migratable —
`vx-cadno-ctl migrate` works against any `Backend` implementation with no extra
code.

## Tests

Backend integration suites are gated behind Go build tags. See
[testing](testing.md) for the `mage test:backends*` targets, and
[`AGENTS.md`](../../AGENTS.md) for the build-tag conventions. The opt-in
environment variables for pointing a suite at a real service:

```bash
# etcd (embedded, no external service needed)
go test -tags=etcd_integration ./internal/storage/...

# Redis / Valkey
VX_CADNO_TEST_REDIS_ADDR=127.0.0.1:6379 \
    go test -tags=redis_integration ./internal/storage/...

# PostgreSQL: a throwaway server and a superuser role (see below)
VX_CADNO_TEST_POSTGRES_DSN="postgres://puppetca:puppetca@127.0.0.1:55432/puppetca?sslmode=disable" \
    go test -tags=postgres_integration ./internal/storage/...

# MySQL / MariaDB
VX_CADNO_TEST_MYSQL_DSN="user:pass@tcp(127.0.0.1:3306)/db" \
    go test -tags=mysql_integration ./internal/storage/...
```

Point the PostgreSQL suite only at a server you can throw away.
`mage test:backendsPostgres` starts one from
`test/compose-backends-postgres.yml`, runs the suite against it and tears it
down again. For the manual `go test` above, start that server yourself first
with `docker compose -f test/compose-backends-postgres.yml up -d --wait`, and
remove it afterwards with
`docker compose -f test/compose-backends-postgres.yml down --volumes`.
Its TLS specs mint their own certificates, write them into the
server's data directory, and switch the server's TLS on and off again with
`ALTER SYSTEM`. That needs a superuser role and a DSN naming a TCP host, and on
a shared server it would discard any `ssl`, `ssl_cert_file` or `ssl_key_file`
setting made the same way.
