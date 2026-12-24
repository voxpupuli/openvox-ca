# The three tiers

For contributors changing code that takes a lock. Back to
[Locking and concurrency](../locking.md).

Locking happens at three distinct levels. They are not interchangeable — each
protects against a different class of interleaving.

| Tier | Mechanism | Protects against | Defined in |
| --- | --- | --- | --- |
| Cluster-wide named locks | `StorageService.WithLock(ctx, name, fn)` | Concurrent mutations from **other replicas** sharing the same backend, or failing that from **other processes on this host** | [storage.go](../../../internal/storage/storage.go) |
| Storage-service mutexes | `serialMu`, `inventoryMu` (RW), `crlMu` (RW), `fileMu` (RW) | Interleaved compound storage operations **within this process** | [storage.go](../../../internal/storage/storage.go) |
| CA in-memory state | `ca.CA.mu` (RW) | Torn reads/writes of the CA's **in-memory caches** | [ca.go](../../../internal/ca/ca.go) |

## Tier 1: cluster-wide named locks (`WithLock`)

`StorageService.WithLock` runs `fn` while holding a named lock, taking the
strongest lock the backend offers. Three sub-tiers, tried in order:

1. **`Locker`** — coordinated across every replica sharing the backend (etcd,
   Redis, PostgreSQL, MySQL).
2. **`SameHostLocker`** — coordinated across every process on this host, and
   across no more than that. An exclusive `flock(2)` on a file per lock name,
   provided by the two single-node backends (filesystem, SQLite).
3. A process-local named `sync.Mutex`, for a backend offering neither.

The two capabilities are deliberately separate interfaces rather than one with
a quality setting. A caller deciding whether it is safe to start a second
*replica* must not be told "yes" because a second *process* is handled, so the
filesystem backend implements `SameHostLocker` and still implements no
`Locker`, and SQLite still answers `ErrDistributedLockingUnsupported`. Nothing
that probes for cross-node coordination changed its answer when same-host
locking landed.

What sub-tier 2 buys is the case an operator actually meets: a
`vx-cadno-ctl` command, or a second vx-cadno server, run against the same store on the
same host as a live one. Before it, both wrote with no coordination at all —
two issuers could each pass `evictRevokedLocked` and produce two certificates
for one subject. Now the second process waits, and then fails with "another
process on this host holds the vx-cadno lock" if it waits past its deadline.

Read that as scoped to the lock names, because it is. Two processes contending
for the *same* name — the same subject, the CRL, bootstrap, a migration — now
exclude each other. Two processes issuing for **different** subjects hold
different `subject:<name>` locks and are not serialised against each other at
all, so the inventory-HMAC corruption that motivated same-host locking
([#187](https://github.com/voxpupuli/vx-cadno/issues/187)) is *not* closed by
this tier on filesystem: `AppendInventory` is guarded by `inventoryMu` and no
cluster lock, so its append and integrity rewrite can still interleave and
leave an HMAC covering a blob that never existed, which fails `InitHMAC` at the
*next* start. SQLite never had that gap, because its append and chain head
commit in one transaction. On filesystem it is closed by scope rather than by
this tier: the store-wide instance lock
([#275](https://github.com/voxpupuli/vx-cadno/issues/275)) refuses a second
process; see [#204](https://github.com/voxpupuli/vx-cadno/issues/204) in
[Known gaps](known-gaps.md#closed-gaps-and-the-rules-they-left).

What it does not buy is clustering. `flock(2)` is not a sound basis for
coordination across hosts — over NFS it depends on the server, the mount
options and the client's `lockd`, none of which this code can see — so shared
storage across hosts stays unsupported for both backends, exactly as
[storage backends](../../storage-backends.md) scopes them.

The lock names are part of the cross-replica protocol: every replica must agree
on them, so they are **stable across releases**. Names taken through
`WithLock` by the CA layer are defined in
[init.go](../../../internal/ca/init.go) — with one mirror: `migrateLockName` in
[migrate.go](../../../internal/storage/migrate.go) redefines `"bootstrap"`
independently (the `internal/storage` package cannot import `internal/ca`), so
the two are coupled only by the string literal and must be renamed together.
Storage-layer and backend-internal locks live beside the code that takes them,
for the same import-direction reason: `lockNameHMACKey` (`"hmac-key"`) in
[storage.go](../../../internal/storage/storage.go) and `lockNameSQLMigrate`
(`"sql-schema-migrate"`) in [sql.go](../../../internal/storage/sql.go). They are
no less protocol for it.

One name in `internal/storage` is not a lock in that sense at all:
`lockProbeName` in [storage.go](../../../internal/storage/storage.go) defines
`capability-probe`, which `SupportsDistributedLocking` acquires and releases
purely to find out whether the backend coordinates across processes. It sits
outside every namespace above so it can never contend with an operation in
flight — see its row below.

| Lock name | Serialises | Taken by |
| --- | --- | --- |
| `bootstrap` | First-run CA generation; seeding supporting state (CRL/inventory/serial) for a mounted cert+key; creating a CA key with no certificate yet (`csr --create-key`); importing a CA certificate, with or without its key; whole-store migration | `CA.Init`, `CA.seedSupportingState`, `CA.LoadOrCreateCAKey`, `ImportCACertificate`, `ImportCAWithOptions` (and `ImportCA`, which calls it), `storage.MigrateService` (which reuses the name deliberately so a migration and a bootstrapping server exclude each other) |
| `crl` | Every CRL read-modify-write (read entries → re-sign → write), **and** the pending-supersession list's read-modify-write, which has to be mutual with the revocations it schedules | `Revoke`, `RevokeSerial`, `ReissueCRL`, `RefreshCRLIfDue`, `CleanupExpiredCerts`, `RefreshCRLChainFile` (the `crl_chain.file` job, on every replica on a timer), `MergeFetchedUpstreamCRLs` (the `crl_chain.urls` job, on every replica on a timer; its network I/O happens before, outside the lock), `ImportCAWithOptions` (and `ImportCA`, which calls it), `ImportCACertificate`, `ReconcileSuperseded`, the revoke step inside `Clean` and `GenerateWithOptions`, and the retire step inside `Renew`, `AutoRenew`, `RenewStored`, `ReconcileManaged` — "retire" because only those four can defer it to the list; `Clean` and `GenerateWithOptions` always revoke inline. `ReconcileManaged` also revokes inline on one arm — a store write that fails *after* signing retires the certificate it just issued immediately, since nothing ever saw that key and no overlap is owed to anybody |
| `subject:<name>` | The whole lifecycle of one subject: duplicate check or evict/save CSR/sign/delete CSR/renew/import/clean/revoke/generate/reconcile | `SaveRequest`, `Sign`, `SignWithTTL`, `DeleteRequest`, `Renew`, `AutoRenew`, `RenewStored`, `Clean`, `ImportCertificate`, `Revoke`, `Generate`/`GenerateWithOptions`, `ReconcileManaged` |
| `hmac-key` | Generating and persisting the inventory HMAC key when none is usable — a cold start, or a stored blob of the wrong length | `StorageService.EnsureHMACKey`, reached from `CA.Init` → `InitHMAC`, from `MigrateService` → `RebuildInventoryHMAC`, and from the offline `vx-cadno rebuild-inventory-hmac` → `RebuildInventoryHMAC` (only where it has to mint a key, i.e. a stored blob of the wrong length). Deliberately **not** `bootstrap`: the migration already holds that name across the rebuild, and `WithLock` is not reentrant |
| `sql-schema-migrate` | One schema-migration run, so two replicas starting at once do not migrate concurrently (SQL backends only) | `SQLBackend.EnsureReady` |
| `capability-probe` | Nothing. Acquired and released immediately by `StorageService.SupportsDistributedLocking` to find out whether this backend coordinates locks across processes at all | `StorageService.AcquireInstanceLock`, so every taker of `store-instance` below unless it already knows the answer, plus the offline `vx-cadno generate` and `rebuild-inventory-hmac` pre-flights, which pass their answer on when they got one. The name sits deliberately outside every namespace above so a probe can never contend with an operation in flight |
| `store-instance` | The store as a whole, for as long as a process is running against it. Taken **outside `WithLock`**, through `StorageService.AcquireInstanceLock` → `InstanceLocker`, so it never reaches a cross-node lock and needs no SQL lock ordinal ([rule 11](../locking.md#rules-for-new-or-changed-code)): it applies only where `SupportsDistributedLocking` is false, and those backends have no SQL advisory lock to reach. Acquired without waiting, and refused with the holder's identity rather than a timeout | The server (the launcher, or a single-process server — never the signer or frontend children, which are inside an instance that already holds it), `vx-cadno-ctl setup`/`import`/`migrate`, and the offline `csr`/`generate`/`import-ca-cert`/`rebuild-inventory-hmac` (which takes it only on its `--yes-re-bless` path, never to report). Like `capability-probe` the name sits outside every namespace above, so the lock proving an instance is alone can never contend with that instance's own work |

How each backend provides the distributed lock (a summary — the full
per-backend mechanism, key layouts and transaction and retry detail lives in
[storage internals](../storage-internals.md), which owns it):

| Backend | Mechanism | Crash recovery |
| --- | --- | --- |
| etcd | `concurrency.Mutex` under `<prefix>/locks/<name>` on a lease-backed session (30 s TTL) | Lease expires within the TTL, lock releases |
| Redis/Valkey | `SET NX PX` with a per-acquisition random token; a heartbeat goroutine extends the TTL while held; unlock is a Lua compare-token-and-delete | Key expires within the TTL, lock releases |
| PostgreSQL | `pg_advisory_lock` (session-level) on a dedicated pooled connection | Only when the server reaps the session — no TTL (see below) |
| MySQL/MariaDB | `GET_LOCK` on a dedicated connection, polled with a 1 s server-side wait so context cancellation is honoured | Only when the server reaps the session — no TTL (see below) |
| SQLite, filesystem | No cross-node lock — `ErrDistributedLockingUnsupported` / no `Locker`. Same-host only: an exclusive `flock(2)` per lock name, under `<cadir>/locks/` or a `.<db>.locks/` directory beside the SQLite file (beside the *resolved* file: a DSN that reaches the database through a symlink locks at the target, so every spelling of one database shares one lock directory). These are also the backends the store-wide `store-instance` lock applies to, in the same directories, since they are the ones that support a single running instance | Kernel releases the lock when the descriptor closes or the holder dies — no stale lock, no TTL |
| Overlay | Delegates to the base backend's `Locker`, then to its `SameHostLocker`; reports unsupported when the base has neither | as base |

The resolution is why one database cannot be locked twice: every spelling of
one database, symlinked or not, derives the same lock directory from the
resolved path.

The same-host lock is the one entry in that table with nothing to recover.
`flock(2)` is held by an open file description, so the kernel drops it when the
descriptor closes or the process dies, however it dies — which is why it was
chosen over an `O_EXCL` lockfile, whose stale-lock cleanup and PID-liveness
guessing are the maintenance burden that makes lockfiles a poor fit for a
service operators restart and kill. Consequences:

- **Lock files are never removed, and deleting one on a live store is unsafe**
  — not merely useless. Unlinking a file another process is blocked on lets a
  third create a fresh inode at that name and take a lock the blocked one is
  still waiting for, so both then believe they hold it. Small files, created
  `0660` in a `0770` directory less the umask, are the cheaper side of that
  trade.

  Where the umask leaves the directory group-writable, a member of the store's
  group can do this too; group write is there so a process running as another
  uid in that group can create a lock it has never taken
  ([#493](https://github.com/voxpupuli/vx-cadno/issues/493)). For the same
  reason a lock file is opened with `O_NOFOLLOW` and refused unless it is a
  plain file with one link, so nothing planted at its name can redirect the
  open.

  Group read is a capability of its own: `flock(2)` needs no write access, so
  wherever the umask leaves the files group-readable, 0022 included, a member
  of the group can hold any existing lock and so stop the CA starting or stall
  signing and revocation. Only a umask that removes group read, such as 0077,
  prevents that. Group write on the files lets the group rewrite the
  store-instance holder record too, so `StoreLockedError` says when the record
  it reports could have come from the group. Lock files can be swept while
  nothing is using the store; while anything is, sweeping them silently defeats
  the exclusion.
- **The directory grows with the fleet.** One file per distinct lock name means
  `bootstrap`, `crl`, `hmac-key` — and one per subject, since `subject:<name>`
  is a lock name. `store-instance` adds one more file, and on SQLite so does
  `sql-schema-migrate`, which `EnsureReady` takes there as a same-host lock. It
  is roughly an inode per node the CA has ever locked, it never shrinks
  (`Clean` retires a node's certificate, not its lock file), and it rides along
  in any `tar <cadir>/` backup.
- **Every process must reach the same lock directory.** The path is made
  absolute, so differently spelled configuration for one store still agrees.
  One store reached through two symlinks agrees too: SQLite resolves the
  database path before deriving the lock directory, and on filesystem the
  kernel follows a symlinked directory to the same lock files (`O_NOFOLLOW`
  guards only the lock file itself). A *relative* `cadir` or `sql_dsn` resolved
  from two different working directories does not agree. Configure absolute
  paths.
- **A wait announces itself once.** The first refused attempt logs `Waiting for
  the vx-cadno lock`, naming the lock and the file. Without it a `vx-cadno-ctl
  migrate` — which inherits a context with no deadline — would print nothing and
  never return, and a lock wait would be indistinguishable from a hang.
- **A store nobody can write disables the tier; a lock path this process
  cannot write does not.** Three outcomes, and which one you get depends on the
  errno and the call site:
  - *Cannot create the lock directory* (`EROFS` or `EACCES`) — the capability
    reports itself absent and `WithLock` drops to the mutex. On both backends
    that directory sits where the store's own writes go, so failing to create
    it really does mean the store cannot be written, and a store with no writer
    has nothing to exclude.

    `vx-cadno-ctl migrate` takes `bootstrap` on a source it only reads, and
    that source may be a read-only snapshot.
  - *Cannot open a lock file in a directory that already exists*, with `EACCES`
    — a **hard error**. `os.MkdirAll` returns nil for an existing directory
    without checking writability, so this says nothing about the store: it
    means the lock directory or the lock file belongs to another user,
    typically because a `ctl` command was run under sudo against a cadir the
    server owns.

    Downgrading would silently return the server to its pre-#187 behaviour for
    the rest of its life while the root process went on taking flocks it
    believed were exclusive — both sides think they are safe, which is worse
    than neither being. The error names whichever of the file and the directory
    is actually foreign, and its uid, because a sudo `ctl` leaves a root-owned
    *file* inside a server-owned directory as often as it creates the directory
    itself.
  - *`EROFS` at either site, a filesystem that rejects BSD locks*
    (`EOPNOTSUPP`, `ENOSYS`), or a kernel out of lock records (`ENOLCK`) —
    absent again, not fatal.

    `EROFS` says nothing about ownership, and a store nobody can lock is the
    runtime form of a platform without `flock(2)`; failing hard there would
    stop a CA that is otherwise able to run. The three are grouped by what they
    cost, not by what they mean: the first two are properties of the mount and
    the third is transient pressure, so read the errno in the log line rather
    than the message.

Crash recovery is not uniform across the distributed backends. etcd and Redis
self-heal within the lock TTL (30 s): a crashed holder's lease or key expires
and the lock frees itself, which is what the 60 s `LockTimeout` below is sized
to ride out. The SQL advisory locks have **no TTL** — `pg_advisory_lock` and
`GET_LOCK` persist until the database tears the holder's session down, and
after a hard host loss or network partition that is governed by the server's
own keepalive settings (PostgreSQL `tcp_keepalives_idle`, MySQL
`wait_timeout`), whose defaults are measured in hours. A crashed replica can
therefore hold `crl` or `subject:<name>` far beyond `LockTimeout` while every
surviving replica's revocation or signing fails at that timeout; the recovery
action is to terminate the orphaned backend session (`pg_terminate_backend` /
`KILL`) or to lower those server-side keepalives for HA deployments.

The etcd lease belongs to the backend, not to a request. Every lock an
`EtcdBackend` takes shares one lease-backed session, so the `AcquireLock` call
that creates it is only its first user, and its context must bound the lease
grant and nothing else. Passing it to `concurrency.WithContext`, as the session
once did, stops the keepalive when that request returns, and every other lock
on the session lapses one TTL later, part-way through its read-modify-write
([#442](https://github.com/voxpupuli/vx-cadno/issues/442)).

Two rules follow from a lease that outlives requests (for the mechanism, see
[storage internals](../storage-internals.md#cross-node-coordination)). A lock is refused if the session has stopped renewing by
the time it is won, because its key would lapse within the TTL with the caller
mid-way through its critical section. And a lock key the backend fails to
delete no longer lapses on its own, so the backend retries the delete until it
succeeds or the session lapses, holding the per-name process-local mutex
throughout. That second rule has a cost at this layer: in-process callers of
that name wait out an etcd stall, and like every wait on that mutex they ignore
their contexts. Neither rule covers a lease lost *after* the lock is granted;
rule 6 of [Rules for new or changed code](../locking.md#rules-for-new-or-changed-code)
covers that.

Every implementation of either capability first takes a **per-name
process-local mutex** before touching the network or the filesystem. This is
load-bearing, not an optimisation: etcd's `concurrency.Mutex` is not safe for
re-entry on one session, on the SQL backends it stops N in-process callers each
pinning a pooled connection just to queue on the same lock, and for the
same-host lock it keeps in-process contention a mutex wait rather than N
goroutines each running their own `flock` retry loop. It is also what preserves
the existing re-entrancy behaviour: `flock(2)` is per open file description, so
without the mutex a second acquisition in this same process would block in the
kernel rather than on the mutex it blocks on today.

CA request paths bound lock acquisition *and* the critical section together
with `LockTimeout` (60 s, [init.go](../../../internal/ca/init.go)) via
`context.WithTimeout` — long enough to ride out a brief leader election, short
enough that a crashed replica's stale lease doesn't hang requests forever.
Three things that timeout does *not* cover. First, it bounds only the
*other-process* half: the process-local mutexes (both the fallback path and the
per-name gate in front of every distributed and same-host implementation) are
plain `sync.Mutex` and do not honour context cancellation, so same-process
waiters queue unboundedly. Second, the offline `vx-cadno-ctl migrate` path
applies no timeout at all — `MigrateService` inherits the caller's context,
which carries no deadline and is not signal-cancellable (Ctrl-C ends the
process through Go's default signal handling) — so a migration waits
indefinitely on a contended `bootstrap` lock; interrupt it and stop the server
rather than waiting. Since same-host locking landed that applies to the
filesystem and SQLite backends too, where the wait used to be no wait at all.

Third, and specific to the same-host tier: the deadline bounds *waiting* for
another process, not the acquisition itself. An **uncontended** same-host lock
is granted even to a caller whose deadline has already gone, matching the
process-local mutex it replaces — that caller then fails on its own first
storage read. The distinction shows in metrics: `Revoke` counts a failure at
the `crl` lock or beneath it, and does not count a refusal at the outer subject
lock (see [metrics](../../metrics.md)). On the single-node backends a spent
deadline is therefore still granted an uncontended subject lock, and the
failure that follows is counted. A *contended* same-host subject lock that
outlasts the deadline is refused at acquisition, and so is not counted.

### Revocations go before background work

A revocation always wins over a background job on the CRL lock
([#347](https://github.com/voxpupuli/vx-cadno/issues/347)). Two mechanisms
make that hold, and it needs both of them.

**Priority by default, in this process.** `StorageService.WithLock` registers
each caller for its name while it waits and while it holds the lock.
`StorageService.WithLockYielding` takes the same name through the same tiers,
but it does not queue while a `WithLock` caller in this process is registered.
If one registers while it is queueing, it releases the lock it was granted and
waits again. It is not a second lock. The name, its key and its file are
unchanged, the two methods exclude each other as two `WithLock` calls do, and
other replicas see nothing new. Priority is the default and yielding is opt-in,
so a foreground operation added later is protected without anyone remembering
to mark it.

The five background jobs that write the CRL take it through `WithLockYielding`:
`CleanupExpiredCerts`, `ReconcileSuperseded`, `RefreshCRLIfDue`,
`RefreshCRLChainFile` and `MergeFetchedUpstreamCRLs`, the `crl_chain.urls`
merge. Every other acquisition of `crl` is foreground. What decides which side a
job is on is whether anyone is waiting on it. Work an operator or a correctness
path is waiting on keeps `WithLock`: `Revoke`, `RevokeSerial`, `ReissueCRL`, and
`ReconcileManaged`'s rollback and the retirements it revokes inline, though that
job runs on a timer. Scheduled work whose timing is already approximate yields:
expiry pruning, the CRL refresh, the chain refresh and the `crl_chain.urls`
merge (whose fetch runs before it takes the lock, never under it), and the
delayed-supersession sweep, whose revocations are owed after a window anyway and
which #347 names as a sweep.

Recording a supersession is neither. `recordSuperseded`, the retire step of
`Renew`, `AutoRenew`, `RenewStored` and `ReconcileManaged` while the window is
open, takes `crl` through `WithLockNeutral`. A client is waiting on it, so it
does not yield, but it revokes nothing, so it does not go first either: it
queues as every caller did before #347. Every agent renewal comes here by
default, and as priority callers a stream of them could hold the background
jobs off for as long as it lasted, among them the sweep that does the revoking.
A retirement with the window closed revokes inline and keeps `WithLock`.

**Bounded holds.** Yielding happens before a job takes the lock, and it is not
pre-emptive: a revocation that arrives after a job's critical section has
started waits for it to end. So no background hold may outlast a fixed budget,
`sweepStepBudget` (a quarter of `LockTimeout`) in
[crlyield.go](../../../internal/ca/crlyield.go). The two sweeps work in steps of
at most `sweepStepEntries` entries, through `CA.sweepStep`, and the two refresh
jobs and the `crl_chain.urls` merge run as a single step each through it.

Each step is its own acquisition, complete on its own: what it prunes it also
drops from the CRL, and what it revokes it also writes back. Stopping between
steps loses nothing. A step has two budgets, both `sweepStepBudget`. The wait
for the lock runs on the job's context, so a shutdown ends it. The hold runs on
a context detached from the job's, so a shutdown cannot cut a step off between
a durable write and its bookkeeping, and its budget starts when the lock is
granted, so a step that waited long still has all of it. The detachment happens
*before* the lock is taken, and the hold's budget is fixed at acquisition. A
step that needs two phases under the lock splits that budget between them
rather than adding to it. A pass that a shutdown ends is not a failed pass.

`crlyield_internal_test.go` fails if a CRL-lock closure derives a
detached context again, by `context.WithoutCancel` or by starting from
`context.Background` or `context.TODO`. It cannot see a closure that re-times a
context detached before the lock, which only `CA.sweepStep` may do, once, at
acquisition. ([Why holds are bounded
this way](../design-notes.md#bounded-holds-for-background-work-on-the-crl-lock).)

One thing inside a hold does not honour its budget: the CA signature. A step
that changes the CRL re-signs it, and the signer takes no context, so a
signature that starts just before the budget ends runs to its own bound. That
is about 10 s under `ca_key_provider: openbao` (roughly twice that when it has
to log in again) and two minutes for the isolated signer, against a healthy
signer's milliseconds. A step's hold is therefore `sweepStepBudget` plus at
most one signature in flight. See [Known gaps](known-gaps.md#open-gaps).

The budget is pinned against the smallest revocation budget, the managed
rollback's `LockTimeout/2`, which the spec reads out of `managedcert.go` rather
than restating. A revocation that waits out one step keeps at least half of
that, given a signer that answers in well under a step.

**Across replicas the guarantee is weaker.** A revocation on another replica,
or in another process on the host, is invisible to the gate. It waits for the
step in progress, and also for every step other replicas already have queued
ahead of it, so the worst case grows with the number of replicas sweeping at
once. Between steps a sweep pauses for `sweepStepPause` (1 s), which stops a
replica's own next step jumping the queue. On backends that queue lock waiters
(etcd, and in practice PostgreSQL) a waiting revocation is granted the lock in
its turn. MySQL behaves the same way while the waiter is inside one of its
one-second `GET_LOCK` waits, and the pause covers the moment between two of
them. Redis is the backend the pause is for: it polls with a backoff of up to
`RedisLockPollMaxBackoff` (500 ms), so a sweep that re-queued at once would
usually win the lock back. See [Known gaps](known-gaps.md#open-gaps).

## Tier 2: storage-service mutexes

`StorageService` guards each family of logical keys with its own process-local
mutex so a compound operation (read blob → transform → write blob) can't
interleave with another goroutine's within the process. Three are
`sync.RWMutex`; `serialMu` is a plain `sync.Mutex`, since `serial` has no read
path worth sharing — seed and import write it only when it is absent, and
nothing in the server reads it:

| Mutex | Guards | Why compound |
| --- | --- | --- |
| `inventoryMu` | `inventory` + `inventory_hmac` | An append must scan for duplicate serials and advance the integrity head as one unit |
| `crlMu` | `crl` | Plain read/write pairs |
| `fileMu` | `ca_cert`, `ca_pubkey`, `ca_key`, `csr/<subject>`, `cert/<subject>`, per-subject private keys, `superseded` (the pending delayed-revocation list) | One mutex spans all subjects; simple and sufficient at current scale |
| `serialMu` | `serial` | Not compound: written only when absent, and never read |

One shared-state key is absent from this table for a reason worth stating:
`hmac_key` is guarded a tier *up*, not here. Its initialisation
(`EnsureHMACKey`) is a read-modify-write, and the replicas that can fork the key
are in different processes, so a process-local mutex would never have been the
answer — the generating path takes the Tier 1 `hmac-key` lock and reads the key
again after winning it. The read-only path — a key already present *and* of the
expected length, which is every start after the first — takes no lock at all; a
present-but-wrong-length blob regenerates, and so locks. That was
[#202](https://github.com/voxpupuli/vx-cadno/issues/202); how far the
guarantee reaches is `WithLock`'s tiers and nothing more, so see [Known
gaps](known-gaps.md#closed-gaps-and-the-rules-they-left) for the one configuration
where two processes can still fork it.

These are **internal to `StorageService`** — callers never touch them, and no
`StorageService` method calls another locked method while holding one (they are
non-reentrant; doing so self-deadlocks). Methods that require a caller-held
mutex generally carry the `...Locked` suffix, and most say which lock in their
doc comment; where one does, the comment is authoritative.
`updateInventoryHMACLocked` and `verifyInventoryHMACLocked` have no doc
comment, and both require `inventoryMu`. Three helpers require `inventoryMu`
without carrying the suffix: `readInventoryForHMAC`, `computeInventoryHMAC` and
`storedAndComputedInventoryHMAC`.

## Tier 3: CA in-memory state (`c.mu`)

`ca.CA.mu` protects the fields that make the hot read paths fast:
`CACert`/`CAKey`, `serialIndex` (OCSP subject lookup), `ocspCache` (pre-signed
responses), and `cachedCRL` (revocation checks for authentication without a
storage round-trip). Readiness reads none of them: `IsReady` reads an atomic
flag set once the certificate and key are both loaded, and takes no lock, so
no holder of `c.mu`, a background cleanup step included, can fail the readiness
probe (#347).

Mutating operations hold `c.mu` (write) across the storage mutation *and* the
cache update, so within a process the caches can never be observed out of step
with what the same process just wrote. Read paths take `c.mu.RLock` only.

`DeleteRequest` is the one mutation that takes no `c.mu` at all: a pending CSR
backs none of these caches, so there is nothing to keep in step with the write.
That costs nothing in ordering: a rejection and a `Generate` for the same name
serialise on `subject:<name>`, which both take, in every process rather than
merely within one. `c.mu` was never what stood between them.

`SaveRequest` takes `c.mu` in turn, inside its subject lock and never across
a wait: for the duplicate check and the save, and again for the autosign
signature (with an executable policy, also for a first duplicate check ahead
of the slot wait below). It releases it while the autosign policy decides. An executable policy may run
for its whole timeout, and holding `c.mu` across it stalled every reader below
— the revocation check on each authenticated request, the readiness probe,
`certificate_statuses`, every metrics scrape and OCSP — behind any agent that
submitted a CSR ([#664](https://github.com/voxpupuli/vx-cadno/issues/664)).
The decision does not need `c.mu`: it is about one subject's request, and the
subject lock that every write or delete of that request takes is held
throughout. The signature still checks that the pending CSR is byte for byte
the one the policy approved, for the case
[rule 6](../locking.md#rules-for-new-or-changed-code) describes, where that lock
has lapsed.

Holding `c.mu` across the policy also capped the process at one policy run at
a time, as a side effect; without it, policies for different subjects run in
parallel. So an executable policy takes one of `autosignConcurrency` (8)
slots first, inside the subject lock and outside `c.mu`, and waits for one
only until the request's context is done — a queue under `c.mu` would be the
stall again. The wait comes before the CSR is saved, and a request that has
to queue stops waiting while its deadline still covers the run's whole
timeout and the signature, since all three share it. So a request that cannot
be served leaves nothing behind for the agent's next submission to be refused
as a duplicate of. Duplicates are refused before the queue. The cap is per process, so N replicas run up to N × 8.

`c.mu` is held across the signing call itself **on the issuance paths**. Every
one of them (`Sign`, `SignWithTTL`, `SignMultiple`, `SignAll`, `SaveRequest`'s
autosign, `Renew`, `AutoRenew`, `RenewStored`, `Generate`,
`GenerateWithOptions`, `ReconcileManaged`, `ReconcileManagedCert`) reaches
`issueLeafLocked` with `c.mu` held — `ImportCertificate` holds `c.mu` too but
signs nothing, so it is not on that list — and `x509.CreateCertificate` runs
inside it — so with an external key provider (`ca_key_provider: openbao`, or
the isolated signer) `c.mu`, not the per-subject cluster lock, is the
process-wide issuance serialiser, and it spans a network or IPC round trip.
Issuance therefore proceeds at roughly one signing round trip at a time within
a process, and a stalled signer backend pins the mutex and stalls all issuance
— see the "Performance and outage behaviour" section of [the OpenBao Transit
guide](../../openbao-transit/operations.md#performance-and-outage-behaviour). This is the one deliberate exception to rule 3
of [Rules for new or changed code](../locking.md#rules-for-new-or-changed-code)
(keep expensive work outside the lock): the signature is inside the lock
because the cache update it guards must be atomic with the issuance.

Those are the entry points, and most reach the seam through another.
issuanceseam_test.go derives them from the call graph and fails if this list
differs. It also pins that `issueLeafLocked` has
exactly four **direct** callers — `signWithDuration`, `GenerateWithOptions`,
`reissueLeafLocked` and `issueManagedUnderSubjectLock` — and that
`reissueLeafLocked`, through which `Renew`, `AutoRenew` and `RenewStored` reach
it, has exactly those three, each with the reason it may carry a certificate's
authorisation extensions forward. The derivation follows method calls inside
the package, exported ones only where they are made on the caller's own
receiver, so a path that reaches the seam through a stored function value would
not be seen.

**The OCSP responder is not in that set, and the difference is worth stating
because it used to be.** `AnswerOCSP` reads what it needs under `c.mu.RLock` —
whether the serial is in `serialIndex`, the `cachedCRL` pointer, `CACert` and
`CAKey` — releases, and signs holding no CA lock at all; it re-takes the write
lock only to store the finished response, and only when there is one to store —
a nonced or `unknown` answer is never cached, so those take no write lock at
all. It can do this and issuance cannot because the two guard different
things. An issuance *mutates* storage, so its
cache update has to be atomic with the write. A response is *derived* from
state the responder only reads, so the equivalent obligation is weaker: not
"nothing may change while I sign", but "do not cache an answer that stopped
being true while I signed". `AnswerOCSP` discharges that by re-deciding the
status under the write lock and dropping the cache write if it moved — see
[#197](known-gaps.md#closed-gaps-and-the-rules-they-left). A revocation landing
mid-signature therefore costs a
re-sign on the next request, and the response it overtook is emitted with
`MaxAge` zero so no shared cache stores it.

What that does *not* undo is the `NextUpdate` already inside the signed
response: it says four hours, and only re-signing can change it. A verifier
that keeps the response for its stated validity may therefore hold a `good`
that was true when signed and is not now. That residue is not new — the
pre-#197 arrangement produced the identical artefact whenever a revocation sat
waiting on `c.mu` behind a response being signed — and the window is the
signature rather than the whole request. It is the reason the CRL, not OCSP
response lifetime, is what a revocation is ultimately enforced by.

`c.mu` is non-reentrant. The same `...Locked` suffix convention applies: e.g.
`revokeLocked` requires the cluster `crl` lock **and** `c.mu`; each `...Locked`
function's comment states exactly which locks its caller must hold.

`RevokeSerial` takes the `crl` lock and then `c.mu`, in that order. It does
**not** take a subject lock, which `Revoke` acquires outside both: a revocation
by serial has no subject to lock, the serial being the identifier precisely
because the name now resolves to a different certificate. It does take the `crl`
lock through `withCRLLockCounted`, as `Revoke` does, so a lock it cannot take
moves `crl_update_failures`. Its checks run inside the locks for the reason
rule 3 exists: the subject a serial belongs
to, and whether that subject's stored certificate still carries it, are what
justify the CRL write, so resolving either outside the lock would let the answer
go stale before the mutation. That puts an inventory read — on blob backends an
HMAC verification over the whole blob — inside the `crl` lock, which is why the
operation is documented as operator-initiated rather than something to call in a
loop.
