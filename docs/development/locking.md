# Locking and concurrency

Reference for contributors (human or AI) touching any code path that reads or
mutates shared CA state. Deploying `vx-cadno` needs none of this. Back to the
[contributor documentation index](README.md). Companion documents: [storage
internals](storage-internals.md) for the backend contract and [the inventory
store](inventory-store.md) for inventory integrity.

The one-paragraph version: **mutations serialise on cluster-wide named locks
taken through `StorageService.WithLock`; read-only paths never take a
distributed lock** — they use in-memory caches and process-local read locks
only. When you add a code path, decide which side of that line it is on first,
and everything else follows.

<a id="tier-1-cluster-wide-named-locks-withlock"></a>
<a id="revocations-go-before-background-work"></a>
<a id="tier-2-storage-service-mutexes"></a>
<a id="tier-3-ca-in-memory-state-cmu"></a>

## The three tiers

Cluster-wide named locks, storage-service mutexes, and the CA's in-memory lock. See
[The three tiers](locking/tiers.md).

## Lock ordering

Nested acquisition follows a fixed order. The request paths share one chain, and
there are two further, narrower nestings, on the CA-import and migration paths:

```text
subject:<name>  →  crl  →  c.mu  →  (StorageService internal mutexes)
bootstrap       →  crl                    (the CA-import paths only)
bootstrap       →  hmac-key               (MigrateService only; see below)
```

All are one-way. `bootstrap` and `subject:<name>` are never held together at
all, so the lines do not compose into a single chain — which is why they are
written separately.

- The pending-supersession list deliberately has **no lock name of its own**.
  Its read-modify-write must exclude the sweep that rewrites it — an append
  landing between the sweep's read and its write would be erased, leaving a
  superseded certificate valid with nothing recording that it should not be —
  and the per-subject lock cannot provide that, because two renewals for
  different subjects hold different subject locks. `crl` can, and reusing it
  costs nothing: the renewal path already took that lock to revoke, so nesting
  depth (and therefore the SQL pool floor below) is unchanged, and the sweep
  needs one acquisition to cover both the list rewrite and the revocations it
  drives. See [supersede.go](../../internal/ca/supersede.go).
- `Revoke`, `Clean`, `Renew`, `AutoRenew`, `RenewStored`, `ReconcileManaged`
  and `GenerateWithOptions` (the last on its `ReplaceExisting` path only) are
  the paths that take all three. For the other six it is the subject lock
  around the whole operation (five of them issue a certificate; `Clean` issues
  none, it revokes and then deletes), then the `crl` lock + `c.mu` for the
  revocation step; note they release and re-acquire `c.mu` between the signing
  and revocation steps — `c.mu` is not held across a `WithLock` acquisition.

  `Revoke` has the same nesting for a different reason: the `crl` lock + `c.mu`
  cover the revocation that is the whole operation, and the subject lock is
  there only to serialise it against an issuance already under way for that
  subject.
- No code path acquires `subject:<name>` while holding `crl`, and none acquires
  either while holding `c.mu`. Keep it that way. Subject-then-`crl` nestings
  are in [signing.go](../../internal/ca/signing.go),
  [revoke.go](../../internal/ca/revoke.go),
  [generate.go](../../internal/ca/generate.go),
  [operatorrenew.go](../../internal/ca/operatorrenew.go) and
  [managedcert.go](../../internal/ca/managedcert.go).
- Two *different* subject locks are never held at once (bulk operations like
  `SignMultiple` loop, taking one at a time).
- The **CA-key signing bound** (`signSlots`, see
  [signbound.go](../../internal/ca/signbound.go)) is not one of the three tiers
  and does not appear in the chain above, but it is acquired *inside* `c.mu` on
  the issuance and CRL paths and so belongs here. The one-way rule is
  `c.mu` → signing slot: a slot is never held while acquiring `c.mu`, and
  nothing acquires a second slot while holding one.

  That nesting is only safe because slot occupancy is bounded. The OCSP
  responder refuses rather than queues, so it cannot build a line an issuance
  under `c.mu` would have to join; and both acquisitions honour `ctx`, so a
  caller that has gone away stops waiting rather than holding `c.mu` on nobody's
  behalf. Let the OCSP path queue here, or drop the `ctx`, and an
  unauthenticated flood stalls every `c.mu` reader — the same process-wide stall
  [#197](https://github.com/voxpupuli/vx-cadno/issues/197) removed, reached
  by a different queue.
- The **autosign slot** (`autosignSlots`, see
  [autosign.go](../../internal/ca/autosign.go)) is the other bound, and its
  rule runs the opposite way: `subject:<name>` → autosign slot, and the slot is
  never acquired, held or waited on under `c.mu`.

  `SaveRequest` takes it inside the subject lock, takes and releases `c.mu` for
  the save while holding it, and gives it back before it takes `c.mu` again to
  sign. A full set of slots is a queue, and a queue under `c.mu` is the stall
  [#664](https://github.com/voxpupuli/vx-cadno/issues/664) removed; its wait
  honours the request's context for the same reason the signing slot's does.
  See [Tier 3](locking/tiers.md#tier-3-ca-in-memory-state-cmu).
- `CA.Init` inverts the order: it holds `c.mu` while acquiring up to **three**
  distributed locks in turn. They are sequential, never nested:
  1. `sql-schema-migrate`, via `EnsureDirs` → `SQLBackend.EnsureReady`, on every
     start on PostgreSQL and MySQL;
  2. `hmac-key`, via `InitHMAC` → `EnsureHMACKey`, on a cold start;
  3. `bootstrap`.

  The inversion itself is safe only because `Init` runs to completion before
  the server starts serving, so nothing else can be holding a distributed lock
  while waiting on `c.mu`; do not copy this pattern into anything that runs
  while serving.

  Init also *had* a separate hazard on the `bootstrap` lock — its slow path
  re-entered `bootstrap` and deadlocked startup
  ([#201](https://github.com/voxpupuli/vx-cadno/issues/201)). Fixed; the rule
  that produced it is not, because `WithLock` is still not reentrant at any
  tier. See [Known gaps](locking/known-gaps.md#closed-gaps-and-the-rules-they-left).
- `bootstrap` → `hmac-key` is the first nesting in which a name owned by
  `StorageService` sits inside one owned by the CA layer, and the only one
  taken entirely within `internal/storage`. It is not the only nesting of two
  different `WithLock` names — `subject:<name>` → `crl` above is one, and so is
  `bootstrap` → `crl` on the import path — and it is deliberately **absent from
  `allowedLockNesting`** rather than missing from it: that table keys pairs by
  lock *name* and not by (store, name), so a path holding `bootstrap` over two
  different stores is outside its scope by construction. This prose and the
  ordering block above are where the pair is recorded, and the table must not
  gain it.

  `MigrateService` holds `bootstrap` on the destination across
  `RebuildInventoryHMAC`, which reaches `EnsureHMACKey`; if the copied
  `hmac_key` is the wrong length, that takes `hmac-key` inside it. An *absent*
  key does not: `RebuildInventoryHMAC` short-circuits on an `Exists` check
  before it calls `EnsureHMACKey`, so corruption is the only route to this
  nesting.

  This order is one-way and must stay so — nothing may acquire `bootstrap` from
  inside an `hmac-key` critical section, and `WithLock` is not reentrant at any
  tier, so the two names must also never be made equal.
- `ImportCACertificate` and `ImportCAWithOptions` hold `bootstrap` across the
  CRL rewrite inside `importCAMaterial`, so **`bootstrap` → `crl`** is a second
  permitted nesting ([caImport.go](../../internal/ca/caImport.go)). `bootstrap`
  does not hold off a revocation, so everything the rewrite depends on is read
  inside `crl`, `import-ca-cert --force`'s re-sign of the stored CRL included:
  that read was once made under `bootstrap` alone, and lost a concurrent
  revocation ([#881](https://github.com/voxpupuli/vx-cadno/issues/881)). The
  same hold covers the CA key and certificate writes, so that no refusal can
  come after them.

  `ImportCAWithOptions` takes `bootstrap` because it reads the stored CA key to
  decide whether a plaintext key may replace it, and that check has to be inside
  the lock the write is. One-way, like the first: nothing takes `crl` and then
  `bootstrap`, and nothing may start.

  This matters more than an import-only path sounds like it should: on the
  backends with distributed locking nothing stops `import-ca-cert` running
  while replicas are serving (the [documented
  procedure](../openbao-transit/external-root.md#re-issuing-the-ca-certificate-later)
  says to stop vx-cadno first, but only filesystem and SQLite enforce it), and
  a future path acquiring `crl` before `bootstrap` would deadlock against a
  live import rather than fail.
- This section has a machine-readable counterpart: `allowedLockNesting` in
  [lockorder_test.go](../../internal/ca/lockorder_test.go) lists the
  simultaneously-held pairs the CA layer is permitted to take, and a spec fails
  on any pair that is not there — an inverted one *and* a newly introduced one.
  Adding a nesting therefore means editing both, together. See
  [Tests](locking/tests.md#tests)
  for what that does and does not reach.
- `MigrateService` holds two `bootstrap` locks (source backend, then
  destination). Pointing both at the same store deadlocks on **every** backend
  now, not only the distributed ones: on filesystem and SQLite the two are
  separate backend values with separate per-name mutexes, so the second
  acquisition blocks on the `flock` and spins in its backoff loop — a live poll
  rather than a parked goroutine, which is what a stack dump will show.

  Since `MigrateService` applies no deadline it waits forever, announcing
  itself once. Migrating a store onto itself is unsupported.

  That is the behaviour of `MigrateService` called directly. On filesystem and
  SQLite, `vx-cadno-ctl migrate` does not reach it: since #275 the command
  takes the store-wide instance lock on both ends first, so a store pointed at
  itself is refused immediately rather than deadlocking, and so is either end
  held by a running server. On a backend with distributed locking that lock
  enforces nothing, so the command does reach it and deadlocks as above.

## Read paths take no distributed locks — by design

Read-only operations must stay cheap and must keep working while another
replica holds a lock. The pattern:

- **Authentication revocation checks** (`IsRevokedSerial`) and **OCSP**
  (`AnswerOCSP`) answer from `cachedCRL`/`ocspCache`/`serialIndex` under
  `c.mu.RLock`. A *cacheable* miss — no nonce, and a definite status — is not
  wholly a read path: it ends by taking the write lock to re-check and store.

  It still takes its snapshot under the same `RLock` and signs outside it, so
  what it holds these readers off across is **a CRL scan plus a map write**,
  rather than a signer round trip. The scan is `decideOCSPStatus` re-deciding
  the status before the entry is stored — the check that makes the race guard
  sound — and it is linear in the number of revoked certificates, so it is the
  part of that window which grows with the CRL. Naming only the map write would
  understate it by leaving out the one term that scales. Go's `RWMutex` gives
  that waiting writer priority, so the store does briefly stall new `RLock`
  acquisitions.

  That window is not a cost #197 added: the pre-#197 code ran the same scan
  under the same exclusive lock, and a signature besides. What changed is that
  the signer round trip left it, which is the whole of the improvement — but
  the remaining window is a scan and a map write, not a map write. The
  guarantee is about the signature, not about never blocking.

  A nonced miss and an `unknown` are never cached, so they take no write lock at
  all — which matters, because the nonced request is the motivating case: it
  misses on every request.
- **HTTP GETs** (certificate, CRL, status listings) read straight through
  `StorageService` getters, which take only the relevant tier-2 read lock.
- `ReadInventory` verifies the integrity HMAC under `inventoryMu.RLock` but
  takes no cluster lock.

The costs of this choice are deliberate and documented:

- A replica's in-memory caches learn about other replicas' activity only when
  this process next writes them: `cachedCRL` staleness for authentication is
  [#171](https://github.com/voxpupuli/vx-cadno/issues/171) (fixed by
  `SyncCRLCache`, a background poll on `crl_sync_interval_sec`), and
  `serialIndex`/`ocspCache` staleness for OCSP was
  [#183](https://github.com/voxpupuli/vx-cadno/issues/183), now reconciled by
  `SyncSerialIndex` on `ocsp_index_sync_interval_sec` — see [that
  entry](locking/known-gaps.md#closed-gaps-and-the-rules-they-left) for the lock
  discipline that pass uses, which is not this section's.
- A read racing a mutation sees either the old or the new state, never a torn
  one — `Put` is atomic with respect to readers (see the `Backend` contract in
  [backend.go](../../internal/storage/backend.go)). The exception is a
  whole-inventory replacement (`Put` of `inventory`) on etcd and Redis, which
  wipes the decomposed entries and re-imports them in batches, so a read during
  it can see an empty or partial inventory. `TouchInventory` (only when no
  inventory exists) and `Migrate` make that call.

When you add a read-only endpoint or check, follow this pattern. Do not
"defensively" wrap a read in `WithLock`: it adds a cluster round-trip per
request, serialises hot paths behind slow mutations, and, on the fallback path,
still guarantees nothing across replicas.

## Rules for new or changed code

1. **Classify the operation first.** Pure read → tier-2/3 read locks only,
   never `WithLock`. Any read-modify-write of shared backend state → the
   narrowest applicable cluster lock (`subject:<name>` where the unit of
   contention is one subject; `crl` for the CRL; `bootstrap` only for
   whole-store lifecycle).
2. **Hold the lock across the whole decision, not just the write.** The check
   that justifies a mutation (duplicate cert? already revoked? CRL still
   fresh?) must run *inside* the same `WithLock` as the mutation, or it is a
   TOCTOU bug. `RefreshCRLIfDue` (check-then-re-sign under one lock) and
   `SaveRequest` (check-then-save-then-autosign under one subject lock) are the
   patterns to copy.

   The rule is about the named lock: `SaveRequest` releases `c.mu` while its
   autosign policy decides (see
   [Tier 3](locking/tiers.md#tier-3-ca-in-memory-state-cmu)), which is sound
   because nothing its
   decision rests on is guarded by `c.mu`. A renewal once re-checked outside
   the lock ([#173](https://github.com/voxpupuli/vx-cadno/issues/173), [PR
   #186](https://github.com/voxpupuli/vx-cadno/pull/186); see [Known
   gaps](locking/known-gaps.md#closed-gaps-and-the-rules-they-left)).
3. **Keep expensive, shared-state-free work outside the lock.** Key generation
   in `Generate` runs before any lock is taken (it assembles no CSR at all);
   parsing and validation in `Renew`/`SaveRequest` likewise. Only the
   storage-touching tail belongs inside.

   The same goes for work that needs one lock but not another: `SaveRequest`'s
   autosign policy, which can run for its executable's whole timeout, runs
   inside the subject lock and outside `c.mu`.

   The deliberate exception is the CA signature *on the issuance paths*:
   `x509.CreateCertificate` runs under `c.mu` (see
   [Tier 3](locking/tiers.md#tier-3-ca-in-memory-state-cmu)), because the cache
   update it guards must be atomic with the issuance. The OCSP responder's
   signature is not an exception — it signs outside the lock and re-checks
   before caching, which is the shape to copy for anything else that signs from
   state it only reads.
4. **Respect the ordering** (`subject` → `crl` → `c.mu`, and `bootstrap` →
   `crl` on the CA-import path, plus `bootstrap` → `hmac-key` in
   `MigrateService`), never acquire the same lock reentrantly, and release
   `c.mu` before entering another `WithLock`. Use the closure-with-defer shape
   from `Renew`/`AutoRenew` so a panic can't wedge a mutex.
5. **Calling convention:** public CA methods take their own locks and say so
   ("The caller must NOT hold c.mu"); internal `...Locked` helpers document
   which locks the caller must already hold. Preserve both halves when
   refactoring, and never call a public locking method from inside a locked
   region.
6. **A distributed lock is a serialiser, not a guarantee.** All the
   implementations are lease-based or session-based with no fencing tokens: a
   process paused longer than the TTL (GC pause, VM freeze, network partition)
   can lose the lock while still inside `fn`, and Redis failover can hand the
   lock over early (see the doc comment on `RedisBackend.AcquireLock` in
   [redis.go](../../internal/storage/redis.go)). Where corruption would be the
   consequence, back the lock with a storage-level invariant that holds even
   without it — and check the invariant's own scope.

   `AppendInventory`'s duplicate-serial check (`ErrDuplicateSerial`) is the
   worked example: it is a cluster-wide guarantee on the structured backends —
   SQL via the database's unique index, etcd via the `by-serial` key's
   `CreateRevision == 0` guard inside the append transaction, redis via the
   `by-serial` hash field the append script refuses to overwrite — but on the
   filesystem backend, the only remaining blob one, the scan runs under the
   process-local `inventoryMu` only (the doc comment on `ErrDuplicateSerial` in
   [storage.go](../../internal/storage/storage.go) spells this out, and the
   remaining gap is closed by the single-instance rule rather than a lock: see
   the [#204](https://github.com/voxpupuli/vx-cadno/issues/204) entry under
   [Known gaps](locking/known-gaps.md#closed-gaps-and-the-rules-they-left)).
7. **New lock names are protocol.** There are three homes, one per layer that
   takes a lock. Define CA-layer names as constants in
   [init.go](../../internal/ca/init.go) (keeping `migrateLockName` in
   [migrate.go](../../internal/storage/migrate.go) in sync — it redefines
   `"bootstrap"` independently); storage-layer names, taken through
   `StorageService.WithLock` by `StorageService` itself, as constants beside
   the code that takes them (e.g. `lockNameHMACKey` in
   [storage.go](../../internal/storage/storage.go)); and backend-internal
   names, taken directly via `Backend.AcquireLock`, as constants beside the
   backend that takes them (e.g. `lockNameSQLMigrate` in
   [sql.go](../../internal/storage/sql.go)); keep them all stable across
   releases, and document them in [the lock name
   table](locking/tiers.md#tier-1-cluster-wide-named-locks-withlock).

   All callers using a name contend on one lock, so never derive a name from
   unvalidated input (subject names pass `ValidateSubject` first).

   **A new singleton name that can reach a SQL backend must also be reserved**
   in `reservedLockOrdinals` in [sql.go](../../internal/storage/sql.go), which
   is how those backends keep singleton locks out of the hashed key space — see
   rule 11. "Can reach a SQL backend" is the test, not "is a singleton": a
   singleton that only another backend takes must not be reserved, since that
   would claim a key nothing uses.

   For a name declared in `internal/storage` this is **enforced**, not just
   asked for: `SQLLockNameConstantsAreRegistered` walks the package source for
   lock-name constants and fails unless each is reserved or listed as
   deliberately exempt. A name declared in `internal/ca` is not reachable by
   that check — `internal/storage` cannot import `internal/ca` — so for those
   this rule is the only thing standing.
8. **SQL pool sizing:** on PostgreSQL and MySQL every *held* distributed lock
   pins one pooled connection. A single in-flight `Revoke`, `Clean`, `Renew`,
   `AutoRenew`, `RenewStored`, `ReconcileManaged` or `GenerateWithOptions` (any
   path that nests `subject:<name>` → `crl`, listed under Lock ordering) needs
   at least three connections at once — one for the `subject:<name>` lock, a
   second for the nested `crl` lock, and a third for the reads and writes
   inside the revocation step — so `sql_max_open_conns` must be at least 3 per
   concurrently mutating request.

   `Revoke` joined that list when it took the subject lock: revoking many
   *distinct* subjects at once used to queue on the single `crl` gate and hold
   one lock connection between them, whereas each concurrent revocation now
   pins its own `subject:<name>` connection while it waits for `crl`.

   vx-cadno raises a non-zero setting below 4 to 4, with a warning, so no
   setting hard-stalls a single request. A pool that is too small for the
   concurrent load can still stall it: each waiting revocation pins a
   connection, until the one inside `crl` finds none for its own reads and
   writes, bounded only by the 60 s `LockTimeout`. See the `sql_max_open_conns`
   knob in [storage backends](../storage-backends.md).
9. **Offline `vx-cadno-ctl` commands** (`setup`, `import`, `migrate`) assume
   the server is stopped. `MigrateService` holds `bootstrap` on both stores,
   which excludes a booting server but deliberately not per-subject signing.

   That exclusion is now genuinely cross-process on every backend — the
   same-host lock covers filesystem and SQLite, where the fallback mutex used
   to have no cross-process effect at all — but the scope is unchanged: a
   migration and a concurrent `Sign` still take different names and do not
   exclude each other, so stop the server.

   `MigrateService` also inherits the caller's context with no `LockTimeout`,
   so it waits indefinitely on a contended `bootstrap` lock (see
   [Tier 1](locking/tiers.md#tier-1-cluster-wide-named-locks-withlock)).
   Reaching that wait through `vx-cadno-ctl migrate` is no longer possible on a
   backend that supports a single running instance: the command takes the
   store-wide instance lock on both ends before any of this and is refused, by
   name, if a server holds either.
10. **A lock name is now also a filename.** On the single-node backends each
    name maps to `sha256(name).lock` in the store's lock directory. The mapping
    is protocol for the same reason the names are: a server and a `ctl` command
    exclude each other only by deriving the same file, so neither the hash nor
    the directory layout may change without a compatibility story. Hashing is
    also what keeps a name from addressing a path — nothing about a new lock
    name needs to be filesystem-safe.
11. **A lock name is also a hashed key on the SQL backends, so the key space is
    partitioned.** `pg_advisory_lock` takes a `bigint`, so a name has to be
    reduced to 64 bits and distinct names can in principle share one. That is
    tolerable between two subject locks — they cost each other contention — and
    was not tolerable between a subject lock and `crl` or `bootstrap`, where it
    is a repeatable denial of revocation
    ([#203](https://github.com/voxpupuli/vx-cadno/issues/203)). So
    `advisoryLockKey` splits the key space on bit 63 instead of hashing every
    name alike: a name in `reservedLockOrdinals` gets a namespaced base plus
    its hand-assigned ordinal, with bit 63 clear, and every other name gets the
    leading 64 bits of SHA-256 over the domain-separated name, with bit 63 set.
    Nothing a caller supplies crosses that line, so the aliasing is
    structurally impossible and `ValidateSubject` is no longer load-bearing for
    it.

    `mysqlLockName` partitions the same way, on a class tag in the `GET_LOCK`
    name (`vx-cadno:0:<name>` reserved, `vx-cadno:1:<128-bit hex>` derived); it
    has 64 characters to spend rather than 64 bits, so its derived form puts
    collisions between two derived names out of reach too.

    The base is namespaced rather than starting the ordinals at 1 because
    `pg_advisory_lock` keys are scoped to the *database*, not to the
    application: every client of that database shares one key space, and 1 and
    2 are exactly what a co-tenant's migration tool would pick. The old FNV-1a
    keys had that property by accident, being pseudorandom; the partition has
    to ask for it.

    The ordinals and the derivation are protocol, exactly as rule 10 says of
    the lock filename: replicas exclude one another only by deriving the same
    key. Never renumber or reuse an ordinal. Changing the derivation is a
    breaking change for a *running* cluster — during a rolling upgrade, nodes
    on either side of it derive different keys and do not exclude one another
    for the length of the rollout, so it needs a full restart rather than a
    rolling one. From v1.0.0-beta2 it also needs a major release, as does
    renaming a lock, changing which lock guards a mutation, or changing the
    order in which two nest; see [what the version number
    promises](releasing/versioning.md#what-the-version-number-promises).

12. **A new nesting is protocol too, not only a new name.** Rule 7 covers
    defining and documenting a lock *name*; this covers holding two of them at
    once. Any pair of **two different** named locks that the **CA layer** can
    hold simultaneously through any of `StorageService.WithLock`,
    `WithLockYielding` or `WithLockNeutral` must appear both in the **Lock
    ordering** section above and in `allowedLockNesting` in
    [lockorder_test.go](../../internal/ca/lockorder_test.go), added together —
    a pair in only one is drift.

    **The obligation is unconditional; the automated detection is not.** A pair
    missing from the table fails that spec only when a spec drives the caller
    that takes it, and the specs do not drive every call site (see "What the
    observer does not see" in [Tests](locking/tests.md#tests)). Do not read a
    green suite as
    confirmation that you had nothing to add. The order within a pair is the
    protocol: one path taking it the other way is what deadlocks, and it
    deadlocks rather than timing out because the per-name gate ignores the
    context.

    The qualifiers are load-bearing, and each excludes a real pair the table
    deliberately does not carry. They are exclusions, not an inventory: pairs
    that *are* in scope go in the table whether or not a spec drives them —
    `bootstrap` → `crl` was listed on exactly that basis, before a spec drove
    it through `ImportCA`.

    **Two different**: `MigrateService` holds `bootstrap` over the source store
    and then over the destination, which the Lock ordering section documents
    and the table cannot express, because pairs are keyed by name and
    `("bootstrap", "bootstrap")` would read as a self-nesting it is not.

    **CA layer, through the `WithLock` family**: `bootstrap` →
    `sql-schema-migrate` is a live nesting reached from `MigrateService`, but
    `EnsureReady` takes that name through `Backend.AcquireLock`, so no
    `WithLock`-level observer can see it; it stays governed by rules 7 and 9.
    Do not add either pair to satisfy this rule — adding them would make the
    table claim coverage it does not have.
13. **Background work on the CRL lock yields, in bounded steps.** Scheduled
    work on `crl` whose timing is already approximate — expiry pruning, the CRL
    refresh, the chain refresh, the `crl_chain.urls` merge, the
    delayed-supersession sweep — takes it through `WithLockYielding`, through
    `withCRLLockYielding` in the CA if a failure to take it should move
    `crl_update_failures`. Each hold is bounded by `sweepStepBudget`; a sweep
    takes its steps through `CA.sweepStep`. Do not derive a detached context
    inside the closure to finish work the budget did not cover: make the work
    resumable and do it in a later step, or split the hold's budget between its
    phases.

    Work an operator or a correctness path is waiting on keeps plain `WithLock`
    however it is scheduled — `ReconcileManaged` runs on a timer, but its
    rollback is the compensating action for a certificate it could not store,
    and moving it onto the yielding path would reopen #347 for exactly that
    case. So do `ReissueCRL` and the CA import, which an operator calls, though
    neither revokes anything. Work a client waits on that revokes nothing and
    arrives at request volume takes the lock through `WithLockNeutral` instead,
    neither going first nor yielding: as priority callers, a stream of such
    calls could hold the background jobs off for as long as it lasted.
    Recording a supersession, which every agent renewal does, is the one such
    case, and the spec "lets only the recording of a supersession take the CRL
    lock neutrally" lists it.

    A new yielding job goes into the allowlist in `crlyield_internal_test.go`'s
    "lets only the background jobs take the CRL lock by yielding", which fails
    until it is listed, and the same file's "finds no detached context derived
    inside a CRL-lock closure" checks the no-detached-context rule above. See
    [Revocations go before background
    work](locking/tiers.md#revocations-go-before-background-work).

## Known gaps

Where the locking falls short of the rules, and why each case is accepted. See
[Known gaps](locking/known-gaps.md).

## Tests

Which specs cover each rule. See
[Tests](locking/tests.md#tests).
