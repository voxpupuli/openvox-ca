# Known gaps

For contributors changing code that takes a lock. Back to
[Locking and concurrency](../locking.md).

Concurrency limitations that are understood and tracked. This list reflects the
state when the document was last updated and is not guaranteed exhaustive.

## Open gaps

- **A slow CA signature extends a background hold.** A step's hold is bounded
  by `sweepStepBudget` for everything that honours its context, and the CA
  signature does not: `signCRLLocked` calls a `crypto.Signer`, which takes
  none.

  A step whose re-sign starts late holds the lock until the signer answers or
  its own timeout fires — about 10 s on OpenBao, two minutes for the isolated
  signer. A revocation queued behind it waits as long. Bounding it would mean
  skipping a re-sign that cannot fit and carrying its serials to the next step,
  which #347 did not do.
- **An in-process revocation can queue behind a step already waiting on another
  process.** Every lock tier takes a per-name process-local mutex before its
  cross-process wait.

  A yielding step that passed the gate and is waiting there for another replica
  (or a `vx-cadno-ctl` command) holds that mutex, so a revocation in this
  process that arrives then waits until the step is granted the lock and gives
  it back, and then queues behind whatever arrived meanwhile. It never waits
  for the step's hold. The wait is bounded by the step's own wait budget,
  `sweepStepBudget`.
- **A background step's own wait can run out behind other replicas' steps.** A
  step waits for the lock for at most `sweepStepBudget`, the same budget that
  bounds another replica's hold, where these jobs used to wait a `LockTimeout`.

  With several replicas running long passes at once, a step queued behind two
  of theirs can run out of it. The error then names the backend's lock
  acquisition rather than a priority caller, and counts in
  `crl_update_failures` or `supersede_failures` as a storage fault would. It is
  contention while other replicas log cleanup or sweep progress. Lengthening
  the wait would lengthen the in-process wait described above.
- **A revocation on another replica has no priority over a sweep.** The gate in
  front of `crl` sees callers in its own process only. A revocation that queues
  on one replica behind sweep steps on others waits for the step in progress
  and for every step queued ahead of it, each at most `sweepStepBudget`, and on
  Redis it can lose the next acquisition too if its poll misses the pause
  between steps.

  With three or more replicas sweeping a large backlog at once that can use up
  the managed-certificate rollback's `LockTimeout/2`. The priority does not
  hold across replicas, and the bound per step is all there is. Giving it
  across replicas would need a signal in the store, which is protocol, and #347
  chose not to add one.
- **Foreground CRL work holds the background jobs off for as long as it
  lasts.** A yielding job needs a moment with no `WithLock` caller on `crl`
  registered in this process, from its wake through its acquisition. A
  sustained run of revocations, cleans or reissues gives it none, so each job
  waits out its step budget, pass after pass, until the run ends. Renewals
  recording supersessions are not part of it, because they take the lock
  neutrally.

  Bounding it would mean letting a job that has waited long enough stop
  standing aside, so that a revocation could then wait a step for it; #347 kept
  the revocation first.
- **A cleanup step's prune has a fixed ceiling.** `PruneInventory` reads and
  verifies the whole inventory however few entries a step selects, and the
  prune gets half of `sweepStepBudget`, about 7.5 s. An inventory too large to
  prune in that time is never pruned: every pass fails the same way, with an
  error naming the step's share. Raising the share or the budget would lengthen
  the wait the step bounds; the ceiling is the price of that bound, and [OCSP
  status across replicas](../../configuration.md#ocsp-status-across-replicas) in
  the configuration reference gives operators measured figures for it.
- On the filesystem backend, an inventory append and its HMAC update are two
  writes to two files (`inventory.txt` and `.inventory.hmac`). `Put` is already
  atomic per file — write to a temporary and `rename(2)` — but no POSIX
  primitive makes a *pair* of renames atomic, so a crash between them leaves
  the digest covering the previous state. This is a structural consequence of
  keeping the Puppet-compatible on-disk layout, not a defect awaiting a fix:
  one file would break that format, and reordering fails either way round —
  HMAC-first covers content that does not exist yet, inventory-first leaves a
  digest covering the previous state.

  `vx-cadno rebuild-inventory-hmac` is the mitigation, a supported way to
  rebuild the HMAC after the fact; it does not close the window. The structured
  inventory is the durable answer — SQL and etcd commit the entry and its
  integrity head in one transaction, redis in one Lua script. See [the
  inventory store](../inventory-store.md).
- **Some closed gaps leave a residue**, stated in their entries under [Closed
  gaps](#closed-gaps-and-the-rules-they-left):
  [#197](https://github.com/voxpupuli/vx-cadno/issues/197) (issuance still
  signs under `c.mu`),
  [#201](https://github.com/voxpupuli/vx-cadno/issues/201) (`WithLock` is not
  reentrant),
  [#202](https://github.com/voxpupuli/vx-cadno/issues/202) (two processes on a
  platform without `flock(2)` can fork the HMAC key) and
  [#274](https://github.com/voxpupuli/vx-cadno/issues/274) (the signing bound is
  per process, concurrent OCSP misses do not coalesce, and no metric counts a
  raced cache write).

## Closed gaps, and the rules they left

- ~~[#197](https://github.com/voxpupuli/vx-cadno/issues/197) — OCSP's slow path
  signs responses while holding `c.mu` exclusively, so nonced requests (which
  always miss the cache) serialise process-wide behind the signing round
  trip.~~ Fixed.

  `AnswerOCSP` now snapshots the decision inputs under `c.mu.RLock`, signs
  holding no CA lock, and re-takes the write lock only to store the result —
  and only when there is a result to store, since a nonced or `unknown` answer
  is never cached and so takes no write lock at all.

  Concurrent responses sign in parallel, and neither they nor the `c.mu.RLock`
  readers on the authentication path queue behind **the responder's** signer
  round trip.

  That qualifier is not decoration. **Issuance still holds `c.mu` exclusively
  across its signature** — deliberately, see
  [Tier 3](tiers.md#tier-3-ca-in-memory-state-cmu) — so an authentication-path
  `IsRevokedSerial` can still queue behind a signer round trip; it is just an
  issuance's rather than a responder's.

  Do not assume that wait is short: under `ca_key_provider: openbao` it is
  bounded by roughly *twice* the fixed 10-second login timeout of the OpenBao
  client, not once — `openbao.Signer.Sign` records why, the 403 path's `Reauth`
  taking a mutex that does not honour a context — and under the isolated signer
  `RemoteSigner.Sign` abandons its wait after `defaultRemoteSignTimeout` (two
  minutes), while the child may go on signing. An unnonced OCSP request can
  likewise block on `c.mu.Lock()` for its optional cache write while an
  issuance holds the lock. Anyone diagnosing a stalled authentication path
  should still look at the signer.

  **What the restructure had to add, and why anything else narrowing a lock
  around a cache needs the same.** Signing outside `c.mu` opens a window the
  serialised version did not have: a revocation can land between the status
  snapshot and the cache write. Storing unconditionally would put a pre-signed
  `good` back *after* `installCachedCRLLocked` evicted it, where it would be
  served for `OCSPValidity` — reintroducing, by a different door, exactly the
  staleness the #183 entry below closed. `AnswerOCSP` therefore re-decides the
  status under the write lock (`decideOCSPStatus`, the same function the
  response was built from) and skips the cache write if the answer moved,
  emitting the response with `MaxAge` zero so nothing downstream stores it
  either. Evicting locally while still handing a shared proxy a four-hour
  licence would only be half a guard — the same argument `AnswerOCSP` already
  makes about `unknown`.

  The response already signed is still returned, since an OCSP response is a
  statement about its `ThisUpdate`/`NextUpdate` window and the pre-fix code
  returned an equally stale one whenever a revocation was waiting behind the
  lock.

  The predicate is re-run rather than a generation counter compared. Both work;
  re-running settles the question a later reader of the cache actually has, and
  survives a third eviction path being added. `serialIndexEpoch` is the counter
  shape, and the #183 entry below says why the index sync has to use it —
  that path cannot re-check its own predicate, and this one can.

- ~~[#274](https://github.com/voxpupuli/vx-cadno/issues/274) — unbounded
  concurrent signing on `/ocsp`, opened by the #197 fix above. Recorded here
  because closing one gap opened another, and a known-gaps list that only
  records what was closed is misleading.~~ Fixed: `ca_signing_concurrency` caps
  concurrent CA-key signatures across all three signing paths together, since
  they share one key. The two halves behave differently under it, and that
  asymmetry is the fix rather than an implementation detail. Issuance and CRL
  re-signing **queue** for a slot; the OCSP responder **sheds**, answering RFC
  6960 `tryLater` after a bounded wait.

  Shedding on the public path is not a preference. Letting `/ocsp` queue would
  have converted unbounded signing into unbounded queueing — and worse, it
  would have reinstated the very stall #197 removed, by a different route:
  `issueLeafLocked` and `signCRLLocked` acquire their slot *while holding
  `c.mu`*, so an anonymous flood owning every slot would block a `c.mu` holder
  and stall every reader behind it, including the revocation check on the
  authentication path.

  Both acquisitions also honour `ctx`. Remove either property and the stall
  returns; the invariant is recorded under
  [Lock ordering](../locking.md#lock-ordering).

  The default is `max(4, GOMAXPROCS)` and is a **safe ceiling, not a tuning** —
  its only job is to make the number finite. The reasoning below for why #197
  declined to pick one still holds: the right size is a property of the
  deployment's signer, so an operator with a remote signer is told to lower it
  to that signer's capacity, which vx-cadno cannot discover.

  The metric gap named below is closed with it: `vx_cadno_ca_signing_in_flight`,
  `vx_cadno_ca_signing_limit` and `vx_cadno_ca_signing_shed_total`.

  What that does **not** reach: the bound is per process, so N replicas permit
  N × the limit against one shared signer; it caps CA-key work and not the
  connections, handshakes and goroutines carrying the requests; and
  `RemoteSigner.Sign`'s new two-minute deadline bounds *the caller's wait, not
  the signer's work* — the RPC layer has no cancellation, so an abandoned call
  leaves the child still signing.

  That deadline is what lets a slot come back from a wedged signer, which is
  what makes the cap a limit rather than an outage; it does not reduce the load
  on the signer itself. The coalescing sub-bullet at the end of this entry is
  also still open.

  **#431 took the other end** as well: the responder is served only with
  `enable_ocsp` (off by default), and `ocsp_rate_limit` caps the request rate
  for each client address in front of the handler, outside every lock and ahead
  of the signing bound. It is a separate `ipRateLimiter` from the CSR one, so
  neither path spends the other's budget, and it caps one client rather than
  the total, which remains the bound's job.

  **The rest of this entry is retained as the reasoning, and is now history in
  three places**: "The missing half is a cap on concurrent signing … deliberately
  not attempted" describes what #197 left rather than what is missing today;
  "No metric covers either of these" is no longer true of concurrent
  signing (it remains true of the raced cache write); and "the package's only
  rate limiter is CSR-only" and the rate limit "declined" below are what #431
  changed.

  Before #197, `c.mu` capped CA-key use at **one signature in flight
  process-wide**: every `CAKey` signature made while serving — in
  `issueLeafLocked`, `signCRLLocked` and the OCSP responder — held it (`Init`'s
  startup CRL signing runs under `c.mu` too). Signing outside the lock removes
  that bound for OCSP, and nothing replaces it. `/ocsp` is unauthenticated by
  design (`tierPublic` in [auth.go](../../../internal/api/auth.go)), the package's
  only rate limiter is CSR-only, and a cache *miss* signs — so an
  unauthenticated caller can drive as many concurrent CA-key signatures as it
  can open connections.

  **This relocates a denial of service rather than creating one.** The same
  flood previously stalled vx-cadno itself by queueing on the mutex, which is
  the bug #197 exists to fix. What is new is where it lands: against
  `ca_key_provider: openbao` or an isolated signer, N in-flight requests are N
  concurrent operations on the CA key with no aggregate cap, and that signer is
  shared with issuance and CRL re-signing. A mutex queue drains; a saturated
  signing backend serving other consumers does not, and it takes issuance down
  with it.

  `openbao.Signer.Sign` bounds each call — by roughly twice the login timeout,
  as the #197 entry above sets out — but nothing bounds how many run at once,
  and under the isolated signer `RemoteSigner.Sign` carries no per-call
  deadline either.

  The missing half is a cap on concurrent signing — a semaphore around the
  signature sized to the signer's capacity — which is deliberately not
  attempted in the #197 change: the right size is a property of the
  deployment's signer, so it is configuration and a design decision rather than
  a lock-scope fix.

  A rate limit in front of `/ocsp` would address the same exposure from the
  other end; extending the existing CSR limiter to that route is a separate
  decision, since throttling a public revocation-status endpoint changes what
  verifiers see.

  What #197 *did* take is the cheap half that needs no size: `AnswerOCSP` checks
  `ctx.Err()` immediately before signing, so a request whose client has already
  disconnected — or whose server deadline has expired — does not spend a signer
  round trip on an answer nobody can receive. That sheds load; it does not bound
  it, and it is not offered as a substitute.

  **No metric covers either of these.** The raced cache write logs, and nothing
  counts it; concurrent signing has no gauge at all. An operator cannot tell
  "this never happens" from "this happens throughout every CRL update", and the
  same is true of a caller saturating the signer. Raised in review and left out
  of #197 as scope — this repository ships a Prometheus mixin and adding series
  to it is its own change — but it belongs with whatever closes the gap above,
  because a bound nobody can observe being approached is only half an answer.

  Two smaller consequences of the same restructure, both deliberate:

  - **Concurrent misses for one serial no longer coalesce.** The pre-#197 code
    re-checked the cache after taking the write lock, so N goroutines racing on
    one uncached serial cost one signature and N-1 cache hits. They now cost N
    signatures.

    #197 sanctions this outright ("tolerating the benign race where two
    goroutines both sign the same serial and one result wins"), and the
    attacker case was never bounded by it since varying the serial is free. The
    case that matters is legitimate: the first burst after a restart, or after
    an eviction of a serial many verifiers poll, stampedes rather than
    coalescing. A `singleflight` around the signature would close it, at the
    cost of promoting `golang.org/x/sync` to a direct dependency.
  - **A signing failure is now a routine degradation path**, not a rarity, so it
    is reported as RFC 6960 `internalError` rather than `malformedRequest` —
    the latter tells a verifier not to retry and logs an outage as a client
    error.
- ~~[#201](https://github.com/voxpupuli/vx-cadno/issues/201) — `CA.Init`'s slow
  path can re-enter the `bootstrap` lock (via `finishLoadExisting` →
  `seedSupportingState`) and deadlock startup, because `WithLock` is not
  reentrant and its process-local gate ignores the context. Reachable when a
  replica loads a CA bootstrapped elsewhere but then finds the CRL absent.~~
  Fixed: the seeding is split into `seedSupportingStateLocked`, which does the
  work, and `seedSupportingState`, which acquires `bootstrap` around it.

  `finishLoadExisting` takes the variant to use from its caller, so the choice
  is made where the lock state is known — the fast path holds nothing and
  passes the acquiring one, the slow path is already inside the lock and passes
  the other.

  What is **not** fixed is the property underneath: `WithLock` is still not
  reentrant at any tier and its per-name gate is still a plain `sync.Mutex`
  that ignores the context, so a second acquisition on one goroutine still
  hangs rather than failing at the lock timeout. This closed one call site, not
  a mechanism.

  [initreentrancy_test.go](../../../internal/ca/initreentrancy_test.go) pins both
  halves. The slow path is driven against a backend that refuses the first
  CA-certificate read, and the spec fails on a bounded wait for `Init` to
  return — neither of the two shapes [Tests](tests.md#tests) describes, because
  a re-entrant acquisition never returns to be counted and waits on nobody else
  to be parked behind. The fast path is the before/after acquisition count that
  section does describe, and it is there because moving *both* call sites onto
  the `...Locked` variant would cure the hang and leave two replicas racing to
  seed — which the first spec alone cannot tell from a fix.
- ~~[#202](https://github.com/voxpupuli/vx-cadno/issues/202) — `hmac_key`
  initialisation (`EnsureHMACKey`, called by `InitHMAC` *before* the
  `bootstrap` lock) is an unlocked read-modify-write, so two replicas
  cold-starting against a fresh shared backend can generate divergent keys and
  one then fails inventory-HMAC verification.~~ Fixed: `EnsureHMACKey` now runs
  its generating path under the `hmac-key` lock and re-reads the key after
  winning it, so the replica that loses adopts the winner's key rather than
  writing over it. The re-read is the load-bearing half — a lock alone would
  only have ordered two overwrites.

  `InitHMAC` still runs *before* the `bootstrap` lock, deliberately: `InitHMAC`
  runs on every start, and the fast path immediately below it loads an
  already-bootstrapped CA *without* a distributed lock. Moving it inside
  `bootstrap` would make every replica's every start contend for that lock, and
  would enlarge the `bootstrap` critical section that
  [#201](https://github.com/voxpupuli/vx-cadno/issues/201)'s re-entrancy was
  found inside. That gap is fixed above; the contention argument stands on its
  own.

  A separate reason, and a separate claim, is why the new name is not *called*
  `bootstrap`: `MigrateService` reaches `EnsureHMACKey` from inside that lock
  and `WithLock` is not reentrant, so a shared name would turn a migration that
  met a corrupt key into a hang — #201's failure mode arrived at from the
  storage side.

  What is left open is the reach of the lock itself, which is exactly
  `WithLock`'s: cross-replica on etcd, Redis and the server SQL dialects;
  cross-process on filesystem and SQLite; process-local for an in-memory SQLite
  database or a platform without `flock(2)`. Read that last tier as
  single-*process*, not single-node: an in-memory database is private to its
  process, but two `vx-cadno` processes over one `cadir` on a platform with no
  `flock(2)` (Windows, AIX, Solaris, js/wasm) can still fork the key. That is
  the residue. Across hosts the question does not arise, since shared storage
  is unsupported for those backends for the reason
  [Tier 1](tiers.md#tier-1-cluster-wide-named-locks-withlock) gives about
  `flock(2)`.
- ~~[#203](https://github.com/voxpupuli/vx-cadno/issues/203) — on the SQL
  backends the distributed-lock identity is a 64-bit FNV-1a hash of the name,
  so distinct names can alias; a crafted subject that passes `ValidateSubject`
  could collide with the `crl`/`bootstrap` key and deny revocation.~~ Fixed:
  the key space is now partitioned so a hashed name and a reserved singleton
  can never share a key ([rule
  11](../locking.md#rules-for-new-or-changed-code)).

  What that does *not* remove is aliasing *within* the hashed half — two
  subject locks still share a `pg_advisory_lock` key with probability 2^-63,
  which the `bigint` key makes a floor rather than a choice (the partition
  spends one of the 64 bits on the class tag). The cost of landing on it is
  contention between two subjects, not a stalled CRL, and finding such a pair
  deliberately is now a search against SHA-256 rather than against FNV-1a,
  whose invertible per-byte step made a chosen target reachable by
  meet-in-the-middle. MySQL has no such floor: its `GET_LOCK` name carries a
  128-bit digest.
- ~~[#187](https://github.com/voxpupuli/vx-cadno/issues/187) — filesystem and
  SQLite backends have no same-host, cross-**process** locking.~~ Fixed: both
  now implement `SameHostLocker`, so every name taken through `WithLock`
  excludes another process on the host. What that does *not* reach is the
  inventory append, which is guarded by `inventoryMu` and no cluster lock: two
  processes issuing for **different** subjects hold different `subject:<name>`
  locks and can still interleave an `AppendInventory` and its HMAC rewrite.
  That is the gap the #204 entry below describes; its fix covered etcd and
  Redis, and on filesystem the store-wide instance lock refuses the second
  process instead.
- ~~[#204](https://github.com/voxpupuli/vx-cadno/issues/204) — nothing wraps
  `AppendInventory` in a cluster lock, so on a blob backend its
  duplicate-serial check is not cross-writer and the whole-blob HMAC rewrite
  can cover a blob that never existed.~~ Fixed: #204's scope is the
  *distributed* blob backends, and both halves are closed by their decomposed
  inventories' atomic `by-serial` guards
  ([#138](https://github.com/voxpupuli/vx-cadno/issues/138) for etcd,
  [#139](https://github.com/voxpupuli/vx-cadno/issues/139) for Redis); the
  Redis half also removed the HMAC update that read, recomputed and rewrote the
  whole blob, which made it a live CI flake rather than a theoretical gap.

  The filesystem backend still takes no cluster lock around the append —
  `SameHostLocker` excludes per lock *name*, and two processes issuing for
  different subjects hold different `subject:<name>` locks — but that is
  outside #204's scope and is not a tracked defect: two processes writing one
  filesystem store is an unsupported configuration.

  That is now **enforced** rather than merely stated:
  [#275](https://github.com/voxpupuli/vx-cadno/issues/275) added the store-wide
  `store-instance` lock, held for the life of the process, so a second instance
  is refused at startup and a `vx-cadno-ctl` or offline command run beside a
  live server is told which process holds the store. The enforcement is
  best-effort by design — `flock(2)` says nothing useful over NFS, and a
  process on another host cannot be excluded at all — so the rule, not the
  lock, remains the guarantee. See [storage backends](../../storage-backends.md).

  The offline `generate` still reports both capabilities in its pre-flight, via
  `SupportsDistributedLocking`/`SupportsAtomicInventory`, and still tells the
  operator to stop the server: neither is made true by the same-host tier, and
  the inventory append above is why.
- ~~[#171](https://github.com/voxpupuli/vx-cadno/issues/171) — `cachedCRL` is
  per-replica, so authentication and renewal keep accepting a certificate
  revoked elsewhere until this process re-signs the CRL.~~ Fixed:
  `SyncCRLCache` re-reads the stored CRL every `crl_sync_interval_sec`,
  monotonic in the CRL number and taking no distributed lock.
- ~~[#183](https://github.com/voxpupuli/vx-cadno/issues/183) — OCSP's
  `serialIndex` is built once at startup, so certificates issued on another
  replica answer `unknown`; the `ocspCache` half can even keep serving a
  pre-signed `good` for a certificate revoked elsewhere.~~ Fixed, in two
  halves. `CA.SyncSerialIndex` reconciles the index from the inventory on
  `ocsp_index_sync_interval_sec`, and every write of `c.cachedCRL` now goes
  through `installCachedCRLLocked`, which drops the cached responses the
  incoming CRL contradicts — previously only `SyncCRLCache` and
  `revokeSerialLocked` did, so whichever path installed a peer's revocation
  first decided whether a stale `good` survived.

  **The sync's lock discipline is a deliberate exception to tier 3.** The rule of
  [tier 3](tiers.md#tier-3-ca-in-memory-state-cmu) is that a mutation holds
  `c.mu` across the storage access and the cache
  update together. `SyncSerialIndex` does not: it samples two counters under
  `RLock`, reads the inventory holding no `c.mu` at all, then takes the write
  lock to reconcile. Holding `c.mu` across a whole-inventory read would block
  every OCSP answer and every issuance on this replica for the duration, once
  per interval — the cost tier 3 exists to avoid.

  The counters are what make the gap safe:
  - `serialIndexEpoch` moves on every issuance and prune in this process (and
    on a pass that added entries). A pass that sees it moved stands its
    removals down, because it cannot then tell "pruned elsewhere" from "signed
    here, after I read".
  - `serialIndexRemovalEpoch` moves on every removal. A pass that sees it moved
    applies no additions, because they could put back a serial that has just
    been pruned.

  An issuance landing inside the gap therefore costs that pass its removals; a
  prune moves both counters and costs it both halves, until the next pass.

  The exception is bounded rather than free. The reconciliation still holds the
  write lock for O(n) map *reads* over the inventory, so a very large fleet
  briefly pauses the admission path once per interval; it writes only where
  storage and the index disagree, so the steady-state pass — the overwhelmingly
  common one — stores nothing. `SyncCRLCache` takes the same shape for the same
  reason and is ordered instead by CRL number.

  `InventoryEntries` exists for this path: `ReadInventory` verifies and then
  fetches, and its verification recomputes from storage, so every call
  materialises the whole inventory twice — on both backend families — and a job
  on a timer should not pay that. It fetches once and folds the integrity value
  over the rows it already holds.

  **It verifies on every backend**, which is where it parts company with
  `SubjectForSerial`. That method skips the check on `InventoryStore` backends
  because doing so "would cost a second full fetch of every row"; here it costs
  no fetch at all, so the reason to skip does not apply. The distinction matters
  for this caller in particular, because it drives *removals*: a row deleted out
  of band takes a serial out of the index, and an index miss downgrades the
  responder's answer for that serial from `revoked` to `unknown` before the CRL
  is consulted. Tampering has to fail closed here.
- ~~[#196](https://github.com/voxpupuli/vx-cadno/issues/196) —
  `DELETE /certificate_request/{subject}` deleted the CSR directly through
  `StorageService`, bypassing the subject lock.~~ Fixed: the handler now goes
  through `CA.DeleteRequest`, which takes `subject:<name>` for the delete, so a
  rejection orders against an in-flight sign instead of racing it. The HTTP
  layer also stopped reporting a failed deletion as `404`, which had told the
  operator the request was gone at the moment it was still queued; it answers
  `503` now.
- ~~[#173](https://github.com/voxpupuli/vx-cadno/issues/173) — renewal
  re-checked revocation before acquiring the subject lock.~~ Fixed: all three
  renewal paths call `refuseIfRevoked` inside the subject lock (`Renew` and
  `AutoRenew` again, as the first statement there; `RenewStored` once, after it
  has loaded the stored certificate and checked it is one signed by the CA
  certificate), and `Revoke` takes `subject:<name>` → `crl` so nothing can
  revoke in the gap between that answer and the issuance it guards. `Generate`
  takes `subject:<name>` as well, so a revocation orders against it like any
  other issuance.

  Only the renewal paths call `refuseIfRevoked`: `Generate`, like `Sign`,
  `SignWithTTL`, autosign and managed-certificate reconciliation, issues
  without it. For `Generate` that is deliberate: it issues *for* a subject
  rather than renewing a certificate someone presented, so a revoked
  certificate for that name is evicted and replaced rather than refused.
