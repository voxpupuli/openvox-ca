# Locking tests

For contributors changing code that takes a lock. Back to
[Locking and concurrency](../locking.md). Rule numbers here are those of
[Rules for new or changed code](../locking.md#rules-for-new-or-changed-code).

## Tests

`WithLock`'s fallback semantics, its delegation in the overlay and unsupported
cases, and its unlock-error handling are covered in
[withlock_test.go](../../../internal/storage/withlock_test.go); each distributed
implementation's mutual exclusion is exercised in its backend integration suite
(build-tagged; see [testing](../testing.md)).

The priority gate is covered in
[withlockyielding_test.go](../../../internal/storage/withlockyielding_test.go):
a `WithLock` caller goes before a yielding one whatever the arrival order, a
lock granted while one registered is handed back, every woken caller runs and
one woken too early parks again, a failed acquisition, an abandoned wait or a
panic leaves the gate clear, a neutral caller neither registers nor parks, and
each entry point releases the lock when its closure panics.
[crlyield_internal_test.go](../../../internal/ca/crlyield_internal_test.go) holds
rule 13's: a revocation commits within one step of a stalled cleanup or
supersession sweep, each background job lets a waiting revocation go first, the
step budgets and their relation to the revocation budgets, and the three
structural gates the rule names.

The same-host tier is covered in
[filelock_test.go](../../../internal/storage/filelock_test.go), which runs in the
ordinary unit suite because it needs nothing but a temporary directory. Most of
it uses two backend values over one store, which is an exact substitution
rather than a convenient one — `flock(2)` is held by an open file description,
so two `os.OpenFile` calls exclude each other whether or not a fork separates
them. One spec does not settle for that: it re-executes the test binary (via a
`TestMain` guard in
[filelock_helper_test.go](../../../internal/storage/filelock_helper_test.go)) so a
real second process holds the lock, and asserts both that this process is
refused and that the lock frees itself when that process is **SIGKILLed** — no
orderly release, so the kernel dropping the descriptor is the only thing that
can explain it. That is the property the whole flock-over-lockfile choice rests
on, and it is asserted rather than assumed.

The opposite property — that a lock is *not* held — is automated in
[ocsplockscope_test.go](../../../internal/ca/ocsplockscope_test.go), which is what
rule 3 points at when it calls the OCSP responder "the shape to copy". It parks
a wrapped `crypto.Signer` inside `Sign` so a signature can be held open, and
holds six specs.

Two specs pin the **scope**: an unrelated `c.mu.RLock` reader
(`IsRevokedSerial`) must complete while a signature is parked, and two
responses must sign concurrently rather than queueing — asserted as a parked
peak of two. Both assert the other work finished *while* the signature was
still in flight, since an end-state assertion is equally satisfied by a late
unblock. Both fail against the pre-#197 arrangement.

Two more pin the **guard**, and they cannot fail against pre-#197 code because
there the racing operation waits for the lock, making the interleave
unreachable. One lands a revocation mid-signature; the other an index-sync
prune, which reaches `decideOCSPStatus`'s `!known` early return rather than the
CRL scan, and so resurrects an entry `dropSerialLocked` removed rather than one
a CRL install evicted. Each requires an operation needing the *write* lock to
complete while the signature is parked, which is what lets the spec tell "no CA
lock" apart from "no read lock". Their mutations are the guard itself, and
there are two: dropping the re-validation before the cache write, and
decoupling `MaxAge` from whether the response was actually cached. Each fails
both guard specs on its own assertion and leaves the two scope specs green.

The remaining two check that a request whose context is already cancelled never
reaches the signer, and that a signer failure is reported as `ca.ErrInternal`.

That a given path takes its lock *at all* is automated for seven of them, all
in the same shape: park the operation on a held `subject:<name>` and require it
to wait, since one that stopped taking the lock returns immediately instead.
[renewrace_test.go](../../../internal/ca/renewrace_test.go) does this for `Revoke`,
`Clean`, `Renew` and `AutoRenew` alongside the ordering assertions described
below, and for `RenewStored` in its revocation-while-waiting table,
[deleterequest_test.go](../../../internal/ca/deleterequest_test.go) for
`DeleteRequest`, and
[managedcert_reconcile_test.go](../../../internal/ca/managedcert_reconcile_test.go)
for the managed-certificate reconcile.

`deleterequest_test.go` also pins the far side — it parks a delete on the
inventory append inside an autosigning `SaveRequest`'s issuance, so it observes
the lock being held from that append until `SaveRequest` returns, not across
the check-and-save prefix ahead of it. Dropping `SaveRequest`'s `WithLock`
still fails it, which is what makes `SaveRequest` pinned too.

[autosignlock_test.go](../../../internal/ca/autosignlock_test.go) pins what
`SaveRequest` holds while its autosign policy decides, with an executable the
spec keeps from deciding until it is released. Every `c.mu` reader it names
must answer while the policy is undecided — the shape
[ocsplockscope_test.go](../../../internal/ca/ocsplockscope_test.go) uses for the
signer, asserted while the policy is still running rather than after. A
`DeleteRequest` for the same subject must wait until it has decided, which is
the subject lock still being held across it. And a CSR replaced behind the lock
while the policy runs must be refused at the signature rather than signed. Its
reader table includes an operator's `Sign` for another subject, which needs
`c.mu` for writing: the entries that only read would pass against a
`SaveRequest` that read-held it across the policy. (The `AnswerOCSP` entry also
takes the write lock, to cache its answer, and `IsReady` takes no lock at all.)
[autosignlock_internal_test.go](../../../internal/ca/autosignlock_internal_test.go)
pins the cap: one run more than it allows has to wait, every slot comes back
after runs that deny, a wait for a slot ends with the request's context having
saved nothing, a queued request gives up when too little time would be left to
run and sign (a reserve that follows the configured executable timeout), a free
slot is taken whatever is left of the deadline, `c.mu` stays free while a
request waits, a duplicate is refused without waiting, and a policy that starts
no process takes no slot.

`managedcert_reconcile_test.go` is pinned a second way of its own, which is
worth copying where an operation is genuinely concurrent: four replicas over
one lock table must converge on a single issuance, and a companion spec gives
four replicas *separate* lock tables and requires more than one issuance — so
the convergence claim is falsifiable by construction rather than only when the
scheduler happens to expose it.

`Sign` is pinned as well, but in a second shape rather than this one:
[lockorder_test.go](../../../internal/ca/lockorder_test.go)'s rule-9 spec compares
the count of `subject:<name>` acquisitions before and after a `Sign`, so
dropping its `WithLock` fails on the delta rather than on a lock wait. The
`c.mu` spec's expected-acquisition total counts it too. `SignWithTTL` is pinned
only by the per-mutation count table below. `ImportCertificate` is the one now
left with no spec at all: for it
[the lock name table](tiers.md#tier-1-cluster-wide-named-locks-withlock)
is the only record,
and dropping the lock fails no assertion. Either shape is worth copying when
closing one of the gaps above — park-on-a-held-lock proves the operation
*waits*, a before-and-after count proves it *acquires*, and the second is much
cheaper when the operation is not otherwise concurrent.

The nested lock-ordering invariant *is* now automated: for each caller that
holds both locks — `Revoke`, `Clean`, `Renew` and `AutoRenew` in
[renewrace_test.go](../../../internal/ca/renewrace_test.go), and
`ReconcileManaged` in
[managedcert_reconcile_test.go](../../../internal/ca/managedcert_reconcile_test.go)
— the spec parks the operation on a held subject lock and requires `crl` to
still be grantable while it is waiting. An inverted nesting therefore fails on
an assertion rather than
deadlocking the suite to its timeout, which is how an inversion otherwise
presents: every backend serialises same-process callers on a mutex that ignores
the context deadline. These run under the race detector on every unit
run: `mage test:unit` passes `-race` over every unit package, `internal/ca`
included. Of the backend suites, `backendsEtcd`, `backendsPostgres`,
`backendsMySQL` and `backendsRedisGo` run under it too.

`RenewStored`'s nesting is pinned differently, by the table in
[lockorder_test.go](../../../internal/ca/lockorder_test.go) that records every
lock acquisition and requires the `subject:<name>` → `crl` edge to be taken and
no undocumented one, for both its same-key and re-key shapes.

That is only the suites this document cares about. For the exhaustive list of
every `go test` the repository invokes and whether each is raced — including the
two outside storage locking — see
[testing](../testing.md#which-suites-run-under--race); enumerating it in two places
is how the two came to disagree before.

That per-caller coverage is not the whole graph, and cannot be: it is a
hand-maintained list of callers — three `Entry` lines plus the standalone
`Revoke` spec beside them, and the `ReconcileManaged` spec in its own file —
so a further caller that nests two locks, or a
first caller that nests two *different* names, is protected by nothing until
somebody extends it.
[lockorder_test.go](../../../internal/ca/lockorder_test.go) covers the graph
itself instead. It wraps the backend in an observer that records every
`(outer, inner)` pair the CA layer actually takes through
`StorageService.WithLock`, and asserts the observed set against
`allowedLockNesting` — the machine-readable form of the [Lock
ordering](../locking.md#lock-ordering) section, except the `bootstrap` →
`hmac-key` pair, which that table keys
out of scope by construction (see that section). An inversion fails because the
reversed pair is absent from that table; a **new** nesting fails because the
new pair is absent too, which is deliberate. A new pair of simultaneously-held
lock names is protocol in the same sense rule 7 makes a new lock *name*
protocol — rule 7 governs names, not pairs, so the pair obligation is its own
rule ("A new nesting is protocol too") in [Rules for new or changed
code](../locking.md#rules-for-new-or-changed-code) — and it should cost a line
in `allowedLockNesting` and a line in the
[Lock ordering](../locking.md#lock-ordering) section, added together. The
failure message names the
offending pair.

Four things that file pins which nothing else does:

- **Rule 4's "release `c.mu` before entering another `WithLock`".** `c.mu` is
  unexported, so no spec outside `internal/ca` can probe it, and the per-caller
  table checks only that the *CRL* lock stays grantable. The observer instead
  tries `c.mu` at each acquisition and records a violation if it is held.
  `CA.Init` is excluded explicitly rather than by accident — it holds `c.mu`
  while taking `bootstrap`, which [Lock ordering](../locking.md#lock-ordering)
  sanctions — so the probe
  is armed after `Init` returns.
- **Completion under concurrency.** Competing issuance, renewal, revocation and
  clean paths run at once against a bounded context and must all finish, with
  two of them racing for one subject through different callers — the only shape
  that can close an ordering cycle, since goroutines on disjoint subjects
  serialise instead of deadlocking whatever order they take. Be clear which
  assertion is the detector: the **edge table** catches an inversion
  deterministically and in a fraction of a second, and the timeout is a *bound*
  that keeps an interleaving which does reach a real cycle legible rather than
  hanging the suite, because the per-name gate ignores the deadline.
- **Rule 9's documented *non*-edge.** A migration holding `bootstrap` must not
  exclude per-subject signing — that is precisely why operators are told to
  stop the server rather than rely on the lock. A well-meant widening of the
  migration lock would look like a safety improvement while converting a
  documented "stop the server" into a silent stall bounded only by
  `LockTimeout`.
- **Which named lock guards each driven mutation.** A table drives each
  operation once and requires exactly the lock classes [the lock name
  table](tiers.md#tier-1-cluster-wide-named-locks-withlock) assigns it, counted,
  plus a fresh store's `Init` (`hmac-key` and `bootstrap`)
  and `ImportCA` (`bootstrap` and `crl`). Rule 11 makes this protocol, so the
  lock table's "Taken by" column and that spec change together, in a major
  release from v1.0.0-beta2. The file's header comment lists some of the
  mutations it does not drive, not all: `MergeFetchedUpstreamCRLs` and
  `LoadOrCreateCAKey`, for example, are undriven and unlisted there.

What the observer does **not** see, stated because a check that never reaches a
class of acquisition reports a clean graph exactly as a check that reached it
would:

- **Tiers 2 and 3.** They are not named locks, so no backend wrapper can observe
  them; the tail of the order (`… → c.mu → internal mutexes`) is covered by the
  `c.mu` probe above rather than by the edge table.
- **Any caller the specs do not drive.** The observer is passive — it records
  what the operations a spec calls actually do, so it sees only the `WithLock`
  call sites those operations reach, and an inversion in one it does not reach
  would fail nothing. The driven set is listed once, with some of the untouched
  paths, in [lockorder_test.go](../../../internal/ca/lockorder_test.go)'s
  top-of-file comment, and deliberately not restated here — the same reason the
  `-race` roster lives only in
  [testing](../testing.md#which-suites-run-under--race): a list kept in two places
  is a list that will disagree with itself.

  To check the ratio at any commit, count `c.Storage.WithLock` in non-test
  `internal/ca` plus the sites in [caImport.go](../../../internal/ca/caImport.go)
  that lock through a passed-in store — deliberately a rule rather than a
  number, because which operations take which locks is under active change and
  a literal here would go stale in a merge that conflicts with nothing and
  fails no spec. What the edge table removes is the hand-maintained list of
  *pairs*, not the list of callers: driving one more operation checks every
  pair that operation takes.
- **Names taken outside `WithLock`.** `sql-schema-migrate`
  ([sql.go](../../../internal/storage/sql.go)) is acquired through
  `Backend.AcquireLock` directly, so a `WithLock`-level observer cannot see it
  at all.
- **`MigrateService`.** It nests the *same* name over two different stores
  (`bootstrap` source, then destination), and pairs are keyed by lock name
  rather than by store, so driving it would record a self-nesting that is not
  one. Out of scope here rather than misrepresented; rule 9's operator-visible
  half is pinned by the spec above.

`GenerateWithOptions` also holds both locks, on its `ReplaceExisting`
path. Neither mechanism above reaches it: it is not in the per-caller fixture,
and the edge observer does not drive it either — that spec's setup calls
`Generate`, which takes `subject:<name>` alone and so records no pair. It is a
worked instance of the "any caller the specs do not drive" bullet above, and its
`subject:<name>` → `crl` pair is already sanctioned by `allowedLockNesting`, so
nothing there fails; the pair is never observed. Two things are pinned
for it separately, in
[generate_test.go](../../../internal/ca/generate_test.go):

- **The subject → CRL ordering**, asserted directly rather than raced, for the
  same reason `renewrace_test.go` parks rather than races: nothing forces the
  hazardous interleaving reliably.
- **The cross-replica outcome** — two `CA` values over one `StorageService`-shared
  backend that implements `Locker`, racing the same subject, exactly one
  certificate. This is the outcome the per-subject lock exists for, as opposed
  to the per-backend mechanism the integration suites cover. Note what the
  fixture has to do to be a test at all: the two callers rendezvous at the
  existence check, because an unsynchronised race is decided by whichever
  goroutine writes first and detects a missing lock only by luck. Its doc
  comment records the measurements.
