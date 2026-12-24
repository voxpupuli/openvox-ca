# Inventory integrity: threat model and rationale

For contributors and security reviewers. Back to
[Decomposing the inventory: the `InventoryStore` capability](../inventory-store.md).

[The inventory store](../inventory-store.md) describes what the integrity
mechanism *computes*. This page states what it is *for*: which threats it is
meant to address, which it is not,
and why the chosen shape meets the first set. A threat model that overstates
what a control provides is worse than none, because it stops people looking; so
the limitations below are stated as plainly as the guarantees.

**The reasoning behind the original remediation item is not recorded in this
repository.** The whole-blob HMAC is remediation item `[012]`, which references
a design document
(`PUPPET-CA-20260318-055744`) that is not in the repo. What follows is derived
from the code as it stands, not from the original intent. Where the two could
differ this page says so rather than reconstructing a rationale that would
read as authoritative — see [Open questions](#open-questions).

For context, upstream Puppet Server's CA does none of this: its `inventory.txt`
is a plain append-only text file with no integrity checking. This is a
vx-cadno addition, which is why its purpose has to be argued rather than
inherited.

## What the control is

Exactly one integrity value is persisted for the whole inventory, under the
`inventory_hmac` logical key, keyed by `hmac_key`. Two schemes compute it:

- **Whole-blob HMAC** — `HMAC-SHA256(key, blob)`, used by backends that keep the
  inventory as a blob.
- **Hash chain** — the fold described in
  [Integrity: a hash chain](../inventory-store.md#integrity-a-hash-chain), used by `InventoryStore`
  backends, which persists only the final head.

Both detect modification, insertion, deletion and truncation of the entry set.
Neither persists a per-entry value, so **a mismatch establishes that the
inventory diverged from its recorded state, never where it diverged.** Recovery
is therefore a rebuild, not a repair.

Verification runs at startup from `CA.Init`, on `ReadInventory` and
`InventoryEntries`, on `SubjectForSerial` on the blob path, in `PruneInventory`
on every backend, and on a timer. The timer is the inventory-verify job: it
calls `CA.VerifyInventory`, which reads through `InventoryEntries`, once per
`inventory_verify_interval_sec` (default five minutes), on every replica and
every backend, whatever `enable_ocsp` says. So every established CA re-checks
its inventory continuously, whichever scheme its backend keeps.

On the structured backends that read takes the rows and the stored head from
one snapshot (`InventoryStore.EntriesWithHead`: one transaction at REPEATABLE
READ on SQL, one Txn on etcd, one MULTI/EXEC on Redis). Read apart, a peer's
append or prune committing between the two reads would compare one state's
rows with the next state's head and report tampering that never happened.

The job is deliberately not gated on `enable_ocsp` or on the backend being
shared. The other periodic re-checks are both conditional. The resync tick for
the OCSP serial index reads the same way but runs only while `enable_ocsp`
serves the responder, and then only on the shared backends. The opt-in
expired-certificate cleanup verifies through `PruneInventory`, and only when it
is enabled.

Between passes, what else verifies depends on the backend, and the difference
cuts against the weaker scheme. On the default filesystem backend — also the
only whole-blob backend — a verifying read happens when something drives one:
both revocation entry points, clean (`DELETE certificate_status` and bulk
clean, which revoke a stored certificate), a sign request for a subject with
neither a CSR nor a stored certificate (the API's issued-subject check), the
CSR-based renewal path, and the opt-in expired-certificate cleanup. **Auto-renewal is not one of them.** `AutoRenew` —
the empty-body flow real agents use by default — takes the predecessor serial
from the presented certificate rather than the inventory, so a fleet doing
nothing but routine renewal drives no verifying read at all.

SQLite gets a smaller set still: the by-subject and by-serial lookups skip
verification on `InventoryStore` backends, so no revocation carries it there,
and `ReadInventory` is reachable only from the blob branch SQLite never takes.
That leaves startup and, if the opt-in cleanup is enabled, the prune. Startup
itself verifies twice — `InitHMAC`, which fails the start, and the serial-index
build, whose failure is only logged. On both single-node backends the timer is
therefore what bounds how long an edit can go unnoticed.

What a mismatch then does depends on the caller. At `CA.Init` it returns
`ErrInventoryTampered` and startup fails. On the periodic path it does **not**
fail closed: `VerifyInventory` counts it into
`vx_cadno_inventory_verify_failures_total{reason="tampered"}`,
`verifyInventoryOnce` logs `Inventory verification failed` at `Warn`, and the CA
keeps serving. Where the OCSP index sync also runs, it meets the same mismatch
and counts it into `vx_cadno_ocsp_index_sync_failures_total` as well.

The signal to alert on is that `tampered` reason, which the shipped
`VxCadnoInventoryTampered` alert pages on. It is specific: an inventory that
cannot be read at all counts under `reason="read_error"` instead, so an
unreachable backend does not look like tampering. The storage layer's own
warning — `inventory HMAC mismatch; integrity check failed`, carrying a
`scheme` attribute of `whole-blob-hmac` or `hash-chain` and the repair hint — is
the record that says which scheme failed.

Other paths still report a mismatch under another name. On filesystem a
revocation that meets one reads through a verifying call, so the failure lands
in `vx_cadno_crl_update_failures_total` and can raise
`VxCadnoCRLUpdateFailing` once a second failure follows within its window (see
[storage-retry alerts](../../metrics.md#storage-retry-alerts)), naming a tamper
signal a CRL problem; and the OCSP index sync's counter rises for any failed
read, a mismatch included. A refused start aborts before the metrics listener binds, so it shows up as
`VxCadnoExporterDown` (or a bare `absent(up)`) rather than `VxCadnoNotReady`.

Several read paths do not verify at all. `SerialExists` reads through
`inventoryEntriesLocked`, which checks nothing on any backend.
`SubjectForSerial` and `LatestSerialForSubject` verify on the blob path but not
on `InventoryStore` backends — deliberately, because re-verifying would cost a
second full fetch of every row, as `SubjectForSerial`'s comment sets out at
length. `CertStatuses`, which answers the certificate-status listing, reads the
index without checking it. And the append path does not verify before it writes;
no comment records whether that is intentional, and it matters more — see
out-of-scope item 1.

## In scope

1. **Accidental corruption, truncation and partial writes.** A half-written
   append, a truncation after a full disk or an unclean shutdown, or bit-rot in
   the stored bytes all change the covered input and are caught with
   overwhelming probability.
   - This is the strongest justification for the control and the one least
     sensitive to where the key lives: corruption does not recompute a MAC.
   - Detection is bounded by how often verification runs: every
     `inventory_verify_interval_sec` (five minutes by default) on every backend,
     and between passes on whatever verifying reads happen to run. On the
     default filesystem backend those are at startup, on revocation (clean
     included) and CSR-based renewal, on a sign request for a subject with
     neither CSR nor certificate, and on the opt-in cleanup — not on
     auto-renewal.

2. **Tampering that reaches the inventory but not the key.** A tampered or
   mismatched backup, or an exposure path that reaches the inventory without
   reaching `hmac_key`. Genuine, but narrow: it depends on the inventory being
   separable from **both** `hmac_key` and `inventory_hmac`, since reaching
   either of those defeats the control, and by default the same permissions
   reach all three.

3. **Defence in depth.** The control raises the cost of a silent edit — an
   attacker must additionally reach the key or the integrity blob, rather than
   appending a line to a text file and stopping.

## Out of scope

These are properties of the design, not defects to be fixed quietly. They are
recorded so the control is not credited with more than it does.

1. **An adversary with write access to the storage backend.** This is the
   central limitation. `hmac_key` lives in the same backend as the inventory it
   protects, behind the same permissions, so an attacker who can write the
   inventory can usually also read the key and recompute a valid MAC.

   - **An absent value.** The bypass is in fact cheaper than that.
     `VerifyInventoryHMAC` meets an **absent** `inventory_hmac` by computing a
     fresh value over whatever the inventory currently contains. Tampering with
     the inventory and unlinking one blob is therefore sufficient — the key need
     not be read at all, and no restart is strictly needed. The value alone
     cannot tell absence from a first run, so the rest of the store decides how
     loudly this happens: only an empty inventory with no CRL stored — the state
     `CA.Init` verifies on its very first start, before it bootstraps or seeds
     the CA — logs `No inventory HMAC found; initializing integrity baseline` at
     `Info`. Anything else logs `No inventory HMAC found on an established
     store` at `Warn`, a CA that has signed nothing included, since
     bootstrapping writes the CRL. That makes the bypass visible, not closed: an
     attacker who also empties the inventory and deletes the CRL gets the `Info`
     line, and the value is re-baselined either way. The `Warn` is also expected
     once without any tampering:
     - on the first start after adopting a cadir from OpenVox Server;
     - after `vx-cadno-ctl import` (which writes a CRL but no value);
     - after `vx-cadno csr --create-key` followed by `vx-cadno import-ca-cert`
       on a fresh store, with no server start between the two (the import writes
       a CRL but no value);
     - after migrating from a store that never had a value.

     Which verifier gets there first matters. `verifyInventoryHMACLocked` — reached
     from `CA.Init`, `ReadInventory`, `SubjectForSerial` and the prune path — is
     the one that re-baselines. `compareInventoryMAC`, which `InventoryEntries`
     uses, and so the inventory-verify job on every backend and the OCSP index
     resync where it runs, instead logs `No inventory HMAC stored; skipping the
     integrity check for this read` at `Warn` and writes nothing.
     `compareInventoryMACLocked`'s comment says the divergence is deliberate,
     because a read path that writes, from every replica at once on a timer, is
     not worth leaving available. On a hash-chain backend an append that lands before any
     re-baseline makes things worse for the attacker rather than better: the new
     head chains onto the absent predecessor while verification folds over every
     row, leaving a mismatch that no later check clears.

   - **The blob append path.** A second and quieter path reaches the same place
     on blob backends without deleting anything: the append path does not verify
     before it writes. `AppendInventoryRecord` reads the current blob, appends
     the new line and stores an HMAC over the result, so if the blob had already
     been tampered with, the next issued certificate re-blesses it. **The hash
     chain does not launder tampering this way** — a new head is chained onto
     its stored predecessor while verification folds over the rows themselves,
     so an altered row keeps failing every subsequent check.

   - **A migration.** A third path is a supported operator command rather than
     an attack. `MigrateService` calls `RebuildInventoryHMAC` on the destination
     after the copy, so `vx-cadno-ctl migrate` recomputes the integrity value
     over whatever was copied. It verifies the source first and refuses one that
     does not verify, so this path now needs the operator to say
     `--allow-unverified-source`; with it, it clears a mismatch on **either**
     scheme — it is the rebuild that [What the control is](#what-the-control-is)
     says recovery requires, and it cannot tell a repair from a laundering. A source with no
     HMAC key and no value at all is copied without the flag, with a warning, so
     deleting both from a store that had them is still a way through. It at
     least leaves the destination warning on its first start, unless the
     destination already holds an HMAC key — one a `--force` target had, or one
     left by a server start that minted it (`CA.Init` does so before it
     bootstraps) and then failed. The rebuild then uses that key at once, and
     the warning `migrate` prints is the only trace. It is a cutover rather than
     an in-place repair: the destination must be a different store (a store
     cannot be migrated onto itself), one that already holds a CA is refused
     without `--force`, and the CA must then be served from the destination.
     Because it only ever reads the source, the mismatched pair survives in the
     store you migrated away from, so a cutover does not destroy the evidence —
     decommissioning or re-forcing into that store afterwards is what does.
     Migrating into a scratch destination preserves nothing: the rebuild
     overwrites the copied value there.

     To repair a store in place, use [`rebuild-inventory-hmac
     --yes-re-bless`](../../operator-cli.md#rebuild-inventory-hmac-re-asserting-inventory-integrity),
     which reports what it found before it re-asserts the value. Deleting the
     stored value, so that the next start sets a new baseline, also works, but
     it is the path described above as the attacker's cheap bypass, and its only
     trace is a `WARN` in the log. Neither can be undone, so copy the inventory
     and its integrity value aside first: the mismatch is the only evidence that
     there was one.

   **Against an adversary with storage write access, this control should not be
   relied upon.**

2. **Interleaved appends from a second writer, where one can reach the store.**
   Locks do not prevent this on a blob backend, but the single-instance rule
   mostly does, and the distinction decides how an operator should read a
   mismatch.

   - **Neither lock helps.** Issuance serialises on a per-subject lock
     (`subjectLockName(subject)`), a different name per subject, and there is no
     global inventory lock. `AppendInventoryRecord` does hold
     `StorageService.inventoryMu` across the whole read-append-rewrite sequence,
     so two appends inside one process cannot interleave — but `inventoryMu` is
     a plain `sync.RWMutex` and orders nothing between processes.
   - **The single-instance rule excludes a second writer.** As
     [storage-backends.md](../../storage-backends.md) and
     [locking.md](../locking.md) both put it, that case is closed by **scope**, not
     by mechanism: nothing stops two writers from interleaving appends, so the
     rule is the guarantee and the store-wide lock is what holds operators to
     it. On the filesystem backend `AcquireInstanceLock` takes that lock and
     refuses a second instance. The no-op branch, where it returns without
     locking because the backend has distributed locking, is reached only by
     etcd, Redis, PostgreSQL and MySQL — all of them hash-chain backends that
     advance the head atomically. It cannot fire on a whole-blob backend at all.
     SQLite is a hash-chain backend that takes the store-wide lock too, like
     filesystem, because its `Locker` reports
     `ErrDistributedLockingUnsupported`.
   - **The lock is best-effort by design**, and the residual paths matter more
     than the rule. A platform where it is unavailable
     (`ErrSameHostLockingUnsupported`), and the two branches where the
     capability probe fails or the backend offers no store-wide lock, each log a
     warning naming the reason. **A cadir on a network filesystem that accepts
     `flock(2)` logs nothing at all** — the lock is taken and reported as held
     while excluding nothing across hosts, and no code detects the case. One
     that rejects it (`EOPNOTSUPP`, `ENOSYS`) falls into the unavailable branch
     above and does warn. So a clean log is not evidence that a second writer
     was excluded; an operator has to know from their own deployment whether the
     cadir is local. The derivation behind all this lives in
     [locking.md](../locking.md); only the conclusion belongs here.

   Where it does happen, two concurrent appenders leave an integrity value
   covering a blob that **never existed** — not one that has since changed.

3. **Rollback to an earlier consistent state.** The stored value covers contents,
   not freshness. Replacing both the inventory and its integrity value with an
   older, self-consistent pair verifies successfully. This is what lets a whole
   backup be restored, and equally what makes such a rollback undetectable here.

4. **The denormalised projection.** The chain input is `canonicalInventoryLine`
   — serial, notBefore, notAfter, subject — and `InventoryEntry` carries exactly
   those fields, so the projection columns added for the certificate index,
   including the mutable revocation state, are not integrity-covered and cannot
   be by construction. This is deliberate (see
   [The certificate index](../inventory-store.md#the-certificate-index-certindex)): revocation truth
   rests on the signed CRL, not on this control.

5. **The append and prune ordering gap on blob backends.** The line is durably
   appended before the integrity value is updated, so a crash between the two
   leaves them inconsistent.
   - `PruneInventory` has the identical shape: it rewrites the whole inventory
     and only then recomputes the value, and on the default backend it is
     reachable through the opt-in expired-certificate cleanup.
   - Both report the failure rather than hiding it, and the code explains why it
     does not try to make either pair atomic, but the window is real.
   - The structured backends have neither gap: rows and head move together.

## What a mismatch does and does not prove

This differs by scheme. The mismatch warning carries a `scheme` attribute
naming which one it computed under; the `ErrInventoryTampered` text that
surfaces a refused startup does not, so the label is in the log rather than in
the error an operator first meets.

- **Whole-blob HMAC** (the filesystem backend) — a mismatch means only that the
  stored value does not match the blob. **A mismatch is not by itself evidence
  of tampering.** The possible causes are:
  - tampering;
  - a torn append, which needs no second writer: the line is durably appended
    before the integrity value is updated, so a crash between the two produces
    exactly this (out-of-scope item 5);
  - an interrupted prune, which has the same shape;
  - an interleaved append from a second writer, but only in the configurations
    named in out-of-scope item 2, where the instance lock did not hold.

  On a single-node deployment whose instance lock was in force, the benign
  explanations narrow to the torn append and the interrupted prune, and the
  signal is correspondingly stronger than the general case.
- **Hash chain** (`InventoryStore` backends) — the head advances atomically with
  the row in the same commit, so neither the torn-append nor the
  interleaved-append cause applies, and a mismatch is a stronger signal.

## Why the mechanism meets the in-scope set

- A keyed MAC over the covered input catches any change to it, truncation at any
  offset included, which is what in-scope item 1 requires.
- **Keying the hash is what buys in-scope item 2.** An unkeyed checksum stored
  beside the data could be recomputed by anyone able to write it, so it would detect
  corruption but no tampering at all. The key is what makes the control
  adversarial in the cases where the attacker cannot reach it.
- The **hash chain** exists so appends stay O(1) on structured backends while
  preserving the same detection properties, and — as a side effect that matters
  more than the performance — it removes out-of-scope item 2 by advancing the
  head in the same commit as the row.
- Storing **one head** rather than per-entry values is a deliberate trade: it is
  cheap and makes a forked chain impossible, at the cost of localising damage.

The honest summary is that the control is well matched to accidental corruption,
and to tampering that reaches the inventory but neither `hmac_key` nor
`inventory_hmac`. It provides little against an adversary who can write the
store.

Two properties compound on one backend. The only whole-blob backend is the
default one, and it is the only family where an append can re-bless
already-tampered contents. **The control is weakest on the backend a deployment
gets if it chooses nothing.** The inventory-verify job runs on every
backend, so detection latency does not differ by backend, but the timer
bounds only how late an edit is noticed, not whether an append re-blesses it
first.

That is a claim about the control, not about where the threat is worst — this
page does not argue the latter, and for at least one threat it points the
other way, since a networked store is reachable from more places than a local
cadir of `0600` files under `0750` directories. Whether this distribution of strength is the intended goal is
the first of the open questions below.

## Open questions

These need a decision or the original author's input; they are recorded here
rather than resolved, and this document does not change the mechanism.

1. **The reasoning behind `[012]` and `PUPPET-CA-20260318-055744`.** Not
   recorded in this repository; asked in
   [#136](https://github.com/voxpupuli/vx-cadno/issues/136). The remediation
   arrived with commit `18ff78be08ec`, which is where the author is recorded.
2. **Compliance mapping.** The codebase cites NIST 800-53 controls at many
   sites, but the one citation in `internal/storage` (SC-3, on
   `FilesystemBackend.CAKeyFile`) is not about the inventory HMAC, so the HMAC
   has no recorded control mapping. If `[012]` was written against a specific integrity
   control, naming it would settle whether the current shape satisfies it.
3. **Is the co-located key an accepted limitation or a gap to close?** Moving
   `hmac_key` outside the storage boundary — environment, a separate secret
   store, or Transit or HSM custody — closes only the key-recovery half of
   out-of-scope item 1. The cheaper bypass needs no key at all, so relocating
   the key leaves it untouched; bringing item 1 fully into scope also requires
   the absent-value path to fail closed, which is question 5. Both are larger
   changes and worth making only if the adversarial case is agreed to be in
   scope.
4. **The ordering gap** (out-of-scope item 5) is fixable on its own, independently
   of the above.
5. **The absent-integrity-blob path** cannot distinguish "never had one" from
   "had one and it is now missing", which on an established CA means a partial
   restore, a deletion, or the absent-value bypass in out-of-scope item 1.
   - The two verifiers report it differently: `verifyInventoryHMACLocked`
     re-baselines, logging at `Warn` unless the store looks brand new
     (out-of-scope item 1 has the test), while `compareInventoryMAC` logs at
     `Warn` and writes nothing.
   - So wherever the inventory-verify job reaches the store first, which is
     every backend once an interval has passed, a deleted integrity blob
     produces a repeating warning worth alerting on.
   - Before that first pass the two single-node backends diverge in opposite
     directions. On filesystem, if an issuance reaches the store before any
     verifying read, the append silently rewrites the value and there is no
     record at all, not even the re-baseline line.
   - On SQLite the same issuance chains onto the absent predecessor and leaves
     the permanent mismatch described in out-of-scope item 1. That one fails the
     next start and logs the `inventory HMAC mismatch; integrity check failed`
     warning with `scheme=hash-chain` before it does, so a deletion surfaces
     there as a suspected-tampering signal rather than as the absent-value
     notice that produced it.
6. **Some of this is pinned by a spec and some is not.**

   Asserted:
   - both arms of the absent-value behaviour — the re-baseline by
     `storage_test.go`'s "initializes HMAC baseline when no HMAC file exists
     yet", and its `Info` or `Warn` on each branch, on both schemes, by
     `inventory_baseline_test.go` (and across a real `CA.Init`, the ordering
     that classification rests on, by `internal/ca`'s
     `inventorybaseline_test.go`);
   - the non-writing compare, by `sql_inventory_test.go`'s "accepts a missing
     stored value without writing one";
   - the backend gate on the resync tick;
   - the periodic path's not failing closed;
   - both halves of the ordering gap reporting their failure rather than hiding
     it. Only the prune half additionally pins the aftermath — that the rewrite
     is durable, the head lags it, and the next read reports
     `ErrInventoryTampered`;
   - detection of a modified, inserted or deleted row on all three
     `InventoryStore` implementations (SQL, etcd, redis — PostgreSQL and MySQL
     carry no tamper spec of their own and inherit the SQLite one through the
     shared SQL path);
   - both halves of the CRL-counter claim above: by-serial, and by-subject by
     `ca_test.go`'s "counts an inventory that fails verification, unlike one
     that simply lacks the subject";
   - the migration's source check, by `migrate_source_test.go`, one spec per
     refusal and per state it lets through.

   Not asserted:
   - **The asymmetry between blob and chain on either side**, which is
     load-bearing for this page's argument. The tamper suites verify
     immediately after tampering and never append in between, which is the step
     the asymmetry is about — so nothing pins that a blob append re-blesses, and
     nothing pins that a chain append does not. A refactor making `AppendEntry`
     recompute over all rows would launder tampering exactly as the blob path
     does and every existing spec would still pass.
   - The append half's aftermath: its spec asserts only that an error is
     returned, so rolling the line back on failure, or writing the value first,
     would leave it green and this item's first sentence false.
   - The level of the non-writing compare's message, and the `scheme` attribute
     on the mismatch warning.

   A change to any of these would leave this page quietly wrong rather than
   failing a build.
