# Decomposing the inventory: the `InventoryStore` capability

For contributors working on inventory storage and its integrity check. Back to
the [development documentation](README.md).

## Background

Historically the certificate inventory is a single append-only text blob, the
Puppet-style `inventory.txt`, with one line per issued certificate:

```
SERIAL NOT_BEFORE NOT_AFTER /SUBJECT
```

On the filesystem backend that file is OpenVox Server's own, so lines are
written in its format (`0x0002 ... /CN=agent`) and read in either that or the
canonical one (`2 ... /agent`). The structured backends store the canonical
form, and their hash chain is folded over it; `vx-cadno-ctl migrate` converts
between the two.

It is addressed by the logical key `inventory` and manipulated through
`StorageService` methods: appends (`AppendInventory`, `AppendInventoryRecord`),
reads (`ReadInventory`, `InventoryEntries`), lookups (`SerialExists`,
`SubjectForSerial`, `LatestSerialForSubject`), `PruneInventory`,
`TouchInventory` and `HasInventory`. Integrity is provided by an HMAC-SHA256 over
the **entire blob**, stored under `inventory_hmac` and keyed by `hmac_key`
(see [storage-backends.md](../storage-backends.md)).

Despite being a blob, the inventory is used in only a few ways:

1. **Append one entry** when a certificate is signed.
2. **Find the latest serial for a subject** during revocation — a full scan.
3. **Build a serial → subject index** at startup for OCSP — a full scan, then
   held in memory and updated incrementally on each signing.
4. **Find the subject holding a given serial** during a by-serial revocation
   (`StorageService.SubjectForSerial`) — a full scan on **every** backend,
   including `InventoryStore` ones.
   - The unique index on `serial` cannot serve it: that index is an exact match
     over the stored text, while this lookup matches on the normalised value.
   - A row's text is not guaranteed canonical, because the serial is stored
     exactly as the writer passed it. An indexed exact match would miss a
     certificate whose row holds another rendering.
   - A canonical-first fast path with fallback to the scan would be sound and is
     noted as future work in `SubjectForSerial`'s own comment.
5. **Prune and rewrite** during expired-certificate cleanup (`PruneInventory`).
6. **Check that a serial is unused** on certificate import (`SerialExists`).
7. **Verify or report** on its integrity: the inventory-verify job, `migrate`
   and `rebuild-inventory-hmac`.

The by-subject lookup of use 2 also serves renewal and the API's
issued-subject check.

The inventory is never served over the API; the `inventory.txt` text format is
an internal and on-disk-compatibility concern only.

### Costs of the blob model

- Every append re-hashes the whole inventory (O(n) per append) and every
  verifying read re-verifies it — not every read, as the [threat
  model](inventory-store/integrity.md#what-the-control-is) sets out. Fine while
  inventories are small; wasteful as they grow.
- Lookups (revocation) scan the whole blob. Implementing `InventoryStore` for a
  backend fixes uses 1–3 but not use 4: the by-serial lookup stays a scan there
  too, for the normalisation reason above.
- A SQL backend stores the entire history as one ever-growing row.

## Goal

Let backends that can do better store the inventory as **structured records**
(e.g. a SQL table, one etcd key per entry, one Redis hash field per entry)
while preserving exact behaviour for backends that keep the blob (filesystem).
This is opt-in per backend.

## Design

### Optional capability interface

Following the existing `Locker` pattern — an optional interface probed by
`StorageService` via a type assertion, with a clean fallback — we add:

```go
// InventoryEntry is one issued-certificate record. NotBefore/NotAfter are
// stored verbatim as the formatted strings the signing path produces, so that
// rendering rows back to inventory.txt is byte-identical to the legacy blob.
type InventoryEntry struct {
    Serial    string
    NotBefore string
    NotAfter  string
    Subject   string
}

// InventoryStore is an optional Backend capability for structured inventory
// storage. Backends that implement it let StorageService skip the
// render → scan → reparse round-trip. Backends that do not implement it keep
// using the KeyInventory blob via AppendLine/Get.
type InventoryStore interface {
    // AppendEntry inserts rec and advances the integrity head atomically.
    // newHead computes the chained head MAC from the previous head (nil when
    // the inventory is empty); the backend MUST invoke it inside the same
    // transaction/lock that serialises appends so the chain cannot fork under
    // concurrent appenders. rec is a CertRecord (see "The certificate index"
    // below); only its canonical InventoryEntry fields feed the chain.
    AppendEntry(ctx context.Context, rec CertRecord, newHead func(prev []byte) []byte) error

    // Entries returns every entry in issuance order, for the unverified
    // lookups (SerialExists, SubjectForSerial) and for computing a head to
    // write. A verifying read, the OCSP index build included, uses
    // EntriesWithHead.
    Entries(ctx context.Context) ([]InventoryEntry, error)

    // EntriesWithHead returns the entries and the stored integrity head from
    // one snapshot (one transaction, Txn or MULTI/EXEC), so that a peer's
    // append or prune cannot land between the two reads and look like
    // tampering. headPresent is false when no head is stored.
    EntriesWithHead(ctx context.Context) (entries []InventoryEntry, head []byte, headPresent bool, err error)

    // LatestSerialForSubject returns the most recently issued serial for
    // subject, wrapping fs.ErrNotExist when the subject has no entry.
    LatestSerialForSubject(ctx context.Context, subject string) (string, error)

    // PruneEntries removes every entry for which keep returns false and
    // rewrites the integrity head over the survivors; advanceHead advances
    // the chain by one entry (nil disables integrity). Entries and head must
    // never be observable out of sync, but a prune may commit in several
    // transactions, be bounded per call, and partially complete — whatever
    // happens, the returned slice contains every entry actually removed,
    // even alongside an error. See backend.go for the full contract.
    PruneEntries(ctx context.Context, keep func(InventoryEntry) bool, advanceHead func(prev []byte, e InventoryEntry) []byte) ([]InventoryEntry, error)
}
```

`StorageService` probes `backend.(InventoryStore)`:

- **`AppendInventory`** → structured: build the `newHead` closure and call
  `AppendEntry`; blob: today's `AppendLine` + whole-blob HMAC recompute.
- **`LatestSerialForSubject`** (new) → structured: backend query; blob: scan the
  bytes from `ReadInventory` (the logic moved out of `ca.findSerialForSubject`).
- **`computeInventoryHMAC`** → structured: fold the chain over `Entries`; blob:
  HMAC over the blob bytes (unchanged).
- **`InventoryEntries`, `VerifyInventoryHMAC` and `InventoryIntegrityReport`**
  → structured: fold the chain over `EntriesWithHead` and compare with the head
  it returned, never a head fetched separately; blob: the blob and the stored
  value, read apart, which only the single-instance filesystem backend does.
- **`ReadInventory` / `TouchInventory` / `HasInventory`** keep using the blob
  path; for structured backends they are served by the render/parse shim
  (below), which keeps migration working unchanged.

### Integrity: a hash chain

Re-hashing the whole inventory on every append defeats the point of moving to a
table, so structured backends use a **hash chain** instead of a blob HMAC:

```
mac_i = HMAC-SHA256(key, mac_{i-1} ‖ canonical(entry_i))      mac_{-1} = ∅
head  = mac_n
```

- `canonical(entry)` is the canonical `SERIAL NB NA /SUBJECT` line, with no
  trailing newline. `canonicalInventoryLine` renders it from a stored entry, and
  `FormatInventoryLine`, which the issuance paths use, builds its line through
  that same function, so the chain is trivially
  reproducible and independent of any backend's row encoding. The filesystem
  backend no longer writes that form to disk: its `inventory.txt` is OpenVox
  Server's and takes OpenVox Server's format.
- The **head** (`mac_n`) is stored under the existing `inventory_hmac` blob row
  — no new logical key, and `VerifyInventoryHMAC`/`UpdateInventoryHMAC` keep
  their shape. The key still lives in `StorageService` (`s.hmacKey`); the
  `newHead` closure captures it, so no key handling leaks into backends.
- **Append is O(1)**: read the current head, hash one entry onto it, store the
  new head. The chain cannot fork across replicas: SQL does all three in one
  database transaction, while etcd and Redis hash in Go between a read and a
  guarded commit that aborts if another writer got in first, then retry.
- **Verification** is an O(n) fold over all rows (same cost profile as the
  existing OCSP index build), compared against the stored head; a mismatch
  returns `ErrInventoryTampered`, exactly as today. It runs at startup and at
  the other points the [threat model](inventory-store/integrity.md#what-the-control-is) lists.

This detects modification, insertion, deletion, and truncation of the entry set
— the same tamper-evidence guarantee the blob HMAC provides, with the same
threat model, where the key is held locally.

### Migration

`Migrate` copies blobs via `Backend.Get`/`Put` keyed by logical key, opaquely
except for two. It replaces the CA key with the output of the
`MigrateOptions.CAKey` hook, which `vx-cadno-ctl migrate` supplies to re-encode
the key for the destination. And when exactly one end is structured it converts
the `inventory` blob, from the filesystem's OpenVox Server form to the canonical form
(`canonicaliseBlobInventory`) or back (`openVoxBlobInventory`). Between two
structured backends, or two filesystem ones, it stays opaque. A structured
backend serves the `inventory` logical key through a **render/parse shim**:

- `Get(KeyInventory)` renders the rows back as canonical `inventory.txt` lines,
  byte-identical to what a structured backend was given; a filesystem round
  trip comes back in OpenVox Server's format.
- `Put(KeyInventory, data)` parses the text and replaces the table contents
  (also covers the empty `Put` from `TouchInventory`).
- `Exists(KeyInventory)` reports whether the inventory has been seeded.

A chain head is **not** byte-portable across a backend-type change (a filesystem
blob HMAC ≠ a chain head over the same entries). So after the copy,
`MigrateService` — which holds both `StorageService`s and the destination key —
recomputes the destination's integrity head from its entries
(`RebuildInventoryHMAC`). This resolves the otherwise-spurious
`ErrInventoryTampered` that copying a foreign `inventory_hmac` would cause.

Because that rebuild vouches for whatever was copied, `MigrateService` first
verifies the source, under the source's lock and before it locks or writes the
destination (`verifyMigrationSource`). It reads through
`InventoryIntegrityReport`, so the check works on every backend and scheme and
writes nothing to the source. Any state other than "verifies" is refused with
`ErrSourceUnverified` unless `MigrateOptions.AllowUnverifiedSource` is set, with
one exception: a source with no HMAC key and no stored value never initialised
integrity, so there is nothing to verify, and it is copied without the
override. Both of those outcomes are reported in `MigrateReport.UnverifiedSource`,
which `vx-cadno-ctl migrate` prints as a warning.

`RebuildInventoryHMAC` is called from a migration and also from the offline
[`vx-cadno rebuild-inventory-hmac`](../operator-cli.md#rebuild-inventory-hmac-re-asserting-inventory-integrity),
as the supported repair for a CA whose stored integrity value has
stopped verifying. Note what that command
re-asserts rather than verifies, and why it cannot say *which* entry diverged —
one head is persisted, not one per entry.

`InventoryIntegrityReport` is the read side of that command, and the reason it
exists is that the verifying reads are fail-closed: `ReadInventory` and
`InventoryEntries` return `ErrInventoryTampered` on a mismatch, which is correct
for serving and useless for diagnosis. It reports the scheme, the entry count,
the stored and computed heads, the HMAC key's state and any blob content the
entry count does not describe — without verifying, and without writing. It reads
the key through `loadHMACKey` rather than `EnsureHMACKey` deliberately: the
latter regenerates a wrong-length key, which is itself one of the ways an
inventory stops verifying, and a report must not itself regenerate the key that
it exists to describe.

The report also asks a backend that implements `UndecomposedInventoryRefuser`
(etcd and Redis) to check its presence marker, and fails if it refuses. A store
whose inventory is still a pre-alpha blob (see
[the etcd decomposition](inventory-store/key-value-stores.md#the-etcd-decomposition)) has no rows, or only the
partial set an interrupted v1.0.0-alpha1 conversion left, so the commands that
report without starting the server fail as the server does rather than act on
an inventory that is not the whole one. The check reads the marker alone.

### The certificate index (`CertIndex`)

The inventory table doubles as a **certificate index**: alongside the four
canonical columns, each row carries a denormalised display projection
(`fingerprint_sha256`, `dns_alt_names`, `ip_alt_names`, `auth_extensions`, `fingerprints`, filled at signing or
import — see `issueLeafLocked` and `ImportCertificate`)
and the one mutable fact, revocation (`state`, `revoked_at`). In Go a row is a
`CertRecord`: an `InventoryEntry`, a `CertProjection`, `State` (`signed` or
`revoked`) and `RevokedAt`. Backends owning
the rows may advertise a second optional capability:

```go
type CertIndex interface {
    // One record per subject with a stored certificate (latest issuance),
    // optionally filtered by state ("signed"/"revoked").
    Statuses(ctx context.Context, stateFilter string) ([]CertRecord, error)
    SetRevoked(ctx context.Context, serial string, at time.Time) error
    ClearRevoked(ctx context.Context, serial string) error
    SetProjection(ctx context.Context, serial string, proj CertProjection) error
}
```

As with `InventoryStore`, the `StorageService` wrapper and the capability use
different names — the wrapper's are qualified because they sit beside the blob
methods, the interface's are not because the receiver already says `CertIndex`:

- `CertStatuses` → structured: `Statuses`; blob: falls back to the list-and-parse
  scan
- `MarkCertRevoked` → structured: `SetRevoked`; blob: no-op, since revocation
  there is read from the CRL at display time
- `ClearCertRevoked` → structured: `ClearRevoked`; blob: no-op
- `SetCertProjection` → structured: `SetProjection`; blob: no-op
- `AppendInventoryRecord` → structured: `AppendEntry` with the projection; blob:
  `AppendInventory`, projection ignored

`GET /certificate_statuses` probes it (via `StorageService.CertStatuses`,
mirroring `asInventoryStore`) and collapses from an O(N) scan (*list-certs*,
then *read-PEM*, then *parse*, then *CRL-check*) to indexed queries; blob backends keep the
scan path verbatim. Pending CSRs are not issued certificates and stay on the
`csr/` list-and-parse path.

Design rules that keep the index honest:

- **The PEM and the signed CRL stay authoritative.** The projection columns
  are immutable copies of fields fixed at signing (so they cannot drift); the
  revocation columns are written by the revoke path right after the CRL is
  re-signed. Every column is rebuildable from the artefacts.
- **The hash chain covers only the canonical columns.** Chaining the
  projection would add nothing: each projected field is independently
  verifiable against a signed artefact.
- **Blob-imported rows carry no projection** (`fingerprint_sha256` NULL). The
  CA runs an index repair pass at startup (`rebuildCertIndex`) that backfills
  projections from the stored PEMs and reconciles `state` against the CRL —
  this is what makes a `vx-cadno-ctl migrate` from a blob backend converge. Until
  repair runs, the statuses handler falls back to the PEM per projection-less
  record.
- **A projection that predates a field counts as missing.**
  - The projection gained IP SANs after rows had been written without them, so
    every backend writes them even when there are none: `[]` in the SQL
    `ip_alt_names` column, and an `ip_alt_names` key in the etcd and Redis
    records.
  - A populated projection without them cannot say whether the certificate has
    IP SANs, so it decodes as no projection at all: the reader falls back to the
    PEM and the startup backfill above fills it in.
  - On etcd and Redis, a revocation that rewrites such a record drops the stale
    projection with it, which leaves the record in that same state.
- **A projection without `fingerprints` is still a projection.** The field
  holds fingerprints in other digests than SHA-256, and only the ones the CA
  was configured to report when it wrote the row, so its absence means "none
  of those", not "written before the field". The startup repair pass adds
  every configured digest a row lacks. Until it does, a reader that needs a
  digest the row lacks takes it from the PEM.
- **Statuses is gated on blob existence.** Historical rows survive cleaning
  (that is the inventory's job), so the index reports only subjects whose
  `cert/<subject>` blob still exists, and only their latest issuance —
  matching what the scan path would have listed.

### The etcd decomposition

How etcd stores the inventory and commits an append. See
[The etcd decomposition](inventory-store/key-value-stores.md#the-etcd-decomposition).

### The Redis decomposition

How Redis does the same with a Lua script. See
[The Redis decomposition](inventory-store/key-value-stores.md#the-redis-decomposition).

## Scope

- **SQL backend** (sqlite/postgres/mysql) implements `InventoryStore` with a
  dedicated `puppet_ca_inventory` table indexed on `subject` (and a unique index
  on `serial`, since serials never repeat), plus the render/parse shim. This is
  where decomposition pays off.
- **etcd** implements `InventoryStore` and `CertIndex` with per-entry keys —
  see
  [The etcd decomposition](inventory-store/key-value-stores.md#the-etcd-decomposition).
- **redis or valkey** implements `InventoryStore` and `CertIndex` with per-entry
  hash fields — see
  [The Redis decomposition](inventory-store/key-value-stores.md#the-redis-decomposition).
- **The filesystem backend keeps the blob.** It does not implement the
  interface; the type assertion fails and it keeps the blob path. It is
  single-node, so the cost the decomposition removes (and the cross-replica
  guarantee it adds) does not arise there in the same way.
- **Wrapper backends unwrap to their base.** The probe is `asInventoryStore`,
  not a bare `s.backend.(InventoryStore)`: it sees through wrappers such as
  `OverlayBackend` (the `ca_cert_file`/`ca_key_file` local-override wrapper) via
  their `Unwrap()` method, so a SQL backend underneath keeps its hash-chain
  scheme rather than being downgraded to the whole-blob HMAC. Overriding only
  the certificate and key blobs never touches the inventory, so consulting the base is
  always correct.
- **OCSP is untouched**: the in-memory serial index is still built at startup
  and updated on signing.

## Implementation phases

All seven phases have landed. See
[Phases of the inventory decomposition](design-notes.md#phases-of-the-inventory-decomposition).

<a id="what-the-control-is"></a>
<a id="in-scope"></a>
<a id="out-of-scope"></a>
<a id="what-a-mismatch-does-and-does-not-prove"></a>
<a id="why-the-mechanism-meets-the-in-scope-set"></a>
<a id="open-questions"></a>

## Inventory integrity: threat model and rationale

What the integrity value protects against, what it does not, and why it is built this way. See
[Inventory integrity: threat model and rationale](inventory-store/integrity.md).
