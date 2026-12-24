# The etcd and Redis decompositions

For contributors working on the etcd or Redis backend. Back to [Decomposing the inventory: the `InventoryStore` capability](../inventory-store.md).

## The etcd decomposition

The etcd backend implements both capabilities too (issue #138), with a key
layout that plays to etcd's strengths — a sorted keyspace and multi-key
compare-then-op transactions:

```text
<prefix>/inventory/entries/<seq>       one JSON CertRecord per issuance;
                                       <seq> is zero-padded so a range scan
                                       returns issuance order
<prefix>/inventory/seq                 last allocated sequence number; doubles
                                       as the mutation fence (below)
<prefix>/inventory/by-serial/<serial>  serial → seq; existence is the atomic
                                       duplicate-serial guard
<prefix>/inventory/by-subject/<subj>   subject → latest serial (O(1) lookup)
<prefix>/inventory/data                presence marker for the KeyInventory
                                       logical key (empty payload)
<prefix>/inventory/hmac                chain head, unchanged logical key
```

Rules that keep the decomposed structure coherent:

- **One fence, guarded everywhere.** etcd transactions cannot read-compute-
  write, so `chainInventoryMAC` runs in Go between a read and a guarded
  commit. Every mutating transaction — append, prune batch, import batch —
  both *guards on* and *re-puts* `inventory/seq`, so any interleaved writer
  (same or another replica) invalidates the guard and forces a re-read. This
  is the same optimistic ModRevision-retry shape the blob append already used.
- **Appends are O(1)** — six puts guarded on the fence plus
  `CreateRevision(by-serial/<serial>) == 0`, which makes duplicate-serial
  rejection atomic cluster-wide (previously a SQL-only guarantee).
- **Bulk rewrites are batched; prune commits are individually consistent.**
  Prunes and imports larger than one transaction (bounded well under etcd's
  default `--max-txn-ops` of 128) are split into batches.
  - Each *prune* batch writes a head covering exactly the entries that remain
    after it, so a concurrent verifier never sees entries and head out of sync
    and a crash mid-prune leaves a valid, partially-pruned inventory rather than
    a spurious tamper alarm.
  - *Import* batches carry no head at all — the head is left for
    `RebuildInventoryHMAC`, which a migration runs afterwards.
  - Because a batched prune can partially complete, `PruneEntries` returns every
    entry actually removed — accumulated across batches and retries, even
    alongside an error — so `CleanupExpiredCerts` can always finish the CRL and
    blob cleanup for what was deleted (see the contract in `backend.go`).
  - Prune batches run newest-first, which keeps the intermediate heads cheap
    (each is a cached prefix fold over the untouched older entries resumed
    across the survivor tail).
  - One call removes at most a bounded number of batches so a huge backlog
    cannot blow the caller's lock budget — deferred matches stay present and
    consistent for later runs.
- **A pre-alpha inventory blob is refused.** Builds of main from before
  v1.0.0-alpha1 kept the inventory as one blob at `inventory/data`;
  v1.0.0-alpha1 converted it to entry keys on first start and left the marker
  empty, and nothing since writes a payload there. A non-empty payload fails
  `EnsureReady`, every read of the `KeyInventory` key and the integrity report,
  with an error that sends the operator to v1.0.0-alpha1 to convert it, rather
  than read as an empty or partial inventory.
- **Ambiguous serials are still read.** That conversion imported a blob's
  duplicate serials verbatim — possible, since blob backends never guaranteed
  cluster-wide uniqueness — and gave their by-serial keys an ambiguity sentinel.
  Nothing writes the sentinel any more, but a store converted then keeps it.
  - It keeps the serial reserved against reissue but makes certificate-index
    writes for it explicit no-ops, since a one-to-one index cannot say which
    bearer such a write is meant for.
  - `Statuses` reports those records with `CertStateUnknown` — driven by the
    sentinel itself, not a live duplicate count — the statuses handler derives
    their real state from the signed CRL, and the startup repair pass skips them
    (they can never converge).
  - The sentinel outlives partial prunes: a prune releases a by-serial key only
    when the last record bearing that serial is removed, so a lone surviving
    bearer stays reserved and unknown until the serial is fully released.
- **Certificate-index writes stay off the chain.** `SetRevoked` /
  `ClearRevoked` / `SetProjection` rewrite a single entry key guarded on its
  own ModRevision (the mutable fields are not chain input), so index repair
  cannot fork the integrity head.

## The Redis decomposition

The Redis or Valkey backend implements both capabilities too (issue #139), with a
layout that mirrors etcd's but plays to a different strength — Lua scripts that
execute atomically:

```text
<prefix>:inventory:entries     HASH seq → JSON CertRecord, one field per
                               issuance
<prefix>:inventory:seq         last allocated sequence number, allocated by
                               INCR and doubling as the mutation fence
<prefix>:inventory:by-serial   HASH serial → seq; the field the append script
                               refuses to overwrite is the duplicate-serial
                               guard
<prefix>:inventory:by-subject  HASH subject → latest serial (O(1) lookup)
<prefix>:inventory:data        presence marker for the KeyInventory logical
                               key (empty payload)
<prefix>:inventory:hmac        chain head, unchanged logical key
```

Rules that keep the decomposed structure coherent:

- **Each script is atomic.** Nothing else runs on the server while one does.
  - An append, a prune, a delete, a record update, a direct line append or a
    single import batch is one script, so it happens whole or not at all. Unlike
    etcd — which can only compare-then-op, and so needs individually-consistent
    batches — a prune is never partial, and entries and head are never out of
    sync after an append or a prune.
  - A whole-inventory replace or import (`putInventory`) is **not** atomic as a
    whole: it runs a wipe script, one script per 512 records, then a finish
    script, so it can stop partway and leave a partial inventory. It does not
    touch the head, which `RebuildInventoryHMAC` recomputes after a migration.
- **The one thing the server cannot do is the chain.** `chainInventoryMAC` is
  HMAC-SHA256 and the Lua sandbox has no HMAC primitive (only
  `redis.sha1hex`), so the new head is computed in Go from the head that was
  read and both are handed to the script, which aborts if the stored head has
  moved.
  - The HMAC key is itself a backend blob (`<prefix>:private:hmac_key`), so it
    shares the instance with the entries it covers: the chain detects accidental
    corruption, a lost or reordered write and a racing writer, not an attacker
    who owns the Redis instance.
  - A script that finds its guard has moved reports a conflict, and Go re-reads
    and retries: an append when the head has moved; a prune when the head or the
    sequence fence has; a whole-inventory replace when the fence has; a
    certificate-index write when the stored entry has changed since it was read.
    The last two do so whether or not integrity is enabled.
  - With integrity disabled there is no head and no head check, so the sequence
    counter — which an append advances and a prune only reads — is the fence
    that catches an interleaved append instead. Both are checked: without the
    fence, a prune could repoint a subject's index at a serial its own stale
    snapshot chose, silently undoing a newer issuance.
- **Appends are O(1)** — a handful of hash writes, where the blob path read and
  rewrote the entire inventory per certificate issued.
  - The by-serial field the script refuses to overwrite makes duplicate-serial
    rejection atomic cluster-wide.
  - Writing the entry and the head in the same script means two replicas cannot
    interleave and leave a stored head that does not match the entries, which
    would fail the next verifying read with `ErrInventoryTampered`
    ([#204](https://github.com/voxpupuli/vx-cadno/issues/204)).
- **Bulk rewrites are bounded, not batched-for-consistency.** A prune commits
  its whole removal in one script, so `PruneEntries` here only ever reports a
  completed removal — the strongest form of a contract etcd satisfies more
  weakly. What is bounded is *size*: a script blocks the single-threaded server
  for its duration, so one prune call removes at most 5000 entries (oldest
  first) and an import is split into scripts of 512 records. Deferred prune
  matches stay present and consistent for later calls, and the server logs what
  it deferred.
- **A pre-alpha inventory blob is refused, and ambiguous serials are still
  read**, on exactly the same terms as etcd, with `inventory:data` as the
  marker.
- **Certificate-index writes stay off the chain.** `SetRevoked` /
  `ClearRevoked` / `SetProjection` rewrite a single entry field, guarded on the
  stored value still being the one that was decoded (the mutable fields are not
  chain input), so index repair cannot fork the integrity head.
