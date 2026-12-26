# Refreshing ancestor CRLs

For operators whose migrated CA certificate has a parent CA. Back to [Migrating from OpenVox Server (or Puppet Server) to vx-cadno](../migrating-from-puppet-server.md).

You can refresh an ancestor's CRL by stopping vx-cadno and importing the CA again
with a new CRL bundle. [`crl_chain`](../configuration.md#publishing-an-upstream-crl-chain)
does it without a stop, so prefer that. Re-importing has these limits.

> **The bundle replaces the stored ancestor set wholesale.** Only *the CA
> certificate's own* CRL is recovered from storage; ancestors are taken solely
> from what you supply. So a refresh bundle must contain **every** ancestor
> CRL, not just the one that changed. Supplying a new root CRL alone drops
> the intermediate's.
>
> **Ancestor CRLs age in place.** vx-cadno cannot re-sign another CA's list,
> so whatever was imported stays until something replaces it, and it must be
> replaced before its own `nextUpdate` lapses.
> `vx_cadno_crl_chain_next_update_timestamp_seconds{issuer}` reports each
> ancestor's deadline. The shipped mixin alerts on it once a tenth of each
> CRL's life is left. Raise its `upstreamCRLExpiryWarningSeconds` floor if a
> re-import needs more notice than that. See
> [the metrics reference](../metrics.md#upstream-crl-chain).
>
> Configuring the
> [`crl_chain`](../configuration.md#publishing-an-upstream-crl-chain) block
> (`crl_chain.urls` or `crl_chain.file`) is what keeps them current without an
> operator acting before each lapse.
>
> `vx-cadno-ctl import` also checks the chain at the moment of import, so read
> its output. It warns when a supplied ancestor is already past its
> `nextUpdate`, when the chain carries more than one CRL for the same
> ancestor, and when a CA above the CA certificate in `--cert-bundle` has no CRL
> in the chain. The first of those looks like this:
>
> ```text
> level=WARN msg="Ancestor CRL has already expired; agents doing full-chain revocation checking will reject the published chain" issuer="CN=Root CA" next_update=2026-01-01T00:00:00Z
> ```
>
> That is the line with `--verbose`, less its leading `time=` attribute. Without
> it, the same message and attributes follow a date, a time and `WARN`, with no
> `level=` or `msg=` keys.
>
> Like everything `vx-cadno-ctl` logs, the line carries no `role`: that
> attribute names vx-cadno's own processes (see
> [log output](../configuration.md#log-output)).
>
> Running `import` with no `--crl-chain` leaves the stored CRL chain as it is
> and still performs all three checks on it. It is not read-only: it rewrites the CA
> key and certificate from `--private-key` and `--cert-bundle`, so give it the
> stored ones, and it runs only while vx-cadno is stopped.
>
> **`import` writes to a local filesystem directory only.** It takes `--cadir` and
> constructs filesystem storage directly. Unlike `migrate` it has no
> `--source-config`/`--dest-config`. If vx-cadno runs on sqlite, postgres,
> mysql, etcd or redis, re-importing writes to a directory vx-cadno never
> reads, prints `CA certificate and key imported into <dir>`, and changes
> nothing. The live chain expires anyway. (SQLite is in that list: it keeps the
> CRL in its database file, so a cadir-based import misses it exactly as a
> networked backend does. See [storage backends](../storage-backends.md).)

On those backends the refresh is a round trip with vx-cadno stopped, and the
return leg needs `--force` because the destination still holds a CA
certificate. **Back up the destination first.** `migrate` is not
transactional, and to refresh one CRL it rewrites all of this:

- the CA certificate, key and public key;
- the CRL and the serial;
- the inventory, its HMAC value and the HMAC key;
- the superseded-certificate list;
- every pending CSR and every signed certificate.

Before you start, stop vx-cadno and prepare the two configuration files.

`scratch.yaml` must describe a **filesystem** backend whose `cadir` is the same
directory `import` (step 2) is given as `--cadir`. `migrate` resolves its destination
from that file; `import` resolves its own from the flag.

If the two disagree, every command can still exit 0 and print success while
`import` writes somewhere the final `migrate` (step 4) never reads. That
is the silent no-op described above.

Use a **fresh, empty** scratch directory every time (`mktemp -d`), because
`migrate` copies and never deletes. Anything left from a previous run is pushed
back into the live backend on the return leg. That includes signed certificates
that have since been cleaned, which reappear with no inventory row and are then
invisible to the expiry cleanup. Remove the directory afterwards; it holds a
copy of the CA key.

Under `encrypt_ca_key` the key stays encrypted all the way round, and every leg
needs the passphrase. Give `scratch.yaml` and `backup.yaml` the same
`ca_key_passphrase_file` as `live.yaml`, and pass it to `import` as
`--ca-key-passphrase-file` (or set `VX_CADNO_KEY_PASSPHRASE` for all four
commands). `migrate` refuses an end that has none rather than write the key
decrypted.

Run the steps in one shell, in this order.

Where each step reads and writes:

```mermaid
%%{init: {'theme': 'base', 'themeVariables': {
  'primaryColor': '#2f6dab',
  'primaryTextColor': '#1e1e1e',
  'primaryBorderColor': '#7c8ba1',
  'lineColor': '#7c8ba1',
  'edgeLabelBackground': '#eef2f8',
  'tertiaryColor': 'transparent',
  'tertiaryTextColor': '#7c8ba1',
  'tertiaryBorderColor': '#7c8ba1',
  'clusterBkg': 'transparent',
  'clusterBorder': '#7c8ba1',
  'titleColor': '#7c8ba1',
  'noteBkgColor': '#eef2f8',
  'noteTextColor': '#1e1e1e',
  'fontFamily': 'system-ui, sans-serif'
}, 'themeCSS': '.node .nodeLabel{color:#ffffff!important;fill:#ffffff!important;}'}}%%
flowchart LR
  live["Live backend"] -->|"1. migrate"| scratch["Scratch directory"]
  chain["refreshed-chain.pem"] -->|"2. import"| scratch
  live -->|"3. migrate"| backup["Backup directory"]
  scratch -->|"4. migrate --force"| live
  classDef sysA fill:#2f6dab,color:#ffffff,stroke:#7c8ba1
  classDef sysB fill:#1d7848,color:#ffffff,stroke:#7c8ba1
  classDef sysC fill:#7457b8,color:#ffffff,stroke:#7c8ba1
  classDef sysF fill:#5c6a82,color:#ffffff,stroke:#7c8ba1
  class live sysA
  class backup sysB
  class scratch sysC
  class chain sysF
```

**1. Copy the live store to scratch.**

```bash
# A fresh, empty directory every time, as above. Write its path into
# scratch.yaml as `cadir:` (with storage_backend: filesystem) so migrate's
# destination and import's --cadir are the same directory.
SCRATCH=$(mktemp -d)

vx-cadno-ctl migrate --source-config live.yaml --dest-config scratch.yaml
```

**2. Import the refreshed chain into scratch.**

```bash
# --cert-bundle and --private-key are the copies the first leg just wrote there.
# Under encrypt_ca_key the copied key is encrypted: add
# --ca-key-passphrase-file <the file live.yaml names>, unless
# VX_CADNO_KEY_PASSPHRASE is set.
vx-cadno-ctl import --cadir "$SCRATCH" \
  --cert-bundle "$SCRATCH/ca_crt.pem" \
  --private-key "$SCRATCH/ca_key.pem" \
  --crl-chain refreshed-chain.pem
```

**3. Back up the live backend.**

```bash
# Back up the live backend before the return leg: --force overwrites a CA that
# is already there, and migrate is not transactional. backup.yaml must describe
# a filesystem backend whose cadir is a fresh, empty directory, for the same
# reason scratch.yaml must -- migrate refuses a destination that already holds a
# CA certificate, so a reused backup directory fails this leg *after* the import
# above has run, and reusing it with --force would overwrite the previous backup
# with the state you are about to replace.
#
# It holds the CA key, so mktemp makes it readable by you alone. It is not in
# /tmp because a reboot can empty that.
BACKUP=$(mktemp -d "$HOME/vx-cadno-backup.XXXXXX")   # write this path into backup.yaml as cadir:
vx-cadno-ctl migrate --source-config live.yaml --dest-config backup.yaml
```

**4. Write the result back.**

```bash
vx-cadno-ctl migrate --source-config scratch.yaml --dest-config live.yaml --force
```

**5. Remove the scratch directory.**

```bash
# The scratch copy holds a copy of the CA key.
rm -rf "$SCRATCH"
```

**6. Start vx-cadno, check it, then remove the backup.**

Keep `$BACKUP` until vx-cadno has started and serves the refreshed chain. To go
back before then, stop vx-cadno and run step 4 with `backup.yaml` as the source.
Once you no longer need it, delete it, because it also holds a copy of the CA key:

```bash
rm -rf "$BACKUP"
```

On the filesystem backend `import` does write where vx-cadno reads, so
vx-cadno must be stopped. That backend supports one running instance, so
`import` is refused while a server holds the store and tells you which process
does (see
[running a second process against a live store](../storage-backends.md#running-a-second-process-against-a-live-store)).

> **Re-import rewrites the CA key.** `import` writes the key it is given. Under
> `encrypt_ca_key`, give it the stored `ENCRYPTED PRIVATE KEY` block and the
> passphrase (`--ca-key-passphrase-file`, or `VX_CADNO_KEY_PASSPHRASE`): it
> decrypts the key to check it against the certificate and writes it back
> encrypted. A plaintext key over the encrypted one is refused unless you pass
> `--encrypt-ca-key`, which encrypts it, or `--allow-plaintext-ca-key`, which
> stores it in plaintext.
>
> Under `ca_key_provider: openbao` there is no exportable key at all, so
> re-import is unavailable outright. The
> [`crl_chain`](../configuration.md#publishing-an-upstream-crl-chain) block is
> then the only ancestor-refresh mechanism there is. `crl_chain.urls` fetches
> each ancestor's CRL and `crl_chain.file` reads a PEM bundle. Either
> republishes it touching neither the CA key nor the import path.

Re-import is also not signalled to consumers: the Kubernetes exporter republishes
on CRL notifications, which the import path deliberately does not send. After a
re-import, start vx-cadno, or run `vx-cadno-ctl reissue-crl` once it is
running, to republish the exported copies.
