# Migrating between backends

For operators moving vx-cadno from one storage backend to another. Back to [Storage backends](../storage-backends.md).

`vx-cadno-ctl migrate` copies an entire store from one backend to another. Any
pair can be combined:

- import an existing filesystem store into a database
  (`filesystem` → `postgres`),
- move between databases or stores (`redis`/`valkey` → `postgres`, `etcd` →
  `sqlite`, …),
- export a database back to a plain directory of files (`postgres` →
  `filesystem`), e.g. for an offline backup or to revert to a single-node setup.

Both ends are described by ordinary `vx-cadno` config files, the same YAML that
vx-cadno reads at startup, and they are checked the same way. `migrate` accepts
every server setting, and refuses a key that vx-cadno would refuse, naming the
file and the key. `--source-config` is read from; `--dest-config` is written
to.

Run `migrate` [as the user the server runs as](../storage-backends.md#running-vx-cadno-ctl-as-the-service-user),
which under systemd is `puppet`, and make sure that user can read both config
files and the files they name. `sudo` does not normally pass
`VX_CADNO_KEY_PASSPHRASE` through, so set `ca_key_passphrase_file` instead. Run
as root, it leaves root-owned lock files that later block the server, and
creates a `filesystem` or `sqlite` destination owned by root.

```bash
# Import a filesystem store into PostgreSQL.
sudo -u puppet vx-cadno-ctl migrate \
  --source-config /etc/vx-cadno/filesystem.yaml \
  --dest-config   /etc/vx-cadno/postgres.yaml

# Export it back out to a directory of files.
sudo -u puppet vx-cadno-ctl migrate \
  --source-config /etc/vx-cadno/postgres.yaml \
  --dest-config   /etc/vx-cadno/filesystem.yaml
```

Each config file needs only the storage fields (plus `cadir`), and
`encrypt_ca_key` and `ca_key_passphrase_file` where the CA key is encrypted or
is to be (see the notes below). For example, a minimal SQLite target:

```yaml
# sqlite.yaml
storage_backend: sqlite
cadir: /etc/puppetlabs/puppet/ssl/ca
sql_dsn: file:/etc/puppetlabs/puppet/ssl/ca/ca.db
```

The migration copies the whole store:

- the CA certificate, keys, CRL and serial;
- the inventory (its integrity value is recomputed under the destination's own
  scheme, so tamper detection continues to work there);
- the queue of certificates awaiting delayed revocation (`superseded.json`);
- every pending CSR and every signed certificate.

The inventory's lines are converted when exactly one end is the filesystem
backend. Into a database they are read in either form and stored in the
canonical one. Onto the filesystem they are written in OpenVox Server's format,
so the result can be [shared with OpenVox
Server](../storage-backends.md#sharing-the-cadir-with-openvox-server). Between two backends of the
same kind they are copied unchanged.

Per-subject generated private keys are **not** copied: they live on the local
filesystem under `cadir`, so on a remote backend they stay put across a
migration. The `ca_cert_file` / `ca_key_file` overrides are honoured on both
ends.

Notes:

- **Stop vx-cadno first**, on both ends. Run `migrate` while no `vx-cadno`
  is serving either backend, so the copy sees a consistent snapshot.
  - On a backend that supports a single running instance it does not race one
    that is, and does not wait for one either. It is refused at once, naming the
    process holding the store. This applies to the source as well as the
    destination, because reading a live store still copies an inventory that
    vx-cadno is appending to.
  - On a backend with distributed locking nothing detects a running replica, so
    `migrate` copies whatever it reads, and stopping every replica first is up
    to you.
  - Pointing `--source-config` and `--dest-config` at the same filesystem or
    SQLite store is refused for the same reason, rather than waiting for ever on
    a lock it has already taken itself.
  - On a backend with distributed locking nothing refuses that: the
    destination's `bootstrap` lock waits for ever on the source's, which
    `migrate` already holds, so interrupt it.

  See [running a second process against a live
  store](../storage-backends.md#running-a-second-process-against-a-live-store).
- **Overwrite protection.** `migrate` refuses to write into a destination that
  already holds a CA certificate. Pass `--force` to overwrite it.
- **The source inventory is verified first.** Because the destination's
  integrity value is recomputed over whatever is copied, a mismatch present
  before the copy would not survive it, so `migrate` checks the source against
  its own stored value before touching the destination.
  - It refuses a source that does not verify. That means one whose inventory does
    not match the value, one with an HMAC key but no value or a value but no key,
    or one whose key is the wrong length.
  - Run [`vx-cadno
    rebuild-inventory-hmac`](../operator-cli.md#rebuild-inventory-hmac-re-asserting-inventory-integrity)
    with the source's configuration to see its state, or pass
    `--allow-unverified-source` to migrate it as it stands, which makes the
    destination vouch for it.
  - A source that never recorded an integrity value at all (no HMAC key and no
    value) is migrated without the flag, since there is nothing to verify it
    against. A cadir written by OpenVox Server is one such source.
  - Either way `migrate` prints a warning saying the source was not verified.
  - From a source with neither an HMAC key nor a value, the destination gets
    neither. Unless it already had a key, its first start then logs
    `No inventory HMAC found on an established store` at `WARN`, once, as it
    establishes the value.
  - A source with a value but no key, which needs `--allow-unverified-source`,
    is different: `migrate` copies the value.
    Unless the destination already had a key, its first start mints one, finds
    that the value does not match, and refuses to start with an inventory
    integrity error. See [`rebuild-inventory-hmac`](../operator-cli.md#rebuild-inventory-hmac-re-asserting-inventory-integrity).
- **The CA key is written as `--dest-config` says.**
  - With `encrypt_ca_key` set there, it is encrypted under the destination's
    `ca_key_passphrase_file` (or `VX_CADNO_KEY_PASSPHRASE`).
  - An encrypted source key is decrypted with the source's passphrase and
    encrypted again under the destination's, whether or not the destination sets
    `encrypt_ca_key`: `migrate` never writes a decrypted copy.
  - Without the passphrase either end needs, it refuses before writing anything.
  - A plaintext source key is written in plaintext when the destination does not
    set `encrypt_ca_key`. With `--force` that includes over an encrypted key
    already in the destination: `migrate` does not refuse it, as `import` does,
    and says nothing.
  - Set `encrypt_ca_key` in `--dest-config` to keep that destination's key
    encrypted. See [encrypting a key that already
    exists](../ca-key-security.md#encrypting-a-key-that-already-exists) for doing
    it this way.
- **Re-runnable.** The copy is idempotent per item; an interrupted run can be
  repeated (with `--force` if a partial copy already landed).
- Use `--verbose` to log each item as it is copied.
