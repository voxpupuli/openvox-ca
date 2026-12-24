# etcd backend

For operators using etcd. Back to [Storage backends](../storage-backends.md).

Stores vx-cadno's state in an etcd v3 cluster. Multiple `vx-cadno` replicas
can point at the same cluster (and the same `etcd_key_prefix`) to share one
store. `cadir` is still required for per-subject generated keys and ancillary
local state.

## Configuration

```yaml
# /etc/vx-cadno/config.yaml
storage_backend: etcd
# still needed for per-subject keys and ancillary local state
cadir: /etc/puppetlabs/puppet/ssl/ca

etcd_endpoints:
  - https://etcd-0.example.com:2379
  - https://etcd-1.example.com:2379
  - https://etcd-2.example.com:2379
etcd_key_prefix: /puppet-ca               # default shown; override to
                                         # share a cluster between deployments
etcd_dial_timeout_sec: 5
etcd_request_timeout_sec: 5

# Optional authentication.
etcd_username: vx-cadno
etcd_password: "..."                     # prefer VX_CADNO_ETCD_PASSWORD

# Optional mTLS to the etcd cluster.
etcd_tls_ca_file:   /etc/vx-cadno/etcd-ca.pem
etcd_tls_cert_file: /etc/vx-cadno/etcd-client.pem
etcd_tls_key_file:  /etc/vx-cadno/etcd-client-key.pem
```

## CLI flags

```text
--storage-backend etcd
--etcd-endpoints  https://etcd-0:2379,https://etcd-1:2379,https://etcd-2:2379
--etcd-key-prefix /puppet-ca
```

## Environment variables

| Config key | Env var |
| --- | --- |
| `storage_backend` | `VX_CADNO_STORAGE_BACKEND` |
| `etcd_endpoints` | `VX_CADNO_ETCD_ENDPOINTS` (comma-separated) |
| `etcd_key_prefix` | `VX_CADNO_ETCD_KEY_PREFIX` |
| `etcd_username` | `VX_CADNO_ETCD_USERNAME` |
| `etcd_password` | `VX_CADNO_ETCD_PASSWORD` |
| `etcd_dial_timeout_sec` | `VX_CADNO_ETCD_DIAL_TIMEOUT_SEC` |
| `etcd_request_timeout_sec` | `VX_CADNO_ETCD_REQUEST_TIMEOUT_SEC` |
| `etcd_tls_ca_file` | `VX_CADNO_ETCD_TLS_CA_FILE` |
| `etcd_tls_cert_file` | `VX_CADNO_ETCD_TLS_CERT_FILE` |
| `etcd_tls_key_file` | `VX_CADNO_ETCD_TLS_KEY_FILE` |

## Operational notes

- **The CA private key lives in etcd by default.** That lets a new replica join
  without copying the key out of band, but it makes the etcd cluster part of the
  CA key's blast radius. Restrict etcd ACLs to the `vx-cadno` identity, enable
  [CA key encryption at rest](../ca-key-security.md) (`encrypt_ca_key: true`), or
  pin the key to a local file with `ca_key_file` (see
  [CA cert/key as local files](ca-files.md#ca-certkey-as-local-files)).
- **`vx-cadno-ctl setup` and `import` work on the local filesystem only.** To
  import a CA into an etcd-backed cluster, run them against a scratch
  filesystem cadir first, then copy it into etcd with `vx-cadno-ctl migrate`
  (see [migrating between backends](migrating.md#migrating-between-backends)). Pointing an
  etcd-backed `vx-cadno` at the scratch cadir does not import it: the cadir
  holds only `private/` on this backend, so the server finds an empty store and
  bootstraps a new CA.
- **The certificate inventory is stored as one etcd key per issued
  certificate**, not as a single ever-growing text blob, so signing cost does
  not grow with the size of the inventory and duplicate serial numbers are
  rejected atomically across all replicas (see
  [the inventory internals](../development/inventory-store.md)).
- **The etcd backend also maintains the certificate index**: `GET
  /certificate_statuses` (`puppetserver ca list`) is answered from the
  decomposed inventory entries instead of reading and parsing every stored
  certificate, with the same rebuildable-projection semantics as the SQL
  backends.
  - After migrating from another backend the display fields are backfilled
    automatically on the next server start.
  - The first start after a migration therefore backfills the per-certificate
    projection before serving; on a large fleet expect it to take a while
    (progress is logged), and see [how long startup may
    wait](sql.md#how-long-startup-may-wait).
- **Bulk inventory rewrites are batched.**
  - Imports and prunes larger than one etcd transaction are split into multiple
    transactions; batch sizes stay well under etcd's default `--max-txn-ops`
    (128), so no cluster tuning is needed. Every *prune* transaction leaves the
    inventory and its integrity head consistent.
  - The expired-certificate cleanup prunes in steps of at most 100 entries, each
    its own hold on the CRL lock with a second's pause between them, and a pass
    keeps stepping until the backlog is gone, so the cleanup interval does not
    limit how fast a backlog drains.
  - Each step reads the whole inventory, though, so a first pass over a backlog
    of N expired certificates reads it N/100 times rather than once.
- **Older stores.** Before upgrading a store written by an early build, see
  [stores written before v1.0.0-alpha1](../upgrading.md#etcd-and-redis-stores-written-before-v100-alpha1).
