# Redis / Valkey backend

For operators using Redis or Valkey. Back to [Storage backends](../storage-backends.md).

Stores vx-cadno's state in a Redis instance, a Valkey instance (a
wire-compatible fork of Redis) or a Sentinel-managed primary. Multiple
`vx-cadno` replicas can share one instance (and the same `redis_key_prefix`).
`redis` and `valkey` are accepted as aliases. `cadir` is still required for
per-subject keys and ancillary local state.

Redis replication under Sentinel is asynchronous, so an in-flight failover
leaves a narrow window during which cross-replica coordination is weaker than
etcd's. For `vx-cadno`'s workloads that window is small and self-healing.
Operators who need the strictest cross-node consistency should prefer `etcd`.

A replica logs `Redis lock was no longer held by this replica when released`
at `WARN` when a lock it held had expired or been taken over by another
replica before it released it. The work done under that lock may therefore have
overlapped another replica's.

A lock is renewed every third of `redis_lock_ttl_sec` while held, so the
warning follows either a Sentinel failover or a stall, or a loss of contact with
Redis, long enough to miss every renewal. If the warning recurs without a
failover, look for what is stalling the replica, or raise `redis_lock_ttl_sec`.

<a id="configuration--direct-connection"></a>

## Direct connection

```yaml
# /etc/vx-cadno/config.yaml
storage_backend: redis                   # or "valkey"
# still needed for per-subject keys and ancillary local state
cadir: /etc/puppetlabs/puppet/ssl/ca

redis_addrs:
  - redis-0.example.com:6379             # first address is used in direct mode

redis_key_prefix: puppet-ca               # default shown; override to share
                                         # an instance between deployments
redis_db: 0                              # logical database (default 0)

redis_dial_timeout_sec: 5
redis_request_timeout_sec: 5
redis_lock_ttl_sec: 30

# Optional auth (ACL user + password; use VX_CADNO_REDIS_PASSWORD for secrets).
redis_username: vx-cadno
redis_password: "..."

# Optional TLS to the Redis primary.
redis_tls_ca_file:   /etc/vx-cadno/redis-ca.pem
redis_tls_cert_file: /etc/vx-cadno/redis-client.pem
redis_tls_key_file:  /etc/vx-cadno/redis-client-key.pem
```

<a id="configuration--sentinel-managed-failover"></a>

## Sentinel-managed failover

Set `redis_sentinel_master_name` (and leave `redis_addrs` empty) to route
through Sentinels. The client discovers the current primary and follows
failovers automatically.

```yaml
storage_backend: redis
cadir: /etc/puppetlabs/puppet/ssl/ca

redis_sentinel_master_name: mymaster
redis_sentinel_addrs:
  - sentinel-0.example.com:26379
  - sentinel-1.example.com:26379
  - sentinel-2.example.com:26379

# Optional auth against the Sentinels themselves (distinct from Redis auth).
redis_sentinel_username: vx-cadno
redis_sentinel_password: "..."

# Auth / TLS against the primary: same fields as direct mode.
redis_username: vx-cadno
redis_password: "..."
redis_tls_ca_file:   /etc/vx-cadno/redis-ca.pem
redis_tls_cert_file: /etc/vx-cadno/redis-client.pem
redis_tls_key_file:  /etc/vx-cadno/redis-client-key.pem
```

## CLI flags

```text
--storage-backend           redis
--redis-addrs               redis-0:6379,redis-1:6379
--redis-sentinel-master-name mymaster
--redis-sentinel-addrs      sentinel-0:26379,sentinel-1:26379
--redis-key-prefix          puppet-ca
```

## Environment variables

| Config key | Env var |
| --- | --- |
| `storage_backend` | `VX_CADNO_STORAGE_BACKEND` |
| `redis_addrs` | `VX_CADNO_REDIS_ADDRS` (comma-separated) |
| `redis_sentinel_master_name` | `VX_CADNO_REDIS_SENTINEL_MASTER_NAME` |
| `redis_sentinel_addrs` | `VX_CADNO_REDIS_SENTINEL_ADDRS` (comma-separated) |
| `redis_sentinel_username` | `VX_CADNO_REDIS_SENTINEL_USERNAME` |
| `redis_sentinel_password` | `VX_CADNO_REDIS_SENTINEL_PASSWORD` |
| `redis_db` | `VX_CADNO_REDIS_DB` |
| `redis_username` | `VX_CADNO_REDIS_USERNAME` |
| `redis_password` | `VX_CADNO_REDIS_PASSWORD` |
| `redis_key_prefix` | `VX_CADNO_REDIS_KEY_PREFIX` |
| `redis_dial_timeout_sec` | `VX_CADNO_REDIS_DIAL_TIMEOUT_SEC` |
| `redis_request_timeout_sec` | `VX_CADNO_REDIS_REQUEST_TIMEOUT_SEC` |
| `redis_lock_ttl_sec` | `VX_CADNO_REDIS_LOCK_TTL_SEC` |
| `redis_tls_ca_file` | `VX_CADNO_REDIS_TLS_CA_FILE` |
| `redis_tls_cert_file` | `VX_CADNO_REDIS_TLS_CERT_FILE` |
| `redis_tls_key_file` | `VX_CADNO_REDIS_TLS_KEY_FILE` |

## Operational notes

- **Persistence.** Make sure the instance is durable enough for vx-cadno's
  state (RDB snapshots, AOF or both). A pure in-memory instance with no
  persistence loses the whole store, CA key included, on restart.
- **The CA private key lives in Redis by default.** Restrict ACLs, enable
  `encrypt_ca_key`, or pin the key to a local file with `ca_key_file` (see
  [CA cert/key as local files](ca-files.md#ca-certkey-as-local-files)).
- **`vx-cadno-ctl setup` and `import` work on the local filesystem only.**
  Bootstrap or import against a scratch filesystem cadir, then copy it into
  Redis with `vx-cadno-ctl migrate` (see [migrating between
  backends](migrating.md#migrating-between-backends)). Pointing a Redis-backed `vx-cadno`
  at the scratch cadir does not import it: vx-cadno finds an empty keyspace
  and bootstraps a new CA.
- **The certificate inventory is stored as one hash field per issued
  certificate**, not as a single ever-growing text value. Signing cost therefore
  does not grow with the size of the inventory, and duplicate serial numbers are
  rejected atomically across all replicas (see
  [the inventory internals](../development/inventory-store.md)).
- **The Redis backend also maintains the certificate index**: `GET
  /certificate_statuses` (`puppetserver ca list`) is answered from the
  decomposed inventory entries instead of reading and parsing every stored
  certificate. The index is a rebuildable projection, as on the SQL backends.
  - After migrating from another backend the display fields are backfilled
    automatically the next time vx-cadno starts.
  - The first start after a migration therefore backfills the per-certificate
    projection before serving. On a large fleet expect it to take a while
    (progress is logged). See [how long startup may
    wait](sql.md#how-long-startup-may-wait).
- **Bulk inventory rewrites are bounded.**
  - Redis executes a Lua script atomically, blocking every other client for its
    duration, so an inventory import (a migration into Redis) is split into
    scripts of 512 records.
  - The expired-certificate cleanup prunes in steps of at most 100 entries. Each
    step is one atomic script, so the inventory and its integrity head are never
    observably out of step. Each is also its own hold on the CRL lock, with a
    second's pause between them.
  - A pass keeps stepping until the backlog is gone, so the cleanup interval
    does not limit how fast a backlog drains. Each step reads the whole
    inventory, though, so a first pass over a backlog of N expired certificates
    reads it N/100 times rather than once, each in a script that blocks Redis.
- **Older stores.** Before upgrading a store written by an early build, see
  [stores written before v1.0.0-alpha1](../upgrading.md#etcd-and-redis-stores-written-before-v100-alpha1).
- **Redis Cluster is not supported.** The backend dials a single primary,
  directly or through Sentinel. The inventory scripts span several keys, which
  Cluster would require to share a hash slot.
