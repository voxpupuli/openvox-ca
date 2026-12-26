# SQL backends

For operators using SQLite, PostgreSQL, MySQL or MariaDB. Back to [Storage backends](../storage-backends.md).

The `sqlite`, `postgres` and `mysql` backends share one SQL implementation. The
backend creates and upgrades its own tables automatically on startup, so
multiple replicas can start against the same database safely. `cadir` is still
required for per-subject keys and ancillary local state.

SQL backends additionally maintain a certificate index (as do
[etcd](etcd.md#etcd-backend) and [Redis](redis.md#redis--valkey-backend)): `GET
/certificate_statuses` (`puppetserver ca list`)
is answered from indexed columns instead of reading and parsing every stored
certificate, which matters for large fleets. The index is a rebuildable
projection of the stored certificates and the CRL. After migrating from another
backend it is backfilled automatically the next time vx-cadno starts.

## SQLite backend

Stores all of vx-cadno's state in one SQLite database file. It is a
dependency-free alternative to the filesystem backend, with one file to back up
instead of a directory tree. `sqlite` and `sqlite3` are accepted as aliases. It
is single-node, not a clustering option.

```yaml
# /etc/vx-cadno/config.yaml
storage_backend: sqlite
cadir: /etc/puppetlabs/puppet/ssl/ca     # still needed for per-subject keys
# the SQLite database file path / URI
sql_dsn: "file:/etc/puppetlabs/puppet/ssl/ca/ca.db"

sql_request_timeout_sec: 10              # per-operation timeout (default 10)
sql_migration_timeout_sec: 600           # whole schema-migration run (default 600)
```

`vx-cadno` adds safe SQLite defaults to the DSN (WAL journal, immediate write
locking, a busy timeout) unless you set them yourself, so writers wait rather
than failing under contention.

A `file:` DSN is read as a URI, so its `%HH` escapes are decoded: `file:ca%20b.db`
names a database called `ca b.db`, and a path containing a literal `%` has to be
written `%25`.

A DSN that cannot be read is refused at startup rather than left unprotected.
vx-cadno has to know which file the driver will open in order to create it
safely and to check its permissions later. There are two such refusals:

- `reading sqlite dsn ...` when a `file:` DSN cannot be parsed as a URI, such as
  `file:/srv/ca%zz.db`, whose `%zz` is not a valid escape;
- `reading the database path out of sqlite dsn ...` for the same fault in a
  relative path, such as `file:ca%zz.db`.

`mode=memory` is honoured only in the `file:` form, which is the only place
SQLite honours it. On a bare path (`/srv/vx-cadno/ca.db?mode=memory`) the
driver creates the file anyway, so vx-cadno protects and checks it like any
other database.

```text
--storage-backend sqlite
--sql-dsn         file:/etc/puppetlabs/puppet/ssl/ca/ca.db
```

**Operational notes.** The database file *is* the whole store. Back it up (with
its WAL sidecar) the way you would a cadir tree. The CA private key lives in the
database by default; enable `encrypt_ca_key` or pin it to a local file with
`ca_key_file`.

Because the key is in there, `vx-cadno` creates the database without any
access for users outside its owner and group. The sidecars SQLite maintains
beside it (`-wal`, `-shm`, `-journal`) inherit that, because SQLite takes their
mode from the database when it creates them. The sidecars matter as much as the
database. A committed page sits in the WAL until a checkpoint moves it, so which
file holds the key at a given moment is a matter of checkpoint timing.

Your umask still applies and can narrow it further: `0022` gives `0640`, `0077`
gives `0600`. What it cannot do is widen it, so the database is never created
world-readable however the process is launched.

<a id="sqlite-group-access"></a>

Group access is deliberately allowed, so that a store owned by a Unix group is
reachable by that group without vx-cadno widening anything afterwards. It will
not do that, since it never changes the mode of an existing file in place. If you
do not want group access, set a umask: `0077` gives `0600` and nothing in
vx-cadno objects. The shipped systemd unit already does; see
[systemd](../systemd.md#hardening).

That group bit is not what makes a Kubernetes `fsGroup` volume work: the
kubelet ORs group access in at every mount whatever the file was created as, so
there the creation mode is irrelevant.

It is what lets a platform that assigns the pod a fresh uid per start, such as
OpenShift, reach a SQLite database and its locks that a previous uid created.
That works provided:

- the uids share a group;
- the umask keeps group write;
- the directory holding the database is group-writable too (SQLite creates its
  sidecars there, and `vx-cadno` creates the lock directory there).

The same restart has to reacquire the same-host locks, so those are created
group-accessible too: the files in `.<database>.locks/` at `0660` and the
directory at `0770`, narrowed by the umask the same way. The directory needs
group write because each subject's lock is a file of its own, created the first
time anything takes that subject's lock, such as a CSR submission.

Under the usual `0022` the database comes out `0640` and the locks `0640` in a
`0750` directory, which a second uid can neither write nor create in. On such a
platform, therefore, run `vx-cadno` under a umask of `0002` or `0007` from the
first start.

That covers the database and its locks, and nothing else. Every private key
`vx-cadno` writes as a file is created `0600` whatever the umask, in
directories without group write. A second uid can therefore neither read one an
earlier uid wrote nor add its own. On such a platform that rules out:

- a CA key kept in a file through `ca_key_file`;
- server-side key generation (`/generate`, which writes into `<cadir>/private/`
  on every backend);
- the filesystem backend altogether.

Keep the CA key in the database, or run with a stable uid.
See [server-side key generation and the
uid](server-side-keys.md#server-side-key-generation-and-the-uid).

Group read on the lock files has a cost of its own. `flock(2)` needs no write
access, so any member of the group can hold an existing lock, which can stop
vx-cadno starting or stall signing and revocation. That is true under `0022`
as well, which leaves the lock files `0640`; only a umask that removes group
read, such as `0077`, prevents it.

Under the `0002` or `0007` this topology needs, the group can also write the
store-instance lock's record of who holds it. So when vx-cadno refuses to start
because another instance holds the store, the error says the process it names
may not be the real holder: check it before stopping it.

**`vx-cadno` never changes the mode of an existing file in place.** Not the
database, not the sidecars, not the directory holding them. A store whose
permissions are wrong is yours to fix, and vx-cadno tells you rather than
quietly narrowing it.

What it does instead is refuse to start when key material is readable by every
local account:

```text
CA key material is world-accessible and readable by every local account
(/srv/vx-cadno/ca.db (mode -rw-r--r--), /srv/vx-cadno/ca.db-wal (mode
-rw-r--r--)); refusing to start -- fix with: chmod o-rwx -- /srv/vx-cadno/ca.db
/srv/vx-cadno/ca.db-wal, or set insecure_allow_world_readable_keys to start
anyway. A key that has been world-readable should be treated as exposed and
rotated
```

Every world-accessible file is named, not just the first, so one `chmod` clears
the condition instead of uncovering the next one on the following start. A key
every local account could read is one to treat as exposed, so the fix is `chmod
o-rwx` **and** deciding whether to rotate the CA key.

Group access is reported at `Info`, listing the files, and does not stop
vx-cadno. On this backend it is the mode the store is created with, so a
correct deployment has it whether or not Kubernetes is involved. Act on it where
that group has members other than the vx-cadno user. vx-cadno cannot tell that
from the inside, which is why it reports it only at that level.

The check runs before the CA key, certificate and CRL are initialised and before
any child process is forked. A refusal therefore happens before a key is written
into a store that would have been refused, and reaches you on the terminal even
under `--daemon`.

Setting `insecure_allow_world_readable_keys` downgrades the refusal to a loud
warning. It exists so a world-readable store cannot lock you out of the service
you need running in order to fix it.

A DSN that is a symlink is resolved and works, including one planted before the
database exists. In that case the database is created at the link's target, not
at the link. Everything derived from the DSN (the sidecar names and the
`.<database>.locks/` directory) comes from the resolved path, so two processes
reaching one database by different spellings still lock against each other.

Because creation follows the link, the directory holding the DSN path must not
be writable by untrusted users: whoever can plant a symlink there chooses where
the database is created. That is the same precondition the sidecars need, for
the same reason.

The directory holding the database is yours, and `vx-cadno` never changes its
mode. Anything that copies the database (a backup, a volume snapshot, a restored
tarball) has to preserve the modes, sidecars included.

`vx-cadno-ctl setup` and `import` work on the local filesystem only: bootstrap
or import against a scratch filesystem cadir, then copy it into the database
with `vx-cadno-ctl migrate` (see [migrating between
backends](migrating.md#migrating-between-backends)). A SQLite-backed `vx-cadno` started on
a fresh database finds no CA in it and bootstraps a new one.

Alongside the database, `vx-cadno` keeps a hidden `.<database>.locks/`
directory (`.ca.db.locks/` for the DSN above). It holds the lock files that stop
a second process on the host writing behind a running vx-cadno's back, and the
store-wide lock that refuses a second instance outright. They are empty but for
that last one, which records its holder; see the note under [the filesystem
backend](../storage-backends.md#filesystem-backend-default).
The database file itself is never locked this way; SQLite locks that. See
[Running a second process against a live
store](../storage-backends.md#running-a-second-process-against-a-live-store).

## PostgreSQL backend

Stores all of vx-cadno's state in a PostgreSQL database; multiple `vx-cadno`
replicas can share it. `postgres`, `postgresql` and `pg` are accepted as
aliases.

```yaml
# /etc/vx-cadno/config.yaml
storage_backend: postgres
cadir: /etc/puppetlabs/puppet/ssl/ca     # still needed for per-subject keys
sql_dsn: "postgres://puppetca:secret@db.example.com:5432/puppetca?sslmode=verify-full&sslrootcert=/etc/vx-cadno/pg-ca.pem"  # prefer VX_CADNO_SQL_DSN or sql_dsn_file

sql_request_timeout_sec: 10              # per-operation timeout (default 10)
sql_migration_timeout_sec: 600           # whole schema-migration run (default 600)
sql_max_open_conns: 0                    # 0 = database/sql default; min 4 when set
sql_max_idle_conns: 0                    # 0 = database/sql default

# Alternatively, give the CA and a client certificate as files instead of
# the DSN's sslrootcert, sslcert and sslkey (not as well as them). The DSN's
# sslmode still decides what is checked; see below.
# sql_tls_ca_file:   /etc/vx-cadno/pg-ca.pem
# sql_tls_cert_file: /etc/vx-cadno/pg-client.pem
# sql_tls_key_file:  /etc/vx-cadno/pg-client-key.pem
```

TLS is driven either by the DSN's `sslmode` and `sslrootcert` parameters or by
the `sql_tls_*_file` options. In the DSN, use `sslmode=verify-full`: it encrypts
the connection, checks the server's certificate against `sslrootcert`, and
checks that the certificate names the host in the DSN. `sslmode=require`
encrypts the connection but does not verify the server's certificate at all.
`verify-ca` checks the certificate without checking the host name. With
`sslrootcert` present, `require` behaves as `verify-ca`. See
PostgreSQL's [SSL mode table](https://www.postgresql.org/docs/current/libpq-ssl.html#LIBPQ-SSL-SSLMODE-STATEMENTS).

The `sql_tls_*_file` options stand in for the DSN's `sslrootcert`, `sslcert`
and `sslkey`, and `sslmode` means the same with either.
`sql_tls_ca_file` with `sslmode=require` checks the certificate chain but not
the host name, exactly as `sslrootcert` with `sslmode=require` does. Without
`sql_tls_ca_file`, `verify-ca` and `verify-full` check the server against the
system's trusted CAs, and `require` checks nothing.
`vx-cadno` refuses to open the database when the two ways conflict or the
files would go unused:

1. The DSN sets `sslrootcert`, `sslcert` or `sslkey` as well as an
   `sql_tls_*_file` option. Give each file one way only.
2. The DSN's `sslmode` is `disable`, `allow` or `prefer`, or is missing (which
   PostgreSQL treats as `prefer`). None of them verifies the server.
3. The DSN connects through a Unix socket, which PostgreSQL does not serve
   over TLS, or names several hosts.

Both `sslrootcert` and the `sql_tls_*_file` options are read once, when
`vx-cadno` opens the database. Connections already open keep working after the
database's CA is rotated, but new ones fail, so the connection pool runs down
gradually rather than all at once. Restart `vx-cadno` whenever the CA
changes; some operators issue database CAs that last only weeks or months.

On the command line, keep the password out of the arguments by putting the DSN
in a file (see [keeping the database password private](#keeping-the-database-password-private)):

```text
--storage-backend postgres
--sql-dsn-file    /etc/vx-cadno/sql-dsn   # contains postgres://puppetca:secret@db.example.com:5432/puppetca?sslmode=verify-full&sslrootcert=/etc/vx-cadno/pg-ca.pem
```

**Operational notes.** Back the database up with your normal PostgreSQL tooling.
The CA private key lives in the database by default; enable `encrypt_ca_key` or
pin it to a local file with `ca_key_file`. The configured role creates the
tables on first run and changes them on later upgrades; see [database rights
for schema migrations](#database-rights-for-schema-migrations).
`vx-cadno-ctl setup` and `import` work on the local filesystem only.

## MySQL / MariaDB backend

Stores all of vx-cadno's state in a MySQL or MariaDB database; multiple
`vx-cadno` replicas can share it. `mysql` and `mariadb` are accepted as
aliases.

```yaml
# /etc/vx-cadno/config.yaml
storage_backend: mysql                   # or "mariadb"
cadir: /etc/puppetlabs/puppet/ssl/ca     # still needed for per-subject keys
sql_dsn: "puppetca:secret@tcp(db.example.com:3306)/puppetca"  # prefer VX_CADNO_SQL_DSN or sql_dsn_file

sql_request_timeout_sec: 10              # per-operation timeout (default 10)
sql_migration_timeout_sec: 600           # whole schema-migration run (default 600)

# Optional TLS to the server (registered with the driver automatically;
# no need to add tls= to the DSN).
sql_tls_ca_file:   /etc/vx-cadno/mysql-ca.pem
sql_tls_cert_file: /etc/vx-cadno/mysql-client.pem
sql_tls_key_file:  /etc/vx-cadno/mysql-client-key.pem
```

The DSN is the [go-sql-driver/mysql](https://github.com/go-sql-driver/mysql)
form (`user:pass@tcp(host:3306)/dbname`).

On the command line, as for PostgreSQL:

```text
--storage-backend mysql
--sql-dsn-file    /etc/vx-cadno/sql-dsn   # contains puppetca:secret@tcp(db.example.com:3306)/puppetca
```

**Operational notes.** The CA private key lives in the database by default;
enable `encrypt_ca_key` or pin it to a local file with `ca_key_file`. The
configured user creates the tables on first run and changes them on later
upgrades; see [database rights for schema
migrations](#database-rights-for-schema-migrations).
`vx-cadno-ctl setup` and `import` work on the local filesystem only.

Do not point two independent `vx-cadno` deployments at one MySQL server, even
with separate databases. `GET_LOCK` names are scoped to the server instance
rather than to a schema, so both deployments take the same lock names and
serialise against each other. (Multiple replicas of *one* deployment sharing a
database is the supported arrangement and is exactly what those locks are for.)
PostgreSQL advisory locks are database-scoped. There, do not share a *database*
with another application that uses `pg_advisory_lock`.

## Database rights for schema migrations

`vx-cadno` creates its tables on first run, and every later start runs any
schema migrations a release adds before it serves, one replica at a time. So
the role it connects as needs more than the rights to read and write rows:

- **PostgreSQL:** only a table's owner can alter it, so the role must own the
  tables it uses, `puppet_ca_inventory` among them. Letting it create them on
  first run does that.
- **MySQL and MariaDB:** the user needs `CREATE`, `ALTER` and `INDEX` on the
  database, besides `SELECT`, `INSERT`, `UPDATE` and `DELETE`.

If you create the schema yourself and grant vx-cadno's role row access only,
the first start after an upgrade that adds a migration fails before it serves.
Apply that release's schema change yourself first, as the owner. A migration
that adds a column looks for it before adding it, so vx-cadno then finds it in
place and only records the migration in `bun_migrations`, which row access
allows.

Each migration is a Go file in [`internal/storage/`](../../internal/storage/),
named `<timestamp>_<name>.go`. The ones the release adds over the version you run
are the schema change to apply.

## How long startup may wait

`sql_migration_timeout_sec` (600 seconds by default) bounds a whole schema
migration run, including any wait for another replica that holds the
migration lock. It is a ceiling on a run that has stuck, not an expected
wait: a start whose schema is already current spends milliseconds of it.
When it expires, vx-cadno stops with an error naming the migration and this
setting.

That error is only useful if it arrives before whatever supervises the start
gives up, so the budgets are ordered, innermost first:

| Ceiling | Default | Bounds |
| --- | --- | --- |
| `sql_migration_timeout_sec` | 600s | one migration run, its lock wait included |
| the frontend's wait for the signer | 660s | the signer's whole initialisation: `sql_migration_timeout_sec` plus 60s, and never less than 180s |
| `TimeoutStartSec` in the [shipped systemd unit](../systemd.md) | 900s | the whole start, up to the listener accepting |

The rows are not added up: each binds only when the step it bounds has
stopped, so each needs to outlast only the row above it. If you raise
`sql_migration_timeout_sec`, the frontend's wait rises with it. Raise
`TimeoutStartSec` by the same amount in a drop-in. Otherwise systemd
kills vx-cadno before either can report.

Lowering it shortens the frontend's wait as well, but not below 180 seconds.
A healthy replica on a cold start against a shared store can wait out two of
another replica's locks, a minute each, before it generates the CA key. The
floor keeps a low migration budget from cutting that start off. The
filesystem backend refuses the setting, as it refuses every `sql_` key; it
runs no migration and no backfill, and its wait stays at 660 seconds.

The Helm chart's `startupProbe` allows 60 seconds by default, much less than
any of these. That window has to cover a migration too, so raise its
`failureThreshold` past `sql_migration_timeout_sec` for the first start of a
release that adds a migration on a large inventory. A migration cut off
part-way is retried from the start on the next one.

Two steps inside the signer's initialisation have no ceiling of their own:

- generating the CA key on a first start, when the key is a local one (RSA-4096
  by default);
- the index backfill, which reads and writes every stored certificate. It runs
  on the first start after [migrating between
  backends](migrating.md#migrating-between-backends), or after adding a digest to
  [`status_fingerprint_algorithms`](../configuration.md#status-fingerprints).

The backfill runs on every backend with a certificate index: SQL,
[etcd](etcd.md#etcd-backend) and [Redis](redis.md#redis--valkey-backend) (the
filesystem backend has none). It has to finish inside the frontend's wait. On a
fleet large enough that it might not, raise `sql_migration_timeout_sec` (and
`TimeoutStartSec`) for that start. Despite its name, the setting is accepted on
etcd and Redis for this reason: there it bounds no migration, and only sizes the
frontend's wait. The rows the backfill has written are kept, so a backfill that
is cut off continues on the next start.

## Keeping the database password private

A PostgreSQL or MySQL DSN usually carries the database password, and that
password fronts the store holding the CA key. Do not pass it with
`--sql-dsn`. Every local user can read a process's command line (`ps`,
`/proc/<pid>/cmdline`), and in Kubernetes anyone who can `get pods` can read it
too. In the default topology `vx-cadno` also re-executes itself for the
signer and the frontend with the same arguments, so the password is on show in
three processes. It logs a warning at startup when `--sql-dsn` carries one.

Use one of these instead:

- **`sql_dsn_file` / `--sql-dsn-file` / `VX_CADNO_SQL_DSN_FILE`**: the path to
  a file whose first line is the DSN. Surrounding whitespace is trimmed. Make
  it readable by the account `vx-cadno` runs as and nobody else: under the
  shipped systemd unit that is `root:puppet` with mode `0640`, as
  [running under systemd](../systemd.md) sets up the config file. In
  Kubernetes, mount the Secret as a file. The file is read when `vx-cadno`
  opens the database, not for each connection, so restart `vx-cadno` after
  changing the password.
- **`sql_dsn`** in the config file, which should then be readable by the
  same account only, as above.
- **`VX_CADNO_SQL_DSN`**. A process's environment is readable only by its own
  user and root, but child processes inherit it.

`sql_dsn` and `sql_dsn_file` are mutually exclusive, whichever of the config
file, environment or command line each comes from. Setting both is refused at
startup rather than one silently overriding the other.

`vx-cadno-ctl migrate` reads `sql_dsn_file` from its `--source-config` and
`--dest-config` files in the same way.

## SQL environment variables

The SQL backends share one set of config keys and environment variables:

| Config key | Env var |
| --- | --- |
| `storage_backend` | `VX_CADNO_STORAGE_BACKEND` |
| `sql_dsn` | `VX_CADNO_SQL_DSN` |
| `sql_dsn_file` | `VX_CADNO_SQL_DSN_FILE` |
| `sql_request_timeout_sec` | `VX_CADNO_SQL_REQUEST_TIMEOUT_SEC` |
| `sql_max_open_conns` | `VX_CADNO_SQL_MAX_OPEN_CONNS` |
| `sql_max_idle_conns` | `VX_CADNO_SQL_MAX_IDLE_CONNS` |
| `sql_migration_timeout_sec` | `VX_CADNO_SQL_MIGRATION_TIMEOUT_SEC` |
| `sql_tls_ca_file` | `VX_CADNO_SQL_TLS_CA_FILE` |
| `sql_tls_cert_file` | `VX_CADNO_SQL_TLS_CERT_FILE` |
| `sql_tls_key_file` | `VX_CADNO_SQL_TLS_KEY_FILE` |

The pool-tuning and TLS settings apply only to the networked SQL dialects;
SQLite ignores them.

`sql_max_open_conns`, when set to a non-zero value below 4, is raised to 4 and
the effective value is logged at startup. The distributed locks are
session-scoped (PostgreSQL advisory locks and MySQL `GET_LOCK` both bind to
their connection), so each lock held occupies a connection for its lifetime
while the work under it needs another. A `migrate` run nests three deep: the
bootstrap lock, the migration lock inside it, and the migration's own
statements. A smaller pool would deadlock, so the floor is not negotiable. Leave
the setting at 0 unless you have measured a reason to cap it.

That floor covers `migrate`; it does not size a busy replica. The requests that
retire a certificate are `Revoke`, `Clean`, and the renewal paths when they
retire the certificate they replaced. They take `subject:<name>` and then,
inside it, the cluster-wide `crl` lock. Each one in flight therefore wants three
connections at once: one per held lock, plus one for its own reads and writes. A
plain sign or CSR submission takes only `subject:<name>` and wants two.

The cost shows up when revocations overlap, such as when several admin clients or an
orchestration tool issue `PUT`/`DELETE /certificate_status/{subject}` for
*distinct* subjects at once. They queue one at a time on the single `crl` lock,
and each one holds its own `subject:<name>` connection for the whole of that
wait. Size the pool for the retirements you expect to overlap rather than for a
single request. `PUT /clean` is not that case: it processes its certnames
sequentially, so a bulk clean holds one subject lock at a time.
