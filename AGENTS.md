# AGENTS.md

Guidance for AI agents and human contributors working on **vx-cadno**, which
issues and revokes the X.509 certificates that OpenVox and Puppet agents and
servers use to authenticate to each other. It is written in Go.

This file is authoritative for repository conventions. Where it is silent, match
the surrounding code.

## Build, test, lint

The build system is [Mage](https://magefile.dev) (`magefile.go`), not Make or
Task. Invoke targets with `go run mage.go <Target>` or the `mage` binary:

| Command | What it does |
| --- | --- |
| `mage build:all` | Build `vx-cadno` and `vx-cadno-ctl` binaries |
| `mage build:dist` | Cross-compile all release tarballs (and `checksums.txt`) to `dist/` |
| `mage build:distVariant <name>` | Build one release tarball variant (e.g. `linux_arm64_fips`) into `dist/` |
| `mage build:packages` | Build the `.deb` and `.rpm` from the tarballs already in `dist/` (builds no binaries) |
| `mage build:unit <bindir>` | Render the systemd unit template for a bindir into `dist/` |
| `mage release:prepare <version>` | Open the version-bump PR that must precede a release tag — see [releasing](docs/development/releasing.md) |
| `mage test:unit` | Run the unit suite (all packages, coverage to `coverage.out`), under `-race` — needs cgo and a C compiler |
| `mage test:magefile` | Run the magefile's own build-tagged suite (invisible to `go test ./...`) |
| `mage dev:lint` | Run `golangci-lint` (gate; see `.golangci.yml`) |
| `mage dev:vulncheck` | Run `govulncheck` over each release variant and the magefile; fails on a vulnerability the code can reach unless `vulncheckAccepted` in `magefile.go` accepts that advisory for that scan target, and on an accepted one no longer found there (its own CI job, outside `dev:check`, since it reads vuln.go.dev). A FIPS variant is scanned only on a Linux host of its own architecture, so CI scans `linux_amd64_fips` and not `linux_arm64_fips`. CI runs it on a push to `main`, daily on `main` (keeping one tracking issue), and in the release tag gate |
| `mage dev:vulncheckSince <ref>` | The same scans over this tree and over `<ref>`, each under its own `go.mod` toolchain; fails only on a reachable finding `<ref>` does not have, or on an accepted entry this change made stale, and reports shared ones as warnings. CI runs it on pull requests against the merge commit's first parent; locally, pass the merge-base (`$(git merge-base origin/main HEAD)`) |
| `mage test:backendsPostgres` | SQL backend integration suite against PostgreSQL, under `-race` — needs cgo and a C compiler |
| `mage test:backendsMySQL` | SQL backend integration suite against MySQL, under `-race` — needs cgo and a C compiler |
| `mage test:backendsEtcd` | etcd backend integration suite (embedded etcd), under `-race` — needs cgo and a C compiler |
| `mage test:backendsRedis` | Redis backend full-stack bash TAP suite (Puppet topology) |
| `mage test:backendsRedisGo` | Redis backend Go integration suite (build tag `redis_integration`), under `-race` — needs cgo and a C compiler |
| `mage test:backendsOpenBao` | OpenBao Transit signer integration suite (build tag `openbao_integration`, `test/compose-backends-openbao.yml`) |
| `mage test:mixin` | Render the Jsonnet monitoring mixin, check its alerting rules with `promtool check rules` and `promtool test rules`, and refuse a published alert name or `_config` key it no longer has (skips without `jsonnet` or `promtool`) |
| `mage chart:lint` | Run `helm lint --strict` over the Helm chart, once per fixture in `charts/vx-cadno/ci/` |
| `mage chart:validate` | Lint the Helm chart, check every rendered fixture against the Kubernetes schemas, and strict-decode each rendered `config.yaml` against the server's schema with `go run ./test/chartconfig` (needs `helm` and `kubeconform`; caches the remote schemas under `.test-output/kubeconform-cache/`, which `mage dev:clean` removes) |
| `mage chart:schemaCache` | Print the path of that schema cache and a key for it, for CI to keep it between runs |
| `mage chart:test` | Assert what the chart renders, and that each precondition refuses what it claims to |
| `mage chart:version` | Assert `charts/vx-cadno/Chart.yaml` still tracks `internal/version` |
| `mage chart:package` | Package the Helm chart to `dist/vx-cadno-<version>.tgz`, as CI does before the publish workflow pushes it |

`golangci-lint` is pinned in CI (`.github/workflows/ci.yml`). Build it with the
repository's Go toolchain (`go install github.com/golangci/golangci-lint/v2/cmd/golangci-lint@<pinned>`);
a prebuilt binary compiled against an older Go can panic when analysing newer
language constructs.

Route all test artifacts (logs, coverage, results) to `.test-output/` (gitignored).
The one exception is `mage test:unit`'s coverage profile, `coverage.out`, which
CI reads from the repository root (gitignored by `*.out`).

## Testing: Ginkgo + Gomega only

**All tests in this repository use [Ginkgo](https://onsi.github.io/ginkgo/) v2
with [Gomega](https://onsi.github.io/gomega/) matchers.** This is a hard
convention — do not add plain `testing.T` test functions (other than the single
suite bootstrap per package), and do not introduce `testify` or any other
assertion library. The one legacy exception is `internal/signer/openbao`, whose
older plain `testing.T` tests run beside its Ginkgo bootstrap until
[#713](https://github.com/voxpupuli/vx-cadno/issues/713) converts them; they
are not a precedent.

### Suite bootstrap

Each test binary has **exactly one** `RunSpecs` entry point, conventionally in
`<pkg>_suite_test.go`:

```go
package ca_test // or `package ca` for white-box suites — see below

import (
	"testing"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
)

func TestCa(t *testing.T) {
	RegisterFailHandler(Fail)
	RunSpecs(t, "Ca Suite")
}
```

A test binary must contain **only one** `RunSpecs` call. Ginkgo's spec registry
is process-global, so `Describe` blocks declared in *either* the `<pkg>` (white-box)
or `<pkg>_test` (black-box) package compile into the same binary and run under
that single bootstrap. Never add a second `func Test…` that calls `RunSpecs`.

### White-box vs black-box

Choose the package declaration by what the test needs to reach:

- **Black-box** (`package foo_test`): the test exercises only the exported API.
  Preferred for behavioural tests. Existing examples: `internal/ca`,
  `internal/api`, `internal/metrics`, and the `internal/storage` service suite.
- **White-box** (`package foo`): the test must reach unexported identifiers
  (internal helpers, struct fields). Existing examples: `internal/signer`,
  `cmd/vx-cadno` (`package main`), and the `internal/storage` backend units.

A single package may contain both `foo` and `foo_test` test files; they share
the one bootstrap. Keep a test black-box unless it genuinely needs internals.

### Spec structure

```go
var _ = Describe("Subject", func() {
	var (
		tmpDir string
		subj   *Thing
	)

	BeforeEach(func() {
		var err error
		tmpDir, err = os.MkdirTemp("", "vx-cadno-test")
		Expect(err).NotTo(HaveOccurred())
		subj = New(tmpDir)
	})

	AfterEach(func() {
		Expect(os.RemoveAll(tmpDir)).To(Succeed())
	})

	It("does the thing", func() {
		Expect(subj.Do()).To(Equal("expected"))
	})
})
```

Conventions:

- Group related behaviour with nested `Describe`/`Context`; one assertion theme
  per `It`. `Context` descriptions read as conditions ("when the CA has expired").
- Use `DescribeTable`/`Entry` for table-driven cases instead of in-test loops.
- Per-spec setup/teardown belongs in `BeforeEach`/`AfterEach` (or `DeferCleanup`),
  never in package-level `var` initialisers — specs must be isolated.
  `Ordered`/`BeforeAll` is a standing exception for one container, the
  `Authorisation baseline` table in `internal/api/authbaseline_test.go`, which
  states its own case: a shared RSA key pool that would otherwise cost minutes
  per spec, and `ContinueOnFailure` (which needs `Ordered`) so a change reports
  every cell it moves rather than the first. Another one needs a reason of that
  kind rather than convenience — a fixture that merely replays cached PEMs is
  affordable per spec, as the configuration-axes block below it and
  `auth_test.go` both show.
- Mutating process state: prefer hermetic alternatives. When a test must set an
  environment variable, use `GinkgoT().Setenv`, or save and restore it in
  `BeforeEach`/`DeferCleanup` so it never leaks into sibling specs (Go's bare
  `t.Setenv` needs a `*testing.T`, which Ginkgo nodes do not have; `GinkgoT()`
  supplies the same save-and-restore semantics). Do not rely on tests running
  serially.
- A spec that shells out to `git` — or to anything that may itself run `git`, a
  hook script included, which is where this was missed twice — must build its
  environment by *stripping*
  `GIT_*` from `os.Environ()`, never by appending to it. git exports `GIT_DIR`,
  `GIT_WORK_TREE`, `GIT_INDEX_FILE` and `GIT_OBJECT_DIRECTORY` to the hooks it
  runs, and they outrank `cmd.Dir` — so under the pre-push hook an inherited
  environment makes the fixture operate on the real repository. This has already
  cost one branch: see `fixtureEnv` in [`magefile_chart_test.go`](magefile_chart_test.go).
  A hook is the only thing that leaks that environment naturally, so a spec has
  to plant it deliberately to be covered — see the decoy repository in the same
  file, which is what makes this class visible to `mage test:magefile` and CI at
  all. Without one, neither can reproduce it.
- Prefer `Eventually(...).Should(...)` over `time.Sleep` for asynchronous
  conditions; sleeps make the suite flaky on loaded CI runners.
- Keep negative and edge cases first-class: every security-relevant branch
  (rejection paths, tamper detection, auth denial) needs an explicit `It`.
- `internal/api/authbaseline_test.go` is the recorded authorisation baseline:
  every client class against every covered route, as the middleware behaves
  today. A change that deliberately alters who may reach an endpoint updates the
  affected row, records the responsible change in `changedBy`, and refreshes
  that row's `fingerprint` — all in the same commit, in that order (the suite
  withholds the digest you need while `changedBy` is empty).

  Each row also carries a `baseline` digest of its originally committed
  outcomes. Do not edit it: no legitimate change to an existing row touches a
  `baseline:` line, which is what makes one in a diff worth stopping on.

  Two cases the above does not cover. A *new* row needs **both** digests, not
  just one: add its name to `expectedRoutes`, write `baseline: ""`, and run the
  suite, which prints a paste-ready `fingerprint`/`baseline` pair. Leave
  `changedBy` empty — a new row has not moved, and attributing it from birth
  permanently retires its baseline check. "Do not edit `baseline`" applies from
  its second commit onwards.

  Adding or removing a *client class* re-digests every row, so that commit sets
  `changedBy` on all of them naming the class, even though no authorisation
  behaviour changed. Note what that costs: an attributed row's `baseline` is
  never compared again, so a class change retires the baseline layer repo-wide.
  Such a commit also updates `expectedClientClasses`, gives the class a property
  function in the fixture-property spec, and records its outcome on every row —
  the suite enforces all three, but only after the digests stop it first.

  The suite cannot judge whether an attribution is *accurate*, nor whether a
  fixture still means what its class name says; reviewers should.
  `docs/api.md#authorization-tiers` publishes the tier assignment to operators,
  so update it when a change moves a route between tiers — it is a tier table,
  not this matrix, and most cells here have no counterpart there.
- `internal/api/authseam_test.go` is the second structural gate in that package,
  and it no longer covers only that package. It parses the non-test files of
  every package in `guardedPackages` — `internal/api`, `internal/certstore`
  and `internal/certstore/certconfig` today — and fails if any of them names `AuthGrant`, `PpCliAuth`,
  `GenerateOptions` or `GenerateWithOptions`: the in-process seam for minting a
  `pp_cli_auth` credential, which the CSR path deliberately strips so that no
  request can ask for one. If it fires, revisit the security argument in
  `internal/ca/authgrant.go` before touching the gate. Renaming any of those
  identifiers breaks the compile-time bindings at the top of
  `authseam_test.go`: update
  the bindings and the `forbidden` map together, and do not delete either to
  restore the build.

  A package that imports `internal/ca` must be in `guardedPackages` or in
  `exemptPackages` with a reason, and a sweep in the same file fails if it is in
  neither — an enumeration nobody re-derives is how a gate like this goes
  quietly green. Adding an issuance surface means adding it to one of those two
  lists, not leaving it out of both.
- `internal/api/contract_test.go` is the third: the Puppet CA API contract,
  which checks vx-cadno's responses against ones recorded from OpenVox Server
  under `internal/api/testdata/contract/`. Never hand-edit that directory;
  change `test/contract/record` and re-record, as
  [docs/development/testing.md](docs/development/testing.md#the-puppet-ca-api-contract)
  describes (the recorder's own suite fails when the fixtures no longer match
  its `cases()`). A change that alters a response either matches OpenVox Server
  or adds an exception, with its reason, to `contractExceptions` — and
  describes it in `docs/api.md#differences-from-openvox-server` in the same
  commit. Fixing a difference fails the suite until its exception is removed,
  which is the point; amend that section in the same commit. One bullet there
  can cover several exceptions, so remove it only when none is left.

### Integration suites (build-tagged)

Backend integration tests are gated behind Go build tags and live in the same
package as the unit tests. Preserve the tag on conversion; the `Describe` blocks
register into the package's existing suite under that tag:

```go
//go:build etcd_integration

package storage

var _ = Describe("etcd backend", func() { /* … */ })
```

The build tags in use are `etcd_integration`, `redis_integration`,
`postgres_integration`, `mysql_integration`, and `openbao_integration`. Each backend integration suite
must be reachable from a `magefile.go` `Test.Backends*` target so it runs in CI;
a build-tagged suite wired to no target is dead code.

## Locking and concurrency

Any change that reads or mutates shared CA state (certificates, CSRs, the CRL,
the inventory, in-memory caches) must follow
[docs/development/locking.md](docs/development/locking.md). The short form:

- Mutations serialise on cluster-wide named locks via `StorageService.WithLock`
  (`bootstrap`, `crl`, `subject:<name>`, `hmac-key`); the check that justifies a mutation
  must run inside the same lock as the mutation. Backend-internal locks taken
  directly via `Backend.AcquireLock` (e.g. the SQL backends'
  `sql-schema-migrate`) are a second recognised pattern — see locking.md for
  when each applies.
- **A revocation always goes before background work on `crl`** (#347).
  Scheduled work whose timing is approximate — expiry pruning, the CRL and
  chain refreshes, the `crl_chain.urls` merge, the delayed-supersession
  sweep — takes `crl` through
  `StorageService.WithLockYielding` (in the CA, `withCRLLockYielding` or
  `CA.sweepStep`), in holds bounded by `sweepStepBudget`, and never derives a
  detached context inside the lock. Work an operator or a correctness path is
  waiting on keeps plain `WithLock` however it is scheduled; the managed
  certificate rollback runs on a timer and is one, and operator calls such as
  `ReissueCRL` keep it even though they revoke nothing. Work a client waits on
  at request volume that revokes nothing (recording a supersession, which every
  agent renewal does) takes `WithLockNeutral`, neither going first nor
  yielding. The priority holds within one process only. Rule 13 in locking.md
  has the detail.
- **One running instance, unless the backend has distributed locking.** A
  backend without it permits exactly one, because nothing reconciles the serial
  index, OCSP cache and cached CRL each process holds. `StorageService.
  AcquireInstanceLock` takes a store-wide `store-instance` lock for the life of
  the process, gated on `SupportsDistributedLocking` — **on the capability,
  never on a backend name**, so a new backend inherits the right behaviour. It
  is taken *outside* `WithLock` and never reaches a cross-node lock. Two things
  to keep right when touching it: release it after closing the backend, not
  before; and take it once per *instance* — the launcher forks children that
  open the store for themselves, so a lock taken per process deadlocks the
  default topology against itself.
- Read-only paths must **not** take `WithLock` — they use in-memory caches and
  read locks only.
- On `filesystem` and `sqlite` a lock name also derives a lock *filename*
  (`sha256(name).lock` under the operator's store), so adding one creates a file
  in every operator's cadir and the mapping is protocol too.
- On `postgres` and `mysql` a lock name derives a *key* in a partitioned space,
  and a new singleton name **that can reach a SQL backend** must be registered
  in `reservedLockOrdinals` (`internal/storage/sql.go`) or it lands in the
  hashed half. "Can reach a SQL backend" is the test, not "is a singleton": a
  name only a non-SQL backend takes must *not* be registered, since that would
  claim a key nothing uses. The ordinals and the
  derivation are protocol; changing either needs a full cluster restart, not a
  rolling one, and from v1.0.0-beta2 a major release
  ([what the version number promises](docs/development/releasing/versioning.md#what-the-version-number-promises)).
- Lock ordering is `subject:<name>` → `crl` → `c.mu`, plus `bootstrap` → `crl`
  on the CA-import path and `bootstrap` → `hmac-key` on the migration path; all
  are one-way and `bootstrap` is never held with a subject lock. Lock names are a
  stable cross-replica protocol — never invent or rename one casually, and from
  v1.0.0-beta2 renaming one, or changing which named lock guards a mutation, needs a
  major release.
- Holding two *different* named locks at once is protocol as well, not just the
  names. Such a pair must appear in locking.md's **Lock ordering** section and
  in `allowedLockNesting` (`internal/ca/lockorder_test.go`), added together, and
  from v1.0.0-beta2 reversing a listed pair's order needs a major release. A
  spec catches an unlisted pair *when it drives the caller that takes it* — it
  drives a minority of them, so a green suite is not confirmation you had
  nothing to add. One documented exception: `bootstrap` → `hmac-key` is taken
  only by `MigrateService`, in `internal/storage`. `allowedLockNesting` keys
  pairs by lock name rather than (store, name), so that path is out of its scope
  by design — locking.md carries it in prose and the table must not gain it.

## File permissions: create narrow, never correct

**A file that can contain key material is never created with world access, and
vx-cadno never changes the mode of an existing file in place.** A file it
rewrites is replaced by a new one, at the mode its kind sets and owned by the
user running vx-cadno.

Two halves, and both matter:

- **Creation.** Anything holding key material is created with no world bits and
  otherwise follows the operator's umask, where the umask applies at all. The
  private-key writes pass `FilePermPrivate` (0600) explicitly; the SQLite
  database is created by `createSQLiteDatabase` with `O_EXCL` at
  `sqliteFilePermCreate` (0660) before the driver opens it, because SQLite fixes
  the `-wal`/`-shm`/`-journal` modes from the database at creation and never
  revisits them. `AtomicWriteFile` and `AppendLine` set the mode on the
  descriptor *after* creating it, so for those two the blob kind decides the
  mode outright and the umask does not narrow it either — with one exception
  the code names and this rule has to as well: `AppendLine`'s fallback for a
  dangling symlink creates through the link with no chmod, at the umask. The
  umask-narrows rule above is about the paths that pass a mode to `O_CREATE` —
  the SQLite database and the private-key writes, and the same-host lock files
  and their directory (`lockFilePerm`, `lockDirPerm`), which hold no key
  material but follow the same rule for the reason the #493 paragraph below
  gives.
- **Never correcting.** No `chmod` of an existing file in place, no `chown`, ever. Group
  access is legitimate — a Kubernetes `fsGroup` ORs it back into the volume at
  every mount, so a store that arrives group-accessible did so without the
  operator doing anything — and `chmod(2)` needs ownership, so tightening would
  fail EPERM wherever the uid has changed since the file was written. An earlier
  revision of the change that became this policy held a chmod primitive, and
  every defect five review rounds found existed because of it — the issue (#351)
  asked for the exposure to be fixed and said nothing about how, so it is the
  revision that is the lesson here.

  Do not extend that reasoning into a claim that group access on the data
  files makes an arbitrary-uid platform work. Such a restart also has to
  reacquire the same-host locks, and for as long as their files were created
  0600 in a 0750 directory it failed there whatever the data files allowed.
  Since [#493](https://github.com/voxpupuli/vx-cadno/issues/493) they are
  `lockFilePerm` (0660) in a `lockDirPerm` (0770) directory, ceilings the umask
  narrows like the database's, and `sql_sqlite_perms_test.go` pins the two
  together. Even now it holds only for state in the SQLite database and its
  locks, and only under a umask that keeps group write: every private key
  written as a file (`ca_key_file`, `private/`) is 0600 whatever the umask. The
  claim that the data files' group bit was enough was in this section, in
  `internal/storage/sql.go`, in `backend.go`, in
  `filesystem.go`, in `docs/storage-backends.md` and twice in
  `internal/storage/sql_sqlite_perms_test.go`, and was wrong in all seven —
  which is the more useful lesson: a rationale swept into every site that
  mentions a mode is a rationale no single review will catch. The sweep that
  withdrew it first reported five, because it excluded `_test.go` files and then
  read its own result as complete. A comment in a spec states the contract the
  spec defends, so it is documentation: sweep it with the rest.

What replaces correction is a check: `StorageService.CheckKeyPermissions` judges
every file under the local private-key directory, every path a backend declares
through the optional `KeyFileLister` capability, and any path the caller names.
World access refuses startup; group access is reported and tolerated; a path
whose mode cannot be read refuses separately, and the
`insecure_allow_world_readable_keys` opt-out deliberately does not cover it.

A new writer of key material owes an explicit mode. A new check does not owe a
chmod.

## Logging: `log/slog` only

**Non-test code logs through `log/slog`.** This is a hard convention — do not
introduce `logrus`, `zap`, `zerolog`, `hclog`, `go-logr` or any other logging
library, and do not implement your own `slog.Handler`.

The reason is a security property, not taste. `slog`'s `TextHandler` and
`JSONHandler` escape control characters in every position — message, attribute
key, attribute value, group name, group-prefixed key and slice element — so a
newline in a certname cannot terminate a record and forge a second log entry.
That is why CodeQL's `go/log-injection` rule is excluded in
[.github/codeql/codeql-config.yml](.github/codeql/codeql-config.yml): the query
models sinks rather than handlers, and would otherwise report every untrusted
value reaching a log call, for ever. The exclusion is sound only while this
convention holds.

Two guards back it up, and neither is complete on its own:

- `.golangci.yml`'s `only-slog-logs` depguard rule denies the known unescaped
  logging libraries. It is a **denylist** — an unlisted library, or an
  `slog.Handler` written in this tree, passes lint. That gap is why this
  section exists.
- `cmd/vx-cadno/main_test.go` ("control characters in logged data cannot
  forge a second entry") pins the escaping behaviour itself, so a stdlib
  regression fails CI.

The server installs its default logger in one place, `setupLogger`, which
wraps the handler with `.With(metrics.RoleLabel, role)`, so every record names
the process that wrote it (`docs/configuration.md#log-output`, which operators
filter on). The signer's stderr fallback in `openSignerLog` applies the same
`.With` itself. A new place that installs a logger, or a new offline subcommand
that logs into the server's logfile, passes a role too: add it to the role table
in that docs section and to `everyRole` in `cmd/vx-cadno/logrole_test.go`.

Output that is operator-facing but not `slog` — such as
`internal/storage/migrate.go`'s `Logf`, which the CLI writes straight to stderr
— gets no escaping from anything. Format values that have not passed
`ca.ValidateSubject` with `%q` there — including values decoded from a server
response, which nothing re-validates. `import-cert`'s summary lines are the
worked example, and `cmd/vx-cadno-ctl/importcert_test.go` pins them.

**The rule of thumb: if the value came from outside this invocation — a server
response, or a certificate found in the cadir — quote it.** `import-cert`'s
summary, `checkHTTP`'s error body, a refused redirect's target and
`sign --all`'s list are all quoted
because the *server* chose theirs, and `setup`'s CN line because it reports a
subject read back off whatever certificate is already in the cadir. Each has a
spec that fails if the quoting is removed. The last needs two, because `setup`
prints that line from either of two branches and a spec reaches only one of
them: in `cmd/vx-cadno-ctl/setup_test.go`, "quotes a subject read off disk so
it cannot forge a line" seeds an existing CA and so pins the load branch, and
"names the subject of the CA it has just created" pins the bootstrap branch.
Dropping either `%q` fails one of the two and neither fails the other.

Worded on provenance rather than on who chose the value, because the operator's
own flags are values this process did not choose either, and those are out of
scope — see the first exception below. A server response is the commonest thing
arriving from outside but not the boundary: a CA certificate sitting in the
cadir has passed `ca.ValidateSubject` no more than a decoded response body has,
which is what the paragraph above actually keys on.

Two kinds of unquoted output are deliberately left alone, for two *different*
reasons:

- **The `sign` / `clean` / `revoke` single-value confirmations** echo the
  operator's own `--certname` / `--serial` input, so there is no untrusted
  value to escape. Not "escaping declined" — out of scope.
- **`generate`'s certificate output** (`fmt.Print(result.Certificate)`) is the
  PEM itself on stdout, while its human-readable line goes to stderr. That
  split is a contract — `vx-cadno-ctl generate … > cert.pem` must yield a
  usable file — so quoting would corrupt every consumer that redirects. This
  convention covers operator-facing *messages*; that is data.

`list`'s status table used to be a third exception, on the grounds that
quoting would wreck its column alignment. **That reason was false** —
`printTable` derives its width from the strings it is given, so quoting before
the row is built leaves the columns correct — and the table is now quoted like
everything else the server chose. `cmd/vx-cadno-ctl/list_test.go` pins both
the escaping and the alignment, so the exemption cannot return on a rationale
that does not hold.

## Outbound HTTP: `internal/httpclient`

A feature that fetches from URLs the operator configures takes an
`http_config` block (`config.HTTPClientConfig`) and builds its client with
`httpclient.New`, rather than constructing an `http.Client` of its own. Three
clients predate the rule or fall outside it and keep their own: the OpenBao key
provider, which has its own `openbao.*` TLS settings, and the two that talk to
this CA itself — `vx-cadno-ctl` and the server's `healthcheck` subcommand.
One builder is what makes its rules hold for every request: at most
`MaxRedirects` redirects and never from https to http, credentials applied per
request so that net/http drops them on a redirect to anything but the original
host or a subdomain of it, credentials read from files only, and every file
read through `internal/boundedfile`, so a hung mount fails a request rather than
wedging its caller.

`http_config` is modelled on Prometheus's `<http_config>`
(`github.com/prometheus/common/config.HTTPClientConfig`), and is a subset with
deliberate differences, which `docs/configuration.md` lists. **Before adding a
field, read the Prometheus type and give the field its name and shape wherever
the two overlap in function**, so that an operator who knows one can write the
other. Add the difference to the docs table if it behaves differently. An inline
credential stays out: the configuration is often a ConfigMap, and the
`*_file` forms are the ones the chart never has to refuse.

## Describing the project: not "a CA"

vx-cadno is not a general-purpose certificate authority, and operator-facing
text never calls it one. It issues and revokes the X.509 certificates that
OpenVox and Puppet agents and servers use to authenticate to each other. That
covers documentation, help, error and log messages, package and chart text, and
mixin descriptions. "CA" carries a meaning to some readers that this project
does not take on.

- The program is "vx-cadno", "it" or "every replica". It is never "the CA",
  "this CA", "the CA server" or "certificate authority". Avoid bare "the
  server" in text you write or touch, which reads as OpenVox Server.
- X.509 objects and roles keep their names: "the CA certificate", "the CA
  key", "CA bundle", "the parent CA", "an external root". So do Puppet's and
  OpenVox's own terms and the compatibility framing around them: "the Puppet
  CA API", `/puppet-ca/v1`, "a drop-in replacement for the OpenVox/Puppet
  Server CA", `cadir`, `ca_server`.
- **Issuer sense is not program sense.** Where text says which certificates
  are trusted, renewable, granted admin, valid for serving or lost on
  deletion, or which CRL counts as the deployment's own, the test is a
  signature against the CA certificate. That also covers whatever OpenVox
  Server signed with the same key before a migration. Write "signed by the CA
  certificate" or "issued under the CA certificate", and "the CA certificate's
  own CRL"; never "issued by vx-cadno" or "vx-cadno's own CRL", which are
  narrower and false for a migrated estate.
- Operator-facing strings follow this wherever they live, `internal/ca`'s
  error and log messages included. Go comments, spec names, the `internal/ca`
  package name, the `ca_*` configuration keys and the contributor docs under
  `docs/development/` are not swept for it: fix them when you touch them for
  another reason, and keep any message they quote in step with the code.

## Compatibility contracts (do not rename)

vx-cadno is a drop-in for the OpenVox/Puppet Server CA. The following
identifiers are contracts and **must not** be rebranded. Some are preserved for
compatibility with OpenVox/Puppet Server; the rest are this project's own
published names, which existing deployments are bound to just as firmly:

- HTTP route prefix `/puppet-ca/v1`
- Environment-variable prefix `VX_CADNO_` (and `VX_CADNO_CTL_` for the CLI)
- Prometheus metric namespace `vx_cadno_`
- Storage key prefixes `puppet-ca`, the default `etcd_key_prefix` and
  `redis_key_prefix`
- Config-file location `/etc/vx-cadno`

These are the names; the whole public API that semantic versioning covers from
v1.0.0-beta2 is declared in
[versioning.md](docs/development/releasing/versioning.md#what-the-version-number-promises).
From v1.0.0-beta2, a breaking change to anything that declaration covers (whatever the
documentation tells an operator to depend on, not only what its list names)
needs a new major version, except as its security-fix reservation allows.

The project was renamed to vx-cadno before v1.0.0-beta2
([#738](https://github.com/voxpupuli/vx-cadno/issues/738)), the one sanctioned
exception, and the names above are the new ones. That is not a precedent:
from v1.0.0-beta2 they hold as the declaration says. The Puppet-compatibility
names (`/puppet-ca/v1`, the `puppet-ca` storage prefixes, the `puppet_ca_*` SQL
tables, the Puppet cadir layout) were never part of it and stay.

## Helm chart

The chart in `charts/vx-cadno/` releases in lockstep with the binaries: its
`version` and `appVersion` are both the `internal/version` constant. Four
places parse those two lines (`mage chart:version`, the shared
`verify-release-tag` action, the pre-push hook, and the publish workflow, which
keys its main-vs-tag decision on the version) and `mage release:prepare`
rewrites them together — so never hand-edit one of the version lines on its
own, and never assume a chart version is `-dev` just because it has a hyphen.

The chart deliberately does **not** enumerate the server's settings as values.
`config` is written verbatim to `/etc/vx-cadno/config.yaml`, and the
convenience blocks (`tls`, `ca`, `metrics`, `kubernetesExport`, …) do the
Kubernetes wiring *and* set the config keys pointing at it, deep-merged with
`config` winning. Adding a server setting to `docs/configuration.md` therefore
needs no *values* change, and adding a value that duplicates one is a
regression. It does need one thing: a commented-out default with a one-line
explanation in the `config:` example block in `values.yaml`, so an operator
reaching for the passthrough can see the setting exists and what its default
assumes. The reference material stays in `docs/configuration.md`, which is what
keeps the two from drifting.

This applies to settings added from here on. The example block also carries
older entries that are illustrative *values* rather than annotated defaults
(`storage_backend: postgres`, `leaf_key_algo: ecdsa`), and settings documented
before this rule that are absent from it altogether. Bringing those into line is
not a prerequisite for adding a setting, and the two styles sitting side by side
is expected until someone sweeps the block deliberately.

The one exception is a setting that can hold a credential inline. `config`
lands in a ConfigMap, so `vx-cadno.validate` refuses every such key it lists
in `$credentials`; a new one needs adding there, with a reject case in
`chart:test`. `chart:test` enforces that for any key in `internal/config`,
where `config.ServerConfig` and the blocks it embeds are declared, whose yaml
tag names a password, passphrase, secret, token, credential or DSN
(`inlineCredentialKeys` in `magefile.go`). It does not scan `managed_certs`,
`serving_cert`, `kubernetes_export` or `file_export`, which are typed from
`internal/certstore/certconfig`, `internal/k8sexport/exportconfig` and
`internal/fileexport/fileexportconfig`: a credential added to one of those needs
its refusal and reject case written by hand. A magefile spec fails when a credential-shaped key appears there, as a
reminder, but it cannot check that the refusal was written. The
`inlineCredentialKeys` scan reads tag names, not paths:
a key in a nested block such as `openbao` still fails the check, but needs a
`dig` for its path in `vx-cadno.validate` rather than a top-level entry, and
a reject case naming that path (`config.openbao.<key>: set …`). A
credential named otherwise, or declared outside `internal/config`, it cannot see,
and the chart would render it in clear text without a word.

Every fixture under `charts/vx-cadno/ci/` is linted and schema-checked in CI,
and the `config.yaml` it renders is strict-decoded against the server's schema
with `config.DecodeStrict`, so a key the server does not declare, or a value it
cannot decode into the field's type, fails there first. Values the server
refuses after decoding (a negative `leaf_backdate_sec`, a `managed_certs` entry
that fails validation) are not checked there. A new template branch needs a fixture that exercises it, or it is untested —
and schema validity is not correctness, so anything a reader has to *trust*
(tag resolution, merge precedence, which kind a value selects) needs a case in
`chart:test` as well.

Every string a template interpolates into a manifest goes through `quote`
(`printf "%s-suffix" $name | quote` for a composed one), because Kubernetes
decodes YAML 1.1 and an unquoted `on`, `yes` or `0123` arrives as another type.
Numbers and booleans the API needs typed stay unquoted. A new free-form value
also owes a sentinel in the `chart:test` case "interpolated strings are quoted
so YAML cannot retype them", which is the only thing that notices a missed
`quote`.

`vx-cadno.backendKind` mirrors `storage.ParseBackendKind` spelling for
spelling, and `mage dev:check` compares the two
(`verifyChartBackendAliases`). Change both together: a spelling the chart
lacks fails open, because every refusal keyed on the backend matches by kind.

Preconditions live in one place, the `vx-cadno.validate` helper, and are
checked from `deployment.yaml`. When a value combination would render something
a cluster silently mishandles — a route to a port that does not exist, a
binding to the `default` ServiceAccount — `fail` at install time with the
remedy in the message, rather than rendering it. Each one needs a matching
reject case in `chart:test`. A precondition that has to read the cluster goes
through `vx-cadno.clusterDeployment`, the chart's one `lookup`, which a case's
`cluster` field replaces: `helm template` never reaches a cluster, so without
it the case could not fire. It fetches one Deployment by name, so it needs
only the `get` that `helm upgrade` already holds; a lookup that lists would
need `list` from everyone who installs the chart.

## Commits

- Imperative subject ≤ 72 chars; body explains *why*.
- Stage files by name; never `git add -A`. Review `git diff --staged` first.
- Commit at logical checkpoints, not one big drop.
- Sign every commit: `main`'s ruleset requires a signature GitHub verifies on
  each one, and the pre-push hook refuses a commit that has none. See
  "Submitting changes" in [CONTRIBUTING.md](CONTRIBUTING.md#submitting-changes).
