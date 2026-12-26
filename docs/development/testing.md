# Testing

This page is for contributors; the other maintainer pages are listed in the
[development documentation](README.md). It describes the test suites and the
container and compose topologies they run in.
For build and lint conventions and the common `mage` targets, see
[`AGENTS.md`](../../AGENTS.md) (`mage -l` lists every target); for a contributor
overview, see [`CONTRIBUTING.md`](../../CONTRIBUTING.md).

## Common targets

```bash
# Run all unit tests (with coverage, under -race; needs cgo and a C compiler)
mage test:unit

# Run the magefile's own suite (build-tagged; not covered by `go test ./...`)
mage test:magefile

# The static CI gate: formatting, go.mod tidiness, vet, lint (skipped without golangci-lint), drift checks
mage dev:check

# Scan for known vulnerabilities the code can reach (needs network; CI runs it too)
mage dev:vulncheck

# The same scan, failing only on what your branch adds, as CI does for a PR
mage dev:vulncheckSince "$(git merge-base origin/main HEAD)"

# Run integration tests using the compose stack
mage test:integCompose

# Run the full OpenVox stack (CA TLS + OpenVox Server + OpenVoxDB with PostgreSQL + agent)
mage test:puppet

# The same stack against a FIPS build (GOEXPERIMENT=boringcrypto)
mage test:puppetFIPS

# Run k6 load tests (correctness + throughput + saturation) via compose
mage test:bench
```

`dev:vulncheck` reads the advisory database live, so its verdict can change on a
tree nobody changed. CI therefore runs it in four places, each failing on a
different thing:

- **On a pull request**, the job runs `mage dev:vulncheckSince HEAD^1`: the
  same scans over the merge commit CI checks out and over its first parent,
  the base as the merge saw it.
  - It fails only on a reachable advisory the PR adds, keyed by advisory,
    module and package, so a PR that adds or downgrades a dependency into a
    vulnerability fails and a PR that merely sits open while an advisory is
    published against `main` does not.
  - Advisories the base already reaches are warnings, annotated on the run and
    listed in its job summary, and those the PR removes are listed as fixed.
  - Each side is scanned under the Go toolchain its own `go.mod` names, since
    govulncheck judges standard-library advisories by the toolchain's version:
    a toolchain bump shows them as fixed.
  - To reproduce a PR's verdict locally, compare with the merge-base rather
    than `main`'s tip, which may have moved on:
    `mage dev:vulncheckSince "$(git merge-base origin/main HEAD)"`.
  - A stale accepted entry fails the PR only if the base still reaches what it
    accepts, so the PR is what removed it; one stale on the base too (a
    database change, say) is a warning here and fails the scans of `main`.
- **On a push to `main`**, the full `mage dev:vulncheck`, which the release
  gate's *CI success* includes.
- **Daily on `main`**,
  [`vulncheck-schedule.yml`](../../.github/workflows/vulncheck-schedule.yml)
  runs the full scan and keeps one tracking issue (labelled `ci`, found by a
  marker in its body) in step: opened or rewritten while something fails,
  closed by the first clean run, and left alone when the scan itself could not
  run.
- **On a release tag**, the shared verify gate runs the full scan again on the
  tagged commit, so an advisory published since that commit's push run still
  stops all three publishing workflows.

The full scan exits 3 when a scan finds a vulnerability the code can reach
(and `dev:vulncheckSince` when one is new): a newly published advisory, listed
under `Reachable:` in the job log with `FAILS` beneath it. Any other failure
exits 1: a scan that could not run, such as vuln.go.dev being unreachable
(rerunning the job is the first step), output it cannot read, a base it cannot
export or scan, or an accepted finding no longer reachable. For an advisory,
the fix is to bump the affected module, or the Go toolchain for a
standard-library advisory (Renovate's "Go toolchain" group).

When no fixed release exists, or the advisory cannot affect what a scan covers,
the maintainers can accept it in `vulncheckAccepted` in `magefile.go`: the
advisory's ID, the one scan target it is accepted in (a release variant's name,
or `magefile`), and the reason. An accepted advisory still fails in every other
target, and an entry whose advisory is no longer reachable in its target fails
the scan until it is removed, so the list cannot outlive the reason for it. The
exception is a target the host cannot load: an entry for it is logged as not
checked and judged neither way. CI's linux/amd64 runner cannot load
`linux_arm64_fips`, so CI would neither apply nor retire an entry for that
variant. Imported-only and module-only findings are listed but never fail, so
they are never accepted.

`test:unit` runs under `-race`. Several specs exist only to prove concurrency
guarantees — the storage lock serialising CA bootstrap and key creation, the CRL
cache, the API's in-flight bookkeeping, the systemd notification path — and
without the race detector they can
pass over a genuine data race. The race detector needs cgo, so the target sets
`CGO_ENABLED=1` and a C compiler has to be installed — see
[Prerequisites](../../CONTRIBUTING.md#prerequisites). It takes more wall clock
than the same run without it.

## Container / Compose topologies

A test runtime image (`test/Dockerfile.run`) and `test/compose.yml` are provided for development and integration testing.
That image is the *fixture* image, separate from the published ones: it carries the packages the suites
invoke rather than the ones `vx-cadno` needs to run. See
[the command contract for the fixture image](testing/container-guards.md#fixture-image-command-contract).

```bash
# Build images and run the full integration test suite
mage test:integCompose

# integCompose + concurrency/correctness tests (DO_LOAD=true)
mage test:loadCompose

# k6 load test suite: correctness, throughput benchmarks, saturation ramp
mage test:bench

# Full OpenVox stack: CA (TLS) + OpenVox Server + OpenVoxDB with PostgreSQL + agent
mage test:puppet
```

Each compose file under `test/` names its own project: `vx-cadno-` and then
the suite, as in `vx-cadno-puppet`. Before v1.0.0-beta2 the prefix was
`openvox-ca-`, so a stack or volume a run left behind under that prefix is one
no target will now tear down. List any with
`docker compose ls --all` and remove each once with
`docker compose -p <name> down --volumes` (podman compose takes the same).

`test:integCompose` and `test:loadCompose` use `test/compose.yml`, the canonical integration test suite. It runs two containers on an isolated network (vx-cadno + test-runner) and exercises most of the API in TAP format across 21 test groups:

| Group | Coverage |
| --- | --- |
| 1 | Endpoint smoke tests (health probes, CA cert, CRL, 404s, expirations) |
| 2 | Full CSR lifecycle: submit → sign → verify → revoke → re-register refused (400) → clean → re-register; issue #8 assertions (no Netscape Comment OID, random serial ≥16 hex digits, CRL Distribution Point present, `authorization_extensions` field, CSR deleted after signing) |
| 3 | `vx-cadno-ctl sign --all` (bulk signing) |
| 4 | `POST /generate` (server-side key+cert generation) |
| 5 | `GET /certificate_statuses?state=` filter; `vx-cadno-ctl list / list --all` |
| 6 | `cert_ttl` custom validity via `PUT /certificate_status` |
| 7 | `subject_alt_names` field in status responses |
| 8 | Rejection (400) when the CSR CN does not match |
| 9 | Error cases: invalid subjects, bad JSON, duplicate CSR for a signed certificate (400 with OpenVox Server's body), `BasicConstraints CA:TRUE` rejection (409) |
| 10 | `PUT /clean` bulk revoke+delete: success, not-found, and error buckets |
| 11 | Protocol features: bare paths, `/puppet-ca/v1/` prefixed paths |
| 12 | `vx-cadno-ctl` offline subcommands: `setup` (bootstrap new CA) and `import` (external CA cert/key/CRL) |
| 13 | `POST /sign` and `POST /sign/all`: the bulk signing API over HTTP |
| 14 | Concurrency / load tests (opt-in via `DO_LOAD=true` / `mage test:loadCompose`) |
| 15 | OCSP: good/revoked status, nonce handling, cache invalidation on revoke, malformed request (400) |
| 16 | Autosign modes: `true`, glob-pattern file, executable plugin |
| 17 | Config drivers: env vars, config file |
| 18 | `pp_cli_auth` mTLS: the admin credential is minted offline with `vx-cadno generate --pp-cli-auth` before any server starts; Phase 1 bootstraps the remaining certs (loopback HTTP); Phase 2 asserts the pp_cli_auth cert reaches admin endpoints while a plain cert is denied |
| 19 | `vx-cadno-ctl` error paths: revoke/clean/sign/generate against non-existent or duplicate subjects; arg validation; `--dns` SAN delivery in both the comma-separated and repeated forms; full mTLS via `--ca-cert`/`--client-cert`/`--client-key`; unreachable server |
| 20 | Migration from an OpenVox/Puppet Server CA: import CA cert/key/CRL via `vx-cadno-ctl import`, copy pre-existing signed certs, verify fetch/sign/revoke/list all work on the migrated CA |
| 21 | `POST /certificate_renewal` over mTLS: agent renews its own certificate; CN-mismatch renewal rejected |

`test:bench` uses `test/compose-bench.yml` (autosign=true, k6 load runner).

`test:puppet` uses `test/compose-puppet.yml`, a five-service stack that validates end-to-end catalog compilation, PuppetDB reporting, exported resources, CRL revocation, and an agent waiting through a duplicate-request refusal (`400`) until its subject is free, using a real OpenVox 8 agent and OpenVox Server. The CA runs with genuine TLS (a cert with CN=vx-cadno signed by the CA itself); all inter-service traffic verifies it.

`test:migration` uses `test/compose-migration.yml`, which starts a real OpenVox Server (the pinned `ghcr.io/openvoxproject/openvoxserver` image the compose file names) to create a genuine Puppet CA, then imports its CA material into vx-cadno using `vx-cadno-ctl import` and verifies the full migration path: old certs are fetchable, new certs can be signed, migrated certs can be revoked and cleaned.

It then runs a second suite, `test/roundtrip/roundtrip.sh` on `test/compose-roundtrip.yml`, even when the first fails, and reports both. That one hands a single cadir between OpenVox Server's CA and vx-cadno four times, from the host: OpenVox Server creates the CA, vx-cadno starts on it with no import, OpenVox Server starts on what vx-cadno left, and vx-cadno returns after `rebuild-inventory-hmac --yes-re-bless`, which it must refuse to start without. Each phase issues certificates, each phase after the first also revokes and cleans by name ones the other implementation issued, and every phase checks that `inventory.txt` only grew, in OpenVox Server's format. vx-cadno runs as OpenVox Server's uid, as [sharing the cadir](../storage-backends.md#sharing-the-cadir-with-openvox-server) requires. Each phase's inventory snapshot is kept under `.test-output/roundtrip/`.

Every assertion in the import-path suite (`test/migration/migration-test.sh`)
reports why it failed, and every HTTP request
goes through `test/migration/http-helpers.sh` so that curl's exit status, the
HTTP status code, the byte count and curl's own error text survive into the TAP
diagnostic. That is not decoration: the suite runs unattended against
containers that are destroyed the moment it finishes, so an assertion that
prints only `not ok` has destroyed the evidence for its own failure. `mage
test:migrationHelpers` is the regression suite for those helpers and for the
retry bound below; it needs bash, curl and python3, runs on the host in
seconds, and CI runs it immediately before `test:migration`.

Pre-flight fetches against the old Puppet Server retry, up to
`HTTP_RETRY_ATTEMPTS` times, `HTTP_RETRY_DELAY` seconds apart, because that
server is fixture rather than the behaviour under test, and an unusable
response from it should not fail the run. Assertions from Phase 5 onwards are
about vx-cadno's own conduct and deliberately do not retry: retrying there
would convert exactly the intermittent fault worth reporting into a green run.
Phase 4 is the one deliberate exception on that side of the line, and it is not
an assertion about conduct: it polls `/healthz/ready` until the server has
started, which is waiting for a precondition rather than re-rolling a verdict.
The CSR submission in Phase 2 does not retry either, for a different reason — a
CSR `PUT` is not idempotent, so a second attempt would be rejected rather than
retried.

The k6 script (`test/load.js`) runs two concurrent scenarios:

- **reads** — hammers GET /certificate/ca, CRL, and expirations; ramps to 200 VUs
- **workflow** — POST /generate → GET status → GET cert → DELETE; ramps to 50 VUs (CPU-bound on RSA key generation)

Thresholds that fail the run: error rate ≥ 1%, read p95 ≥ 500 ms, workflow p95 ≥ 5 s.

## Storage-backend integration suites

The etcd, Redis, PostgreSQL and MySQL storage backends, and the OpenBao Transit
signer, have their own integration suites, driven by `mage` targets; the Go
suites are gated behind a build tag. The filesystem and SQLite backends have no
integration suite of their own:

| Command | What it does |
| --- | --- |
| `mage test:backendsPostgres` | Integration suite for the SQL backend, run against PostgreSQL — under `-race`; needs cgo and a C compiler |
| `mage test:backendsMySQL` | Integration suite for the SQL backend, run against MySQL — under `-race`; needs cgo and a C compiler |
| `mage test:backendsEtcd` | Integration suite for the etcd backend (embedded etcd) — under `-race`; needs cgo and a C compiler |
| `mage test:backendsRedis` | TAP suite written in bash for the Redis backend, covering the full stack (Puppet topology) |
| `mage test:backendsRedisGo` | Go integration suite for the Redis backend (build tag `redis_integration`), under `-race` — needs cgo and a C compiler |
| `mage test:backendsOpenBao` | Integration suite for the OpenBao Transit signer (build tag `openbao_integration`) |

The PostgreSQL, MySQL, OpenBao and Redis Go suites start their service with
`up -d --wait`, which podman-compose has only had since 1.6.0. An older one
fails with `unrecognized arguments: --wait`. Where your distribution packages an
older version, `pip install podman-compose` provides a current one, in a virtual
environment if your system's Python refuses to install outside one. `mage` uses
the first `podman-compose` on your `PATH`, and falls back to `docker compose`
only when there is none.

See [storage backends](../storage-backends.md) and
[`AGENTS.md`](../../AGENTS.md) for the build tags and per-backend detail.

### Which suites run under `-race`

Every `go test` a `mage` target invokes, and whether it is raced. The table is
exhaustive on purpose, so that a claim about a *subset* is not read as applying
to the whole set. If you add a target that runs `go test`, add a row.

The pre-push hook (`.lefthook.yml`) is the one caller outside this table: it runs
`go test -race ./...` and `go test -tags mage .` directly rather than through a
target. Both match their rows here — raced and unraced respectively.

| Target | `go test` | `-race` | Why not |
| --- | --- | --- | --- |
| `mage test:unit` | yes | **yes** | — |
| `mage test:backendsEtcd` | yes | **yes** | — |
| `mage test:backendsPostgres` | yes | **yes** | — |
| `mage test:backendsMySQL` | yes | **yes** | — |
| `mage test:backendsRedisGo` | yes | **yes** | — |
| `mage test:backendsOpenBao` | yes | no | exercises `internal/signer/openbao`, not storage locking |
| `mage test:magefile` | yes | no | exercises the magefile's own build logic, and the cross-page documentation checks; no concurrency to watch |
| `mage test:backendsRedis` | **no** | n/a | bash TAP suite; there is no `go test` to add the flag to |

The raced ones are raced for the reason `test:unit` is: what they assert about
concurrency is a coarse outcome — a row count after two backends contend on
`AppendLine`, an advisory lock excluding a second holder — and a coarse outcome
cannot observe an unsynchronised write sitting behind it.

## Container identity guards

The checks that each image runs as the user it should, and how to prove they fail. See
[Container identity guards](testing/container-guards.md#container-identity-guards).

## Image build context check

The check that image builds see every tracked file and stamp the commit into the
binaries. See
[Image build context check](testing/container-guards.md#image-build-context-check).

## Fixture image command contract

The commands the fixture image must provide. See
[Fixture image command contract](testing/container-guards.md#fixture-image-command-contract).

## Package install-and-verify legs

CI's *Packages* legs (`.github/workflows/packages.yml`, which "CI success"
needs) build the deb and rpm as the release does and install each into a
container booted with systemd as PID 1: `debian:trixie` for the deb and UBI 10
(`ubi10/ubi-init`) for the rpm, each on an amd64 and an arm64 runner. They judge
the packages from the installed state. The CA must answer TLS verified through
the `certs/ca.pem` the package linked, a CA placed before install must come
through byte-identical, and each format's lifecycle (takeover, upgrade,
remove, purge and the environment file) must behave as
[docs/systemd.md](../systemd.md#installing-from-a-package) describes, and
replacing an openvox-ca v1.0.0-beta1 install as
[docs/upgrading/packages.md](../upgrading/packages.md#packages-vx-cadno-replaces-openvox-ca)
does. Symlinks under `/etc/puppetlabs`, OpenVox Server's own at `ssl/ca` among
them, must come through every one of those operations.
`test/packages/install-verify.sh` holds every assertion and says why each one
is there.

To reproduce a failed leg locally, with Docker able to run `--privileged`
containers (Docker Desktop can) and a `timeout` command on the `PATH` (older
macOS releases lack one; Homebrew's coreutils provides it, and the harness
also finds it as `gtimeout`):

```console
$ mage build:distVariant linux_amd64
$ mage build:distVariant linux_arm64
$ mage build:packages
$ test/packages/build-upgrade.sh dist/upgrade
$ test/packages/fetch-replaced.sh dist/replaced
$ test/packages/install-verify.sh deb dist   # or rpm
```

It installs the package for the Docker engine's own architecture.
`build-upgrade.sh` builds the newer packages the upgrade cases install, from
`HEAD` in a temporary worktree, so commit packaging changes before running it.
`fetch-replaced.sh` downloads the openvox-ca v1.0.0-beta1 packages from that
release, checked against digests pinned in the script, for the scenarios that
install this build over them.
The output is TAP. A scenario with a failure prints the journal of both units
before its container is removed, and a container whose systemd never boots
prints its own log.

## Diagnosing a failed compose suite

When `test:puppet`, `test:puppetFIPS` or `test:backendsRedis` fails, the
harness replays each stack service's container log to stderr
before tearing the stack down: the CA (both replicas for the Redis
topology), the puppet master, OpenVoxDB, PostgreSQL, and Redis for the
backend suite. `puppet-client` is the one exception, and there is nothing to
miss: the agent runs through `compose exec`, so its output is captured by the
harness and that container's own log stays empty. A
failing CI job is therefore self-sufficient — the TAP `not ok` line is
followed by the containers' own account of what went wrong, which teardown
would otherwise destroy.

Each service is replayed in two views, and which one you want depends on how
it failed. First its **first start attempt**, headed with what you are
looking at:

```
# ---- first 4 of 244 log lines from vx-cadno (start attempt 1 of 81) ----
```

Then the end of the log beneath it, whenever the first view left anything out.
It starts after the last line already printed, so no line appears twice. If the
two views do not meet, a line between them says how many lines are missing.

A service under `restart: on-failure` — the two CA replicas in
`test/compose-backends-redis.yml` are the only ones under `test/` carrying it
— has a log that is several concatenated start attempts, and it is usually the
first that holds the reason it never came up. A tail cannot reach that first
attempt, and a deeper tail moves it further away rather than closer, so the
depth is not the knob to reach for (#281). The end of the log is the view for
the other shapes of failure: a service that failed once, late, without
restarting, or one whose reason only a later attempt gave (#859).

The attempt boundary comes from the log's own content, because compose
concatenates restarts with no separator of its own: a restart re-runs the
entrypoint from the top and replays the log's opening line, which makes that
line both the banner and the attempt counter. When it never recurs the count
is one — the right answer for every service without a `restart:` policy.

Read the attempt count before you read the attempt. Under `restart:
on-failure` a first attempt that aborted is not by itself the failure: a CA
replica that loses the bootstrap race is *expected* to abort and recover on
its next attempt, which is why that policy is there. What the first attempt
gives you is the reason the process gave, which a tail had destroyed; it does
not tell you the run failed because of it.

To keep the stack for interactive inspection instead, run the suite's script
(`test/puppet/puppet-stack.sh`, or `test/backends/redis-stack.sh` for
`test:backendsRedis`) directly with `--up --keep` and use `compose logs`. The
teardown dump is deliberately skipped in that mode: nothing is being destroyed, so the logs
are still there to be read. A readiness timeout still prints the timed-out
service's log either way, since that is the one thing worth reading
immediately.

Both harnesses dump through one shared helper, `test/failure-log.sh`, which
takes the compose command as an argument rather than reading either one's
`_COMPOSE` array. `test/roundtrip/roundtrip.sh` uses it too, for its `ovs` and
`vxcadno` services. That suite stops and starts both on purpose, once per phase,
so there "start attempt" counts phases rather than failed retries: the first
attempt is a healthy phase-1 or phase-2 boot, and the failure is in the tail. `mage test:failureLogHelpers` is its regression suite: it
needs bash and no container runtime, runs on the host in under a second, and
CI runs it in the unit job rather than inside any one compose suite. It runs
*alongside* those suites, not ahead of them: it does not gate them, because a
broken dump cannot change whether a compose suite passes — only what that
suite prints when it fails.

`test:migration`'s import-path suite dumps on failure too, but what it dumps is
not a container log. Its old Puppet Server is a compose service whose output already reaches
CI by stream interleaving; the vx-cadno *under test* is a background process
inside the test-runner container, so nothing streams it. Its stdout and stderr
go to a file, and the suite replays the tail to stderr from its `EXIT` trap
whenever the run exits non-zero or any assertion failed — including the early
exit taken when the server never becomes ready, which is the case that most
needs it.

A tail is the whole story there, and deliberately so: that process is started
exactly once, `test/compose-migration.yml` declares no `restart:` policy, and
so there is one attempt for a tail to reach. The distinction that matters when
reading any of these dumps is whether the service restart-loops, not whether
the code that dumps it happens to call `tail`.

## The Puppet CA API contract

`internal/api/contract_test.go` checks vx-cadno's `/puppet-ca/v1` responses
against responses recorded from a real OpenVox Server, kept under
`internal/api/testdata/contract/`. It runs in `mage test:unit` and reads only
committed files: it never starts OpenVox Server itself (only re-recording does).
The rule it enforces, and the differences it knows about, are in [the API
reference](../api.md#differences-from-openvox-server).

Each fixture under `fixtures/` is one route and outcome: the request, the
response OpenVox Server gave (headers included, for reference), the image and
OpenVox Server source it came from, and how much of the response is binding:

- `exact`: the status, media type, and every value upstream sent;
- `types`: the status, media type, and every field's presence and JSON type;
- `none`: the status and media type;
- `status`: the status alone, for a request no route serves, whose body is
  the HTTP server's rather than the CA's.

`cadir/` is the store that server held when it answered, its CA bundle, key,
CRL chain, certificates and CSRs, and each spec loads it into a fresh
vx-cadno, so values derived from a certificate can be compared exactly.
Each spec can start from that one snapshot because every recorded answer is
to the snapshot state, which holds for two reasons: the recorder records every
read before any mutation, and no subject is touched by two mutations that
change the store. Most mutations OpenVox Server refuses change nothing, so they
may share a subject; keep such a request refused. A refused autosigned CSR
submission does change the store: OpenVox Server saves the CSR before it checks
whether it may sign it, so that case keeps its subject to itself. The one
exception to the snapshot rule is `/sign/all`, which signs every pending CSR,
including the ones earlier fixtures submitted: it is recorded last and bound
by type only, because its answer is to a later state than the snapshot. The
CA key is a throwaway, generated inside a disposable container for the
recording and committed so the specs can sign with it; nothing should trust
it.

The recording autosigns exactly one subject, named in the `autosign.conf` the
recorder writes beside the fixtures, and the replay reads that file as its own
autosign policy. Every other subject's CSR waits for manual signing on both
sides.

An exception names a difference that vx-cadno still has, exactly as the
checker reports it, and why: an issue, or a ruling to keep its own behaviour.
A difference without one fails the spec, and so does an exception that no
longer matches anything, so fixing a difference fails until its exception is
removed. Each exception has a counterpart in
[the API reference](../api.md#differences-from-openvox-server); add or remove
both in the same commit.

Never hand-edit anything under `testdata/contract/`. A fixture is a record of
what OpenVox Server said, and an edited one is a claim about OpenVox Server
that nobody observed; the next re-record discards it anyway. Change the
recorder instead. The recorder's own suite (`test/contract/record`, run by
`mage test:unit`) fails when the fixtures stop matching its `cases()`: an
edited compare mode or request, a case that was never recorded, or a fixture
no case produces.

### Re-recording

```shell
go run ./test/contract/record
```

The recorder refuses to start while the release pinned in
`test/compose-migration.yml` differs from `citedTag` in
`test/contract/record/main.go`. That is deliberate, and normal after a Renovate
bump. To record from the new release, recheck every line range in `cases()`
against its tag, then move `citedTag`. Never move `citedTag` just to get past
the refusal.

It needs Docker and network access. It starts the OpenVox Server image that
`test/compose-migration.yml` pins, signs the corner-case certificates with the
CA that server bootstraps, records every fixture, and replaces
`testdata/contract/` only once the whole recording has succeeded; an
interrupted run removes its container and its partial recording. It replaces
its `-out` directory wholesale, so it refuses one that exists and holds no
contract. The CA is new on every run, so the certificates change, as does every
fixture that carries a value derived from them. Review the diff for changed
shapes rather than values, and expect exceptions to need their `$[name=…]`
paths revisited only when a fixture is added or renamed.

Nothing ever forces a re-record. The contract is what OpenVox Server answered
from the image and release each fixture names, and the suite keeps checking
against that: a fixture records the image it came from as provenance only, so a
Renovate bump, digest or tag, never fails the suite on its own, and the passing
of time does not either (see below). Re-record when a maintainer chooses to
follow a change upstream. The fixtures
cite the upstream source lines behind each response, checked against one
release, `citedTag` in the recorder, which refuses an image built from any
other. Moving to a new release therefore means rechecking each line range in
`cases()` against its tag, then moving `citedTag`, then re-recording.

The recording's CA and certificates expire, and vx-cadno refuses to issue
from a CA past its expiry. So each spec pins the CA's issuance clock
(`ca.CA.IssueClock`) to the moment the snapshot's CRL was issued, and the
replay answers the same whatever today's date. Nothing else on the replay
path reads the clock in a way the contract compares: re-signing a CRL works
from an expired CA, and the replay bypasses the TLS client checks, which do
read it. A twin spec moves the
clock past the CA's expiry and requires a recorded signing to stop matching,
so the pin cannot quietly stop mattering.
