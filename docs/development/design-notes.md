# Design notes

For contributors who want to know why vx-cadno works the way it does. Back to
the [development documentation](README.md).

Each note explains one choice and links to the page that describes the
behaviour itself. Nothing here is needed to run vx-cadno.

## The name

Explains the [rename from openvox-ca](../upgrading.md).

The old name suggested that the project was OpenVox's own certificate service,
or soon would be, and was easily confused with
[openvoxserver-ca](https://github.com/openVoxProject/openvoxserver-ca), which
provides the `puppetserver ca` commands. Cadno is
[Welsh for "fox"](https://en.wiktionary.org/wiki/cadno), a nod to Vox Pupuli's
fox. The `vx-` prefix is meant to be shared by Vox Pupuli's next-generation
replacement tools, so that they group and tab-complete together.

## Verbosity in the chart's rendered configuration

Explains [how the chart is configured](../helm-chart.md#how-the-chart-is-configured).

The chart writes `verbosity` into the config file rather than passing `--verbosity`. A flag would outrank the file unconditionally, leaving `config.verbosity` silently ineffective. The only argument the chart passes is `--config`.

## Loopback spellings for a plain-HTTP listener

Explains [TLS in the Helm chart](../helm-chart.md#tls-the-charts-most-important-setting).

Without TLS, `listen.host` may be any address in `127.0.0.0/8` or `localhost`, and no IPv6 spelling. The server tests `net.ParseIP(host).IsLoopback()`, which rejects the bracketed `[::1]`. It builds its listen address as `host + ":" + port`, which turns a bare `::1` into the unparseable `::1:8140`.

## Cluster-wide Secret creation refused at install

Explains [Kubernetes export in the chart](../helm-chart/certificates.md#kubernetes-export).

The refusal of an unaccepted `rbac.scope: ClusterRole` is a precondition rather than a NOTES warning because `helm template`, Argo CD and Flux never show NOTES. An install that allows the grant still prints a warning there.

## Exported Secret data under data

Explains [Secret type](../kubernetes-export.md#secret-type).

The exporter writes Secret data under `data` rather than the write-only `stringData`. That keeps each server-side apply idempotent, so re-exporting unchanged material is a genuine no-op.

## Zeroed export counters

Explains [export metrics](../kubernetes-export.md#metrics).

vx-cadno publishes the apply counters at zero even when it gives up on the export. Prometheus does not expose a counter child that has never been touched, and no PromQL comparison matches an absent series. The failure is otherwise silent: readiness stays green and the exported objects stop being updated. Without the zeroed series, neither export alert could report it.

## Polling in the file export

Explains [how the file export works](../file-export.md#how-it-works).

The export compares files on an interval rather than waiting to be told that the
CRL changed. The CRL-update signal the Kubernetes export uses does not fire on a
replica that picks up another replica's re-sign. That is right for a Kubernetes
object every replica writes to the same place, and wrong for a file on each host.

## Keeping a stale exported file

Explains [when a file export write fails](../file-export.md#when-a-write-fails).

Puppet's default `certificate_revocation = chain` fails closed once the CRL copy
passes its NextUpdate. Removing the file would fail closed at once, while a copy
that stops updating usually has days of validity left in which to fix the export.

## Health check output handling

Explains [the container health check](../container-images.md#health-check).

The health check reads the status code and, on a failure, the `not_ready` reason. The reason comes from the server, so it is printed quoted, and it cannot change the result of the check.

## The puppet service account

Explains [why `puppet` and not a private account](../systemd.md#why-puppet-and-not-a-private-account).

OpenVox Server creates `puppet:puppet` in its own `preinst` and chowns `/etc/puppetlabs/puppet/ssl` to it. The tree vx-cadno needs to write is therefore already expected to be owned by that account: running as it fits rather than intrudes. openvox-agent creates no account at all and runs as root.

vx-cadno does not assume either is installed. The packages create the account themselves, and the tarball recipe does it by hand, because vx-cadno has to work on a host running neither. Divergence is tolerable in one direction only: Server's `preinst` runs `usermod` over an account it finds, so installing Server afterwards repairs the home directory and shell to its own values rather than creating a second account.

A private `puppet-ca` account was the alternative and was rejected deliberately. It leaves `/etc/puppetlabs/puppet/ssl` owned by one account and written by another, which is a permissions problem an operator has to solve on every upgrade of either package.

## Install-time values outside config.yaml

Explains [the environment file on EL](../systemd.md#the-environment-file-on-el).

The environment file and the record that it was written are deliberately not part of the package. Install-time values have to live somewhere, and if the package wrote them into `config.yaml`, rpm would stop updating that file on every later upgrade, because the installed copy would no longer match the packaged one.

## Transit and the CA certificate

Explains [Transit will not hold the CA certificate alongside its key](../openbao-transit/external-root.md#transit-will-not-hold-the-ca-certificate-alongside-its-key).

The `set-certificate` endpoint exists for end-entity certificates. It rejects
any chain whose first element carries `basicConstraints` with `CA:TRUE`, which
every CA certificate does, including the one a parent has just signed. The error
does not explain itself.

The consequence is worth stating plainly, because nothing surfaces it: a
Transit-backed deployment has no record inside OpenBao of which certificate its
key belongs to. Transit holds the key, vx-cadno's storage backend holds the
certificate, and the only thing tying them together is whatever the operator
wrote down.

## Enumeration of OpenBao environment variables

Explains [OpenBao client environment variables](../openbao-transit.md#openbao-client-environment-variables).

The table of variables is checked by a test
(`internal/signer/openbao/client_env_test.go`). It fails if an upgrade of the
OpenBao client library starts reading a variable the table does not list.

## No opt-out from renewal eligibility

Explains [renewal eligibility for migrated agents](../migrating-from-puppet-server/differences.md#renewal-eligibility).

The gate is what stops vx-cadno reissuing, under the CA certificate's authority,
a name another issuer assigned, so re-enrolment is the resolution.

vx-cadno also has its own issuer refusal behind the middleware, which no shipped
configuration reaches (see [renewal eligibility](../api.md#renewal-eligibility)).
It would log `Renewal rejected: certificate not eligible`, or
`Auto-renewal rejected: certificate not eligible` for the empty-body form, each
with the `subject` and the reason in `error`.

## One outstanding signer metrics request

Explains [process isolation](../ca-key-security.md#process-isolation).

The frontend keeps at most one `Metrics` request to the signer outstanding,
shared by scrapes that overlap, and gives up on it after five seconds. A wedged
signer therefore costs a scrape the series the signer returns and nothing more.

## Abandoned signing calls

Explains [how the signer is bounded](../ca-key-security.md#the-signer-is-a-shared-resource-and-how-it-is-bounded).

An abandoned call leaves a small entry in the RPC client's pending table, which
is only reclaimed if a reply eventually arrives. Against a signer that is wedged
rather than dead none ever does, so during such an incident the frontend
accumulates roughly a megabyte a day. This is bounded at
`ca_signing_concurrency` entries per two minutes, because every signature passes
through that bound first. Setting `ca_signing_concurrency: 0` removes the bound,
and the entries are then limited only by how many requests the frontend is
serving.

It is a deliberate trade: without the deadline the frontend instead accumulated
stuck goroutines and never got its signing slots back. The frontend cannot
re-dial, since the socketpair is inherited once at spawn, so restarting the
service is what clears the entries.

## Planned PKCS#11 design

Relates to [planned PKCS#11 / HSM support](../ca-key-security.md#planned-pkcs11--hsm-support). None of this is implemented.

- `--ca-key-provider pkcs11`: a PKCS#11 module URI or library path, slot or token label, and PIN
  (via file or env var, same pattern as `--ca-key-passphrase-file`)
- Integration with **p11-kit** for module discovery, allowing operators to configure the
  PKCS#11 backend (SoftHSM2, TPM2 PKCS#11, cloud KMS bridges, Nitrokey, YubiHSM, etc.)
  via the system p11-kit configuration rather than hardcoding library paths
- CGo dependency for the PKCS#11 C bindings (build-time opt-in)

## The names key for DNS entries

Explains [managed certificates](../configuration.md#the-certificate).

`names` rather than `dns_names` is the one asymmetry among the four name keys,
and it is deliberate: DNS is what almost every entry uses. `ip_addresses`,
`email_addresses` and `uris` say what they carry because there is nothing to
infer it from. A list of strings that might be a hostname, an address or an
email address is exactly what the `store` block refuses to guess.

## The reserved path list

Explains [the paths reserved against managed certificates](../configuration.md#storefiles).

The list is not prose: `cmd/vx-cadno/reserved_paths_test.go` walks the
configuration and fails if a path-shaped setting is neither reserved nor
exempted there with a reason. It checks the other two directions as well. An
exemption naming a setting the sweep never reaches, and a setting reserved in a
spelling the sweep cannot see, both fail. This is because the first version of
that sweep matched four key suffixes, and so was blind to `sql_dsn`, `tls_cert`
and `tls_key` while claiming to cover everything.

## No cluster-wide serving key

Explains [what serving-certificate provisioning does not do](../configuration.md#what-this-deliberately-does-not-do).

A cluster-wide serving pair would need replicas to converge on a union of every
replica's names, under a dedicated lock. A certificate with a configured name
and a store of its own, locked on its subject like any managed certificate,
needs none of that.

## Two high-water marks for CRLs

Explains [publishing an upstream CRL chain](../configuration.md#revocation).

There are two marks rather than one "newest CRL" because a bundle can hold
numbered and unnumbered CRLs for the same anchor, and a comparison that switches
axis depending on whether both sides carry a number is intransitive across such
a mixture. That would leave the outcome depending on the order the CRLs happen
to appear in the file. Taking each maximum separately is order-independent.

## Reading sibling process metrics

Explains [process and runtime metrics](../metrics.md#one-series-per-process).

The launcher hands the frontend both PIDs when it starts it. All three processes
run as the same user, so reading a sibling's `/proc` entry needs nothing the
frontend does not already have.

## Certificate index reads on scrape

Explains [the leaf certificate metrics](../metrics.md#leaf-certificates).

On the SQL, etcd and Redis backends a scrape makes two listings of the signed
certificates (the index joins its rows against one of them) and one read of the
rows, instead of a read per certificate. On Redis each listing is a `SCAN` of
the keyspace, about one round trip per 100 keys.

The filesystem backend has no index and reads every certificate on every scrape,
which local disk makes cheap. On a remote backend a read per certificate costs a
round trip each, and on a large fleet that can push the gather past its
10-second budget.

## Metrics independent of certificate storage

Explains [managed certificate alerts](../metrics.md#managed-certificates).

The managed certificate metrics say nothing about *where* a certificate is
stored, deliberately. A managed certificate may live in a Kubernetes Secret or
in local files, and vx-cadno's own serving certificate is a third case with
different failure semantics again. A series shaped around Secrets would be one
those could not use.

## Backoff after failed store writes

Explains [managed certificate alerts](../metrics.md#managed-certificates).

The backoff exists because every failed write revokes the serial it had just
signed. Without it a refused store cost one revoked serial per interval, and
each stays on the CRL until its certificate's `NotAfter`. For an entry with no
`ttl` that is `leaf_validity_days` ahead, or five years where that is unset, and
never past the CA certificate's own expiry.

## Export timestamp gauges not published at zero

Explains [the Kubernetes export metrics](../metrics.md#kubernetes-export).

A `last_success` of zero is not a neutral placeholder. It asserts that the last
successful export happened in 1970, which poisons any `time() - last_success`
staleness query or dashboard panel written against a gauge whose help text
promises the time of the last successful apply. Alert coverage would survive it,
because a never-succeeded target still trips the `last_error > last_success` arm
against a zero, but the `unless` arm would become dead code and every derived
query would lie.

## Bounded holds for background work on the CRL lock

Explains [Revocations go before background work](locking/tiers.md#revocations-go-before-background-work).

Before [#347](https://github.com/voxpupuli/vx-cadno/issues/347) both sweeps held the CRL lock for a `LockTimeout`. They then gave their post-prune work a further `LockTimeout/2` on a context detached inside the lock. A revocation waiting with a `LockTimeout` of its own could lose to that. The managed-certificate rollback waits with half of one, and lost to it by a wide margin.

## Example filenames that nothing checks

Explains [Packages](releasing.md#packages).

`verifyDistVariants` reads the workflows, not the release guide. Even in the workflows it matches only globbed extensions, by design, so that a filename written in prose cannot satisfy a guard just by being written down.

## One list of package formats

Explains [Packages](releasing.md#packages).

The packaging code iterates `packageFormats` rather than a list of its own. A second list is the drift that the `packaged` field on `distVariantSpec` was made a field to avoid. `verifyDistVariants` cannot see the packaging code, so it is not what keeps the two together. A change that adds a second list must not be accepted because that check passes.

## Testing that packages rebuild identically

Explains [Packages](releasing.md#packages).

The magefile specs assert that two package builds at one `SOURCE_DATE_EPOCH` are identical, and that a build at a different epoch differs. Both are needed: the first alone is satisfied by any two builds inside the same second.

## Counting release artefacts in the rehearsal

Explains [The rehearsal](releasing/rehearsal.md#the-rehearsal).

The rehearsal checks downloads with `sha256sum -c` rather than by comparing a file count with a number written in the guide. Such a number would be one more hand-maintained copy of a quantity that `verifyDistVariants` already owns.

## Closed release gaps and the limits of the cache guard

Explains [Known gaps](releasing.md#known-gaps) of the release machinery.

Two former gaps are closed. Unsigned artefacts were closed by [signing and provenance](releasing.md#verifying-a-release). Tag builds restoring Go caches saved on `main` were closed by building the binaries and packaging the chart without restoring a Go cache.

`mage dev:check` keeps the second closed. It fails if a workflow whose `push` trigger can fire on a tag has an `actions/setup-go` step without `cache: false`, an `actions/cache` step, or a BuildKit cache on `docker/build-push-action`. It reads only the steps written in those workflow files. A composite action or reusable workflow that they call is not opened, and a workflow that reaches a tag by another trigger, such as `create`, is not selected. None of those restores a cache today.

## Installing release packages before publishing

Explains [Known gaps](releasing.md#known-gaps) of the release machinery.

The release workflow does not install the packages it publishes. Running CI's *Packages* legs in the release workflow was left out of [#254](https://github.com/voxpupuli/vx-cadno/issues/254) deliberately.

## The withdrawn beta1 version promise

Explains [What the version number promises](releasing/versioning.md#what-the-version-number-promises).

v1.0.0-alpha1 promised nothing. v1.0.0-beta1 made the semantic versioning promise, and it was withdrawn so that the project could be renamed ([#738](https://github.com/voxpupuli/vx-cadno/issues/738)), which changes names that beta1 published. The promise is made again from beta2, whose release notes list every name that changed.

## Phases of the inventory decomposition

Explains [Decomposing the inventory](inventory-store.md#design).

All seven phases have landed, each as a separate change.

1. **Interface + routing.** Define `InventoryEntry` / `InventoryStore`; fork the
   `StorageService` inventory methods; move the subject-scan into
   `LatestSerialForSubject`; point `ca.findSerialForSubject` at it. No backend
   implements the interface yet, so behaviour is unchanged everywhere.
2. **SQL backend.** New bun migration creating `puppet_ca_inventory`; implement
   `AppendEntry`/`Entries`/`LatestSerialForSubject`; add the render/parse shim
   for the `inventory` logical key.
3. **Migration integrity rebuild.** Add `RebuildInventoryHMAC` and call it from
   `MigrateService` after the copy.
4. **Tests.** Exercise the inventory contract against both blob and structured
   backends: latest-wins lookups, chain tamper detection (modify / insert /
   delete), byte-identical render, and a round-trip migration between the
   filesystem and sqlite backends that verifies integrity on both sides.
5. **Certificate index** (issue #137). Extend the SQL inventory table with the
   projection and state columns, define `CertIndex`, serve `certificate_statuses`
   from it, and add the startup repair pass.
6. **etcd decomposition** (issue #138). Implement `InventoryStore` and
   `CertIndex` on the etcd backend with per-entry keys.
7. **Redis decomposition** (issue #139). The same for the Redis or Valkey backend
   with per-entry hash fields, resolving the chain's one unavoidable
   read-compute-write optimistically because Lua cannot compute a keyed hash
   server-side.
