# What the version number promises

For maintainers and anyone depending on vx-cadno's public API. Back to
[Cutting a release](../releasing.md).

From v1.0.0-beta2, vx-cadno follows [semantic versioning](https://semver.org/).
Semver measures every release against a declared public API: a change that
breaks it needs a new major version, a backwards-compatible addition a new
minor, and a fix that does neither a new patch. The betas and release
candidates that lead to 1.0.0 already keep that promise, although semver
would allow a pre-release to break it: none of them from beta2 onwards breaks
the public API declared here, so nothing breaks it before 2.0.0. Until 1.0.0
is tagged they carry fixes only, so `main` takes no new features in the
meantime.

The promise v1.0.0-beta1 made was withdrawn so that the project could be
renamed, and the beta2 release notes list every name that changed
([history](../design-notes.md#the-withdrawn-beta1-version-promise)).

**The rule.** The public API is whatever this documentation tells an operator,
or a tool an operator runs, to depend on: a setting to set, a path to mount or
read, a name or identity to pin or verify against, a metric or a value to alert
or match on. A change that breaks something the documentation describes that
way needs a new major version, unless it is listed below as not covered. The list that follows names what that means today; it is
a set of examples, and where it and the rest of the documentation disagree, the
rule wins.

1. **The HTTP API.** Every route, its request and response formats, its status
   codes, and who may reach it (its [authorisation
   tier](../../api.md#authorization-tiers)), as [the API reference](../../api.md)
   documents them. Widening who may reach a route is a breaking change, not an
   addition.
2. **Both command lines.** The subcommands, flags and exit statuses of
   `vx-cadno` and `vx-cadno-ctl`, and which stream carries what where a
   command's output is data: `vx-cadno-ctl generate` writes the certificate
   to standard output and its message to standard error, so `> cert.pem` yields
   a usable file.
3. **Configuration.** Every key in `config.yaml` and `ctl.yaml`, every
   `VX_CADNO_*` and `VX_CADNO_CTL_*` environment variable, the meaning of
   each value, where the files are read from by default
   (`/etc/vx-cadno/config.yaml` and `/etc/vx-cadno/ctl.yaml`), and the
   values the shipped configuration files set: the packages' port 8141 and
   serving-credential paths (`certs/vx-cadno-server.pem`,
   `private_keys/vx-cadno-server.pem`), and the images' `serving_cert` names.
4. **Storage and the cross-replica lock protocol.**
   - What each backend stores and where, so that a store one 1.x release wrote
     is one every later 1.x release reads.
   - The lock names, which named lock guards each mutation, their key derivation
     and the order in which any two are nested change only in a major release,
     so replicas of two 1.x releases always exclude one another and never
     deadlock on one another.
   - A release that cannot be rolled out one replica at a time (because a schema
     migration it runs at start, or another storage change, is one an older
     replica cannot work against), or that must reach every replica before a
     feature is turned on, says so in its release notes.
5. **Metrics**, which are what to alert on. The name and label names of every
   `vx_cadno_*` series, the label values the shipped alerts or the
   documentation filter on, such as `reason="tampered"` and the `state` values,
   and the condition each series and label value counts, as
   [the metrics reference](../../metrics.md) describes it. Renaming or removing
   such a value, or changing what it counts, is a breaking change; adding one
   is not.
6. **The monitoring mixin's alert names and `_config` keys**, as published at a
   release tag. Routing and silences are keyed on the alert names, and an
   override on the `_config` key names: a renamed key would leave an override
   silently doing nothing.
7. **The Helm chart.** Its values, its OCI reference
   (`ghcr.io/voxpupuli/vx-cadno-charts/vx-cadno`), and what `helm upgrade`
   depends on: the names of the objects it renders, the PersistentVolumeClaim
   and the Service included, and the Deployment's selector labels.
8. **Install paths, names, identities and release artefacts.**
   - For the images: the tag scheme and image names, the paths an operator
     mounts or configures, and the UID they run as (65532).
   - For the packages: the systemd units (`vx-cadno.service`,
     `vx-cadno-first-boot.service`), the binaries under `/usr/bin`, the
     environment files (`/etc/sysconfig/vx-cadno` on EL,
     `/etc/default/vx-cadno` on Debian), the debconf question names and
     defaults, the `puppet` service account and the packaged CA directory,
     `/etc/puppetlabs/puppet/ssl/ca`.
   - For the tarballs: `vx-cadno.service` and the `/usr/local/bin` path its
     `ExecStart` names.
   - For every release: the artefact names (tarballs, packages,
     `checksums.txt`, the `.spdx.json` and `.cdx.json` SBOMs,
     `provenance.sigstore.json`), and the signing identities and the SLSA v1
     provenance predicate type (`https://slsa.dev/provenance/v1`, which
     `cosign --type slsaprovenance1` selects) the
     [verification steps](../../installing.md#verifying-what-you-downloaded) pin.
9. **Log fields.** Structured field names, such as `client.cn` and
   `client.domain`; the field values the documentation tells you to match on,
   such as `reason="route requires admin access"`, the three shapes of
   `client.domain` and the `renewal` values; and the `event` value of each
   audit record and the attributes listed beside it, from the closed set in
   [the audit events table](../../configuration.md#audit-events). Fields are how
   you find and join the records behind an alert.

Not covered, so free to change in a minor or patch release:

- **Log message text, and the order of fields in a record**, even where the
  documentation quotes a message or tells you to look for one. Logs are for a
  human to learn more once something has fired. Alert on a metric, or on an
  audit record's `event` field: every condition the documentation tells you to
  watch for has one or the other, except a change in the [length of the stored
  CRL chain](../../metrics.md#upstream-crl-chain), which only the log shows.
- **The HTTP fine print:** error-body wording, response headers other than
  `Content-Type`, the order of `certificate_statuses`, and the body and media
  type of a request no route serves, the same things the [Puppet-parity
  contract](../../api.md#differences-from-openvox-server) leaves out.
- **Go packages.** Every package another module could import is under
  `internal/`, which the Go toolchain refuses to let it import; the rest are
  commands and test tools.
- **The mixin's alert thresholds and durations.** They are tuning. Override
  them through the mixin's `_config`, whose key names are covered above, and
  vendor the mixin at the same release tag as the server you run.
- **SBOM formats and the attestation bundle format.** The SBOMs' document
  format and version, hence the SPDX predicate type an image's SBOM attestation
  carries, and the Sigstore bundle format follow the tools that generate them
  and may change in any release. Read `spdxVersion` from the document rather
  than hard-coding it. The SLSA provenance predicate type item 8 names stays
  covered.
- **The default of a performance or capacity setting**: a cache or memory size,
  a timeout, a concurrency budget, or an interval that bounds only how fresh a
  report or a display is.
  - The default of `ocsp_index_sync_interval_sec` is excluded too: OCSP is
    opt-in, and the interval bounds no revocation, only how long a certificate
    signed on another replica reads `unknown` and how long one another replica
    pruned after its expiry keeps its last answer.
  - Such a default moves when a better one is found, and a value you set keeps
    its meaning. A release that moves a default a shipped mixin window is sized
    against says so in its release notes, so that an operator who overrides the
    window through `_config` can resize it.

  Every other default is covered and changes only in a major release. That
  includes:

  - one that grants access, accepts input or relaxes a refusal
    (`allow_public_status`, `client_revocation_policy`,
    `allow_subject_alt_names`, the `insecure_*` settings, rate limits that
    refuse requests);
  - one that sets how strong a newly generated key is (key sizes and
    algorithms), where weakening is breaking and strengthening is not, because a
    size you set keeps its meaning and no existing key changes, and a release
    that strengthens one says so in its release notes;
  - one that sets how long a credential or a CRL is valid (certificate and CRL
    validity, the OCSP response lifetime, `superseded_cert_revoke_after_sec`),
    which is breaking in either direction;
  - and one that bounds how long a revocation, or tampering with the inventory,
    takes to be acted on or reported, such as `crl_sync_interval_sec`, the
    interval at which the CRL chain is refreshed,
    `client_crl_refresh_interval_sec`, `superseded_cert_sweep_interval_sec`,
    `file_export`'s `interval_sec` and `inventory_verify_interval_sec`, where
    lengthening is breaking and shortening is not.

One reservation. A fix for a security vulnerability may break the public API
in a minor or patch release when there is no compatible way to fix it, for
example by refusing a request or a configuration value that used to be
accepted. The release notes say so and name the change.

[AGENTS.md's compatibility contracts](../../../AGENTS.md#compatibility-contracts-do-not-rename)
are a subset of what this covers: the names that must not be rebranded.
