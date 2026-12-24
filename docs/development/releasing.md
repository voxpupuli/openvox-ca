# Cutting a release

> This is a maintainer reference. It describes how to publish a tagged release
> of vx-cadno, what the automation does, and how to rehearse the whole thing
> on a personal fork before touching the upstream repository. It also declares
> [what the version number promises](#what-the-version-number-promises): the
> public API that semantic versioning covers from v1.0.0-beta2.

A release is two actions: **land a change setting the release version, then
push an annotated `v*` tag** pointing at it. Everything else is automation —
there is no release branch and no manual artefact upload.

The `Version` constant in
[`internal/version`](../../internal/version/version.go) is the single source
of truth: artefact names embed it, both binaries report it via `--version`,
the Helm chart's `version` and `appVersion` track it, and the Release workflow
refuses to publish a tag that does not equal `"v" + Version`. Between releases
the constant carries a `-dev` suffix, so a stray tag on an unprepared commit
fails the gate instead of shipping mislabelled artefacts.

## What the version number promises

From v1.0.0-beta2, vx-cadno follows [semantic versioning](https://semver.org/).
Semver measures every release against a declared public API: a change that
breaks it needs a new major version, a backwards-compatible addition a new
minor, and a fix that does neither a new patch. The betas and release
candidates that lead to 1.0.0 already keep that promise, although semver
would allow a pre-release to break it: none of them from beta2 onwards breaks
the public API declared here, so nothing breaks it before 2.0.0. Until 1.0.0
is tagged they carry fixes only, so `main` takes no new features in the
meantime.

v1.0.0-alpha1 promised nothing. v1.0.0-beta1 made this promise, and it was
withdrawn so that the project could be renamed
([#738](https://github.com/voxpupuli/vx-cadno/issues/738)), which changes
names beta1 published. It is made again from beta2, whose release notes list
every name that changed.

**The rule.** The public API is whatever this documentation tells an operator,
or a tool an operator runs, to depend on: a setting to set, a path to mount or
read, a name or identity to pin or verify against, a metric or a value to alert
or match on. A change that breaks something the documentation describes that
way needs a new major version, unless it is listed below as not covered. The list that follows names what that means today; it is
a set of examples, and where it and the rest of the documentation disagree, the
rule wins.

1. **The HTTP API.** Every route, its request and response formats, its status
   codes, and who may reach it (its [authorisation
   tier](../api.md#authorization-tiers)), as [the API reference](../api.md)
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
   [the metrics reference](../metrics.md) describes it. Renaming or removing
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
     [verification steps](../../README.md#verifying-what-you-downloaded) pin.
9. **Log fields.** Structured field names, such as `client.cn` and
   `client.domain`; the field values the documentation tells you to match on,
   such as `reason="route requires admin access"`, the three shapes of
   `client.domain` and the `renewal` values; and the `event` value of each
   audit record and the attributes listed beside it, from the closed set in
   [the audit events table](../configuration.md#audit-events). Fields are how
   you find and join the records behind an alert.

Not covered, so free to change in a minor or patch release:

- **Log message text, and the order of fields in a record**, even where the
  documentation quotes a message or tells you to look for one. Logs are for a
  human to learn more once something has fired. Alert on a metric, or on an
  audit record's `event` field: every condition the documentation tells you to
  watch for has one or the other.
- **The HTTP fine print:** error-body wording, response headers other than
  `Content-Type`, the order of `certificate_statuses`, and the body and media
  type of a request no route serves, the same things the [Puppet-parity
  contract](../api.md#differences-from-openvox-server) leaves out.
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

[AGENTS.md's compatibility contracts](../../AGENTS.md#compatibility-contracts-do-not-rename)
are a subset of what this covers: the names that must not be rebranded.

## What a release produces

| Artefact | Produced by | Where it lands |
| --- | --- | --- |
| `vx-cadno_X.Y.Z_linux_amd64.tar.gz` | `mage build:distVariant` (Release workflow) | GitHub release assets |
| `vx-cadno_X.Y.Z_linux_arm64.tar.gz` | `mage build:distVariant` (Release workflow) | GitHub release assets |
| `vx-cadno_X.Y.Z_linux_amd64_fips.tar.gz` | `mage build:distVariant` (`GOEXPERIMENT=boringcrypto`) | GitHub release assets |
| `vx-cadno_X.Y.Z_linux_arm64_fips.tar.gz` | `mage build:distVariant` (`GOEXPERIMENT=boringcrypto`) | GitHub release assets |
| `vx-cadno_X.Y.Z_<variant>.spdx.json` / `.cdx.json` | Syft, via [`generate-sbom`](../../.github/actions/generate-sbom/action.yml) (one pair per variant) | GitHub release assets |
| `vx-cadno_X.Y.Z-1_<arch>.deb` (one per non-FIPS variant; a pre-release's name differs, see [packages](#packages)) | `mage build:packages` (Release workflow, packaging job) | GitHub release assets |
| `vx-cadno-X.Y.Z-<release>.<arch>.rpm` (one per non-FIPS variant; likewise) | `mage build:packages` (Release workflow, packaging job) | GitHub release assets |
| `checksums.txt` (SHA-256, covers the tarballs, the SBOMs and the packages) | Release workflow (`sha256sum` aggregate step) | GitHub release assets |
| `provenance.sigstore.json` | `actions/attest`, over every line of `checksums.txt` | GitHub release assets |
| GitHub release + auto-generated notes | `gh release create --draft --generate-notes`, then `gh release edit --draft=false` once the asset names are checked | Releases page |
| `ghcr.io/voxpupuli/vx-cadno:{X.Y.Z,X.Y,X,latest}` (distroless; `X` is omitted for `v0.*`, and a pre-release gets `X.Y.Z` alone) | *Container images* workflow | GHCR |
| `…:{X.Y.Z,X.Y,X,latest}-distroless` (the same images and the same omissions) | *Container images* workflow | GHCR |
| `…:{X.Y.Z,X.Y,X,latest}-alpine` (the same omissions) | *Container images* workflow | GHCR |
| `ghcr.io/voxpupuli/vx-cadno-charts/vx-cadno:X.Y.Z` | *Helm chart* workflow | GHCR (OCI, separate package) |

Every tarball, SBOM and package above, plus each published image and the chart,
carries SLSA v1.0 build provenance signed through Sigstore; the images and the chart are
additionally signed with `cosign sign`. `checksums.txt` is not itself an
attestation subject — its lines *are* the signed subject list, so it is
authenticated by the bundle rather than alongside it — and
`provenance.sigstore.json` is that bundle. See [verifying a
release](#verifying-a-release).

Each tarball contains both binaries, `vx-cadno` and `vx-cadno-ctl` (mode
0755), and the systemd unit `vx-cadno.service` (mode 0644) — see [running
under systemd](../systemd.md). Only Linux is built: there are no macOS or
Windows release artefacts. To build the same four tarballs (plus a
tarballs-only `checksums.txt`) locally in one go, run `mage build:dist`;
`mage build:packages` then builds the packages from those tarballs the same
way — it is an ordinary local target, not a workflow-only step. The SBOMs and
the provenance bundle are the two things that do not build locally: they are
produced by the release workflow only.

### Packages

The `.deb` and `.rpm` are built from the tarballs, not from a separate compile:
the binaries inside `vx-cadno_X.Y.Z-1_amd64.deb` are byte-for-byte the ones
inside `vx-cadno_X.Y.Z_linux_amd64.tar.gz`. What follows from that:

- **No package-specific SBOM.** The variant's existing SPDX and CycloneDX pair
  already describes the package's contents.
  - The cost is a mapping step: a consumer holding only
    `vx-cadno-X.Y.Z-1.x86_64.rpm` has to know that `x86_64` is the
    `linux_amd64` variant before it can find the matching
    `vx-cadno_X.Y.Z_linux_amd64.spdx.json`.
  - The rpm and deb architecture spellings are the ones each format uses
    natively — `x86_64`/`aarch64` for rpm, `amd64`/`arm64` for deb — and
    neither is the variant name.
- **A pre-release's package has two filenames.**
  - nfpm writes `1.0.0-beta2` as `1.0.0~beta2`, in the package's version (which
    is what sorts it before `1.0.0` in dpkg and rpm) and in its filename.
    `mage build:packages` and the Release workflow's package job keep that
    filename, because a repository that ingests the packages expects nfpm's own
    names.
  - GitHub renames a release asset with a `~` in it, so the release job swaps
    the tilde for a dot before it generates `checksums.txt`: the asset, its
    `checksums.txt` line and its attestation subject are all
    `vx-cadno_1.0.0.beta2-1_amd64.deb`. The attestation still verifies the
    tilde-named file from `dist/`, because it matches by digest.
  - `mage build:packages` refuses any other character GitHub might rename, and
    the release job checks the asset names before publishing.
- **The packages are attested with no extra step.** They are listed in
  `checksums.txt`, and the attestation's subjects are exactly that file's
  lines, so they acquire the same SLSA provenance the tarballs have.
- **The exact filenames are nfpm's.** Each is that format's conventional shape,
  built from `packaging/nfpm.yaml`. The `-1` in both is its `release` field,
  which nfpm appends to the deb's version and gives the rpm as a field of its
  own. There is no epoch; setting one, or changing the release, changes every
  filename above.

  Nothing in the repository checks the example filenames in this file:
  `verifyDistVariants` reads the workflows, not this file, and even there it
  matches only globbed extensions by design — so a filename written in prose
  cannot satisfy a guard by being written down.
- **`packageFormats` in `magefile.go` is the list of formats, and
  `mage build:packages` builds from it.**
  - `verifyDistVariants` holds `release.yml`'s package counts and globs, and
    `packages.yml`'s install legs, to that variable.
  - The packaging code iterates the same variable rather than a list of its own
    — which is the drift the `packaged` field was made a field to avoid.
  - `verifyDistVariants` cannot see the packaging code, though, so it is not
    what keeps the two together: a change giving the packaging code a second
    list must not be waved through on the strength of that check passing.
- **The FIPS variants are not packaged.** An operator under a FIPS obligation
  installs into a controlled estate rather than from a repository, so
  `linux_amd64_fips` and `linux_arm64_fips` ship as tarballs only. This is
  recorded as `packaged` on `distVariantSpec` in `magefile.go`, and
  `verifyDistVariants` holds `release.yml`'s package counts, and
  `packages.yml`'s build list and install legs, to it.

The packaging job must export `SOURCE_DATE_EPOCH`. nfpm stamps every
entry it generates from that variable, and `stageDocTree` stamps the
documentation tree with it too, so with it set a rebuild of the same inputs is
byte-identical and a published checksum keeps its meaning; with it unset the
packages carry the build's own clock and no two builds agree. The magefile
specs assert both halves of that — that two builds at one epoch are identical,
and that a build at a different epoch differs, because the first alone is
satisfied by any two builds inside the same second.

The major-only container tag (`:1`, `:2`) is deliberately suppressed while the
version is `v0.*`, because a `0.x` major carries no compatibility promise.

## The machinery

Three workflows fire off the same tag push. None re-runs the CI suite — each
starts with the shared verify gate described below, which checks that the
commit already passed both CI and the container image builds on `main`.
Release and Container images then run independently; the Helm chart build
waits for the unsuffixed (distroless) image before publishing, so that a published chart can
never name an image that does not exist.

Each workflow has its own gate, so one can fail while the others publish:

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
flowchart TD
  tag["Push of a v* tag"] --> gate1{"Gate"}
  tag --> gate2{"Gate"}
  tag --> gate3{"Gate"}
  subgraph release["Release"]
    gate1 --> build["Build archives and packages"] --> draft["Draft release, assets checked"] --> published["GitHub release published"]
  end
  subgraph images["Container images"]
    gate2 --> push["Build and push every image"] --> sign["Attest and sign"]
  end
  subgraph chart["Helm chart"]
    gate3 --> pack["Package the chart"] --> wait["Wait for the distroless image"] --> pushchart["Push, attest and sign the chart"]
  end
  push -.->|"image exists"| wait
  classDef sysA fill:#2f6dab,color:#ffffff,stroke:#7c8ba1
  classDef sysB fill:#1d7848,color:#ffffff,stroke:#7c8ba1
  classDef sysC fill:#7457b8,color:#ffffff,stroke:#7c8ba1
  class tag sysA
  class published,sign,pushchart sysB
  class gate1,gate2,gate3 sysC
```

| Workflow | File | What it does on a `v*` tag |
| --- | --- | --- |
| **Release** | [`release.yml`](../../.github/workflows/release.yml) | Verifies the tag equals `"v" +` the `internal/version` constant, builds each variant on a runner native to its architecture (`mage build:distVariant`, no cross toolchain), verifies each built artefact (binaries execute, FIPS variants carry boringcrypto build info), generates each variant's SBOM pair, packages the non-FIPS variants as `.deb` and `.rpm` on a single runner, then aggregates the lot, generates `checksums.txt`, attests provenance over everything it lists, creates the GitHub release as a draft, checks that every name in `checksums.txt` is one of its assets, and only then publishes it |
| **Container images** | [`container-images.yml`](../../.github/workflows/container-images.yml) | After the same verify gate, builds every image variant on native amd64 and arm64 runners, attests provenance and an SBOM pair per architecture, publishes multi-arch manifests, then attests and `cosign sign`s each published index. See [publishing container images](publishing-images.md) |
| **Helm chart** | [`helm-chart.yml`](../../.github/workflows/helm-chart.yml) | After the same verify gate, packages `charts/vx-cadno`, waits for the tag's unsuffixed image to appear, pushes the chart to `ghcr.io/voxpupuli/vx-cadno-charts` as an OCI artefact, attests and signs it against the digest the push reported, then pulls it back to prove the reference resolves |

> **CI's full suite does not re-run on tags.** Instead, all three
> tag-triggered workflows start with the shared
> [`verify-release-tag`](../../.github/actions/verify-release-tag/action.yml)
> gate: the tag must equal `"v" +` the `internal/version` constant, the Helm
> chart's `version` and `appVersion` must equal it too, and the tagged commit
> must be reachable from `main` and already have a passing run of each check
> `main`'s ruleset requires — *CI success* and *Container images success* —
> from GitHub Actions' push runs on `main` itself, i.e. it went green on
> `main`. A merged PR's head commit does not qualify, though it is an ancestor
> of `main` and passed its own PR runs: `main` never built that tree.
> Tagging an unprepared, unmerged, or red commit fails the gate instead of
> publishing. The gate then runs a fresh full `mage dev:vulncheck` on the
> tagged commit: *CI success* includes one, but from a push that may be days
> old, and an advisory published since then stops the release here rather
> than shipping. Each of the three workflows runs the scan for itself, so
> read the failed step's log before acting, because the failures need
> opposite remedies. Go by what the log names, not by the exit status alone:
> a stale entry exits 1, as a scan that could not run does.
>
> - **Something to fix**: an advisory listed with `FAILS` beneath it (exit
>   status 3), or an error saying an entry is accepted in
>   `vulncheckAccepted` but no longer reachable, so remove the entry (exit
>   status 1). The scan is the same in all three workflows, so none of them
>   published. The fix (a dependency or toolchain bump, a reviewed
>   `vulncheckAccepted` entry, or the stale entry's removal) lands on `main`
>   like any other change, and the tag moves to the commit that carries it,
>   as for any tag the gate refuses. To move it, while none of the three
>   workflows has published, delete it from `origin`
>   (`git push origin --delete v0.9.0`) and locally (`git tag -d v0.9.0`), then
>   tag the new commit as in [Cutting the release](#cutting-the-release).
> - **A scan that could not run**: exit status 1 with neither of those, such
>   as vuln.go.dev or the module proxy unreachable. Re-run that workflow's
>   failed jobs, and the tag stays. Check that the other two workflows
>   published too: a transient failure in one gate does not stop the others,
>   and moving the tag now would rebuild a version that is partly out.
>   For the full triage, see [testing.md](testing.md).
>
> (The artefact builds themselves are also exercised on every PR by CI's
> per-variant *Release artefact build* jobs, the packages by its *Packages*
> legs, which build them with `mage build:packages` and install each into a
> container booted with systemd, and the chart by its *Helm chart* job.)

## Before you tag

The versions in the commands on this page, such as `0.9.0` and `0.10.0-dev`,
are placeholders: substitute the version you are releasing.

1. **Land the version bump.** Run:

   ```console
   $ mage release:prepare 0.9.0
   ```

   It creates a `release/v0.9.0` branch off `origin/main`, sets the `Version`
   constant in
   [`internal/version/version.go`](../../internal/version/version.go) and the
   `version`/`appVersion` fields in
   [`charts/vx-cadno/Chart.yaml`](../../charts/vx-cadno/Chart.yaml) to
   match, pushes the branch, and opens the release PR with a preview of the
   auto-generated release notes in its body.

   The PR carries the
   `skip-changelog` label, which keeps it out of the next release's notes
   (see [What the generated notes include](#what-the-generated-notes-include)),
   and the command refuses to start, before it creates or pushes anything, if
   the repository has no such label.

   Merge that PR. The verify gate
   refuses a tag whose version does not match the constant — or the chart — at
   the tagged commit, so this must land first.

   Merging it also triggers the *Helm chart* workflow, which will deliberately
   publish nothing and say so: only `-dev` versions publish from `main`, since
   any other version is one somebody means to tag, and the chart for it belongs
   to that tag's gated build. (The manual equivalent: edit all
   three to the release version without the `v` prefix and open a PR yourself;
   `mage chart:version` checks they agree.)

2. **Confirm the target commit is green on `main`.**

   ```console
   $ git fetch origin
   $ git log --oneline -1 origin/main
   $ gh run list --branch main --limit 5
   ```

   Two aggregate jobs must be green: *CI success* (`ci.yml`) and *Container
   images success* (`container-images.yml`). The verify gate refuses a tag
   whose commit lacks a passing run of either.

   A later merge cancels a commit's
   CI run on `main` if it has not finished, and replaces a Container images run
   still waiting to start, leaving the commit without one or both; so tag the
   commit whose runs completed, normally the tip. You do not need to re-tag a
   tag pushed before they finish: once both pass, re-run the tag's failed
   workflows, and the gate reads the commit's checks afresh.

   The gate also scans the commit for vulnerabilities afresh, so check that
   no scheduled-scan tracking issue is open
   (`gh issue list --label ci --search 'govulncheck in:title'`), or run
   `mage dev:vulncheck` on the commit yourself. Either shows a new advisory
   before three tag workflows do.

3. **Check the tree builds the release artefacts.** This catches
   cross-compilation breakage before the workflow does:

   ```console
   $ mage build:dist
   $ ls -l dist/
   ```

   **This only completes on Linux.** The two pure-Go variants
   (`CGO_ENABLED=0`) cross-compile from anywhere, but the FIPS variants are
   `cgo` builds and need a Linux C toolchain per target architecture (the
   cross ones on Debian or Ubuntu: `gcc-aarch64-linux-gnu` /
   `gcc-x86-64-linux-gnu`).

   On macOS the FIPS builds fail with
   `cgo: C compiler "x86_64-linux-gnu-gcc" not found` (and the aarch64
   equivalent). The variants build concurrently, so the pure-Go tarballs are
   still written, but the run ends in an error and leaves `dist/` incomplete,
   with no `checksums.txt`. That is expected, not a regression.

   From macOS, either check the pure-Go variants only:

   ```console
   $ CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -o /dev/null ./cmd/...
   $ CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -o /dev/null ./cmd/...
   ```

   …and leave the FIPS builds to CI (a single variant can also be built with
   `mage build:distVariant linux_amd64`), or run the full thing in a
   container:

   ```console
   $ docker run --rm -v "$PWD:/src" -w /src golang:1-bookworm \
       sh -c 'apt-get update && apt-get install -y gcc-aarch64-linux-gnu \
              && go install github.com/magefile/mage@v1.17.2 && mage build:dist'
   ```

   That is for an amd64 host. The build needs a cross-compiler only for the
   other architecture's FIPS variant, so on arm64 (an Apple silicon Mac
   included) install `gcc-x86-64-linux-gnu` instead.

   The FIPS variants are the ones most likely to break, precisely because
   they are the only `cgo` builds in the set and the only ones you cannot
   casually check from a Mac.

4. **Skim the commits since the previous tag** so you know what the release
   notes ought to say:

   ```console
   $ git log --oneline --no-merges <previous-tag>..origin/main
   ```

   From v1.0.0-beta2, check for the notes [what the version number
   promises](#what-the-version-number-promises) requires, and write any that
   apply into the release's summary:

   - a release that cannot be rolled out one replica at a time, or must reach
     every replica before a feature is turned on;
   - a moved default that a shipped mixin window (a `*Window` key in
     `mixin/config.libsonnet`) is sized against;
   - a strengthened key-size or key-algorithm default;
   - and a break made under the security-fix reservation.

5. **Decide whether this is a pre-release.** See
   [Pre-1.0 and pre-release tags](#pre-10-and-pre-release-tags) below —
   a `v0.9.0` tag is *not* treated as a pre-release by the automation, and
   will claim the `latest` container tag.

## Cutting the release

`<commit-sha>` is the release PR's merge commit on `main`, normally
`origin/main` itself. Not the release branch's head, which is where
`mage release:prepare` leaves your checkout: a bare `git tag` there tags a
commit `main` never built, and the gate refuses it.

**Step 1: tag, inspect and push.**

```console
$ git fetch origin
$ git tag -a v0.9.0 <commit-sha> -m "vx-cadno 0.9.0"
$ git show v0.9.0                      # sanity-check the target and signature
$ git push origin v0.9.0
```

Notes:

- Use an **annotated** tag (`-a`). The workflows key off `github.ref_name`, so
  a lightweight tag technically works, but annotated tags carry the tagger,
  date, and message, and are what `git describe` prefers.
- Tags are signed automatically if you have `tag.gpgsign = true` set (this
  repository's maintainers do).
- Push the tag to **`origin` (`voxpupuli/vx-cadno`)**, not to a fork, when
  making a real release.
- `<commit-sha>` is optional; without it you tag `HEAD`, which is only correct
  if your local `main` is exactly `origin/main`. Being explicit is safer.
- The Release workflow publishes the GitHub release only after checking that
  every name in `checksums.txt` is one of its assets. Releases here are
  immutable once published, so that is the last point at which an asset can
  be corrected.
  - If the check fails, the run stops with the release still a draft: delete it
    with `gh release delete v0.9.0` (the tag stays), then fix the cause.
  - A re-run builds from the tagged commit, with that commit's `release.yml`
    and `magefile.go`, so it fails the same way: the fix goes on `main` and out
    in a new version and tag.
- If you have the repository's git hooks installed (`lefthook install`), the
  pre-push hook runs the version-match checks locally — both the
  `internal/version` constant and the chart's `version`/`appVersion` — and
  refuses a mismatching `v*` tag before it ever reaches the remote, the same
  checks the server-side gate would fail, minus the delete/fix/re-tag round
  trip.

**Step 2: watch all three workflows.**

```console
$ gh run list --limit 5
$ gh run watch <run-id>
```

The release build takes a few minutes; the container build is the slowest of
the three (four image builds plus two manifest merges). The chart build waits
for the unsuffixed image before publishing, so it finishes shortly after the
container build does.

**Step 3: bump to a development version.** After the release is out, return
`main` to a development version so builds from `main` stop identifying as the
release:

```console
$ mage release:prepare 0.10.0-dev
```

This opens a small "Bump version to 0.10.0-dev" PR, labelled `skip-changelog`
like the release PR; merge it.

## Verifying a release

Every artefact published from a `v*` tag — each tarball, each SBOM, each
package, each image and the chart — carries SLSA v1.0 build provenance, signed through Sigstore's
public-good instance with a short-lived certificate. There is
no signing key held anywhere: the identity in the certificate is the workflow
that produced the artefact, which is what a verifier should be checking anyway.

| Artefact | Provenance | SBOM | `cosign sign` signature |
| --- | --- | --- | --- |
| Release tarballs | `provenance.sigstore.json`, one bundle over every line of `checksums.txt` | Published as assets, both formats | — (the bundle is the signature) |
| Release packages (`.deb`, `.rpm`) | The same bundle — they are lines of `checksums.txt` too | — (the variant tarball's pair describes the same binaries) | — (the bundle is the signature; rpm header signing is a separate question, see below) |
| Container images, per architecture | Registry attestation on the digest | Registry attestation, both formats | Yes — written by the index's `--recursive` signing, not a separate call |
| Container image indexes | Registry attestation on the index digest | — (per-architecture SBOMs are the meaningful ones) | Yes, `--recursive` over the index and its children |
| Helm chart | Registry attestation on the pushed digest | — (no dependencies, nothing to catalogue) | Yes |

The reader-facing commands are in the [README](../../README.md#verifying-what-you-downloaded).
Three things belong here rather than there:

- **Verify against a digest, or against a pinned identity — not a bare tag.**
  Images are built for pull requests too, and those runs mint certificates whose
  identity ends `@refs/pull/N/merge`. `--certificate-identity-regexp` anchored to
  `@refs/tags/v` is what distinguishes a release build from a PR build.
- **`cosign sign` accepts a tag, and signing one would be a mistake.** A tag is
  mutable; the whole publishing path is careful to sign only digests it learned
  from the push itself — `imagetools create --metadata-file` for the image
  indexes, `helm push`'s reported digest for the chart. Nothing re-resolves a tag
  between publishing and signing. After signing, each workflow asserts that the
  tags it published still resolve to the digest it signed, which converts a lost
  race into a red build rather than a silently unsigned tag.
- **Neither package carries a signature its own package manager checks.** The
  `.rpm` has no rpm header signature, so `dnf` with `gpgcheck=1` finds nothing
  inside the package to verify. The `.deb` is in the same position for a
  different reason: `apt` verifies a repository's `InRelease` index rather than
  individual `.deb` files, and these packages are **release assets, not a
  repository** — so `apt install ./vx-cadno_X-1_amd64.deb` or `dpkg -i` verifies
  no signature at all.

  Index verification starts applying only once these
  packages are served from a signed apt repository, which does not exist yet —
  publishing them anywhere is
  [#257](https://github.com/voxpupuli/vx-cadno/issues/257), and signing an
  index is not in its scope.

  What both carry instead is the Sigstore bundle over `checksums.txt`, and
  neither package manager can read it, so **verifying the bundle is the only
  provenance check available for a downloaded package** — do it before
  installing either format. Signing rpm headers is
  [#256](https://github.com/voxpupuli/vx-cadno/issues/256), deferred on the
  question of whose key: an rpm signed with a key nobody publishes is
  verification theatre.

## Release notes

`release.yml` creates the release as a draft with
`gh release create --draft --generate-notes`, and publishes it with
`gh release edit --draft=false` once the asset names are checked.
`--generate-notes` asks GitHub to build the notes from the **merged pull
requests** between the previous release tag and this one. It produces a flat
"What's Changed" list plus a new contributors section and a full changelog
link.

**The notes are generated once, at release-creation time.** They are not
regenerated later, so editing them afterwards is safe and permanent.

### Curating the notes after the fact

The generated notes are a starting point, not the finished product. The
expected workflow is to let the automation create the release, then edit it:

```console
$ gh release view v0.9.0                       # read what was generated
$ gh release edit v0.9.0 --notes-file NOTES.md # replace wholesale
```

Write a short human summary at the top — what the release changes and what
state it is in — and either trim the dependency churn or fold the
auto-generated list into a collapsed `<details>` block beneath it.

To see what GitHub *would* generate before you tag, ask for it directly:

```console
$ gh api repos/voxpupuli/vx-cadno/releases/generate-notes \
    -f tag_name=v0.9.0 -f target_commitish=main --jq .body
```

That call is read-only and creates nothing, so it is a safe dry run.

### What the generated notes include

[`.github/release.yml`](../../.github/release.yml) configures the generated
notes: everything authored by `renovate[bot]` and `dependabot[bot]` is
excluded outright (dependency bumps dominate the merge history), and so is any
PR labelled `skip-changelog`. `mage release:prepare` puts that label on the
release and `-dev` bump PRs it opens, and any other PR with nothing to tell an
operator may carry it too. The remaining PRs are grouped by label —
`breaking` or `backwards-incompatible`, `enhancement` or `feature`, `bug` or
`bugfix`, `documentation` or `docs` — with unlabelled
PRs falling through to "Other changes". Labelling PRs as they merge is what
keeps the notes usable without hand-editing.

## Pre-1.0 and pre-release tags

A **semver pre-release tag** — any tag with a hyphen, e.g. `v0.9.0-rc1` — is
handled specially by the Release and Container images workflows: the GitHub
release is created with `--prerelease` (it will not appear as the latest stable
release), and `docker/metadata-action` withholds the `X.Y`, `X` and `latest`
container tags, so only the full version and its suffixed forms are published.
The Helm chart workflow treats it like any other tag — the chart publishes at
that exact version — and because only `-dev` versions publish from `main`,
merging the `-rc1` release-prep PR deliberately publishes nothing. Use a
pre-release tag for anything you do not want users upgrading to by default.

A plain `v0.9.0`, by contrast, is **not** a pre-release in semver terms
despite the `0.` major: it publishes as the latest stable GitHub release and
claims `ghcr.io/voxpupuli/vx-cadno:latest`, `:latest-distroless` and
`:latest-alpine`. The only
`v0.*` concession is the suppressed major-only container tag. If you want a
`0.x` release marked as a GitHub pre-release anyway, fix it afterwards with
`gh release edit v0.9.0 --prerelease`.

## Rehearsing on your own fork

The workflows derive everything they need from the repository they run in —
the image name is computed from `github.repository`, and the release is created
with the run's own `GITHUB_TOKEN` — so a fork is a complete, self-contained
rehearsal environment. Nothing points back at the upstream repository.

A fork run publishes to `ghcr.io/<you>/<fork-name>` and creates a release on
your fork. Both are throwaway.

### Setup (once)

1. Confirm the fork is **public** — the free `ubuntu-24.04-arm` runners used
   for the arm64 image builds are only free on public repositories. On a
   private fork the arm64 jobs queue indefinitely.
2. Confirm Actions are enabled and the workflows are active:

   ```console
   $ gh api repos/<you>/<fork>/actions/workflows --jq '.workflows[] | {name, state}'
   ```

3. Confirm the fork's `GITHUB_TOKEN` may write packages: Settings → Actions →
   General → *Workflow permissions* → **Read and write permissions**.
4. Check your remote actually points where you think. If you renamed the fork
   on GitHub, the local remote URL may still carry the old name and work only
   via GitHub's redirect:

   ```console
   $ git remote -v
   $ git remote set-url <remote> git@github.com:<you>/<fork>.git
   ```

5. Create the `skip-changelog` label. A fork does not inherit the upstream
   repository's labels, and `mage release:prepare` refuses to start without
   it, because it labels the PR it opens:

   ```console
   $ gh label create skip-changelog --repo <you>/<fork>
   ```

6. Expect the image and chart packages to be private: GHCR creates each one
   private on its first push. Once the rehearsal has pushed them, either make
   both public, as in [one-time repository
   setup](publishing-images.md#one-time-repository-setup-for-the-repository-owner),
   or log `docker`, `helm` and `cosign` in to `ghcr.io` before the checks below
   that read from it.

### The rehearsal

The verify gate applies on the fork too, so the rehearsal runs the real
process end to end — version-bump PR, merge, green CI, tag.

**Step 1: open the version-bump PR.**

```console
$ git push <fork-remote> main            # fork main must match what you'll tag
$ VX_CADNO_RELEASE_REMOTE=<fork-remote> mage release:prepare 0.9.0-test1
```

**Step 2: merge the PR it opens on the fork**, then wait for CI on the fork's
`main` to go green. The verify gate checks for passing *CI success* and
*Container images success* runs.

**Step 3: tag and push.**

```console
$ git fetch <fork-remote>
$ git tag -a v0.9.0-test1 <fork-remote>/main -m "release rehearsal"
$ git push <fork-remote> v0.9.0-test1
$ gh run list --repo <you>/<fork> --limit 5
```

Use a tag name you will never want upstream (`v0.9.0-test1`, `v0.0.1-rehearsal`)
so there is no chance of it being confused with the real thing later — the
hyphen also makes it a semver pre-release, so the rehearsal release is marked
as a pre-release and the fork's `latest` container tags stay untouched.

**Step 4: verify the results end to end**, once the three workflows have
finished:

```console
$ gh release view v0.9.0-test1 --repo <you>/<fork>
$ gh release download v0.9.0-test1 --repo <you>/<fork> --dir /tmp/rehearsal
$ cd /tmp/rehearsal && sha256sum -c checksums.txt
$ tar tzf vx-cadno_0.9.0-test1_linux_amd64.tar.gz
$ docker run --rm ghcr.io/<you>/<fork>:0.9.0-test1 --version
```

Worth checking specifically:

- All four tarballs are present, and one `.deb` and one `.rpm` for each of the
  two non-FIPS variants. Run `sha256sum -c` **without** `--ignore-missing`, so
  that a file listed in `checksums.txt` and absent from the download is a
  failure rather than a silent skip — that is the check, rather than a count
  to compare against a number written here, which would be one more
  hand-maintained copy of a quantity `verifyDistVariants` already owns:

  ```console
  $ sha256sum -c checksums.txt
  $ ls -1 *.deb *.rpm
  ```

- **Open one package of each format.**
  - CI's *Packages* legs install packages built by `mage build:packages` from
    the same commit and judge them from the installed state, on every pull
    request and every push to `main` — but not these.
  - The release workflow builds its packages again and publishes them without
    installing them, and unlike the tarballs, which `verify-dist-artifact`
    unpacks and executes, they have no check of their own.

  So this is the only time anyone looks inside the bytes that are published:

  ```console
  $ dpkg-deb -c vx-cadno_*_amd64.deb
  $ rpm -qlp vx-cadno-*.x86_64.rpm
  ```

  Both binaries should be present and executable, the systemd unit should be
  there, and the version in the filename should be the rehearsal version.

  nfpm rewrites a pre-release version for both formats — `0.9.0-test1`
  becomes `0.9.0~test1`, which sorts *before* `0.9.0` as it should — while the
  downloaded filenames read `0.9.0.test1`, because the release job swaps the
  tilde for a dot that GitHub keeps (see [packages](#packages)). Check the
  version inside, not just the name:

  ```console
  $ dpkg-deb -f vx-cadno_*_amd64.deb Version
  $ rpm -qp --qf '%{VERSION}-%{RELEASE}\n' vx-cadno-*.x86_64.rpm
  ```

- Each tarball contains both `vx-cadno` and `vx-cadno-ctl`, and both
  report the rehearsal version (with commit metadata) via `--version`.
- Each tarball also contains `vx-cadno.service`, and `tar tvzf` shows it as
  `-rw-r--r--` while the two binaries are `-rwxr-xr-x`.
- The FIPS binaries are genuinely boringcrypto builds:

  Unpack a FIPS tarball into a directory of its own and inspect the binary:

  ```console
  $ mkdir fips && tar xzf vx-cadno_0.9.0-test1_linux_amd64_fips.tar.gz -C fips
  $ go version -m fips/vx-cadno | grep -E 'boringcrypto|GOEXPERIMENT'
  ```

- The published manifest really is multi-arch:

  ```console
  $ docker buildx imagetools inspect ghcr.io/<you>/<fork>:0.9.0-test1
  ```

- All eight SBOMs are present, both formats for each variant, and each one
  actually catalogues the Go modules rather than being an empty document:

  ```console
  $ ls *.spdx.json *.cdx.json | wc -l          # expect 8
  $ jq '[.packages[].externalRefs[]?.referenceLocator
         | select(startswith("pkg:golang/"))] | length' \
      vx-cadno_0.9.0-test1_linux_amd64.spdx.json
  ```

- Provenance verifies, both ways — through GitHub and offline through the
  published bundle:

  ```console
  $ gh attestation verify vx-cadno_0.9.0-test1_linux_amd64.tar.gz --repo <you>/<fork> \
      --signer-workflow <you>/<fork>/.github/workflows/release.yml \
      --source-ref refs/tags/v0.9.0-test1
  $ cosign verify-blob-attestation vx-cadno_0.9.0-test1_linux_amd64.tar.gz \
      --bundle provenance.sigstore.json --type slsaprovenance1 \
      --certificate-identity https://github.com/<you>/<fork>/.github/workflows/release.yml@refs/tags/v0.9.0-test1 \
      --certificate-oidc-issuer https://token.actions.githubusercontent.com
  ```

  The second command is the one that matters most: it is the only check that
  the bundle published as a release asset is usable on its own. It also proves
  the multi-subject bundle resolves for an individual file — verify a second
  artefact against the *same* bundle to confirm that:

  ```console
  $ cosign verify-blob-attestation vx-cadno_0.9.0-test1_linux_arm64_fips.tar.gz \
      --bundle provenance.sigstore.json --type slsaprovenance1 \
      --certificate-identity https://github.com/<you>/<fork>/.github/workflows/release.yml@refs/tags/v0.9.0-test1 \
      --certificate-oidc-issuer https://token.actions.githubusercontent.com
  ```

- The image signature and attestations are discoverable on GHCR. This is the
  assumption the whole GitHub-native-attestation choice rests on — that cosign
  finds attestations GitHub pushed to the registry — so it is worth checking
  explicitly rather than inferring from a green build:

  ```console
  $ ident='^https://github\.com/<you>/<fork>/\.github/workflows/container-images\.yml@refs/tags/v'
  $ cosign verify ghcr.io/<you>/<fork>:0.9.0-test1 \
      --certificate-oidc-issuer https://token.actions.githubusercontent.com \
      --certificate-identity-regexp "$ident"
  $ cosign verify-attestation ghcr.io/<you>/<fork>:0.9.0-test1 \
      --type slsaprovenance1 \
      --certificate-oidc-issuer https://token.actions.githubusercontent.com \
      --certificate-identity-regexp "$ident"
  $ gh attestation verify oci://ghcr.io/<you>/<fork>:0.9.0-test1 --repo <you>/<fork> \
      --signer-workflow <you>/<fork>/.github/workflows/container-images.yml \
      --source-ref refs/tags/v0.9.0-test1
  ```

- `cosign sign --recursive` reached the children, not just the index. Signing an
  index assembled by `imagetools create` (rather than pushed directly by buildx)
  is the step most likely to surprise, so check a child manifest by digest:

  ```console
  $ child="$(docker buildx imagetools inspect ghcr.io/<you>/<fork>:0.9.0-test1 \
      --format '{{range .Manifest.Manifests}}{{if eq .Platform.Architecture "amd64"}}{{.Digest}}{{end}}{{end}}')"
  $ cosign verify "ghcr.io/<you>/<fork>@${child}" \
      --certificate-oidc-issuer https://token.actions.githubusercontent.com \
      --certificate-identity-regexp "$ident"
  ```

- The per-architecture SBOM attestations are discoverable, which is the one
  verification command a rehearsal would otherwise never exercise — the index
  carries provenance only, so a check against the tag passes without ever
  touching an SBOM:

  ```console
  $ gh attestation verify "oci://ghcr.io/<you>/<fork>@${child}" --repo <you>/<fork> \
      --signer-workflow <you>/<fork>/.github/workflows/container-images.yml \
      --source-ref refs/tags/v0.9.0-test1 \
      --predicate-type https://spdx.dev/Document/v2.3
  $ gh attestation verify "oci://ghcr.io/<you>/<fork>@${child}" --repo <you>/<fork> \
      --signer-workflow <you>/<fork>/.github/workflows/container-images.yml \
      --source-ref refs/tags/v0.9.0-test1 \
      --predicate-type https://cyclonedx.org/bom
  ```

- The chart is signed too:

  ```console
  $ cosign verify ghcr.io/<you>/<fork>-charts/vx-cadno:0.9.0-test1 \
      --certificate-oidc-issuer https://token.actions.githubusercontent.com \
      --certificate-identity-regexp \
        '^https://github\.com/<you>/<fork>/\.github/workflows/helm-chart\.yml@refs/tags/v'
  ```

- The chart published, and its image tag is the release version:

  ```console
  $ helm show chart oci://ghcr.io/<you>/<fork>-charts/vx-cadno --version 0.9.0-test1
  $ helm template vx-cadno oci://ghcr.io/<you>/<fork>-charts/vx-cadno \
      --version 0.9.0-test1 | grep 'image:'
  ```

  The chart's `version` and `appVersion` should both be `0.9.0-test1`, and the
  rendered image reference `ghcr.io/voxpupuli/vx-cadno:0.9.0-test1`.
  The chart's default `image.repository` is the upstream one — a fork
  rehearsal publishes the chart to the fork but the chart still points at the
  upstream image, which is correct: the chart's image default is not derived
  from the repository it was built in.

### Cleaning up

**Step 1: delete the release, the tag and the branch.** `release:prepare` left
your checkout on the release branch, so switch away from it first.

```console
$ gh release delete v0.9.0-test1 --repo <you>/<fork> --yes
$ git push <fork-remote> --delete v0.9.0-test1 release/v0.9.0-test1
$ git tag -d v0.9.0-test1
$ git switch main
$ git branch -D release/v0.9.0-test1
```

**Step 2: delete the image package versions.** The GHCR package versions have to
be deleted separately, from the package's *Versions* page on GitHub, or by ID.
List the IDs, with their tags:

```console
$ gh api /user/packages/container/<fork-name>/versions \
    --jq '.[] | {id, tags: .metadata.container.tags}'
```

Then delete each one:

```console
$ gh api --method DELETE /user/packages/container/<fork-name>/versions/<version-id>
```

**Step 3: delete the chart package versions.** The chart lives in a package of
its own, `<fork-name>-charts/vx-cadno`, which has to be cleaned up separately.
List its IDs the same way, with `<fork-name>-charts%2Fvx-cadno` as the package
name:

```console
$ gh api --method DELETE /user/packages/container/<fork-name>-charts%2Fvx-cadno/versions/<version-id>
```

Deleting the rehearsal tags is not strictly necessary, but leaving them behind
means a later `git fetch --tags` from the fork pollutes your local tag list.

## Known gaps

These are current limitations of the release machinery rather than things you
can work around at release time. Some are tracked for a later release
([#256](https://github.com/voxpupuli/vx-cadno/issues/256),
[#257](https://github.com/voxpupuli/vx-cadno/issues/257)); others are
accepted trade-offs, recorded here so that the limitation is not a surprise
rather than because anyone intends to fix them.

Two entries that stood here
previously — unsigned artefacts, and tag builds restoring Go caches saved on
`main` — are closed: the first with [signing and
provenance](#verifying-a-release), the second by building the binaries and
packaging the chart without restoring a Go cache.

`mage dev:check` keeps the
second closed: it fails if a workflow whose `push` trigger can fire on a tag
has an `actions/setup-go` step without `cache: false`, an `actions/cache`
step, or a BuildKit cache on `docker/build-push-action`. It reads only the
steps written in those workflow files. A composite action or reusable
workflow they call is not opened, and a workflow that reaches a tag by
another trigger, such as `create`, is not selected. None of those restores a
cache today.

| Gap | Impact |
| --- | --- |
| **`helm verify` has nothing to check.** | The chart is signed with cosign and carries SLSA provenance like everything else, but it is packaged without `helm package --sign`, so there is no `.prov` file for `helm push` to upload. Helm's own provenance mechanism is PGP: it wants a long-lived keyring, which is the thing Sigstore's short-lived certificates exist to avoid. Anyone whose tooling asserts specifically on `helm verify`, rather than on a cosign signature, is not served. |
| **No package manager checks a signature on either format.** | The same gap in a second ecosystem, and it covers both packages rather than only the `.rpm`. The `.rpm` carries no rpm header signature, so a `gpgcheck=1` repository rejects it. The `.deb` is unverified too, for a different reason: `apt` checks a repository's `InRelease` index, and a release asset is not served from a repository — `apt install ./file.deb` and `dpkg -i` check nothing. Both carry the Sigstore bundle over `checksums.txt`, which neither tool can read, so that bundle is the only provenance check a downloader has. Signing rpm headers is [#256](https://github.com/voxpupuli/vx-cadno/issues/256). Nothing tracks a signed apt repository; [#257](https://github.com/voxpupuli/vx-cadno/issues/257) publishes the packages to a bucket but does not sign an index. See [verifying a release](#verifying-a-release). |
| **Nothing installs the packages a release publishes.** | Tarballs are unpacked and their binaries executed by `verify-dist-artifact` before they are attested. The release's packages have no counterpart: they are built again from the tag and checksummed, attested and published without being installed. CI's *Packages* legs install packages built by the same `mage build:packages` from the same commit, on every pull request and on the push to `main` whose *CI success* the tag gate requires, so a packaging defect fails there before a tag. What they cannot see is the published bytes themselves, which is why the [rehearsal checklist](#rehearsing-on-your-own-fork) still asks a maintainer to open one by hand. Running the legs in the release workflow was left out of [#254](https://github.com/voxpupuli/vx-cadno/issues/254) deliberately. |
