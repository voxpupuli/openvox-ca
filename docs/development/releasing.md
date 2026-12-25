# Cutting a release

> This is a maintainer reference. It describes how to publish a tagged release
> of vx-cadno and what the automation does. Two companion pages cover
> [rehearsing a release on your own fork](releasing/rehearsal.md), which comes
> before touching the upstream repository, and
> [what the version number promises](releasing/versioning.md#what-the-version-number-promises),
> the public API that semantic versioning covers from v1.0.0-beta2.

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

What counts as the public API, and which changes need a major release. See
[What the version number promises](releasing/versioning.md).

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

  Nothing in the repository checks the example filenames in this file, so update
  them by hand ([why](design-notes.md#example-filenames-that-nothing-checks)).
- **`packageFormats` in `magefile.go` is the list of formats, and
  `mage build:packages` builds from it.**
  - `verifyDistVariants` holds `release.yml`'s package counts and globs, and
    `packages.yml`'s install legs, to that variable.
  - `verifyDistVariants` cannot see the packaging code, so its passing does not
    show that the packaging code still uses that variable. Do not give the
    packaging code a second list
    ([why](design-notes.md#one-list-of-package-formats)).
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
packages carry the build's own clock and no two builds agree
([how that is tested](design-notes.md#testing-that-packages-rebuild-identically)).

The major-only container tag (`:1`, `:2`) is deliberately suppressed while the
version is `v0.*`, because a `0.x` major carries no compatibility promise.

## The machinery

Three workflows fire off the same tag push. None re-runs the CI suite — each
starts with the shared verify gate described below, which checks that the
commit already passed both CI and the container image builds on `main`.
Release and Container images then run independently; the Helm chart build
waits for the unsuffixed (distroless) image before publishing, so that a published chart can
never name an image that does not exist.

Each workflow has its own gate, so one can fail while another publishes. The
chart also needs the distroless image to exist:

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
              && go run mage.go build:dist'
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
   promises](releasing/versioning.md#what-the-version-number-promises) requires, and write any that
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

The reader-facing commands are in the [install guide](../installing.md#verifying-what-you-downloaded).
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

<a id="setup-once"></a>
<a id="the-rehearsal"></a>
<a id="cleaning-up"></a>

## Rehearsing on your own fork

Running the whole release on a fork, and cleaning up afterwards. See
[Rehearsing on your own fork](releasing/rehearsal.md).

## Known gaps

These are current limitations of the release machinery rather than things you
can work around at release time. Some are tracked for a later release
([#256](https://github.com/voxpupuli/vx-cadno/issues/256),
[#257](https://github.com/voxpupuli/vx-cadno/issues/257)); others are
accepted trade-offs, recorded here so that the limitation is not a surprise
rather than because anyone intends to fix them.

Tag builds must not restore a cache saved on `main`. `mage dev:check` fails on
one, but reads only the steps written in tag-triggered workflow files, not the
composite actions or reusable workflows they call
([why](design-notes.md#closed-release-gaps-and-the-limits-of-the-cache-guard)).

| Gap | Impact |
| --- | --- |
| **`helm verify` has nothing to check.** | The chart is signed with cosign and carries SLSA provenance like everything else, but it is packaged without `helm package --sign`, so there is no `.prov` file for `helm push` to upload. Helm's own provenance mechanism is PGP: it wants a long-lived keyring, which is the thing Sigstore's short-lived certificates exist to avoid. Anyone whose tooling asserts specifically on `helm verify`, rather than on a cosign signature, is not served. |
| **No package manager checks a signature on either format.** | The same gap in a second ecosystem, and it covers both packages rather than only the `.rpm`. The `.rpm` carries no rpm header signature, so a `gpgcheck=1` repository rejects it. The `.deb` is unverified too, for a different reason: `apt` checks a repository's `InRelease` index, and a release asset is not served from a repository — `apt install ./file.deb` and `dpkg -i` check nothing. Both carry the Sigstore bundle over `checksums.txt`, which neither tool can read, so that bundle is the only provenance check a downloader has. Signing rpm headers is [#256](https://github.com/voxpupuli/vx-cadno/issues/256). Nothing tracks a signed apt repository; [#257](https://github.com/voxpupuli/vx-cadno/issues/257) publishes the packages to a bucket but does not sign an index. See [verifying a release](#verifying-a-release). |
| **Nothing installs the packages a release publishes.** | Tarballs are unpacked and their binaries executed by `verify-dist-artifact` before they are attested. The release's packages have no counterpart: they are built again from the tag and checksummed, attested and published without being installed. CI's *Packages* legs install packages built by the same `mage build:packages` from the same commit, on every pull request and on the push to `main` whose *CI success* the tag gate requires, so a packaging defect fails there before a tag. What they cannot see is the published bytes themselves, which is why the [rehearsal checklist](releasing/rehearsal.md#rehearsing-on-your-own-fork) still asks a maintainer to open one by hand. This gap is deliberate ([why](design-notes.md#installing-release-packages-before-publishing)). |
