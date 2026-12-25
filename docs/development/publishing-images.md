# Publishing container images

> This is a maintainer/CI reference. If you only want to **run** the published
> images, see [container images](../container-images.md). For the release
> process that triggers the versioned image builds, see
> [cutting a release](releasing.md). Back to the
> [development documentation](README.md).

The [`Container images`](../../.github/workflows/container-images.yml) workflow
builds the two runtime images and publishes multi-arch manifests to the GitHub
Container Registry (GHCR).

| Variant | Dockerfile | Base image | Tag suffix |
| --- | --- | --- | --- |
| Distroless | [`Dockerfile.distroless`](../../Dockerfile.distroless) | `gcr.io/distroless/static-debian13:nonroot` | *(none)*, and `-distroless` |
| Alpine | [`Dockerfile.alpine`](../../Dockerfile.alpine) | `alpine` | `-alpine` |

Every variant is built for `linux/amd64` and `linux/arm64` and published as a
single multi-arch manifest per variant, as `ghcr.io/voxpupuli/vx-cadno`. The
variant list is written once, in the workflow's setup job, with each variant's
Dockerfile and tag suffix; the build and merge jobs both read it. The
unsuffixed variant also carries an alias, `-distroless`: the merge job
publishes each of its tags a second time with the alias appended.

The Alpine and distroless bases are pinned by digest and Renovate refreshes the
digests. For distroless that is the digest of its `nonroot` tag, the only kind
of update it can offer: the Debian release is part of the image's name, so
moving to the next one (`static-debian14`) is a hand edit.

## When images are built

| Trigger | What happens |
| --- | --- |
| **Push to `main`** | Builds every variant on both architectures and pushes the rolling `edge` (and `main`) tags, plus their `-distroless` and `-alpine` counterparts. `edge` always points at the latest default-branch build. |
| **Release tag** (`git push` of a `v*` tag) | Builds every variant on both architectures and pushes the semver tags (`1.2.3`, `1.2`, and — for v1+ only — `1`), `latest`, and their `-distroless` and `-alpine` counterparts. The major-only tag is suppressed for `v0.*` because a `0.x` major carries no compatibility promise. A pre-release tag (one with a hyphen, such as `v1.0.0-rc1`) gets only its full version tag and its suffixed counterparts: `X.Y`, `X` and `latest` are withheld. |
| **Manual** (Actions → *Container images* → *Run workflow*) | Builds everything. Pushes only if you tick the **push** input; otherwise it builds and smoke-tests without publishing. The tags follow the ref you run it from: `main` gives `edge` and `main`, another branch gives a tag named after the branch, and a `v*` tag gives the same tags as a release tag push, `latest` included for a final release. Each has its suffixed counterparts. |
| **Pull request** | Always builds every variant on both architectures as a validation check. Same-repo PRs also push a throwaway `pr-<n>` tag; fork PRs build only and discard the result (their token cannot write packages). The *Container images success* job aggregates the run, and `main`'s ruleset requires it, so a PR whose image build fails cannot merge. On a same-repo PR that includes publishing and signing `pr-<n>`, so a GHCR or Sigstore outage blocks it too: re-run the failed jobs once the service is back. Within a day, that is; the digests `merge` reads expire after one, so later re-run all jobs or push again. If the outage will not wait, a maintainer can instead dispatch the workflow on the PR's branch with **push** unticked: that run builds and smoke-tests every leg, skips `merge`, and reports *Container images success* on the same head commit, without publishing or signing `pr-<n>`. |

Architecture builds run on native GitHub-hosted runners — `ubuntu-latest`
(amd64) and `ubuntu-24.04-arm` (arm64) — and the per-architecture digests are
merged into the final manifest. No QEMU emulation is involved, so arm64 builds
run at native speed.

## Provenance, SBOMs and signatures

Every push — release tags, `edge`/`main`, and same-repo PR tags alike — is
signed. Fork PRs push nothing and so sign nothing; their token could not mint a
certificate in any case. Everything is keyed off the same `setup.outputs.push`
output as the build itself, so "was it published" and "was it signed" cannot
diverge.

| Where | What is attached | Attached to |
| --- | --- | --- |
| `build` (×4) | SLSA v1.0 provenance; SBOMs in SPDX-JSON and CycloneDX-JSON | The per-architecture digest |
| `merge` (×2) | SLSA v1.0 provenance; a `cosign sign` signature, `--recursive` | The index digest — and, via `--recursive`, each child manifest |

The per-architecture images are the ones worth cataloguing: each has its own
binary and its own base package set, so the SBOM records whichever Debian or
Alpine packages that variant carries, as well as the Go modules. The packages
are not enumerated here: the authority is the runtime-stage `apk add` line in
[`Dockerfile.alpine`](../../Dockerfile.alpine), or for distroless the base
image named in [`Dockerfile.distroless`](../../Dockerfile.distroless).
Syft reads the image back out of the registry by digest rather than scanning a
local rebuild, so the document describes what was actually pushed. The merged
index carries provenance only; an SBOM of an index would just be the union of
documents already attached to its children.

Attestations are pushed to the registry (`push-to-registry: true`), so they are
discoverable through the OCI 1.1 referrers API and readable with `cosign` as
well as `gh attestation verify`. `cosign sign` runs in addition to the
attestations because an admission policy that asserts "this image is signed"
wants a signature, not a predicate — `cosign verify` and
`cosign verify-attestation` are different checks.

**BuildKit's own attestations remain disabled** (`provenance: false`). They are
unsigned, so they do not establish authenticity on their own, and the extra
manifests they create are what breaks the push-by-digest + `imagetools create`
merge in the first place. The attestations above replace them rather than
supplement them.

### Nothing re-resolves a tag

A tag is mutable, so re-reading one between publishing and signing would open a
window in which the thing signed is not the thing published. The workflow avoids
that end to end:

- Per-architecture images are pushed with `push-by-digest=true` and never receive
  a tag at all; `docker/build-push-action` reports the digest it pushed, and that
  digest is what crosses the job boundary.
- `imagetools create --metadata-file` reports the digest of the index it just
  pushed. The obvious alternative — `imagetools inspect <tag>` — is a fresh tag
  resolution and is exactly the race being avoided.
- `actions/attest` is given `subject-digest`; `cosign sign` is given
  `${IMAGE}@${digest}`. `cosign sign` will accept a tag, which is why this is
  worth stating: signing one would be the mistake.
- After signing, the job asserts that every tag it published still resolves to
  the digest that was signed, and fails if not. That does not prevent a race — it
  converts one from a silently unsigned tag into a red build.

See [verifying what you downloaded](../installing.md#verifying-what-you-downloaded)
for the verification commands, and
[verifying a release](releasing.md#verifying-a-release) for what each artefact
carries.

## One-time repository setup (for the repository owner)

These steps must be performed once by someone with admin access to the upstream
repository. If policy stops the workflow's token writing packages, every build
that pushes (a release, a push to `main`, a same-repo PR, and a manual run with
**push** ticked) fails at the push step until step 1 is done; fork PR builds
still work, since they do not push. Steps 2 and 3 follow the first successful
push, which creates the packages, and control who can pull them.

**Steps 2 and 3 have to be repeated after the rename to vx-cadno.** The image
and chart packages are named from the repository, so the first push after the
repository becomes `voxpupuli/vx-cadno` creates new `vx-cadno` and
`vx-cadno-charts/vx-cadno` packages, private like any new one. The old
`openvox-ca` packages keep their own settings. Make both new ones public and
link the chart package before v1.0.0-beta2 is announced, and check with an
anonymous `docker pull` and `helm pull` from a machine that is not logged in to
GHCR, since a private package fails only for users who are.

1. **Allow Actions to publish packages.**
   Settings → Actions → General → *Workflow permissions*. The build and merge
   jobs already request `packages: write` (the grant is per-job, not
   workflow-wide), but if an organization policy overrides this, select
   **Read and write permissions** (or explicitly allow the `GITHUB_TOKEN` to
   write packages for this repository).

2. **Publish a release to create the package, then set its visibility.**
   The GHCR package is created on the first successful push and is **private**
   by default. To make the images publicly pullable: your profile or organisation →
   *Packages* → `vx-cadno` → *Package settings* → *Change visibility* →
   **Public**. The package is automatically linked to this repository via the
   `org.opencontainers.image.source` label.

3. **Set the Helm chart package's visibility too.**
   The chart is published by [`helm-chart.yml`](../../.github/workflows/helm-chart.yml)
   into a *second*, separate GHCR package —
   `vx-cadno-charts/vx-cadno` — because one package cannot hold both
   container images and a chart. It is created private on its first push and
   needs the same *Change visibility* → **Public** treatment. The chart's
   [`Chart.yaml`](../../charts/vx-cadno/Chart.yaml) lists this repository in
   `sources`, which Helm records as the `org.opencontainers.image.source`
   annotation. Check that the package settings page shows the repository
   linked, and link it by hand if it does not.

4. **arm64 runners.**
   The `ubuntu-24.04-arm` runner used for arm64 is free for **public**
   repositories. For a private repository you must provision arm64 runners
   (GitHub-hosted larger runners or self-hosted) or the arm64 build jobs will
   queue indefinitely.

5. **Fork pull-request approval (the build "gate").**
   GitHub holds workflow runs on PRs from first-time contributors until a
   maintainer approves them (Settings → Actions → General → *Fork pull request
   workflows from outside collaborators*). Fork PRs still build once approved,
   but their `GITHUB_TOKEN` is read-only, so the build result is discarded
   rather than pushed.

6. **Require both aggregate checks on `main`.**
   Settings → Rules → Rulesets → the ruleset targeting the default branch →
   *Require status checks to pass*:

   - Add **CI success** and **Container images success**, by job name.
   - Set each one's source to **GitHub Actions**, so that no other app or token
     can satisfy it by posting a status of the same name.
   - The names must match `requiredCheckAggregates` in
     [`magefile.go`](../../magefile.go), which `mage dev:check` holds the
     workflows to, and the release tag gate's list in
     [`verify-release-tag`](../../.github/actions/verify-release-tag/action.yml),
     which `mage test:magefile` holds to the same variable.

   Neither workflow can see the other's jobs, so leaving one out lets a PR merge
   with that workflow red, which is how
   [#454](https://github.com/voxpupuli/vx-cadno/pull/454) merged with its Alpine
   builds failing.

   Adding a check strands the PRs already open: their existing runs used the
   old workflow, and re-running them does not pick up the new job. Each needs
   a fresh event (a push, *Update branch*, or close and reopen) before it can
   merge.
