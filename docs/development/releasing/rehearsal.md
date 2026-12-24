# Rehearsing on your own fork

For maintainers testing the release workflows. Back to
[Cutting a release](../releasing.md).

The workflows derive everything they need from the repository they run in —
the image name is computed from `github.repository`, and the release is created
with the run's own `GITHUB_TOKEN` — so a fork is a complete, self-contained
rehearsal environment. Nothing points back at the upstream repository.

A fork run publishes to `ghcr.io/<you>/<fork-name>` and creates a release on
your fork. Both are throwaway.

## Setup (once)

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
   setup](../publishing-images.md#one-time-repository-setup-for-the-repository-owner),
   or log `docker`, `helm` and `cosign` in to `ghcr.io` before the checks below
   that read from it.

## The rehearsal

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
  failure rather than a silent skip. That command is the check, not a count of
  the files ([why](../design-notes.md#counting-release-artefacts-in-the-rehearsal)):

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
  tilde for a dot that GitHub keeps (see [packages](../releasing.md#packages)). Check the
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

## Cleaning up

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
