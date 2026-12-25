# Contributing to vx-cadno

Thanks for your interest in improving **vx-cadno**. This guide covers building,
testing, and submitting changes. If you are deploying vx-cadno rather than
working on it, start with the [README](README.md) and the user-facing
[documentation](docs/).

[`AGENTS.md`](AGENTS.md) is the **authoritative** reference for repository
conventions (testing framework, compatibility contracts, commit style). This
guide is the human-friendly entry point; where the two overlap, AGENTS.md wins.

## Prerequisites

- Go at or above the `go` directive in [`go.mod`](go.mod). Under its default
  `GOTOOLCHAIN=auto` an older Go from 1.21 onwards fetches that toolchain
  itself; one before 1.21, or a distribution package that sets
  `GOTOOLCHAIN=local`, fails to build instead
- git (any supported version — the magefile suite's fixtures isolate themselves
  from your own git config by redirecting `HOME` as well as setting
  `GIT_CONFIG_GLOBAL`, so they do not depend on the 2.32+ variables alone)
- [jq](https://jqlang.org/), which the magefile suite (`mage test:magefile`,
  and the pre-push hook that runs it) uses to stand in for `gh api --jq`
- [Mage](https://magefile.org/), the build tool this repo uses instead of Make:
  `go install github.com/magefile/mage@latest` (or run targets with
  `go run mage.go <Target>`)
- A C compiler (gcc or clang; `build-essential` on Debian/Ubuntu, the Xcode
  Command Line Tools on macOS), because `mage test:unit` and the Go backend
  suites (`mage test:backendsPostgres`, `test:backendsMySQL`,
  `test:backendsEtcd` and `test:backendsRedisGo`) run under the race detector,
  which needs cgo — see
  [Testing](docs/development/testing.md). Present by default on most systems; a
  slim container image may not have one. The product build is unaffected — it
  is still `CGO_ENABLED=0`.
- Docker with the Compose plugin, or Podman with
  [podman-compose](https://github.com/containers/podman-compose) 1.6.0 or later,
  for the integration and stack tests. Where your distribution packages an older
  podman-compose, `pip install podman-compose` provides a current one
- Only to run the vulnerability scan locally (CI always runs it):
  [govulncheck](https://go.dev/doc/tutorial/govulncheck)
  (`go install golang.org/x/vuln/cmd/govulncheck@v1.11.0`)
- Only if you are changing the Helm chart under [`charts/`](charts/):
  [Helm](https://helm.sh/docs/intro/install/) and
  [kubeconform](https://github.com/yannh/kubeconform)
  (`go install github.com/yannh/kubeconform/cmd/kubeconform@v0.8.0`)

## Building

```bash
git clone https://github.com/voxpupuli/vx-cadno.git
cd vx-cadno

# Build both binaries to bin/
mage build:all

# Or with plain Go
go build -o bin/vx-cadno     ./cmd/vx-cadno
go build -o bin/vx-cadno-ctl ./cmd/vx-cadno-ctl

# Render the systemd unit template for a prefix, into dist/
mage build:unit /usr/local/bin

# Build the deb and rpm. Both packaged variants, because build:packages
# builds every one of them and refuses if a tarball is missing.
mage build:distVariant linux_amd64
mage build:distVariant linux_arm64
mage build:packages
```

`build:unit` takes the prefix because the unit is one template rendered per
channel: tarballs get `/usr/local/bin`, packages get `/usr/bin`.
`build:packages` builds no binaries — it reads the tarballs `build:dist` or
`build:distVariant` left in `dist/` and writes the packages beside them. It
checks every packaged variant's tarball before writing anything, so a missing
one fails the run with nothing written and names all of them at once.

### FIPS build (Linux/amd64)

vx-cadno builds with `CGO_ENABLED=0` by default. A FIPS-mode build links
BoringCrypto:

```bash
mage build:fips   # → bin/vx-cadno + bin/vx-cadno-ctl  (GOEXPERIMENT=boringcrypto, CGO_ENABLED=1)
```

### Building without network access

The build needs the Go modules in [`go.mod`](go.mod), and the Go release its
`go` directive names. Fetch both on a connected machine with the same operating
system and architecture, then carry them over:

1. On the connected machine, fill a module cache beside a fresh checkout. The
   last command adds the Go toolchain `go.mod` names, which Go otherwise fetches
   only if its own version is older:

   ```bash
   git clone https://github.com/voxpupuli/vx-cadno.git
   cd vx-cadno
   export GOMODCACHE="$PWD/../vx-cadno-modules"
   go mod download
   go mod download "golang.org/toolchain@v0.0.1-go$(go list -m -f '{{.GoVersion}}').$(go env GOOS)-$(go env GOARCH)"
   ```

2. Copy `vx-cadno/` and `vx-cadno-modules/` to the offline machine, side by
   side. The cache takes about 1.5 GB. That machine needs Go installed, 1.21 or
   newer. If it is older than `go.mod` asks for, leave `GOTOOLCHAIN` at its
   default, `auto`, so that it uses the toolchain from step 1.
3. On the offline machine, build from the copied cache:

   ```bash
   cd vx-cadno
   export GOMODCACHE="$PWD/../vx-cadno-modules" GOPROXY=off
   go run mage.go build:all      # → bin/vx-cadno and bin/vx-cadno-ctl
   ```

`GOPROXY=off` makes a missing module fail the build at once instead of trying
the network. This covers `build:all` only: the linters, the vulnerability scan
and the container suites fetch more than the modules.

## Testing

```bash
# Run all unit tests (with coverage, under -race; needs cgo and a C compiler)
mage test:unit

# Format, vet, tidy modules, lint, and check the workflows for drift (the CI gate)
mage dev:check

# Scan for known vulnerabilities the code can reach (needs network; CI runs it too)
mage dev:vulncheck

# The same scan, failing only on what your branch adds, as CI does for a PR
mage dev:vulncheckSince "$(git merge-base origin/main HEAD)"

# Run integration tests using the compose stack
mage test:integCompose
```

The full set of suites — unit, compose integration, the OpenVox stack test, load
tests, and the per-backend integration suites — is documented in
[development/testing.md](docs/development/testing.md).

The vulnerability scan fails on any reachable advisory that `vulncheckAccepted`
in `magefile.go` does not accept for that scan. On a pull request it fails only
on one your change adds: an advisory `main` already reaches shows up as a
warning in the job summary rather than failing your PR. Accepting one is a
reviewed change to that list, with a reason. See
[development/testing.md](docs/development/testing.md) for how the list works and
where CI runs each scan.

Markdown documentation is linted with
[markdownlint-cli2](https://github.com/DavidAnson/markdownlint-cli2) against
[`.markdownlint-cli2.yaml`](.markdownlint-cli2.yaml). Run it (and auto-fix most
issues) before pushing doc changes. CI installs the version, and every package
it depends on, from the lockfile in [`.github/markdownlint/`](.github/markdownlint/);
to run exactly that:

```bash
npm ci --prefix .github/markdownlint --ignore-scripts
.github/markdownlint/node_modules/.bin/markdownlint-cli2 --fix
```

markdownlint checks each page on its own. The magefile suite
(`mage test:magefile`) checks what crosses pages: that a link to a heading on
another page still lands on one, that the cosign and `gh attestation`
identities the pages pin still name this repository's signing workflows, that
releasing.md's tag step matches the one `mage release:prepare` gives, and
that no page names the project's old name more often than it is allowed to. Run
it after renaming a heading or touching any of those.

The packages' maintainer scripts are linted with
[ShellCheck](https://github.com/koalaman/shellcheck) **v0.11.0**, the version
CI pins, and as POSIX `sh` rather than the shell on your machine: they run
under whatever `/bin/sh` the target distribution has. Run it before pushing a
change under `packaging/scripts/`:

```bash
shellcheck -s sh packaging/scripts/first-boot packaging/scripts/record-environment \
  packaging/scripts/write-ctl-config packaging/scripts/debian-config \
  packaging/scripts/preinstall packaging/scripts/postinstall \
  packaging/scripts/preremove packaging/scripts/postremove \
  packaging/scripts/posttrans packaging/scripts/ssl-dirs
```

A new maintainer script has to be added to the `shellcheck` job in
`.github/workflows/ci.yml` as well as to `packaging/nfpm.yaml`; `mage dev:check`
fails until both name it.

## Repository conventions

See [`AGENTS.md`](AGENTS.md) for the details. The essentials:

- **Tests use [Ginkgo](https://onsi.github.io/ginkgo/) v2 + [Gomega](https://onsi.github.io/gomega/)** — no plain `testing.T` tests (beyond the one suite bootstrap per package) and no other assertion library. The one legacy exception is `internal/signer/openbao`'s older `testing.T` tests, which [#713](https://github.com/voxpupuli/vx-cadno/issues/713) will convert; they are not a precedent.
- **Compatibility contracts must not be renamed.** vx-cadno is a drop-in for the Puppet CA, so the `/puppet-ca/v1` route prefix is deliberately preserved. Its own published names, such as the `puppet-ca` storage key prefix, the `VX_CADNO_` / `VX_CADNO_CTL_` environment prefixes, the `vx_cadno_` metric namespace and the `/etc/vx-cadno` config-file location, are contracts too and are not renamed either. The one sanctioned exception is the project rename in progress before v1.0.0-beta2 ([#738](https://github.com/voxpupuli/vx-cadno/issues/738)), which [AGENTS.md](AGENTS.md#compatibility-contracts-do-not-rename) describes; the Puppet-compatibility names stay. Those are only the names: from v1.0.0-beta2, anything [the public-API declaration](docs/development/releasing/versioning.md#what-the-version-number-promises) covers needs a major release to break, except as its security-fix reservation allows. The declaration covers what the documentation tells an operator to depend on, not only what its list names.
- **Non-test code logs through `log/slog`** — no other logging library, and no in-tree `slog.Handler`. slog's handlers escape control characters, which is what the CodeQL `go/log-injection` exclusion depends on; the lint rule that backs this is a denylist, so it will not stop you reaching for an unlisted one.
- **Route test artifacts to `.test-output/`** (gitignored), except `mage test:unit`'s `coverage.out`, which CI reads from the repository root.
- **British English** in prose (docs, comments, commit messages, PR text); code identifiers follow the surrounding codebase.

## Submitting changes

- Branch off `main`; open pull requests against `main`. A change that builds
  on another unmerged branch may instead be stacked — branch off that branch
  and target it — in which case say so in the PR description and note that it
  cannot merge until its base does. CI and CodeQL run on pull requests
  whatever their base, so a stacked PR is exercised before it merges into its
  base — but only pull requests targeting `main` are gated by the repository
  ruleset, so on a stacked one read the results rather than relying on a
  merge block.
- The ruleset requires two status checks, both aggregates: *CI success* (the jobs in
  `ci.yml`) and *Container images success* (the image builds in
  `container-images.yml`, which `ci.yml` cannot see). `mage dev:check` keeps
  each one's `needs` covering its whole workflow, so a job you add to either
  file must be added to its aggregate.
- Every `actions/checkout` step in a workflow sets `persist-credentials: false`,
  which `mage dev:check` enforces. Nothing in CI pushes with the checkout's
  token; a job that comes to need it changes `verifyCheckoutCredentials`, with
  its reason, rather than leaving the input out.
- A pull request that touches `.github/` or `charts/` automatically requests
  review from the code owners listed in
  [`.github/CODEOWNERS`](.github/CODEOWNERS).
- Every Go file carries a GPL-2.0-or-later header, and a **new** one leads with
  your own copyright line, above Vox Pupuli's:

  ```go
  // Copyright (C) 2026 Your Name
  // Copyright (C) 2026 Vox Pupuli and contributors
  //
  // This program is free software; you can redistribute it and/or modify
  // ... (the rest of the notice, verbatim from any existing file)
  ```

  Do not copy a neighbouring file's header wholesale: the nearest example is
  somebody else's attribution, and copying it credits your work to them. A file
  written by more than one person carries each of them, with `Vox Pupuli and
  contributors` last; a build constraint goes above the header, not below it.
  Only Go files carry it — YAML, workflows and shell scripts do not.
- Keep commits focused: imperative subject ≤ 72 characters, with a body that
  explains *why*. Stage files by name and review `git diff --staged` before
  committing.
- Every commit in your pull request must carry a signature GitHub verifies
  (GPG, SSH or S/MIME). `main`'s ruleset requires one on every commit, and
  merging with a merge commit lands each of your commits on `main` as it is,
  so one unsigned commit blocks that merge however green the checks are.
  Set signing up with GitHub's [Signing commits](https://docs.github.com/en/authentication/managing-commit-signature-verification/signing-commits)
  guide, and add the key to your GitHub account as a *signing* key: an SSH key
  added for authentication alone does not count. The pull request's commit
  list marks each one "Verified" once GitHub accepts it. To re-sign a branch
  you have already pushed unsigned, replay it onto its base (`origin/main`,
  or the branch a stacked pull request targets) and force-push:

  ```bash
  git rebase --force-rebase --gpg-sign <base>
  git push --force-with-lease
  ```

- Make sure `mage dev:check`, `mage test:unit`, `mage test:magefile`,
  `markdownlint-cli2` and, for a change to `packaging/scripts/`, `shellcheck`
  pass.
- `lefthook install` (lefthook 1.10.0 or later) adds git hooks that cover
  *part* of the above: pre-commit runs gofmt and golangci-lint, and pre-push
  runs `go test -race ./...`, the
  build-tagged `go test -tags mage .`, a refusal of any `v*` tag whose
  version does not match the tree, and a refusal of any commit being pushed
  that carries no signature. That last one checks only that a signature is
  there, not that GitHub will verify it, which needs the key on your GitHub
  account; and on a new branch it skips commits a remote-tracking branch
  already holds. The two refusals run first, and either one stops the push before
  the tests start. An untidy `go.mod`, a drifted chart pin or a
  markdownlint violation is not among them — those stay with `mage dev:check`,
  `markdownlint-cli2` and CI. Each hook check that drives a tool stands aside
  with a SKIP when that tool is absent from `PATH`; the two refusals always
  run. On Linux the test run additionally needs a
  C compiler, since `-race` requires cgo there, and fails rather than skipping
  without one; macOS builds `-race` without cgo.
- The pre-push run is a *different environment* from a bare `mage test:magefile`:
  git exports `GIT_DIR` and friends to the hooks it runs, which is a hazard for
  any test that shells out to git. See the testing conventions in
  [AGENTS.md](AGENTS.md).
- Changed the Helm chart? `mage chart:validate` and `mage chart:test` are
  required checks too. A new template branch needs a fixture under
  `charts/vx-cadno/ci/`, and anything a reader has to trust needs a case in
  `chart:test`. `chart:validate` caches the remote Kubernetes schemas under
  `.test-output/`; that cache never revalidates, so if it passes locally and
  fails in CI, clear it with `mage dev:clean` and re-run.
- Internal design notes live under [docs/development/](docs/development/); update
  them when you change the behaviour they describe.
