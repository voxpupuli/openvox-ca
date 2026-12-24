# Container and fixture checks

For contributors changing a Dockerfile, a compose file or a test fixture. Back to [Testing](../testing.md).

## Container identity guards

Every image asserts at build time who it runs as, and the published images
additionally assert that the directories the CA writes are owned by that
account. Both guards exist because `USER` is numeric and cannot reference the
account it is supposed to name — the uid in `useradd` and the uid in `USER` are
separate literals, and nothing else stops them drifting apart.

`Dockerfile.distroless` is built differently, because its runtime stage has no
shell to run an assertion in. Its uid is one build argument, `CA_UID`, which
both `USER` and the `chown` take, so those two cannot drift. The ownership
assertion runs in the builder stage instead, against the tree the runtime stage
copies. That leaves a gap: `COPY` can change an owner on the way in. A
per-directory `COPY` makes the directory it creates owned by root, even though
the builder assertion has passed.

So container-images.yml's *Check the image's user and writable directories* step
reads every published image after it is built, whichever Dockerfile it comes
from:

- `USER` must be a numeric, non-root `uid:gid`, and the default `--cadir` and
  `/data` must be owned by exactly that. The default `--cadir` is read out of
  the image's `CMD`, not repeated in the step, so moving it there without moving
  the directory fails too.
- The version label must end with the variant's tag suffix, and on the variant
  without one must not end with another variant's, so the label says which
  variant an image is.
- The step then runs `vx-cadno --version`, because a cgo build fails only when a
  base without libc tries to start it.
- It has `vx-cadno-ctl setup` initialise a CA in each of those directories as
  the image's user, because an owner in a listing does not prove that the user
  can write there.
- Last, it runs the image with no arguments, so the default `CMD` and the
  configuration baked in at `/etc/vx-cadno/config.yaml` must start a CA that
  answers `/healthz/ready`, and the listener's certificate must verify as
  `puppet` against that CA's: a baked configuration the server cannot read, or
  one that serves the CA's own certificate, fails there.

CI only ever exercises the passing branch of these guards, so **whenever you
edit one, re-verify by hand that it still fails.** A guard that has stopped
failing is indistinguishable from one that passes. Each Dockerfile carrying a
guard points back at this section.

Every mutation below should abort the build naming the drift. Apply each to a
copy, never to the tracked file, and check the message rather than just the
non-zero exit — a mutation that breaks the build for the wrong reason looks
identical to one that worked.

### Build-time mutations

```bash
# 1. Pinned uid (context `.`). On Dockerfile.alpine and test/Dockerfile.run
#    -- expect "puppet is 65533:65532, not 65532:65532".
sed 's/-u 65532/-u 65533/' Dockerfile.alpine > /tmp/mut && docker build -f /tmp/mut .

# 2. The same, for docker/puppet/Dockerfile.client. Note the build context, and
#    that this image's account is puppet-agent, so the message differs:
#    -- expect "puppet-agent is 1001:1000, not 1000:1000".
sed 's/-u 1000/-u 1001/' docker/puppet/Dockerfile.client > /tmp/mut && \
    docker build -f /tmp/mut docker/puppet

# 3. Ownership of the directories the CA writes (Dockerfile.alpine).
#    Drop either argument of the chown; the loop asserts both, so either is
#    caught. The first is the image's default --cadir, whose parent compose.yml
#    and the docs mount; the second is a mount point for --cadir=/data.
#    -- expect "/etc/puppetlabs/puppet/ssl/ca is owned by 0:0, not 65532:65532"
sed 's|chown -R puppet:puppet /etc/puppetlabs/puppet /data|chown -R puppet:puppet /data|' \
    Dockerfile.alpine > /tmp/mut && docker build -f /tmp/mut .
#    -- expect "/data is owned by 0:0, not 65532:65532"
sed 's|chown -R puppet:puppet /etc/puppetlabs/puppet /data|chown -R puppet:puppet /etc/puppetlabs/puppet|' \
    Dockerfile.alpine > /tmp/mut && docker build -f /tmp/mut .

# 4. Package-assigned identity (docker/puppet/Dockerfile). This one is inherited
#    rather than chosen, so mutate the image, not the expectation: flipping
#    `expected` only proves the comparison runs, not that `id` observes anything.
#    -- expect "is 53:53:53, not 52:52:52", then "is 52:52:52 10, not 52:52:52".
sed 's|^RUN expected=|RUN usermod -u 53 puppet \&\& groupmod -g 53 puppet \&\& expected=|' \
    docker/puppet/Dockerfile > /tmp/mut && docker build -f /tmp/mut docker/puppet
sed 's|^RUN expected=|RUN usermod -aG wheel puppet \&\& expected=|' \
    docker/puppet/Dockerfile > /tmp/mut && docker build -f /tmp/mut docker/puppet
```

### Distroless and image-check mutations

For `Dockerfile.distroless`, mutations 5 and 6 abort its build. Mutations 7 to
19 build a bad image, and the image check must then reject it. To run that check
by hand:

1. Take its `run:` script out of the workflow. This needs `yq` on the `PATH`
   (the script itself uses `jq`):

   ```bash
   yq -r ".jobs.build.steps[] | select(.name == \"Check the image's user and writable directories\") | .run" \
       .github/workflows/container-images.yml > /tmp/check.sh
   ```

2. Write one mutant to `/tmp/mut` with a command from 7 onwards below.
3. Build it with the label CI gives it, then run the check against it on Linux,
   because the parsing expects GNU tar's listing format. Distroless is the
   unsuffixed variant, so its label is the plain tag and its `SUFFIX` is empty:

   ```bash
   docker build --label org.opencontainers.image.version=edge \
       -f /tmp/mut -t mut . && PUSH=false LOADED=mut SUFFIX= \
       SUFFIXES=-alpine bash /tmp/check.sh
   ```

```bash
# 5, 6. Ownership in the builder stage. Drop either argument of the chown.
#    -- expect "/etc/puppetlabs/puppet/ssl/ca is owned by 0:0, not 65532:65532"
sed 's|chown -R "${CA_UID}:${CA_UID}" /rootfs/etc/puppetlabs/puppet /rootfs/data|chown -R "${CA_UID}:${CA_UID}" /rootfs/data|' \
    Dockerfile.distroless > /tmp/mut && docker build -f /tmp/mut .
#    -- expect "/data is owned by 0:0, not 65532:65532"
sed 's|chown -R "${CA_UID}:${CA_UID}" /rootfs/etc/puppetlabs/puppet /rootfs/data|chown -R "${CA_UID}:${CA_UID}" /rootfs/etc/puppetlabs/puppet|' \
    Dockerfile.distroless > /tmp/mut && docker build -f /tmp/mut .

# 7-19. The image check (steps 2 and 3 above).
# 7. Copy per directory, which the builder-stage guard cannot see.
#    -- expect "/data is owned by 0:0, but the image runs as 65532:65532"
sed 's|^COPY --from=builder /rootfs/ /$|COPY --from=builder /rootfs/etc/puppetlabs /etc/puppetlabs\nCOPY --from=builder /rootfs/data /data|' \
    Dockerfile.distroless > /tmp/mut
# 8. Run as root.  -- expect "USER is '0:0'; the image must not run as root"
sed 's|^USER ${CA_UID}:${CA_UID}$|USER 0:0|' Dockerfile.distroless > /tmp/mut
# 9. Run as a name. -- expect "USER is 'nonroot'; it must be a numeric uid:gid"
sed 's|^USER ${CA_UID}:${CA_UID}$|USER nonroot|' Dockerfile.distroless > /tmp/mut
# 10. Copy nothing. -- expect "/etc/puppetlabs/puppet/ssl/ca is not in the image"
sed '/^COPY --from=builder \/rootfs\/ \/$/d' Dockerfile.distroless > /tmp/mut
# 11. Link against libc, which distroless does not have.
#    -- expect "vx-cadno does not run in this image", after docker's
#    "exec /usr/local/bin/vx-cadno: no such file or directory"
sed 's/^ENV CGO_ENABLED=0 GOOS=linux$/ENV CGO_ENABLED=1 GOOS=linux/' Dockerfile.distroless > /tmp/mut
# 12. Own a directory without being able to write it.
#    -- expect "vx-cadno-ctl setup could not initialise a CA in /data as 65532:65532"
sed 's|^    chown -R "${CA_UID}:${CA_UID}" /rootfs/etc/puppetlabs/puppet /rootfs/data \&\& \\$|    chown -R "${CA_UID}:${CA_UID}" /rootfs/etc/puppetlabs/puppet /rootfs/data \&\& chmod 0555 /rootfs/data \&\& \\|' \
    Dockerfile.distroless > /tmp/mut
# 13. Move the default cadir in CMD and nowhere else.
#    -- expect "/srv/ca is not in the image"
sed 's|^CMD \["--cadir=/etc/puppetlabs/puppet/ssl/ca", \\$|CMD ["--cadir=/srv/ca", \\|' \
    Dockerfile.distroless > /tmp/mut
# 14. Drop the default cadir from CMD.
#    -- expect "CMD is ["--verbosity=1"]; it must name the default cadir once, as --cadir=<absolute path>"
sed 's|^CMD \["--cadir=/etc/puppetlabs/puppet/ssl/ca", \\$|CMD [\\|' Dockerfile.distroless > /tmp/mut
# 15. Label a suffixed variant without its suffix: build Dockerfile.alpine with
#    --label org.opencontainers.image.version=edge and run the check with
#    SUFFIX=-alpine.
#    -- expect "the version label is 'edge'; it must end with this variant's tag suffix '-alpine'"
# 16. An entrypoint that does not serve.
#    -- expect "the server did not answer /healthz/ready: it exited, or 60 seconds
#    passed", followed by the server's own "unknown flag: --cadir"
sed 's|^ENTRYPOINT \["/usr/local/bin/vx-cadno"\]$|ENTRYPOINT ["/usr/local/bin/vx-cadno-ctl"]|' \
    Dockerfile.distroless > /tmp/mut
# 17. Label the unsuffixed variant as another: build the unmodified
#    Dockerfile.distroless with --label org.opencontainers.image.version=edge-alpine.
#    -- expect "the version label is 'edge-alpine', another variant's; this variant's tags carry no suffix"
# 18. Bake the default configuration in with COPY --chmod, which leaves
#    /etc/vx-cadno untraversable, so neither binary can look up its
#    configuration there.
#    -- expect vx-cadno-ctl's "reading config file /etc/vx-cadno/ctl.yaml" and
#    "permission denied", followed by "vx-cadno-ctl setup could not initialise
#    a CA in /etc/puppetlabs/puppet/ssl/ca as 65532:65532"
sed 's|^COPY --from=builder /container-config/ /etc/vx-cadno/$|COPY --chmod=0644 packaging/container/config.yaml /etc/vx-cadno/config.yaml|' \
    Dockerfile.distroless > /tmp/mut
# 19. A default configuration that serves the CA's own certificate.
#    -- expect "the default configuration's serving certificate does not verify as puppet against the CA"
sed "s|^RUN install -D -m 0644 packaging/container/config.yaml /container-config/config.yaml\$|RUN mkdir /container-config \&\& printf 'tls_cert: %s\\\\ntls_key: %s\\\\n' /etc/puppetlabs/puppet/ssl/ca/ca_crt.pem /etc/puppetlabs/puppet/ssl/ca/ca_key.pem > /container-config/config.yaml|" \
    Dockerfile.distroless > /tmp/mut
# 20. A pushed image that never appears in the registry. Nothing to build: run
#    the check with PUSH=true and a digest that does not exist, as
#    PUSHED=ghcr.io/voxpupuli/vx-cadno@sha256:$(printf '0%.0s' {1..64})
#    -- expect "the image just pushed could not be pulled back within a minute",
#    after a minute of docker's "not found"
```

These are deliberately not a CI job: each mutation is a full image build, and
the failure they guard against is introduced by editing the assertion itself —
which is exactly when this procedure is required.

### Variant list and alias checks

The workflow's variant list, in its setup job, is guarded the same way: it
must hold unique names, exactly one unsuffixed variant, every other suffix
`-<name>`, and an alias `-<name>` on the unsuffixed variant and on no other.
CI only ever takes the passing branch, so check each refusal by running the
step's script with a mutated list (this needs `yq` and `jq` on the `PATH`).
Every mutation below should print the step's `::error::` line and exit 1:

```bash
yq -r '.jobs.setup.steps[] | select(.name == "Define the image variants") | .run' \
    .github/workflows/container-images.yml > /tmp/variants.sh
mut() { sed "$1" /tmp/variants.sh > /tmp/mut.sh && GITHUB_OUTPUT=/dev/null bash /tmp/mut.sh; }
mut 's/, "alias": "-distroless"//'                                   # no alias
mut 's/"alias": "-distroless"/"alias": "-dl"/'                       # not "-<name>"
mut 's/"suffix": "-alpine"}/"suffix": "-alpine", "alias": "-alpine"}/' # on a suffixed variant
mut 's/"suffix": "-alpine"/"suffix": ""/'                            # two unsuffixed
mut 's/"suffix": "-alpine"/"suffix": "-alp"/'                        # suffix not "-<name>"
mut 's/"name": "distroless"/"name": "alpine"/; s/"alias": "-distroless"/"alias": "-alpine"/' # duplicate names
```

The merge job's check that every tag got its alias copy is the same: CI never
fails it. Run the tag-list part of its *Create multi-arch manifest* step with
each mutation below. The first writes the alias copies over the file instead
of appending them, and should print `::error::expected 6 tags with the
-distroless alias copies, but the list holds 3`. The second names the copies
wrongly, keeping their count, and should print `::error::r/i:1.0.0 has no alias
copy named r/i:1.0.0-distroless in the list`. Both exit 1:

```bash
yq -r '.jobs.merge.steps[] | select(.name == "Create multi-arch manifest") | .run' \
    .github/workflows/container-images.yml | sed -n '1,/publishing:/p' > /tmp/tags.sh
mut() { sed "$1" /tmp/tags.sh > /tmp/tags-mut.sh &&
    DOCKER_METADATA_OUTPUT_JSON='{"tags":["r/i:1.0.0","r/i:1.0","r/i:latest"]}' \
    ALIAS=-distroless bash /tmp/tags-mut.sh; }
mut '/+ \$alias/s/>> \/tmp\/tags.txt/> \/tmp\/tags.txt/'   # copies overwrite
mut "s/'.tags\[\] + \$alias'/'.tags[] + \"-\" + \$alias'/"    # copies misnamed
```

## Image build context check

CI's *Image build context* job builds the builder stages of `Dockerfile.alpine`
and `Dockerfile.distroless` from the checkout and reads the build settings back
out of both binaries in each with `go version -m`. It fails unless each carries `vcs.revision` equal to the
checked-out commit, `vcs.modified=false` and `-trimpath=true`. The first two
hold only while [`.dockerignore`](../../../.dockerignore) excludes nothing git
tracks and keeps `.git`; the third pins the `-trimpath` the Dockerfiles share
with the release tarballs.

Like the guards above, CI only takes its passing branch. To re-verify a failing
one, repeat these steps for each mutation:

1. Make a fresh `git clone` of the tree. A worktree will not do: its `.git`
   is a file pointing outside the build context.
2. Apply one mutation in the clone and **commit it there**. An uncommitted edit
   is itself a modified tracked file, so it fails on `vcs.modified` whatever it
   changed.
3. Run the two steps of the *Image build context* job in
   [`ci.yml`](../../../.github/workflows/ci.yml) in the clone, or build the stage
   and read the settings by hand.

To build and read by hand:

```bash
docker build --target builder -f Dockerfile.alpine -t vx-cadno-builder-alpine .
docker build --target builder -f Dockerfile.distroless -t vx-cadno-builder-distroless .
docker run --rm vx-cadno-builder-alpine go version -m /vx-cadno | grep -E 'vcs\.|trimpath'
```

The mutations, and what each should report:

```bash
# 1. Exclude a tracked path: append `docs/` to .dockerignore and commit.
#    -- expect "is not stamped vcs.modified=false; .dockerignore excludes a tracked file"
# 2. Exclude the repository: append `.git` to .dockerignore and commit.
#    -- expect "is not stamped with vcs.revision=<sha>; is .git excluded from the build context?"
# 3a. Drop -trimpath from both go build lines in Dockerfile.alpine and commit.
#    -- expect "Dockerfile.alpine: /vx-cadno is not built with -trimpath"
# 3b. The same in Dockerfile.distroless, which proves the loop reaches it.
#    -- expect "Dockerfile.distroless: /vx-cadno is not built with -trimpath"
```

## Fixture image command contract

`test/Dockerfile.run` builds the image the integration suites run *inside*. It is
not one of the published images, and its package list exists for the suites rather
than for `vx-cadno` — which needs none of it, being statically linked.

The contract is split across three files on purpose, and they have to move
together — four declarations in all:

- **`test/Dockerfile.run`** declares the **packages**, each annotated with the
  commands it provides.
- **`test/fixture-commands.sh`** declares the **commands** those packages must
  deliver and **how many** there should be (`FIXTURE_COMMANDS_EXPECTED`), and
  asserts both. `require_fixture_commands` runs before either
  in-container suite does any work; `command_not_found_handle` catches a command
  nobody wrote down, on a path nobody enumerated; `fixture_missing_assert` turns
  what it caught into one TAP assertion at the end of the run.
- **`test/fixture-commands-test.sh`** pins the exact **membership** of the
  command list (`_expected_contract`), so that a swap or a matched deletion
  cannot slip past the count.

**Adding a command to an in-container script means four edits: the providing
package in `test/Dockerfile.run`, the entry in `FIXTURE_COMMANDS`, the
`FIXTURE_COMMANDS_EXPECTED` count beside it, and the entry in
`_expected_contract`.** Declaring a package without adding its commands leaves
the check blind; adding a command without its package fails the preflight;
adding one without bumping the count fails the size check; leaving it out of
`_expected_contract` fails `mage test:fixtureCommands`. Six scripts run in the image —
`test/integration-compose.sh`, `test/migration/migration-test.sh`, the
`test/migration/http-helpers.sh` it sources, the two
`docker/puppet/ca-entrypoint*.sh`, and `test/fixture-commands.sh` itself — and three
more, `test/puppet/puppet-stack.sh`, `test/backends/redis-stack.sh` and
`test/roundtrip/roundtrip.sh`, reach into it from the host with `compose exec`.

A `Bail out!` naming an absent command means one of two things: the package was
never declared, or the base image dropped it. The image is built on Debian,
pinned by digest, and each Renovate bump of that pin can drop a package.

`mage test:fixtureCommands` exercises the guard logic on the host, failing
branches included, and CI runs it. Against the real fixture image CI takes only
the passing branch, so the mutations below are run by hand. Apply each to a
copy, never to the tracked file, and read the message rather than just the
non-zero exit.

```bash
# 1. A declared package the base does not provide. Drop python3 from the
#    install line, rebuild, and run a compose leg. Most of the declared
#    packages are Essential in Debian and come with the base, so dropping one
#    of those changes nothing. Of the three the base lacks, curl is the
#    services' healthcheck and would stall the leg before the preflight runs.
#    -- expect "Bail out! ... # absent from PATH: python3", before test 1 runs.
#    The image copies the binaries from bin/, so build them first, on a Linux
#    host (build:all compiles for the host's OS).
mage build:all && \
sed 's/ openssl python3 sed/ openssl sed/' test/Dockerfile.run > /tmp/mut && \
    docker build -f /tmp/mut -t vx-cadno-integ:latest . && \
    docker compose -f test/compose.yml up --exit-code-from test-runner

# 2. The contract's size check. Delete any entry from FIXTURE_COMMANDS without
#    adjusting FIXTURE_COMMANDS_EXPECTED.
#    -- expect "Bail out! fixture command contract lists 27 commands, expected 28".
sed '/^    diff$/d' test/fixture-commands.sh > /tmp/mut && \
    bash -c 'set -uo pipefail; . /tmp/mut; require_fixture_commands'

# 3. The recorder. Point FIXTURE_MISSING_LOG somewhere unwritable; without this
#    check a dead recorder reports "nothing was missing".
#    -- expect "Bail out! cannot write the supplied FIXTURE_MISSING_LOG at /proc/x".
bash -c 'set -uo pipefail; FIXTURE_MISSING_LOG=/proc/x; . test/fixture-commands.sh; \
    require_fixture_commands'
```
