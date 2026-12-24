# Upgrading

What changes between releases that you may need to act on, newest first. The
release notes list the merged pull requests, leaving out dependency updates and
release chores. This page covers only the changes that need something from you
before or after you upgrade.

## From v1.0.0-beta1

v1.0.0-beta2 is the first release under the project's new name, vx-cadno
([#738](https://github.com/voxpupuli/vx-cadno/issues/738)). For the
compatibility promise from v1.0.0-beta2, see [what the version number
promises](development/releasing.md#what-the-version-number-promises). The
Puppet-compatibility names do not change: the `/puppet-ca/v1` routes, the
Puppet CA directory layout and file names, the `puppet-ca` etcd and Redis key
prefixes, and the `puppet_ca_*` SQL tables.

### OpenVox Server on the same host: revocations can arrive late

This is not new in beta2, and it does not need the upgrade. It applies if OpenVox
Server runs on a host with vx-cadno or openvox-ca, whether you migrated it or
installed the package beside it.

OpenVox Server checks agents against its own copy of the CRL,
`/etc/puppetlabs/puppet/ssl/crl.pem`. The beta1 documentation said that file
needed nothing from you. That depends on whether an agent runs on the same host:

- **With an agent**, the agent refreshes the file about once a day, so a
  revocation can take that long to reach OpenVox Server. The change below makes
  it a minute.
- **Without one**, OpenVox Server goes on serving an agent after you revoke its
  certificate. On a migrated host that is for good, because nothing updates the
  file. Where the package made the file a link, it is until OpenVox Server
  restarts. Make the change below now; do not wait for the upgrade.

For background, see [how OpenVox Server gets its
CRL](file-export.md#how-openvox-server-gets-its-crl). What to do:

- Have vx-cadno keep the file current, as [step 8 of the migration
  guide](migrating-from-puppet-server.md#step-8-keep-openvox-servers-crl-current)
  now describes: a `file_export` target and a systemd drop-in. OpenVox Server on
  other hosts, compilers included, needs an agent with the shorter refresh
  setting described there instead. The upgrade keeps your own `config.yaml`, so
  it does not add the target for you. First-boot provisioning now warns on a host
  that has both until the target is there.
- Check it afterwards: [step 9](migrating-from-puppet-server.md#step-9-verify)
  revokes a throwaway certificate and confirms that OpenVox Server refuses it.
- **On beta1, that drop-in needs one more path.** Where
  `/etc/puppetlabs/puppet/ssl/ca` is a symbolic link, as `puppetserver ca setup`
  makes it, the drop-in beta1's file export page gave makes the real CA
  directory read-only. openvox-ca then starts, but every signing and revocation
  fails. Until you upgrade, put the target in `/etc/openvox-ca/config.yaml`,
  and use this drop-in instead of the one in step 8:

  ```ini
  # /etc/systemd/system/openvox-ca.service.d/file-export.conf
  [Service]
  ReadWritePaths=-/etc/puppetlabs/puppet/ssl -/etc/puppetlabs/puppetserver/ca
  ReadOnlyPaths=-/etc/puppetlabs/puppet/ssl/private_keys -/etc/puppetlabs/puppet/ssl/certs
  ```

  When you upgrade, move that drop-in to
  `/etc/systemd/system/vx-cadno.service.d/` first: one left where it is [stops
  the packages from starting
  vx-cadno](#packages-vx-cadno-replaces-openvox-ca). beta2's unit no longer
  needs the second path. If you install the unit from a release tarball,
  install the new one with the new binaries.

### Your migration backup may not hold the CA key

If you migrated from OpenVox Server or Puppet Server with this project's guide,
check the backup its step 1 made. `/etc/puppetlabs/puppet/ssl/ca` is usually a
symbolic link, and step 1 copied the link rather than the directory behind it.
`find /root/*-backup-* -name ca_key.pem` should print a path. If it prints
nothing, back up the CA directory as [step
1](migrating-from-puppet-server.md#step-1-back-up-the-existing-ca) now shows,
and keep that copy as safe as the CA key it holds.

### PostgreSQL and MySQL: stop every replica before you upgrade

The keys and names the SQL backends lock with now derive from the new name.
A beta1 replica and a beta2 replica therefore do not exclude one another, and
running both at once against the same database lets them make conflicting
changes. Stop every replica, then start beta2:

- With the Helm chart, set `strategy: {type: Recreate}` for this upgrade, or
  scale the Deployment to zero first. With `persistence.enabled: false` the
  chart otherwise derives `RollingUpdate`, which overlaps the two releases.
- With the packages, stop the service on every host before upgrading any of
  them. After each upgrade, check that `vx-cadno.service` is running and start
  it if not: the rpm starts it only if openvox-ca was running. Move any
  drop-ins you wrote for the old units before starting it (see
  [packages](#packages-vx-cadno-replaces-openvox-ca)).

The filesystem, SQLite, etcd and Redis backends are unaffected: their lock
names do not carry the project's name.

### Kubernetes: the managed-by label and field managers

- Objects vx-cadno maintains in a cluster are labelled
  `app.kubernetes.io/managed-by=vx-cadno` rather than `=openvox-ca`.
  - That covers the [Kubernetes export](kubernetes-export.md) targets, the
    Secrets of [managed certificates](configuration.md#managed-certificates) and
    the Secret of the [serving
    certificate](configuration.md#vx-cadnos-own-serving-certificate).
  - Export targets are relabelled at the first export after the upgrade, and the
    Secrets at the first reconcile pass, whether or not the certificate is due
    for renewal. Objects that nothing applies to any more, such as a target you
    have since removed from the configuration, keep the old label.
  - Until the first pass has run, and for those leftovers, select on both
    values: `-l 'app.kubernetes.io/managed-by in (vx-cadno,openvox-ca)'`.
  - Before you update any selector, policy or dashboard that matches the old
    value, check that the move has finished:
    `kubectl get secret,configmap -A -l app.kubernetes.io/managed-by=openvox-ca`
    should list only objects nothing applies to any more. A Secret the move
    could not reach is logged with a warning, "Could not move a managed
    certificate's store to the names this release writes under", on every pass
    until it succeeds.
- The Kubernetes export applies under the field manager `vx-cadno` by default,
  rather than `openvox-ca`. Managed certificates and the serving certificate
  apply under `vx-cadno-managed-certs` rather than `openvox-ca-managed-certs`.
  - A Secret beta1 wrote is still recognised as its own, without
    `adopt_existing`.
  - After its first write under the new name, beta2 releases everything the old
    name still owns, so a label or annotation you later remove from the
    configuration is removed from the object as before. The export does this
    only on the default field manager: a `field_manager` you set yourself is
    unchanged, and nothing is released under it.
  - If another exporter still applies as `openvox-ca` to an object this one
    exports to with the default manager, its fields are released at every
    export, so give one of them a `field_manager` of its own.

### Repository and signing identities

The repository is now `voxpupuli/vx-cadno`. GitHub redirects links to the old
name, but the identity a release is signed with is not a link. Releases from
v1.0.0-beta2 are signed as `voxpupuli/vx-cadno`, so `gh attestation verify`'s
`--repo` and `--signer-workflow`, and cosign's `--certificate-identity` or
`--certificate-identity-regexp`, must name it: a check pinned to
`voxpupuli/openvox-ca` refuses every new release. Releases up to v1.0.0-beta1
stay signed as they were, so keep the old identity to verify those.
[Verifying what you downloaded](../README.md#verifying-what-you-downloaded)
shows the new one. The [alerting mixin](#metrics-and-alerts) is vendored from
the new path too.

The Go module is renamed with it, to `github.com/voxpupuli/vx-cadno`. Building
from source with `go install` names the new path:
`go install github.com/voxpupuli/vx-cadno/cmd/vx-cadno@v1.0.0-beta2`.

### Container images: renamed to vx-cadno

The images are now published as `ghcr.io/voxpupuli/vx-cadno`, with the same
tags and variants as before. Releases up to 1.0.0-beta1 stay at
`ghcr.io/voxpupuli/openvox-ca`, and nothing new is published there: its
`latest`, `edge` and version tags stop moving. A reference to the old name does
not fail, it just never updates, so change it wherever you name the image: a
Compose `image:`, a `docker run` or `podman run`, a Quadlet or systemd unit, a
manifest of your own, and an image policy in Flux, Argo CD Image Updater or
Renovate. For the Helm chart, see the next section.

The examples in [container images](container-images.md) now name the container
and its volume `vx-cadno` and `vx-cadno-ssl`. A deployment that followed them
before keeps its CA in `openvox-ca-ssl`, so keep naming that volume: a new name
starts a new, empty CA. The [`compose.yml`](../compose.yml) keeps its old
names too: the project name, because it prefixes the volume's name
(`openvox-ca_ca-ssl`), and the service name, because renaming it would make
`docker compose up` start a second container beside the running one,
contending for port 8140.

### Helm chart: renamed to vx-cadno

- The chart is now `vx-cadno`, at `oci://ghcr.io/voxpupuli/vx-cadno-charts/vx-cadno`,
  and its default image is `ghcr.io/voxpupuli/vx-cadno`, [renamed as
  above](#container-images-renamed-to-vx-cadno). Upgrade a release from the
  new chart reference, under the release name it already has: `helm upgrade
  --install` under a new name installs a second release beside it. Nothing new
  is published under the old names.
- **Set `nameOverride: openvox-ca` when you upgrade a release the old chart
  installed without a `nameOverride`.** The chart's name is part of every
  object name and of the Deployment's selector, and `nameOverride` keeps both
  as they are.
  - Without it the release gets a new Deployment, Service and
    PersistentVolumeClaim, and vx-cadno starts on the new, empty volume: on the
    filesystem backend, with a new CA certificate and key of its own, or with
    `ca.existingSecret`, with its key but an empty inventory and an empty CRL,
    so every certificate revoked before, administrator credentials included,
    authenticates again.
  - With `fullnameOverride` alone the names stay but the selector does not, and
    the upgrade fails, because a Deployment's selector cannot change.
  - A release that already set `nameOverride` keeps its names as long as it
    keeps that `nameOverride`: changing it to `openvox-ca` moves the release to
    new names in the same way, and the chart cannot tell.
  - `nameOverride` also sets the pods' `app.kubernetes.io/name` label, so a
    selector of your own on `app.kubernetes.io/name=openvox-ca` stops matching
    without it. One that lives beside something else is easy to miss: a
    NetworkPolicy by your database that admits vx-cadno's pods on that label
    lets vx-cadno start and then time out reaching storage, which does not look
    like a rename. Search your manifests for selectors on
    `app.kubernetes.io/name` and `app.kubernetes.io/instance` that point at the
    release before you upgrade.
- **Do not upgrade with `--reuse-values` alone.** It keeps the release's
  `image.repository: voxpupuli/openvox-ca`, where no new image is published,
  and the old chart's mount defaults. For a release installed as `openvox-ca`
  in the `puppet` namespace, as [the Helm chart guide](helm-chart.md) installed
  it before this release:

  ```console
  $ helm upgrade openvox-ca \
      oci://ghcr.io/voxpupuli/vx-cadno-charts/vx-cadno --version <version> \
      --namespace puppet \
      --reset-then-reuse-values --set nameOverride=openvox-ca
  ```

  `--reset-then-reuse-values` takes the new chart's defaults and keeps every
  value you set yourself, so an `image.repository` you set to the old image is
  kept too: change it as well, keeping any mirror prefix.

  The chart refuses a
  repository that ends in `voxpupuli/openvox-ca`, on any registry and behind
  a cache's project prefix, while it has no `image.tag` or `image.digest`,
  since the version it would pull was never published there.
- The chart also refuses an upgrade that gets `nameOverride` wrong, naming the
  setting: when it finds the
  release's Deployment, under the name the old chart gave it, labelled
  `app.kubernetes.io/name=openvox-ca`, and `nameOverride` is unset or names
  anything but `openvox-ca`. It can look only when Helm
  can reach the cluster, as `helm upgrade` can. A tool that renders the chart
  with `helm template`, as Argo CD does, sees nothing and is not stopped, so
  set it before you upgrade.
- **Reinstalling a release the old chart installed needs the same
  `nameOverride`.** `helm uninstall` keeps the PersistentVolumeClaim while
  `persistence.retain` is set, as it is by default, and the old chart named it
  as it named the Deployment. Installed again without `nameOverride:
  openvox-ca`, the release gets a claim of its own under the new name, and
  vx-cadno starts on that empty volume as above. The chart cannot see the old
  claim, since the Deployment it looks for is gone. Set `nameOverride:
  openvox-ca`, or point `persistence.existingClaim` at the kept claim.
- **With Flux, the new chart name reinstalls the release.**
  - By default helm-controller uninstalls a release whose chart has changed name
    and then installs it again under the same release name
    ([`chartNameChangeStrategy`](https://fluxcd.io/flux/components/helm/helmreleases/#upgrade-configuration),
    `Reinstall` unless set).
  - The old Deployment is gone before the new chart renders, so the refusal
    above cannot fire, and your own review of the change is the only check: set
    `nameOverride: openvox-ca` in the HelmRelease's values in the same change as
    its chart, or the release starts on a new, empty volume as above.
  - The uninstall stops every replica, which is the stop [the SQL backends
    need](#postgresql-and-mysql-stop-every-replica-before-you-upgrade).
    `chartNameChangeStrategy: InPlaceUpdate`, from helm-controller 1.6.0,
    upgrades in place instead and does not stop the replicas, so arrange a stop
    yourself as you would for `helm upgrade`.
  - Change the HelmRelease's chart, not its name. The release name defaults to
    the HelmRelease's name, after the target namespace if one is set, so a
    renamed HelmRelease installs a second release beside the first.
- `configMount` and `persistence.mountPath` now default to `/etc/vx-cadno` and
  `/var/lib/vx-cadno`. The volume is the same one, mounted in a new place, and
  the chart points `cadir` at it, so a release that leaves these to the chart
  needs nothing. A path you wrote yourself under either old directory, such as
  an SQLite `sql_dsn`, a `cadir` or an `autosign_config`, would point at the
  read-only root filesystem or at nothing, and a store there would be a new,
  empty one. The chart refuses to render while `config`, `env`, `extraEnv`,
  `command`, `args`, `extraArgs`, `extraConfigFiles`, `lifecycle` or a probe
  names one, written plainly, with doubled slashes or `.` and `..` segments,
  or in a `file:` URI with or without a host. It does not decode a
  percent-encoded path. Change the path, keep the old mount point with
  `persistence.mountPath: /var/lib/openvox-ca` or
  `configMount: /etc/openvox-ca`, or mount a volume at the path or above it
  with `extraVolumeMounts`. A path that reaches the pod another way, from
  `envFrom` or a ConfigMap you supply, the chart cannot see. Nor does it
  check `initContainers` or `extraContainers`, which have mounts of their
  own: if one names a path under an old directory, change that yourself.
- **With `existingConfigMap`, keep `persistence.mountPath` or edit your
  ConfigMap first.** Your own `config.yaml` sets `cadir` to the volume's
  mount point, which for a release on the old default is
  `/var/lib/openvox-ca`, and the chart cannot read it to check. Upgraded to
  the new default, the volume moves to `/var/lib/vx-cadno` while `cadir`
  stays behind, on the read-only root filesystem. Set
  `persistence.mountPath: /var/lib/openvox-ca` (and `configMount`, if you
  kept it too), or change every path in the ConfigMap to the new directories
  before you upgrade.
- The Secret mounts' defaults move in the same way, from
  `/run/secrets/openvox-ca-*` to `/run/secrets/vx-cadno-*`. The chart writes
  the paths into the configuration itself, so only a path you set yourself
  needs changing. The chart refuses one it can see, as above, and names the
  `tls`, `ca` or `caKeyPassphrase` `mountPath` that keeps the old directory,
  which counts only while that block's `existingSecret` is set: without it
  nothing is mounted there.
- The pod's container is now named `vx-cadno`, after the chart, and
  `nameOverride` does not change it. Change anything of yours that names the
  container: `kubectl logs -c`, `kubectl debug --target`, the `kill -HUP`
  route in [container images](container-images.md), log routing, and
  container-keyed alerts or VerticalPodAutoscaler policies.
- The pods' `app.kubernetes.io/component` label is now `certificates` rather
  than `certificate-authority`. The chart does not select on it; change
  anything of yours that does before you upgrade. A NetworkPolicy of your own
  whose `podSelector` matches the old value stops selecting the pods, and
  unless another policy selects them they then accept traffic from anywhere:
  widen it first, for example to `operator: In` with both values.

### Packages: vx-cadno replaces openvox-ca

- **First check for symlinks under `/etc/puppetlabs`,** as
  [the next section](#packages-symlinks-under-etcpuppetlabs) describes. OpenVox
  Server makes one. On the deb, some of them rule out `apt install`.
- The deb and rpm are now named `vx-cadno`, and so are their units:
  `vx-cadno.service` and `vx-cadno-first-boot.service`. First move any drop-ins
  you wrote for openvox-ca's units (below). Then download the package from the
  [releases page](https://github.com/voxpupuli/vx-cadno/releases) (see
  [packages](../README.md#packages-deb-rpm)) and install it over openvox-ca: it
  replaces openvox-ca in one step, apt removing openvox-ca and keeping its
  configuration files, and dnf removing it. Do not remove openvox-ca first. On
  the rpm, the replacement recognises openvox-ca only while it is still
  installed. Otherwise the only thing it takes over is a `config.yaml` or
  `ctl.yaml` still in `/etc/openvox-ca`, which it [moves](#configuration-directory).
- What you had decided for openvox-ca carries over. If `openvox-ca.service`
  was enabled, `vx-cadno.service` is enabled and started, unless the install
  finds that a [symlink](#packages-symlinks-under-etcpuppetlabs) may have been
  lost. On the rpm it is started only if openvox-ca was running, and openvox-ca
  is stopped first.
  The configuration directory moves as [below](#configuration-directory),
  and the environment file as [below](#environment-variables). On the deb, the
  certificate name you gave debconf carries over to `vx-cadno/ca-name`.
- `vx-cadno-first-boot.service` follows `openvox-ca-first-boot.service`. If
  you disabled that because your storage backend is not the filesystem,
  which is the only one it provisions, the new one stays disabled too, and
  vx-cadno starts without it.
  - On the rpm, vx-cadno reads whether `openvox-ca-first-boot.service` is
    enabled.
  - On the deb it cannot, since removing openvox-ca has already disabled it, so
    it reads the backend instead: from `storage_backend` in `config.yaml`, from
    `VX_CADNO_STORAGE_BACKEND` in `/etc/default/vx-cadno`, or from a drop-in
    that sets that variable or `OPENVOX_CA_STORAGE_BACKEND`.
  - Anything but the filesystem, or a value it cannot read, leaves the oneshot
    disabled. So does `VX_CADNO_CONFIG` or `OPENVOX_CA_CONFIG` set in any of
    those places, since the file it names is not the one the upgrade reads.

  Either way the upgrade says so, and a later upgrade does not change it.
- Drop-ins you wrote for `openvox-ca.service` or
  `openvox-ca-first-boot.service` are not read by vx-cadno's units. Move each
  to `vx-cadno.service.d` or `vx-cadno-first-boot.service.d` before you
  upgrade, renaming its variables as [below](#environment-variables).
  - One still in place stops the carry-over: vx-cadno is neither enabled nor
    started, so nothing serves until you move them and start it, and the
    upgrade names the drop-ins. A drop-in that moves the configuration file is
    the reason: without it vx-cadno would read the default configuration, and
    could create a new CA beside the one you serve.
  - This covers the prefix directories systemd also reads for those units,
    under `/etc/systemd/system` and `/run/systemd/system`:
    `openvox-ca-.service.d` and `openvox-ca-first-.service.d`, and
    `openvox-.service.d` when a drop-in there sets an `OPENVOX_CA_` or
    `VX_CADNO_` variable.
  - `openvox-.service.d` applies to OpenVox Server's units too, so a drop-in
    there that sets neither does not stop the carry-over. From there, move only
    the settings meant for openvox-ca, and leave what OpenVox Server reads
    where it is.
- A host openvox-ca provisioned keeps serving through
  `certs/openvox-ca-server.pem` and `private_keys/openvox-ca-server.pem`,
  because its `config.yaml` still names them. A new install links
  `vx-cadno-server.pem` instead. Both names are
  [reserved](systemd.md#installing-from-a-package), so neither can be a
  certificate name.
- On the deb, `apt purge openvox-ca` afterwards is safe. vx-cadno answers its
  question about deleting the CA data with no, so it does not offer to, and
  the serving links stay.
- In a container, the serving certificate the image configures is issued
  under the certname `vx-cadno` rather than `openvox-ca`. The first reconcile
  after the upgrade issues a new one in place of the old. The certificate
  issued under `openvox-ca` is not revoked: once nothing uses it,
  `vx-cadno-ctl revoke --certname openvox-ca` does that.

### Packages: symlinks under /etc/puppetlabs

The openvox-ca v1.0.0-beta1 packages list `/etc/puppetlabs/puppet/ssl` and
`/etc/puppetlabs/puppet/ssl/ca` as their own directories. Where one of them is
a symlink, removing or replacing openvox-ca deletes it. OpenVox Server makes
`ssl/ca` a symlink to its CA directory,
`/etc/puppetlabs/puppetserver/ca`, so this affects every host that has both.
Without the symlink OpenVox Server still finds its CA, but with an empty
directory in its place, which is what a plain replacement leaves, it creates a
new CA certificate and key there the next time it starts, and agents do not
trust those. The files the symlink points at are never touched.

The vx-cadno packages list neither path, and put back what openvox-ca's removal
deletes where they can. Before you upgrade, look for symlinks:

```console
$ ls -ld /etc/puppetlabs /etc/puppetlabs/puppet /etc/puppetlabs/puppet/ssl /etc/puppetlabs/puppet/ssl/ca
```

- **No symlinks:** there is nothing to do.
- **On the rpm:** `dnf install` puts every one of them back. The openvox-ca rpm
  also applied its own mode and owner to the directory behind a symlink:
  `0770 puppet:puppet` behind `ssl/ca`, and `0771 root:root` behind `ssl`.
  vx-cadno does not change them back, so do that yourself if you had set
  something else.
- **On the deb, `ssl/ca` is a symlink to `/etc/puppetlabs/puppetserver/ca`:**
  `apt install` puts it back, as long as that directory holds a CA
  certificate.
- **On the deb, any other symlink:** do not use `apt install`. apt removes
  openvox-ca before any of vx-cadno's scripts run, so nothing is left that says
  where the symlink pointed. [Download the package and check
  it](../README.md#release-tarballs), then install it with `dpkg`, which runs
  them first, and they put the symlink back:

  ```console
  $ sudo dpkg -i vx-cadno_1.0.0.beta2-1_amd64.deb
  ```

  If that stops part of the way through, run the same command again. The
  symlinks still to be put back are recorded until it has succeeded.

  If you have already used apt, put the symlink back yourself, in place of the
  directory the install has made if there is one, before an agent or OpenVox
  Server next runs. Where the install can see that a symlink may be missing it
  says so, and leaves vx-cadno neither enabled nor started, because vx-cadno
  would otherwise create a new CA certificate and key. With the symlink back,
  run `systemctl enable --now vx-cadno`.

Do not remove openvox-ca on its own from a host with a symlink. Nothing puts it
back then until vx-cadno is installed. If you have, restore it before OpenVox
Server next starts, with the `ln` and `chown` below.

**If a second CA certificate and key have already been created in `ssl/ca`,**
vx-cadno may refuse to start, saying that it found an existing credential the
CA has no record of issuing. The CA in `/etc/puppetlabs/puppetserver/ca` is the
original. Disable OpenVox Server's own CA service if you have not, as
[step 6 of the migration guide](migrating-from-puppet-server.md#step-6-disable-the-built-in-ca)
describes, because the two must not both write to one CA directory. If OpenVox
Server is running, stop it, and start it again when you have finished. Then move
the new directory aside, put the symlink back and start vx-cadno again:

```console
$ sudo systemctl stop vx-cadno
$ sudo mv /etc/puppetlabs/puppet/ssl/ca /etc/puppetlabs/puppet/ssl/ca.aside
$ sudo ln -s /etc/puppetlabs/puppetserver/ca /etc/puppetlabs/puppet/ssl/ca
$ sudo chown -h puppet:puppet /etc/puppetlabs/puppet/ssl/ca
$ sudo systemctl restart vx-cadno-first-boot vx-cadno
```

Keep `ca.aside` until you have checked what it issued: anything in
its `signed/` has to be issued again.

This has been tested with vx-cadno having created the second CA. It has not
been tested on a host where OpenVox Server created it and issued certificates
from it, nor has `apt-get -f install` to complete a `dpkg -i` that stopped on a
missing dependency.

### Commands

- The binaries are renamed: `openvox-ca` is now `vx-cadno`, and
  `openvox-ca-ctl` is now `vx-cadno-ctl`. Nothing is left under the old
  names, so a script, cron job, systemd unit of your own or configuration
  management that runs them fails with "command not found" until you change
  it.
- In the images they are `/usr/local/bin/vx-cadno` and
  `/usr/local/bin/vx-cadno-ctl`. Change anything that names the old path or
  the old name: a Kubernetes `command:` or exec probe, a Compose
  `healthcheck:` or `entrypoint:`, a `kubectl exec` in a runbook, or the
  chart's `command` value. The images' own entrypoint and `HEALTHCHECK` are
  already renamed.

### Environment variables

- The server's environment variables are renamed from `OPENVOX_CA_*` to
  `VX_CADNO_*`, and vx-cadno-ctl's from `OPENVOX_CA_CTL_*` to
  `VX_CADNO_CTL_*`. The rest of each name is unchanged: `OPENVOX_CA_SQL_DSN`
  is now `VX_CADNO_SQL_DSN`.
- Each binary, and the packages' first-boot provisioning, [refuses to
  start](configuration.md#variables-under-the-old-prefix) while a non-empty
  variable under its old prefix is set, and names every one with its new name.
  Rename them wherever you set them: a systemd drop-in, a container's
  environment, the Helm chart's `env`, `extraEnv` or `envFrom`, a CI job or a
  shell profile. The chart refuses such a name in `env` or `extraEnv`, and an
  `envFrom` prefix of `OPENVOX_CA_`, at install, rather than leaving the new
  pod to crash-loop on it.
- The packages rename the variables in the environment file they write,
  before they start the service.
  - On the rpm, `/etc/sysconfig/openvox-ca` first moves to
    `/etc/sysconfig/vx-cadno`, unless a file is already there, in which case
    both are left and the upgrade says so.
  - On the deb, `/etc/default/vx-cadno` is rendered with the new names. If you
    had edited `/etc/default/openvox-ca`, yours replaces that rendering, which
    is left beside it as `.ucf-dist`; if you had not, it is removed.
  - Either way, the upgrade then renames every assignment left under the old
    prefix in the file, yours and the package's own, in place. Neither package
    touches a drop-in or any other file you wrote.
- Kubernetes service-link variables from a Service named `openvox-ca` are not
  refused. The chart's refusal of `enableServiceLinks: true` now applies to a
  release whose Service is named `vx-cadno`, which would set
  `VX_CADNO_PORT=tcp://…`.
- vx-cadno now [warns at
  startup](configuration.md#variables-vx-cadno-does-not-recognise) about a
  `VX_CADNO_*` variable it does not recognise, and still starts. Check the log
  after the upgrade: a misspelt variable was ignored without a word before.

### Configurations that are now refused

vx-cadno now refuses to start on these mistakes, which v1.0.0-beta1 accepted
without a word. Check your configuration file, environment and flags for them
before you upgrade.

- **Only one of `tls_cert` and `tls_key`.** v1.0.0-beta1 ignored the one that
  was set and served plain HTTP, with no client authentication, wherever
  plain HTTP was allowed: on a loopback address, or with `no_tls_required`.
  Set [both, or neither](configuration.md#serving-certificate). The Helm chart
  refuses the same at install, unless your values hide the settings from it,
  as `args` and `envFrom` do.
- **A `metrics_listen` that nothing could listen on**: no port, a port over
  65535, or an IPv6 address without brackets (`::1:9140` for `[::1]:9140`).
  v1.0.0-beta1 logged the failure and ran without the exporter. The Helm chart
  refuses a `metrics.host` or `listen.host` without its brackets at install. An
  out-of-range `port` never served, but is now refused before a first start
  creates a CA rather than after.
- **A negative number** in any setting that takes a whole number, except `-1`
  where it is [how the setting spells "use the
  default"](configuration.md#config-file). v1.0.0-beta1 read a negative as the
  default, so `crl_validity_days: -5` ran with a 30-day CRL. Remove the setting
  to keep running as you were. Do not replace the value with `0` in
  `ca_path_length`, `csr_rate_limit`, `ocsp_rate_limit`,
  `ca_signing_concurrency` or `superseded_cert_revoke_after_sec`, where it means
  something else: in the two rate limits it switches the limit off. `verbosity`
  was the one setting where a negative was not the default: it logged at trace
  level, which is `2`. `vx-cadno-ctl migrate` refuses a negative number in the
  storage settings of either of its files.

### Configuration directory

- The default configuration files move from `/etc/openvox-ca` to
  `/etc/vx-cadno`: the server reads `/etc/vx-cadno/config.yaml`, and
  vx-cadno-ctl reads `/etc/vx-cadno/ctl.yaml`. A file named with `--config`,
  `VX_CADNO_CONFIG` or `VX_CADNO_CTL_CONFIG` is read where it is, as before.
- When nothing names a file, each binary [refuses to
  start](configuration.md#a-file-at-the-old-path) while its file is still at
  the old path, even if the new one exists as well. Move it to
  `/etc/vx-cadno`. If you copied it rather than moved it, delete the old one.
- The packages move both files on upgrade, before they restart the service.
  - Your `config.yaml` replaces the new default, whether you edited it or not,
    so the host keeps the paths it was set up with. The new default is left
    beside it as `config.yaml.dpkg-dist` or `config.yaml.rpmnew` for you to
    compare.
  - If a `ctl.yaml` is already at the new path and differs from the old one,
    both are left and the upgrade says so.
  - A drop-in whose `VX_CADNO_CONFIG` names the old path is not changed: point
    it at the new one.
- In a container, mount your configuration at `/etc/vx-cadno/config.yaml`.
  The images ship a file there, which would otherwise be read in place of one
  still mounted at the old path. The Helm chart passes `--config`, and sets
  `VX_CADNO_CONFIG` for anything else run in the pod, so the check does not
  apply to it.

### Metrics and alerts

- Every metric is renamed from `openvoxca_*` to `vx_cadno_*`: for example,
  `openvoxca_ca_ready` is now `vx_cadno_ca_ready`. Prometheus stores the new
  names as new series, so the history recorded before the upgrade stays under
  the old names. Edit every dashboard, recording rule and alerting rule of
  your own that names an `openvoxca_` metric; the mixin can only update its
  own rules. A query that has to span the upgrade can match both names, as in
  `{__name__=~"(openvoxca|vx_cadno)_ca_ready"}`.
- The [alerting mixin](https://github.com/voxpupuli/vx-cadno/tree/main/mixin)'s
  alerts are renamed from `OpenVoxCA*` to `VxCadno*`: for example,
  `OpenVoxCACRLExpired` is now `VxCadnoCRLExpired`. Its rule groups are renamed
  from `openvox-ca-*` to `vx-cadno-*`. Update any Alertmanager route,
  inhibition or silence that matches on `alertname`.
- Vendor the mixin from `github.com/voxpupuli/vx-cadno/mixin` rather than
  `github.com/voxpupuli/openvox-ca/mixin`, and import it from that path.
- The mixin's `_config.openvoxCASelector` is now `vxCadnoSelector`. Rendering
  the mixin with the old key still set fails, with an error naming the new one,
  rather than ignoring your override.
- The mixin's default selector is now `job="vx-cadno"`. The `job` label is
  yours, not vx-cadno's: it is the scrape job's name or, with the Helm
  chart's ServiceMonitor, the Service's, which follows the release name. An
  upgrade does not change it. If you relied on the default and your job is
  still `openvox-ca`, set `vxCadnoSelector: 'job="openvox-ca"'`, or rename the
  job. Miss this and the only alert that still works is
  `VxCadnoExporterDown`, which fires because it finds no matching target.

### Log messages and error responses

Log messages, command output and HTTP error bodies say vx-cadno where they
said openvox-ca: a replica that is not ready yet answers
`503 vx-cadno not ready`, for example, rather than `openvox-ca not ready`.
Update any log alert, saved search or probe that matches on the old text.

A storage failure is no longer reported as something else
([#830](https://github.com/voxpupuli/vx-cadno/issues/830)). Update any
script or monitor that branches on these status codes. Each is now
`503 Service Unavailable`, with the cause in the vx-cadno log:

- fetching a certificate, the CA certificate, a request or a status that could
  not be read (was `404`);
- `DELETE /certificate_status/{subject}` for a subject whose certificate or
  request could not be looked up (was `404`), which now revokes and deletes
  nothing;
- a revocation or a signature that failed on storage, on a lock or in the CA
  key's signer, and a `DELETE` that could not take its lock (was
  `409 conflict`);
- `GET /certificate_statuses` and `POST /sign/all` when storage could not be
  listed (was `500`). `GET /certificate_statuses` also answers `503` where it
  used to leave out a subject it could not read.

`DELETE /certificate_status/{subject}` also answers `503` when the revocation or
a delete fails, and deletes nothing unless the certificate was revoked. It used
to carry on and answer `204`, leaving a certificate that was gone from storage
and still valid. Cleaning the subject again finishes the job. `PUT /clean` lists
such a subject under `clean-errors` rather than `cleaned`
([#843](https://github.com/voxpupuli/vx-cadno/issues/843)). The warnings
`Clean: revoke failed`, `Clean: delete cert failed` and
`Clean: delete CSR failed` are gone: look for `Clean failed`, or
`Bulk clean failed` for `PUT /clean`, with the cause in the `error` attribute.

`PUT /clean` lists a subject it could not look up under `clean-errors` rather
than `not-found`, and `POST /sign` lists one under `signing-errors` rather than
`no-csr`. `POST /generate/{subject}` and `PUT /certificate/{subject}` answer
`500` and issue or import nothing when they cannot read the subject's existing
certificate; they could answer `409`, or take it as absent and go ahead.

`404` and `409` keep their other meanings; see [when storage
fails](api.md#when-storage-fails).

A request refused for a weak key, for a CSR that cannot be parsed or because the
CA certificate has expired still gets a `409`, whose body now gives the reason
instead of `conflict`
([#839](https://github.com/voxpupuli/vx-cadno/issues/839)).

### Outbound requests

When vx-cadno fetches upstream CRLs from
[`crl_chain.urls`](configuration.md#fetching-upstream-crls), it sends
`User-Agent: vx-cadno/<version>` rather than `openvox-ca/<version>`. Update any
server-side rule that matches on it.
