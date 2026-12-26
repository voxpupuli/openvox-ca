# Upgrading

What changes between releases that you may need to act on, newest first. The
release notes list the merged pull requests, leaving out dependency updates and
release chores. This page covers only the changes that need something from you
before or after you upgrade.

## From v1.0.0-beta1

v1.0.0-beta2 is the first release under the project's new name, vx-cadno
([#738](https://github.com/voxpupuli/vx-cadno/issues/738);
[why](development/design-notes.md#the-name)). For the
compatibility promise from v1.0.0-beta2, see [what the version number
promises](development/releasing/versioning.md#what-the-version-number-promises). The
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
  makes it, the drop-in from beta1's file export page makes the real CA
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
  [packages](upgrading/packages.md#packages-vx-cadno-replaces-openvox-ca)).

The filesystem, SQLite, etcd and Redis backends are unaffected: their lock
names do not carry the project's name.

### Kubernetes: the managed-by label and field managers

What changes on the objects vx-cadno maintains in a cluster. See
[Kubernetes: the managed-by label and field managers](upgrading/kubernetes.md#kubernetes-the-managed-by-label-and-field-managers).

### Repository and signing identities

The repository is now `voxpupuli/vx-cadno`. GitHub redirects links to the old
name, but the identity a release is signed with is not a link. Releases from
v1.0.0-beta2 are signed as `voxpupuli/vx-cadno`, so `gh attestation verify`'s
`--repo` and `--signer-workflow`, and cosign's `--certificate-identity` or
`--certificate-identity-regexp`, must name it: a check pinned to
`voxpupuli/openvox-ca` refuses every new release. Releases up to v1.0.0-beta1
stay signed as they were, so keep the old identity to verify those.
For the new one, see [verifying what you
downloaded](installing.md#verifying-what-you-downloaded). The [alerting mixin](#metrics-and-alerts) is vendored from
the new path too.

The Go module is renamed with it, to `github.com/voxpupuli/vx-cadno`. Building
from source with `go install` names the new path:
`go install github.com/voxpupuli/vx-cadno/cmd/vx-cadno@v1.0.0-beta2`.

### Container images: renamed to vx-cadno

The new image name, and the paths that moved. See
[Container images: renamed to vx-cadno](upgrading/kubernetes.md#container-images-renamed-to-vx-cadno).

### Helm chart: renamed to vx-cadno

Moving a release to the renamed chart without losing its data. See
[Helm chart: renamed to vx-cadno](upgrading/kubernetes.md#helm-chart-renamed-to-vx-cadno).

### Packages: vx-cadno replaces openvox-ca

What the new packages take over, and what to check before starting the service. See
[Packages: vx-cadno replaces openvox-ca](upgrading/packages.md).

### Packages: symlinks under /etc/puppetlabs

Removing or replacing openvox-ca deletes some symlinks, OpenVox Server's at
`ssl/ca` among them. Check for them before you upgrade. See
[Packages: symlinks under /etc/puppetlabs](upgrading/packages.md#packages-symlinks-under-etcpuppetlabs).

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
  was set and served plain HTTP, with no client authentication. It did so wherever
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
- **A negative number** in any setting that takes a whole number. The exception
  is `-1` where it is [how the setting spells "use the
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
- `vx_cadno_destructive_operations_total` (`openvoxca_destructive_operations_total`
  in beta1) now [counts what happened to each
  node](metrics.md#revocation-and-cleaning), whichever route asked for it
  ([#883](https://github.com/voxpupuli/vx-cadno/issues/883)). `revoke` counts
  nodes whose certificate was newly revoked, by a clean included, and `clean`
  counts nodes whose certificate or pending request was deleted. Cleaning a node
  with a signed certificate therefore counts one of each. In beta1 it counted one
  `clean` with `openvox-ca-ctl clean`, one `bulk-clean` with `PUT /clean`, and a
  `revoke` and a `clean` with `puppetserver ca clean`. Rejecting a request with
  `DELETE /certificate_request/{subject}`, which beta1 did not count, now counts
  one `clean`. The `bulk-clean` value of `operation` is gone. If you have your own
  rule or dashboard on this metric, or a copy of the mixin's rule:
  - Add `operation="revoke"` to a rule that counts every operation, as the
    mixin's `VxCadnoDestructiveOperationsHigh` now does. Without it, each node
    cleaned with `vx-cadno-ctl clean` or `PUT /clean` counts twice, so the rule
    fires at half as many nodes as before.
  - Replace `operation="bulk-clean"`. That series no longer exists, so a rule on
    it never fires. No value tells a bulk clean from any other clean.
  - Check your threshold. It is now a number of nodes, so one that you raised to
    allow for `puppetserver ca clean` counting twice can come down. Deleting a
    pending request, or a certificate that was already revoked, no longer counts
    towards the mixin's alert.

### Log messages and error responses

Log messages, command output and HTTP error bodies say vx-cadno where they
said openvox-ca: a replica that is not ready yet answers
`503 vx-cadno not ready`, for example, rather than `openvox-ca not ready`.
Update any log alert, saved search or probe that matches on the old text.

The `High rate of destructive operations detected` warning now counts nodes whose
certificate one client newly revoked, not its requests
([#883](https://github.com/voxpupuli/vx-cadno/issues/883)). One bulk clean of
more than 5 nodes logs it, and cleaning 3 nodes with `puppetserver ca clean` no
longer does. Its `operation` attribute is now always `revoke`, so stop matching
on `clean` or `bulk-clean`.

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
`Clean: delete CSR failed` are gone. Look for `Clean failed`, or
`Bulk clean failed` for `PUT /clean`, with the cause in the `error` attribute.

`PUT /clean` lists a subject it could not look up under `clean-errors` rather
than `not-found`, and `POST /sign` lists one under `signing-errors` rather than
`no-csr`. `POST /generate/{subject}` and `PUT /certificate/{subject}` answer
`500` and issue or import nothing when they cannot read the subject's existing
certificate; they could answer `409`, or take it as absent and go ahead.

`404` and `409` keep their other meanings; see [when storage
fails](api.md#when-storage-fails).

A request can be refused for a weak key, for a CSR that cannot be parsed or
because the CA certificate has expired. Such a refusal is still a `409`, but
the body now gives the reason instead of `conflict`
([#839](https://github.com/voxpupuli/vx-cadno/issues/839)).

### Outbound requests

When vx-cadno fetches upstream CRLs from
[`crl_chain.urls`](configuration.md#fetching-upstream-crls), it sends
`User-Agent: vx-cadno/<version>` rather than `openvox-ca/<version>`. Update any
server-side rule that matches on it.

## etcd and Redis: stores written before v1.0.0-alpha1

These notes apply to an etcd or Redis store that builds of main from before
v1.0.0-alpha1 wrote, with the certificate inventory as a single blob.

- **The store is refused at startup.** Start it once on v1.0.0-alpha1, which
  converts it to one entry per certificate (see
  [the inventory internals](development/inventory-store.md)), then start the
  newer version.
- **Some serial numbers may be marked ambiguous.** A converted store may hold
  records sharing a serial number, because the blob had no cluster-wide
  uniqueness guarantee. The certificate index cannot track per-serial state for
  them. Their status in `certificate_statuses` output is therefore derived from
  the signed CRL on each request (always correct, slightly slower), and their
  display fields come from the stored certificate. This resolves itself once the
  affected certificates expire and are cleaned up, or when they are revoked and
  reissued under fresh serials.
