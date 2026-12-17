# Upgrading

What changes between releases that you may need to act on, newest first. The
release notes list every change. This page covers only the ones that need
something from you before or after you upgrade.

## From v1.0.0-beta1

v1.0.0-beta2 is the first release under the project's new name, Cadno
([#738](https://github.com/voxpupuli/openvox-ca/issues/738)). The
compatibility promise v1.0.0-beta1 made was withdrawn for the rename and is
made again from v1.0.0-beta2; see [what the version number
promises](development/releasing.md#what-the-version-number-promises). The
Puppet-compatibility names do not change: the `/puppet-ca/v1` routes, the
Puppet CA directory layout and file names, the `puppet-ca` etcd and Redis key
prefixes, and the `puppet_ca_*` SQL tables.

### PostgreSQL and MySQL: stop every replica before you upgrade

The keys and names the SQL backends lock with now derive from the new name.
A beta1 replica and a beta2 replica therefore do not exclude one another, and
running both at once against the same database lets them make conflicting
changes. Stop every replica, then start beta2:

- With the Helm chart, set `strategy: {type: Recreate}` for this upgrade, or
  scale the Deployment to zero first. An external backend otherwise derives
  `RollingUpdate`, which overlaps the two releases.
- With the packages, stop the service on every host before upgrading any of
  them.

The filesystem, SQLite, etcd and Redis backends are unaffected: their lock
names do not carry the project's name.

### Kubernetes: the managed-by label and field managers

- Objects openvox-ca maintains in a cluster, the
  [Kubernetes export](kubernetes-export.md) targets and the Secrets of
  [managed certificates](configuration.md#managed-certificates), are labelled
  `app.kubernetes.io/managed-by=cadno` rather than `=openvox-ca`. Each object
  is relabelled the next time it is applied. Update any selector, policy or
  dashboard that matches the old value. Objects no longer exported keep the old
  label, since nothing applies to them any more.
- The Kubernetes export applies under the field manager `cadno` by default,
  rather than `openvox-ca`. It always applies with `force`, so the first apply
  after the upgrade takes the fields over. A `field_manager` you set yourself is
  unchanged.
- Managed certificates apply under `cadno-managed-certs` rather than
  `openvox-ca-managed-certs`. A Secret beta1 wrote is still recognised as its
  own, without `adopt_existing`, and the first apply moves its fields to the
  new name.

### Outbound requests

Requests openvox-ca makes, such as fetching upstream CRLs from
[`crl_chain.urls`](configuration.md#fetching-upstream-crls), send
`User-Agent: cadno/<version>` rather than `openvox-ca/<version>`. Update any
server-side rule that matches on it.
