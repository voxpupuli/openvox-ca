# Upgrading on Kubernetes and in containers

For operators upgrading a container or Helm deployment from v1.0.0-beta1. Back to [Upgrading](../upgrading.md).

## Kubernetes: the managed-by label and field managers

- Objects vx-cadno maintains in a cluster are labelled
  `app.kubernetes.io/managed-by=vx-cadno` rather than `=openvox-ca`.
  - That covers the [Kubernetes export](../kubernetes-export.md) targets, the
    Secrets of [managed certificates](../configuration.md#managed-certificates) and
    the Secret of the [serving
    certificate](../configuration.md#vx-cadnos-own-serving-certificate).
  - Export targets are relabelled at the first export after the upgrade, and the
    Secrets at the first reconcile pass, whether or not the certificate is due
    for renewal. Objects that nothing applies to any more, such as a target you
    have since removed from the configuration, keep the old label.
  - Until the first pass has run, and for those leftovers, select on both
    values: `-l 'app.kubernetes.io/managed-by in (vx-cadno,openvox-ca)'`.
  - Before you update any selector, policy or dashboard that matches the old
    value, check that the move has finished.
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
    export. Give one of them a `field_manager` of its own.

## Container images: renamed to vx-cadno

The images are now published as `ghcr.io/voxpupuli/vx-cadno`, with the same
tags and variants as before. Releases up to 1.0.0-beta1 stay at
`ghcr.io/voxpupuli/openvox-ca`, and nothing new is published there: its
`latest`, `edge` and version tags stop moving. A reference to the old name does
not fail; it never updates. Change it wherever you name the image:

- a Compose `image:`;
- a `docker run` or `podman run`;
- a Quadlet or systemd unit;
- a manifest of your own;
- an image policy in Flux, Argo CD Image Updater or Renovate.

For the Helm chart, see the next section.

The examples in [container images](../container-images.md) now name the container
and its volume `vx-cadno` and `vx-cadno-ssl`. A deployment that followed them
before keeps its CA in `openvox-ca-ssl`, so keep naming that volume: a new name
starts a new, empty CA.

The [`compose.yml`](../../compose.yml) keeps its old names too:

- the project name, because it prefixes the volume's name
  (`openvox-ca_ca-ssl`);
- the service name, because renaming it would make `docker compose up` start a
  second container beside the running one, contending for port 8140.

## Helm chart: renamed to vx-cadno

- The chart is now `vx-cadno`, at `oci://ghcr.io/voxpupuli/vx-cadno-charts/vx-cadno`,
  and its default image is `ghcr.io/voxpupuli/vx-cadno`, [renamed as
  above](#container-images-renamed-to-vx-cadno). Upgrade a release from the
  new chart reference, under the release name it already has: `helm upgrade
  --install` under a new name installs a second release beside it. Nothing new
  is published under the old names.
- **Set `nameOverride: openvox-ca` when you upgrade a release the old chart
  installed without a `nameOverride`.** The chart's name is part of every
  object name and of the Deployment's selector. `nameOverride` keeps both
  as they are.
  - Without it the release gets a new Deployment, Service and
    PersistentVolumeClaim, and vx-cadno starts on the new, empty volume. On the
    filesystem backend it has a new CA certificate and key of its own or, with
    `ca.existingSecret`, that Secret's key but an empty inventory and an empty
    CRL. In the second case every certificate revoked before, administrator
    credentials included, authenticates again.
  - With `fullnameOverride` alone the names stay but the selector does not, and
    the upgrade fails, because a Deployment's selector cannot change.
  - A release that already set `nameOverride` keeps its names as long as it
    keeps that `nameOverride`. Changing it to `openvox-ca` moves the release to
    new names in the same way, and the chart cannot tell.
  - `nameOverride` also sets the pods' `app.kubernetes.io/name` label, so a
    selector of your own on `app.kubernetes.io/name=openvox-ca` stops matching
    without it. One that lives beside something else is easy to miss. One
    example is a NetworkPolicy by your database that admits vx-cadno's pods on
    that label: vx-cadno then starts and times out reaching storage, which does
    not look like a rename. Search your manifests for selectors on
    `app.kubernetes.io/name` and `app.kubernetes.io/instance` that point at the
    release before you upgrade.
- **Do not upgrade with `--reuse-values` alone.** It keeps the release's
  `image.repository: voxpupuli/openvox-ca`, where no new image is published,
  and the old chart's mount defaults. For a release installed as `openvox-ca`
  in the `puppet` namespace, as [the Helm chart guide](../helm-chart.md) installed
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

  While there is no `image.tag` or `image.digest`, the chart refuses a
  repository that ends in `voxpupuli/openvox-ca`, on any registry and behind
  a cache's project prefix. The version it would pull was never published
  there.
- The chart also refuses an upgrade that gets `nameOverride` wrong, and names
  the setting. It does so when it finds the release's Deployment, under the name
  the old chart gave it, labelled `app.kubernetes.io/name=openvox-ca`, and
  `nameOverride` is unset or names anything but `openvox-ca`. It can look only
  when Helm
  can reach the cluster, as `helm upgrade` can. A tool that renders the chart
  with `helm template`, as Argo CD does, sees nothing and is not stopped, so
  set it before you upgrade.
- **Reinstalling a release the old chart installed needs the same
  `nameOverride`.** `helm uninstall` keeps the PersistentVolumeClaim while
  `persistence.retain` is set, as it is by default. The old chart named that
  claim as it named the Deployment. Installed again without `nameOverride:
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
    above cannot fire, and your own review of the change is the only check. Set
    `nameOverride: openvox-ca` in the HelmRelease's values in the same change as
    its chart, or the release starts on a new, empty volume as above.
  - The uninstall stops every replica, which is the stop [the SQL backends
    need](../upgrading.md#postgresql-and-mysql-stop-every-replica-before-you-upgrade).
    `chartNameChangeStrategy: InPlaceUpdate`, from helm-controller 1.6.0,
    upgrades in place instead and does not stop the replicas, so arrange a stop
    yourself as you would for `helm upgrade`.
  - Change the HelmRelease's chart, not its name. The release name defaults to
    the HelmRelease's name, after the target namespace if one is set, so a
    renamed HelmRelease installs a second release beside the first.
- `configMount` and `persistence.mountPath` now default to `/etc/vx-cadno` and
  `/var/lib/vx-cadno`. The volume is the same one, mounted in a new place, and
  the chart points `cadir` at it, so a release that leaves these to the chart
  needs nothing.
  - A path you wrote yourself under either old directory, such as an SQLite
    `sql_dsn`, a `cadir` or an `autosign_config`, would point at the read-only
    root filesystem or at nothing. A store there would be a new, empty one.
  - The chart refuses to render while `config`, `env`, `extraEnv`, `command`,
    `args`, `extraArgs`, `extraConfigFiles`, `lifecycle` or a probe names such
    a path. This covers a path written plainly, with doubled slashes or `.` and
    `..` segments, or in a `file:` URI with or without a host. It does not
    decode a percent-encoded path.
  - To fix it, change the path, keep the old mount point with
    `persistence.mountPath: /var/lib/openvox-ca` or
    `configMount: /etc/openvox-ca`, or mount a volume at the path or above it
    with `extraVolumeMounts`.
  - The chart cannot see a path that reaches the pod another way, from
    `envFrom` or a ConfigMap you supply. Nor does it check `initContainers` or
    `extraContainers`, which have mounts of their own: if one names a path
    under an old directory, change that yourself.
- **With `existingConfigMap`, keep `persistence.mountPath` or edit your
  ConfigMap first.** Your own `config.yaml` sets `cadir` to the volume's
  mount point, which for a release on the old default is
  `/var/lib/openvox-ca`. The chart cannot read your file to check. Upgraded to
  the new default, the volume moves to `/var/lib/vx-cadno` while `cadir`
  stays behind, on the read-only root filesystem. Set
  `persistence.mountPath: /var/lib/openvox-ca` (and `configMount`, if you
  kept it too), or change every path in the ConfigMap to the new directories
  before you upgrade.
- The Secret mounts' defaults move in the same way, from
  `/run/secrets/openvox-ca-*` to `/run/secrets/vx-cadno-*`. The chart writes
  the paths into the configuration itself, so only a path you set yourself
  needs changing. The chart refuses one it can see, as above, and names the
  `tls`, `ca` or `caKeyPassphrase` `mountPath` that keeps the old directory.
  That `mountPath` counts only while the block's `existingSecret` is set:
  without it nothing is mounted there.
- The pod's container is now named `vx-cadno`, after the chart, and
  `nameOverride` does not change it. Change anything of yours that names the
  container: `kubectl logs -c`, `kubectl debug --target`, the `kill -HUP`
  route in [the distroless variant](../container-images/runtime.md#the-distroless-variant), log routing, and
  container-keyed alerts or VerticalPodAutoscaler policies.
- The pods' `app.kubernetes.io/component` label is now `certificates` rather
  than `certificate-authority`. The chart does not select on it; change
  anything of yours that does before you upgrade. A NetworkPolicy of your own
  whose `podSelector` matches the old value stops selecting the pods. Unless
  another policy selects them, they then accept traffic from anywhere. Widen
  yours first, for example to `operator: In` with both values.

## Helm chart: TLSRoute defaults to v1

This applies only if you set `gateway.tlsRoute.enabled: true`.
`gateway.tlsRoute.apiVersion` now defaults to `gateway.networking.k8s.io/v1`
rather than `gateway.networking.k8s.io/v1alpha2`. An `apiVersion` you set
yourself is kept. List the versions your cluster serves:

```console
$ kubectl get crd tlsroutes.gateway.networking.k8s.io \
    -o jsonpath='{range .spec.versions[?(@.served==true)]}{.name}{"\n"}{end}'
```

- **No `v1`** (Gateway API 1.4 and earlier): set `gateway.tlsRoute.apiVersion:
  gateway.networking.k8s.io/v1alpha2` before you upgrade. Without it the upgrade
  fails with `no matches for kind "TLSRoute" in version
  "gateway.networking.k8s.io/v1"`, and leaves the release as it was. Before you
  later move to Gateway API 1.5.0 or newer, read the last case below.
- **`v1` and `v1alpha2`** (the experimental channel from 1.5.0): leave
  `apiVersion` unset. The upgrade updates the existing TLSRoute rather than
  replacing it.
- **`v1` but not `v1alpha2`** (the standard channel from 1.5.0): if you already
  set `apiVersion` to `v1`, there is nothing to do. If the route was last
  deployed as `v1alpha2`, by beta1 or because you set it, and the cluster has
  stopped serving that version since, every `helm upgrade` of the release fails,
  whatever values you give it, with `unable to build kubernetes objects from
  current release manifest`. Serve `v1alpha2` again for the length of one
  upgrade:

  ```console
  $ kubectl patch crd tlsroutes.gateway.networking.k8s.io --type=json -p '[
      {"op": "test", "path": "/spec/versions/1/name", "value": "v1alpha2"},
      {"op": "replace", "path": "/spec/versions/1/served", "value": true}]'
  ```

  Remove any `gateway.tlsRoute.apiVersion` of `v1alpha2` from your values,
  upgrade the release, then run the same command with `false`. Later upgrades
  do not need it.

`v1` is stricter than `v1alpha2`. It needs at least one entry in
`gateway.tlsRoute.hostnames`, and the chart now refuses to render the route
without one unless `apiVersion` is `v1alpha2`. It also takes only one entry in
`gateway.tlsRoute.rules`, where `v1alpha2` takes 16.
