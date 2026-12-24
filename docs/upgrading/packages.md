# Packages: vx-cadno replaces openvox-ca

For operators upgrading a `.deb` or `.rpm` install from v1.0.0-beta1. Back to [Upgrading](../upgrading.md).

- **First check for symlinks under `/etc/puppetlabs`,** as
  [the section below](#packages-symlinks-under-etcpuppetlabs) describes. OpenVox
  Server makes one. On the deb, some of them rule out `apt install`.
- The deb and rpm are now named `vx-cadno`, and so are their units:
  `vx-cadno.service` and `vx-cadno-first-boot.service`. First move any drop-ins
  you wrote for openvox-ca's units (below). Then download the package from the
  [releases page](https://github.com/voxpupuli/vx-cadno/releases) (see
  [packages](../installing.md#packages-deb-rpm)) and install it over openvox-ca: it
  replaces openvox-ca in one step, apt removing openvox-ca and keeping its
  configuration files, and dnf removing it. Do not remove openvox-ca first. On
  the rpm, the replacement recognises openvox-ca only while it is still
  installed. Otherwise the only thing it takes over is a `config.yaml` or
  `ctl.yaml` still in `/etc/openvox-ca`, which it [moves](../upgrading.md#configuration-directory).
- What you had decided for openvox-ca carries over. If `openvox-ca.service`
  was enabled, `vx-cadno.service` is enabled and started, unless the install
  finds that a [symlink](#packages-symlinks-under-etcpuppetlabs) may have been
  lost. On the rpm it is started only if openvox-ca was running, and openvox-ca
  is stopped first.
  The configuration directory moves as [configuration directory](../upgrading.md#configuration-directory) describes,
  and the environment file as [environment variables](../upgrading.md#environment-variables) describes. On the deb, the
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
  upgrade, renaming its variables as for [environment variables](../upgrading.md#environment-variables).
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
  [reserved](../systemd.md#installing-from-a-package), so neither can be a
  certificate name.
- On the deb, `apt purge openvox-ca` afterwards is safe. vx-cadno answers its
  question about deleting the CA data with no, so it does not offer to, and
  the serving links stay.
- In a container, the serving certificate the image configures is issued
  under the certname `vx-cadno` rather than `openvox-ca`. The first reconcile
  after the upgrade issues a new one in place of the old. The certificate
  issued under `openvox-ca` is not revoked: once nothing uses it,
  `vx-cadno-ctl revoke --certname openvox-ca` does that.

## Packages: symlinks under /etc/puppetlabs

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
  it](../installing.md#packages-deb-rpm), then install it with `dpkg`, which runs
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
[step 6 of the migration guide](../migrating-from-puppet-server.md#step-6-disable-the-built-in-ca)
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
