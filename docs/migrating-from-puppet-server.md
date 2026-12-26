# Migrating from OpenVox Server (or Puppet Server) to vx-cadno

For operators moving off OpenVox Server's built-in CA; the [README](../README.md) is the way to the rest of the documentation.

This guide walks through replacing the certificate authority built into OpenVox
Server (or Puppet Server) with `vx-cadno`. vx-cadno uses the same HTTP API
and reads and writes the same CA directory. It therefore starts on OpenVox
Server's cadir as it stands, with no import step, and the directory can be handed
back to OpenVox Server the same way. Agents keep their certificates. Whether they
need `ca_server` changed depends on where vx-cadno runs (see [Agent
configuration](migrating-from-puppet-server/differences.md#agent-configuration)).

OpenVox Server is the Vox Pupuli fork of Puppet Server and keeps the same
`/etc/puppetlabs` paths and `puppetserver` command. The steps below apply to
both, and each path or command shown is identical on each.

## Prerequisites

- `vx-cadno` and `vx-cadno-ctl` [installed](installing.md)
- Access to the existing OpenVox or Puppet Server CA directory
  (typically `/etc/puppetlabs/puppetserver/ca`, with `/etc/puppetlabs/puppet/ssl/ca`
  a symbolic link to it; see [step 2](#step-2-identify-your-ca-files))
- Maintenance window: agents cannot sign new certs during migration

**On Debian, make sure the package is held back.** The `.deb` starts
vx-cadno as it installs, unless it finds an existing CA or OpenVox Server. Two
programs must not write to one CA directory, and Server's CA is not disabled
until step 6. If `apt install` did not print `neither enabled nor started`, stop
it straight away:

```console
$ sudo systemctl disable --now vx-cadno
```

A `policy-rc.d` that refuses starts is not enough on its own: the unit is still
enabled, so it starts at the next reboot or upgrade. Then, at step 7, start it
with `sudo systemctl enable --now vx-cadno`, after `sudo systemctl unmask
vx-cadno` if you masked it. The EL package never starts on install, and prints
the same message when it finds an existing CA.

## Quick overview

```
1. Back up the existing CA directory
2. Identify the CA directory
3. Run vx-cadno as the directory's owner
4. Point vx-cadno at the directory
5. (or import it into a separate directory instead)
6. Disable the built-in CA in OpenVox Server
7. Start vx-cadno
8. Keep OpenVox Server's CRL current
9. Verify agent connectivity and revocation
```

## Step 1: Back up the existing CA

```bash
PUPPET_SSL=/etc/puppetlabs/puppet/ssl
BACKUP_DIR=/root/vx-cadno-backup-$(date +%Y%m%d)

mkdir -m 0700 "$BACKUP_DIR" &&
  cp -a "$PUPPET_SSL" "$BACKUP_DIR/ssl" &&
  cp -a "$PUPPET_SSL/ca/." "$BACKUP_DIR/ca" &&
  cmp "$PUPPET_SSL/ca/ca_key.pem" "$BACKUP_DIR/ca/ca_key.pem" &&
  echo "Backed up to $BACKUP_DIR" ||
  echo "BACKUP FAILED: do not go on" >&2
```

The CA directory is copied separately because `$PUPPET_SSL/ca` is usually a
symbolic link (see step 2). `cp -a` copies a link as a link, so
`$BACKUP_DIR/ssl/ca` still points at the live directory, and only
`$BACKUP_DIR/ca` holds the files. The `cmp` is there because a backup without
the CA key cannot restore anything.

**The backup holds the CA key, unencrypted.** Anyone who can read it can issue a
certificate for any node, or for an administrator. The commands above make the
directory readable by root alone. Keep it that way: encrypt it before it leaves
this host, keep it out of any general backup that others can read, and delete it
once you no longer need it to go back.

## Step 2: Identify your CA files

Where the CA directory is depends on which release set it up:

| Set up by | CA directory |
| --- | --- |
| OpenVox Server, or Puppet Server 7 and later | `/etc/puppetlabs/puppetserver/ca/`, with `/etc/puppetlabs/puppet/ssl/ca` a symbolic link to it |
| Puppet Server 6 and earlier, including a server upgraded since then on which nobody ran `puppetserver ca migrate` | `/etc/puppetlabs/puppet/ssl/ca/`, a real directory |
| Older Puppet | `/var/lib/puppet/ssl/ca/` |

`ls -ld /etc/puppetlabs/puppet/ssl/ca` shows which of the first two you have.
This guide uses `/etc/puppetlabs/puppet/ssl/ca`, which reaches the files in
both. If it is a link, leave it as one: both OpenVox Server and vx-cadno follow
it.

Find your CA cert and key:

```bash
# Typical locations -- adjust for your installation. Later steps use $CA_DIR.
CA_DIR="$PUPPET_SSL/ca"
CA_CERT="$CA_DIR/ca_crt.pem"
CA_KEY="$CA_DIR/ca_key.pem"
CA_CRL="$CA_DIR/ca_crl.pem"

# Verify they exist and the key matches the cert
openssl x509 -noout -modulus -in "$CA_CERT" | md5sum
openssl rsa  -noout -modulus -in "$CA_KEY"  | md5sum
# Both MD5 sums must match
```

<a id="step-3-run-openvox-ca-as-the-directorys-owner"></a>

## Step 3: Run vx-cadno as the directory's owner

OpenVox Server runs as `puppet`, and creates its key and inventory readable by
that user and its group only. vx-cadno, sharing the directory, has to run as
the same user. It could not read OpenVox Server's key otherwise. OpenVox Server
also could not read the files vx-cadno creates if the directory were ever handed
back.

**This is already satisfied: there is nothing to change.** The shipped
[systemd unit](systemd.md) runs as `puppet`, and [running under
systemd](systemd.md) installs `/etc/vx-cadno/config.yaml` `0640 root:puppet`.
Both the service and the `sudo -u puppet vx-cadno …` commands later in this
guide can therefore read it. No drop-in and no group membership is needed.

For what sharing the account costs, see [why `puppet` and not a private
account](systemd.md#why-puppet-and-not-a-private-account). OpenVox Server keeps
running as `puppet` after step 6, so it can read what vx-cadno keeps in the
cadir's `private/`. That is the inventory integrity key and any server-generated
keys, as well as the CA key, which it could read already. Importing into a
separate directory instead (step 5) does not change that, because both still run
as `puppet`.

<a id="step-4-point-openvox-ca-at-the-ca-directory"></a>

## Step 4: Point vx-cadno at the CA directory

```bash
NEW_CADIR="$CA_DIR"   # from step 2
```

With OpenVox Server, `/etc/puppetlabs/puppet/ssl/ca` is a symlink to
`/etc/puppetlabs/puppetserver/ca`. The packages' `config.yaml` names the
symlink, so a packaged vx-cadno takes the CA over through the symlink with
nothing to change. Leave the symlink in place. Without it, the packages'
provisioning refuses to create a CA beside OpenVox Server's, but vx-cadno itself
has no such check: on a tarball install, or with `vx-cadno-first-boot.service`
disabled, it creates a new CA certificate and key if it finds an empty directory
there.

There is nothing to import or rebuild. vx-cadno finds the CA key at
`ca_key.pem`, where OpenVox Server keeps it. It reads `inventory.txt` as
OpenVox Server wrote it, including the history of certificates since revoked or
expired. `vx-cadno-ctl revoke --certname` therefore works for certificates
OpenVox Server issued. New entries are appended in OpenVox Server's own line
format, and no existing line is rewritten.

On its first start it adds what it needs beside OpenVox Server's files:
`.inventory.hmac` (the inventory integrity value) and `private/` and `locks/`
for its own key material and lock files. OpenVox Server ignores them. vx-cadno
leaves `serial`, `infra_crl.pem`, `infra_inventory.txt`, `infra_serials` and
`root_key.pem` alone.

For a CA key that its group can read, as OpenVox Server's is, vx-cadno logs
`Key material is accessible to its group` at `INFO` and does not change the
file. A world-readable key is refused at startup (see [file
permissions](configuration.md#file-permissions)). It also logs `No
inventory HMAC found on an established store` at `WARN`, once. It is
establishing the integrity value over OpenVox Server's `inventory.txt`, which
nothing could verify before. That is expected here, and later starts do not
repeat it.

If the cadir holds certificates or pending requests for certnames ending in `.`
or `-`, which OpenVox Server accepted before 8.19.0, every start logs a `WARN`
naming them. vx-cadno, like OpenVox Server 8.19.0 and later, will not issue a
certificate for such a name. The existing certificates keep working and
renewing, and can be revoked and cleaned by name. A pending request for one can
never be signed, so clean it with `vx-cadno-ctl clean`.

If OpenVox Server signs on the directory again and you then go back to vx-cadno,
one step is needed. See [sharing the cadir with OpenVox
Server](storage-backends.md#sharing-the-cadir-with-openvox-server).

## Step 5: Importing into a separate directory instead

If you would rather vx-cadno had a directory of its own, import the CA
material into a new one and copy the rest across as it is.

**Stop OpenVox Server first, and leave it stopped until step 6 restarts it with
its CA disabled.** Anything it signs or revokes after the copy is missing from
the new directory: a revoked certificate would be accepted again.

```bash
systemctl stop puppetserver

NEW_CADIR=/etc/vx-cadno/ssl

# Already there if you installed a package. If it is missing, import creates it
# for root alone, and the puppet user cannot reach the directory below it.
install -d -m 0755 /etc/vx-cadno

vx-cadno-ctl import \
  --cadir       "$NEW_CADIR" \
  --cert-bundle "$CA_CERT" \
  --private-key "$CA_KEY" \
  --crl-chain   "$CA_CRL"   # every X509 CRL block must parse; other PEM blocks are ignored

cp "$CA_DIR/signed/"*.pem "$NEW_CADIR/signed/"
cp -a "$CA_DIR/requests/." "$NEW_CADIR/requests/"   # pending CSRs
cp "$CA_DIR/inventory.txt" "$NEW_CADIR/inventory.txt"
cp "$CA_DIR/serial" "$NEW_CADIR/serial"
chown -R puppet:puppet "$NEW_CADIR"
```

To hold the CA key encrypted at rest from the start, add `--encrypt-ca-key
--ca-key-passphrase-file <file>` to the `import` and set `encrypt_ca_key` and
the same passphrase source on the server; see [CA key encryption at
rest](ca-key-security.md#ca-key-encryption-at-rest). The key in `$CA_DIR`
stays as it was, in plaintext.

Copy `inventory.txt` rather than rebuilding it from `signed/`: vx-cadno reads
it as OpenVox Server wrote it, and a rebuild loses every entry whose certificate
is no longer in `signed/`.

Copy `serial` too, over the `0001` that `import`
writes. vx-cadno does not use it, since it generates random serial numbers,
but OpenVox Server issues from it. Given this directory with a counter of
`0001`, it would issue serial numbers it has already used.

The last line gives the directory to the user the shipped unit runs vx-cadno
as, since the commands above ran as root. As in Step 4, the first start logs `No inventory
HMAC found on an established store` at `WARN` once, because `import` writes no
inventory integrity value.

`--cert-bundle` must be a **complete chain, ordered nearest first**: the CA's own
certificate, each issuer after it, ending with a self-signed root. A self-signed
Puppet Server CA already is exactly that (one certificate, which is its own
root), so the common case needs nothing extra.

If your Puppet Server ran under an external root, its `ca_crt.pem` may hold only
its own intermediate certificate. Assemble the full chain before importing:

```bash
# ca_crt.pem first, then each issuer, then the root
cat "$CA_DIR/ca_crt.pem" intermediate.pem root.pem > ca_chain.pem
CA_CERT=ca_chain.pem   # re-run the import above with this
```

Certificates only: a bundle containing the private key is rejected, because this
file is stored world-readable and served to every agent. Every certificate in
the chain must also be within its validity window. An expired root is refused
at import rather than surfacing as verification failures across the fleet.

`--crl-chain` accepts a multi-CRL bundle in any order. Every `X509 CRL` block must
parse, or the whole import is refused. PEM blocks of other types are ignored and
are not stored, because the blob is served
to every agent and Puppet's default `certificate_revocation = chain` makes an
agent parse all of it.

The CA certificate's own CRL is moved to the front, since some readers take the
first block as its own. Every other CRL is preserved through subsequent
re-signing, so `certificate_revocation = chain` keeps working after a
revocation or a CRL refresh.

Which CRL is the CA certificate's own is decided by verifying the
signature against it, not by comparing issuer names or key
identifiers. If the bundle contains no CRL signed by the CA key, the one already
in storage is kept at the front. An empty CRL is generated only if there is
none. Re-running the import with a newer ancestor bundle therefore
refreshes the ancestor CRLs, without exporting and concatenating your own first.

Ancestor CRLs cannot be re-signed by vx-cadno, so they have to be replaced
before they lapse. There are two ways:

- Re-import. Read its limits before you rely on it: see [Refreshing ancestor
  CRLs](migrating-from-puppet-server/refreshing-crls.md#refreshing-ancestor-crls).
- The [`crl_chain`](configuration.md#publishing-an-upstream-crl-chain) block,
  which keeps the ancestors current without an operator remembering to act before
  each `nextUpdate`. `crl_chain.urls` has vx-cadno fetch each ancestor's CRL
  itself, and `crl_chain.file` has it re-read a PEM bundle that something else
  keeps current.

Either way, watch `vx_cadno_crl_chain_next_update_timestamp_seconds{issuer}`.
The shipped mixin alerts on it.

Re-import is also not signalled to consumers: the Kubernetes exporter republishes
on CRL notifications, which the import path deliberately does not send. After a
re-import, start vx-cadno, or run `vx-cadno-ctl reissue-crl` once it is
running, to republish the exported copies.

## Step 6: Disable the built-in CA

In OpenVox Server's (or Puppet Server's) service configuration, replace the CA
service with the disabled stub:

```bash
# OpenVox / Puppet Server 7+ uses services.d/ca.cfg
CA_CFG=/etc/puppetlabs/puppetserver/services.d/ca.cfg
[ -f "$CA_CFG" ] || CA_CFG=/etc/puppetlabs/puppetserver/bootstrap.cfg

sed -i \
  's|certificate-authority-service/certificate-authority-service|certificate-authority-disabled-service/certificate-authority-disabled-service|g' \
  "$CA_CFG"
```

Configure `puppet.conf` to point to vx-cadno:

```ini
[main]
ca_server = vx-cadno.example.com
ca_port   = 8140
```

**On a packaged install that is 8141, not 8140.** The `.deb` and `.rpm` ship a
configuration file setting `port: 8141`, because a package is what gets
installed beside OpenVox Server and Server binds 8140 itself. Release tarballs
ship no configuration file, and the container images ship one that sets only
`serving_cert`, so both stay on 8140. Set `ca_port`
to whichever port vx-cadno actually serves on. See [installing
from a package](systemd.md#the-packages-listen-on-8141).

Then restart OpenVox Server. Until you do, its built-in CA is still running:

```bash
systemctl restart puppetserver
```

<a id="step-7-start-openvox-ca"></a>

## Step 7: Start vx-cadno

First, generate a TLS server certificate for vx-cadno itself. Nothing renews
this one. For a permanent installation, use [vx-cadno's own serving
certificate](configuration.md#vx-cadnos-own-serving-certificate), which issues
and renews it instead. It is the only route that does so unattended once the CA
key is held at a provider.

Run this before vx-cadno starts, against the cadir from step 4 or 5. Run
`generate`, and the start below, as the user that owns the cadir: `puppet` when
it is OpenVox Server's own (step 3) and after an import into a separate
directory (step 5) alike. Run as root, they leave files and lock files in the
cadir that the service cannot use; see [file
permissions](configuration.md#file-permissions).

`--key-out` names a file in the cadir's `private/` directory, and `generate`
does not create that directory: the server creates it at its first start (see
step 4), and that is the start below. If the cadir has no `private/`, the
command refuses before it issues anything, with `the directory for … does not
exist`. Create it first, as the cadir's owner and closed to everyone else. After
an import (step 5) it is already there, and this changes nothing:

```bash
sudo -u puppet mkdir -p -m 0700 "$NEW_CADIR/private"
```

Then run **one** of the two `generate` commands. The plain one:

```bash
sudo -u puppet vx-cadno generate \
  --cadir    "$NEW_CADIR" \
  --certname vx-cadno.example.com \
  --ttl      8760h \
  --key-out  "$NEW_CADIR/private/vx-cadno.example.com_key.pem" \
  >/dev/null
```

Or, if you prefer a DNS SAN for the old puppet-master hostname:

```bash
sudo -u puppet vx-cadno generate \
  --cadir    "$NEW_CADIR" \
  --certname vx-cadno.example.com \
  --ttl      8760h \
  --dns      vx-cadno.example.com,puppet-master.example.com \
  --key-out  "$NEW_CADIR/private/vx-cadno.example.com_key.pem" \
  >/dev/null
```

Copy these two details exactly. `--cadir` is required here because this guide
sets the cadir by flag rather than in a config file. Without it the command
exits with `cadir is required`.

The certificate is **not** captured by redirecting stdout. `generate` already
writes it to `$NEW_CADIR/signed/vx-cadno.example.com.pem` through the storage
layer, which is the path vx-cadno is pointed at below. Redirecting into that
path would make the shell truncate it before the command runs. vx-cadno would
then refuse to issue because a (zero-length, undecodable) certificate already
exists for that name. If you want a second copy elsewhere, use `--cert-out` with
a path outside the cadir.

```bash
# Production start with TLS
sudo -u puppet vx-cadno \
  --cadir    "$NEW_CADIR" \
  --hostname vx-cadno.example.com \
  --tls-cert "$NEW_CADIR/signed/vx-cadno.example.com.pem" \
  --tls-key  "$NEW_CADIR/private/vx-cadno.example.com_key.pem" \
  --puppet-server puppet-master.example.com
```

Whether agents need `ca_server` changed depends on where vx-cadno runs; see
[Agent configuration](migrating-from-puppet-server/differences.md#agent-configuration).

For a permanent installation, run it as a service rather than from a shell. See
[running under systemd](systemd.md), which ships a hardened unit. After a
migration, watch for the unit's `ProtectSystem=strict`. It makes the whole
filesystem read-only apart from the one path its `ReadWritePaths=` grants, which
is `/etc/puppetlabs/puppet/ssl/ca`. A `cadir` anywhere else has to be granted as
well. Use a drop-in, since an edit to the unit file is undone by the next
upgrade. See [using a different CA
directory](systemd.md#using-a-different-ca-directory).

**On a packaged install that is two units, not one.** The packages add
`vx-cadno-first-boot.service`, which provisions vx-cadno and therefore
writes into `cadir` as well, under its own `ProtectSystem=strict`. Both units
need the moved directory granted, or provisioning fails on a read-only
filesystem the next time it mints.

## Step 8: Keep OpenVox Server's CRL current

OpenVox Server checks each agent against a CRL of its own,
`/etc/puppetlabs/puppet/ssl/crl.pem` (Puppet's `hostcrl` setting), not the one
in the CA directory. Its built-in CA copied every revocation there, and step 6
turned that CA off. An agent on the same host still refreshes
the file, but by default only about once a day, so a revocation can take that
long to take effect. This step makes it sooner.

**If no agent runs on the OpenVox Server host, do not skip this step.** Nothing
else updates the file there, and OpenVox Server would go on serving agents whose
certificates you have revoked, for good. Restarting it does not help. See [how
OpenVox Server gets its CRL](file-export.md#how-openvox-server-gets-its-crl).

### OpenVox Server on the same host as vx-cadno

Have vx-cadno write the file, with a [file export](file-export.md). Add this to
`/etc/vx-cadno/config.yaml`:

```yaml
file_export:
  targets:
    - path: /etc/puppetlabs/puppet/ssl/crl.pem
      material: crl
```

The packages ship that block at the end of the file, commented out. On a tarball
install the file may not exist yet: create it, and `/etc/vx-cadno` with
`sudo install -d -m 0755 /etc/vx-cadno`. vx-cadno reads it without being told to,
beside whatever flags you start it with.

The systemd unit lets vx-cadno write to the CA directory alone, so grant it this
one as well:

```ini
# /etc/systemd/system/vx-cadno.service.d/file-export.conf
[Service]
ReadWritePaths=-/etc/puppetlabs/puppet/ssl
ReadOnlyPaths=-/etc/puppetlabs/puppet/ssl/private_keys -/etc/puppetlabs/puppet/ssl/certs
```

The `ReadOnlyPaths=` line stops vx-cadno changing or replacing this host's own
keys and the CA certificate its agent trusts. To
leave part of it out, see [file export](file-export.md#under-systemd). Then
restart vx-cadno, and check that the two files match:

```bash
systemctl daemon-reload
systemctl restart vx-cadno
sleep 2   # the first export runs as vx-cadno starts
cmp /etc/puppetlabs/puppet/ssl/crl.pem "$NEW_CADIR/ca_crl.pem" && echo current
```

From then on a revocation reaches the file within a minute, and OpenVox Server
picks it up without a restart.

A symbolic link from `crl.pem` into the CA directory is not a substitute, though
it looks like one. OpenVox Server does not notice a change behind a link until it
restarts, and when an agent on this host refreshes the CRL it replaces the link
with a copy. A file export and the agent do not get in each other's way: both
write the CRL vx-cadno serves.

If an agent runs on this host and you would rather not give vx-cadno the extra
write access, set `crl_refresh_interval = 0` for that agent instead, as below. A
revocation then waits for the next agent run rather than a minute.

### OpenVox Server on another host

vx-cadno cannot write a file there. That includes every compiler. The built-in CA
did not update other hosts either, so this is not new. On those hosts the agent
is what refreshes `crl.pem`, and by default only on its first run after the file
is a day old. Make sure an agent runs on each one and fetches its CRL from
vx-cadno (`ca_server` and `ca_port`, as in step 6), and have it refresh on every
run:

```ini
[main]
crl_refresh_interval = 0
```

A revocation then takes effect after that host's next agent run, 30 minutes or
less at the default `runinterval`. If you cannot run an agent there, fetch the
CRL to that path yourself, on a schedule, over the [HTTP API](api.md).

<a id="step-8-verify"></a>

## Step 9: Verify

On a packaged install, use port 8141 in place of 8140 below (see step 6);
8140 there is OpenVox Server's.

```bash
# Check vx-cadno is serving
curl -sfk https://vx-cadno.example.com:8140/puppet-ca/v1/certificate/ca | head -1

# List all certificates, as the admin named by --puppet-server in step 7
vx-cadno-ctl \
  --server-url  https://vx-cadno.example.com:8140 \
  --ca-cert     "$NEW_CADIR/ca_crt.pem" \
  --client-cert "$PUPPET_SSL/certs/puppet-master.example.com.pem" \
  --client-key  "$PUPPET_SSL/private_keys/puppet-master.example.com.pem" \
  list --all

# Run a puppet agent to verify connectivity
puppet agent --test --noop
```

Then check that OpenVox Server refuses a revoked agent, which is what step 8 is
for. On any node with an agent, enrol a throwaway name, with its files kept away
from the node's own:

```bash
T=$(mktemp -d)
crl_test() {
  puppet agent --test --noop --certname crl-test.example.com \
    --ssldir "$T/ssl" --vardir "$T/var"
}

# Must apply a catalogue. Without autosigning, sign the request and run it again.
crl_test
```

Revoke it, with the same connection options as `list` above:

```bash
vx-cadno-ctl revoke --certname crl-test.example.com
```

Wait a minute if you set up the export, or run the agent on the OpenVox Server
host if you set `crl_refresh_interval` there. Then try again from the same shell
on the node:

```bash
crl_test   # must fail: "Could not retrieve catalog from remote server"
```

If it still applies a catalogue, OpenVox Server has not seen the revocation:
compare its `crl.pem` with vx-cadno's CRL, and go back to step 8. Afterwards,
remove `$T`, and the certificate with
`vx-cadno-ctl clean --certname crl-test.example.com`.

## Refreshing ancestor CRLs

Replacing the stored CRLs of the parent CAs before they expire. See
[Refreshing ancestor CRLs](migrating-from-puppet-server/refreshing-crls.md).

## Directory layout mapping

Where each file of the old CA directory goes. See
[Directory layout mapping](migrating-from-puppet-server/differences.md#directory-layout-mapping).

<a id="renewal-eligibility"></a>

## Authorisation parity

How `auth.conf` rules correspond to vx-cadno's. See
[Authorisation parity](migrating-from-puppet-server/differences.md#authorisation-parity).

## CLI command mapping

The `vx-cadno-ctl` command for each `puppetserver ca` one. See
[CLI command mapping](migrating-from-puppet-server/differences.md#cli-command-mapping).

<a id="serial-numbers"></a>
<a id="subject-alternative-names-requested-by-a-csr"></a>
<a id="duplicate-certificate-requests"></a>
<a id="auth-arc-oid-stripping"></a>
<a id="certificates-you-already-minted-with-openssl"></a>
<a id="autosign-plugin-permissions"></a>
<a id="no-puppet-cert-compatibility-shim"></a>
<a id="agent-configuration"></a>

## Differences to be aware of

Serial numbers, alternative names, duplicates, extensions and agent settings. See
[Differences to be aware of](migrating-from-puppet-server/differences.md#differences-to-be-aware-of).

## Rollback

If vx-cadno is using OpenVox Server's directory in place (step 4), rolling
back changes nothing in it.

**Before you stop vx-cadno:** a [delayed
revocation](configuration.md#delayed-supersession) still pending in
`superseded.json` does not carry over: OpenVox Server ignores that file. Retire
pending ones with `vx-cadno-ctl revoke --serial <hex>` now if they must be in
force under OpenVox Server.

**Stop vx-cadno:**

```bash
# Keep it stopped, too: the unit is enabled, and would start again at the next
# boot on the directory OpenVox Server now holds
systemctl disable --now vx-cadno

# Keep a copy of the inventory as vx-cadno leaves it, outside the cadir, for
# the check before any return to vx-cadno (see below)
cp "$NEW_CADIR/inventory.txt" /root/inventory-at-handback.txt
```

**After an import into a separate directory (step 5), hand that directory over
before going on.** The original has none of the certificates vx-cadno issued or
revoked since, so an OpenVox Server started on it would accept a revoked
certificate again. Point OpenVox Server's `cadir` at the directory, or copy it
back over the original.

If the import used `--encrypt-ca-key`, the directory's key is encrypted and
OpenVox Server cannot sign with it. Before pointing OpenVox Server at the
directory, replace its `ca_key.pem` with the original plaintext key (from
`$CA_DIR`, or `ca/` in the backup from step 1); when copying back, copy everything but
the key, so the original's stays in place.

**Start OpenVox Server's CA:**

```bash
# Re-enable the built-in CA in OpenVox Server (or Puppet Server)
CA_CFG=/etc/puppetlabs/puppetserver/services.d/ca.cfg
[ -f "$CA_CFG" ] || CA_CFG=/etc/puppetlabs/puppetserver/bootstrap.cfg
sed -i \
  's|certificate-authority-disabled-service/certificate-authority-disabled-service|certificate-authority-service/certificate-authority-service|g' \
  "$CA_CFG"

# Restart the server
systemctl restart puppetserver
```

OpenVox Server's CA takes `ssl/crl.pem` back as it starts, so an export from step
8 needs no undoing there. If you set `crl_refresh_interval` on any host, it can
stay.

Then undo the `ca_server` change from step 6, on the server and on every agent
you pointed at vx-cadno (see [Agent configuration](migrating-from-puppet-server/differences.md#agent-configuration)), so
they use OpenVox Server's CA again. Until you do, certificate requests, renewals
and CRL refreshes go to vx-cadno, which is no longer running.

**What OpenVox Server picks up:**

OpenVox Server finds the certificates vx-cadno issued and revoked, and can
list, revoke and clean them. That holds while vx-cadno has run as OpenVox
Server's user and kept the CA key as a plain file in the directory; see
[Sharing the cadir with OpenVox Server](storage-backends.md#sharing-the-cadir-with-openvox-server).

**Going back to vx-cadno.** To return afterwards, stop OpenVox Server's CA and,
if it signed anything in the meantime, run [`vx-cadno
rebuild-inventory-hmac`](operator-cli.md#rebuild-inventory-hmac-re-asserting-inventory-integrity),
checking the inventory against the copy kept above, before
`systemctl enable --now vx-cadno`. That is the only preparation.

The backup from step 1 remains the way back from anything else. Its `ca/` holds
the CA directory and its `ssl/` the rest of the tree.
