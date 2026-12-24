# Migrating from OpenVox Server (or Puppet Server) to vx-cadno

For operators moving off OpenVox Server's built-in CA; the [README](../README.md) is the way to the rest of the documentation.

This guide walks through replacing the certificate authority built into OpenVox
Server (or Puppet Server) with `vx-cadno`. vx-cadno uses the same HTTP API
and reads and writes the same CA directory, so it starts on OpenVox Server's
cadir as it stands, with no import step, and the directory can be handed back
to OpenVox Server the same way. Agents keep their certificates; whether they
need `ca_server` changed depends on where vx-cadno runs (see [Agent
configuration](#agent-configuration)).

OpenVox Server is the Vox Pupuli fork of Puppet Server and keeps the same
`/etc/puppetlabs` paths and `puppetserver` command, so the steps below apply to
both; where a path or command is shown, it is identical on each.

## Prerequisites

- `vx-cadno` and `vx-cadno-ctl` binaries built and installed
- Access to the existing OpenVox or Puppet Server CA directory
  (typically `/etc/puppetlabs/puppetserver/ca`, with `/etc/puppetlabs/puppet/ssl/ca`
  a symbolic link to it; see [step 2](#step-2-identify-your-ca-files))
- Maintenance window: agents cannot sign new certs during migration

**On Debian, make sure the package is held back.** The `.deb` starts
vx-cadno as it installs, and on an OpenVox Server host that would put a second
writer on Server's CA directory before step 6 has disabled Server's CA. The
package leaves itself neither enabled nor started when it finds an existing CA
(in `/etc/puppetlabs/puppet/ssl/ca`, the `cadir` in `config.yaml`, or
`/etc/puppetlabs/puppetserver/ca`) or an installed OpenVox Server, and prints
`neither enabled nor started` when it does. If `apt install` did not print
that, hold it back yourself straight away:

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
CA_DIR="$PUPPET_SSL/ca"   # or /etc/puppetlabs/puppetserver/ca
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
the same user: it could not read OpenVox Server's key otherwise, and OpenVox
Server could not read the files vx-cadno creates if the directory were ever
handed back.

**This is already satisfied: there is nothing to change.** The shipped
[systemd unit](systemd.md) runs as `puppet`, and [running under
systemd](systemd.md) installs `/etc/vx-cadno/config.yaml` `0640 root:puppet`,
so both the service and the `sudo -u puppet vx-cadno …` commands later in this
guide can read it. No drop-in and no group membership is needed.

What sharing the account costs is set out in [why `puppet` and not a private
account](systemd.md#why-puppet-and-not-a-private-account). OpenVox Server keeps
running as `puppet` after step 6, so it can read what vx-cadno keeps in the
cadir's `private/`: the inventory integrity key and any server-generated keys,
as well as the CA key, which it could read already. Importing into a separate
directory instead (step 5) does not change that, because both still run as
`puppet`.

<a id="step-4-point-openvox-ca-at-the-ca-directory"></a>

## Step 4: Point vx-cadno at the CA directory

```bash
NEW_CADIR="$CA_DIR"   # from step 2
```

With OpenVox Server the first is a symlink to the second. The
packages' `config.yaml` names the first, so a packaged vx-cadno takes the CA over
through the symlink with nothing to change. Leave the symlink in place. Without
it, the packages' provisioning refuses to create a CA beside OpenVox Server's,
but vx-cadno itself has no such check: on a tarball install, or with
`vx-cadno-first-boot.service` disabled, it creates a new CA certificate and key
if it finds an empty directory there.

There is nothing to import or rebuild. vx-cadno finds the CA key at
`ca_key.pem`, where OpenVox Server keeps it, and reads `inventory.txt` as
OpenVox Server wrote it, including the history of certificates since revoked or
expired, so `vx-cadno-ctl revoke --certname` works for certificates OpenVox
Server issued. New entries are appended in OpenVox Server's own line format, and
no existing line is rewritten.

On its first start it adds what it needs beside OpenVox Server's files:
`.inventory.hmac` (the inventory integrity value) and `private/` and `locks/`
for its own key material and lock files. OpenVox Server ignores them. It leaves
`serial`, `infra_crl.pem`, `infra_inventory.txt`, `infra_serials` and
`root_key.pem` alone. For a CA key that its group can read, as OpenVox
Server's is, it logs `Key material is accessible to its group` at `INFO` and
does not change the file; a world-readable key is refused at startup (see [file
permissions](configuration.md#file-permissions)). It also logs `No
inventory HMAC found on an established store` at `WARN`, once: it is
establishing the integrity value over OpenVox Server's `inventory.txt`, which
nothing could verify before. That is expected here, and later starts do not
repeat it.

If the cadir holds certificates or pending requests for certnames ending in `.`
or `-`, which OpenVox Server accepted before 8.19.0, every start logs a `WARN`
naming them. vx-cadno, like OpenVox Server 8.19.0 and later, will not issue a
certificate for such a name. The existing certificates keep working and
renewing, and can be revoked and cleaned by name; a pending request for one can
never be signed, so clean it with `vx-cadno-ctl clean`.

If OpenVox Server signs on the directory again and you then go back to vx-cadno,
one step is needed. See [sharing the cadir with OpenVox
Server](storage-backends.md#sharing-the-cadir-with-openvox-server).

## Step 5: Importing into a separate directory instead

If you would rather vx-cadno had a directory of its own, import the CA
material into a new one and copy the rest across as it is:

```bash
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
but OpenVox Server issues from it, and given this directory with a counter of
`0001` it would issue serial numbers it has already used.

The last line gives the directory to the user the shipped unit runs vx-cadno
as, since the commands above ran as root. As in Step 4, the first start logs `No inventory
HMAC found on an established store` at `WARN` once, because `import` writes no
inventory integrity value.

`--cert-bundle` must be a **complete chain, ordered nearest first**: the CA's own
certificate, each issuer after it, ending with a self-signed root. A self-signed
Puppet Server CA already is exactly that — one certificate, which is its own
root — so the common case needs nothing extra.

If your Puppet Server ran under an external root, its `ca_crt.pem` may hold only
its own intermediate certificate. Assemble the full chain before importing:

```bash
# ca_crt.pem first, then each issuer, then the root
cat "$CA_DIR/ca_crt.pem" intermediate.pem root.pem > ca_chain.pem
CA_CERT=ca_chain.pem   # re-run the import above with this
```

Certificates only: a bundle containing the private key is rejected, because this
file is stored world-readable and served to every agent. Every certificate in
the chain must also be within its validity window — an expired root is refused
at import rather than surfacing as verification failures across the fleet.

`--crl-chain` accepts a multi-CRL bundle in any order. Every `X509 CRL` block must
parse, or the whole import is refused; PEM blocks of other types are ignored and
are not stored, because the blob is served
to every agent and Puppet's default `certificate_revocation = chain` makes an
agent parse all of it.

The CA certificate's own CRL is moved to the front, since some readers take the
first block as its own, and every other CRL is preserved through subsequent
re-signing — so `certificate_revocation = chain` keeps working after a
revocation or a CRL refresh.

Which CRL is the CA certificate's own is decided by verifying the
signature against it, not by comparing issuer names or key
identifiers. If the bundle contains no CRL signed by the CA key, the one already
in storage is kept at the front, and only if there is none is an empty CRL
generated. Re-running the import with a newer ancestor bundle therefore
refreshes the ancestor CRLs, without exporting and concatenating your own first.

Ancestor CRLs cannot be re-signed by vx-cadno, so they have to be replaced
before they lapse. There are two ways. Re-importing is one, and its limits are
worth reading before you rely on it: see [Refreshing ancestor
CRLs](#refreshing-ancestor-crls) below. The other is the
[`crl_chain`](configuration.md#publishing-an-upstream-crl-chain) block, which
keeps the ancestors current without an operator remembering to act before each
`nextUpdate`: `crl_chain.urls` has vx-cadno fetch each ancestor's CRL itself,
and `crl_chain.file` has it re-read a PEM bundle that something else keeps
current.
Either way, watch `vx_cadno_crl_chain_next_update_timestamp_seconds{issuer}` —
the shipped mixin alerts on it.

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
to whichever port vx-cadno actually serves on — see [installing
from a package](systemd.md#the-packages-listen-on-8141).

Then restart OpenVox Server. Until you do, its built-in CA is still running:

```bash
systemctl restart puppetserver
```

<a id="step-7-start-openvox-ca"></a>

## Step 7: Start vx-cadno

First, generate a TLS server certificate for vx-cadno itself. Nothing renews
this one — for a permanent installation, [vx-cadno's own serving
certificate](configuration.md#vx-cadnos-own-serving-certificate) issues and
renews it instead, and is the only route that does so unattended once the CA
key is held at a provider.

This runs before the server starts, against the cadir from step 4 or 5. Run
`generate`, and the start below, as the user that owns the cadir: `puppet` when
it is OpenVox Server's own (step 3) and after an import into a separate
directory (step 5) alike. Run as root, they leave files and lock files in the
cadir that the service cannot use; see [file
permissions](configuration.md#file-permissions).

`--key-out` names a file in the cadir's `private/` directory, and `generate`
does not create that directory: the server creates it at its first start (see
step 4), and that is the start below. If the cadir has no `private/`, the
command refuses before it issues anything, with `the directory for … does not
exist`. Create it first, as the cadir's owner and closed to everyone else:

```bash
sudo -u puppet mkdir -m 0700 "$NEW_CADIR/private"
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

Two details worth copying exactly. `--cadir` is required here because this guide
sets the cadir by flag rather than in a config file — without it the
command exits with `cadir is required`. And the certificate is **not** captured
by redirecting stdout: `generate` already writes it to
`$NEW_CADIR/signed/vx-cadno.example.com.pem` through the storage layer, which
is the path vx-cadno is pointed at below. Redirecting into that path would
make the shell truncate it before the command runs, and vx-cadno would then
refuse to issue because a (zero-length, undecodable) certificate already exists
for that name. If you want a second copy elsewhere, use `--cert-out` with a path
outside the cadir.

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
[Agent configuration](#agent-configuration).

For a permanent installation, run it as a service rather than from a shell —
see [running under systemd](systemd.md), which ships a hardened unit. One thing
to watch for after a migration: the unit's `ProtectSystem=strict` makes the
whole filesystem read-only apart from the one path its `ReadWritePaths=` grants,
which is `/etc/puppetlabs/puppet/ssl/ca`. A `cadir` anywhere else has to be
granted as well — with a drop-in, since an edit to the unit file is undone by
the next upgrade. See [using a different CA
directory](systemd.md#using-a-different-ca-directory).

**On a packaged install that is two units, not one.** The packages add
`vx-cadno-first-boot.service`, which provisions vx-cadno and therefore
writes into `cadir` as well, under its own `ProtectSystem=strict`. Both units
need the moved directory granted, or provisioning fails on a read-only
filesystem the next time it mints.

## Step 8: Keep OpenVox Server's CRL current

OpenVox Server checks each agent against a CRL of its own,
`/etc/puppetlabs/puppet/ssl/crl.pem` (Puppet's `hostcrl` setting), and not
against the one in the CA directory. Its built-in CA copied every revocation
there, and step 6 turned that CA off. An agent on the same host still refreshes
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

Re-import has limits as a refresh mechanism.

> **The bundle replaces the stored ancestor set wholesale.** Only *the CA
> certificate's own* CRL is recovered from storage; ancestors are taken solely
> from what you supply. So a refresh bundle must contain **every** ancestor
> CRL, not just the one that changed — supplying a new root CRL alone drops
> the intermediate's, which is exactly the loss this preservation exists to
> prevent.
>
> **Ancestor CRLs age in place.** vx-cadno cannot re-sign another CA's list,
> so whatever was imported stays until something replaces it, and it must be
> replaced before its own `nextUpdate` lapses.
> `vx_cadno_crl_chain_next_update_timestamp_seconds{issuer}` reports each
> ancestor's deadline and the shipped mixin alerts on it, once a tenth of each
> CRL's life is left (raise its `upstreamCRLExpiryWarningSeconds` floor if a
> re-import needs more notice than that) — see
> [the metrics reference](metrics.md#upstream-crl-chain). Configuring the
> [`crl_chain`](configuration.md#publishing-an-upstream-crl-chain) block
> (`crl_chain.urls` or `crl_chain.file`) is what keeps them current without an
> operator acting before each lapse.
>
> `vx-cadno-ctl import` also checks the chain at the moment of import, so read
> its output. It warns when a supplied ancestor is already past its
> `nextUpdate`, and when the chain carries more than one CRL for the same
> ancestor:
>
> ```text
> level=WARN msg="Ancestor CRL has already expired; agents doing full-chain revocation checking will reject the published chain" issuer="CN=Root CA" next_update=2026-01-01T00:00:00Z
> ```
>
> That is the line with `--verbose`, less its leading `time=` attribute. Without
> it, the same message and attributes follow a date, a time and `WARN`, with no
> `level=` or `msg=` keys.
>
> Like everything `vx-cadno-ctl` logs, the line carries no `role`: that
> attribute names the server's own processes (see
> [log output](configuration.md#log-output)).
>
> Running `import` with no `--crl-chain` leaves the stored CRL chain as it is
> and still performs both checks on it. It is not read-only: it rewrites the CA
> key and certificate from `--private-key` and `--cert-bundle`, so give it the
> stored ones, and it runs only while vx-cadno is stopped.
>
> **`import` writes to a local filesystem directory only.** It takes `--cadir` and
> constructs filesystem storage directly; unlike `migrate` it has no
> `--source-config`/`--dest-config`. If vx-cadno runs on **sqlite, postgres,
> mysql, etcd or redis**, re-importing writes to a directory vx-cadno never
> reads, prints `CA certificate and key imported into <dir>`, and changes
> nothing — the live chain expires anyway. (SQLite is in that list: it keeps the
> CRL in its database file, so a cadir-based import misses it exactly as a
> networked backend does. See [storage backends](storage-backends.md).)

On those backends the refresh is a round trip with vx-cadno stopped, and the
return leg needs `--force` because the destination still holds a CA
certificate. **Back up the destination first** — `migrate` is not
transactional, and the write-back covers, to refresh one PEM blob:

- the CA certificate, key and public key;
- the CRL and the serial;
- the inventory, its HMAC value and the HMAC key;
- the superseded-certificate list;
- every pending CSR and every signed certificate.

Before you start, stop vx-cadno and prepare the two configuration files.

`scratch.yaml` must describe a **filesystem** backend whose `cadir` is the same
directory the middle step passes to `--cadir`. `migrate` resolves its destination
from that file; `import` resolves its own from the flag.

If the two disagree,
all three commands exit 0 and print success while the middle step writes
somewhere the third never reads — the same silent no-op described above,
reintroduced inside the workaround for it.

Use a **fresh, empty** scratch directory
every time — `mktemp -d` — because `migrate` copies and never deletes: anything
left from a previous run is pushed back into the live backend on the return leg,
including signed certificates that have since been cleaned, which reappear with
no inventory row and are then invisible to the expiry cleanup. Remove the
directory afterwards; it holds a copy of the CA key.

Under `encrypt_ca_key` the key stays encrypted all the way round, and every leg
needs the passphrase: give `scratch.yaml` and `backup.yaml` the same
`ca_key_passphrase_file` as `live.yaml`, and pass it to `import` as
`--ca-key-passphrase-file` (or set `VX_CADNO_KEY_PASSPHRASE` for all four
commands). `migrate` refuses an end that has none rather than write the key
decrypted.

Run the steps in one shell, in this order.

Where each step reads and writes:

```mermaid
%%{init: {'theme': 'base', 'themeVariables': {
  'primaryColor': '#2f6dab',
  'primaryTextColor': '#1e1e1e',
  'primaryBorderColor': '#7c8ba1',
  'lineColor': '#7c8ba1',
  'edgeLabelBackground': '#eef2f8',
  'tertiaryColor': 'transparent',
  'tertiaryTextColor': '#7c8ba1',
  'tertiaryBorderColor': '#7c8ba1',
  'clusterBkg': 'transparent',
  'clusterBorder': '#7c8ba1',
  'titleColor': '#7c8ba1',
  'noteBkgColor': '#eef2f8',
  'noteTextColor': '#1e1e1e',
  'fontFamily': 'system-ui, sans-serif'
}, 'themeCSS': '.node .nodeLabel{color:#ffffff!important;fill:#ffffff!important;}'}}%%
flowchart LR
  live["Live backend"] -->|"1. migrate"| scratch["Scratch directory"]
  chain["refreshed-chain.pem"] -->|"2. import"| scratch
  live -->|"3. migrate"| backup["Backup directory"]
  scratch -->|"4. migrate --force"| live
  classDef sysA fill:#2f6dab,color:#ffffff,stroke:#7c8ba1
  classDef sysB fill:#1d7848,color:#ffffff,stroke:#7c8ba1
  classDef sysC fill:#7457b8,color:#ffffff,stroke:#7c8ba1
  classDef sysF fill:#5c6a82,color:#ffffff,stroke:#7c8ba1
  class live sysA
  class backup sysB
  class scratch sysC
  class chain sysF
```

**1. Copy the live store to scratch.**

```bash
# A fresh, empty directory every time, as above. Write its path into
# scratch.yaml as `cadir:` (with storage_backend: filesystem) so migrate's
# destination and import's --cadir are the same directory.
SCRATCH=$(mktemp -d)

vx-cadno-ctl migrate --source-config live.yaml --dest-config scratch.yaml
```

**2. Import the refreshed chain into scratch.**

```bash
# --cert-bundle and --private-key are the copies the first leg just wrote there.
# Under encrypt_ca_key the copied key is encrypted: add
# --ca-key-passphrase-file <the file live.yaml names>, unless
# VX_CADNO_KEY_PASSPHRASE is set.
vx-cadno-ctl import --cadir "$SCRATCH" \
  --cert-bundle "$SCRATCH/ca_crt.pem" \
  --private-key "$SCRATCH/ca_key.pem" \
  --crl-chain refreshed-chain.pem
```

**3. Back up the live backend.**

```bash
# Back up the live backend before the return leg: --force overwrites a CA that
# is already there, and migrate is not transactional. backup.yaml must describe
# a filesystem backend whose cadir is a fresh, empty directory, for the same
# reason scratch.yaml must -- migrate refuses a destination that already holds a
# CA certificate, so a reused backup directory fails this leg *after* the import
# above has run, and reusing it with --force would overwrite the previous backup
# with the state you are about to replace.
BACKUP=$(mktemp -d)   # write this path into backup.yaml as cadir:
vx-cadno-ctl migrate --source-config live.yaml --dest-config backup.yaml
```

**4. Write the result back.**

```bash
vx-cadno-ctl migrate --source-config scratch.yaml --dest-config live.yaml --force
```

**5. Remove the scratch directory.**

```bash
# The scratch copy holds a copy of the CA key.
rm -rf "$SCRATCH"
```

On the **filesystem** backend `import` does write where vx-cadno reads, so
vx-cadno must be stopped: that backend supports one running instance, so
`import` is refused while a server holds the store and tells you which process
does (see
[running a second process against a live store](storage-backends.md#running-a-second-process-against-a-live-store)).

> **Re-import rewrites the CA key.** `import` writes the key it is given. Under
> `encrypt_ca_key`, give it the stored `ENCRYPTED PRIVATE KEY` block and the
> passphrase (`--ca-key-passphrase-file`, or `VX_CADNO_KEY_PASSPHRASE`): it
> decrypts the key to check it against the certificate and writes it back
> encrypted. A plaintext key over the encrypted one is refused unless you pass
> `--encrypt-ca-key`, which encrypts it, or `--allow-plaintext-ca-key`, which
> stores it in plaintext. Under `ca_key_provider: openbao` there is no
> exportable key at all, so re-import is unavailable outright, and the
> [`crl_chain`](configuration.md#publishing-an-upstream-crl-chain) block is not
> an alternative to re-import but the only ancestor-refresh mechanism there is:
> `crl_chain.urls` fetches each ancestor's CRL and `crl_chain.file` reads a PEM
> bundle, and either republishes it touching neither the CA key nor the import
> path.

Re-import is also not signalled to consumers: the Kubernetes exporter republishes
on CRL notifications, which the import path deliberately does not send. After a
re-import, start vx-cadno, or run `vx-cadno-ctl reissue-crl` once it is
running, to republish the exported copies.

## Directory layout mapping

| OpenVox / Puppet Server | vx-cadno | Notes |
| --- | --- | --- |
| `ssl/ca/ca_crt.pem` | `<cadir>/ca_crt.pem` | Same filename |
| `ssl/ca/ca_key.pem` | `<cadir>/ca_key.pem` | Same filename |
| `ssl/ca/ca_pub.pem` | `<cadir>/ca_pub.pem` | Same filename |
| `ssl/ca/ca_crl.pem` | `<cadir>/ca_crl.pem` | Same filename |
| `ssl/ca/signed/*.pem` | `<cadir>/signed/*.pem` | Same structure |
| `ssl/ca/inventory.txt` | `<cadir>/inventory.txt` | Same format; read and appended to in place |
| `ssl/ca/serial` | (not used) | Left alone; vx-cadno uses random 128-bit serials |
| `ssl/ca/requests/*.pem` | `<cadir>/requests/*.pem` | Same structure |
| `ssl/certs/ca.pem` | (left as it is) | A separate copy of the CA certificate, for OpenVox Server and this host's agent. The migration does not change the CA certificate, so it stays right |
| `ssl/crl.pem` | (left as it is) | A separate copy of the CRL, and the one OpenVox Server checks agents against. After step 6 only this host's agent updates it, about once a day, unless you [set something up](#step-8-keep-openvox-servers-crl-current) |

`ssl/ca` in this table is usually a link to `/etc/puppetlabs/puppetserver/ca`;
see [step 2](#step-2-identify-your-ca-files).

## Authorisation parity

`GET /certificate_status/{certname}` is **admin-only**, matching Puppet Server's
shipped `auth.conf`, which grants `certificate_status` and
`certificate_statuses` to holders of the `pp_cli_auth` extension and to nothing
else. An existing `auth.conf` expectation therefore carries over unchanged: the
CA CLI's certificate keeps working, and an ordinary agent certificate does not
read statuses.

**The symptom, if tooling of yours read statuses with an agent certificate:** the
request now returns `403 access denied` where it previously returned the status
JSON. The server logs the refusal with the client CN, the path and the reason. Look
for a `reason` field of `route requires admin access` — rendered
`reason="route requires admin access"` on stderr, and
`"reason":"route requires admin access"` when `logfile` is set, since that
selects the JSON handler. The message is `Request denied by authorisation
middleware` and the client is in `client.cn`, beside the `client.domain` that
vouched for the name.

First, be clear what restoring it costs. Admin is a single boolean
(`isAdmin`), not a per-route grant, so both of the options that preserve
authentication give the caller the *entire* admin tier — `POST /sign`,
`POST /sign/all`, `POST /generate/{subject}`, `PUT /clean`,
`DELETE /certificate_status/{subject}`, `PUT /certificate/{subject}` and
`PUT /certificate_revocation_list/ca` among them; the full list is under
[Authorization tiers](api.md#authorization-tiers).
There is no read-only status grant today. A monitoring host given option 1 or 2
to fix a status poll can also sign and revoke certificates.

If the caller only needs to observe state, `GET /certificate/{subject}` and the
CRL are both public and need no grant at all.

**First check which trust domain the caller was attributed to**, because it
decides whether either remedy below can work at all. Both are scoped to
certificates **signed by the CA certificate**. If the caller holds a certificate
from a [`client_ca`](configuration.md#trusting-client-certificates-from-another-ca)
issuer — the usual shape when the servers and operators administering vx-cadno
sit under a sibling intermediate — then neither `--puppet-server` nor
`pp_cli_auth` reaches them: their admin grant is that entry's `admin_cns` and
`allow_pp_cli_auth`. The denial log line carries a `client.domain` field naming
the domain the certificate was attributed to, beside `client.cn` and `reason`.

For a caller whose certificate the CA certificate signed, two ways to restore
authenticated access, in order of preference:

1. **Add the caller's CN to the admin allow list** — `--puppet-server`, or
   `--puppet-server-file` for one CN per line. Authentication is preserved and
   the grant is explicit. `--puppet-server` is frozen at startup, so changing it
   needs a restart; `--puppet-server-file` is re-read on `SIGHUP` — see
   [reloading configuration](configuration.md#reloading-configuration) — which
   is the reason to prefer the file where the set will change. Grants full
   admin, as above.
2. **Give the caller a certificate carrying `pp_cli_auth`**, which is how
   OpenVox Server's own CLI authenticates. It is the *more* invasive of the
   two, not the less:
   - Authorisation-arc OIDs are stripped from submitted CSRs (see
     [Auth-arc OID stripping](#auth-arc-oid-stripping)), so such a certificate
     cannot be obtained through the API at all. Mint it offline with
     [`vx-cadno generate --pp-cli-auth`](operator-cli.md#administrator-credentials),
     which needs no access to the raw CA key and so works under
     `ca_key_provider: openbao` and `encrypt_ca_key` as well as with a key file.
   - The reason to prefer option 1 is not availability but withdrawal: an
     allow-list entry is withdrawn by editing `--puppet-server-file` and
     reloading (or by a restart, for a CN given with `--puppet-server`), whereas
     this grant is baked into a certificate and comes back only by revoking
     every live serial for that subject.
   - It also has no effect if `--no-pp-cli-auth` / `no_pp_cli_auth: true` is
     set.

   Grants full admin.

Separately, **`allow_public_status: true`** exists if agents must poll status
before they hold a client certificate. It is listed apart from the two above
because it does not restore *authenticated* access: it makes the route fully
unauthenticated rather than relaxing it to any client. It is the bootstrapping
escape hatch, not the way to restore agent access.

### Renewal eligibility

`POST /certificate_renewal` additionally requires that the presented
certificate is signed by the CA certificate, has not been revoked, has not
already been superseded by an earlier renewal, and is for the subject being
renewed (see [renewal eligibility](api.md#renewal-eligibility)). The revocation requirement bites in ordinary
operation: renewal re-reads the CRL from storage rather than trusting the copy
the mTLS layer holds, so on a replica that has not yet synced a revoked
certificate gets past the middleware and is refused here instead —
`403 access denied` either way.
That is deliberate, and it is why revoking cannot be outrun by renewing.

With a `client_ca` entry the middleware trusts a second issuer for
authentication, but renewal stays scoped to the CA certificate's own namespace:
a foreign certificate authenticates, may be an administrator of its own domain,
and is refused renewal by the middleware with `403 access denied`, logged as
`Auth: rejecting a foreign client certificate for an own-domain operation` —
renewal reissues under the CA certificate's authority using the presented
certificate's subject, which is only safe for names assigned under the CA
certificate.

Renewal reissues under the CA certificate's authority using the presented
certificate's own subject, so it is only meaningful for names assigned under
the CA certificate. Both forms carry its extensions forward too,
authorisation-arc ones included, and the CSR form takes only the new public key
from its CSR; see [certificate renewal](api.md#certificate-renewal).

In the default topology every certificate an agent holds was signed by the CA
certificate, including those OpenVox Server issued before the migration, so
nothing changes. A certificate issued by a *previous* CA whose material was
replaced without re-issuing agent certificates cannot be renewed — but
such a certificate already fails the middleware's own chain check, so it
is locked out of every mTLS route anyway, not just renewal.
Those agents must re-enrol.

**There is no opt-out**, and none is planned: the gate is what stops vx-cadno
reissuing under the CA certificate's authority a name another issuer assigned,
so re-enrolment is the resolution. vx-cadno's own issuer refusal, which no
shipped configuration reaches (see [renewal
eligibility](api.md#renewal-eligibility)), would log
`Renewal rejected: certificate not eligible`, or
`Auto-renewal rejected: certificate not eligible` for the empty-body form, each
with the `subject` and the reason in `error`.

## CLI command mapping

`vx-cadno-ctl` is modelled on `puppetserver ca`, not a copy of it. The table
maps each `puppetserver ca` subcommand to its nearest equivalent, and says where
there is none.

| puppetserver ca | vx-cadno-ctl | Notes |
| --- | --- | --- |
| `puppetserver ca list` | `vx-cadno-ctl list` | Pending CSRs. Prints only each name and its state; see [the operator CLI reference](operator-cli.md#list-output) |
| `puppetserver ca list --all` | `vx-cadno-ctl list --all` | All certs |
| `puppetserver ca sign --certname <name>` | `vx-cadno-ctl sign --certname <name>` | |
| `puppetserver ca sign --all` | `vx-cadno-ctl sign --all` | Exits `24` when nothing is waiting, as `puppetserver ca` does |
| `puppetserver ca revoke --certname <name>` | `vx-cadno-ctl revoke --certname <name>` | Exits `24` for a subject holding only an unsigned request, as `puppetserver ca` does |
| `puppetserver ca clean --certname <name>` | `vx-cadno-ctl clean --certname <name>` | Revoke + delete. Exits `0` for a subject holding only a request, where `puppetserver ca` exits `24` |
| `puppetserver ca setup` | `vx-cadno-ctl setup --cadir <path>` | |
| `puppetserver ca import` | `vx-cadno-ctl import --cadir <path> ...` | |
| `puppetserver ca generate` | `vx-cadno-ctl generate --certname <name>` | Needs a running server. Use `vx-cadno generate --certname <name> --ttl <duration>` to mint offline, which is also the only way to mint a *new* `pp_cli_auth` certificate |
| `puppetserver ca migrate` | Not provided | Upstream moves the CA directory to Puppet Server's own location. vx-cadno starts on the directory where it is. `vx-cadno-ctl migrate` is a different command, which copies a store between [storage backends](storage-backends.md#migrating-between-backends) |
| `puppetserver ca prune` | Not provided | [#647](https://github.com/voxpupuli/vx-cadno/issues/647). The opt-in expired-certificate cleanup ([`enable_expired_cert_cleanup`](configuration.md#config-file)) removes expired certificates from the CRL on a timer |
| `puppetserver ca delete` | Not provided | [#649](https://github.com/voxpupuli/vx-cadno/issues/649). The same cleanup deletes expired certificates from storage. `clean` deletes one subject's certificate, but revokes it as well |
| `puppetserver ca enable --infracrl` | Not provided | vx-cadno has no infrastructure-only CRL |

`--certname` takes one name per run. A comma-separated list, as `puppetserver
ca` accepts, is refused as an invalid name, and `list` takes no `--certname`
([#646](https://github.com/voxpupuli/vx-cadno/issues/646)). The removed
`puppet cert list`, `sign`, `revoke` and `clean` commands map to the same
`vx-cadno-ctl` subcommands as their `puppetserver ca` counterparts.

The exit statuses are listed in [the operator CLI reference](operator-cli.md#exit-status).

## Differences to be aware of

### Serial numbers

vx-cadno uses cryptographically random 128-bit serial numbers instead of
sequential integers. This is a security improvement (CA/Browser Forum
guidance) but means serial numbers will look different from what you're
used to. The `serial` file from old Puppet CAs is ignored and left as it is, so
OpenVox Server carries on from its own counter if the directory is handed back.
`inventory.txt` then holds both kinds side by side, and OpenVox Server and
vx-cadno both read it.

The status endpoints still send `serial_number` as a JSON number, as OpenVox
Server does, but a 128-bit value is too large for a parser that reads JSON
numbers as doubles: JavaScript's `JSON.parse`, or `jq` before 1.7, rounds it
without complaint. Tooling that read sequential serials exactly will need a
parser that keeps the digits. See [the status response](api.md#certificate-status),
and [`serial_number_format`](configuration.md#serial-number-format) if all the
clients are yours and a hex string would serve them better.

### Subject alternative names requested by a CSR

Parity, and worth checking before you cut over: `allow_subject_alt_names`
defaults to `false`, as OpenVox Server's `allow-subject-alt-names` does. A CSR
asking for any SAN beyond a DNS entry equal to its own certname is refused at
signing time rather than trimmed or honoured.

If your agents request alt names — a `dns_alt_names` setting in their
`puppet.conf`, or a load-balanced service answering to several hostnames — those
nodes will fail to sign until you set:

```yaml
allow_subject_alt_names: true
```

With it on, every SAN a CSR requests — DNS, IP, email or URI — is issued, as
OpenVox Server issues them. An agent's `dns_alt_names = IP:10.0.0.1` reaches the
certificate as an IP SAN.

A request refused for its alt names stays queued and, as upstream, refuses the
node's resubmissions, so once the setting is changed, sign it
(`vx-cadno-ctl sign --certname <name>`) or reject it
(`vx-cadno-ctl clean --certname <name>`) so the node can submit afresh.

Certificates you have already imported keep renewing whatever the setting says.
As in OpenVox Server, a renewal recreates the certificate being renewed: its
subject, all four SAN types and every other extension are carried forward,
except the authority and subject key identifiers, CRL distribution points,
authority information access and basic constraints, which vx-cadno sets afresh;
a CSR-body renewal (re-key) takes only the new public key from its CSR. So an
imported certificate holding IP, email or URI SANs keeps them through
auto-renewal and re-key alike, and the setting is never consulted on renewal.
See [certificate renewal](api.md#certificate-renewal). The generate paths are not filtered either
— `vx-cadno generate --dns` on the vx-cadno host and the admin-only
`POST /generate/{subject}?dns=` — because their names come from an administrator
rather than from an agent's CSR.

The refusal names no entries back to the requester; look in vx-cadno's log at
`WARN` for which ones were refused.

### Duplicate certificate requests

Parity: `allow_duplicate_certs` defaults to `false`, as OpenVox Server's
`allow-duplicate-certs` does. A CSR for a subject that already has a pending
CSR, a signed certificate or a revoked one is refused with `400` and the same
message. Re-enrolling a node — after its certificate was revoked or expired, or
after it lost its private key — therefore needs
`vx-cadno-ctl clean --certname <name>` first, where you would have run
`puppetserver ca clean`.

If your Puppet Server had `allow-duplicate-certs` set to `true`, set the same
here; see [duplicate certificate
requests](configuration.md#duplicate-certificate-requests) for what it does.

### Auth-arc OID stripping

vx-cadno strips Puppet authorization-arc OIDs (`1.3.6.1.4.1.34380.1.3.*`)
from CSRs during signing as a security measure to prevent privilege
escalation. This means you cannot create admin certificates (with
`pp_cli_auth`) by submitting a CSR through the API. That is deliberate and
unchanged: a request that could ask for `pp_cli_auth` would let any agent ask
for admin access.

Mint one offline instead:

```bash
sudo -u puppet vx-cadno generate --cadir "$NEW_CADIR" --certname admin-cli \
  --ttl 8760h --pp-cli-auth \
  --key-out "$NEW_CADIR/private/admin-cli_key.pem" > admin-cli.crt
```

Run it on the vx-cadno host, against vx-cadno's own configuration. No
running server, no admin certificate, and no API — and on the filesystem backend
this guide configures, **stop vx-cadno first if it is already running**:
`generate` is refused while a server holds the store, and names the process
holding it (see [running alongside a live
server](operator-cli.md#running-alongside-a-live-server)). During the migration
itself this costs nothing, because vx-cadno has not been started yet.
`--cadir` is spelled out because this guide sets the cadir by flag; where
`/etc/vx-cadno/config.yaml` sets it, as the packages' does, the command reads it
from there and the flag can be dropped.

This is not merely a shorter recipe than signing with `openssl` by hand. It
needs no access to the raw CA key, so it works under `ca_key_provider: openbao`
— where the key never leaves the vault — and under `encrypt_ca_key`, neither of
which can be fed to `openssl x509 -req` at all. And the certificate it produces
is one vx-cadno can see: it takes a serial from vx-cadno's own generator, is
written to the inventory, appears in `vx-cadno-ctl list --all`, is swept by
the expiry job, and can be revoked by name.

`pp_cli_auth` grants the entire admin tier — signing, renewing, revoking,
cleaning, importing and re-signing the CRL among it (see [authorization
tiers](api.md#authorization-tiers)). Withdrawing it takes three steps rather than one,
and `--pp-cli-auth` has other requirements and caveats worth reading before you
use it: see [`generate`](operator-cli.md#administrator-credentials).

It has no effect where `no_pp_cli_auth: true` is set; the command refuses rather
than issuing a certificate that would grant nothing.

Alternatively, use the `--puppet-server` flag to grant admin access by CN
without needing the `pp_cli_auth` extension at all. Prefer it where the caller
has a stable CN: an allow-list entry is withdrawn by editing
`--puppet-server-file` and reloading, or by a restart for a CN given with
`--puppet-server`, whereas this grant is withdrawn only by revoking the
certificate.

#### Certificates you already minted with openssl

Admin certificates signed directly with the CA key, with `openssl` or anything
else outside vx-cadno, have no inventory row, which means
`vx-cadno-ctl revoke --certname` cannot find them and `--force` cannot replace
them: they were never in vx-cadno's storage. They are nonetheless valid,
CA-signed, admin-granting credentials until they expire.

To retire one, register it first so vx-cadno can see it, then revoke it:

```bash
# 1. With the server running, authenticated by the very certificate you are
#    retiring (it is still an admin credential until you revoke it).
#    admin.key is its private key; use port 8141 on a packaged install.
vx-cadno-ctl import-cert --certname admin-tool --cert-file admin.crt \
  --server-url https://vx-cadno.example.com:8140 \
  --ca-cert "$NEW_CADIR/ca_crt.pem" \
  --client-cert admin.crt --client-key admin.key

# 2. It is now in the inventory and revocable by name.
vx-cadno-ctl revoke --certname admin-tool \
  --server-url https://vx-cadno.example.com:8140 \
  --ca-cert "$NEW_CADIR/ca_crt.pem" \
  --client-cert admin.crt --client-key admin.key

# 3. Allow one crl_sync_interval_sec (60s by default) for every replica to
#    reload the CRL; no restart is needed.
#
# 4. Stop vx-cadno before re-minting. On the filesystem backend this guide
#    configures, generate is refused while a server holds the store.
#    See docs/operator-cli.md#running-alongside-a-live-server.
systemctl stop vx-cadno

sudo -u puppet vx-cadno generate --cadir "$NEW_CADIR" --certname admin-tool \
  --ttl 8760h --pp-cli-auth \
  --key-out "$NEW_CADIR/private/admin-tool_key.pem" > admin-tool.crt

systemctl start vx-cadno
```

Step 1 is an admin-authenticated API call and needs a running server —
importing is a prerequisite for revoking here, not an alternative to it.

### Autosign plugin permissions

vx-cadno refuses to run an autosign plugin that anyone but root or its own
user could replace. The plugin, every symlink leading to it and every directory
above it must be owned by root or vx-cadno's user, and the plugin and those
directories must not be group- or world-writable. The check runs at startup,
where a failure stops vx-cadno, and again before every run. A plugin carried
over from an existing deployment, such as one in a group-writable code tree, may
need tightening before cutover. The rules, their two exemptions and the opt-out
are in [the autosign executable's path](configuration.md#the-autosign-executables-path).

A plugin also runs with a fixed `PATH`, vx-cadno's `HOME` and `LANG`, and none
of vx-cadno's other environment variables, so one that reads its settings from
the environment, or calls a tool outside that `PATH` by its bare name, needs
changing too; see [autosigning](configuration.md#autosigning).

### No `puppet cert` compatibility shim

vx-cadno does not accept `puppet cert` command syntax directly. Use
`vx-cadno-ctl` instead (see the CLI command mapping table above). The HTTP
API is the one agents already use, with the differences listed in
[Differences from OpenVox Server](api.md#differences-from-openvox-server); what
changes is the CLI tool name and its flag syntax.

### Agent configuration

Agents need no configuration changes only where they already use a separate CA
server, and vx-cadno takes over its hostname and port. OpenVox Server and
vx-cadno cannot share a hostname and port, so moving the CA off a single
OpenVox Server always means pointing agents at vx-cadno with `ca_server` in
each agent's `puppet.conf`:

```ini
[main]
ca_server = new-ca-hostname.example.com
ca_port   = 8140
```

Use 8141 for `ca_port` with a packaged install (see [step
6](#step-6-disable-the-built-in-ca)).

## Rollback

If vx-cadno is using OpenVox Server's directory in place (step 4), rolling
back changes nothing in it.

**Before you stop vx-cadno:** a [delayed
revocation](configuration.md#delayed-supersession) still pending in
`superseded.json` does not carry over: OpenVox Server ignores that file. Retire
pending ones with `vx-cadno-ctl revoke --serial <hex>` now if they must be in
force under OpenVox Server.

**Hand the directory back:**

```bash
# Keep a copy of the inventory as vx-cadno leaves it, outside the cadir, for
# the check before any return to vx-cadno (see below)
cp "$NEW_CADIR/inventory.txt" /root/inventory-at-handback.txt

# Stop vx-cadno, and keep it stopped: the unit is enabled, and would start
# again at the next boot on the directory OpenVox Server now holds
systemctl disable --now vx-cadno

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
you pointed at vx-cadno (see [Agent configuration](#agent-configuration)), so
they use OpenVox Server's CA again. Until you do, certificate requests, renewals
and CRL refreshes go to vx-cadno, which is no longer running.

**What OpenVox Server picks up:**

OpenVox Server finds the certificates vx-cadno issued and revoked, and can
list, revoke and clean them. That holds while vx-cadno has run as OpenVox
Server's user and kept the CA key as a plain file in the directory; see
[Sharing the cadir with OpenVox Server](storage-backends.md#sharing-the-cadir-with-openvox-server).

After an import into a separate directory (step 5), point OpenVox Server's
`cadir` at it or copy it back over the original.

If the import used `--encrypt-ca-key`, the directory's key is encrypted and
OpenVox Server cannot sign with it. Before pointing OpenVox Server at the
directory, replace its `ca_key.pem` with the original plaintext key (from
`$CA_DIR`, or the backup from step 1); when copying back, copy everything but
the key, so the original's stays in place.

**Going back to vx-cadno.** To return afterwards, stop OpenVox Server's CA and,
if it signed anything in the meantime, run [`vx-cadno
rebuild-inventory-hmac`](operator-cli.md#rebuild-inventory-hmac-re-asserting-inventory-integrity),
checking the inventory against the copy kept above, before
`systemctl enable --now vx-cadno`. That is the only preparation.

The backup from step 1 remains the way back from anything else. Its `ca/` holds
the CA directory and its `ssl/` the rest of the tree.
