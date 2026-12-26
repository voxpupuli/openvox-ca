# Mappings and differences from OpenVox Server

For operators migrating from OpenVox Server or Puppet Server. Back to [Migrating from OpenVox Server (or Puppet Server) to vx-cadno](../migrating-from-puppet-server.md).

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
| `ssl/crl.pem` | (left as it is) | A separate copy of the CRL, and the one OpenVox Server checks agents against. After step 6 only this host's agent updates it, about once a day, unless you [set something up](../migrating-from-puppet-server.md#step-8-keep-openvox-servers-crl-current) |

`ssl/ca` in this table is usually a link to `/etc/puppetlabs/puppetserver/ca`;
see [step 2](../migrating-from-puppet-server.md#step-2-identify-your-ca-files).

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
[Authorization tiers](../api.md#authorization-tiers).
There is no read-only status grant today. A monitoring host given option 1 or 2
to fix a status poll can also sign and revoke certificates.

If the caller only needs to observe state, `GET /certificate/{subject}` and the
CRL are both public and need no grant at all.

**First check which trust domain the caller was attributed to**, because it
decides whether either remedy below can work at all. Both are scoped to
certificates **signed by the CA certificate**. If the caller holds a certificate
from a [`client_ca`](../configuration.md#trusting-client-certificates-from-another-ca)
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
   [reloading configuration](../configuration.md#reloading-configuration) — which
   is the reason to prefer the file where the set will change. Grants full
   admin, as above.
2. **Give the caller a certificate carrying `pp_cli_auth`**, which is how
   OpenVox Server's own CLI authenticates. It is the *more* invasive of the
   two, not the less:
   - Authorisation-arc OIDs are stripped from submitted CSRs (see
     [Auth-arc OID stripping](#auth-arc-oid-stripping)), so such a certificate
     cannot be obtained through the API at all. Mint it offline with
     [`vx-cadno generate --pp-cli-auth`](../operator-cli.md#administrator-credentials),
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
renewed (see [renewal eligibility](../api.md#renewal-eligibility)). The revocation requirement bites in ordinary
operation: renewal re-reads the CRL from storage rather than trusting the copy
the mTLS layer holds, so on a replica that has not yet synced a revoked
certificate gets past the middleware and is refused here instead —
`403 access denied` either way.
That is deliberate: it stops a certificate renewing its way out of a revocation
its replica has not synced yet. If the CRL cannot be read from storage, renewal
falls back to the replica's own copy, so there it can still get through (see
[renewal eligibility](../api.md#renewal-eligibility)).

With a `client_ca` entry the middleware trusts a second issuer for
authentication, but renewal stays scoped to the CA certificate's own namespace:
a foreign certificate authenticates, may be an administrator of its own domain,
and is refused renewal by the middleware with `403 access denied`, logged as
`Auth: rejecting a foreign client certificate for an own-domain operation`.

Renewal reissues under the CA certificate's authority using the presented
certificate's own subject, so it is only safe for names assigned under the CA
certificate. Both forms carry its extensions forward too,
authorisation-arc ones included, and the CSR form takes only the new public key
from its CSR; see [certificate renewal](../api.md#certificate-renewal).

In the default topology every certificate an agent holds was signed by the CA
certificate, including those OpenVox Server issued before the migration, so
nothing changes. A certificate issued by a *previous* CA whose material was
replaced without re-issuing agent certificates cannot be renewed — but
such a certificate already fails the middleware's own chain check, so it
is locked out of every mTLS route anyway, not just renewal.
Those agents must re-enrol.

**There is no opt-out**, and none is planned: re-enrolment is the resolution
([why](../development/design-notes.md#no-opt-out-from-renewal-eligibility)).

## CLI command mapping

`vx-cadno-ctl` is modelled on `puppetserver ca`, not a copy of it. The table
maps each `puppetserver ca` subcommand to its nearest equivalent, and says where
there is none.

| puppetserver ca | vx-cadno-ctl | Notes |
| --- | --- | --- |
| `puppetserver ca list` | `vx-cadno-ctl list` | Pending CSRs. Prints only each name and its state; see [the operator CLI reference](../operator-cli.md#list-output) |
| `puppetserver ca list --all` | `vx-cadno-ctl list --all` | All certs |
| `puppetserver ca sign --certname <name>` | `vx-cadno-ctl sign --certname <name>` | |
| `puppetserver ca sign --all` | `vx-cadno-ctl sign --all` | Exits `24` when nothing is waiting, as `puppetserver ca` does |
| `puppetserver ca revoke --certname <name>` | `vx-cadno-ctl revoke --certname <name>` | Exits `24` for a subject holding only an unsigned request, as `puppetserver ca` does |
| `puppetserver ca clean --certname <name>` | `vx-cadno-ctl clean --certname <name>` | Revoke + delete. Exits `0` for a subject holding only a request, where `puppetserver ca` exits `24` |
| `puppetserver ca setup` | `vx-cadno-ctl setup --cadir <path>` | |
| `puppetserver ca import` | `vx-cadno-ctl import --cadir <path> ...` | |
| `puppetserver ca generate` | `vx-cadno-ctl generate --certname <name>` | Needs a running server. Use `vx-cadno generate --certname <name> --ttl <duration>` to mint offline, which is also the only way to mint a *new* `pp_cli_auth` certificate |
| `puppetserver ca migrate` | Not provided | Upstream moves the CA directory to Puppet Server's own location. vx-cadno starts on the directory where it is. `vx-cadno-ctl migrate` is a different command, which copies a store between [storage backends](../storage-backends/migrating.md#migrating-between-backends) |
| `puppetserver ca prune` | Not provided | [#647](https://github.com/voxpupuli/vx-cadno/issues/647). The opt-in expired-certificate cleanup ([`enable_expired_cert_cleanup`](../configuration.md#config-file)) removes expired certificates from the CRL on a timer |
| `puppetserver ca delete` | Not provided | [#649](https://github.com/voxpupuli/vx-cadno/issues/649). The same cleanup deletes expired certificates from storage. `clean` deletes one subject's certificate, but revokes it as well |
| `puppetserver ca enable --infracrl` | Not provided | vx-cadno has no infrastructure-only CRL |

`--certname` takes one name per run. A comma-separated list, as `puppetserver
ca` accepts, is refused as an invalid name, and `list` takes no `--certname`
([#646](https://github.com/voxpupuli/vx-cadno/issues/646)). The removed
`puppet cert list`, `sign`, `revoke` and `clean` commands map to the same
`vx-cadno-ctl` subcommands as their `puppetserver ca` counterparts.

The exit statuses are listed in [the operator CLI reference](../operator-cli.md#exit-status).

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
parser that keeps the digits. See [the status response](../api.md#certificate-status),
and [`serial_number_format`](../configuration.md#serial-number-format) if all the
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
See [certificate renewal](../api.md#certificate-renewal). The generate paths are not filtered either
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
requests](../configuration.md#duplicate-certificate-requests) for what it does.

### Auth-arc OID stripping

vx-cadno strips Puppet authorization-arc OIDs (`1.3.6.1.4.1.34380.1.3.*`)
from CSRs during signing as a security measure to prevent privilege
escalation. This means you cannot create admin certificates (with
`pp_cli_auth`) by submitting a CSR through the API. That is deliberate and
unchanged: a request that could ask for `pp_cli_auth` would let any agent ask
for admin access.

Mint one offline instead. `$NEW_CADIR` is the directory chosen in
[step 4](../migrating-from-puppet-server.md#step-4-point-vx-cadno-at-the-ca-directory)
or [step 5](../migrating-from-puppet-server.md#step-5-importing-into-a-separate-directory-instead)
of the migration.

Do not leave the key where `puppet` can read it. OpenVox Server runs as that
user, so anyone who can run code in OpenVox Server would get full admin access.
`generate` still has to run as `puppet`: run as root, it leaves files in the
cadir that vx-cadno cannot read. These commands therefore write the key to a
temporary directory, then copy it to your current directory, readable only by
you. The temporary directory is removed even if a command fails. If one fails
after `generate` prints `Issued`, the certificate exists but its key is gone. Fix
the cause, then run the commands again with `--force` added to `generate`, which
revokes that certificate and issues another:

```bash
(
  set -e
  keydir=$(sudo -u puppet mktemp -d)
  trap 'sudo rm -rf "$keydir"' EXIT
  sudo -u puppet vx-cadno generate --cadir "$NEW_CADIR" --certname admin-cli \
    --ttl 8760h --pp-cli-auth \
    --key-out "$keydir/admin-cli_key.pem" > admin-cli.crt
  sudo install -m 0600 -o "$(id -u)" -g "$(id -g)" \
    "$keydir/admin-cli_key.pem" admin-cli_key.pem
)
```

Run it on the vx-cadno host, against vx-cadno's own configuration. No
running server, no admin certificate, and no API — and on the filesystem backend
this guide configures, **stop vx-cadno first if it is already running**:
`generate` is refused while a server holds the store, and names the process
holding it (see [running alongside a live
server](../operator-cli.md#running-alongside-a-live-server)). During the migration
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
tiers](../api.md#authorization-tiers)). Withdrawing it takes three steps rather than one,
and `--pp-cli-auth` has other requirements and caveats worth reading before you
use it: see [`generate`](../operator-cli.md#administrator-credentials).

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

# As above, the key does not stay where puppet can read it.
(
  set -e
  keydir=$(sudo -u puppet mktemp -d)
  trap 'sudo rm -rf "$keydir"' EXIT
  sudo -u puppet vx-cadno generate --cadir "$NEW_CADIR" --certname admin-tool \
    --ttl 8760h --pp-cli-auth \
    --key-out "$keydir/admin-tool_key.pem" > admin-tool.crt
  sudo install -m 0600 -o "$(id -u)" -g "$(id -g)" \
    "$keydir/admin-tool_key.pem" admin-tool_key.pem
)

# Outside the parentheses, so that vx-cadno starts again even if that failed.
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
are in [the autosign executable's path](../configuration.md#the-autosign-executables-path).

A plugin also runs with a fixed `PATH`, vx-cadno's `HOME` and `LANG`, and none
of vx-cadno's other environment variables, so one that reads its settings from
the environment, or calls a tool outside that `PATH` by its bare name, needs
changing too; see [autosigning](../configuration.md#autosigning).

### No `puppet cert` compatibility shim

vx-cadno does not accept `puppet cert` command syntax directly. Use
`vx-cadno-ctl` instead (see the CLI command mapping table above). The HTTP
API is the one agents already use, with the differences listed in
[Differences from OpenVox Server](../api.md#differences-from-openvox-server); what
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
6](../migrating-from-puppet-server.md#step-6-disable-the-built-in-ca)).
