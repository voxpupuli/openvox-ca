# Operator CLI (`vx-cadno-ctl`)

For operators running `vx-cadno-ctl`, and the offline subcommands of `vx-cadno`. Back to the [README](../README.md).

`vx-cadno-ctl` is modelled on `puppetserver ca`, with the differences listed in [the CLI command mapping](migrating-from-puppet-server/differences.md#cli-command-mapping), and communicates with a running `vx-cadno` server over HTTP(S). The `setup`, `import` and `migrate` subcommands operate directly on storage and need no running server.

## Global flags

```text
--config       ""                       Path to YAML config file (auto-detected at /etc/vx-cadno/ctl.yaml)
--server-url   https://localhost:8140   vx-cadno server URL
--ca-cert      ""                       CA cert PEM for TLS verification (omit to use system trust store)
--client-cert  ""                       Client certificate PEM for mTLS
--client-key   ""                       Client private key PEM for mTLS
--insecure                              Skip TLS server certificate verification (vulnerable to MITM; use only for testing)
--verbose, -v                           Enable debug logging
```

Global flags may be placed before or after the subcommand name.

`--ca-cert` takes precedence over `--insecure`: if both are given, the server
certificate is still verified, against the supplied CA certificate, and a `NOTE:`
on stderr says `--insecure` was ignored. To override a `ca_cert` set in the config
file or environment and reach `--insecure`, pass an empty `--ca-cert=""`
alongside it.

The file *replaces* the system trust store rather than adding to it, so a server
whose certificate chains to a public CA stops verifying once `--ca-cert` is
given. It may hold a bundle: every certificate in it that parses is loaded, so a
root plus its intermediates can be passed as one file. A file holding no usable
certificate (a DER export, a truncated download, the wrong file) is rejected
before the connection is attempted rather than failing later in the handshake.

`--insecure` disables verification of the **server** and nothing else. The
client certificate is still sent, and the server still verifies it in full:
chain back to the CA certificate, the client-authentication extended key usage,
and the serial against the CRL. None of that is influenced by a flag on the
client. So `--insecure` widens what *you* will talk to; it does not widen what
the server will accept from you.

It does give up something: any listener that answers on that address is taken for
vx-cadno, and what it reports, such as a request being signed, may be false.
Prefer `--ca-cert` with a `--server-url` that names the server as its certificate
does, as [the first credential on a new CA](#the-first-credential-on-a-new-ca)
shows.

`--client-cert` and `--client-key` must be supplied together; giving only one is
an error.

Subcommands that contact the server write their advisory output to stderr,
not stdout:

- with `--insecure` and no `--ca-cert`, two lines: a `WARNING:` about MITM
  exposure, and a `WARN` log record, `TLS server verification disabled`;
- with neither, a `NOTE:` that the system trust store is used;
- with both, the override `NOTE:` above;
- with only `--ca-cert`, nothing.

These are expected output, not failures. `setup`, `import` and `migrate` build no client, so they write no
advisory line and never check `--ca-cert`.

With a plain `http://` `--server-url` none of these lines is written. There is
no TLS on that connection, so `--ca-cert`, `--insecure` and the client
certificate change nothing about it, and nothing in it is encrypted or
authenticated. The files they name are still checked, though: an unreadable
`--ca-cert`, or a client pair that does not load or is half-supplied, is still
refused.

`vx-cadno-ctl` follows no redirects. A server that answers with one is
reported as an error naming where it pointed, so `--server-url` has to name the
server itself rather than a proxy that redirects to it. Following a redirect
would carry the request, the TLS settings and the client certificate to
whatever host it named, and would put a plain-HTTP URL onto TLS without any of
the lines above.

`vx-cadno-ctl --version` prints the version (including commit metadata when
built from a git checkout) and exits. Unlike the global flags above,
`--version` is accepted only on the root command, not after a subcommand.

## Exit status

| Status | Meaning |
| --- | --- |
| `0` | The command did what it was asked. |
| `1` | It failed, or the command line was wrong (see [Subcommands](#subcommands)). |
| `24` | There was nothing for it to act on: `sign --all` found no request waiting, or `revoke --certname` named a subject that holds only an unsigned request. |

These follow `puppetserver ca`, so a script ported from it keeps telling "did
nothing" apart from both "did it" and "failed". The one exception: `clean` of a
subject that holds only a request exits `0`, because the request is deleted.
`puppetserver ca clean` exits `24` for it.

Two cases that might look like `24` are `1`. `sign --all` exits `1` whenever
the server left a request it found waiting unsigned (refused by policy, or gone
by the time it was signed), even if it signed none at all. It still lists on
stdout any it did sign. `revoke` refused for any other reason exits `1`,
including the `409 Conflict` the server returns when its stored CRL was not signed by its CA
certificate (see [docs/api.md](api.md#certificate-status)), because then nothing
can be revoked at all. A `409` from `revoke --certname` is `24` only when the
subject's status, read back from the server, is `requested`.

## Configuration

All global flags can be set via a YAML config file or environment variables. Precedence
(highest → lowest): **CLI flag** → **environment variable** → **config file** → **built-in default**.

The config file is located by checking, in order:

1. `--config /path/to/ctl.yaml` (explicit flag)
2. `VX_CADNO_CTL_CONFIG` environment variable
3. `/etc/vx-cadno/ctl.yaml` (auto-detected if the file exists)

As for the server, only a default path that does not exist means "no config
file". One the CLI cannot reach, such as a `ctl.yaml` in a directory your user
cannot enter, is refused with `reading config file /etc/vx-cadno/ctl.yaml`
and the reason, rather than ignored. Pass `--config` or set
`VX_CADNO_CTL_CONFIG` to use another file.

Before v1.0.0-beta2 the default was `/etc/openvox-ca/ctl.yaml`. When neither
`--config` nor `VX_CADNO_CTL_CONFIG` names a file, the CLI refuses to run
while a file is left there, as the server does with [its own
file](configuration.md#a-file-at-the-old-path). Move it to `/etc/vx-cadno`.

The `.deb` and `.rpm` write `/etc/vx-cadno/ctl.yaml` when they provision
vx-cadno, so on a packaged host `vx-cadno-ctl` reaches the local vx-cadno
with no flags. See [the CLI's
configuration](systemd.md#the-clis-configuration-ctlyaml) for what goes in it
and when it is written.

**Example `/etc/vx-cadno/ctl.yaml`**, for vx-cadno installed by hand or from
a tarball, listening on 8140 with its CA directory at
`/etc/puppetlabs/puppet/ssl/ca`. A packaged host listens on 8141 instead and
keeps the CA certificate at `/etc/puppetlabs/puppet/ssl/certs/ca.pem`; the file
its provisioning writes already has the right values.

```yaml
server_url:  https://vx-cadno.example.com:8140
ca_cert:     /etc/puppetlabs/puppet/ssl/ca/ca_crt.pem
client_cert: /etc/puppetlabs/puppet/ssl/certs/puppet-master.pem
client_key:  /etc/puppetlabs/puppet/ssl/private_keys/puppet-master.pem
insecure:    false
verbose:     false
```

**Environment variables:**

| Flag | Environment variable |
| --- | --- |
| `--server-url` | `VX_CADNO_CTL_SERVER_URL` |
| `--ca-cert` | `VX_CADNO_CTL_CA_CERT` |
| `--client-cert` | `VX_CADNO_CTL_CLIENT_CERT` |
| `--client-key` | `VX_CADNO_CTL_CLIENT_KEY` |
| `--insecure` | `VX_CADNO_CTL_INSECURE` |
| `--verbose` | `VX_CADNO_CTL_VERBOSE` |

As with the server, a key `ctl.yaml` does not recognise is refused, naming the
key and its line. So is a boolean variable set to anything other than `1`,
`t`, `T`, `true`, `TRUE`, `True` or their `0`/`f`/`false` counterparts.

## Subcommands

No subcommand takes positional arguments: every value goes in a flag, and a
stray word is refused rather than ignored. `sign node1.example.com` is refused
with a pointer to `--certname node1.example.com`. A mistake on the command line
(a stray argument, an unknown flag, a required flag left out) prints the
subcommand's usage on stderr after the error, as `puppetserver ca` does. The
exception is a missing `import --private-key`, which is checked once the command
runs so that it can point at `vx-cadno import-ca-cert`. A
failure once the subcommand is running prints the error alone.

In `--help`, on
this binary and on `vx-cadno`, the flags a subcommand requires are
marked `(required)`, or `(required unless --other is given)` when either of two
will do.

### Listing and signing

```bash
# List pending CSRs
vx-cadno-ctl list

# List all certificates (signed, revoked, requested)
vx-cadno-ctl list --all

# Sign a pending CSR. Every --certname is checked against the server's own
# subject rules before anything is sent (lower-case letters, digits, ".", "_"
# and "-", no "/" and no ".."), so an invalid name is refused locally with the
# reason, rather than reaching the server as a different request.
vx-cadno-ctl sign --certname agent.example.com

# Sign all pending CSRs. Exits 24 when none is waiting, and 1 when the server
# could not sign one of them (see "Exit status" above). --all and --certname
# cannot be combined.
vx-cadno-ctl sign --all
```

### Revoking and cleaning

```bash
# Revoke a certificate (the most recent one issued for that name). The revoked
# certificate stays in storage, and the node cannot enrol again until it is
# cleaned (below), as with `puppetserver ca clean` -- unless allow_duplicate_certs
# is set, which lets the next CSR through regardless.
vx-cadno-ctl revoke --certname agent.example.com

# Revoke one exact certificate by serial. Use this when a replacement has
# already been issued for the same name and the one it displaced was never
# retired: --certname would now revoke the live replacement and leave the
# superseded certificate valid. Serials are hexadecimal, in any case, and are
# what `openssl x509 -noout -serial` prints.
#
# With superseded_cert_revoke_after_sec set, --certname does reach a predecessor
# still inside its overlap window, so this is for the cases it cannot: a
# supersession that was never recorded, or an immediate revocation that failed
# (vx_cadno_supersede_failures_total is what tells you either exists), a
# certificate replaced by signing a request queued under allow_duplicate_certs
# (nothing counts it; the INFO line "Accepting a duplicate certificate request"
# names the serial), and cutting an active window short for a certificate you
# now believe is compromised.
# Revoking a serial the sweep still has queued is safe -- re-revoking a listed
# serial is a no-op.
vx-cadno-ctl revoke --serial 472C95FAA0DAE424BD7E911E26066010

# A serial that is still the certificate stored for its subject is refused,
# because --certname already covers that and a mistyped digit would otherwise
# take a working node offline. --force revokes it anyway.
vx-cadno-ctl revoke --serial 472C95FAA0DAE424BD7E911E26066010 --force

# Revoke + delete cert and CSR, which is what lets the node submit a new CSR:
# while a subject holds either, PUT /certificate_request refuses it with a 400
# (unless allow_duplicate_certs is set). Nothing is deleted unless the
# certificate was revoked. If any step fails, the command fails with a 503; fix
# the cause, which is in the vx-cadno log, and run it again to finish the job.
vx-cadno-ctl clean --certname agent.example.com
```

### Re-signing the CRL

```bash
# Re-sign the CRL with a fresh validity window (preserves all revocations)
vx-cadno-ctl reissue-crl
```

### Generating and renewing

```bash
# Generate a server-side key+cert pair (key saved to ./agent.example.com_key.pem)
#
# The key file is written at mode 0600, and an existing <certname>_key.pem in
# --out-dir is overwritten in place and narrowed to 0600. Anything else at that
# path, a symbolic link included, is refused rather than written through, and so
# is a --out-dir that is not an existing directory; both are checked before the
# server is asked for a key. The server refuses the certname "ca" with a 400,
# and no key file is written (see docs/api.md, "Server-side key generation").
# A server with no TLS of its own refuses with a 403 unless it sets
# insecure_allow_plain_http_generate (see docs/configuration.md, "Server-side
# key generation without TLS").
vx-cadno-ctl generate --certname agent.example.com
vx-cadno-ctl generate --certname agent.example.com --dns alt.example.com --out-dir /etc/ssl

# --dns is repeatable as well as comma-separated, and the two forms may be
# mixed. These two are the same request, and take the same arity as `vx-cadno
# generate --dns` (below) -- the same flag on the same subcommand name in the
# other binary.
vx-cadno-ctl generate --certname agent.example.com --dns a.example.com,b.example.com
vx-cadno-ctl generate --certname agent.example.com --dns a.example.com --dns b.example.com

# Renew a certificate whose holder runs no agent to renew it -- a host that runs
# only vx-cadno, or a component certificate made with generate. It goes
# through the running vx-cadno (POST /renew/{subject}, admin only), and the
# new certificate carries the same subject and extensions as the one it
# replaces. That one stays valid for vx-cadno's
# superseded_cert_revoke_after_sec (24 hours by default), so whatever holds it
# can pick up the replacement first.
#
# By default a new key of the same algorithm as the current one is generated
# here (an RSA key below 2048 bits comes back at 2048), written to
# --out-dir/<certname>_key.pem exactly as generate writes its key, and never
# sent anywhere. The certificate goes to stdout and everything else to stderr.
# Nothing is written if the server refuses; if the key cannot be written after
# the server has renewed, run renew again.
#
# A key already at that path is overwritten in place once the server has
# renewed, and renew says so. If it is the key a service is still using with
# the old certificate, install the new certificate beside it straight away:
# the overlap window keeps the old certificate valid for whoever verifies it,
# but the old key is gone from the file. Point --out-dir elsewhere to keep both.
vx-cadno-ctl renew --certname component.example.com --out-dir /etc/ssl > component.pem

# Renew onto a key the holder generated itself, from its CSR
vx-cadno-ctl renew --certname component.example.com --csr component.csr > component.pem

# Reissue over the current key. Needs no private key, so it works for a
# certificate whose key you do not hold, and it is the only way to renew a
# certificate carrying pp_cli_auth: the server refuses to re-key one, because
# that would hand an administrator credential to a new key.
vx-cadno-ctl renew --certname component.example.com --keep-key > component.pem

# The server refuses (409) a certificate that is revoked, already superseded,
# expired (clean it and generate a new one), not signed by the CA certificate,
# or one it manages itself (managed_certs, or its own serving certificate),
# and refuses a name it has no certificate for (404). See docs/api.md,
# "Renewal by an operator".
```

### Importing a certificate

```bash
# Import a certificate issued outside vx-cadno's normal flow (e.g. migrated
# from a legacy CA sharing the same CA key)
vx-cadno-ctl import-cert --certname legacy-node.example.com --cert-file legacy-node_cert.pem
```

### Creating or importing a CA offline

```bash
# Bootstrap a new CA offline (no server required)
vx-cadno-ctl setup --cadir /etc/puppetlabs/puppet/ssl/ca --hostname puppet.example.com

# --cadir is the CA directory itself, the one the server's `cadir` names.
# --hostname defaults to "puppet", and the CA's CN is built from it, so set it
# deliberately. --encrypt-ca-key encrypts the new CA key at rest; the
# passphrase then comes from --ca-key-passphrase-file or
# VX_CADNO_KEY_PASSPHRASE, and is required.

# A cadir that already holds a CA is loaded, not re-bootstrapped, and the run
# reports which happened:
#
#   CA certificate and key created in <cadir> (CN: "Puppet CA: puppet.example.com")
#   Existing CA certificate found in <cadir> (CN: "Puppet CA: whatever-it-was")
#
# On the second, --hostname has no effect: the CN is fixed when a CA is
# bootstrapped, once and permanently (see the `hostname` setting in
# configuration.md), so the CN reported is the one on the certificate found
# there and not the one asked for. Pointing setup at the wrong --cadir
# therefore names the CA that is really in it.

# Import an external CA cert/key offline
vx-cadno-ctl import \
  --cadir      /etc/puppetlabs/puppet/ssl/ca \
  --cert-bundle ca_cert.pem \
  --private-key ca_key.pem \
  --crl-chain   ca_crl.pem     # optional; omitting it leaves the stored CRL
                               # chain alone. One is generated if none is
                               # stored, and the import is refused if nothing
                               # stored was signed by the certificate being
                               # imported -- pass --crl-chain to replace it.
                               # --crl-chain may hold several concatenated
                               # CRLs in any order. The imported CA's own is
                               # identified by signature and moved to the front;
                               # the rest are kept and served so agents can do
                               # full-chain revocation checking. Every X509 CRL
                               # block must parse; other PEM block types are
                               # ignored and not stored.
                               #
                               # With crl_chain.file or crl_chain.urls
                               # configured on the server, that decides which
                               # ancestors are published instead: ancestors
                               # imported here but absent from the file are
                               # dropped on the next CRL amendment, and ones no
                               # URL serves on the next authoritative fetch
                               # round. See "Publishing an upstream CRL chain"
                               # in the configuration guide.
# The bundle must be a complete chain, nearest first, ending at a self-signed
# root, and every certificate in it must be within its validity window. If the
# CA key is held by a provider rather than a file, there is no --private-key
# to pass: use `vx-cadno import-ca-cert` instead (below).
#
# The CA key must be RSA or ECDSA, as it must for import-ca-cert (below). Any
# other type (Ed25519, say) is refused here and at startup, because the isolated
# signer will not make the signatures it needs; see ca-key-security.md.
#
# An ECDSA P-256 CA key is accepted with a warning on standard error, which
# vx-cadno repeats at every start: P-384 or P-521 is the stronger choice, and
# a CA key cannot be changed in place.
#
# --encrypt-ca-key writes the key encrypted at rest, exactly as bootstrapping
# with encrypt_ca_key would store it. The passphrase comes from
# --ca-key-passphrase-file or VX_CADNO_KEY_PASSPHRASE, the sources vx-cadno
# reads, and is required. --private-key may itself be encrypted in vx-cadno's
# own form (the form encrypt_ca_key stores, whether written by a bootstrap,
# import or migrate): import decrypts it with the same passphrase to check it
# against the certificate, and stores it encrypted whether or not
# --encrypt-ca-key is given. A key encrypted by OpenSSL is not in that form and
# is refused; decrypt it with `openssl pkey` and import the plaintext key with
# --encrypt-ca-key. A plaintext key is refused over an encrypted one already
# stored, unless --encrypt-ca-key encrypts it or --allow-plaintext-ca-key says
# the CA key is meant to stay in plaintext from now on. See "Encrypting a key
# that already exists" in ca-key-security.md for encrypting an existing key
# this way.
#
# Only X509 CRL blocks are read from --crl-chain, and only the parsed CRLs are
# stored -- so a certificate or a key concatenated into the file is dropped
# rather than published. That matters for the same reason the certificate
# bundle rejects keys: the result is world-readable and served to every agent.
#
# When neither --crl-chain nor the store holds the imported CA's own CRL,
# import signs an empty one, valid for --crl-validity-days (default 30). import
# cannot read vx-cadno's configuration, so pass its crl_validity_days if you
# set one; otherwise the CRL keeps the default until vx-cadno next re-signs
# it.
#
# import writes no inventory integrity value, so the server's next start logs
# "No inventory HMAC found on an established store" at WARN, once, as it
# establishes one. That is expected after an import.
```

### Migrating a store between backends

```bash
# Migrate an entire store between storage backends offline (any pair of
# backends: filesystem, sqlite, postgres, mysql, etcd, redis/valkey). Each
# backend is described by a normal vx-cadno config file. Refuses a destination
# that already holds a CA certificate unless --force; one holding anything else
# but no CA certificate is accepted, and matching entries are overwritten.
# Refuses a source whose inventory does not verify against its integrity value
# unless --allow-unverified-source; one that never recorded a value is migrated
# with a warning. The CA key is
# written as the destination's encrypt_ca_key and ca_key_passphrase_file say. An
# encrypted key is decrypted with the source's passphrase and re-encrypted under
# the destination's, never written decrypted, and migrate refuses without the
# passphrase each end needs.
vx-cadno-ctl migrate \
  --source-config /etc/vx-cadno/filesystem.yaml \
  --dest-config   /etc/vx-cadno/postgres.yaml
```

### Running `setup`, `import` and `migrate` safely

`setup`, `import` and `migrate` operate directly on storage, and each requires
the server to be **stopped**, on every backend. On a backend that supports one
running instance (`filesystem`, `sqlite`), a subcommand run beside a live server
is refused, naming the process holding the store. It is not left waiting for a lock
it was never going to get. `setup` and `import` take a filesystem cadir only.
`migrate` can also reach a backend with distributed locking, where nothing
detects a running server, so stopping every replica first is up to you.

All three reach storage directly and take the same locks a running server takes,
so run them as the user vx-cadno runs as rather than as root (see the
link below for why). See [running a second process against a
live store](storage-backends.md#running-a-second-process-against-a-live-store).
See [storage backends](storage-backends/migrating.md#migrating-between-backends) for migration details.

### `list` output

`list` writes one line per subject to stdout: its name, quoted, and its state
(`requested`, `signed` or `revoked`), in two aligned columns. From `list --all`:

```text
"agent.example.com"   requested
"puppet.example.com"  signed
```

With nothing to show it prints `(no certificates)`. It exits `0` either way.
The name is quoted because it is whatever the server returned, so a control
character in it cannot forge a line. Unlike `puppetserver ca list`, it prints
no fingerprints, subject alternative names or authorisation extensions, does
not group the lines under headings, and has no `--format json`
([#648](https://github.com/voxpupuli/vx-cadno/issues/648)).

A script that needs those reads them from
`GET /puppet-ca/v1/certificate_statuses/all` instead (see
[docs/api.md](api.md#certificate-statuses-list)). That lists a certificate's DNS
and IP SANs but not its email or URI ones. Those are only in the certificate or
request itself (see [subject alternative names requested by a
CSR](configuration.md#subject-alternative-names-requested-by-a-csr)).

## Offline subcommands on the server binary

Four subcommands live on `vx-cadno` rather than `vx-cadno-ctl`, because they
must reach the storage backend named in the *server's* configuration. `csr`,
`import-ca-cert` and `generate` must reach its CA key provider too.
`rebuild-inventory-hmac` is the exception: the inventory and its HMAC key both
live in storage, so it never opens a session to the key backend.

`vx-cadno-ctl`, by contrast, reads a different configuration file, and its
offline `setup` and `import` address only a local filesystem directory.
`migrate` can reach any backend but only copies a store. Nothing in
`vx-cadno-ctl` reaches a key provider, so it cannot use a key held in OpenBao
Transit.

None of them needs a running server, and on a backend that supports one running
instance none of them will *write* beside one: each is refused before it acts,
naming the process holding the store. Stop the server first.
`rebuild-inventory-hmac` is the one exception, and only in one
direction: it reports without taking the instance lock, so vx-cadno can be
inspected while it is running, and takes it only with `--yes-re-bless`.

Within an instance they take vx-cadno's locks while they work:

- `csr --create-key` and `import-ca-cert` take `bootstrap`, and `import-ca-cert`
  takes the CRL lock too.
- `generate` takes `subject:<name>` for the name it is minting, plus the CRL
  lock when `--force` revokes the certificate it replaces.
- `rebuild-inventory-hmac` takes none of these. It takes `hmac-key` only in the
  one case where it has to mint a key.

See [running a second process against a live
store](storage-backends.md#running-a-second-process-against-a-live-store).

All four read the **server's** configuration, not `vx-cadno-ctl`'s: `--config`, or
`VX_CADNO_CONFIG`, defaulting to `/etc/vx-cadno/config.yaml`. A working
`ctl.yaml` has no effect on them. `--cadir` overrides the configured storage
directory for a one-off run.

They refuse what the server refuses. A configuration that sets another
backend's settings, such as `sql_dsn`, while the backend resolves to filesystem
is refused before anything is opened. See the [filesystem
backend](storage-backends.md#filesystem-backend-default).

```bash
# Emit a certificate signing request for the CA key, for an external
# parent CA to sign. Works for every ca_key_provider.
vx-cadno csr --out ca-request.pem

# ... and create the key first, if it does not exist yet
vx-cadno csr --hostname puppet.example.com --create-key --out ca-request.pem

# Install the chain the parent signed, completing the round trip
vx-cadno import-ca-cert --cert-bundle signed-chain.pem

# Show why the inventory integrity check is failing, changing nothing
vx-cadno rebuild-inventory-hmac

# ... and re-assert integrity over the inventory as it stands
vx-cadno rebuild-inventory-hmac --yes-re-bless

# Mint a certificate with no running server and no API
vx-cadno generate --certname web01.example.com --ttl 8760h \
  --key-out web01_key.pem > web01.crt

# ... and make it an administrator credential
vx-cadno generate --certname admin-cli --ttl 8760h --pp-cli-auth \
  --key-out admin-cli_key.pem > admin-cli.crt
```

`csr` reuses an existing CA certificate's subject verbatim. The encoded DN is
carried across byte for byte, so re-issuance reproduces the established name
exactly, including attributes the `ca_subject_*` settings cannot express. When
no certificate exists yet it builds the name from `hostname` and those settings,
giving the same name a self-signed bootstrap would use. It refuses if `hostname`
is unset rather than guessing, because the request is about to be signed by a
third party.

`--create-key` creates the CA key when it does not exist, and never replaces one
that does. Between `csr --create-key` and `import-ca-cert` there is a CA key but
no CA certificate. **vx-cadno will refuse to start** in that window rather
than bootstrap over the key your parent CA is in the middle of signing. This
holds for every `ca_key_provider`, including the default. Run the two steps
together, or stop the service while you do.

> **These subcommands read the config file and `VX_CADNO_*` environment only.**
> The server's storage and key-provider flags (`--storage-backend`, `--sql-dsn`,
> `--ca-key-provider`, `--openbao-*`, `--encrypt-ca-key`, …) belong to the server
> command itself and are not available here. A server configured entirely by
> flags, including by the container image's own `CMD`, is therefore invisible to
> them.
>
> With no config file, `csr --create-key` would resolve
> `ca_key_provider: file`, mint a **local** CA key, and emit a request bound to a
> key a Transit-backed server will never use. The parent would then sign the
> wrong key. All four commands therefore print the config file, storage backend
> and key provider they resolved before doing anything. Check that those lines
> match the server. If your server is configured by flags, mirror the storage and
> key-provider settings into the config file or `VX_CADNO_*` environment for
> these commands.
>
> `generate` extends this to the settings that shape or record what it issues:
> `crl_url`, `ocsp_url` and `logfile`. A flag-configured server would otherwise
> leave it minting certificates with no CRL distribution point while the
> server's own issuance carries one, and with no durable record that an
> administrator credential was created. Mirror those too.
>
> `rebuild-inventory-hmac` needs `logfile` for the same reason and a sharper
> one. Its log record of the rebuild is the only lasting evidence that the
> inventory's integrity baseline was re-asserted. Without the setting mirrored,
> the command says "the log record of this rebuild is terminal-only" and that
> evidence dies with the shell. On a flag-configured server, the shipped
> container `CMD` included, mirror `logfile` before running it.
>
> `promote_cn_to_san` needs no mirroring. It has no flag, so its only sources
> are the config file and `VX_CADNO_*`, the same two this command reads, and it
> cannot diverge from the server. It is still printed in the pre-flight, because
> it decides what a run without `--dns` produces.
>
> `allow_subject_alt_names` needs no mirroring either, for a different reason:
> `generate` never reads it. It gates the names a submitted CSR may ask for, and
> this command issues from your flags rather than from a request, so it is not in
> the pre-flight and cannot change what a run produces.

`import-ca-cert` requires a **complete chain, nearest first**: the CA
certificate itself, each issuer after it, ending with a self-signed root. Supply
only certificates; a bundle carrying a private key is rejected, because this
file is stored world-readable and served to every agent.

> [!IMPORTANT]
> **This bundle is what every agent trusts.** It is served by
> `GET /certificate/ca`, so each certificate in it is a CA the fleet accepts.
> Ending at a root admits every sibling sub-CA beneath that root, present
> and future, not only the CA certificate's own ancestors.
>
> That is the price of Puppet's default `certificate_revocation = chain`, not
> something to design around. Under it a shorter bundle stops agents
> connecting. With OpenSSL 3.6.3 on a `root → intermediate → leaf` PKI, it fails
> twice over. Path building ends at a non-self-signed anchor only with
> `PARTIAL_CHAIN`, which Puppet does not set. With that forced,
> `-crl_check_all` then demands a CRL for the anchor itself:
>
> ```bash
> openssl verify -CAfile intermediate.pem -crl_check_all -CRLfile crls.pem leaf.pem
> ```
>
> `certificate_revocation = leaf` permits a narrow bundle, at the cost of no
> revocation checking above the leaf's issuer.

**Ancestor CRLs are part of the same decision.** Whatever issuers this bundle
carries, their CRLs must be published too or agents running `chain` fail
verification. A CRL for an issuer *not* in the bundle is discarded and alerts,
because nothing here can verify it.

Where the key is a file, `vx-cadno-ctl import --crl-chain` seeds them. Where the
key is held by a provider there is no `--private-key` to pass. Use the
`crl_chain` block in the server configuration instead: `crl_chain.urls` to fetch
the ancestors' CRLs, or `crl_chain.file` to re-read a bundle. That block keeps
them current on a timer and needs no key at all. See
[Publishing an upstream CRL chain](configuration.md#publishing-an-upstream-crl-chain).

Every `import-ca-cert` that writes to storage, with or without `--force`, warns
about each CA above the CA certificate that has no stored CRL:

```text
WARN No CRL is stored for a CA above the CA certificate; agents doing full-chain revocation checking will reject the published chain until crl_chain or an import's --crl-chain supplies one issuer="CN=Root CA"
```

Expect it on a first import and after a change of parent, because the command
takes no CRLs. Supply the missing CRL through `crl_chain`. If `crl_chain` is not
set, set it before you start vx-cadno, because agents running `chain` reject the
published chain until the CRL is there. With `crl_chain.urls`,
[check that every URL was fetched](configuration.md#fetching-upstream-crls)
once vx-cadno is running. `vx_cadno_crl_chain_fetch_last_success_timestamp_seconds`
is non-zero for each URL that was. vx-cadno itself reports ready without waiting for a new parent's CRL
when another parent's is already stored.

Three further rules are checked before anything is written. Read them
before you ask the parent to sign:

- **The leading certificate must carry a CA profile.**
  - If a KeyUsage extension is present it must include `keyCertSign` and
    `cRLSign`; without them the certificate installs cleanly and then cannot
    issue certificates or publish a CRL. The usual cause is a parent signing
    through a narrowed role, such as an OpenBao PKI role with a restricted
    `key_usage`.
  - An absent KeyUsage extension is unconstrained by RFC 5280 and is accepted.
  - `pathlen:0` is correct here, not a fault: it permits end-entity
    certificates and forbids further CAs, which is exactly what vx-cadno issues.
- **Every certificate in the chain must be within its validity window.** Not
  just the leading one: an expired root or issuer further up is refused here
  rather than discovered as chain-verification failures across the fleet, after
  the bundle has been written and served.
- **The leading certificate must bind an RSA or ECDSA key.** `csr --create-key`
  only creates those. A key placed in storage by hand can be anything, an
  Ed25519 key included, and `csr` refuses to build a request for one. The
  isolated signer signs only with SHA-256, SHA-384 and SHA-512, while an Ed25519
  key signs with no hash. Such a CA could not sign at all in the default
  topology; see [CA key security](ca-key-security.md#process-isolation).
  `--out` applies this rule too.

An ECDSA P-256 key is accepted, with a warning: P-384 or P-521 is the stronger
choice for a CA in long service, and a CA key cannot be changed in place.
vx-cadno repeats the warning at every start. `--out` warns too.

The command never needs the private key *material*. It proves the certificate
binds the key the configured `ca_key_provider` holds, which is what makes
importing without a key file safe. With the default `file` provider that means
reading the key from storage (and decrypting it, if `encrypt_ca_key` is set);
with OpenBao Transit the key never leaves the vault and only its public
component is compared.

To replace an existing CA certificate, use `--force`: see [replacing the CA
certificate](#import-ca-cert---force-replacing-the-ca-certificate).

The CA certificate may be mounted read-only from outside, for example with
`ca_cert_file` pointing at a Kubernetes Secret. In that case `--out` validates
the bundle, including the key-binding proof, and writes it to a file instead of
to storage, for loading into the Secret out of band.

See [running under an external root CA](openbao-transit/external-root.md#running-under-an-external-root-ca)
for the end-to-end procedure. It is written against OpenBao Transit, but the
procedure is identical for every `ca_key_provider`, including the default file
provider.

`vx-cadno healthcheck` is on the server binary as well, but is not one of the
four: it reaches no storage, only a running server's health endpoint. See
[health check](container-images.md#health-check).

### `import-ca-cert --force`: replacing the CA certificate

Use `--force` to replace an existing CA certificate, and restart every replica
afterwards. The replacement would invalidate the CA certificate's own CRL, so
`--force` re-signs that CRL under the new certificate, with every revocation in
it. It treats the other stored CRLs by who signed them:

- **Signed by a CA in the new bundle:** kept as they are.
- **Signed by any other CA, such as a parent you have moved away from:** dropped,
  with a warning that names each one.

`--force` refuses, and changes nothing, if none of the stored CRLs is the CA
certificate's own, or if a damaged one might be. It cannot tell then which
revocations to carry over. Back up the store, fix the CRL in one of these ways with
vx-cadno stopped, and run the import again:

- **Restore the CRL from a backup.** This keeps your revocations, up to the date
  of the backup. A copy of what vx-cadno published at
  `/puppet-ca/v1/certificate_revocation_list/ca` will do. Put it in place as
  `ca_crl.pem`.
- **Restore the old public key, if an older CA key signed the CRL.** This applies to
  a backup from before a change of key, and to a change of key that failed part-way
  on beta1. A stored CRL that is not damaged can stay as it is. Make the public key
  from the CA certificate that was in use when the CRL was signed, and put it in
  place as `ca_pub.pem`. The import replaces it with the new one.

  ```bash
  openssl x509 -in old-ca.pem -noout -pubkey > ca_pub.pem
  ```

  If the change of key failed part-way on a later version, run the import again.
  `--force` still recognises the old CRL.

- **Delete the stored CRL.** The import then starts an empty one, and **every
  revoked certificate is accepted again** until you revoke it again.

On `filesystem`, both files go in the cadir. On any other backend, follow the
[round trip through a scratch
directory](migrating-from-puppet-server/refreshing-crls.md), with two differences:

- At step 2, put the files in the scratch directory, over the ones there, instead of
  running `import`.
- Run `import-ca-cert --force` again before you start vx-cadno.

Do not write either file to an etcd or Redis key yourself: vx-cadno stores more than
the PEM there, and would read it back as damaged.

To delete the CRL instead:

| Backend | Where the CRL is |
| --- | --- |
| `filesystem` (default) | `ca_crl.pem` under the cadir |
| `sqlite`, `postgres`, `mysql` | table `puppet_ca_blobs`, in the row whose `blob_key` is `crl` |
| `etcd` | `<prefix>/ca/crl` |
| `redis` / `valkey` | `<prefix>:ca:crl` |

`etcdctl del` and `redis-cli DEL` exit successfully when the name is wrong, so
check the count they report.

### `generate`: minting a certificate offline

`generate` issues a certificate directly against the configured storage backend
and CA key provider. No running server, no API, and no admin client certificate.

**Use the API for ordinary node certificates.** `POST /generate/{subject}`, or
an agent submitting a CSR, needs no outage and no shell on the vx-cadno host.
This command exists for the two cases the API cannot serve:

- a `pp_cli_auth` administrator credential, which the API refuses to issue by
  construction (see [Auth-arc OID stripping](migrating-from-puppet-server/differences.md#auth-arc-oid-stripping));
- minting before a server exists. `vx-cadno-ctl generate` can only reach that
  by starting vx-cadno temporarily on loopback with TLS disabled, where every
  endpoint is unauthenticated. This command exists to make that unnecessary.
  See [the first credential on a new CA](#the-first-credential-on-a-new-ca).

`--dns` adds subject alternative names, repeatable or comma-separated. Supplying
it **suppresses CN promotion**. With no `--dns`, the certname is added as a DNS
SAN automatically (RFC 2818 clients match SANs, not the CN). The exception is
`promote_cn_to_san: false`: a run with no `--dns` then mints a certificate with
**no SANs at all**, which is the same unusable outcome by configuration rather
than by flag. Check the value the pre-flight prints.

As soon as you supply any `--dns`, the list is taken verbatim, whatever
[`allow_subject_alt_names`](configuration.md#subject-alternative-names-requested-by-a-csr)
is set to. That setting governs names a *submitted CSR* asks for, and these come
from an operator on the vx-cadno host rather than from a request. So a serving
certificate that must answer to both its own name and an alias has to list
both:

```bash
vx-cadno generate --certname ca.example.com --ttl 8760h \
  --dns ca.example.com,puppet.example.com --key-out ca_key.pem > ca.crt
```

Omitting the certname there yields a certificate no client will accept for it.

`--ttl` is required. There is deliberately no default: a certificate minted this
way is usually long-lived and privileged, and inheriting a multi-year built-in
silently is the wrong failure. One year is `8760h`.

vx-cadno can see the resulting certificate. It takes a serial from vx-cadno's
own generator, is written to the inventory, appears in
`vx-cadno-ctl list --all`, is swept by the expiry job, and can be revoked by
name. None of that is true of a certificate signed out of band with `openssl`.

**Autosign policy is not consulted.** This is an operator action rather than a
request, and it has to work when there is no policy configured and no server
running to evaluate one.

**It refuses rather than bootstrapping.** If the configured storage holds no CA
certificate and no key, the command stops. A mistyped `--cadir` would otherwise
mint a brand-new CA and issue under it, leaving you with certificates nothing in
your fleet trusts and no obvious sign of why.

**It refuses the certname `ca`**, with or without `--key-out`, before opening
the storage. Without `--key-out` the key would go to `private/ca_key.pem`, which
is easily taken for the CA key itself. `POST /generate/ca` and a managed
certificate named `ca` are refused too, so that the name means one thing on
every path that generates a key. Submitting a CSR for `ca` is still accepted.

**It refuses a certname ending in `.` or `-`**, as every path that issues a
certificate for a new name does, and as OpenVox Server 8.19.0 and later do.

#### Where the private key goes

`--key-out` writes the key to a path you choose, at mode 0600, and keeps no copy.

Without it the key goes to the cadir's `private/` directory, which has two
consequences. Nothing sweeps that directory, so the key persists
there until you remove it. And it is written to the **local filesystem whatever
the storage backend**. On an ephemeral cadir (a container with no persistent
volume) it is lost at the next restart while its certificate stays live in the
shared inventory.

`--key-out` is therefore **required** with `--pp-cli-auth` (an administrator
credential whose key evaporates is the worst version of that problem) and with
`--force` (see below).

On a platform that may run vx-cadno as a different uid from one run to the
next, writing into `private/` needs a stable uid, and `--key-out` sidesteps it:
see [server-side key generation and the
uid](storage-backends/server-side-keys.md#server-side-key-generation-and-the-uid).

Both `--key-out` and `--cert-out` refuse a path that already exists rather than
overwriting it. They refuse before anything is issued, because a mint cannot be
undone and a path collision has to be caught first. There is no `--overwrite`:
move the previous file aside, which re-minting for a name you already hold will
require you to do.

#### Running alongside a live server

The command prints whether the resolved backend can coordinate writes with other
processes, and warns when it cannot.

Two independent capabilities matter, and the command reports safe to run
alongside a live server only when a backend has **both**:

| Backend | Cross-node locking | Atomic inventory append | Verdict |
| --- | --- | --- | --- |
| `postgres`, `mysql` | yes | yes | safe |
| `etcd` | yes | yes | safe |
| `redis` | yes | yes | safe |
| `sqlite` | no (single-node) | yes | refused while the server runs |
| `filesystem` (default) | no (single-node) | no | refused while the server runs |

The last two rows are not advice. A backend without cross-node locking supports
one running instance, so the server holds the store while it runs and `generate`
is refused outright, naming the process holding it. See [running a second
process against a live
store](storage-backends.md#running-a-second-process-against-a-live-store).
`redis` coordinates across nodes and appends atomically, so several instances
are supported and this command is safe beside them.

The first column measures the **cross-node** lock, the only one that helps when
the other writer is on another host. `filesystem` and `sqlite` also take an
`flock(2)` between processes on one host, but that is a different and weaker
guarantee. The column deliberately does not count it: it is how the
single-instance rule is enforced, not a substitute for a cross-node lock.

What each missing capability costs is different. Without cross-node locking, two
writers on different hosts can each decide a subject has no certificate and both
issue one. Without an atomic inventory append (`filesystem` alone), the
integrity record is recomputed from a snapshot. An interleaved append then
leaves an HMAC covering a state that never existed, after which the server
refuses to start.

One recovery is a cutover: `migrate` rebuilds the integrity value on the
destination, so it needs a second store, and it refuses such a source unless
given `--allow-unverified-source`. There is an in-place route as well,
[`rebuild-inventory-hmac`](#rebuild-inventory-hmac-re-asserting-inventory-integrity).
It re-asserts integrity over the inventory as it stands rather than repairing
anything, and is the only route open to an operator with no second store.

That second failure is the reason to take this seriously. It does not apply to
`sqlite`, which is single-node but appends atomically. Nor does it apply to
`etcd` and `redis`, whose inventories are decomposed into per-entry keys and
fields and whose appends commit the entry and the integrity head together. The
threat model is in
[inventory-store.md](development/inventory-store/integrity.md#inventory-integrity-threat-model-and-rationale).

On a fresh install this costs nothing, because there is no server running yet.
It is re-minting on an established deployment that forces a real outage.

In containers, pass `--cadir` explicitly: the shipped image sets it in the
image's `CMD` rather than in a config file, so the bare command cannot find it.
Where the backend does coordinate, `podman exec` or `kubectl exec` into the
running vx-cadno container is fine. In a pod the Helm chart runs,
`VX_CADNO_CONFIG` already names the server's configuration file.

Where the backend does not coordinate, stop the service and run a one-shot
container against the same volume. Mount somewhere for `--key-out` to land that
outlives the container:

```bash
# The volume the stopped server used; `podman volume ls` lists them.
CA_VOLUME=<volume>
mkdir -p ca-admin-out
podman unshare chown 65532:65532 ca-admin-out
podman run --rm \
  -v "$CA_VOLUME":/etc/puppetlabs/puppet/ssl \
  -v "$PWD/ca-admin-out":/out:Z \
  ghcr.io/voxpupuli/vx-cadno:1.2.3 \
  generate --cadir /etc/puppetlabs/puppet/ssl/ca --certname admin-cli --ttl 8760h \
  --pp-cli-auth --key-out /out/admin-cli_key.pem > admin-cli.crt

# Take the key back: it lands 0600 owned by the container's user.
podman unshare chown 0:0 ca-admin-out/admin-cli_key.pem
```

A volume name that matches no volume creates a new, empty one, and `generate`
then stops for want of a CA. Under [`compose.yml`](../compose.yml) the volume's
name carries the project name as a prefix, as [upgrading](upgrading/kubernetes.md#container-images-renamed-to-vx-cadno)
shows; the [container images](container-images.md) examples use `vx-cadno-ssl`.

Five details are easy to get wrong. **Pin the image to the version the
stopped server was running**, as shown, rather than taking `:latest`. This
container writes on-disk state that the server wrote and will read again when it
restarts, the inventory and its integrity record among it. A version difference
here is therefore between two writers of the same data, not between a client and
a server.

The image must be fully qualified, because an unqualified name resolves only
where registry search is configured.

The images run as uid 65532, so under rootless podman a bind mount owned by your
host user is not writable inside the container. The mint then fails at the key
write, cleanly but confusingly. Hence the `podman unshare chown`: it sets the
directory's owner to whatever container uid 65532 maps to on the host, which is
what vx-cadno runs as.

That mapping has to be undone afterwards, which is the last line of the recipe.
The key is written `0600` as uid 65532, so on the host it belongs to a subuid you
are not, and reading it back as yourself gives `Permission denied`. A key you
cannot open is the same as no key at all. Inside `podman unshare` you *are* uid
0, so `chown 0:0` hands it back. Do not reach for `$(id -u)`: the shell expands
it outside the namespace, which would hand the file to a different subuid
again.

Resist fixing that with `--userns` instead. A remap applies to every path the
container touches, the CA volume included. Mapping yourself onto uid 65532
therefore shifts the CA files the server left behind out from under it. The
failure then moves from the key write to the CA directory, which is a worse
place to discover it.

Pinning an older release can also mean another uid: the unsuffixed tags up to
v1.0.0-alpha1 are a CentOS image that runs as 1000. Read the uid of the image
you are using with
`podman image inspect --format '{{.Config.User}}' <image>:<tag>`, where
`<image>` is `ghcr.io/voxpupuli/openvox-ca` for a release up to 1.0.0-beta1
and `ghcr.io/voxpupuli/vx-cadno` after it. Put that uid in the first `podman
unshare chown` in place of `65532:65532`.
The images set an entrypoint, which is why the recipe above appends
`generate ...` rather than a shell command.

The mount is a dedicated directory with `:Z` rather than `$PWD` with `:z`.
`:Z` relabels its target private to the container, so pointing it at a whole
project or home directory would relabel unrelated files with it.

On Kubernetes the equivalent is scaling the Deployment to zero and running a Job
that mounts the same PVC. For the reason above, pin it to the digest the
Deployment was running (the subsection below has how to read that back). Add a
retrieval step for the key: a `--key-out` path inside a Job pod that is then
reaped is the same as having no key at all.

A running server that serves OCSP
([`enable_ocsp`](configuration.md#serving-ocsp)) answers `unknown` for a
certificate minted this way until it next reloads its serial index. It does so
within `ocsp_index_sync_interval_sec` (5 minutes by default). It needs no
restart: see [OCSP status across
replicas](configuration.md#ocsp-status-across-replicas). The CRL and the
inventory are correct immediately.

##### Reading the version back off a floating tag

Pin the *version*, not whatever tag the deployment names. `compose.yml` ships a
floating tag deliberately, so copying the tag from a deployment that floats would
reintroduce the version skew that pinning avoids.

**Under Podman or Compose.** Take the digest off the **running container, before you stop it**. Inspecting
the tag instead would resolve to whatever it points at now, which is the one
thing it may no longer be:

```bash
podman inspect --format '{{index .RepoDigests 0}}' \
  "$(podman inspect --format '{{.Image}}' vx-cadno)"
```

`vx-cadno` is the container name. `compose.yml` sets none, so under compose
it is named for the project and service; `podman ps` will tell you. The command
prints `ghcr.io/voxpupuli/vx-cadno@sha256:…`, which goes into the `podman run`
above in place of the tag.

Prefer that digest to the `org.opencontainers.image.version` label. The label is
stamped from the git ref and the variant's tag suffix, so on a release it reads
`v1.2.3` (or `v1.2.3-alpine`) while the published tag is `1.2.3`. Pasting it
back gives `manifest unknown` at the point you have already stopped vx-cadno.

An image built locally rather than pulled has no repo digest, and the command
errors rather than printing one. Pin such a build by the image id the inner
command prints, which `podman run` also accepts. Do not pin it by the tag you
gave it, which the next `podman build -t` moves.

**On Kubernetes.** Take the resolved digest from the running pod, again before
scaling the Deployment down:

```bash
kubectl get pod -l app=vx-cadno \
  -o jsonpath='{.items[0].status.containerStatuses[0].imageID}'
```

`app=vx-cadno` is only an example, so use whatever selector your Deployment
carries. The [Helm chart](helm-chart.md)'s is
`app.kubernetes.io/name=vx-cadno,app.kubernetes.io/instance=<release>`, or
`app.kubernetes.io/name=openvox-ca` for a release that kept
`nameOverride: openvox-ca` when it moved from the old chart. The Deployment you
are about to scale down will tell you
(`kubectl get deploy <name> -o jsonpath='{.spec.selector.matchLabels}'`). An
empty result means the selector matched nothing, not that there is no digest.
Expect `ghcr.io/voxpupuli/vx-cadno@sha256:…`, usable as the Job's `image:`
verbatim.

**If the runtime reports only a config id.** Some runtimes report a bare
`sha256:…` config id instead, which is not
pullable. Resolve it registry-side in that case, with the tag the pod is still
running (`kubectl get pod <name> -o jsonpath='{.spec.containers[0].image}'`):

```bash
skopeo inspect --format '{{.Digest}}' \
  docker://ghcr.io/voxpupuli/vx-cadno:<tag>
```

Two caveats apply:

- This asks the registry what the tag means *now*. It is the running image only
  if nothing has re-pointed the tag since the pod started, and from a bare
  config id that is awkward to confirm. These are multi-arch tags, so `--raw`
  returns an image index with no `config` object to compare against. Getting one
  means selecting the platform entry and inspecting that digest in turn. If you
  are in this branch, treat the result as a best effort and take the digest
  properly next time.
- Without `--raw`, skopeo resolves the index for your workstation's platform, so
  an arm64 laptop returns an arm64 digest for an amd64 cluster. Pass
  `--override-os`/`--override-arch` to match the nodes.

Once the pod is gone the tag is all there is, so take the digest before scaling
down.

#### Replacing a certificate

By default a live certificate for the name blocks re-issuance with `certificate
already exists`. A name whose certificate was previously cleaned or revoked
re-issues freely: the block is on a live certificate, not on a name that
appears in the inventory.

`--force` revokes the existing certificate and issues a replacement. The old
serial goes on the CRL, but **a running vx-cadno honours it until it reloads
the CRL**, which it does within `crl_sync_interval_sec` (60 seconds by
default). If the name is vx-cadno's own hostname, the command
says so: you may be revoking the certificate vx-cadno is currently serving.

`--force` revokes the serial of the certificate in storage, which is not
necessarily every live serial for the name. See the withdrawal note below.

**To replace a certificate while the server runs, use `vx-cadno-ctl renew`
instead** (see [subcommands](#subcommands)). The two are not alternatives:

- `renew` is online, keeps the certificate's names and extensions, and leaves
  the old certificate valid for the server's overlap window.
- `--force` is offline, issues whatever this invocation asks for, and revokes
  the old certificate at once.

On the filesystem and SQLite backends `generate` already refuses while a server
holds the store, and under `--force` that refusal names `renew`. A backend with
distributed locking has no such lock, so nothing can tell whether a server is
running. There `--force` goes ahead and prints a note naming `renew`, for the
case where one is.

#### Administrator credentials

`--pp-cli-auth` stamps the `pp_cli_auth` extension, which grants the holder the
entire admin tier. Among other things, that tier covers:

- signing any request, or all of them
- generating or renewing for any name
- revoking, cleaning and importing
- re-signing the CRL
- reading certificate statuses and CSRs
- deleting pending CSRs

The full list is under [authorization tiers](api.md#authorization-tiers).

The command prints a warning about the grant and how to withdraw it before it
issues, and requires `--key-out`.

**Withdrawing the grant is not one step:**

1. `vx-cadno-ctl revoke --certname <name>` revokes the newest serial.
2. **Wait for every replica to reload the CRL.** Each holds its own CRL cache,
   so a revocation made elsewhere takes effect only once the process reloads it,
   which it does within `crl_sync_interval_sec` (60 seconds by default). A
   replica whose `vx_cadno_crl_sync_failures_total` keeps rising keeps the CRL
   it already holds: restart it. Even afterwards a pre-signed OCSP response
   already handed out can vouch for the revoked serial for up to another four
   hours.
3. **Check the inventory for other live serials for that name.** With
   `revoke_on_auto_renew: false`, or after a renewal whose best-effort revoke
   failed, more than one can be valid. Step 1 retires only the newest; retire
   each of the others with `vx-cadno-ctl revoke --serial <serial>` (as the
   inventory writes it, `0x` prefix and all, or as bare hex). That needs
   `--force` where the serial is still the certificate stored for its
   subject. Step 2 applies to each of them: a replica honours a revocation
   only once it reloads.

Choose `--ttl` with that in mind even so. Every extra live serial is another
round of the three steps above, and the operator retiring the credential has to
find them all. A short lifetime bounds the damage of missing one.

`no_pp_cli_auth: true` makes the extension grant nothing, and the command
refuses rather than minting an inert certificate. Treat that as a convenience
check rather than a security boundary: it reads the configuration *this command*
resolved. It cannot see `--no-pp-cli-auth` passed as a server flag, and it can
refuse when a shared config file sets it but the running server does not.

The inventory line does *not* record the grant. It is the Puppet-compatible
format (serial, dates, subject), so the audit record this command emits is the
only record distinguishing an administrator credential from a node one. It is
written by whoever ran the command. It only lands somewhere durable if `logfile`
is configured, in a file this command can read or in `VX_CADNO_LOGFILE`, **and
that logfile already exists**.

`generate` deliberately never creates the logfile. If it did, running it as root
before the server had ever started would leave a root-owned logfile that the
unprivileged server cannot open, and the service would fail to start. So when you mint before
the first start, the record is terminal-only unless you create the file first
with the server's runtime ownership, or capture stderr.

The record to alert on is the [audit record](configuration.md#audit-events)
`event=certificate.auth_grant_issued`, with attributes `subject` and `grant`.
There is no metric for it: this command runs offline, with no `/metrics`.

The server writes the same record whenever it
[renews](api.md#certificate-renewal) a certificate carrying a grant, with a
third attribute, `renewal`. Its value is `same key` when the renewed certificate
keeps the original's key (an auto-renewal, or a renewal CSR over that key), or
`re-key` when a renewal CSR moved the grant onto a new key.

`--force` emits a second record for the certificate it retired: `Revoked a
certificate to make room for its replacement`, at `INFO`, with `subject` and
`serial`. That one is an ordinary log record, with no `event`.

Match on `event` and the attribute names, not on the message or a copied line:
the message may be reworded in any release, and the two sinks use different
encodings. With no `logfile`, logging goes to stderr as logfmt:

```text
level=WARN msg="Issued certificate carrying a Puppet authorisation extension" role=generate event=certificate.auth_grant_issued subject=openvox-admin grant="pp_cli_auth=true"
```

A configured `logfile`, which is what reaches a log aggregator, gets JSON:

```json
{"level":"WARN","msg":"Issued certificate carrying a Puppet authorisation extension","role":"generate","event":"certificate.auth_grant_issued","subject":"openvox-admin","grant":"pp_cli_auth=true"}
```

Both are worth a rule wherever these logs are aggregated; see
[Monitoring destructive operations](ca-key-security.md#monitoring-destructive-operations).

**Who can do this.** Signing with `openssl` by hand needs the raw CA key file.
This command needs the ability to run the binary with the server's
configuration. Under `ca_key_provider: openbao` that means Transit sign
permission plus write access to the cadir, rather than the key itself. That is a
deliberate widening; weigh it when deciding who gets a shell on the vx-cadno host.

Where the caller has a stable CN, `--puppet-server` remains the lower-privilege
alternative: an allow-list entry is withdrawn by editing `--puppet-server-file`
and reloading (or restarting, for a CN given with `--puppet-server`), with none
of the above.

#### The first credential on a new CA

A newly stood up CA has a deadlock in it, whether it is self-signed or a
Transit-backed sub-CA whose chain has only now been imported:

- signing a pending request is an admin-tier operation;
- admin membership is the `--puppet-server` allow list, or `pp_cli_auth`;
- client certificates are verified against **this** CA certificate, and no other
  unless [`client_ca`](configuration.md#trusting-client-certificates-from-another-ca)
  is configured.

A `client_ca` entry adds another issuer, which can carry admin grants of its own
(`admin_cns`, `allow_pp_cli_auth`). What follows assumes none is configured, the
default.

The allow list is a list of names, and it survives the change perfectly well.
What does not survive is the certificates behind those names: they were issued
by the CA you have just replaced, so they no longer verify. An allow-listed name
whose certificate does not verify never reaches the tier check. The first
agent to check in leaves a pending CSR that nothing in existence can sign.

Nothing is broken at that point. There is no credential yet that
vx-cadno will accept, and no way to create one through an API that requires
one.

`generate` is the way out, because it never touches the API:

```bash
# 1. Mint the first administrator credential, offline, against the new CA.
vx-cadno generate --certname openvox-admin --ttl 8760h --pp-cli-auth \
  --key-out openvox-admin_key.pem > openvox-admin.crt

# 2. Start the server. It indexes the new serial as it comes up.

# 3. Sign the waiting request, using the credential from step 1. Use a name on
#    the serving certificate, and the new CA certificate.
vx-cadno-ctl sign --certname agent01.example.com \
  --server-url https://puppet.example.com:8140 \
  --ca-cert /etc/puppetlabs/puppet/ssl/ca/ca_crt.pem \
  --client-cert openvox-admin.crt --client-key openvox-admin_key.pem
```

Minting **before** the first start, rather than after, is also what keeps step 1
in the case that needs no coordination: no server is running, so none of
[Running alongside a live server](#running-alongside-a-live-server) applies. If
the server is already up, read that section first: the answer depends on your
storage backend.

**Step 3 names the server rather than using the default `--server-url`.** The
serving certificate carries vx-cadno's public hostname, so the default,
`https://localhost:8140`, fails the name check unless `localhost` is on the
certificate too. If the public name does not resolve to this host yet, add it to
`/etc/hosts`. The `--ca-cert` path is where the filesystem backend keeps the CA
certificate; on another backend, give a file you have copied it to.

`--insecure` is the fallback, with the default `--server-url` and
`--ca-cert=""`. It turns off verification of the *server* only: the credential
you just minted is still verified in full at the other end, by chain, extended
key usage and revocation, and its key is never sent. What you lose is knowing who
answered. Any process listening on that port is accepted, and it can report a
request as signed when nothing was. If you use it, check afterwards that the
agent receives a certificate signed by the new CA certificate.

### `rebuild-inventory-hmac`: re-asserting inventory integrity

If the inventory integrity value no longer verifies, vx-cadno will not start.
What a server already running does depends on the backend:

- `filesystem`: lookups in the inventory are fail-closed, so revocation, by name
  or by serial, fails for **every** subject, and credentials cannot be retired
  while the cause is investigated.
- SQL backends (SQLite included), etcd and Redis: those lookups do not check the
  value, so the server still revokes by name, without that check. If an
  inventory entry has been altered, that can revoke the wrong certificate and
  leave the one you meant valid. Until you know the cause, take the serial from
  the certificate itself and revoke with `--serial <hex> --force` (`--force`
  because `--serial` alone refuses a certificate still in use).

This is the supported way out.

Read the warning in the command's own output before using it. Rebuilding does
not verify or repair the inventory. It re-asserts integrity over whatever the
inventory now contains, so any tampering present is signed over and becomes
valid. Establish why verification failed first.

One cause is expected rather than suspicious: OpenVox Server's CA having run on
the same cadir, on the filesystem backend. OpenVox Server appends a line to
`inventory.txt` for every certificate it signs and knows nothing of
`.inventory.hmac`, so once it has signed anything on the directory vx-cadno
will start only once the value is rebuilt. Revoking and cleaning on OpenVox
Server do not touch the inventory, so they alone do not cause this. Rebuilding
is the one preparation step for returning to vx-cadno:

1. Stop OpenVox Server's CA, so nothing appends while you read.
2. Run the report and check what changed. vx-cadno never rewrites a line and
   OpenVox Server only appends, so:
   - if you kept a copy of `inventory.txt` when you stopped vx-cadno, it must be
     a byte prefix of the current file
     (`cmp -n "$(stat -c %s saved.txt)" saved.txt inventory.txt`). The lines
     after it must account for the certificates OpenVox Server signed while it
     held the directory, and nothing else;
   - the value covers the whole file, not the lines after the copy. Without a
     copy, the earlier lines cannot be checked this way, so compare them with
     the backup from [Step 1 of the migration
     guide](migrating-from-puppet-server.md#step-1-back-up-the-existing-ca) or
     accept them as a stated risk.
3. Run it again with `--yes-re-bless`, then start vx-cadno.

Run both as the user OpenVox Server and vx-cadno share
(`sudo -u puppet vx-cadno rebuild-inventory-hmac …`), not as root. The
rebuild does no `chown`, as described below, so a file it writes as anyone else
is one vx-cadno cannot read. `puppet` can read vx-cadno's configuration
without any further setup: the shipped unit runs as `puppet`, and the
configuration is `0640 root:puppet`.

Nothing else in the directory needs changing: vx-cadno reads OpenVox Server's
inventory lines as they are.

With no flags it reports and changes nothing, which is the safe way to inspect
a store vx-cadno will not start on.

How the command decides what to do:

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
flowchart TD
  key{"HMAC key stored?"} -->|no| orphan{"Integrity value stored?"}
  orphan -->|yes| remove["Refuses: remove the stored value, then start vx-cadno"]
  orphan -->|no| never["Refuses: starting vx-cadno sets a baseline"]
  key -->|yes| ok{"Value verifies?"}
  ok -->|yes| done["Nothing to do"]
  ok -->|no| value{"Integrity value stored?"}
  value -->|no| next["Nothing to rebuild: the next start sets a baseline, unverified"]
  value -->|yes| confirm{"--yes-re-bless given?"}
  confirm -->|no| report["Refuses: find out why it failed first"]
  confirm -->|yes| lock{"Can a lock show that no server is running?"}
  lock -->|"a server holds it"| running["Refuses: stop the server"]
  lock -->|yes| rebuild["Writes a new value, and a new key if the old one has the wrong length"]
  lock -->|"no such lock"| stopped{"--replicas-stopped given?"}
  stopped -->|no| assert["Refuses: stop every replica, then say so"]
  stopped -->|yes| rebuild
  classDef sysB fill:#1d7848,color:#ffffff,stroke:#7c8ba1
  classDef sysC fill:#7457b8,color:#ffffff,stroke:#7c8ba1
  classDef sysF fill:#5c6a82,color:#ffffff,stroke:#7c8ba1
  class done,rebuild sysB
  class key,orphan,ok,value,confirm,lock,stopped sysC
  class remove,never,next,report,running,assert sysF
```

One caveat when vx-cadno is still running, on the `filesystem` backend (scheme
`whole-blob-hmac`). Reporting takes no store-wide instance lock, and there it
reads the inventory and the stored integrity value as two separate operations.
An append committing between them leaves `computed` covering one set of entries
and `stored` covering another, so a `verifies: NO` seen against a live server
can be a false alarm. Re-check with the server stopped before believing it; the
report says so beside the verdict.

The other backends (scheme
`hash-chain`) read the rows and the stored value from one snapshot, so a NO
there is a real mismatch even against a live server. Either way nothing acts on
the reading in the meantime, because `--yes-re-bless` refuses while a server
holds the store, or asks for `--replicas-stopped` where no lock can prove that
it does not.

```console
$ vx-cadno rebuild-inventory-hmac
Using config file: /etc/vx-cadno/config.yaml
Storage backend: filesystem; CA key provider: file; cadir: /srv/vx-cadno
No logfile configured: the log record of this rebuild is terminal-only.
Backend does not coordinate locks across hosts (atomic inventory append: false), so exactly one
  instance is supported. Rebuilding refuses while a server holds the store, where the
  store offers a lock to hold; reporting never takes it.

Inventory integrity
  scheme:        whole-blob-hmac
  entries:       1284
  HMAC key:      usable
  stored value:  9f3a1c04b7e40218…
  computed:      b7e40218a1c9f3d5…
  verifies:      NO
                 (if the server is running, re-check with it stopped:
                 this report is two reads and takes no store-wide lock)
error: refusing to rebuild without --yes-re-bless: this re-asserts integrity over the inventory above rather than verifying it, ...
```

The report is on stdout; that last line is on stderr, which is why the capture
recipe below redirects both.

An `unparseable:` line appears between `entries:` and `HMAC key:` when the
inventory blob holds lines that are not entry-shaped. This happens only on the
`filesystem` backend, since the others hold the inventory as entries rather than
lines. Those lines
are covered by the value a rebuild re-asserts while being absent from
`entries:`, so read them in `inventory.txt` before confirming. Treat the count
as a floor rather than an audit. A line counts only when it has fewer than four
whitespace-separated fields, so trailing content appended to an otherwise valid
entry is signed over without appearing here.

`stored value: (stored, but empty)` is a distinct state from `(none stored)`: a
zero-length value is present, which a torn write produces. It is an ordinary
mismatch and takes the `--yes-re-bless` path, not the "no baseline stored" path
below.

`scheme` names the integrity scheme this backend computes under, whole-blob
HMAC or hash chain, which is the one the `computed:` line uses.

It cannot tell you which entry diverged. The backends persist a
single integrity head and no per-entry value, so nothing records what any
prefix of the inventory should have hashed to.

Add `--yes-re-bless` to act. On a backend that supports one running instance,
where the store offers a lock to hold, the command refuses to rebuild beside a
live server, naming the process holding the store. Some stores offer no such
lock: an in-memory SQLite store, a platform without `flock(2)`, a read-only
mount. There nothing can exclude a second writer, and the command refuses for
that reason instead. It asks for `--replicas-stopped` exactly as it does on a
backend that coordinates across hosts.

On backends that coordinate locks across hosts (etcd, redis, and the server
SQL dialects) it refuses for a different reason. Those support many replicas,
so the single-instance check does not apply to them and this command has no way
to tell whether a replica is appending right now. That is precisely when a
rebuild writes a *fresh* incorrect value, because the integrity head is computed
from a snapshot. Stop every replica and say so with `--replicas-stopped`:

```bash
vx-cadno rebuild-inventory-hmac --yes-re-bless --replicas-stopped
```

The same applies when the backend's locking capability cannot be determined at
all: a failed probe is a third answer, not a "no", and the command treats not
knowing as not enforced.

**Run it as the user vx-cadno runs as**, not as root. Under the shipped
systemd unit, that is `sudo -u puppet vx-cadno rebuild-inventory-hmac …`.
Running it as another user such as root affects these files:

- On the filesystem backend the rebuild replaces `.inventory.hmac` by writing a
  new file and renaming it over the old one. It does no `chown`, so the
  replacement is owned by whoever ran the command. Repair it as root and
  vx-cadno, running unprivileged, may be unable to rewrite or even read it on the
  next append. vx-cadno then still does not work, and now fails for a second,
  unrelated reason.
- In the wrong-length-key state it writes a second file the same way,
  `private/.inventory_hmac_key`, mode `0600`. vx-cadno cannot even read that
  file if it is root-owned.
- `--yes-re-bless` takes the store's instance lock, which creates a lock file
  under `<cadir>/locks/` (and `locks/` itself if absent) owned by whoever ran
  the command, and deliberately never removes it. The file is named for a digest
  of the lock name, so `ls` shows only `<hex>.lock` and there is nothing to
  match by eye. A root-owned lock file makes vx-cadno's next start fail on the
  lock rather than on integrity.

If you have already run it as root, `chown` both files and `chown -R` the
`locks/` directory back to the user vx-cadno runs as.

In containers there is no healthy pod to `kubectl exec` into: a pod that will
not start is a crash-loop under the shipped Deployment. On a
distributed backend you have also been told to stop every replica first, after
which there is no pod at all.

Use the same one-shot Job recipe the [OpenBao intermediate-CA
flow](openbao-transit/external-root.md#running-under-an-external-root-ca) uses: the same
image, ServiceAccount and volumes as the Deployment, with the command replaced.
Mount the configuration at `/etc/vx-cadno`, as that recipe does: a subcommand
reads `/etc/vx-cadno/config.yaml` by default, which is also the chart's default
`configMount`. A release that kept `configMount: /etc/openvox-ca` when it moved
from the old chart needs the same mount in the Job, with `VX_CADNO_CONFIG`
naming the file there. That is because a subcommand refuses a file at that
retired path unless `--config` or `VX_CADNO_CONFIG` names it.

Substitute the chart's own names before applying the recipe. It hardcodes a
`vx-cadno` ConfigMap and a cadir under `/etc/puppetlabs/puppet/ssl/ca`, while
the chart renders those from `vx-cadno.fullname` and `persistence.mountPath`
(`/var/lib/vx-cadno` by default), as [the Helm chart guide](helm-chart.md) sets
out. Mounting the PVC somewhere the configured cadir is not gives this command
an empty store. It reports that as a store that never initialised integrity,
advice that is false about the real store. On a ReadWriteOnce PVC, scale the Deployment to zero
before the Job can mount the cadir.

Set `backoffLimit: 0` on that Job when running the report. Report-only mode
exits non-zero when it refuses to act (on a mismatch and on both no-key states).
It exits zero when the value verifies or when no baseline is stored. A Job left
at the default therefore retries the pod six more times on exactly the runs worth
reading, and `kubectl logs job/...` then has several pods to choose between.
Every failure exits 1, so the status distinguishes "something is wrong" from
"nothing is", not one cause from another.

The whole report goes to stdout, including the resolved-configuration header.
The verdict (the refusal, or an error) goes to stderr, as does the log
record of the rebuild when no `logfile` is configured, so capture both for a
support ticket: `vx-cadno rebuild-inventory-hmac > integrity.txt 2>&1`.

It treats four states differently. **None of them is the ordinary mismatch**
the transcript above shows, which is a usable key with a stored value the
inventory no longer matches.

If **no HMAC key is stored and no integrity value is either**, there is nothing
to rebuild and the command refuses. This store never initialised integrity;
starting the server establishes a baseline, at `WARN` unless the store is brand
new (an empty inventory and no CRL).

If **no HMAC key is stored but an integrity value still is**, the command
refuses differently, and the difference matters. No key can reproduce that
value, so starting vx-cadno would mint a fresh key, disagree with the retained
value, and refuse with an integrity error for something vx-cadno itself just
did. Acknowledge the lost baseline by removing the stored integrity value first,
then start vx-cadno. Where that value lives depends on the backend:

- `.inventory.hmac` in a filesystem cadir
- the `inventory/hmac` key under etcd
- the `inventory:hmac` key under Redis
- the `inventory_hmac` blob row on the SQL backends

If **no integrity value is stored** under a usable key, the command reports that
and stops. Nothing has been written that could disagree with the inventory, so
this is not tampering. However, the server's next start
establishes a baseline over the inventory **as it then stands, without verifying
it**, and logs `No inventory HMAC found on an established store` at `WARN` as it
does. That is the same act `--yes-re-bless` gates behind an explicit
acknowledgement. If you are investigating an integrity failure, inspect the
entries before starting the server.

If the stored key is the **wrong length**, every existing value was computed
under a key that no longer exists and none can be reproduced. This is the one
state where `--yes-re-bless` mints a new key as well as a new value, and the
report says so before you confirm. If no integrity value is stored alongside the
unusable key, the previous state applies instead and nothing is minted.
