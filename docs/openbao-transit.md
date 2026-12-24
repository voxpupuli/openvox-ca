# OpenBao Transit-engine CA key

For operators who want OpenBao to hold vx-cadno's CA key. Back to the
[README](../README.md).

By default `vx-cadno` holds the CA private key itself: as a local PEM file
(optionally encrypted at rest, see [CA key security](ca-key-security.md#ca-key-encryption-at-rest)),
or — in the isolated-signer deployment — inside a separate, isolated `vx-cadno
[signer]` child process.

Setting `--ca-key-provider openbao` changes where the key itself lives: it
never exists inside any `vx-cadno` process at all. Instead it lives in an
[OpenBao](https://openbao.org/) **Transit secrets engine**, and `vx-cadno`
only ever sends OpenBao a digest to sign, getting a signature back.

Every other storage backend — filesystem, etcd, redis or Valkey, sqlite,
postgres, mysql — keeps working exactly as documented in
[storage backends](storage-backends.md). OpenBao only ever supplants **key
custody**: the CA certificate, CSRs, issued certificates, the CRL, and the
inventory are still read and written through whichever storage backend you
have configured. Set `openbao.key_name` and the rest of the `openbao.*`
settings below alongside your existing `storage_backend` config; nothing
about it needs to change.

## Vault compatibility

This integration is built against and tested with **OpenBao** specifically,
against current OpenBao releases. It should also work against **HashiCorp
Vault** — OpenBao is a fork of Vault and remains wire-compatible with its
Transit engine, AppRole and Kubernetes auth methods, and Go client API — but
Vault is not part of the test matrix, so this has not been actively
verified. Compatibility bug reports (and fixes) for Vault are welcome.

## Provisioning the Transit key

Who creates the key depends on who signs the CA certificate. `vx-cadno` refuses
to start when the Transit key exists but its storage holds no CA certificate: it
cannot tell a new key from one whose certificate has been lost. It therefore
cannot sign its own CA certificate with a key you created in advance.

| CA certificate | What to do |
| --- | --- |
| Self-signed by vx-cadno, the default | Do not create the key. Create the policy and the role below, then [let vx-cadno create the key](#let-vx-cadno-create-the-key) and narrow the policy afterwards |
| Signed by an external root | [Create the key](#create-the-key) in advance, then follow [running under an external root CA](#running-under-an-external-root-ca) before the first start |
| An existing one, moving into OpenBao with its key | Import the key as described below, and keep the CA certificate in vx-cadno's storage |

Whichever applies, scope a dedicated policy to just that key rather than
granting broader Transit access, and enable the Transit engine first:

```bash
bao secrets enable transit   # if not already enabled
```

### Create the key

Skip this section if vx-cadno is to sign its own new CA certificate.

```bash
bao write -f transit/keys/vx-cadno \
  type=rsa-4096 \
  exportable=false \
  allow_plaintext_backup=false
```

`exportable` and `allow_plaintext_backup` already default to `false`; setting
them explicitly is a reminder that the whole point of this integration is
that the key never leaves OpenBao — don't turn either of these on.

To bring existing CA key material into OpenBao instead of generating a fresh
key, see `bao write transit/keys/<name>/import` (BYOK) in OpenBao's own
documentation — that's an OpenBao-side operation, not a vx-cadno one.

> **Disaster recovery — read before you rely on this in production.** With
> `exportable=false` and `allow_plaintext_backup=false` (recommended above), a
> freshly generated key exists **only** inside OpenBao and cannot be exported
> or plaintext-backed-up by design. That means OpenBao's own snapshot/HA
> becomes the sole recovery path for your CA private key: if OpenBao's storage
> is lost and not restored from an OpenBao snapshot, the CA key is
> **permanently unrecoverable** and every agent must be re-bootstrapped against
> a new CA. Treat OpenBao's own backups and high availability as a hard
> requirement here, not an optional extra. If you would rather retain an independent
> recovery copy of the CA key, generate it outside OpenBao and bring it in via
> BYOK/import (above) instead of letting OpenBao generate it — accepting that
> the key then existed outside OpenBao at import time. An imported key also needs
> a CA certificate made for it, put into vx-cadno's storage before the first
> start with [`import-ca-cert`](#3-install-the-chain): without one, vx-cadno
> refuses to start, as it does for any key created in advance.

### Create a policy scoped to that key

```bash
bao policy write vx-cadno - <<'EOF'
path "transit/sign/vx-cadno" {
  capabilities = ["update"]
}

path "transit/keys/vx-cadno" {
  capabilities = ["read"]
}
EOF
```

This is the minimum `vx-cadno` needs at steady state: sign with the key,
and read its public component. It works alongside OpenBao's built-in `default`
policy, which lets the token renew and revoke itself; see
[token lifecycle](#token-lifecycle). It deliberately leaves out creating the
key, which [the first start of a self-signed
deployment](#let-vx-cadno-create-the-key) needs in addition.

### Bind the policy to a Kubernetes role

This assumes the `kubernetes` auth method is already enabled and configured
with your cluster's API address and CA certificate; that part is generic
OpenBao and Kubernetes setup, not specific to this integration, so see OpenBao's
own Kubernetes auth documentation for it.

```bash
bao write auth/kubernetes/role/vx-cadno \
  bound_service_account_names=vx-cadno \
  bound_service_account_namespaces=vx-cadno \
  token_policies=vx-cadno \
  token_ttl=1h \
  token_max_ttl=4h
```

Change `bound_service_account_names` and `bound_service_account_namespaces`
to match the ServiceAccount name and namespace `vx-cadno` actually runs as.

### Bind the policy to an AppRole role

This assumes the `approle` auth method is already enabled; see OpenBao's own
AppRole documentation for that part.

**1. Create the role.**

```bash
bao write auth/approle/role/vx-cadno \
  token_policies=vx-cadno \
  token_ttl=1h \
  token_max_ttl=4h
```

**2. Read its `role_id`.**

```bash
bao read auth/approle/role/vx-cadno/role-id
```

Set the value as `openbao.approle_role_id`, or write it into the file
`openbao.approle_role_id_file` points at, owned by the user `vx-cadno` runs as
and mode `0600`.

**3. Issue a `secret_id` into its file.** The file is the one
`openbao.approle_secret_id_file` points at, owned by the user `vx-cadno` runs
as and mode `0600`. These commands create it and issue a new `secret_id`
straight into it:

```bash
install -o puppet -g puppet -m 0600 /dev/null /etc/vx-cadno/openbao-secret-id
bao write -f -field=secret_id auth/approle/role/vx-cadno/secret-id \
  > /etc/vx-cadno/openbao-secret-id
```

To copy the value in by hand instead, run
`bao write -f auth/approle/role/vx-cadno/secret-id` and write the `secret_id`
value from its output into that file.

`vx-cadno` re-reads this file on every login, so rotating the `secret_id`
is just a matter of rewriting the file — no restart needed.

Set `secret_id_ttl` and `secret_id_num_uses` on the role to match your own
secret_id rotation practice; there's no single default that's right for
every environment, so they're left unset (unlimited) above rather than
copied blindly.

### Point vx-cadno at the key

Configure vx-cadno with `openbao.key_name: vx-cadno` and the settings for your
auth method (see [Configuration](#configuration)). `ca_key_algo` and
`ca_key_size` apply only to a key that vx-cadno creates: a key you created keeps
the type you gave it. At steady state the OpenBao policy stays scoped to signing
with and reading that one key.

`vx-cadno-ctl setup` has no part in this. It creates a CA certificate and a key
file in a local directory, and reads neither the server's configuration nor the
key provider, so it can neither create a Transit key nor use one.

A key you create must be RSA or ECDSA: `rsa-2048`, `rsa-3072`, `rsa-4096`,
`ecdsa-p256`, `ecdsa-p384` or `ecdsa-p521`. Transit hands out an `ed25519`
key's public half as bare base64 rather than PEM, so vx-cadno refuses such a
key as soon as it reads it, with `transit key "<name>": public_key is not valid
PEM`. It could not use one anyway: an Ed25519 key signs with no hash, and
vx-cadno only ever asks for SHA-256, SHA-384 or SHA-512; see
[CA key security](ca-key-security.md#process-isolation).

### Let vx-cadno create the key

For a self-signed CA certificate, allow vx-cadno to create its key on the first
start, and take the permission away afterwards. OpenBao treats creating a
Transit key as an `update`; a policy that grants `create` instead is refused
with `permission denied`:

```bash
bao policy write vx-cadno - <<'EOF'
path "transit/sign/vx-cadno" {
  capabilities = ["update"]
}

path "transit/keys/vx-cadno" {
  capabilities = ["read", "update"]
}
EOF
```

Start vx-cadno. It finds neither a key nor a CA certificate, so it creates the
key, of the type `ca_key_algo` and `ca_key_size` name (RSA 4096 by default),
and signs its own CA certificate with it. The key is neither exportable nor open
to plaintext backup, which are OpenBao's defaults, so the disaster-recovery note
above applies to it.

Once the log says `CA certificate and key bootstrapped`, write [the policy
scoped to that key](#create-a-policy-scoped-to-that-key) again, exactly as shown
there. That leaves signing and reading. It takes effect on the token vx-cadno
already holds, so nothing needs restarting.

If the first start creates the key and then fails before it stores the CA
certificate, every later start is refused, as it is if you had created the key
in advance. Provided that no certificate has ever been issued under the key,
delete it and start vx-cadno again:

```bash
bao write transit/keys/vx-cadno/config deletion_allowed=true
bao delete transit/keys/vx-cadno
```

Deleting it cannot be undone. [With the CA key at a
provider](storage-backends.md#with-the-ca-key-at-a-provider) has the
alternatives.

## Configuration

Every OpenBao-specific setting lives under a top-level `openbao:` YAML key
(flags and environment variables use an `--openbao-*` / `VX_CADNO_OPENBAO_*`
prefix instead, since there's no flat-file nesting for those).

| Config key | Environment variable | CLI flag | Description |
| --- | --- | --- | --- |
| `ca_key_provider` | `VX_CADNO_CA_KEY_PROVIDER` | `--ca-key-provider` | `file` (default) or `openbao` |
| `openbao.addr` | `VX_CADNO_OPENBAO_ADDR` | `--openbao-addr` | OpenBao server address as a full URI, including scheme and port, e.g. `https://openbao.example.com:8200`. `http://` is also accepted for a plain-HTTP listener in development only — never against a non-loopback or production OpenBao, because the client token and all signing traffic then cross the network in cleartext |
| `openbao.transit_mount` | `VX_CADNO_OPENBAO_TRANSIT_MOUNT` | `--openbao-transit-mount` | Transit engine mount path (default `transit`) |
| `openbao.key_name` | `VX_CADNO_OPENBAO_KEY_NAME` | `--openbao-key-name` | Name of the Transit key backing the CA private key |
| `openbao.tls_ca_file` | `VX_CADNO_OPENBAO_TLS_CA_FILE` | `--openbao-tls-ca-file` | PEM CA bundle to verify OpenBao's server certificate |
| `openbao.tls_cert_file` | `VX_CADNO_OPENBAO_TLS_CERT_FILE` | `--openbao-tls-cert-file` | Client certificate PEM for mTLS to OpenBao |
| `openbao.tls_key_file` | `VX_CADNO_OPENBAO_TLS_KEY_FILE` | `--openbao-tls-key-file` | Client private key PEM for mTLS to OpenBao |
| `openbao.auth_method` | `VX_CADNO_OPENBAO_AUTH_METHOD` | `--openbao-auth-method` | `approle`, `token`, or `kubernetes` |

The OpenBao client library also reads its own `BAO_*` and `VAULT_*`
environment variables, and several of them override the settings above. See
[OpenBao client environment variables](#openbao-client-environment-variables).

### AppRole auth (VM / systemd deployments)

> Running as a systemd service? See [running under systemd](systemd.md) for the shipped unit; the `role_id` and `secret_id` files below are re-read on every login, so rotating them needs neither a reload nor a restart.

| Config key | Environment variable | CLI flag | Description |
| --- | --- | --- | --- |
| `openbao.approle_mount` | `VX_CADNO_OPENBAO_APPROLE_MOUNT` | `--openbao-approle-mount` | AppRole mount path (default `approle`) |
| `openbao.approle_role_id` | `VX_CADNO_OPENBAO_APPROLE_ROLE_ID` | `--openbao-approle-role-id` | AppRole `role_id` |
| `openbao.approle_role_id_file` | `VX_CADNO_OPENBAO_APPROLE_ROLE_ID_FILE` | `--openbao-approle-role-id-file` | Path to a file containing `role_id`, read fresh on every login |
| `openbao.approle_secret_id_file` | `VX_CADNO_OPENBAO_APPROLE_SECRET_ID_FILE` | `--openbao-approle-secret-id-file` | Path to a file containing `secret_id`, read fresh on every login |

```yaml
ca_key_provider: openbao
openbao:
  addr: https://openbao.example.com:8200
  key_name: vx-cadno
  auth_method: approle
  approle_role_id: 11111111-2222-3333-4444-555555555555
  approle_secret_id_file: /etc/vx-cadno/openbao-secret-id
```

### Static token file (VM / systemd deployments)

| Config key | Environment variable | CLI flag | Description |
| --- | --- | --- | --- |
| `openbao.token_file` | `VX_CADNO_OPENBAO_TOKEN_FILE` | `--openbao-token-file` | Path to a file containing a pre-issued OpenBao token |

This file holds a bearer credential that can sign arbitrary certificates with
the CA key, so — like the AppRole `secret_id` file and the encryption passphrase
file — it must be owned by the user `vx-cadno` runs as and mode `0600`.

To set it up, obtain a token that carries the `vx-cadno` policy (for example
with `bao token create` against a role), write it into the file, and configure:

```yaml
ca_key_provider: openbao
openbao:
  addr: https://openbao.example.com:8200
  key_name: vx-cadno
  auth_method: token
  token_file: /etc/vx-cadno/openbao-token
```

Simplest to set up, at the cost of needing something else to keep that
token's underlying credential rotated or renewed at the source (a periodic
`bao token create` against a role, a secrets-management pipeline, etc.).
`vx-cadno` itself still renews the token's lease proactively and re-reads
the file if it ever needs to fully re-authenticate — see
[token lifecycle](#token-lifecycle) below — but it cannot mint a *new*
underlying credential out of thin air if the one in the file is permanently
revoked.

### Kubernetes auth (native, no sidecar)

| Config key | Environment variable | CLI flag | Description |
| --- | --- | --- | --- |
| `openbao.kubernetes_mount` | `VX_CADNO_OPENBAO_KUBERNETES_MOUNT` | `--openbao-kubernetes-mount` | Kubernetes auth mount path (default `kubernetes`) |
| `openbao.kubernetes_role` | `VX_CADNO_OPENBAO_KUBERNETES_ROLE` | `--openbao-kubernetes-role` | Name of the role to use with the OpenBao Kubernetes auth method |
| `openbao.kubernetes_jwt_file` | `VX_CADNO_OPENBAO_KUBERNETES_JWT_FILE` | `--openbao-kubernetes-jwt-file` | Path to the projected ServiceAccount token (default: the standard in-cluster path) |

```yaml
ca_key_provider: openbao
openbao:
  addr: https://openbao.default.svc:8200
  key_name: vx-cadno
  auth_method: kubernetes
  kubernetes_role: vx-cadno
```

No Vault or OpenBao Agent sidecar, injector, or init container is required — the
pod only needs its own ServiceAccount bound to an OpenBao Kubernetes auth
role; `vx-cadno` logs in and maintains its own token for as long as the
process runs.

### OpenBao client environment variables

The OpenBao client that `vx-cadno` uses reads the standard OpenBao
environment variables, the same ones the `bao` CLI reads, in whichever process
holds the OpenBao client (see [process isolation](#process-isolation)). Each
`BAO_*` variable falls back to its `VAULT_*` spelling when the `BAO_*` one is
absent: `VAULT_SKIP_VERIFY` acts exactly like `BAO_SKIP_VERIFY`. A `BAO_*`
variable that is present but empty still takes precedence, so it hides the
`VAULT_*` one, and an empty value has no effect.

`vx-cadno` deliberately keeps honouring them, so an administrator can still
use them, but some override the `openbao` settings above. The table lists
every variable the client reads and which side wins; a test fails if an
upgrade of the OpenBao client library starts reading one it does not list.

| Variable | What it controls | Which wins |
| --- | --- | --- |
| `BAO_ADDR` | OpenBao server address | `vx-cadno`: `openbao.addr` is required and always replaces it |
| `BAO_AGENT_ADDR` | Address of a local OpenBao Agent; the client sends every request there | **Environment**: replaces `openbao.addr` |
| `BAO_CLIENT_TIMEOUT` | Per-request timeout | `vx-cadno`: the signer always sets its own 10-second timeout |
| `BAO_CACERT`, `BAO_CACERT_BYTES`, `BAO_CAPATH` | CA certificates added to the system trust store to verify the OpenBao server | Environment, unless `openbao.tls_ca_file` is set. The trust store is then rebuilt from the system store and that file, and these are discarded |
| `BAO_CLIENT_CERT`, `BAO_CLIENT_KEY`, `BAO_CLIENT_CERT_BYTES`, `BAO_CLIENT_KEY_BYTES` | Client certificate presented to OpenBao | Environment, unless `openbao.tls_cert_file` and `openbao.tls_key_file` are set. `openbao.tls_ca_file` on its own leaves the environment's client certificate in place |
| `BAO_SKIP_VERIFY` | Turns off verification of the OpenBao server's certificate | **Environment, always.** No `vx-cadno` setting turns verification back on, so this wins even when `openbao.tls_ca_file` is set |
| `BAO_TLS_SERVER_NAME` | Server name sent in TLS SNI and checked against the OpenBao certificate | Environment; no `vx-cadno` setting |
| `BAO_HTTP_PROXY`, `BAO_PROXY_ADDR` | Proxy every request goes through; `BAO_PROXY_ADDR` takes precedence if both are set | Environment; no `vx-cadno` setting |
| `BAO_MAX_RETRIES` | Retries after a 5xx response (default 2) | Environment; no `vx-cadno` setting |
| `BAO_RATE_LIMIT` | Limit on the request rate, enforced in the client | Environment; no `vx-cadno` setting |
| `BAO_SRV_LOOKUP` | Resolves the server through DNS SRV records when `openbao.addr` has no port | Environment; no `vx-cadno` setting |
| `BAO_DISABLE_REDIRECTS` | Stops the client following a redirect from OpenBao | Environment; no `vx-cadno` setting |
| `BAO_NAMESPACE` | Namespace sent with every request, so the auth mount, the Transit mount and the key are all looked up inside it | Environment; no `vx-cadno` setting |
| `BAO_TOKEN` | The client's initial token | AppRole and Kubernetes auth: the environment, until the first login. The token is sent as the `X-Vault-Token` header of that login request, then replaced by the token the login returns. Token auth: `vx-cadno`, because `openbao.token_file` is loaded before the first request, so this is never sent |
| `BAO_WRAP_TTL` | Asks OpenBao to response-wrap every response; read on every request | Environment. The signer does not unwrap responses, so expect login or signing to fail while it is set |

The client library also declares `BAO_MFA` and `BAO_TOKEN_PATH`, but the
client `vx-cadno` builds does not read them. Below the client library, Go's
standard `HTTPS_PROXY`, `HTTP_PROXY` and `NO_PROXY` apply when no
`BAO_*` proxy is set, and `SSL_CERT_FILE` and `SSL_CERT_DIR` change the system
trust store.

At startup, when it builds the client, `vx-cadno` logs which of these
variables are in effect, by name only, because `BAO_TOKEN` and the
certificate variables can hold secrets:

- a separate `WARN` line, beginning `OpenBao server certificate verification
  is OFF`, when `BAO_SKIP_VERIFY` (or `VAULT_SKIP_VERIFY`) has turned off
  server certificate verification, since the connection it affects carries
  the login credentials and the token that signs with the CA key;
- a `WARN` line for each other variable in effect, saying what it changes and
  which `openbao` setting, if any, it overrides. A variable with no
  `vx-cadno` equivalent, such as `BAO_NAMESPACE`, still warns: it changes
  where the signer's requests go or how they are trusted, and nothing in
  `vx-cadno`'s own configuration shows it;
- an `INFO` line for each variable that is set but superseded by `vx-cadno`'s
  configuration, so a variable that seems to be ignored can be explained.

A clean environment logs none of these. The lines appear once each time the
process holding the OpenBao client starts, and are not repeated when it logs
in to OpenBao again. If a variable stops the client being built at all, such
as a `BAO_CLIENT_CERT` without `BAO_CLIENT_KEY`, the startup error lists the
variables that were set, again by name only. When the failure is a proxy or
agent address from the environment that does not parse as a URL, the error
names that variable and withholds the address, since it may carry a password.

## Running under an external root CA

By default vx-cadno generates a self-signed root CA certificate and issues
everything from it. Its CA certificate can instead be an *intermediate*, signed
by an external root — an OpenBao PKI mount, an offline root, or any other CA —
while its private key stays in Transit and is never exportable.

Two subcommands on the `vx-cadno` binary do this. They read the config file
(`/etc/vx-cadno/config.yaml` unless `--config` says otherwise) and the
`VX_CADNO_*` environment variables, but not the server's storage or
key-provider flags. If the running server is configured by flags, put the same
settings in the file or the environment first, or the commands can reach a
different key or storage backend. Each command prints the storage backend, key
provider and cadir it resolved, before it acts.

### 1. Create the key and request a certificate

```console
$ vx-cadno csr --hostname puppet.example.com --create-key --out ca-request.pem
Using config file: /etc/vx-cadno/config.yaml
Storage backend: postgres; CA key provider: openbao; cadir: /etc/puppetlabs/puppet/ssl/ca
The CA key has no certificate, so vx-cadno will refuse to start until
'vx-cadno import-ca-cert' installs the chain the parent signs.
Certificate signing request written to ca-request.pem
```

`--create-key` creates `transit/keys/<openbao.key_name>` when it does not exist.
Omit it if you provisioned the key out of band, which is the recommended path —
see [Provisioning the Transit key](#provisioning-the-transit-key). It never
replaces a key that already exists.

The request carries the same subject vx-cadno would otherwise self-sign, built
from `hostname` and any `ca_subject_*` settings. If a CA certificate already
exists its encoded subject is reused byte for byte instead, so re-issuance
reproduces the established name exactly.

### 2. Sign it with the parent

Whatever your root is. With an OpenBao PKI mount:

```console
$ bao write -format=json pki-root/root/sign-intermediate \
    csr=@ca-request.pem \
    format=pem_bundle \
    ttl=43800h | jq -r '.data.certificate' > signed.pem
$ bao read -format=json pki-root/cert/ca | jq -r '.data.certificate' > root.pem
$ cat signed.pem root.pem > signed-chain.pem
```

The bundle must be **nearest first**: the CA certificate itself, then each
issuer, ending with the self-signed root. A partial chain is rejected — without
the root nothing can verify the root's CRL, which is what agents need for
full-chain revocation checking.

### 3. Install the chain

```console
$ vx-cadno import-ca-cert --cert-bundle signed-chain.pem
Imported CA certificate "Puppet CA: puppet.example.com" (2 certificates in chain)
```

The key material never leaves Transit. Instead the command proves the
certificate binds the key Transit holds, refusing the import otherwise — a
certificate vx-cadno could not sign under would leave every issuance failing.

The bundle must contain only certificates. One carrying a private key is
rejected outright: the CA certificate is stored world-readable and served
unauthenticated at `GET /certificate/ca`, so a key stored with it would be
published. Only the `CERTIFICATE` blocks are stored; other blocks and PEM
commentary are dropped.
`bao write pki/intermediate/generate/exported ... format=pem_bundle` produces
a bundle that carries a private key.

#### Transit will not hold the CA certificate alongside its key

`transit/keys/<openbao.key_name>/set-certificate` will not take a CA
certificate, so it cannot record which certificate belongs to the key OpenBao
is holding. The error does not explain itself:

```text
certificate in the first element is not a valid leaf certificate
```

The endpoint exists for end-entity certificates. It rejects any chain whose
first element carries `basicConstraints` with `CA:TRUE` — which every CA
certificate does, including the one your parent has just signed. There is no
parameter that relaxes it.

The consequence is worth stating plainly, because nothing surfaces it: **a
Transit-backed CA has no record inside OpenBao of which certificate its key
belongs to.** Transit holds the key, vx-cadno's storage backend holds the
certificate, and the only thing tying them together is whatever you wrote down.
Keep `signed-chain.pem` somewhere durable and off the cluster. `import-ca-cert`
will reinstall it, and proves the binding when it does — but only if you still
have the file.

### The server will not start between steps 1 and 3

This is by design and is worth expecting. After `csr --create-key` the key
exists but storage has no CA certificate, and `Init` refuses to bootstrap over
that state: doing so would replace the key your parent CA is in the middle of
signing, and the chain that came back could then never be imported. The
Deployment will crash-loop with

```
a CA key already exists at the configured key provider but the CA certificate is missing
```

until `import-ca-cert` completes. Run the two steps together, or scale the
Deployment to zero while you do.

This applies to every `ca_key_provider`, not only Transit — with the default
`file` provider the message names storage instead.

**Running the two commands in Kubernetes.** Scaling the Deployment to zero
removes the very thing the commands authenticate with: under
`auth_method: kubernetes` the credential is the pod's own projected
ServiceAccount token, and the configuration comes from the pod's mounts. Run
them from a one-shot Job carrying the same ServiceAccount, image and mounts as
the Deployment. In order:

1. Record the version the Deployment is running, then scale it to zero.
2. Make the `cadir` volume writable by uid 65532.
3. Run `csr` as a Job (manifest below).
4. Extract the request from `kubectl logs` and have the parent sign it.
5. Run `import-ca-cert` as a second Job, with the signed chain mounted.
6. Scale the Deployment back up.

Three details are easy to get wrong. The config must land where the command
looks for it — `/etc/vx-cadno/config.yaml`, unless you pass `--config` or set
`VX_CADNO_CONFIG`. Setting `args:` replaces the image's `CMD`, so any `--cadir`
it supplied is gone and the config file (or a flag) has to provide it. And the
request has to outlive the pod, so write it somewhere that survives: a
PersistentVolumeClaim, or stdout, which `kubectl logs` can retrieve after the
Job completes.

Pin the Job to the version the Deployment was actually running rather than to
its tag; [reading the version back off a floating tag](operator-cli.md#reading-the-version-back-off-a-floating-tag)
has how to recover it, and warns that it is much harder once the Deployment has
already been scaled down.

```yaml
apiVersion: batch/v1
kind: Job
metadata:
  name: vx-cadno-csr
spec:
  template:
    spec:
      restartPolicy: Never
      serviceAccountName: vx-cadno          # the same one the Deployment uses
      containers:
        - name: csr
          image: ghcr.io/voxpupuli/vx-cadno:1.2.3   # the version it was running, not its tag
          # No --out: the request goes to stdout, so it survives the pod. Logs
          # go to stderr and kubectl merges the two streams, so extract the
          # block rather than redirecting wholesale:
          #   kubectl logs job/vx-cadno-csr \
          #     | sed -n '/BEGIN CERTIFICATE REQUEST/,/END CERTIFICATE REQUEST/p'
          # logfile does not apply here: these subcommands write their progress
          # messages to stderr unconditionally, so extract the block rather than
          # relying on a quiet stream.
          # No --create-key: this assumes the Transit key was provisioned out
          # of band, the recommended path, and the Job runs under the
          # Deployment's own ServiceAccount, whose policy deliberately leaves
          # out update on transit/keys, which is what creating a key needs. Add
          # the flag only if you must create the key here, and grant update for
          # the duration of the Job alone --
          # leaving it on the steady-state policy widens the credential the
          # running vx-cadno holds to key creation for good.
          args: ["csr"]
          volumeMounts:
            - { name: config, mountPath: /etc/vx-cadno }
            # Only needed on the filesystem backend, which keeps the CA
            # certificate in the cadir: csr reads it from there to reproduce an
            # established subject. It must be the same volume the Deployment
            # uses, or the Job reads an empty ephemeral layer, not the store.
            # The key is not in play here -- under ca_key_provider: openbao it
            # lives in Transit, and only the default file provider would put it
            # in the cadir.
            - { name: cadir, mountPath: /etc/puppetlabs/puppet/ssl/ca }
      volumes:
        - { name: config, configMap: { name: vx-cadno } }   # key: config.yaml
        - { name: cadir, persistentVolumeClaim: { claimName: vx-cadno } }
```

The images run with uid and gid 65532. The `cadir` PVC has to be writable by that
uid for the `import-ca-cert` step below, which a freshly provisioned PVC is not:
most CSI drivers hand it over owned by `root:root`. Set
`securityContext.fsGroup: 65532` on this Job's pod spec, and on the Deployment
that shares the claim. See [the runtime
user](container-images.md#runtime-user) for the full contract.

The second step is the same Job with the signed chain mounted in and
`args: ["import-ca-cert", "--cert-bundle", "/in/signed-chain.pem"]`, the chain
supplied as a Secret or ConfigMap mounted read-only at `/in`.

Anywhere with equivalent OpenBao credentials and the same configuration works
just as well; the Job is only the most direct way to get them.

### Re-issuing the CA certificate later

The procedure below re-issues the CA certificate: a new certificate, under a new
parent or a longer validity, **bound to the same key**. It does not rotate the
key. Neither `csr` nor `csr --create-key` can: both return the existing key
untouched, and the Transit provider refuses to generate over a populated key
slot. Rotating the CA key means provisioning a new key out of band and treating
the result as a new CA, with every issued certificate reissued under it.

If the Transit key has already been rotated in place, the same procedure binds
the CA certificate to the latest key version: `csr` signs with that version and
keeps the subject, and `import-ca-cert --force` carries the stored CRL's
revocations over. Every certificate issued under the previous version stops
verifying against the new CA certificate and must be reissued.

Re-issuance needs an ordered procedure, because `--force` re-signs the stored
CRL and every replica caches the CA certificate for its process lifetime.

> **Stop vx-cadno after step 1 and before step 2, on any backend.** `--force` is a read-modify-write
> spanning the certificate and the CRL, and it takes the bootstrap and CRL locks
> to keep a concurrent revocation from being lost. On `filesystem` and `sqlite`
> this is not advice you can weigh up: those backends support one running
> instance, so the command is refused outright while a server holds the store,
> naming the process that holds it. On the backends that do coordinate across
> nodes the command can run, but the import is a read-modify-write over the
> certificate and CRL that no lock covers end to end, so one racing issuance can
> still interleave with it. Stopping vx-cadno is a one-line step; the import
> is not the place to economise. See [running a second process against a live
> store](storage-backends.md#running-a-second-process-against-a-live-store).

1. While vx-cadno is still running, keep a copy of the bundle you are about to
   replace:
   `curl -sk https://<ca>/puppet-ca/v1/certificate/ca > ca-bundle.backup.pem`.
   `--force` overwrites it in storage and vx-cadno retains no copy, so this is
   the only rollback you will have. A bundle that passes every check can still
   be the wrong one — wrong parent, wrong validity — and rolling back is then
   `import-ca-cert --cert-bundle ca-bundle.backup.pem --force` plus a restart.
2. `vx-cadno csr --out ca-request.pem`, and have the parent sign it.
3. `vx-cadno import-ca-cert --cert-bundle signed-chain.pem --force`.
4. Restart every replica. The CA certificate is read once at startup, so an
   unrestarted replica will keep using the old one.

When [`ca_cert_file`](storage-backends.md#ca-certkey-as-local-files) mounts the
certificate read-only — a Kubernetes Secret, for example — storage cannot be
written directly. Follow steps 1 and 2, then do this instead of steps 3 and 4:

1. Validate the bundle and write it to a file:
   `vx-cadno import-ca-cert --cert-bundle signed-chain.pem --out validated-chain.pem`.
2. Load that file into the Secret.
3. Restart every replica.
4. Run `vx-cadno-ctl reissue-crl` to bring the CRL under the new certificate.

`--out` and `--force` are mutually exclusive for that reason: `--out` writes no
CRL, and moving the CRL to a certificate that is not yet installed would leave
vx-cadno serving a CRL that does not match its CA certificate.

## Token lifecycle

`vx-cadno` proactively renews its OpenBao token before it expires, and
re-authenticates from source credentials — re-reading the AppRole
`secret_id` file, the token file, or the projected ServiceAccount JWT —
whenever renewal itself fails (the token hit its `max_ttl`, was revoked
out-of-band, or OpenBao restarted and lost the lease). A Transit `sign`
request that hits a `403` triggers the same re-authentication immediately,
rather than waiting for the background renewal check, so a revoked token is
recovered from within a single retried request.

How the token is kept valid, and what a failure leads to:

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
stateDiagram-v2
  state "Token in use" as Valid
  state "Logging in" as Login
  state "Login failed" as Failed
  [*] --> Login: startup
  Login --> Valid: accepted
  Valid --> Valid: renewed in the background
  Valid --> Login: renewal fails or its window closes
  Valid --> Login: 403 when signing, 30 s or more since last login
  Valid --> Valid: 403 sooner than that, request fails
  Login --> Failed: login fails after startup
  Failed --> Login: retried in the background
  Valid --> [*]: shutdown
```

That request-path re-authentication is rate-limited: it only logs in if the
previous login attempt was at least 30 seconds ago. Inside that window the
request fails with its `403` and an error saying re-authentication was
throttled, rather than waiting. This stops a `403` that a new login cannot
cure, such as a policy that no longer grants Transit access, from turning every
signing attempt into a login against OpenBao and an entry in its audit log.
When concurrent requests are refused with the same token, only one of them logs
in.

On shutdown, `vx-cadno` revokes the token it currently holds, if it logged in
for it with AppRole or Kubernetes auth, so a stopped or replaced process does
not leave that token usable for the rest of its TTL. Tokens replaced earlier by
a re-login are not revoked; they expire with their own TTL.

Revocation uses
`auth/token/revoke-self`, and renewal uses `auth/token/renew-self`, both of
which OpenBao's built-in `default` policy grants. If your role sets
`token_no_default_policy`, grant `update` on both paths in the role's policy.
Without `renew-self` the token is never renewed, and `vx-cadno` logs in again
about once per token TTL; without `revoke-self` the token stays valid until it
expires. A revocation that fails or takes more
than 2 seconds is logged as a warning and does not delay shutdown further. A
token read from `openbao.token_file` is never revoked: it belongs to whoever
issued it, and may be shared with other processes. Nor is a batch token, from a
role that sets `token_type=batch`: OpenBao cannot revoke one, so it is left to
expire.

The projected ServiceAccount JWT is read from disk on every login attempt
rather than cached across the process lifetime: Kubernetes bound
ServiceAccount tokens are short-lived (default 1 hour) and kubelet rewrites
the token file in place before it expires, so each re-authentication picks
up the current token.

## Performance and outage behaviour

Choosing `ca_key_provider: openbao` moves every CA-key signing operation from a
local in-memory key to a network round trip to OpenBao, and puts OpenBao's
availability directly on vx-cadno's critical path. This changes vx-cadno's
failure and throughput profile; plan for it:

- **OpenBao must be reachable at startup.** If OpenBao is down when
  `vx-cadno` boots, the initial login fails and the process exits rather
  than starting without a key it can sign with. In the isolated-signer
  deployment this is the signer child failing to come up.
- **Signing fails while OpenBao is unreachable.** An in-flight issuance whose
  Transit `sign` call cannot reach OpenBao returns an error to the requesting
  agent; the background loop keeps trying to re-authenticate on roughly a
  5-second cadence, so vx-cadno recovers on its own once OpenBao comes back,
  without a restart. Nothing is queued or retried on the agent's behalf.
- **Throughput serialises at roughly one OpenBao round trip per certificate.**
  Issuance holds a process-wide lock across the signing call, so under
  a large Puppet check-in burst certificates are signed one OpenBao round trip
  at a time rather than in parallel. For most fleets this is fine; if you
  issue at very high rates, keep OpenBao close (network-wise) and sized for the
  request rate.
- **OCSP signs against the same backend, and it does not serialise.** The
  serialisation above is a property of *issuance*, not of every signature. The
  OCSP responder signs outside that process-wide lock, so concurrent
  OCSP requests produce concurrent Transit `sign` calls against the same
  backend that issuance uses. This applies only while
  [`enable_ocsp`](configuration.md#serving-ocsp) serves the responder, which
  is off by default. Two consequences worth planning for:

  - `/ocsp` is **unauthenticated**, and its rate limit (`ocsp_rate_limit`, 300
    a minute by default) is per client address and per replica, so vx-cadno
    bounds what one address can make each replica sign but not the total
    across many addresses or replicas. A response that
    misses the cache signs, and an RFC 8954 nonced request misses on every
    request.
  - OCSP load and issuance load land on one OpenBao, so a burst of the first
    can consume capacity the second needs. Size and place OpenBao for the sum,
    and if `/ocsp` is exposed to untrusted clients consider fronting it with a
    cache or a proxy-level rate limit.

  Within one process, `ca_signing_concurrency` bounds concurrent signatures
  across all addresses; the bullet below says why you should set it explicitly
  here rather than take its default.
- **A stalled backend cannot pin vx-cadno indefinitely.** Each signing round
  trip is bounded by the OpenBao client's fixed 10-second login timeout,
  roughly twice that (about 20 seconds) in the worst case where a
  re-authentication waits on a login already in progress, so a hung Transit
  backend fails that request and releases the lock rather than wedging all
  issuance forever.
- **Set `ca_signing_concurrency` explicitly.** See
  [bounding CA-key signing](configuration.md#bounding-ca-key-signing).

  - The bound on concurrent CA-key signatures defaults to `max(4, GOMAXPROCS)`,
    derived from *this host's* CPU count — a number with no relationship to what
    your Transit key can sustain, especially where other consumers share it. Set
    it to that key's capacity.
  - The bound is per process, so N replicas permit N × the limit against one
    shared key; size it against your replica count too.
  - Leaving it unset here logs a warning at startup naming the derived value,
    because a CPU-derived ceiling is the wrong shape for a signer reached over
    the network — it is not an error, but it is almost certainly not the number
    you want.

  This matters most on `/ocsp`, which is unauthenticated and signs on a cache
  miss: it is the one path where a caller you did not authorise decides how many
  Transit requests you make. Requests over the limit are refused with RFC 6960
  `tryLater` and counted in `vx_cadno_ca_signing_shed_total`.

In short, `ca_key_provider: openbao` makes OpenBao's availability and HA a
hard dependency of vx-cadno's availability. This is the intended trade-off —
the key never touching the vx-cadno host — but it is a real operational change
from local-key custody, where vx-cadno can sign with no external dependency at
all.

## Troubleshooting and monitoring

- **vx-cadno won't start, logs "initial OpenBao login failed".** OpenBao is
  unreachable, the credential is wrong or expired, or the auth role refuses the
  login. Check connectivity to `openbao.addr`, and that the `secret_id`, token
  or JWT file is present and current. Check the startup
  log for `OpenBao client setting taken from the environment` lines too:
  `BAO_AGENT_ADDR`, `BAO_NAMESPACE` and `BAO_WRAP_TTL` (or their `VAULT_*`
  spellings) can each cause this; see
  [OpenBao client environment variables](#openbao-client-environment-variables).
- **Startup fails with `reading transit key "<name>"`.** The login succeeded,
  but the key could not be read. Check that the role or token carries the
  [scoped policy above](#create-a-policy-scoped-to-that-key), which grants
  `read` on `transit/keys/<key_name>`.
- **Startup fails with "does not match" / key-rotation errors.** The Transit
  key's public component no longer matches the stored CA certificate — see
  [Key rotation detection](#key-rotation-detection). Point at the correct
  `key_name`, or reissue the CA certificate to match by following
  [Re-issuing the CA certificate later](#re-issuing-the-ca-certificate-later).
  If `key_name` is right and the key was rotated in place, vx-cadno uses the
  latest version and no setting selects an earlier one, so reissue. Every
  certificate issued under the previous version must then be reissued too.
- **Issuance intermittently fails with `403`.** The token was revoked or hit
  its `max_ttl`; `vx-cadno` re-authenticates and retries automatically, so
  transient `403`s that recover are expected. Persistent `403`s point at a
  policy or role problem, or a `secret_id` or token that can no longer be renewed at
  the source. While one persists, most issuance errors say re-authentication
  was throttled: `vx-cadno` logs in again at most once every 30 seconds for
  a `403`. See [token lifecycle](#token-lifecycle).
- **What to monitor.** Because OpenBao availability is now on vx-cadno's
  critical path:

  - Alert on OpenBao reachability and health from the vx-cadno hosts, and on
    certificate-issuance error rates.
  - Watch OCSP request rates too, if `/ocsp` is reachable by untrusted clients:
    those signatures hit the same backend and are not serialised, so they can
    crowd out issuance without issuance itself looking abnormal until it starts
    failing.
  - Three vx-cadno metrics cover exactly this: `vx_cadno_ca_signing_in_flight`
    against `vx_cadno_ca_signing_limit` shows how close the shared bound is to
    saturation, and `vx_cadno_ca_signing_shed_total` rising means OCSP requests
    are being refused at it. Sustained shedding while Transit has capacity to
    spare means `ca_signing_concurrency` is set below what this deployment
    needs.
  - Watch the OpenBao side too — vx-cadno's metrics show contention for the
    bound, not the health of the backend behind it.
  - Alert on
    [`vx_cadno_openbao_authenticated`](metrics.md#openbao-transit-session) at
    `0`, as `VxCadnoOpenBaoUnauthenticated` in the shipped
    [mixin](../mixin/README.md) does after five minutes: the signer's most
    recent login failed, so the source credential can no longer authenticate,
    and it needs operator attention before the current token lease runs out.
    The signer's `OpenBao re-authentication failed` error in the `vx-cadno`
    logs carries the cause.
  - A signer that has stopped answering leaves the gauge absent rather than
    `0`; `VxCadnoSignerUnresponsive` is the alert for that.

## Key rotation detection

The CA certificate's public key and the Transit key's public key have to
match — if they diverge, certificates signed going forward will not verify
against the CA certificate clients already trust. `vx-cadno` checks for
this in two places:

- **At startup**, when the CA certificate and the Transit key are both
  loaded: if they don't match, `vx-cadno` refuses to start rather than
  silently signing with a key that doesn't correspond to the trusted CA
  certificate.
- **On every certificate issuance**, signing re-verifies the signature the
  Transit key returned against the CA certificate's public key before the
  certificate is persisted or returned.

  - If someone rotates the key directly at OpenBao
    (`bao write -f transit/keys/<name>/rotate`) while `vx-cadno` is already
    running, the next issuance signs with the new key, that signature no longer
    verifies against the trusted CA certificate, and the request fails with an
    error instead of returning a certificate that would silently fail
    verification later.
  - The check adds no extra OpenBao round trip — it reuses the signature from
    the signing request itself.

This works the same way whether or not key isolation (the isolated
`vx-cadno [signer]` process) is in use.

To rotate the CA key, provision a new key and treat the result as a new CA —
see [Re-issuing the CA certificate
later](#re-issuing-the-ca-certificate-later) — rather than rotating it in place
underneath a running vx-cadno. `vx-cadno-ctl import` cannot install
a CA certificate under Transit: it requires a `--private-key` a Transit-held key can
never yield, and refuses with a message naming `vx-cadno import-ca-cert`
instead.

## Process isolation

The isolated-signer deployment (the default; see the
[OpenBao Transit-engine key custody](ca-key-security.md#openbao-transit-engine-key-custody)
discussion) keeps working unchanged in OpenBao
mode: the OpenBao client and its token live inside the isolated
`vx-cadno [signer]` child process, exactly where a local private key lives
today.

An OpenBao token scoped to `sign`+`read` on one Transit key is still a
credential capable of signing arbitrary certificates with the CA key, so
it gets the same process isolation a local key would. The frontend process
is unaffected either way — it talks to the signer the same way whether the
signer holds a local key or an OpenBao client.

The launcher withholds every
`BAO_*` and `VAULT_*` variable, which the OpenBao client library reads for
itself, from the frontend. The `VX_CADNO_OPENBAO_*` settings
[above](#configuration) still reach it, because the frontend reads its
configuration from `VX_CADNO_*`; the token, secret ID and Kubernetes JWT among
them are file paths, not the credentials themselves.

`--single-process` disables that isolation (as it does for local keys):
the one process authenticates to OpenBao and holds the resulting token
itself.

The launcher passes each child its socketpair end on **fd 3** and the read end of
a pre-shared-key pipe on **fd 4**, replacing whatever those numbers held, so a
descriptor that a wrapper script, systemd unit or process supervisor leaks there
is harmless in the default topology. It matters only when you run a role process
by hand with `VX_CADNO_ROLE` set: do not leave a descriptor open at either
number then — see [process isolation](ca-key-security.md#process-isolation).
This is unchanged by OpenBao mode.
