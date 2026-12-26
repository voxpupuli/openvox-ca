# OpenBao Transit-engine CA key

For operators who want OpenBao to hold vx-cadno's CA key. Back to the
[README](../README.md).

By default `vx-cadno` holds the CA private key itself: as a local PEM file
(optionally encrypted at rest, see [CA key security](ca-key-security.md#ca-key-encryption-at-rest))
or, in the isolated-signer deployment, inside a separate, isolated
`vx-cadno [signer]` child process.

With `--ca-key-provider openbao` the key never exists inside any `vx-cadno`
process at all. Instead it lives in an
[OpenBao](https://openbao.org/) **Transit secrets engine**, and `vx-cadno`
only ever sends OpenBao a digest to sign, getting a signature back.

Every other storage backend (filesystem, etcd, redis or Valkey, sqlite,
postgres, mysql) keeps working exactly as documented in
[storage backends](storage-backends.md). OpenBao only ever supplants **key
custody**: the CA certificate, CSRs, issued certificates, the CRL, and the
inventory are still read and written through whichever storage backend you
have configured. Set `openbao.key_name` and the rest of the `openbao.*`
settings below alongside your existing `storage_backend` config, which does not
need to change.

## Vault compatibility

This integration is built against and tested with OpenBao specifically,
against current OpenBao releases. It should also work against HashiCorp
Vault. OpenBao is a fork of Vault and remains wire-compatible with its
Transit engine, AppRole and Kubernetes auth methods, and Go client API.
However, Vault is not part of the test matrix, so this has not been actively
verified. Compatibility bug reports (and fixes) for Vault are welcome.

## Provisioning the Transit key

Who creates the key depends on who signs the CA certificate. `vx-cadno` refuses
to start when the Transit key exists but its storage holds no CA certificate: it
cannot tell a new key from one whose certificate has been lost. It therefore
cannot sign its own CA certificate with a key you created in advance.

| CA certificate | What to do |
| --- | --- |
| Self-signed by vx-cadno, the default | Do not create the key. Create the policy and the role below, then [let vx-cadno create the key](#let-vx-cadno-create-the-key) and narrow the policy afterwards |
| Signed by an external root | [Create the key](#create-the-key) in advance, then follow [running under an external root CA](openbao-transit/external-root.md) before the first start |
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

`exportable` and `allow_plaintext_backup` already default to `false`. Setting
them explicitly is a reminder that the point of this integration is that the key
never leaves OpenBao, so don't turn either of these on.

To bring existing CA key material into OpenBao instead of generating a fresh
key, see `bao write transit/keys/<name>/import` (BYOK) in OpenBao's own
documentation. That is an OpenBao-side operation, not a vx-cadno one.

> **Disaster recovery: read before you rely on this in production.** With
> `exportable=false` and `allow_plaintext_backup=false` (recommended above), a
> freshly generated key exists **only** inside OpenBao and cannot be exported
> or plaintext-backed-up by design. OpenBao's own snapshot/HA therefore becomes
> the sole recovery path for your CA private key. If OpenBao's storage is lost
> and not restored from an OpenBao snapshot, the CA key is
> **permanently unrecoverable** and every agent must be re-bootstrapped against
> a new CA. Treat OpenBao's own backups and high availability as a hard
> requirement here, not an optional extra.
>
> If you would rather retain an independent recovery copy of the CA key,
> generate it outside OpenBao and bring it in via BYOK/import (above) instead of
> letting OpenBao generate it. The trade-off is that the key will have existed
> outside OpenBao at import time. An imported key also needs a CA certificate made for it, put into
> vx-cadno's storage before the first start with
> [`import-ca-cert`](openbao-transit/external-root.md#3-install-the-chain).
> Without one, vx-cadno refuses to start, as it does for any key created in
> advance.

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
policy, which lets the token renew and revoke itself (see
[token lifecycle](openbao-transit/operations.md#token-lifecycle)). It deliberately leaves out creating the
key, which [the first start of a self-signed
deployment](#let-vx-cadno-create-the-key) needs in addition.

### Bind the policy to a Kubernetes role

This assumes the `kubernetes` auth method is already enabled and configured
with your cluster's API address and CA certificate. That part is generic
OpenBao and Kubernetes setup; see OpenBao's own Kubernetes auth documentation
for it.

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

This assumes the `approle` auth method is already enabled. See OpenBao's own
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

`vx-cadno` re-reads this file on every login, so to rotate the `secret_id`,
rewrite the file. No restart is needed.

Set `secret_id_ttl` and `secret_id_num_uses` on the role to match your own
secret_id rotation practice. No single default is right for every environment,
so they're left unset (unlimited) above.

### Point vx-cadno at the key

Configure vx-cadno with `openbao.key_name: vx-cadno` and the settings for your
auth method (see [Configuration](#configuration)). `ca_key_algo` and
`ca_key_size` apply only to a key that vx-cadno creates: a key you created keeps
the type you gave it. At steady state the OpenBao policy stays scoped to signing
with and reading that one key.

`vx-cadno-ctl setup` has no part in this. It creates a CA certificate and a key
file in a local directory, and reads neither vx-cadno's configuration nor the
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

Deleting it cannot be undone. For alternatives, see [with the CA key at a
provider](storage-backends/ca-files.md#with-the-ca-key-at-a-provider).

## Configuration

Every OpenBao-specific setting lives under a top-level `openbao:` YAML key.
Flags and environment variables use an `--openbao-*` / `VX_CADNO_OPENBAO_*`
prefix instead, since there's no flat-file nesting for those.

| Config key | Environment variable | CLI flag | Description |
| --- | --- | --- | --- |
| `ca_key_provider` | `VX_CADNO_CA_KEY_PROVIDER` | `--ca-key-provider` | `file` (default) or `openbao` |
| `openbao.addr` | `VX_CADNO_OPENBAO_ADDR` | `--openbao-addr` | OpenBao server address as a full URI, including scheme and port, e.g. `https://openbao.example.com:8200`. `http://` is also accepted for a plain-HTTP listener in development only. Never use it against a non-loopback or production OpenBao, because the client token and all signing traffic then cross the network in cleartext |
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

> Running as a systemd service? See [running under systemd](systemd.md) for the shipped unit. The `role_id` and `secret_id` files below are re-read on every login, so rotating them needs neither a reload nor a restart.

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
the CA key. Like the AppRole `secret_id` file and the encryption passphrase
file, it must be owned by the user `vx-cadno` runs as and mode `0600`.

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

This is the simplest method to set up. The cost is that something else must
keep the token's underlying credential rotated or renewed at the source (a
periodic `bao token create` against a role, a secrets-management pipeline,
etc.). `vx-cadno` itself still renews the token's lease proactively and re-reads
the file if it ever needs to fully re-authenticate (see
[token lifecycle](openbao-transit/operations.md#token-lifecycle)). It cannot
mint a *new* underlying credential if the one in the file is permanently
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

No Vault or OpenBao Agent sidecar, injector, or init container is required. The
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
every variable the client reads and which side wins
([how it is kept complete](development/design-notes.md#enumeration-of-openbao-environment-variables)).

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
  server certificate verification. The connection it affects carries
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
variables that were set, again by name only.

When the failure is a proxy or
agent address from the environment that does not parse as a URL, the error
names that variable and withholds the address, since it may carry a password.

<a id="1-create-the-key-and-request-a-certificate"></a>
<a id="2-sign-it-with-the-parent"></a>
<a id="3-install-the-chain"></a>
<a id="transit-will-not-hold-the-ca-certificate-alongside-its-key"></a>
<a id="the-server-will-not-start-between-steps-1-and-3"></a>
<a id="re-issuing-the-ca-certificate-later"></a>

## Running under an external root CA

Creating the key, having the parent sign it, and installing the chain. See
[Running under an external root CA](openbao-transit/external-root.md).

## Token lifecycle

How the OpenBao token is renewed, replaced and revoked. See
[Token lifecycle](openbao-transit/operations.md#token-lifecycle).

## Performance and outage behaviour

What each signature costs, and what happens when OpenBao is down. See
[Performance and outage behaviour](openbao-transit/operations.md#performance-and-outage-behaviour).

## Troubleshooting and monitoring

Symptoms, their causes, and what to watch. See
[Troubleshooting and monitoring](openbao-transit/operations.md#troubleshooting-and-monitoring).

## Key rotation detection

What happens when the Transit key is rotated. See
[Key rotation detection](openbao-transit/operations.md#key-rotation-detection).

## Process isolation

The isolated-signer deployment (the default) keeps working unchanged in OpenBao
mode. The OpenBao client and its token live inside the isolated
`vx-cadno [signer]` child process, exactly where a local private key lives
today. See
[OpenBao Transit-engine key custody](ca-key-security.md#openbao-transit-engine-key-custody).

An OpenBao token scoped to `sign`+`read` on one Transit key is still a
credential capable of signing arbitrary certificates with the CA key, so
it gets the same process isolation a local key would. The frontend process
is unaffected either way. It talks to the signer the same way whether the
signer holds a local key or an OpenBao client.

The launcher withholds every
`BAO_*` and `VAULT_*` variable, which the OpenBao client library reads for
itself, from the frontend. The `VX_CADNO_OPENBAO_*` settings
[above](#configuration) still reach it, because the frontend reads its
configuration from `VX_CADNO_*`; the token, secret ID and Kubernetes JWT among
them are file paths, not the credentials themselves.

That does not stop code running in the frontend from reaching those credentials.
Both processes run as the same user, so it can read the files and sign with the
key, although it cannot copy the key out of OpenBao. See [what the split does not
cover](ca-key-security.md#what-the-split-does-not-cover).

`--single-process` disables that isolation (as it does for local keys):
the one process authenticates to OpenBao and holds the resulting token
itself.

The launcher passes each child its socketpair end on fd 3 and the read end of
a pre-shared-key pipe on fd 4, replacing whatever those numbers held. A
descriptor that a wrapper script, systemd unit or process supervisor leaks there
is therefore harmless in the default topology. It matters only when you run a
role process by hand with `VX_CADNO_ROLE` set. Do not leave a descriptor open at
either number then (see
[process isolation](ca-key-security.md#process-isolation)). This is unchanged by
OpenBao mode.
