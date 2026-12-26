# Configuring the server

For operators setting up or running vx-cadno; back to the [README](../README.md).

This is the full configuration reference for the `vx-cadno` server. For the
operator CLI, see [operator CLI (`vx-cadno-ctl`)](operator-cli.md). It also
covers the offline subcommands that run on the `vx-cadno` binary itself
against this configuration:

- `csr` and `import-ca-cert`, for running under an external root CA with any
  `ca_key_provider`;
- `generate`, for minting a certificate with no running server;
- `rebuild-inventory-hmac`, for re-asserting inventory integrity when vx-cadno
  will not start.

## A minimal configuration

This is enough to start vx-cadno from a release tarball or a source build, in
`/etc/vx-cadno/config.yaml`:

```yaml
cadir: /etc/puppetlabs/puppet/ssl/ca
serving_cert:
  certname: vx-cadno
  names: [vx-cadno.example.com]   # the name agents use for ca_server
  store:
    files:
      cert: /etc/vx-cadno/tls/serving_crt.pem
      key: /etc/vx-cadno/tls/serving_key.pem
```

vx-cadno creates the CA certificate and key in `cadir` if there are none, and
issues and renews its own serving certificate. The packages and container images
ship a working configuration already. Everything else has a default.

The user vx-cadno runs as must be able to create files in the directory that
holds `cert` and `key`, and the directory must already exist. Under the shipped
systemd unit that takes two things, because the unit makes only the CA directory
writable:

- a directory the `puppet` user can write to, here made with
  `install -d -o puppet -g puppet -m 0755 /etc/vx-cadno/tls`;
- a drop-in that names it, here
  `/etc/systemd/system/vx-cadno.service.d/serving-cert.conf`, followed by
  `systemctl daemon-reload`:

  ```ini
  [Service]
  ReadWritePaths=-/etc/vx-cadno/tls
  ```

Use a directory of vx-cadno's own, as here. Opening
`/etc/puppetlabs/puppet/ssl` instead would let vx-cadno write the files this
host's agent trusts; see [file export under systemd](file-export.md#under-systemd).

## Flags

| Flag | Default | Description |
| --- | --- | --- |
| `--config` | `""` | Path to YAML config file (auto-detected at `/etc/vx-cadno/config.yaml`) |
| `--cadir` | `""` | CA storage directory (keys, certs, CSRs, CRL); required via flag, env, or config |
| `--host` | `0.0.0.0` | Listen address. Write an IPv6 address in brackets, such as `[::1]` |
| `--port` | `8140` | Listen port, up to 65535; anything else refuses startup. `0` lets the kernel choose one |
| `--hostname` | `""` | CN suffix for a bootstrapped CA (`Puppet CA: <hostname>`); defaults to `puppet` when empty |
| `--autosign-config` | `""` | Autosign mode: `true`, `false`, or path to a file/executable |
| `--tls-cert` | `""` | Server TLS certificate PEM (enables HTTPS when set with `--tls-key`) |
| `--tls-key` | `""` | Server TLS private key PEM |
| `--puppet-server` | `""` | Comma-separated CNs granted admin API access (mTLS only) |
| `--puppet-server-file` | `""` | Path to a file of CNs granted admin API access (one per line; `#` comments and blank lines ignored) |
| `--client-revocation-policy` | `require` | Revocation checking for `client_ca` domains: `require`, `check` or `skip`. Scoped to foreign issuers; certificates signed by the CA certificate are always checked against its own CRL. See [trusting client certificates from another CA](#trusting-client-certificates-from-another-ca). |
| `--no-pp-cli-auth` | `false` | Disable `pp_cli_auth` extension as an admin credential **for certificates signed by the CA certificate**; require CN allow list only. It does not reach `client_ca` entries, which each carry their own `allow_pp_cli_auth` and default to off. See [trusting client certificates from another CA](#trusting-client-certificates-from-another-ca) |
| `--no-tls-required` | `false` | Allow plain HTTP on non-loopback addresses; use only behind a trusted TLS proxy or in test environments |
| `--allow-public-status` | `false` | Allow unauthenticated `GET /certificate_status`; by default this endpoint is admin-only, matching Puppet Server's shipped `auth.conf`. "Admin" means an admin CN of the trust domain that verified the client, or `pp_cli_auth` where that domain honours it. See [trusting client certificates from another CA](#trusting-client-certificates-from-another-ca) |
| `--ocsp-url` | `""` | OCSP responder URL to embed in issued certificates. Does not serve the responder; see `--enable-ocsp` |
| `--enable-ocsp` | `false` | Serve the unauthenticated OCSP responder at `/ocsp`. See [serving OCSP](#serving-ocsp) |
| `--crl-url` | `""` | CRL distribution point URL to embed in issued certificates |
| `--metrics-listen` | `""` | Address for the Prometheus exporter (e.g. `127.0.0.1:9140`); empty disables it. One that is not a host and a valid port refuses startup. See [metrics & monitoring](metrics.md) |
| `--encrypt-ca-key` | `false` | Encrypt the CA private key at rest (AES-256-GCM + Argon2id). See [CA key security](ca-key-security.md) |
| `--insecure-allow-world-readable-keys` | `false` | Start even when CA key material is readable by every local account, warning loudly instead of refusing. Treat the key as compromised if you need this |
| `--insecure-allow-unsafe-autosign-path` | `false` | Run the autosign executable even when someone other than root or vx-cadno's own user could replace it, warning instead of refusing. See [the autosign executable's path](#the-autosign-executables-path) |
| `--insecure-allow-plain-http-generate` | `false` | Let `POST /generate` return private keys when the server has no TLS, to any caller. See [server-side key generation without TLS](#server-side-key-generation-without-tls) |
| `--ca-key-passphrase-file` | `""` | Path to file containing the CA key passphrase (first line used) |
| `--csr-rate-limit` | `60` | Max CSR submissions per IP per minute on the public `PUT /certificate_request` endpoint (0 disables). Keyed and bounded as [rate limit](#rate-limit) describes |
| `--ocsp-rate-limit` | `300` | Max OCSP requests per IP per minute while `--enable-ocsp` serves `/ocsp` (0 disables). See [serving OCSP](#serving-ocsp) |
| `--rate-limit-ipv6-prefix-length` | `128` | Leading bits of an IPv6 client address that `--csr-rate-limit` and `--ocsp-rate-limit` count as one client (1-128). See [rate limit](#rate-limit) |
| `--ca-signing-concurrency` | `max(4, GOMAXPROCS)` | Max concurrent CA-key signatures across issuance, CRL re-signing and the OCSP responder (0 disables the bound) |
| `--single-process` | `false` | Disable CA key isolation (run signer and frontend in a single process) |
| `--storage-backend` | `filesystem` | Storage backend for vx-cadno's state: `filesystem`, `sqlite`, `postgres`, `mysql`, `etcd`, or `redis`. See [storage backends](storage-backends.md) |
| `--etcd-endpoints` | `""` | Comma-separated etcd endpoints (used when `--storage-backend etcd`) |
| `--etcd-key-prefix` | `/puppet-ca` | etcd key namespace for this deployment |
| `--redis-addrs` | `""` | Comma-separated Redis/Valkey addresses for direct connections (used when `--storage-backend redis`) |
| `--redis-sentinel-master-name` | `""` | Redis Sentinel primary name; set to enable Sentinel-managed failover |
| `--redis-sentinel-addrs` | `""` | Comma-separated Redis Sentinel addresses |
| `--redis-key-prefix` | `puppet-ca` | Redis key namespace for this deployment |
| `--sql-dsn` | `""` | SQL data source name (used when `--storage-backend` is `sqlite`, `postgres` or `mysql`). Do not put a password here: use `--sql-dsn-file` instead. See [keeping the database password private](storage-backends/sql.md#keeping-the-database-password-private) |
| `--sql-dsn-file` | `""` | Path to a file containing the SQL data source name (first line used). Mutually exclusive with `--sql-dsn` |
| `--ca-cert-file` | `""` | Keep the CA certificate at this local path regardless of backend |
| `--ca-key-file` | `""` | Keep the CA private key at this local path regardless of backend |
| `--ca-key-provider` | `file` | CA private key custody: `file` (default) or `openbao` (OpenBao Transit key). See [OpenBao Transit-engine CA key](openbao-transit.md) for the full `--openbao-*` flag reference |
| `--daemon` | `false` | Fork to background (not recommended in containers; incompatible with the `Type=notify` systemd unit; see [running under systemd](systemd.md)). The single-instance check runs *before* the fork, so starting a second instance against a `filesystem` or `sqlite` store fails here with a non-zero exit rather than in a child whose output is discarded |
| `--logfile` | `""` | Write JSON logs to this file instead of stderr. See [log output](#log-output) |
| `--verbosity` / `-v` | `0` | Verbosity: `0`=Info, `1`=Debug, `2`=Trace |
| `--version` | | Print the version and exit; includes commit metadata when built from a git checkout |

## Precedence

All flags except `--daemon` and `--single-process` can be set via a YAML config
file or environment variables. Precedence
(highest → lowest): **CLI flag** → **environment variable** → **config file** → **built-in default**.

That ordering applies to each setting on its own. `sql_dsn` and `sql_dsn_file`
are two settings, so neither overrides the other: setting both, from any mix of
sources, is refused at startup. See
[keeping the database password private](storage-backends/sql.md#keeping-the-database-password-private).

Key generation and CA subject options are intentionally **not** exposed as CLI flags. They are one-time bootstrap decisions that belong in a config file or environment variable. Use the config file or `VX_CADNO_CA_KEY_ALGO` / `VX_CADNO_CA_SUBJECT_*` env vars to set them.

The config file is located by checking, in order:

1. `--config /path/to/config.yaml` (explicit flag)
2. `VX_CADNO_CONFIG` environment variable
3. `/etc/vx-cadno/config.yaml` (auto-detected if the file exists)

Only a default path that does not exist means "no config file". If the file is
there but vx-cadno cannot reach it, vx-cadno refuses to start with
`reading config file /etc/vx-cadno/config.yaml` and the reason, rather than
starting on built-in defaults. A file is unreachable, for example, when vx-cadno's
user cannot enter its directory, such as a host directory mounted over
`/etc/vx-cadno` with mode 0700.
Every `vx-cadno` subcommand that reads the configuration, `healthcheck`
included, does the same.
Fix the path's permissions, or name another file with `--config` or
`VX_CADNO_CONFIG`.

## Config file

**The `.deb` and `.rpm` ship one already.** A packaged install has
`/etc/vx-cadno/config.yaml` written for it, setting `cadir`, `tls_cert`,
`tls_key` and `port: 8141`. That is enough to start without an edit. Both
formats mark it as a configuration file, so your changes survive upgrades.
Everything below applies to it. For what it sets and why 8141 rather than 8140,
see [installing from a package](systemd.md#installing-from-a-package).

The container images ship a configuration file that sets only
[`serving_cert`](#vx-cadnos-own-serving-certificate), and a file you mount over
it replaces it whole; see [running a container](container-images.md#configuring-the-container).
Release tarballs ship no configuration file at all, so there the settings below
are yours to write.

**A key vx-cadno does not recognise refuses startup**, at any depth, with its
path and line:

```text
error: parsing config file /etc/vx-cadno/config.yaml: line 12: unknown key "encrypt_ca_kye" (vx-cadno refuses keys it does not recognise rather than ignore them: correct the spelling, or remove the key)
```

Ignoring it instead would leave the setting it was meant to be at its default,
with nothing in the log to say so. The keys inside `labels` and `annotations`
are data rather than settings, and take any name. A second YAML document after
a `---` is refused for the same reason, since only the first would be read.

**A negative number refuses startup too**, from the file, the environment or a
flag, in every setting that takes a whole number. `0` is how most of them spell
"use the default". A negative used to be read the same way, so
`crl_validity_days: -5` published a 30-day CRL without a word.

The exception is `-1` in `ca_path_length`, `csr_rate_limit`, `ocsp_rate_limit`,
`ca_signing_concurrency` and `superseded_cert_revoke_after_sec`. Those spell
"use the default" as `-1`, because `0` means something else in each. Anything
lower is refused. The offline subcommands refuse a negative too, except in
`port`, `csr_rate_limit` and `ocsp_rate_limit`, which they do not use.

**Example `/etc/vx-cadno/config.yaml`:**

```yaml
cadir: /etc/puppetlabs/puppet/ssl/ca
host: 0.0.0.0
port: 8140
hostname: puppet.example.com
# A serving certificate signed by the CA certificate, not ca_crt.pem and
# ca_key.pem themselves, which cannot serve TLS. See "Serving certificate"
# below.
tls_cert: /etc/puppetlabs/puppet/ssl/ca/signed/puppet.example.com.pem
tls_key:  /etc/puppetlabs/puppet/ssl/ca/private/puppet.example.com_key.pem
puppet_server: puppet.example.com
puppet_server_file: ""
no_pp_cli_auth: false
no_tls_required: false
allow_public_status: false  # set true to allow unauthenticated GET /certificate_status
                            # (otherwise admin-only: an admin CN of the matched
                            # trust domain, or pp_cli_auth where that domain
                            # honours it)
client_ca: []               # additional client issuers; see "Trusting client certificates from another CA"
client_revocation_policy: require   # require | check | skip (client_ca entries only)
client_crl_refresh_interval_sec: 0  # how often each entry's crl_file is re-read; 0 = built-in default (1h)
autosign_config: ""
logfile: ""
verbosity: 0
ocsp_url: ""
enable_ocsp: false # serve the OCSP responder at /ocsp; see "Serving OCSP"
crl_url: ""
shutdown_timeout_sec: 0  # graceful HTTP-drain budget on SIGTERM; 0 = built-in default (25s)
# Memory budget for the process tree (launcher + isolated signer + frontend).
memory_reserve_launcher: ""  # launcher's fixed share; "" = built-in default (8MiB)
memory_reserve_signer: ""    # signer's fixed share; "" = built-in default (24MiB)
memory_budget_percent: 0     # share of a cgroup ceiling the tree may claim; 0 = default (90)
# Key generation options (applied only when bootstrapping a new CA or generating leaf certs).
# Either half of a pair may be set alone. A size with no algorithm means RSA of
# that size; an algorithm with no size takes that key's default below, so
# `leaf_key_algo: rsa` alone is RSA 2048 and `ca_key_algo: rsa` alone RSA 4096.
# A size the chosen algorithm does not accept is refused at startup. ECDSA with
# no size is P-384; an explicit 256 gives P-256. A CA whose key is ECDSA P-256,
# however it got there, is warned about at every start and when it is imported:
# it works, but P-384 or P-521 is stronger, and a CA key cannot be changed in
# place.
ca_key_algo: ""       # "rsa" (default) or "ecdsa"
ca_key_size: 0        # RSA: 2048/3072/4096 (default 4096); ECDSA: 256/384/521 (default 384)
leaf_key_algo: ""     # "rsa" (default) or "ecdsa"
leaf_key_size: 0      # RSA: 2048/3072/4096 (default 2048); ECDSA: 256/384/521 (default 384)
# CA certificate subject fields (applied only when bootstrapping a new CA).
ca_subject_org: ""
ca_subject_ou: ""
ca_subject_country: ""
ca_subject_locality: ""
ca_subject_province: ""
# Validity and path length.
# ca_* apply only when bootstrapping a new CA.
# leaf_validity_days and crl_validity_days apply on every signing / revocation operation.
ca_path_length: -1    # -1 = unconstrained, 0 = leaf certs only, N = N levels of intermediates
ca_validity_days: 0   # 0 = built-in default (~5 years); positive integer overrides
leaf_validity_days: 0 # 0 = built-in default (~5 years); positive integer overrides
promote_cn_to_san: true # add the CN as a DNS SAN when a CSR carries no DNS SAN (RFC 2818); first issuance only
allow_subject_alt_names: false # let a CSR request SANs of its own; see "Subject alternative names requested by a CSR"
allow_duplicate_certs: false # let a CSR replace a pending one or queue beside a certificate; see "Duplicate certificate requests"
crl_validity_days: 0  # 0 = built-in default (30 days); positive integer overrides
                      # (vx-cadno-ctl import cannot read this file: pass it --crl-validity-days)
csr_rate_limit: 60    # max CSR submissions per IP per minute; 0 = disable rate limiting; see "Rate limit"
ocsp_rate_limit: 300  # max OCSP requests per IP per minute while enable_ocsp is set; 0 = disable
rate_limit_ipv6_prefix_length: 128  # IPv6 bits counted as one client by both limits; 64 = one budget per /64; no effect behind a proxy, see "Rate limit"
# Caps concurrent CA-key signatures across issuance, CRL re-signing and the OCSP
# responder together. Unset uses max(4, GOMAXPROCS); 0 disables the bound.
# Lower it to a remote signer's capacity. See "Bounding CA-key signing" below.
ca_signing_concurrency: -1     # -1/unset = max(4, GOMAXPROCS); 0 = unbounded
# Background CRL refresh keeps the CRL's NextUpdate from lapsing in quiet periods.
# Safe to run on every replica (serialised on the shared CRL lock).
disable_crl_refresh: false     # true = never auto-refresh the CRL
# Raising crl_refresh_interval_sec? Widen the alerting mixin's crlUpdateWindow too.
crl_refresh_interval_sec: 0    # how often to check; 0 = built-in default (1h)
crl_refresh_before_sec: 0      # re-sign when remaining validity < this; 0 = crl_validity/3
# Background CRL sync reloads the stored CRL into the copy this replica's
# revocation checks read, so a revocation performed on another replica takes
# effect here. Read-only, runs on every replica, and is not covered by
# disable_crl_refresh. See "Revocation across replicas" below.
crl_sync_interval_sec: 0       # how often to reload; 0 = built-in default (60s)
# Upstream CRLs published alongside the CA certificate's own, for agents doing full-chain
# revocation checking. Either fetched by vx-cadno from urls (http://,
# https:// or file:///, one CRL each), or read from a PEM bundle in file that
# something else keeps current; not both. Every CRL is verified against the
# stored CA bundle. See "Publishing an upstream CRL chain" below.
crl_chain:
  urls: []
  file: ""
  refresh_interval_sec: 0  # how often to fetch or re-read; 0 = built-in default (1h); at most 30 days
  fetch_timeout_sec: 0     # per urls entry; 0 = built-in default (30s); at most 600
  http_config: {}          # client for http(s) urls; see "Outbound HTTP" below
# Background OCSP index sync reloads the inventory into the serial index this
# replica's OCSP responder answers from, so a certificate signed on another
# replica stops being reported as "unknown". Read-only; runs only while
# enable_ocsp is set, and on the shared backends only, since nothing else can be
# writing certificates on filesystem or sqlite. See "OCSP status across
# replicas" below.
ocsp_index_sync_interval_sec: 0  # how often to reload; 0 = built-in default (5m)
# Background inventory verification re-checks the inventory's integrity value on
# every replica and every backend, whatever enable_ocsp says. Read-only. See
# "Inventory verification" below.
inventory_verify_interval_sec: 0  # how often to verify; 0 = built-in default (5m)
# Background expired-certificate cleanup (opt-in). When enabled, a job removes
# certificates that expired more than the retention grace period ago from the
# inventory and the CRL, and deletes their stored signed certificate. Safe to run
# on every replica (serialised on the shared CRL lock). It works in steps, and an
# inventory past a size ceiling cannot be pruned; see "OCSP status across
# replicas" below.
enable_expired_cert_cleanup: false       # true = run the cleanup job
expired_cert_retention_sec: 0            # grace period after a cert's NotAfter before removal; 0 = built-in default (30d)
expired_cert_cleanup_interval_sec: 0     # how often to run; 0 = built-in default (24h)
# CA key encryption at rest.
encrypt_ca_key: false           # encrypt the CA private key (AES-256-GCM + Argon2id)
insecure_allow_world_readable_keys: false  # start even if key material is world-readable (refuses by default)
insecure_allow_unsafe_autosign_path: false # run an autosign executable others could replace (refuses by default)
insecure_allow_plain_http_generate: false  # let POST /generate return keys without TLS (refuses by default)
ca_key_passphrase_file: ""      # passphrase file; with encrypt_ca_key, set this or VX_CADNO_KEY_PASSPHRASE
# Date/time format in JSON responses.
puppet_datetime_format: false   # use Puppet CA style "2006-01-02T15:04:05MST" instead of RFC 3339
# serial_number in certificate status responses. See "Serial number format" below.
serial_number_format: number    # "hex" = colon-separated hex string; departs from OpenVox Server's API
# Fingerprint digests in certificate status responses. See "Status fingerprints" below.
status_fingerprint_algorithms: [SHA256]  # [SHA1, SHA256, SHA512] matches OpenVox Server
# Certificate auto-renewal (empty-body POST /certificate_renewal).
revoke_on_auto_renew: true      # false matches OpenVox Server's Clojure CA (no revocation on auto-renewal); also covers an empty-body POST /renew
# Delayed supersession. A renewal records the certificate it replaced and a sweep
# revokes it once the overlap window elapses, so both verify in the meantime and
# relying parties can pick up the replacement without a gap. The window is a
# deliberate weakening and it is on by default: read "Delayed supersession"
# below, and set 0 to revoke the predecessor inside the renewal call instead.
superseded_cert_revoke_after_sec: -1   # overlap window; 0 = revoke inside the renewal; -1/unset = 24h
superseded_cert_sweep_interval_sec: 0  # how often the sweep runs; 0 = built-in default (15m)

# Clock-skew tolerance on every leaf certificate's NotBefore. See "Clock skew and
# NotBefore" below.
leaf_backdate_sec: 0                   # 0 = built-in default (5m)

# How often the managed-certificate reconcile loop runs. A managed certificate is
# a named leaf vx-cadno issues and renews on a loop; see "Managed certificates"
# below. vx-cadno's own serving certificate renews on the same loop, so this also
# applies to `serving_cert`. Nothing runs when both are absent.
managed_cert_interval_sec: 0           # 0 = built-in default (15m)

# Certificates vx-cadno issues and renews for OpenVox components, each into a
# Kubernetes Secret or a local file pair. See "Managed certificates" below,
# including what it means for the store holding OpenVox Server's key.
managed_certs: []

# Local files kept current with the CA certificate and/or CRL, for a consumer on
# this host. Off unless a target is configured; file-only. See file-export.md.
# file_export:
#   interval_sec: 0                    # 0 = built-in default (60s); at most 300
#   targets:
#     - path: /etc/puppetlabs/puppet/ssl/crl.pem
#       material: crl                  # cert | crl
#       scope: chain                   # chain (default) | self | root (cert only)

# CA certificate and/or CRL published into Kubernetes Secrets and ConfigMaps.
# Off unless a target is configured; file-only. See kubernetes-export.md.
# kubernetes_export:
#   targets:
#     - kind: Secret                   # Secret | ConfigMap
#       metadata:
#         name: vx-cadno-trust
#       cert: true                     # include the CA certificate (default false)
#       crl: true                      # include the CRL (default false)

# The certificate vx-cadno's listener presents, issued and renewed by vx-cadno
# itself instead of being supplied through tls_cert/tls_key. Absent by default,
# and mutually exclusive with that pair. See "vx-cadno's own serving certificate".
# serving_cert:
#   certname: ca.example.com
#   names: [ca.example.com]
#   renew_before: 720h                 # unset = a third of the certificate's lifetime
#   store:
#     files:
#       cert: /srv/vx-cadno/tls.crt
#       key: /srv/vx-cadno/tls.key
```

The keys, defaults and startup validation of the two export blocks are in
[file export](file-export.md) (`file_export`) and
[Kubernetes export](kubernetes-export.md) (`kubernetes_export`).

## Environment variables

Environment variables mirror the CLI flags:

| Flag | Environment variable |
| --- | --- |
| `--cadir` | `VX_CADNO_CADIR` |
| `--autosign-config` | `VX_CADNO_AUTOSIGN_CONFIG` |
| `--host` | `VX_CADNO_HOST` |
| `--port` | `VX_CADNO_PORT` |
| `--hostname` | `VX_CADNO_HOSTNAME` |
| `--verbosity` | `VX_CADNO_VERBOSITY` |
| `--logfile` | `VX_CADNO_LOGFILE` |
| `--tls-cert` | `VX_CADNO_TLS_CERT` |
| `--tls-key` | `VX_CADNO_TLS_KEY` |
| `--puppet-server` | `VX_CADNO_PUPPET_SERVER` |
| `--puppet-server-file` | `VX_CADNO_PUPPET_SERVER_FILE` |
| `--client-revocation-policy` | `VX_CADNO_CLIENT_REVOCATION_POLICY` |
| `--no-pp-cli-auth` | `VX_CADNO_NO_PP_CLI_AUTH` |
| `--no-tls-required` | `VX_CADNO_NO_TLS_REQUIRED` |
| `--allow-public-status` | `VX_CADNO_ALLOW_PUBLIC_STATUS` |
| `--ocsp-url` | `VX_CADNO_OCSP_URL` |
| `--enable-ocsp` | `VX_CADNO_ENABLE_OCSP` |
| `--crl-url` | `VX_CADNO_CRL_URL` |
| `--metrics-listen` | `VX_CADNO_METRICS_LISTEN` |
| `--csr-rate-limit` | `VX_CADNO_CSR_RATE_LIMIT` |
| `--ocsp-rate-limit` | `VX_CADNO_OCSP_RATE_LIMIT` |
| `--rate-limit-ipv6-prefix-length` | `VX_CADNO_RATE_LIMIT_IPV6_PREFIX_LENGTH` |
| `--ca-signing-concurrency` | `VX_CADNO_SIGNING_CONCURRENCY` |
| `--encrypt-ca-key` | `VX_CADNO_ENCRYPT_CA_KEY` |
| `--insecure-allow-world-readable-keys` | `VX_CADNO_INSECURE_ALLOW_WORLD_READABLE_KEYS` |
| `--insecure-allow-unsafe-autosign-path` | `VX_CADNO_INSECURE_ALLOW_UNSAFE_AUTOSIGN_PATH` |
| `--insecure-allow-plain-http-generate` | `VX_CADNO_INSECURE_ALLOW_PLAIN_HTTP_GENERATE` |
| `--ca-key-passphrase-file` | `VX_CADNO_KEY_PASSPHRASE_FILE` |
| `--storage-backend` | `VX_CADNO_STORAGE_BACKEND` |
| `--etcd-endpoints` | `VX_CADNO_ETCD_ENDPOINTS` |
| `--etcd-key-prefix` | `VX_CADNO_ETCD_KEY_PREFIX` |
| `--redis-addrs` | `VX_CADNO_REDIS_ADDRS` |
| `--redis-sentinel-master-name` | `VX_CADNO_REDIS_SENTINEL_MASTER_NAME` |
| `--redis-sentinel-addrs` | `VX_CADNO_REDIS_SENTINEL_ADDRS` |
| `--redis-key-prefix` | `VX_CADNO_REDIS_KEY_PREFIX` |
| `--sql-dsn` | `VX_CADNO_SQL_DSN` |
| `--sql-dsn-file` | `VX_CADNO_SQL_DSN_FILE` |
| `--ca-cert-file` | `VX_CADNO_CA_CERT_FILE` |
| `--ca-key-file` | `VX_CADNO_CA_KEY_FILE` |
| `--ca-key-provider` | `VX_CADNO_CA_KEY_PROVIDER` |
| `--openbao-addr` | `VX_CADNO_OPENBAO_ADDR` |
| `--openbao-transit-mount` | `VX_CADNO_OPENBAO_TRANSIT_MOUNT` |
| `--openbao-key-name` | `VX_CADNO_OPENBAO_KEY_NAME` |
| `--openbao-auth-method` | `VX_CADNO_OPENBAO_AUTH_METHOD` |

The full `--openbao-*` flag and environment-variable reference (TLS, AppRole, token-file, and
Kubernetes auth settings) is in [OpenBao Transit-engine CA key](openbao-transit.md#configuration).
The OpenBao client also reads its own `BAO_*` and `VAULT_*` environment variables, some of which
override the `openbao` settings; see
[environment variables for the OpenBao client](openbao-transit.md#openbao-client-environment-variables).
Storage-backend environment variables are documented per backend in
[storage backends](storage-backends.md).

The CA key passphrase can also be provided via `VX_CADNO_KEY_PASSPHRASE` (env var only, no CLI flag to avoid `/proc/cmdline` exposure).
Under the default process split the launcher passes it to the signer child only, not to the frontend; see [process isolation](ca-key-security.md#process-isolation).
A database password needs the same care. Give it in `--sql-dsn-file`,
`VX_CADNO_SQL_DSN` or `sql_dsn` in the config file, never in `--sql-dsn`; see
[keeping the database password private](storage-backends/sql.md#keeping-the-database-password-private).

**Config file / env var only, no CLI flag:**

| Config key | Environment variable |
| --- | --- |
| `client_crl_refresh_interval_sec` | `VX_CADNO_CLIENT_CRL_REFRESH_INTERVAL_SEC` |
| `ca_key_algo` | `VX_CADNO_CA_KEY_ALGO` |
| `ca_key_size` | `VX_CADNO_CA_KEY_SIZE` |
| `leaf_key_algo` | `VX_CADNO_LEAF_KEY_ALGO` |
| `leaf_key_size` | `VX_CADNO_LEAF_KEY_SIZE` |
| `ca_subject_org` | `VX_CADNO_CA_SUBJECT_ORG` |
| `ca_subject_ou` | `VX_CADNO_CA_SUBJECT_OU` |
| `ca_subject_country` | `VX_CADNO_CA_SUBJECT_COUNTRY` |
| `ca_subject_locality` | `VX_CADNO_CA_SUBJECT_LOCALITY` |
| `ca_subject_province` | `VX_CADNO_CA_SUBJECT_PROVINCE` |
| `ca_path_length` | `VX_CADNO_CA_PATH_LENGTH` |
| `ca_validity_days` | `VX_CADNO_CA_VALIDITY_DAYS` |
| `leaf_validity_days` | `VX_CADNO_LEAF_VALIDITY_DAYS` |
| `promote_cn_to_san` | `VX_CADNO_PROMOTE_CN_TO_SAN` |
| `allow_subject_alt_names` | `VX_CADNO_ALLOW_SUBJECT_ALT_NAMES` |
| `allow_duplicate_certs` | `VX_CADNO_ALLOW_DUPLICATE_CERTS` |
| `crl_validity_days` | `VX_CADNO_CRL_VALIDITY_DAYS` |
| `disable_crl_refresh` | `VX_CADNO_DISABLE_CRL_REFRESH` |
| `crl_refresh_interval_sec` | `VX_CADNO_CRL_REFRESH_INTERVAL_SEC` |
| `crl_refresh_before_sec` | `VX_CADNO_CRL_REFRESH_BEFORE_SEC` |
| `crl_sync_interval_sec` | `VX_CADNO_CRL_SYNC_INTERVAL_SEC` |
| `crl_chain.file` | `VX_CADNO_CRL_CHAIN_FILE` |
| `crl_chain.refresh_interval_sec` | `VX_CADNO_CRL_CHAIN_REFRESH_INTERVAL_SEC` |
| `crl_chain.urls` | `VX_CADNO_CRL_CHAIN_URLS` (comma-separated) |
| `crl_chain.fetch_timeout_sec` | `VX_CADNO_CRL_CHAIN_FETCH_TIMEOUT_SEC` |
| `ocsp_index_sync_interval_sec` | `VX_CADNO_OCSP_INDEX_SYNC_INTERVAL_SEC` |
| `inventory_verify_interval_sec` | `VX_CADNO_INVENTORY_VERIFY_INTERVAL_SEC` |
| `enable_expired_cert_cleanup` | `VX_CADNO_ENABLE_EXPIRED_CERT_CLEANUP` |
| `expired_cert_retention_sec` | `VX_CADNO_EXPIRED_CERT_RETENTION_SEC` |
| `expired_cert_cleanup_interval_sec` | `VX_CADNO_EXPIRED_CERT_CLEANUP_INTERVAL_SEC` |
| `shutdown_timeout_sec` | `VX_CADNO_SHUTDOWN_TIMEOUT_SEC` |
| `memory_reserve_launcher` | `VX_CADNO_MEMORY_RESERVE_LAUNCHER` |
| `memory_reserve_signer` | `VX_CADNO_MEMORY_RESERVE_SIGNER` |
| `memory_budget_percent` | `VX_CADNO_MEMORY_BUDGET_PERCENT` |
| `etcd_username` | `VX_CADNO_ETCD_USERNAME` |
| `etcd_password` | `VX_CADNO_ETCD_PASSWORD` |
| `etcd_dial_timeout_sec` | `VX_CADNO_ETCD_DIAL_TIMEOUT_SEC` |
| `etcd_request_timeout_sec` | `VX_CADNO_ETCD_REQUEST_TIMEOUT_SEC` |
| `etcd_tls_ca_file` | `VX_CADNO_ETCD_TLS_CA_FILE` |
| `etcd_tls_cert_file` | `VX_CADNO_ETCD_TLS_CERT_FILE` |
| `etcd_tls_key_file` | `VX_CADNO_ETCD_TLS_KEY_FILE` |
| `puppet_datetime_format` | `VX_CADNO_PUPPET_DATETIME_FORMAT` |
| `serial_number_format` | `VX_CADNO_SERIAL_NUMBER_FORMAT` |
| `status_fingerprint_algorithms` | `VX_CADNO_STATUS_FINGERPRINT_ALGORITHMS` (comma-separated) |
| `revoke_on_auto_renew` | `VX_CADNO_REVOKE_ON_AUTO_RENEW` |
| `superseded_cert_revoke_after_sec` | `VX_CADNO_SUPERSEDED_CERT_REVOKE_AFTER_SEC` |
| `superseded_cert_sweep_interval_sec` | `VX_CADNO_SUPERSEDED_CERT_SWEEP_INTERVAL_SEC` |
| `leaf_backdate_sec` | `VX_CADNO_LEAF_BACKDATE_SEC` |
| `managed_cert_interval_sec` | `VX_CADNO_MANAGED_CERT_INTERVAL_SEC` |

> **Note:** `--daemon` is intentionally excluded from config file and environment
> variable support because `VX_CADNO_DAEMON` is used internally as the daemon fork
> signal.
>
> `--single-process` likewise has no config key or environment variable: it is a
> flag only.

Boolean env vars accept `1`, `t`, `T`, `true`, `TRUE` or `True` to enable, and
`0`, `f`, `F`, `false`, `FALSE` or `False` to disable: the values Go's
`strconv.ParseBool` takes. Anything else, `yes` and `on` included, refuses
startup with an error naming the variable, as does an integer variable set to
something other than a whole number. If it were ignored instead,
`VX_CADNO_ENCRYPT_CA_KEY=yes` would leave the key unencrypted without a word.
An empty variable is treated as unset.

On Kubernetes, set `enableServiceLinks: false` on the pod (the Helm chart's
default). Service links give the pod a variable for every Service in its
namespace, named after the Service, and a Service called `vx-cadno` sets
`VX_CADNO_PORT=tcp://<cluster IP>:8140`, which vx-cadno reads as its port
and refuses. A Service called `openvox-ca` sets link variables such as
`OPENVOX_CA_PORT`. vx-cadno skips those, although it refuses other `OPENVOX_CA_*`
variables.

### A file at the old path

Before v1.0.0-beta2 the default was `/etc/openvox-ca/config.yaml`. Nothing
reads that path any more. So when neither `--config` nor `VX_CADNO_CONFIG`
names a file, every subcommand that reads the configuration refuses to start
while a file is there, even if `/etc/vx-cadno/config.yaml` exists as well.
Left unread, it would leave every setting in it at its default, or, in a
container, give way to the file the image ships at the new path.

Move it to `/etc/vx-cadno`, or delete it if the new file already holds what you
want. A symbolic link from either path to the other is accepted. A path that
cannot be examined is refused as well, naming the reason. Naming a file with
`--config` or `VX_CADNO_CONFIG` skips the check. The Helm chart is therefore not
affected: it passes `--config` to vx-cadno, and sets `VX_CADNO_CONFIG` for
anything else run in the pod.

### Variables under the old prefix

Before v1.0.0-beta2 the variables began `OPENVOX_CA_`, the old prefix, and
vx-cadno-ctl's began `OPENVOX_CA_CTL_`. Neither binary reads the old prefix
any more. Each refuses to start while a non-empty variable it would have read is
set, and names every such variable with its new name. An old variable ignored
without a word could leave a setting you meant at its default, such as the
storage backend. The values are never printed.

- vx-cadno refuses every `OPENVOX_CA_*` variable but vx-cadno-ctl's
  `OPENVOX_CA_CTL_*`, and skips the variables Kubernetes sets for service
  links (`*_SERVICE_HOST`, `*_SERVICE_PORT*`, `*_PORT_<port>_<protocol>*`, and
  `*_PORT` when it holds a `tcp://`, `udp://` or `sctp://` URL).
- vx-cadno-ctl refuses its own `OPENVOX_CA_CTL_*` variables, and
  `OPENVOX_CA_KEY_PASSPHRASE`, the one server variable it reads.
- The packages' first-boot provisioning refuses what vx-cadno does, before it
  creates anything.

### Variables vx-cadno does not recognise

A non-empty `VX_CADNO_*` variable that vx-cadno does not recognise is ignored,
with a warning at startup that names it but never prints its value:

```text
level=WARN msg="The environment sets VX_CADNO_ variables that vx-cadno does not recognise, and ignores: check their spelling against docs/configuration.md" role=launcher variables=[VX_CADNO_ENCRYPT_CAKEY]
```

That is a warning where an unknown key in the config file is a refusal, because
an environment is shared with whatever else runs in it. Look for it after
changing a variable: a misspelt one leaves its setting at the default. The
offline subcommands name each one in a line of the report they start with, on
standard error, or on standard output from `rebuild-inventory-hmac`.

It leaves out the variables Kubernetes sets for service links, vx-cadno-ctl's
`VX_CADNO_CTL_*`, and the ones the packages use themselves, such as
`VX_CADNO_CERTNAME`.

## Serving certificate

> vx-cadno can also issue and renew this certificate itself, which removes the
> bootstrap below entirely. See [vx-cadno's own serving
> certificate](#vx-cadnos-own-serving-certificate). Set either `serving_cert` or
> the `tls_cert` and `tls_key` pair described here, not both. Once the CA key is
> held at a provider, only `serving_cert` renews unattended. The offline
> [`vx-cadno generate`](operator-cli.md#generate-minting-a-certificate-offline)
> can still mint a certificate by hand.

**Set both, or neither.** vx-cadno refuses to start with only one of `tls_cert`
and `tls_key`, naming the one that is missing, rather than serve plain HTTP as
if neither were set. It judges the settings after [every
source](#precedence) has been applied, so one may come from the file and the
other from the environment or a flag, and `--tls-cert= --tls-key=` clears a pair
the file sets.

`tls_cert` and `tls_key` name a **serving certificate signed by the CA
certificate**, not `ca_crt.pem` and `ca_key.pem` themselves. The CA certificate
exists to sign other certificates, not to identify a server. It has no
`subjectAltName`, and its `keyUsage` is `certSign, cRLSign`, which includes
neither of the two bits a TLS server needs. Pointed at it, vx-cadno starts, logs
`TLS enabled`, and completes the handshake, and then every client that verifies
the certificate rejects it:

```console
$ openssl s_client -connect puppet.example.com:8140 -CAfile ca_crt.pem -verify_hostname puppet.example.com
verify error:num=26:unsuitable certificate purpose
verify error:num=62:hostname mismatch
```

`hostname` does not repair this. It only names a new CA certificate, so on one
that already exists it changes nothing at all. Even at bootstrap it sets the
subject and adds no SAN, and clients have matched SANs rather than the common
name for years.

### Issuing one

**On a packaged install you do not need this procedure.** The `.deb` and
`.rpm` provision a serving credential the first time the service starts (at
install on Debian, at `systemctl enable --now vx-cadno` on EL) and point
`tls_cert`/`tls_key` at it. See [installing from a
package](systemd.md#installing-from-a-package).

The published container images do not need it either: their baked configuration
has vx-cadno issue its own, through
[`serving_cert`](#vx-cadnos-own-serving-certificate). While that file is in
place this procedure fails, because `serving_cert` keeps TLS on and refuses
`tls_cert`/`tls_key`. To use the procedure in a container, replace the baked
file first; see [running a container](container-images.md#configuring-the-container).

The procedure is for a release tarball, a container whose baked configuration
you have replaced, or a packaged install whose certificate you are replacing by
hand.

`vx-cadno-ctl generate` needs a running server, so the procedure below issues
the first serving certificate against vx-cadno started temporarily on loopback
with TLS switched off. Once the store holds a CA (from `vx-cadno-ctl setup`,
or one earlier start), the offline `vx-cadno generate` issues it with no server
running instead; it refuses on a store that holds no CA. A serving certificate
takes `--dns` and never `--pp-cli-auth`; see [`generate`: minting a certificate
offline](operator-cli.md#generate-minting-a-certificate-offline).

**Stop the service first if one is running.** `filesystem` and `sqlite` permit
exactly one instance. The store lock
will normally refuse the second process rather than let it corrupt anything, so
with the service up the command below usually fails outright. That is a
backstop, not a guarantee (see [what the lock cannot
do](storage-backends.md#what-the-lock-cannot-do-and-why-the-rule-matters-more-than-it-does)).

**If you are replacing a certificate of the same name**, `generate` fails with
`certificate already exists` until the old one is cleaned. Run
`vx-cadno-ctl clean --server-url http://127.0.0.1:8140 --certname puppet.example.com`
after the readiness check in the block below and before its `generate`; `clean`
also revokes the old certificate.

Then:

```bash
# Your configured cadir. vx-cadno writes the serving key under it, and pointing
# --out-dir at the same place keeps a second copy from being left elsewhere.
# The path the systemd unit grants as its one writable directory, so this is
# also what the unit expects cadir to be.
CADIR=/etc/puppetlabs/puppet/ssl/ca

vx-cadno --tls-cert= --tls-key= --insecure-allow-plain-http-generate \
  --host 127.0.0.1 --port 8140 &
PCA_PID=$!

# Poll rather than sleep: bootstrapping a cold cadir generates an RSA-4096 key
# first, which is not a fixed-length wait on a slow or entropy-starved machine.
# 300s is ample for that on all but the slowest machine.
for _ in $(seq 1 300); do
  curl -sf http://127.0.0.1:8140/puppet-ca/v1/certificate/ca >/dev/null && break
  sleep 1
done
curl -sf http://127.0.0.1:8140/puppet-ca/v1/certificate/ca >/dev/null || {
  echo "vx-cadno did not become ready" >&2; kill $PCA_PID; exit 1; }

vx-cadno-ctl generate \
  --server-url http://127.0.0.1:8140 \
  --certname   puppet.example.com \
  --dns        puppet.example.com \
  --out-dir    "$CADIR/private"

kill $PCA_PID; wait $PCA_PID 2>/dev/null
```

Empty `--tls-cert=` and `--tls-key=` override the config file for this one
start. Switching TLS off is all they do; every other setting stays in force.

> **Warning:** do not reach for `--config /dev/null` here. It switches TLS off
> too, but it discards `storage_backend`, `sql_dsn` and `ca_key_provider` along
> with everything else. On any backend but `filesystem` the temporary process
> then finds nothing under `cadir` and **bootstraps a second CA**, with the same
> subject as the real one and no warning that it has done so. The serving
> certificate would be issued by that impostor, every agent would reject it, and
> a stray signing key would be left in `cadir`.

`--insecure-allow-plain-http-generate` is what lets `generate` have the key at
all: with TLS off, `POST /generate` refuses with `403` unless it is set (see
[server-side key generation without
TLS](#server-side-key-generation-without-tls)). Give it on the command line, as
here, and not in the config file, where it would outlive this one start.

If you are not using a config file at all, pass `--cadir` plus whatever storage
flags the deployment uses. On a cold `cadir`, pass `--hostname` too. It is the
CN *suffix* a CA is bootstrapped with, once and permanently, giving
`CN=Puppet CA: <hostname>` and defaulting to `puppet`.

`--dns` is passed explicitly so the result does not depend on
`promote_cn_to_san`, which promotes the CN to a SAN and is on by default but can
be turned off.

### After it is issued

vx-cadno writes the private key to `<cadir>/private/puppet.example.com_key.pem`
on **every** backend. Server-generated per-subject keys always go to local disk
and never to the configured store (see [storage
backends](storage-backends.md)). So vx-cadno on Postgres or etcd still keeps a copy
of its serving key on its own filesystem. Include it in what you back up and
protect.

`vx-cadno-ctl` saves its own copy into `--out-dir`, which is why the command
above points that at the same directory. It lands on the file vx-cadno just
wrote, with the same contents, instead of leaving a second private key somewhere
else. That is also why `CADIR` has to match the `cadir` vx-cadno is actually
using: `vx-cadno-ctl` does not create the directory.

It checks that the directory exists before it asks for a certificate, so a
missing one fails without issuing anything. A directory it cannot write to is
found only afterwards: the certificate has then been issued, and the error says
to run `clean --certname` before trying again. Left at its default, `--out-dir`
writes into the current working directory.

Only the certificate depends on the backend. It is printed on stdout, and with
the **filesystem** backend vx-cadno also keeps it at
`<cadir>/signed/puppet.example.com.pem`. There both paths in the example
config already exist, so `tls_cert`/`tls_key` can be set and the service
started. On any other backend the certificate is in the store rather than on
disk, so capture what `generate` prints, put it somewhere the service can read,
and point `tls_cert` at that before starting.

> **Note:** capture it somewhere other than `<cadir>/signed/`. A shell
> redirection creates the file before the request is made, vx-cadno reads that
> as a certificate already issued for the name, and `generate` fails with
> `certificate already exists`. A second run for the same name gets the same
> error. Use `vx-cadno-ctl clean --certname` first to reissue.

While TLS is off, the whole admin API is unauthenticated, and vx-cadno logs a
warning saying so at every start. The authorisation middleware is only installed
when TLS is configured: `tls_cert` and `tls_key`, their environment
equivalents, or [`serving_cert`](#vx-cadnos-own-serving-certificate). So treat
`--host 127.0.0.1` as required, and keep the window short.

On an ordinary configuration vx-cadno would refuse to serve plain HTTP off
loopback anyway, so forgetting it fails safe. A configuration carrying
`no_tls_required: true` (the documented setup behind a TLS-terminating proxy)
has already switched that refusal off, and
`--insecure-allow-plain-http-generate` switches off the block on handing a
private key over plain HTTP. There, the loopback bind is the only thing standing
between an unauthenticated `POST /generate/<subject>` and every interface on the
host.

[Migrating from Puppet
Server](migrating-from-puppet-server.md#step-7-start-vx-cadno) mints a
serving certificate for vx-cadno at Step 7 as well. No configuration file exists
yet at that point, so it passes `--cadir` explicitly rather than relying on one.

The block above assumes a shell that owns the process, which is not how the
two production deployments in these docs work:

- Under [systemd](systemd.md) the unit is already bound to the port it serves
  (8140 from a release tarball, 8141 from a package), so stop it first. On
  `filesystem` or `sqlite` it also holds the store's lock, and the temporary
  instance is refused while it runs.
  - It also runs as a dedicated user, so run both commands as that user
    rather than under plain `sudo`: `sudo -u puppet vx-cadno --tls-cert=
    ...`. Anything created as `root` is left behind for a service that is not
    root. Directories matter most, since they are created `0750` and the service
    then cannot write in them at all. The private key is written directly at
    `0600` and would be unreadable.
  - Running vx-cadno by hand this way gets none of the unit's hardening,
    including the `LimitCORE=0` that keeps a crash from writing the decrypted CA
    key into a core dump. Keep it to the length of this procedure.
- Under Kubernetes it does not apply: the chart takes the serving certificate
  from a Secret or from `config.serving_cert`. See [Helm chart](helm-chart.md).

### When the certificate cannot serve

A serving certificate is not checked by the TLS stack that presents it, so a
wrong one is silent on this side and fatal on the other. vx-cadno therefore
inspects the keypair itself, at startup and on every reload, and warns rather
than refusing. A vx-cadno that will not start is worse than one agents distrust,
since the CRL and the public endpoints keep working either way:

```text
level=WARN msg="The TLS certificate just loaded cannot serve TLS to a client that verifies it; issue a serving certificate with `vx-cadno-ctl generate` and point tls_cert/tls_key at that" role=frontend cert=/etc/puppetlabs/puppet/ssl/ca/ca_crt.pem subject="Puppet CA: puppet.example.com" problems="it has no subjectAltName, and clients match the hostname against SANs only; its keyUsage allows neither digitalSignature nor keyEncipherment"
```

A second, separate line covers a certificate that *can* serve TLS but should
not be the one doing it. A CA certificate has a signing key attached, and
serving from it puts that key on the network-facing listener:

```text
level=WARN msg="The TLS certificate just loaded is a CA certificate; serving from it puts a signing key on the network-facing listener. Issue an end-entity certificate with `vx-cadno-ctl generate` and point tls_cert/tls_key at that" role=frontend cert=/etc/puppetlabs/puppet/ssl/ca/ca_crt.pem subject="Puppet CA: puppet.example.com"
```

Pointing `tls_cert` at `ca_crt.pem` produces both. Two ways of being rejected
by agents still pass every check here. Neither is visible from the
server: a certificate issued by some other CA, and one whose SANs name a host
other than the one agents dial (the `hostname mismatch` above).

## Server-side key generation without TLS

`POST /generate/{subject}` returns the private key it generates in the response
body. Without TLS that key crosses the network in cleartext, and the
authorisation middleware is not installed either, so it goes to any caller that
can reach the listener.

The route therefore refuses with `403 Forbidden` and the body
`private key delivery requires TLS` whenever vx-cadno has no TLS of its own,
meaning neither `tls_cert`/`tls_key` nor
[`serving_cert`](#vx-cadnos-own-serving-certificate). It does so whatever
address it is bound to, and whether or not `no_tls_required` is set. Each
refusal is logged at warning level as
`Generate refused: TLS is not configured`, with the remedy.

`insecure_allow_plain_http_generate` (`--insecure-allow-plain-http-generate`,
`VX_CADNO_INSECURE_ALLOW_PLAIN_HTTP_GENERATE`) lifts the refusal. Two setups
need it:

- the loopback bootstrap under [issuing one](#issuing-one), which passes the
  flag for that one start;
- vx-cadno behind a proxy that terminates TLS, with `no_tls_required`. There the
  proxy is all that decides who reaches the route, and anything that can reach
  vx-cadno's own port directly gets a key as well.

It defaults to `false` and has no effect when TLS is configured. While it is
set, vx-cadno warns at startup. With TLS off, where the setting is live, it is an
`INSECURE:` warning. With TLS on, it warns that the setting has no effect, so
that an opt-in left behind is noticed before TLS is ever turned off.
Where the key need
not come from a running server, the offline
[`vx-cadno generate`](operator-cli.md#generate-minting-a-certificate-offline)
needs neither TLS nor this setting.

## Revocation across replicas

vx-cadno answers "is this certificate revoked?" from a copy of the CRL it holds in
memory, not from storage. The check is on the hot path of every authenticated
request, and it also backs the OCSP responses this replica signs. The copy is
loaded at startup and rewritten whenever *that* process re-signs the CRL, which
on a single node is the whole story.

On the shared backends (`etcd`, `redis`, `postgres`, `mysql`) it is not. Only
the replica that handled the revocation re-signs, so every other
replica would go on accepting the certificate until it happened to re-sign on
its own.

`crl_sync_interval_sec` closes that. Each replica re-reads the stored CRL on the
interval and installs it if it has advanced. The interval is therefore the
worst-case window in which a revoked certificate still works against a replica
that did not revoke it. The default is 60 seconds.

The window does not cover three things:

- **OCSP responses already handed out.** The responder signs each response with
  four hours of validity and clients cache it, so a verifier that asked before
  the revocation can keep treating the certificate as valid for that long.

  The replica drops its own cached responses for a serial whenever it installs a
  CRL revoking it, by any route and not only the sync. Answers already in a
  client's or proxy's cache cannot be recalled.

  This applies whenever
  `enable_ocsp` serves the responder, whether or not you set `--ocsp-url`: that
  flag decides only whether issued certificates advertise it. An `unknown` is treated differently
  and is not subject to this; see
  [OCSP status across replicas](#ocsp-status-across-replicas).
- **Certificates issued to the agent before it was locked out.** Revoking one
  serial does not revoke another the same subject already holds.

  Renewal is not
  a way out: `POST /certificate_renewal` re-reads the CRL from storage rather
  than trusting the cached copy, so a revoked certificate is refused there even
  on a replica that has not synced.

  If you are locking out a compromised
  node rather than retiring one certificate, check the inventory for other live
  serials for that subject and retire each one with
  `vx-cadno-ctl revoke --serial <hex>`; see
  [revocation by serial](api.md#revocation-by-serial).

  `vx-cadno-ctl clean` is not a substitute. It revokes the subject's
  predecessors still on the pending-supersession list and the most recently
  issued serial, and removes the stored certificate. Any other serial of that
  subject stays valid.
- **A renewal that coincides with a storage read failure.** That re-read is
  best-effort: if it fails, the check falls back to the CRL already in memory
  rather than refusing every renewal in the fleet over a transient backend
  error. Such a renewal is bounded by the ordinary propagation window instead of
  by the read-through check. `vx_cadno_crl_sync_failures_total` is what tells
  you it happened.

The read is one small blob, takes no cluster lock, and writes nothing, so it
costs the same on every backend and needs no leader. Lengthening the interval
trades that cost against the window. If you use the shipped alerting mixin,
widen its `crlSyncWindow` with the interval, or `VxCadnoCRLSyncFailing` can no
longer fire (see [storage-retry alerts](metrics.md#storage-retry-alerts)).

There is no switch to turn the sync off. `disable_crl_refresh` does not do it:
that setting governs whether this deployment *re-signs* the CRL on a timer, not
whether revocations reach it.

`filesystem` and `sqlite` are single-node, so the sync has nothing to find and
the setting does not matter there.

To confirm propagation, compare `vx_cadno_crl_cached_number` (per replica)
against `vx_cadno_crl_number` (from storage). See
[metrics](metrics.md#watching-revocation-propagate).

Restarting a replica also reloads its CRL. The sync installs only a CRL signed
by the CA certificate, picking out the newest such block wherever it sits in the
stored chain, as the startup loader does. The re-sign paths are stricter: they
refuse a stored chain whose first block is not signed by the CA certificate,
even if a later one is.

A stored chain carrying nothing of ours leaves the
replica on the CRL it already holds and raises
`vx_cadno_crl_sync_failures_total`; startup warns about the same condition and
the re-sign paths refuse it outright. The repair is to re-import the CRL chain
with the CA certificate's own CRL first; see [watching revocation
propagate](metrics.md#watching-revocation-propagate).

## Publishing an upstream CRL chain

When the CA certificate is an intermediate, agents doing full-chain revocation
checking (Puppet's default, `certificate_revocation = chain`) need the
ancestors' CRLs as well as the CA certificate's own. vx-cadno publishes them
alongside the CA certificate's own CRL at `GET /puppet-ca/v1/certificate_revocation_list/ca`, from one of
two sources in the `crl_chain` block:

- **`crl_chain.urls`**: vx-cadno fetches each ancestor's CRL itself, over
  HTTP(S) or from a local file, on a timer. Prefer this: no sidecar, no
  ordering to arrange at startup, and an upstream that is down can never block
  a revocation or shrink the chain. See [fetching upstream
  CRLs](#fetching-upstream-crls).
- **`crl_chain.file`**: a PEM bundle that something else keeps current, which
  vx-cadno re-reads. See [publishing from a file](#publishing-from-a-file).

Setting both refuses startup. Either way, every CRL is signature-verified
against a certificate in the stored CA bundle before it is published. The
bundle therefore has to hold every ancestor whose CRL you publish. It is also what
every agent trusts, so read [the bundle note in the operator CLI
guide](operator-cli.md#offline-subcommands-on-the-server-binary) before adding
an ancestor to it.

### Fetching upstream CRLs

```yaml
crl_chain:
  urls:
    - https://openbao-active.openbao.svc:8200/v1/pki-root/issuer/root/crl/pem
    - http://pki.example.com/sub-ca.crl
    - file:///etc/vx-cadno/upstream/other-ca.crl
  refresh_interval_sec: 3600   # the default
  fetch_timeout_sec: 30        # the default, per entry
  http_config:                 # for every http(s) entry; see "Outbound HTTP"
    tls_config:
      ca_file: /etc/vx-cadno/openbao-ca.pem
```

Each entry is **one ancestor's CRL**: `http://`, `https://`, or `file:///`
followed by an absolute path. DER, which is what a CRL distribution point
serves, and PEM are both accepted, but an entry must hold exactly one CRL. At
most 64 entries. The same list can be set as `VX_CADNO_CRL_CHAIN_URLS`,
comma-separated.

An entry carrying credentials (`https://user:pass@…`, a token as the username,
or user information on a `file://` entry) is refused at startup, and the
refusal does not quote it.
CRLs are public, and the URL appears in the fetch metrics and in the logs, so
it must carry nothing secret, query string included.

Credentials go in [`http_config`](#outbound-http-http_config), read from a file.
There is one `http_config` for the whole list, so they are sent to **every**
http(s) entry, not only the upstream that asks for them. They are therefore
refused at startup if any entry is plain `http://`, which would carry them in
clear text.

Every replica fetches every entry once at startup and then every
`refresh_interval_sec`, and merges what it gets into the stored chain under the
CRL lock: whichever replica gets there first publishes, and the rest find
nothing to do. After a round in which any entry failed, the next comes sooner:
after 30 seconds, doubling, up to the interval. A round whose merge itself
failed (the CRL lock, or storage, rather than an upstream) waits the full
interval instead. A backend restart therefore counts once in
`vx_cadno_crl_update_failures_total` rather than several times (see
[storage-retry alerts](metrics.md#storage-retry-alerts)). A fresh store held
unready keeps that backoff.

The published chain's upstream CRLs are held to 4 MiB in total as PEM, the form
they are published in, as `crl_chain.file` is. A single CRL over 4 MiB as PEM
fails its own entry, even when it arrives as a smaller DER response. A round
whose CRLs would together exceed the bound is refused as a whole, and the chain
is kept as it was. Every entry that would otherwise have succeeded fails, one
already current included.

The interval is what bounds how long an upstream revocation takes to reach
agents, so choose it for that rather than from the CRLs' lifetime. An upstream
publishes a new CRL as soon as it revokes something, not on its CRL's schedule.

**Moving from `crl_chain.file` to `urls`, choose the interval again.** With a
file, `refresh_interval_sec` set only how often vx-cadno re-read it; whatever
wrote the file fetched on its own schedule. With `urls` the same setting is the
fetch interval: every replica fetches every entry that often. A value chosen
for re-reading a file, such as 900 seconds beside an hourly fetcher, therefore
quadruples the fetches. It also moves `VxCadnoCRLUpdateFailing` closer: a
failed merge counts once per round, so a storage outage reaches that alert's
default threshold of two once it outlasts about one interval.

**The mixin's fetch alerts are sized for the default interval of an hour.**
The mixin cannot see this setting, so above an hour widen two of its knobs to
match, or the alerts misbehave:

- `crlChainFetchWindow` to at least (`crlChainFetchFailureThreshold` + 1) × the
  interval, or `VxCadnoUpstreamCRLFetchFailing` fires at the start of a fault
  but cannot hold, flapping or resolving while the fault persists.
- `crlChainFetchStaleSeconds` to at least twice the interval, or
  `VxCadnoUpstreamCRLFetchStale` fires on a single failed round (at the default
  3 hours, once the interval passes about 97 minutes). It also fires between
  healthy rounds once the interval passes the threshold plus the rule's
  15-minute `for:` (about 3h15m).

See
[the mixin's thresholds](../mixin/README.md#configurable-thresholds).

**Readiness waits only on a store with no upstream CRL at all.** That is, in
practice, a fresh store: `/healthz/ready` answers `503` until a fetch round
stores an upstream CRL. A new pod therefore stays out of the Service rather than
handing agents a chain with an ancestor missing, which they reject.

On a store that already holds one, vx-cadno is ready at once and fetches in the
background, even when every stored upstream CRL has expired. A pod that is
already running stays ready in that state, and a restart (a node drain, a chart
upgrade) must not take a degraded pod out of its Service until the upstream
recovers. A lapsed chain is what the expiry and fetch alerts report.

The hold is
decided once, at startup, and released by the first round that stores an
upstream CRL, an expired one that is still the newest available included.

A
stored chain that cannot be *read* at startup counts as empty and is held, with
a `WARN` line naming the cause; the first round to store a CRL releases it once
storage answers again.

A chain that reads but cannot be *decoded*, or holds no CRL at all (not even the
CA certificate's own), is not held, with a `WARN` line saying so. Every merge
fails on it until it is repaired, so no round could release a hold, and a pod
already running when it broke stays ready too. Those failing merges are what
report it, through `VxCadnoCRLUpdateFailing`.

`/healthz/startup` does
not wait, so a held pod keeps running and retrying rather than being restarted.
Its retries back off, up to `refresh_interval_sec`. After fixing what blocked it
(an egress rule, a CA bundle), either wait for the next round or restart the
pod; it does not notice the fix sooner. Once ready, a failing fetch never makes
it unready again: a stale chain is better than no service, and the fetch metrics
below are what report it.

**Check every URL after switching to `crl_chain.urls`.** On a store that
already holds a chain (the usual switch from `crl_chain.file`), the pod is
ready whether or not the new list works, so a typo, a wrong issuer path or a
TLS failure looks healthy. Confirm that
`vx_cadno_crl_chain_fetch_last_success_timestamp_seconds{url}` is non-zero for
every entry; `VxCadnoUpstreamCRLNeverFetched` fires after 15 minutes if one
is not.

**A fetch never blocks revocation.** Between rounds, revoking a certificate
carries the stored ancestor CRLs forward unchanged, so an unreachable upstream
cannot fail a revocation the way an unreadable `crl_chain.file` does. Nor does
a round's merge hold one up. It takes the CRL lock only after the fetch, as a
background job that stands aside for a revocation waiting for the lock (see
[locking](development/locking/tiers.md#revocations-go-before-background-work)).

What each entry's result does:

| The entry yields | What is published for that ancestor | The entry counts as |
| --- | --- | --- |
| a CRL newer than the published one | the new CRL | success |
| the CRL already published | unchanged | success |
| an older CRL | the published one, unchanged | failure; also `vx_cadno_crl_chain_regressed_total` |
| a CRL no certificate in the CA bundle signed | nothing from this entry | failure; also `vx_cadno_crl_chain_discarded_total` |
| a delta CRL, or one with an issuing distribution point | the published one, unchanged: such a CRL is genuinely signed but is not its issuer's full list, so it cannot stand in for one. An attacker on a plain `http://` entry is therefore limited to withholding, as they cannot substitute a partial list | failure; also `vx_cadno_crl_chain_discarded_total` |
| an expired CRL | the CRL, if it is newer than the published one, since it is still better than what agents hold | failure |
| the CA certificate's own CRL | nothing: vx-cadno rebuilds that CRL from the inventory, and the entry is otherwise ignored, though the round may then not remove an ancestor | failure |
| no CRL: a connection or TLS failure, an HTTP status other than 200, a body that is not exactly one CRL, more than 4 MiB as received, a CRL over 4 MiB as PEM, or no answer within `fetch_timeout_sec` | unchanged | failure |

So a success is a **usable, current** CRL. A response that arrives with a 200
and holds anything else (an error page, a CRL the bundle cannot verify, a stale
mirror's) is a failure for that entry. It is counted by
`vx_cadno_crl_chain_fetch_failures_total{url}` and logged at `WARN` with the
reason, and `vx_cadno_crl_chain_fetch_last_success_timestamp_seconds{url}`
advances only on success. Those are what to alert on: the expiry warning can
stay silent for days after fetching stops, depending on the upstream CRL's
lifetime. See [the metrics reference](metrics.md#upstream-crl-chain).

**Only an authoritative round removes an ancestor.** A round is authoritative
when all four of these hold:

1. **Complete:** every entry yielded its issuer's full CRL, signed by a
   certificate in the CA bundle, so the round knows which ancestors the list
   covers. An entry serving a delta or IDP-scoped CRL names no ancestor, so it
   leaves the round incomplete. An entry serving the CA certificate's own CRL is
   ignored here, but see rule 3.
2. **Authenticated:** every entry was fetched over `https://` or read from a
   `file:///` path. Nothing ties an entry to the ancestor it is meant to serve,
   so over plain `http://` an attacker on the path could answer one entry with
   another ancestor's CRL, which is public and so perfectly valid, and have the
   real ancestor dropped. Once that ancestor is dropped, there is nothing
   published to compare a later CRL against, and an older one from before a revocation could be
   published as though the ancestor were new.
3. **No entry served the CA certificate's own CRL.** Such an entry is a
   misconfiguration and fails, but is ignored for completeness so that it does
   not leave every round partial. It still may not let a round remove:
   the CA certificate's CRL is public, so whoever controls an entry's origin could serve
   it in place of the ancestor's and have that ancestor dropped, with the
   consequence rule 2 describes.
4. **Unambiguous:** no two entries named the same ancestor. Two that do may be
   mirrors, or one may be pointed at the wrong CA; either way the round cannot
   tell which ancestors the list meant.

These rules defend against an attacker on the path, not against a compromised
upstream. An authoritative round trusts each `https://` origin and each
`file:///` path to serve the ancestor its entry is meant for. Suppose one serves
the CRL of another certificate in the CA bundle that no entry serves. That CRL
is genuine and names an ancestor the round does not otherwise cover, so the
round would still complete without the entry's own ancestor, and have that
ancestor dropped. Keep the CA bundle to the ancestors the list serves, and watch
`VxCadnoUpstreamCRLRemoved`, which fires on any removal.

A published ancestor that no entry in an authoritative round served is then
dropped, and counted by `vx_cadno_crl_chain_removed_total`: removing an entry
from the list is how you stop publishing an ancestor. That includes ancestors
brought in by `vx-cadno-ctl import --crl-chain`, since once `urls` is set the
list says which ancestors to publish. Any other round only updates: an upstream
that is down, a URL serving an error page, or a list with an `http://` entry in
it can never shrink the chain.

To retire an ancestor from such a list, remove its entry and then make one round
authoritative. For one rollout, replace each remaining `http://` entry with a
`file:///` entry holding a copy of the same CRL (downloaded once, by hand). Put
the `http://` entries back once a round has run; the first runs at startup.

Re-importing the chain without the ancestor (`vx-cadno-ctl import --crl-chain`)
does the same, but only where that command works: the filesystem backend, a CA
key on disk, and vx-cadno stopped. While a rolling update adds or removes an
entry, replicas on the old and new lists can disagree for a round or two.

Two entries that serve the same ancestor are allowed, as mirrors: the newer CRL
is used, and the one that lags still succeeds if it is as new as the CRL already
published, or counts as a regression if it is older. A list with mirrors never
removes an ancestor, by rule 4. The same URL listed twice is refused at startup.

`file:///` entries are read by vx-cadno itself, never through the HTTP client,
so no redirect can reach the filesystem. Each is bounded by `fetch_timeout_sec`
and the same 4 MiB as a response. Unlike `crl_chain.file`, a file that is
missing, empty or caught mid-write is a failed entry. Nothing is removed
and nothing is blocked, so it needs none of the care that
[ordering the writer](#order-the-writer-before-the-server) and
[each failure to read the file](#what-each-failure-to-read-the-file-does)
describe for `crl_chain.file`.

### Publishing from a file

```yaml
crl_chain:
  file: /etc/vx-cadno/upstream-crls.pem
```

It is a PEM bundle of upstream CRLs, re-read by the `crl-chain-refresh`
background job (`crl_chain.refresh_interval_sec`, 1 hour by default) and on
every CRL amendment. The file is **declarative**:
whatever it contains is what gets published, so a CRL removed from it disappears
from the served chain. Refresh it by whatever mechanism you already have (a
mounted Secret, a sidecar, a CronJob), and vx-cadno picks the change up.
Getting the file there in the *first* place carries an
[ordering requirement](#order-the-writer-before-the-server).

#### Order the writer before the server

**Whatever populates `crl_chain.file` must be ordered before the server starts,
not merely started alongside it.**

The refresh job runs a pass immediately rather than waiting out its first tick,
so a file already in place is picked up at startup. A file that is not there
*yet* is not an error, because an absent file is no statement (see below). So
vx-cadno starts, publishes the CA certificate's own CRL alone, and looks again only
after
`crl_chain.refresh_interval_sec` has elapsed. For that whole interval every
agent on the default `certificate_revocation = chain` rejects the CRL it is
served.

This is the ordinary shape of the deployment rather than an unusual one. Where
the thing that writes the file starts concurrently with vx-cadno (a sidecar, a
config-management run, a job fetching a CDP), vx-cadno generally wins the race,
having nothing to fetch.

Nothing rescues that window:

- **No counter moves.** An absent file is not a failure, so
  `vx_cadno_crl_chain_refresh_failures_total` stays flat. The one signal is
  `vx_cadno_crl_chain_last_read_timestamp_seconds` reading `0`, which
  `VxCadnoUpstreamCRLNeverRead` alerts on once the shipped mixin's
  `for: 15m` has passed. At the default hourly interval
  that is a quarter of an hour of
  failing agents before anything fires; at a fifteen-minute interval the outage
  ends about when the alert would have. Neither arrives in time to be a warning.
- **The other trigger does not fire.** The file is re-read on every CRL
  amendment too, but amendments come from revoking or cleaning a certificate.
  That is operator activity, not something a fleet of agents failing verification
  produces. Nor can you count on the scheduled re-sign of the CA certificate's
  own CRL, which runs only as that CRL nears expiry.

If the writer would be fetching the CRLs over HTTP, use
[`crl_chain.urls`](#fetching-upstream-crls) instead, which has no such window:
vx-cadno itself withholds readiness on a store with no upstream CRL. Otherwise,
gate vx-cadno on the file rather than leaving it to the timer. In Kubernetes
that is a native sidecar: run whatever writes the file as an `initContainer`
with `restartPolicy: Always`, and give *that container* a `startupProbe` which
succeeds only once the file is non-empty. A native sidecar's startup probe gates
the containers after it, so vx-cadno cannot start before the chain exists.
Under systemd the equivalent is an ordering dependency (`Before=` on the unit
that writes the file, or an `ExecStartPre=` that waits for it) rather than two
units started together.

The published chart has no dedicated support for this: it exposes
`initContainers`, `extraContainers`, `extraVolumes` and `extraVolumeMounts` as
generic escape hatches, and the sidecar above is assembled from those rather
than configured by a value of its own. See [trust and revocation across
CAs](helm-chart/trust.md#trust-and-revocation-across-cas) for gating on the
file in chart terms. For a writer that would fetch over HTTP, use
`crl_chain.urls` instead.

Probe for a **non-empty** file, not merely an existing one. A zero-byte file is
a deliberate statement here (see the table below), so a probe testing only for
existence passes on exactly the case that publishes no ancestors at all.

#### What each failure to read the file does

Being declarative cuts both ways, so the differences between these cases matter:

| The file is | What gets published | Why |
| --- | --- | --- |
| **absent** | the chain already published, unchanged | An absent file is *no statement*, not a statement that the chain should be empty. It has to be: this path runs on every CRL amendment, so a single revocation on a replica whose Secret has not mounted yet would otherwise truncate the chain for the whole fleet. That would be permanent, because vx-cadno cannot re-sign another CA's list. |
| **empty**, or nothing but whitespace | the CA certificate's own CRL only | An empty file *is* a statement. This is how you say "publish nothing extra". It is also what a failed `cat >` leaves behind, so it is logged at `ERROR`; see the note on atomic writes below. |
| **unparseable** | the chain already published, unchanged | The refresh fails and is counted. This also blocks **revocation** until the file is fixed: refusing to publish half a chain is deliberate, but it does couple CRL amendment to a file refreshed outside vx-cadno. |
| **truncated, or not a CRL bundle** | the chain already published, unchanged | Refused, not read as an empty declaration. A file that does not end on a PEM block boundary, or that decodes to no CRL at all (a block cut mid-write, DER, a certificate bundle, an HTML error page), is a read that failed. It is not the operator asking for an empty chain; only an empty file means that. Leading and interleaved commentary is fine; see below. |
| **carrying a CRL older than the one published** | the newer, already-published CRL for that ancestor; everything else from the file | Not a failure and **not** a block on revocation: the published chain is correct, so the older CRL is passed over and counted by `vx_cadno_crl_chain_regressed_total`. |
| **present but unreadable** (permissions, or a directory mounted at the path) | the chain already published, unchanged | The refresh fails and is counted, and revocation is blocked as for **unparseable**. A Secret projected `0400` root-owned against an unprivileged container is the usual cause. |
| **carrying a delta CRL, or one with an issuing distribution point** | everything else from the file | That CRL is discarded, counted in `vx_cadno_crl_chain_discarded_total` and logged at `WARN`: it is not its issuer's full list, and published in its place it would un-revoke what it leaves out. The file is authoritative, so if it holds no full CRL for that ancestor, the ancestor drops out of the chain. |
| **larger than 4 MiB** | the chain already published, unchanged | Refused rather than truncated: a half-read PEM blob would silently drop CRLs. A real chain is a handful of CRLs. |
| **holding more than 64 CRLs** | the chain already published, unchanged | Refused. The byte bound does not cover this. One ancestor with a long revocation list is legitimately large. Many small CRLs are what cost, since each one's signer is resolved by trial verification against the whole CA bundle while the CRL lock is held. A chain is one CRL per ancestor, so more than a couple of dozen means a directory concatenated by accident or a file appended to instead of replaced. |

> **The one revocation this does not block is auto-renewal's, under
> `superseded_cert_revoke_after_sec: 0`.** When an agent renews with that
> setting, vx-cadno revokes the certificate it just replaced
> (`revoke_on_auto_renew`, on by default) inside the renewal, on a best-effort
> basis. A failure there is logged
> (`AutoRenew: failed to retire replaced certificate`) and the renewal is allowed
> to stand, with no retry. So a chain file that is unreadable at that moment does
> not block the renewal. Instead it skips that one revocation permanently, and the
> superseded certificate stays valid until it expires. `vx_cadno_supersede_failures_total`
> counts it, and `VxCadnoSupersedeFailing` fires on it.
>
> Grep for that message alongside a rising
> `vx_cadno_crl_chain_refresh_failures_total`. The warning names the serial.
> Revoking by subject will not reach it: after the renewal, `revoke --certname`
> retires the replacement instead. Retire the superseded certificate with
> `vx-cadno-ctl revoke --serial <hex>` if the window mattered.
>
> Under the default 24-hour window the renewal only records the predecessor and
> touches neither the CRL nor the chain file. The revocation comes later, from
> the [superseded sweep](#delayed-supersession), and an unreadable chain file
> makes that sweep fail and retry, holding back every due revocation until the
> file is fixed; `vx_cadno_supersede_failures_total` counts it.

**Write the file atomically**: write to a temporary path, then rename. A read
that catches a `cat >` mid-write sees a file that does not end on a PEM block
boundary, which is refused rather than acted on. Revocations fail until the next
complete write lands, and that is deliberate. Treating a truncated read as "the
operator says publish nothing" would delete the ancestor CRLs permanently, since
vx-cadno cannot re-sign them.

The file may carry non-PEM commentary. `openssl crl -text` output is a bundle
of exactly this shape, since its human-readable dump *precedes* each block and
everything before a `-----BEGIN` line is skipped. What is refused is trailing
text after the last block, because that is indistinguishable from a write cut
short. One truncation is inherently undetectable: a write severed exactly on a
block boundary yields a valid, shorter file, and since the file is authoritative
a missing ancestor is a legitimate thing for it to say. Writing atomically is
what closes that case; nothing in the file's content can.

Atomicity does not, however, cover an **empty** write. `cat upstream/*.pem >
bundle.pem` with an empty or unmounted source directory produces a zero-byte
file. That is the deliberate way to say "publish nothing extra", so it is
honoured, and every ancestor CRL is dropped permanently. A file of nothing but
whitespace counts the same. There is no way to tell that apart from intent, so
it is logged at `ERROR` naming how many CRLs are being dropped. If you generate
the file from a script, have the script refuse to write an empty one.

In Kubernetes, mount the file from **its own volume, not with `subPath`**. A
`subPath`-mounted ConfigMap or Secret never receives updates, so the file reads
successfully forever and never changes, and the feature becomes a silent no-op.
No metric distinguishes that from a healthy file:
`vx_cadno_crl_chain_last_read_timestamp_seconds` advances on every read either
way, because the read genuinely succeeds. It is the content that is frozen.

What catches it is the consequence: `VxCadnoUpstreamCRLExpiringSoon` firing on a
deployment that *has* `crl_chain.file` configured is the `subPath` signature.
That warning comes when a tenth of the CRL's life is left, three days on a
30-day CRL; raise the mixin's `upstreamCRLExpiryWarningSeconds` floor if whoever
fixes the file needs longer.

`vx_cadno_crl_chain_last_read_timestamp_seconds` does detect the different case
of a file never opened at all: it reads `0`, and `VxCadnoUpstreamCRLNeverRead`
alerts on it.

If one ancestor appears more than once, only the newest of its CRLs is
published. A CronJob that appends rather than replaces produces such a file. "Newest"
means by CRL number, or by `thisUpdate` for a CRL carrying no `cRLNumber`
(`openssl ca -gencrl` omits it unless `crl_extensions` is configured).
Publishing both would
let a client that stops at the first match be handed the older list, un-revoking
a certificate. Ancestors are told apart by which certificate signed their CRL,
not by issuer name, so a shared root that issued two sub-CAs with the same
distinguished name still gets both their CRLs published.

**An ancestor that disappears from the file is dropped**, and counted by
`vx_cadno_crl_chain_removed_total`. The file is authoritative, so this is the
documented way to stop publishing an ancestor. It is also what a `cat`
glob that matched one file fewer produces, and it cannot be undone here.

The same counter covers a second way an ancestor disappears: its certificate leaving
the CA bundle, so nothing signs its published CRL any more. That one is fixed by
re-importing the bundle rather than by touching the file. Every case is logged
at `ERROR` naming the issuer, and the message says which happened.

**An ancestor's CRL can never move backwards.** A CRL in the file that is older
than the one already published for the same ancestor is passed over and the
published one kept, counted by `vx_cadno_crl_chain_regressed_total`. Ancestors
are matched by which certificate signed their CRL, and ordered by CRL number, or
by `thisUpdate` where there is none.

Publishing the older CRL would un-revoke, fleet-wide, every certificate that
ancestor revoked in between. The usual causes are a stale copy, a rolled-back
mirror or a replay. Unlike a corrupt file, this does *not* block revocation: the
published chain is already correct, so failing would let anyone who can write the
file deny revocation instead.

There is one legitimate cause: an ancestor CA rebuilt from backup that
resumes numbering from a low value while still signing with the same key. To
adopt it, drop that ancestor from the file for one publish cycle and then add the
new CRL back. With nothing published to compare against, it is accepted. (An
ancestor that *re-keys* needs nothing special: a different signing certificate is
a different ancestor to this comparison.)

**Every CRL in the file is signature-verified** against a certificate in the
stored CA bundle before it is served, and discarded with a warning otherwise.
This content goes to every agent, so an unverified file would be a way to inject
arbitrary bytes into every agent's CRL store.

Whether the check can succeed for a given CRL depends on the stored bundle
holding that issuer's certificate: importing the *complete* chain, up to and
including the root, is what makes the root's own CRL publishable.
`vx-cadno-ctl import` and `vx-cadno import-ca-cert` both refuse a bundle that
stops short of a self-signed root. A bundle placed another way (`ca_cert_file`,
an adopted cadir) is not checked, and the CRLs whose issuers are missing from it
are then discarded on every refresh. That is visible rather than silent:
`vx_cadno_crl_chain_discarded_total` counts it and the shipped mixin alerts on
it as `VxCadnoUpstreamCRLDiscarded`.

A CRL signed by the CA certificate is ignored if found in the file. vx-cadno
always rebuilds that one from the inventory, and a stale copy must not be able
to supersede live revocations.

Refreshing the chain re-signs the CA certificate's own CRL, so its number advances even
when no certificate was revoked. That is harmless (the number need only
increase).

Per-issuer freshness is reported as
`vx_cadno_crl_chain_next_update_timestamp_seconds{issuer}`, with
`vx_cadno_crl_chain_this_update_timestamp_seconds{issuer}` beside it,
deliberately separate from `vx_cadno_crl_next_update_timestamp_seconds`, which
continues to mean *the CA certificate's own* CRL. An expiring upstream CRL is fixed at the
parent CA, not here, so it gets its own alert with its own runbook. See the
[mixin](https://github.com/voxpupuli/vx-cadno/tree/main/mixin).

That alert warns once less than a tenth of the CRL's own lifetime remains, so
the notice scales with each CRL's lifetime: about seven hours for a 72-hour CRL,
three days for a 30-day one. Keep the mixin's `upstreamCRLExpiryWarningFraction`
below what each upstream has left when it re-signs, or the warning fires before
every re-sign.

Four counters cover what would otherwise be one warning per cycle in the log,
and they are separate because their remedies are:

- `vx_cadno_crl_chain_refresh_failures_total`: a file that could not be read or
  parsed (fix the file or its mount).
- `vx_cadno_crl_chain_discarded_total`: a CRL dropped because nothing in the
  bundle signed it (complete the CA bundle), or because it is a delta CRL or
  carries an issuing distribution point (supply its issuer's full CRL). The
  `WARN` line says which. With `crl_chain.file`, the published chain is then
  *smaller* than the file.
- `vx_cadno_crl_chain_regressed_total`: a CRL older than the one already
  published (fix whatever refreshes the file).
- `vx_cadno_crl_chain_removed_total`: an ancestor that has disappeared from the
  file altogether (restore it, or accept the removal), or whose certificate has
  left the CA bundle, so its published CRL can no longer be attributed to anyone
  (re-import the bundle).

A fifth series, `vx_cadno_crl_chain_last_read_timestamp_seconds`, reads `0`
where the file is configured but has never been opened.

## Outbound HTTP (`http_config`)

Features that fetch from URLs you configure take an `http_config` block to
configure the client: today that is
[`crl_chain.http_config`](#fetching-upstream-crls). Every feature that gains
one takes the same block, and gets the same client and the same rules. The
OpenBao key provider predates the block and keeps its own `openbao.*` TLS
settings; nothing here applies to it.

```yaml
http_config:
  tls_config:
    ca_file: /etc/vx-cadno/upstream-ca.pem   # replaces the system roots
    # cert_file: /etc/vx-cadno/client.pem    # a client certificate, with key_file
    # key_file: /etc/vx-cadno/client.key
    # server_name: pki.example.com
    # min_version: TLS13                       # TLS12 (default) or TLS13
  follow_redirects: true                       # at most 5; never https to http
  enable_http2: true
  proxy_from_environment: true                 # HTTP_PROXY / HTTPS_PROXY / NO_PROXY
  # proxy_url: http://proxy.example.com:3128   # instead of the environment
  # no_proxy: .svc,10.0.0.0/8                  # with proxy_url only
  # basic_auth:
  #   username: vx-cadno
  #   password_file: /etc/vx-cadno/upstream-password
  # authorization:                             # or this, not both
  #   type: Bearer
  #   credentials_file: /etc/vx-cadno/upstream-token
```

| Key | Default | What it does |
| --- | --- | --- |
| `tls_config.ca_file` | the system roots | A PEM bundle of the CAs that may sign an upstream's certificate. It **replaces** the system roots rather than adding to them. Read at the start of each fetch round, so a rotated bundle is picked up at the next one. |
| `tls_config.cert_file`, `tls_config.key_file` | none | A client certificate, for an upstream that asks for one. Both or neither. Re-read on each new connection, so a renewed certificate needs no restart. |
| `tls_config.server_name` | the URL's host | The name the upstream's certificate is checked against, and the SNI sent. |
| `tls_config.min_version` | `TLS12` | `TLS12` or `TLS13`. |
| `follow_redirects` | `true` | Whether to follow a redirect. At most 5 are followed, and **never** one from `https` to `http`, whatever this says. |
| `enable_http2` | `true` | Whether HTTP/2 may be negotiated. |
| `proxy_from_environment` | `true`, or `false` when `proxy_url` is set | Take the proxy from `HTTP_PROXY`, `HTTPS_PROXY` and `NO_PROXY` (or their lower-case forms). Read at the start of each round. |
| `proxy_url` | none | Send every request through this `http`, `https` or `socks5` proxy. It must not carry credentials. Cannot be combined with `proxy_from_environment: true`. |
| `no_proxy` | none | Hosts, domains and CIDRs that bypass `proxy_url`, in `NO_PROXY` syntax. Needs `proxy_url`; with the environment, set `NO_PROXY`. |
| `basic_auth.username`, `basic_auth.password_file` | none | HTTP basic authentication. The password is read from the file on every request. |
| `authorization.type`, `authorization.credentials_file` | `Bearer` | An `Authorization: <type> <credentials>` header, the credentials read from the file on every request. Not `Basic`; use `basic_auth`. |

Credentials go on every request the block's client makes. For
`crl_chain.http_config` that means every http(s) entry in the list, which is why
`crl_chain` refuses them beside a plain `http://` entry. On a redirect they
follow only to the same host or a subdomain of it, and are dropped anywhere
else, as net/http does. A credentials file is trimmed of surrounding
whitespace, so a trailing newline does not matter, but it must hold a single
line. Every file the block names is read with a time limit, so a mount that has
hung fails the request, or the round, rather than wedging the fetch job.

The block has no environment variables: it is YAML only.

### Differences from Prometheus

The block is modelled on Prometheus's
[`<http_config>`](https://prometheus.io/docs/prometheus/latest/configuration/configuration/#http_config),
and its keys mean the same things there. It is a subset, with these
differences:

| Prometheus | vx-cadno |
| --- | --- |
| `proxy_from_environment` defaults to `false` | Defaults to **`true`** (unless `proxy_url` is set). A block copied from Prometheus therefore starts using `HTTP_PROXY` / `HTTPS_PROXY` where it did not before; on a cluster with an egress proxy or a mesh, set `proxy_from_environment: false` to keep the requests direct. |
| `follow_redirects` follows up to 10 redirects, `https` to `http` included | At most 5, and never from `https` to `http`. |
| Inline `basic_auth.password`, `authorization.credentials` and `bearer_token` | Not accepted: credentials come from files only (`password_file`, `credentials_file`). The configuration is often a Kubernetes ConfigMap, which is no place for a secret. |
| `tls_config.min_version` accepts `TLS10` and `TLS11` | `TLS12` or `TLS13` only. |
| `bearer_token_file` | Not supported: use `authorization.credentials_file`, which sends the same `Bearer` header. |
| `oauth2`, `http_headers`, `proxy_connect_header`, `basic_auth.username_file`, inline `tls_config.ca` / `cert` / `key`, `tls_config.insecure_skip_verify`, `tls_config.max_version` | Not supported. |

## Serving OCSP

The OCSP responder, `POST /ocsp` and `GET /ocsp/{request}` (also under
`/puppet-ca/v1/`), is off by default. Set `enable_ocsp` to serve it:

```yaml
enable_ocsp: true
```

It is off by default because it is an unauthenticated endpoint that signs. A
request carrying a nonce bypasses the response cache, so each one costs a CA-key
signature, and under `ca_key_provider: openbao` a Transit call as well. Puppet
agents check revocation against the CRL and never query it, so a deployment
without OCSP verifiers loses nothing by leaving it off. While it is off both
paths answer `404`, as they would from OpenVox Server, which has no responder.

`enable_ocsp` and `ocsp_url` are independent. `ocsp_url` decides only whether
issued certificates advertise a responder in their authority information
access extension, and it may name one somewhere else; it does not serve this
one. If `ocsp_url` is set and `enable_ocsp` is not, vx-cadno logs a warning at
startup, because certificates then advertise a responder it does not serve.
That is expected when the URL names an external responder, and a mistake when it
names this one.

With the responder off, nothing reads the serial index it answers from, so the
job that syncs the OCSP index is not started on any backend and the
`vx_cadno_ocsp_index_*` series are not exported. See
[OCSP status across replicas](#ocsp-status-across-replicas). The inventory's
integrity is still re-checked on a timer, by the separate
[inventory verification](#inventory-verification) job.

### Rate limit

While the responder is served, `ocsp_rate_limit` caps the OCSP requests each
client IP address may make per minute. The default is 300, five a second. What
follows about how a client is identified, and how its budget behaves behind a
proxy, applies to `csr_rate_limit` as well. That is the only per-IP limit a
deployment without OCSP has. Its refusals are counted in
`vx_cadno_csr_rate_limited_total`; see
[CSR submissions](metrics.md#csr-submissions).

```yaml
ocsp_rate_limit: 300   # -1/unset = 300; 0 = no limit
```

Every request counts, whatever it holds: nonced, nonce-free, malformed, and
either method on either path. The nonced ones are the reason for the limit,
since each costs a signature. Counting a malformed one keeps a flood from going
uncounted for being malformed. A client over its budget is answered RFC 6960
`tryLater` over HTTP `429 Too Many Requests` until its minute is up, which costs
no CA-key work. The budget is separate from `csr_rate_limit`'s, so
verifier traffic from an address does not spend its agents' CSR submissions.

Five a second is far above what a stapling server or an occasional `openssl
ocsp` needs, and holds one anonymous address to an average of five CA-key
signatures a second on each replica. The window is a fixed minute, not a
per-second cap: one address can spend its whole budget at once, and up to twice
the budget across a window boundary. Raise it for a verifier that checks every
connection without caching, which a limit hit shows as
`vx_cadno_ocsp_rate_limited_total` rising.

The budget is kept in memory by each replica, so behind a load balancer a
client's ceiling is `ocsp_rate_limit` times the number of replicas it can
reach. Size the setting, or a limit at the proxy, with that in mind.

Each replica tracks at most 100,000 addresses at once. A new address arriving
while every tracked window is still live is refused as if over its limit, until
windows expire. Past that point the choice is between refusing new clients and
not limiting them, and the second is the flood winning. Addresses already
tracked keep their budgets throughout. `csr_rate_limit` has the same cap. While
a replica is in that state it logs `Per-IP rate limiter is full` at `Warn`,
naming the limiter (`ocsp` or `csr`), at most once every 6 seconds.

That refusal can be provoked. With each IPv6 address counted on its own, one
host holding a routed `/64` can fill the cap by itself, at about 1,700 requests
a second for a minute. Every new client of that limiter on that replica is then
refused until windows expire: new verifiers when the `ocsp` limiter is full, and
new agents submitting their first CSR when the `csr` one is. The two
limiters fill separately. Plan for it if vx-cadno is reachable over IPv6 from
networks you do not control.

The address is the TCP peer's. `X-Forwarded-For` and similar headers are not
trusted, because vx-cadno takes direct connections and has no trusted-proxy
setting. It does not accept the PROXY protocol either. So behind a proxy
that does not preserve the client's address, the per-IP limits become one
shared bucket per replica. TLS passthrough through haproxy-ingress, the
chart's [Ingress](helm-chart/networking.md#ingress) setup, is one such case: vx-cadno
sees every connection come from the controller's address. Then:

- `csr_rate_limit`, 60 a minute by default, is one budget for every agent
  submitting a CSR through the proxy, so a fleet enrolling at once is refused
  past the 60th request in a minute.
- `ocsp_rate_limit` is likewise one budget for every verifier.
- The cap of 100,000 tracked addresses above cannot be reached, so the cap
  never refuses a new client.
- `rate_limit_ipv6_prefix_length` has no effect, since every request carries
  the proxy's one address.

An `HTTPRoute` or a TLS-terminating ingress behaves the same way. Size each
limit for the whole fleet behind the proxy, or turn it off with `0` and limit at
the proxy instead.

By default each IPv6 address is its own client. A host holding a routed `/64`
can then send from as many addresses as it likes and get a budget for each.
Against such a client the limit does not bound the signatures it can provoke
(the signing bound below still caps the total), and it can fill the cap on
tracked addresses described above. `rate_limit_ipv6_prefix_length` closes both
by counting every address under a prefix as one client:

```yaml
rate_limit_ipv6_prefix_length: 64   # 1-128; 128, the default, is per address
```

`64` is the usual choice, since a `/64` is the smallest prefix normally routed
to one host or one LAN. `56` or `48` suit sites where one customer or attacker
holds a larger allocation. The cost is that every legitimate client inside the
prefix shares one budget too: a site whose verifiers or agents reach vx-cadno
from many addresses in one `/64` needs a limit sized for all of them.

The setting covers `csr_rate_limit` as well. IPv4 addresses, including
IPv4-mapped IPv6 ones, are always counted one by one. A value outside 1-128
refuses startup. The advice above is for clients that reach vx-cadno directly.
Behind a proxy that hides their addresses, such as TLS passthrough through
haproxy-ingress, every request carries the proxy's address and the setting
changes nothing.

The limit and the [CA-key signing bound](#bounding-ca-key-signing) answer
different questions. The bound caps signatures in flight across every client
together, and the limit caps one address's request rate. Without the limit, one
address could keep the bound full by itself and leave every other verifier
answered `tryLater`.

## OCSP status across replicas

Everything in this section applies only while `enable_ocsp` serves the
responder.

The responder answers from a second per-process copy of shared state: an index
of every serial in the inventory. A serial the index does not hold is answered
`unknown` before the CRL is consulted at all. The index therefore decides whether
the responder will speak about a certificate, and the CRL decides what it says.

Like the CRL cache, that index is built at startup, and a process adds only its
own issuances to it. On the shared backends a replica would therefore answer
`unknown` for every certificate one of its peers signed until it restarted, even
though the certificate is valid and the inventory row is in shared storage.

`ocsp_index_sync_interval_sec` closes that. Each replica re-reads the inventory
on the interval and adds what it does not already hold. The interval is therefore
the worst-case window in which a newly issued certificate is reported as
unrecognised elsewhere in the fleet. The default is five minutes. That is longer
than the CRL sync's minute because the inventory is much larger than the CRL and
because `unknown` is not fail-open.

What that window does and does not mean:

- **It is not a revocation bypass.** `unknown` is not `good`, and the mTLS
  admission path reads the CRL rather than this index. What the window costs is
  a peer's ability to say `revoked` at all: an index miss answers before the CRL
  lookup, so during it the responder is silent about a certificate's revocation
  rather than wrong about it.
- **Whether a client notices depends on its soft-fail policy.** A verifier that
  treats `unknown` as a failure sees one replica reject a certificate the others
  accept, which is an unpleasant split to diagnose; one that soft-fails sees
  nothing.
- **An `unknown` is not cached anywhere, by anyone.** A `good` or a `revoked`
  is pre-signed and held for four hours, here and in the verifier. This replica
  does not keep an `unknown`. The response carries no `NextUpdate` and (on the
  GET form) `Cache-Control: no-store`, so no verifier or proxy keeps one either.
  The window above is therefore the whole delay, with no four hours added: an
  index refresh changes the answer on the very next request that reaches this
  replica.
- **The pass also removes.** A serial another replica's expired-certificate
  cleanup has pruned leaves this index on the next pass, taking its cached
  response with it, so `vx_cadno_ocsp_index_serials` tracks the inventory
  downward as well as upward.
- **`filesystem` and `sqlite` are single-node**, so the job has nothing to find
  there and is not started at all. The index stays as it was built at startup,
  and this job pays no periodic inventory read
  ([inventory verification](#inventory-verification) still does).

The read takes no cluster lock and does not re-sign anything, but it is not
free. It is the whole inventory, so unlike the CRL sync its cost grows with the
number of certificates ever issued. Each pass reads the whole inventory once, as
a blob or as a row fetch depending on how the backend stores it, plus the small
integrity value either way.

The five-minute default buys that cost back. Lengthening the interval trades cost
against the window. There is no separate switch to turn the job off, because a
deployment that serves `/ocsp` should not be able to opt out of answering
correctly. One that does not serve it stops the job with `enable_ocsp`.

The cost scales with certificates ever issued, not certificates currently
valid, because the inventory keeps a row per issuance for the life of the store.
On a long-lived or high-churn fleet that grows without bound. The knob that
bounds it is `enable_expired_cert_cleanup`, which is off by default. It prunes
rows for certificates that expired more than `expired_cert_retention_sec` ago,
and so caps what this job (and the startup index build) has to read. Because of
the cleanup's own cost, it is best turned on before the inventory is large rather
than after.

It prunes in steps of up
to 100 certificates, so that a revocation never waits long behind it, and each
step reads the whole inventory. On the filesystem backend, the default, each
step also rewrites the whole inventory file and its integrity value; on SQLite,
PostgreSQL and MySQL it rebuilds the integrity chain over every surviving row.
So a first pass over a backlog of N expired certificates in an inventory of I
rows does about N/100 full passes over I. That is 1,500 of them for 150,000
expired certificates.

A step that drops entries from the CRL also re-signs it. That re-runs the
Kubernetes export for any `kubernetes_export` target carrying the CRL and, on
etcd, writes a new revision of the CRL until compaction.

Each step also holds vx-cadno's in-memory lock for its whole length (the prune,
the CRL re-sign and the deletions after it), at most 15 seconds plus any CA
signature in flight. That lock is not only issuance's. OCSP answers, cached ones
included, wait on it too, once a step for as long as the pass lasts. The
readiness check (`/healthz/ready`) takes no lock, so a long step cannot take a
replica out of its Service.

The prune has a ceiling of its own. A step's prune gets half of the step's 15
seconds, about 7.5, to read, verify and rewrite the whole inventory. No setting
lengthens it, because the step's length is what bounds a revocation's wait. A
prune that runs out of time before committing anything removes nothing. The pass
fails with `the inventory prune ran out of its share of a sweep step`, and every
later pass fails the same way until the inventory is read faster.

A prune that fails part-way keeps what it removed. That can happen between etcd
batches, or in the filesystem backend's integrity update after the inventory is
rewritten. vx-cadno cleans those entries up, and the pass still reports the
error.

As a guide, on a local NVMe disk one step took about 1 second over a
2-million-row filesystem inventory and about 3 seconds per million rows on
SQLite. Slower storage lowers the ceiling in proportion. Turning the cleanup on
before the inventory is large keeps it well clear (see
[locking](development/locking/known-gaps.md#known-gaps)).

Watch `vx_cadno_ocsp_index_serials` across replicas to confirm they agree, and
`vx_cadno_ocsp_index_sync_failures_total` for a replica that cannot catch up.
The shipped alerting mixin counts those failures over `ocspIndexSyncWindow`,
which has to grow with `ocsp_index_sync_interval_sec` or the alert can no longer
fire (see [storage-retry alerts](metrics.md#storage-retry-alerts)). A
replica reading *above* its peers is not a fault: a pass that overlaps a local
issuance defers its removals to the next one, so a busy replica can hold pruned
serials a little longer.

## Inventory verification

Every replica re-reads the whole inventory once per
`inventory_verify_interval_sec` (five minutes by default) and checks it against
its stored integrity value: the whole-blob HMAC, or the hash-chain head on the
backends that store rows. It runs on every backend, whatever `enable_ocsp`
says, so an edit made outside vx-cadno is reported within an interval rather
than at the next restart.

```yaml
inventory_verify_interval_sec: 0   # 0 = built-in default (5m); at most 30 days
```

A pass takes no cluster lock and writes nothing. A mismatch counts into
`vx_cadno_inventory_verify_failures_total{reason="tampered"}`, which the
shipped `VxCadnoInventoryTampered` alert pages on. An inventory that cannot be
read at all counts under `reason="read_error"` instead. Neither stops vx-cadno.
What a mismatch means is in
[the inventory store's design notes](development/inventory-store.md). Once the
cause is established,
[`vx-cadno rebuild-inventory-hmac`](operator-cli.md#rebuild-inventory-hmac-re-asserting-inventory-integrity)
is the supported way back.

The cost is one read of the whole inventory per replica per interval, so like
the OCSP index sync it grows with every certificate ever issued, and
`enable_expired_cert_cleanup` is what bounds it. With `enable_ocsp` set on a
shared backend the inventory is read twice per interval, once by each job.

The shipped mixin's two inventory alerts are sized for the default interval.
`VxCadnoInventoryTampered` counts over one hour, which needs an interval of
30 minutes or less; past that, raise `inventoryTamperWindow` to at least twice
the interval, or the page resolves and re-fires between passes.
`VxCadnoInventoryUnreadable` warns on three failed passes in 30 minutes, so
its window should hold four intervals. Past 7.5 minutes, raise
`inventoryUnreadableWindow` with the interval, or that alert may flap and, at a
long enough interval, never fire. See the
[mixin's configuration table](../mixin/README.md#configurable-thresholds).

## Bounding CA-key signing

`ca_signing_concurrency` caps how many CA-key signatures may be in flight at
once. Certificate issuance, CRL re-signing and the OCSP responder share the cap
because they share one key. What needs bounding is the load on whatever holds
that key, not the load on any one endpoint. With `enable_ocsp` off, issuance and
CRL re-signing are its only consumers, and nothing sheds.

```yaml
ca_signing_concurrency: -1   # -1/unset = max(4, GOMAXPROCS); 0 = unbounded
```

### Why there is a bound at all

While `enable_ocsp` serves it, `/ocsp` is unauthenticated and an OCSP cache
miss signs. [`ocsp_rate_limit`](#rate-limit) caps each client address's request
rate, but not the total across addresses. Without a cap, anonymous callers can
drive as many concurrent signatures as they can open connections, against the
same key and the same signer that issuance uses.

### Issuance waits; OCSP is refused

The two halves behave differently, and the asymmetry is deliberate:

- **Issuance and CRL re-signing queue** for a slot. They are authenticated, and
  refusing a certificate a client asked for in order to protect an
  unauthenticated responder would be the wrong way round.
- **The OCSP responder sheds**, answering RFC 6960 `tryLater` over HTTP 503
  after a short wait. Letting it queue would convert unbounded signing into
  unbounded queueing and bound nothing.

Shedding is cheap here in a way that is specific to OCSP: a non-success OCSP
response carries no signature, so a refused request costs no CA-key work.

Verifiers see `tryLater` as "ask again", not as "this certificate is bad". A
verifier configured to hard-fail on an unavailable responder will still treat
sustained shedding as a revocation-checking outage, so the limit wants to be
above your steady-state verifier traffic, not merely above your issuance rate.

### Choosing a value

The right number is a property of your signer, which vx-cadno cannot
discover:

| Deployment | Guidance |
| --- | --- |
| Isolated signer (the default) | The built-in default is sized for this: signing is CPU-bound in the signer child, so past `GOMAXPROCS` extra concurrency buys latency and memory rather than throughput. |
| `ca_key_provider: openbao` | **Set this explicitly.** Every signature is a network round trip to a Transit key that other consumers may share, and the default (derived from this host's CPU count) is unrelated to what that key can sustain. vx-cadno logs a warning at startup if you leave it unset here, naming the value it derived. |
| Single-process software key | The default is fine. |

The shipped default is a *ceiling*, not a tuning. Its only job is to keep the
number finite; it is not a claim about what your signer can take.

The bound is per process. Running N replicas against one shared OpenBao
Transit key permits N × `ca_signing_concurrency` concurrent operations against
that key, so size it against your replica count.

### Watching it

Three metrics (see [metrics.md](metrics.md)):

- `vx_cadno_ca_signing_in_flight`: signatures in flight now.
- `vx_cadno_ca_signing_limit`: the configured ceiling; `0` means unbounded.
- `vx_cadno_ca_signing_shed_total`: OCSP responses refused with `tryLater`.

Sustained shedding while the signer has capacity to spare means the limit is
too low. Shedding under an unauthenticated flood is the bound doing its job.

## Clock skew and NotBefore

Every **leaf** certificate vx-cadno issues is backdated: its `NotBefore` is set a
little earlier than the moment it was signed, so a client whose clock is behind
vx-cadno's still accepts a certificate that has just been issued. Without it, an
agent running a few seconds slow rejects its own brand-new certificate as not
yet valid.

`leaf_backdate_sec` sets how far, and defaults to **5 minutes**. It assumes the
fleet's clocks are synchronised, which is what NTP is for. A client further out
than the backdate refuses a new certificate as not yet valid until its own clock
reaches `NotBefore`, or is corrected. That is the intended behaviour, not a gap
in it. Five minutes of skew is a clock-sync fault, and a fault is better seen
than absorbed: a backdate wide enough to hide one is a defect wearing a safety
margin.

It applies to every leaf, whether signed from a CSR, generated, renewed or
managed. Raising it therefore widens the window in which every certificate is
valid before anyone asked for it. A negative value is refused at startup, because
it would issue certificates that are valid only in the future. So is anything
above 30 days, for the same reason in the other direction: this is a clock-skew
tolerance, and a certificate valid that far before it was issued is not one.

It does **not** govern the CA certificate, which is backdated a fixed 24
hours at bootstrap. That one is written once, by the process that
creates it, and nothing renews it on a timer, so this setting does not reach it.

The setting also feeds the managed-certificate renewal decision, which derives
how much serving life a certificate was granted by subtracting the backdate from
its validity period. Changing the setting therefore mis-measures certificates
already issued under the old value, by exactly the difference; the error is
bounded and corrects itself at the next issuance.

## Delayed supersession

A renewal replaces a certificate. What happens to the one it replaced is
`superseded_cert_revoke_after_sec`, and the default is **24 hours**: the
predecessor is recorded and stays valid for that long, and a sweep revokes it
once the window elapses. Both certificates verify in the meantime.

The window exists for a certificate that other parties are actively verifying.
The verifiers do not all learn about a replacement at once, so such a certificate
can be replaced without a gap only if the predecessor outlives the moment the
replacement is published. An agent renewing its own credential does not need the
window: it holds both and stops presenting the old one. The default is set for
the harder case.

24 hours is chosen to comfortably exceed the interval on which a fleet notices a
renewal, while staying short enough that a replaced credential is not a standing
one. A `managed_certs` entry's `revoke_after` is this same window asked about a
component certificate, and it defaults to this setting. See [managed
certificates](#managed-certificates).

An operator's renewal through
[`POST /renew/{subject}`](api.md#renewal-by-an-operator) uses this window too.
That is the case it was set for: a certificate held by something that is not
renewing it itself, and has to be told about the replacement.

What can happen to a certificate once a renewal replaces it:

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
  state "In use" as Current
  state "Superseded, still valid" as Pending
  state "Replaced, not recorded" as Kept
  state "Revoked" as Revoked
  state "Expired" as Expired
  [*] --> Current
  Current --> Pending: replaced, window above 0
  Current --> Revoked: replaced, window 0
  Current --> Kept: same-key renewal, revoke_on_auto_renew false
  Pending --> Revoked: first sweep after the window ends
  Pending --> Revoked: subject revoked or cleaned
  Kept --> Expired: reaches its own expiry date
  Revoked --> [*]
  Expired --> [*]
```

If your threat model does not tolerate a replaced credential outliving its
replacement at all, set `superseded_cert_revoke_after_sec: 0`: a renewal then
revokes its predecessor before returning. That is an explicit choice and not the
same as leaving it unset.

Two other settings can still leave a predecessor valid:

- `revoke_on_auto_renew: false` keeps a same-key renewal's predecessor until it
  expires (see the table below).
- A `managed_certs` entry's own `revoke_after` sets the window for that
  certificate in place of this one.

While a window is open, the predecessor is on the pending-supersession list
(`superseded.json` in the cadir on the filesystem backend) and counted by
`vx_cadno_supersede_pending`.

**The window is a deliberate weakening, and because it is the default it is one
you inherit rather than choose.** For its whole length the replaced certificate
is still a valid credential. On the CSR-body (re-key) renewal path the replaced
*private key* is too, since that path issues against a new key and the old one
keeps working until its certificate is revoked. Everything a compromised
predecessor could do, it can still do until the sweep catches up.

Two things bound that, and they are why the default is defensible:

- a superseded certificate cannot renew itself, so the exposure ends with the
  window;
- revoking the subject revokes a recorded predecessor in the same call.

If you are replacing a certificate *because* it was compromised, still do not
rely on the window: revoke the serial directly with
`vx-cadno-ctl revoke --serial <hex>`, or set the window to 0 for that
deployment.

Two settings, two questions:

| Setting | Question |
| --- | --- |
| `revoke_on_auto_renew` | *Whether* a same-key renewal retires its predecessor at all: an agent's auto-renewal, or an operator's `POST /renew` with an empty body. `false` keeps it valid until it naturally expires and records nothing. |
| `superseded_cert_revoke_after_sec` | *When*, on every path that retires a predecessor: both agent renewal paths, an operator's `POST /renew`, and the managed-certificate reconcile. `0` means inside the renewal call; unset means 24 hours later. A `managed_certs` entry can override it per certificate with `revoke_after`. |

With `revoke_on_auto_renew: false` the auto-renewal path records nothing,
whatever the delay says. The CSR-body path, which always retires what it
replaces, still honours the delay.

Before you rely on it:

- **Each entry keeps the window it was given.** The due time is fixed when the
  supersession is recorded. Shortening the setting later changes what future
  renewals record; it does not retroactively expire a window a fleet may be
  mid-way through relying on, and lengthening it does not extend one.
- **The sweep runs whatever the setting says, including zero.** It is what
  drains due entries. Apart from it, only revoking or cleaning a subject removes
  that subject's entries. Gating the sweep on the delay would therefore strand
  every entry recorded under an earlier configuration, including one recorded
  before an operator set the window to 0. On a store that has never recorded a
  supersession each pass is a single absent-key read taking no cluster lock: the
  sweep rules the work out before acquiring one.
- **A pass costs one CRL re-sign per 100 due certificates.** The sweep
  collects due entries in steps of up to 100 and amends the CRL once per step
  (one read, one signature, one write) rather than once per entry. Under
  [`ca_key_provider: openbao`](openbao-transit.md) it is likewise one remote
  Transit round trip per step.

  That matters most in the case a per-entry sweep
  would handle worst: a large backlog coming due at once, after a fleet-wide
  outage or a passphrase rotation.

  Each step holds the shared CRL lock on its
  own, for at most 15 seconds plus any CA signature already in flight
  (normally milliseconds; about 10 seconds for a slow OpenBao signer, see
  [locking](development/locking/known-gaps.md#known-gaps)). The sweep pauses for
  a second between steps.

  On the replica running the sweep a revocation goes first: a step does not
  start while one is waiting. On another replica it waits for the step in
  progress and for any steps other replicas already have queued, and on Redis,
  whose lock is polled, it can miss the pause and wait for one more; see
  [locking](development/locking/known-gaps.md#known-gaps).

  A step that cannot amend the
  CRL ends the pass. It leaves every entry still due on the list and raises
  `vx_cadno_supersede_failures_total`, and the next pass retries them.

  Each
  step also reads and rewrites the whole pending-supersession list, so a
  backlog of D due entries costs about D/100 list rewrites; on etcd each
  rewrite is a new revision until compaction. Each step's CRL re-sign likewise
  re-runs the Kubernetes export for targets carrying the CRL and, on etcd, adds
  a revision of the CRL.
- **Revoking a subject retires its pending predecessor too.** `revoke --certname`
  and `DELETE /certificate_status` retire the subject's current certificate
  *and* anything of that subject's still inside its window, in the same call.
  Otherwise containing a compromised node would leave a second working
  credential for it in circulation. A predecessor whose supersession was never
  recorded is not reachable that way; see the failure counter below.
- **A superseded certificate cannot renew itself.** It is absent from the CRL
  for the length of its window, so the renewal paths check the pending list as
  well. Without that, the credential the window keeps alive could mint a fresh
  full-lifetime successor and leave the window behind. If the list cannot be
  read, renewals are refused rather than admitted. That check runs whatever the
  window setting says, so a store that cannot serve the `superseded` key refuses
  renewals even on a deployment that never enabled a window.
- **The sweep interval is added to the window in the worst case.** A certificate
  due at 12:00 is revoked on the first pass after that, so keep
  `superseded_cert_sweep_interval_sec` (15 minutes by default) well below the
  window. vx-cadno warns at startup when it is not shorter than the window,
  naming the worst-case effective window. With the default interval, any window
  of 15 minutes or less trips it.
- **Safe on every replica.** Each step's list rewrite and the revocations it
  drives run under the CRL lock shared across the cluster, which is released
  between steps. Replicas running the sweep at once therefore share a large
  backlog without revoking any entry twice, and a replica that arrives once it
  is gone finds the list already drained. No leader election.
- **Watch `vx_cadno_supersede_pending`** for how many certificates are inside
  their window right now, and `vx_cadno_supersede_failures_total` for
  supersessions that were lost or could not be carried out (see
  [metrics](metrics.md#delayed-supersession)). A pending count that does not fall
  means the sweep is not completing.

## Managed certificates

`managed_certs` is how vx-cadno issues and renews certificates for OpenVox
components without anybody hand-issuing them, converting them to Secrets, and
hand-renewing them later. Install vx-cadno with this configured and the component
certificates exist and stay current.

It is not a general-purpose certificate authority for a cluster. A certificate
vx-cadno does not like is refused rather than accommodated, and the set of things
it will issue is exactly the set an administrator wrote in this file.

```yaml
managed_certs:
  - certname: puppetserver.openvox.svc.cluster.local
    names: [puppetserver, puppetserver.openvox.svc, puppetserver.openvox.svc.cluster.local]
    ttl: 2160h
    renew_before: 720h
    revoke_after: 24h
    store:
      secret:
        name: puppetserver-tls
        namespace: openvox

  - certname: openvoxview.example.com
    names: [openvoxview.example.com]
    ip_addresses: [10.0.0.42]
    usages: [serverAuth]
    reuse_key: true
    store:
      files:
        cert: /etc/openvox/ssl/openvoxview-cert.pem
        key: /etc/openvox/ssl/openvoxview-key.pem
        ca: /etc/openvox/ssl/ca.pem
```

A reconcile pass walks the list every `managed_cert_interval_sec` (15 minutes by
default) and once at startup, so a fresh deployment does not wait an interval
for the certificate whatever depends on it needs. Each entry is independent. One
whose store is unreachable is logged and retried on the next pass while the rest
carry on, and `vx_cadno_managed_certificate_reconcile_failing` reads `1` for it
until a pass succeeds (see [metrics](metrics.md#managed-certificates)).

> **This block has no environment variable and no flag.** An entry is a nested
> structure with a list of names and a choice of store, and expressing that
> outside YAML would mean inventing a second syntax for it. It is also
> file-only in the Helm chart's sense: set it under `config.managed_certs`.

### The certificate

| Key | Required | Unset means |
| --- | --- | --- |
| `certname` | yes | n/a |
| `names` | at least one name, of any kind | no DNS names |
| `ip_addresses`, `email_addresses`, `uris` | " | none of that kind |
| `usages` | no | `serverAuth` and `clientAuth` |
| `ttl` | no | `leaf_validity_days`, then the built-in |
| `renew_before` | no; positive if set | a third of the certificate's lifetime |
| `revoke_after` | no | `superseded_cert_revoke_after_sec` |
| `key_algo` / `key_size` | no | `leaf_key_algo` / `leaf_key_size`, then the built-in |
| `reuse_key` | no | `false` (re-key on every renewal) |

`ttl`, `revoke_after` and the key settings **inherit the global setting** when
unset rather than resetting to a built-in, so raising `leaf_validity_days`
lengthens a managed certificate that did not set its own `ttl`. (`usages` and
`reuse_key` have no global counterpart; unset means the built-in.)

**`renew_before` follows the lifetime when unset.** The window is then a third
of each certificate's forward lifetime (its validity less `leaf_backdate_sec`),
measured on the certificate as it stands, which is cert-manager's default. So it
tracks `ttl`, or whatever `ttl` inherited, and shortens with the certificate when
the CA certificate's remaining life caps it. A 90-day certificate is replaced 30
days before it expires. One issued for 21 days because the CA certificate had no
more is replaced 7 days out.

`renew_before: 0` is refused rather than read as unset, because a certificate
replaced only once it has expired is the outage the renewal loop exists to
prevent. Omit the key for the default.

**A short-lived certificate on the default window renews inside the expiry
alerts.** A managed certificate has an inventory row, so the mixin's leaf-expiry
alerts cover it. They warn below 7 days of remaining life and go critical below
1 day (`leafExpiryWarningSeconds`, `leafExpiryCriticalSeconds`; see [the
mixin](../mixin/README.md)). A third of a lifetime under 21 days is under 7
days, so such a certificate trips the warning before every renewal, and one
under 3 days trips the critical alert as well. That is the certificate's
lifetime, whether its own `ttl` or inherited.

For a certificate that short, either set `renew_before` above the warning
threshold or lower the thresholds through the mixin's `_config`. The half-life
cap allows the former only for a lifetime longer than 14 days. An explicit window
on a short lifetime has always had the same interaction; the default only means
nobody chose it.

**`key_algo` and `key_size` inherit as a pair.** Setting either one stops the
other inheriting: the unset half falls to the algorithm's own built-in (RSA 4096,
or ECDSA P-384) rather than to `leaf_key_size`. So on a deployment configured
`leaf_key_algo: ecdsa` with `leaf_key_size: 521`, an entry writing `key_algo:
ecdsa` alone gets P-384, not P-521. Write both or neither.

Durations are written in Go's syntax: `2160h` for ninety days, `720h` for
thirty, `24h`, `90m`. That differs from the `_sec` integers elsewhere in this
file, and deliberately: days cannot express a six-hour `revoke_after`, and
seconds are unreadable at thirty days. The `2160h`-for-ninety-days wart is the
price. A bare number is refused rather than guessed, because `ttl: 2160` could
mean either unit.

**`certname` goes through vx-cadno's grammar for a name it issues**, so a bad
name (one ending in `.` or `-` included) is refused at startup rather than
discovered at issuance. Each name occupies the ordinary inventory slot for that
subject. The certname `ca` is refused at startup as well, here and in
`serving_cert`. No path that generates a private key accepts it, because the key
`POST /generate/ca` writes would be `private/ca_key.pem`, easily taken for the CA
private key. Choose another certname.

**Two managed certificates cannot share a certname**, and neither can a managed
certificate and [`serving_cert`](#vx-cadnos-own-serving-certificate): both are
refused at startup, naming both entries, because they would replace each other
on every pass. **A managed certificate and an agent sharing one is not prevented**, and
cannot be, because an agent enrols whenever it likes, long after this
configuration was read. They contend for the single inventory slot that certname
has, and the one that issues last displaces the other.

Only one direction is reported. A managed issuance that displaces an agent's
certificate logs the displaced serial; see [When something goes
wrong](#when-something-goes-wrong) below for that line and the command that
retires it. **The reverse is silent.** Neither the renewal nor the auto-renewal
path consults `managed_certs`. An agent renewing under that certname therefore
takes `cert/<certname>` back with nothing logged at all, leaving the managed
certificate reachable only by serial. What shows it is a second inventory row
under the certname, and the component's own failure once its store is next
reconciled over. Give a managed certificate a certname nothing else enrols
under.

**There is one case `reuse_key` does not protect against.** The key-reuse check
asks whether the stored key belongs to a certificate issued under the CA
certificate for this certname. Another subject's material is therefore rejected,
but a certificate for *this* certname, signed by the CA certificate but not
written by this entry, satisfies it. If such a certificate and its key are in the
store, `reuse_key` will reuse that key, and a reissue retires the certificate it
replaces like any predecessor, unless it was already revoked.

**Displacement is reported, not prevented.** A *displaced* certificate is one
that vx-cadno holds for this certname and that is not the one in the entry's
store. vx-cadno logs the displaced
serial and the command that retires it rather
than revoking anything on its own, because the certificate is a legitimate one
for that name and vx-cadno cannot tell an operator's deliberate hand-off from
a mistake.

**A certificate can be named four ways**, and at least one name of some kind is
required. `names` carries the DNS entries, and `ip_addresses`,
`email_addresses` and `uris` carry the other three subjectAltName types. An IP
address is the case that makes the others concrete: a component reached at a
fixed address has nothing else to be named by. (Why the DNS key is
[`names` rather than `dns_names`](development/design-notes.md#the-names-key-for-dns-entries).)

An address vx-cadno cannot parse, or a URI with no scheme, is refused at startup
naming the string. Both would otherwise reach the certificate as a name that
matches nothing, on a certificate that looks perfectly well-formed.

**Names are used verbatim.** Two behaviours that apply to a submitted CSR
deliberately do not apply here:

- `promote_cn_to_san` does not add the certname. An entry that wants its
  certname as a subject alternative name says so, as the example above does by
  listing `puppetserver.openvox.svc.cluster.local` alongside the short forms.
  Leave it out and the certificate does not answer to the name it is called
  after, which is nearly always a mistake.
- `allow_subject_alt_names` does not gate them. That setting governs what a
  *request* may ask for, and there is no request: the names come from a file an
  administrator wrote.

That is why at least one name is required. With no promotion and no names, the
certificate would carry no `subjectAltName` extension at all. RFC 2818 clients
ignore the Common Name, so it would be refused for every name including its own
while looking perfectly well-formed.

**`renew_before` is an upper bound, not the window itself.** The window actually
in force is the smaller of what you wrote and half the certificate's forward
lifetime (its validity less `leaf_backdate_sec`). The default, a third, is always
inside that cap.

The cap exists because issuance caps a leaf at the CA certificate's *remaining*
life. A window that sits comfortably inside the configured `ttl` therefore grows
larger than the certificate's real one as the CA certificate ages, and without
the clamp every pass would reissue. In an ordinary deployment it never binds: a
30-day window on a 90-day certificate is nowhere near the 45-day cap. It binds
when you write a very wide window, and again for every entry once the CA
certificate is inside one `ttl` of its own expiry.

**`revoke_after` tells zero from unset.** `revoke_after: 0` means revoke the
predecessor inside the reconcile pass, with no overlap at all; omitting the key
inherits the global window. Both are useful and they are not the same thing. See
[Delayed supersession](#delayed-supersession) for what the window buys.

**`usages` narrows what the certificate may be used for**, and a narrowing takes
effect at the next reconcile pass rather than at natural expiry, because vx-cadno
treats a usage mismatch as grounds to reissue. A component certificate needs
`clientAuth`, because it is a vx-cadno client; `serverAuth` alone is for
something that only ever answers handshakes.

**`reuse_key` pins the private key** instead of generating a fresh one on every
renewal. The default is `false`, and it is the better hygiene: a key replaced on
every renewal is one a disclosure stops mattering about. Set it where the key is
the identity rather than an implementation detail. A TLSA record with a
key-based selector, or an SPKI pin, names the key, and re-keying breaks it.

Five things it does not mean, each of which the obvious reading gets wrong:

- **It does not mean "reuse whatever key is in the store".** The key is reused
  only when it is the private half of a certificate issued under the CA
  certificate for this certname. Before any other reasoning, vx-cadno verifies
  the stored certificate's signature against the CA certificate and checks that
  the key matches it. Anything else is replaced with a fresh key and warned
  about:
  - a key someone else wrote there;
  - a key that does not match the certificate beside it; or
  - a self-consistent certificate and key minted by a different CA.

  Without that check, being able to **write** the store would be
  enough to have a key of your choosing certified under this certname. Write
  access is the point: anyone who can *read* the store already holds the key
  vx-cadno put there and gains nothing.
- **A revoked certificate is re-keyed anyway**, and vx-cadno warns. Reissuing over
  the same key would hand back, on a fresh serial, with a full lifetime, and on
  no CRL, exactly the material an operator revoking for key disclosure was
  retiring.
- **A *reused* key below vx-cadno's key-strength policy is refused, not
  replaced.** The entry fails every pass until it is fixed, because silently
  re-keying would defeat the pin entirely. That applies to a key that passes the
  ownership test above: the pin is real and cannot be honoured. A weak key that
  does not pass that ownership test never reaches the strength check. It is
  replaced first and the pass succeeds.
- **`key_algo` and `key_size` describe what to *generate*.** A reused key keeps
  whatever it already has, so the settings do not interact: changing them under
  `reuse_key` takes effect only when there is no key to reuse.
- **It is not a guarantee the key survives.** A store whose key has gone missing
  gets a fresh one, loudly, because a pin really is being broken. A first
  issuance generates quietly, because there was never a pin to break.

`reuse_key` is the only setting that issues against a stored leaf key again.
Every pass also reads the key from the entry's own store, to check it against
the certificate. No leaf key reaches vx-cadno's backing store on any
path.

### The store

Every entry needs a `store`, naming exactly one of `secret` or `files`. **Which
one a deployment uses is configuration and is never inferred.** If vx-cadno
guessed it was in Kubernetes, it would surprise whoever ran the container
deliberately.

A store is the only copy of the private key it holds. Nothing writes a managed
certificate's key to vx-cadno's backing store or to the local `cadir`: the key is
generated, handed to the store, and dropped.

#### `store.secret`

One Kubernetes Secret per certificate, in the component's own namespace,
carrying `tls.crt`, `tls.key` and `ca.crt`, and typed `kubernetes.io/tls` so it
can be mounted or referenced by anything that understands a TLS Secret.

> **The RBAC a Secret store needs is wider than the Secret.** `create` cannot
> be narrowed by `resourceNames`, because an object has no name at admission
> time. Permission to create the Secret is therefore permission to create any
> Secret in its namespace, including a `kubernetes.io/service-account-token` for
> any ServiceAccount there. Keep managed certificates in namespaces vx-cadno is
> already trusted in. Where that is not acceptable, pre-create each Secret and
> grant `get` and `patch` alone, which are narrowed by name; vx-cadno adopts what
> it finds if you set `adopt_existing`, and never needs `create` again.
>
> **A Secret store requires in-cluster credentials at startup.** One entry using
> `store.secret` and vx-cadno refuses to start anywhere it cannot build a
> Kubernetes client (outside a pod, or with no ServiceAccount token mounted).
> That differs from [`kubernetes_export`](kubernetes-export.md), which logs the
> same failure and carries on serving. An export is an auxiliary copy of
> material vx-cadno still serves over HTTP, whereas a managed certificate is
> load-bearing for the component waiting on it. A file store needs none of this.

| Key | Unset means |
| --- | --- |
| `name` | required |
| `namespace` | the vx-cadno pod's own namespace |
| `labels` / `annotations` | none beyond `app.kubernetes.io/managed-by: vx-cadno` |
| `adopt_existing` | `false` (see below) |

`tls.crt`, `tls.key` and `ca.crt` are written in a single server-side apply,
which is why each renewal is atomic: a Secret holding one issuance's certificate
and another's key is well-formed and fails every handshake made against it. It
is also why a pass that cannot read the CA chain fails rather than writing two
of the three, since server-side apply removes a key its manager stops sending.

**The Secret is fully owned by vx-cadno.** An operator who wants different
material should change this configuration rather than the object. A hand edit
that leaves the certificate or key failing the entry's checks, such as a
`tls.key` that no longer matches `tls.crt`, is repaired at the next reconcile;
other edits, such as to `ca.crt`, labels or annotations, last until the next
reissue. Ownership is per key, so vx-cadno owns the three data entries, the
label and annotation keys it sets and the Secret type, and nothing else. A
co-tenant's labels and an out-of-band `kubectl label` both survive. Two quiet
consequences follow: a configured label another manager already owns is taken
silently, and removing a label from this file removes it from the object.

**`adopt_existing` governs the first write only.** A Secret vx-cadno has never
written that already holds somebody else's material is *not* overwritten. The
pass fails and names the two remedies: set `adopt_existing: true`, or delete the
Secret and let vx-cadno create it. Drift is the opposite case and is always
reconciled, including after an external edit reassigns one of vx-cadno's
fields.

A managed certificate's Secret must not also be a `kubernetes_export` target.
Both write `ca.crt`, and vx-cadno refuses the configuration at startup rather than
letting the two take the key from each other for ever.

The Helm chart renders the RBAC for this from the entries themselves: `get` and
`patch` narrowed by `resourceNames`, plus an unnarrowable `create`, in each
namespace a Secret lives in. `list` and `watch` are deliberately absent, since
neither can be narrowed. Set `managedCerts.rbac.create: false` to manage those
Roles yourself.

#### `store.files`

A certificate and key pair on local disk, for a deployment that is not in
Kubernetes.

| Key | Unset means |
| --- | --- |
| `cert` | required, absolute |
| `key` | required, absolute |
| `ca` | no chain is written |

When vx-cadno uses an external signer or `ca_key_provider: openbao`, it cannot
mint its own serving certificate *through `vx-cadno-ctl generate`*. That command
needs an admin certificate that exists only once vx-cadno is serving, and this
applies to a systemd unit as much as to a pod. [vx-cadno's own serving
certificate](#vx-cadnos-own-serving-certificate) is the route that works
there, and it uses this same store.

Two things a file store cannot do that a Secret store can:

- **The file store cannot adopt anything.** A file carries no record of who
  wrote it, so `adopt_existing` has nothing to consult. That is why it is a
  key of `store.secret` and not of the entry. Material already at these paths is
  judged against the entry's spec like any other and replaced when it does not
  satisfy it; a certificate not signed by the CA certificate is replaced on that
  ground alone.
- **A write is not atomic across the pair.** Each file is written to a temporary
  path and renamed, so no reader ever sees a half-written file, but two renames
  are two operations. A reader that catches the gap sees one issuance's
  certificate with another's key, which fails every handshake until it re-reads.
  The certificate is renamed last, so a component watching it for a renewal
  fires on a pair that is already complete.

The key is written `0600`, and the certificate and chain `0644`. **So the file
store serves a component running as the same user as vx-cadno, and only that.**
Neither group ownership nor a directory ACL reaches a `0600` file: the group
bits are zero, and the atomic write chmods to that mode before the rename, which
also collapses an ACL's mask. A `chown` applied by hand is discarded at the next
renewal, because the file is replaced rather than rewritten. A component running
as a different user needs a mode or ownership setting this store does not have.

**The directory must already exist**; vx-cadno will not create it. One of these
files is a private key, so who may traverse the directory holding it is a
decision for whoever lays the deployment out rather than one this store should
guess. Since the component shares vx-cadno's user, the question is which *other*
users can reach it, which only the operator knows.

**Under the shipped systemd unit it must also be writable, which takes one
line.** The unit sets `ProtectSystem=strict`, so the whole filesystem is
read-only to vx-cadno except the CA directory it names in `ReadWritePaths=`,
`/etc/puppetlabs/puppet/ssl/ca`. That directory is the `cadir`, which a store
may not write to. A file store
therefore needs its directory named in `ReadWritePaths=`; a drop-in adds
another directory to the one the unit already grants:

```ini
# /etc/systemd/system/vx-cadno.service.d/managed-certs.conf
[Service]
ReadWritePaths=/etc/openvox/ssl
```

To set it up:

1. Create the directory the entries actually write to. The example above uses
   `/etc/openvox/ssl`.
2. Give it an ownership and mode that let the unit's `User=puppet` create files
   in it. `ReadWritePaths=` lifts systemd's own read-only mount and nothing
   more, so a root-owned `/etc/openvox/ssl` refuses the write whatever the
   drop-in says.
3. Name that directory in `ReadWritePaths=`, in the drop-in.
4. Run `systemctl daemon-reload`, or the drop-in is not read.
5. Restart vx-cadno.

Steps 2 and 3 are both needed, and each fails the same way on its own: the write
fails with a permission error vx-cadno cannot distinguish from a genuine one.
`VxCadnoManagedCertificateReissueFailing` fires half an hour later and
`VxCadnoManagedCertificateNeverIssued` an hour later. From the second
consecutive failure vx-cadno backs off, from 15 minutes up to a day, and logs
`Not reissuing a managed certificate yet` in the meantime, so restart it after
fixing the directory to retry at once.

**Two entries may share a chain file, but nothing else.** `cert` and `key` are
exclusive: two entries writing one certificate or key file would each read the
other's material, find it failing their own spec, and reissue on every pass, for
ever. `ca` is not, because every entry writes the same CA chain from the same
source and no entry reads it back to decide anything. A shared
`/etc/openvox/ssl/ca.pem` is the ordinary way to lay several components out on
one host.

What is refused is the cross pair, in either direction: a chain written over
another entry's certificate or key, or a certificate or key written over another
entry's chain. Within one entry, all three paths must differ.

**vx-cadno's own paths are refused at startup.** A file store rewrites its files
on every issuance, so an entry pointed at the CA directory would destroy the key
that signed every certificate in the inventory. No backup of the certificates can
undo that. vx-cadno refuses to start when a `cert`, `key` or `ca` path is any
of:

| Setting | What is reserved |
| --- | --- |
| `cadir` | the whole tree: the CA key and certificate, the CRL, and the filesystem and SQLite backends' state |
| `ca_cert_file`, `ca_key_file` | the CA certificate and private key, wherever a local-file override puts them |
| `tls_cert`, `tls_key` | the pair vx-cadno presents on its own listener |
| `serving_cert.store.files.cert`, `.key` | the pair vx-cadno issues for its own listener, when it self-provisions into files. Reserved only while `serving_cert` uses a file store. Its `ca` chain file is deliberately **not** reserved, for the same reason two managed entries may share one: every entry writes the same chain from the same source and none reads it back, so a shared chain file is the ordinary shared-host layout. Sharing it with a `managed_certs` entry's own `ca` is allowed; pointing it at that entry's `cert` or `key` is refused at startup, because the chain would overwrite the component's material on every issuance |
| `ca_key_passphrase_file` | what unlocks the CA key |
| `sql_dsn_file` | the file holding the database DSN, password included, without which vx-cadno cannot open its store at the next start |
| `crl_chain.file` | the upstream CRL bundle vx-cadno re-reads and republishes |
| each `file:///` entry in `crl_chain.urls`, as `crl_chain.urls[N]` | an upstream CRL vx-cadno reads and republishes |
| `logfile` | where vx-cadno writes its log |
| `puppet_server_file` | the admin allow list |
| `autosign_config` | the autosign file or executable |
| `client_ca[].file`, `client_ca[].crl_file` | each foreign trust domain's anchors and CRLs, named after its entry |
| `etcd_tls_ca_file`, `redis_tls_ca_file`, `sql_tls_ca_file`, `openbao.tls_ca_file`, `crl_chain.http_config.tls_config.ca_file` | the trust anchor of each backend, key-provider or upstream-fetch connection. Reserved for a different reason from the rest of this table: a certificate written over one of these is *trusted as an issuer*, so from then on any certificate signed by the CA certificate for that connection's host is accepted for it. The connection keeps working, which is what makes it worth refusing |
| `sql_dsn` | the SQLite database (the inventory, the signed certificates and the CRL) when `storage_backend: sqlite`. A server-backed dialect names no file, and neither does an in-memory database, so neither is reserved |
| the `--config` file | the configuration vx-cadno was started with, which a store writing over would not break until the next restart |

The comparison is lexical, on the cleaned path, so it does not need any of these
to exist yet. A directory whose name merely starts with the `cadir`'s, such as
`/var/lib/vx-cadno-components` beside a `cadir` of `/var/lib/vx-cadno`, is a
different directory and is allowed.

This is a guard against a typo, not a sandbox. The store writes as vx-cadno's user
and can reach anything that user can; the list above is the material that cannot
be replaced if it is overwritten.

What it deliberately does not cover is the *replaceable* credentials: the client
TLS material a storage backend, key provider or upstream fetch presents (`etcd_tls_cert_file`,
`etcd_tls_key_file`, and the `redis_tls_`, `sql_tls_`, `openbao.tls_` and
`crl_chain.http_config.tls_config.` equivalents), `openbao.token_file`,
`openbao.approle_role_id_file` and `openbao.approle_secret_id_file`, and the
upstream-fetch credentials `crl_chain.http_config.basic_auth.password_file` and
`crl_chain.http_config.authorization.credentials_file`.
Overwriting one of those breaks a connection, which is loud (the upstream fetch
credentials are re-read on every request and fail per URL, in the fetch metrics).
It is also fixable by re-copying the file from wherever it was provisioned. That
is a different class from the CA key, which is not reconstructible from
anything.

What is reserved does not follow the `*_tls_*` prefix: the **anchor** of each of
those connections *is* reserved, in the table above, while the **certificate and
key** beside it are not. The anchor decides who vx-cadno will believe, so a store
writing over it widens trust while the connection keeps working. The client pair
only proves who vx-cadno is, and losing it stops the connection outright.
`openbao.kubernetes_jwt_file` is excluded for a different reason again: the
kubelet projects it, so it is not vx-cadno's to protect and replacing it is a pod
restart.
Directory permissions remain what actually confines the store
([how the list is kept complete](development/design-notes.md#the-reserved-path-list)).

### Watching managed certificates

Each configured entry publishes `vx_cadno_managed_certificate_configured`,
labelled with its `subject`. It does so whether or not a certificate for it
exists yet, because there is no series at all for a certificate that was never
issued. The shipped mixin turns it into `VxCadnoManagedCertificateNeverIssued`,
which fires when an entry has had no certificate, or only revoked ones, for
`managedCertNeverIssuedFor` (1h by default). Once a certificate does exist it
has an inventory row like any other, so the ordinary expiry alerts cover it.

This metric and that alert also cover a
[`serving_cert`](#vx-cadnos-own-serving-certificate) entry, labelled with
vx-cadno's own certname. That entry reads differently from the others. vx-cadno
refuses to start until its own certificate exists, so this entry firing does not
mean the certificate never appeared. It means one that existed no longer has a
live inventory row. The rule detects the absence of a non-revoked row rather
than a revocation as such, so revocation is the likeliest cause and not the only
one: check the CRL first, then whether the inventory row is readable at all. For
a component certificate the same alert usually means the opposite: a store the
reconcile pass cannot write. Look there instead.

Neither that alert nor the expiry alerts sees a reissue that keeps failing
while the previous certificate is still in service. Each entry also publishes
`vx_cadno_managed_certificate_reconcile_failing`, `1` while its latest
reconcile on that process failed, and the mixin's
`VxCadnoManagedCertificateReissueFailing` warns when that has held for
`managedCertReissueFailingFor` (30m by default). See
[metrics & monitoring](metrics.md#managed-certificates).

<a id="the-certificate-that-administers-this-ca"></a>
<a id="the-certificate-that-administers-openvox-ca"></a>

### The certificate that administers vx-cadno

> **Warning:** admin access to vx-cadno is granted by listing a certname in
> `puppet_server`, and a component certificate carries `clientAuth` because it
> is a vx-cadno client. So **a managed certificate whose certname is listed in
> `puppet_server` is a vx-cadno admin credential, and its store holds that
> credential.**
>
> That is the intended configuration for OpenVox Server, and it is not new
> exposure: it is the same trust as OpenVox Server holding its certificate on
> disk today. But it means the Secret's namespace and RBAC, or the file's
> ownership and mode, deserve the care the CA key gets. An operator left to
> infer that a component store is ordinary would infer wrongly. vx-cadno says so
> once at startup for each such entry.
>
> **Said once, at startup.** A SIGHUP that adds a certname to
> `puppet_server_file` can create this condition at runtime, and the warning
> does not repeat. The added CN in the `Reloaded admin allow list` line is the
> signal to check against `managed_certs` and `serving_cert`.
>
> The listing is what grants the authority; `clientAuth` is what lets it be
> presented. Neither alone is an admin credential, and narrowing an entry to
> `usages: [serverAuth]` while leaving its certname in `puppet_server` grants
> authority the certificate cannot use. vx-cadno also warns about this, because
> it is almost always a mistake in one setting or the other.

### When something goes wrong

A pass reports why it is issuing, in a log line naming the entry's certname:
`absent`, `unparseable`, `key-unusable`, `key-mismatch`,
`not-issued-by-this-ca`, `names-missing`, `usage-mismatch`, `revoked` or
`renew-window`. Anything other than `renew-window` appearing repeatedly means
the store is not holding what vx-cadno writes to it.

Deleting a store is a supported remedy and not a disaster: the next pass finds
it absent and writes a fresh certificate. That is what makes "delete the Secret"
the answer to a stuck adoption, and it is why the chart keeps `create` in the
grant.

If vx-cadno holds a certificate at this certname that the entry's own store
cannot account for (a Secret that was emptied, a file that will not parse), the
issuance goes ahead and the replaced certificate **stays valid**. It is
addressable by serial rather than by name, because `revoke --certname` now
resolves to the new one. vx-cadno logs the displaced serial and the command that
retires it. The certificate also keeps its own inventory row, so an operator who
missed that line finds it as a second row under one certname:

```bash
vx-cadno-ctl revoke --serial <hex>
```

<a id="the-cas-own-serving-certificate"></a>
<a id="openvox-cas-own-serving-certificate"></a>

## vx-cadno's own serving certificate

`serving_cert` makes vx-cadno issue and renew the certificate its own listener
presents, instead of being handed one through `tls_cert` / `tls_key`.

It exists because vx-cadno cannot otherwise issue that certificate at all. That is
fine when cert-manager or an operator supplies one, and impossible when the CA
key is held at a provider: cert-manager can act as a CA issuer only with the
key, and `vx-cadno-ctl generate` needs an admin certificate that exists
only once vx-cadno is serving. A deployment with `ca_key_provider:
openbao` or an external signer has that deadlock, whether it runs as a systemd
unit or in a pod.

```yaml
# Narrowed so the serving pair can sit beside it: vx-cadno reserves the whole
# cadir subtree against every file store, its own included.
cadir: /var/lib/vx-cadno/ca

serving_cert:
  certname: ca.example.com
  names: [ca.example.com, puppet]
  ttl: 2160h
  renew_before: 720h
  store:
    files:
      cert: /var/lib/vx-cadno/tls.crt
      key: /var/lib/vx-cadno/tls.key
      ca: /var/lib/vx-cadno/ca.crt
```

**Changing `cadir` on an existing deployment moves where vx-cadno looks for its
own key and certificate.** The example above is written for a fresh install. On
an existing deployment, narrowing `cadir` from `/var/lib/vx-cadno` to
`/var/lib/vx-cadno/ca` points vx-cadno at a directory that does not contain the
CA tree. Nothing notices: finding no CA there, it bootstraps a new one, and
every agent that trusts the old CA stops trusting it.

With `ca_cert_file` and `ca_key_file` set it keeps its key but starts from an
empty inventory and an empty CRL, so every certificate revoked under the old
`cadir`, administrator credentials included, authenticates again. Two ways round
it:

- **Move the tree.** Stop vx-cadno, `mv` the contents of the old `cadir` into the
  new one, then change the setting. Nothing rewrites paths inside the inventory,
  so the move must be complete before vx-cadno starts again.
- **Leave `cadir` alone** and put the serving pair somewhere outside it instead:
  any directory vx-cadno can write that is not under `cadir`. Under systemd that
  means a `ReadWritePaths=` drop-in naming it, because `ProtectSystem=strict`
  makes the CA directory the only writable path; see [systemd](systemd.md). In
  Kubernetes it must still be under `persistence.mountPath`, which the chart
  refuses at install time if it is not; see [the Helm chart](helm-chart.md).

The second needs no downtime and is the safer choice on a deployment that is already
issuing.

> **Three rules decide where the pair can go, and here breaking any of them
> stops vx-cadno starting rather than being retried.**
>
> 1. **Writable by vx-cadno.** The shipped systemd unit sets
>    `ProtectSystem=strict` and makes only the CA directory writable, so the
>    pair's directory always needs a `ReadWritePaths` drop-in: rule 2 puts it
>    outside the one writable path. See [the store](#the-store), which
>    describes the same constraint for a component certificate.
> 2. **Outside the `cadir`.** vx-cadno reserves that whole subtree against every
>    file store, its own included. The example above therefore narrows `cadir`
>    to `/var/lib/vx-cadno/ca`, with the pair at `/var/lib/vx-cadno` beside it.
>    That is the layout of the Helm chart's persistent volume.
> 3. **In a directory that already exists.** The store will not create one, and
>    nothing creates a subdirectory for it. A `serving/` subdirectory is
>    the obvious layout and it is the one that fails: vx-cadno starts, writes, and
>    exits.
>
> The difference from a component certificate is the consequence throughout: an
> unwritable component store is logged and retried on the next pass, while an
> unwritable serving store means vx-cadno refuses to start. Under the Helm chart
> the equivalent of rule 1 is `persistence.mountPath`. The chart refuses rules 1
> and 2 at install time; it cannot check rule 3, because it does not know
> whether an `initContainer` of yours creates the directory, so that one is
> discovered at startup like it is here. Its own examples narrow `config.cadir`
> and keep the pair at the mount root, which satisfies all three with nothing
> extra to create.

**Every key is the one a `managed_certs` entry takes**, with the same meanings
and the same inheritance: `certname`, `names`, `ip_addresses`,
`email_addresses`, `uris`, `usages`, `ttl`, `renew_before`, `revoke_after`,
`key_algo` / `key_size`, `reuse_key`, and the same `store` block with its
`secret` and `files` flavours. See [The certificate](#the-certificate) and [The
store](#the-store); nothing there is spelled differently here.

`serving_cert` holds exactly one certificate rather than a list, because vx-cadno
has one listener, so its refusals name `serving_cert` with no index.

### Either store, chosen explicitly

Where vx-cadno's own serving material belongs depends on whether vx-cadno runs
as a systemd unit or in a container, not on where the components it serves run.
A systemd deployment wants a local `cert` / `key` pair; a pod wants a Secret.

Both work, and you choose in configuration; vx-cadno does not infer it. Guessing
that it was in Kubernetes would surprise anybody running it in a container for
their own reasons. So no arrangement of these keys leaves it to guess: exactly
one of `store.secret` and `store.files` is set.

> **A file store on an ephemeral container filesystem is a trap.** The material
> is lost at every restart, so vx-cadno issues a fresh serving certificate each
> time and supersedes the previous one. CRL entries then accumulate for
> certificates nothing ever presented. That is a legitimate choice, and it
> should be a choice: put the file pair on a volume that survives a restart, or
> use a Secret store. vx-cadno logs a line whenever it issues into a store that
> held nothing, which is what makes the accident visible.

### It is renewed without a restart

The listener consults a holder on every handshake, so a renewal takes effect
with no listener rebuild and no restart. A connection already established keeps
the certificate it negotiated with; the next handshake gets the new one.

Renewal is the ordinary reconcile pass: the same loop on the same
`managed_cert_interval_sec` timer, deciding the same way. When another replica
renews the certificate, the pass picks it up the same way: it reads the store,
finds the peer's certificate current, and installs it.

`SIGHUP` does nothing for this certificate, and needs to do nothing: there is no
configured path to re-read it from, and the reconcile loop already owns when it
changes. `tls_cert` / `tls_key` keep their SIGHUP behaviour unchanged.

### Startup failure is fatal, unlike a component certificate's

A `managed_certs` entry whose store is unreachable is logged and retried on the
next pass, because a component certificate that appears a quarter of an hour
late is a delay rather than an outage. The serving certificate is not like that:
the listener has nothing to present, so vx-cadno refuses to come up rather than
binding and failing every handshake.

The message says which store failed and why, because the two stores fail
differently. A missing directory or an unreadable file is one thing. An
unreachable API server, a missing RBAC grant, or a service account without `get`
on that Secret is another.

What is **not** fatal is a renewal that did not happen. If the store holds a
usable certificate vx-cadno can still serve, a failed pass leaves it in place and
the loop retries; refusing to start there would turn a recoverable failure into
an outage.

### It is a client credential by default

The serving certificate takes `serverAuth` **and** `clientAuth`, the pair every
certificate vx-cadno issues. An operator who knows they do not need the second
can set `usages: [serverAuth]`.

That is the opposite of the least-privilege instinct, and deliberate. Running
`vx-cadno` and OpenVox Server on one host sharing one serving certificate is a
normal deployment. vx-cadno needs `serverAuth`. The Server needs `clientAuth`
because it talks to OpenVoxDB, and `vx-cadno-ctl` and the `puppetserver` CLI
authenticate with it. A `serverAuth`-only default would break that setup in a
way that is hard to read: the listener works, and something else fails later.

> **SECURITY.** `clientAuth` is what lets a certificate be *presented* as a
> client; listing a certname in `puppet_server` is what grants it administrative
> authority. Only the two together make an admin credential, and the listing is
> the deliberate act. A `clientAuth` certificate for a name nobody has listed
> authenticates as nobody in particular.
>
> So **adding vx-cadno's own certname to `puppet_server` makes its serving store
> an admin credential**: whoever can read that file pair or that Secret can
> administer vx-cadno. It says so once at startup. Set `usages:
> [serverAuth]` if vx-cadno's own name should not be an administrator.
>
> **Said once, at startup**, like the equivalent warning for a component
> certificate. A `SIGHUP` that adds vx-cadno's own certname to
> `puppet_server_file` creates the condition at runtime and nothing repeats the
> warning, so the added CN in the `Reloaded admin allow list` line is the signal
> to check against `serving_cert` as well as `managed_certs`.

Narrowing takes effect at the next reconcile pass rather than at natural expiry,
because vx-cadno treats a usage mismatch as grounds to reissue. The setting
cannot be quietly decorative.

**Narrowing away `serverAuth` is refused at startup.** `usages: [clientAuth]`
would produce a certificate the listener presents quite happily and every client
that verifies it rejects, which is a failure that surfaces somewhere else
entirely.

### It may not collide with a managed certificate

`serving_cert` and `managed_certs` feed one reconcile set, so three collisions
are refused at startup rather than discovered as two certificates replacing each
other for ever:

- **The same certname.** There is one inventory slot per subject.
- **The same Secret.** Every managed certificate applies under one field
  manager, so neither write ever raises a conflict and the two would overwrite
  each other's material on every pass. An omitted namespace resolves to the
  vx-cadno pod's own, which is not known before a Kubernetes client exists. A
  pair that omits it on either side is therefore refused rather than risked, and
  the message says so. Spell both namespaces out if they genuinely differ.
- **A chain file over material.** Sharing `store.files.ca` with a managed
  entry's own `ca` is the ordinary shared-host layout and is allowed; pointing
  it at that entry's `cert` or `key` is not.

The file pair itself needs no rule here: `serving_cert.store.files.cert` and
`.key` are reserved against `managed_certs` like vx-cadno's own files.

### Mutually exclusive with `tls_cert` / `tls_key`

Setting `serving_cert` alongside either of those is refused at startup.

Self-provisioning never writes to the paths they name, and cannot be made to:
the issuance decision reissues whenever the stored certificate is not signed by
the CA certificate, so aiming it at an operator-supplied path would clobber a
certificate from another CA. Those two paths are also reserved against
`managed_certs`, and so is the serving store's own file pair. A component
certificate written over the one vx-cadno is presenting would replace the
listener's certificate, and then the two would replace each other on every pass
for ever.

Enabling `serving_cert` enables TLS on its own. A deployment with neither it nor
`tls_cert` / `tls_key` is still refused on a non-loopback address unless
`no_tls_required` is set. `no_tls_required` has no effect while TLS is
configured, by either route. vx-cadno warns at startup when it is set alongside
it, because a proxy forwarding plain HTTP to an HTTPS listener fails every
request. For running behind such a proxy, see [container
images](container-images.md#configuring-the-container).

### What this deliberately does not do

- **It never stores the serving key in the backing store.** That store holds
  exactly one private key, the CA key, and only under `ca_key_provider: file`
  ([why](development/design-notes.md#no-cluster-wide-serving-key)).
- **There is no option to encrypt the serving key.** `crypto/tls` accepts any
  PEM block whose type ends `" PRIVATE KEY"`, so an `ENCRYPTED PRIVATE KEY`
  block passes its type check and then fails to parse. That is fatal, because a
  serving-certificate failure at startup is. If an encrypted key reaches the
  store by some other route, vx-cadno says so rather than reporting a parse
  error that mentions nothing about encryption.

## Trusting client certificates from another CA

By default vx-cadno authenticates exactly one set of clients: those whose
certificates are signed by the CA certificate. `client_ca` adds others.

This is for the topology where the servers and operators administering vx-cadno
hold certificates from a *different* CA. That is typically a sibling
intermediate under a shared root, with one issuing agent certificates and one
issuing server certificates. Without it, those administrators cannot
authenticate at all.

**Nothing below applies unless `client_ca` is set.** With it absent there is one
trust domain, it is ours, and admin is `puppet_server` plus `pp_cli_auth`.

```yaml
client_ca:
  - name: server-ca
    file: /etc/vx-cadno/server-ca.pem          # anchors for THIS entry only
    crl_file: /etc/vx-cadno/server-ca-crls.pem # CRLs for THIS entry only
    admin_cns:
      - openvox-server.example.com
    allow_pp_cli_auth: false
client_revocation_policy: require                # require | check | skip
client_crl_refresh_interval_sec: 0               # re-read every crl_file this often;
                                                 # 0 = built-in default (1h)
```

### Anchor on the issuing CA, not the root

`file` should contain the **issuing** CA, not the root above it.

A trust anchor need not be self-signed. Anchoring on an intermediate accepts
what that intermediate issued and nothing else. Two sibling CAs under a shared
root therefore stay separate, even when a client presents the shared root and
the sibling CA in its own chain. Putting the root there instead silently extends
this entry's authority, **including its `admin_cns`**, to every intermediate
that root has issued or ever will.

vx-cadno warns at startup when an entry's anchor is self-signed, naming the
entry and the certificate. It warns rather than refuses, because anchoring on a
root is legitimate when the root really is the intended boundary. But it is the
natural mistake, since "the CA bundle" usually means the whole chain.

Each entry's **`name` is required and must be unique**; startup refuses a
duplicate. It is the `client_ca` label on every metric series for the entry:
`vx_cadno_client_crl_usable`, `vx_cadno_client_crl_refusals_total` and
`vx_cadno_client_crl_last_reload_timestamp_seconds`. It is also the `client_ca`
field on every log line about the entry. Two entries sharing a name would make
both ambiguous, which is why it is refused rather than warned about. Choose
something an operator will recognise in an alert.

### A name means something only within its issuer's namespace

Every CA has its own namespace of names it has signed, and a name means nothing
outside the one it was issued in. So:

| Grant | Certificates signed by the CA certificate | A `client_ca` entry |
| --- | --- | --- |
| Admin CNs | `puppet_server` / `puppet_server_file` (unchanged) | that entry's `admin_cns` |
| `pp_cli_auth` | honoured unless `no_pp_cli_auth` (unchanged) | honoured only if that entry sets `allow_pp_cli_auth: true` |

Both foreign grants default to off, so adding an entry authenticates an issuer
without granting it anything.

`allow_pp_cli_auth` **delegates admin admission to that CA**: every certificate
it chooses to stamp with the extension is an administrator here. For a Server CA
under the same operator's control that is correct, and is how the Puppet CA CLI
authenticates upstream. For a CA you do not control it is a full delegation.
Enabling it emits a startup warning naming the issuer.

Two operations remain **own-issuer only** regardless of any entry, because they act
on the CA certificate's own namespace: renewing a certificate (`POST /certificate_renewal`)
and the self-match on `GET /certificate_request/{subject}`. A foreign
certificate named `agent1.example.com` is not our `agent1.example.com`.

> **The unit of scoping is the entry, not the anchor.** The heading of this
> section, read literally, promises more than an entry can deliver. `admin_cns`
> and `allow_pp_cli_auth` belong to the `client_ca` entry, while its `file` may
> hold any number of anchors. Bundle two issuers into one entry and they share
> one admin list: a name you meant for one of them is honoured from the other,
> and the namespace separation this section describes stops at the entry
> boundary.
>
> **Split the bundle, one `client_ca` entry per issuer**, wherever the grants are
> meant to differ. Entries are cheap, and per-issuer scoping is exactly what
> having more than one buys you. An entry whose `file` holds several anchors and
> which grants anything warns at startup, naming the entry and every anchor in
> it.
>
> This is a different warning from the [anchor on the issuing CA, not the
> root](#anchor-on-the-issuing-ca-not-the-root) one, though the consequence is
> similar. That fires on a self-signed anchor and is about an anchor admitting
> intermediates it will issue in future; this fires on a multi-anchor file and
> is about issuers already in it. A single-anchor entry on a root trips the
> first and not the second.

### Revocation

`client_revocation_policy` governs foreign issuers only; our own clients are
always checked against our own CRL.

| Policy | Behaviour |
| --- | --- |
| `require` (default) | A client whose issuer has no currently valid CRL is rejected |
| `check` | Verify against whatever CRLs are loaded; allow where an issuer has none |
| `skip` | No revocation checking for foreign issuers. **Unsafe** |

Checking covers the **whole verified chain**, not just the leaf: a sibling CA
revoked by the shared root must not go on authenticating its leaves.

Under the default `require` policy, **`crl_file` is mandatory** for every entry:
configuration validation rejects a block without one.

Separately, and under *every* policy, vx-cadno refuses to start if a `crl_file`
that is set cannot be read or holds a CRL that does not parse. So a stale path
left behind on `skip` stops vx-cadno rather than being ignored. That is
deliberate: the anchor bundle beside it already fails closed, and a vx-cadno
that started here would reject every client of the domain while its readiness
probe reported healthy.

The check runs where the trust set is assembled, which is when TLS is
configured. With no TLS at all (no `tls_cert`/`tls_key`, no environment
equivalents and no [`serving_cert`](#vx-cadnos-own-serving-certificate)), there
is no client authentication to set up and `client_ca` is not consulted. A
vx-cadno that self-provisions does consult it, and does refuse to start on an
unreadable `crl_file`, exactly as one given a keypair does.

Every CRL in `crl_file` is signature-verified against an anchor in the same
entry before it is used, and each is bound to the anchor whose key signed it.
The CRL's own Authority Key Identifier is not consulted at all. RFC 5280
[§5.2.1](https://www.rfc-editor.org/rfc/rfc5280#section-5.2.1) requires a
conforming CRL issuer to include it, but not every issuer conforms. There is no
reason to refuse a CRL whose signature verifies over a field vx-cadno does not
use, so an issuer that omits it is fully supported. Without verification, a
writable `crl_file` would be a way to *clear* revocations, not merely add them.

**`client_crl_refresh_interval_sec`** is how often each entry's `crl_file` is
re-read, defaulting to an hour. Whatever mechanism already delivers the file
refreshes it: a mounted Secret, a config-management run, a job fetching the
issuer's CDP. This setting only notices the change; nothing in vx-cadno writes
the file.

A reload is refused, and the previous set kept, in any of these cases:

- It fails outright.
- It would cover fewer anchors than the set already in use.
- It would drop a partial CRL whose serials are enforced while that issuer's
  full CRL stays where it was.
- It would move any anchor *backwards*. That means an older CRL from the same
  issuer, or one that cannot be shown to be newer at all. The latter is the case
  when vx-cadno will not date what it already holds for that anchor and either
  side publishes no `cRLNumber`.

Refusing a backwards move is what stops a replayed file. Such a file verifies,
is current and covers everything the installed set covers, so nothing else on
the path would notice. It would nonetheless re-admit every serial revoked since
it was signed. Each anchor carries two high-water marks for the purpose: the
highest `cRLNumber` seen for it, and the latest `thisUpdate`. A candidate that
is behind on **either** is refused.

Either, rather than both, because an attacker who can write `crl_file` cannot
forge a signature. They can only replay CRLs the issuer really published, at a
time of their choosing. A replay is behind on at least one mark, and requiring
both to regress would let them replay using whichever mark their target issuer
keeps badly. `cRLNumber` is compared only where both sides publish one, so an
issuer that never publishes it, or stops, is ordered by date alone rather than
pinned.

The order in which CRLs appear in the file does not change the outcome
([why two marks](development/design-notes.md#two-high-water-marks-for-crls)).

The practical cost falls on an issuer whose `thisUpdate` moves backwards while
its numbers rise; two signers with a clock skew between them is the usual way.
Its reloads are refused until it publishes something that is not behind on
either mark. Here that means a `thisUpdate` at or after the highest already
seen, the number axis being ahead already. That normally resolves within a
publication interval.

A CRL whose `thisUpdate` is more than five minutes ahead of this server's clock
is treated as **not yet issued**, the same way a certificate's `notBefore` is.
It cannot make an issuer **current**, and cannot move that anchor's `thisUpdate`
high-water mark. So neither a forward-skewed signer nor a replayed CRL can pin
an anchor against every later one.

It does still count as revocation material the entry *holds*, and it does still
raise the `cRLNumber` mark. Both are deliberate.

What vx-cadno holds is a fact about the file rather than about its clock, and
the guard that refuses a narrowing reload rests on it. Suppressing it would
empty that guard's view of the installed set and let an empty file install
unchallenged. `cRLNumber` sits inside the signed CRL, so only the issuer can
mint one and its numbering runs forwards. A date vx-cadno will not believe is no
reason to disbelieve a number, which leaves one ordering intact exactly when the
other is suppressed.

The tolerance is five minutes because the signer and vx-cadno keep separate
clocks and neither is authoritative; a small forward difference is ordinary
rather than suspicious.

The serials such a CRL names **are** still enforced. Whether a CRL is current is
a claim about the issuer's timeline, which vx-cadno cannot verify. Whether it
revokes a serial is a claim its signature already backs. Discarding the second
would let a clock difference re-admit revoked clients, which is the outcome the
whole setting exists to prevent.

If the difference is larger than the tolerance, the effect is loud rather than
silent. That issuer loses coverage, and
under `require` its clients are rejected while their revocations go on being
honoured. A reload that would lose coverage is refused, so this happens at
startup, or once the installed CRLs pass their `nextUpdate`.
`vx_cadno_client_crl_usable` goes to 0 only when no anchor in the entry has a
current CRL. Fix the clock on whichever side is wrong. That is a genuine fault,
not something to tune the tolerance around.

The marks are held in memory and not persisted, so this is a ratchet for the
life of the process rather than tamper-evidence across restarts. Restarting is
**not** a way out of a refusal, though: startup rebuilds the marks from the same
`crl_file`, so whatever that file contains still decides. The way out is to fix
the file.

A refusal costs freshness at once, and availability if it persists: the
installed CRLs go on being served, but once they pass their own `nextUpdate`
they stop counting as current, and under `require` every client of that issuer
is then rejected. So a refusal that does not clear by the next publication is an
incident, not a nuisance. `vx_cadno_client_crl_last_reload_timestamp_seconds`
going stale is there to show it.

Every refusal is logged with the `client_ca` entry; the three that compare
against the installed set also name the anchors concerned, while a read failure
has no parsed issuer to name and logs the error instead.

A **delta CRL** or one scoped to an **issuing distribution point** does not
count as coverage for its issuer, and is logged when one is seen. Either lists a
fraction of what its issuer has revoked. vx-cadno is handed a file rather than
fetching distribution points, so it has no way to obtain the rest. Treating a
partial list as a full one would report a domain fully covered while consulting
a list missing most of its revocations.

The serials such a CRL *does* name are still enforced. Refusing to let it answer
"is this issuer covered" is not a reason to stop believing it about the clients
it revokes. A file holding a base CRL beside its delta is what concatenating an
issuer's CDP and freshestCRL output gives you, and discarding the delta would
re-admit everything revoked since the base was signed. So a partial CRL can deny
a client and can never, on its own, satisfy `require`.

If every CRL in an entry's file is partial, the result is a set covering
nothing, and what happens next depends on when it arrives. At **startup** that
is the entry's only set, so under `require` the domain refuses its clients and
`vx_cadno_client_crl_usable` is 0 for it. On a **reload** it is refused like any
other narrowing candidate, and the previous CRLs stay in use. The visible signal
is then instead `vx_cadno_client_crl_last_reload_timestamp_seconds` going stale,
while the log records the discard and the refusal.

The anchors themselves deliberately do not reload: re-reading them would mean
re-parsing what a domain trusts while requests are being decided against it, and
adding or removing an issuer is a restart-shaped change. `admin_cns` on a
`client_ca` entry are startup configuration for the same reason. Only domain
zero's admin allow list is reloadable, through `SIGHUP`. See [reloading
configuration](#reloading-configuration).

A client certificate that is *itself* one of your anchors is rejected under
`require`: the chain is one element long, so there is nothing above it to attest
to its revocation status, and a trust anchor is trusted by configuration rather
than by anything it presents. If you meant that certificate to authenticate as a
client, issue it a leaf from the anchor instead.

> **Anchoring on a shared root and using `require` locks everyone out.** The
> walk needs a CRL for every issuer in the chain, **the anchor included**. What
> is never checked is the anchor as a *subject*, which is a different question.
> An intermediate's own CRL is signed by that intermediate, not by the root. So
> it fails the verification above and is discarded, leaving the `(leaf,
> intermediate)` pair with no CRL. Every client of the entry is then rejected.
>
> vx-cadno warns at startup when any anchor has no currently valid CRL, but it
> **cannot** warn about this case. The root is an anchor and its own CRL does
> verify and is kept, so the entry looks covered from the outside. Nor can
> `vx_cadno_client_crl_usable` see it: that gauge only reports whether the entry
> holds *anything* current, which it does. What reports it is
> `vx_cadno_client_crl_refusals_total`, which counts clients actually turned
> away for want of a CRL, because by then the missing issuer is a fact rather
> than a guess.
>
> The fix is to anchor on the issuing CA, which is what scopes the entry anyway.
> The problem then does not arise: the chain is `[leaf, anchor]` and the only
> CRL `crl_file` needs is the one the anchor itself issued. **Do not reach for
> `client_revocation_policy: check`**: it restores service by disabling leaf
> revocation checking for that domain entirely, and nothing afterwards says so.

An expired CRL is treated differently by the two policies, and deliberately.
Under `require` an expired CRL counts as absent, so the policy does not quietly
decay into `skip`. Under `check` it is still consulted: it is loaded, and the
serials it names are still revoked. That is because `check` means "tolerate an
issuer with no CRLs", not "stop reading the ones you were given".

A CRL carrying **no `nextUpdate` at all** is treated as expired, and for the
same reason: the policy must not quietly decay. The field is `OPTIONAL` in the
`TBSCertList` ASN.1, which is why Go's parser leaves it zero. However, RFC 5280
[§5.1.2.5](https://www.rfc-editor.org/rfc/rfc5280#section-5.1.2.5) requires a
conforming CRL issuer to include it and declines to specify what a client should
do when it is absent. Treating such a CRL as expired is therefore a conforming
choice, and the safe one: reading its absence as "never expires" would satisfy
`require` forever from a snapshot that says nothing about revocations since. The
fix is at the issuing CA, which should publish with a `nextUpdate` interval, not
here.

> **`crl_file` does not cover the CA named in the same block.** The trust anchor
> is never revocation-checked: it is trusted by configuration, not by anything
> it presents. Revoking a trusted domain is an operator action: remove or
> replace the `client_ca` entry. `crl_file` covers what that CA *issued*.

`crl_file` is re-read on the interval set by `client_crl_refresh_interval_sec`,
and a reload that cannot be trusted is refused rather than applied. See
[Revocation](#revocation) above for which reloads those are. **`file` is not**:
anchors are read once at startup. A half-applied anchor reload locks out every
client of a domain, whereas a half-applied CRL reload costs at most a stale
revocation. To rotate an anchor, add the new one as a second `client_ca` entry,
roll the fleet, then remove the old entry and roll again.

`vx_cadno_client_crl_usable{client_ca}` reports whether a domain holds any
currently valid revocation material, and is published **only under `require`**.
`crl_file` is optional under `check` and `skip`, so a domain without CRLs is
correct there and a 0 would alert on a healthy server.

It does not report partial coverage;
`vx_cadno_client_crl_refusals_total{client_ca}` counts clients actually refused
for want of a CRL, and
`vx_cadno_client_crl_last_reload_timestamp_seconds{client_ca}` goes stale when
`crl_file` has stopped being applied. **Alert on all three**: under `require` a
`0` rejects every client of that issuer, and the first symptom is otherwise an
agent-side 403.

> Not to be confused with a CRL vx-cadno *publishes*: those carry the CA
> certificate's own revocations and its ancestors' and are served to agents. `client_ca[].crl_file` is
> inbound, used only by the
> authorisation middleware, and never served.

Under Kubernetes the anchor and its CRL are a mounted Secret and the entry is
`config.client_ca`, with the same rule against `subPath` that `crl_chain.file`
carries. There is one further consequence: anchors are read only at startup, so
editing that Secret in place changes nothing until the pods roll. See [trust and
revocation across CAs](helm-chart/trust.md#trust-and-revocation-across-cas).

## Autosigning

The `--autosign-config` flag controls automatic CSR signing:

| Value | Behaviour |
| --- | --- |
| `false` / `""` | Manual signing only (default) |
| `true` | Sign every incoming CSR immediately |
| `/path/to/file` (not executable) | Glob-pattern allowlist (one pattern per line, `#` comments ignored) |
| `/path/to/script` (executable) | Custom plugin: called with `argv[1]=CN`, CSR PEM on stdin; exit 0 = sign, non-zero = hold |

Allowlist example:

```text
# autosign.conf
*.agent.example.com
compile-*.internal
```

Executable plugin example. A script needs its interpreter where vx-cadno runs: the
distroless container image has none, and the `-alpine` image has `sh` but not
`bash`.

```bash
#!/bin/bash
subject="$1"
csr_pem=$(cat)
# approve only nodes whose name starts with "web-"
[[ "$subject" == web-* ]] && exit 0 || exit 1
```

What happens to a submitted CSR, in order. A CSR left pending makes vx-cadno
refuse the agent's next submission, unless
[`allow_duplicate_certs`](#duplicate-certificate-requests) is on:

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
  submit["CSR submitted"] --> valid{"Valid CSR, and its CN matches the URL?"}
  valid -->|no| refused["Refused, nothing saved"]
  valid -->|yes| dup{"Refused as a duplicate?"}
  dup -->|yes| refused
  dup -->|no| slot{"Executable policy: a slot free in time?"}
  slot -->|no| refused
  slot -->|"yes, or no executable"| save["CSR saved"]
  save --> policy{"Autosign policy"}
  policy -->|"unsafe path or timeout"| failed["Agent gets an error, CSR stays pending"]
  policy -->|"says no"| pending["CSR stays pending for an operator"]
  policy -->|"says yes"| san{"SANs allowed?"}
  san -->|no| failed
  san -->|yes| signed["Certificate signed"]
  classDef sysA fill:#2f6dab,color:#ffffff,stroke:#7c8ba1
  classDef sysB fill:#1d7848,color:#ffffff,stroke:#7c8ba1
  classDef sysC fill:#7457b8,color:#ffffff,stroke:#7c8ba1
  classDef sysF fill:#5c6a82,color:#ffffff,stroke:#7c8ba1
  class submit,save sysA
  class signed sysB
  class valid,dup,slot,policy,san sysC
  class refused,failed,pending sysF
```

**What the executable is given.** Its only argument is the certname, and the CSR
arrives in PEM form on standard input. Its environment is not vx-cadno's: it
gets a fixed `PATH`
(`/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin`), vx-cadno's
`HOME`, and `LANG` when it has one, and nothing else. A script that needs
settings or secrets of its own reads them from a file. That stops vx-cadno's
credentials leaking by accident to a tool that logs or forwards its environment.
It is not a sandbox: the executable runs as vx-cadno's own user, so it can read
whatever vx-cadno can, its configuration, its key files and the environment of
vx-cadno's own processes included. Trust it as you trust the CA key. It runs in
vx-cadno's working directory, and whatever it writes to standard output or
standard error is discarded.

It has 30 seconds. One still running after that is killed: the CSR stays pending
for an operator, the agent gets a `500` that ends its run, and vx-cadno logs the
timeout at `ERROR`. On Linux and other Unix systems the executable runs in a
process group of its own. The timeout kills the whole group, so anything the
script started goes with it unless it has left the group (with `setsid`, for
instance). A script that exits by itself within the 30 seconds keeps anything it
started in the background on purpose.

Read standard input to the end first, as the example's `csr_pem=$(cat)` does.
A process the script starts can inherit standard input, and vx-cadno waits at
most 2 seconds after the script ends for it to be released. If the script
exited zero, the request is still signed and vx-cadno logs a `WARN` saying a
process it started was holding standard input. After a
non-zero exit the request stays pending, and a timeout is still the timeout above.

vx-cadno does not hold its in-memory lock while the executable runs, so
authentication, readiness probes, metrics scrapes, `certificate_statuses` and
OCSP do not wait for it. Only another request for the same certname does. Any
CSR submission starts a run, and submitting one needs no authentication. The
per-address [`csr_rate_limit`](#rate-limit) bounds how often a client can start
one. Runs for different certnames overlap, up to 8 at a time (see [concurrent
autosign runs](#concurrent-autosign-runs)). So keep the script fast, and give
anything whose duration an outside party can influence, such as a lookup keyed
on the certname or a call to an external service, a short timeout of its own: a
slow run holds one of the 8 for as long as it lasts.

### The autosign executable's path

Whoever can replace the autosign executable decides which certificates vx-cadno
signs, so it checks the path to it at startup and again before every run. It
follows the configured path through every symlink, and applies the rules of
OpenSSH's `StrictModes` to each entry on the way (every directory it passes
through, every symlink and the executable itself):

1. **Owned by root or by vx-cadno's own user.** An owner can change the mode of
   what it owns, or rename it, whatever the mode says now.
2. **Not group- or world-writable.** This is deliberately stricter than vx-cadno's
   [key-permission policy](storage-backends.md#filesystem-backend-default), which tolerates group access
   because a Kubernetes `fsGroup` grants it at every mount. A key is data vx-cadno
   reads. The autosign executable is code vx-cadno runs, and a group that can
   write to it can sign certificates.
3. **Two exemptions from the writable test, for directories only.** Ownership is
   checked in both cases.
   - A sticky directory such as `/tmp` is accepted, because the sticky bit stops
     other users renaming or removing entries they do not own (the entries
     beneath it are still checked).
   - The root of a Kubernetes ConfigMap, Secret, projected or downward API
     volume is accepted too: the kubelet creates it world-writable and mounts it
     read-only.

   vx-cadno recognises such a volume as the root of a read-only mount that holds
   a root-owned `..data` symlink with no other hard link, which the kubelet's
   atomic writer leaves there. Both halves matter. Whether a mount is read-only
   is a property of the mount as vx-cadno sees it, not of the directory. Under
   the packaged systemd unit's `ProtectSystem=strict`, every directory, and
   every separate host mount point, is read-only to vx-cadno, while host users
   can still write it through their own view of it. None of those carries the
   kubelet's `..data`, so they are judged on their mode bits like any other.

   What the exemption does trust is that nobody but root writes the volume
   through another mount. That holds for the kubelet's own volumes, and does not
   hold for an `emptyDir` or host directory that another container or user
   mounts read-write: keep the plugin in a ConfigMap or Secret.

   Recognising a mount root needs Linux 5.8 or later. On an older kernel no
   volume is exempt and a plugin in a ConfigMap directory mount is refused.
   Mount it with `subPath` into a root-owned directory instead, which keeps the
   check on, at the cost of a pod restart for every change to the plugin. The opt-out below is the last
   resort.

A symlink is judged on its owner only. Linux ignores a symlink's mode, which is
always `rwxrwxrwx`.

At startup a failure refuses to start, naming every entry at fault and what is
wrong with it. Under `--daemon` the refusal comes before the fork, so it reaches
the terminal.

Before each run a failure refuses to run the executable: the CSR is saved but
not signed, the agent gets a `500`, and vx-cadno logs an `ERROR` naming the
entries. Fixing the path does not sign those requests: while one is pending, the
agent's resubmission is refused as a
[duplicate](#duplicate-certificate-requests) before autosigning is reached.
Review them with `vx-cadno-ctl list` and sign or clean each one by certname. Do
not reach for `sign --all`, which would also sign requests the plugin would have
denied.

The executable that runs is the file that was checked. So repointing a symlink
takes effect on the next CSR, after the new target is checked; that includes the
`..data` swap the kubelet makes when a ConfigMap changes. A CSR that arrives in
the moment of that swap, after its file was checked and before it ran, finds the
file gone; vx-cadno then resolves, checks and runs the new one instead, once.

The executable's SHA-256 is logged at startup for change detection. It is not
enforced; editing the script takes effect on the next CSR.

`insecure_allow_unsafe_autosign_path` (`--insecure-allow-unsafe-autosign-path`,
`VX_CADNO_INSECURE_ALLOW_UNSAFE_AUTOSIGN_PATH`) stops the ownership and
writable findings from refusing anything. vx-cadno logs a `WARN` for each one it
finds at startup (and under `--daemon` prints them to the terminal), and then
runs the executable regardless. The check before each run still requires the
path to lead to a regular file, but with the opt-out set it logs nothing about
an entry that has become unsafe since startup. Use it only when the entries it
reports are writable by people you would trust to sign certificates.

The allowlist file (a non-executable `--autosign-config` path) is not checked
this way.

### Concurrent autosign runs

The executable runs once for each CSR submitted, and runs for different
certnames overlap: each vx-cadno process runs up to 8 at once, so N replicas run up
to N × 8. Make the executable safe to run concurrently, with no shared
temporary file or unlocked counter, and expect whatever it consults, such as an
inventory service, to see that many calls at once. Runs for the same certname
never overlap. The limit of 8 is fixed.

A CSR that arrives while all 8 are busy waits for one to finish, but only while
its request still has time to run the executable and be signed. One that cannot
be served in time is turned away before anything is saved. The agent gets a
`500`, which ends its run, and submits again on its next one. vx-cadno logs a
`WARN` saying no autosign slot came free.

Waiting for a slot does not take vx-cadno's in-memory lock, but it happens inside
the per-certname lock, so other operations on that certname wait too. On
PostgreSQL and MySQL each such lock holds a pooled database connection for the
whole wait, so with `sql_max_open_conns` set, queued requests can use up the
pool and stall other database work. The allowlist and `autosign_config: true`
start no process and never wait.

### Subject alternative names requested by a CSR

`allow_subject_alt_names` decides whether a submitted CSR may ask for Subject
Alternative Names of its own. It is **off by default**, matching OpenVox
Server's `allow-subject-alt-names`.

> **What you will see if your agents request alt names.** Any node whose CSR
> asks for a name beyond its own certname cannot enrol while this is off.
> Examples are a `dns_alt_names` setting in its `puppet.conf`, or a service
> enrolling under several hostnames. vx-cadno logs a `WARN` naming
> `allow_subject_alt_names`, and the client gets a `400` (autosigned) or a `409`
> (manual signing). Set `allow_subject_alt_names: true` if that is what your
> fleet needs. Either way the refused request stays queued, and with
> [`allow_duplicate_certs`](#duplicate-certificate-requests) off it refuses the
> node's resubmissions. So after changing the setting, sign that request (`sign
> --certname`, or `sign --all`) or reject it (`vx-cadno-ctl clean --certname`,
> or `DELETE /certificate_request/{subject}`) so the node can submit afresh.
> Renewal is unaffected: a renewal, re-key included, keeps the names of the
> certificate it renews, so only new registrations are.

It matters most with autosigning. TLS peers match the name they dialled against
a certificate's SAN set, not its Common Name. So a CSR that may name anything is
a CSR that may ask to *be* anything. A node autosigned as `web01` could request
`DNS:puppet.example.com` and be handed a certificate that impersonates vx-cadno
itself to everything trusting this PKI. With the setting off, that request is
refused at signing time.

A CSR whose only SAN is a DNS entry equal to its own certname is always allowed,
whatever the setting: agents send that to comply with RFC 2818, and it asks for
nothing the certname does not already grant.

That is distinct from `promote_cn_to_san`, which *adds* that entry when a CSR
carries no DNS SAN, whether or not it carries IP, email or URI ones. That
promotion applies on first issuance only: a
[renewal](api.md#certificate-renewal), re-key included, keeps the SANs its
certificate already has, so a certificate issued without one gains it only by
being cleaned and signed again.

Turn it on when nodes legitimately need extra names, such as a load-balanced
service answering to several hostnames. Prefer a narrow autosign policy
alongside it:

```yaml
allow_subject_alt_names: true
```

With the setting on, every SAN the CSR requests (DNS, IP, email and URI alike)
is issued as requested, as OpenVox Server issues them. With it off, a request
for any of the four is refused, apart from the certname exemption above. There
is nothing in between: to accept some names and not others, leave the setting on
and decide in an [autosign policy executable](#autosigning), which receives the
whole CSR on stdin.

A CSR whose IP SAN is an IPv4-mapped IPv6 address (`::ffff:192.0.2.1`, 16 bytes
on the wire) is refused when it is submitted, whatever the setting, because Go's
X.509 parser rejects it; agents that write the address as plain IPv4 are
unaffected.

Before signing a request by hand, know that neither review view shows every
name it will be issued with. `GET /certificate_status/{subject}` lists only its
DNS and IP SANs, as OpenVox Server's does, and `vx-cadno-ctl list` shows no
SANs at all. To see email and URI entries too, fetch the request itself with
`GET /certificate_request/{subject}` and read it with `openssl req -noout
-text`.

The refusal is deliberately terse to the requester: it names no entries, so a
client cannot use it to discover which names vx-cadno would issue. The specifics
are in vx-cadno's log, at `WARN`:

```text
level=WARN msg="Refusing CSR: requested subject alternative names are not allowed"
  role=frontend subject=web01 disallowed="[DNS:puppet.example.com]" disallowed_count=1
  setting=allow_subject_alt_names
```

The gate covers names carried on a *submitted CSR*. Four paths are treated
differently, all deliberately:

- **Renewal** takes its names from the certificate being renewed, as OpenVox
  Server's renewal does, and none from a request. A re-key CSR contributes only
  its public key (see [certificate renewal](api.md#certificate-renewal)).
  - So the gate has nothing to judge, and the setting does not apply in either
    direction: a certificate that already carries SANs stays renewable after it
    is turned off, and a re-key asking for a new name is renewed without it. It
    is not refused with the setting off, and not granted with it on.
  - To add a name, clean the certificate and sign a new request.
- **[Managed certificates](#managed-certificates)**, from `managed_certs` or
  `serving_cert`, carry the names an administrator wrote in the configuration,
  and are not filtered.
- **`vx-cadno generate --dns`** mints offline from names an operator typed on
  the vx-cadno host, and is not filtered.
- **`POST /generate/{subject}?dns=`** is the same minting path reached over HTTP,
  and is likewise not filtered. It *is* a request, but an admin-only one, so its
  names come from an
  administrator who could already mint anything, not from an enrolling agent.
  That is the distinction the exemption rests on: who supplies the names, not
  whether the path is offline.

### Duplicate certificate requests

`allow_duplicate_certs` (env `VX_CADNO_ALLOW_DUPLICATE_CERTS`, default `false`)
is OpenVox Server's `allow-duplicate-certs`, with the same default and the same
effect. It decides what happens to a CSR for a subject that already has a
pending CSR, a signed certificate or a revoked one. The check runs before
autosigning, so it applies whatever `--autosign-config` says.

With it off, `PUT /certificate_request/{subject}` refuses such a CSR with `400`
and OpenVox Server's message. See [duplicate certificate
requests](api.md#duplicate-certificate-requests) for the response, and for why
agents keep waiting rather than failing. The subject has to be cleaned
(`vx-cadno-ctl clean`, as `puppetserver ca clean` upstream) before it can enrol
again. That includes a node whose certificate was revoked, a node that lost its
private key while its certificate was still valid, and a node whose certificate
has expired. Expiry is not checked, so an expired certificate is refused as
`signed` until the subject is cleaned, or until `enable_expired_cert_cleanup`,
if enabled, removes it once `expired_cert_retention_sec` has passed.

Each refusal is counted in
[`vx_cadno_csr_duplicate_refusals_total{state}`](metrics.md#csr-submissions),
which is what to graph or alert on. `state="requested"` rises steadily on a
healthy deployment with unsigned requests, since an agent waiting for manual
signing resubmits on every poll. `signed` and `revoked` mean a node waiting
until someone cleans it. The refusal is logged too, with `subject` and `state`,
so the log says which node. The level is `INFO` for a pending CSR, and `WARN`,
with a `remedy`, for a signed or revoked certificate.

With it on, the CSR is accepted and logged at `INFO` as `Accepting a duplicate
certificate request (allow_duplicate_certs)`, with `subject`, `state` and the
`serial` of any certificate it leaves in place:

- **A pending CSR is overwritten** by the newest submission. `PUT
  /certificate_request` needs no client certificate, so any client that can
  reach it can replace a node's pending request with one of its own. Signing by
  name signs whichever request arrived last. Compare the request's fingerprint
  (`GET /certificate_status/{subject}`) with the node's before signing.
- **A signed or revoked certificate is left in place**, and is still what
  `GET /certificate/{subject}` serves, until the new request is signed over it.

  That signing (immediate, if the request is autosigned) does not revoke the
  certificate it replaces, which stays valid until it expires or is revoked by
  serial (see [revocation by serial](api.md#revocation-by-serial)). OpenVox
  Server behaves the same way, and its documentation for the setting asks the
  operator to clean the old certificate before signing the new request.

  The queued request may come from anyone, as above. Under autosign, any request
  the policy admits is signed as soon as it arrives, so whoever submits it gets
  a valid certificate for a node that is already enrolled, with a key of their
  choosing. The node's own certificate stays valid too. vx-cadno logs a `WARN`
  at startup when the setting is combined with any autosign mode.

  While the certificate is there, the request queued beside it does not show:
  - `GET /certificate_status/{subject}` and `GET /certificate_statuses` report
    the certificate and its fingerprint, not the request's.
  - `vx-cadno-ctl list` leaves the subject out, since it lists only pending
    requests; `list --all` shows it as `signed` or `revoked`.
  - `vx_cadno_leaf_certificate_info{state="requested"}` does not count it, so
    the `VxCadnoCertificateRequestPending` alert does not fire for it.

  `vx-cadno-ctl sign --all` (`POST /sign/all`) signs it all the
  same. Read the request itself with `GET /certificate_request/{subject}` and
  check it before signing it by name.

```yaml
allow_duplicate_certs: true
```

## Serial number format

`serial_number_format` decides how `GET /certificate_status/{subject}` and
`GET /certificate_statuses/*` encode `serial_number`.

| Value | `serial_number` |
| --- | --- |
| `number` (default) | The full serial as a JSON number, e.g. `211659643165621965746051058369188784120`. This is what OpenVox Server sends. |
| `hex` | A JSON string of uppercase hex bytes separated by colons, e.g. `"9F:3C:2A:1B:4D:5E:6F:70:81:92:A3:B4:C5:D6:E7:F8"`: the digits `openssl x509 -noout -serial` prints, with a colon between bytes. |

The default exists for compatibility, not legibility: vx-cadno's serials are
random 128-bit values, which read poorly as decimal integers and lose precision
in any client that parses JSON numbers as doubles. `hex` is easier to read and
compare against `openssl` output, and the colons make it plain that the value is
not a decimal integer.

`hex` is a deliberate departure from the OpenVox Server API. It changes the
field's JSON type from number to string, so a client written against OpenVox
Server that reads `serial_number` as a number breaks. Set it only when every
client of the status endpoints is yours. Any other value refuses at startup.
See [the status response](api.md#certificate-status) for the exact rendering.

## Status fingerprints

`status_fingerprint_algorithms` names the digests that `GET
/certificate_status/{subject}` and `GET /certificate_statuses/*` report
fingerprints in, under `fingerprints`. The accepted names are `SHA1`, `SHA256`
and `SHA512`, in any case. `SHA256` is always reported, because it is also
`fingerprint` and `fingerprints.default`, so the default reports `SHA256`
alone.

OpenVox Server reports all three. Set the list to match it when a client reads
`fingerprints.SHA1` or `fingerprints.SHA512`:

```yaml
status_fingerprint_algorithms: [SHA1, SHA256, SHA512]
```

A name not in the list above refuses at startup, and so does `SHA1` in a
process running under `GODEBUG=fips140=only`, where Go's SHA-1 refuses to
hash. A fingerprint names a certificate and signs nothing, so the FIPS release
builds compute a SHA-1 fingerprint like any other.

On a backend with a certificate index (SQL, etcd, Redis), each fingerprint is
stored with the certificate when it is signed, so listing statuses does not read
every certificate. Turning on a digest after certificates exist is not free. The
start that turns it on adds it to every stored certificate before it serves, as
part of the index repair it already runs at startup. That is one certificate
read and one index write per certificate, with progress logged (`Certificate
index repair: backfill progress`). On a large fleet that start can take minutes,
as the backfill after [a backend
migration](storage-backends/migrating.md#migrating-between-backends) does.

Under the Helm chart, raise `startupProbe.failureThreshold` for that start, or
the kubelet restarts the pod before it finishes. The rows it has written are
kept, so it still completes, but only across restarts. In the default topology,
with or without a supervisor, the frontend waits
[`sql_migration_timeout_sec`](storage-backends/sql.md#how-long-startup-may-wait)
plus 60 seconds for the signer to finish it, 11 minutes by default. Raise that
setting, and the unit's `TimeoutStartSec`, for this start if it may need longer.
That holds on etcd and Redis too, where the setting bounds no migration and only
sizes this wait.

Each digest also stays in the signer's memory while it starts. With `SHA1` and
`SHA512` both listed, its startup peak grows from about 420 to about 1,000 bytes
per certificate. A fleet past roughly 16,000 certificates should therefore raise
[`memory_reserve_signer`](#memory-budget) (40,000 without them).

A status is never missing a digest: one for a certificate stored without it is
read from the certificate itself until the repair reaches it. That leaves only
rows the repair has not yet seen, such as a certificate a replica still running
the old setting signed during a rolling change, and the next start fills them
in.

## Directory layout (filesystem backend)

```text
<cadir>/
  ca_crt.pem          CA certificate
  ca_key.pem          CA private key (mode 0600; encrypted PEM when --encrypt-ca-key)
  ca_pub.pem          CA public key
  ca_crl.pem          Certificate Revocation List
  inventory.txt       Signed certificate log (hex serial, dates, subject per line)
  superseded.json     Certificates awaiting delayed revocation (mode 0600; absent until
                      the first supersession); see "Delayed supersession" above
  signed/             Issued certificates
  requests/           Pending CSRs
  locks/              Same-host lock files (mode 0660; empty but for the store-wide
                      instance lock, which records its holder); see below
  private/
    {subject}_key.pem       Server-side generated private keys (mode 0600)
```

> **Note:** Serial numbers are cryptographically random (128-bit). vx-cadno
> never reads the `serial` file older Puppet CAs track sequential serials in. It
> writes `0001` there only if the file is absent when it imports a CA, or loads
> an existing CA that has no CRL. So a freshly bootstrapped cadir has no such
> file. It writes it because OpenVox Server issues from it if the cadir is
> handed back.

The full on-disk layout, including the inventory HMAC files, is documented in
[storage backends](storage-backends.md#filesystem-backend-default). Other backends
store the same logical state elsewhere.

### File permissions

| Content | Mode |
| --- | --- |
| Directories | `0750` |
| The `locks/` directory | `0770` |
| Private keys | `0600` |
| Inventory and its integrity value | `0600` |
| Pending-supersession list | `0600` |
| Lock files under `locks/` | `0660` |
| Public data (certs, CSRs, CA certificate, CRL) | `0644` |

Blob modes (the private keys, the CRL, the supersession list, the inventory and
the public data) are set on each file as it is created and your umask cannot
widen them. The inventory is `0600` because it names every certificate signed by
the CA certificate. Directories and the lock files under `locks/` are created at
the modes above and a tighter umask narrows them further. The shipped systemd
unit sets `UMask=0077`, so under it the directories `vx-cadno` creates are
`0700`; see [systemd](systemd.md#hardening).

`vx-cadno` never changes the mode of an existing file in place, so a file it
does not rewrite stays as you have it. A file it rewrites is replaced by a new
one, with the mode listed above and owned by the user running `vx-cadno`. A
private key readable by every local account makes the server refuse to start. See [storage
backends](storage-backends.md#filesystem-backend-default).

The table describes `--cadir`. Every backend still keeps server-generated
per-subject keys in `<cadir>/private/`, so the `Directories` and `Private keys`
rows bind whichever one you run. The remaining rows describe the filesystem
backend: on SQLite the CA key, the CRL, the pending-supersession list, the
inventory and the public data are rows in the database instead, and the
same-host lock files sit in `.<database>.locks/` beside it. The database and its
`-wal`, `-shm` and `-journal` sidecars are created without world access and
otherwise follow your umask. See [storage
backends](storage-backends/sql.md#sqlite-backend).

The user running `vx-cadno` must own (or have write access to) `--cadir`. So
must anything else that touches the store. `vx-cadno-ctl setup`, `import` and
`migrate` and the offline `vx-cadno` subcommands take the same locks the running
vx-cadno does, so run them as that user rather than as root: a root-owned
lock file left in `locks/` will fail vx-cadno's next acquisition of that name.
They also require vx-cadno to be stopped before they write, because the
filesystem backend supports a single running instance.

Every other `vx-cadno-ctl` subcommand works through the running vx-cadno's admin
API and never opens the store.

The one exception to stopping vx-cadno first is the offline `vx-cadno` subcommand
`rebuild-inventory-hmac`, and only in its reporting mode. That mode takes no
store-wide instance lock, so the store can be inspected while vx-cadno is
running. See [running a second process against a live
store](storage-backends.md#running-a-second-process-against-a-live-store).

## Memory budget

In the default deployment `vx-cadno` runs as **three processes**: a launcher
supervising an isolated signer that holds the CA key, and a frontend that serves
the API (see [CA key security](ca-key-security.md#process-isolation)).
`GOMEMLIMIT` is a per-process knob. Left to inherit it, all three would apply
the operator's whole value independently and the aggregate soft limit would be
three times what was asked for. The launcher therefore treats one budget as
belonging to the **whole tree** and divides it.

The budget comes from `GOMEMLIMIT` when set, and otherwise from this process's
cgroup v2 memory ceiling (`memory.max`, resolved through `/proc/self/cgroup`, so
a systemd unit's `MemoryMax=` is honoured as well as a container limit). An
explicit `GOMEMLIMIT` always takes precedence over the derived figure, and is
taken at face value. A derived ceiling has `memory_budget_percent` of it claimed
(default 90%). That is because `GOMEMLIMIT` bounds Go runtime memory only, while
the binary's resident text, kernel memory charged to the cgroup and any
memory-backed state directory count against the same ceiling from outside it.
`GOMEMLIMIT=off` disables the whole mechanism, as it disables the runtime's own
limit.

The launcher and signer take fixed shares (`memory_reserve_launcher`,
`memory_reserve_signer`, byte counts such as `24MiB` or `24Mi`; the exact
grammar is below) and the frontend takes the remainder, because in steady state
the frontend is the process whose footprint grows with the fleet. The signer's
share is the one an operator can outgrow: its startup peak is fleet-proportional
at roughly 420 bytes per certificate, or about 1,000 with
[`status_fingerprint_algorithms`](#status-fingerprints) listing `SHA1` and
`SHA512`, and **raising the container limit does not reach it**.

The share also has to carry the Go runtime's own footprint, a few MiB before any
inventory, so the usable headroom in the 24MiB default is nearer 16MiB. Raise
`memory_reserve_signer` beyond roughly 40,000 certificates, or 16,000 with both
those digests. To see how close the signer runs to its share, compare
`go_memstats_heap_inuse_bytes{role="signer"}` and
`process_resident_memory_bytes{role="signer"}` with
`go_gc_gomemlimit_bytes{role="signer"}`; see [one series per
process](metrics.md#one-series-per-process).

`memory_reserve_launcher` and `memory_reserve_signer` take an integer with an
optional IEC suffix, with or without the trailing `B`. Leaving either empty, or
`memory_budget_percent` at `0`, selects the built-in default and is not
reported. Those are the unset sentinels, not rejected values. `24MiB` and `24Mi`
are both accepted, as is a bare `25165824`. SI spellings are not: `64MB`, `64M`,
`64 MiB` and `1.5GiB` are all rejected. That is because SI and IEC differ by 5%,
and guessing which was meant is worse than refusing.

Neither may be below 8MiB: a share under the Go runtime's own footprint is
arithmetically valid and operationally a process that collects continuously. A
`memory_budget_percent` over 100 is likewise rejected. In each of these cases
the built-in default is used and **the launcher logs a warning naming the key
and the value it ignored**, so a mistyped reservation does not pass unnoticed. A
negative `memory_budget_percent`, or a `VX_CADNO_MEMORY_BUDGET_PERCENT` that is
not an integer at all, never reaches the launcher: like every other integer
setting, it refuses startup (see [config file](#config-file) and [environment
variables](#environment-variables)).

Nothing is divided at all in three cases. One is logged as a **warning**,
because the operator stated a ceiling and did not get the division: a budget too
small to leave the frontend a workable share. The three shares need 56MiB
between them and a derived ceiling is scaled to 90% first, so under the default
reservations the exact floor is 65244729 bytes and 63Mi is the smallest whole
MiB that divides. The frontend's own floor is **24MiB**, which is what a raised
`memory_reserve_signer` has to leave room for.

Splitting a very small total would trade a visible OOMKill for a silent GC death
spiral, so it is left undivided. What that leaves depends on where the ceiling
came from. On the derived path no process gets a limit at all. Where the
too-small ceiling was an explicit `GOMEMLIMIT`, it is still in the environment
and all three processes inherit and apply the whole of it. That is the
triple-counted aggregate this section opens by describing, so raise such a value
to one that divides rather than lowering it further.

The other two are logged at **debug** level, since there is nothing to act on:
`GOMEMLIMIT=off`, and no ceiling stated anywhere. The latter includes every
cgroup v1 host, because `memory.limit_in_bytes` is deliberately not read. On
cgroup v1, set `GOMEMLIMIT` explicitly.

A `GOMEMLIMIT` that is not a byte count is not one of these cases. The Go
runtime parses it during startup, before any of this runs, and aborts with
`fatal error: malformed GOMEMLIMIT`. So the symptom is a process that does not
start, not a division that did not happen.

`--single-process` divides nothing either, because there is no tree to divide;
those installs should set `GOMEMLIMIT` in the ordinary per-process way.

## Log output

Logging goes to stderr as logfmt, or as JSON lines to `logfile` when it is set.
In the default deployment three processes write to that one destination: the
launcher, the isolated signer and the frontend (see
[CA key security](ca-key-security.md#process-isolation)). Every record carries
a `role` attribute naming the process that wrote it:

| `role` | Process |
| --- | --- |
| `launcher` | the supervisor the operator or service manager started |
| `signer` | the isolated child that holds the CA key |
| `frontend` | the child that serves the API |
| `single-process` | the one process `--single-process` runs instead of all three |
| `generate`, `rebuild-inventory-hmac` | those offline commands, whose records go to the server's `logfile` when it exists |

```text
time=2026-11-17T10:00:00.000Z level=INFO msg="Signer process ready" role=signer pid=4122
```

```json
{"time":"2026-11-17T10:00:00.000Z","level":"INFO","msg":"Signer process ready","role":"signer","pid":4122}
```

So `jq 'select(.role=="signer")'` over a `logfile`, or a Loki `| logfmt | role="signer"`
over a container's stderr, picks out one process. The `go_*` and `process_*`
series in the [metrics](metrics.md#standard-go--web-application-metrics) carry
the same label with the same values, so a log line and a series about one
process filter alike.

`role` is a different attribute from the `process` some launcher messages carry.
`process` names the child the message is *about*: the launcher's
`msg="Child process exited unexpectedly" role=launcher process=frontend` is
the launcher reporting the frontend's exit.

Output that does not go through the logger carries no `role`:

- A Go runtime panic or fatal error, which writes its stack trace straight to
  stderr. The stack trace names the functions, which usually identifies the
  process.
- Anything written before a process has configured its logger, such as the
  `--daemon` parent's warning before it forks.
- The few lines a process writes straight to stderr after that: the `error:`
  line a process prints when it exits on an error, a failure to close the
  logfile at shutdown, and the messages `vx-cadno generate` prints about its
  run, such as `Log file:`, `Issued ...` and its warnings. When a child exits,
  the launcher's own `msg="Child process exited unexpectedly" role=launcher
  process=...` line names it.
- Everything `vx-cadno-ctl` logs. It is a separate program, not one of the
  server's processes, and its records have no `role`.
- Records from the offline `csr` and `import-ca-cert`, which install no logger
  and write to stderr through Go's default logger.

### Audit events

A few records are **audit records**: each marks an event worth a record every
time it happens, and carries an `event` attribute naming it. Match on `event`
and on the attributes listed for it, not on the message. The message is for a
human reading the record and may be reworded in any release, while the `event`
values and their attributes are part of the
[public API](development/releasing/versioning.md#what-the-version-number-promises) from
v1.0.0-beta2. This table is the whole set; a record without `event` is an ordinary
log record, whatever it says.

| `event` | Written by (`role`) | Attributes | What happened |
| --- | --- | --- | --- |
| `certificate.auth_grant_issued` | `generate`, `frontend`, `single-process` | `subject`; `grant`, such as `pp_cli_auth=true`; and on a renewal, `renewal`: `same key` or `re-key` | A certificate was issued carrying a Puppet authorisation extension: a vx-cadno administrator credential minted by [`vx-cadno generate --pp-cli-auth`](operator-cli.md#administrator-credentials), or one a renewal carried forward. One record per grant |
| `signer.request_refused` | `signer` | `error` | The isolated signer refused to sign a request for a signature vx-cadno never makes. The frontend never builds one, so it means a frontend that is broken or no longer ours: see [process isolation](ca-key-security.md#process-isolation) |

```text
time=2026-11-17T10:00:00.000Z level=WARN msg="Issued certificate carrying a Puppet authorisation extension" role=generate event=certificate.auth_grant_issued subject=openvox-admin grant="pp_cli_auth=true"
```

```json
{"time":"2026-11-17T10:00:00.000Z","level":"WARN","msg":"Issued certificate carrying a Puppet authorisation extension","role":"generate","event":"certificate.auth_grant_issued","subject":"openvox-admin","grant":"pp_cli_auth=true"}
```

Alert on these records directly, for example with a Loki
`| logfmt | event="signer.request_refused"`. Neither has a metric, by design. `vx-cadno
generate` runs offline with no `/metrics`. The signer has no listener and is the
process that judges the frontend, so the frontend cannot be trusted to count its
refusals. Most other conditions the documentation tells you to watch for have a
[metric](metrics.md); where one has none, such as the stored CRL chain length,
watch the log. A future audit event follows the same `<subject>.<action>` form.

## Graceful shutdown

On `SIGTERM` or `SIGINT`, the frontend HTTP server calls `http.Server.Shutdown()` with a drain context (wired via `signal.NotifyContext`) so in-flight requests (signing, CRL, OCSP) drain cleanly before the process exits. The signal cancels the command's own context, not the contexts of requests in flight, and deferred storage and signer cleanup always runs. Before it does, the command stops its background jobs (CRL refresh and sync, the managed-certificate reconcile, the superseded-certificate sweep, the Kubernetes export and the rest) and waits for each to finish. That way none of them is still writing to the store when it closes. Connections get the drain budget below: a request still running when it runs out is not waited for.

The drain budget defaults to **25 seconds** and is configurable via `shutdown_timeout_sec` (config file) or `VX_CADNO_SHUTDOWN_TIMEOUT_SEC` (environment); `0` selects the default.

In the default isolated-process deployment, the supervisor gives its child processes the drain budget **plus a 3-second headroom** (28 seconds by default) before force-killing anything that has not exited, so the drain is never truncated.

This is particularly important for **Kubernetes rolling updates**: pods receive `SIGTERM` with a configurable grace period (`terminationGracePeriodSeconds`, default 30 seconds). The defaults (25s drain, 28s supervisor) nest under that 30-second grace so vx-cadno drains and exits cleanly before the platform `SIGKILL`s the pod. If you raise `shutdown_timeout_sec`, raise `terminationGracePeriodSeconds` to at least the drain budget plus 3 seconds. Under systemd, raise `TimeoutStopSec` instead. See [running under systemd](systemd.md).

## Reloading configuration

`SIGHUP` re-reads the two file-backed inputs that can be swapped safely while the server is running:

| Input | Effect |
| --- | --- |
| `--tls-cert` / `--tls-key` | The renewed keypair is served to new TLS handshakes; connections in flight keep the certificate they negotiated with |
| `--puppet-server-file` | The admin allow list is rebuilt from the current file contents, merged with the `--puppet-server` value the process started with, and swapped atomically with respect to in-flight requests |

A `client_ca` entry's `crl_file` is re-read too, but **on its own timer rather than on `SIGHUP`**. The job that reloads the client CRL does so every `client_crl_refresh_interval_sec`. It needs no signal and is not listed above because nothing an operator does triggers it. The entry's *anchors* are not re-read at all: changing `file` needs a restart, deliberately, since a trust anchor changing under a running vx-cadno is not a reload but a different trust configuration.

`--puppet-server` (config key `puppet_server`) itself is frozen at startup: a CN removed from it stays an admin until the server restarts. Reload only re-reads the *file*.

Withdrawing admin access has a second caveat: a certificate carrying the `pp_cli_auth` extension is an admin regardless of the allow list (see [admin credential resolution](api.md#admin-credential-resolution)). Revoke that certificate, or run with `--no-pp-cli-auth`, if the reload is meant to decommission a host.

Everything else requires a restart: the listen address, the storage backend, CA key custody, CA properties, which autosign configuration is in use, and every `client_ca` field except `crl_file`.

Some file-backed inputs are consulted live, with no signal needed at all:

- the autosign allowlist or executable, on every CSR (an executable's path is resolved and [checked](#the-autosign-executables-path) again each time);
- the OpenBao AppRole `role_id` and `secret_id` files, the Kubernetes ServiceAccount token (`openbao.kubernetes_jwt_file`) and `openbao.token_file`, on every login (see [OpenBao Transit-engine CA key](openbao-transit.md));
- the `password_file` and `credentials_file` under `crl_chain.http_config`, on every upstream fetch request.

Editing those takes effect on the next request; only the settings naming them are fixed at startup.

**A self-provisioned serving certificate also changes without a restart, and
needs no signal either.** With
[`serving_cert`](#vx-cadnos-own-serving-certificate) the certificate is renewed
by the reconcile loop and installed on the listener from there, so `SIGHUP` is a
no-op for it and the table above does not apply. `tls_cert` / `tls_key` keep
their reload behaviour unchanged, and the two are mutually exclusive.
Connections in flight keep the certificate they negotiated with, exactly as on a
reload.

A reload that fails (an unreadable keypair, a missing allow-list file) is logged and leaves the previous configuration in place; the server keeps serving. Each input is applied independently, so a broken allow list does not block a certificate rotation.

In the default isolated-process deployment, send `SIGHUP` to the supervisor (the process you started); it forwards the signal to the frontend. Under systemd this is `systemctl reload vx-cadno`. See [running under systemd](systemd.md#reloading).

Under `--daemon` the process you started has already forked and exited, so there is nothing left to signal by job control; find the supervisor with `pgrep -f vx-cadno` (the parent of the two child processes) and send `SIGHUP` to that. Running in the foreground under a service manager avoids the question entirely.
