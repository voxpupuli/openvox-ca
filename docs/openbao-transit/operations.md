# Operating with OpenBao

For operators running vx-cadno with its CA key in OpenBao. Back to [OpenBao Transit-engine CA key](../openbao-transit.md).

## Token lifecycle

`vx-cadno` proactively renews its OpenBao token before it expires. Whenever
renewal itself fails (the token hit its `max_ttl`, was revoked out-of-band, or
OpenBao restarted and lost the lease), it re-authenticates from source
credentials. That means re-reading the AppRole `secret_id` file, the token file, or the
projected ServiceAccount JWT. A Transit `sign`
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
about once per token TTL. Without `revoke-self` the token stays valid until it
expires.

A revocation that fails or takes more
than 2 seconds is logged as a warning and does not delay shutdown further. A
token read from `openbao.token_file` is never revoked: it belongs to whoever
issued it, and may be shared with other processes. Nor is a batch token, from a
role that sets `token_type=batch`: OpenBao cannot revoke one, so it is left to
expire.

The projected ServiceAccount JWT is read from disk on every login attempt
rather than cached across the process lifetime. Kubernetes bound
ServiceAccount tokens are short-lived (default 1 hour) and kubelet rewrites
the token file in place before it expires, so each re-authentication picks
up the current token.

## Performance and outage behaviour

Choosing `ca_key_provider: openbao` moves every CA-key signing operation from a
local in-memory key to a network round trip to OpenBao, and puts OpenBao's
availability directly on vx-cadno's critical path. Plan for the change to
vx-cadno's failure and throughput profile:

- **OpenBao must be reachable at startup.** If OpenBao is down when
  `vx-cadno` boots, the initial login fails and the process exits rather
  than starting without a key it can sign with. In the isolated-signer
  deployment this is the signer child failing to come up.
- **Signing fails while OpenBao is unreachable.** An in-flight issuance whose
  Transit `sign` call cannot reach OpenBao returns an error to the requesting
  agent. The background loop keeps trying to re-authenticate on roughly a
  5-second cadence, so vx-cadno recovers on its own once OpenBao comes back,
  without a restart. Nothing is queued or retried on the agent's behalf.
- **Throughput serialises at roughly one OpenBao round trip per certificate.**
  Issuance holds a process-wide lock across the signing call, so under
  a large Puppet check-in burst certificates are signed one OpenBao round trip
  at a time rather than in parallel. For most fleets this is fine. If you
  issue at very high rates, keep OpenBao close (network-wise) and sized for the
  request rate.
- **OCSP signs against the same backend, and it does not serialise.** The
  serialisation above is a property of *issuance*, not of every signature. The
  OCSP responder signs outside that process-wide lock, so concurrent
  OCSP requests produce concurrent Transit `sign` calls against the same
  backend that issuance uses. This applies only while
  [`enable_ocsp`](../configuration.md#serving-ocsp) serves the responder, which
  is off by default. Plan for two consequences:

  - `/ocsp` is **unauthenticated**, and its rate limit (`ocsp_rate_limit`, 300
    a minute by default) is per client address and per replica, so vx-cadno
    bounds what one address can make each replica sign. It does not bound the
    total across many addresses or replicas. A response that
    misses the cache signs, and an RFC 8954 nonced request misses on every
    request.
  - OCSP load and issuance load land on one OpenBao, so a burst of the first
    can consume capacity the second needs. Size and place OpenBao for the sum,
    and if `/ocsp` is exposed to untrusted clients consider fronting it with a
    cache or a proxy-level rate limit.

  Within one process, `ca_signing_concurrency` bounds concurrent signatures
  across all addresses; the bullet below says why you should set it explicitly
  here rather than take its default.
- **A stalled backend cannot pin vx-cadno indefinitely.** Each signing call,
  including any re-authentication and retry, has a fixed 10-second limit. The
  worst case is roughly twice that (about 20 seconds), where a re-authentication
  waits on a login already in progress. A hung Transit backend therefore fails
  that request and releases the lock rather than wedging all issuance forever.
- **Set `ca_signing_concurrency` explicitly.** See
  [bounding CA-key signing](../configuration.md#bounding-ca-key-signing).

  - The bound on concurrent CA-key signatures defaults to `max(4, GOMAXPROCS)`,
    derived from *this host's* CPU count. That number has no relationship to what
    your Transit key can sustain, especially where other consumers share it. Set
    it to that key's capacity.
  - The bound is per process, so N replicas permit N × the limit against one
    shared key; size it against your replica count too.
  - Leaving it unset here logs a warning at startup naming the derived value,
    because a CPU-derived ceiling is the wrong shape for a signer reached over
    the network. It is not an error, but it is almost certainly not the number
    you want.

  This matters most on `/ocsp`, which is unauthenticated and signs on a cache
  miss: it is the one path where a caller you did not authorise decides how many
  Transit requests you make. Requests over the limit are refused with RFC 6960
  `tryLater` and counted in `vx_cadno_ca_signing_shed_total`.

In short, `ca_key_provider: openbao` makes OpenBao's availability and HA a
hard dependency of vx-cadno's availability. This is the intended trade-off for
keeping the key off the vx-cadno host. It is a real operational change from
local-key custody, where vx-cadno can sign with no external dependency at
all.

## Troubleshooting and monitoring

- **vx-cadno won't start, logs "initial OpenBao login failed".** OpenBao is
  unreachable, the credential is wrong or expired, or the auth role refuses the
  login. Check connectivity to `openbao.addr`, and that the `secret_id`, token
  or JWT file is present and current. Check the startup
  log for `OpenBao client setting taken from the environment` lines too:
  `BAO_AGENT_ADDR`, `BAO_NAMESPACE` and `BAO_WRAP_TTL` (or their `VAULT_*`
  spellings) can each cause this; see
  [OpenBao client environment variables](../openbao-transit.md#openbao-client-environment-variables).
- **Startup fails with `reading transit key "<name>"`.** The login succeeded,
  but the key could not be read. Check that the role or token carries the
  [scoped policy](../openbao-transit.md#create-a-policy-scoped-to-that-key), which grants
  `read` on `transit/keys/<key_name>`.
- **Startup fails with "does not match" / key-rotation errors.** The Transit
  key's public component no longer matches the stored CA certificate (see
  [Key rotation detection](#key-rotation-detection)). Point at the correct
  `key_name`, or reissue the CA certificate to match by following
  [Re-issuing the CA certificate later](external-root.md#re-issuing-the-ca-certificate-later).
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
  - Watch the OpenBao side too. vx-cadno's metrics show contention for the
    bound, not the health of the backend behind it.
  - Alert on
    [`vx_cadno_openbao_authenticated`](../metrics.md#openbao-transit-session) at
    `0`, as `VxCadnoOpenBaoUnauthenticated` in the shipped
    [mixin](../../mixin/README.md) does after five minutes. It means the
    signer's most recent login failed, so the source credential can no longer
    authenticate. It needs operator attention before the current token lease
    runs out. The signer's `OpenBao re-authentication failed` error in the `vx-cadno`
    logs carries the cause.
  - A signer that has stopped answering leaves the gauge absent rather than
    `0`; `VxCadnoSignerUnresponsive` is the alert for that.

## Key rotation detection

The CA certificate's public key and the Transit key's public key have to
match. If they diverge, certificates signed going forward will not verify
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
    running, the next issuance signs with the new key. That signature no longer
    verifies against the trusted CA certificate, so the request fails with an
    error instead of returning a certificate that would silently fail
    verification later.
  - The check adds no extra OpenBao round trip, because it reuses the signature
    from the signing request itself.

This works the same way whether or not key isolation (the isolated
`vx-cadno [signer]` process) is in use.

To rotate the CA key, provision a new key and treat the result as a new CA,
rather than rotating it in place underneath a running vx-cadno. See
[Re-issuing the CA certificate
later](external-root.md#re-issuing-the-ca-certificate-later).
`vx-cadno-ctl import` cannot install a CA certificate under Transit: it requires
a `--private-key` a Transit-held key can never yield, and refuses with a message
naming `vx-cadno import-ca-cert` instead.
