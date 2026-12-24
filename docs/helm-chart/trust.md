# External roots, other CAs and OpenBao

For operators running the Helm chart. Back to [Deploying with Helm](../helm-chart.md).

## Running under an external root

vx-cadno can sign with an intermediate CA certificate under a parent root,
using the offline `vx-cadno csr` and `vx-cadno import-ca-cert` subcommands.
No chart value enables it.

**Follow [running under an external root CA](../openbao-transit/external-root.md#running-under-an-external-root-ca).**
That is the canonical procedure — the flags, the ordering, the re-issuance case —
and despite living in the OpenBao guide it applies to every `ca_key_provider`,
including the default. It already covers Kubernetes: a one-shot Job carrying the
same ServiceAccount, image and mounts as the Deployment, and the three details
that are easy to get wrong there. Use it rather than improvising from this page.

What that guide cannot know is what this chart names things, and the rest of this
section is only that:

- **Substitute the chart's names into its Job.** Its example names the
  ConfigMap, the ServiceAccount and the PVC `vx-cadno` and puts `cadir` at
  `/etc/puppetlabs/puppet/ssl/ca`.
  - The chart renders those three as `vx-cadno.fullname` —
    `<release>-vx-cadno`, or just the release name when that already contains
    `vx-cadno`, and the same with `openvox-ca` in place of `vx-cadno` for a
    release that kept `nameOverride: openvox-ca` when it moved from the old
    chart.
  - It takes `cadir` from `persistence.mountPath`, `/var/lib/vx-cadno` by
    default.

  The cadir one matters most: the Job reads the chart's own `config.yaml`, so a mount at the
  example's path leaves the command looking somewhere else and quietly reproducing
  the wrong CA rather than failing.
- **The server refuses to start between the two steps**, which under a Deployment
  is a crash-loop, so do not begin a rollout inside that window — see
  [the server will not start between steps 1 and 3](../openbao-transit/external-root.md#the-server-will-not-start-between-steps-1-and-3).
  Scaling to zero is the obvious answer and is wrong under OpenBao Kubernetes auth,
  where the pod's own token is the credential; that guide's Job route exists for
  exactly this.
- **A restart is required, not a signal.** `SIGHUP` covers the TLS keypair and the
  admin allow list; the CA certificate is read at startup, so a signalled process
  carries on issuing under the certificate you just replaced.
- **Re-issuing later needs vx-cadno stopped, on any backend.** The `--force`
  re-issuance is a read-modify-write across the certificate and the CRL, and it
  takes the bootstrap and CRL locks. On `filesystem` and `sqlite` — the chart's
  default — a second process against the store is not supported at all, so the
  import is refused outright while vx-cadno is running, naming the process that
  holds the store. Scale the release to zero, or run the import before the
  rollout. See [running a second process against a live
  store](../storage-backends.md#running-a-second-process-against-a-live-store).
- **With `ca.existingSecret` the CA certificate is mounted read-only**, so the
  import cannot write it back. That is the `--out` route in the procedure, which
  cannot be combined with `--force`, and which ends in `vx-cadno-ctl
  reissue-crl` — an admin API call needing a client certificate signed by the CA
  certificate whose CN is in `puppetServers`, or which carries `pp_cli_auth`
  (unless `config.no_pp_cli_auth` is set). The chart neither mounts nor creates
  one, so plan that credential before you start. To mint one, see
  [create your first
  administrator](../container-images.md#create-your-first-administrator); for
  what differs on Kubernetes, see [running alongside a live
  server](../operator-cli.md#running-alongside-a-live-server).

Everything else about the resulting deployment — storage, TLS, export — is
unchanged; only the certificate's issuer differs.

## Trust and revocation across CAs

Running under an external root brings two more features into scope, and the
chart models neither with a value of its own. Both are `config`, plus a mount
for the forms that read a file, and they are documented together because a
deployment under a shared root usually wants both:

| Feature | Direction | What it is for |
| --- | --- | --- |
| `crl_chain.urls` or `crl_chain.file` | **outbound** — published to agents | Serving the ancestors' CRLs alongside the CA certificate's own, so agents on Puppet's default `certificate_revocation = chain` can complete the walk |
| `client_ca` | **inbound** — consulted by the authorisation middleware, never served | Authenticating clients that a *different* CA issued, typically a sibling intermediate under the same root |

Both are about CRLs and they point in opposite directions, which is what makes
them easy to confuse. The canonical
descriptions are [publishing an upstream CRL
chain](../configuration.md#publishing-an-upstream-crl-chain) and [trusting client
certificates from another CA](../configuration.md#trusting-client-certificates-from-another-ca);
read those for the semantics. This section is only what changes in Kubernetes.

The two directions, for a vx-cadno CA certificate and a Server CA under one root:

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
  root["Root CA"] -->|issues| server["Server CA"]
  root -->|"issues its CA certificate"| vx["vx-cadno"]
  root -->|"its CRL, through crl_chain"| vx
  vx -->|"outbound: root's CRL and its own"| agents["Agents"]
  server -->|"inbound: its CRL, through client_ca"| vx
  server -->|issues| clients["OpenVox Server and operators"]
  clients -->|"authenticate"| vx
  classDef sysA fill:#2f6dab,color:#ffffff,stroke:#7c8ba1
  classDef sysB fill:#1d7848,color:#ffffff,stroke:#7c8ba1
  classDef sysC fill:#7457b8,color:#ffffff,stroke:#7c8ba1
  class vx sysA
  class agents,clients sysB
  class root,server sysC
```

Two chart facts apply to both:

- **`/etc/vx-cadno` is not yours to write into.** It is `configMount`, where
  the chart projects its rendered ConfigMap read-only. The standalone examples
  in [configuration.md](../configuration.md) put these files in `/etc/vx-cadno`,
  the conventional config directory outside Kubernetes; under the chart you
  must give them a path of their own. `/run/secrets/...` is the idiom the chart
  already uses for `tls`, `ca` and the OpenBao credentials.
- **`extraConfigFiles` is the wrong escape hatch for either file**
  (`crl_chain.file` or a `client_ca` entry's `crl_file`). It writes into that
  same ConfigMap, so the content would live in your values and refresh only on
  `helm upgrade` — and both files exist precisely to carry revocation data that
  must stay current between upgrades.

`crl_chain.urls` and `crl_chain.file` can alternatively be fed in as
`VX_CADNO_CRL_CHAIN_URLS` (comma-separated) and `VX_CADNO_CRL_CHAIN_FILE`
through `env` or `extraEnv`, as can `client_revocation_policy` and
`client_crl_refresh_interval_sec`. The `client_ca` list itself has no
environment encoding at all — it is a list of structures, file-only like
`kubernetes_export` — so it has to come through `config`.

### Publishing an upstream CRL chain

Before either route, one decision that is not a chart decision at all: a CRL is
only published if a certificate in vx-cadno's **stored bundle** signed it, so
publishing an ancestor's CRL means adding that ancestor to the bundle — and the
bundle is what `GET /certificate/ca` serves every agent. Choose that with
[the bundle note in the operator CLI
guide](../operator-cli.md#offline-subcommands-on-the-server-binary) in front of
you; it is the authoritative statement and it covers the case that catches
people, which is that ending the bundle at a root admits every sibling sub-CA
beneath it. Nothing about it changes under Helm.

#### Fetching with `crl_chain.urls`

vx-cadno can fetch each ancestor's CRL itself, which needs no sidecar, no extra
image and no ordering at startup. List the URLs in `config`, and the trust
bundle for an upstream on a private CA under `http_config`:

```yaml
config:
  crl_chain:
    urls:
      - https://openbao-active.openbao.svc:8200/v1/pki-root/issuer/root/crl/pem
      - https://openbao-active.openbao.svc:8200/v1/pki-sub/issuer/sub/crl/pem
    http_config:
      tls_config:
        ca_file: /run/secrets/openbao-ca/ca.crt

extraVolumes:
  - name: openbao-ca
    configMap:
      name: openbao-ca
extraVolumeMounts:
  - name: openbao-ca
    mountPath: /run/secrets/openbao-ca
    readOnly: true
```

Replacing a sidecar that fed `crl_chain.file`? Revisit `refresh_interval_sec`
as well. It used to set how often vx-cadno re-read the file, while the sidecar
fetched on its own schedule; it now sets how often vx-cadno fetches. See
[choosing the interval](../configuration.md#fetching-upstream-crls).

**With `networkPolicy.egress` enabled, list the upstream in `egress.rules`.**
The chart cannot derive a NetworkPolicy peer from a URL, so it does not try.
A blocked fetch is reported, not silent: the entry fails, readiness is held on
a store with no upstream CRL, and `VxCadnoUpstreamCRLNeverFetched` or
`VxCadnoUpstreamCRLFetchFailing` names the URL. A held pod retries on a
backoff that grows to `refresh_interval_sec`, and a changed `NetworkPolicy`
does not roll the pods, so after adding the rule either wait for the next
round or `kubectl rollout restart` the deployment.

```yaml
networkPolicy:
  egress:
    enabled: true
    rules:
      - to:
          - namespaceSelector:
              matchLabels:
                kubernetes.io/metadata.name: openbao
        ports:
          - port: 8200
            protocol: TCP
```

On a fresh store the pod becomes ready only once a fetch round has stored an
upstream CRL, and is ready at once on a store that already holds one (see
[the readiness rules](../configuration.md#fetching-upstream-crls) for a stored
chain that cannot be read or decoded); the
startup probe never waits for it, so a pod that cannot reach its upstream keeps
running and retrying rather than restarting. `http_config` takes the proxy from
`HTTP_PROXY` / `HTTPS_PROXY` by default — unlike Prometheus's block of the same
shape — so on a cluster that injects proxy variables, set
`proxy_from_environment: false` to keep the fetches direct. The rest is in
[fetching upstream CRLs](../configuration.md#fetching-upstream-crls).

#### From a file

Where the CRLs reach the cluster some other way — a Secret that another
controller keeps current, say — mount the bundle from its own volume and point
`config.crl_chain.file` at it:

```yaml
extraVolumes:
  - name: upstream-crls
    secret:
      secretName: vx-cadno-upstream-crls
extraVolumeMounts:
  - name: upstream-crls
    mountPath: /run/secrets/upstream-crls
    readOnly: true

config:
  crl_chain:
    file: /run/secrets/upstream-crls/upstream-crls.pem
```

Nothing in vx-cadno writes that Secret. Refresh it with whatever already
fetches your root's CRL — a CronJob, a config-management run, cert-manager — and
the `crl-chain-refresh` job picks the change up within
`crl_chain.refresh_interval_sec` (an hour by default).

> **Never mount it with `subPath`.** A `subPath`-mounted ConfigMap or Secret
> never receives updates: the file reads successfully forever and never changes,
> so the whole feature becomes a silent no-op while every metric reports health.
> `vx_cadno_crl_chain_last_read_timestamp_seconds` advances exactly as it does on
> a healthy file, because the read genuinely does succeed — it is the *content*
> that is frozen, and no metric distinguishes that from a file that is not
> changing yet. What eventually catches it is the consequence:
> `VxCadnoUpstreamCRLExpiringSoon` firing where `crl_chain.file` *is*
> configured is the `subPath` signature. By then the ancestors' CRLs are already
> close to expiry: the warning comes when a tenth of a CRL's life is left, unless
> you raise the mixin's `upstreamCRLExpiryWarningSeconds` floor.
>
> This is the single most likely way to get this feature wrong from a values
> file, because `subPath` is the reflex for mounting one file without hiding the
> rest of a directory — and here the volume has a directory to itself, so there
> is nothing to hide and no reason to reach for it.
>
> **`subPath` is the sharpest instance of a wider rule: whatever delivers this
> file must refresh on the *CRL's* schedule, not on yours.** A ConfigMap of CRLs
> committed to Git and applied with the release has the same silent ending
> without `subPath` anywhere in sight — it is perfectly current the day you
> apply it and goes stale on the upstream's publication interval thereafter,
> reading successfully the whole time. Choosing a mount shape here means taking
> ownership of a refresh mechanism; the shapes below differ mainly in who owns
> it.

You need not set `defaultMode`. With `fsGroup` in play the kubelet chowns a
projected volume to `root:fsGroup` and **ORs** a read mask into whatever mode is
there, so the container reads the file whether you set a restrictive mode or
leave the default alone — the same mechanism [the TLS section](../helm-chart.md#tls-the-charts-most-important-setting)
describes, and the one the chart's own `0600` key-material Secrets rely on.

Where that does bite is if you replace `podSecurityContext` wholesale and drop
`fsGroup`: the projection is then root-owned with no group access and vx-cadno
cannot read it, which is the **present but unreadable** row of [what each
failure to read the file
does](../configuration.md#what-each-failure-to-read-the-file-does) — the refresh
fails, and revocation is blocked with it. Keep `fsGroup` aligned with
`runAsUser`/`runAsGroup`, as that section already says.

#### Order the writer before the server

**Whatever populates the file must be ordered before the server starts**, not
merely started alongside it — see [order the writer before the
server](../configuration.md#order-the-writer-before-the-server) for why the timer
does not rescue the window. A Secret that some other controller populates is
already subject to this: if it is not there at startup, vx-cadno publishes the
CA certificate's own CRL alone and does not look again for an hour, and every agent on the default
`certificate_revocation = chain` rejects the CRL it is served for that whole
interval.

If what you were going to run is a sidecar that fetches the CRLs over HTTP, use
[`crl_chain.urls`](#fetching-with-crl_chainurls) instead: vx-cadno then does
the fetching itself, holds readiness until it has a chain on a fresh store, and
names a failing URL in its metrics, which is everything a sidecar had to be
arranged around.

Otherwise, gate the server on the file: an `initContainer` that waits for it to
be non-empty (`test -s`, not `test -f` — an empty file is a deliberate
"publish nothing extra"), or, for a writer that keeps running, a native sidecar
whose `startupProbe` runs the same test. Give such a sidecar no
`readinessProbe`: a sidecar's readiness feeds the pod's, so a later failure would
take a healthy pod out of the Service. With `networkPolicy.egress` enabled,
whatever the writer reaches must be listed in it; the policy binds the whole pod,
and a writer it blocks leaves no file at all, which this feature reads as "no
statement" rather than as a failure, so no failure counter moves. What shows it
is `vx_cadno_crl_chain_last_read_timestamp_seconds` staying at 0, which the
mixin's `VxCadnoUpstreamCRLNeverRead` alerts on. See [network
policy](networking.md#network-policy).

### Trusting client certificates from another CA

`client_ca` is the topology where the servers and operators administering
vx-cadno hold certificates from a sibling intermediate rather than ones
signed by the CA certificate.
Without it they cannot authenticate at all. It is a mount plus an entry plus a
deliberate decision about authority, in that order.

**1. Choose the anchor: the issuing CA, not the root.** Take the certificate of
the intermediate that actually signs the client certificates. Anchoring on the
root above it silently extends this entry's authority — `admin_cns` included —
to every intermediate that root has issued or ever will, and under
`client_revocation_policy: require` it also [locks everyone
out](../configuration.md#trusting-client-certificates-from-another-ca), because an
intermediate's own CRL is signed by that intermediate rather than by the root
and so is discarded. The server warns at startup on a self-signed anchor.

**2. Obtain that CA's CRL.** vx-cadno is handed a file; it never fetches a
distribution point. Read the CDP out of a certificate that CA issued —
`openssl x509 -noout -text -in client.pem | grep -A2 'CRL Distribution'` — and
fetch from there. A delta CRL or one scoped to an issuing distribution point
does not count as coverage, so fetch the full list.

**3. One entry per issuer.** `admin_cns` and `allow_pp_cli_auth` belong to the
*entry*, while its `file` may hold any number of anchors — so two issuers
bundled into one entry share one admin list, and a CN you meant for one is
honoured from the other. The server warns at startup when an entry that grants
anything has more than one anchor. Entries are cheap; give each issuer its own,
with its own `crl_file`.

**4. Put the anchor and the CRL in a Secret, and mount it.** Both files, one
volume, no `subPath` — `crl_file` is re-read on a timer exactly as
`crl_chain.file` is, so the trap above applies to it identically.

> **`crl_file` does not cover the CA named beside it.** An operator who has
> carefully wired up a `crl_file` will reasonably assume it covers the issuer in
> the same block. It does not: it covers what that CA **issued**, never that CA
> itself. The anchor is never revocation-checked, because it is trusted by
> configuration rather than by anything it presents, and it has no issuer inside
> the chain to attest for it. So **revoking a trusted domain is an operator
> action** — remove or replace the `client_ca` entry and roll — and no CRL you
> can put in that file will do it for you.

This is also why the two features do not share a delivery path, despite both
being "a file of CRLs". `crl_chain.file` publishes ancestors' CRLs outbound and
accepts only CRLs signed by a certificate in vx-cadno's own bundle;
`client_ca[].crl_file` is a separate inbound mechanism, verified per entry
against that entry's own anchors. Neither file can stand in for the other, and
adding an issuer to one has no effect on the other.

**5. Write the entry, and grant deliberately.** Both foreign grants default to
off, so an entry with neither adds an issuer that can authenticate and do
nothing:

```yaml
extraVolumes:
  - name: server-ca-trust
    secret:
      secretName: vx-cadno-server-ca-trust
extraVolumeMounts:
  - name: server-ca-trust
    mountPath: /run/secrets/server-ca
    readOnly: true

config:
  client_ca:
    - name: server-ca                                       # required, unique; the metric and log label
      file: /run/secrets/server-ca/server-ca.pem            # the ISSUING CA, not the root
      crl_file: /run/secrets/server-ca/server-ca-crls.pem   # mandatory under `require`
      admin_cns:
        - openvox-server.example.com
      allow_pp_cli_auth: false
  client_revocation_policy: require
  client_crl_refresh_interval_sec: 900
```

Choose `name` for the operator who will meet it in an alert: it is the
`client_ca` label on `vx_cadno_client_crl_usable`,
`vx_cadno_client_crl_refusals_total` and
`vx_cadno_client_crl_last_reload_timestamp_seconds`, and the `client_ca` field
on every log line about the entry. Startup refuses a duplicate.

`allow_pp_cli_auth: true` **delegates admin admission to that CA** — every
certificate it chooses to stamp with the extension becomes an administrator
here. Correct for a Server CA under the same operators; a full delegation for a
CA you do not control. Enabling it warns at startup.

**6. Keep the CRL current.** Refresh the Secret by whatever already delivers it;
each entry's `crl_file` is re-read every `client_crl_refresh_interval_sec` (an
hour by default) and vx-cadno only notices.

Not every reload is applied: four
conditions make one untrustworthy enough to refuse (see
[revocation](../configuration.md#revocation)). What matters here is the shape
they share — the previous set is kept, which is right for availability and
invisible on every other series, because the retained CRLs are still being
served. The signal is `vx_cadno_client_crl_last_reload_timestamp_seconds` going
stale, which `VxCadnoClientCRLStale` alerts on. Alert on `VxCadnoClientCRLUnusable` and
`VxCadnoClientCRLRefusals` too: under `require` an entry with no current CRL
rejects every one of its clients, and the first symptom is otherwise an
agent-side 403 three layers away.

#### Two failure modes specific to the chart

**A bad `crl_file` is a crash-loop, not a warning.** Under *every* policy the
server refuses to start when a `crl_file` that is set cannot be read or holds a
CRL that does not parse, and under `require` configuration validation rejects an
entry without one at all. In Kubernetes that is `CrashLoopBackOff` on a rollout
that looked routine. Render the values and check the paths against the mounts
before you apply — `helm template` shows both the `config.yaml` and the pod's
`volumeMounts`.

**Editing the anchor Secret in place does nothing.** Anchors are read once at
startup and deliberately never reload, because a half-applied anchor reload
locks out every client of a domain. A Secret's contents changing does not roll
the pods either — `configChecksumAnnotation` hashes the ConfigMap the chart
renders, not Secrets you mount yourself — so the new anchor sits on disk,
unread, until something else restarts the pod, and the old one goes on being
trusted. Nothing reports this.

To rotate an anchor, use the supported procedure: **add the new anchor as a
second `client_ca` entry, roll the fleet, then remove the old entry and roll
again.** Both halves are `config` changes, so on a default install each `helm
upgrade` moves the checksum annotation and rolls the pods for you. Changing
`admin_cns` is a restart-shaped change for the same reason, and gets the same
treatment — only the admin allow list for certificates signed by the CA
certificate can be reloaded through `SIGHUP`, not a `client_ca` entry's
`admin_cns`.

> **Confirm the pods actually rolled before you treat the old anchor as
> untrusted.** The annotation is rendered only when `configChecksumAnnotation`
> is true *and* `existingConfigMap` is unset, and turning the first off or setting
> the second are both supported configurations. With
> `configChecksumAnnotation: false` the `helm upgrade` that removes an entry
> updates the ConfigMap and leaves the running pods alone. With
> `existingConfigMap` the chart renders no ConfigMap, so that upgrade does not
> change the file the pods read: edit your own ConfigMap, then restart them.
> Until then the issuer you
> just withdrew, and every CN in its `admin_cns`, goes on authenticating
> administrators until something else restarts them. Nothing reports this: the
> release succeeded, and the pods are healthy on the trust configuration you
> meant to delete. Roll them yourself (`kubectl rollout restart deployment/...`,
> or whatever reloader you run in place of the annotation), and treat the
> withdrawal as complete only once they have.

## OpenBao CA key custody

Keeping the CA private key in an OpenBao Transit engine (see
[OpenBao Transit-engine CA key](../openbao-transit.md)) is config plus, for the
non-Kubernetes auth methods, a mounted Secret:

```yaml
config:
  ca_key_provider: openbao
  openbao:
    addr: https://openbao.example.com:8200
    transit_mount: transit
    key_name: vx-cadno
    auth_method: kubernetes
    kubernetes_role: vx-cadno
```

If you also pin the CA *certificate* to a Secret, set `ca.certificateOnly`. By
default the `ca` block sets both `ca_cert_file` and `ca_key_file`, and under
this provider there is no key file to point at; with `certificateOnly` it sets
`ca_cert_file` alone and ignores `ca.keyKey`:

```yaml
ca:
  existingSecret: vx-cadno-cert
  certificateOnly: true
config:
  ca_key_provider: openbao
```

With `auth_method: kubernetes` the pod authenticates with its own projected
ServiceAccount token — the chart detects this and mounts the token for you, so
there is nothing else to configure. For `approle` or `token`, mount the
credential files and point at them:

```yaml
extraVolumes:
  - name: openbao-approle
    secret:
      secretName: vx-cadno-openbao
extraVolumeMounts:
  - name: openbao-approle
    mountPath: /run/secrets/openbao
    readOnly: true

config:
  openbao:
    auth_method: approle
    approle_role_id_file: /run/secrets/openbao/role_id
    approle_secret_id_file: /run/secrets/openbao/secret_id
```
