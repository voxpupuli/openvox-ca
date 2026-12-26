# Metrics & monitoring

For operators who monitor vx-cadno. Back to the [README](../README.md).

vx-cadno ships with an optional [Prometheus](https://prometheus.io/)
exporter. When enabled it serves the standard Go runtime and process metrics and
HTTP request metrics expected of a Go web service. It also serves series of its
own describing the CA certificate, its CRL, and every known (non-deleted) leaf
certificate, including issue and expiry timestamps and issuance status.

An [alerting mixin](https://github.com/voxpupuli/vx-cadno/tree/main/mixin) written
in Jsonnet, which you can import as-is, is included; see [Alerting](#alerting)
for what it covers.

## Enabling the exporter

The exporter is **disabled by default**. Enable it by setting a listen address:

| Flag | Env | Config (YAML) |
| --- | --- | --- |
| `--metrics-listen 127.0.0.1:9140` | `VX_CADNO_METRICS_LISTEN=127.0.0.1:9140` | `metrics_listen: 127.0.0.1:9140` |

```sh
vx-cadno --cadir /srv/vx-cadno --metrics-listen 127.0.0.1:9140
```

The exporter runs on a separate listener from the Puppet API and always
serves plain HTTP at `/metrics`, regardless of the API's TLS configuration. In
the default isolated-process mode it runs inside the frontend process (the
signer process has no network exposure).

An address that nothing could listen on, with no port or a port over 65535,
refuses startup. A port that another process already holds does not: vx-cadno
logs `Metrics exporter failed` and serves the Puppet API without the exporter.

> **Security:** the certificate metrics expose node hostnames (certificate
> subjects) as label values. That includes
> `vx_cadno_managed_certificate_configured` and
> `vx_cadno_managed_certificate_reconcile_failing`, whose subjects come from
> configuration. They therefore name a component vx-cadno is *meant* to issue for
> even before any certificate exists. Bind the exporter to loopback or a trusted
> management network rather than a public address. For example, use
> `127.0.0.1:9140` scraped via a node exporter sidecar, or a dedicated interface
> protected by a network policy.

### Prometheus scrape config

```yaml
scrape_configs:
  - job_name: vx-cadno
    static_configs:
      - targets: ['vx-cadno.internal:9140']
```

The `job_name` is referenced by the alerting mixin's selector (default
`job="vx-cadno"`).

A target such as `vx-cadno.internal:9140` is not reachable while the exporter
listens on loopback, as in the examples above. To scrape it from another host,
set the listen address to one Prometheus can reach (`:9140` listens on every
interface) and restrict access as the security note above describes.

## Metric reference

All of vx-cadno's own metrics use the `vx_cadno_` prefix. Timestamps are
seconds since the Unix epoch, the Prometheus convention for
`*_timestamp_seconds` gauges.

### Standard Go / web-application metrics

| Metric | Description |
| --- | --- |
| `go_*{role}` | Go runtime metrics (goroutines, GC, memory, `go_gc_gomemlimit_bytes`) from the standard Go collector, for each process with a Go runtime to report: the `frontend` and the `signer`, or the `single-process` server. See [one series per process](#one-series-per-process). |
| `process_*{role}` | Process metrics (CPU, resident memory, open FDs) for the process serving `/metrics` where the platform supports them, and for the `launcher` and the `signer` on Linux. See [one series per process](#one-series-per-process). |
| `vx_cadno_http_requests_total{method,code}` | Total requests on vx-cadno's API listener (the Puppet CA API, OCSP and health probes), by HTTP method and response code. `PUT` `400`s include [duplicate certificate requests](configuration.md#duplicate-certificate-requests), which an agent waiting to be signed or cleaned sends on every poll. A `PUT` `400` rate is therefore not on its own a sign of malformed CSRs; [`vx_cadno_csr_duplicate_refusals_total`](#csr-submissions) counts them apart. |
| `vx_cadno_http_request_duration_seconds{method,code}` | Latency histogram of requests on vx-cadno's API listener (the Puppet CA API, OCSP and health probes). |
| `vx_cadno_http_requests_in_flight` | Requests currently being served on vx-cadno's API listener (the Puppet CA API, OCSP and health probes). |

> HTTP request metrics are intentionally not labelled by URL path:
> vx-cadno's API paths embed per-node subjects (e.g.
> `/certificate_status/<hostname>`), which would otherwise explode metric
> cardinality.

#### One series per process

By default `vx-cadno` runs as three processes: a launcher, the isolated
signer that holds the CA key, and the frontend that serves the API and
`/metrics` (see [CA key security](ca-key-security.md#process-isolation)). Every
`go_*` and `process_*` series carries a `role` label naming the process it
describes, with the same values as the `role` attribute on
[every log line](configuration.md#log-output):

| `role` | `process_*` | `go_*` | How the frontend gets them |
| --- | --- | --- | --- |
| `frontend` | yes | yes | its own collectors |
| `signer` | Linux only | yes | `process_*` from `/proc/<pid>`; `go_*` over the signer's socketpair |
| `launcher` | Linux only | no | `process_*` from `/proc/<pid>`; it has no channel to report its runtime |
| `single-process` | yes | yes | its own collectors, under `--single-process` |

"Linux only" is for everything but the start time: on macOS a sibling reports
`process_start_time_seconds` and nothing else.

Reading a sibling's `process_*` series needs no extra permission
([why](development/design-notes.md#reading-sibling-process-metrics)). A frontend
started by hand, outside the launcher, has no PIDs to read, so its `process_*`
series cover only itself. It still reports the signer's `go_*` series, which
arrive over the socketpair rather than from `/proc`.

That difference is what reveals a signer that is running but has stopped
answering. Its `process_*` series stay, because the frontend reads them from
`/proc`. Its `go_*` series, and `vx_cadno_openbao_authenticated` with them, drop
out of every scrape the signer does not answer within five seconds. The frontend
logs `Could not read another process's Go runtime metrics` each time.

Nothing else reports that state soon: readiness does not consult the signer, and
a signature it does not answer fails only after two minutes.
`VxCadnoSignerUnresponsive` pages once the signer's process has had no `go_*`
series for five minutes. It matches the two by `instance`, so it relies on each
replica being its own target, as the [Helm chart's](helm-chart.md#monitoring)
ServiceMonitor makes it unless `metrics.serviceMonitor.relabelings` collapse
them. A signer that exits instead takes the frontend down with it, through the
launcher.

Aggregate by what the series measures:

- **Memory against the container's limit:** `sum by (pod)
  (process_resident_memory_bytes)` is the pod's resident memory, give or take
  pages the processes share. Each process's own figure is what
  `memory_reserve_launcher` and `memory_reserve_signer` are sized against; see
  the [memory budget](configuration.md#memory-budget).
- **`process_network_receive_bytes_total` and
  `process_network_transmit_bytes_total`:** read from `/proc/<pid>/net/netstat`,
  which describes the network namespace, not the process. All three roles
  report the same counters, so use `max by (pod)`, not `sum`, or the traffic is
  counted three times.
- **`go_*`:** filter on `role`. The launcher has none, and in the default
  deployment an unfiltered query returns two series per pod.

### CSR submissions

| Metric | Description |
| --- | --- |
| `vx_cadno_csr_duplicate_refusals_total{state}` | Counter of CSR submissions refused with `400` as [duplicate certificate requests](configuration.md#duplicate-certificate-requests), by what the subject already held: `state="requested"` (a pending CSR), `"signed"` or `"revoked"` (a certificate). All three series are always present, and stay at `0` with `allow_duplicate_certs` on, which accepts these. `requested` rises steadily on a healthy deployment with unsigned requests, since a waiting agent resubmits on every poll. `signed` and `revoked` are nodes that will not enrol until someone cleans them; the `WARN` vx-cadno logs for each names the subject. Resets to `0` on process restart. |
| `vx_cadno_csr_rate_limited_total` | Counter of CSR submissions (`PUT /certificate_request`) refused with `429 Too Many Requests` because their client address was over [`csr_rate_limit`](configuration.md#rate-limit), or was new while the limiter was already tracking its maximum of addresses and no sweep freed room. Exported whenever the exporter is enabled, and stays at `0` while `csr_rate_limit` is `0`. Unlabelled: a label per client address would be unbounded, and any client could add to it. Resets to `0` on process restart. |

The same refusals also show in `vx_cadno_http_requests_total` as
`method="put",code="429"`. This counter names them, so a query does not have to
assume that nothing else answers `429`.

What a rise means depends on how clients reach vx-cadno. Exposed directly,
each address has its own budget, so refusals mean one client is submitting
faster than an agent would: a flood, or a broken agent retrying in a loop.
Behind a proxy that does not preserve client addresses, such as TLS passthrough
through an L4 ingress, every agent shares one budget, and refusals can be a
fleet enrolling or renewing at once. There, size `csr_rate_limit` for the whole
fleet, or set it to `0` and limit at the proxy.

While refusals are happening vx-cadno also logs `CSR submission refused` at
`Warn`, at most once a minute, with the client address of the refusal that
triggered it. Refusals between those lines log at `Debug`. No shipped alert
reads the counter, because a refusal is the limiter doing its job and the rate
worth paging on depends on the deployment; see the
[example queries](#example-queries).

### Exporter health

| Metric | Description |
| --- | --- |
| `vx_cadno_ca_ready` | `1` when vx-cadno has finished initialising, else `0`. Initialisation only: it stays `1` while `/healthz/ready` is held for [`crl_chain.urls`](configuration.md#fetching-upstream-crls) on a store with no upstream CRL. No series reports that hold: `/healthz/ready`'s `reason` (`waiting_for_upstream_crl_chain`), or the pod's readiness in kube-state-metrics, is what does. `vx_cadno_crl_chain_fetch_last_success_timestamp_seconds == 0` and `VxCadnoUpstreamCRLNeverFetched` are a precondition of it, not evidence: both also hold on a ready pod restarted during an upstream outage on a store that already has a chain. |
| `vx_cadno_collector_scrape_success` | `1` if the last gather from storage succeeded, else `0` (e.g. storage unavailable, or the gather overran its 10-second budget). |
| `vx_cadno_collector_scrape_duration_seconds` | Time taken to gather the storage-derived metrics: the CRL, delayed-revocation and leaf certificate series. |
| `vx_cadno_collector_last_success_timestamp_seconds` | When this replica last gathered from storage successfully. Absent until the first success, never `0`. While `scrape_success` is `0`, the storage-derived series below are the ones gathered at this time; see [When a gather fails](#when-a-gather-fails). Per replica: aggregate with `min` to ask whether any replica is stale, `max` whether all are, never `sum`. |

#### When a gather fails

A failed gather does not empty the storage-derived series. For up to an hour
after the last successful gather, the exporter republishes that gather's values
unchanged, with `vx_cadno_collector_scrape_success` at `0`. After an hour they
are dropped.

This protects the expiry alerts, whose `for` clocks restart whenever their series
is missing from one evaluation. If every failed gather dropped the series, a
replica whose gather failed more than once an hour would never page for an
expiring certificate, and a replica under load is the likeliest to be in that
state. An hour is the mixin's `expiryFor`, so held data cannot carry a new expiry
alert to firing on its own.

**Held for up to an hour** (read from storage):

- `vx_cadno_crl_number`, `vx_cadno_crl_this_update_timestamp_seconds`,
  `vx_cadno_crl_next_update_timestamp_seconds`,
  `vx_cadno_crl_revoked_certificates`
- `vx_cadno_crl_chain_next_update_timestamp_seconds`,
  `vx_cadno_crl_chain_this_update_timestamp_seconds`
- `vx_cadno_supersede_pending`
- `vx_cadno_leaf_certificate_info`,
  `vx_cadno_leaf_certificate_not_before_timestamp_seconds`,
  `vx_cadno_leaf_certificate_not_after_timestamp_seconds`,
  `vx_cadno_leaf_certificates`

**Always live** (in-process state, published whatever the gather did):
everything else, including `vx_cadno_ca_ready`, the three
`vx_cadno_ca_certificate_*` series, `vx_cadno_crl_cached_number`, every
`*_failures_total` counter, the signing-bound and OCSP-index gauges,
`vx_cadno_managed_certificate_configured`,
`vx_cadno_managed_certificate_reconcile_failing`, and the three
`vx_cadno_collector_*` series themselves.

A rule that combines a held series with a live one sees mixed freshness during
an outage, which is why the lists above go series by series. There are two
consequences:

- `vx_cadno_crl_number` is held while `vx_cadno_crl_cached_number` is live,
  so the two can appear to disagree during an outage. The stored number only
  ever rises, so a held one is never above the real one, and
  `VxCadnoCRLStale` cannot raise a false alert from it. A lag that begins
  during the outage stays hidden until it ends.
- Aggregating a held gauge across replicas with `max` can mask a live value
  for up to an hour. One replica failing and holding 29 signed certificates
  while another is live and genuinely reports 0 gives
  `max(vx_cadno_leaf_certificates{state="signed"})` = 29. This lengthens the
  blind spot a rolling update already has (a new pod on a broken configuration
  reports 0 while the old one still reports 29); it does not create one.

**Do not gate alerting rules on freshness.** A held value can raise a false
alert in only two ways:

- The value held was already alarming when it was gathered. Silencing that is the
  wrong outcome.
- A rule compares a held timestamp with `time()` under a `for` shorter than the
  hour the value is held. The threshold can be crossed during the outage although
  the real value has moved on, by a renewal or a re-signed CRL. The shipped
  expiry rules rule that out with `expiryFor`; give a time-relative rule of your
  own a `for` of an hour or more for the same reason.

`max(vx_cadno_leaf_certificates{state="signed"}) == 0 and on()
max(vx_cadno_ca_ready) == 1`, held at zero, keeps paging through an outage,
because `vx_cadno_ca_ready` stays live. Were its left side dropped on a failed
gather, a firing page would resolve itself minutes into the outage; a freshness
gate would do exactly that. The shipped expiry alerts depend on the same property
to carry their `for` clocks through an outage, while `VxCadnoScrapeFailing` pages
for the outage itself. Where a rule must stay quiet for the whole of an outage,
qualify it with `and on(instance) vx_cadno_collector_scrape_success == 1`, as
`VxCadnoManagedCertificateNeverIssued` does below.

Freshness belongs in presentation instead. A dashboard panel showing a held
gauge should say the data is stale rather than show a plausible number:

```promql
time() - min(vx_cadno_collector_last_success_timestamp_seconds) > 300
```

`min`, because the question is whether *any* replica is serving held data. In
the masking case above the live replica's recent timestamp would win a `max`,
and the panel would read fresh while showing the held value.

### CA certificate

| Metric | Labels | Description |
| --- | --- | --- |
| `vx_cadno_ca_certificate_info` | `common_name`, `serial`, `issuer` | Constant `1`; carries the CA certificate's identity in labels. |
| `vx_cadno_ca_certificate_not_before_timestamp_seconds` | none | CA certificate issue time. |
| `vx_cadno_ca_certificate_not_after_timestamp_seconds` | none | CA certificate expiry time. |

### CRL

| Metric | Description |
| --- | --- |
| `vx_cadno_crl_number` | Monotonic CRL sequence number (`cRLNumber`). Expect it to advance without any revocation having happened: a re-sign bumps it, and with [`crl_chain.urls` or `crl_chain.file`](configuration.md#publishing-an-upstream-crl-chain) configured, so does a change to the upstream chain. The number need only increase, so this is harmless. Do not treat a rise as evidence that something was revoked. |
| `vx_cadno_crl_this_update_timestamp_seconds` | CRL `ThisUpdate` time. |
| `vx_cadno_crl_next_update_timestamp_seconds` | CRL `NextUpdate` (expiry) time. |
| `vx_cadno_crl_revoked_certificates` | Number of certificates currently listed in the CRL. |
| `vx_cadno_crl_update_failures_total` | Counter of failures to amend the CRL. A lower bound; see the note below. Resets to `0` on process restart. |
| `vx_cadno_crl_cached_number` | CRL number of the copy this replica is answering revocation checks from. `number`, `this_update`, `next_update` and `revoked_certificates` above are read from storage and so are identical on every replica; this one and both `*_failures_total` counters are per-process and have to be checked on each. |
| `vx_cadno_crl_sync_failures_total` | Counter of failures to reload the stored CRL into that in-memory copy: an unreadable or unparseable CRL, or one not signed by the current CA certificate. While it rises the replica keeps enforcing whichever CRL it already held. Resets to `0` on process restart. |

Each replica decides revocation from `vx_cadno_crl_cached_number` and reloads it
from storage every `crl_sync_interval_sec` (60s by default), so after a
revocation it briefly trails `vx_cadno_crl_number`. A gap that persists is a
replica still admitting certificates the rest of the fleet has revoked. See
[watching revocation propagate](#watching-revocation-propagate) below for the
query, and `vx_cadno_crl_sync_failures_total` for why it is stuck.

> **What `vx_cadno_crl_update_failures_total` does and does not see.** It
> counts a CRL that could not be re-signed or written, *or read*, on any of the
> eight paths that write one:
>
> - revoke by subject;
> - revoke by serial;
> - CRL reissue;
> - background refresh;
> - expired-cert cleanup;
> - the superseded-certificate sweep;
> - the `crl_chain.file` refresh;
> - the [`crl_chain.urls`](configuration.md#fetching-upstream-crls) merge.
>
> A failed read of the stored CRL is counted on every path that reads it in
> order to re-sign it, so the counter covers all eight rather than only the one
> that noticed. The `crl_chain.file` refresh also counts a failure of its own
> earlier read of the stored chain. The merge also counts a CA bundle it could
> not read and a published chain it could not decode, since either stops the CRL
> being amended and neither is a fetched URL's fault.
>
> On the revoke paths alone it also counts a malformed serial, an inventory entry
> a clean could not add, or an inventory read that failed while resolving the
> subject's serial:
>
> - On the filesystem backend that includes an **integrity MAC that no longer
>   verifies**, since both revoke paths verify there. A tamper signal can
>   therefore surface here too, under a CRL name (see the [inventory integrity
>   threat
>   model](development/inventory-store/integrity.md#inventory-integrity-threat-model-and-rationale)).
>   Alert on `vx_cadno_inventory_verify_failures_total{reason="tampered"}`
>   ([inventory verification](#inventory-verification)) for that, not on this.
> - A failed inventory read includes a revocation on a single-node backend whose
>   wait for the per-subject lock, behind another goroutine *in this process*,
>   spent the 60-second budget. Those backends reach the read with the deadline
>   already gone; see [revocation cost](api.md#certificate-status). A queued
>   revocation is therefore a benign cause of this alert on filesystem and
>   SQLite, once a second failure lands within its window (see
>   [storage-retry alerts](#storage-retry-alerts)). A wait for another *process*
>   on the host is refused at acquisition instead and never reaches the read, so
>   it does not move this counter; see the uncounted list below.
>
> The revoke path is the shared revoke-by-serial code, so it also covers
> `DELETE /certificate_status` (`puppet cert clean`) and the best-effort
> revocation of a superseded certificate on renewal. On a busy fleet the latter
> is the likeliest source of a rising count. It is counted on
> [`vx_cadno_supersede_failures_total`](#delayed-supersession) too, every arm
> of it, and `VxCadnoSupersedeFailing` fires on one. To find the
> certificate, grep for `Renew:` /
> `AutoRenew:` / `RenewStored:` / `ReconcileManaged: failed to retire replaced
> certificate`.
>
> All four warnings name the serial. Revoking by subject cannot reach the
> certificate they left valid: the replacement is what makes it a renewal, so
> `revoke --certname` would retire that instead. This is specific to a failure on
> the *immediate* path, where nothing recorded the predecessor and so only its
> serial addresses it. Where
> [`superseded_cert_revoke_after_sec`](configuration.md#delayed-supersession)
> grants a window, which is the default, a predecessor is on the pending list
> and revoking the subject does retire it. Retire an unrecorded one with
> `vx-cadno-ctl revoke --serial <hex>`; see [revocation by
> serial](api.md#revocation-by-serial). A clean that could not revoke logs
> `Clean failed` instead and keeps the certificate, so cleaning the subject again
> retires it.
>
> The counter also counts a write path that could not take the CRL lock at all.
> This applies to six writers: revoke by subject (which is what a clean does),
> revoke by serial, CRL reissue, background refresh, expired-cert cleanup and
> the `crl_chain.urls` merge.
>
> - Refresh, cleanup and the merge are background jobs. They stand aside while
>   any foreground CRL work is waiting for the lock (a revocation, a clean or a
>   reissue) and give up after 15 seconds rather than 60. So a run of foreground
>   CRL work lasting a whole 15 seconds counts here too, as a refresh, cleanup
>   or merge step that did not happen. vx-cadno logs it as
>   `waiting to acquire lock "crl" behind a priority caller` (see
>   [locking](development/locking/tiers.md#revocations-go-before-background-work)).
>   A wait that a shutdown ends is not counted: the process is stopping, and the
>   pass did not fail.
> - The `crl_chain.file` refresh is a background job on the same terms, and
>   counts a lock it could not take on this same counter. A failure there is not
>   the file's fault, so it does not touch
>   `vx_cadno_crl_chain_refresh_failures_total`.
>
> A lock that could not be taken is not counted on this counter for any of
> these:
>
> - the revoke step inside a server-side key generation;
> - the retire step inside a renewal or a managed reissue, whether it revokes
>   inline or defers to the superseded sweep;
> - the superseded-certificate sweep itself;
> - the immediate revoke of a managed certificate whose store write failed after
>   signing;
> - CA certificate import.
>
> Of those, the retire step, the sweep and the revoke of a managed certificate
> that could not be stored are counted on
> [`vx_cadno_supersede_failures_total`](#delayed-supersession) instead.
>
> The line between the two is whether the revocation is one an operator asked
> for. A renewal that cannot take the lock to retire its predecessor has still
> done what the caller asked, whereas `vx-cadno-ctl revoke --serial` or a clean
> failing on the lock has not.
>
> The enumeration above is every writer, with nothing falling into an unnamed
> remainder.
>
> Two of those writers are managed certificates', and they move only on a
> deployment that configures `managed_certs` or `serving_cert`. vx-cadno's own
> serving certificate is a managed certificate to this mechanism, and moves them
> the same way.
>
> Uncounted, and logged only:
>
> - A revocation refused at the **subject** lock, which is taken outside the CRL
>   lock and therefore fails ahead of any CRL work. This is the `503` a spent
>   lock budget produces on PostgreSQL, MySQL, etcd and Redis. The single-node
>   backends grant the subject and CRL locks even with the deadline gone and fail
>   on the first storage read of the revocation, which *is* counted, by the rule
>   above. The exception is when another process on the same host was holding a
>   lock, the one case where they too refuse at acquisition.
> - A revocation whose subject or serial was **not present** in the
>   inventory (a read that *failed* is counted, per above). The status codes are:
>   - On `PUT /certificate_status` the code does not separate the two by itself.
>     A subject with no inventory entry answers `404` when it has no CSR either,
>     `409` when it has a pending CSR and `503` when the CSR cannot be read,
>     while a failed inventory read answers `503`.
>   - The by-serial route answers `404` for a serial no entry carries, but a
>     failed *inventory* read there is a `503`. An unreadable stored
>     *certificate* on that route is a `409` and is likewise uncounted; see its
>     [response table](api.md#revocation-by-serial).
> - A malformed serial met by the cleanup job.
>
> A CRL the *exporter* cannot read is a different matter. It is invisible here,
> as it is to `vx_cadno_collector_scrape_success`: the exporter drops the CRL
> gauges and still reports a successful scrape. It does not show up as an
> expiring CRL either, because the gauge is *absent* rather than stale. The
> shipped `VxCadnoCRLExpiringSoon` and `VxCadnoCRLExpired` rules compare
> `vx_cadno_crl_next_update_timestamp_seconds` against `time()` and match
> nothing when the series is missing.
>
> Pair them with a per-instance presence check, e.g. `(vx_cadno_ca_ready == 1
> unless on(instance) vx_cadno_crl_next_update_timestamp_seconds) and
> on(instance) vx_cadno_collector_scrape_success == 1`. Bare `absent()` will not
> fire while any other replica still reports the series. The `scrape_success`
> qualifier is the one `VxCadnoCRLStale` uses, for the same reason:
> `vx_cadno_ca_ready` stays published through a failed gather while the CRL
> gauges are dropped once the hour's hold runs out. Without the qualifier the
> check would page alongside `VxCadnoScrapeFailing` for the same outage.

The four CRL gauges above describe the first block of the stored blob, which
is normally the CA certificate's own CRL but not always. A hand-assembled blob
can lead with an ancestor's. vx-cadno then answers revocation from the CA
certificate's own block found later in the chain (see
[storage internals](development/storage-internals.md)) while these series still
describe block 0. Startup warns loudly in that state, and the paths that re-sign
the CRL refuse it, so it is a condition to fix rather than to monitor.
Re-importing the CRL chain, which the warning recommends, puts the CA
certificate's own CRL first.

When a CRL chain has been imported, these series do not cover the ancestor CRLs
that follow the first block. vx-cadno cannot re-sign them, so a re-sign cannot
fix their expiry. The series below cover those instead.

### Upstream CRL chain

Which of these series exist depends on the configured source, so a missing
series is not evidence of which source is live. The four unlabelled counters
(`..._refresh_failures_total`, `..._discarded_total`, `..._regressed_total` and
`..._removed_total`) are always exported, reading `0` where nothing counts them.
`..._refresh_failures_total` is about `crl_chain.file` alone, so under
`crl_chain.urls` it stays at `0`, and a failed merge there counts in
`vx_cadno_crl_update_failures_total` instead.

`..._last_read_timestamp_seconds` exists only with `crl_chain.file`, and the two
`..._fetch_*` series only with `crl_chain.urls`, one per entry.
`..._next_update_timestamp_seconds` and `..._this_update_timestamp_seconds`
follow what is stored, so they appear wherever an upstream CRL is published, an
imported one included.

| Metric | Description |
| --- | --- |
| `vx_cadno_crl_chain_next_update_timestamp_seconds` | NextUpdate of each upstream CRL in the stored blob (every block not signed by the CA certificate), labelled by `issuer`. Deliberately a separate series from the unlabelled CRL metrics above. An expiring upstream CRL is fixed at the parent CA, not here, so it has its own alert and runbook. Where two CRLs share an issuer name, it reports the one that lapses first. |
| `vx_cadno_crl_chain_this_update_timestamp_seconds` | ThisUpdate of the same upstream CRL, under the same `issuer` label, so that `next_update - this_update` is that CRL's lifetime. `VxCadnoUpstreamCRLExpiringSoon` warns once less than a fraction of that lifetime remains (a tenth by default, `upstreamCRLExpiryWarningFraction`), rather than at a flat threshold, which would fire permanently on short-lived upstream CRLs. Below a 140-day lifetime this warns with less lead time than a flat 14 days would (three days on a 30-day CRL at the default). Set the mixin's `upstreamCRLExpiryWarningSeconds` floor if that is too little. Some upstreams re-sign only inside a short overlap before NextUpdate, such as Active Directory Certificate Services at its default overlap (a tenth of the publication period, at most 12 hours). Such an upstream leaves under a tenth of its CRL's life at each re-sign, and the warning fires before every one; see the [mixin README](../mixin/README.md#configurable-thresholds) for the remedy. |
| `vx_cadno_crl_chain_last_read_timestamp_seconds` | When `crl_chain.file` was last read successfully, or `0` if it never has been. Exported only where `crl_chain.file` is configured, so `absent()` means the feature is off and `== 0` means it is on but the file has never been opened (a wrong path, or a mount that never landed). That case moves no counter and would otherwise look healthy; `VxCadnoUpstreamCRLNeverRead` alerts on it. It does **not** detect a `subPath` mount: that reads successfully forever, so this advances exactly as it does on a healthy file. See [the `subPath` note](configuration.md#publishing-an-upstream-crl-chain) for what does. |
| `vx_cadno_crl_chain_refresh_failures_total` | Counter of failed `crl_chain.file` reads: unreadable, unparseable, not ending on a PEM block boundary, or too large. Counted where the file is read, so it moves on every CRL amendment as well as on each refresh pass. The visible symptom is that **revocation fails** until the file is fixed, as well as ancestor CRLs ageing. A failure of the refresh pass for some *other* reason (a lock it could not take, storage it could not read) deliberately moves `vx_cadno_crl_update_failures_total` instead, so this counter's runbook stays "check the file". The chain already published is left in place either way. Zero and static without `crl_chain.file`. Resets to `0` on process restart. |
| `vx_cadno_crl_chain_discarded_total` | Counter of discards: one per CRL dropped from `crl_chain.file`, each time the file is evaluated, because no certificate in the stored CA bundle signed it, or because it is a delta CRL or carries an issuing distribution point and so is not its issuer's full list. The file is evaluated on every CRL amendment as well as on each refresh pass, so with a static bad file the value tracks revocation rate rather than the number of bad CRLs. Alert on `increase(...) > 0`, not on the value. **Alert on this**; the shipped mixin does. It is the only signal that the published chain is *smaller* than the file says: a discarded CRL has no series of its own to go missing from. With `crl_chain.urls` it counts once per fetch round per entry instead, and the entry also counts as a fetch failure. The remedy is to complete the CA bundle, or, for a delta or IDP-scoped CRL, to point the source at its issuer's full CRL. The `WARN` line says which. A CRL passed over for being *stale* is counted separately, below. Zero and static without `crl_chain.file` or `crl_chain.urls`. Resets to `0` on process restart. |
| `vx_cadno_crl_chain_removed_total` | Counter of ancestors `crl_chain.file` has stopped listing while their CRL was published. The file is authoritative, so the removal is honoured, but it cannot be undone here, because vx-cadno cannot re-sign another CA's list. The ancestor's own `..._next_update_timestamp_seconds` series also stops existing, which no alert can fire on. A deliberate removal increments this on the pass that applies it; a `cat` glob that matched one file fewer increments it identically, which is why it is worth alerting on. It also counts a second cause with the same outcome: a published ancestor whose certificate has left the stored CA bundle, so nothing signs its CRL any more and it can no longer be published. Its remedy is to re-import the bundle with that certificate, not to touch the file. The log line names which cause fired. An incomplete bundle can therefore move this counter and `..._discarded_total` together: discarded for the copy the file carries, removed for the copy already published. Counted once per *ancestor* for both causes, not once per CRL. An ancestor the file stopped listing is identified by its signing certificate. One whose certificate has left the bundle is identified by issuer distinguished name, since there is no signer left to key on. Two published CRLs from one ancestor removed together therefore count once. Once per *removal*, too, rather than per evaluation. A rewriting pass reads the file twice (once to decide a rewrite is needed, once to build what it publishes) and only the pass that publishes counts, so one lost ancestor adds exactly 1. That is the difference between this counter and `..._discarded_total` / `..._regressed_total`, which describe what the file currently holds and so re-count on every evaluation while the condition stands. With `crl_chain.urls`, it counts ancestors that an authoritative fetch round dropped because no entry served them. In such a round every entry yields its issuer's full CRL from the CA bundle, every entry is fetched over `https://` or `file:///`, none serves the CA certificate's own CRL, and no two name the same ancestor. Zero and static without `crl_chain.file` or `crl_chain.urls`. Resets to `0` on process restart. |
| `vx_cadno_crl_chain_regressed_total` | Counter of CRLs in `crl_chain.file` passed over because the published chain already carried a newer one from the same ancestor. The published CRL is kept, so revocation is unaffected. This is not a failure, and deliberately does not block CRL amendment the way an unreadable file does. A rising value means the file is stale, rolled back or being replayed. The remedy is whatever refreshes the file, **not** the CA bundle, which must already be complete or the CRL would have failed its signature check. With `crl_chain.urls` it counts an entry serving an older CRL than the one published, once per fetch round; the entry also counts as a fetch failure. With several vx-cadno replicas and mirror entries, a short burst just after an upstream republishes is harmless: a mirror is lagging the CRL another replica already published, and the fetch job's backoff retries re-count it until the mirror catches up. A rise that persists is not harmless. Counted per CRL per evaluation, like the discard counter, so alert on `increase(...) > 0`. Zero and static without `crl_chain.file` or `crl_chain.urls`. Resets to `0` on process restart. |
| `vx_cadno_crl_chain_fetch_last_success_timestamp_seconds` | When each [`crl_chain.urls`](configuration.md#fetching-upstream-crls) entry last yielded a usable, current CRL, labelled by `url`, or `0` if it never has. Usable and current means verified against the CA bundle, unexpired, and newer than or equal to the one published. Exported for every configured entry from startup, so `== 0` means never fetched and absence means the entry is not configured. None of these advances it: a transfer that succeeded but delivered nothing usable, a round refused for making the published upstream chain larger than 4 MiB, or one whose merge failed on the lock or storage (counted in `vx_cadno_crl_update_failures_total` instead). `time() - ...` is the age of what that entry last delivered; the shipped mixin alerts on it (`VxCadnoUpstreamCRLFetchStale`, after `crlChainFetchStaleSeconds`, 3h), because the expiry warning can stay quiet for days after fetching stops. Keep that threshold at least twice `crl_chain.refresh_interval_sec`, or a single failed round fires it; a healthy entry fires only once the interval exceeds the threshold plus the rule's 15-minute `for:` (see [the mixin's thresholds](../mixin/README.md#configurable-thresholds)). Resets to `0` on process restart. |
| `vx_cadno_crl_chain_fetch_failures_total` | Counter of fetch rounds in which a `crl_chain.urls` entry did not yield a usable, current CRL, labelled by `url`. The causes are: a connection, TLS or HTTP failure; a response that is not exactly one CRL; one over 4 MiB as received or a CRL over 4 MiB as PEM; a CRL no certificate in the CA bundle signed; a delta or IDP-scoped CRL; one older than the CRL already published; or an expired one. Also, in a round whose CRLs together would make the published upstream chain larger than 4 MiB, every entry that would otherwise have succeeded counts. So every entry failing at once, each fetching cleanly, points at that cap. A response with a `200` that holds anything else counts. An entry serving the CA certificate's own CRL counts too; a mirror that lags another entry for the same ancestor counts only if it is older than the published CRL. The `WARN` log line names the reason. A failing entry never blocks revocation or shrinks the published chain; only an authoritative round can remove an ancestor, counted by `vx_cadno_crl_chain_removed_total`. A merge that fails for a reason that is not the entry's (a lock, storage) moves `vx_cadno_crl_update_failures_total` instead. The mixin's `VxCadnoUpstreamCRLFetchFailing` fires on `crlChainFetchFailureThreshold` (2) of these in `crlChainFetchWindow` (3h). Under a fault that never clears the job's backoff is capped at `crl_chain.refresh_interval_sec`, so that window must be at least `(threshold + 1) x refresh_interval_sec`. Resets to `0` on process restart. |

The two per-issuer gauges appear whenever the stored blob holds a CRL not signed
by the CA certificate. That includes a chain brought in by
`vx-cadno-ctl import --crl-chain` on a deployment that has never set
`crl_chain.file`. This is deliberate: an ancestor CRL ages the same way whether
or not anything is refreshing it, and it is precisely the import-only deployment
where nothing is.

The remedy differs, though, and the alert text names `crl_chain.urls` and
`crl_chain.file` because those are the standing fix. On an import-only
deployment, read `VxCadnoUpstreamCRLExpiringSoon`/`Expired` as "re-import the
chain with a current one, or configure
[`crl_chain`](configuration.md#publishing-an-upstream-crl-chain) so it stays
current by itself". The warning comes when a tenth of the CRL's life is left,
three days on a 30-day CRL; if a re-import needs more lead time than that, raise
the mixin's `upstreamCRLExpiryWarningSeconds` floor.

> **No series tracks the chain's length either, so watch the log.** Keep the
> imported bundle, so that a chain which loses its ancestors can be re-imported.
> A re-sign that sees the stored chain change length says so, at `WARN`:
>
> ```text
> level=WARN msg="Stored CRL chain length changed while re-signing" role=frontend blocks_read=2 blocks_written=1
> ```
>
> On a healthy deployment that line never appears: every block not signed by the
> CA certificate is carried across, and import discards duplicates of the CA
> certificate's own. Treat one as a chain to inspect.

### CA-key signing bound

| Metric | Description |
| --- | --- |
| `vx_cadno_ca_signing_in_flight` | CA-key signatures in flight right now, across certificate issuance, CRL re-signing and the OCSP responder together. They share one bound because they share one key. Always `0` when signing is unbounded. |
| `vx_cadno_ca_signing_limit` | The configured ceiling (`ca_signing_concurrency`). `0` means unbounded. |
| `vx_cadno_ca_signing_shed_total` | Counter of OCSP responses refused with RFC 6960 `tryLater` because the bound was full. Resets to `0` on process restart. |

Read the first two together: in-flight alone cannot say whether 8 concurrent
signatures is comfortable or is the ceiling. Headroom is the quantity worth
graphing.

```promql
vx_cadno_ca_signing_in_flight / vx_cadno_ca_signing_limit > 0.8
```

`vx_cadno_ca_signing_shed_total` rising is not by itself a fault. It is the
bound doing the job it exists for, and on an unauthenticated `/ocsp` flood it is
the protection working. What it asks is whether the limit matches the
deployment's signer, and the two answers look different:

- Shedding while `vx_cadno_ca_signing_in_flight` sits at the limit and the
  signer has capacity to spare → the limit is too low. Raise it.
- Shedding in bursts that correlate with request volume rather than with
  issuance → something is driving `/ocsp` harder than this responder is sized
  for. That is either growth to provision for or a caller to rate-limit. One
  address driving it is what [`ocsp_rate_limit`](configuration.md#rate-limit)
  is for: check it is enabled and sized, and compare with
  `vx_cadno_ocsp_rate_limited_total`. A flood spread across many addresses
  needs limiting upstream.

`vx_cadno_ca_signing_limit` is worth an alert of its own where an operator
intends signing to be bounded, because `0` is a legitimate configured value and
is indistinguishable at a glance from a bound that is working:

```promql
vx_cadno_ca_signing_limit == 0
```

All three are per-process. The bound itself is per-process too, so N replicas
against one shared OpenBao Transit key permit N × the limit against that key.
Sum the series across the job to see what the signer actually faces.

### OpenBao Transit session

| Metric | Description |
| --- | --- |
| `vx_cadno_openbao_authenticated` | `1` while the signer's most recent login to OpenBao succeeded, `0` from the first failed re-authentication until one succeeds. Present only where the CA key is an [OpenBao Transit key](openbao-transit.md). |

The signer logs in before it starts, and does not start if it cannot, so the
series reads `1` from the first scrape that carries it. It then drops to `0` the
moment a re-authentication fails, whether the background renewal loop or a
request refused with `403` asked for it, and returns to `1` on the next login
that succeeds. A re-authentication declined because the last attempt was too
recent attempts no login and leaves it unchanged. It describes the source
credential, not the token in hand: a token revoked out of band reads `1` until
the first `403` prompts a login.

At `0` the signer cannot get a new token, so issuance, CRL re-signing and OCSP
fail once the one in hand expires. The signer retries the login every five
seconds from its background loop, which also takes over the retry after a login
a `403` prompted has failed. After such a `403` failure it also keeps renewing
the token in hand meanwhile. When the background loop is re-authenticating
because renewal itself ended, nothing renews that token. The series returns
to `1` by itself once a login can succeed, with or without further requests.
`VxCadnoOpenBaoUnauthenticated` pages once it has read `0` for five minutes.

The token manager runs in the signer, which has no listener of its own, so in
the default deployment the frontend fetches this series from the signer along
with the signer's `go_*` series. Like every `vx_cadno_*` series it carries no
`role`. If the signer cannot answer, the series is absent from that scrape,
not `0`, as its `go_*` series are, so `VxCadnoOpenBaoUnauthenticated` cannot
fire then. `VxCadnoSignerUnresponsive` covers that state; see
[one series per process](#one-series-per-process).

### OCSP responder

| Metric | Description |
| --- | --- |
| `vx_cadno_ocsp_index_serials` | Number of certificate serials this replica's responder recognises. A serial it does not hold is answered `unknown`, before the CRL is consulted. |
| `vx_cadno_ocsp_index_sync_failures_total` | Counter of failures to reload the inventory into that index: an unreadable inventory, or one whose integrity MAC no longer verifies. While it rises the replica keeps whatever index it already held. Resets to `0` on process restart. |
| `vx_cadno_ocsp_rate_limited_total` | Counter of OCSP requests refused with `tryLater` over HTTP `429` because their client address was over [`ocsp_rate_limit`](configuration.md#rate-limit), or was new while the limiter was already tracking its maximum of addresses. Not the same as `vx_cadno_ca_signing_shed_total`, which counts the responder at capacity rather than one client over its budget. A steady rise with no flood behind it means a legitimate verifier needs a higher limit, or several share one address through a proxy. Resets to `0` on process restart. |

All three are exported only while [`enable_ocsp`](configuration.md#serving-ocsp)
serves the responder. With it off nothing answers from the index and no sync
refreshes it from peers, so the series would describe nothing an operator acts
on, and `VxCadnoOCSPIndexSyncFailing` has nothing to evaluate. No shipped alert reads
the rate-limit counter.

The two index series are per-process, like the two CRL series above. Every
replica sharing a backend should converge on the same
`vx_cadno_ocsp_index_serials` within one `ocsp_index_sync_interval_sec` (5m by
default). One persistently below the others is reporting valid certificates as
unrecognised. See
[OCSP status across replicas](configuration.md#ocsp-status-across-replicas).

```promql
# Replicas whose OCSP index has fallen behind the fleet
scalar(max(vx_cadno_ocsp_index_serials{job="vx-cadno"}))
  - vx_cadno_ocsp_index_serials{job="vx-cadno"} > 0
```

Both parts are load-bearing. The selector scopes the comparison to one
deployment. A bare `max(...)` folds in every `vx_cadno_ocsp_index_serials` the
Prometheus scrapes, so a second, smaller deployment (a staging instance, or an
unrelated PKI) would show every one of its replicas permanently "behind the
fleet". Widen it with `max by (job)` and an explicit `on(job)` match if you want
one rule covering several deployments.

`scalar()` is needed because a bare `max(...)` returns one sample with no labels
at all, and binary arithmetic between two instant vectors matches on the full
label set. So `max(x) - x` never matches anything carrying `job`/`instance` and
is silently always empty. The CRL query below can subtract two vectors directly
only because both sides carry identical labels, which is not the case here.

Expect this to be briefly non-empty after each issuance and to clear on the next
sync. A replica that stays in it is answering `unknown` for certificates its
peers have signed; `vx_cadno_ocsp_index_sync_failures_total` usually says why.
Unlike the CRL gap this is not a security lag (`unknown` is not `good`), but a
verifier that hard-fails on `unknown` will reject against that replica alone.
A replica reading *above* the others is not a fault: a pass that overlaps a
local issuance defers its removals, so pruned serials linger an interval or two.

`vx_cadno_ocsp_index_sync_failures_total` has a shipped alert
(`VxCadnoOCSPIndexSyncFailing`), which needs several failed passes rather than
one; see [storage-retry alerts](#storage-retry-alerts). The fleet-relative
gauge comparison above has none, and has to be added by hand.

### Inventory verification

| Metric | Description |
| --- | --- |
| `vx_cadno_inventory_verify_failures_total{reason}` | Counter of failed periodic inventory verifications. `reason="tampered"`: the stored integrity value (whole-blob HMAC or hash-chain head) no longer matches the inventory, so rows were added, removed or edited outside vx-cadno. `reason="read_error"`: the inventory could not be read at all. Both series are always present. Resets to `0` on process restart. |

Every replica runs the verification on every backend, once per
[`inventory_verify_interval_sec`](configuration.md#inventory-verification) (5m
by default), whatever `enable_ocsp` says. `VxCadnoInventoryTampered` alerts on
the `tampered` reason, critical and on the first detection. A rising
`read_error` is a storage problem rather than an integrity one, but it still
means the inventory is not being verified.

On the filesystem backend nothing else notices it: readiness reflects only the
key and certificate in memory, and the collector's scrape does not read the
inventory there. On the structured backends the scrape reads it through the
certificate index, so a failure there also shows as `VxCadnoScrapeFailing`,
without naming the inventory. `VxCadnoInventoryUnreadable` warns on it once
three passes in 30 minutes have failed, after a further 5 minutes, so a single
failure during a backend restart does not raise it. The vx-cadno log carries the
detail: the `inventory HMAC mismatch` line, with the scheme and a repair hint,
for a mismatch, and `Inventory verification failed` for a failed read.

### Revocation and cleaning

| Metric | Description |
| --- | --- |
| `vx_cadno_destructive_operations_total{operation}` | Counter of nodes revoked or cleaned through the API. `revoke` counts nodes that had a certificate newly revoked, and `clean` counts nodes that had a certificate or pending request deleted. Each request counts a node at most once in each, whichever route it uses. Both series are always present. Resets to `0` on process restart. |
| `vx_cadno_clean_failures_total{step}` | Counter of failed steps of a clean, single or bulk, by `step`: `revoke`, `delete_cert` or `delete_csr`. All three series are always present. Resets to `0` on process restart. |

`vx_cadno_destructive_operations_total` counts what a request changed, not what
it asked for:

| What was done | `revoke` | `clean` |
| --- | --- | --- |
| Revoke a certificate, by subject or by serial | 1 | 0 |
| Clean a node whose certificate is not revoked yet | 1 | 1 |
| Clean a node whose certificate is already revoked | 0 | 1 |
| Clean or reject a pending request | 0 | 1 |
| Revoke a certificate that is already revoked | 0 | 0 |

A bulk clean counts each node this way, so cleaning 13 nodes that each have a
signed certificate counts 13 of each with `puppetserver ca clean`, `vx-cadno-ctl
clean` or `PUT /clean`. A node counts one `revoke` per request even if the
request revoked two of its certificates, such as one a renewal had replaced. A
clean that revokes the certificate and then fails to delete it counts its
`revoke` at once, and its `clean` when a retry deletes it. Renewals are not
counted, although they can revoke the certificate they replace.

A burst of revocations can be a compromised administrator credential, an
operational mistake or a routine clean-up of old nodes.
`VxCadnoDestructiveOperationsHigh` warns when `revoke` rises by more than 25
across the replicas of one vx-cadno deployment in five minutes. A burst of up to
25 stays under that, however short. If one that size matters to you, see
`destructiveOpsWindow` and `destructiveOpsThreshold` in the [mixin
README](../mixin/README.md#configurable-thresholds).

vx-cadno also logs `High rate of destructive operations detected` when one
client revokes the certificates of more than 5 nodes in a minute through one
replica, in one bulk clean or in separate requests. The record names the client,
as `client.cn` and `client.domain`. Alert on the counter rather than on the
record: a missing warning does not rule a client out, because the count restarts
a minute after it began. The counter cannot name the client itself, since a
label per client would be unbounded. See [monitoring destructive
operations](ca-key-security.md#monitoring-destructive-operations).

A failed step fails the clean, which answers `503` (a bulk clean lists the
subject under `clean-errors`), and cleaning the subject again finishes the job.
Watch the counter all the same, because the caller may be a script that does not
retry.

After a failed `revoke` nothing has been deleted and the certificate is still a
valid credential. This step counts every failure. That includes those that
`vx_cadno_crl_update_failures_total` leaves out because they came before any CRL
work, such as a stored file that is not a certificate, or one the CA certificate
did not sign. A clean that could not look the subject up, or take its lock,
never started and counts nowhere. After a failed `delete_cert` or `delete_csr`
the certificate is revoked, but the subject cannot enrol again.
`VxCadnoCleanIncomplete` warns on a single failure. The `Clean failed` and
`Bulk clean failed` warnings in the vx-cadno log name the subject and the cause.

### Delayed supersession

Always present, and live on any deployment that renews certificates, since
[`superseded_cert_revoke_after_sec`](configuration.md#delayed-supersession)
defaults to 24 hours. Where it is set to `0`, and for a managed certificate
whose effective `revoke_after` is `0`, nothing is recorded: the renewal or
reissue revokes its predecessor inside the call.

Where that is true of every path, the gauge sits at zero. It is true of every path
when the setting is `0` and every `managed_certs` entry and `serving_cert` either inherits it or
sets `revoke_after` to `0`. The counter still counts a revocation there that
fails, whatever stopped it, the CRL lock included. The certificate stays a valid
credential and nothing will try again, so `VxCadnoSupersedeFailing` fires on
that single failure.

A failure that reached the CRL work is counted [above](#crl) as well, but that
alert needs two in its window. The same goes for one more inline revocation: when
a managed certificate's store refuses the write, vx-cadno revokes the
certificate it has just signed, and a failure there is counted here too.

With the window closed, the counter has one more source, and it is the one an
operator who set `0` will most often hit. Three code paths read the pending list
whatever the setting says (the sweep, every renewal, and every subject
revocation), and each counts a list it could not read. A store that cannot
serve the `superseded` key therefore raises the counter, and fires
`VxCadnoSupersedeFailing`, even with the window closed. The log line says
which path: `Superseded-certificate revocation sweep failed`, `cannot determine
supersession status`, or `Revoke: could not read pending supersessions`.

| Metric | Description |
| --- | --- |
| `vx_cadno_supersede_pending` | Certificates on the pending-supersession list: replaced by a renewal or a managed certificate's reissue and not yet revoked, including any past their overlap window that still await the sweep or a retry. Read from storage, so identical on every replica. **Absent, not zero**, when the list could not be read: zero is what a drained list reports, so an unreadable one must not report it too. |
| `vx_cadno_supersede_failures_total` | Counter of failures to retire a certificate a renewal or a managed certificate's reissue replaced, immediately or after its window. Per-process, and resets to `0` on process restart. |

`vx_cadno_supersede_pending` is the live measure of the exposure the window
buys: each of those certificates is still a valid credential even though
something newer has taken its place. It rises as renewals happen and
falls as the sweep drains the list, so a value that does not fall means the
sweep is not completing. Check the failure counter.

> **What the failure counter sees:**
>
> - An immediate revocation that failed, where the window is `0`. The certificate
>   was replaced and stays valid; the `failed to retire replaced certificate`
>   warning names the serial.
> - A supersession the renewal path could not record. The certificate was
>   replaced but nothing scheduled its revocation; the same warning names the
>   serial.
> - A certificate a managed reissue signed and could not store, whose own
>   revocation then failed (`A managed certificate could not be stored and could
>   not then be revoked` names the serial).
> - A pending list that could not be *read*, on the renewal path, in the sweep,
>   or while revoking a subject.
> - A pending list that could not be *parsed*, in the sweep or while revoking a
>   subject. A parse failure met on the renewal path refuses that renewal but is
>   left for the sweep to count, so one corrupt blob cannot become a counter
>   storm on a busy deployment.
> - A sweep pass that could not take the CRL lock or write the list back.
> - A predecessor a subject revocation could not retire.
> - A subject revocation that could not write the pruned list back (the sweep
>   re-checks those entries).
> - Each pass that left an entry unrevoked or discarded one whose serial it could
>   never revoke.
>
> A pass counts once however many entries it failed on, so this is a count of bad
> passes rather than of lost certificates. The sweep stands aside for foreground
> CRL work as the refresh and cleanup do. So a pass that could not take the lock
> includes one that waited behind revocations, cleans or reissues for its whole
> 15 seconds; its warning then contains `behind a priority caller` (see
> [locking](development/locking/tiers.md#revocations-go-before-background-work)). A
> pass that a shutdown ends is not counted.
>
> The cases differ in what you have to do about them, and the log line is what
> tells them apart. `Could not revoke superseded certificates` retries on the
> next pass by itself. `failed to retire replaced certificate`, `Discarding` and
> `A managed certificate could not be stored and could not then be revoked` are
> each gone for good. Nothing will rediscover them, and the certificate stays
> valid for its full remaining life.
>
> Retire those by serial with `vx-cadno-ctl revoke --serial <hex>`; see
> [revocation by serial](api.md#revocation-by-serial). Revoking by subject does
> reach a predecessor vx-cadno still has *recorded*, which is what makes
> `revoke --certname` containment during a window. It does not reach one whose
> record was lost, which is exactly what a rising count here means.
>
> A sweep that cannot read the list at all counts once per pass and omits
> `vx_cadno_supersede_pending` rather than reporting zero, so the two signals
> cannot both read clean while the list stops draining.
>
> A sweep that *can* read it but cannot amend the CRL counts once per pass too,
> not once per entry. The sweep amends the CRL once for each step of up to 100
> due certificates, and stops the pass at the first step it cannot write. Every
> certificate still due therefore stays on the list and the next pass retries
> them. A pending gauge that does not fall while this counter rises is a sweep
> failing outright rather than one falling behind. A pass that is not failing
> works through the whole backlog, so there is none it declines to attempt.

### Client trust domains

| Metric | Description |
| --- | --- |
| `vx_cadno_client_crl_usable` | 1 when a `client_ca` trust domain holds any currently valid CRL, 0 when it holds none, labelled by `client_ca`. Present only where `client_ca` is configured and the policy is `require`. `crl_file` is optional under `check` and `skip`, so a domain without CRLs is correct there and a 0 would alert on a healthy deployment. **Alert on 0**: the domain has nothing to check against. It does **not** report partial coverage. Whether an uncovered anchor matters depends on chains that have not arrived, so a domain can read 1 while clients of one of its anchors are refused. `vx_cadno_client_crl_refusals_total` is the signal for that. |
| `vx_cadno_client_crl_last_reload_timestamp_seconds` | When this `client_ca` entry's `crl_file` was last applied, labelled by `client_ca`. A reload deliberately keeps the previous set if it fails, or would cover fewer anchors than the set in use, or would drop an enforced partial CRL. It also keeps it if the reload would move an anchor backwards to an older CRL, or cannot be shown to be newer at all (vx-cadno will not date the CRLs it holds for that anchor, and neither side publishes a `cRLNumber`). That is right for availability, and invisible on every other series, because the retained CRLs are still current and clients are still served. What has stopped is the file being applied, so revocations published since are not honoured. **Alert on it going stale** relative to `client_crl_refresh_interval_sec`. |
| `vx_cadno_client_crl_refusals_total` | Counter of clients refused because revocation information was missing, labelled by `client_ca`. Not incremented when a CRL was found and said the client is revoked. That is the feature working, and counting it would make this alert driveable at will by the holder of a revoked certificate. Published under every policy, and zero-initialised so `increase()` can see the first refusal. Unlike the gauge this is not an estimate: it counts requests actually turned away. It therefore sees a partially covered entry (one anchor's CRL missing while another's is fine), which no load-time check can distinguish from a healthy one. **Alert on `increase(...) > 0`.** Resets to `0` on process restart. |

Emitted only when [`client_ca`](configuration.md#trusting-client-certificates-from-another-ca) is
configured. A foreign issuer's CRLs are not the chain above: they come from that
issuer's own `crl_file`, and vx-cadno neither issues nor republishes them.

### Leaf certificates

One series per known (non-deleted) leaf certificate or pending request. Cleaned
(`puppet cert clean`) certificates drop out of these series even though their
inventory line persists. The `state` label is one of `requested` (a pending CSR
with no issued certificate), `signed`, or `revoked`. A subject reports its
certificate in preference to a CSR, so a request queued beside a certificate
under [`allow_duplicate_certs`](configuration.md#duplicate-certificate-requests)
has no `requested` series of its own.

| Metric | Labels | Description |
| --- | --- | --- |
| `vx_cadno_leaf_certificate_info` | `subject`, `serial`, `state` | Constant `1`. For `requested`, `serial` is empty. |
| `vx_cadno_leaf_certificate_not_before_timestamp_seconds` | `subject`, `serial`, `state` | Issue time. Not emitted for `requested`. |
| `vx_cadno_leaf_certificate_not_after_timestamp_seconds` | `subject`, `serial`, `state` | Expiry time. Not emitted for `requested`. |
| `vx_cadno_leaf_certificates` | `state` | Count of leaf certificates per state. |

> Expiry is not a `state`: it is derived from the `not_after` timestamp by
> alerting rules, so a certificate can be both `signed`/`revoked` and expired.
> To alert on expiry while ignoring revoked certs, filter on `state!="revoked"`,
> as the mixin does.

On the SQL, etcd and Redis backends the serial and validity times come from the
certificate index, and a stored certificate is read only for a subject the index
has no usable row for. The filesystem backend has no index and reads every
certificate on every scrape
([why](development/design-notes.md#certificate-index-reads-on-scrape)). Either
way the `state` comes from the CRL.

The values and labels are the same on both paths, except in these cases:

- After a managed certificate's failed store write, vx-cadno revokes the new
  certificate and restores the predecessor, but the newest index row still names
  the new one. The indexed backends therefore report its serial and validity,
  while the filesystem backend reports the predecessor, until a later issuance
  for the subject is stored.
- Briefly around a write. A renewal whose certificate is stored and whose row is
  not yet written is reported under its predecessor's serial until the row lands,
  as `certificate_statuses` reports it. A certificate cleaned while a gather runs
  can appear in that one scrape.

### Managed certificates

Only present when [`managed_certs`](configuration.md#managed-certificates) or
[`serving_cert`](configuration.md#vx-cadnos-own-serving-certificate) is configured.
Two series per entry, whatever store it uses: one published from the
configuration rather than from anything that has happened, and one saying how
the entry's latest reconcile went
([why they do not name the store](development/design-notes.md#metrics-independent-of-certificate-storage)).

vx-cadno's own serving certificate is one such entry, labelled with its own
certname, because it renews on the same loop through the same mechanism. So a
deployment that configures no component certificates at all still publishes one
series of each, and the alerts below cover it.

| Metric | Labels | Description |
| --- | --- | --- |
| `vx_cadno_managed_certificate_configured` | `subject` | Constant `1`, one per configured entry. |
| `vx_cadno_managed_certificate_reconcile_failing` | `subject` | `1` while this process's latest attempt to reconcile the entry failed, `0` otherwise, including before the first attempt. Per-process: every replica reconciles every entry. |

**Why a constant series.** Once a managed certificate exists it is an
ordinary certificate fact: a certificate with an inventory row, so the leaf
series above cover its expiry and the shipped expiry alerts cover it. That
reasoning misses two outcomes. One is a reissue that keeps failing, which
`vx_cadno_managed_certificate_reconcile_failing` reports (see below). The
other is an entry that has *never* issued (a store that never accepted a write).
There is no series for a certificate that does not exist, and no PromQL
comparison matches an absence.

Publishing the configuration turns that absence into a value something can be
tested against:

```promql
(
  vx_cadno_managed_certificate_configured
    unless
  max without (serial, state) (
    vx_cadno_leaf_certificate_not_after_timestamp_seconds{state!="revoked"}
  )
)
and on(instance) vx_cadno_collector_scrape_success == 1
```

The mixin ships this as `VxCadnoManagedCertificateNeverIssued`, modulo its
target selector and a `for` of `managedCertNeverIssuedFor` (1 hour).

Each qualifier is load-bearing; without it the rule is wrong:

- `and on(instance) ... scrape_success == 1`, because the two sides come from
  different places. The configured series is built from vx-cadno's own
  configuration and is published even when the gather fails. The leaf series are
  read from storage, held for an hour after the last successful gather and then
  dropped together. Without the qualifier a storage outage matches every
  configured entry, healthy ones included, once the hold runs out.
  `VxCadnoScrapeFailing` is already paging for that outage.
- `state!="revoked"`, because a failed store write does not leave the new
  certificate in place:
  - vx-cadno revokes what it has just issued and restores the predecessor.
  - On a first issuance there is no predecessor, so the subject is left holding
    one revoked certificate, which still emits its leaf series. That would
    silence the rule for precisely the store failures its description tells you
    to check: an RBAC refusal, an unadoptable Secret or a missing directory.
  - An ordinary revoke-then-reissue is unaffected:
    `max without (serial, state)` collapses every serial for the subject, so a
    signed certificate beside a revoked predecessor still satisfies the entry.

`max without (serial, state)` rather than `on (subject)`: it collapses the leaf
series' per-certificate labels while keeping every target label the deployment
attached. The two sides therefore match per scrape target instead of across all
of them. A replica whose configuration differs from its siblings' is then its
own answer rather than being masked by theirs.

**A reissue that keeps failing is the other series' job.** An entry that has
issued before, whose reissue then keeps failing, is not silent because of the
rule above: vx-cadno restores the predecessor after a failed store write, so a
signed certificate remains and the component keeps working. The expiry alerts
take over only as that predecessor ages.
`vx_cadno_managed_certificate_reconcile_failing` covers the time in between. It
reads `1` from the first failed pass until a pass finds the certificate current
or issues and stores a new one. A pass fails when a store could not be read or
written, a subject lock could not be taken, or a certificate could not be
signed.

It is a gauge of the latest outcome rather than a count of failures because of
what happens after the first one. That failure starts no backoff, so the next
pass retries. From the second consecutive failed store write, vx-cadno withholds
the entry's passes (15m, then 30m, doubling to a cap of 24h, cleared outright by
any successful write). A counter would therefore rise once and then sit flat for
up to a day while the entry was still broken. A withheld pass leaves the gauge
at `1`.

Any other failure (a read, a lock, a signature) is retried on every pass, so for
those the gauge clears as soon as a pass succeeds. Each failed write leaves one
revoked serial on the CRL until that certificate's `NotAfter` ([why vx-cadno
backs off](development/design-notes.md#backoff-after-failed-store-writes)).

```promql
vx_cadno_managed_certificate_reconcile_failing == 1
```

The mixin ships this as `VxCadnoManagedCertificateReissueFailing`, a warning
with a `for` of `managedCertReissueFailingFor` (30 minutes). That is two passes
at the default `managed_cert_interval_sec` of 15 minutes, so the failure the next
pass retries and clears does not fire it; raise it if you lengthen the
interval. It fires for an entry that has never issued as well, beside
`VxCadnoManagedCertificateNeverIssued`, which still covers the one case this
series cannot see: a reconcile loop that never runs at all.

Unlike that rule it is not qualified on `vx_cadno_collector_scrape_success`,
deliberately. Every pass takes its subject's lock in vx-cadno's own storage. An
outage of that storage that outlasts the `for` duration therefore fails every
entry and fires this once per entry, vx-cadno's own serving certificate
included, beside `VxCadnoScrapeFailing`. That is accurate, since no entry can
renew while it lasts, but the cause is then vx-cadno's storage, not each entry's
store.

The logs say why. The first failure logs the failure itself; each withheld pass
logs at `WARN` with the subject, the issue reason and `retry_in`, which is when
vx-cadno will next try.

Fixing a store that refused writes does not clear the alert by itself. Only a
pass that runs can clear the gauge, and nothing notices the fix until the next
attempt, which `retry_in` names and which can be up to a day away. Restarting
vx-cadno retries at once: the backoff is held in memory per process, like the
gauge, and the reconcile loop runs immediately at startup.

**Displacement is not a gap here.** When a managed issuance replaces a
certificate vx-cadno already held for that name, the *subject* still has an
expiry series, now under the new certificate's `serial` label. The leaf series
are built per subject, from the certificate index where the backend has one and
from the stored certificates otherwise. The new certificate is at that subject
with an inventory row like any other. What stops being exported is the
*displaced* certificate's own series, and that is intended. An expiry alert for
a certificate an operator deliberately replaced is noise; it is supposed to
expire.

What displacement does leave is not a metrics problem. The displaced
certificate stays valid and is no longer what `revoke --certname` resolves to,
so retiring it early needs its serial. vx-cadno logs that serial at the time,
with the remedy, and the certificate keeps its own inventory row. An operator
who missed the line therefore finds it as a second row under one subject. Grep
for `is replacing a different certificate stored for its name` and retire what
it names with `vx-cadno-ctl revoke --serial`.

### Kubernetes export

Only present when [Kubernetes export](kubernetes-export.md) targets are
configured. Export failures are logged but never stop vx-cadno, so these
series are the way to alert on a target that persistently fails. Two
`applies_total` series per configured target, plus up to one of each timestamp
gauge; cardinality is bounded by the configuration.

| Metric | Labels | Description |
| --- | --- | --- |
| `vx_cadno_k8s_export_applies_total` | `kind`, `namespace`, `name`, `result` | Apply attempts per target; `result` is `success` or `error`. |
| `vx_cadno_k8s_export_last_success_timestamp_seconds` | `kind`, `namespace`, `name` | Time of the last successful apply for each target. |
| `vx_cadno_k8s_export_last_error_timestamp_seconds` | `kind`, `namespace`, `name` | Time of the last failed apply for each target. |

> Exports are event-driven (startup, CRL updates, and a retry a couple of
> minutes after a failed cycle) and can be days apart on a quiet deployment.
> Alert by comparing `last_error` against `last_success` (the mixin's
> `VxCadnoKubernetesExportFailing` does this) rather than with rate windows or
> staleness thresholds, which misbehave between sparse attempts.

Every configured target gets a result recorded on every cycle, including one
where the CA certificate or CRL could not be read from storage. Such a read
fails the targets that asked for that material and leaves the rest alone. This
matters for alerting, because `VxCadnoKubernetesExportFailing` has `last_error`
on the left of both its arms and so can only speak about targets that have a
series at all.

The two `applies_total` children of each target are published at zero before
the first cycle runs. They are also published when the export fails to start at
all, so a Kubernetes client that cannot be built is reported rather than merely
logged.
Without that, a configured-but-never-attempted target would be an absent
series, indistinguishable from a target that is not configured, and no
threshold can match an absence. The mixin's
`VxCadnoKubernetesExportNotRunning` alerts on that zero.

The timestamp gauges are not published at zero: each is absent until its first
success or failure
([why](development/design-notes.md#export-timestamp-gauges-not-published-at-zero)).

### File export

Only present when [file export](file-export.md) targets are configured. Two
`syncs_total` series per configured target, published at zero before the
first sync, plus up to one of each timestamp gauge; cardinality is bounded by
the configuration.

| Metric | Labels | Description |
| --- | --- | --- |
| `vx_cadno_file_export_syncs_total` | `path`, `result` | Sync attempts per target; `result` is `success` or `error`. A success means the file was confirmed to hold the current material, whether or not it had to be rewritten. |
| `vx_cadno_file_export_last_success_timestamp_seconds` | `path` | Time each target was last confirmed current. |
| `vx_cadno_file_export_last_error_timestamp_seconds` | `path` | Time of the last failed sync for each target. |

Unlike the Kubernetes export, syncs run on a fixed interval
(`file_export.interval_sec`, 60s by default), so a staleness threshold on
`last_success` is the right shape here rather than a comparison of the two
timestamps. `time() - vx_cadno_file_export_last_success_timestamp_seconds` is
how long the file may have been out of date. It also covers a write that never
returns, which records no error at all. The mixin's `VxCadnoFileExportStale`
alerts on it, and on a target with `syncs_total` but no `last_success`, which
has never succeeded since vx-cadno started. The timestamp gauges are left absent
until something happens, for the reason given for the Kubernetes export's above.

## Example queries

```promql
# CA certificate days until expiry
(vx_cadno_ca_certificate_not_after_timestamp_seconds - time()) / 86400

# Non-revoked leaf certificates expiring within 7 days
vx_cadno_leaf_certificate_not_after_timestamp_seconds{state!="revoked"} - time() < 7 * 86400

# Pending certificate requests
vx_cadno_leaf_certificate_info{state="requested"} == 1

# CA API error rate
sum(rate(vx_cadno_http_requests_total{code=~"5.."}[5m]))

# CSR submissions refused by csr_rate_limit in the last 15 minutes, per replica.
# No shipped alert reads this; pick a threshold that suits the deployment.
increase(vx_cadno_csr_rate_limited_total[15m]) > 0

# Kubernetes export targets whose most recent apply failed
vx_cadno_k8s_export_last_error_timestamp_seconds
  > vx_cadno_k8s_export_last_success_timestamp_seconds
or
vx_cadno_k8s_export_last_error_timestamp_seconds
  unless vx_cadno_k8s_export_last_success_timestamp_seconds

# Kubernetes export targets configured but never attempted
sum without (result) (
  vx_cadno_k8s_export_applies_total
) == 0

# File export targets not confirmed current in the last ten minutes, or never
time() - vx_cadno_file_export_last_success_timestamp_seconds > 600
or
(
  sum without (result) (vx_cadno_file_export_syncs_total)
    unless vx_cadno_file_export_last_success_timestamp_seconds
)

# Export targets that keep needing a retry to succeed. No shipped alert covers
# this: vx-cadno retries a failed cycle after two minutes, well inside the
# fifteen-minute debounce on VxCadnoKubernetesExportFailing, so a target that
# fails first and succeeds second every cycle never pages.
increase(vx_cadno_k8s_export_applies_total{result="error"}[6h]) > 0

# Replicas enforcing a CRL behind the stored one (see below)
vx_cadno_crl_number - vx_cadno_crl_cached_number > 0
or
(vx_cadno_crl_cached_number unless vx_cadno_crl_number)
  and on(instance) vx_cadno_collector_scrape_success == 1
```

### Watching revocation propagate

The query above is how you confirm a revocation has reached the whole fleet. It
is normally empty, and briefly non-empty after each revocation while replicas
pick the new CRL up on their `crl_sync_interval_sec` timer. A replica that stays
in it is still admitting certificates the rest of the fleet has revoked.

The second arm matters as much as the first. A replica whose stored CRL cannot
be read or parsed publishes no `vx_cadno_crl_number` at all, so the subtraction
alone would go quiet in exactly the case worth paging on. It is qualified on a
successful scrape so that arm covers only the CRL being unreadable. A storage
outage holds the stored number for an hour and then drops it too;
`VxCadnoScrapeFailing` is already paging for that outage.
This is the expression the mixin's `VxCadnoCRLStale` rule uses, modulo its
target selector.

`vx_cadno_crl_sync_failures_total` usually says why a replica is stuck. If it is
flat, the reads are succeeding and the stored CRL genuinely has not advanced.

Restarting the replica reloads the CRL, selecting the newest block signed by the
current CA certificate, the same way the sync does. If the stored chain carries
none, startup warns loudly and keeps serving from whatever block 0 holds, while
the re-sign paths refuse that blob outright. Continuing to serve is an
availability trade rather than a fail-closed refusal. The sync then replaces the
foreign copy as soon as a CRL signed by the CA certificate is stored. See
[Revocation across replicas](configuration.md#revocation-across-replicas).

## Alerting

See the [`mixin/`](https://github.com/voxpupuli/vx-cadno/tree/main/mixin) directory for the Jsonnet monitoring mixin and
instructions for rendering or importing it. All its thresholds are
configurable. It alerts on:

- exporter availability;
- certificates revoked in bulk
  (`vx_cadno_destructive_operations_total`), and a clean that
  failed (`vx_cadno_clean_failures_total`);
- an OpenBao signer that cannot log in (`vx_cadno_openbao_authenticated`), and a
  signer that has stopped answering (its `go_*` series gone while its process is
  present);
- CA certificate, CRL and leaf expiry, and pending requests;
- CRL update failures (`vx_cadno_crl_update_failures_total`), and a replica
  whose CRL has fallen behind the stored one (`vx_cadno_crl_cached_number`,
  `vx_cadno_crl_sync_failures_total`);
- a replica that cannot reload its OCSP serial index
  (`vx_cadno_ocsp_index_sync_failures_total`, while `enable_ocsp` serves the
  responder);
- an inventory that fails its integrity check or cannot be read to check it
  (`vx_cadno_inventory_verify_failures_total`);
- a certificate a renewal or managed reissue replaced that could not be retired,
  immediately or after its window (`vx_cadno_supersede_failures_total`);
- the [upstream CRL chain](#upstream-crl-chain):
  - an ancestor nearing or past its `NextUpdate`;
  - the four ways the chain goes wrong (`crl_chain.file` unreadable, a CRL
    discarded, one rolled back, one removed), plus a file that has never been
    read at all;
  - for `crl_chain.urls`, an entry failing, never fetched, or gone stale:
    `VxCadnoUpstreamCRLFetchFailing`, `VxCadnoUpstreamCRLNeverFetched` and
    `VxCadnoUpstreamCRLFetchStale`;
- [client trust domains](#client-trust-domains) whose revocation material has
  gone unusable or stale (`VxCadnoClientCRLUnusable`,
  `VxCadnoClientCRLRefusals` and `VxCadnoClientCRLStale`, and only where
  `client_ca` is configured);
- Kubernetes export failures, and file export targets that have gone stale
  (`VxCadnoFileExportStale`);
- managed certificates that were never issued or whose reissue keeps failing
  (`vx_cadno_managed_certificate_reconcile_failing`).

It does **not** alert on the fleet-relative `vx_cadno_ocsp_index_serials`
comparison. That one is left to the operator, since it needs a `by (job)`
aggregation to avoid fanning in across unrelated deployments and the condition
it catches is not fail-open.

### Storage-retry alerts

This section covers three of those rules, which watch background jobs that
retry on their own:

- `VxCadnoCRLSyncFailing` (`vx_cadno_crl_sync_failures_total`);
- `VxCadnoOCSPIndexSyncFailing` (`vx_cadno_ocsp_index_sync_failures_total`);
- `VxCadnoCRLUpdateFailing` (`vx_cadno_crl_update_failures_total`).

`VxCadnoInventoryUnreadable`, under
[inventory verification](#inventory-verification), and
`VxCadnoUpstreamCRLFetchFailing`, under
[upstream CRL chain](#upstream-crl-chain), also count against a threshold.

A backend that restarts (a PostgreSQL failover or a node drain) fails one pass,
and the next pass repairs it. So none of the three fires on a single failure.
Each counts failures over a window against a threshold, and at the mixin's
defaults:

| Alert | Fires on | A fault on every pass fires after |
| --- | --- | --- |
| `VxCadnoCRLSyncFailing` | 3 failed reloads in 10 minutes | about 5 minutes |
| `VxCadnoOCSPIndexSyncFailing` | 3 failed passes in 30 minutes | 15 to 20 minutes |
| `VxCadnoCRLUpdateFailing` | 2 failed amendments in 3 hours | for an unreadable CRL, at most about 2¼ hours on a deployment revoking nothing, sooner on a busy one |

The CRL sync and OCSP index sync run on fixed intervals (`crl_sync_interval_sec`,
`ocsp_index_sync_interval_sec`). CRL amendments have no cycle of their own, but
the CRL refresh job takes the CRL lock and reads the stored CRL on every replica
on every pass (`crl_refresh_interval_sec`, hourly by default). So a CRL that
cannot be read, or whose lock cannot be taken, counts at least once an hour.

The job signs and writes only when the CRL is due for re-signing (a third of its
validity, about every 20 days at the defaults). So a CRL that reads but cannot be
signed or written (a full disk, a signer that is down) counts only when vx-cadno
tries to amend it. With `disable_crl_refresh` set there is no CRL refresh pass.
Unless `crl_chain.file` or `crl_chain.urls` is configured, whose jobs also take
the lock and read the stored CRL on each pass, every CRL fault then counts only
on an amendment, and a quiet deployment can go unreported until something is
revoked.

Each window holds at least one interval more than its threshold. **Lengthening
one of those intervals without widening the matching window leaves its alert
unable to fire at all.** See the knob table in the
[mixin README](https://github.com/voxpupuli/vx-cadno/tree/main/mixin#configurable-thresholds).

Two failures is enough margin for the CRL-update alert because a restart only
counts there when it breaks an amendment or a refresh pass in flight, which is
rare, whereas the two syncs fail on nearly every restart.

With [`crl_chain.file` or
`crl_chain.urls`](configuration.md#publishing-an-upstream-crl-chain) set the
margin is narrower. The upstream chain refresh, or the fetch merge, takes the
same lock, reads the same CRL and counts its failures into the same counter on
its own pass, started alongside the CRL refresh. A restart that overlaps them
can therefore count two and fire. A fetch round whose merge failed waits the
full interval before the next, like the file's pass, rather than taking the
backoff a failed entry gets (30 seconds, doubling up to the interval). A longer
outage therefore still counts once per hour. To keep those silent, set the
mixin's `crlUpdateThreshold` to `3` and `crlUpdateWindow` to `4h`.

Those numbers assume the hourly default `refresh_interval_sec`. A shorter one
counts more often (at 900 seconds, a storage outage longer than about 15 minutes
reaches two from that job alone), so raise the threshold to match. The exception
is a fresh store held unready for `crl_chain.urls`, which keeps that backoff
until a merge lands, because it has nothing to serve until then: a restart there
can count several.

One failure vx-cadno does not retry falls below the CRL-update threshold: a
best-effort revocation, which vx-cadno logs and abandons rather than returning
an error. It has a counter of its own that alerts at the first failure.

The immediate revocation of a certificate that a renewal replaced (where
`superseded_cert_revoke_after_sec` is `0`) or that a managed certificate's
reissue replaced (where its effective `revoke_after` is `0`) is counted in
[`vx_cadno_supersede_failures_total`](#delayed-supersession), which
`VxCadnoSupersedeFailing` warns on. See the note under [CRL](#crl) for the lines
that name the serial. So is the revocation of a certificate a managed reissue
signed and then could not store. With an overlap window the revocation is on the
pending list instead, and the same alert covers it. A revocation an operator
asked for, a clean's included, is not abandoned: it fails with an error to the
caller.
