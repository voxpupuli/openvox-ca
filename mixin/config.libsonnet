{
  _config+:: {
    // vxCadnoSelector matches the Prometheus targets that scrape the
    // vx-cadno exporter. Override it to pin the alerts to a specific job,
    // namespace, or instance — e.g. 'job="vx-cadno",namespace="pki"'.
    vxCadnoSelector: 'job="vx-cadno"',

    // alertLabels are merged onto every alert (e.g. a team or severity routing
    // label). 'severity' is set per-alert below and should not be put here.
    alertLabels: {},

    // --- CA certificate expiry ---
    // Warn well ahead of CA certificate expiry (re-keying it is disruptive);
    // page when it becomes urgent. Values are in seconds.
    caExpiryWarningSeconds: 30 * 24 * 3600,  // 30 days
    caExpiryCriticalSeconds: 7 * 24 * 3600,  // 7 days

    // --- CRL expiry ---
    // vx-cadno auto-refreshes its CRL, so an approaching NextUpdate usually
    // means the refresher is wedged. Warn a few days out; page once it has
    // lapsed.
    crlExpiryWarningSeconds: 3 * 24 * 3600,  // 3 days

    // --- Upstream CRL expiry ---
    // Relative to each upstream CRL's own lifetime (nextUpdate - thisUpdate),
    // not a flat threshold, because upstream lifetimes differ by more than any
    // one threshold can serve: OpenBao and Vault default to 72 hours, which a
    // flat two weeks would fire on permanently. VxCadnoUpstreamCRLExpiringSoon
    // fires once less than upstreamCRLExpiryWarningFraction of a CRL's life
    // remains. That is a trade: below a 140-day lifetime it gives less notice
    // than a flat two weeks would -- three days on a 30-day CRL -- which is
    // what the floor below is for.
    //
    // Keep the fraction below what each of your upstreams has left when it
    // re-signs, or the alert fires before every re-sign. OpenBao and Vault
    // with auto_rebuild rebuild a 72-hour CRL 12 hours before it expires (a
    // sixth of its life left); a parent that re-signs a 30-day CRL weekly
    // leaves three quarters. A tenth is quiet on both, and still warns before
    // nextUpdate on an upstream that has stopped re-signing, provided a tenth
    // of its life outlasts expiryFor: a CRL living 10 hours or less hands
    // straight to VxCadnoUpstreamCRLExpired unless the floor below is set.
    //
    // An upstream that re-signs only inside a short overlap before nextUpdate
    // leaves less. Active Directory Certificate Services at its default
    // overlap -- a tenth of the publication period, at most 12 hours -- leaves
    // at most 1/11 of a CRL's life, under the default tenth, so the alert
    // fires for hours before each re-sign of a weekly CRL and for days before
    // each re-sign of a monthly one. No fraction that still gives useful
    // notice is quiet on a long CRL there: lengthen that CA's CRL overlap
    // period, or set the fraction below overlap / (publication period +
    // overlap).
    //
    // What a warning here means depends on how the chain is kept current.
    // With crl_chain.urls a stopped *fetch* is VxCadnoUpstreamCRLFetchStale's
    // to report, much sooner, so this alert is left with the parent CA itself.
    // With crl_chain.file, or a chain only ever imported, it is still the one
    // sign that whatever refreshes the file, or whoever re-imports, has
    // stopped -- a frozen subPath mount included -- and the remedy is a person,
    // often at another team. A tenth of a 30-day CRL is three days; if that is
    // too little for them, set the floor below.
    upstreamCRLExpiryWarningFraction: 0.1,

    // An absolute floor on that warning, for an operator who wants more notice
    // than the fraction gives -- above all with crl_chain.file or an imported
    // chain, where a person has to act: the alert fires once less than
    // max(fraction x lifetime, this) remains. 0, the default, leaves the
    // fraction alone in charge. It applies to every issuer, so a floor above a
    // short-lived upstream's re-sign margin brings back the permanent firing
    // the fraction exists to end. It is also the whole threshold where the
    // lifetime cannot be worked out: for an issuer with no
    // vx_cadno_crl_chain_this_update_timestamp_seconds series, and for a
    // non-conforming CRL whose thisUpdate is not before its nextUpdate. At the
    // default 0 those get no warning, only VxCadnoUpstreamCRLExpired.
    upstreamCRLExpiryWarningSeconds: 0,

    // --- Upstream CRL chain health ---
    // Calibrated to vx-cadno's crl_chain.refresh_interval_sec. All four chain
    // counters increment per *evaluation*, and the file is evaluated on every
    // CRL amendment as well as on each refresh pass, so on a busy deployment
    // they track revocation rate. What the window is sized against is the floor
    // they share: on a quiet deployment the file is evaluated once per refresh
    // pass, so raise this alongside any increase to
    // crl_chain.refresh_interval_sec.
    //
    // Twice the interval, not equal to it. At exactly one interval a persistent
    // fault flaps: consecutive increments sit one window apart, so the last
    // sample carrying the older value ages out of the range before the next
    // increment lands, increase() reads 0 for a scrape or two, the alert
    // resolves and its `for` starts again from zero. Tick drift widens that gap
    // rather than closing it. Doubling the window keeps two increments in range
    // throughout, at the cost of an alert that takes an interval longer to
    // clear once the fault is fixed.
    //
    // Do not assume an ordering between the four. An unreadable or unparseable
    // file increments the failure counter alone, because the read stops before
    // the per-CRL loops are reached.
    crlChainWindow: '2h',
    crlChainFor: '15m',

    // --- Upstream CRL fetching (crl_chain.urls) ---
    // How long a crl_chain.urls entry may go without a usable, current CRL
    // before VxCadnoUpstreamCRLFetchStale fires.
    //
    // Sized against vx-cadno's crl_chain.refresh_interval_sec (default 1h). A
    // healthy entry is never older than about one interval, and the rule's for:
    // adds crlChainFor before it fires, so it fires only once the interval
    // exceeds this plus crlChainFor; what the margin above one interval buys is
    // a failed round. Three intervals means a single failed round, and the
    // backed-off retries after it, stay quiet, while an entry that has
    // delivered nothing usable for three intervals does not. Keep it at least
    // twice refresh_interval_sec, and raise it with that setting: the mixin
    // cannot see vx-cadno's configuration. At the default here, an interval
    // above about 97 minutes lets one failed round fire it (two intervals of
    // age, held for crlChainFor), and one above about 3h15m fires it between
    // healthy rounds.
    //
    // This is the alert that does not depend on the failure counter moving,
    // and the only timely one when it does not: the expiry warning above waits
    // until a tenth of a CRL's life remains, so against a freshly fetched
    // 30-day upstream CRL it stays silent for up to 27 days after fetching
    // stops.
    crlChainFetchStaleSeconds: 10800,  // 3 hours; a literal, which cmd/vx-cadno's specs read

    // How many failed rounds of one crl_chain.urls entry within
    // crlChainFetchWindow fire VxCadnoUpstreamCRLFetchFailing. Two, not one:
    // a single blip on an outbound fetch fails one round, the retry 30 seconds
    // later succeeds, and increase(...) > 0 would have held that one failure
    // for the whole window -- the shape #596 moved the CRL-update alert away
    // from. The retries count as rounds, so an outage of more than about 30
    // seconds that overlaps a round reaches two at once; once fired, the alert
    // holds until the window has passed the older failure, about three hours
    // at the defaults.
    crlChainFetchFailureThreshold: 2,

    // The window VxCadnoUpstreamCRLFetchFailing counts failed rounds over.
    // Its own, not crlChainWindow, because it is sized against a threshold.
    //
    // Under a persistent fault the fetch job's backoff is capped at
    // vx-cadno's crl_chain.refresh_interval_sec (default 1h), so a failing
    // entry counts at least once per interval. increase() over a range sees the
    // steps *after* its first sample, so to see crlChainFetchFailureThreshold
    // of them it must span one more interval than that: crlChainFetchWindow >=
    // (crlChainFetchFailureThreshold + 1) x refresh_interval_sec. At the
    // defaults that is (2 + 1) x 1h = 3h. At threshold x interval or less, a
    // fault that never clears flaps -- mixin/tests.yaml drives exactly that
    // case, at 2h -- and the extra interval is margin for retries that land a
    // little more than an interval apart. Raise it if you raise either the
    // threshold or the interval: the mixin cannot see vx-cadno's
    // configuration. A fault that starts after a clean round still fires at any
    // interval -- the backoff restarts at 30 seconds, so the first retries land
    // within minutes -- but the alert cannot hold when the interval is too long
    // for the window. At the default here, an interval above an hour has used up
    // the margin, one of 90 minutes or more flaps, and one of three hours or
    // more resolves while the fault persists.
    crlChainFetchWindow: '3h',

    // --- Leaf certificate expiry ---
    // Agents normally auto-renew; a leaf nearing expiry indicates a node that
    // has stopped checking in. Revoked certs are excluded by the alert exprs.
    leafExpiryWarningSeconds: 7 * 24 * 3600,  // 7 days
    leafExpiryCriticalSeconds: 24 * 3600,  // 1 day

    // --- Pending requests ---
    // How long a certificate request may sit unsigned before alerting. Set to a
    // larger value (or silence the alert) on deployments that sign manually by
    // policy.
    pendingFor: '1h',

    // --- Destructive operations ---
    // VxCadnoDestructiveOperationsHigh fires when more than
    // destructiveOpsThreshold subjects are revoked or cleaned across the
    // replicas of one vx-cadno deployment within destructiveOpsWindow. The
    // defaults carry vx-cadno's own per-client warning (more than 5 in a
    // minute) over to the whole deployment at the same average rate, but not
    // the same sensitivity to a short burst: up to 25 in one minute and then
    // nothing stays under this, where the warning fires at the sixth. Shorten
    // the window or lower the threshold if a burst that size matters to you;
    // the warning still names a client that makes separate requests. A bulk
    // clean counts every subject it removes here but is one request to the
    // warning, so a single request that cleans every node fires this and logs
    // no warning.
    // Raise the threshold on a deployment whose routine work cleans nodes in
    // bulk, such as autoscaled fleets.
    destructiveOpsWindow: '5m',
    destructiveOpsThreshold: 25,

    // --- Incomplete cleans ---
    // A failed step fails the clean, but nothing says the caller tried again,
    // so VxCadnoCleanIncomplete fires on one, and stays up for the window so
    // that it is seen.
    cleanFailureWindow: '1h',

    // --- OpenBao Transit session ---
    // How long the signer may go without a successful OpenBao login before
    // VxCadnoOpenBaoUnauthenticated pages. The signer retries every five
    // seconds, after a failed login a request prompted as well as one its
    // background loop made, so this is about sixty attempts: long enough to
    // ride out an OpenBao restart, short enough to act before a token's lease
    // runs out.
    openBaoUnauthenticatedFor: '5m',

    // --- Unresponsive signer ---
    // How long the isolated signer may go without answering the frontend's
    // metrics request, while its process is present, before
    // VxCadnoSignerUnresponsive pages. The frontend asks once per scrape and
    // waits five seconds, so a single slow answer under load costs one scrape;
    // this keeps that from paging while catching a wedged signer well before
    // the CRL refresh would.
    signerUnresponsiveFor: '5m',

    // --- CRL update failures ---
    // vx-cadno may fail to amend its CRL (a revocation it cannot record, or a
    // CRL it cannot re-sign or write). Some of these are best-effort and
    // swallowed — e.g. the revoke step of a renewal on a deployment that has
    // set superseded_cert_revoke_after_sec to 0 — leaving
    // the old certificate valid for its key. Those are also counted on a
    // counter of their own that alerts on one failure, VxCadnoSupersedeFailing.
    // With a window configured, the default, a renewal records the supersession
    // instead and only that one counts it.
    // The counter resets on restart, so the alert looks at increase() over
    // crlUpdateWindow.
    //
    // It fires on crlUpdateThreshold failures in the window, not on the first.
    // A backend restart costs one failed amendment, and the next pass succeeds;
    // increase(...) > 0 held that one failure for the whole window (#596).
    // Two is enough margin because a restart only counts here when it breaks an
    // amendment or a pass in flight, which with an hourly pass is rare, unlike
    // the syncs below, which fail on nearly every restart. One case narrows it:
    // with crl_chain.file or crl_chain.urls set, that job takes the same lock,
    // reads the same CRL and counts its failures here too, on its own ticker,
    // every crl_chain.refresh_interval_sec (1h by default), started alongside
    // this one -- a crl_chain.urls round whose merge failed waits the full
    // interval rather than retrying sooner, except on a fresh store still held
    // unready, where every retry of the backoff (30 seconds, doubling to the
    // interval) counts. A restart that overlaps both passes then counts two and
    // fires. Below an hour that job counts more often: at 900 seconds a storage
    // outage longer than about 15 minutes reaches two from it alone, so raise
    // crlUpdateThreshold to match a shorter interval. A deployment with an
    // upstream chain that wants those silent sets crlUpdateThreshold to 3 and
    // crlUpdateWindow to 4h; it still warns within about two and a quarter
    // hours of a CRL that stays unreadable, since each tick then counts twice.
    // Amendments have no cycle of their own, but the CRL refresh job takes the
    // CRL lock and reads the stored CRL on every replica on every pass
    // (crl_refresh_interval_sec, 1h by default) and counts a failure, so a CRL
    // that cannot be read, or whose lock cannot be taken, fails at least once
    // an hour even on a deployment revoking nothing, and sooner on a busy one.
    // Not where disable_crl_refresh is set: there is no refresh pass then, and
    // only the amendments vx-cadno attempts count. Nor for a CRL that reads
    // but cannot be signed or written: the pass signs and writes only when the
    // CRL is due for re-signing (a third of its validity, about every 20 days
    // at the defaults), so such a fault counts once per amendment vx-cadno
    // attempts.
    //
    // Size the window to hold threshold + 1 refresh intervals. A persisting
    // fault adds one per interval, and increase() needs a sample from before
    // the oldest of them, so a window of exactly threshold intervals loses the
    // oldest just as the next arrives and the alert flaps — the argument
    // crlChainWindow makes above. Widen it alongside any increase to
    // crl_refresh_interval_sec: a window too short to hold the threshold never
    // fires at all.
    //
    // What the threshold gives up is a single failure vx-cadno does not
    // retry: the best-effort revocation of a certificate a
    // renewal or a managed certificate's reissue replaced where its revocation
    // is immediate (superseded_cert_revoke_after_sec, or the entry's
    // revoke_after, is 0). Failing once, it leaves the certificate valid —
    // under a sign- or write-only fault as well as a transient one, since the
    // refresh pass does not count that fault — so it is not left to this rule:
    // VxCadnoSupersedeFailing fires on one. A revocation an operator asked for,
    // a clean's included, is not in this list: it fails with an error to the
    // caller.
    crlUpdateWindow: '3h',
    crlUpdateThreshold: 2,
    crlUpdateFor: '15m',

    // --- CRL propagation across replicas ---
    // Each replica decides revocation from its own in-memory copy of the CRL
    // and reloads it on a timer (crl_sync_interval_sec, 60s by default), so
    // vx_cadno_crl_cached_number trails vx_cadno_crl_number for a moment after
    // every revocation. crlLagFor is how long a replica may keep trailing
    // before that counts as stuck rather than in flight: comfortably longer
    // than the sync interval, and short enough that a revocation is still an
    // incident response rather than a wait. Raise it if you have lengthened the
    // interval. While a replica lags, a certificate revoked elsewhere is still
    // accepted there, which is why that alert pages rather than warns.
    crlLagFor: '10m',

    // Failures to reload the CRL from storage. Same shape as the CRL-update
    // alert: a counter that resets on restart, so increase() over a window,
    // and crlSyncThreshold failures in it rather than one. The sync runs every
    // crl_sync_interval_sec (60s by default) and a backend restart costs one
    // failed pass, while a replica holding a rotated CA certificate fails
    // every pass until it restarts. Three in ten minutes tells them apart.
    //
    // The window must hold threshold + 1 sync intervals, for the reason
    // crlUpdateWindow gives; raise it alongside any increase to
    // crl_sync_interval_sec, or the alert can never fire.
    //
    // Threshold plus dwell is deliberately shorter than crlLagFor: both
    // symptoms of a stuck replica start at the same instant, so the warning
    // that explains why only reaches the operator before the page it explains
    // if it fires sooner. At the defaults it fires about five minutes in.
    crlSyncWindow: '10m',
    crlSyncThreshold: 3,
    crlSyncFor: '2m',

    // Window, threshold and dwell for VxCadnoOCSPIndexSyncFailing. Same
    // shape as the CRL sync trio above: the counter resets on restart, so the
    // rule alerts on increase() over a window, and on ocspIndexSyncThreshold
    // failures in it rather than one. A backend restart costs one failed pass,
    // which the next pass repairs, so one failure is not worth a warning.
    //
    // Be clear about what the dwell does, because it is not what it looks like.
    // Once the threshold is crossed, increase() stays above it until the window
    // rolls past the oldest of those failures, so `for` cannot filter anything
    // the threshold let through — it delays the warning, and the alert then
    // latches. That is deliberate: a replica that keeps failing is answering
    // `unknown` for peer-signed certificates until its next successful pass, and
    // an alert that cleared before somebody looked would be worse than one that
    // lingers.
    //
    // The window must hold threshold + 1 sync intervals, for the reason
    // crlUpdateWindow gives. At the 5m default ocsp_index_sync_interval_sec,
    // the third failure lands 10 to 15 minutes into a fault and the warning
    // follows five minutes later. Kept as its own knob rather than reusing
    // crlSync* because the two jobs poll on different intervals: raise this
    // window alongside any increase to ocsp_index_sync_interval_sec, or the
    // alert can never fire.
    ocspIndexSyncWindow: '30m',
    ocspIndexSyncThreshold: 3,
    ocspIndexSyncFor: '5m',

    // Window for VxCadnoInventoryTampered. The counter resets on restart,
    // so the rule alerts on increase() over a window, and the window is how
    // long one detection keeps the alert firing. Keep it at least twice
    // inventory_verify_interval_sec (5m by default), the rule crlChainWindow
    // sets out above: a mismatch that persists adds one to the counter on
    // every pass, and with a window near the interval increase() falls to
    // zero between passes, so the alert, which has no `for`, resolves and
    // re-fires on every pass instead of staying up.
    inventoryTamperWindow: '1h',

    // Window, threshold and dwell for VxCadnoInventoryUnreadable. The
    // inventory-verify job runs every inventory_verify_interval_sec (5m by
    // default), and a backend restart costs it one failed pass, which the
    // next pass repairs. So the rule counts inventoryUnreadableThreshold
    // failures in the window rather than alerting on the first: two
    // consecutive failed passes, a ten-minute outage, stay under three, while
    // an inventory that cannot be read at all crosses it 10 to 15 minutes in
    // and warns five minutes after that.
    //
    // The window must hold threshold + 1 intervals. A persisting fault adds
    // one failure per pass, and increase() needs a sample from before the
    // oldest of them, so a window of exactly threshold intervals loses the
    // oldest just as the next arrives and the alert flaps. Raise it alongside
    // any increase to inventory_verify_interval_sec, or the alert can never
    // fire. Once crossed, increase() stays at or above the threshold until the
    // window rolls past the oldest of those failures, so the dwell delays the
    // warning rather than filtering anything.
    inventoryUnreadableWindow: '30m',
    inventoryUnreadableThreshold: 3,
    inventoryUnreadableFor: '5m',
    // --- Delayed supersession ---
    // With superseded_cert_revoke_after_sec set, a renewal records the
    // certificate it replaced on a durable list and a sweep revokes it once the
    // window elapses. A failure here is a certificate that a renewal replaced
    // and that is still a valid credential — either because the supersession
    // was never recorded, or because the sweep could not carry it out. With the
    // window at 0 it is an immediate revocation that failed, which nothing
    // retries. Like the
    // CRL-update alert, a counter that resets on restart, so increase() over a
    // window, but with no count threshold: it fires on one failure. Debounced
    // for longer, because the sweep retries
    // on its own interval (superseded_cert_sweep_interval_sec, 15m by default)
    // and a single transient storage failure between two passes is not worth
    // waking anyone for; raise supersedeFor if you have lengthened that
    // interval.
    supersedeWindow: '1h',
    supersedeFor: '30m',

    // --- Kubernetes export ---
    // A target alerts while its most recent apply attempt failed (last-error
    // newer than last-success). Exports are event-driven and can be days apart
    // on a quiet deployment, so the alert is stateful and stays firing until a
    // retry succeeds; 'for' only debounces a failure that is corrected moments
    // later.
    //
    // Keep it comfortably above vx-cadno's export retry interval, which is a
    // compile-time constant of two minutes and not configurable. Lowering this
    // below that pages on every blip the retry would have cleared by itself;
    // raising it leaves a persistently failing target unreported for longer.
    //
    // This knob cannot reach the case where a target fails its first attempt
    // and succeeds on retry every cycle: last_success overtakes last_error
    // within the retry interval, so at any value above two minutes that target
    // is invisible here whatever you set. Watch applies_total{result="error"}
    // instead — docs/metrics.md carries the query.
    k8sExportFailingFor: '15m',

    // A configured target the exporter has never attempted at all — the gap
    // that the alert above, which needs an apply result to match on, cannot
    // see. The apply counters reset on restart and the startup export runs
    // straight away, so this only has to outlast a slow start (a large target
    // list, a slow API server); 30m leaves plenty of room without letting a
    // wedged export job sit unreported for hours.
    k8sExportNotRunningFor: '30m',

    // How long a file export target may go without a successful sync before
    // VxCadnoFileExportStale considers it stale, in seconds. vx-cadno syncs
    // every file_export.interval_sec (60s by default, 300s at most) and a
    // success is stamped whether or not the file needed rewriting, so this only
    // has to outlast a couple of attempts at the longest interval vx-cadno
    // accepts. Keep it at least twice that ceiling; internal/fileexport's specs
    // fail if it drops below.
    fileExportStaleAfterSeconds: 600,

    // Dwell on top of that. Short, because the threshold above already
    // tolerates several failed attempts; together they page fifteen minutes
    // after the last confirmed-current sync, and five minutes after vx-cadno
    // starts when its targets have never synced at all. A CRL copy has days of
    // validity left when this fires on the default crl_validity_days, which is
    // the headroom the alert exists to spend.
    fileExportStaleFor: '5m',

    // A configured managed certificate that has never been issued at all. The
    // reconcile loop runs once at startup and then every
    // managed_cert_interval_sec (15 minutes by default), so this only has to
    // outlast a slow start plus one interval -- but it is deliberately longer
    // than that, because the remedies for the failures it reports (fixing
    // RBAC, adopting or deleting a Secret, creating a directory) are all
    // manual, and a certificate nothing has yet is not an emergency in the
    // first hour of an install.
    managedCertNeverIssuedFor: '1h',

    // A managed certificate whose latest reconcile failed. The first failure
    // is free and the next pass retries it, one managed_cert_interval_sec (15
    // minutes by default) later, so this has to outlast that interval or a
    // failure the retry clears fires. Two passes at the default. Raise it if
    // you lengthen managed_cert_interval_sec.
    managedCertReissueFailingFor: '30m',

    // 'for' durations applied to the expiry alerts to debounce flapping at the
    // threshold boundary. After a failed gather the exporter republishes its
    // last successful one for up to an hour, so at 1h or more held data cannot
    // carry an expiry alert to firing on its own. Shorter, it can: a threshold
    // crossed during an outage may page on a certificate renewed meanwhile.
    expiryFor: '1h',

    // --- Client trust domains ---
    // A domain with no usable CRL rejects every one of its clients under the
    // require policy, so this is an authentication outage rather than a
    // degradation. Debounced separately from the expiry alerts: those tolerate
    // an hour because expiry is gradual, while this one wants to fire promptly
    // and only needs to ride out a reload.
    clientCRLUnusableFor: '10m',

    // Window for VxCadnoClientCRLRefusals. Unlike the gauge this is
    // event-driven -- it moves when a client is actually refused -- so it is
    // sized like the other increase() windows rather than against the
    // refresh interval.
    clientCRLRefusalWindow: '1h',

    // How long a client_ca entry may go without its crl_file being applied
    // before that is worth saying. Three refresh passes at the 1h default,
    // so a single transient read error does not page.
    clientCRLStaleSeconds: 3 * 3600,
    scrapeFor: '15m',
    readyFor: '10m',
    downFor: '5m',
  },

  // _config keys v1.0.0-beta1 published under the project's old name. Each
  // maps to the key that replaced it. An override that still sets one would
  // otherwise be ignored without a word, and the alerts would quietly go back
  // to the default, so rendering refuses it and names the replacement.
  local retiredConfigKeys = { openvoxCASelector: 'vxCadnoSelector' },
  local setRetired = [k for k in std.objectFields(retiredConfigKeys) if std.objectHasAll(self._config, k)],
  assert setRetired == [] :
         '_config.%s was renamed to %s in v1.0.0-beta2 and is no longer read; set %s instead' % [
           setRetired[0],
           retiredConfigKeys[setRetired[0]],
           retiredConfigKeys[setRetired[0]],
         ],
}
