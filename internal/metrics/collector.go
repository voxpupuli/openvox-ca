// Copyright (C) 2026 Chris Boot
// Copyright (C) 2026 Vox Pupuli and contributors
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation; either version 2 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU General Public License for more details.
//
// You should have received a copy of the GNU General Public License along
// with this program; if not, write to the Free Software Foundation, Inc.,
// 51 Franklin Street, Fifth Floor, Boston, MA 02110-1301 USA.

// Package metrics exposes a Prometheus exporter for the OpenVox CA. In addition
// to the standard Go runtime / process collectors and HTTP request metrics
// (wired up in metrics.go), it provides a custom collector that, on every
// scrape, reports the state of the CA certificate, its CRL, and every known
// (non-deleted) leaf certificate — including issue/expiry timestamps and
// issuance status — so operators can alert on impending expiry and pending
// requests.
package metrics

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"log/slog"
	"math/big"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/voxpupuli/openvox-ca/internal/ca"
	"github.com/voxpupuli/openvox-ca/internal/constants"
	"github.com/voxpupuli/openvox-ca/internal/storage"
)

// namespace is the common Prometheus metric prefix for every CA-specific
// series. It is deliberately distinct from the Go/process collectors so that
// openvoxca_* groups the exporter's domain metrics together.
const namespace = constants.MetricsNamespace

// Leaf certificate issuance states reported via the `state` label. "expired" is
// intentionally not a state: expiry is derived by alerting rules from the
// not_after timestamp metric, which keeps a single source of truth and lets the
// same certificate be both signed/revoked and expired.
const (
	stateRequested = "requested" // a pending CSR with no issued certificate yet
	stateSigned    = "signed"    // an issued certificate not present in the CRL
	stateRevoked   = "revoked"   // an issued certificate listed in the CRL
)

// defaultGatherTimeout bounds a single scrape's storage access. prometheus
// Collect has no context of its own, so the collector imposes its own deadline
// to avoid a slow/unavailable backend wedging the scrape indefinitely.
const defaultGatherTimeout = 10 * time.Second

// staleSnapshotLimit is how long a failed gather may republish the last
// successful one. Without it, one failed gather drops every storage-derived
// series, and the expiry alerts' `for` clocks restart: a CA whose gather fails
// more than once per clock never pages for an expiring certificate, and a CA
// under load is the likeliest to be in that state (#435).
//
// An hour is the shipped mixin's expiryFor. A stale value cannot carry an
// alert to firing on its own within that time, so all a stale snapshot can do
// is keep an alert that is already pending or firing, and that is the purpose.
// Past it the series drop as before, and absence again means the gather is
// failing.
const staleSnapshotLimit = time.Hour

// Collector implements prometheus.Collector, translating the CA's state into
// metrics on each scrape. It reads through the CA's StorageService, so it
// observes whichever backend (filesystem, etcd, redis, SQL) the CA is using.
// The in-process series are always current; the storage-derived ones are this
// scrape's gather, or after a failed one the last successful gather's, for up
// to staleSnapshotLimit.
type Collector struct {
	ca      *ca.CA
	timeout time.Duration
	now     func() time.Time

	// mu guards the last successful gather, which a failed one republishes for
	// up to staleSnapshotLimit. Collect can run concurrently, once per scraper.
	mu          sync.Mutex
	last        *snapshot
	lastSuccess time.Time

	// Descriptors, built once in NewCollector and reused on every scrape.
	scrapeSuccess  *prometheus.Desc
	scrapeDuration *prometheus.Desc
	lastSuccessAt  *prometheus.Desc
	caReady        *prometheus.Desc

	crlUpdateFailures *prometheus.Desc
	crlSyncFailures   *prometheus.Desc
	crlCachedNumber   *prometheus.Desc

	// ocspResponder is false when the server does not serve /ocsp, and then
	// the ocsp_index series are omitted: nothing answers from the index and no
	// sync refreshes it from peers, so they would describe nothing an operator
	// acts on.
	ocspResponder         bool
	ocspIndexSyncFailures *prometheus.Desc
	ocspIndexSerials      *prometheus.Desc
	supersedeFailures     *prometheus.Desc
	supersedePending      *prometheus.Desc

	signingInFlight *prometheus.Desc
	signingLimit    *prometheus.Desc
	signingShed     *prometheus.Desc

	inventoryVerifyFailures *prometheus.Desc

	cleanFailures     *prometheus.Desc
	duplicateRefusals *prometheus.Desc

	caInfo      *prometheus.Desc
	caNotBefore *prometheus.Desc
	caNotAfter  *prometheus.Desc

	crlNumber     *prometheus.Desc
	crlThisUpdate *prometheus.Desc
	crlNextUpdate *prometheus.Desc

	crlChainNextUpdate      *prometheus.Desc
	crlChainThisUpdate      *prometheus.Desc
	crlChainLastRead        *prometheus.Desc
	crlChainRefreshFailures *prometheus.Desc
	crlChainDiscarded       *prometheus.Desc
	crlChainRegressed       *prometheus.Desc
	crlChainRemoved         *prometheus.Desc
	crlChainFetchSuccess    *prometheus.Desc
	crlChainFetchFailures   *prometheus.Desc
	crlRevoked              *prometheus.Desc

	leafInfo              *prometheus.Desc
	leafNotBefore         *prometheus.Desc
	leafNotAfter          *prometheus.Desc
	managedCertConfigured *prometheus.Desc
	managedCertFailing    *prometheus.Desc
	leafStateCount        *prometheus.Desc
}

// Option adjusts what a Collector reports.
type Option func(*Collector)

// WithoutOCSPResponder omits the openvoxca_ocsp_index_* series, for a server
// that does not serve /ocsp (enable_ocsp unset). There nothing answers from the
// serial index and the sync job that refreshes it from peers does not run, so
// its size would track only this replica's own issuance and its sync failures
// would stay at zero: neither describes anything an operator acts on.
func WithoutOCSPResponder() Option {
	return func(c *Collector) { c.ocspResponder = false }
}

// NewCollector returns a Collector for the given CA. The CA need not be fully
// initialised yet: until it is, the exporter reports openvoxca_ca_ready 0 and
// omits the CA/CRL/leaf series rather than failing the scrape.
func NewCollector(c *ca.CA, opts ...Option) *Collector {
	col := &Collector{
		ca:            c,
		timeout:       defaultGatherTimeout,
		now:           time.Now,
		ocspResponder: true,
		scrapeSuccess: prometheus.NewDesc(
			prometheus.BuildFQName(namespace, "collector", "scrape_success"),
			"1 if the most recent gather from storage succeeded, 0 otherwise.",
			nil, nil),
		scrapeDuration: prometheus.NewDesc(
			prometheus.BuildFQName(namespace, "collector", "scrape_duration_seconds"),
			"Time taken to gather the storage-derived metrics: the CRL, delayed-revocation and "+
				"leaf certificate series.",
			nil, nil),
		lastSuccessAt: prometheus.NewDesc(
			prometheus.BuildFQName(namespace, "collector", "last_success_timestamp_seconds"),
			"When this replica last gathered its storage-derived metrics: the CRL, "+
				"delayed-revocation and leaf certificate series. "+
				"While openvoxca_collector_scrape_success is 0, those series are the ones "+
				"gathered at this time, republished for up to an hour and then dropped. "+
				"Absent until the first successful gather.",
			nil, nil),
		caReady: prometheus.NewDesc(
			prometheus.BuildFQName(namespace, "", "ca_ready"),
			"1 when openvox-ca has finished initialising and can serve requests, 0 otherwise.",
			nil, nil),
		crlUpdateFailures: prometheus.NewDesc(
			prometheus.BuildFQName(namespace, "crl", "update_failures_total"),
			"Total failures to amend the CRL — a CRL that could not be re-signed, written or read, "+
				"on any path that writes it: revocation, reissue, the background refresh, expired-cert "+
				"cleanup, the superseded sweep, the crl_chain.file refresh and the crl_chain.urls "+
				"merge. The last two also count a CA bundle they cannot read and a published chain "+
				"they cannot decode, and the revoke path alone a malformed serial or a failed "+
				"inventory read while resolving the subject's serial. Not every revocation that "+
				"missed the CRL lands here: one refused at a cross-node lock acquisition, or at a "+
				"same-host one on filesystem and SQLite, fails ahead of any CRL work and is not "+
				"counted here, so this is a lower bound (where openvox-ca swallows such a failure, the "+
				"renewal and reissue retire steps count it on openvoxca_supersede_failures_total and "+
				"a clean's revoke step on openvoxca_clean_failures_total), while on filesystem and "+
				"SQLite a revocation that queued past lockTimeout behind another goroutine in this "+
				"process fails at that inventory read and is counted. A rising value means the CRL "+
				"is not being maintained; for revocations it means a superseded certificate may "+
				"still be a valid credential.",
			nil, nil),
		crlSyncFailures: prometheus.NewDesc(
			prometheus.BuildFQName(namespace, "crl", "sync_failures_total"),
			"Total failures to reload the stored CRL into the copy this replica's revocation checks "+
				"read — an unreadable or unparseable CRL, or one not signed by the current CA "+
				"certificate. While it is rising, a certificate revoked on another replica may "+
				"still be accepted here.",
			nil, nil),
		ocspIndexSyncFailures: prometheus.NewDesc(
			prometheus.BuildFQName(namespace, "ocsp_index", "sync_failures_total"),
			"Total failures to reload the inventory into the serial index this replica's OCSP "+
				"responder answers from — an unreadable inventory, or one whose integrity MAC no "+
				"longer verifies. While it is rising, this replica answers 'unknown' for "+
				"certificates signed elsewhere since the last successful pass.",
			nil, nil),
		inventoryVerifyFailures: prometheus.NewDesc(
			prometheus.BuildFQName(namespace, "inventory_verify", "failures_total"),
			"Total failed periodic inventory verifications, by reason. reason=\"tampered\" is a "+
				"pass whose integrity value no longer matched the inventory: an edit made behind "+
				"openvox-ca's back, and the one to alert on. reason=\"read_error\" is a pass that "+
				"could not read the inventory at all. Every replica verifies on every backend, "+
				"once per inventory_verify_interval_sec.",
			[]string{"reason"}, nil),
		cleanFailures: prometheus.NewDesc(
			prometheus.BuildFQName(namespace, "clean", "failures_total"),
			"Total failed steps of a clean, by step: revoke (the certificate could not be put on "+
				"the CRL, for any reason, before it was deleted), delete_cert and delete_csr. A "+
				"clean carries on past each failure and still reports success, so this is the "+
				"signal that one left something behind: on revoke, a certificate gone from "+
				"storage that remains a valid credential until it expires; on a delete, a blob "+
				"that keeps the subject from enrolling again until it is cleaned once more. "+
				"Covers single and bulk cleans alike.",
			[]string{"step"}, nil),
		duplicateRefusals: prometheus.NewDesc(
			prometheus.BuildFQName(namespace, "csr", "duplicate_refusals_total"),
			"Total certificate requests refused because the subject already held something, by "+
				"state: requested (a pending CSR), signed or revoked (a certificate). An agent "+
				"waiting to be signed resubmits its CSR on every poll, so state=\"requested\" "+
				"rises steadily on a healthy deployment with unsigned requests; signed and revoked mean "+
				"a node that will not enrol until it is cleaned. Always 0 with "+
				"allow_duplicate_certs, which accepts these.",
			[]string{"state"}, nil),
		signingInFlight: prometheus.NewDesc(
			prometheus.BuildFQName(namespace, "ca_signing", "in_flight"),
			"CA-key signatures in flight right now, across certificate issuance, CRL re-signing and "+
				"the OCSP responder together — they share one bound because they share one key. "+
				"Read it against openvoxca_ca_signing_limit: what matters is the headroom, not the "+
				"absolute number. Always 0 when signing is unbounded.",
			nil, nil),
		signingLimit: prometheus.NewDesc(
			prometheus.BuildFQName(namespace, "ca_signing", "limit"),
			"Configured ceiling on concurrent CA-key signatures (ca_signing_concurrency). 0 means "+
				"unbounded, in which case an unauthenticated caller can drive as many concurrent "+
				"signatures against the CA key as it can open connections.",
			nil, nil),
		signingShed: prometheus.NewDesc(
			prometheus.BuildFQName(namespace, "ca_signing", "shed_total"),
			"Total OCSP responses refused with RFC 6960 tryLater because the CA-key signing bound "+
				"was full. Only the OCSP responder sheds; issuance and CRL re-signing queue for a "+
				"slot instead and never appear here. A rising value is the bound working rather than "+
				"a fault, but it means verifiers are being turned away, so it asks whether the limit "+
				"matches this deployment's signer — sustained shedding on a signer with capacity to "+
				"spare means the limit is too low, while shedding under an unauthenticated flood is "+
				"the protection this metric exists to make visible.",
			nil, nil),
		ocspIndexSerials: prometheus.NewDesc(
			prometheus.BuildFQName(namespace, "ocsp_index", "serials"),
			"Number of certificate serials this replica's OCSP responder recognises. Every replica "+
				"sharing a backend should converge on the same value within one sync interval; a "+
				"replica persistently below the others is reporting valid certificates as unknown.",
			nil, nil),
		supersedeFailures: prometheus.NewDesc(
			prometheus.BuildFQName(namespace, "supersede", "failures_total"),
			"Total failures to retire a certificate that a renewal or a managed certificate's "+
				"reissue replaced: an immediate revocation that did not happen, whatever stopped it, "+
				"the CRL lock included (where superseded_cert_revoke_after_sec, or a managed entry's "+
				"revoke_after, is 0); a certificate a managed reissue signed and could not store, "+
				"whose own revocation then failed; a supersession that could not be recorded; a "+
				"sweep pass that could not take the CRL lock or write the list back; each pass "+
				"that left an entry "+
				"unrevoked or discarded one whose serial it could never revoke; and a "+
				"pending-revocation list that could not be read or parsed, which the sweep, every "+
				"renewal and every subject revocation read whatever the setting says. One pass "+
				"counts once however many entries it failed on. An immediate revocation that "+
				"reached the CRL work counts in openvoxca_crl_update_failures_total too. A rising "+
				"value means a replaced certificate may still be a valid credential.",
			nil, nil),
		supersedePending: prometheus.NewDesc(
			prometheus.BuildFQName(namespace, "supersede", "pending"),
			"Certificates a renewal has replaced that are still inside their overlap window and "+
				"not yet revoked. Each one is a credential openvox-ca still accepts even though "+
				"something newer has taken its place, so this measures the exposure "+
				"superseded_cert_revoke_after_sec buys. Read from storage, so after a failed gather "+
				"it is the last successful one's value, for up to an hour. It returns to zero as the sweep drains "+
				"the list; a value that does not fall means the sweep is not completing — check "+
				"openvoxca_supersede_failures_total, which a failing pass raises once however many "+
				"entries were due, and the log for 'Could not revoke superseded certificates'. "+
				"Absent, "+
				"rather than zero, when the list could not be read: zero is what a drained list "+
				"reports, so it must not also be what an unreadable one reports.",
			nil, nil),
		crlCachedNumber: prometheus.NewDesc(
			prometheus.BuildFQName(namespace, "crl", "cached_number"),
			"CRL sequence number of the copy this replica is answering revocation checks from. "+
				"Lags openvoxca_crl_number by at most one sync interval; a persistent gap means this "+
				"replica is enforcing an out-of-date revocation list.",
			nil, nil),
		caInfo: prometheus.NewDesc(
			prometheus.BuildFQName(namespace, "ca_certificate", "info"),
			"Static information about the CA certificate; constant value 1.",
			[]string{"common_name", "serial", "issuer"}, nil),
		caNotBefore: prometheus.NewDesc(
			prometheus.BuildFQName(namespace, "ca_certificate", "not_before_timestamp_seconds"),
			"NotBefore (issue) time of the CA certificate, in seconds since the Unix epoch.",
			nil, nil),
		caNotAfter: prometheus.NewDesc(
			prometheus.BuildFQName(namespace, "ca_certificate", "not_after_timestamp_seconds"),
			"NotAfter (expiry) time of the CA certificate, in seconds since the Unix epoch.",
			nil, nil),
		crlNumber: prometheus.NewDesc(
			prometheus.BuildFQName(namespace, "crl", "number"),
			"Monotonically increasing CRL sequence number (X.509 cRLNumber extension).",
			nil, nil),
		crlThisUpdate: prometheus.NewDesc(
			prometheus.BuildFQName(namespace, "crl", "this_update_timestamp_seconds"),
			"ThisUpdate time of the current CRL, in seconds since the Unix epoch.",
			nil, nil),
		crlNextUpdate: prometheus.NewDesc(
			prometheus.BuildFQName(namespace, "crl", "next_update_timestamp_seconds"),
			"NextUpdate (expiry) time of the current CRL, in seconds since the Unix epoch.",
			nil, nil),
		crlChainNextUpdate: prometheus.NewDesc(
			prometheus.BuildFQName(namespace, "crl_chain", "next_update_timestamp_seconds"),
			"NextUpdate (expiry) time of each upstream CRL published alongside the CA certificate's "+
				"own, labelled by issuer, in seconds since the Unix epoch. Deliberately a separate "+
				"series from openvoxca_crl_next_update_timestamp_seconds: an expiring upstream CRL is "+
				"fixed at the parent CA, not here, so it needs its own alert and its own runbook.",
			[]string{"issuer"}, nil),
		crlChainThisUpdate: prometheus.NewDesc(
			prometheus.BuildFQName(namespace, "crl_chain", "this_update_timestamp_seconds"),
			"ThisUpdate (issue) time of each upstream CRL published alongside the CA certificate's "+
				"own, labelled by issuer, in seconds since the Unix epoch. Taken from the same CRL as "+
				"openvoxca_crl_chain_next_update_timestamp_seconds for that issuer, so the two give "+
				"its lifetime, which the upstream expiry warning is measured against.",
			[]string{"issuer"}, nil),
		crlChainLastRead: prometheus.NewDesc(
			prometheus.BuildFQName(namespace, "crl_chain", "last_read_timestamp_seconds"),
			"When crl_chain.file was last read successfully, or 0 if it never has been. "+
				"Exported only where crl_chain.file is configured, so absent means the "+
				"feature is off and 0 means it is on but the file has never been opened -- "+
				"a wrong path, or a mount that never landed. It does NOT detect a subPath "+
				"mount: that reads successfully forever, so this advances exactly as it "+
				"does on a healthy file.",
			nil, nil,
		),
		crlChainRefreshFailures: prometheus.NewDesc(
			prometheus.BuildFQName(namespace, "crl_chain", "refresh_failures_total"),
			"Total failed reads of crl_chain.file -- unreadable, unparseable, not ending on a PEM "+
				"block boundary, or too large. Counted where the file is read, so it moves on every "+
				"CRL amendment as well as on each refresh pass, and revocation is blocked until "+
				"the file is fixed. The published chain is left alone and the next attempt retries. "+
				"A refresh pass that fails for some other reason -- a lock it could not take, "+
				"storage it could not read -- moves openvoxca_crl_update_failures_total instead, so "+
				"a rise here always means the file.",
			nil, nil),
		crlChainDiscarded: prometheus.NewDesc(
			prometheus.BuildFQName(namespace, "crl_chain", "discarded_total"),
			"Total upstream CRLs dropped because no certificate in the CA bundle signed them, "+
				"or because they are a delta CRL or carry an issuing distribution point and so are "+
				"not their issuer's full list, from crl_chain.file on each evaluation or from a "+
				"crl_chain.urls entry once per fetch round. With the file, which is authoritative, "+
				"a discard means the published chain is smaller than the file says it should be; "+
				"with URLs it makes the round partial, so nothing is removed, and the entry also "+
				"counts as a fetch failure. The remedy is to complete the CA bundle, or to point "+
				"the source at the right CA or at its full CRL; the log line says which. A CRL "+
				"passed over for being stale is counted separately, by "+
				"openvoxca_crl_chain_regressed_total.",
			nil, nil),
		crlChainRemoved: prometheus.NewDesc(
			prometheus.BuildFQName(namespace, "crl_chain", "removed_total"),
			"Total ancestors whose published CRL has been dropped from the chain: because "+
				"crl_chain.file stopped listing them, because an authoritative crl_chain.urls "+
				"round (every entry yielding its issuer's full CRL from the CA bundle, every "+
				"entry over https:// or file:///, none serving the CA certificate's own CRL, no two "+
				"naming the same ancestor) no longer served them, or because their certificate has "+
				"left the stored CA bundle, so nothing signs that CRL any more. The removal is "+
				"honoured but cannot be undone here, because openvox-ca cannot re-sign another CA's "+
				"list. A deliberate removal increments this on the pass that applies it; a `cat` "+
				"glob that matched one file fewer, or a URL list missing an entry, increments it "+
				"the same way, which is why it is worth an alert. The log line names which cause "+
				"fired, and the remedies differ: fix the file or the URL list, or re-import the "+
				"CA bundle. An incomplete bundle moves this counter and "+
				"openvoxca_crl_chain_discarded_total together.",
			nil, nil),
		crlChainFetchSuccess: prometheus.NewDesc(
			prometheus.BuildFQName(namespace, "crl_chain", "fetch_last_success_timestamp_seconds"),
			"When each crl_chain.urls entry last yielded a usable, current CRL -- verified against "+
				"the CA bundle, unexpired, and newer than or equal to the one published -- or 0 if it "+
				"never has. Exported for every configured entry from startup, so 0 means the "+
				"entry has never yielded one and absence means it is not configured. A transfer "+
				"that succeeded but delivered nothing usable does not advance it, nor does a round "+
				"refused for making the published upstream chain larger than 4 MiB, nor one whose "+
				"merge failed on the lock or storage.",
			[]string{"url"}, nil),
		crlChainFetchFailures: prometheus.NewDesc(
			prometheus.BuildFQName(namespace, "crl_chain", "fetch_failures_total"),
			"Total fetch rounds in which a crl_chain.urls entry did not yield a usable, current "+
				"CRL: a transport or HTTP failure, a response that is not exactly one CRL, one over "+
				"4 MiB as received, a CRL over 4 MiB as PEM, a CRL no certificate in the CA bundle "+
				"signed, a delta or IDP-scoped CRL, one older than the CRL already published, an "+
				"expired one, or the CA certificate's own CRL; or, in a round whose CRLs together "+
				"would push the published upstream chain past 4 MiB, every entry that would "+
				"otherwise have succeeded. The log line names the reason. A merge that fails on the "+
				"lock or storage counts in openvoxca_crl_update_failures_total instead, not here. A "+
				"failing entry never blocks revocation or shrinks the published chain; only an "+
				"authoritative round can remove an ancestor, counted by "+
				"openvoxca_crl_chain_removed_total.",
			[]string{"url"}, nil),
		crlChainRegressed: prometheus.NewDesc(
			prometheus.BuildFQName(namespace, "crl_chain", "regressed_total"),
			"Total upstream CRLs passed over because the published chain already carried a "+
				"newer one from the same ancestor: from crl_chain.file on each evaluation, or "+
				"from a crl_chain.urls entry once per fetch round, which also counts as a fetch "+
				"failure. The published CRL is kept, so revocation is unaffected; a rising value "+
				"means the source is stale, rolled back or replayed. Check whatever refreshes "+
				"the file, or the upstream behind the URL, not the CA bundle. With several openvox-ca "+
				"replicas and mirror entries, a short burst just after an upstream republishes is a "+
				"lagging mirror and harmless; a rise that persists is not.",
			nil, nil),
		crlRevoked: prometheus.NewDesc(
			prometheus.BuildFQName(namespace, "crl", "revoked_certificates"),
			"Number of certificates currently listed in the CRL.",
			nil, nil),
		leafInfo: prometheus.NewDesc(
			prometheus.BuildFQName(namespace, "leaf_certificate", "info"),
			"One series per known (non-deleted) leaf certificate or pending request; constant value 1. "+
				"For pending requests the serial label is empty.",
			[]string{"subject", "serial", "state"}, nil),
		leafNotBefore: prometheus.NewDesc(
			prometheus.BuildFQName(namespace, "leaf_certificate", "not_before_timestamp_seconds"),
			"NotBefore (issue) time of a leaf certificate, in seconds since the Unix epoch. "+
				"Not emitted for pending requests, which have no issued certificate.",
			[]string{"subject", "serial", "state"}, nil),
		leafNotAfter: prometheus.NewDesc(
			prometheus.BuildFQName(namespace, "leaf_certificate", "not_after_timestamp_seconds"),
			"NotAfter (expiry) time of a leaf certificate, in seconds since the Unix epoch. "+
				"Not emitted for pending requests, which have no issued certificate.",
			[]string{"subject", "serial", "state"}, nil),
		leafStateCount: prometheus.NewDesc(
			prometheus.BuildFQName(namespace, "", "leaf_certificates"),
			"Number of known (non-deleted) leaf certificates by issuance state.",
			[]string{"state"}, nil),
		managedCertConfigured: prometheus.NewDesc(
			prometheus.BuildFQName(namespace, "managed_certificate", "configured"),
			"One series per configured managed certificate; constant value 1. "+
				"Published whether or not the certificate exists yet, so that an entry which "+
				"has never issued is a value rather than an absence.",
			[]string{"subject"}, nil),
		managedCertFailing: prometheus.NewDesc(
			prometheus.BuildFQName(namespace, "managed_certificate", "reconcile_failing"),
			"1 while this process's latest attempt to reconcile a configured managed certificate "+
				"failed — its store could not be read or written, its lock could not be taken, or "+
				"it could not be signed — and 0 otherwise, including before the first attempt. A "+
				"failed store write leaves the previous certificate in service, and later passes "+
				"are withheld on a backoff of up to a day, which keeps this at 1 until a write "+
				"succeeds. One series per configured entry.",
			[]string{"subject"}, nil),
	}
	for _, opt := range opts {
		opt(col)
	}
	return col
}

// Describe implements prometheus.Collector. The exporter uses an unchecked
// collector model (it emits dynamic, per-certificate label sets each scrape),
// but advertising the descriptors still lets the registry detect duplicate
// metric names at registration time.
func (c *Collector) Describe(ch chan<- *prometheus.Desc) {
	ch <- c.scrapeSuccess
	ch <- c.scrapeDuration
	ch <- c.lastSuccessAt
	ch <- c.caReady
	ch <- c.crlUpdateFailures
	ch <- c.crlSyncFailures
	ch <- c.supersedeFailures
	ch <- c.supersedePending
	ch <- c.crlCachedNumber
	if c.ocspResponder {
		ch <- c.ocspIndexSyncFailures
		ch <- c.ocspIndexSerials
	}
	ch <- c.inventoryVerifyFailures
	ch <- c.cleanFailures
	ch <- c.duplicateRefusals
	ch <- c.signingInFlight
	ch <- c.signingLimit
	ch <- c.signingShed
	ch <- c.caInfo
	ch <- c.caNotBefore
	ch <- c.caNotAfter
	ch <- c.crlNumber
	ch <- c.crlThisUpdate
	ch <- c.crlNextUpdate
	ch <- c.crlChainNextUpdate
	ch <- c.crlChainThisUpdate
	ch <- c.crlChainLastRead
	ch <- c.crlChainRefreshFailures
	ch <- c.crlChainDiscarded
	ch <- c.crlChainFetchSuccess
	ch <- c.crlChainFetchFailures
	ch <- c.crlChainRegressed
	ch <- c.crlChainRemoved
	ch <- c.crlRevoked
	ch <- c.leafInfo
	ch <- c.leafNotBefore
	ch <- c.leafNotAfter
	ch <- c.managedCertConfigured
	ch <- c.managedCertFailing
	ch <- c.leafStateCount
}

// Collect implements prometheus.Collector. It gathers a fresh snapshot of CA
// state under its own deadline and emits the corresponding metrics. A gather
// failure is reported via openvoxca_collector_scrape_success rather than
// aborting the whole /metrics response, so the Go/process/HTTP metrics still
// scrape even when storage is momentarily unavailable, and the storage-derived
// series are those of the last successful gather for up to staleSnapshotLimit.
func (c *Collector) Collect(ch chan<- prometheus.Metric) {
	ctx, cancel := context.WithTimeout(context.Background(), c.timeout)
	defer cancel()

	start := time.Now()
	snap, err := c.gather(ctx)
	duration := time.Since(start)

	ch <- prometheus.MustNewConstMetric(c.scrapeDuration, prometheus.GaugeValue, duration.Seconds())

	// These are in-process tallies of the CA's own state, independent of the
	// storage gather, so emit them even when the gather below fails — an
	// unreadable backend must not blind operators to CRL-maintenance failures,
	// nor to a replica enforcing an out-of-date revocation list. The cached CRL
	// number in particular is most worth having when storage reads are the thing
	// going wrong, since that is what makes a replica fall behind.
	ch <- prometheus.MustNewConstMetric(c.crlUpdateFailures, prometheus.CounterValue,
		float64(c.ca.CRLUpdateFailures()))
	ch <- prometheus.MustNewConstMetric(c.crlSyncFailures, prometheus.CounterValue,
		float64(c.ca.CRLSyncFailures()))
	if c.ocspResponder {
		ch <- prometheus.MustNewConstMetric(c.ocspIndexSyncFailures, prometheus.CounterValue,
			float64(c.ca.SerialIndexSyncFailures()))
		ch <- prometheus.MustNewConstMetric(c.ocspIndexSerials, prometheus.GaugeValue,
			float64(c.ca.SerialIndexSize()))
	}
	tampered, readErrors := c.ca.InventoryVerifyFailures()
	ch <- prometheus.MustNewConstMetric(c.inventoryVerifyFailures, prometheus.CounterValue,
		float64(tampered), "tampered")
	ch <- prometheus.MustNewConstMetric(c.inventoryVerifyFailures, prometheus.CounterValue,
		float64(readErrors), "read_error")
	ch <- prometheus.MustNewConstMetric(c.supersedeFailures, prometheus.CounterValue,
		float64(c.ca.SupersedeFailures()))
	for step, n := range c.ca.CleanFailures() {
		ch <- prometheus.MustNewConstMetric(c.cleanFailures, prometheus.CounterValue, float64(n), step)
	}
	for state, n := range c.ca.DuplicateRefusals() {
		ch <- prometheus.MustNewConstMetric(c.duplicateRefusals, prometheus.CounterValue, float64(n), state)
	}
	// Emitted alongside the failure counters, and for the same reason: these
	// are in-process state, so an unreadable storage backend must not blind an
	// operator to the responder shedding. The limit is emitted even when it is
	// 0 — "unbounded" is exactly the state worth being able to alert on.
	inFlight, limit := c.ca.SigningInFlight()
	ch <- prometheus.MustNewConstMetric(c.signingInFlight, prometheus.GaugeValue, float64(inFlight))
	ch <- prometheus.MustNewConstMetric(c.signingLimit, prometheus.GaugeValue, float64(limit))
	ch <- prometheus.MustNewConstMetric(c.signingShed, prometheus.CounterValue,
		float64(c.ca.SigningShedTotal()))
	if cached, ok := c.ca.CachedCRLNumber(); ok {
		num, _ := new(big.Float).SetInt(cached).Float64()
		ch <- prometheus.MustNewConstMetric(c.crlCachedNumber, prometheus.GaugeValue, num)
	}
	// Emitted whenever the feature is configured, including before the first
	// read, when it reads 0.
	//
	// Keying on first-read instead was the obvious choice and the wrong one: it
	// made the series absent both on a CA that had never opened its file and on
	// every CA in the fleet with no crl_chain.file at all. Nothing else
	// distinguishes those two -- the counters are unconditional and read 0 in
	// both -- so absent() could not be written into an alert without firing on
	// every instance that never configured the feature, and the case the series
	// was added for stayed unalertable.
	if c.ca.CRLChainFile != "" {
		var stamp float64
		if last := c.ca.CRLChainLastRead(); !last.IsZero() {
			stamp = float64(last.Unix())
		}
		ch <- prometheus.MustNewConstMetric(c.crlChainLastRead, prometheus.GaugeValue, stamp)
	}
	ch <- prometheus.MustNewConstMetric(c.crlChainRefreshFailures, prometheus.CounterValue,
		float64(c.ca.CRLChainFailures()))
	ch <- prometheus.MustNewConstMetric(c.crlChainDiscarded, prometheus.CounterValue,
		float64(c.ca.CRLChainDiscarded()))
	ch <- prometheus.MustNewConstMetric(c.crlChainRegressed, prometheus.CounterValue,
		float64(c.ca.CRLChainRegressed()))
	ch <- prometheus.MustNewConstMetric(c.crlChainRemoved, prometheus.CounterValue,
		float64(c.ca.CRLChainRemoved()))
	// Per crl_chain.urls entry, and for every configured one from startup, for
	// the reason crlChainLastRead above is exported before the file is read.
	for _, st := range c.ca.UpstreamFetchStatuses() {
		var stamp float64
		if !st.LastSuccess.IsZero() {
			stamp = float64(st.LastSuccess.Unix())
		}
		ch <- prometheus.MustNewConstMetric(c.crlChainFetchSuccess, prometheus.GaugeValue, stamp, st.URL)
		ch <- prometheus.MustNewConstMetric(c.crlChainFetchFailures, prometheus.CounterValue,
			float64(st.Failures), st.URL)
	}

	// Above the gather's error return, with the other series that read no
	// storage. This one reads configuration only, and its whole purpose is to
	// make an absence mean exactly one thing -- no managed certificate is
	// configured. Emitting it after the return would give absence a second
	// meaning, "the last gather failed", which is the ambiguity crlChainLastRead
	// above is placed here to avoid. It would also reset
	// OpenVoxCAManagedCertificateNeverIssued's `for` clock on every storage blip,
	// suppressing the alert during exactly the outages that also stop issuance.
	//
	// ManagedCerts is written once during startup, before the listener binds and
	// before this collector is ever scraped, and never mutated afterwards -- so
	// reading it here needs no lock.
	//
	// Deliberately general: one label, the subject, and nothing about where the
	// certificate is stored. The mechanism's entries carry a Load and a Save and
	// cannot say which store is behind them, and that is the right shape anyway
	// -- a second consumer of the mechanism with a different store (#326, the
	// CA's own serving certificate) needs this series to mean the same thing for
	// it as it does for a Secret.
	for i := range c.ca.ManagedCerts {
		ch <- prometheus.MustNewConstMetric(c.managedCertConfigured, prometheus.GaugeValue, 1,
			c.ca.ManagedCerts[i].Spec.Subject)
	}
	// In-process state like the counters above, and here for the same reason
	// as the configured series: a storage outage is a likely cause of the
	// failures this reports, so the gather failing must not take it away.
	for subject, failing := range c.ca.ManagedReconcileFailing() {
		ch <- prometheus.MustNewConstMetric(c.managedCertFailing, prometheus.GaugeValue,
			boolToFloat(failing), subject)
	}

	// Readiness and the CA certificate are in-process state as well, so they
	// too are emitted whatever the gather did. Below the error return they
	// dropped out with the storage series, taking the CA expiry alerts' `for`
	// clocks with them on every failed gather, for no reason: nothing here can
	// be out of date. CACert is written once during Init and not mutated
	// afterwards, so reading it after IsReady reports true is safe without
	// holding the CA lock.
	ready := c.ca.IsReady()
	ch <- prometheus.MustNewConstMetric(c.caReady, prometheus.GaugeValue, boolToFloat(ready))
	if cert := c.ca.CACert; ready && cert != nil {
		ch <- prometheus.MustNewConstMetric(c.caInfo, prometheus.GaugeValue, 1,
			cert.Subject.CommonName, serialHex(cert.SerialNumber), cert.Issuer.CommonName)
		ch <- prometheus.MustNewConstMetric(c.caNotBefore, prometheus.GaugeValue, timestamp(cert.NotBefore))
		ch <- prometheus.MustNewConstMetric(c.caNotAfter, prometheus.GaugeValue, timestamp(cert.NotAfter))
	}

	published, lastSuccess := c.settle(snap, err)
	if !lastSuccess.IsZero() {
		ch <- prometheus.MustNewConstMetric(c.lastSuccessAt, prometheus.GaugeValue, timestamp(lastSuccess))
	}
	if err != nil {
		ch <- prometheus.MustNewConstMetric(c.scrapeSuccess, prometheus.GaugeValue, 0)
		if published == nil {
			slog.Warn("Prometheus metrics scrape failed", "error", err)
			return
		}
		slog.Warn("Prometheus metrics scrape failed; republishing the last successful gather",
			"error", err, "gathered_at", lastSuccess.UTC().Format(time.RFC3339))
	} else {
		ch <- prometheus.MustNewConstMetric(c.scrapeSuccess, prometheus.GaugeValue, 1)
	}
	c.collectStored(ch, published)
}

// settle records a successful gather, or picks what a failed one republishes:
// the last successful snapshot while it is younger than staleSnapshotLimit,
// otherwise nothing. Once a snapshot is too old it is released rather than
// kept, so a long outage does not hold a fleet's worth of rows in memory to no
// purpose. lastSuccess survives that, being a fact about the past rather than
// data that can go out of date, and is zero only before the first success.
func (c *Collector) settle(snap snapshot, err error) (published *snapshot, lastSuccess time.Time) {
	now := c.now()
	c.mu.Lock()
	defer c.mu.Unlock()
	if err == nil {
		c.last, c.lastSuccess = &snap, now
		return c.last, now
	}
	if c.last != nil && now.Sub(c.lastSuccess) > staleSnapshotLimit {
		c.last = nil
	}
	return c.last, c.lastSuccess
}

// collectStored emits the series read from storage, from a snapshot that is
// either this scrape's or, after a failed gather, the last successful one.
func (c *Collector) collectStored(ch chan<- prometheus.Metric, snap *snapshot) {
	if snap.haveCRL {
		ch <- prometheus.MustNewConstMetric(c.crlNumber, prometheus.GaugeValue, snap.crlNumber)
		ch <- prometheus.MustNewConstMetric(c.crlThisUpdate, prometheus.GaugeValue, timestamp(snap.crlThisUpdate))
		ch <- prometheus.MustNewConstMetric(c.crlNextUpdate, prometheus.GaugeValue, timestamp(snap.crlNextUpdate))
		ch <- prometheus.MustNewConstMetric(c.crlRevoked, prometheus.GaugeValue, float64(snap.crlRevokedCount))
	}

	if snap.haveSupersedePending {
		ch <- prometheus.MustNewConstMetric(c.supersedePending, prometheus.GaugeValue,
			float64(snap.supersedePending))
	}

	for _, up := range snap.upstreamCRLs {
		ch <- prometheus.MustNewConstMetric(c.crlChainNextUpdate, prometheus.GaugeValue,
			timestamp(up.NextUpdate), up.Issuer)
		ch <- prometheus.MustNewConstMetric(c.crlChainThisUpdate, prometheus.GaugeValue,
			timestamp(up.ThisUpdate), up.Issuer)
	}

	stateCounts := map[string]int{stateRequested: 0, stateSigned: 0, stateRevoked: 0}
	for _, leaf := range snap.leaves {
		stateCounts[leaf.state]++
		ch <- prometheus.MustNewConstMetric(c.leafInfo, prometheus.GaugeValue, 1,
			leaf.subject, leaf.serial, leaf.state)
		if leaf.hasCert {
			ch <- prometheus.MustNewConstMetric(c.leafNotBefore, prometheus.GaugeValue,
				timestamp(leaf.notBefore), leaf.subject, leaf.serial, leaf.state)
			ch <- prometheus.MustNewConstMetric(c.leafNotAfter, prometheus.GaugeValue,
				timestamp(leaf.notAfter), leaf.subject, leaf.serial, leaf.state)
		}
	}
	for state, count := range stateCounts {
		ch <- prometheus.MustNewConstMetric(c.leafStateCount, prometheus.GaugeValue, float64(count), state)
	}
}

// leafCert is one row of the per-certificate snapshot.
type leafCert struct {
	subject   string
	serial    string
	state     string
	notBefore time.Time
	notAfter  time.Time
	hasCert   bool // false for pending requests (no issued certificate)
}

// snapshot is the immutable view of stored CA state captured by a single
// gather. Immutable matters: a failed gather republishes it, possibly from
// several concurrent scrapes at once.
type snapshot struct {
	haveCRL         bool
	crlNumber       float64
	crlThisUpdate   time.Time
	crlNextUpdate   time.Time
	crlRevokedCount int

	haveSupersedePending bool
	supersedePending     int

	// upstreamCRLs are the upstream CRLs of the published chain, one status per
	// issuer DN, each exported as a nextUpdate and a thisUpdate series. Empty on
	// a CA that issues its own root, which is the common case.
	upstreamCRLs []ca.UpstreamCRLStatus

	leaves []leafCert
}

// gather reads the CRL and every known leaf certificate from storage and
// returns them as a snapshot. It returns an error only for failures that
// prevent enumerating certificates at all (e.g. the signed-cert listing fails);
// a missing or unparseable CRL is tolerated and simply omits the CRL metrics,
// since a freshly bootstrapped CA may not have published one yet.
func (c *Collector) gather(ctx context.Context) (snapshot, error) {
	var snap snapshot

	// Parse the CRL once. The set of revoked serials drives leaf state below, so
	// we avoid CA.IsRevoked (which re-reads and re-parses each cert from storage).
	revoked := map[string]bool{}
	if crlPEM, err := c.ca.Storage.GetCRL(ctx); err == nil {
		if crl, perr := parseCRL(crlPEM); perr == nil {
			snap.haveCRL = true
			if crl.Number != nil {
				// CRL numbers can exceed float64's exact-integer range in theory;
				// in practice they are small counters, so float64 is fine and
				// keeps the metric a plain gauge.
				snap.crlNumber, _ = new(big.Float).SetInt(crl.Number).Float64()
			}
			snap.crlThisUpdate = crl.ThisUpdate
			snap.crlNextUpdate = crl.NextUpdate
			snap.crlRevokedCount = len(crl.RevokedCertificateEntries)
			for _, entry := range crl.RevokedCertificateEntries {
				revoked[serialHex(entry.SerialNumber)] = true
			}
			// From the blob already in hand, not a second read: see the
			// "parse the CRL once" note above.
			if upstream, uerr := c.ca.UpstreamCRLStatuses(crlPEM); uerr == nil {
				snap.upstreamCRLs = upstream
			} else {
				slog.Warn("Prometheus exporter: failed to read the upstream CRL chain", "error", uerr)
			}
		} else {
			slog.Warn("Prometheus exporter: failed to parse CRL", "error", perr)
		}
	}

	// Certificates awaiting delayed revocation. Absent on any CA that has never
	// recorded one, which reads as a genuine zero.
	//
	// A read *failure* omits the series rather than reporting zero, the same
	// way haveCRL omits the CRL series above. Zero is the value this gauge takes
	// when the exposure it measures is gone, so publishing it on a list nobody
	// could read would say "drained" about the one state where the list may be
	// full and the sweep stuck — and would do it while looking healthy. An
	// omitted series goes stale and is visible as such. The failure itself is
	// counted by the sweep, which meets the same error once per pass.
	if pending, perr := c.ca.PendingSupersessions(ctx); perr != nil {
		slog.Warn("Prometheus exporter: failed to read pending supersessions", "error", perr)
	} else {
		snap.supersedePending = pending
		snap.haveSupersedePending = true
	}

	// Signed certificates: enumerate the live (non-deleted) signed set. A cleaned
	// certificate is removed from this listing even though its inventory line
	// persists, which is exactly the "known (non-deleted)" set the operator wants.
	//
	// On a backend with a certificate index, the serial and validity come from
	// the index -- a listing and one read of the rows -- rather than from
	// reading and parsing each stored certificate. On a remote backend that read costs a
	// round trip per certificate, so the gather grew with the fleet until it
	// overran its budget (#435). This is the join the certificate_statuses
	// handler makes: the index answers for every subject it has a row for, and
	// the stored certificate is read only for a subject it has none for (the
	// window between writing a certificate and its row) or whose row will not
	// parse. Revocation state comes from the CRL either way, never from the row,
	// which is a projection maintained on a best-effort basis.
	//
	// What the index cannot see is a renewal in that same window: the subject
	// still has a row, the predecessor's, so its series names the predecessor
	// until the new row lands. The status API answers from the same row. Reading
	// every certificate to rule that out is the cost this exists to remove.
	//
	// The index is queried before the listing, so a certificate signed between
	// the two has no row yet and is read from storage, while one cleaned between
	// them is reported for this one scrape. Statuses lists the signed
	// certificates itself, to join its rows against them, so the listing runs
	// twice; on Redis that is a SCAN of the keyspace each time, which is still
	// far fewer round trips than a read per certificate.
	records, _, err := c.ca.Storage.CertStatuses(ctx, "")
	if err != nil {
		return snapshot{}, fmt.Errorf("reading the certificate index: %w", err)
	}
	signed, err := c.ca.Storage.ListCerts(ctx)
	if err != nil {
		return snapshot{}, fmt.Errorf("listing signed certificates: %w", err)
	}
	indexed := make(map[string]bool, len(records))
	var unparsed int
	for _, rec := range records {
		leaf, ok := leafFromRecord(rec, revoked)
		if !ok {
			unparsed++
			slog.Debug("Prometheus exporter: certificate index row does not parse, reading the certificate",
				"subject", rec.Subject, "serial", rec.Serial)
			continue
		}
		indexed[rec.Subject] = true
		snap.leaves = append(snap.leaves, leaf)
	}
	// One line per gather rather than per row: each of these costs the round
	// trip the index exists to save, and a store full of them -- a bad import,
	// say -- would otherwise slide back towards the per-certificate scan with
	// nothing but a rising scrape duration to show for it.
	if unparsed > 0 {
		slog.Warn("Prometheus exporter: certificate index rows do not parse; reading their certificates instead",
			"rows", unparsed)
	}
	seen := make(map[string]bool, len(signed))
	for _, subject := range signed {
		seen[subject] = true
		if indexed[subject] {
			continue
		}
		certPEM, err := c.ca.Storage.GetCert(ctx, subject)
		if err != nil {
			// The cert was deleted between listing and reading, or is briefly
			// unreadable; skip it rather than failing the whole scrape.
			slog.Debug("Prometheus exporter: skipping unreadable certificate", "subject", subject, "error", err)
			continue
		}
		cert, err := parseCert(certPEM)
		if err != nil {
			slog.Warn("Prometheus exporter: skipping unparseable certificate", "subject", subject, "error", err)
			continue
		}
		serial := serialHex(cert.SerialNumber)
		snap.leaves = append(snap.leaves, leafCert{
			subject:   subject,
			serial:    serial,
			state:     leafState(serial, revoked),
			notBefore: cert.NotBefore,
			notAfter:  cert.NotAfter,
			hasCert:   true,
		})
	}

	// Pending requests: CSRs without a corresponding signed certificate. These
	// carry no issued cert, so only the info/count series describe them.
	pending, err := c.ca.Storage.ListCSRs(ctx)
	if err != nil {
		return snapshot{}, fmt.Errorf("listing certificate requests: %w", err)
	}
	for _, subject := range pending {
		if seen[subject] {
			continue
		}
		snap.leaves = append(snap.leaves, leafCert{
			subject: subject,
			state:   stateRequested,
		})
	}

	return snap, nil
}

// leafFromRecord builds a leaf from a certificate index row. The row's serial
// is stored verbatim as issued, so a row carried over from OpenVox Server's
// inventory may spell it "0x0002", zero-padded and prefixed. NormaliseSerial
// renders it as serialHex renders a parsed certificate's: the series must
// carry the same labels whichever path produced them. Inventory timestamps
// have whole-second precision, which is all an X.509 validity time has, so the
// values match as well. ok is false for a row that does not parse, whose
// subject the caller then reads from the stored certificate instead.
func leafFromRecord(rec storage.CertRecord, revoked map[string]bool) (leafCert, bool) {
	serial, err := storage.NormaliseSerial(rec.Serial)
	if err != nil {
		return leafCert{}, false
	}
	notBefore, err := time.Parse(storage.InventoryTimeFormat, rec.NotBefore)
	if err != nil {
		return leafCert{}, false
	}
	notAfter, err := time.Parse(storage.InventoryTimeFormat, rec.NotAfter)
	if err != nil {
		return leafCert{}, false
	}
	return leafCert{
		subject:   rec.Subject,
		serial:    serial,
		state:     leafState(serial, revoked),
		notBefore: notBefore,
		notAfter:  notAfter,
		hasCert:   true,
	}, true
}

// leafState derives an issued certificate's state from the CRL's serials.
func leafState(serial string, revoked map[string]bool) string {
	if revoked[serial] {
		return stateRevoked
	}
	return stateSigned
}

// parseCert decodes a PEM-encoded X.509 certificate.
func parseCert(pemData []byte) (*x509.Certificate, error) {
	block, _ := pem.Decode(pemData)
	if block == nil {
		return nil, fmt.Errorf("no PEM block found")
	}
	return x509.ParseCertificate(block.Bytes)
}

// parseCRL decodes a PEM-encoded X.509 CRL, taking the first block.
//
// The cache reads whichever block this CA signed most recently (ca.selectOwnCRL)
// rather than block 0, so openvoxca_crl_number and openvoxca_crl_cached_number
// agree only while block 0 is that block — which it is on any CA whose chain was
// written by import or a re-sign, both of which put ours first. On a
// hand-assembled blob that leads with an ancestor the two describe different
// issuers, and the mixin's lag alert would read the difference as a lag. Startup
// warns about exactly that blob and every write path refuses it, so it is a
// state to repair rather than one to monitor: see docs/metrics.md.
func parseCRL(pemData []byte) (*x509.RevocationList, error) {
	block, _ := pem.Decode(pemData)
	if block == nil {
		return nil, fmt.Errorf("no PEM block found")
	}
	return x509.ParseRevocationList(block.Bytes)
}

// serialHex formats a serial number as uppercase hexadecimal without leading
// zeros, matching the representation used in the CA's inventory file and CRL so
// that labels line up with the operator's other tooling.
func serialHex(n *big.Int) string {
	return fmt.Sprintf("%X", n)
}

// timestamp renders t as fractional seconds since the Unix epoch, the
// convention for Prometheus *_timestamp_seconds gauges. A zero time yields 0.
func timestamp(t time.Time) float64 {
	if t.IsZero() {
		return 0
	}
	return float64(t.UnixNano()) / 1e9
}

func boolToFloat(b bool) float64 {
	if b {
		return 1
	}
	return 0
}
