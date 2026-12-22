// Copyright (C) 2026 Trevor Vaughan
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

package ca

import (
	"context"
	"crypto"
	"crypto/x509"
	"crypto/x509/pkix"
	"sync"
	"sync/atomic"
	"time"

	"github.com/voxpupuli/vx-cadno/internal/storage"
)

// CASubjectConfig holds optional X.509 subject fields for a bootstrapped CA
// certificate. Zero fields use defaults; CommonName in the signed cert is
// always derived from Hostname as "Puppet CA: <hostname>" unless overridden
// by the Org/OrgUnit/Country/Locality/Province fields below.
type CASubjectConfig struct {
	Org      string
	OrgUnit  string
	Country  string
	Locality string
	Province string
}

// CASubjectName builds the X.509 subject DN for this CA's own certificate.
//
// It is exported and used from two places that MUST agree: bootstrapCA, which
// self-signs a certificate carrying this DN, and the certificate signing
// request emitted for an external parent to sign. A CSR whose subject differs
// from the DN the CA would otherwise use produces an intermediate certificate
// issued for the wrong name — discovered only after a third party has signed
// it, which is expensive to undo. Keeping one builder makes the two
// structurally incapable of disagreeing.
func CASubjectName(hostname string, cfg CASubjectConfig) pkix.Name {
	subject := pkix.Name{
		CommonName: "Puppet CA: " + hostname,
	}
	if cfg.Org != "" {
		subject.Organization = []string{cfg.Org}
	}
	if cfg.OrgUnit != "" {
		subject.OrganizationalUnit = []string{cfg.OrgUnit}
	}
	if cfg.Country != "" {
		subject.Country = []string{cfg.Country}
	}
	if cfg.Locality != "" {
		subject.Locality = []string{cfg.Locality}
	}
	if cfg.Province != "" {
		subject.Province = []string{cfg.Province}
	}
	return subject
}

type CA struct {
	Storage        *storage.StorageService
	CACert         *x509.Certificate
	CAKey          crypto.Signer
	AutosignConfig AutosignConfig
	Hostname       string

	// CAKeyConfig controls the algorithm and key size used when bootstrapping a
	// new CA certificate. Either half may be zero; see resolveKeyConfig. The
	// zero value uses DefaultCAKeyConfig (RSA 4096). Ignored when a CA already
	// exists on disk.
	CAKeyConfig KeyConfig

	// LeafKeyConfig controls the algorithm and key size for server-side
	// generated leaf certificates (Generate). Either half may be zero; see
	// resolveKeyConfig. The zero value uses DefaultLeafKeyConfig (RSA 2048).
	LeafKeyConfig KeyConfig

	// CASubject holds optional subject DN fields for a bootstrapped CA
	// certificate. Ignored when a CA already exists on disk.
	CASubject CASubjectConfig

	// CAPathLength sets the BasicConstraints pathLenConstraint on a bootstrapped
	// CA certificate. -1 (the default) means no constraint (unconstrained). 0
	// means no intermediate CAs are allowed. N > 0 means up to N levels of
	// intermediate CAs. Ignored when a CA already exists on disk.
	CAPathLength int

	// CAValidityDays overrides the default CA certificate lifetime when
	// bootstrapping a new CA. Zero uses the built-in default (~5 years).
	// Ignored when a CA already exists on disk.
	CAValidityDays int

	// LeafValidityDays overrides the default leaf certificate lifetime used
	// when signing CSRs and generating server-side key pairs. Zero uses the
	// built-in default (~5 years). A per-request cert_ttl always takes
	// precedence over this value.
	LeafValidityDays int

	// IssueClock, when non-nil, is the clock issuance reads instead of the
	// wall clock: a new leaf's validity starts from it, and it decides whether
	// the CA certificate has expired. Nothing else in the CA reads it. The API
	// contract spec pins it to the moment its recorded store was captured, so
	// the replay answers the same whatever today's date. Set it before the CA
	// issues anything.
	IssueClock func() time.Time

	// OCSPURLs, when non-nil, causes newly issued certs to embed an AIA
	// extension pointing at the OCSP responder. Set before calling Init().
	OCSPURLs []string

	// CRLURLs, when non-nil, causes newly issued certs to embed a CRL
	// Distribution Points extension (RFC 5280 §4.2.1.13) so that verifiers
	// can automatically retrieve the CRL. Set before calling Init().
	CRLURLs []string

	// CRLValidityDays overrides the default CRL validity window. Zero uses the
	// built-in default (30 days).
	CRLValidityDays int

	// KeyPassphrase configures how the CA private key is encrypted at rest.
	// When set, the key is stored as an encrypted PEM (AES-256-GCM + Argon2id).
	// When nil/zero, keys are stored as unencrypted PEM (backward compatible).
	KeyPassphrase KeyPassphraseConfig

	// EncryptCAKey controls whether the CA key is encrypted at rest.
	// When true, the key is encrypted using the resolved passphrase.
	EncryptCAKey bool

	// PromoteCNToSAN, when true (the default), adds the CSR's Common Name as a
	// DNS Subject Alternative Name when the CSR carries no DNS SAN, whatever IP,
	// email or URI SANs it carries. RFC 2818 §3.1 deprecated CN-based hostname
	// verification in favour of the SAN extension; modern TLS clients (Go
	// stdlib, Chrome, etc.) ignore the CN entirely. Set to false only when
	// issuing certificates to legacy clients that cannot handle the SAN
	// extension.
	PromoteCNToSAN bool

	// AllowSubjectAltNames, when true, lets a submitted CSR request Subject
	// Alternative Names of its own. When false (the default), a CSR carrying any
	// SAN other than a lone DNS entry equal to its own certname is refused at
	// signing time rather than being trimmed or honoured.
	//
	// SECURITY: TLS peers match the name they dialled against the SAN set, not
	// the Common Name, so an unconstrained SAN request is a request to be
	// somebody else. A node autosigned as web01 asking for
	// DNS:puppet.example.com would otherwise be handed a certificate that
	// impersonates the CA server to everything trusting this PKI. Defaults to
	// false to match OpenVox Server's own allow-subject-alt-names, which an
	// operator arriving from Puppet Server expects to exist and to be off.
	// NIST 800-53: AC-6 (Least Privilege), IA-5(2) (PKI-Based Authentication)
	//
	// It covers all four SAN kinds crypto/x509 parses (DNS, IP, email, URI),
	// which are the four a signed CSR carries onto its certificate: with this
	// set to true each is issued as requested, as OpenVox Server issues them.
	//
	// The boundary is where the names come from, not the caller: this governs
	// names carried on a submitted certificate request, wherever it arrives
	// from. A renewal, re-key included, takes its names from the certificate it
	// renews and only the key from its CSR, so it is not gated. Minting reaches
	// issueLeafLocked directly, never through signWithDuration, so it is not
	// gated: one direct caller, GenerateWithOptions, which Generate delegates to
	// -- issuanceseam_test.go pins that caller set. Both entry points into it
	// take names an administrator supplied. The offline `vx-cadno generate --dns` takes its names from an
	// operator on the CA host; POST /generate/{subject}?dns= takes them from a
	// query string, and *is* a request, admitted by lookupTier's tierAdminOnly
	// default. Both mint from names an administrator supplied directly rather
	// than from an agent's CSR, which is the distinction that makes the
	// exemption safe -- not the fact that one of them is offline.
	AllowSubjectAltNames bool

	// AllowDuplicateCerts, when true, accepts a submitted CSR whatever the
	// subject already holds: a pending CSR is overwritten, and a signed or
	// revoked certificate is left in place until the new request is signed
	// over it. When false (the default), SaveRequest refuses the submission
	// with a DuplicateCertError instead, and the subject must be cleaned before
	// it can enrol again.
	//
	// This is OpenVox Server's allow-duplicate-certs, with its default and its
	// semantics: nothing is revoked or deleted on the way in, so a certificate
	// replaced this way stays valid until it is revoked or expires.
	AllowDuplicateCerts bool

	// StatusFingerprintAlgorithms are the digests, besides SHA-256, that the
	// status API reports fingerprints in: status_fingerprint_algorithms, as
	// ParseFingerprintAlgorithms returns it. The certificate index projection
	// stores a fingerprint in each, and the startup repair pass adds any a
	// stored projection lacks. Empty (the default) means SHA-256 only.
	StatusFingerprintAlgorithms []FingerprintAlgorithm

	// NoBootstrap makes Init refuse to create a new CA when none is found,
	// rather than bootstrapping one. For tools that operate on an existing CA
	// and have nothing sensible to do without it: minting a fresh root because
	// a path was mistyped is far worse than an error, since the operator ends
	// up with certificates nobody trusts and no obvious sign of why.
	//
	// This is a backstop, not a read-only mode. Init writes before it reaches
	// the bootstrap decision — EnsureDirs, InitHMAC (which regenerates the
	// inventory HMAC key if the stored one is the wrong length), and the CRL
	// seeding on the load path — so a caller that must not touch storage at all
	// has to check before calling Init, not rely on this.
	NoBootstrap bool

	// RevokeOnAutoRenew, when true (the default), revokes the certificate
	// being replaced by a same-key renewal -- AutoRenew (the empty-body
	// /certificate_renewal path), and RenewStored when it is given no CSR --
	// once its successor is safely signed and stored, so only the newest
	// serial for a subject is ever valid. OpenVox Server's own Clojure CA
	// does not do this — both the old and new certs (same key) stay valid
	// until the old one naturally expires. Set to false to match that
	// behaviour exactly. This does not affect a re-key (Renew, or RenewStored
	// with a CSR), which always retires the certificate it replaces.
	//
	// It is a whether, not a when: SupersedeAfter decides how long the
	// replaced certificate stays valid before the revocation lands.
	RevokeOnAutoRenew bool

	// SupersedeAfter delays the revocation of a certificate a renewal has
	// replaced by this long, instead of revoking it in the renewal call. The
	// replaced serial is recorded on a durable, cross-subject list and a
	// periodic sweep (ReconcileSuperseded) revokes it once the delay elapses.
	//
	// Zero is the behaviour that predates the list: the replaced certificate is
	// revoked immediately, inside the renewal, and nothing is recorded. It is
	// this type's zero value, so a CA constructed without setting it — the
	// offline commands and vx-cadno-ctl — retires immediately, which is the
	// right default for a deliberate operator action at a terminal.
	//
	// It is *not* what the server does: `vx-cadno` sets this from
	// superseded_cert_revoke_after_sec, which defaults to 24h, so an ordinary
	// deployment grants a window. The two differ deliberately: a fleet renewing
	// on a timer needs the overlap, and an operator revoking by hand does not.
	//
	// A positive value is a deliberate weakening of that: for the length of the
	// window the replaced certificate — and, on the CSR-based re-key path, the
	// replaced *private key* — remains a credential this CA accepts. It buys
	// the overlap a fleet needs to pick up a replacement without a gap, which is
	// what makes a renewal safe to perform on a certificate other parties are
	// actively verifying. Set it no longer than that pickup takes.
	//
	// It applies to every renewal path: the CSR-based Renew, AutoRenew subject
	// to RevokeOnAutoRenew, and RenewStored, which follows whichever of those
	// two its request matches. RevokeOnAutoRenew still decides whether a
	// same-key renewal retires its predecessor at all; this decides when.
	SupersedeAfter time.Duration

	// ManagedCerts are the named leaves this CA keeps alive: it issues each
	// one, renews it on a loop, and supersedes its predecessor with a delay.
	// Empty (the zero value) means the mechanism is entirely dormant -- no
	// goroutine, no storage key, no behaviour change of any kind.
	//
	// The server sets this at startup from `managed_certs`, in
	// attachManagedCerts, and, when serving_cert is configured, puts the CA's
	// own serving certificate first (cmd/vx-cadno/main.go), before it starts
	// its background jobs -- and whether it is empty is what decides that the
	// reconcile job runs at all. ReconcileManaged reads the slice on every pass
	// and does not expect it to change underneath it.
	//
	// Note that a managed certificate's predecessor is retired according to
	// SupersedeAfter, whose zero value revokes immediately -- so a CA that
	// reconciles managed certificates without setting it retires each one
	// inline, with no overlap for relying parties.
	ManagedCerts []ManagedCert

	// LeafBackdate is how far before the moment of issuance a leaf
	// certificate's NotBefore is set, so a verifier whose clock is behind this
	// one still accepts a certificate just signed. Zero uses the built-in
	// default (5 minutes).
	//
	// It is a tolerance for clock skew, not a margin for a broken fleet: a
	// client further out than this refuses a certificate the CA signed a moment
	// ago as not yet valid, and keeps refusing until its clock is fixed. Raise
	// it only for a fleet that cannot run NTP.
	//
	// It applies to every leaf this CA issues -- from a CSR, generated, renewed
	// or managed -- not only to managed ones. It does NOT reach the CA's own
	// certificate, which bootstrapCA backdates a fixed 24 hours.
	LeafBackdate time.Duration

	// ExternalSigner, when non-nil, is used instead of loading the CA private
	// key from disk. This enables key isolation: the private key lives in a
	// separate process and signing requests are proxied over IPC.
	// Set before calling Init(). When set, Init() skips key file loading and
	// the key-cert match verification (the signer process verifies this).
	ExternalSigner crypto.Signer

	// KeyProvider, when non-nil, is consulted instead of the local PEM-file
	// logic (loadCAKeyFromDisk/generateKey/SaveCAKey) for loading or
	// bootstrapping the CA's private key — e.g. internal/signer/openbao's
	// OpenBao Transit-backed provider. Set before calling Init(), only in
	// the process that actually holds/reaches the key (the isolated signer
	// child, or the single-process role); mutually exclusive with
	// ExternalSigner, which is used by the frontend instead. See
	// keyprovider.go.
	KeyProvider KeyProvider

	// SigningConcurrency caps how many CA-key signatures may be in flight at
	// once, across issuance, CRL re-signing and the OCSP responder together.
	// Zero (the type's zero value) means unbounded. Set before calling Init(),
	// which is what sizes the bound.
	//
	// The cap is shared deliberately: there is one key, and what needs bounding
	// is the load on whatever holds it, not the load on any one endpoint. The
	// two halves behave differently under it, which is the substance rather
	// than a detail — issuance and CRL work waits for a slot, the OCSP
	// responder sheds. See signbound.go for why, and
	// docs/development/locking.md for what it does and does not protect.
	//
	// The right size is a property of the deployment's signer: an in-process
	// software key, an isolated signer over IPC and an OpenBao Transit key have
	// very different concurrency envelopes. The `vx-cadno` server resolves an
	// unset ca_signing_concurrency to a ceiling that is safe rather than tuned;
	// an operator running a remote signer should lower it to that signer's
	// capacity.
	SigningConcurrency int

	// signSlots is the signing bound itself: a token per permitted concurrent
	// signature. Nil means unbounded, which is what every helper in
	// signbound.go checks for, so a CA that never had Init called — or one
	// configured with a non-positive limit — signs exactly as it did before the
	// bound existed. Sized by initSigningBound.
	signSlots chan struct{}

	// autosignSlots bounds how many autosign executables this CA runs at once:
	// a token per run, autosignConcurrency of them, made by New. Nil means
	// unbounded, as for signSlots. See acquireAutosignSlot.
	autosignSlots chan struct{}

	// sweep sizes the steps the background sweeps take the CRL lock in. The
	// zero value means the defaults; specs override it, as they do signWait.
	// See crlyield.go.
	sweep sweepTuning

	// signWait is how long acquireSigningSlotOrShed waits for a slot before
	// shedding. Set to ocspSigningWait by initSigningBound; overridden in tests
	// so a spec that must observe a shed does not spend a real second doing it,
	// the same seam destructiveOpTracker's now() provides in internal/api.
	signWait time.Duration

	serialIndex map[string]string // uppercase hex serial (no leading zeros) → subject; protected by mu
	// ocspCache is keyed by the same serial and the hash the request used (see
	// ocspCacheKey). Evict through evictOCSPLocked, which drops every hash's
	// entry for a serial. Protected by mu.
	ocspCache map[ocspCacheKey]ocspCacheEntry
	cachedCRL *x509.RevocationList // in-memory CRL for auth checks; protected by mu
	// saveBackoff rate-limits managed-certificate passes whose store keeps
	// refusing writes -- see skipForSaveBackoff.
	saveBackoff managedSaveBackoff
	// reconcileState records whether each managed certificate's latest pass
	// failed -- see ManagedReconcileFailing.
	reconcileState managedReconcileState

	mu sync.RWMutex

	// serialIndexEpoch counts in-process mutations of serialIndex (issuance and
	// cleanup, via indexSerialLocked/unindexSerialLocked). SyncSerialIndex
	// samples it before its storage read and again after taking the lock, so it
	// can tell whether the inventory it read is still a complete account of
	// what this process knows. Protected by mu; not atomic, because every
	// reader and writer holds the lock anyway and an atomic would suggest
	// otherwise.
	serialIndexEpoch uint64

	// serialIndexRemovalEpoch counts serials leaving serialIndex, by any route:
	// a local prune via unindexSerialLocked, or a sync pass applying a removal
	// storage has already made. It gates the *addition* half of a reconcile,
	// where serialIndexEpoch gates the removal half.
	//
	// Two counters rather than one because the two halves fail in opposite
	// directions. A pass that races an issuance must still add — that is the
	// common case and the whole point of the job. A pass that races a *removal*
	// must not add, because the serials it read are no longer all live and it
	// cannot tell which. One counter cannot express both: gating additions on
	// serialIndexEpoch would make every issuance defer the additions it exists
	// to deliver. Protected by mu.
	serialIndexRemovalEpoch uint64

	// serialIndexSyncFailures counts failures to refresh the OCSP serial index
	// from the inventory (see SyncSerialIndex): an unreadable inventory, or on a
	// blob backend one whose HMAC no longer verifies. While it rises, this
	// replica's OCSP responder answers `unknown` for any certificate signed
	// elsewhere since the last successful pass — not a revocation bypass, but a
	// verifier that hard-fails on `unknown` sees one replica reject what the
	// others accept. Exposed via the metrics exporter
	// (vx_cadno_ocsp_index_sync_failures_total) for alerting.
	serialIndexSyncFailures atomic.Uint64

	// inventoryVerifyTampered and inventoryVerifyReadErrors count failed
	// passes of the periodic inventory verification (see VerifyInventory): an
	// integrity value that no longer matches, and an inventory that could not
	// be read at all. Kept apart because only the first is a tamper signal.
	// Exposed as vx_cadno_inventory_verify_failures_total{reason}.
	inventoryVerifyTampered   atomic.Uint64
	inventoryVerifyReadErrors atomic.Uint64

	// crlUpdateFailures counts failures to amend the CRL: a CRL that could not
	// be re-signed, written or read, on any of the eight paths that write one
	// (revoke by subject, revoke by serial, cleanup, reissue, the background
	// refresh, the superseded sweep, the crl_chain.file refresh and the
	// crl_chain.urls merge) — the read half centrally, in readStoredCRL, which
	// every path that re-signs reaches, and which is what makes this cover all
	// eight — plus, on the merge and the crl_chain.file paths, a CA bundle that
	// cannot be read or a published chain that cannot be decoded, and on the
	// revoke paths only, a bad serial, an inventory entry Clean could not add or
	// a failed inventory read while resolving the subject's serial. That last
	// one is how a revocation which
	// merely queued past LockTimeout lands here on the single-node backends,
	// where the spent deadline is not spotted until the read; one refused at a
	// lock acquisition fails earlier and is not counted — every backend's
	// cross-node acquisition, and on the single-node ones a wait for another
	// process on the same host. See docs/metrics.md.
	// Some callers treat these as fatal and return the error; others — notably
	// the best-effort revoke of a superseded certificate on renewal — swallow
	// it so the primary operation still succeeds. Either way a rising count
	// means the CRL is not being maintained and, for revocations, that a
	// superseded certificate may still be a valid credential. Exposed via the
	// metrics exporter (vx_cadno_crl_update_failures_total) for alerting.
	crlUpdateFailures atomic.Uint64

	// ready is set once CACert and CAKey are both loaded, so IsReady can answer
	// without c.mu. Neither is ever cleared once set, so it only goes from
	// false to true; see markReadyLocked.
	ready atomic.Bool

	// crlSyncFailures counts failures to refresh the in-memory CRL from storage
	// (see SyncCRLCache): an unreadable or unparseable stored CRL, or one this
	// CA did not sign. Distinct from crlUpdateFailures, which counts failures to
	// *amend* the CRL — this one is about a replica falling behind an amendment
	// some other replica made. While it rises, this process is deciding
	// revocation from a CRL that may predate a revocation elsewhere in the
	// fleet, so a certificate revoked there may still be admitted here. Exposed
	// via the metrics exporter (vx_cadno_crl_sync_failures_total) for alerting.
	crlSyncFailures atomic.Uint64

	// supersedeFailures counts failures to retire a certificate a renewal or a
	// managed certificate's reissue replaced: an immediate revocation that did
	// not happen, whatever stopped it, including the revocation of a
	// certificate a managed reissue signed and could not store, a supersession
	// the renewal path could not record, a pending-revocation list that could not be read or parsed, a
	// sweep pass that could not take the CRL lock or write the list back, and
	// each pass that left an entry unrevoked or discarded one whose serial it
	// could never revoke. A pass counts once however many entries it failed on.
	// Distinct from crlUpdateFailures, which counts failures to amend the CRL —
	// an entry can be lost here without the CRL ever being touched, and an
	// immediate revocation counts in both when it reached the CRL work. While
	// it rises, a certificate that was replaced may still be a valid
	// credential, and nothing else records that it should not be. Exposed via
	// the metrics exporter (vx_cadno_supersede_failures_total) for alerting.
	supersedeFailures atomic.Uint64

	// cleanFailures counts the steps of a Clean that failed, one counter per
	// step: the revocation, deleting the certificate and deleting the CSR.
	// Each fails the Clean, leaving what a retry needs: the certificate when it
	// was not revoked, or the blob that was not deleted, which keeps the subject
	// from enrolling again. The revocation is counted here whatever
	// stopped it, including what crlUpdateFailures leaves out: a stored file that
	// is not a certificate, or one the CA certificate did not sign.
	// Exposed as vx_cadno_clean_failures_total{step}.
	cleanFailures struct{ revoke, deleteCert, deleteCSR atomic.Uint64 }

	// duplicateRefusals counts CSRs SaveRequest refused because the subject
	// already held a pending CSR, a signed certificate or a revoked one, by
	// which. Exposed as vx_cadno_csr_duplicate_refusals_total{state}.
	duplicateRefusals struct{ requested, signed, revoked atomic.Uint64 }

	// Four counters, because their remedies differ: crlChainFailures points at
	// the file itself, crlChainDiscarded at the CA bundle (or at a source
	// serving a delta or IDP-scoped CRL where a full one belongs),
	// crlChainRegressed at whatever writes the file or the upstream behind a
	// URL, and crlChainRemoved at the configured source or the bundle, being
	// the one with more than one cause. (The file's *mount* is a fifth
	// question, and it is crlChainLastRead below, a gauge rather than a
	// counter, because "never opened" is a state and not an event.)
	//
	// crlChainRemoved is the one with several causes, because it is named for an
	// outcome rather than a fault: an ancestor's CRL stops being published
	// because the file stopped listing it, because an authoritative
	// crl_chain.urls round no longer served it, or because the ancestor's
	// certificate left the CA bundle and nothing signs its CRL any more. The
	// last points at the bundle, like crlChainDiscarded, so an incomplete
	// bundle can move both at once -- discarded for the file's copy, removed for
	// the published one. The log line names which fired.
	//
	// The crl_chain.urls cause needs an authoritative round -- complete, every
	// entry fetched over https:// or file:///, none serving this CA's own CRL,
	// each naming a different ancestor -- and points at the URL list. See
	// planUpstreamMerge in crlchainfetch.go.
	//
	// Three of the four are per *evaluation*, not per pass: crl_chain.file is
	// evaluated on every CRL amendment as well as on each refresh pass, so on a
	// busy CA they track revocation rate rather than the number of bad CRLs in
	// the file. crlChainFailures counts the whole file once per evaluation.
	// crlChainDiscarded and crlChainRegressed count once per CRL per evaluation.
	// All three describe what the file currently *holds*, which is a standing
	// condition worth re-counting for as long as it stands. With crl_chain.urls
	// in place of the file, crlChainDiscarded and crlChainRegressed count once
	// per entry per fetch round instead (crlChainFailures, being about the file,
	// does not move), and the rounds after a failed one come sooner than the
	// interval, on the fetch job's backoff.
	//
	// crlChainRemoved is the exception, because it reports a transition rather
	// than a standing condition: an ancestor that is published and is about to
	// stop being. It deduplicates by *ancestor* -- its main arm keys on the
	// signing certificate, its bundle-attribution arm on the issuer DN, because
	// there is no signer left to key on -- and it counts only on the pass that
	// publishes. RefreshCRLChainFile evaluates twice per rewrite, once to decide
	// and once inside reissueCRLLocked to build what it publishes, and the
	// ancestor is still in the published chain both times; counting on both made
	// one lost ancestor read as 2. See upstreamPass in crlchainfile.go.
	//
	// Do not assume an ordering between them. An unreadable or unparseable file
	// increments crlChainFailures alone, because upstreamCRLs returns before the
	// per-CRL loops are reached.
	//
	// What an alert window can be sized against is the floor they share: a quiet
	// CA evaluates the file once per crl_chain.refresh_interval_sec. See
	// mixin/config.libsonnet, which says the same thing.
	//
	// crlChainFailures counts refresh passes that could not publish the upstream
	// chain at all -- unreadable, unparseable, truncated or oversized. The
	// published chain is left alone and the next pass retries.
	//
	// crlChainDiscarded counts upstream CRLs dropped because nothing in the CA
	// bundle signed them, or because they are a delta CRL or carry an issuing
	// distribution point and so are not their issuer's full list. With
	// crl_chain.file this is the case where the chain quietly *shrinks*: the
	// file is authoritative, so a CRL the operator put there and this CA would
	// not accept simply stops being published. With crl_chain.urls it cannot
	// shrink anything: an entry that yields such a CRL makes the round partial,
	// and a partial round only updates.
	//
	// crlChainRegressed counts upstream CRLs -- from crl_chain.file or a
	// crl_chain.urls entry -- that were older than the one already published for
	// the same ancestor, and so were not used -- see monotonicUpstream and
	// planUpstreamMerge. It is deliberately not folded into crlChainDiscarded:
	// the two have opposite remedies. An unsigned discard means the CA bundle is
	// missing an ancestor, so the operator checks the bundle; a regression means
	// the source itself is stale, rolled back or replayed, so the operator checks
	// whatever writes the file, or the upstream behind the URL. One counter
	// would have sent a paged responder to verify a bundle that was already
	// complete. A partial-scope discard is the exception within the counter:
	// its remedy is the source too, pointed at the issuer's full CRL rather than
	// a delta or scoped one. The log line says which of the two it was.
	//
	// crlChainRemoved counts ancestors whose published CRL has been dropped from
	// the chain: the file stopped listing them, an authoritative crl_chain.urls
	// round stopped serving them, or their certificate left the CA bundle so
	// nothing signs that CRL any more. Honoured rather than
	// refused, unrecoverable here, and a `cat` glob that matched one file fewer
	// produces the first just as readily as a deliberate removal does. It
	// overlaps crlChainDiscarded rather than being distinct from it: an
	// incomplete bundle moves both, discarded for the copy the file carries and
	// removed for the copy already published.
	//
	// Surfaced as vx_cadno_crl_chain_refresh_failures_total,
	// vx_cadno_crl_chain_discarded_total, vx_cadno_crl_chain_regressed_total and
	// vx_cadno_crl_chain_removed_total.
	crlChainFailures  atomic.Uint64
	crlChainDiscarded atomic.Uint64
	crlChainRegressed atomic.Uint64
	crlChainRemoved   atomic.Uint64

	// crlChainLastRead is the Unix time of the last successful read of
	// crl_chain.file, or zero if it has never been read.
	//
	// It exists for the case the counters cannot reach: an absent file is
	// deliberately not a failure -- it makes no statement -- so a crl_chain.file
	// pointing at a path that never mounted leaves every counter at zero and
	// every series flat and healthy while the ancestors age out. This series
	// stays at zero, which is the signal.
	//
	// It does *not* detect a subPath mount, and an earlier revision of this
	// comment wrongly claimed it did. A subPath mount is read successfully
	// forever, so the stamp advances every cycle exactly as it does on a healthy
	// file; the two are indistinguishable here. What catches a frozen mount is
	// the upstream CRL's own nextUpdate marching towards expiry --
	// VxCadnoUpstreamCRLExpiringSoon firing on a CA that has crl_chain.file
	// configured *is* the subPath signature.
	crlChainLastRead atomic.Int64

	// CRLChainFile is a PEM bundle of upstream CRLs merged into the published
	// chain. Empty disables the feature, which is the whole of it for a CA that
	// issues its own root. Every CRL in the file is signature-verified against
	// the stored CA bundle before it is published — see upstreamCRLs.
	CRLChainFile string

	// crlChainURLs are the crl_chain.urls entries, set through
	// SetCRLChainURLs, which also creates upstreamFetch. Unexported, unlike
	// CRLChainFile beside it, so that the setter is the only way in: the two
	// must be set together. Both are written once while the CA is configured
	// and only read afterwards, so neither needs a lock; the per-entry values
	// inside are atomics.
	crlChainURLs  []string
	upstreamFetch map[string]*upstreamFetchStatus

	// upstreamHeld holds readiness until a crl_chain.urls round stores an
	// upstream CRL, when HoldReadinessForUpstreamChain found none stored.
	upstreamHeld atomic.Bool

	// signingShed counts OCSP responses refused because the CA-key signing
	// bound was full for longer than ocspSigningWait. Only the OCSP path can
	// raise it; issuance and CRL re-signing queue rather than shed, so they
	// never appear here however long they waited.
	//
	// A rising value is the bound working, not a fault — but it is the only
	// signal that distinguishes "this deployment never approaches its limit"
	// from "this deployment is refusing revocation-status answers continuously",
	// and those want very different responses from an operator. Exposed via the
	// metrics exporter (vx_cadno_ca_signing_shed_total) for alerting.
	signingShed atomic.Uint64

	// crlNotify carries a coalesced signal each time the CRL is re-signed (see
	// signCRLLocked). It is buffered to depth 1 and written non-blockingly, so a
	// burst of revocations collapses to a single pending notification and an
	// absent consumer never blocks signing. Consume it via CRLUpdated().
	crlNotify chan struct{}

	// plaintextKeyWarning makes loadCAKeyFromDisk's warning about a plaintext
	// key under EncryptCAKey once per CA rather than once per load: Init loads
	// the key a second time, inside the bootstrap lock, when its first attempt
	// fails for want of a certificate.
	plaintextKeyWarning sync.Once
}

func New(s *storage.StorageService, autosignCfg AutosignConfig, hostname string) *CA {
	return &CA{
		Storage:        s,
		AutosignConfig: autosignCfg,
		Hostname:       hostname,
		CAPathLength:   -1,   // unconstrained by default
		PromoteCNToSAN: true, // on by default; RFC 2818 deprecates CN-only certs
		// AllowSubjectAltNames is deliberately left false: a CSR may not name
		// itself anything it likes. See the field's comment.
		// AllowDuplicateCerts is likewise left false, matching OpenVox Server.
		RevokeOnAutoRenew: true, // on by default; only the newest serial should be valid
		serialIndex:       make(map[string]string),
		ocspCache:         make(map[ocspCacheKey]ocspCacheEntry),
		crlNotify:         make(chan struct{}, 1),
		autosignSlots:     make(chan struct{}, autosignConcurrency),
	}
}

// CRLUpdateFailures returns the number of times the CA failed to amend the
// CRL — a revocation it could not record, or a CRL it could not re-sign or
// write (across the revoke-by-subject, revoke-by-serial, cleanup, reissue and
// refresh paths). A rising
// value means the CRL is not being maintained; the metrics exporter surfaces
// it as vx_cadno_crl_update_failures_total.
func (c *CA) CRLUpdateFailures() uint64 {
	return c.crlUpdateFailures.Load()
}

// CRLSyncFailures returns the number of times the CA failed to refresh its
// in-memory CRL from storage (see SyncCRLCache). A rising value means this
// replica's revocation checks are answering from a CRL that may be behind the
// stored one, so a certificate revoked on another replica may still be
// accepted here; the metrics exporter surfaces it as
// vx_cadno_crl_sync_failures_total.
func (c *CA) CRLSyncFailures() uint64 {
	return c.crlSyncFailures.Load()
}

// The steps of a Clean, as CleanFailures reports them and
// vx_cadno_clean_failures_total's step label spells them.
const (
	CleanStepRevoke     = "revoke"
	CleanStepDeleteCert = "delete_cert"
	CleanStepDeleteCSR  = "delete_csr"
)

// CleanFailures returns how many times each step of a Clean has failed, keyed
// by CleanStepRevoke, CleanStepDeleteCert and CleanStepDeleteCSR, every key
// present. A failed step fails the Clean, which can then be repeated; the
// metrics exporter surfaces the count as
// vx_cadno_clean_failures_total.
func (c *CA) CleanFailures() map[string]uint64 {
	return map[string]uint64{
		CleanStepRevoke:     c.cleanFailures.revoke.Load(),
		CleanStepDeleteCert: c.cleanFailures.deleteCert.Load(),
		CleanStepDeleteCSR:  c.cleanFailures.deleteCSR.Load(),
	}
}

// DuplicateRefusals returns how many CSRs SaveRequest has refused as
// duplicates, keyed by the state the subject held (DuplicateRequested,
// DuplicateSigned, DuplicateRevoked), every key present. The metrics exporter
// surfaces it as vx_cadno_csr_duplicate_refusals_total.
func (c *CA) DuplicateRefusals() map[string]uint64 {
	return map[string]uint64{
		DuplicateRequested: c.duplicateRefusals.requested.Load(),
		DuplicateSigned:    c.duplicateRefusals.signed.Load(),
		DuplicateRevoked:   c.duplicateRefusals.revoked.Load(),
	}
}

// SerialIndexSyncFailures returns the number of times the CA failed to refresh
// its OCSP serial index from the inventory (see SyncSerialIndex). A rising
// value means this replica's OCSP responder is answering `unknown` for
// certificates issued elsewhere since the last successful pass; the metrics
// exporter surfaces it as vx_cadno_ocsp_index_sync_failures_total.
func (c *CA) SerialIndexSyncFailures() uint64 {
	return c.serialIndexSyncFailures.Load()
}

// SerialIndexSize returns how many serials this replica's OCSP responder
// recognises. A serial it does not hold is answered `unknown` before the CRL is
// consulted, so this is the size of what the responder will speak about at all;
// the metrics exporter surfaces it as vx_cadno_ocsp_index_serials, and specs
// use it to assert a sync pass landed without reaching into unexported state.
func (c *CA) SerialIndexSize() int {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return len(c.serialIndex)
}

// CRLChainFailures returns how many reads of crl_chain.file failed --
// unreadable, unparseable, not ending on a PEM block boundary, or holding more
// CRLs than the entry bound allows.
//
// Counted where the file is read, which is not only the refresh pass: every CRL
// amendment goes through crlChainLocked and reads it too, so this moves on
// revocations and re-signs as well. The Prometheus HELP text says the same, and
// this comment used to say "refresh passes" alone, which undersold it by the
// larger half.
//
// Surfaced as vx_cadno_crl_chain_refresh_failures_total.
func (c *CA) CRLChainFailures() uint64 { return c.crlChainFailures.Load() }

// CRLChainDiscarded returns how many upstream CRLs, from crl_chain.file or a
// crl_chain.urls entry, have been dropped because no certificate in the CA
// bundle signed them, or because they are a delta CRL or carry an issuing
// distribution point and so are not their issuer's full list. Surfaced as
// vx_cadno_crl_chain_discarded_total; with the file a rising value means the
// published chain is smaller than the file says it should be, and with URLs
// that an entry is pointed at a CA the bundle does not hold, or at a partial
// CRL where the issuer's full one belongs. The log line says which.
func (c *CA) CRLChainDiscarded() uint64 { return c.crlChainDiscarded.Load() }

// CRLChainRegressed returns how many upstream CRLs, from crl_chain.file or a
// crl_chain.urls entry, have been passed over because the published chain
// already carried a newer one from the same ancestor. Surfaced as
// vx_cadno_crl_chain_regressed_total; a rising value means the source is
// stale, rolled back or replayed, and points at whatever writes the file or the
// upstream behind the URL, rather than at the CA bundle.
func (c *CA) CRLChainRegressed() uint64 { return c.crlChainRegressed.Load() }

// CRLChainRemoved returns how many ancestors have had their published CRL
// dropped from the chain: because crl_chain.file stopped listing them, because
// an authoritative crl_chain.urls round no longer served them, or because their
// certificate left the CA bundle. Surfaced as vx_cadno_crl_chain_removed_total;
// the removal is honoured, but it cannot be undone here, so a rising value wants
// checking against whether the operator meant it -- and the log line says which
// cause fired, because the remedies differ.
func (c *CA) CRLChainRemoved() uint64 { return c.crlChainRemoved.Load() }

// CRLChainLastRead returns when crl_chain.file was last read successfully, or
// the zero time if it never has been. See the field comment for why a feature
// whose whole value is "the file is re-read" needs to say whether it is.
func (c *CA) CRLChainLastRead() time.Time {
	sec := c.crlChainLastRead.Load()
	if sec == 0 {
		return time.Time{}
	}
	return time.Unix(sec, 0)
}

// CRLUpdated returns a channel that receives a value each time the CRL is
// re-signed (revoke, reissue, background refresh, expired-cert cleanup, a
// delayed supersession, or an upstream chain change from crl_chain.urls or
// crl_chain.file). Notifications are coalesced: the channel is buffered to
// depth 1 and written non-blockingly, so when several CRL updates happen before
// the consumer reads, only a single pending signal is observed. Intended for a
// single consumer (e.g. the Kubernetes exporter) that re-reads the current CRL
// on each wake-up.
func (c *CA) CRLUpdated() <-chan struct{} {
	return c.crlNotify
}

// IsReady reports whether the CA has been fully initialized and can serve
// requests. It takes no lock: the readiness probe, the metrics collector and
// the API all ask it, and none of them may wait behind work that holds c.mu,
// such as a background cleanup step, which holds it for up to a step's budget
// by design (#347). A probe that failed for that long would take the replica
// out of its Service during routine maintenance.
func (c *CA) IsReady() bool {
	return c.ready.Load()
}

// markReadyLocked records for IsReady that the CA certificate and key are both
// loaded. The caller holds c.mu for writing, as every assignment of either does.
func (c *CA) markReadyLocked() {
	if c.CACert != nil && c.CAKey != nil {
		c.ready.Store(true)
	}
}

// LoadKey loads the CA private key and certificate from disk without full
// initialization (no HMAC, serial index, or CRL cache).
func (c *CA) LoadKey(ctx context.Context) (crypto.Signer, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.loadCA(ctx); err != nil {
		return nil, err
	}
	return c.CAKey, nil
}
