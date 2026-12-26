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

package api_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"github.com/voxpupuli/vx-cadno/internal/api"
	"github.com/voxpupuli/vx-cadno/internal/ca"
	"github.com/voxpupuli/vx-cadno/internal/storage"
)

// This file is an authorisation *oracle*, not a feature test.
//
// It records which client certificates the middleware admits to which routes as
// the code stands today. Later work changes that deliberately in a small number
// of places — scoping identity claims to the issuing CA, gating renewal on our
// own certificates, moving certificate_status to admin-only — and the value of
// this table is that it was written and committed *before* those changes, so it
// says what the behaviour was rather than what someone later believed it should
// be.
//
// Rows are always asserted. A change that intends to alter one updates the
// recorded outcome and records why in changedBy, in the same commit; a change
// that alters one without doing so fails here. That distinction — deliberate
// versus accidental — is the whole point, and a blanket "nothing changes"
// assertion could not express it.
//
// changedBy is documentation, not an exemption. An earlier draft carried a
// boolean that skipped assertion for flagged rows, which would have left
// exactly the rows under active change as the only unasserted ones — and on
// `GET /certificate_status/{subject}`, where three cells of eleven move, it
// would have silently retired the untrusted-issuer, expired and revoked cells on
// the very route being restructured.
//
// Scope, stated plainly so nobody mistakes this for total coverage:
//
//   - 13 rows over 12 of the 20 protocol routes registered by Routes() with
//     the OCSP responder enabled (18 without it).
//     GET /certificate_request/{subject} gets two rows because the self-match is
//     the only signal separating tierSelfOrAdmin from tierAdminOnly. The three
//     /healthz/ probes are registered separately and are not among the 20. The
//     eight omitted are GET /ocsp/{request}, which shares its classifier arm
//     with the POST form covered here, and seven duplicates of tierAdminOnly,
//     a tier three rows already pin.
//   - Both the bare and the /puppet-ca/v1-prefixed forms of each path, which
//     the mux registers separately — see the prefix spec below.
//   - Only denials emitted by the *middleware*. A handler that refuses with its
//     own 403 is recorded as "got past authorisation", because that is what it
//     is. Of the three changes named above, that makes certificate_status
//     observable here if it lands as a tier change — but not if it lands as a
//     404, for which see the status-code dimension left open at classify;
//     renewal gating only if it lands in the
//     middleware rather than in handlePostCertificateRenewal, where the route's
//     existing refusals live; and issuer-scoping through client-ca-plain, which
//     the trust-domain work brought with it — the untrusted-CA row cannot show
//     it, since that fixture's CA is configured nowhere and the row passes
//     either way (see untrustedClientCert). Anything landing in a handler needs
//     its own anchor in that handler's tests.
//   - The default AuthConfig, an absent one, plus the two flags that change who
//     reaches a route — AllowPublicStatus by moving a tier, NoPpCliAuth by
//     narrowing admin authority — covered in their own Describe rather than by
//     multiplying every row.
//
// A second, overlapping oracle lives in auth_test.go ("lookupTier classification").
// Both probe the mux — lookupTier is unexported, so neither can call it — but
// that one infers a route's *tier* from the shape of three probe responses,
// while this one asserts one recorded cell per client class. Their independence
// is therefore partial: a change to how the middleware signals refusal blinds
// both at once, which is what classify's status-code caveat below is about.
//
// Keep them in step: a tier change should move a row in both, for the routes
// both cover. /expirations, /certificate_renewal, /certificate_statuses and
// POST /ocsp have a row here and no entry in that table. /certificate_statuses
// is still anchored elsewhere in the same file, by an admin-tier 403 spec; for
// the other three this file is the only authorisation anchor in the repo. The
// functional suites that exercise those paths (api_test.go, ocsp_test.go)
// install no AuthConfig, so no middleware runs in them.
//
// docs/api.md#authorization-tiers publishes the *tier assignment* to operators.
// It is a four-row tier table, not this matrix: a change that moves a route
// between tiers must update it, but most of what moves here — an EKU or
// pp_cli_auth predicate, an expiry or revocation check — has no counterpart
// there and needs prose instead.

// clientClass is one kind of client certificate the middleware might see.
type clientClass struct {
	name string
	// cert is nil for "no client certificate at all".
	cert *x509.Certificate
}

// routeCase is one endpoint, with the outcome expected for each client class.
type routeCase struct {
	name   string
	method string
	path   string
	// denied maps clientClass.name to whether the middleware rejects it.
	denied map[string]bool
	// fingerprint is a digest of the denied map and changedBy as last recorded.
	// It is the retained copy that lets the suite tell a deliberate change from
	// a silent one; without it nothing distinguished them, because no record of
	// the previous values existed anywhere.
	//
	// Be precise about what the pair does, because two earlier versions of this
	// comment claimed more than the code delivered.
	//
	// Enforced: no cell moves without a second, deliberate edit to the
	// fingerprint line, which is visible in the diff. Provenance is inside that
	// digest, so re-attributing a later change to an earlier one trips it too,
	// rather than going inert once a row has changed once. And because the
	// failure withholds the computed digest while changedBy is empty, the value
	// you need cannot be read out of the failure you are trying to silence.
	//
	// Enforced against a determined editor: moving a cell and keeping changedBy
	// empty means replacing *both* hex literals on that row. The only legitimate
	// reason to write both at once is a brand-new row, which is a visibly
	// different diff — a row appearing, not a row's outcomes changing, and the
	// unattributed spec prints both values for exactly that case.
	//
	// Not a mechanism, though an earlier version of this comment called it one:
	// baseline is "never refreshed" by convention. It is a string literal like
	// any other, and no in-repo literal can be tamper-proof — editing it to the
	// new rowDigest(route, false) discharges the unattributed spec exactly as
	// refreshing fingerprint once discharged the round-one gate. What it buys is
	// that no honest change ever touches a baseline: line, so one in a diff is
	// worth stopping on.
	//
	// Not enforced at all: whether the changedBy text is *accurate*, and whether
	// each fixture still means what its class name says (see the fixture-property
	// spec, which pins the latter at one further remove). Those are review
	// obligations, and the point of all of this is to put them in front of a
	// reviewer.
	fingerprint string
	// changedBy names the change that last altered this row's outcomes, empty
	// for rows still at their originally recorded values.
	changedBy string
	// baseline digests the endpoint and outcomes as first committed, without
	// provenance, and is never refreshed. fingerprint answers "was this edit
	// deliberate"; baseline answers "has this row ever moved", and only the
	// second can still be asked once a row has been attributed. Editing it does
	// silence that question — it is an ordinary literal — but no legitimate
	// change has any reason to, which is what makes the edit conspicuous.
	baseline string
}

// handler403Bodies are the 403s the *handlers* emit, as opposed to the
// middleware. The handlers emit four distinct bodies today:
//
//   - handlePostCertificateRenewal: "client certificate required for renewal",
//     "CSR CN does not match authenticated client CN", and — added with the
//     renewal issuer gate — "certificate not eligible for renewal"
//   - handlePostGenerate: "private key delivery requires TLS", on
//     POST /generate/{subject}, which this table does not cover
//
// Only three are listed below. "certificate not eligible for renewal" is
// deliberately excluded: it is unreachable in every shipped topology, client_ca
// included, because renewal's own-CA tier rejects a foreign certificate in the
// middleware first, and a change that made it reachable — letting a foreign
// certificate past that tier — is exactly the change that must not slip past
// this file. Left out, it lands in unrecognised403, which the route table
// fails on, forcing a decision then. Listed, it would bucket as "admitted"
// and the topology change would move no cell.
//
// Note "client certificate required" is a strict prefix of the renewal
// handler's "client certificate required for renewal", so these must be
// compared for equality and never by prefix.
var handler403Bodies = map[string]bool{
	"client certificate required for renewal":       true,
	"CSR CN does not match authenticated client CN": true,
	"private key delivery requires TLS":             true,
}

// denialKind classifies a response as an authorisation denial, an admission, or
// something this file does not recognise.
type denialKind int

const (
	admitted denialKind = iota
	deniedByMiddleware
	unrecognised403
)

// classify reports whether the response is the *middleware's* rejection.
//
// Status alone is not enough: the handlers emit 403s of their own, so a bare
// code check would record a handler outcome as an authorisation outcome. But the
// inverse — recognising only the middleware messages we know today — is worse,
// and was the original shape of this function. Every change this table exists to
// precede is a *narrowing*, which adds denials; a narrowing that rejects with a
// new message would have fallen into "not one of our two strings" and been
// recorded as admitted, leaving every row unmoved and the oracle silent on
// exactly the change it was committed ahead of.
//
// So the test is inverted. Any 403 is the middleware's unless its body is one of
// the enumerated handler messages, and a 403 body in neither set is
// unrecognised — which callers must fail on rather than quietly bucket. That way
// introducing a new denial reason forces a deliberate edit here.
//
// Every other outcome (404 for an absent subject, 400 for a malformed body)
// means the request got past authorisation, which is what this table measures.
//
// One dimension remains open, deliberately and stated here rather than
// discovered later: a middleware denial that used some *other* status is still
// bucketed as admitted. 401 and 407 are treated as denials below because they
// are unambiguous and this package emits neither today. A narrowing that hid a
// resource behind 404 — the standard anti-enumeration response, and a plausible
// shape for the certificate_status change, given lookupTier's own comment cites
// enumeration as the reason that route is gated — would be invisible here,
// because 404 is also what the handlers return for an absent subject. A change
// of that shape needs its own anchor.
func classify(rec *httptest.ResponseRecorder) denialKind {
	switch rec.Code {
	case http.StatusUnauthorized, http.StatusProxyAuthRequired:
		return deniedByMiddleware
	case http.StatusForbidden:
	default:
		return admitted
	}
	body := strings.TrimSpace(rec.Body.String())
	switch {
	case body == "client certificate required", body == "access denied":
		return deniedByMiddleware
	case handler403Bodies[body]:
		return admitted
	default:
		return unrecognised403
	}
}

// This is the repo's only Ordered/BeforeAll container, against the BeforeEach
// convention in AGENTS.md, and deliberate on both counts: the RSA key pool is
// built once in BeforeAll because rebuilding it per spec costs minutes, and
// ContinueOnFailure (which requires Ordered) is what makes a change that moves
// several cells report all of them rather than the first. The CA beside it is
// only cached PEMs replayed into a store — affordable per spec, as the
// configuration-axes block below does it — and rides along in BeforeAll because
// the container is Ordered for the pool anyway. Specs stay independent
// regardless: every certificate is re-minted per route, for the reason set out
// above the key pool.
var _ = Describe("Authorisation baseline", Ordered, ContinueOnFailure, func() {
	var (
		ctx         context.Context
		myCA        *ca.CA
		store       *storage.StorageService
		mux         http.Handler
		caCert      *x509.Certificate
		caKey       *rsa.PrivateKey
		clientCA    *x509.Certificate
		clientCAKey *ecdsa.PrivateKey
		newClasses  func() []clientClass
		selfName    = "agent1"
	)

	BeforeAll(func() {
		ctx = context.Background()
		tmpDir := GinkgoT().TempDir()

		store = storage.New(tmpDir)
		myCA = ca.New(store, ca.AutosignConfig{Mode: "off"}, "puppet.test")
		// caIssuedClientCert and revokedClientCert both issue through the CA, so
		// leaf generation is on the fixture path here and runs twice per class
		// set. Without this the CA falls back to DefaultLeafKeyConfig, which is
		// RSA-2048, and the matrix pays for ~52 of them.
		myCA.LeafKeyConfig = ca.KeyConfig{Algo: ca.KeyAlgoECDSA, Size: 256}
		Expect(store.EnsureDirs(ctx)).To(Succeed())
		Expect(store.SaveCAKey(ctx, cachedKeyPEM)).To(Succeed())
		Expect(store.SaveCACert(ctx, cachedCrtPEM)).To(Succeed())
		Expect(store.UpdateCRL(ctx, cachedCrlPEM)).To(Succeed())
		Expect(store.WriteSerial(ctx, "0001")).To(Succeed())
		Expect(store.TouchInventory(ctx)).To(Succeed())
		Expect(myCA.Init(ctx)).To(Succeed())

		block, _ := pem.Decode(cachedCrtPEM)
		var err error
		caCert, err = x509.ParseCertificate(block.Bytes)
		Expect(err).NotTo(HaveOccurred())
		block, _ = pem.Decode(cachedKeyPEM)
		caKey, err = x509.ParsePKCS1PrivateKey(block.Bytes)
		Expect(err).NotTo(HaveOccurred())

		// A second trust domain, configured exactly as an operator's client_ca
		// entry would be: its own anchor, no admin grants, pp_cli_auth off, and
		// a current CRL of its own.
		//
		// The CRL is not decoration. The default revocation policy is require,
		// so a domain with no usable CRL has every one of its clients refused
		// before the tier switch is reached -- which would make the whole
		// client-ca-plain column read "denied" for a reason that has nothing to
		// do with authorisation, while looking like it had.
		clientCA, clientCAKey = mintCert("Baseline Client CA", nil, nil, true)
		trusted := api.NewForeignTrustDomain("baseline-client-ca", poolOf(clientCA),
			[]*x509.Certificate{clientCA}, nil, false)
		trusted.SetRevocationSet(api.NewClientCRLSet(
			[]*x509.RevocationList{emptyCRLFrom(clientCA, clientCAKey)},
			[]*x509.Certificate{clientCA}))

		server := api.New(myCA)
		server.AuthConfig = &api.AuthConfig{
			Domains: []api.TrustDomain{
				api.OwnTrustDomain(caCert, adminAllowList, true),
				trusted,
			},
		}
		// The responder is opt-in. Enabled here so that the OCSP row reaches
		// its handler, as its comment says it does; switched off, the route
		// answers the mux's 404, which classify also reads as admitted, so the
		// row would pass while pinning nothing past the middleware. The
		// configuration-axes block below covers the switch itself.
		server.OCSPEnabled = true
		mux = server.Routes()

		// Fresh certificates per route, not one shared set.
		//
		// Some routes mutate CA state as a side effect of succeeding: POST
		// /certificate_renewal reissues the caller's certificate and, because
		// RevokeOnAutoRenew defaults to true, revokes the one presented. Reusing
		// certificates across routes therefore makes every later outcome depend
		// on which earlier routes ran — an oracle that changes its answers based
		// on evaluation order is worse than no oracle.
		//
		// The *keys*, though, are generated once and reused. What must be fresh
		// is the certificate — its serial is what the CRL names — and RSA key
		// generation is the whole cost of minting one. Re-minting per route with
		// cached keys keeps the independence and takes the matrix from ~180
		// RSA-2048 generations to four (seven of the twelve classes draw from
		// the pool; the other five are keyless or ECDSA). The CA-issued and
		// revoked fixtures go through myCA.Generate, so they are ECDSA P-256 by
		// virtue of the LeafKeyConfig set above; the untrusted fixture generates
		// its own CA and leaf, and client-ca-plain a leaf under the anchor built
		// in BeforeAll, both P-256. None is worth pooling at that cost.
		keyPool := newRSAKeyPool(4)

		newClasses = func() []clientClass {
			return []clientClass{
				{name: "none", cert: nil},
				{name: "own-ca-plain", cert: clientCertFromKey(keyPool[0], selfName, caCert, caKey, false, false)},
				{name: "own-ca-allowlisted", cert: clientCertFromKey(keyPool[1], "puppet-server", caCert, caKey, false, false)},
				{name: "own-ca-pp-cli-auth", cert: clientCertFromKey(keyPool[2], "cli-user", caCert, caKey, true, false)},
				// Admin by both routes at once, which is the arrangement OpenVox
				// Server ships with: its own CN is allow-listed and its
				// certificate also carries pp_cli_auth (see
				// docs/api.md#admin-credential-resolution). It exists to catch a
				// change that makes the two grants exclusive rather than
				// additive.
				{name: "own-ca-admin-both", cert: clientCertFromKey(keyPool[3], "puppet-server", caCert, caKey, true, false)},
				{name: "own-ca-expired", cert: clientCertFromKey(keyPool[0], "stale", caCert, caKey, false, true)},
				// Chain-valid *and* recorded in the CA's inventory, unlike every
				// other admitted class here — those are minted by signing a
				// template directly, with serials the CA has never seen. Today
				// nothing distinguishes them: AutoRenew reissues purely from the
				// presented certificate. A gate on "certificates this CA issued"
				// must consult something recorded at issuance, so without this
				// class the renewal row could only record "renewal now denies
				// every ordinary agent" — a fiction, since a genuinely-issued
				// agent would still be admitted.
				{name: "own-ca-issued", cert: caIssuedClientCert(ctx, myCA)},
				{name: "own-ca-revoked", cert: revokedClientCert(ctx, myCA)},
				// Chain-valid but carrying only serverAuth EKU. The middleware
				// requires ExtKeyUsageClientAuth in its Verify call, and no
				// other class distinguishes that: every one of them carries
				// clientAuth, so relaxing the requirement to ExtKeyUsageAny
				// would move no cell. That predicate sits inside the block the
				// multi-trust-anchor work has to rewrite.
				{name: "own-ca-server-eku", cert: serverEKUClientCert(keyPool[1], "server-only", caCert, caKey)},
				// pp_cli_auth present but not "true". isAdmin compares the
				// extension value for equality; reducing it to a presence test
				// would grant admin to this certificate and, again, move no
				// existing cell.
				{name: "own-ca-pp-cli-auth-false", cert: ppCliAuthValueCert(keyPool[2], "cli-false", caCert, caKey, "false")},
				{name: "untrusted-ca", cert: untrustedClientCert(selfName)},
				// Trusted *and* foreign: issued by an issuer configured as a
				// client_ca anchor, carrying a CN this CA's own namespace uses.
				// The column the untrusted-ca row above could never provide,
				// and said so before this existed -- an unconfigured issuer is
				// refused at verification, so every question about what a
				// trusted one may do went unrecorded.
				//
				// Its outcomes match untrusted-ca's in all twelve rows today,
				// which is the point rather than a redundancy: the two columns
				// agree for entirely different reasons, and the changes that
				// would move them are disjoint. Letting a foreign certificate
				// inherit our namespace's self-match, or our allow list, moves
				// this column and not that one.
				{name: "client-ca-plain", cert: clientCACert(selfName, clientCA, clientCAKey)},
			}
		}
	})

	// The recorded outcomes. Reading a column top to bottom describes what one
	// kind of client may do; reading a row describes who may reach one endpoint.
	routes := []routeCase{
		{
			name: "public: fetch the CA certificate", method: "GET", path: "/certificate/ca",
			denied: map[string]bool{
				"none": false, "own-ca-plain": false, "own-ca-allowlisted": false,
				"own-ca-pp-cli-auth": false, "own-ca-admin-both": false, "own-ca-issued": false,
				"own-ca-expired": false, "own-ca-revoked": false, "own-ca-server-eku": false,
				"own-ca-pp-cli-auth-false": false, "untrusted-ca": false,
				"client-ca-plain": false,
			},
			changedBy:   "client_ca trust domains added the client-ca-plain class, so every row records one more outcome",
			fingerprint: "a5d3f239c5c9c2ba",
			baseline:    "8afc7a5fa37545dc",
		},
		{
			name: "public: fetch the CRL", method: "GET", path: "/certificate_revocation_list/ca",
			denied: map[string]bool{
				"none": false, "own-ca-plain": false, "own-ca-allowlisted": false,
				"own-ca-pp-cli-auth": false, "own-ca-admin-both": false, "own-ca-issued": false,
				"own-ca-expired": false, "own-ca-revoked": false, "own-ca-server-eku": false,
				"own-ca-pp-cli-auth-false": false, "untrusted-ca": false,
				"client-ca-plain": false,
			},
			changedBy:   "client_ca trust domains added the client-ca-plain class, so every row records one more outcome",
			fingerprint: "cfa9e87acd462b2d",
			baseline:    "0764b50dcaf3e3a4",
		},
		{
			name: "public: submit a CSR", method: "PUT", path: "/certificate_request/newnode",
			denied: map[string]bool{
				"none": false, "own-ca-plain": false, "own-ca-allowlisted": false,
				"own-ca-pp-cli-auth": false, "own-ca-admin-both": false, "own-ca-issued": false,
				"own-ca-expired": false, "own-ca-revoked": false, "own-ca-server-eku": false,
				"own-ca-pp-cli-auth-false": false, "untrusted-ca": false,
				"client-ca-plain": false,
			},
			changedBy:   "client_ca trust domains added the client-ca-plain class, so every row records one more outcome",
			fingerprint: "5f2b0eb4e159ec1a",
			baseline:    "9f56b7fa5cfd0a0b",
		},
		{
			// Has its own branch in the classifier rather than sharing one with
			// a covered route, which is why it earns a row of its own. It
			// returns certificate expiry metadata to any caller with no client
			// certificate, and it is the obvious sibling question when
			// certificate_status narrows to admin-only — so a change that
			// tightens, loosens or reorders this case relative to the one above
			// it moves a cell here.
			name: "public: read expiry metadata", method: "GET", path: "/expirations",
			denied: map[string]bool{
				"none": false, "own-ca-plain": false, "own-ca-allowlisted": false,
				"own-ca-pp-cli-auth": false, "own-ca-admin-both": false, "own-ca-issued": false,
				"own-ca-expired": false, "own-ca-revoked": false, "own-ca-server-eku": false,
				"own-ca-pp-cli-auth-false": false, "untrusted-ca": false,
				"client-ca-plain": false,
			},
			changedBy:   "client_ca trust domains added the client-ca-plain class, so every row records one more outcome",
			fingerprint: "482036cf4abcaf71",
			baseline:    "b77de287975a13ee",
		},
		{
			// OCSP is the one lookupTier arm with no coverage anywhere else, and
			// the only one that grants a tier without looking at the method, so
			// the reason the other omissions are safe does not apply: those all
			// fall through to tierAdminOnly, a tier three rows already pin, and
			// so cannot move undetected. Drop or reorder this case and both OCSP
			// entries land in the default arm, locking out every OCSP client —
			// with, before this row, an entirely green repository. The same
			// reasoning already earns /expirations a row above.
			//
			// An empty body is deliberate: this pins who may reach the handler,
			// not what it answers, and a malformed request gets there just as a
			// well-formed one does. ocsp_test.go covers the responses, with no
			// AuthConfig and so no middleware at all.
			name: "public: query OCSP", method: "POST", path: "/ocsp",
			denied: map[string]bool{
				"none": false, "own-ca-plain": false, "own-ca-allowlisted": false,
				"own-ca-pp-cli-auth": false, "own-ca-admin-both": false, "own-ca-issued": false,
				"own-ca-expired": false, "own-ca-revoked": false, "own-ca-server-eku": false,
				"own-ca-pp-cli-auth-false": false, "untrusted-ca": false,
				"client-ca-plain": false,
			},
			changedBy:   "client_ca trust domains added the client-ca-plain class, so every row records one more outcome",
			fingerprint: "9f2580f8cd1bf22f",
			baseline:    "262bb3133fe936c2",
		},
		{
			// Admin-only, matching Puppet Server's shipped auth.conf. An
			// ordinary agent certificate no longer reads statuses; the routes
			// back are the CN allowlist and pp_cli_auth, exactly as upstream.
			name: "admin: read a certificate status", method: "GET", path: "/certificate_status/somenode",
			denied: map[string]bool{
				"none": true, "own-ca-plain": true, "own-ca-allowlisted": false,
				"own-ca-pp-cli-auth": false, "own-ca-admin-both": false, "own-ca-issued": true,
				"own-ca-expired": true, "own-ca-revoked": true, "own-ca-server-eku": true,
				"own-ca-pp-cli-auth-false": true, "untrusted-ca": true,
				"client-ca-plain": true,
			},
			changedBy: "client_ca trust domains added the client-ca-plain class, so every row records one more outcome; certificate_status moved from any-client to admin-only for upstream parity; " +
				"own-ca-plain, own-ca-issued and own-ca-pp-cli-auth-false were previously allowed",
			fingerprint: "a76f3309c301e0bb",
			baseline:    "ceb90b2e2a7b4481",
		},
		{
			name: "own-client: renew own certificate", method: "POST", path: "/certificate_renewal",
			denied: map[string]bool{
				"none": true, "own-ca-plain": false, "own-ca-allowlisted": false,
				"own-ca-pp-cli-auth": false, "own-ca-admin-both": false, "own-ca-issued": false,
				"own-ca-expired": true, "own-ca-revoked": true, "own-ca-server-eku": true,
				"own-ca-pp-cli-auth-false": false, "untrusted-ca": true,
				"client-ca-plain": true,
			},
			changedBy:   "client_ca trust domains added the client-ca-plain class, so every row records one more outcome",
			fingerprint: "d52c0831ddb3aa4e",
			baseline:    "fb886df81021f5dc",
		},
		{
			// Self-match: the CN must equal the path subject, or the caller must
			// be an admin.
			name: "self-or-admin: read own CSR", method: "GET", path: "/certificate_request/" + selfName,
			denied: map[string]bool{
				"none": true, "own-ca-plain": false, "own-ca-allowlisted": false,
				"own-ca-pp-cli-auth": false, "own-ca-admin-both": false, "own-ca-issued": true,
				"own-ca-expired": true, "own-ca-revoked": true, "own-ca-server-eku": true,
				"own-ca-pp-cli-auth-false": true, "untrusted-ca": true,
				"client-ca-plain": true,
			},
			changedBy:   "client_ca trust domains added the client-ca-plain class, so every row records one more outcome",
			fingerprint: "2e4989e8d1a0e209",
			baseline:    "1e5309144d9f7eb5",
		},
		{
			name: "self-or-admin: read another node's CSR", method: "GET", path: "/certificate_request/othernode",
			denied: map[string]bool{
				"none": true, "own-ca-plain": true, "own-ca-allowlisted": false,
				"own-ca-pp-cli-auth": false, "own-ca-admin-both": false, "own-ca-issued": true,
				"own-ca-expired": true, "own-ca-revoked": true, "own-ca-server-eku": true,
				"own-ca-pp-cli-auth-false": true, "untrusted-ca": true,
				"client-ca-plain": true,
			},
			changedBy:   "client_ca trust domains added the client-ca-plain class, so every row records one more outcome",
			fingerprint: "3bedb38f7cdb0739",
			baseline:    "b00be875b450b375",
		},
		{
			name: "admin: list all statuses", method: "GET", path: "/certificate_statuses/all",
			denied: map[string]bool{
				"none": true, "own-ca-plain": true, "own-ca-allowlisted": false,
				"own-ca-pp-cli-auth": false, "own-ca-admin-both": false, "own-ca-issued": true,
				"own-ca-expired": true, "own-ca-revoked": true, "own-ca-server-eku": true,
				"own-ca-pp-cli-auth-false": true, "untrusted-ca": true,
				"client-ca-plain": true,
			},
			changedBy:   "client_ca trust domains added the client-ca-plain class, so every row records one more outcome",
			fingerprint: "78fc1ce0af8fe43a",
			baseline:    "3c6c2b41a06a003d",
		},
		{
			name: "admin: sign all pending", method: "POST", path: "/sign/all",
			denied: map[string]bool{
				"none": true, "own-ca-plain": true, "own-ca-allowlisted": false,
				"own-ca-pp-cli-auth": false, "own-ca-admin-both": false, "own-ca-issued": true,
				"own-ca-expired": true, "own-ca-revoked": true, "own-ca-server-eku": true,
				"own-ca-pp-cli-auth-false": true, "untrusted-ca": true,
				"client-ca-plain": true,
			},
			changedBy:   "client_ca trust domains added the client-ca-plain class, so every row records one more outcome",
			fingerprint: "b857421ab81b93e2",
			baseline:    "dafb6d11e0b2bd1b",
		},
		{
			name: "admin: reissue the CRL", method: "PUT", path: "/certificate_revocation_list/ca",
			denied: map[string]bool{
				"none": true, "own-ca-plain": true, "own-ca-allowlisted": false,
				"own-ca-pp-cli-auth": false, "own-ca-admin-both": false, "own-ca-issued": true,
				"own-ca-expired": true, "own-ca-revoked": true, "own-ca-server-eku": true,
				"own-ca-pp-cli-auth-false": true, "untrusted-ca": true,
				"client-ca-plain": true,
			},
			changedBy:   "client_ca trust domains added the client-ca-plain class, so every row records one more outcome",
			fingerprint: "c72146bf7b30b0a3",
			baseline:    "2429990f643028ba",
		},
		{
			// Admin-only via lookupTier's default arm, like every other
			// revocation route. Recorded here because the path deliberately
			// sits outside the /certificate_status/ prefix, which two auth
			// mechanisms read as holding a subject: lookupTier's GET arm (which
			// --allow-public-status can open) and extractPathSubject's
			// self-match under tierSelfOrAdmin. Neither reaches a PUT today, so
			// this row is not pinning a live misclassification — it is what
			// would notice if the route were moved under that prefix and a
			// later change gave either mechanism a path to it.
			name: "admin: revoke a specific serial", method: "PUT",
			path: "/certificate_status_by_serial/DEADBEEF",
			denied: map[string]bool{
				"none": true, "own-ca-plain": true, "own-ca-allowlisted": false,
				"own-ca-pp-cli-auth": false, "own-ca-admin-both": false, "own-ca-issued": true,
				"own-ca-expired": true, "own-ca-revoked": true, "own-ca-server-eku": true,
				"own-ca-pp-cli-auth-false": true, "untrusted-ca": true,
				"client-ca-plain": true,
			},
			changedBy: "arrived on main with revoke-by-serial, which predates this branch's class " +
				"changes: foreign-ca was renamed untrusted-ca because it means an issuer configured " +
				"nowhere, and client-ca-plain was added. Denied for both -- an admin-only route " +
				"admits neither an unknown issuer's certificate nor a trusted foreign issuer's " +
				"client that holds no admin grant",
			fingerprint: "8c543c73b603d38c",
			baseline:    "b384bfaa38f960fd",
		},
		{
			// Admin-only via lookupTier's default arm (#247). Recorded because
			// what it issues carries whatever the stored certificate carries,
			// pp_cli_auth included when reissued over the same key, so a
			// widening here would let a non-admin extend an admin credential.
			name: "admin: renew a stored certificate", method: "POST",
			path: "/renew/no-such-node",
			denied: map[string]bool{
				"none": true, "own-ca-plain": true, "own-ca-allowlisted": false,
				"own-ca-pp-cli-auth": false, "own-ca-admin-both": false, "own-ca-issued": true,
				"own-ca-expired": true, "own-ca-revoked": true, "own-ca-server-eku": true,
				"own-ca-pp-cli-auth-false": true, "untrusted-ca": true,
				"client-ca-plain": true,
			},
			fingerprint: "021408dd530f086f",
			baseline:    "81880de2e07bd2a5",
		},
	}

	// probe runs one route against one client class at pathPrefix and reports
	// whether the middleware rejected it.
	probe := func(route routeCase, class clientClass, pathPrefix string) bool {
		req := httptest.NewRequest(route.method, pathPrefix+route.path, strings.NewReader(""))
		if class.cert != nil {
			req = withClientCert(req, class.cert)
		} else {
			// A TLS connection that presented no client certificate, which is
			// what a real mTLS listener produces. Leaving r.TLS nil instead
			// would reach the middleware's other disjunct — the one the
			// production code itself calls "shouldn't happen" — so the whole
			// "none" column would have recorded the defensive branch rather
			// than the case operators actually hit. The sibling oracle in
			// auth_test.go models it this way for the same reason.
			req.TLS = &tls.ConnectionState{}
		}
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		switch classify(rec) {
		case deniedByMiddleware:
			return true
		case unrecognised403:
			Fail(fmt.Sprintf("route %q, client %q: 403 with body %q is neither a known middleware "+
				"denial nor a known handler refusal. Classify it in classify()/handler403Bodies "+
				"before trusting this table: an unrecognised denial recorded as an admission is "+
				"how this oracle goes quiet on the change it exists to watch.",
				route.name, class.name, strings.TrimSpace(rec.Body.String())))
			return false
		default:
			return false
		}
	}

	// One Entry per route rather than a doubly-nested loop inside a single It.
	// Two reasons, both about what happens when a change lands: Gomega aborts a
	// spec at the first failed Expect, so a single It would report one moved
	// cell and stop — defeating the point of a table whose job is to enumerate
	// everything that moved. And every mismatching cell within a route is
	// collected before asserting, so one route reports all of its own
	// disagreements at once.
	routeEntries := make([]TableEntry, 0, len(routes))
	for _, route := range routes {
		routeEntries = append(routeEntries, Entry(route.name, route))
	}

	DescribeTable("records the outcome of every client class",
		func(route routeCase) {
			classes := newClasses()
			Expect(classNames(classes)).To(Equal(expectedClientClasses),
				"the client-class fixtures no longer match the pinned list")

			var mismatches []string
			for _, class := range classes {
				want, ok := route.denied[class.name]
				Expect(ok).To(BeTrue(),
					"route %q has no recorded outcome for client class %q; every combination must be stated",
					route.name, class.name)

				if got := probe(route, class, ""); got != want {
					mismatches = append(mismatches,
						fmt.Sprintf("  client %q: recorded denied=%v, got denied=%v", class.name, want, got))
				}
			}
			provenance := "still at its originally recorded values"
			if route.changedBy != "" {
				provenance = "last changed by: " + route.changedBy
			}
			Expect(mismatches).To(BeEmpty(),
				"route %q no longer matches the recorded baseline:\n%s\n\n"+
					"This row was %s.\n"+
					"If this change is intended, update the recorded outcome and set changedBy "+
					"on the row in the same commit.",
				route.name, strings.Join(mismatches, "\n"), provenance)
		},
		routeEntries,
	)

	// One Entry per route, matching the bare-path table, for the same two
	// reasons: a single It aborts at the first moved cell, and this surface is
	// half the registered mux — a prefix-sensitive change to lookupTier, which
	// matches on path prefixes, would move it alone.
	//
	// Compared against the same recorded table rather than a second copy, so the
	// two cannot drift.
	DescribeTable("applies the same authorisation at the /puppet-ca/v1 prefix",
		func(route routeCase) {
			var mismatches []string
			for _, class := range newClasses() {
				want := route.denied[class.name]
				if got := probe(route, class, "/puppet-ca/v1"); got != want {
					mismatches = append(mismatches,
						fmt.Sprintf("  client %q: recorded denied=%v, got denied=%v", class.name, want, got))
				}
			}
			Expect(mismatches).To(BeEmpty(),
				"route %q disagrees between its bare and /puppet-ca/v1 forms:\n%s\n\n"+
					"Both must authorise identically.",
				route.name, strings.Join(mismatches, "\n"))
		},
		routeEntries,
	)

	// Without this, editing a recorded cell and leaving changedBy empty was a
	// green suite: nothing retained the original values, so no assertion could
	// tell a deliberate change from a silent one. The digest is that retained
	// copy, in one line per row, and it covers changedBy as well as the outcomes
	// so that re-attributing a later change to an earlier one also fails.
	//
	// Note that adding a client class changes every row's digest, because every
	// row then records one more outcome. That is intended — each row genuinely
	// carries new information — so such a commit updates all of them, and one
	// changedBy naming the class is the right entry.

	It("will not let a moved row go unattributed", func() {
		// baseline is not refreshed, so this holds for the life of the row: if
		// its outcomes have ever moved from what was first committed, it must
		// name the change responsible. Unlike the fingerprint below, no ordinary
		// edit updates it, so a diff that does is the signal.
		var unattributed, unrecorded []string
		for _, route := range routes {
			switch {
			case route.baseline == "":
				// A brand-new row, not a moved one. Without this branch the only
				// way to learn a new row's digests was to set changedBy and read
				// the fingerprint out of the other spec's failure — which
				// attributes the row from birth and so retires its baseline layer
				// permanently, the one thing this pair exists to prevent.
				// Printing both here makes leaving changedBy empty the easy path
				// as well as the correct one.
				//
				// It does also hand an editor a shortcut: blank a baseline, read
				// both values back, paste them. That is acceptable for the same
				// reason the rest of this rests on — a blanked baseline: line is
				// exactly as loud in a diff as a replaced one, and no honest
				// change to an existing row produces either.
				// Computed with changedBy cleared, because that is the state the
				// message tells the author to arrive at. Printing a fingerprint
				// that folds in a changedBy they are about to remove would hand
				// them a value that stops matching the moment they comply.
				fresh := route
				fresh.changedBy = ""
				unrecorded = append(unrecorded, fmt.Sprintf(
					"  %q:\n\t\t\tfingerprint: %q,\n\t\t\tbaseline:    %q,",
					route.name, rowDigest(fresh, true), rowDigest(fresh, false)))
			case rowDigest(route, false) != route.baseline && route.changedBy == "":
				unattributed = append(unattributed, fmt.Sprintf(
					"  %q: its recorded outcomes differ from the originally committed ones, "+
						"but changedBy is empty.", route.name))
			}
		}
		Expect(unrecorded).To(BeEmpty(),
			"a new row records no baseline. Paste both literals below and leave changedBy "+
				"empty — the row has not moved, it has only just been written:\n%s",
			strings.Join(unrecorded, "\n"))
		Expect(unattributed).To(BeEmpty(),
			"a row moved without saying what moved it:\n%s\n\n"+
				"Set changedBy to the change responsible. Do not update baseline — it is the "+
				"record of where the row started.", strings.Join(unattributed, "\n"))
	})

	It("catches any edit to a recorded outcome or its attribution", func() {
		// The tripwire: no cell moves without a second, deliberate edit to the
		// fingerprint line in the same commit, visible in the diff. Provenance is
		// inside this digest so re-attributing a later change to an earlier one
		// also trips it.
		var drifted []string
		for _, route := range routes {
			if route.baseline == "" {
				// A brand-new row. The spec above owns that case and prints both
				// literals; without this arm the two specs disagree, and this
				// one's "set changedBy first" is precisely what the other exists
				// to talk an author out of.
				continue
			}
			got := rowDigest(route, true)
			if got == route.fingerprint {
				continue
			}
			if route.changedBy == "" {
				// Withholding the digest deliberately: printing the value
				// computed from an empty changedBy would be describing how to
				// bypass the spec above.
				drifted = append(drifted, fmt.Sprintf(
					"  %q: edited, and changedBy is empty. Set changedBy first.", route.name))
				continue
			}
			drifted = append(drifted, fmt.Sprintf(
				"  %q: edited. With the changedBy now on the row, set fingerprint to %q.",
				route.name, got))
		}
		Expect(drifted).To(BeEmpty(),
			"the recorded baseline drifted from its provenance:\n%s", strings.Join(drifted, "\n"))
	})

	// The table above cannot tell "denied by the middleware" from "this path is
	// not registered at all": Routes() wraps the mux, so an unknown path is
	// tier-classified and refused before routing ever happens. Dropping
	// "/puppet-ca/v1" from the prefix list would therefore leave every recorded
	// cell satisfied. This pins existence separately.
	//
	// It presents the allow-listed admin certificate, because with no
	// certificate only the five public rows reach the mux at all — the other
	// seven are refused at auth.go before routing, so a 404 could never be
	// observed for them and those iterations would assert nothing. That was the
	// first version of this spec, and dropping the prefix still failed it, which
	// is how the gap survived: the failure came from the public rows alone.
	//
	// Its own server and store, because admission has side effects: POST
	// /sign/all signs pending CSRs, PUT /certificate_revocation_list/ca
	// reissues, and POST /certificate_renewal reaches AutoRenew.
	It("actually registers the prefixed routes", func() {
		store := storage.New(GinkgoT().TempDir())
		scratchCA := ca.New(store, ca.AutosignConfig{Mode: "off"}, "puppet.test")
		scratchCA.LeafKeyConfig = ca.KeyConfig{Algo: ca.KeyAlgoECDSA, Size: 256}
		Expect(store.EnsureDirs(ctx)).To(Succeed())
		Expect(store.SaveCAKey(ctx, cachedKeyPEM)).To(Succeed())
		Expect(store.SaveCACert(ctx, cachedCrtPEM)).To(Succeed())
		Expect(store.UpdateCRL(ctx, cachedCrlPEM)).To(Succeed())
		Expect(store.WriteSerial(ctx, "0001")).To(Succeed())
		Expect(store.TouchInventory(ctx)).To(Succeed())
		Expect(scratchCA.Init(ctx)).To(Succeed())

		scratch := api.New(scratchCA)
		scratch.AuthConfig = api.NewAuthConfig(caCert, adminAllowList)
		// Every row's route must be registered, the OCSP row's included.
		scratch.OCSPEnabled = true
		scratchMux := scratch.Routes()
		// A fresh admin certificate per route, for the reason the class fixtures
		// give: POST /certificate_renewal succeeds here and, with
		// RevokeOnAutoRenew defaulting to true, revokes the certificate it was
		// shown. Reusing one across the loop revoked it midway and every later
		// route came back "access denied" from the CRL check — which looked
		// exactly like an authorisation failure.
		adminKey := newRSAKeyPool(1)[0]

		var missing []string
		for _, route := range routes {
			req := httptest.NewRequest(route.method, "/puppet-ca/v1"+route.path, strings.NewReader(""))
			req = withClientCert(req, clientCertFromKey(adminKey, "puppet-server", caCert, caKey, false, false))
			rec := httptest.NewRecorder()
			scratchMux.ServeHTTP(rec, req)
			// Two ways the mux reports "no such registration", and both matter.
			// A bare 404 is ambiguous, because the handlers return one for an
			// absent subject, which several of these routes legitimately do
			// against a scratch store — so only Go's own mux body counts. And
			// since Go 1.22 a path that matches some pattern but not for this
			// method yields 405, not 404. Seven of these rows share a path with
			// another method, so without the 405 clause dropping one of them
			// from Routes() would be invisible: non-admins are denied before
			// routing and admins get a non-403 that classify reads as admitted.
			switch {
			case rec.Code == http.StatusMethodNotAllowed:
				missing = append(missing,
					"  "+route.method+" /puppet-ca/v1"+route.path+" (path registered, method is not)")
			case rec.Code == http.StatusNotFound &&
				strings.Contains(rec.Body.String(), "404 page not found"):
				missing = append(missing, "  "+route.method+" /puppet-ca/v1"+route.path+" (path not registered)")
			}
			// Positively admitted, not merely "not a middleware denial": the
			// latter is also satisfied by unrecognised403, so a change that
			// added a new middleware denial message would leave every request
			// here refused and this spec green, testing nothing about
			// registration — which is the very rot its message claims to catch.
			Expect(classify(rec)).To(Equal(admitted),
				"%s %s: the admin certificate should reach the mux, so a denial here means this "+
					"spec has stopped testing registration (code=%d body=%q)",
				route.method, route.path, rec.Code, strings.TrimSpace(rec.Body.String()))
		}
		Expect(missing).To(BeEmpty(),
			"these prefixed paths returned 404, so the prefix is no longer registered "+
				"for them:\n%s", strings.Join(missing, "\n"))
	})

	It("pins what each client class is, not merely what it is called", func() {
		// The digests bind what a row *records*. Nothing in them binds the
		// certificate that produced the recording, and that gap is wide: the
		// twelve classes collapse into only four distinct outcome columns, so
		// eleven of them are indistinguishable from a sibling by recorded
		// outcome alone. own-ca-pp-cli-auth-false's column is identical to
		// own-ca-issued's; own-ca-server-eku's is identical to own-ca-expired's;
		// and client-ca-plain's is identical, cell for cell, to untrusted-ca's —
		// the newest of them and the one whose fixture claim carries the most,
		// since nothing in the recorded row says it was ever trusted.
		//
		// So a one-line argument swap — handing own-ca-pp-cli-auth-false an
		// ordinary CA-issued certificate — reproduces its column exactly on
		// every row, leaving every digest, every pinned list and every changedBy
		// byte-identical. Relaxing isAdmin to a presence test could then land
		// green, and the two classes that exist solely as tripwires for a silent
		// relaxation are the repo's only coverage of what they guard. Worse, the
		// dishonest edit is *cheaper* than the honest one (five cells, five
		// fingerprints, five attributions), which puts the incentive gradient
		// the wrong way round.
		//
		// This spec closes that by asserting what each fixture is, against the
		// parsed certificate. It is not itself digest-protected — no assertion
		// in a repository can be — but neutralising a class now means editing an
		// explicit, self-describing claim about it, rather than swapping one
		// argument and leaving the file's own account of itself intact.
		// Mint first, then snapshot: newClasses issues own-ca-issued and
		// own-ca-revoked through the CA, so an inventory read taken before the
		// call cannot contain them.
		classes := newClasses()
		inventory, err := store.ReadInventory(ctx)
		Expect(err).NotTo(HaveOccurred())
		// By serial, not by subject: the renewal probes issue genuine
		// certificates for these CNs as they run, so a name says nothing about
		// where *this* certificate came from. A template-minted serial is never
		// recorded, however often its subject is later issued.
		inventoryHas := func(c *x509.Certificate) bool {
			return strings.Contains(string(inventory), fmt.Sprintf("%X", c.SerialNumber))
		}

		ours := func(c *x509.Certificate) {
			Expect(c.Issuer.String()).To(Equal(caCert.Subject.String()), "should chain to our CA")
			Expect(c.CheckSignatureFrom(caCert)).To(Succeed(), "should be signed by our CA")
		}
		unexpired := func(c *x509.Certificate) {
			Expect(c.NotAfter).To(BeTemporally(">", time.Now()), "should still be within its validity window")
		}
		clientAuth := func(c *x509.Certificate) {
			Expect(c.ExtKeyUsage).To(ContainElement(x509.ExtKeyUsageClientAuth))
		}
		noPpCliAuth := func(c *x509.Certificate) {
			_, present := ppCliAuthValue(c)
			Expect(present).To(BeFalse(), "should carry no pp_cli_auth extension at all")
		}

		props := map[string]func(c *x509.Certificate){
			// The absence of a certificate is the whole property.
			"none": nil,
			"own-ca-plain": func(c *x509.Certificate) {
				ours(c)
				unexpired(c)
				clientAuth(c)
				noPpCliAuth(c)
				Expect(c.Subject.CommonName).To(Equal(selfName), "the self-match row turns on this")
				Expect(adminAllowList).NotTo(HaveKey(c.Subject.CommonName), "must not be allow-listed")
				Expect(inventoryHas(c)).To(BeFalse(),
					"minted from a template, so its serial must be unknown to the CA — "+
						"that is what separates it from own-ca-issued")
			},
			"own-ca-allowlisted": func(c *x509.Certificate) {
				ours(c)
				unexpired(c)
				clientAuth(c)
				noPpCliAuth(c)
				Expect(adminAllowList).To(HaveKeyWithValue(c.Subject.CommonName, true),
					"admin by allow-list alone, so the CN must be allow-listed with a true value — "+
						"isAdmin reads the value, not just the key")
			},
			"own-ca-pp-cli-auth": func(c *x509.Certificate) {
				ours(c)
				unexpired(c)
				clientAuth(c)
				value, present := ppCliAuthValue(c)
				Expect(present).To(BeTrue())
				Expect(value).To(Equal("true"))
				Expect(adminAllowList).NotTo(HaveKey(c.Subject.CommonName),
					"admin by extension alone, so the CN must not also be allow-listed")
			},
			"own-ca-admin-both": func(c *x509.Certificate) {
				ours(c)
				unexpired(c)
				clientAuth(c)
				value, present := ppCliAuthValue(c)
				Expect(present).To(BeTrue())
				Expect(value).To(Equal("true"))
				Expect(adminAllowList).To(HaveKeyWithValue(c.Subject.CommonName, true),
					"admin by both routes at once is the point of this class")
			},
			"own-ca-expired": func(c *x509.Certificate) {
				ours(c)
				clientAuth(c)
				Expect(c.NotAfter).To(BeTemporally("<", time.Now()))
				// The mirror of own-ca-revoked's unexpired() below, and for the
				// same reason: with two denial reasons at once, relaxing either
				// check would move no cell. Template-minted serials are unknown
				// to the CRL today, but that is what this keeps true.
				revoked, err := myCA.IsRevokedSerial(ctx, c.SerialNumber)
				Expect(err).NotTo(HaveOccurred())
				Expect(revoked).To(BeFalse(), "expiry must be the only reason it is denied")
			},
			"own-ca-issued": func(c *x509.Certificate) {
				ours(c)
				unexpired(c)
				clientAuth(c)
				noPpCliAuth(c)
				Expect(inventoryHas(c)).To(BeTrue(),
					"its serial must be recorded in the CA inventory — being genuinely issued is the property")
				revoked, err := myCA.IsRevokedSerial(ctx, c.SerialNumber)
				Expect(err).NotTo(HaveOccurred())
				Expect(revoked).To(BeFalse())
			},
			"own-ca-revoked": func(c *x509.Certificate) {
				ours(c)
				clientAuth(c)
				// Unexpired on purpose: if it were also expired, the row could
				// not tell revocation checking from expiry checking.
				unexpired(c)
				revoked, err := myCA.IsRevokedSerial(ctx, c.SerialNumber)
				Expect(err).NotTo(HaveOccurred())
				Expect(revoked).To(BeTrue(), "revocation must be the only reason it is denied")
			},
			"own-ca-server-eku": func(c *x509.Certificate) {
				ours(c)
				unexpired(c)
				Expect(c.ExtKeyUsage).To(ContainElement(x509.ExtKeyUsageServerAuth))
				Expect(c.ExtKeyUsage).NotTo(ContainElement(x509.ExtKeyUsageClientAuth),
					"the missing clientAuth EKU must be the only reason it is denied")
			},
			"own-ca-pp-cli-auth-false": func(c *x509.Certificate) {
				ours(c)
				unexpired(c)
				clientAuth(c)
				value, present := ppCliAuthValue(c)
				Expect(present).To(BeTrue(),
					"the extension must be present — an absent one would make this a duplicate of own-ca-plain")
				Expect(value).NotTo(Equal("true"),
					"present-but-not-true is what distinguishes an equality check from a presence check")
				Expect(adminAllowList).NotTo(HaveKey(c.Subject.CommonName),
					"must not be admin by the allow-list route either")
			},
			"untrusted-ca": func(c *x509.Certificate) {
				unexpired(c)
				clientAuth(c)
				Expect(c.Issuer.String()).NotTo(Equal(caCert.Subject.String()),
					"a different issuer is the property")
				Expect(c.CheckSignatureFrom(caCert)).NotTo(Succeed())
				Expect(c.Subject.CommonName).To(Equal(selfName),
					"the CN collision with our own namespace is deliberate groundwork")
			},
			"client-ca-plain": func(c *x509.Certificate) {
				unexpired(c)
				clientAuth(c)
				// Trusted and foreign at once, which is the combination, and
				// each half needs its own claim: signed by the issuer the mux
				// was configured with, and not by ours.
				Expect(c.CheckSignatureFrom(clientCA)).To(Succeed(),
					"it must chain to the anchor this file configures as a client_ca")
				Expect(c.CheckSignatureFrom(caCert)).NotTo(Succeed())
				Expect(c.Subject.CommonName).To(Equal(selfName),
					"the CN collides with our own namespace on purpose: it is what a "+
						"self-match scoped to the wrong domain would admit")
				Expect(adminAllowList).NotTo(HaveKey(c.Subject.CommonName),
					"and it holds no grant, in either domain, so every denial is the tier's")
				noPpCliAuth(c)
			},
		}

		// Every class needs a claim, and every claim needs a class: adding a
		// fixture without saying what it is, or leaving a claim behind after
		// removing one, both fail here.
		Expect(mapKeys(props)).To(ConsistOf(expectedClientClasses))

		for _, class := range classes {
			assert, ok := props[class.name]
			Expect(ok).To(BeTrue(), "no recorded property for client class %q", class.name)
			By(class.name, func() {
				if assert == nil {
					Expect(class.cert).To(BeNil(), "%q must present no certificate", class.name)
					return
				}
				Expect(class.cert).NotTo(BeNil(), "%q must present a certificate", class.name)
				assert(class.cert)
			})
		}
	})

	It("states an outcome for every route and client class", func() {
		// Guards the table itself: a route added without outcomes, or a client
		// class added without extending every route, would otherwise silently
		// test less than it appears to.
		//
		// The class list is pinned by name, not merely counted. Counting alone
		// lets an adversarial fixture be swapped out — delete "untrusted-ca", add
		// a second benign class, and the length still matches while the row that
		// mattered is gone. The names are checked inside the route table, where
		// the classes are minted anyway, so this spec reads no certificates at
		// all.
		for _, route := range routes {
			Expect(route.denied).To(HaveLen(len(expectedClientClasses)),
				"route %q records %d outcomes but there are %d client classes",
				route.name, len(route.denied), len(expectedClientClasses))
			for _, name := range expectedClientClasses {
				_, ok := route.denied[name]
				Expect(ok).To(BeTrue(), "route %q has no recorded outcome for client class %q", route.name, name)
			}
		}
	})

	It("covers the routes it claims to", func() {
		// Pins the row list for the same reason as the class list: a row
		// silently dropped is coverage silently lost, and the count alone would
		// not notice a swap.
		names := make([]string, 0, len(routes))
		for _, route := range routes {
			names = append(names, route.name)
		}
		Expect(names).To(Equal(expectedRoutes))
	})
})

// adminAllowList is the allow list every server in this file is configured
// with. Shared so the fixture-property spec can assert membership of the same
// map the middleware consults, rather than of a repeated literal — the two
// drifting apart is exactly how a class stops meaning what it is called.
// Read-only; nothing here mutates it.
var adminAllowList = map[string]bool{"puppet-server": true}

// expectedClientClasses and expectedRoutes pin the shape of the matrix. They
// exist so that removing a fixture is a deliberate edit to a named list rather
// than an invisible reduction in what the oracle covers.
var expectedClientClasses = []string{
	"none",
	"own-ca-plain",
	"own-ca-allowlisted",
	"own-ca-pp-cli-auth",
	"own-ca-admin-both",
	"own-ca-expired",
	"own-ca-issued",
	"own-ca-revoked",
	"own-ca-server-eku",
	"own-ca-pp-cli-auth-false",
	"untrusted-ca",
	"client-ca-plain",
}

var expectedRoutes = []string{
	"public: fetch the CA certificate",
	"public: fetch the CRL",
	"public: submit a CSR",
	"public: read expiry metadata",
	"public: query OCSP",
	"admin: read a certificate status",
	"own-client: renew own certificate",
	"self-or-admin: read own CSR",
	"self-or-admin: read another node's CSR",
	"admin: list all statuses",
	"admin: sign all pending",
	"admin: reissue the CRL",
	"admin: revoke a specific serial",
	"admin: renew a stored certificate",
}

// rowDigest hashes what a row records. Sorted so it does not depend on map
// iteration order, and truncated because it only has to detect a change, not
// resist an adversary. withProvenance selects the two uses:
// fingerprint covers changedBy so provenance and outcomes cannot drift apart,
// while baseline omits it so it stays fixed at the originally recorded values
// however many times the row is later attributed.
//
// The endpoint is included because it is part of what the row records. Without
// it, repointing a row at a different endpoint in the same tier left every cell
// and the digest valid — so a route could leave the matrix silently while its
// pinned name stayed put.
func rowDigest(r routeCase, withProvenance bool) string {
	names := make([]string, 0, len(r.denied))
	for name := range r.denied {
		names = append(names, name)
	}
	sort.Strings(names)

	h := sha256.New()
	fmt.Fprintf(h, "%s %s;", r.method, r.path)
	for _, name := range names {
		fmt.Fprintf(h, "%s=%v;", name, r.denied[name])
	}
	if withProvenance {
		fmt.Fprintf(h, "by=%s", r.changedBy)
	}
	return hex.EncodeToString(h.Sum(nil))[:16]
}

// ppCliAuthValue returns the decoded pp_cli_auth extension value and whether
// the extension is present at all.
//
// The middleware's own helper answers only "is it exactly true", which cannot
// tell absent from present-and-false — precisely the distinction own-ca-plain
// and own-ca-pp-cli-auth-false exist to draw, and the one a presence-test
// regression would erase.
func ppCliAuthValue(cert *x509.Certificate) (string, bool) {
	for _, ext := range cert.Extensions {
		if !ext.Id.Equal(ca.OIDPpCliAuth) {
			continue
		}
		var value string
		if rest, err := asn1.Unmarshal(ext.Value, &value); err == nil && len(rest) == 0 {
			return value, true
		}
		return "", true
	}
	return "", false
}

func mapKeys(m map[string]func(c *x509.Certificate)) []string {
	names := make([]string, 0, len(m))
	for name := range m {
		names = append(names, name)
	}
	return names
}

func classNames(classes []clientClass) []string {
	names := make([]string, 0, len(classes))
	for _, c := range classes {
		names = append(names, c.name)
	}
	return names
}

// newRSAKeyPool generates n reusable client keys.
//
// Key generation dominates fixture cost and nothing in the middleware cares
// which key a certificate binds, so the pool is built once and every minted
// certificate draws from it.
func newRSAKeyPool(n int) []*rsa.PrivateKey {
	GinkgoHelper()
	pool := make([]*rsa.PrivateKey, n)
	for i := range pool {
		key, err := rsa.GenerateKey(rand.Reader, 2048)
		Expect(err).NotTo(HaveOccurred())
		pool[i] = key
	}
	return pool
}

// clientCertFromKey mints a client certificate for cn against an existing key,
// optionally carrying the pp_cli_auth extension or already expired.
func clientCertFromKey(key *rsa.PrivateKey, cn string, caCert *x509.Certificate, caKey *rsa.PrivateKey,
	ppCliAuth, expired bool,
) *x509.Certificate {
	GinkgoHelper()
	notBefore, notAfter := time.Now().Add(-1*time.Hour), time.Now().Add(1*time.Hour)
	if expired {
		notBefore, notAfter = time.Now().Add(-2*time.Hour), time.Now().Add(-1*time.Hour)
	}

	template := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    notBefore,
		NotAfter:     notAfter,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	if ppCliAuth {
		// ASN.1-encoded, not a bare string: hasPpCliAuth unmarshals the value,
		// so a raw []byte("true") parses as absent and the certificate silently
		// stops being an admin — which the oracle catches, being an oracle.
		extValue, err := asn1.Marshal("true")
		Expect(err).NotTo(HaveOccurred())
		template.ExtraExtensions = []pkix.Extension{{
			Id:    asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 34380, 1, 3, 39},
			Value: extValue,
		}}
	}
	der, err := x509.CreateCertificate(rand.Reader, template, caCert, &key.PublicKey, caKey)
	Expect(err).NotTo(HaveOccurred())
	cert, err := x509.ParseCertificate(der)
	Expect(err).NotTo(HaveOccurred())
	return cert
}

// serverEKUClientCert mints a chain-valid certificate carrying serverAuth EKU
// only, so it fails the middleware's ExtKeyUsageClientAuth requirement rather
// than its chain check. Nothing else in the matrix distinguishes those two.
func serverEKUClientCert(key *rsa.PrivateKey, cn string, caCert *x509.Certificate,
	caKey *rsa.PrivateKey,
) *x509.Certificate {
	GinkgoHelper()
	template := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-1 * time.Hour),
		NotAfter:     time.Now().Add(1 * time.Hour),
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, caCert, &key.PublicKey, caKey)
	Expect(err).NotTo(HaveOccurred())
	cert, err := x509.ParseCertificate(der)
	Expect(err).NotTo(HaveOccurred())
	return cert
}

// ppCliAuthValueCert mints a certificate carrying pp_cli_auth with an arbitrary
// value, so a change from equality against "true" to a bare presence test is
// visible. clientCertFromKey can only encode "true".
func ppCliAuthValueCert(key *rsa.PrivateKey, cn string, caCert *x509.Certificate,
	caKey *rsa.PrivateKey, value string,
) *x509.Certificate {
	GinkgoHelper()
	extValue, err := asn1.Marshal(value)
	Expect(err).NotTo(HaveOccurred())
	template := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-1 * time.Hour),
		NotAfter:     time.Now().Add(1 * time.Hour),
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		ExtraExtensions: []pkix.Extension{{
			Id:    asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 34380, 1, 3, 39},
			Value: extValue,
		}},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, caCert, &key.PublicKey, caKey)
	Expect(err).NotTo(HaveOccurred())
	cert, err := x509.ParseCertificate(der)
	Expect(err).NotTo(HaveOccurred())
	return cert
}

// caIssuedClientCert issues a certificate through the CA's real issuance path,
// so it exists in the inventory and serial records. A fresh subject each time,
// since Generate refuses to reissue for a subject that already holds a valid
// certificate.
func caIssuedClientCert(ctx context.Context, myCA *ca.CA) *x509.Certificate {
	GinkgoHelper()
	cn := fmt.Sprintf("issued%d", time.Now().UnixNano())
	res, err := myCA.Generate(ctx, cn, nil)
	Expect(err).NotTo(HaveOccurred())
	block, _ := pem.Decode(res.CertificatePEM)
	Expect(block).NotTo(BeNil())
	cert, err := x509.ParseCertificate(block.Bytes)
	Expect(err).NotTo(HaveOccurred())
	return cert
}

// revokedClientCert issues a certificate through the CA and then revokes it, so
// it is genuinely present in the CRL rather than merely absent from storage.
func revokedClientCert(ctx context.Context, myCA *ca.CA) *x509.Certificate {
	GinkgoHelper()
	// A distinct subject each time: Generate refuses to reissue for a subject
	// that already holds a valid certificate.
	cn := fmt.Sprintf("revoked%d", time.Now().UnixNano())
	res, err := myCA.Generate(ctx, cn, nil)
	Expect(err).NotTo(HaveOccurred())
	Expect(myCA.Revoke(ctx, cn)).Error().To(Succeed())

	block, _ := pem.Decode(res.CertificatePEM)
	Expect(block).NotTo(BeNil())
	cert, err := x509.ParseCertificate(block.Bytes)
	Expect(err).NotTo(HaveOccurred())
	return cert
}

// untrustedClientCert issues a certificate from an unrelated CA, carrying a CN
// this CA's own namespace also uses.
//
// What this row pins is narrow, and worth stating so it is not mistaken for
// more: an issuer that is not configured as a trust anchor is rejected. It
// cannot demonstrate that a *trusted* second issuer fails to inherit identity
// claims, because this fixture's CA is unconfigured — the row keeps passing
// either way. That case is clientCACert below, the fixture the trust-domain
// work owed this file; the CN collision here was groundwork for it.
//
// It was called foreign-ca until then, which had come to mean the opposite of
// what the production code means by foreign: there, a foreign domain is one
// this CA trusts and did not issue. Here it was one nothing trusts at all.
func untrustedClientCert(cn string) *x509.Certificate {
	GinkgoHelper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	Expect(err).NotTo(HaveOccurred())

	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Unrelated CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	Expect(err).NotTo(HaveOccurred())
	foreignCA, err := x509.ParseCertificate(caDER)
	Expect(err).NotTo(HaveOccurred())

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	Expect(err).NotTo(HaveOccurred())
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, foreignCA, &leafKey.PublicKey, caKey)
	Expect(err).NotTo(HaveOccurred())
	leaf, err := x509.ParseCertificate(leafDER)
	Expect(err).NotTo(HaveOccurred())
	return leaf
}

// clientCACert issues a certificate from an issuer this server *is* configured
// to trust, under the same CN this CA's own namespace uses.
//
// The pair with untrustedClientCert is the whole point. That one asks "is an
// unknown issuer refused", which was never really in doubt; this one asks what a
// certificate that has passed verification may then do — the question every
// decision after attribution turns on, and the one nothing in this file could
// pose while a single anchor was configured.
func clientCACert(cn string, issuer *x509.Certificate, issuerKey *ecdsa.PrivateKey) *x509.Certificate {
	GinkgoHelper()
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	Expect(err).NotTo(HaveOccurred())

	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, issuer, &leafKey.PublicKey, issuerKey)
	Expect(err).NotTo(HaveOccurred())
	leaf, err := x509.ParseCertificate(der)
	Expect(err).NotTo(HaveOccurred())
	return leaf
}

// emptyCRLFrom is a current, empty CRL signed by issuer, which is what a
// client_ca domain needs before the default require policy will let any of its
// clients through to a tier decision at all.
func emptyCRLFrom(issuer *x509.Certificate, issuerKey *ecdsa.PrivateKey) *x509.RevocationList {
	GinkgoHelper()
	now := time.Now()
	der, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
		Number:     big.NewInt(1),
		ThisUpdate: now.Add(-time.Hour),
		NextUpdate: now.Add(24 * time.Hour),
	}, issuer, issuerKey)
	Expect(err).NotTo(HaveOccurred())
	crl, err := x509.ParseRevocationList(der)
	Expect(err).NotTo(HaveOccurred())
	return crl
}

// The two AuthConfig flags that change who reaches a route get their own
// Describe rather than a third dimension on the main table. Only
// AllowPublicStatus moves a tier; NoPpCliAuth is read by isAdmin, not by
// lookupTier, and narrows who counts as an admin without moving any route. Multiplying every
// row by every flag would triple the fixtures to record four cells that
// actually differ, and would bury them.
//
// Both matter to the later work: AllowPublicStatus and the certificate_status
// tier change touch the same route from opposite directions, and NoPpCliAuth is
// the one input that *narrows* admin authority, so a restructure that drops it
// or wires it per-issuer would otherwise be recorded nowhere.
// A plain BeforeEach, unlike the table above: this block's fixture is the
// cached CA PEMs replayed into a fresh store, with no key generation and no
// pool, so per-spec setup costs nothing that would justify an Ordered
// container. It also stops the specs sharing one CA, which matters because two
// of them reach the real reissue handler through it.
var _ = Describe("Authorisation baseline: configuration axes", func() {
	var (
		ctx    context.Context
		caCert *x509.Certificate
		caKey  *rsa.PrivateKey
		myCA   *ca.CA
	)

	BeforeEach(func() {
		ctx = context.Background()
		store := storage.New(GinkgoT().TempDir())
		myCA = ca.New(store, ca.AutosignConfig{Mode: "off"}, "puppet.test")
		// No LeafKeyConfig here: this block mints its certificates directly with
		// issueClientCert and never issues through the CA, so the setting had no
		// consumer and its rationale described a fixture path this Describe does
		// not have.
		Expect(store.EnsureDirs(ctx)).To(Succeed())
		Expect(store.SaveCAKey(ctx, cachedKeyPEM)).To(Succeed())
		Expect(store.SaveCACert(ctx, cachedCrtPEM)).To(Succeed())
		Expect(store.UpdateCRL(ctx, cachedCrlPEM)).To(Succeed())
		Expect(store.WriteSerial(ctx, "0001")).To(Succeed())
		Expect(store.TouchInventory(ctx)).To(Succeed())
		Expect(myCA.Init(ctx)).To(Succeed())

		block, _ := pem.Decode(cachedCrtPEM)
		var err error
		caCert, err = x509.ParseCertificate(block.Bytes)
		Expect(err).NotTo(HaveOccurred())
		block, _ = pem.Decode(cachedKeyPEM)
		caKey, err = x509.ParsePKCS1PrivateKey(block.Bytes)
		Expect(err).NotTo(HaveOccurred())
	})

	// muxWith builds a handler under a specific AuthConfig.
	muxWith := func(cfg *api.AuthConfig) http.Handler {
		server := api.New(myCA)
		server.AuthConfig = cfg
		return server.Routes()
	}

	probe := func(handler http.Handler, method, path string, cert *x509.Certificate) bool {
		req := httptest.NewRequest(method, path, strings.NewReader(""))
		if cert != nil {
			req = withClientCert(req, cert)
		} else {
			req.TLS = &tls.ConnectionState{}
		}
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		kind := classify(rec)
		Expect(kind).NotTo(Equal(unrecognised403),
			"%s %s: unrecognised 403 body %q; classify it before trusting this result",
			method, path, strings.TrimSpace(rec.Body.String()))
		return kind == deniedByMiddleware
	}

	// The widest branch in auth.go, and the one asserted nowhere in the
	// repository before this. It matters most on this stack: sub-CA support
	// restructures AuthConfig for per-issuer trust anchors, and a restructure
	// that changes what an unpopulated config means — or introduces a path where
	// cfg is nil where it was not — would move no row in the table above and
	// fail no spec anywhere.
	Describe("an absent AuthConfig", func() {
		It("disables authorisation entirely, admitting an admin route with no certificate", func() {
			handler := muxWith(nil)
			Expect(probe(handler, "POST", "/sign/all", nil)).To(BeFalse(),
				"with no AuthConfig the middleware is not installed at all")
		})

		It("admits a route that would otherwise need admin, with no certificate", func() {
			handler := muxWith(nil)
			Expect(probe(handler, "GET", "/certificate_status/somenode", nil)).To(BeFalse())
		})

		It("admits a self-or-admin route for an untrusted certificate", func() {
			// Not merely "no certificate is enough": a certificate from an
			// unrelated CA is equally unexamined, because nothing examines it.
			handler := muxWith(nil)
			Expect(probe(handler, "GET", "/certificate_request/othernode",
				untrustedClientCert("intruder"))).To(BeFalse())
		})
	})

	Describe("allow_public_status", func() {
		It("denies a client with no certificate when unset", func() {
			handler := muxWith(api.NewAuthConfig(caCert, adminAllowList))
			Expect(probe(handler, "GET", "/certificate_status/somenode", nil)).To(BeTrue())
		})

		It("admits a client with no certificate when set", func() {
			// The flag moves the route to tierPublic outright. Recorded because
			// the same route is the one moving to admin-only, and the two
			// changes must not silently cancel out: an operator with this flag
			// set should still get public status afterwards, or be told plainly
			// that the flag no longer does anything.
			cfg := api.NewAuthConfig(caCert, adminAllowList)
			cfg.AllowPublicStatus = true
			handler := muxWith(cfg)
			Expect(probe(handler, "GET", "/certificate_status/somenode", nil)).To(BeFalse())
		})
	})

	Describe("no_pp_cli_auth", func() {
		It("grants admin on the pp_cli_auth extension when unset", func() {
			handler := muxWith(api.NewAuthConfig(caCert, adminAllowList))
			cert := issueClientCertWithPpCliAuth("cli-user", caCert, caKey)
			Expect(probe(handler, "PUT", "/certificate_revocation_list/ca", cert)).To(BeFalse())
		})

		It("refuses that grant when set, leaving only the CN allow list", func() {
			// The one input that narrows admin authority. Every cell in the main
			// table is computed with this false, so without this pair a change
			// that dropped the flag would move nothing the oracle watches.
			// no_pp_cli_auth is a property of the domain now, not of the config:
			// honouring the extension is what a domain grants, and domain zero
			// is the only one this spec has.
			cfg := &api.AuthConfig{
				Domains: []api.TrustDomain{api.OwnTrustDomain(caCert, adminAllowList, false)},
			}
			handler := muxWith(cfg)
			byExtension := issueClientCertWithPpCliAuth("cli-user", caCert, caKey)
			Expect(probe(handler, "PUT", "/certificate_revocation_list/ca", byExtension)).To(BeTrue())

			byAllowList := issueClientCert("puppet-server", caCert, caKey)
			Expect(probe(handler, "PUT", "/certificate_revocation_list/ca", byAllowList)).To(BeFalse(),
				"the CN allow list must still grant admin when the extension does not")
		})
	})

	// enable_ocsp moves no cell in the main table: a route the mux does not
	// register answers 404, which classify reads as admitted, so the OCSP row
	// passes either way. What the switch changes is whether anyone reaches the
	// responder at all, so that is what this pair pins, on both path forms and
	// both methods, for a client with no certificate (the only one OCSP needs).
	Describe("enable_ocsp", func() {
		serve := func(enabled bool, method, path string) *httptest.ResponseRecorder {
			server := api.New(myCA)
			server.AuthConfig = api.NewAuthConfig(caCert, adminAllowList)
			server.OCSPEnabled = enabled
			req := httptest.NewRequest(method, path, strings.NewReader(""))
			req.TLS = &tls.ConnectionState{}
			rec := httptest.NewRecorder()
			server.Routes().ServeHTTP(rec, req)
			return rec
		}

		ocspPaths := []TableEntry{
			Entry("POST /ocsp", "POST", "/ocsp"),
			Entry("GET /ocsp/{request}", "GET", "/ocsp/AAAA"),
			Entry("POST /puppet-ca/v1/ocsp", "POST", "/puppet-ca/v1/ocsp"),
			Entry("GET /puppet-ca/v1/ocsp/{request}", "GET", "/puppet-ca/v1/ocsp/AAAA"),
		}

		DescribeTable("leaves the responder unregistered when unset",
			func(method, path string) {
				rec := serve(false, method, path)
				// Go's own mux body, not merely 404: the handler never answers
				// one, but this is the claim that it was never reached.
				Expect(rec.Code).To(Equal(http.StatusNotFound))
				Expect(rec.Body.String()).To(ContainSubstring("404 page not found"))
			},
			ocspPaths,
		)

		DescribeTable("serves the responder to a client with no certificate when set",
			func(method, path string) {
				rec := serve(true, method, path)
				// An empty or three-byte request is malformed, and only the
				// responder answers that with an OCSP response.
				Expect(rec.Code).To(Equal(http.StatusBadRequest))
				Expect(rec.Header().Get("Content-Type")).To(Equal("application/ocsp-response"))
			},
			ocspPaths,
		)
	})
})
