// Copyright (C) 2026 Trevor Vaughan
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

package api

import (
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/voxpupuli/openvox-ca/internal/ca"
)

// hasPpCliAuth reports whether cert carries the ca.OIDPpCliAuth extension
// with the UTF8String value "true".
func hasPpCliAuth(cert *x509.Certificate) bool {
	for _, ext := range cert.Extensions {
		if ext.Id.Equal(ca.OIDPpCliAuth) {
			var value string
			if rest, err := asn1.Unmarshal(ext.Value, &value); err == nil && len(rest) == 0 {
				return value == "true"
			}
			return false
		}
	}
	return false
}

// isAdmin reports whether the client is authorized for admin-only operations,
// **within the domain that verified it**.
//
// A CN-based identity claim is only meaningful inside the namespace of the
// issuer that made it: every CA has its own namespace of names it has signed,
// and a name means nothing outside the one it was issued in. So the allow list
// consulted is the matched domain's, never a global one — which is what makes
// "an administrator of the Server CA" expressible without also trusting that
// name from anywhere else.
//
// pp_cli_auth is honoured per domain for the same reason. For our own CA it is
// on unless no_pp_cli_auth says otherwise, exactly as before; for a foreign
// issuer it is off unless that entry opts in, because honouring it delegates
// admin admission to that CA entirely.
func isAdmin(domain *TrustDomain, clientCert *x509.Certificate, clientCN string) bool {
	return domain.IsAdminCN(clientCN) || (domain.PpCliAuth && hasPpCliAuth(clientCert))
}

type authTier int

const (
	tierPublic      authTier = iota // no client cert required
	tierOwnClient                   // a client certificate THIS CA issued
	tierSelfOrAdmin                 // own cert or an admin CN
	tierAdminOnly                   // admin CN only
)

// newAuthMiddleware returns an http.Handler that wraps next with mTLS authorization.
// If cfg is nil (no TLS configured) all requests pass through unconditionally,
// preserving plain HTTP / dev-mode compatibility.
//
// SECURITY: This is the primary access control enforcement point.
// All non-public requests are validated through a four-tier model:
//   - tierPublic: no client cert required (bootstrap endpoints)
//   - tierOwnClient: a client certificate this CA itself issued
//   - tierSelfOrAdmin: own cert or admin CN
//   - tierAdminOnly: admin CN only (signing, revocation, generation, operator renewal, status reads)
//
// tierOwnClient was tierAnyClient ("any certificate that chains to our trust
// anchor"). The two only ever coincided because there was a single issuer; once
// a client can be issued by a foreign CA they are different questions, and the
// endpoints in this tier act on *our* namespace. Renaming rather than
// redefining forces every call site to be re-read.
//
// NIST 800-53: AC-3 (Access Enforcement), IA-3 (Device Identification and Authentication)
func newAuthMiddleware(cfg *AuthConfig, myCA *ca.CA, next http.Handler) http.Handler {
	if cfg == nil {
		return next
	}

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tier := lookupTier(r.Method, r.URL.Path, cfg)

		// Public endpoints need no cert.
		if tier == tierPublic {
			next.ServeHTTP(w, r)
			return
		}

		// Non-TLS connections (shouldn't happen when TLS is configured, but be safe).
		if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
			http.Error(w, "client certificate required", http.StatusForbidden)
			return
		}

		clientCert := r.TLS.PeerCertificates[0]

		// SECURITY: attribute the certificate to exactly one trust domain, by
		// verifying against each domain's anchors alone. The domain that
		// verifies establishes both trust and identity namespace; everything
		// below — admin, revocation, CN scoping — is decided by it.
		// NIST 800-53: IA-5(2) (PKI-Based Authentication)
		verified, err := attribute(cfg.Domains, clientCert, r.TLS.PeerCertificates[1:])
		if err != nil {
			slog.Warn("Auth: client cert verification failed",
				"client", clientPrincipal{cn: clientCert.Subject.CommonName}, "error", err)
			http.Error(w, "access denied", http.StatusForbidden)
			return
		}
		domain := verified.Domain

		clientCN := clientCert.Subject.CommonName

		// Attribution is not recoverable downstream: a handler sees the
		// certificate but not which domain's anchors verified it, and the name
		// alone is not an identity once client_ca is configured. Recording it
		// here is what lets the destructive-operation tracker and every handler
		// log line name a principal rather than a string.
		principal := clientPrincipal{cn: clientCN, domain: domain}
		r = r.WithContext(withPrincipal(r.Context(), principal))

		// SECURITY: revocation. For our own domain this is the check it has
		// always been: the presented certificate's serial against our own CRL,
		// not the certificate on disk for the same CN, so an old revoked
		// credential is rejected even after re-issuance. Fail-closed — a CRL
		// read error is a denial.
		//
		// For a foreign domain our CRL says nothing, and serial numbers are
		// unique only per issuer, so consulting it could even reject a valid
		// client on a collision. Those go to that domain's own CRLs, and the
		// walk covers the whole verified chain rather than just the leaf: a
		// sibling CA revoked by the shared root must not go on authenticating
		// its leaves.
		// NIST 800-53: IA-5(2) (PKI-Based Authentication), SC-17 (PKI Certificates)
		// The own arm checks the leaf's serial alone, where the foreign arm walks
		// every issuer in the chain. That is sound only because this CA issues no
		// CA certificates -- signing.go sets IsCA false on everything it signs,
		// refuses a CSR asserting CA:TRUE, and import refuses a CA certificate --
		// so our chains are never longer than leaf plus us, and there is no
		// intermediate whose own revocation could be missed. If that ever
		// changes, this arm has to walk too.
		if domain.IsOwn() {
			if revoked, err := myCA.IsRevokedSerial(r.Context(), clientCert.SerialNumber); err != nil || revoked {
				if err != nil {
					slog.Warn("Auth: CRL check failed (denying)", "client", principal, "error", err)
				} else {
					slog.Warn("Auth: client cert is revoked", "client", principal)
				}
				http.Error(w, "access denied", http.StatusForbidden)
				return
			}
		} else if err := checkChainRevocation(verified.Chain, domain.RevocationSet(),
			cfg.revocationPolicy(), time.Now()); err != nil {
			// Counted only when revocation information was *missing*, never when
			// it was found and said the client is revoked. Load-time coverage
			// can only estimate which anchors matter -- it cannot know which
			// chains will arrive -- so this is the signal that says clients are
			// being turned away for want of a CRL, right now, and for which
			// domain. Counting a successful revocation here instead made the
			// alert driveable at will by the holder of a revoked certificate,
			// which is the one population revocation exists to exclude.
			if cfg.OnRevocationRefusal != nil && errors.Is(err, ErrNoUsableCRL) {
				cfg.OnRevocationRefusal(domain.Name)
			}
			slog.Warn("Auth: foreign client cert failed revocation checking",
				"client", principal, "error", err)
			http.Error(w, "access denied", http.StatusForbidden)
			return
		}

		switch tier {
		case tierOwnClient:
			// Operations on our own namespace: renewing a certificate we
			// issued. A foreign certificate is authenticated but has no
			// standing here, whatever name it carries.
			if domain.IsOwn() {
				next.ServeHTTP(w, r)
			} else {
				slog.Warn("Auth: rejecting a foreign client certificate for an own-domain operation",
					"client", principal)
				http.Error(w, "access denied", http.StatusForbidden)
			}

		case tierSelfOrAdmin:
			// The self-match is scoped to our own domain for the same reason:
			// without it, a foreign certificate named agent1.example.com could
			// read *our* agent1.example.com's pending CSR. Only an information
			// leak — a public key and requested extensions — but the same
			// defect class, and the rule closes it for free.
			subject := extractPathSubject(r.URL.Path)
			selfMatch := domain.IsOwn() && subject != "" && clientCN == subject
			if isAdmin(domain, clientCert, clientCN) || selfMatch {
				next.ServeHTTP(w, r)
			} else {
				denyWithLog(w, r, principal, "not an admin and not the subject of the request")
			}

		case tierAdminOnly:
			if isAdmin(domain, clientCert, clientCN) {
				next.ServeHTTP(w, r)
			} else {
				denyWithLog(w, r, principal, "route requires admin access")
			}

		default:
			denyWithLog(w, r, principal, "unclassified route")
		}
	})
}

// denyWithLog rejects a request and records who was refused what, and why.
//
// The HTTP metrics carry no path label, so a 403 is otherwise invisible beyond a
// counter: an operator whose tooling broke against a tier change has nothing to
// correlate against. Logged at Warn because a denial on these routes is either a
// misconfiguration or an attempt, and both are worth seeing.
//
// Both the path and the CN are sanitised first — the path here, the CN inside
// clientPrincipal.LogValue. The path is straightforwardly attacker-controlled —
// net/http decodes %0A into a real newline, so a request for
// /certificate_status/a%0A... puts one in the log record. The CN is less
// obvious: it comes from a certificate verified against a trust anchor, which
// used to mean our own CA and no longer does. A client_ca entry trusts an issuer
// the operator does not necessarily control, and nothing stops that issuer
// putting a newline in a common name.
//
// slog's own handlers happen to quote both, so nothing is forged today. That is
// a property of the handler, not of this call site, and a log that is later
// piped through anything less careful should not become a way to write arbitrary
// lines into it.
func denyWithLog(w http.ResponseWriter, r *http.Request, principal clientPrincipal, reason string) {
	// The principal, not just the CN: it carries the domain that vouched for the
	// name, and without it a denial record cannot say which ops-admin was
	// refused once client_ca is configured.
	slog.Warn("Request denied by authorisation middleware",
		"method", r.Method, "path", sanitiseForLog(r.URL.Path),
		"client", principal, "reason", reason)
	http.Error(w, "access denied", http.StatusForbidden)
}

// maxLoggedValue bounds a sanitised log field. Long enough for any real path or
// common name, short enough that a large request cannot pad the log.
const maxLoggedValue = 256

// sanitiseForLog makes an untrusted string safe to put in a log record:
// control characters become U+FFFD and the result is truncated.
//
// The two ReplaceAll calls look redundant beside the Map that follows, and
// functionally they are — the Map already covers CR and LF along with every
// other control character. They are here because CodeQL's log-injection query
// recognises replacement of those two specifically as a sanitiser and does not
// model strings.Map, so without them the taint is reported as flowing straight
// through this function. Writing the check twice is a smaller price than either
// suppressing a real query or leaving a security alert open on the assumption
// that a reviewer will re-derive this argument.
func sanitiseForLog(s string) string {
	if len(s) > maxLoggedValue {
		// Back off to a rune boundary. The cut is in bytes, and this is exported
		// for values that are not ASCII by construction -- a CRL's issuer DN is
		// chosen by whoever wrote the file -- so slicing at 256 can land inside
		// a multi-byte rune and emit an invalid UTF-8 sequence. strings.Map
		// below does not repair it: a decoding error yields RuneError, which is
		// not a control character, so it passes straight through into the
		// record. Trimming loses at most three bytes of a value already being
		// truncated.
		cut := maxLoggedValue
		for cut > 0 && !utf8.RuneStart(s[cut]) {
			cut--
		}
		s = s[:cut] + "…"
	}
	s = strings.ReplaceAll(s, "\n", "\uFFFD")
	s = strings.ReplaceAll(s, "\r", "\uFFFD")
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return '\uFFFD'
		}
		return r
	}, s)
}

// SanitiseForLog is sanitiseForLog for callers outside this package.
//
// Exported because the same untrusted values reach log records from
// cmd/openvox-ca -- a CRL's issuer DN, chosen freely by whoever wrote the file
// -- and a second implementation there would be a second thing to keep correct.
// The CodeQL argument in sanitiseForLog's comment applies to those call sites
// identically, and it is the kind of reasoning that survives in one place and
// not in two.
func SanitiseForLog(s string) string { return sanitiseForLog(s) }

// sanitiseAllForLog applies sanitiseForLog to every element, for the bulk
// endpoints whose request bodies carry a list of names.
//
// The list is bounded as well as the elements: a caller may send thousands of
// certnames in one body, and a log line naming all of them is a write
// amplification an unauthenticated-shaped request should not buy. The count is
// logged beside it, so a truncated list never reads as the whole request.
func sanitiseAllForLog(values []string) []string {
	const maxLoggedValues = 32
	out := make([]string, 0, min(len(values), maxLoggedValues))
	for i, v := range values {
		if i == maxLoggedValues {
			out = append(out, "…")
			break
		}
		out = append(out, sanitiseForLog(v))
	}
	return out
}

// lookupTier classifies a request into an authorization tier based on method and path.
func lookupTier(method, path string, cfg *AuthConfig) authTier {
	// Strip the /puppet-ca/v1 prefix if present for uniform matching.
	p := strings.TrimPrefix(path, "/puppet-ca/v1")

	switch {
	// Health check probes: always public; orchestrators poll without client certs.
	case method == "GET" && strings.HasPrefix(p, "/healthz/"):
		return tierPublic

	// Public: no cert needed.
	// Signed certs contain no secrets; bootstrapping nodes fetch their cert
	// before they have a client cert, matching Puppet Server 8 behaviour.
	case method == "GET" && strings.HasPrefix(p, "/certificate/"):
		return tierPublic
	case method == "GET" && strings.HasPrefix(p, "/certificate_revocation_list/"):
		return tierPublic
	case method == "PUT" && strings.HasPrefix(p, "/certificate_request/"):
		return tierPublic
	case strings.HasPrefix(p, "/ocsp"):
		// OCSP is always public: clients query before they have a client cert
		// and intermediate caches must be able to fetch responses unauthenticated.
		return tierPublic

	// certificate_status exposes cert metadata (serial numbers, authorization
	// extensions) that could aid infrastructure enumeration, so it is admin-only,
	// matching Puppet Server's shipped auth.conf — which grants both
	// certificate_status and certificate_statuses to pp_cli_auth holders and to
	// nothing else. Operators can still opt in to public access with
	// --allow-public-status for bootstrapping agents that poll status before
	// obtaining a client certificate.
	// NIST 800-53: AC-3 (Access Enforcement)
	case method == "GET" && strings.HasPrefix(p, "/certificate_status/"):
		if cfg != nil && cfg.AllowPublicStatus {
			return tierPublic
		}
		return tierAdminOnly
	case method == "GET" && p == "/expirations":
		return tierPublic

	// Self or admin reads.
	case method == "GET" && strings.HasPrefix(p, "/certificate_request/"):
		return tierSelfOrAdmin

	// Certificate renewal: a client certificate THIS CA issued may renew
	// itself. The handler enforces that the CSR CN matches the authenticated
	// client CN, so an agent can only renew its own certificate — and the tier
	// enforces that the name was ours to begin with, since a CN asserted by a
	// foreign issuer says nothing about our namespace.
	case method == "POST" && p == "/certificate_renewal":
		return tierOwnClient

	// Admin only: all other operations.
	default:
		return tierAdminOnly
	}
}

// extractPathSubject returns the {subject} segment from certificate/status/request paths.
func extractPathSubject(path string) string {
	path = strings.TrimPrefix(path, "/puppet-ca/v1")
	for _, prefix := range []string{
		"/certificate/",
		"/certificate_status/",
		"/certificate_request/",
	} {
		if strings.HasPrefix(path, prefix) {
			return strings.TrimPrefix(path, prefix)
		}
	}
	return ""
}
