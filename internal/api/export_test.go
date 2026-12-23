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
	"log/slog"
	"time"
)

// AttributeForTest exposes attribute to the external api_test package.
//
// In an _test.go file so it is compiled only for tests and never becomes part
// of the shipped API. Attribution is the security property the trust-domain
// model exists to establish, and testing it needs sibling CAs under a shared
// root — a topology no exported constructor can assemble.
//
// Returns nil when no domain accepts the certificate.
func AttributeForTest(domains []TrustDomain, cert *x509.Certificate, presented []*x509.Certificate) *TrustDomain {
	got, err := attribute(domains, cert, presented)
	if err != nil {
		return nil
	}
	return got.Domain
}

// CheckChainRevocationForTest exposes checkChainRevocation to the external
// api_test package. Test-only, as above.
func CheckChainRevocationForTest(chain []*x509.Certificate, set *ClientCRLSet, policy string, now time.Time) error {
	return checkChainRevocation(chain, set, policy, now)
}

// SanitiseAllForLogForTest exposes the slice form, used by the bulk endpoints.
var SanitiseAllForLogForTest = sanitiseAllForLog

// ClientCNForTest exposes the raw identity read, which must stay verbatim:
// conflating it with the display form once truncated a name that the renewal
// handler then compared and issued against.
var ClientCNForTest = clientCN

// PrincipalKeyForTest and PrincipalLogValueForTest expose what a client becomes
// once the middleware has attributed it: the key it is counted and audited
// under, and how it renders into a log record. Both take the domain explicitly,
// because attribution is the whole point of the type and a spec that could only
// build an unattributed principal could not tell the domains apart.
func PrincipalKeyForTest(cn string, domain *TrustDomain) string {
	return clientPrincipal{cn: cn, domain: domain}.Key()
}

func PrincipalLogValueForTest(cn string, domain *TrustDomain) slog.Value {
	return clientPrincipal{cn: cn, domain: domain}.LogValue()
}

// SetCSRRateLimitedWarnClockForTest replaces the clock behind the throttled
// Warn for refused CSR submissions, so a spec can move past its interval
// without sleeping. Only that throttle's: the limiter keeps real time.
func SetCSRRateLimitedWarnClockForTest(s *Server, now func() time.Time) {
	s.csrLimitedWarn.now = now
}

// SetReadFaultClockForTest replaces the clock behind route's throttled Warn for
// a failed storage read, as SetCSRRateLimitedWarnClockForTest does for refused
// CSR submissions. Call it before the route's first failure.
func SetReadFaultClockForTest(s *Server, route string, now func() time.Time) {
	s.readFaults.byRoute = map[string]*logThrottle{route: {now: now}}
}
