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

package ca

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"log/slog"
	"maps"
	"math/big"
	"net"
	"time"

	"github.com/voxpupuli/openvox-ca/internal/storage"
)

// SHA256ColonFingerprint renders the SHA-256 digest of der as colon-separated
// lower-case hex pairs. It is the single producer of the fingerprint stored in
// the certificate index and emitted by the status API, so the two never
// disagree on the digest; the API upper-cases it on the way out, as OpenVox
// Server sends it (see api.responseFingerprint), so stored rows need no
// rewrite.
func SHA256ColonFingerprint(der []byte) string {
	sum := sha256.Sum256(der)
	return colonHex(sum[:])
}

// IPAddressStrings renders IP address SANs as text, in certificate order. It is
// the single producer of the form stored in the certificate index and emitted
// by the status API, so the indexed and per-certificate paths never disagree.
//
// The form is net.IP.String()'s: an IPv6 address is compressed (2001:db8::1),
// where OpenVox Server writes Java's uncompressed form (2001:db8:0:0:0:0:0:1).
// Both name the same address, and the difference is kept deliberately rather
// than reproducing Java's formatting.
func IPAddressStrings(ips []net.IP) []string {
	if len(ips) == 0 {
		return nil
	}
	out := make([]string, len(ips))
	for i, ip := range ips {
		out[i] = ip.String()
	}
	return out
}

// certProjectionFor derives the certificate-index display projection from a
// parsed certificate, with its fingerprints in algs besides SHA-256. Every
// field is immutable for the certificate's life, which is what makes storing
// them alongside the inventory row safe: they can never drift from the PEM
// because neither can change after signing.
func certProjectionFor(cert *x509.Certificate, algs []FingerprintAlgorithm) storage.CertProjection {
	return storage.CertProjection{
		Fingerprint:    SHA256ColonFingerprint(cert.Raw),
		DNSAltNames:    cert.DNSNames,
		IPAltNames:     IPAddressStrings(cert.IPAddresses),
		AuthExtensions: AuthExtensionMap(cert.Extensions),
		Fingerprints:   OtherFingerprints(algs, cert.Raw),
	}
}

// LacksFingerprints reports whether proj is missing any of the fingerprints
// in algs. A projection written while the CA reported fewer digests than it
// does now is one, and the startup repair pass rewrites it from the PEM.
// Until it does, the status API answers that row from the PEM as well.
func LacksFingerprints(proj storage.CertProjection, algs []FingerprintAlgorithm) bool {
	for _, alg := range algs {
		if _, ok := proj.Fingerprints[string(alg)]; !ok {
			return true
		}
	}
	return false
}

// needsProjection reports whether rebuildCertIndex should rewrite rec's
// projection from the stored PEM: it has none, or it lacks a fingerprint the
// CA now reports.
func (c *CA) needsProjection(rec storage.CertRecord) bool {
	return rec.Fingerprint == "" || LacksFingerprints(rec.CertProjection, c.StatusFingerprintAlgorithms)
}

// rebuildCertIndex reconciles the certificate index with its authoritative
// sources: stored certificate PEMs (for the display projection) and the
// in-memory CRL cache (for revocation state). It is a no-op on backends
// without the CertIndex capability, cheap when the index is already in sync,
// and safe to re-run at every startup — the index is a projection, and this
// is the repair path that makes that claim honest. Rows are touched only when
// they disagree with the artefacts:
//
//   - a record missing its projection (typically imported from a legacy
//     inventory blob, where rows carry no display fields) is backfilled by
//     parsing the subject's stored PEM once;
//   - so is a record whose projection lacks a fingerprint in one of
//     StatusFingerprintAlgorithms, written before that digest was configured;
//   - a record whose revocation state disagrees with the signed CRL is
//     rewritten to match it.
//
// Only records the index can ever serve (the latest issuance per subject with
// a stored certificate) are reconciled; historical rows are invisible to
// Statuses, so their staleness is harmless. Failures are logged and skipped
// rather than propagated: a partially repaired index still degrades
// gracefully, because readers fall back to the PEM for any record left
// without a projection or lacking a configured fingerprint. c.mu must be held
// by the caller (for cachedCRL).
func (c *CA) rebuildCertIndex(ctx context.Context) {
	records, ok, err := c.Storage.CertStatuses(ctx, "")
	if !ok {
		return
	}
	if err != nil {
		slog.Warn("Certificate index repair: listing index records failed", "error", err)
		return
	}

	revoked := c.revokedSerialsLocked()

	// The backfill reads and parses one stored PEM per record missing its
	// projection or a configured fingerprint, so the first start after a
	// blob→SQL migration, or after a digest is added to
	// StatusFingerprintAlgorithms, legitimately takes a while on a large
	// fleet. Announce the work up front and report progress, so the operator
	// watching that first start sees a moving backfill rather than an apparent
	// hang between "Loaded the existing CA certificate and key" and the listener
	// coming up.
	var missing int
	for _, rec := range records {
		if rec.State != storage.CertStateUnknown && c.needsProjection(rec) {
			missing++
		}
	}
	if missing > 0 {
		slog.Info("Certificate index repair: backfilling projections from stored certificates",
			"records", missing)
	}

	const progressEvery = 1000
	var projected, restated int
	for i, rec := range records {
		// The backfill is one stored-PEM read and one row write per record, so on
		// a large fleet this pass runs for minutes -- and it inherits whatever
		// budget Init had, which on the lost-bootstrap-race path is the 60-second
		// bootstrap-lock timeout. Without this check a cancelled context produced
		// one warning per remaining record, burying the cause under thousands of
		// lines, and then reported "Certificate index repaired" for a pass that
		// had done a quarter of the work.
		if err := ctx.Err(); err != nil {
			slog.Warn("Certificate index repair interrupted; the next start resumes it",
				"records_done", i, "records_total", len(records),
				"projections_backfilled", projected, "states_corrected", restated,
				"error", err)
			return
		}
		if rec.State == storage.CertStateUnknown {
			// The backend cannot address this record's serial one-to-one
			// (duplicated legacy serial on etcd/redis): index writes for it are
			// refused, so backfill and reconciliation can never converge.
			// Readers derive its state from the CRL instead; skip it rather
			// than re-attempt and warn on every start.
			continue
		}
		if c.needsProjection(rec) && c.backfillCertProjection(ctx, rec) {
			projected++
			if projected%progressEvery == 0 {
				slog.Info("Certificate index repair: backfill progress",
					"done", projected, "total", missing)
			}
		}

		// Serials are stored verbatim as issued; normalise through big.Int for
		// the CRL comparison so legacy zero-padded forms still match, but keep
		// the verbatim form for the row update.
		n := new(big.Int)
		if _, ok := n.SetString(rec.Serial, 16); !ok {
			slog.Warn("Certificate index repair: malformed serial in index record",
				"subject", rec.Subject, "serial", rec.Serial)
			continue
		}
		revokedAt, inCRL := revoked[serialHexStr(n)]
		switch {
		case inCRL && rec.State != storage.CertStateRevoked:
			if err := c.Storage.MarkCertRevoked(ctx, rec.Serial, revokedAt); err != nil {
				slog.Warn("Certificate index repair: marking record revoked failed",
					"subject", rec.Subject, "serial", rec.Serial, "error", err)
			} else {
				restated++
			}
		case !inCRL && rec.State == storage.CertStateRevoked:
			if err := c.Storage.ClearCertRevoked(ctx, rec.Serial); err != nil {
				slog.Warn("Certificate index repair: clearing stale revocation failed",
					"subject", rec.Subject, "serial", rec.Serial, "error", err)
			} else {
				restated++
			}
		}
	}
	if projected > 0 || restated > 0 {
		slog.Info("Certificate index repaired",
			"projections_backfilled", projected, "states_corrected", restated)
	}
}

// RevokedSerials returns the CRL's revocations as normalised serial → revocation
// time, built once from the cached CRL.
//
// Exported because the certificate-index read path needs the same answer the
// repair pass needs, and needs it for a whole page of records: one pass over the
// CRL plus a map lookup per record, rather than a linear scan of the CRL per
// record. Taking the state from the index row instead would be cheaper still and
// is what the handler used to do -- but the row is a projection that a swallowed
// write can leave behind, and the CRL is the signed fact.
func (c *CA) RevokedSerials() map[string]time.Time {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.revokedSerialsLocked()
}

// revokedSerialsLocked is RevokedSerials for a caller that already holds c.mu.
// Init does, for the whole of itself, and the repair pass runs inside it -- so
// taking the read lock there would deadlock, sync.RWMutex being non-reentrant.
func (c *CA) revokedSerialsLocked() map[string]time.Time {
	revoked := make(map[string]time.Time)
	if c.cachedCRL != nil {
		for _, entry := range c.cachedCRL.RevokedCertificateEntries {
			revoked[serialHexStr(entry.SerialNumber)] = entry.RevocationTime
		}
	}
	return revoked
}

// backfillCertProjection rewrites rec's display projection from the subject's
// stored PEM, reporting whether it did: one that is missing, or one lacking a
// fingerprint in StatusFingerprintAlgorithms. The PEM must carry rec's
// serial: a mismatch means the row does not describe the stored certificate
// (e.g. a crash window between blob and inventory writes) and is left alone
// rather than stamped with another certificate's fields.
func (c *CA) backfillCertProjection(ctx context.Context, rec storage.CertRecord) bool {
	certPEM, err := c.Storage.GetCert(ctx, rec.Subject)
	if err != nil {
		slog.Warn("Certificate index repair: reading stored certificate failed",
			"subject", rec.Subject, "error", err)
		return false
	}
	block, _ := pem.Decode(certPEM)
	if block == nil {
		slog.Warn("Certificate index repair: stored certificate is not PEM", "subject", rec.Subject)
		return false
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		slog.Warn("Certificate index repair: parsing stored certificate failed",
			"subject", rec.Subject, "error", err)
		return false
	}

	recSerial := new(big.Int)
	if _, ok := recSerial.SetString(rec.Serial, 16); !ok {
		return false
	}
	if recSerial.Cmp(cert.SerialNumber) != 0 {
		slog.Warn("Certificate index repair: stored certificate serial does not match index record, leaving the record as it is",
			"subject", rec.Subject, "index_serial", rec.Serial, "cert_serial", serialHexStr(cert.SerialNumber))
		return false
	}

	// Keep any fingerprint the row already holds: the serial check above makes
	// it this certificate's, and dropping it would make a change to a list that
	// is not a superset of the old one, or a rollback, rewrite every row again.
	proj := certProjectionFor(cert, c.StatusFingerprintAlgorithms)
	if len(rec.Fingerprints) > 0 {
		merged := maps.Clone(rec.Fingerprints)
		maps.Copy(merged, proj.Fingerprints)
		proj.Fingerprints = merged
	}
	if err := c.Storage.SetCertProjection(ctx, rec.Serial, proj); err != nil {
		slog.Warn("Certificate index repair: writing projection failed",
			"subject", rec.Subject, "serial", rec.Serial, "error", err)
		return false
	}
	return true
}
