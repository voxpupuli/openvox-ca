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

package ca_test

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"os"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	"github.com/voxpupuli/vx-cadno/internal/ca"
	"github.com/voxpupuli/vx-cadno/internal/storage"
	"github.com/voxpupuli/vx-cadno/internal/testutil"
)

// parseStoredCRL is a test helper that loads and parses the CRL currently in
// storage so assertions can inspect its number, validity, and entries.
func parseStoredCRL(store *storage.StorageService) *x509.RevocationList {
	crlPEM, err := store.GetCRL(context.Background())
	Expect(err).NotTo(HaveOccurred())
	block, _ := pem.Decode(crlPEM)
	Expect(block).NotTo(BeNil())
	crl, err := x509.ParseRevocationList(block.Bytes)
	Expect(err).NotTo(HaveOccurred())
	return crl
}

var _ = Describe("CA CRL reissuance", func() {
	var (
		tmpDir string
		myCA   *ca.CA
		store  *storage.StorageService
	)

	BeforeEach(func() {
		var err error
		tmpDir, err = os.MkdirTemp("", "vx-cadno-crl-test")
		Expect(err).NotTo(HaveOccurred())

		store = storage.New(tmpDir)
		myCA = ca.New(store, ca.AutosignConfig{Mode: "off"}, "puppet.test")

		Expect(store.EnsureDirs(context.Background())).To(Succeed())
		Expect(store.SaveCAKey(context.Background(), cachedKeyPEM)).To(Succeed())
		Expect(store.SaveCACert(context.Background(), cachedCrtPEM)).To(Succeed())
		Expect(store.UpdateCRL(context.Background(), cachedCrlPEM)).To(Succeed())
		Expect(store.WriteSerial(context.Background(), "0001")).To(Succeed())
		Expect(store.TouchInventory(context.Background())).To(Succeed())
		Expect(myCA.Init(context.Background())).To(Succeed())
	})

	AfterEach(func() {
		os.RemoveAll(tmpDir)
	})

	Describe("ReissueCRL", func() {
		It("bumps the CRL number and refreshes the validity window", func() {
			before := parseStoredCRL(store)

			Expect(myCA.ReissueCRL(context.Background())).To(Succeed())

			after := parseStoredCRL(store)
			Expect(after.Number.Cmp(before.Number)).To(Equal(1), "CRL number must increase")
			// A freshly reissued CRL should carry the full default validity
			// window (30 days) from now, allowing slack for execution time and
			// the whole-second truncation x509 applies to CRL timestamps.
			Expect(after.NextUpdate).To(BeTemporally("~", time.Now().Add(30*24*time.Hour), time.Minute))
		})

		It("preserves existing revocation entries", func() {
			// Sign and revoke a node so the CRL has an entry to preserve.
			csrPEM, err := testutil.GenerateCSR("crl-preserve-node")
			Expect(err).NotTo(HaveOccurred())
			_, err = myCA.SaveRequest(context.Background(), "crl-preserve-node", csrPEM)
			Expect(err).NotTo(HaveOccurred())
			_, err = myCA.Sign(context.Background(), "crl-preserve-node")
			Expect(err).NotTo(HaveOccurred())
			Expect(myCA.Revoke(context.Background(), "crl-preserve-node")).Error().To(Succeed())

			before := parseStoredCRL(store)
			Expect(before.RevokedCertificateEntries).To(HaveLen(1))
			revokedSerial := before.RevokedCertificateEntries[0].SerialNumber

			Expect(myCA.ReissueCRL(context.Background())).To(Succeed())

			after := parseStoredCRL(store)
			Expect(after.RevokedCertificateEntries).To(HaveLen(1))
			Expect(after.RevokedCertificateEntries[0].SerialNumber.Cmp(revokedSerial)).To(Equal(0))
			Expect(after.Number.Cmp(before.Number)).To(Equal(1))
		})

		It("keeps the revoked serial recognised after reissuance", func() {
			csrPEM, err := testutil.GenerateCSR("crl-recheck-node")
			Expect(err).NotTo(HaveOccurred())
			_, err = myCA.SaveRequest(context.Background(), "crl-recheck-node", csrPEM)
			Expect(err).NotTo(HaveOccurred())
			certPEM, err := myCA.Sign(context.Background(), "crl-recheck-node")
			Expect(err).NotTo(HaveOccurred())
			Expect(myCA.Revoke(context.Background(), "crl-recheck-node")).Error().To(Succeed())

			block, _ := pem.Decode(certPEM)
			cert, err := x509.ParseCertificate(block.Bytes)
			Expect(err).NotTo(HaveOccurred())

			Expect(myCA.ReissueCRL(context.Background())).To(Succeed())

			revoked, err := myCA.IsRevokedSerial(context.Background(), cert.SerialNumber)
			Expect(err).NotTo(HaveOccurred())
			Expect(revoked).To(BeTrue())
		})
	})

	Describe("RefreshCRLIfDue", func() {
		It("does nothing when the CRL is still well within its validity", func() {
			// Establish a known-fresh CRL (NextUpdate ~ now + crlValidity).
			Expect(myCA.ReissueCRL(context.Background())).To(Succeed())
			before := parseStoredCRL(store)

			// A one-hour refresh window against a multi-day-valid CRL: not due.
			reissued, err := myCA.RefreshCRLIfDue(context.Background(), time.Hour)
			Expect(err).NotTo(HaveOccurred())
			Expect(reissued).To(BeFalse())

			after := parseStoredCRL(store)
			Expect(after.Number.Cmp(before.Number)).To(Equal(0), "CRL must be untouched")
		})

		It("re-signs when remaining validity is within the refresh window", func() {
			Expect(myCA.ReissueCRL(context.Background())).To(Succeed())
			before := parseStoredCRL(store)

			// A refresh window far larger than the CRL's remaining validity
			// forces the refresh to fire.
			reissued, err := myCA.RefreshCRLIfDue(context.Background(), 3650*24*time.Hour)
			Expect(err).NotTo(HaveOccurred())
			Expect(reissued).To(BeTrue())

			after := parseStoredCRL(store)
			Expect(after.Number.Cmp(before.Number)).To(Equal(1))
			Expect(after.NextUpdate).To(BeTemporally("~", time.Now().Add(30*24*time.Hour), time.Minute))
		})

		It("is idempotent across replicas: a second due-check finds it fresh", func() {
			// First replica refreshes...
			reissued, err := myCA.RefreshCRLIfDue(context.Background(), 3650*24*time.Hour)
			Expect(err).NotTo(HaveOccurred())
			Expect(reissued).To(BeTrue())
			afterFirst := parseStoredCRL(store)

			// ...a second replica running the same check with a normal window
			// sees a fresh CRL and does not re-sign again.
			reissued, err = myCA.RefreshCRLIfDue(context.Background(), time.Hour)
			Expect(err).NotTo(HaveOccurred())
			Expect(reissued).To(BeFalse())

			afterSecond := parseStoredCRL(store)
			Expect(afterSecond.Number.Cmp(afterFirst.Number)).To(Equal(0))
		})
	})

	Describe("CRLSnapshot", func() {
		It("reports the cached CRL's number, window and entry count", func() {
			stored := parseStoredCRL(store)

			snap, ok := myCA.CRLSnapshot()
			Expect(ok).To(BeTrue())
			Expect(snap.Number).To(Equal(stored.Number))
			Expect(snap.NextUpdate).To(BeTemporally("==", stored.NextUpdate))
			Expect(snap.Revoked).To(Equal(len(stored.RevokedCertificateEntries)))
		})

		It("counts the certificates actually on the CRL", func() {
			// The seeded CRL is empty, so asserting against a length read back
			// from the same CRL compares 0 with 0 — an implementation that
			// returned a constant would pass. Revoke something and assert the
			// literal count, since this is the number the service manager's
			// status line renders.
			csrPEM, err := testutil.GenerateCSR("crl-snapshot-node")
			Expect(err).NotTo(HaveOccurred())
			_, err = myCA.SaveRequest(context.Background(), "crl-snapshot-node", csrPEM)
			Expect(err).NotTo(HaveOccurred())
			_, err = myCA.Sign(context.Background(), "crl-snapshot-node")
			Expect(err).NotTo(HaveOccurred())
			Expect(myCA.Revoke(context.Background(), "crl-snapshot-node")).Error().To(Succeed())

			snap, ok := myCA.CRLSnapshot()
			Expect(ok).To(BeTrue())
			Expect(snap.Revoked).To(Equal(1))
		})

		It("adopts a CRL another replica re-signed", func() {
			// A replica that never wins the re-sign race would otherwise serve
			// the window it cached at startup forever, and report EXPIRED in
			// the status line while storage holds a fresh CRL.
			before, ok := myCA.CRLSnapshot()
			Expect(ok).To(BeTrue())

			// Stand in for the other replica: re-sign through a second CA
			// instance over the same storage, leaving this one's cache stale.
			other := ca.New(store, ca.AutosignConfig{Mode: "off"}, "puppet.test")
			Expect(other.Init(context.Background())).To(Succeed())
			Expect(other.ReissueCRL(context.Background())).To(Succeed())

			stale, _ := myCA.CRLSnapshot()
			Expect(stale.Number).To(Equal(before.Number), "this replica has not noticed yet")

			// A due-check that finds the CRL fresh must still adopt it.
			reissued, err := myCA.RefreshCRLIfDue(context.Background(), time.Hour)
			Expect(err).NotTo(HaveOccurred())
			Expect(reissued).To(BeFalse(), "another replica already re-signed it")

			after, ok := myCA.CRLSnapshot()
			Expect(ok).To(BeTrue())
			Expect(after.Number.Cmp(before.Number)).To(Equal(1))
			Expect(after.NextUpdate).To(BeTemporally(">", before.NextUpdate))
		})

		It("populates an empty cache from a CRL that is not due", func() {
			// The c.cachedCRL == nil arm of the adoption guard: a CA whose
			// cache was never seeded still has to pick up what storage holds,
			// which is the shape of the failure the guard exists to close.
			fresh := ca.New(store, ca.AutosignConfig{Mode: "off"}, "puppet.test")
			_, ok := fresh.CRLSnapshot()
			Expect(ok).To(BeFalse(), "nothing cached yet")

			// LoadKey reads the key and cert without the rest of Init, so the
			// CRL cache stays empty — the state a replica is in before its
			// first refresh pass.
			_, err := fresh.LoadKey(context.Background())
			Expect(err).NotTo(HaveOccurred())

			reissued, err := fresh.RefreshCRLIfDue(context.Background(), time.Hour)
			Expect(err).NotTo(HaveOccurred())
			Expect(reissued).To(BeFalse(), "the stored CRL is still well within its window")

			snap, ok := fresh.CRLSnapshot()
			Expect(ok).To(BeTrue(), "the not-due branch must still populate the cache")
			Expect(snap.Number).NotTo(BeNil())
		})

		It("does not adopt a CRL older than the one already cached", func() {
			// The guard is a comparison, not an assignment: an unconditional
			// c.cachedCRL = crl would pass every other spec here. What that
			// would cost is the CRL number going backwards on a replica whose
			// storage read raced a re-sign.
			Expect(myCA.ReissueCRL(context.Background())).To(Succeed())
			ahead, ok := myCA.CRLSnapshot()
			Expect(ok).To(BeTrue())

			// Put an older CRL back into storage behind the CA's back, then
			// let a not-due refresh read it.
			Expect(store.UpdateCRL(context.Background(), cachedCrlPEM)).To(Succeed())
			stored := parseStoredCRL(store)
			Expect(stored.Number.Cmp(ahead.Number)).To(Equal(-1), "storage is now behind the cache")

			reissued, err := myCA.RefreshCRLIfDue(context.Background(), time.Hour)
			Expect(err).NotTo(HaveOccurred())
			Expect(reissued).To(BeFalse())

			after, ok := myCA.CRLSnapshot()
			Expect(ok).To(BeTrue())
			Expect(after.Number).To(Equal(ahead.Number), "the cache must not go backwards")
		})

		It("tracks re-signs of the CRL", func() {
			before, ok := myCA.CRLSnapshot()
			Expect(ok).To(BeTrue())

			Expect(myCA.ReissueCRL(context.Background())).To(Succeed())

			after, ok := myCA.CRLSnapshot()
			Expect(ok).To(BeTrue())
			Expect(after.Number.Cmp(before.Number)).To(Equal(1))
			Expect(after.NextUpdate).To(BeTemporally(">", before.NextUpdate))
		})

		It("hands back a copy, so callers cannot mutate the cached CRL", func() {
			snap, ok := myCA.CRLSnapshot()
			Expect(ok).To(BeTrue())
			snap.Number.SetInt64(9999)

			again, _ := myCA.CRLSnapshot()
			Expect(again.Number.Int64()).NotTo(Equal(int64(9999)))
		})

		It("reports no CRL before the CA is initialised", func() {
			_, ok := ca.New(store, ca.AutosignConfig{Mode: "off"}, "puppet.test").CRLSnapshot()
			Expect(ok).To(BeFalse())
		})
	})

	Describe("DefaultCRLRefreshBefore", func() {
		It("defaults to a third of the CRL validity window", func() {
			// Default validity is 30 days; a third is 10 days.
			Expect(myCA.DefaultCRLRefreshBefore()).To(Equal(30 * 24 * time.Hour / 3))
		})

		It("tracks a custom CRL validity", func() {
			myCA.CRLValidityDays = 9
			Expect(myCA.DefaultCRLRefreshBefore()).To(Equal(3 * 24 * time.Hour))
		})
	})
})

// Guard against an empty-storage edge case so a missing CRL surfaces an error
// rather than a panic.
var _ = Describe("CA CRL reissuance without stored CRL", func() {
	It("returns an error when no CRL is present", func() {
		tmpDir, err := os.MkdirTemp("", "vx-cadno-crl-missing-test")
		Expect(err).NotTo(HaveOccurred())
		defer os.RemoveAll(tmpDir)

		store := storage.New(tmpDir)
		myCA := ca.New(store, ca.AutosignConfig{Mode: "off"}, "puppet.test")
		Expect(store.EnsureDirs(context.Background())).To(Succeed())
		Expect(store.SaveCAKey(context.Background(), cachedKeyPEM)).To(Succeed())
		Expect(store.SaveCACert(context.Background(), cachedCrtPEM)).To(Succeed())

		// Load the CA key/cert without going through Init (which would seed a CRL).
		_, err = myCA.LoadKey(context.Background())
		Expect(err).NotTo(HaveOccurred())

		_, err = myCA.RefreshCRLIfDue(context.Background(), time.Hour)
		Expect(err).To(HaveOccurred())
	})
})
