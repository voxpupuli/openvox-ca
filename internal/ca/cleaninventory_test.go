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
	"bytes"
	"context"
	"crypto/x509"
	"encoding/pem"
	"log/slog"
	"os"
	"path/filepath"
	"strings"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	xocsp "golang.org/x/crypto/ocsp"

	"github.com/voxpupuli/vx-cadno/internal/ca"
	"github.com/voxpupuli/vx-cadno/internal/storage"
)

// Revocation by subject finds the serial through the inventory. Clean is about
// to delete the only other record of it, so it has to revoke the certificate it
// deletes, whatever the inventory lists (#843).
var _ = Describe("Clean of a certificate the inventory has no entry for", func() {
	const subject = "orphan.example.com"

	var (
		ctx     context.Context
		backend *cleanFailBackend
		store   *storage.StorageService
		myCA    *ca.CA
		logs    *bytes.Buffer
		// inventory is the inventory file, which backend hides from store.
		inventory string
	)

	newCA := func(s *storage.StorageService) *ca.CA {
		GinkgoHelper()
		c := ca.New(s, ca.AutosignConfig{Mode: "off"}, "puppet.test")
		c.CAKeyConfig = ca.KeyConfig{Algo: ca.KeyAlgoECDSA, Size: 256}
		c.LeafKeyConfig = ca.KeyConfig{Algo: ca.KeyAlgoECDSA, Size: 256}
		Expect(c.Init(ctx)).To(Succeed())
		return c
	}
	generate := func(c *ca.CA, name string) *x509.Certificate {
		GinkgoHelper()
		res, err := c.Generate(ctx, name, nil)
		Expect(err).NotTo(HaveOccurred())
		block, _ := pem.Decode(res.CertificatePEM)
		Expect(block).NotTo(BeNil())
		cert, err := x509.ParseCertificate(block.Bytes)
		Expect(err).NotTo(HaveOccurred())
		return cert
	}
	revoked := func(cert *x509.Certificate) bool {
		GinkgoHelper()
		is, err := myCA.IsRevokedSerial(ctx, cert.SerialNumber)
		Expect(err).NotTo(HaveOccurred())
		return is
	}
	putStored := func(cert *x509.Certificate) {
		GinkgoHelper()
		Expect(store.SaveCert(ctx, subject,
			pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw}))).To(Succeed())
	}
	// loseInventory removes the inventory with its MAC, as a partial restore
	// does. With the MAC left behind, the missing file is tampering instead.
	loseInventory := func() {
		GinkgoHelper()
		Expect(os.Remove(inventory)).To(Succeed())
		Expect(os.Remove(filepath.Join(filepath.Dir(inventory), ".inventory.hmac"))).To(Succeed())
	}
	// forget drops one certificate's entry, as if vx-cadno had stopped between
	// storing the certificate and recording it.
	forget := func(cert *x509.Certificate) {
		GinkgoHelper()
		dropped, err := store.PruneInventory(ctx, func(e storage.InventoryEntry) bool {
			return strings.TrimPrefix(e.Subject, "/") != cert.Subject.CommonName
		})
		Expect(err).NotTo(HaveOccurred())
		Expect(dropped).To(HaveLen(1))
	}

	BeforeEach(func() {
		ctx = context.Background()
		dir := GinkgoT().TempDir()
		inventory = storage.New(dir).InventoryPath()
		backend = &cleanFailBackend{Backend: storage.NewFilesystemBackend(dir)}
		store = storage.NewWithBackend(backend, filepath.Join(dir, "private"))
		myCA = newCA(store)

		logs = &bytes.Buffer{}
		orig := slog.Default()
		slog.SetDefault(slog.New(slog.NewTextHandler(logs, nil)))
		DeferCleanup(func() { slog.SetDefault(orig) })
	})

	It("revokes it by its own serial and adds the entry, so that the CRL can drop it once expired", func() {
		cert := generate(myCA, subject)
		loseInventory()
		// A restart: this process has not issued the certificate, so its OCSP
		// responder knows the serial only once the entry is added.
		myCA = newCA(store)
		Expect(ocspStatusFor(myCA, cert)).To(Equal(xocsp.Unknown))

		Expect(myCA.Clean(ctx, subject)).Error().To(Succeed())
		Expect(revoked(cert)).To(BeTrue())
		Expect(store.HasCert(ctx, subject)).To(BeFalse())
		Expect(myCA.CleanFailures()).To(HaveKeyWithValue(ca.CleanStepRevoke, uint64(0)))

		entries, err := store.InventoryEntries(ctx)
		Expect(err).NotTo(HaveOccurred())
		Expect(entries).To(HaveLen(1))
		Expect(entries[0].Serial).To(Equal(strings.ToUpper(cert.SerialNumber.Text(16))),
			"the CRL entry is dropped by this serial")
		Expect(entries[0].Subject).To(ContainSubstring(subject))
		Expect(entries[0].NotAfter).To(Equal(cert.NotAfter.UTC().Format(storage.InventoryTimeFormat)))

		Expect(ocspStatusFor(myCA, cert)).To(Equal(xocsp.Revoked))
		Expect(logs.String()).To(ContainSubstring("the stored certificate had no inventory entry"))
		Expect(logs.String()).NotTo(ContainSubstring("revocation cannot proceed"), "it did")
	})

	It("revokes the stored certificate, not only the older one the inventory still lists", func() {
		older := generate(myCA, subject)
		newer := generate(myCA, "elsewhere.example.com")
		forget(newer)
		putStored(newer)

		Expect(myCA.Clean(ctx, subject)).To(Equal(ca.CleanOutcome{Revoked: true, Deleted: true}))
		Expect(revoked(newer)).To(BeTrue(), "the one that was in storage")
		Expect(revoked(older)).To(BeTrue(), "the newest one on record")
	})

	// The certificate on record is revoked first. The caller counts that
	// revocation, so it has to be reported whatever then becomes of the stored
	// certificate.
	Context("when only the certificate on record is newly revoked", func() {
		var older, newer *x509.Certificate

		BeforeEach(func() {
			older = generate(myCA, subject)
			newer = generate(myCA, "elsewhere.example.com")
		})

		It("reports the revocation when the stored one was revoked before", func() {
			Expect(myCA.RevokeSerial(ctx, newer.SerialNumber.Text(16), true)).To(BeTrue())
			forget(newer)
			putStored(newer)

			Expect(myCA.Clean(ctx, subject)).To(Equal(ca.CleanOutcome{Revoked: true, Deleted: true}))
			Expect(revoked(older)).To(BeTrue())
		})

		DescribeTable("reports the revocation beside the error that kept the stored one",
			func(arm func(), because string) {
				forget(newer)
				putStored(newer)
				arm()

				outcome, err := myCA.Clean(ctx, subject)
				Expect(err).To(MatchError(ContainSubstring(because)))
				Expect(outcome).To(Equal(ca.CleanOutcome{Revoked: true}))

				*backend = cleanFailBackend{Backend: backend.Backend}
				Expect(revoked(older)).To(BeTrue())
				Expect(revoked(newer)).To(BeFalse())
				Expect(store.HasCert(ctx, subject)).To(BeTrue())
			},
			Entry("another CA certificate signed it", func() {
				putStored(generate(newCA(storage.New(GinkgoT().TempDir())), subject))
			}, "was not signed by the CA certificate"),
			// As below, the serial on record takes two reads to find.
			Entry("looking its serial up fails", func() { backend.failGet, backend.getsLeft = storage.KeyInventory, 2 },
				"looking up serial"),
			Entry("adding its entry fails", func() { backend.failAppend = storage.KeyInventory },
				"to the inventory: simulated"),
			Entry("the second CRL write fails", func() { backend.failPut, backend.putsLeft = storage.KeyCRL, 1 },
				"revoking serial"),
		)
	})

	It("adds no entry when the inventory lists the certificate, but not as the newest", func() {
		older := generate(myCA, subject)
		Expect(store.DeleteCert(ctx, subject)).To(Succeed())
		newer := generate(myCA, subject)
		putStored(older)

		Expect(myCA.Clean(ctx, subject)).Error().To(Succeed())
		Expect(revoked(older)).To(BeTrue())
		Expect(revoked(newer)).To(BeTrue())
		Expect(store.InventoryEntries(ctx)).To(HaveLen(2))
	})

	Context("when the stored certificate cannot be revoked", func() {
		expectKept := func(because string) {
			GinkgoHelper()
			_, err := myCA.Clean(ctx, subject)
			Expect(err).To(MatchError(ContainSubstring(because)))
			Expect(err).NotTo(MatchError(ca.ErrNotFound))
			Expect(store.HasCert(ctx, subject)).To(BeTrue())
			Expect(myCA.CleanFailures()).To(HaveKeyWithValue(ca.CleanStepRevoke, uint64(1)))
			Expect(myCA.CRLUpdateFailures()).To(BeZero(), "it failed before any CRL work")
			Expect(logs.String()).To(ContainSubstring("No inventory entry for subject"),
				"why the stored certificate had to be read")
		}

		It("keeps a file that is not a certificate", func() {
			Expect(store.SaveCert(ctx, subject, []byte("not a certificate\n"))).To(Succeed())
			expectKept("cannot be parsed")
		})

		It("keeps a certificate that another CA certificate signed, and leaves its serial alone", func() {
			// To a replica still holding a replaced CA certificate, a
			// certificate issued since looks like this.
			foreign := generate(newCA(storage.New(GinkgoT().TempDir())), subject)
			putStored(foreign)
			expectKept("was not signed by the CA certificate")
			Expect(revoked(foreign)).To(BeFalse())
			Expect(store.InventoryEntries(ctx)).To(BeEmpty())
		})
	})

	// Dropping any of these errors would delete a certificate that is still a
	// valid credential, which is what #843 reports.
	DescribeTable("keeps the certificate when storage fails, and finishes when repeated",
		func(arm func(), because string, entriesLeft int) {
			cert := generate(myCA, subject)
			forget(cert)
			arm()

			Expect(myCA.Clean(ctx, subject)).Error().To(MatchError(And(
				ContainSubstring(because), ContainSubstring("which has been kept"))))
			Expect(myCA.CleanFailures()).To(HaveKeyWithValue(ca.CleanStepRevoke, uint64(1)))
			Expect(myCA.CRLUpdateFailures()).To(BeNumerically("==", 1))

			*backend = cleanFailBackend{Backend: backend.Backend}
			Expect(store.HasCert(ctx, subject)).To(BeTrue())
			Expect(revoked(cert)).To(BeFalse())
			Expect(store.InventoryEntries(ctx)).To(HaveLen(entriesLeft))

			Expect(myCA.Clean(ctx, subject)).Error().To(Succeed())
			Expect(store.HasCert(ctx, subject)).To(BeFalse())
			Expect(revoked(cert)).To(BeTrue())
			Expect(store.InventoryEntries(ctx)).To(HaveLen(1), "the entry is added once")
		},
		// The subject's newest entry is looked up first, in two reads: one to
		// verify the inventory and one to search it.
		Entry("looking the serial up", func() { backend.failGet, backend.getsLeft = storage.KeyInventory, 2 },
			"looking up serial", 0),
		Entry("adding the entry", func() { backend.failAppend = storage.KeyInventory },
			"to the inventory: simulated", 0),
		Entry("writing the CRL", func() { backend.failPut = storage.KeyCRL },
			"revoking serial", 1),
	)

	It("is not found by a revocation by subject, which logs the missing file", func() {
		// docs/api.md tells operators to separate a lost inventory from a
		// mistyped certname by whether this line names a path. ca_test.go has
		// the mistyped certname.
		generate(myCA, subject)
		loseInventory()

		Expect(myCA.Revoke(ctx, subject)).Error().To(MatchError(ca.ErrSubjectUnknown))
		Expect(strings.Split(logs.String(), "\n")).To(ContainElement(And(
			ContainSubstring("level=INFO"),
			ContainSubstring("No inventory entry for subject; revocation cannot proceed"),
			ContainSubstring(inventory))))
	})

	It("still cleans a file that is not a certificate when the inventory lists one", func() {
		cert := generate(myCA, subject)
		Expect(store.SaveCert(ctx, subject, []byte("not a certificate\n"))).To(Succeed())
		Expect(myCA.Clean(ctx, subject)).Error().To(Succeed())
		Expect(revoked(cert)).To(BeTrue())
		Expect(store.HasCert(ctx, subject)).To(BeFalse())
	})
})
