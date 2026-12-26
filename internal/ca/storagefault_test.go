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
	"errors"
	"log/slog"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"github.com/voxpupuli/vx-cadno/internal/ca"
	"github.com/voxpupuli/vx-cadno/internal/storage"
	"github.com/voxpupuli/vx-cadno/internal/testutil"
)

// lookupFaultBackend fails existence checks and reads of one key with something
// other than absence, once a spec sets it.
type lookupFaultBackend struct {
	storage.Backend
	key string
	err error
	// existsOnly leaves reads of key working, and getOnly existence checks.
	existsOnly, getOnly bool
	// deleteKey is a key whose deletion fails with err.
	deleteKey string
}

func (b *lookupFaultBackend) Exists(ctx context.Context, key string) (bool, error) {
	if b.key != "" && key == b.key && !b.getOnly {
		return false, b.err
	}
	return b.Backend.Exists(ctx, key)
}

func (b *lookupFaultBackend) Get(ctx context.Context, key string) ([]byte, error) {
	if b.key != "" && key == b.key && !b.existsOnly {
		return nil, b.err
	}
	return b.Backend.Get(ctx, key)
}

func (b *lookupFaultBackend) Delete(ctx context.Context, key string) error {
	if b.deleteKey != "" && key == b.deleteKey {
		return b.err
	}
	return b.Backend.Delete(ctx, key)
}

// Each of these decided whether a subject held anything through a check that
// read a storage failure as "no" (#830). For clean that reported nothing to do;
// for the two that issue or import, it let a second certificate replace a live
// one unrevoked.
var _ = Describe("a storage failure while looking up a subject", func() {
	const subject = "held-node"

	var (
		ctx     context.Context
		backend *lookupFaultBackend
		store   *storage.StorageService
		myCA    *ca.CA
		held    []byte
		fault   = errors.New("backend unavailable")
	)

	BeforeEach(func() {
		ctx = context.Background()
		dir := GinkgoT().TempDir()
		backend = &lookupFaultBackend{Backend: storage.NewFilesystemBackend(dir), err: fault}
		store = storage.NewWithBackend(backend, dir)
		Expect(store.EnsureDirs(ctx)).To(Succeed())
		Expect(store.SaveCAKey(ctx, cachedKeyPEM)).To(Succeed())
		Expect(store.SaveCACert(ctx, cachedCrtPEM)).To(Succeed())
		Expect(store.UpdateCRL(ctx, cachedCrlPEM)).To(Succeed())
		Expect(store.WriteSerial(ctx, "0001")).To(Succeed())
		Expect(store.TouchInventory(ctx)).To(Succeed())
		myCA = ca.New(store, ca.AutosignConfig{Mode: "off"}, "puppet.test")
		Expect(myCA.Init(ctx)).To(Succeed())

		csrPEM, err := testutil.GenerateCSR(subject)
		Expect(err).NotTo(HaveOccurred())
		_, err = myCA.SaveRequest(ctx, subject, csrPEM)
		Expect(err).NotTo(HaveOccurred())
		held, err = myCA.Sign(ctx, subject)
		Expect(err).NotTo(HaveOccurred())
	})

	// expectUntouched is what "nothing was done" means: the certificate is the
	// one stored before the fault, it is not revoked, and the inventory has not
	// gained an entry.
	expectUntouched := func(entries int) {
		GinkgoHelper()
		backend.key = ""
		Expect(store.GetCert(ctx, subject)).To(Equal(held))
		Expect(myCA.IsRevoked(ctx, subject)).To(BeFalse())
		Expect(store.InventoryEntries(ctx)).To(HaveLen(entries))
	}

	DescribeTable("is returned by Clean as itself, before anything is revoked or deleted",
		func(key string) {
			backend.key = key
			_, err := myCA.Clean(ctx, subject)
			Expect(err).To(MatchError(fault))
			Expect(err).NotTo(MatchError(ca.ErrNotFound))
			expectUntouched(1)
		},
		Entry("for the certificate", storage.CertKey(subject)),
		Entry("for the CSR", storage.CSRKey(subject)),
	)

	DescribeTable("stops Generate from issuing over a certificate it could not see",
		func(opts ca.GenerateOptions) {
			backend.key = storage.CertKey(subject)
			_, err := myCA.GenerateWithOptions(ctx, subject, opts)
			Expect(err).To(MatchError(fault))
			expectUntouched(1)
		},
		Entry("by default", ca.GenerateOptions{}),
		Entry("with ReplaceExisting", ca.GenerateOptions{ReplaceExisting: true}),
	)

	Describe("removing the pending CSR that Generate supersedes", func() {
		// The warning is the only sign that a second certificate can still be
		// signed for the name.
		const (
			fresh   = "fresh-node"
			warning = "Could not remove pending CSR superseded by generation"
		)
		var logs *bytes.Buffer

		BeforeEach(func() {
			logs = &bytes.Buffer{}
			orig := slog.Default()
			slog.SetDefault(slog.New(slog.NewTextHandler(logs, nil)))
			DeferCleanup(func() { slog.SetDefault(orig) })
		})

		It("warns, and still issues, when the removal fails", func() {
			csrPEM, err := testutil.GenerateCSR(fresh)
			Expect(err).NotTo(HaveOccurred())
			Expect(store.SaveCSR(ctx, fresh, csrPEM)).To(Succeed())

			backend.deleteKey = storage.CSRKey(fresh)
			_, err = myCA.Generate(ctx, fresh, nil)
			Expect(err).NotTo(HaveOccurred())
			Expect(logs.String()).To(And(ContainSubstring(warning), ContainSubstring(fault.Error())))
		})

		It("says nothing when there was none", func() {
			_, err := myCA.Generate(ctx, fresh, nil)
			Expect(err).NotTo(HaveOccurred())
			Expect(logs.String()).NotTo(ContainSubstring(warning))
		})
	})

	It("is returned by a replacement as itself, not as the certificate it was asked to replace", func() {
		// Read as absence, the first lookup skips the revocation, and the check
		// before issuing then refuses with ErrCertExists: advice to use the
		// option already in use.
		backend.key, backend.existsOnly = storage.CertKey(subject), true
		_, err := myCA.GenerateWithOptions(ctx, subject, ca.GenerateOptions{ReplaceExisting: true})
		Expect(err).To(MatchError(fault))
		Expect(err).NotTo(MatchError(ca.ErrCertExists))
		expectUntouched(1)
	})

	It("stops Generate when the certificate is there but cannot be read to see if it is revoked", func() {
		// An unreadable file under a directory that can be searched.
		backend.key, backend.getOnly = storage.CertKey(subject), true
		_, err := myCA.Generate(ctx, subject, nil)
		Expect(err).To(MatchError(fault))
		Expect(err).NotTo(MatchError(ca.ErrCertExists))
		expectUntouched(1)
	})

	It("is returned when importing the certificate already held, not as a serial conflict", func() {
		result, err := myCA.ImportCertificate(ctx, subject, held)
		Expect(err).NotTo(HaveOccurred())
		Expect(result.Imported).To(BeFalse(), "unfaulted, the import is a no-op")

		backend.key = storage.CertKey(subject)
		_, err = myCA.ImportCertificate(ctx, subject, held)
		Expect(err).To(MatchError(fault))
		Expect(err).NotTo(MatchError(ca.ErrSerialExists))
		expectUntouched(1)
	})

	It("stops ImportCertificate from replacing a certificate it could not see", func() {
		// Issued under the same CA for the same name, by a CA whose store does
		// not know this one: what a migration imports.
		dir := GinkgoT().TempDir()
		other := storage.New(dir)
		Expect(other.EnsureDirs(ctx)).To(Succeed())
		Expect(other.SaveCAKey(ctx, cachedKeyPEM)).To(Succeed())
		Expect(other.SaveCACert(ctx, cachedCrtPEM)).To(Succeed())
		Expect(other.UpdateCRL(ctx, cachedCrlPEM)).To(Succeed())
		Expect(other.WriteSerial(ctx, "0001")).To(Succeed())
		Expect(other.TouchInventory(ctx)).To(Succeed())
		otherCA := ca.New(other, ca.AutosignConfig{Mode: "off"}, "puppet.test")
		Expect(otherCA.Init(ctx)).To(Succeed())
		incoming, err := otherCA.Generate(ctx, subject, nil)
		Expect(err).NotTo(HaveOccurred())

		backend.key = storage.CertKey(subject)
		_, err = myCA.ImportCertificate(ctx, subject, incoming.CertificatePEM)
		Expect(err).To(MatchError(fault))
		expectUntouched(1)
	})
})
