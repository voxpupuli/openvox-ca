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

// White-box, to reuse lockOrderObserver and goID from lockorder_test.go.
package ca

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"errors"
	"io"
	"math/big"
	"slices"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"github.com/voxpupuli/vx-cadno/internal/storage"
	"github.com/voxpupuli/vx-cadno/internal/testutil"
)

// caKeyReadObserver records which locks the reading goroutine held each time
// the CA key was read.
type caKeyReadObserver struct {
	*lockOrderObserver
	keyReadsUnder [][]string
}

func (o *caKeyReadObserver) Get(ctx context.Context, key string) ([]byte, error) {
	if key == storage.KeyCAKey {
		o.mu.Lock()
		o.keyReadsUnder = append(o.keyReadsUnder, slices.Clone(o.held[goID()]))
		o.mu.Unlock()
	}
	return o.lockOrderObserver.Get(ctx, key)
}

// ImportCA's refusal of a plaintext key over an encrypted one (#516) is a
// check-then-write: the check reads the stored key and the write replaces it.
// AGENTS.md requires the check to run inside the lock the write runs under,
// and the one for a CA key is bootstrap, as for ImportCACertificate and
// LoadOrCreateCAKey.
var _ = Describe("ImportCA's stored-key check", func() {
	It("reads the stored key under bootstrap, then nests crl inside it", func() {
		ctx := context.Background()
		keyPEM, crtPEM, _, err := testutil.GenerateTestCA()
		Expect(err).NotTo(HaveOccurred())

		dir := GinkgoT().TempDir()
		obs := &caKeyReadObserver{lockOrderObserver: newLockOrderObserver(dir)}
		store := storage.NewWithBackend(obs, dir+"/private")

		Expect(ImportCA(ctx, store, crtPEM, keyPEM, nil)).To(Succeed())

		Expect(obs.keyReadsUnder).NotTo(BeEmpty(), "the check read the stored key")
		for _, held := range obs.keyReadsUnder {
			Expect(held).To(ContainElement(lockNameBootstrap),
				"every read of the stored key was made holding bootstrap")
		}
		Expect(obs.edgeCount(lockNameBootstrap, lockNameCRL)).To(BeNumerically(">", 0),
			"the CRL rewrite runs inside bootstrap")
		Expect(obs.violations()).To(BeEmpty(), "and that nesting is one locking.md permits")
	})
})

// importBackend is the importing process's view of the store. It records which
// locks were held each time the CRL was read or written and each time the CA
// certificate was written, and can run a hook or inject a fault on the way.
type importBackend struct {
	*lockOrderObserver

	beforeCRLLock func() // run once, as the crl lock is first asked for
	refuseCRLLock error
	failCRLWrite  error
	failRead      map[string]error // by storage key

	touched []touch
}

// touch is one access importBackend recorded.
type touch struct {
	what string
	held []string
}

func (b *importBackend) AcquireSameHostLock(ctx context.Context, name string) (storage.Unlocker, error) {
	if name == lockNameCRL {
		if hook := b.beforeCRLLock; hook != nil {
			b.beforeCRLLock = nil
			hook()
		}
		if b.refuseCRLLock != nil {
			return nil, b.refuseCRLLock
		}
	}
	return b.lockOrderObserver.AcquireSameHostLock(ctx, name)
}

func (b *importBackend) record(what string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.touched = append(b.touched, touch{what, slices.Clone(b.held[goID()])})
}

func (b *importBackend) Get(ctx context.Context, key string) ([]byte, error) {
	if key == storage.KeyCRL {
		b.record("read the CRL")
	}
	if err := b.failRead[key]; err != nil {
		return nil, err
	}
	return b.lockOrderObserver.Get(ctx, key)
}

func (b *importBackend) Put(ctx context.Context, key string, data []byte, kind storage.BlobKind) error {
	switch key {
	case storage.KeyCRL:
		b.record("wrote the CRL")
		if b.failCRLWrite != nil {
			return b.failCRLWrite
		}
	case storage.KeyCACert:
		b.record("wrote the CA certificate")
	}
	return b.lockOrderObserver.Put(ctx, key, data, kind)
}

// deadSigner has a public key and cannot sign, as a Transit key does while
// OpenBao is unreachable.
type deadSigner struct{ crypto.Signer }

func (deadSigner) Sign(io.Reader, []byte, crypto.SignerOpts) ([]byte, error) {
	return nil, errors.New("signer unreachable")
}

// On a backend with distributed locking, import-ca-cert --force can run beside
// a replica that is still revoking (#881). bootstrap does not hold a revocation
// off, so whatever the import reads of the CRL before it takes crl may be out
// of date by the time it writes.
//
// The replica is a second CA with a storage service of its own over the same
// directory, so the two exclude each other through the same-host locks, as
// replicas do through the distributed ones.
var _ = Describe("ImportCACertificate beside a replica that is revoking", func() {
	var (
		ctx      context.Context
		importer *importBackend
		store    *storage.StorageService
		replica  *CA
	)

	// newCACert self-signs a CA certificate for key, under the replica's subject.
	newCACert := func(key crypto.Signer) *x509.Certificate {
		GinkgoHelper()
		now := time.Now()
		der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
			SerialNumber:          big.NewInt(881),
			RawSubject:            replica.CACert.RawSubject,
			NotBefore:             now.Add(-time.Hour),
			NotAfter:              now.Add(24 * time.Hour),
			IsCA:                  true,
			BasicConstraintsValid: true,
			KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		}, &x509.Certificate{RawSubject: replica.CACert.RawSubject}, key.Public(), key)
		Expect(err).NotTo(HaveOccurred())
		cert, err := x509.ParseCertificate(der)
		Expect(err).NotTo(HaveOccurred())
		return cert
	}

	sameKey := func() crypto.Signer { return replica.CAKey }
	differentKey := func() crypto.Signer {
		GinkgoHelper()
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		Expect(err).NotTo(HaveOccurred())
		return key
	}

	// forceImport replaces the stored CA certificate with cert.
	forceImport := func(cert *x509.Certificate, signer crypto.Signer) error {
		GinkgoHelper()
		replaced, err := ImportCACertificate(ctx, store, EncodeCABundle([]*x509.Certificate{cert}), signer, time.Hour, true)
		if err == nil {
			Expect(replaced).To(BeTrue(), "there was a certificate to replace")
		}
		return err
	}

	issue := func(subject string) *big.Int {
		GinkgoHelper()
		res, err := replica.Generate(ctx, subject, nil)
		Expect(err).NotTo(HaveOccurred())
		certs, err := ParseCABundle(res.CertificatePEM)
		Expect(err).NotTo(HaveOccurred())
		return certs[0].SerialNumber
	}

	leadingCRL := func() *x509.RevocationList {
		GinkgoHelper()
		blob, err := store.GetCRL(ctx)
		Expect(err).NotTo(HaveOccurred())
		chain, err := decodeCRLChain(blob)
		Expect(err).NotTo(HaveOccurred())
		Expect(chain).NotTo(BeEmpty())
		return chain[0]
	}

	BeforeEach(func() {
		ctx = context.Background()
		dir := GinkgoT().TempDir()

		replica = New(storage.New(dir), AutosignConfig{Mode: "off"}, "puppet.test")
		replica.CAKeyConfig = KeyConfig{Algo: KeyAlgoECDSA, Size: 256}
		replica.LeafKeyConfig = KeyConfig{Algo: KeyAlgoECDSA, Size: 256}
		Expect(replica.Init(ctx)).To(Succeed())

		importer = &importBackend{lockOrderObserver: newLockOrderObserver(dir)}
		store = storage.NewWithBackend(importer, dir+"/private")
	})

	DescribeTable("keeps a revocation committed before the import takes the CRL lock",
		func(newKey func() crypto.Signer) {
			earlier, racing := issue("earlier.test"), issue("racing.test")
			Expect(replica.Revoke(ctx, "earlier.test")).To(Succeed())

			var committed *x509.RevocationList
			importer.beforeCRLLock = func() {
				defer GinkgoRecover()
				Expect(replica.Revoke(ctx, "racing.test")).To(Succeed())
				committed = leadingCRL()
			}

			signer := newKey()
			cert := newCACert(signer)
			Expect(forceImport(cert, signer)).To(Succeed())

			Expect(committed).NotTo(BeNil(), "the replica revoked while the import ran")
			Expect(serialInCRL(committed, racing)).To(BeTrue(), "and its revocation was published")

			final := leadingCRL()
			Expect(crlSignedBy(cert, final)).To(BeTrue(), "the CRL verifies under the imported certificate")
			Expect(serialInCRL(final, earlier)).To(BeTrue(), "a revocation from before the import survives it")
			Expect(serialInCRL(final, racing)).To(BeTrue(), "a revocation made while the import ran survives it")
			Expect(final.Number.Cmp(committed.Number)).To(Equal(1), "the CRL number still goes up")
		},
		Entry("when the certificate binds the same CA key", sameKey),
		Entry("when the certificate binds a different CA key", differentKey),
	)

	// The table above lands its revocation before the first hold of crl, so on
	// its own it would accept a re-sign and a write in two separate holds.
	It("reads the CRL, replaces the certificate and writes the CRL in one hold of crl", func() {
		before := importer.snapshot()
		signer := differentKey()
		Expect(forceImport(newCACert(signer), signer)).To(Succeed())

		Expect(importer.takenSince(before)).To(Equal(map[string]int{lockNameBootstrap: 1, lockNameCRL: 1}),
			"one hold of each")
		var order []string
		for _, t := range importer.touched {
			Expect(t.held).To(Equal([]string{lockNameBootstrap, lockNameCRL}), t.what)
			if len(order) == 0 || order[len(order)-1] != t.what {
				order = append(order, t.what)
			}
		}
		Expect(order).To(Equal([]string{"read the CRL", "wrote the CA certificate", "wrote the CRL"}))
		Expect(importer.violations()).To(BeEmpty(), "and the nesting is one locking.md permits")
	})

	// The certificate write cannot be undone, so whatever can refuse has to
	// refuse before it.
	DescribeTable("leaves the store as it was",
		func(arrange func(crypto.Signer) crypto.Signer, want string) {
			certBefore, err := store.GetCACert(ctx)
			Expect(err).NotTo(HaveOccurred())
			crlBefore, err := store.GetCRL(ctx)
			Expect(err).NotTo(HaveOccurred())

			key := differentKey()
			err = forceImport(newCACert(key), arrange(key))
			Expect(err).To(MatchError(ContainSubstring(want)))
			Expect(err).NotTo(MatchError(ContainSubstring("storage is now inconsistent")))

			Expect(store.GetCACert(ctx)).To(Equal(certBefore), "the certificate was not replaced")
			Expect(store.GetCRL(ctx)).To(Equal(crlBefore), "nor the CRL")
		},
		Entry("when the CRL lock cannot be taken", func(key crypto.Signer) crypto.Signer {
			importer.refuseCRLLock = errors.New("lock unavailable")
			return key
		}, "lock unavailable"),
		Entry("when the CA key cannot sign the CRL", func(key crypto.Signer) crypto.Signer {
			return deadSigner{key}
		}, "signer unreachable"),
	)

	It("names a remedy that works when the CRL cannot be written after the certificate", func() {
		revoked := issue("revoked.test")
		Expect(replica.Revoke(ctx, "revoked.test")).To(Succeed())

		importer.failCRLWrite = errors.New("disk full")
		signer := differentKey()
		cert := newCACert(signer)
		err := forceImport(cert, signer)
		Expect(err).To(MatchError(importer.failCRLWrite))
		Expect(err).To(MatchError(ContainSubstring("storage is now inconsistent")))
		Expect(err).To(MatchError(ContainSubstring("with --force to finish the import")))
		// The stored CRL is still the old key's, which reissue-crl refuses.
		Expect(crlSignedBy(cert, leadingCRL())).To(BeFalse())
		Expect(err).NotTo(MatchError(ContainSubstring("reissue-crl")))

		importer.failCRLWrite = nil
		Expect(forceImport(cert, signer)).To(Succeed(), "the remedy the error named")
		final := leadingCRL()
		Expect(crlSignedBy(cert, final)).To(BeTrue(), "the CRL verifies under the imported certificate")
		Expect(serialInCRL(final, revoked)).To(BeTrue(), "and keeps its revocations")
	})
})
