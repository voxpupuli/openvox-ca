// Copyright (C) 2026 Chris Boot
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
	"encoding/asn1"
	"encoding/pem"
	"log/slog"
	"math/big"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"github.com/voxpupuli/vx-cadno/internal/ca"
	"github.com/voxpupuli/vx-cadno/internal/storage"
	"github.com/voxpupuli/vx-cadno/internal/testutil"
)

// unparseableSerial is the serial of the certificate these specs store.
var unparseableSerial = big.NewInt(0xABC123)

func unparseableCert(subject string) []byte {
	GinkgoHelper()
	certPEM, err := testutil.UnparseableCert(subject, unparseableSerial, cachedCrtPEM, cachedKeyPEM)
	Expect(err).NotTo(HaveOccurred())
	return certPEM
}

var _ = Describe("SerialFromPEM", func() {
	wrap := func(der []byte) []byte {
		return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	}
	der := func(pemBytes []byte) []byte {
		GinkgoHelper()
		block, _ := pem.Decode(pemBytes)
		Expect(block).NotTo(BeNil())
		return block.Bytes
	}

	It("agrees with crypto/x509 on a certificate it can parse", func() {
		Expect(ca.SerialFromPEM(cachedCrtPEM)).To(Equal(parseFirstCert(cachedCrtPEM).SerialNumber))
	})

	It("reads the serial of a certificate crypto/x509 refuses", func() {
		Expect(ca.SerialFromPEM(unparseableCert("mapped-node"))).To(Equal(unparseableSerial))
	})

	It("reads the serial of a version 1 certificate, which has no version field", func() {
		empty := asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSequence, IsCompound: true}
		v1, err := asn1.Marshal(struct{ TBS any }{struct {
			Serial                   int
			SigAlg, Issuer, Validity asn1.RawValue
		}{7, empty, empty, empty}})
		Expect(err).NotTo(HaveOccurred())
		Expect(ca.SerialFromPEM(wrap(v1))).To(Equal(big.NewInt(7)))
	})

	// A CSR and a CRL both open with an INTEGER where a certificate has its
	// serial. Read as one, a CRL would look like serial 1, which a CA
	// certificate commonly has.
	DescribeTable("returns nil for a file that holds no certificate",
		func(contents func() []byte) {
			Expect(ca.SerialFromPEM(contents())).To(BeNil())
		},
		Entry("nothing at all", func() []byte { return nil }),
		Entry("text that is not PEM", func() []byte { return []byte("not a certificate") }),
		Entry("PEM that is not DER", func() []byte { return wrap([]byte("not valid der")) }),
		Entry("a truncated certificate", func() []byte {
			whole := der(cachedCrtPEM)
			return wrap(whole[:len(whole)-1])
		}),
		Entry("a CSR", func() []byte {
			csrPEM, err := testutil.GenerateCSR("csr-node")
			Expect(err).NotTo(HaveOccurred())
			return wrap(der(csrPEM))
		}),
		Entry("a CRL", func() []byte { return wrap(der(cachedCrlPEM)) }),
	)
})

// A certificate OpenVox Server signed and crypto/x509 refuses is still a
// certificate, and whether it is revoked decides what may happen to its
// subject.
var _ = Describe("A stored certificate crypto/x509 cannot parse", func() {
	const subject = "mapped-node"

	var (
		ctx   context.Context
		store *storage.StorageService
		myCA  *ca.CA
	)

	BeforeEach(func() {
		ctx = context.Background()
		store = storage.New(GinkgoT().TempDir())
		Expect(store.EnsureDirs(ctx)).To(Succeed())
		Expect(store.SaveCAKey(ctx, cachedKeyPEM)).To(Succeed())
		Expect(store.SaveCACert(ctx, cachedCrtPEM)).To(Succeed())
		Expect(store.UpdateCRL(ctx, cachedCrlPEM)).To(Succeed())
		Expect(store.WriteSerial(ctx, "0001")).To(Succeed())
		Expect(store.TouchInventory(ctx)).To(Succeed())
		myCA = ca.New(store, ca.AutosignConfig{Mode: "off"}, "puppet.test")
		Expect(myCA.Init(ctx)).To(Succeed())

		Expect(store.SaveCert(ctx, subject, unparseableCert(subject))).To(Succeed())
		Expect(store.AppendInventory(ctx, storage.FormatInventoryLine("ABC123",
			time.Now().Add(-time.Hour), time.Now().Add(24*time.Hour), subject))).To(Succeed())
	})

	revoke := func() {
		GinkgoHelper()
		Expect(myCA.Revoke(ctx, subject)).Error().NotTo(HaveOccurred())
		Expect(myCA.IsRevokedSerial(ctx, unparseableSerial)).To(BeTrue(), "precondition")
	}
	submit := func() error {
		GinkgoHelper()
		csrPEM, err := testutil.GenerateCSR(subject)
		Expect(err).NotTo(HaveOccurred())
		_, err = myCA.SaveRequest(ctx, subject, csrPEM)
		return err
	}

	It("reads as revoked only once it is", func() {
		Expect(myCA.IsRevoked(ctx, subject)).To(BeFalse())
		revoke()
		Expect(myCA.IsRevoked(ctx, subject)).To(BeTrue())
	})

	It("is named as signed or revoked when a CSR is refused", func() {
		Expect(submit()).To(MatchError(ContainSubstring("already has a signed certificate")))
		revoke()
		Expect(submit()).To(MatchError(ContainSubstring("already has a revoked certificate")))
	})

	It("is named by state and serial when allow_duplicate_certs accepts a CSR", func() {
		myCA.AllowDuplicateCerts = true
		revoke()

		var buf bytes.Buffer
		orig := slog.Default()
		slog.SetDefault(slog.New(slog.NewTextHandler(&buf, nil)))
		defer slog.SetDefault(orig)

		Expect(submit()).To(Succeed())
		Expect(buf.String()).To(ContainSubstring("state=revoked serial=ABC123"))
	})

	DescribeTable("is replaced once it is revoked",
		func(opts ca.GenerateOptions) {
			revoke()
			_, err := myCA.GenerateWithOptions(ctx, subject, opts)
			Expect(err).NotTo(HaveOccurred())

			stored, err := store.GetCert(ctx, subject)
			Expect(err).NotTo(HaveOccurred())
			Expect(ca.SerialFromPEM(stored)).NotTo(Equal(unparseableSerial))
		},
		Entry("by a plain generate", ca.GenerateOptions{}),
		Entry("by a forced one", ca.GenerateOptions{ReplaceExisting: true}),
	)

	DescribeTable("is not replaced while it is live",
		func(opts ca.GenerateOptions, want string) {
			before, err := store.GetCert(ctx, subject)
			Expect(err).NotTo(HaveOccurred())

			_, err = myCA.GenerateWithOptions(ctx, subject, opts)
			Expect(err).To(MatchError(ContainSubstring(want)))
			Expect(store.GetCert(ctx, subject)).To(Equal(before))
			Expect(myCA.IsRevokedSerial(ctx, unparseableSerial)).To(BeFalse())
		},
		Entry("by a plain generate", ca.GenerateOptions{}, "certificate already exists"),
		Entry("by a forced one", ca.GenerateOptions{ReplaceExisting: true}, "cannot be parsed"),
	)
})
