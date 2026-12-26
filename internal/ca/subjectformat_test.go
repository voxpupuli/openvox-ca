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
	"crypto"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"log/slog"
	"math/big"
	"os"
	"strings"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	"github.com/voxpupuli/vx-cadno/internal/ca"
	"github.com/voxpupuli/vx-cadno/internal/storage"
	"github.com/voxpupuli/vx-cadno/internal/testutil"
)

var _ = Describe("ValidateNewSubject", func() {
	DescribeTable("accepts what the CA issues for",
		func(s string) { Expect(ca.ValidateNewSubject(s)).To(Succeed()) },
		Entry("FQDN", "node.example"),
		Entry("interior hyphen", "my-node.example"),
		Entry("underscore", "my_node"),
		Entry("trailing underscore", "node_"),
		Entry("leading dot, which ValidateSubject permits", ".node"),
	)

	// OpenVox Server 8.19.0 and 9.3.0 refuse both, in validate-subject!.
	DescribeTable("refuses a name ending in '.' or '-' as ErrSubjectFormat",
		func(s string) { Expect(ca.ValidateNewSubject(s)).To(MatchError(ca.ErrSubjectFormat)) },
		Entry("trailing dot", "node.example."),
		Entry("trailing hyphen", "node.example-"),
		Entry("single label, trailing dot", "node."),
		Entry("single label, trailing hyphen", "node-"),
	)

	DescribeTable("still refuses what ValidateSubject refuses",
		func(s string) {
			err := ca.ValidateNewSubject(s)
			Expect(err).To(HaveOccurred())
			Expect(err).NotTo(MatchError(ca.ErrSubjectFormat))
		},
		Entry("double dot at the end", "node.example.."),
		Entry("lone dot", "."),
		Entry("leading hyphen", "-node"),
		Entry("uppercase", "Node.example"),
	)

	// The lookup half of the split: a certificate issued for such a name
	// before the CA refused it must stay reachable by name.
	DescribeTable("leaves ValidateSubject accepting them for lookups",
		func(s string) { Expect(ca.ValidateSubject(s)).To(Succeed()) },
		Entry("trailing dot", "node.example."),
		Entry("trailing hyphen", "node.example-"),
	)
})

var _ = Describe("Certnames ending in '.' or '-'", func() {
	var (
		ctx    = context.Background()
		tmpDir string
		store  *storage.StorageService
		myCA   *ca.CA
		caKey  crypto.Signer
		caCert *x509.Certificate
	)

	BeforeEach(func() {
		var err error
		tmpDir, err = os.MkdirTemp("", "vx-cadno-subjectformat-test")
		Expect(err).NotTo(HaveOccurred())
		DeferCleanup(os.RemoveAll, tmpDir)

		store = storage.New(tmpDir)
		Expect(store.EnsureDirs(ctx)).To(Succeed())
		Expect(store.SaveCAKey(ctx, cachedKeyPEM)).To(Succeed())
		Expect(store.SaveCACert(ctx, cachedCrtPEM)).To(Succeed())
		Expect(store.UpdateCRL(ctx, cachedCrlPEM)).To(Succeed())
		Expect(store.WriteSerial(ctx, "0001")).To(Succeed())
		Expect(store.TouchInventory(ctx)).To(Succeed())

		keyBlock, _ := pem.Decode(cachedKeyPEM)
		Expect(keyBlock).NotTo(BeNil())
		key, err := x509.ParsePKCS8PrivateKey(keyBlock.Bytes)
		if err != nil {
			key, err = x509.ParsePKCS1PrivateKey(keyBlock.Bytes)
		}
		Expect(err).NotTo(HaveOccurred())
		caKey = key.(crypto.Signer)
		certBlock, _ := pem.Decode(cachedCrtPEM)
		Expect(certBlock).NotTo(BeNil())
		caCert, err = x509.ParseCertificate(certBlock.Bytes)
		Expect(err).NotTo(HaveOccurred())

		myCA = ca.New(store, ca.AutosignConfig{Mode: "off"}, "puppet.test")
	})

	initCA := func() {
		GinkgoHelper()
		Expect(myCA.Init(ctx)).To(Succeed())
	}

	// mintLeaf signs a certificate for subject with this CA's key, outside
	// every issuance path under test.
	mintLeaf := func(subject string) *x509.Certificate {
		GinkgoHelper()
		csrPEM, err := testutil.GenerateCSR(subject)
		Expect(err).NotTo(HaveOccurred())
		block, _ := pem.Decode(csrPEM)
		csr, err := x509.ParseCertificateRequest(block.Bytes)
		Expect(err).NotTo(HaveOccurred())

		notBefore := time.Now().UTC().Add(-time.Hour).Truncate(time.Second)
		der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
			SerialNumber: big.NewInt(0x4242),
			Subject:      csr.Subject,
			DNSNames:     []string{subject},
			NotBefore:    notBefore,
			NotAfter:     notBefore.Add(365 * 24 * time.Hour),
			KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
			ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		}, caCert, csr.PublicKey, caKey)
		Expect(err).NotTo(HaveOccurred())
		cert, err := x509.ParseCertificate(der)
		Expect(err).NotTo(HaveOccurred())
		return cert
	}

	// seedIssued stores a certificate for subject the way an earlier release
	// would have issued it: signed by this CA and recorded in the inventory.
	// Call it before initCA, so Init indexes it like any other stored
	// certificate.
	seedIssued := func(subject string) *x509.Certificate {
		GinkgoHelper()
		cert := mintLeaf(subject)
		Expect(store.SaveCert(ctx, subject,
			pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw}))).To(Succeed())
		Expect(store.AppendInventory(ctx, storage.FormatInventoryLine(
			strings.ToUpper(cert.SerialNumber.Text(16)), cert.NotBefore, cert.NotAfter, subject))).To(Succeed())
		return cert
	}

	Context("on the paths that issue a certificate", func() {
		BeforeEach(initCA)

		DescribeTable("a submitted request is refused and nothing is stored",
			func(subject string) {
				csrPEM, err := testutil.GenerateCSR(subject)
				Expect(err).NotTo(HaveOccurred())
				_, err = myCA.SaveRequest(ctx, subject, csrPEM)
				Expect(err).To(MatchError(ca.ErrSubjectFormat))
				Expect(store.HasCSR(ctx, subject)).To(BeFalse())
			},
			Entry("trailing dot", "node.example."),
			Entry("trailing hyphen", "node.example-"),
		)

		It("still refuses a double dot at submission", func() {
			csrPEM, err := testutil.GenerateCSR("node.example..")
			Expect(err).NotTo(HaveOccurred())
			_, err = myCA.SaveRequest(ctx, "node.example..", csrPEM)
			Expect(err).To(HaveOccurred())
			Expect(store.HasCSR(ctx, "node.example..")).To(BeFalse())
		})

		It("still signs the name without the trailing dot", func() {
			csrPEM, err := testutil.GenerateCSR("node.example")
			Expect(err).NotTo(HaveOccurred())
			_, err = myCA.SaveRequest(ctx, "node.example", csrPEM)
			Expect(err).NotTo(HaveOccurred())
			_, err = myCA.Sign(ctx, "node.example")
			Expect(err).NotTo(HaveOccurred())
			Expect(store.HasCert(ctx, "node.example")).To(BeTrue())
		})

		It("does not autosign one under autosign true", func() {
			myCA.AutosignConfig = ca.AutosignConfig{Mode: "true"}
			csrPEM, err := testutil.GenerateCSR("node.example.")
			Expect(err).NotTo(HaveOccurred())
			signed, err := myCA.SaveRequest(ctx, "node.example.", csrPEM)
			Expect(err).To(MatchError(ca.ErrSubjectFormat))
			Expect(signed).To(BeFalse())
			Expect(store.HasCert(ctx, "node.example.")).To(BeFalse())
		})

		Context("when a request for one is already pending", func() {
			// Stored directly, as a request queued before the CA refused the
			// name would be.
			BeforeEach(func() {
				for _, subject := range []string{"node.example.", "node.example-"} {
					csrPEM, err := testutil.GenerateCSR(subject)
					Expect(err).NotTo(HaveOccurred())
					Expect(store.SaveCSR(ctx, subject, csrPEM)).To(Succeed())
				}
			})

			DescribeTable("signing it is refused, and it stays pending",
				func(subject string, sign func(string) error) {
					Expect(sign(subject)).To(MatchError(ca.ErrSubjectFormat))
					Expect(store.HasCert(ctx, subject)).To(BeFalse())
					Expect(store.HasCSR(ctx, subject)).To(BeTrue())
				},
				Entry("Sign, trailing dot", "node.example.", func(s string) error {
					_, err := myCA.Sign(ctx, s)
					return err
				}),
				Entry("Sign, trailing hyphen", "node.example-", func(s string) error {
					_, err := myCA.Sign(ctx, s)
					return err
				}),
				Entry("SignWithTTL", "node.example.", func(s string) error {
					_, err := myCA.SignWithTTL(ctx, s, time.Hour)
					return err
				}),
			)

			It("reports it as a signing error from a bulk sign", func() {
				result, err := myCA.SignAll(ctx)
				Expect(err).NotTo(HaveOccurred())
				Expect(result.SigningErrors).To(ConsistOf("node.example.", "node.example-"))
				Expect(result.Signed).To(BeEmpty())
				Expect(store.HasCert(ctx, "node.example.")).To(BeFalse())
			})

			It("can still be cleaned by name", func() {
				Expect(myCA.Clean(ctx, "node.example.")).Error().To(Succeed())
				Expect(store.HasCSR(ctx, "node.example.")).To(BeFalse())
			})
		})

		// OpenVox Server answers a sign with no request as having none before
		// it looks at the name, and so does this CA.
		It("answers a sign with no pending request as missing its request", func() {
			_, err := myCA.Sign(ctx, "node.example.")
			Expect(err).To(HaveOccurred())
			Expect(err).NotTo(MatchError(ca.ErrSubjectFormat))
			Expect(err.Error()).To(ContainSubstring("CSR not found"))
		})

		DescribeTable("generate is refused",
			func(subject string) {
				_, err := myCA.Generate(ctx, subject, nil)
				Expect(err).To(MatchError(ca.ErrSubjectFormat))
				Expect(store.HasCert(ctx, subject)).To(BeFalse())
			},
			Entry("trailing dot", "node.example."),
			Entry("trailing hyphen", "node.example-"),
		)

		It("refuses to import a certificate under one", func() {
			// A certificate this CA's key signed, so the name is the only
			// thing wrong with the import.
			leaf := mintLeaf("node.example.")

			_, err := myCA.ImportCertificate(ctx, "node.example.",
				pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf.Raw}))
			Expect(err).To(MatchError(ca.ErrImportInvalid))
			Expect(err).To(MatchError(ca.ErrSubjectFormat))
			Expect(store.HasCert(ctx, "node.example.")).To(BeFalse())
		})

		DescribeTable("a managed or serving certificate spec is refused as configuration",
			func(subject string) {
				spec := ca.CertSpec{Subject: subject, DNSNames: []string{"node.example"}}
				Expect(spec.Validate()).To(MatchError(ca.ErrSubjectFormat))
			},
			Entry("trailing dot", "node.example."),
			Entry("trailing hyphen", "node.example-"),
		)
	})

	commonNameOf := func(certPEM []byte) string {
		GinkgoHelper()
		block, _ := pem.Decode(certPEM)
		Expect(block).NotTo(BeNil())
		cert, err := x509.ParseCertificate(block.Bytes)
		Expect(err).NotTo(HaveOccurred())
		return cert.Subject.CommonName
	}

	Context("when a certificate for one was issued before", func() {
		var existing *x509.Certificate

		BeforeEach(func() {
			existing = seedIssued("node.example.")
			initCA()
		})

		It("can still be revoked by name", func() {
			Expect(myCA.Revoke(ctx, "node.example.")).Error().To(Succeed())
			Expect(myCA.IsRevokedSerial(ctx, existing.SerialNumber)).To(BeTrue())
		})

		It("can still be cleaned by name", func() {
			Expect(myCA.Clean(ctx, "node.example.")).Error().To(Succeed())
			Expect(store.HasCert(ctx, "node.example.")).To(BeFalse())
		})

		// As on OpenVox Server, whose renew-certificate! never re-validates
		// the subject: renewal reissues a name already issued.
		It("can still be renewed by its holder", func() {
			csrPEM, err := testutil.GenerateCSR("node.example.")
			Expect(err).NotTo(HaveOccurred())
			certPEM, err := myCA.Renew(ctx, "node.example.", csrPEM, existing)
			Expect(err).NotTo(HaveOccurred())
			Expect(commonNameOf(certPEM)).To(Equal("node.example."))
		})

		It("can still be auto-renewed by its holder", func() {
			certPEM, err := myCA.AutoRenew(ctx, existing)
			Expect(err).NotTo(HaveOccurred())
			Expect(commonNameOf(certPEM)).To(Equal("node.example."))
		})

		It("can still be renewed by an operator", func() {
			csrPEM, err := testutil.GenerateCSR("node.example.")
			Expect(err).NotTo(HaveOccurred())
			certPEM, err := myCA.RenewStored(ctx, "node.example.", csrPEM)
			Expect(err).NotTo(HaveOccurred())
			Expect(commonNameOf(certPEM)).To(Equal("node.example."))
		})
	})

	Describe("WarnUnissuableSubjects", func() {
		var logs *bytes.Buffer

		BeforeEach(func() {
			logs = &bytes.Buffer{}
			prev := slog.Default()
			slog.SetDefault(slog.New(slog.NewTextHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug})))
			DeferCleanup(func() { slog.SetDefault(prev) })
		})

		It("names the stored certificates and pending requests it would now refuse, in one WARN", func() {
			seedIssued("node.example.")
			csrPEM, err := testutil.GenerateCSR("other.example-")
			Expect(err).NotTo(HaveOccurred())
			Expect(store.SaveCSR(ctx, "other.example-", csrPEM)).To(Succeed())
			csrPEM, err = testutil.GenerateCSR("fine.example")
			Expect(err).NotTo(HaveOccurred())
			Expect(store.SaveCSR(ctx, "fine.example", csrPEM)).To(Succeed())
			initCA()
			logs.Reset()

			myCA.WarnUnissuableSubjects(ctx)

			lines := strings.Split(strings.TrimSpace(logs.String()), "\n")
			Expect(lines).To(HaveLen(1))
			Expect(lines[0]).To(ContainSubstring("level=WARN"))
			Expect(lines[0]).To(ContainSubstring("certificates=[node.example.]"))
			Expect(lines[0]).To(ContainSubstring("certificates_count=1"))
			Expect(lines[0]).To(ContainSubstring("requests=[other.example-]"))
			Expect(lines[0]).To(ContainSubstring("requests_count=1"))
			Expect(lines[0]).NotTo(ContainSubstring("fine.example"))
		})

		It("lists the first ten names in order, and counts them all", func() {
			// Listing reads only the names, so one request body serves for
			// every one of them. This pins the order logged, but not that the
			// sort produced it: the filesystem backend already lists in name
			// order, so removing the sort passes here. The sort is for the
			// backends that do not.
			csrPEM, err := testutil.GenerateCSR("fine.example")
			Expect(err).NotTo(HaveOccurred())
			for _, n := range []int{12, 3, 7, 1, 11, 5, 9, 2, 10, 4, 8, 6} {
				Expect(store.SaveCSR(ctx, fmt.Sprintf("n%02d.example.", n), csrPEM)).To(Succeed())
			}
			initCA()
			logs.Reset()

			myCA.WarnUnissuableSubjects(ctx)

			Expect(logs.String()).To(ContainSubstring(
				`requests="[n01.example. n02.example. n03.example. n04.example. n05.example. ` +
					`n06.example. n07.example. n08.example. n09.example. n10.example.]"`))
			Expect(logs.String()).To(ContainSubstring("requests_count=12"))
			Expect(logs.String()).NotTo(ContainSubstring("n11.example."))
		})

		It("says it could not check, and nothing else, when the store cannot be listed", func() {
			if os.Geteuid() == 0 {
				Skip("root ignores directory permissions")
			}
			initCA()
			Expect(os.Chmod(store.CSRDir(), 0o000)).To(Succeed())
			DeferCleanup(os.Chmod, store.CSRDir(), os.FileMode(0o750))
			logs.Reset()

			myCA.WarnUnissuableSubjects(ctx)

			lines := strings.Split(strings.TrimSpace(logs.String()), "\n")
			Expect(lines).To(HaveLen(1))
			Expect(lines[0]).To(ContainSubstring("level=WARN"))
			Expect(lines[0]).To(ContainSubstring("Could not check stored certnames"))
		})

		It("says nothing when the store holds none", func() {
			csrPEM, err := testutil.GenerateCSR("fine.example")
			Expect(err).NotTo(HaveOccurred())
			Expect(store.SaveCSR(ctx, "fine.example", csrPEM)).To(Succeed())
			initCA()
			logs.Reset()

			myCA.WarnUnissuableSubjects(ctx)

			Expect(logs.String()).To(BeEmpty())
		})
	})
})
