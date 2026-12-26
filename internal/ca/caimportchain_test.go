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
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"log/slog"
	"math/big"
	"strings"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"github.com/voxpupuli/vx-cadno/internal/storage"
)

// chainCA is a CA whose certificate and CRLs the specs below make by hand, so
// that each can choose who signed what.
type chainCA struct {
	cert *x509.Certificate
	key  crypto.Signer
}

func newChainKey() crypto.Signer {
	GinkgoHelper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	Expect(err).NotTo(HaveOccurred())
	return key
}

func newRSAChainKey() crypto.Signer {
	GinkgoHelper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	Expect(err).NotTo(HaveOccurred())
	return key
}

// newChainCA certifies key under parent, or self-signs it when parent is nil.
func newChainCA(cn string, key crypto.Signer, parent *chainCA) *chainCA {
	GinkgoHelper()
	serial, err := rand.Int(rand.Reader, big.NewInt(1<<62))
	Expect(err).NotTo(HaveOccurred())
	template := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	issuer, issuerKey := template, key
	if parent != nil {
		issuer, issuerKey = parent.cert, parent.key
	}
	der, err := x509.CreateCertificate(rand.Reader, template, issuer, key.Public(), issuerKey)
	Expect(err).NotTo(HaveOccurred())
	cert, err := x509.ParseCertificate(der)
	Expect(err).NotTo(HaveOccurred())
	return &chainCA{cert: cert, key: key}
}

// crl signs a CRL with this number, revoking serials.
func (c *chainCA) crl(number int64, serials ...int64) *x509.RevocationList {
	GinkgoHelper()
	var entries []x509.RevocationListEntry
	for _, serial := range serials {
		entries = append(entries, x509.RevocationListEntry{SerialNumber: big.NewInt(serial), RevocationTime: time.Now()})
	}
	return c.crlOf(number, entries...)
}

// crlOf is crl for entries whose dates and reasons matter.
func (c *chainCA) crlOf(number int64, entries ...x509.RevocationListEntry) *x509.RevocationList {
	GinkgoHelper()
	template := &x509.RevocationList{
		Number:                    big.NewInt(number),
		ThisUpdate:                time.Now(),
		NextUpdate:                time.Now().Add(24 * time.Hour),
		RevokedCertificateEntries: entries,
	}
	der, err := x509.CreateRevocationList(rand.Reader, template, c.cert, c.key)
	Expect(err).NotTo(HaveOccurred())
	crl, err := x509.ParseRevocationList(der)
	Expect(err).NotTo(HaveOccurred())
	return crl
}

// editDER applies edit to the DER of a PEM CRL, which must still parse.
func editDER(crl string, edit func(der []byte)) string {
	GinkgoHelper()
	block, _ := pem.Decode([]byte(crl))
	Expect(block).NotTo(BeNil())
	edit(block.Bytes)
	_, err := x509.ParseRevocationList(block.Bytes)
	Expect(err).NotTo(HaveOccurred())
	return string(pem.EncodeToMemory(block))
}

var _ = Describe("ImportCACertificate and the parent CAs' CRLs", func() {
	const (
		ourRevocation    = 111
		parentRevocation = 777
	)
	var (
		ctx     context.Context
		backend *importBackend
		store   *storage.StorageService
		root    *chainCA
		ours    *chainCA
		logged  *bytes.Buffer
	)

	bundleOf := func(cas ...*chainCA) []byte {
		var certs []*x509.Certificate
		for _, c := range cas {
			certs = append(certs, c.cert)
		}
		return EncodeCABundle(certs)
	}
	storeCRLs := func(crls ...*x509.RevocationList) {
		GinkgoHelper()
		Expect(store.UpdateCRL(ctx, encodeCRLChain(crls))).To(Succeed())
	}
	storedCRLs := func() []*x509.RevocationList {
		GinkgoHelper()
		chain, err := storedCRLChain(ctx, store)
		Expect(err).NotTo(HaveOccurred())
		return chain
	}
	// forceImport replaces the CA certificate with the first of chain, signed for
	// by its own key.
	forceImport := func(chain ...*chainCA) error {
		_, err := ImportCACertificate(ctx, store, bundleOf(chain...), chain[0].key, time.Hour, true)
		return err
	}
	storedPublicKey := func() crypto.PublicKey {
		GinkgoHelper()
		stored, err := store.GetCAPubKey(ctx)
		Expect(err).NotTo(HaveOccurred())
		block, _ := pem.Decode(stored)
		Expect(block).NotTo(BeNil())
		key, err := x509.ParsePKIXPublicKey(block.Bytes)
		Expect(err).NotTo(HaveOccurred())
		return key
	}
	// missingCRLs is the issuers the missing-CRL warning named, in order.
	missingCRLs := func() []string {
		var issuers []string
		for line := range strings.Lines(logged.String()) {
			if _, issuer, found := strings.Cut(line, `supplies one" issuer=`); found {
				issuers = append(issuers, strings.Trim(strings.TrimSpace(issuer), `"`))
			}
		}
		return issuers
	}
	serialsIn := func(crl *x509.RevocationList) []int64 {
		var serials []int64
		for _, entry := range crl.RevokedCertificateEntries {
			serials = append(serials, entry.SerialNumber.Int64())
		}
		return serials
	}

	BeforeEach(func() {
		ctx = context.Background()
		dir := GinkgoT().TempDir()
		backend = &importBackend{lockOrderObserver: newLockOrderObserver(dir)}
		store = storage.NewWithBackend(backend, dir+"/private")

		root = newChainCA("Root A", newChainKey(), nil)
		ours = newChainCA("Our CA", newChainKey(), root)
		_, err := ImportCACertificate(ctx, store, bundleOf(ours, root), ours.key, time.Hour, false)
		Expect(err).NotTo(HaveOccurred())

		logged = &bytes.Buffer{}
		previous := slog.Default()
		slog.SetDefault(slog.New(slog.NewTextHandler(logged, nil)))
		DeferCleanup(func() { slog.SetDefault(previous) })
	})

	It("keeps the parent's CRL when the parent stays the same", func() {
		parents := root.crl(9, parentRevocation)
		storeCRLs(ours.crl(5, ourRevocation), parents)

		renewed := newChainCA("Our CA", ours.key, root)
		Expect(forceImport(renewed, root)).To(Succeed())

		chain := storedCRLs()
		Expect(chain).To(HaveLen(2))
		Expect(crlSignedBy(renewed.cert, chain[0])).To(BeTrue(), "our own CRL leads")
		Expect(chain[0].Number.Int64()).To(Equal(int64(6)))
		Expect(serialsIn(chain[0])).To(Equal([]int64{ourRevocation}))
		Expect(chain[1].Raw).To(Equal(parents.Raw), "the parent's CRL is untouched")
		Expect(logged.String()).NotTo(ContainSubstring("level=WARN"))
	})

	DescribeTable("drops the old parent's CRL when the parent changes, and says so", func(newRootCN string) {
		storeCRLs(ours.crl(5, ourRevocation), root.crl(9, parentRevocation))

		newRoot := newChainCA(newRootCN, newChainKey(), nil)
		renewed := newChainCA("Our CA", ours.key, newRoot)
		Expect(forceImport(renewed, newRoot)).To(Succeed())

		chain := storedCRLs()
		Expect(chain).To(HaveLen(1))
		Expect(serialsIn(chain[0])).To(Equal([]int64{ourRevocation}))
		Expect(logged.String()).To(ContainSubstring(`msg="Dropping a stored CRL that no certificate in the imported bundle signed" issuer="CN=Root A"`))
		Expect(logged.String()).To(ContainSubstring(`msg="No CRL is stored for a CA above the CA certificate;`))
		Expect(missingCRLs()).To(Equal([]string{"CN=" + newRootCN}))
	},
		Entry("to a CA with another name", "Root B"),
		// A CRL belongs to the key that signed it, not to the name it carries.
		Entry("to a CA with the same name and another key", "Root A"),
	)

	DescribeTable("never re-signs a parent's CRL as ours when it is stored first",
		func(replacement func() *chainCA) {
			storeCRLs(root.crl(9, parentRevocation), ours.crl(5, ourRevocation))

			renewed := replacement()
			Expect(forceImport(renewed, root)).To(Succeed())

			chain := storedCRLs()
			Expect(chain).To(HaveLen(2))
			Expect(crlSignedBy(renewed.cert, chain[0])).To(BeTrue())
			Expect(serialsIn(chain[0])).To(Equal([]int64{ourRevocation}))
			Expect(crlSignedBy(root.cert, chain[1])).To(BeTrue())
		},
		Entry("with the same key", func() *chainCA { return newChainCA("Our CA", ours.key, root) }),
		Entry("with a different key", func() *chainCA { return newChainCA("Our CA", newChainKey(), root) }),
		Entry("with a different key and no usable stored public key", func() *chainCA {
			Expect(store.SaveCAPubKey(ctx, []byte("damaged"))).To(Succeed())
			return newChainCA("Our CA", newChainKey(), root)
		}),
	)

	// Both orders, because taking the first or the last passes one of them.
	DescribeTable("re-signs the newest of several CRLs of ours, and says it discarded the other",
		func(newestFirst bool) {
			older, newer := ours.crl(5, ourRevocation), ours.crl(6, ourRevocation, ourRevocation+1)
			if newestFirst {
				storeCRLs(newer, older)
			} else {
				storeCRLs(older, newer)
			}

			Expect(forceImport(newChainCA("Our CA", newChainKey(), root), root)).To(Succeed())

			chain := storedCRLs()
			Expect(chain).To(HaveLen(1))
			Expect(chain[0].Number.Int64()).To(Equal(int64(7)))
			Expect(serialsIn(chain[0])).To(Equal([]int64{ourRevocation, ourRevocation + 1}))
			Expect(logged.String()).To(ContainSubstring(`msg="Discarding older stored copies of the CA certificate's own CRL" discarded=1`))
		},
		Entry("stored last", false),
		Entry("stored first", true),
	)

	// The CA being rolled back to signed the certificate that replaced it, so its
	// CRL stayed in the store as a parent's, and both CRLs are ours now. Their
	// numbers are two separate sequences. Either may be the higher.
	DescribeTable("keeps the revocations in both CRLs when rolling back to a CA that signed its replacement",
		func(replacementNumber, oldNumber int64) {
			const sinceReplaced, addedToOld = 222, 333
			replacement := newChainCA("Our New CA", newChainKey(), ours)
			Expect(forceImport(replacement, ours, root)).To(Succeed())
			storeCRLs(
				replacement.crl(replacementNumber, ourRevocation, sinceReplaced),
				ours.crl(oldNumber, ourRevocation, addedToOld),
				root.crl(9, parentRevocation),
			)
			logged.Reset()

			Expect(forceImport(ours, root)).To(Succeed())

			chain := storedCRLs()
			Expect(chain).To(HaveLen(2))
			Expect(crlSignedBy(ours.cert, chain[0])).To(BeTrue())
			Expect(serialsIn(chain[0])).To(ConsistOf(int64(ourRevocation), int64(sinceReplaced), int64(addedToOld)))
			Expect(chain[0].Number.Int64()).To(Equal(max(replacementNumber, oldNumber)+1),
				"agents may hold either CRL, so the number has to pass both")
			Expect(crlSignedBy(root.cert, chain[1])).To(BeTrue())
			Expect(logged.String()).NotTo(ContainSubstring("level=WARN"), "nothing was lost")
		},
		Entry("when the old CA's CRL has the higher number", int64(7), int64(50)),
		Entry("when the replacement's CRL has the higher number", int64(50), int64(7)),
	)

	DescribeTable("finds our CRL when finishing an import that stopped after the certificate", func(newKey func() crypto.Signer) {
		// The stored certificate is the new one by then, and binds the new key.
		// Only the stored public key still identifies the CRL.
		replaced := newChainCA("Our CA", newKey(), root)
		Expect(forceImport(replaced, root)).To(Succeed())
		storeCRLs(root.crl(9, parentRevocation), replaced.crl(5, ourRevocation))
		rekeyed := newChainCA("Our CA", newChainKey(), root)

		backend.failCRLWrite = errors.New("disk full")
		Expect(forceImport(rekeyed, root)).To(MatchError(backend.failCRLWrite))
		Expect(store.GetCACert(ctx)).To(Equal(bundleOf(rekeyed, root)), "the certificate was replaced")

		backend.failCRLWrite = nil
		Expect(forceImport(rekeyed, root)).To(Succeed())
		chain := storedCRLs()
		Expect(chain).To(HaveLen(2))
		Expect(crlSignedBy(rekeyed.cert, chain[0])).To(BeTrue())
		Expect(serialsIn(chain[0])).To(Equal([]int64{ourRevocation}))
	},
		Entry("with an ECDSA key", newChainKey),
		Entry("with an RSA key", newRSAChainKey),
	)

	// By the retry, the stored certificate is the old CA's again. Its CRL is found
	// through that, and the replacement's only through the stored public key.
	It("keeps the revocations in both CRLs when finishing a rollback that stopped after the certificate", func() {
		const sinceReplaced = 222
		replacement := newChainCA("Our New CA", newChainKey(), ours)
		Expect(forceImport(replacement, ours, root)).To(Succeed())
		storeCRLs(replacement.crl(7, sinceReplaced), ours.crl(5, ourRevocation), root.crl(9, parentRevocation))
		logged.Reset()

		backend.failCRLWrite = errors.New("disk full")
		Expect(forceImport(ours, root)).To(MatchError(backend.failCRLWrite))
		Expect(store.GetCACert(ctx)).To(Equal(bundleOf(ours, root)), "the certificate was replaced")

		backend.failCRLWrite = nil
		Expect(forceImport(ours, root)).To(Succeed())
		chain := storedCRLs()
		Expect(chain).To(HaveLen(2))
		Expect(crlSignedBy(ours.cert, chain[0])).To(BeTrue())
		Expect(serialsIn(chain[0])).To(ConsistOf(int64(ourRevocation), int64(sinceReplaced)))
		Expect(logged.String()).NotTo(ContainSubstring("Dropping"))
	})

	// None of our revocations can be in it, so there is nothing to refuse for.
	It("drops a parent's CRL whose signature is damaged, and says so", func() {
		damaged := editDER(string(encodeCRLChain([]*x509.RevocationList{root.crl(9, parentRevocation)})),
			func(der []byte) { der[len(der)-1] ^= 1 })
		own := encodeCRLChain([]*x509.RevocationList{ours.crl(5, ourRevocation)})
		Expect(store.UpdateCRL(ctx, append(own, damaged...))).To(Succeed())

		Expect(forceImport(newChainCA("Our CA", ours.key, root), root)).To(Succeed())
		chain := storedCRLs()
		Expect(chain).To(HaveLen(1))
		Expect(serialsIn(chain[0])).To(Equal([]int64{ourRevocation}))
		Expect(logged.String()).To(ContainSubstring(`msg="Dropping a stored CRL that no certificate in the imported bundle signed" issuer="CN=Root A"`))
		Expect(missingCRLs()).To(Equal([]string{"CN=Root A"}))
	})

	It("stores the new public key", func() {
		rekeyed := newChainCA("Our CA", newChainKey(), root)
		Expect(forceImport(rekeyed, root)).To(Succeed())
		Expect(storedPublicKey()).To(Equal(rekeyed.key.Public()))
	})

	It("stores the public key when the CRL needs no change", func() {
		Expect(store.SaveCAPubKey(ctx, []byte("damaged"))).To(Succeed())
		crlBefore, err := store.GetCRL(ctx)
		Expect(err).NotTo(HaveOccurred())

		Expect(ImportCAMaterial(ctx, store, bundleOf(ours, root), nil, nil, ours.key, time.Hour)).To(Succeed())
		Expect(store.GetCRL(ctx)).To(Equal(crlBefore))
		Expect(missingCRLs()).To(Equal([]string{"CN=Root A"}), "the warning does not depend on a write")
		Expect(storedPublicKey()).To(Equal(ours.key.Public()))
	})

	It("needs no stored public key when the stored certificate identifies our CRL", func() {
		storeCRLs(root.crl(9, parentRevocation), ours.crl(5, ourRevocation))
		Expect(backend.Delete(ctx, storage.KeyCAPubKey)).To(Succeed())

		Expect(forceImport(newChainCA("Our CA", newChainKey(), root), root)).To(Succeed())
		Expect(serialsIn(storedCRLs()[0])).To(Equal([]int64{ourRevocation}))
		Expect(logged.String()).NotTo(ContainSubstring("level=WARN"), "an absent public key is not a damaged one")
	})

	It("refuses when it cannot read the stored public key", func() {
		storeCRLs(ours.crl(5, ourRevocation))
		backend.failRead = map[string]error{storage.KeyCAPubKey: errors.New("connection reset")}
		backend.touched = nil

		err := forceImport(newChainCA("Our CA", ours.key, root), root)
		Expect(err).To(MatchError(backend.failRead[storage.KeyCAPubKey]))
		Expect(err).To(MatchError(ContainSubstring("reading the stored CA public key to find our own CRL")))
		for _, access := range backend.touched {
			Expect(access.what).NotTo(HavePrefix("wrote"))
		}
	})

	It("refuses when it cannot read the stored certificate", func() {
		storeCRLs(ours.crl(5, ourRevocation))
		backend.failRead = map[string]error{storage.KeyCACert: errors.New("connection reset")}
		backend.touched = nil

		err := forceImport(newChainCA("Our CA", ours.key, root), root)
		Expect(err).To(MatchError(backend.failRead[storage.KeyCACert]))
		Expect(err).To(MatchError(ContainSubstring("reading the stored CA certificate to find our own CRL")))
		for _, access := range backend.touched {
			Expect(access.what).NotTo(HavePrefix("wrote"))
		}
	})

	It("keeps the replaced certificate's CRL when that certificate signed the new one", func() {
		// The replaced CA is now a CA above ours. Agents still need its CRL, and
		// ours still has to carry its revocations.
		replaced := ours.crl(5, ourRevocation)
		storeCRLs(replaced, root.crl(9, parentRevocation))

		below := newChainCA("Our New CA", newChainKey(), ours)
		Expect(forceImport(below, ours, root)).To(Succeed())

		chain := storedCRLs()
		Expect(chain).To(HaveLen(3))
		Expect(crlSignedBy(below.cert, chain[0])).To(BeTrue())
		Expect(serialsIn(chain[0])).To(Equal([]int64{ourRevocation}))
		Expect(chain[1].Raw).To(Equal(replaced.Raw))
		Expect(crlSignedBy(root.cert, chain[2])).To(BeTrue())
	})

	It("does not say it discarded an older CRL that it keeps as a parent's", func() {
		older, newer := ours.crl(5, ourRevocation), ours.crl(6, ourRevocation, ourRevocation+1)
		storeCRLs(older, newer, root.crl(9, parentRevocation))

		Expect(forceImport(newChainCA("Our New CA", newChainKey(), ours), ours, root)).To(Succeed())

		chain := storedCRLs()
		Expect(chain).To(HaveLen(4))
		Expect(serialsIn(chain[0])).To(Equal([]int64{ourRevocation, ourRevocation + 1}))
		Expect([][]byte{chain[1].Raw, chain[2].Raw}).To(ConsistOf(older.Raw, newer.Raw))
		Expect(logged.String()).NotTo(ContainSubstring("Discarding"))
	})

	It("keeps the date and reason of each revocation it merges", func() {
		revokedAt := func(serial int64, daysAgo, reason int) x509.RevocationListEntry {
			return x509.RevocationListEntry{
				SerialNumber:   big.NewInt(serial),
				RevocationTime: time.Now().UTC().Truncate(time.Second).AddDate(0, 0, -daysAgo),
				ReasonCode:     reason,
			}
		}
		const inBoth, onlyInReplacement, onlyInOld = 111, 222, 333
		inOld, inReplacement := revokedAt(inBoth, 9, 1), revokedAt(inBoth, 3, 4)
		second, third := revokedAt(onlyInReplacement, 2, 5), revokedAt(onlyInOld, 1, 4)
		replacement := newChainCA("Our New CA", newChainKey(), ours)
		Expect(forceImport(replacement, ours, root)).To(Succeed())
		storeCRLs(replacement.crlOf(7, inReplacement, second), ours.crlOf(50, inOld, third))

		Expect(forceImport(ours, root)).To(Succeed())

		type revocation struct {
			serial int64
			at     time.Time
			reason int
		}
		var got, want []revocation
		for _, entry := range storedCRLs()[0].RevokedCertificateEntries {
			got = append(got, revocation{entry.SerialNumber.Int64(), entry.RevocationTime, entry.ReasonCode})
		}
		// ours is the certificate being imported, so its entry for inBoth wins.
		for _, entry := range []x509.RevocationListEntry{inOld, second, third} {
			want = append(want, revocation{entry.SerialNumber.Int64(), entry.RevocationTime, entry.ReasonCode})
		}
		Expect(got).To(ConsistOf(want))
	})

	It("warns about a missing parent CRL on a first import", func() {
		dir := GinkgoT().TempDir()
		fresh := storage.NewWithBackend(&importBackend{lockOrderObserver: newLockOrderObserver(dir)}, dir+"/private")
		_, err := ImportCACertificate(ctx, fresh, bundleOf(ours, root), ours.key, time.Hour, false)
		Expect(err).NotTo(HaveOccurred())
		Expect(missingCRLs()).To(Equal([]string{"CN=Root A"}))
	})

	DescribeTable("names exactly the parent whose CRL is missing",
		func(storesIntermediate, storesRoot bool, missing ...string) {
			intermediate := newChainCA("Intermediate", newChainKey(), root)
			crls := []*x509.RevocationList{ours.crl(5, ourRevocation)}
			if storesIntermediate {
				crls = append(crls, intermediate.crl(3))
			}
			if storesRoot {
				crls = append(crls, root.crl(9))
			}
			storeCRLs(crls...)

			Expect(forceImport(newChainCA("Our CA", ours.key, intermediate), intermediate, root)).To(Succeed())
			Expect(missingCRLs()).To(Equal(missing))
		},
		Entry("the nearer one", false, true, "CN=Intermediate"),
		Entry("the root", true, false, "CN=Root A"),
		Entry("both", false, false, "CN=Intermediate", "CN=Root A"),
	)

	// The rollback case again. The damaged CRL is the only record of what was
	// revoked since the replacement, and the other one is ours too, so carrying on
	// would lose those revocations with nothing said.
	DescribeTable("refuses before writing anything when one of the stored CRLs is damaged",
		func(damage func(first string) string) {
			replacement := newChainCA("Our New CA", newChainKey(), ours)
			Expect(forceImport(replacement, ours, root)).To(Succeed())
			first := string(encodeCRLChain([]*x509.RevocationList{replacement.crl(7, ourRevocation, 222)}))
			rest := string(encodeCRLChain([]*x509.RevocationList{ours.crl(5, ourRevocation), root.crl(9)}))
			damaged := damage(first)
			Expect(damaged).NotTo(Equal(first))
			Expect(store.UpdateCRL(ctx, []byte(damaged+rest))).To(Succeed())
			certBefore, err := store.GetCACert(ctx)
			Expect(err).NotTo(HaveOccurred())

			err = forceImport(ours, root)
			Expect(err).To(MatchError(errDamagedStoredCRL))
			Expect(err).To(MatchError(ContainSubstring("(1 of 3)")))
			Expect(store.GetCACert(ctx)).To(Equal(certBefore))
			Expect(store.GetCRL(ctx)).To(Equal([]byte(damaged + rest)))
		},
		Entry("in its base64", func(first string) string {
			lines := strings.Split(first, "\n")
			lines[1] = "!" + lines[1][1:]
			return strings.Join(lines, "\n")
		}),
		Entry("with no END line", func(first string) string {
			return strings.Replace(first, "-----END X509 CRL-----\n", "", 1)
		}),
		// What a PEM file written straight to an etcd or Redis key reads back as:
		// both keep an 8-byte time in front of the value.
		Entry("at its start", func(first string) string { return first[8:] }),
		// These two still parse as a CRL, so only the signature gives them away.
		Entry("in its signature", func(first string) string {
			return editDER(first, func(der []byte) { der[len(der)-1] ^= 1 })
		}),
		Entry("in a revoked serial", func(first string) string {
			return editDER(first, func(der []byte) {
				serial := []byte{0x02, 0x02, 0x00, 222}
				Expect(bytes.Count(der, serial)).To(Equal(1))
				der[bytes.Index(der, serial)+3] = 223
			})
		}),
	)

	DescribeTable("says what to do about a stored CRL that is no CRL at all", func(stored string) {
		Expect(store.UpdateCRL(ctx, []byte(stored))).To(Succeed())
		err := forceImport(newChainCA("Our CA", ours.key, root), root)
		Expect(err).To(MatchError(errDamagedStoredCRL))
		Expect(err).To(MatchError(And(
			ContainSubstring("nothing has been changed"),
			ContainSubstring("restore the CRL from a backup"),
			ContainSubstring("accepts every revoked certificate again"),
		)))
	},
		Entry("because its contents do not parse", "-----BEGIN X509 CRL-----\nZm9v\n-----END X509 CRL-----\n"),
		Entry("because it is not PEM", "not PEM at all\n"),
	)

	It("refuses before writing anything when no stored CRL is ours", func() {
		storeCRLs(root.crl(9, parentRevocation))
		certBefore, err := store.GetCACert(ctx)
		Expect(err).NotTo(HaveOccurred())
		crlBefore, err := store.GetCRL(ctx)
		Expect(err).NotTo(HaveOccurred())

		err = forceImport(newChainCA("Our CA", ours.key, root), root)
		Expect(err).To(MatchError(errNoOwnStoredCRL))
		Expect(err).To(MatchError(And(
			ContainSubstring("restore that public key"),
			ContainSubstring("accepts every revoked certificate again"),
		)))
		Expect(err).NotTo(MatchError(ContainSubstring("storage is now inconsistent")))
		Expect(store.GetCACert(ctx)).To(Equal(certBefore))
		Expect(store.GetCRL(ctx)).To(Equal(crlBefore))
	})

	DescribeTable("replaces a stored certificate and public key it cannot use", func(publicKey func() []byte, reason string) {
		storeCRLs(ours.crl(5, ourRevocation))
		Expect(store.SaveCACert(ctx, []byte("damaged"))).To(Succeed())
		Expect(store.SaveCAPubKey(ctx, publicKey())).To(Succeed())

		Expect(forceImport(newChainCA("Our CA", ours.key, root), root)).To(Succeed())
		Expect(serialsIn(storedCRLs()[0])).To(Equal([]int64{ourRevocation}))
		Expect(logged.String()).To(ContainSubstring(`msg="The stored CA certificate cannot be read`))
		Expect(logged.String()).To(MatchRegexp(`msg="The stored CA public key cannot be read.*` + reason))
	},
		Entry("when the key is not PEM", func() []byte { return []byte("damaged") }, "not PEM-encoded"),
		Entry("when the key is not in PKIX form", func() []byte {
			key, ok := newRSAChainKey().Public().(*rsa.PublicKey)
			Expect(ok).To(BeTrue())
			return pem.EncodeToMemory(&pem.Block{Type: "RSA PUBLIC KEY", Bytes: x509.MarshalPKCS1PublicKey(key)})
		}, "ParsePKCS1PublicKey"),
		Entry("when the key is of a type that signs no CRL here", func() []byte {
			key, _, err := ed25519.GenerateKey(rand.Reader)
			Expect(err).NotTo(HaveOccurred())
			der, err := x509.MarshalPKIXPublicKey(key)
			Expect(err).NotTo(HaveOccurred())
			return pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
		}, "unsupported key type ed25519.PublicKey"),
	)
})
