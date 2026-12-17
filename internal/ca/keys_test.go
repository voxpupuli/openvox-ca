// Copyright (C) 2026 Trevor Vaughan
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
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"os"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	"github.com/voxpupuli/openvox-ca/internal/ca"
	"github.com/voxpupuli/openvox-ca/internal/storage"
	"github.com/voxpupuli/openvox-ca/internal/testutil"
)

// --- ValidateKeyConfig ---

var _ = DescribeTable("ValidateKeyConfig valid configs",
	func(cfg ca.KeyConfig) { Expect(ca.ValidateKeyConfig(cfg)).To(Succeed()) },
	Entry("zero value (defaults to RSA)", ca.KeyConfig{}),
	Entry("RSA 2048", ca.KeyConfig{Algo: ca.KeyAlgoRSA, Size: 2048}),
	Entry("RSA 3072", ca.KeyConfig{Algo: ca.KeyAlgoRSA, Size: 3072}),
	Entry("RSA 4096", ca.KeyConfig{Algo: ca.KeyAlgoRSA, Size: 4096}),
	Entry("RSA size 0 (algo-default)", ca.KeyConfig{Algo: ca.KeyAlgoRSA, Size: 0}),
	Entry("ECDSA P-256", ca.KeyConfig{Algo: ca.KeyAlgoECDSA, Size: 256}),
	Entry("ECDSA P-384", ca.KeyConfig{Algo: ca.KeyAlgoECDSA, Size: 384}),
	Entry("ECDSA P-521", ca.KeyConfig{Algo: ca.KeyAlgoECDSA, Size: 521}),
	Entry("ECDSA size 0 (default P-384)", ca.KeyConfig{Algo: ca.KeyAlgoECDSA, Size: 0}),
)

var _ = DescribeTable("ValidateKeyConfig invalid configs",
	func(cfg ca.KeyConfig) { Expect(ca.ValidateKeyConfig(cfg)).To(HaveOccurred()) },
	Entry("RSA below minimum", ca.KeyConfig{Algo: ca.KeyAlgoRSA, Size: 1024}),
	Entry("RSA non-standard size", ca.KeyConfig{Algo: ca.KeyAlgoRSA, Size: 3000}),
	Entry("ECDSA unsupported curve size", ca.KeyConfig{Algo: ca.KeyAlgoECDSA, Size: 192}),
	Entry("unknown algorithm", ca.KeyConfig{Algo: "ed25519", Size: 256}),
)

// --- NewKeyLike ---

// The size an RSA key comes back at is the smallest one this CA generates that
// is not smaller than the original, so a key below policy is raised to the
// floor rather than reproduced.
var _ = DescribeTable("NewKeyLike follows the key it is given",
	func(gen func() any, wantPEMType string, check func(key any)) {
		pub := gen()
		key, keyPEM, err := ca.NewKeyLike(pub)
		Expect(err).NotTo(HaveOccurred())
		block, _ := pem.Decode(keyPEM)
		Expect(block).NotTo(BeNil())
		Expect(block.Type).To(Equal(wantPEMType))
		check(key)
	},
	Entry("RSA below the floor comes back at 2048", func() any {
		k, err := rsa.GenerateKey(rand.Reader, 1024)
		Expect(err).NotTo(HaveOccurred())
		return &k.PublicKey
	}, "RSA PRIVATE KEY", func(key any) {
		Expect(key.(*rsa.PrivateKey).N.BitLen()).To(Equal(2048))
	}),
	Entry("RSA at exactly 2048 stays 2048", func() any {
		k, err := rsa.GenerateKey(rand.Reader, 2048)
		Expect(err).NotTo(HaveOccurred())
		return &k.PublicKey
	}, "RSA PRIVATE KEY", func(key any) {
		Expect(key.(*rsa.PrivateKey).N.BitLen()).To(Equal(2048))
	}),
	Entry("RSA at exactly 3072 stays 3072", func() any {
		k, err := rsa.GenerateKey(rand.Reader, 3072)
		Expect(err).NotTo(HaveOccurred())
		return &k.PublicKey
	}, "RSA PRIVATE KEY", func(key any) {
		Expect(key.(*rsa.PrivateKey).N.BitLen()).To(Equal(3072))
	}),
	Entry("RSA just above 3072 rounds up to 4096", func() any {
		k, err := rsa.GenerateKey(rand.Reader, 3080)
		Expect(err).NotTo(HaveOccurred())
		return &k.PublicKey
	}, "RSA PRIVATE KEY", func(key any) {
		Expect(key.(*rsa.PrivateKey).N.BitLen()).To(Equal(4096))
	}),
	Entry("RSA above 4096 comes back at 4096", func() any {
		k, err := rsa.GenerateKey(rand.Reader, 4160)
		Expect(err).NotTo(HaveOccurred())
		return &k.PublicKey
	}, "RSA PRIVATE KEY", func(key any) {
		Expect(key.(*rsa.PrivateKey).N.BitLen()).To(Equal(4096))
	}),
	Entry("RSA between sizes rounds up", func() any {
		k, err := rsa.GenerateKey(rand.Reader, 2304)
		Expect(err).NotTo(HaveOccurred())
		return &k.PublicKey
	}, "RSA PRIVATE KEY", func(key any) {
		Expect(key.(*rsa.PrivateKey).N.BitLen()).To(Equal(3072))
	}),
	Entry("ECDSA keeps its curve", func() any {
		k, err := ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
		Expect(err).NotTo(HaveOccurred())
		return &k.PublicKey
	}, "EC PRIVATE KEY", func(key any) {
		Expect(key.(*ecdsa.PrivateKey).Curve).To(Equal(elliptic.P521()))
	}),
	// #768 moved the ECDSA default to P-384. Renewal re-keys like for like, so
	// a P-256 certificate comes back P-256: the default decides what a new key
	// is generated with when nothing else does, and here the old key does.
	Entry("ECDSA P-256 stays P-256, not the P-384 default", func() any {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		Expect(err).NotTo(HaveOccurred())
		return &k.PublicKey
	}, "EC PRIVATE KEY", func(key any) {
		Expect(key.(*ecdsa.PrivateKey).Curve).To(Equal(elliptic.P256()))
	}),
)

var _ = DescribeTable("NewKeyLike refuses a key this CA would not certify",
	func(gen func() any) {
		_, _, err := ca.NewKeyLike(gen())
		Expect(err).To(MatchError(ca.ErrKeyPolicy))
	},
	Entry("Ed25519", func() any {
		pub, _, err := ed25519.GenerateKey(rand.Reader)
		Expect(err).NotTo(HaveOccurred())
		return pub
	}),
	Entry("an unapproved ECDSA curve", func() any {
		k, err := ecdsa.GenerateKey(elliptic.P224(), rand.Reader)
		Expect(err).NotTo(HaveOccurred())
		return &k.PublicKey
	}),
)

var _ = Describe("Default key config constants", func() {
	It("DefaultCAKeyConfig is RSA 4096", func() {
		Expect(ca.DefaultCAKeyConfig.Algo).To(Equal(ca.KeyAlgoRSA))
		Expect(ca.DefaultCAKeyConfig.Size).To(Equal(4096))
	})

	It("DefaultLeafKeyConfig is RSA 2048", func() {
		Expect(ca.DefaultLeafKeyConfig.Algo).To(Equal(ca.KeyAlgoRSA))
		Expect(ca.DefaultLeafKeyConfig.Size).To(Equal(2048))
	})

	It("DefaultECDSASize is P-384 (#768)", func() {
		Expect(ca.DefaultECDSASize).To(Equal(384))
	})
})

// --- Bootstrap with different key algorithms ---

var _ = Describe("CA Bootstrap key algorithms", func() {
	var (
		tmpDir string
		store  *storage.StorageService
		myCA   *ca.CA
	)

	BeforeEach(func() {
		var err error
		tmpDir, err = os.MkdirTemp("", "openvox-ca-keyalgo-test")
		Expect(err).NotTo(HaveOccurred())
		store = storage.New(tmpDir)
		myCA = ca.New(store, ca.AutosignConfig{Mode: "off"}, "keys.test")
	})

	AfterEach(func() { os.RemoveAll(tmpDir) })

	It("bootstraps RSA 2048", func() {
		myCA.CAKeyConfig = ca.KeyConfig{Algo: ca.KeyAlgoRSA, Size: 2048}
		Expect(myCA.Init(context.Background())).To(Succeed())

		rsaKey, ok := myCA.CAKey.(*rsa.PrivateKey)
		Expect(ok).To(BeTrue(), "expected *rsa.PrivateKey")
		Expect(rsaKey.N.BitLen()).To(Equal(2048))

		keyData, err := store.GetCAKey(context.Background())
		Expect(err).NotTo(HaveOccurred())
		Expect(string(keyData)).To(ContainSubstring("RSA PRIVATE KEY"))
	})

	// #681: a size set without an algorithm used to be dropped, bootstrapping
	// the built-in RSA 4096 without a word.
	It("bootstraps a size set without an algorithm as RSA of that size", func() {
		myCA.CAKeyConfig = ca.KeyConfig{Size: 2048}
		Expect(myCA.Init(context.Background())).To(Succeed())

		rsaKey, ok := myCA.CAKey.(*rsa.PrivateKey)
		Expect(ok).To(BeTrue(), "a size alone means RSA")
		Expect(rsaKey.N.BitLen()).To(Equal(2048), "ca_key_size must not be dropped when ca_key_algo is unset")
	})

	It("bootstraps ECDSA P-256", func() {
		myCA.CAKeyConfig = ca.KeyConfig{Algo: ca.KeyAlgoECDSA, Size: 256}
		Expect(myCA.Init(context.Background())).To(Succeed())

		ecKey, ok := myCA.CAKey.(*ecdsa.PrivateKey)
		Expect(ok).To(BeTrue(), "expected *ecdsa.PrivateKey")
		Expect(ecKey.Curve).To(Equal(elliptic.P256()))

		keyData, err := store.GetCAKey(context.Background())
		Expect(err).NotTo(HaveOccurred())
		Expect(string(keyData)).To(ContainSubstring("EC PRIVATE KEY"))

		Expect(myCA.CACert.PublicKeyAlgorithm).To(Equal(x509.ECDSA))
	})

	// #768: ca_key_algo: ecdsa with no ca_key_size used to bootstrap P-256.
	It("bootstraps ECDSA P-384 when the algorithm is set with no size", func() {
		myCA.CAKeyConfig = ca.KeyConfig{Algo: ca.KeyAlgoECDSA}
		Expect(myCA.Init(context.Background())).To(Succeed())
		ecKey, ok := myCA.CAKey.(*ecdsa.PrivateKey)
		Expect(ok).To(BeTrue(), "expected *ecdsa.PrivateKey")
		Expect(ecKey.Curve).To(Equal(elliptic.P384()), "an ECDSA CA key with no size must take the P-384 default")
		Expect(myCA.CACert.PublicKey.(*ecdsa.PublicKey).Curve).To(Equal(elliptic.P384()))
	})

	// The same default down `openvox-ca csr --create-key`'s path, which
	// resolves the CA key configuration for itself rather than through Init.
	It("creates an ECDSA P-384 key for a CSR when the algorithm is set with no size", func() {
		myCA.CAKeyConfig = ca.KeyConfig{Algo: ca.KeyAlgoECDSA}
		key, err := myCA.LoadOrCreateCAKey(context.Background(), true)
		Expect(err).NotTo(HaveOccurred())
		ecKey, ok := key.(*ecdsa.PrivateKey)
		Expect(ok).To(BeTrue(), "expected *ecdsa.PrivateKey")
		Expect(ecKey.Curve).To(Equal(elliptic.P384()))
	})

	It("bootstraps ECDSA P-384", func() {
		myCA.CAKeyConfig = ca.KeyConfig{Algo: ca.KeyAlgoECDSA, Size: 384}
		Expect(myCA.Init(context.Background())).To(Succeed())
		ecKey, ok := myCA.CAKey.(*ecdsa.PrivateKey)
		Expect(ok).To(BeTrue())
		Expect(ecKey.Curve).To(Equal(elliptic.P384()))
	})

	It("bootstraps ECDSA P-521", func() {
		myCA.CAKeyConfig = ca.KeyConfig{Algo: ca.KeyAlgoECDSA, Size: 521}
		Expect(myCA.Init(context.Background())).To(Succeed())
		ecKey, ok := myCA.CAKey.(*ecdsa.PrivateKey)
		Expect(ok).To(BeTrue())
		Expect(ecKey.Curve).To(Equal(elliptic.P521()))
	})

	It("reloads an ECDSA CA from disk", func() {
		myCA.CAKeyConfig = ca.KeyConfig{Algo: ca.KeyAlgoECDSA, Size: 256}
		Expect(myCA.Init(context.Background())).To(Succeed())
		origSerial := myCA.CACert.SerialNumber

		myCA2 := ca.New(store, ca.AutosignConfig{Mode: "off"}, "keys.test")
		Expect(myCA2.Init(context.Background())).To(Succeed())

		Expect(myCA2.CACert.SerialNumber.Cmp(origSerial)).To(Equal(0))
		_, ok := myCA2.CAKey.(*ecdsa.PrivateKey)
		Expect(ok).To(BeTrue(), "reloaded key should be ECDSA")
	})

	It("signs CSRs with an ECDSA CA", func() {
		myCA.CAKeyConfig = ca.KeyConfig{Algo: ca.KeyAlgoECDSA, Size: 256}
		// bootstrapCA creates the serial and inventory; no manual seeding needed.
		Expect(myCA.Init(context.Background())).To(Succeed())

		csrPEM, err := testutil.GenerateCSR("ecdsa-leaf")
		Expect(err).NotTo(HaveOccurred())
		_, err = myCA.SaveRequest(context.Background(), "ecdsa-leaf", csrPEM)
		Expect(err).NotTo(HaveOccurred())
		certPEM, err := myCA.Sign(context.Background(), "ecdsa-leaf")
		Expect(err).NotTo(HaveOccurred())

		block, _ := pem.Decode(certPEM)
		cert, err := x509.ParseCertificate(block.Bytes)
		Expect(err).NotTo(HaveOccurred())
		// Leaf cert signed by ECDSA CA must verify correctly.
		Expect(cert.CheckSignatureFrom(myCA.CACert)).To(Succeed())
	})
})

// --- CA certificate subject fields ---

var _ = Describe("CA Bootstrap subject fields", func() {
	var (
		tmpDir string
		store  *storage.StorageService
		myCA   *ca.CA
	)

	BeforeEach(func() {
		var err error
		tmpDir, err = os.MkdirTemp("", "openvox-ca-subject-test")
		Expect(err).NotTo(HaveOccurred())
		store = storage.New(tmpDir)
		myCA = ca.New(store, ca.AutosignConfig{Mode: "off"}, "subject.test")
		myCA.CAKeyConfig = ca.KeyConfig{Algo: ca.KeyAlgoRSA, Size: 2048} // fast for tests
	})

	AfterEach(func() { os.RemoveAll(tmpDir) })

	It("sets Organization in the CA cert subject", func() {
		myCA.CASubject = ca.CASubjectConfig{Org: "Example Corp"}
		Expect(myCA.Init(context.Background())).To(Succeed())
		Expect(myCA.CACert.Subject.Organization).To(ConsistOf("Example Corp"))
	})

	It("sets all subject fields simultaneously", func() {
		myCA.CASubject = ca.CASubjectConfig{
			Org:      "Acme Inc",
			OrgUnit:  "Infrastructure",
			Country:  "US",
			Locality: "San Francisco",
			Province: "California",
		}
		Expect(myCA.Init(context.Background())).To(Succeed())

		subj := myCA.CACert.Subject
		Expect(subj.Organization).To(ConsistOf("Acme Inc"))
		Expect(subj.OrganizationalUnit).To(ConsistOf("Infrastructure"))
		Expect(subj.Country).To(ConsistOf("US"))
		Expect(subj.Locality).To(ConsistOf("San Francisco"))
		Expect(subj.Province).To(ConsistOf("California"))
	})

	It("preserves default CN when no subject is set", func() {
		Expect(myCA.Init(context.Background())).To(Succeed())
		Expect(myCA.CACert.Subject.CommonName).To(HavePrefix("Puppet CA: "))
	})

	It("ignores subject config when reloading an existing CA", func() {
		myCA.CASubject = ca.CASubjectConfig{Org: "First Corp"}
		Expect(myCA.Init(context.Background())).To(Succeed())

		myCA2 := ca.New(store, ca.AutosignConfig{Mode: "off"}, "subject.test")
		myCA2.CASubject = ca.CASubjectConfig{Org: "Second Corp"}
		Expect(myCA2.Init(context.Background())).To(Succeed())

		// The cert on disk has "First Corp"; the in-memory subject config is ignored.
		Expect(myCA2.CACert.Subject.Organization).To(ConsistOf("First Corp"))
	})
})

// --- LeafKeyConfig via Generate ---

var _ = Describe("Generate with LeafKeyConfig", func() {
	var (
		tmpDir string
		store  *storage.StorageService
		myCA   *ca.CA
	)

	BeforeEach(func() {
		var err error
		tmpDir, err = os.MkdirTemp("", "openvox-ca-leafkey-test")
		Expect(err).NotTo(HaveOccurred())

		store = storage.New(tmpDir)
		myCA = ca.New(store, ca.AutosignConfig{Mode: "off"}, "leaf.test")

		Expect(store.EnsureDirs(context.Background())).To(Succeed())
		Expect(store.SaveCAKey(context.Background(), cachedKeyPEM)).To(Succeed())
		Expect(store.SaveCACert(context.Background(), cachedCrtPEM)).To(Succeed())
		Expect(store.UpdateCRL(context.Background(), cachedCrlPEM)).To(Succeed())
		Expect(store.WriteSerial(context.Background(), "0001")).To(Succeed())
		Expect(store.TouchInventory(context.Background())).To(Succeed())
		Expect(myCA.Init(context.Background())).To(Succeed())
	})

	AfterEach(func() { os.RemoveAll(tmpDir) })

	It("generates RSA 2048 by default", func() {
		result, err := myCA.Generate(context.Background(), "leaf-rsa-default", nil)
		Expect(err).NotTo(HaveOccurred())

		keyBlock, _ := pem.Decode(result.PrivateKeyPEM)
		Expect(keyBlock.Type).To(Equal("RSA PRIVATE KEY"))

		rsaKey, err := x509.ParsePKCS1PrivateKey(keyBlock.Bytes)
		Expect(err).NotTo(HaveOccurred())
		Expect(rsaKey.N.BitLen()).To(Equal(2048))
	})

	// #681: the RSA algorithm alone used to fall to generateKey's own zero-size
	// default, which is the CA's 4096 rather than the leaf's documented 2048.
	It("generates RSA 2048 when only the RSA algorithm is set", func() {
		myCA.LeafKeyConfig = ca.KeyConfig{Algo: ca.KeyAlgoRSA}

		result, err := myCA.Generate(context.Background(), "leaf-rsa-algo-only", nil)
		Expect(err).NotTo(HaveOccurred())

		keyBlock, _ := pem.Decode(result.PrivateKeyPEM)
		Expect(keyBlock.Type).To(Equal("RSA PRIVATE KEY"))

		rsaKey, err := x509.ParsePKCS1PrivateKey(keyBlock.Bytes)
		Expect(err).NotTo(HaveOccurred())
		Expect(rsaKey.N.BitLen()).To(Equal(2048), "leaf_key_algo: rsa alone must take the leaf default, not the CA's")
	})

	// #768 moved this default from P-256 to P-384.
	It("generates ECDSA P-384 when the algorithm is set with no size", func() {
		// docs/configuration.md states it: an algorithm set with no size takes
		// that algorithm's default curve.
		myCA.LeafKeyConfig = ca.KeyConfig{Algo: ca.KeyAlgoECDSA}

		result, err := myCA.Generate(context.Background(), "leaf-ecdsa-nosize", nil)
		Expect(err).NotTo(HaveOccurred())

		keyBlock, _ := pem.Decode(result.PrivateKeyPEM)
		Expect(keyBlock).NotTo(BeNil())
		ecKey, err := x509.ParseECPrivateKey(keyBlock.Bytes)
		Expect(err).NotTo(HaveOccurred())
		Expect(ecKey.Curve).To(Equal(elliptic.P384()), "leaf_key_algo: ecdsa alone must take the P-384 default")
	})

	It("generates ECDSA P-256 when LeafKeyConfig={ECDSA,256}", func() {
		myCA.LeafKeyConfig = ca.KeyConfig{Algo: ca.KeyAlgoECDSA, Size: 256}

		result, err := myCA.Generate(context.Background(), "leaf-ecdsa-256", nil)
		Expect(err).NotTo(HaveOccurred())

		keyBlock, _ := pem.Decode(result.PrivateKeyPEM)
		Expect(keyBlock).NotTo(BeNil())
		Expect(keyBlock.Type).To(Equal("EC PRIVATE KEY"))

		ecKey, err := x509.ParseECPrivateKey(keyBlock.Bytes)
		Expect(err).NotTo(HaveOccurred())
		Expect(ecKey.Curve).To(Equal(elliptic.P256()))

		// Key file on disk must also be EC.
		keyData, _ := os.ReadFile(store.PrivateKeyPath("leaf-ecdsa-256"))
		Expect(string(keyData)).To(ContainSubstring("EC PRIVATE KEY"))

		// Cert must verify against the (RSA) CA.
		certBlock, _ := pem.Decode(result.CertificatePEM)
		cert, _ := x509.ParseCertificate(certBlock.Bytes)
		caCertBlock, _ := pem.Decode(cachedCrtPEM)
		caCert, _ := x509.ParseCertificate(caCertBlock.Bytes)
		Expect(cert.CheckSignatureFrom(caCert)).To(Succeed())
	})
})

// --- CA path length constraint ---

var _ = Describe("CA Bootstrap path length constraint", func() {
	var (
		tmpDir string
		store  *storage.StorageService
		myCA   *ca.CA
	)

	BeforeEach(func() {
		var err error
		tmpDir, err = os.MkdirTemp("", "openvox-ca-pathlen-test")
		Expect(err).NotTo(HaveOccurred())
		store = storage.New(tmpDir)
		myCA = ca.New(store, ca.AutosignConfig{Mode: "off"}, "pathlen.test")
		myCA.CAKeyConfig = ca.KeyConfig{Algo: ca.KeyAlgoECDSA, Size: 256} // fast
	})

	AfterEach(func() { os.RemoveAll(tmpDir) })

	It("is unconstrained by default (no pathLenConstraint)", func() {
		Expect(myCA.Init(context.Background())).To(Succeed())
		// MaxPathLen == -1 after parsing means no pathLenConstraint was set.
		Expect(myCA.CACert.MaxPathLen).To(Equal(-1))
		Expect(myCA.CACert.MaxPathLenZero).To(BeFalse())
	})

	It("sets pathLenConstraint to 0 (leaf certs only) when CAPathLength is 0", func() {
		myCA.CAPathLength = 0
		Expect(myCA.Init(context.Background())).To(Succeed())
		Expect(myCA.CACert.MaxPathLen).To(Equal(0))
		Expect(myCA.CACert.MaxPathLenZero).To(BeTrue())
	})

	It("sets pathLenConstraint to 1 (one level of intermediates) when CAPathLength is 1", func() {
		myCA.CAPathLength = 1
		Expect(myCA.Init(context.Background())).To(Succeed())
		Expect(myCA.CACert.MaxPathLen).To(Equal(1))
		Expect(myCA.CACert.MaxPathLenZero).To(BeFalse())
	})

	It("ignores path length config when reloading an existing CA", func() {
		// Bootstrap unconstrained.
		Expect(myCA.Init(context.Background())).To(Succeed())

		// A second CA with a different CAPathLength must load from disk unchanged.
		myCA2 := ca.New(store, ca.AutosignConfig{Mode: "off"}, "pathlen.test")
		myCA2.CAPathLength = 0
		Expect(myCA2.Init(context.Background())).To(Succeed())
		Expect(myCA2.CACert.MaxPathLen).To(Equal(-1), "reload must not apply new path length config")
	})
})

// --- CA certificate validity period ---

var _ = Describe("CA certificate validity period", func() {
	var (
		tmpDir string
		store  *storage.StorageService
		myCA   *ca.CA
	)

	BeforeEach(func() {
		var err error
		tmpDir, err = os.MkdirTemp("", "openvox-ca-cavalid-test")
		Expect(err).NotTo(HaveOccurred())
		store = storage.New(tmpDir)
		myCA = ca.New(store, ca.AutosignConfig{Mode: "off"}, "cavalid.test")
		myCA.CAKeyConfig = ca.KeyConfig{Algo: ca.KeyAlgoECDSA, Size: 256} // fast
	})

	AfterEach(func() { os.RemoveAll(tmpDir) })

	It("uses the built-in ~5-year default when CAValidityDays is zero", func() {
		Expect(myCA.Init(context.Background())).To(Succeed())
		expected := time.Now().Add(5 * 365 * 24 * time.Hour)
		Expect(myCA.CACert.NotAfter).To(BeTemporally("~", expected, 5*time.Minute))
	})

	It("overrides CA validity with CAValidityDays", func() {
		myCA.CAValidityDays = 3650 // 10 years
		Expect(myCA.Init(context.Background())).To(Succeed())
		expected := time.Now().Add(3650 * 24 * time.Hour)
		Expect(myCA.CACert.NotAfter).To(BeTemporally("~", expected, 5*time.Minute))
	})

	It("ignores CAValidityDays when reloading an existing CA", func() {
		Expect(myCA.Init(context.Background())).To(Succeed())
		originalNotAfter := myCA.CACert.NotAfter

		myCA2 := ca.New(store, ca.AutosignConfig{Mode: "off"}, "cavalid.test")
		myCA2.CAValidityDays = 100
		Expect(myCA2.Init(context.Background())).To(Succeed())
		Expect(myCA2.CACert.NotAfter).To(BeTemporally("==", originalNotAfter))
	})
})

// --- Leaf certificate validity period ---

var _ = Describe("Leaf certificate validity period", func() {
	var (
		tmpDir string
		store  *storage.StorageService
		myCA   *ca.CA
	)

	BeforeEach(func() {
		var err error
		tmpDir, err = os.MkdirTemp("", "openvox-ca-leafvalid-test")
		Expect(err).NotTo(HaveOccurred())
		store = storage.New(tmpDir)
		myCA = ca.New(store, ca.AutosignConfig{Mode: "off"}, "leafvalid.test")
		// Bootstrap a long-lived ECDSA CA so leaf validity is not artificially capped.
		myCA.CAKeyConfig = ca.KeyConfig{Algo: ca.KeyAlgoECDSA, Size: 256}
		myCA.CAValidityDays = 7300 // 20 years
		Expect(myCA.Init(context.Background())).To(Succeed())
	})

	AfterEach(func() { os.RemoveAll(tmpDir) })

	signAndParse := func(subject string) *x509.Certificate {
		GinkgoHelper()
		csrPEM, err := testutil.GenerateCSR(subject)
		Expect(err).NotTo(HaveOccurred())
		_, err = myCA.SaveRequest(context.Background(), subject, csrPEM)
		Expect(err).NotTo(HaveOccurred())
		certPEM, err := myCA.Sign(context.Background(), subject)
		Expect(err).NotTo(HaveOccurred())
		block, _ := pem.Decode(certPEM)
		cert, err := x509.ParseCertificate(block.Bytes)
		Expect(err).NotTo(HaveOccurred())
		return cert
	}

	It("uses the built-in ~5-year default when LeafValidityDays is zero", func() {
		cert := signAndParse("leaf-default-validity")
		expected := time.Now().Add(5 * 365 * 24 * time.Hour)
		Expect(cert.NotAfter).To(BeTemporally("~", expected, 5*time.Minute))
	})

	It("overrides leaf validity with LeafValidityDays", func() {
		myCA.LeafValidityDays = 90
		cert := signAndParse("leaf-90d-validity")
		expected := time.Now().Add(90 * 24 * time.Hour)
		Expect(cert.NotAfter).To(BeTemporally("~", expected, 5*time.Minute))
	})

	It("per-request cert_ttl takes precedence over LeafValidityDays", func() {
		myCA.LeafValidityDays = 90
		subject := "leaf-ttl-override"
		csrPEM, err := testutil.GenerateCSR(subject)
		Expect(err).NotTo(HaveOccurred())
		_, err = myCA.SaveRequest(context.Background(), subject, csrPEM)
		Expect(err).NotTo(HaveOccurred())

		certPEM, err := myCA.SignWithTTL(context.Background(), subject, 7*24*time.Hour)
		Expect(err).NotTo(HaveOccurred())
		block, _ := pem.Decode(certPEM)
		cert, _ := x509.ParseCertificate(block.Bytes)
		expected := time.Now().Add(7 * 24 * time.Hour)
		Expect(cert.NotAfter).To(BeTemporally("~", expected, 5*time.Minute))
	})

	It("LeafValidityDays also applies to Generate", func() {
		myCA.LeafValidityDays = 45
		result, err := myCA.Generate(context.Background(), "leaf-gen-validity", nil)
		Expect(err).NotTo(HaveOccurred())
		block, _ := pem.Decode(result.CertificatePEM)
		cert, _ := x509.ParseCertificate(block.Bytes)
		expected := time.Now().Add(45 * 24 * time.Hour)
		Expect(cert.NotAfter).To(BeTemporally("~", expected, 5*time.Minute))
	})
})

// --- loadCA key/cert mismatch detection ---

var _ = Describe("loadCA key/cert mismatch", func() {
	It("Init fails when the CA private key does not match the CA certificate", func() {
		tmpDir, err := os.MkdirTemp("", "openvox-ca-mismatch-test")
		Expect(err).NotTo(HaveOccurred())
		defer os.RemoveAll(tmpDir)

		store := storage.New(tmpDir)
		Expect(store.EnsureDirs(context.Background())).To(Succeed())

		// Use a cert from one CA and a key from a different CA.
		altKeyPEM, _, _, err := testutil.GenerateTestCA()
		Expect(err).NotTo(HaveOccurred())

		Expect(store.SaveCACert(context.Background(), cachedCrtPEM)).To(Succeed())
		Expect(store.SaveCAKey(context.Background(), altKeyPEM)).To(Succeed())
		Expect(store.UpdateCRL(context.Background(), cachedCrlPEM)).To(Succeed())
		Expect(store.WriteSerial(context.Background(), "0001")).To(Succeed())
		Expect(store.TouchInventory(context.Background())).To(Succeed())

		myCA := ca.New(store, ca.AutosignConfig{Mode: "off"}, "mismatch.test")
		err = myCA.Init(context.Background())
		// loadCA fails → Init falls into the "files exist but could not be parsed" path.
		Expect(err).To(HaveOccurred(), "Init must fail when key does not match cert")
	})
})

// --- ImportCA with ECDSA ---

var _ = Describe("ImportCA ECDSA", func() {
	It("imports an ECDSA CA cert/key pair", func() {
		tmpDir, err := os.MkdirTemp("", "openvox-ca-import-ecdsa-test")
		Expect(err).NotTo(HaveOccurred())
		defer os.RemoveAll(tmpDir)

		ecKeyPEM, ecCertPEM, ecCrlPEM, err := testutil.GenerateTestCAECDSA()
		Expect(err).NotTo(HaveOccurred())

		store := storage.New(tmpDir)
		Expect(ca.ImportCA(context.Background(), store, ecCertPEM, ecKeyPEM, ecCrlPEM)).To(Succeed())

		// Blobs must exist.
		Expect(store.HasCACert(context.Background())).To(BeTrue())
		Expect(store.HasCAKey(context.Background())).To(BeTrue())
		crlBytes, err := store.GetCRL(context.Background())
		Expect(err).NotTo(HaveOccurred())
		Expect(crlBytes).NotTo(BeEmpty())

		// Key blob must be an EC key.
		keyData, err := store.GetCAKey(context.Background())
		Expect(err).NotTo(HaveOccurred())
		Expect(string(keyData)).To(ContainSubstring("EC PRIVATE KEY"))

		// Loaded CA must work.
		store2 := storage.New(tmpDir)
		myCA := ca.New(store2, ca.AutosignConfig{Mode: "off"}, "ecdsa.test")
		Expect(myCA.Init(context.Background())).To(Succeed())
		_, ok := myCA.CAKey.(*ecdsa.PrivateKey)
		Expect(ok).To(BeTrue(), "loaded key should be ECDSA")
	})

	It("rejects an ECDSA cert paired with a mismatched key", func() {
		tmpDir, err := os.MkdirTemp("", "openvox-ca-import-ecdsa-mismatch-test")
		Expect(err).NotTo(HaveOccurred())
		defer os.RemoveAll(tmpDir)

		_, ecCertPEM, ecCrlPEM, err := testutil.GenerateTestCAECDSA()
		Expect(err).NotTo(HaveOccurred())
		altEcKeyPEM, _, _, err := testutil.GenerateTestCAECDSA()
		Expect(err).NotTo(HaveOccurred())

		store := storage.New(tmpDir)
		// Pass ecCertPEM with altEcKeyPEM; these don't match.
		err = ca.ImportCA(context.Background(), store, ecCertPEM, altEcKeyPEM, ecCrlPEM)
		Expect(err).To(HaveOccurred())
		Expect(err.Error()).To(ContainSubstring("does not match"))
	})
})
