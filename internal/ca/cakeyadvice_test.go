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
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"log/slog"
	"strings"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	"github.com/voxpupuli/openvox-ca/internal/ca"
	"github.com/voxpupuli/openvox-ca/internal/storage"
)

// #768: a CA whose key is ECDSA P-256 is told, once, that the next CA should
// be stronger. The value of the advice is that it fires for that key and for
// nothing else, so every key it must stay quiet about is asserted too: advice
// that fired on every RSA CA, the default, would be noise on every start.
var _ = Describe("Advice about the CA key", func() {
	ecdsaPub := func(curve elliptic.Curve) crypto.PublicKey {
		k, err := ecdsa.GenerateKey(curve, rand.Reader)
		Expect(err).NotTo(HaveOccurred())
		return &k.PublicKey
	}

	It("advises on an ECDSA P-256 key, naming the curve", func() {
		advice, curve := ca.CAKeyAdvice(ecdsaPub(elliptic.P256()))
		Expect(curve).To(Equal("P-256"))
		Expect(advice).To(HavePrefix("The CA key is ECDSA P-256."))
		// Advice, not an error: the key works, and the remedy is a new CA
		// rather than anything the operator can change on this one.
		Expect(advice).To(ContainSubstring("nothing needs changing now"))
		Expect(advice).To(ContainSubstring("cannot be changed in place"))
		Expect(advice).To(ContainSubstring("re-enrolling every agent"))
	})

	DescribeTable("says nothing about any other key",
		func(pub func() crypto.PublicKey) {
			advice, curve := ca.CAKeyAdvice(pub())
			Expect(advice).To(BeEmpty())
			Expect(curve).To(BeEmpty())
		},
		Entry("ECDSA P-384", func() crypto.PublicKey { return ecdsaPub(elliptic.P384()) }),
		Entry("ECDSA P-521", func() crypto.PublicKey { return ecdsaPub(elliptic.P521()) }),
		Entry("RSA", func() crypto.PublicKey {
			k, err := rsa.GenerateKey(rand.Reader, 2048)
			Expect(err).NotTo(HaveOccurred())
			return &k.PublicKey
		}),
		// checkCAKeyType refuses this as a CA key; the advice must not be the
		// thing that trips over it first.
		Entry("Ed25519", func() crypto.PublicKey {
			pub, _, err := ed25519.GenerateKey(rand.Reader)
			Expect(err).NotTo(HaveOccurred())
			return pub
		}),
		Entry("nil", func() crypto.PublicKey { return nil }),
	)

	Describe("logging it for the loaded CA", func() {
		var (
			ctx    context.Context
			logBuf *bytes.Buffer
		)

		BeforeEach(func() {
			ctx = context.Background()
			logBuf = &bytes.Buffer{}
			orig := slog.Default()
			slog.SetDefault(slog.New(slog.NewTextHandler(logBuf, &slog.HandlerOptions{Level: slog.LevelInfo})))
			DeferCleanup(func() { slog.SetDefault(orig) })
		})

		initCA := func(cfg ca.KeyConfig) *ca.CA {
			GinkgoHelper()
			myCA := ca.New(storage.New(GinkgoT().TempDir()), ca.AutosignConfig{Mode: "off"}, "puppet.test")
			myCA.CAKeyConfig = cfg
			Expect(myCA.Init(ctx)).To(Succeed())
			logBuf.Reset()
			return myCA
		}

		// An explicit ca_key_size: 256 still gives P-256 after #768, and is
		// still advised about: the advice is about the key, not the setting.
		It("warns once, at WARN, for a P-256 CA", func() {
			initCA(ca.KeyConfig{Algo: ca.KeyAlgoECDSA, Size: 256}).LogCAKeyAdvice()

			out := logBuf.String()
			Expect(strings.Count(out, "The CA key is ECDSA P-256.")).To(Equal(1))
			Expect(out).To(ContainSubstring("level=WARN"))
			Expect(out).To(ContainSubstring("curve=P-256"))
		})

		// The server calls LogCAKeyAdvice from the serving process only. The
		// signer child and the offline subcommands call Init too, so Init must
		// not give the advice itself, whether it bootstraps the CA or loads it.
		It("is not given by Init, which the signer child and offline commands also run", func() {
			store := storage.New(GinkgoT().TempDir())
			for range 2 { // the first Init bootstraps, the second loads
				myCA := ca.New(store, ca.AutosignConfig{Mode: "off"}, "puppet.test")
				myCA.CAKeyConfig = ca.KeyConfig{Algo: ca.KeyAlgoECDSA, Size: 256}
				Expect(myCA.Init(ctx)).To(Succeed())
				advice, _ := ca.CAKeyAdvice(myCA.CACert.PublicKey)
				Expect(advice).NotTo(BeEmpty())
			}
			Expect(logBuf.String()).NotTo(ContainSubstring("The CA key is ECDSA"))
		})

		DescribeTable("stays quiet for a CA it has no advice for",
			func(cfg ca.KeyConfig) {
				initCA(cfg).LogCAKeyAdvice()
				Expect(logBuf.String()).To(BeEmpty())
			},
			Entry("the ECDSA default, P-384", ca.KeyConfig{Algo: ca.KeyAlgoECDSA}),
			Entry("ECDSA P-521", ca.KeyConfig{Algo: ca.KeyAlgoECDSA, Size: 521}),
			Entry("RSA", ca.KeyConfig{Algo: ca.KeyAlgoRSA, Size: 2048}),
		)

		It("stays quiet before a CA has been loaded", func() {
			ca.New(storage.New(GinkgoT().TempDir()), ca.AutosignConfig{Mode: "off"}, "puppet.test").LogCAKeyAdvice()
			Expect(logBuf.String()).To(BeEmpty())
		})
	})
})
