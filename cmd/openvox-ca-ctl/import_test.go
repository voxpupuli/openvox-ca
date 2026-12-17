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

package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"github.com/voxpupuli/openvox-ca/internal/ca"
	"github.com/voxpupuli/openvox-ca/internal/storage"
	"github.com/voxpupuli/openvox-ca/internal/testutil"
)

// The flags that let import encrypt the CA key it writes (#516). What the
// encryption does is specified in internal/ca; these pin that each flag reaches
// it.
var _ = Describe("import subcommand key encryption", func() {
	var (
		dir, caDir, certFile, keyFile, ppFile, ctlCfg string
	)

	BeforeEach(func() {
		// As in setup_test.go: an explicit --config keeps the host's own
		// ctl.yaml out, and the globals are restored for the next spec.
		saveCtlGlobals()
		clearCtlEnv()
		ctlCfg = writeTempCtlConfig("")
		GinkgoT().Setenv(ca.DefaultPassphraseEnvVar, "")

		dir = GinkgoT().TempDir()
		caDir = filepath.Join(dir, "cadir")
		keyPEM, crtPEM, _, err := testutil.GenerateTestCA()
		Expect(err).NotTo(HaveOccurred())
		certFile = filepath.Join(dir, "ca_crt.pem")
		keyFile = filepath.Join(dir, "ca_key.pem")
		ppFile = filepath.Join(dir, "passphrase")
		Expect(os.WriteFile(certFile, crtPEM, 0o600)).To(Succeed())
		Expect(os.WriteFile(keyFile, keyPEM, 0o600)).To(Succeed())
		Expect(os.WriteFile(ppFile, []byte("ctl-passphrase\n"), 0o600)).To(Succeed())
	})

	runImport := func(extra ...string) error {
		cmd := newRootCmd()
		cmd.SetOut(io.Discard)
		cmd.SetErr(io.Discard)
		cmd.SetArgs(append([]string{"import", "--config", ctlCfg, "--cadir", caDir, "--cert-bundle", certFile,
			"--private-key", keyFile}, extra...))
		return cmd.Execute()
	}

	storedKey := func() []byte {
		GinkgoHelper()
		key, err := os.ReadFile(storage.New(caDir).CAKeyPath())
		Expect(err).NotTo(HaveOccurred())
		return key
	}

	storedKeyType := func() string {
		GinkgoHelper()
		block, _ := pem.Decode(storedKey())
		Expect(block).NotTo(BeNil())
		return block.Type
	}

	startsWith := func(cfg ca.KeyPassphraseConfig) error {
		myCA := ca.New(storage.New(caDir), ca.AutosignConfig{Mode: "off"}, "puppet.test")
		myCA.KeyPassphrase = cfg
		return myCA.Init(context.Background())
	}

	It("writes the key encrypted under --ca-key-passphrase-file, and the CA starts on it", func() {
		Expect(runImport("--encrypt-ca-key", "--ca-key-passphrase-file", ppFile)).To(Succeed())

		Expect(storedKeyType()).To(Equal("ENCRYPTED PRIVATE KEY"))
		Expect(startsWith(ca.KeyPassphraseConfig{PassphraseFile: ppFile})).To(Succeed())
	})

	It("accepts the encrypted key it stored as --private-key, with --ca-key-passphrase-file", func() {
		Expect(runImport("--encrypt-ca-key", "--ca-key-passphrase-file", ppFile)).To(Succeed())
		Expect(os.WriteFile(keyFile, storedKey(), 0o600)).To(Succeed())

		Expect(runImport("--ca-key-passphrase-file", ppFile)).To(Succeed(),
			"re-importing the stored key is the ancestor-refresh route under encrypt_ca_key")
		Expect(storedKeyType()).To(Equal("ENCRYPTED PRIVATE KEY"))
		Expect(startsWith(ca.KeyPassphraseConfig{PassphraseFile: ppFile})).To(Succeed())
	})

	It("refuses a plaintext key over the encrypted one, and --allow-plaintext-ca-key overrides it", func() {
		Expect(runImport("--encrypt-ca-key", "--ca-key-passphrase-file", ppFile)).To(Succeed())

		Expect(runImport()).To(MatchError(ca.ErrPlaintextOverEncrypted))
		Expect(storedKeyType()).To(Equal("ENCRYPTED PRIVATE KEY"), "the refusal changed nothing")

		Expect(runImport("--allow-plaintext-ca-key")).To(Succeed())
		Expect(storedKeyType()).NotTo(Equal("ENCRYPTED PRIVATE KEY"))
	})

	It("refuses --encrypt-ca-key together with --allow-plaintext-ca-key", func() {
		err := runImport("--encrypt-ca-key", "--ca-key-passphrase-file", ppFile, "--allow-plaintext-ca-key")

		Expect(err).To(MatchError(ContainSubstring("none of the others can be")))
		Expect(storage.New(caDir).HasCACert(context.Background())).To(BeFalse())
	})
})

// --crl-validity-days (#681): import cannot read the server's crl_validity_days,
// so the operator passes it, and the CRL import signs when it holds none of
// this CA's own is valid for that long.
var _ = Describe("import subcommand CRL validity", func() {
	var caDir, certFile, keyFile, ctlCfg string

	BeforeEach(func() {
		saveCtlGlobals()
		clearCtlEnv()
		ctlCfg = writeTempCtlConfig("")

		dir := GinkgoT().TempDir()
		caDir = filepath.Join(dir, "cadir")
		keyPEM, crtPEM, _, err := testutil.GenerateTestCA()
		Expect(err).NotTo(HaveOccurred())
		certFile = filepath.Join(dir, "ca_crt.pem")
		keyFile = filepath.Join(dir, "ca_key.pem")
		Expect(os.WriteFile(certFile, crtPEM, 0o600)).To(Succeed())
		Expect(os.WriteFile(keyFile, keyPEM, 0o600)).To(Succeed())
	})

	runImport := func(extra ...string) error {
		cmd := newRootCmd()
		cmd.SetOut(io.Discard)
		cmd.SetErr(io.Discard)
		cmd.SetArgs(append([]string{"import", "--config", ctlCfg, "--cadir", caDir, "--cert-bundle", certFile,
			"--private-key", keyFile}, extra...))
		return cmd.Execute()
	}

	storedCRLWindow := func() time.Duration {
		GinkgoHelper()
		blob, err := storage.New(caDir).GetCRL(context.Background())
		Expect(err).NotTo(HaveOccurred())
		block, _ := pem.Decode(blob)
		Expect(block).NotTo(BeNil())
		crl, err := x509.ParseRevocationList(block.Bytes)
		Expect(err).NotTo(HaveOccurred())
		return crl.NextUpdate.Sub(crl.ThisUpdate)
	}

	It("signs the CRL for --crl-validity-days", func() {
		Expect(runImport("--crl-validity-days", "7")).To(Succeed())
		Expect(storedCRLWindow()).To(Equal(7 * 24 * time.Hour))
	})

	It("defaults to the server's own default", func() {
		Expect(runImport()).To(Succeed())
		Expect(storedCRLWindow()).To(Equal(ca.CRLValidity))
	})

	DescribeTable("refuses a validity it cannot honour, writing nothing",
		func(days string) {
			Expect(runImport("--crl-validity-days", days)).To(
				MatchError(ContainSubstring("--crl-validity-days must be a positive number of days")))
			Expect(storage.New(caDir).HasCACert(context.Background())).To(BeFalse())
		},
		Entry("zero", "0"),
		Entry("a negative number", "-1"),
		// The first day count a time.Duration cannot hold: it would wrap.
		Entry("one past the largest Duration", "106752"),
	)
})

// #768: import advises about a P-256 CA key on standard error, as the server
// will at every start once it runs on the imported CA, and says nothing about
// any other key.
var _ = Describe("import subcommand CA key advice", func() {
	var caDir, certFile, keyFile, ctlCfg string

	BeforeEach(func() {
		saveCtlGlobals()
		clearCtlEnv()
		ctlCfg = writeTempCtlConfig("")
		dir := GinkgoT().TempDir()
		caDir = filepath.Join(dir, "cadir")
		certFile = filepath.Join(dir, "ca_crt.pem")
		keyFile = filepath.Join(dir, "ca_key.pem")
	})

	runImportWith := func(gen func() ([]byte, []byte, []byte, error)) string {
		GinkgoHelper()
		keyPEM, crtPEM, _, err := gen()
		Expect(err).NotTo(HaveOccurred())
		Expect(os.WriteFile(certFile, crtPEM, 0o600)).To(Succeed())
		Expect(os.WriteFile(keyFile, keyPEM, 0o600)).To(Succeed())

		var stderr bytes.Buffer
		cmd := newRootCmd()
		cmd.SetOut(io.Discard)
		cmd.SetErr(&stderr)
		cmd.SetArgs([]string{"import", "--config", ctlCfg, "--cadir", caDir, "--cert-bundle", certFile,
			"--private-key", keyFile})
		Expect(cmd.Execute()).To(Succeed())
		return stderr.String()
	}

	// The whole line, built from ca.CAKeyAdvice, so a call site that cut or
	// reworded the advice would fail here.
	It("advises once about a P-256 CA key, giving the advice in full", func() {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		Expect(err).NotTo(HaveOccurred())
		advice, _ := ca.CAKeyAdvice(&key.PublicKey)
		Expect(advice).NotTo(BeEmpty())

		Expect(strings.Count(runImportWith(testutil.GenerateTestCAECDSA),
			"Warning: "+advice+"\n")).To(Equal(1))
	})

	It("says nothing about an RSA CA key", func() {
		Expect(runImportWith(testutil.GenerateTestCA)).NotTo(ContainSubstring("P-256"))
	})
})
