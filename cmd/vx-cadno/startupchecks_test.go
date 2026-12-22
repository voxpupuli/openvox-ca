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
	"os"
	"os/exec"
	"path/filepath"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
)

// startToFork runs the serve command as an operator would, with the given
// config file, environment and flags, as far as the --daemon fork, which is
// stubbed: a configuration the command accepts returns errStubbedFork, and one
// it refuses returns the refusal. It returns what the command left in the cadir
// as well.
//
// Driven through the command rather than the check behind it, because where a
// check runs is half of what these specs hold: after the flags are applied,
// since a flag may complete or clear what the file set, and before the fork,
// where a refusal still reaches the operator and no CA has been written.
func startToFork(yaml string, env map[string]string, args ...string) ([]string, error) {
	GinkgoHelper()
	clearServerEnv()
	for k, v := range env {
		setEnv(k, v)
	}
	orig := startDaemonChild
	startDaemonChild = func(*exec.Cmd) error { return errStubbedFork }
	DeferCleanup(func() { startDaemonChild = orig })

	cadir := filepath.Join(GinkgoT().TempDir(), "ca")
	Expect(os.Mkdir(cadir, 0o700)).To(Succeed())
	cmd := newRootCmd()
	cmd.SetOut(GinkgoWriter)
	cmd.SetErr(GinkgoWriter)
	cmd.SetArgs(append([]string{"--config", writeTempConfig(yaml), "--cadir", cadir,
		"--host", "127.0.0.1", "--daemon"}, args...))
	err := cmd.Execute()

	entries, readErr := os.ReadDir(cadir)
	Expect(readErr).NotTo(HaveOccurred())
	var left []string
	for _, e := range entries {
		left = append(left, e.Name())
	}
	return left, err
}

// Half a pair used to start the server in plain HTTP with nothing said about
// the half that was set (#832), and with it an unauthenticated admin API.
var _ = Describe("tls_cert and tls_key", func() {
	DescribeTable("are refused one without the other, naming the one missing",
		func(yaml string, env map[string]string, args []string, want string) {
			left, err := startToFork(yaml, env, args...)
			Expect(err).To(MatchError(ContainSubstring(want)))
			Expect(left).To(BeEmpty(), "a refused start must write nothing to the cadir")
		},
		Entry("the certificate alone, in the file",
			"tls_cert: /tls.crt\n", nil, nil, "tls_cert is set but tls_key is not"),
		Entry("the key alone, in the file",
			"tls_key: /tls.key\n", nil, nil, "tls_key is set but tls_cert is not"),
		Entry("the certificate alone, in the environment",
			"", map[string]string{"VX_CADNO_TLS_CERT": "/tls.crt"}, nil, "tls_cert is set but tls_key is not"),
		Entry("the key alone, as a flag",
			"", nil, []string{"--tls-key=/tls.key"}, "tls_key is set but tls_cert is not"),
		// The two ways past the plain-HTTP refusal are loopback, which every
		// entry here uses, and this.
		Entry("with no_tls_required",
			"tls_cert: /tls.crt\nno_tls_required: true\n", nil, []string{"--host=0.0.0.0"},
			"tls_cert is set but tls_key is not"),
		Entry("a whole pair in the file with one half cleared by a flag",
			"tls_cert: /tls.crt\ntls_key: /tls.key\n", nil, []string{"--tls-key="},
			"tls_cert is set but tls_key is not"),
	)

	DescribeTable("are accepted when the merged configuration has both or neither",
		func(yaml string, env map[string]string, args ...string) {
			_, err := startToFork(yaml, env, args...)
			Expect(err).To(MatchError(errStubbedFork))
		},
		Entry("neither", "", nil),
		Entry("both in the file", "tls_cert: /tls.crt\ntls_key: /tls.key\n", nil),
		Entry("one in the file and one in the environment",
			"tls_cert: /tls.crt\n", map[string]string{"VX_CADNO_TLS_KEY": "/tls.key"}),
		Entry("one in the file and one as a flag", "tls_key: /tls.key\n", nil, "--tls-cert=/tls.crt"),
		// What the README and the guides tell an operator to run for the
		// loopback bootstrap.
		Entry("both cleared by flags", "tls_cert: /tls.crt\ntls_key: /tls.key\n", nil, "--tls-cert=", "--tls-key="),
	)

	// buildServingCert refuses either half beside serving_cert. Told here to
	// supply the other half, the operator would be sent the wrong way.
	It("leave half a pair beside serving_cert to that setting's own refusal", func() {
		cfg := cfgWithServingFiles(GinkgoT().TempDir())
		cfg.TLSCert = "/tls.crt"
		Expect(cfg.checkTLSPair()).To(Succeed())
		_, err := buildServingCert(cfg, GinkgoT().TempDir(), "", stubCACerts{})
		Expect(err).To(MatchError(ContainSubstring("mutually exclusive")))
	})
})
