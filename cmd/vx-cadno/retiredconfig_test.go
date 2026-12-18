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

package main

import (
	"io"
	"os"
	"path/filepath"
	"strings"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"github.com/voxpupuli/openvox-ca/internal/config"
)

var _ = Describe("a configuration file left where v1.0.0-beta1 read it", func() {
	var old string

	BeforeEach(func() {
		clearServerEnv()
		setEnv(configEnvVar, "")
		old = filepath.Join(GinkgoT().TempDir(), "config.yaml")
		Expect(os.WriteFile(old, []byte("storage_backend: postgres\n"), 0o600)).To(Succeed())
		prior := retiredConfigFile
		retiredConfigFile = old
		DeferCleanup(func() { retiredConfigFile = prior })
		// And the default at a path that does not exist, so that a command
		// let past the check reads no configuration at all rather than the
		// host's /etc/vx-cadno/config.yaml.
		priorDefault := configFileDefault
		configFileDefault = filepath.Join(GinkgoT().TempDir(), "absent.yaml")
		DeferCleanup(func() { configFileDefault = priorDefault })
	})

	// Every command that reads the configuration, through the root command, so
	// that one wired past the check fails here under its own name. The flags
	// are each command's required ones. The server gets none: without the
	// check it refuses for want of --cadir, at once, rather than starting to
	// serve.
	DescribeTable("refuses to start on the default configuration",
		func(args ...string) {
			// import-ca-cert reads its bundle before the configuration, so it
			// is handed a file that exists; the check must still refuse first.
			for i, a := range args {
				if a == "@bundle" {
					args[i] = old
				}
			}
			cmd := newRootCmd()
			cmd.SetArgs(args)
			cmd.SetOut(io.Discard)
			cmd.SetErr(io.Discard)
			Expect(cmd.Execute()).To(MatchError(SatisfyAll(
				ContainSubstring(old+" is no longer read"),
				ContainSubstring("moved the configuration to "+configFileDefault),
				ContainSubstring(configEnvVar),
			)))
		},
		Entry("the server"),
		Entry("generate", "generate", "--certname", "node.example.com", "--ttl", "1h"),
		Entry("csr", "csr"),
		Entry("import-ca-cert", "import-ca-cert", "--cert-bundle", "@bundle"),
		Entry("healthcheck", "healthcheck"),
		Entry("rebuild-inventory-hmac", "rebuild-inventory-hmac"),
	)

	It("takes --config as the operator's choice and leaves the old file alone", func() {
		Expect(resolveServerConfigFile("/srv/site.yaml")).To(Equal("/srv/site.yaml"))
	})

	It("takes VX_CADNO_CONFIG as the operator's choice and leaves the old file alone", func() {
		setEnv(configEnvVar, "/srv/site.yaml")
		Expect(resolveServerConfigFile("")).To(Equal("/srv/site.yaml"))
	})

	// The retired environment is checked first, so an OPENVOX_CA_CONFIG left
	// beside the old file is named as the variable it is.
	It("names a retired OPENVOX_CA_CONFIG before the file", func() {
		oldVar := config.RetiredServerEnvPrefix + strings.TrimPrefix(configEnvVar, "VX_CADNO_")
		setEnv(oldVar, "/srv/site.yaml")
		Expect(resolveServerConfigFile("")).Error().To(SatisfyAll(
			MatchError(ContainSubstring(oldVar+" to "+configEnvVar)),
			Not(MatchError(ContainSubstring("moved the configuration"))),
		))
	})

	It("starts as before once nothing is left there", func() {
		Expect(os.Remove(old)).To(Succeed())
		Expect(resolveServerConfigFile("")).Error().NotTo(HaveOccurred())
	})
})
