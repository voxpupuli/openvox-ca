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

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	"github.com/spf13/cobra"

	"github.com/voxpupuli/openvox-ca/internal/config"
)

var _ = Describe("a ctl.yaml left where v1.0.0-beta1 read it", func() {
	var old string

	BeforeEach(func() {
		saveCtlGlobals()
		clearCtlEnv()
		setCtlEnv(ctlConfigEnvVar, "")
		old = filepath.Join(GinkgoT().TempDir(), "ctl.yaml")
		Expect(os.WriteFile(old, []byte("server_url: https://old.example.com:8140\n"), 0o600)).To(Succeed())
		prior := retiredCtlConfigFile
		retiredCtlConfigFile = old
		DeferCleanup(func() { retiredCtlConfigFile = prior })
	})

	// run executes args through the root command, with a no-op subcommand
	// so that the root's PersistentPreRunE -- the one hook, which every
	// subcommand inherits -- is all that runs.
	run := func(args ...string) error {
		cmd := newRootCmd()
		cmd.AddCommand(&cobra.Command{
			Use:  "probe",
			RunE: func(*cobra.Command, []string) error { return nil },
		})
		cmd.SetArgs(append([]string{"probe"}, args...))
		cmd.SetOut(io.Discard)
		cmd.SetErr(io.Discard)
		return cmd.Execute()
	}

	It("refuses to run on the default configuration", func() {
		Expect(run()).To(MatchError(SatisfyAll(
			ContainSubstring(old+" is no longer read"),
			ContainSubstring("moved the configuration to "+defaultCtlConfigFile),
			ContainSubstring(ctlConfigEnvVar),
		)))
	})

	It("takes --config as the operator's choice and leaves the old file alone", func() {
		Expect(run("--config", writeTempCtlConfig("server_url: https://new.example.com:8140\n"))).To(Succeed())
		Expect(globalServerURL).To(Equal("https://new.example.com:8140"))
	})

	It("takes VX_CADNO_CTL_CONFIG as the operator's choice and leaves the old file alone", func() {
		setCtlEnv(ctlConfigEnvVar, writeTempCtlConfig("server_url: https://new.example.com:8140\n"))
		Expect(run()).To(Succeed())
		Expect(globalServerURL).To(Equal("https://new.example.com:8140"))
	})

	// The retired environment is checked first, so an OPENVOX_CA_CTL_CONFIG
	// left beside the old file is named as the variable it is.
	It("names a retired OPENVOX_CA_CTL_CONFIG before the file", func() {
		oldVar := config.RetiredCtlEnvPrefix + "CONFIG"
		setCtlEnv(oldVar, "/srv/ctl.yaml")
		Expect(run()).To(SatisfyAll(
			MatchError(ContainSubstring(oldVar+" to "+ctlConfigEnvVar)),
			Not(MatchError(ContainSubstring("moved the configuration"))),
		))
	})
})
