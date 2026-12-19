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
	"strings"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"github.com/voxpupuli/openvox-ca/internal/config"
)

var _ = Describe("loadCtlConfig under the old environment prefix", func() {
	BeforeEach(func() {
		clearCtlEnv()
	})

	DescribeTable("refuses each of its settings set under the old prefix", retiredCtlTable()...)

	It("leaves the server's old variables to the server", func() {
		setCtlEnv(config.RetiredServerEnvPrefix+"STORAGE_BACKEND", "postgres")
		Expect(loadCtlConfig("")).Error().NotTo(HaveOccurred())
	})

	// The passphrase is refused by its exact name, so a longer one that
	// begins with it is the server's to judge, not this one's.
	It("leaves a variable whose name only begins with the old passphrase's", func() {
		setCtlEnv("OPENVOX_CA_KEY_PASSPHRASE_FILE", "/run/secrets/passphrase")
		Expect(loadCtlConfig("")).Error().NotTo(HaveOccurred())
	})

	// import and migrate read the server's passphrase variable, so a
	// leftover one under the old name would otherwise surface as a missing
	// passphrase rather than as a rename.
	It("refuses the CA key passphrase under the server's old prefix", func() {
		// Literal names, not derived the way the code derives them, so a
		// drifted constant fails here rather than passing with it.
		setCtlEnv("OPENVOX_CA_KEY_PASSPHRASE", "secret")
		_, err := loadCtlConfig("")
		Expect(err).To(MatchError(ContainSubstring("OPENVOX_CA_KEY_PASSPHRASE to VX_CADNO_KEY_PASSPHRASE")))
		Expect(err.Error()).NotTo(ContainSubstring("secret"))
	})

	It("names both kinds when both are set", func() {
		setCtlEnv("OPENVOX_CA_KEY_PASSPHRASE", "secret")
		setCtlEnv("OPENVOX_CA_CTL_SERVER_URL", "https://x")
		Expect(loadCtlConfig("")).Error().To(SatisfyAll(
			MatchError(ContainSubstring("OPENVOX_CA_KEY_PASSPHRASE to VX_CADNO_KEY_PASSPHRASE")),
			MatchError(ContainSubstring("OPENVOX_CA_CTL_SERVER_URL to VX_CADNO_CTL_SERVER_URL")),
		))
	})
})

// retiredCtlTable is the body and entries of the table above: one entry per
// variable openvox-ca-ctl reads, ctlEnvVars and the config-file variable.
func retiredCtlTable() []any {
	body := []any{
		func(name string) {
			old := config.RetiredCtlEnvPrefix + strings.TrimPrefix(name, "VX_CADNO_CTL_")
			setCtlEnv(old, "1")
			Expect(loadCtlConfig("")).Error().To(MatchError(ContainSubstring(old + " to " + name)))
		},
		func(name string) string { return name },
	}
	for _, name := range append(append([]string(nil), ctlEnvVars...), "VX_CADNO_CTL_CONFIG") {
		body = append(body, Entry(nil, name))
	}
	return body
}
