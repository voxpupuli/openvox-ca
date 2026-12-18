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
	"path/filepath"
	"strings"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"github.com/voxpupuli/openvox-ca/internal/ca"
	"github.com/voxpupuli/openvox-ca/internal/config"
)

var _ = Describe("loadServerConfig under the old environment prefix", func() {
	BeforeEach(func() {
		clearServerEnv()
	})

	// oldName is name spelt under the old prefix.
	oldName := func(name string) string {
		return config.RetiredServerEnvPrefix + strings.TrimPrefix(name, "VX_CADNO_")
	}

	// Every setting applyServerEnv reads, spelt under the old prefix. Taken
	// from the binding guard rather than listed, so a setting added later is
	// covered without anyone remembering this spec; and since the value is a
	// plain number, it also proves no setting's name has the shape of a
	// Kubernetes service link, which the refusal would skip.
	//
	// A loop rather than a table because the guard parses config.go with
	// Expect, which cannot run while the tree is built; it collects every
	// variable that fails rather than stopping at the first.
	It("refuses every setting applyServerEnv reads, set under the old prefix", func() {
		var missed []string
		for _, name := range serverEnvNamesRead() {
			old := oldName(name)
			func() {
				setEnv(old, "1")
				defer setEnv(old, "")
				if _, err := loadServerConfig(""); err == nil || !strings.Contains(err.Error(), old+" to "+name) {
					missed = append(missed, old)
				}
			}()
		}
		Expect(missed).To(BeEmpty(), "these did not refuse startup")
	})

	// The variables read outside applyServerEnv, which the guard above does
	// not see: the configuration file, the CA key passphrase, and the ones the
	// launcher hands its children.
	DescribeTable("refuses the variables read outside applyServerEnv, set under the old prefix",
		func(name string) {
			setEnv(oldName(name), "1")
			Expect(loadServerConfig("")).Error().To(MatchError(ContainSubstring(oldName(name) + " to " + name)))
		},
		func(name string) string { return name },
		append([]TableEntry{Entry(nil, configEnvVar), Entry(nil, ca.DefaultPassphraseEnvVar)},
			func() []TableEntry {
				var entries []TableEntry
				for _, name := range internalEnvKeys {
					entries = append(entries, Entry(nil, name))
				}
				return entries
			}()...),
	)

	// The check runs before the file is read, so a retired
	// OPENVOX_CA_CONFIG is reported as a rename rather than as whatever the
	// default path it leaves in place then does.
	It("refuses before it reads the configuration file", func() {
		setEnv(oldName(configEnvVar), "/etc/openvox-ca/site.yaml")
		missing := filepath.Join(GinkgoT().TempDir(), "missing.yaml")
		Expect(loadServerConfig(missing)).Error().To(SatisfyAll(
			MatchError(ContainSubstring(oldName(configEnvVar)+" to "+configEnvVar)),
			Not(MatchError(ContainSubstring(missing))),
		))
	})

	It("starts with the links a Service named openvox-ca gives the pod", func() {
		setEnv(oldName("VX_CADNO_PORT"), "tcp://10.0.0.1:8140")
		setEnv(oldName("VX_CADNO_SERVICE_HOST"), "10.0.0.1")
		setEnv(oldName("VX_CADNO_SERVICE_PORT"), "8140")
		setEnv(oldName("VX_CADNO_PORT_8140_TCP"), "tcp://10.0.0.1:8140")
		Expect(loadServerConfig("")).Error().NotTo(HaveOccurred())
	})

	It("leaves openvox-ca-ctl's old variables to openvox-ca-ctl", func() {
		setEnv(config.RetiredCtlEnvPrefix+"SERVER_URL", "https://ca.example.com:8140")
		Expect(loadServerConfig("")).Error().NotTo(HaveOccurred())
	})
})
