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

package config_test

import (
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"github.com/voxpupuli/openvox-ca/internal/config"
)

var _ = Describe("RetiredEnv", func() {
	server := func(environ ...string) error {
		return config.RetiredEnv(environ, config.RetiredServerEnvPrefix, "VX_CADNO_", config.RetiredCtlEnvPrefix)
	}

	It("accepts an environment with nothing under the old prefix", func() {
		Expect(server("PATH=/usr/bin", "VX_CADNO_STORAGE_BACKEND=postgres")).To(Succeed())
	})

	It("refuses a variable under the old prefix, naming its replacement", func() {
		Expect(server("OPENVOX_CA_STORAGE_BACKEND=postgres")).To(MatchError(SatisfyAll(
			ContainSubstring("OPENVOX_CA_STORAGE_BACKEND to VX_CADNO_STORAGE_BACKEND"),
			ContainSubstring("docs/upgrading.md"),
		)))
	})

	It("never prints a value, which may be a credential", func() {
		err := server("OPENVOX_CA_SQL_DSN=postgres://ca:hunter2@db/ca")
		Expect(err).To(MatchError(ContainSubstring("OPENVOX_CA_SQL_DSN")))
		Expect(err.Error()).NotTo(ContainSubstring("hunter2"))
	})

	It("names every variable once, in order", func() {
		err := server("OPENVOX_CA_PORT=8140", "OPENVOX_CA_CADIR=/x", "OPENVOX_CA_PORT=8141")
		Expect(err).To(MatchError(ContainSubstring("sets OPENVOX_CA_CADIR, OPENVOX_CA_PORT, which")))
	})

	It("leaves an empty variable alone, as the binaries treat it as unset", func() {
		Expect(server("OPENVOX_CA_STORAGE_BACKEND=")).To(Succeed())
	})

	It("leaves an entry with no value at all alone", func() {
		// os.Environ never returns one, but a caller can pass any slice.
		Expect(server("OPENVOX_CA_STORAGE_BACKEND")).To(Succeed())
	})

	It("leaves a variable under a skipped prefix to whoever reads it", func() {
		Expect(server("OPENVOX_CA_CTL_SERVER_URL=https://ca:8140")).To(Succeed())
		Expect(config.RetiredEnv([]string{"OPENVOX_CA_CTL_SERVER_URL=https://ca:8140"},
			config.RetiredCtlEnvPrefix, "VX_CADNO_CTL_")).To(MatchError(
			ContainSubstring("OPENVOX_CA_CTL_SERVER_URL to VX_CADNO_CTL_SERVER_URL")))
	})

	// Only a name that could have been one of ours is considered, so a
	// control character in an environment entry never reaches the error.
	// Each entry is outside that shape for one reason only.
	DescribeTable("does not echo a name outside the shape a setting is spelt in",
		func(entry string) {
			Expect(server(entry)).To(Succeed())
		},
		Entry("a newline in an otherwise uppercase name", "OPENVOX_CA_X\nFORGED=1"),
		Entry("a carriage return", "OPENVOX_CA_X\rFORGED=1"),
		Entry("a lowercase letter", "OPENVOX_CA_lower=1"),
	)

	// A Service named openvox-ca gives a pod these when service links are on,
	// without the operator setting anything. Refusing them would crash-loop
	// such a pod on the one Service whose name the operator is least likely
	// to change.
	DescribeTable("leaves Kubernetes service-link variables alone",
		func(entry string) {
			Expect(server(entry)).To(Succeed())
		},
		Entry("<SVC>_SERVICE_HOST", "OPENVOX_CA_SERVICE_HOST=10.0.0.1"),
		Entry("<SVC>_SERVICE_PORT", "OPENVOX_CA_SERVICE_PORT=8140"),
		Entry("<SVC>_SERVICE_PORT_<PORTNAME>", "OPENVOX_CA_SERVICE_PORT_HTTPS=8140"),
		Entry("<SVC>_PORT holding a URL", "OPENVOX_CA_PORT=tcp://10.0.0.1:8140"),
		Entry("<SVC>_PORT_<port>_<PROTO>", "OPENVOX_CA_PORT_8140_TCP=tcp://10.0.0.1:8140"),
		Entry("its _PROTO", "OPENVOX_CA_PORT_8140_TCP_PROTO=tcp"),
		Entry("its _PORT", "OPENVOX_CA_PORT_8140_TCP_PORT=8140"),
		Entry("its _ADDR", "OPENVOX_CA_PORT_8140_TCP_ADDR=10.0.0.1"),
		Entry("a UDP port", "OPENVOX_CA_PORT_53_UDP=udp://10.0.0.1:53"),
		Entry("an SCTP port", "OPENVOX_CA_PORT_9999_SCTP=sctp://10.0.0.1:9999"),
		Entry("<SVC>_PORT holding an SCTP URL", "OPENVOX_CA_PORT=sctp://10.0.0.1:9999"),
		Entry("a Service named openvox-ca-metrics", "OPENVOX_CA_METRICS_SERVICE_HOST=10.0.0.2"),
	)

	It("still refuses the listen port when it holds a number, not a link", func() {
		Expect(server("OPENVOX_CA_PORT=8140")).To(MatchError(ContainSubstring("OPENVOX_CA_PORT to VX_CADNO_PORT")))
	})
})
