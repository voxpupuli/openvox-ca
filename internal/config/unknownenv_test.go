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

package config_test

import (
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"github.com/voxpupuli/vx-cadno/internal/config"
)

var _ = Describe("UnknownEnv", func() {
	unknown := func(environ ...string) []string {
		return config.UnknownEnv(environ, "VX_CADNO_",
			[]string{"VX_CADNO_PORT", "VX_CADNO_ENCRYPT_CA_KEY"}, "VX_CADNO_CTL_")
	}

	It("names a variable that is not known, once and in order, and never its value", func() {
		Expect(unknown("VX_CADNO_PROT=8140", "VX_CADNO_ENCRYPT_CAKEY=hunter2", "VX_CADNO_PROT=8141")).To(
			Equal([]string{"VX_CADNO_ENCRYPT_CAKEY", "VX_CADNO_PROT"}))
	})

	DescribeTable("says nothing of",
		func(entry string) { Expect(unknown(entry)).To(BeEmpty()) },
		Entry("a known variable", "VX_CADNO_ENCRYPT_CA_KEY=true"),
		Entry("a variable under another prefix", "PATH=/usr/bin"),
		Entry("the CLI's variables", "VX_CADNO_CTL_SERVER_URL=https://ca:8140"),
		Entry("an empty variable, which reads as unset", "VX_CADNO_PROT="),
		Entry("an entry with no value at all", "VX_CADNO_PROT"),
		Entry("a name that swallowed its value", "VX_CADNO_SQL_DSN: postgres://ca:hunter2@db/ca?sslmode=disable"),
		// A Service named vx-cadno, or vx-cadno-anything.
		Entry("a service link's host", "VX_CADNO_SERVICE_HOST=10.0.0.1"),
		Entry("a service link's port", "VX_CADNO_SERVICE_PORT=8140"),
		Entry("a service link's named port", "VX_CADNO_SERVICE_PORT_HTTPS=8140"),
		Entry("a service link's port address", "VX_CADNO_PORT_8140_TCP_ADDR=10.0.0.1"),
		Entry("another Service's link", "VX_CADNO_METRICS_PORT=tcp://10.0.0.1:9140"),
	)

	It("names a port variable that holds no link, which somebody set", func() {
		Expect(unknown("VX_CADNO_METRICS_PORT=9140")).To(Equal([]string{"VX_CADNO_METRICS_PORT"}))
	})
})
