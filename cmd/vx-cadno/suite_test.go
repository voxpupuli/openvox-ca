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

package main

import (
	"path/filepath"
	"testing"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
)

func TestOpenvoxCA(t *testing.T) {
	RegisterFailHandler(Fail)
	RunSpecs(t, "openvox-ca Command Suite")
}

// Every spec runs with the retired config.yaml pointed at a path that does not
// exist, so that none is refused, or not, by whatever the host has left at
// /etc/openvox-ca. A spec about that file points it at one of its own.
var _ = BeforeEach(func() {
	prior := retiredConfigFile
	retiredConfigFile = filepath.Join(GinkgoT().TempDir(), "retired-config.yaml")
	DeferCleanup(func() { retiredConfigFile = prior })
})
