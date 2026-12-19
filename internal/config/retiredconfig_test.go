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
	"errors"
	"io/fs"
	"os"
	"path/filepath"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"github.com/voxpupuli/openvox-ca/internal/config"
)

var _ = Describe("RetiredDefaultConfig", func() {
	const envVar = "VX_CADNO_TEST_CONFIG"

	var dir, oldPath, newPath string

	BeforeEach(func() {
		prev, had := os.LookupEnv(envVar)
		DeferCleanup(func() {
			if had {
				Expect(os.Setenv(envVar, prev)).To(Succeed())
			} else {
				Expect(os.Unsetenv(envVar)).To(Succeed())
			}
		})
		Expect(os.Unsetenv(envVar)).To(Succeed())

		dir = GinkgoT().TempDir()
		oldPath = filepath.Join(dir, "old", "config.yaml")
		newPath = filepath.Join(dir, "new", "config.yaml")
		Expect(os.MkdirAll(filepath.Dir(oldPath), 0o700)).To(Succeed())
		Expect(os.MkdirAll(filepath.Dir(newPath), 0o700)).To(Succeed())
	})

	writeOld := func() {
		GinkgoHelper()
		Expect(os.WriteFile(oldPath, []byte("port: 8140\n"), 0o600)).To(Succeed())
	}

	It("lets a host with nothing at the old path through", func() {
		Expect(config.RetiredDefaultConfig("", envVar, oldPath, newPath)).To(Succeed())
	})

	It("refuses a file at the old path, naming both paths and the override", func() {
		writeOld()
		Expect(config.RetiredDefaultConfig("", envVar, oldPath, newPath)).To(MatchError(SatisfyAll(
			ContainSubstring(oldPath+" is no longer read"),
			ContainSubstring("moved the configuration to "+newPath),
			ContainSubstring("--config or "+envVar),
		)))
	})

	// The images ship a file at the new default, so a container whose own
	// file is still mounted at the old path would otherwise start on the
	// image's: the case the refusal exists for.
	It("refuses even when the new default exists as well", func() {
		writeOld()
		Expect(os.WriteFile(newPath, []byte("port: 9140\n"), 0o600)).To(Succeed())
		Expect(config.RetiredDefaultConfig("", envVar, oldPath, newPath)).To(MatchError(ContainSubstring("is no longer read")))
	})

	It("leaves the old file alone when --config names one", func() {
		writeOld()
		Expect(config.RetiredDefaultConfig("/srv/site.yaml", envVar, oldPath, newPath)).To(Succeed())
	})

	It("leaves the old file alone when the environment names one", func() {
		writeOld()
		Expect(os.Setenv(envVar, "/srv/site.yaml")).To(Succeed())
		Expect(config.RetiredDefaultConfig("", envVar, oldPath, newPath)).To(Succeed())
	})

	// ResolveConfigFile treats an empty variable as unset and goes on to the
	// default, so the check must too.
	It("treats the variable set to nothing as unset", func() {
		writeOld()
		Expect(os.Setenv(envVar, "")).To(Succeed())
		Expect(config.RetiredDefaultConfig("", envVar, oldPath, newPath)).To(MatchError(ContainSubstring("is no longer read")))
	})

	It("lets the old path through when it is a link to the new default", func() {
		Expect(os.WriteFile(newPath, []byte("port: 8140\n"), 0o600)).To(Succeed())
		Expect(os.Symlink(newPath, oldPath)).To(Succeed())
		Expect(config.RetiredDefaultConfig("", envVar, oldPath, newPath)).To(Succeed())
	})

	It("lets the old path through when the new default is a link to it", func() {
		writeOld()
		Expect(os.Symlink(oldPath, newPath)).To(Succeed())
		Expect(config.RetiredDefaultConfig("", envVar, oldPath, newPath)).To(Succeed())
	})

	It("lets a dangling link at the old path through, as ResolveConfigFile does", func() {
		Expect(os.Symlink(filepath.Join(dir, "gone.yaml"), oldPath)).To(Succeed())
		Expect(config.RetiredDefaultConfig("", envVar, oldPath, newPath)).To(Succeed())
	})

	// Anything but not-exist is reported rather than read as absence
	// (openvox-ca#656): a path that cannot be examined may hold a file.
	It("refuses when the old path cannot be examined", func() {
		notADir := filepath.Join(dir, "not-a-dir")
		Expect(os.WriteFile(notADir, []byte("x\n"), 0o600)).To(Succeed())
		blocked := filepath.Join(notADir, "config.yaml")
		_, statErr := os.Stat(blocked)
		Expect(errors.Is(statErr, fs.ErrNotExist)).To(BeFalse(),
			"the fixture must fail with something other than not-exist, or this spec tests nothing: %v", statErr)

		Expect(config.RetiredDefaultConfig("", envVar, blocked, newPath)).To(MatchError(SatisfyAll(
			ContainSubstring("checking "+blocked),
			ContainSubstring("no longer reads"),
		)))
	})
})
