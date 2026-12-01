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
	"errors"
	"io/fs"
	"os"
	"path/filepath"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"github.com/voxpupuli/openvox-ca/internal/config"
)

// absViaRoot mirrors the production absIfSet resolution (filepath.Abs against
// the test process CWD) so override-path assertions track the real behaviour
// rather than a hardcoded expectation.
func absViaRoot(rel string) string {
	abs, err := filepath.Abs(rel)
	Expect(err).NotTo(HaveOccurred())
	return abs
}

var _ = Describe("ResolveConfigFile", func() {
	const envVar = "OPENVOX_CA_TEST_CONFIG"

	// Each spec saves and restores the env var so it never leaks into a
	// sibling; equivalent to GinkgoT().Setenv (see AGENTS.md), since a bare
	// t.Setenv needs a *testing.T that Ginkgo nodes do not have.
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
	})

	It("returns the CLI flag when it is set, ignoring env and default", func() {
		Expect(os.Setenv(envVar, "/from/env.yaml")).To(Succeed())
		got := config.ResolveConfigFile("/from/flag.yaml", envVar, "/from/default.yaml")
		Expect(got).To(Equal("/from/flag.yaml"))
	})

	It("returns the env var when the flag is empty", func() {
		Expect(os.Setenv(envVar, "/from/env.yaml")).To(Succeed())
		got := config.ResolveConfigFile("", envVar, "/from/default.yaml")
		Expect(got).To(Equal("/from/env.yaml"))
	})

	It("prefers the flag over the env var", func() {
		Expect(os.Setenv(envVar, "/from/env.yaml")).To(Succeed())
		got := config.ResolveConfigFile("/from/flag.yaml", envVar, "")
		Expect(got).To(Equal("/from/flag.yaml"))
	})

	It("falls back to the default path when it exists on disk", func() {
		dir := GinkgoT().TempDir()
		defaultPath := filepath.Join(dir, "openvox-ca.yaml")
		Expect(os.WriteFile(defaultPath, []byte("---\n"), 0o600)).To(Succeed())

		got := config.ResolveConfigFile("", envVar, defaultPath)
		Expect(got).To(Equal(defaultPath))
	})

	It("returns empty string when the default path does not exist", func() {
		dir := GinkgoT().TempDir()
		missing := filepath.Join(dir, "does-not-exist.yaml")

		got := config.ResolveConfigFile("", envVar, missing)
		Expect(got).To(BeEmpty())
	})

	It("returns empty string when flag, env, and default are all unusable", func() {
		got := config.ResolveConfigFile("", envVar, "")
		Expect(got).To(BeEmpty())
	})

	// openvox-ca#656. A default path that is there but cannot be reached is
	// the operator's configuration, not its absence: resolving it to "" ran
	// the server on defaults without a word. Returned instead, the path
	// reaches the loader, whose read fails naming it.
	Context("when the default path cannot be stat'ed for a reason other than its absence", func() {
		It("returns it when a component of it is not a directory", func() {
			dir := GinkgoT().TempDir()
			notADir := filepath.Join(dir, "openvox-ca")
			Expect(os.WriteFile(notADir, []byte("not a directory\n"), 0o600)).To(Succeed())
			defaultPath := filepath.Join(notADir, "config.yaml")

			_, statErr := os.Stat(defaultPath)
			Expect(statErr).To(HaveOccurred(), "the fixture must not be stat-able")
			Expect(errors.Is(statErr, fs.ErrNotExist)).To(BeFalse(),
				"the fixture must fail with something other than not-exist, or this spec tests nothing new: %v", statErr)

			Expect(config.ResolveConfigFile("", envVar, defaultPath)).To(Equal(defaultPath))
		})

		It("returns it when it is a symlink loop", func() {
			dir := GinkgoT().TempDir()
			defaultPath := filepath.Join(dir, "config.yaml")
			Expect(os.Symlink(defaultPath, defaultPath)).To(Succeed())

			_, statErr := os.Stat(defaultPath)
			Expect(statErr).To(HaveOccurred(), "the fixture must not be stat-able")
			Expect(errors.Is(statErr, fs.ErrNotExist)).To(BeFalse(),
				"the fixture must fail with something other than not-exist, or this spec tests nothing new: %v", statErr)

			Expect(config.ResolveConfigFile("", envVar, defaultPath)).To(Equal(defaultPath))
		})

		It("returns it when its directory cannot be traversed", func() {
			defaultPath := untraversableDefault()
			Expect(config.ResolveConfigFile("", envVar, defaultPath)).To(Equal(defaultPath))
		})

		It("still prefers the CLI flag", func() {
			Expect(config.ResolveConfigFile("/from/flag.yaml", envVar, untraversableDefault())).
				To(Equal("/from/flag.yaml"))
		})

		It("still prefers the env var", func() {
			Expect(os.Setenv(envVar, "/from/env.yaml")).To(Succeed())
			Expect(config.ResolveConfigFile("", envVar, untraversableDefault())).
				To(Equal("/from/env.yaml"))
		})
	})

	// Stat follows the link and reports not-exist, which is the one error
	// that still means "no configuration file". Pinned so a later widening is
	// a decision rather than an accident.
	It("returns empty string when the default path is a dangling symlink", func() {
		dir := GinkgoT().TempDir()
		defaultPath := filepath.Join(dir, "config.yaml")
		Expect(os.Symlink(filepath.Join(dir, "gone.yaml"), defaultPath)).To(Succeed())

		Expect(config.ResolveConfigFile("", envVar, defaultPath)).To(BeEmpty())
	})

	It("prefers the env var over an existing default file", func() {
		dir := GinkgoT().TempDir()
		defaultPath := filepath.Join(dir, "openvox-ca.yaml")
		Expect(os.WriteFile(defaultPath, []byte("---\n"), 0o600)).To(Succeed())
		Expect(os.Setenv(envVar, "/from/env.yaml")).To(Succeed())

		got := config.ResolveConfigFile("", envVar, defaultPath)
		Expect(got).To(Equal("/from/env.yaml"))
	})
})

// untraversableDefault returns a config path inside a directory this process
// cannot search, so that stat on it fails with EACCES rather than ENOENT. The
// directory's mode is restored on cleanup so the temporary tree can be
// removed. Root ignores the mode, so the spec is skipped there rather than
// passing for the wrong reason.
func untraversableDefault() string {
	if os.Geteuid() == 0 {
		Skip("root can search a directory whatever its mode")
	}
	dir := filepath.Join(GinkgoT().TempDir(), "openvox-ca")
	Expect(os.Mkdir(dir, 0o700)).To(Succeed())
	defaultPath := filepath.Join(dir, "config.yaml")
	Expect(os.WriteFile(defaultPath, []byte("---\n"), 0o600)).To(Succeed())
	Expect(os.Chmod(dir, 0o600)).To(Succeed())
	DeferCleanup(os.Chmod, dir, os.FileMode(0o700))

	_, statErr := os.Stat(defaultPath)
	Expect(errors.Is(statErr, fs.ErrPermission)).To(BeTrue(),
		"the fixture must fail stat with a permission error: %v", statErr)
	return defaultPath
}
