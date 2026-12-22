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

package testutil_test

import (
	"os"
	"os/exec"
	"path/filepath"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"github.com/voxpupuli/vx-cadno/internal/testutil"
)

var _ = Describe("GoSourceFiles", func() {
	var root string

	// write creates a Go file at each slash-separated path under root.
	write := func(paths ...string) {
		GinkgoHelper()
		for _, p := range paths {
			path := filepath.Join(root, filepath.FromSlash(p))
			Expect(os.MkdirAll(filepath.Dir(path), 0o750)).To(Succeed())
			Expect(os.WriteFile(path, []byte("package p\n"), 0o600)).To(Succeed())
		}
	}

	// git runs a git command in dir, with no GIT_* variable of the caller's:
	// under a git hook those would point it at the real repository.
	git := func(dir string, args ...string) {
		GinkgoHelper()
		cmd := exec.Command("git", args...)
		cmd.Dir = dir
		cmd.Env = testutil.EnvWithoutGit()
		out, err := cmd.CombinedOutput()
		Expect(err).NotTo(HaveOccurred(), string(out))
	}

	// sources is GoSourceFiles(root), relative to root and slash-separated.
	sources := func() []string {
		GinkgoHelper()
		files, err := testutil.GoSourceFiles(root)
		Expect(err).NotTo(HaveOccurred())
		rel := []string{}
		for _, f := range files {
			r, err := filepath.Rel(root, f)
			Expect(err).NotTo(HaveOccurred())
			rel = append(rel, filepath.ToSlash(r))
		}
		return rel
	}

	// unreadable creates a directory under root that cannot be read.
	unreadable := func(name string) {
		GinkgoHelper()
		if os.Geteuid() == 0 {
			Skip("root can read any directory")
		}
		write(name + "/x.go")
		dir := filepath.Join(root, name)
		Expect(os.Chmod(dir, 0)).To(Succeed())
		DeferCleanup(func() { Expect(os.Chmod(dir, 0o700)).To(Succeed()) })
	}

	BeforeEach(func() {
		root = GinkgoT().TempDir()
		// A user-level ignore file must not decide what the fixture ignores.
		home := GinkgoT().TempDir()
		GinkgoT().Setenv("HOME", home)
		GinkgoT().Setenv("XDG_CONFIG_HOME", filepath.Join(home, ".config"))
	})

	Context("in a git checkout", func() {
		BeforeEach(func() {
			git(root, "init", "-q")
			Expect(os.WriteFile(filepath.Join(root, ".gitignore"), []byte("tmp/\n"), 0o600)).To(Succeed())
			write("main.go", "main_test.go", "internal/a/a.go", "internal/a/testdata/t.go")
			git(root, "add", ".")
		})

		It("lists the tracked files, the root package included", func() {
			Expect(sources()).To(ConsistOf("main.go", "internal/a/a.go"))
		})

		It("lists a new top-level directory before it is added", func() {
			write("newdir/n.go")
			Expect(sources()).To(ConsistOf("main.go", "internal/a/a.go", "newdir/n.go"))
		})

		It("lists a tracked file in a hidden directory", func() {
			write(".tools/t.go")
			git(root, "add", ".tools")
			Expect(sources()).To(ConsistOf("main.go", "internal/a/a.go", ".tools/t.go"))
		})

		It("leaves out what git ignores", func() {
			write("tmp/scratch.go")
			Expect(sources()).To(ConsistOf("main.go", "internal/a/a.go"))
		})

		It("leaves out an ignored file beside the project's own", func() {
			Expect(os.WriteFile(filepath.Join(root, ".git", "info", "exclude"),
				[]byte("mine.go\n"), 0o600)).To(Succeed())
			write("internal/a/mine.go")
			Expect(sources()).To(ConsistOf("main.go", "internal/a/a.go"))
		})

		It("lists a new file in a directory that also holds ignored ones", func() {
			write("mixed/tmp/scratch.go", "mixed/n.go", "mixed/deep/n.go")
			Expect(sources()).To(ConsistOf("main.go", "internal/a/a.go", "mixed/n.go", "mixed/deep/n.go"))
		})

		// Tracking wins over an ignore rule, so the directory cannot be skipped
		// for matching one.
		It("lists a tracked file in a directory an ignore rule matches", func() {
			write("tmp/kept.go", "tmp/scratch.go")
			git(root, "add", "-f", "tmp/kept.go")
			Expect(sources()).To(ConsistOf("main.go", "internal/a/a.go", "tmp/kept.go"))
		})

		// An ignored directory is another tool's, or a CA run as another user:
		// what goes wrong in it is not a fault in the source tree.
		It("does not read a directory git ignores", func() {
			unreadable("tmp")
			Expect(sources()).To(ConsistOf("main.go", "internal/a/a.go"))
		})

		// The other half: one git does not ignore may hold project code, so
		// skipping it would be a sweep that silently covers less.
		It("reports a directory it cannot read that git does not ignore", func() {
			unreadable("newdir")
			_, err := testutil.GoSourceFiles(root)
			Expect(err).To(MatchError(os.ErrPermission))
		})

		It("leaves out another checkout nested in this one", func() {
			write("nested/n.go")
			git(filepath.Join(root, "nested"), "init", "-q")
			Expect(sources()).To(ConsistOf("main.go", "internal/a/a.go"))
		})

		// Not left to .gitignore: in the main checkout this is every sibling
		// worktree's whole tree.
		It("does not enter .claude, ignored or not", func() {
			write(".claude/worktrees/w/w.go")
			Expect(sources()).To(ConsistOf("main.go", "internal/a/a.go"))
		})

		It("leaves out a tracked file that has been deleted", func() {
			Expect(os.Remove(filepath.Join(root, "main.go"))).To(Succeed())
			Expect(sources()).To(ConsistOf("internal/a/a.go"))
		})

		// What a git hook does to every process it runs. The decoy is a real
		// repository, so a listing taken from it succeeds and is simply wrong.
		It("asks about root whatever repository the environment names", func() {
			decoy := GinkgoT().TempDir()
			git(decoy, "init", "-q")
			GinkgoT().Setenv("GIT_DIR", filepath.Join(decoy, ".git"))
			GinkgoT().Setenv("GIT_WORK_TREE", decoy)
			GinkgoT().Setenv("GIT_INDEX_FILE", filepath.Join(decoy, ".git", "index"))
			Expect(sources()).To(ConsistOf("main.go", "internal/a/a.go"))
		})
	})

	Context("when git cannot say", func() {
		BeforeEach(func() {
			write("main.go", "main_test.go", "tmp/scratch.go", ".hidden/h.go", "vendor/v/v.go")
		})

		It("sweeps every directory but the hidden ones when root is not a checkout", func() {
			Expect(sources()).To(ConsistOf("main.go", "tmp/scratch.go"))
		})

		It("does the same when git fails", func() {
			// A worktree's .git file whose repository is not there, as when
			// only the worktree is mounted into a container.
			Expect(os.WriteFile(filepath.Join(root, ".git"),
				[]byte("gitdir: /nonexistent/worktrees/x\n"), 0o600)).To(Succeed())
			Expect(sources()).To(ConsistOf("main.go", "tmp/scratch.go"))
		})

		It("does not ask a repository that merely contains root", func() {
			outer := root
			git(outer, "init", "-q")
			Expect(os.WriteFile(filepath.Join(outer, ".gitignore"), []byte("*\n"), 0o600)).To(Succeed())
			root = filepath.Join(outer, "unpacked")
			write("main.go")
			Expect(sources()).To(ConsistOf("main.go"))
		})
	})

	It("reports a root it cannot read", func() {
		_, err := testutil.GoSourceFiles(filepath.Join(root, "absent"))
		Expect(err).To(MatchError(os.ErrNotExist))
	})
})
