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

package testutil

import (
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// GoSourceFiles returns the project's own non-test Go files under root, the
// module root, each as a path joined to root. It is for the specs that sweep
// the source tree for something no package may do.
//
// In a git checkout, "the project's own" is what git says it is: every tracked
// file, and every new one git does not ignore. An editor's cache, a scratch
// directory or another worktree nested in the checkout is not this project's
// code, and a finding in one is a failure the contributor cannot act on. There
// is no list of directories to maintain, so a new top-level directory is swept
// from the moment it exists.
//
// Where git cannot answer, as in an unpacked source archive or when git is not
// installed, ignored files are swept too, and hidden directories are not: a
// project file in one of those is missed there, and found in a checkout.
//
// Either way testdata, vendor, node_modules and .claude are never entered, even
// for a tracked file: what they hold is fixtures, other projects' code and
// other branches' worktrees.
//
// The tree is walked in both cases, with git's answer only narrowing the
// result. go test caches a pass against the files and directories the test
// itself opened, and cannot see what a git subprocess read: from git's list
// alone, a cached pass would outlive the arrival of a new directory.
func GoSourceFiles(root string) ([]string, error) {
	git := askGit(root)

	var files []string
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		name := d.Name()
		if d.IsDir() {
			if path == root {
				return nil
			}
			switch name {
			case ".git", ".claude", "testdata", "vendor", "node_modules":
				return filepath.SkipDir
			}
			if git == nil && strings.HasPrefix(name, ".") {
				return filepath.SkipDir
			}
			// Not only to save time: an ignored directory may be unreadable, or
			// change during the walk, with nothing wrong in the project's tree.
			if git != nil && git.ignored[path] {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			return nil
		}
		if git != nil && !git.goFiles[path] {
			return nil
		}
		files = append(files, path)
		return nil
	})
	return files, err
}

// gitAnswer is what git says about a checkout, as paths joined to its root.
type gitAnswer struct {
	// goFiles are the Go files git tracks, or would track if they were added.
	goFiles map[string]bool
	// ignored is what git ignores. A directory ignored as a whole is one entry,
	// with nothing listed beneath it.
	ignored map[string]bool
}

// askGit returns git's answer for root, or nil if git cannot give one.
//
// Only a root that is itself a checkout is asked about. A source archive
// unpacked inside some other repository would otherwise be judged by that
// repository, which may well ignore all of it.
func askGit(root string) *gitAnswer {
	if _, err := os.Lstat(filepath.Join(root, ".git")); err != nil {
		return nil
	}
	goFiles, err := gitLsFiles(root, "--cached", "--others", "--exclude-standard", "--", "*.go")
	if err != nil {
		return nil
	}
	ignored, err := gitLsFiles(root, "--others", "--ignored", "--exclude-standard", "--directory")
	if err != nil {
		return nil
	}

	answer := &gitAnswer{goFiles: map[string]bool{}, ignored: map[string]bool{}}
	for _, name := range goFiles {
		answer.goFiles[filepath.Join(root, filepath.FromSlash(name))] = true
	}
	for _, name := range ignored {
		answer.ignored[filepath.Join(root, filepath.FromSlash(name))] = true
	}
	return answer
}

// gitLsFiles runs git ls-files in root and returns the names it lists, relative
// to root and slash-separated.
func gitLsFiles(root string, args ...string) ([]string, error) {
	cmd := exec.Command("git", append([]string{"ls-files", "-z"}, args...)...) //nolint:gosec // G204: the arguments are the two literal sets above
	cmd.Dir = root
	cmd.Env = EnvWithoutGit()
	out, err := cmd.Output()
	if err != nil {
		return nil, err
	}
	return strings.FieldsFunc(string(out), func(r rune) bool { return r == 0 }), nil
}

// EnvWithoutGit is this process's environment with every GIT_* variable
// removed, for running git against a directory of the caller's choosing. git
// exports GIT_DIR and its kin to the hooks it runs, and they outrank the
// working directory: under the pre-push hook an inherited environment would
// make git act on whichever repository is being pushed.
func EnvWithoutGit() []string {
	var env []string
	for _, kv := range os.Environ() {
		if !strings.HasPrefix(kv, "GIT_") {
			env = append(env, kv)
		}
	}
	return env
}
