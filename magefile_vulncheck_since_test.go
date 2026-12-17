//go:build mage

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

package main

import (
	"archive/tar"
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	yaml "go.yaml.in/yaml/v3"
)

// vulncheckReachableIn is a stream reporting id as reachable from pkg in
// module mod: the shape vulncheckReachable writes, with the vulnerable frame
// moved, so a spec can tell two places one advisory is reached from apart.
func vulncheckReachableIn(id, mod, pkg string) string {
	return strings.NewReplacer(
		`"module":"example.com/vuln","version":"v1.2.3","package":"example.com/vuln/pkg","function"`,
		`"module":"`+mod+`","version":"v1.2.3","package":"`+pkg+`","function"`,
	).Replace(vulncheckReachable(id))
}

// The small helpers below keep the specs readable.
func regexpQuote(s string) string { return regexp.QuoteMeta(s) }
func itoa(n int) string           { return strconv.Itoa(n) }

func jsonString(s string) string {
	GinkgoHelper()
	b, err := json.Marshal(s)
	Expect(err).NotTo(HaveOccurred())
	return string(b)
}

// newTarWriter returns a function that appends one entry to w's tar stream:
// a regular file named name, or, for "dev:<name>", a character device.
func newTarWriter(w io.Writer) func(name string) {
	tw := tar.NewWriter(w)
	return func(name string) {
		GinkgoHelper()
		hdr := &tar.Header{Name: name, Mode: 0o644, Typeflag: tar.TypeReg}
		if dev, ok := strings.CutPrefix(name, "dev:"); ok {
			hdr = &tar.Header{Name: dev, Mode: 0o644, Typeflag: tar.TypeChar}
		}
		Expect(tw.WriteHeader(hdr)).To(Succeed())
		Expect(tw.Close()).To(Succeed())
	}
}

// parsed is parseVulncheckJSON's report of stream, which must parse.
func parsed(stream string) vulncheckReport {
	GinkgoHelper()
	rep, err := parseVulncheckJSON(strings.NewReader(stream))
	Expect(err).NotTo(HaveOccurred())
	return rep
}

// joined is one report holding every advisory in streams, each of which
// begins with vulncheckConfig.
func joined(streams ...string) string {
	out := vulncheckConfig + "\n"
	for _, s := range streams {
		out += strings.TrimPrefix(s, vulncheckConfig+"\n")
	}
	return out
}

var _ = Describe("judgeVulncheckSince", func() {
	clean := vulncheckConfig + "\n"

	It("fails on an advisory only the head reaches", func() {
		v := judgeVulncheckSince("magefile", parsed(vulncheckReachable("GO-2099-0001")), parsed(clean), nil)
		Expect(v.failing).To(Equal([]string{"GO-2099-0001"}))
		Expect(v.preexisting).To(BeEmpty())
	})

	// The case that turned every Renovate PR red: an advisory published
	// against code already on the base is the base's, not the PR's.
	It("reports an advisory both reach from the same place as pre-existing, without failing", func() {
		stream := vulncheckReachable("GO-2099-0001")
		v := judgeVulncheckSince("magefile", parsed(stream), parsed(stream), nil)
		Expect(v.failing).To(BeEmpty())
		Expect(v.preexisting).To(Equal([]string{"GO-2099-0001"}))
	})

	// Keyed by module and package as well as ID: a PR that newly reaches an
	// advisory the base reaches elsewhere has still brought something in.
	It("fails on an advisory the head reaches from a package the base does not", func() {
		head := joined(vulncheckReachable("GO-2099-0001"),
			vulncheckReachableIn("GO-2099-0001", "example.com/other", "example.com/other/pkg"))
		v := judgeVulncheckSince("magefile", parsed(head), parsed(vulncheckReachable("GO-2099-0001")), nil)
		Expect(v.failing).To(Equal([]string{"GO-2099-0001"}))
	})

	It("reports an advisory both reach as pre-existing even when the head reaches it from fewer places", func() {
		base := joined(vulncheckReachable("GO-2099-0001"),
			vulncheckReachableIn("GO-2099-0001", "example.com/other", "example.com/other/pkg"))
		v := judgeVulncheckSince("magefile", parsed(vulncheckReachable("GO-2099-0001")), parsed(base), nil)
		Expect(v.failing).To(BeEmpty())
		Expect(v.preexisting).To(Equal([]string{"GO-2099-0001"}))
	})

	It("lists an advisory only the base reaches as fixed", func() {
		v := judgeVulncheckSince("magefile", parsed(clean), parsed(vulncheckReachable("GO-2099-0001")), nil)
		Expect(v.failing).To(BeEmpty())
		Expect(v.fixed).To(Equal([]string{"GO-2099-0001"}))
	})

	// Reachable on the base, only imported on the head: no longer reached.
	It("lists an advisory the head only imports as fixed", func() {
		v := judgeVulncheckSince("magefile", parsed(vulncheckImported("GO-2099-0001")),
			parsed(vulncheckReachable("GO-2099-0001")), nil)
		Expect(v.fixed).To(Equal([]string{"GO-2099-0001"}))
	})

	It("does not fail on a new advisory accepted for the target", func() {
		accepted := []vulncheckAcceptance{{osv: "GO-2099-0001", target: "magefile", reason: "r"}}
		v := judgeVulncheckSince("magefile", parsed(vulncheckReachable("GO-2099-0001")), parsed(clean), accepted)
		Expect(v.failing).To(BeEmpty())
		Expect(v.accepted).To(HaveKey("GO-2099-0001"))
	})

	// A PR that removes what an entry accepts owes the entry's removal.
	It("fails on an accepted entry the change made stale", func() {
		accepted := []vulncheckAcceptance{{osv: "GO-2099-0001", target: "magefile", reason: "r"}}
		v := judgeVulncheckSince("magefile", parsed(clean), parsed(vulncheckReachable("GO-2099-0001")), accepted)
		Expect(v.stale).To(Equal([]string{"GO-2099-0001"}))
		Expect(v.staleOnBase).To(BeEmpty())
	})

	// One stale on the base too got that way without the PR, most likely
	// through the database, and would be stale on every open PR at once.
	DescribeTable("only warns of an accepted entry already stale on the base",
		func(head, base string) {
			accepted := []vulncheckAcceptance{{osv: "GO-2099-0001", target: "magefile", reason: "r"}}
			v := judgeVulncheckSince("magefile", parsed(head), parsed(base), accepted)
			Expect(v.stale).To(BeEmpty())
			Expect(v.staleOnBase).To(Equal([]string{"GO-2099-0001"}))
		},
		Entry("gone on both sides", clean, clean),
		Entry("imported only on both sides", vulncheckImported("GO-2099-0001"), vulncheckImported("GO-2099-0001")),
	)
})

var _ = Describe("goModToolchain", func() {
	DescribeTable("names the toolchain a go.mod asks for",
		func(gomod, want string) {
			path := filepath.Join(GinkgoT().TempDir(), "go.mod")
			Expect(os.WriteFile(path, []byte(gomod), 0o644)).To(Succeed())
			Expect(goModToolchain(path)).To(Equal(want))
		},
		Entry("from the go line", "module m\n\ngo 1.27.4\n", "go1.27.4"),
		Entry("from the toolchain line, which wins", "module m\n\ngo 1.27.0\n\ntoolchain go1.27.5\n", "go1.27.5"),
		Entry("past a trailing comment", "module m\n\ngo 1.27.4 // pinned\n", "go1.27.4"),
	)

	// A go line without a patch release is a language version, not a release
	// anyone can load code with, and guessing one would compare the wrong
	// standard library.
	DescribeTable("refuses a go.mod that names no single release",
		func(gomod, want string) {
			path := filepath.Join(GinkgoT().TempDir(), "go.mod")
			Expect(os.WriteFile(path, []byte(gomod), 0o644)).To(Succeed())
			_, err := goModToolchain(path)
			Expect(err).To(MatchError(ContainSubstring(want)))
		},
		Entry("a go line without a patch release", "module m\n\ngo 1.27\n", `go "1.27" names no single Go release`),
		Entry("no go line at all", "module m\n", `go "" names no single Go release`),
		Entry("a toolchain line that is not a release", "module m\n\ngo 1.27.4\n\ntoolchain default\n",
			`toolchain "default" is not a goX.Y.Z release`),
	)
})

// vulncheckFixtureRepo is a repository with two commits: the base, with go
// 1.27.4 and base.go, and the head, with go 1.27.5 and head.go in place of
// base.go. It returns the repository and the base commit.
func vulncheckFixtureRepo() (string, string) {
	GinkgoHelper()
	dir := GinkgoT().TempDir()
	write := func(path, body string, mode os.FileMode) {
		GinkgoHelper()
		full := filepath.Join(dir, path)
		Expect(os.MkdirAll(filepath.Dir(full), 0o755)).To(Succeed())
		Expect(os.WriteFile(full, []byte(body), mode)).To(Succeed())
	}
	gitIn(dir, "init", "--quiet")
	write("go.mod", "module example.com/fixture\n\ngo 1.27.4\n", 0o644)
	write("sub/base.go", "package sub\n", 0o644)
	write("tool.sh", "#!/bin/sh\n", 0o755)
	gitIn(dir, "add", "-A")
	gitIn(dir, "commit", "--quiet", "--no-gpg-sign", "-m", "base")
	base := gitIn(dir, "rev-parse", "HEAD")
	Expect(base).To(MatchRegexp("^[0-9a-f]{40}$"))
	write("go.mod", "module example.com/fixture\n\ngo 1.27.5\n", 0o644)
	Expect(os.Remove(filepath.Join(dir, "sub", "base.go"))).To(Succeed())
	write("sub/head.go", "package sub\n", 0o644)
	gitIn(dir, "add", "-A")
	gitIn(dir, "commit", "--quiet", "--no-gpg-sign", "-m", "head")
	return dir, base
}

var _ = Describe("exportGitTree", func() {
	var repo, base, dest string

	BeforeEach(func() {
		repo, base = vulncheckFixtureRepo()
		dest = GinkgoT().TempDir()
		// What exportGitTree itself runs, git, is what the environment rule
		// in AGENTS.md is about, so the ambient GIT_* is cleared for it the
		// way fixtureEnv clears it for the fixture's own commands.
		for _, kv := range os.Environ() {
			if name, _, ok := strings.Cut(kv, "="); ok && strings.HasPrefix(name, "GIT_") {
				GinkgoT().Setenv(name, "")
				Expect(os.Unsetenv(name)).To(Succeed())
			}
		}
	})

	It("writes the tree of the commit asked for, and names that commit", func() {
		Expect(exportGitTree(repo, "HEAD^1", dest)).To(Equal(base))
		Expect(filepath.Join(dest, "sub", "base.go")).To(BeAnExistingFile())
		Expect(filepath.Join(dest, "sub", "head.go")).NotTo(BeAnExistingFile())
		gomod, err := os.ReadFile(filepath.Join(dest, "go.mod"))
		Expect(err).NotTo(HaveOccurred())
		Expect(string(gomod)).To(ContainSubstring("go 1.27.4"))
	})

	It("keeps an executable file executable", func() {
		Expect(exportGitTree(repo, base, dest)).To(Equal(base))
		info, err := os.Stat(filepath.Join(dest, "tool.sh"))
		Expect(err).NotTo(HaveOccurred())
		Expect(info.Mode().Perm() & 0o100).NotTo(BeZero())
	})

	It("refuses a revision that names no commit", func() {
		_, err := exportGitTree(repo, "no-such-ref", dest)
		Expect(err).To(MatchError(ContainSubstring(`"no-such-ref" does not name a commit`)))
	})

	// git exports GIT_DIR to every hook it runs, and it outranks -C. A run
	// from inside one must still export the repository it names, not the
	// decoy the ambient environment points at.
	It("exports the repository it names when GIT_DIR points elsewhere", func() {
		decoy, _ := vulncheckFixtureRepo()
		gitIn(decoy, "commit", "--quiet", "--no-gpg-sign", "--allow-empty", "-m", "decoy")
		GinkgoT().Setenv("GIT_DIR", filepath.Join(decoy, ".git"))
		Expect(exportGitTree(repo, "HEAD^1", dest)).To(Equal(base))
	})

	It("writes a symlink as a symlink", func() {
		var buf bytes.Buffer
		tw := tar.NewWriter(&buf)
		Expect(tw.WriteHeader(&tar.Header{Name: "link", Typeflag: tar.TypeSymlink, Linkname: "sub/target"})).To(Succeed())
		Expect(tw.Close()).To(Succeed())
		Expect(extractGitArchive(&buf, dest)).To(Succeed())
		Expect(os.Readlink(filepath.Join(dest, "link"))).To(Equal("sub/target"))
	})

	// IsLocal judges the name, not where writing it would land: a file
	// beneath a symlink would follow it out of the tree.
	It("refuses an entry beneath a symlink it wrote", func() {
		outside := GinkgoT().TempDir()
		var buf bytes.Buffer
		tw := tar.NewWriter(&buf)
		Expect(tw.WriteHeader(&tar.Header{Name: "link", Typeflag: tar.TypeSymlink, Linkname: outside})).To(Succeed())
		Expect(tw.WriteHeader(&tar.Header{Name: "link/escaped", Typeflag: tar.TypeReg, Mode: 0o644})).To(Succeed())
		Expect(tw.Close()).To(Succeed())
		Expect(extractGitArchive(&buf, dest)).To(MatchError(ContainSubstring(`"link/escaped" is beneath the symlink "link"`)))
		Expect(filepath.Join(outside, "escaped")).NotTo(BeAnExistingFile())
	})

	DescribeTable("refuses an archive entry it should not write",
		func(hdr string, want string) {
			var buf bytes.Buffer
			tw := newTarWriter(&buf)
			tw(hdr)
			err := extractGitArchive(&buf, dest)
			Expect(err).To(MatchError(ContainSubstring(want)))
		},
		Entry("a path outside the tree", "../escape", "is outside the tree"),
		Entry("an absolute path", "/etc/escape", "is outside the tree"),
		Entry("a device", "dev:node", `has unexpected type`),
	)
})

var _ = Describe("Dev.VulncheckSince", func() {
	It("fails, naming the pinned install, when govulncheck is not on PATH", func() {
		GinkgoT().Setenv("PATH", GinkgoT().TempDir())
		Expect(Dev{}.VulncheckSince("HEAD^1")).To(MatchError(ContainSubstring(govulncheckInstall)))
	})

	// Driven through vulncheckSince against vulncheckFixtureRepo, whose base
	// asks for go1.27.4 and whose head for go1.27.5. The stub records each
	// call's GOTOOLCHAIN and arguments, and answers with the report the spec
	// left for that side and scan in reportDir (head- or base-, then GOARCH and
	// CGO_ENABLED, "-" being the magefile), or a clean scan's config. It tells
	// the sides apart by -C: the head is the fixture repository. It exits 1
	// for the side STUB_FAIL names.
	Context("with a stub govulncheck on PATH", func() {
		var repo, base, logDir, reportDir, callLog string

		BeforeEach(func() {
			repo, base = vulncheckFixtureRepo()
			logDir = GinkgoT().TempDir()
			reportDir = GinkgoT().TempDir()
			dir := GinkgoT().TempDir()
			callLog = filepath.Join(dir, "calls.log")
			stub := "#!/bin/sh\n" +
				`side=base; [ "$1" = -C ] && [ "$2" = "$STUB_HEAD" ] && side=head` + "\n" +
				`printf '%s|%s|%s\n' "$side" "$GOTOOLCHAIN" "$*" >>"$STUB_LOG"` + "\n" +
				`[ "$side" = "$STUB_FAIL" ] && exit 1` + "\n" +
				`report="$STUB_REPORTS/$side-$GOARCH-$CGO_ENABLED.json"` + "\n" +
				`if [ -f "$report" ]; then while IFS= read -r line || [ -n "$line" ]; do printf '%s\n' "$line"; done <"$report"; ` +
				`else printf '%s\n' "$STUB_CLEAN"; fi` + "\n"
			Expect(os.WriteFile(filepath.Join(dir, "govulncheck"), []byte(stub), 0o755)).To(Succeed())
			GinkgoT().Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
			GinkgoT().Setenv("STUB_LOG", callLog)
			GinkgoT().Setenv("STUB_HEAD", repo)
			GinkgoT().Setenv("STUB_REPORTS", reportDir)
			GinkgoT().Setenv("STUB_CLEAN", vulncheckConfig)
			GinkgoT().Setenv("STUB_FAIL", "")
			for _, name := range []string{"GOOS", "GOARCH", "CGO_ENABLED", "GOEXPERIMENT", "GOTOOLCHAIN",
				"GITHUB_ACTIONS", "GITHUB_STEP_SUMMARY"} {
				GinkgoT().Setenv(name, "")
			}
			for _, kv := range os.Environ() {
				if name, _, ok := strings.Cut(kv, "="); ok && strings.HasPrefix(name, "GIT_") {
					GinkgoT().Setenv(name, "")
					Expect(os.Unsetenv(name)).To(Succeed())
				}
			}
		})

		report := func(key, stream string) {
			GinkgoHelper()
			Expect(os.WriteFile(filepath.Join(reportDir, key+".json"), []byte(stream), 0o644)).To(Succeed())
		}
		readLog := func() string {
			GinkgoHelper()
			src, err := os.ReadFile(filepath.Join(logDir, "govulncheck.log"))
			Expect(err).NotTo(HaveOccurred())
			return string(src)
		}
		run := func() error {
			return vulncheckSince(repo, logDir, "HEAD^1", runtime.GOOS, runtime.GOARCH, nil)
		}
		mageExitStatus := func(err error) int {
			if c, ok := err.(interface{ ExitStatus() int }); ok {
				return c.ExitStatus()
			}
			return 1
		}

		// The same scans, on both sides, each under its own go.mod's
		// toolchain: that is what makes a toolchain bump read as fixing the
		// standard-library advisories rather than as a no-op.
		It("runs every scan on both trees, each under its own go.mod toolchain", func() {
			Expect(run()).To(Succeed())
			src, err := os.ReadFile(callLog)
			Expect(err).NotTo(HaveOccurred())
			calls := strings.Split(strings.TrimSuffix(string(src), "\n"), "\n")
			scans, _ := vulncheckScans(runtime.GOOS, runtime.GOARCH)
			Expect(calls).To(HaveLen(2 * len(scans)))
			for i, sc := range scans {
				args := strings.Join(sc.args, " ")
				Expect(calls[2*i]).To(Equal("head|go1.27.5|-C " + repo + " " + args))
				Expect(calls[2*i+1]).To(MatchRegexp(`^base\|go1\.27\.4\|-C \S+ ` + regexpQuote(args) + `$`))
				Expect(calls[2*i+1]).NotTo(ContainSubstring(repo + " "))
			}
			Expect(readLog()).To(ContainSubstring("Comparing with HEAD^1 (" + base + "): this tree under go1.27.5, the base under go1.27.4\n"))
		})

		It("passes on a finding the base reaches too, logging it as such", func() {
			report("head--", vulncheckReachable("GO-2099-0001"))
			report("base--", vulncheckReachable("GO-2099-0001"))
			Expect(run()).To(Succeed())
			Expect(readLog()).To(ContainSubstring("    ALSO ON THE BASE: reported, but does not fail this comparison\n"))
		})

		It("fails with status 3 on a finding only the head reaches", func() {
			report("head--", vulncheckReachable("GO-2099-0001"))
			err := run()
			Expect(mageExitStatus(err)).To(Equal(3))
			Expect(err).To(MatchError(ContainSubstring("the magefile: GO-2099-0001 is reachable, and not on the base")))
			Expect(readLog()).To(ContainSubstring("    FAILS: not accepted for this scan\n"))
		})

		It("passes on a finding the head no longer reaches, listing it as fixed", func() {
			report("base--", vulncheckReachable("GO-2099-0001"))
			Expect(run()).To(Succeed())
			Expect(readLog()).To(ContainSubstring("Reachable on the base, and no longer here:\n  GO-2099-0001\n"))
		})

		// Either side failing leaves nothing to compare, so neither may be
		// read as clean: a base that could not be scanned would make every
		// head finding new, and a head that could not be scanned would pass.
		DescribeTable("fails with status 1 when a side cannot be scanned",
			func(side, want string) {
				report("head--", vulncheckReachable("GO-2099-0001"))
				report("base--", vulncheckReachable("GO-2099-0001"))
				GinkgoT().Setenv("STUB_FAIL", side)
				err := run()
				Expect(mageExitStatus(err)).To(Equal(1))
				Expect(err).To(MatchError(ContainSubstring(want)))
			},
			Entry("the base", "base", "the magefile on the base: running"),
			Entry("the head", "head", "the magefile: running"),
		)

		It("fails with status 1, scanning nothing, when the base names no commit", func() {
			err := vulncheckSince(repo, logDir, "no-such-ref", runtime.GOOS, runtime.GOARCH, nil)
			Expect(mageExitStatus(err)).To(Equal(1))
			Expect(err).To(MatchError(ContainSubstring(`exporting the base "no-such-ref"`)))
			Expect(callLog).NotTo(BeAnExistingFile())
		})

		It("fails with status 1, scanning nothing, when the base's go.mod names no single release", func() {
			Expect(os.WriteFile(filepath.Join(repo, "go.mod"), []byte("module example.com/fixture\n\ngo 1.27\n"), 0o644)).To(Succeed())
			gitIn(repo, "commit", "--quiet", "--no-gpg-sign", "-am", "loose go line")
			Expect(os.WriteFile(filepath.Join(repo, "go.mod"), []byte("module example.com/fixture\n\ngo 1.27.5\n"), 0o644)).To(Succeed())
			gitIn(repo, "commit", "--quiet", "--no-gpg-sign", "-am", "head again")
			err := run()
			Expect(mageExitStatus(err)).To(Equal(1))
			Expect(err).To(MatchError(ContainSubstring(`the base: `)))
			Expect(callLog).NotTo(BeAnExistingFile())
		})

		It("removes the exported base when it is done", func() {
			Expect(run()).To(Succeed())
			src, err := os.ReadFile(callLog)
			Expect(err).NotTo(HaveOccurred())
			checked := 0
			for _, line := range strings.Split(strings.TrimSpace(string(src)), "\n") {
				if fields := strings.Fields(strings.SplitN(line, "|", 3)[2]); strings.HasPrefix(line, "base|") {
					Expect(fields[0]).To(Equal("-C"))
					Expect(fields[1]).NotTo(BeADirectory())
					checked++
				}
			}
			Expect(checked).To(BeNumerically(">", 0))
		})

		// A failing finding is something the full scan would track in its
		// findings file, so only the mode keeps it from being written here.
		It("leaves no findings file, which is the full scan's, even when it fails", func() {
			report("head--", vulncheckReachable("GO-2099-0001"))
			Expect(run()).NotTo(Succeed())
			Expect(filepath.Join(logDir, vulncheckFindingsFile)).NotTo(BeAnExistingFile())
		})

		It("passes on an accepted entry stale on the base too, logging it as such", func() {
			accepted := []vulncheckAcceptance{{osv: "GO-2099-0001", target: "magefile", reason: "r"}}
			Expect(vulncheckSince(repo, logDir, "HEAD^1", runtime.GOOS, runtime.GOARCH, accepted)).To(Succeed())
			Expect(readLog()).To(ContainSubstring("Accepted, but reachable neither here nor on the base " +
				"(does not fail this comparison; the full scan of main does):\n  GO-2099-0001\n"))
		})

		It("fails with status 1 on an accepted entry the change made stale", func() {
			report("base--", vulncheckReachable("GO-2099-0001"))
			accepted := []vulncheckAcceptance{{osv: "GO-2099-0001", target: "magefile", reason: "r"}}
			err := vulncheckSince(repo, logDir, "HEAD^1", runtime.GOOS, runtime.GOARCH, accepted)
			Expect(mageExitStatus(err)).To(Equal(1))
			Expect(err).To(MatchError(ContainSubstring("GO-2099-0001 is accepted for \"magefile\" in vulncheckAccepted " +
				"but no longer reachable there; remove the entry")))
		})

		Context("under GitHub Actions", func() {
			var summary string

			BeforeEach(func() {
				summary = filepath.Join(GinkgoT().TempDir(), "summary.md")
				GinkgoT().Setenv("GITHUB_ACTIONS", "true")
				GinkgoT().Setenv("GITHUB_STEP_SUMMARY", summary)
			})

			It("annotates a new finding as an error and a pre-existing one as a warning", func() {
				report("head--", joined(vulncheckReachable("GO-2099-0001"), vulncheckReachable("GO-2099-0002")))
				report("base--", vulncheckReachable("GO-2099-0002"))
				Expect(run()).NotTo(Succeed())
				src := readLog()
				Expect(src).To(ContainSubstring("::error title=govulncheck::the magefile: GO-2099-0001 is reachable\n"))
				Expect(src).To(ContainSubstring("::warning title=govulncheck::the magefile: GO-2099-0002 is reachable here and on the base"))
			})

			It("writes the comparison to the job summary", func() {
				report("head--", joined(vulncheckReachable("GO-2099-0001"), vulncheckReachable("GO-2099-0002")))
				report("base--", joined(vulncheckReachable("GO-2099-0002"), vulncheckReachable("GO-2099-0003")))
				Expect(run()).NotTo(Succeed())
				md, err := os.ReadFile(summary)
				Expect(err).NotTo(HaveOccurred())
				Expect(string(md)).To(ContainSubstring("## govulncheck, compared with `HEAD^1 (" + base + ")`\n"))
				Expect(string(md)).To(ContainSubstring("| the magefile | 1 | 0 | 1 | 1 | 0 |\n"))
				Expect(string(md)).To(ContainSubstring("### Fails: reachable and not accepted\n\n- the magefile: " +
					"[GO-2099-0001](https://pkg.go.dev/vuln/GO-2099-0001) in `example.com/vuln@v1.2.3`, fixed in `v1.2.4`: " +
					"`magefile.go:49:2: openvox-ca.init calls deb.init, which calls pkg.Reader.Read`\n"))
				Expect(string(md)).To(ContainSubstring("### Also reachable on the base (warning; does not fail)\n\n- the magefile: [GO-2099-0002]"))
				Expect(string(md)).To(ContainSubstring("### Reachable on the base, and no longer here\n\n- the magefile: [GO-2099-0003]"))
			})

			It("annotates a stale entry as an error when the change made it, and as a warning otherwise", func() {
				accepted := []vulncheckAcceptance{
					{osv: "GO-2099-0001", target: "magefile", reason: "r"},
					{osv: "GO-2099-0002", target: "magefile", reason: "r"},
				}
				report("base--", vulncheckReachable("GO-2099-0001"))
				Expect(vulncheckSince(repo, logDir, "HEAD^1", runtime.GOOS, runtime.GOARCH, accepted)).NotTo(Succeed())
				src := readLog()
				Expect(src).To(ContainSubstring("::error title=govulncheck::the magefile: GO-2099-0001 is accepted in " +
					"vulncheckAccepted but no longer reachable; remove the entry\n"))
				Expect(src).To(ContainSubstring("::warning title=govulncheck::the magefile: GO-2099-0002 is accepted in " +
					"vulncheckAccepted but reachable neither here nor on the base; remove the entry on main\n"))
				md, err := os.ReadFile(summary)
				Expect(err).NotTo(HaveOccurred())
				Expect(string(md)).To(ContainSubstring("### Stale on the base too (warning; does not fail)\n\n" +
					"- the magefile: [GO-2099-0002](https://pkg.go.dev/vuln/GO-2099-0002) is accepted for `magefile`"))
			})

			It("lists a scan that failed in the job summary", func() {
				GinkgoT().Setenv("STUB_FAIL", "base")
				Expect(run()).NotTo(Succeed())
				md, err := os.ReadFile(summary)
				Expect(err).NotTo(HaveOccurred())
				Expect(string(md)).To(ContainSubstring("| the magefile | scan failed | | | | |\n"))
				Expect(string(md)).To(ContainSubstring("### Scans that failed\n\n- the linux_amd64 release build: `on the base: running "))
			})

			// The runner reads a line as a command after any indentation, so a
			// value that begins with "::" needs no newline to forge one.
			It("quotes a value that would read as a workflow command", func() {
				stream := strings.Replace(vulncheckReachable("GO-2099-0001"), `"Summary of GO-2099-0001"`,
					`"::stop-commands::x"`, 1)
				report("head--", stream)
				Expect(run()).NotTo(Succeed())
				Expect(readLog()).To(ContainSubstring("    \"::stop-commands::x\"\n"))
				Expect(readLog()).NotTo(MatchRegexp(`(?m)^\s*::stop-commands::x`))
			})

			// What a scan printed is copied into the log only when it could not
			// be read, and then as it came: so command processing is stopped
			// around it, and a line of it cannot act as a workflow command.
			It("stops workflow commands around output it copies verbatim", func() {
				report("head--", "::error::forged\n")
				Expect(run()).NotTo(Succeed())
				Expect(readLog()).To(MatchRegexp(
					`govulncheck printed:\n::stop-commands::([0-9a-f]{32})\n::error::forged\n::([0-9a-f]{32})::\n`))
				m := regexp.MustCompile(`::stop-commands::([0-9a-f]{32})\n::error::forged\n::([0-9a-f]{32})::`).
					FindStringSubmatch(readLog())
				Expect(m[1]).To(Equal(m[2]))
			})

			// The advisory ID comes from the vulnerability database. A newline
			// in it must not end the annotation and start a command of its own.
			It("cannot be made to forge a workflow command", func() {
				forged := strings.ReplaceAll(vulncheckReachable("GO-2099-0001"), `"GO-2099-0001"`,
					`"GO-2099-0001\n::error::forged"`)
				report("head--", forged)
				err := run()
				Expect(err).To(HaveOccurred())
				Expect(err.Error()).NotTo(MatchRegexp(`(?m)^::`))
				Expect(readLog()).NotTo(MatchRegexp(`(?m)^\s*::error::forged`))
				Expect(readLog()).To(ContainSubstring("GO-2099-0001%0A::error::forged is reachable"))
				Expect(readLog()).To(ContainSubstring(`  "GO-2099-0001\n::error::forged"  example.com/vuln@v1.2.3`))
			})
		})
	})
})

var _ = Describe("writeVulncheckMarkdown", func() {
	// It lands in a job summary or an issue, where text govulncheck reported
	// must not add Markdown of its own: no link it did not earn, no mention,
	// no escape from its code span.
	It("keeps what govulncheck reported inert", func() {
		stream := strings.NewReplacer(
			`"GO-2099-0001"`, `"[evil](https://example.com)"`,
			`"module":"example.com/vuln"`, "\"module\":\"`@someone` **bold**\"",
		).Replace(vulncheckReachable("GO-2099-0001"))
		rep := parsed(stream)
		var md bytes.Buffer
		writeVulncheckMarkdown(&md, nil, []vulncheckOutcome{{what: "the magefile", target: "magefile", rep: rep,
			v: judgeVulncheck("magefile", rep, nil)}})
		Expect(md.String()).To(ContainSubstring("- the magefile: `[evil](https://example.com)` in `'@someone' **bold**@v1.2.3`"))
		Expect(md.String()).NotTo(ContainSubstring("](https://example.com)`]"))
	})
})

var _ = Describe("the findings file Dev.Vulncheck leaves for the scheduled scan", func() {
	var logDir, reportDir string

	BeforeEach(func() {
		logDir = GinkgoT().TempDir()
		reportDir = GinkgoT().TempDir()
		dir := GinkgoT().TempDir()
		stub := "#!/bin/sh\n" +
			`[ -n "$STUB_FAIL" ] && [ "$GOARCH" = amd64 ] && [ "$CGO_ENABLED" = 0 ] && exit 1` + "\n" +
			`report="$STUB_REPORTS/$GOARCH-$CGO_ENABLED.json"` + "\n" +
			`if [ -f "$report" ]; then while IFS= read -r line || [ -n "$line" ]; do printf '%s\n' "$line"; done <"$report"; ` +
			`else printf '%s\n' "$STUB_CLEAN"; fi` + "\n"
		Expect(os.WriteFile(filepath.Join(dir, "govulncheck"), []byte(stub), 0o755)).To(Succeed())
		GinkgoT().Setenv("PATH", dir)
		GinkgoT().Setenv("STUB_REPORTS", reportDir)
		GinkgoT().Setenv("STUB_CLEAN", vulncheckConfig)
		GinkgoT().Setenv("STUB_FAIL", "")
		for _, name := range []string{"GOOS", "GOARCH", "CGO_ENABLED", "GOEXPERIMENT", "GITHUB_ACTIONS", "GITHUB_STEP_SUMMARY"} {
			GinkgoT().Setenv(name, "")
		}
	})

	findings := func() string { return filepath.Join(logDir, vulncheckFindingsFile) }
	report := func(key, stream string) {
		GinkgoHelper()
		Expect(os.WriteFile(filepath.Join(reportDir, key+".json"), []byte(stream), 0o644)).To(Succeed())
	}

	It("is written when a finding fails, and describes it", func() {
		report("-", vulncheckReachable("GO-2099-0001"))
		Expect(vulncheckWith(logDir, runtime.GOOS, runtime.GOARCH, nil)).NotTo(Succeed())
		md, err := os.ReadFile(findings())
		Expect(err).NotTo(HaveOccurred())
		Expect(string(md)).To(ContainSubstring("| the magefile | 1 | 0 | 0 |\n"))
		Expect(string(md)).To(ContainSubstring("- the magefile: [GO-2099-0001](https://pkg.go.dev/vuln/GO-2099-0001)"))
	})

	It("is written for a stale accepted entry", func() {
		accepted := []vulncheckAcceptance{{osv: "GO-2099-0001", target: "magefile", reason: "r"}}
		Expect(vulncheckWith(logDir, runtime.GOOS, runtime.GOARCH, accepted)).NotTo(Succeed())
		md, err := os.ReadFile(findings())
		Expect(err).NotTo(HaveOccurred())
		Expect(string(md)).To(ContainSubstring("### Stale accepted entries\n\n- the magefile: [GO-2099-0001]"))
	})

	It("is not written for a clean scan, and one left by an earlier run is removed", func() {
		Expect(os.WriteFile(findings(), []byte("old"), 0o644)).To(Succeed())
		Expect(vulncheckWith(logDir, runtime.GOOS, runtime.GOARCH, nil)).To(Succeed())
		Expect(findings()).NotTo(BeAnExistingFile())
	})

	It("lists a scan that failed beside the finding it tracks", func() {
		GinkgoT().Setenv("STUB_FAIL", "1")
		report("-", vulncheckReachable("GO-2099-0001"))
		Expect(vulncheckWith(logDir, runtime.GOOS, runtime.GOARCH, nil)).NotTo(Succeed())
		md, err := os.ReadFile(findings())
		Expect(err).NotTo(HaveOccurred())
		Expect(string(md)).To(ContainSubstring("| the linux_amd64 release build | scan failed | | |\n"))
		Expect(string(md)).To(ContainSubstring("### Scans that failed\n\n- the linux_amd64 release build: `running "))
	})

	// A scan that could not run has nothing to track, so the scheduled run
	// must leave the issue alone rather than open or close it.
	It("is not written when the only failure is a scan that could not run", func() {
		GinkgoT().Setenv("STUB_FAIL", "1")
		Expect(vulncheckWith(logDir, runtime.GOOS, runtime.GOARCH, nil)).NotTo(Succeed())
		Expect(findings()).NotTo(BeAnExistingFile())
	})
})

// scheduleIssueStep is the run script of vulncheck-schedule.yml's issue step.
func scheduleIssueStep() string {
	GinkgoHelper()
	src, err := os.ReadFile(filepath.Join(".github", "workflows", "vulncheck-schedule.yml"))
	Expect(err).NotTo(HaveOccurred())
	var doc struct {
		Jobs map[string]struct {
			Steps []struct {
				Name string `yaml:"name"`
				Run  string `yaml:"run"`
			} `yaml:"steps"`
		} `yaml:"jobs"`
	}
	Expect(yaml.Unmarshal(src, &doc)).To(Succeed())
	var found []string
	for _, job := range doc.Jobs {
		for _, st := range job.Steps {
			if st.Name == "Open, update or close the tracking issue" {
				found = append(found, st.Run)
			}
		}
	}
	Expect(found).To(HaveLen(1))
	Expect(found[0]).NotTo(ContainSubstring("${{"), "the step must take its inputs from env, not expressions")
	return found[0]
}

var _ = Describe("the scheduled scan's tracking issue", func() {
	// The step runs against a stub gh, under bash as GitHub runs it. The stub
	// logs each call, copies any --body-file to body.md, answers the issue
	// listing by running the step's own --jq filter over STUB_ISSUES with
	// the real jq, answers issue create with issue 77, and answers or fails
	// the GraphQL calls as STUB_GRAPHQL says.
	var work, ghLog string

	BeforeEach(func() {
		// Required, not skipped: a skip would pass having checked none of the
		// issue-filing path. GitHub's runners and the dev setup both have jq.
		_, err := exec.LookPath("jq")
		Expect(err).NotTo(HaveOccurred(), "these specs run the step's --jq filter with jq, which is not on PATH")
		work = GinkgoT().TempDir()
		bin := GinkgoT().TempDir()
		ghLog = filepath.Join(work, "gh.log")
		stub := "#!/bin/bash\n" +
			`printf '%s\n' "$*" >>"$STUB_GH_LOG"` + "\n" +
			`prev=""; jqexpr=""; for a in "$@"; do` + "\n" +
			`  [ "$prev" = --body-file ] && cp "$a" "$STUB_WORK/body.md"` + "\n" +
			`  [ "$prev" = --jq ] && jqexpr="$a"` + "\n" +
			`  prev="$a"; done` + "\n" +
			`case "$1 $2" in` + "\n" +
			`  "api graphql") [ "$STUB_GRAPHQL" = ok ] || exit 1; case "$*" in *mutation*) echo '{}';; *) printf 'ISSUE_ID\tBUG_ID\n';; esac;;` + "\n" +
			`  api\ repos/*) printf '%s' "$STUB_ISSUES" | jq -r "$jqexpr";;` + "\n" +
			`  "issue create") echo "https://github.com/o/r/issues/77";;` + "\n" +
			`esac` + "\n"
		Expect(os.WriteFile(filepath.Join(bin, "gh"), []byte(stub), 0o755)).To(Succeed())
		Expect(os.WriteFile(filepath.Join(work, "step.sh"), []byte(scheduleIssueStep()), 0o644)).To(Succeed())
		Expect(os.MkdirAll(filepath.Join(work, ".test-output"), 0o755)).To(Succeed())
		GinkgoT().Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	})

	// issues is an issues-API page: the pull request pr first, when there is
	// one, carrying the marker as an issue would, so that taking it is what a
	// missing pull-request filter would do.
	issues := func(bodies map[int]string, pr int) string {
		var items []string
		if pr != 0 {
			items = append(items, `{"number":`+itoa(pr)+`,"body":"<!-- govulncheck-scheduled-scan -->","pull_request":{}}`)
		}
		for _, n := range slices.Sorted(maps.Keys(bodies)) {
			items = append(items, `{"number":`+itoa(n)+`,"body":`+jsonString(bodies[n])+`}`)
		}
		return "[" + strings.Join(items, ",") + "]"
	}

	run := func(status, issuesJSON, graphql string, findings bool) (string, []string) {
		GinkgoHelper()
		if findings {
			Expect(os.WriteFile(filepath.Join(work, ".test-output", "govulncheck-findings.md"),
				[]byte("## govulncheck\n\nTHE FINDINGS\n"), 0o644)).To(Succeed())
		}
		cmd := exec.Command("bash", "--noprofile", "--norc", "-eo", "pipefail", filepath.Join(work, "step.sh"))
		cmd.Dir = work
		cmd.Env = specEnv("STATUS="+status, "RUN_URL=https://example.com/run/1",
			"FINDINGS=.test-output/govulncheck-findings.md", "GITHUB_REPOSITORY=o/r", "GH_TOKEN=x",
			"STUB_GH_LOG="+ghLog, "STUB_WORK="+work, "STUB_ISSUES="+issuesJSON, "STUB_GRAPHQL="+graphql)
		out, err := cmd.CombinedOutput()
		Expect(err).NotTo(HaveOccurred(), string(out))
		src, err := os.ReadFile(ghLog)
		if errors.Is(err, os.ErrNotExist) {
			return string(out), nil
		}
		Expect(err).NotTo(HaveOccurred())
		return string(out), strings.Split(strings.TrimSpace(string(src)), "\n")
	}

	marker := "<!-- govulncheck-scheduled-scan -->"

	It("opens the issue, labelled ci and typed Bug, when there are findings and none is open", func() {
		out, calls := run("3", issues(map[int]string{5: "an unrelated issue"}, 9), "ok", true)
		Expect(out).To(ContainSubstring("Opened #77"))
		Expect(calls).To(ContainElement(MatchRegexp(`^issue create --repo o/r --title .* --label ci --body-file `)))
		Expect(calls).To(ContainElement(ContainSubstring("updateIssueIssueType")))
		Expect(calls).To(ContainElement(ContainSubstring("-f issue=ISSUE_ID -f type=BUG_ID")))
		body, err := os.ReadFile(filepath.Join(work, "body.md"))
		Expect(err).NotTo(HaveOccurred())
		Expect(string(body)).To(HavePrefix(marker + "\n"))
		Expect(string(body)).To(ContainSubstring("https://example.com/run/1"))
		Expect(string(body)).To(HaveSuffix("THE FINDINGS\n"))
	})

	It("still succeeds, with a warning, when it cannot set the type", func() {
		out, _ := run("3", issues(nil, 0), "fail", true)
		Expect(out).To(ContainSubstring("::warning::Opened #77, but could not set its type to Bug"))
	})

	// The pull request carries the marker too, and the issues API lists pull
	// requests as issues: only the issue may be taken.
	It("rewrites the open issue's body when there are findings", func() {
		out, calls := run("3", issues(map[int]string{5: "unrelated", 42: "x\n" + marker + "\ny"}, 9), "ok", true)
		Expect(out).To(ContainSubstring("Updated #42"))
		Expect(calls).To(ContainElement(HavePrefix("issue edit 42 --repo o/r --body-file ")))
		Expect(calls).NotTo(ContainElement(HavePrefix("issue create")))
		Expect(calls).NotTo(ContainElement(HavePrefix("issue close")))
	})

	It("comments on and closes the open issue when the scan is clean", func() {
		out, calls := run("0", issues(map[int]string{42: marker}, 0), "ok", false)
		Expect(out).To(ContainSubstring("Closed #42"))
		Expect(calls).To(ContainElement(HavePrefix("issue comment 42 --repo o/r --body The scheduled scan of `main` is clean again: https://example.com/run/1")))
		Expect(calls).To(ContainElement("issue close 42 --repo o/r"))
	})

	It("does nothing but look when the scan is clean and no issue is open", func() {
		_, calls := run("0", issues(map[int]string{5: "unrelated"}, 0), "ok", false)
		Expect(calls).To(HaveLen(1))
		Expect(calls[0]).To(HavePrefix("api repos/o/r/issues?state=open&labels=ci"))
	})

	It("leaves the issue alone when the scan failed with nothing to track", func() {
		out, calls := run("1", issues(map[int]string{42: marker}, 0), "ok", false)
		Expect(out).To(ContainSubstring("::warning::The scan failed without a finding to track (status 1)"))
		Expect(calls).To(HaveLen(1))
		Expect(calls[0]).To(HavePrefix("api repos/o/r/issues?state=open&labels=ci"))
	})
})

var _ = Describe("the vulnerability scans' wiring", func() {
	type step struct {
		Name string            `yaml:"name"`
		If   string            `yaml:"if"`
		Uses string            `yaml:"uses"`
		Run  string            `yaml:"run"`
		With map[string]string `yaml:"with"`
	}
	type workflow struct {
		On          map[string]any    `yaml:"on"`
		Permissions map[string]string `yaml:"permissions"`
		Jobs        map[string]struct {
			Name        string            `yaml:"name"`
			If          string            `yaml:"if"`
			Permissions map[string]string `yaml:"permissions"`
			Steps       []step            `yaml:"steps"`
		} `yaml:"jobs"`
	}
	load := func(path string) workflow {
		GinkgoHelper()
		src, err := os.ReadFile(path)
		Expect(err).NotTo(HaveOccurred())
		var w workflow
		Expect(yaml.Unmarshal(src, &w)).To(Succeed())
		return w
	}

	// The job's name is what CI success and any ruleset know it by. A pull
	// request compares with its merge commit's first parent, which needs the
	// parents fetched; anything else runs the full scan.
	It("compares a pull request with its base, and scans everything else in full", func() {
		job := load(filepath.Join(".github", "workflows", "ci.yml")).Jobs["vulncheck"]
		Expect(job.Name).To(Equal("Vulnerability scan (govulncheck)"))
		Expect(job.Steps[0].With).To(HaveKeyWithValue("fetch-depth", "2"))
		var since, full []step
		for _, st := range job.Steps {
			switch {
			case strings.Contains(st.Run, "mage dev:vulncheckSince"):
				since = append(since, st)
			case strings.Contains(st.Run, "mage dev:vulncheck"):
				full = append(full, st)
			}
		}
		Expect(since).To(HaveLen(1))
		Expect(since[0].Run).To(Equal("mage dev:vulncheckSince HEAD^1"))
		Expect(since[0].If).To(Equal("github.event_name == 'pull_request'"))
		Expect(full).To(HaveLen(1))
		Expect(full[0].If).To(Equal("github.event_name != 'pull_request'"))
	})

	It("scans main daily, granting issues: write to that job alone", func() {
		w := load(filepath.Join(".github", "workflows", "vulncheck-schedule.yml"))
		Expect(w.On).To(HaveKey("schedule"))
		Expect(w.Permissions).To(Equal(map[string]string{"contents": "read"}))
		Expect(w.Jobs).To(HaveLen(1))
		for _, job := range w.Jobs {
			Expect(job.If).To(Equal("github.ref == 'refs/heads/main'"))
			Expect(job.Permissions).To(Equal(map[string]string{"contents": "read", "issues": "write"}))
			var runs []string
			for _, st := range job.Steps {
				runs = append(runs, st.Run)
			}
			Expect(runs).To(ContainElement(ContainSubstring("mage dev:vulncheck\n")))
		}
	})

	// The issue step has no if:, so it runs after a failed scan only because
	// the scan step records the status rather than failing; the last step is
	// what turns the run red again. Run the shipped scan step against a stub
	// mage, and pin how the status travels.
	It("records the scan's status for the issue step, and fails the run on it last", func() {
		src, err := os.ReadFile(filepath.Join(".github", "workflows", "vulncheck-schedule.yml"))
		Expect(err).NotTo(HaveOccurred())
		var w struct {
			Jobs map[string]struct {
				Steps []struct {
					ID   string            `yaml:"id"`
					Name string            `yaml:"name"`
					If   string            `yaml:"if"`
					Run  string            `yaml:"run"`
					Env  map[string]string `yaml:"env"`
				} `yaml:"steps"`
			} `yaml:"jobs"`
		}
		Expect(yaml.Unmarshal(src, &w)).To(Succeed())
		Expect(w.Jobs).To(HaveLen(1))
		for _, job := range w.Jobs {
			scan, issue, fail := -1, -1, -1
			for i, st := range job.Steps {
				switch {
				case st.ID == "scan":
					scan = i
				case st.Name == "Open, update or close the tracking issue":
					issue = i
				case st.Name == "Fail when the scan failed":
					fail = i
				}
			}
			Expect([]int{scan, issue, fail}).To(Equal([]int{scan, scan + 1, scan + 2}))
			Expect(scan).To(BeNumerically(">=", 0))
			Expect(job.Steps[issue].If).To(BeEmpty())
			Expect(job.Steps[issue].Env).To(HaveKeyWithValue("STATUS", "${{ steps.scan.outputs.status }}"))
			Expect(job.Steps[fail].If).To(Equal("steps.scan.outputs.status != '0'"))
			Expect(job.Steps[fail].Env).To(HaveKeyWithValue("STATUS", "${{ steps.scan.outputs.status }}"))
			Expect(strings.TrimSpace(job.Steps[fail].Run)).To(Equal(`exit "$STATUS"`))

			for _, status := range []string{"0", "1", "3"} {
				bin := GinkgoT().TempDir()
				Expect(os.WriteFile(filepath.Join(bin, "mage"), []byte("#!/bin/sh\nexit "+status+"\n"), 0o755)).To(Succeed())
				output := filepath.Join(GinkgoT().TempDir(), "output")
				script := filepath.Join(GinkgoT().TempDir(), "scan.sh")
				Expect(os.WriteFile(script, []byte(job.Steps[scan].Run), 0o644)).To(Succeed())
				cmd := exec.Command("bash", "--noprofile", "--norc", "-eo", "pipefail", script)
				cmd.Env = specEnv("PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"), "GITHUB_OUTPUT="+output)
				out, err := cmd.CombinedOutput()
				Expect(err).NotTo(HaveOccurred(), "the scan step must not fail on status %s: %s", status, out)
				recorded, err := os.ReadFile(output)
				Expect(err).NotTo(HaveOccurred())
				Expect(string(recorded)).To(Equal("status=" + status + "\n"))
			}
		}
	})

	// After the check-run lookup, so a tag that fails the cheap checks is not
	// scanned at all.
	It("runs a fresh full scan in the release tag gate, after the check-run lookup", func() {
		src, err := os.ReadFile(filepath.Join(".github", "actions", "verify-release-tag", "action.yml"))
		Expect(err).NotTo(HaveOccurred())
		var action struct {
			Runs struct {
				Steps []step `yaml:"steps"`
			} `yaml:"runs"`
		}
		Expect(yaml.Unmarshal(src, &action)).To(Succeed())
		lookup, scan := -1, -1
		for i, st := range action.Runs.Steps {
			if strings.Contains(st.Run, "/check-runs") {
				lookup = i
			}
			if strings.TrimSpace(st.Run) == "mage dev:vulncheck" {
				scan = i
			}
		}
		Expect(lookup).To(BeNumerically(">=", 0))
		Expect(scan).To(BeNumerically(">", lookup))
	})
})
