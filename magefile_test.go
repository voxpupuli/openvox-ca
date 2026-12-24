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
	"compress/gzip"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	"github.com/sassoftware/go-rpmutils"
	yaml "go.yaml.in/yaml/v3"

	"github.com/voxpupuli/vx-cadno/internal/config"
	"github.com/voxpupuli/vx-cadno/internal/version"
)

var _ = Describe("releaseVersion", func() {
	// go test runs with the package directory (the repository root) as the
	// working directory, so the real internal/version/version.go is read:
	// this pins the textual parse against the actual constant, catching any
	// reformatting of the Version line that would break the workflows' and
	// hook's sed-based parsers of the same shape.
	It("round-trips the real Version constant", func() {
		ver, err := releaseVersion()
		Expect(err).NotTo(HaveOccurred())
		Expect(ver).To(Equal(version.Version))
	})
})

var _ = Describe("bareSemverRe", func() {
	DescribeTable("accepts bare semver with optional pre-release suffix",
		func(v string) { Expect(bareSemverRe.MatchString(v)).To(BeTrue()) },
		Entry("release", "0.9.0"),
		Entry("release candidate", "0.9.0-rc1"),
		Entry("development version", "0.10.0-dev"),
		Entry("dotted pre-release", "1.2.3-alpha.1"),
	)

	DescribeTable("rejects anything else",
		func(v string) { Expect(bareSemverRe.MatchString(v)).To(BeFalse()) },
		Entry("v prefix", "v0.9.0"),
		Entry("two components", "0.9"),
		Entry("four components", "0.9.0.1"),
		Entry("empty", ""),
		Entry("trailing space", "0.9.0 "),
		Entry("bare suffix", "-rc1"),
	)
})

var _ = Describe("fipsCrossCC", func() {
	// The CC environment variable changes the result, so pin it to unset for
	// each spec and restore whatever the caller had afterwards.
	BeforeEach(func() {
		if orig, ok := os.LookupEnv("CC"); ok {
			Expect(os.Unsetenv("CC")).To(Succeed())
			DeferCleanup(os.Setenv, "CC", orig)
		}
	})

	It("returns empty when CC is already set in the environment", func() {
		Expect(os.Setenv("CC", "clang")).To(Succeed())
		DeferCleanup(os.Unsetenv, "CC")
		Expect(fipsCrossCC("arm64")).To(BeEmpty())
	})

	It("returns empty for an unknown architecture", func() {
		Expect(fipsCrossCC("riscv64")).To(BeEmpty())
	})

	// Pin the exact cross-compiler names: CI only ever builds each FIPS
	// variant natively, so a wrong name here would otherwise go undetected
	// until someone cross-builds locally.
	DescribeTable("maps cross architectures to the GNU cross compilers",
		func(goarch, cc string) {
			if runtime.GOOS == "linux" && runtime.GOARCH == goarch {
				Skip("native on this host: covered by the native-build spec")
			}
			Expect(fipsCrossCC(goarch)).To(Equal(cc))
		},
		Entry("amd64", "amd64", "x86_64-linux-gnu-gcc"),
		Entry("arm64", "arm64", "aarch64-linux-gnu-gcc"),
	)

	It("returns empty for a native Linux build", func() {
		if runtime.GOOS != "linux" {
			Skip("native FIPS builds only exist on Linux")
		}
		Expect(fipsCrossCC(runtime.GOARCH)).To(BeEmpty())
	})
})

var _ = Describe("repoSlugFromURL", func() {
	DescribeTable("derives owner/repo",
		func(url, want string) {
			slug, err := repoSlugFromURL(url)
			Expect(err).NotTo(HaveOccurred())
			Expect(slug).To(Equal(want))
		},
		Entry("SSH scp-like", "git@github.com:voxpupuli/openvox-ca.git", "voxpupuli/openvox-ca"),
		Entry("SSH scp-like without .git", "git@github.com:bootc/openvox-ca", "bootc/openvox-ca"),
		Entry("HTTPS", "https://github.com/voxpupuli/openvox-ca.git", "voxpupuli/openvox-ca"),
		Entry("HTTPS without .git", "https://github.com/voxpupuli/openvox-ca", "voxpupuli/openvox-ca"),
		Entry("ssh scheme", "ssh://git@github.com/owner/repo.git", "owner/repo"),
	)

	It("rejects a URL it cannot parse", func() {
		_, err := repoSlugFromURL("not-a-url")
		Expect(err).To(MatchError(ContainSubstring("could not derive owner/repo")))
	})
})

// Test.Mixin refuses to run while any mixin/tests*.yaml has no rendering, so a
// promtool suite cannot sit outside the run with CI green. The shipped files
// are checked by that refusal itself, in CI's mixin job; this pins the helper.
var _ = Describe("unwiredMixinSuites", func() {
	It("reports a tests file no rendering runs", func() {
		suites := []string{"mixin/tests.yaml", "mixin/tests-floor.yaml", "mixin/tests-orphan.yaml"}
		Expect(unwiredMixinSuites(suites, mixinRenderings)).To(Equal([]string{"mixin/tests-orphan.yaml"}))
	})
})

// Test.Mixin holds every rule of every rendering to that rendering's selector,
// because the promtool suites reach only the rules they name. The rendered
// rules are checked by Test.Mixin itself, in CI's mixin job; this pins the
// check, with rules shaped as the mixin renders them.
var _ = Describe("mixinSelectorProblems", func() {
	const selector = `job="pki/vx-cadno"`
	rules := func(exprs ...string) []byte {
		var b strings.Builder
		b.WriteString("groups:\n- name: g\n  rules:\n")
		for i, e := range exprs {
			fmt.Fprintf(&b, "  - alert: A%d\n    expr: %q\n    annotations:\n      description: \"vx_cadno_crl_number is stale\"\n", i, e)
		}
		return []byte(b.String())
	}

	It("accepts rules whose every series opens its matcher with the selector", func() {
		problems, err := mixinSelectorProblems(rules(
			`time() - vx_cadno_crl_next_update_timestamp_seconds{job="pki/vx-cadno"} > 0`,
			`sum by (job) (increase(vx_cadno_crl_sync_failures_total{job="pki/vx-cadno",reason="x"}[10m])) > 0`,
		), selector)
		Expect(err).NotTo(HaveOccurred())
		Expect(problems).To(BeEmpty(), "the annotation names a series in prose, and is not an expression")
	})

	DescribeTable("names the rule that does not select the configured job",
		func(expr, want string) {
			problems, err := mixinSelectorProblems(rules(
				`vx_cadno_ca_ready{job="pki/vx-cadno"} == 0`, expr), selector)
			Expect(err).NotTo(HaveOccurred())
			Expect(problems).To(Equal([]string{want}))
		},
		Entry("the default job hard-coded",
			`vx_cadno_crl_number{job="vx-cadno"} < 1`,
			`A1: vx_cadno_crl_number does not select job="pki/vx-cadno"`),
		Entry("no matcher at all",
			`absent(vx_cadno_collector_scrape_success)`,
			`A1: vx_cadno_collector_scrape_success does not select job="pki/vx-cadno"`),
		Entry("the selector after another label",
			`vx_cadno_crl_number{reason="x",job="pki/vx-cadno"} < 1`,
			`A1: vx_cadno_crl_number does not select job="pki/vx-cadno"`),
		Entry("the second series of an expression",
			`vx_cadno_crl_number{job="pki/vx-cadno"} > vx_cadno_crl_cached_number`,
			`A1: vx_cadno_crl_cached_number does not select job="pki/vx-cadno"`),
	)

	It("refuses a rendering whose expressions name no series, rather than passing it", func() {
		_, err := mixinSelectorProblems(rules(`vector(1)`), selector)
		Expect(err).To(MatchError(ContainSubstring("no rule expression names a vx_cadno_ series")))
	})
})

// tests-selector.yaml and Test.Mixin both say the selector rendering uses the
// override mixin/README.md shows, and nothing else ties the two copies of it.
var _ = Describe("the mixin's selector rendering", func() {
	It("configures the vxCadnoSelector mixin/README.md shows", func() {
		readme, err := os.ReadFile("mixin/README.md")
		Expect(err).NotTo(HaveOccurred())
		shown := regexp.MustCompile(`(?m)^\s*vxCadnoSelector: '([^']+)',$`).FindAllSubmatch(readme, -1)
		Expect(shown).To(HaveLen(1), "mixin/README.md should show one vxCadnoSelector override")

		var selectorRendering *mixinRendering
		for i := range mixinRenderings {
			if mixinRenderings[i].tests == "tests-selector.yaml" {
				selectorRendering = &mixinRenderings[i]
			}
		}
		Expect(selectorRendering).NotTo(BeNil())
		Expect(selectorRendering.selector).To(Equal(string(shown[0][1])))
		Expect(selectorRendering.override).To(ContainSubstring("vxCadnoSelector: '" + selectorRendering.selector + "'"))
		Expect(selectorRendering.selector).NotTo(Equal(mixinDefaultSelector),
			"the selector rendering exists to differ from the default")
	})

	It("holds the default renderings to the default config.libsonnet ships", func() {
		config, err := os.ReadFile("mixin/config.libsonnet")
		Expect(err).NotTo(HaveOccurred())
		Expect(string(config)).To(ContainSubstring("vxCadnoSelector: '" + mixinDefaultSelector + "',"))
	})
})

var _ = Describe("distVariants", func() {
	It("defines the four release variants with coherent build environments", func() {
		variants := distVariants()
		Expect(variants).To(HaveLen(4))

		names := map[string]bool{}
		for _, v := range variants {
			Expect(names).NotTo(HaveKey(v.name), "duplicate variant name")
			names[v.name] = true

			Expect(v.name).To(MatchRegexp(`^linux_(amd64|arm64)(_fips)?$`))
			Expect(v.env["GOOS"]).To(Equal("linux"))
			Expect(v.name).To(ContainSubstring(v.env["GOARCH"]))

			if _, fips := v.env["GOEXPERIMENT"]; fips {
				Expect(v.name).To(HaveSuffix("_fips"))
				Expect(v.env["GOEXPERIMENT"]).To(Equal("boringcrypto"))
				Expect(v.env["CGO_ENABLED"]).To(Equal("1"))
			} else {
				Expect(v.name).NotTo(HaveSuffix("_fips"))
				Expect(v.env["CGO_ENABLED"]).To(Equal("0"))
			}
		}
	})

	// Which variants are packaged is a decision, not an implementation
	// detail: release.yml's package counts are derived from it, and the FIPS
	// exclusion is the reason those counts are two rather than four. Asserted
	// by name so that packaging a FIPS variant is a deliberate edit to this
	// spec rather than something that slips through as a count changing.
	It("packages the two pure-Go variants and neither FIPS variant", func() {
		packaged := map[string]bool{}
		for _, v := range distVariants() {
			packaged[v.name] = v.packaged
		}
		Expect(packaged).To(Equal(map[string]bool{
			"linux_amd64":      true,
			"linux_arm64":      true,
			"linux_amd64_fips": false,
			"linux_arm64_fips": false,
		}))
	})
})

var _ = Describe("packagedDistVariants", func() {
	// Asserted against a literal, not against a second copy of the function's
	// own filter. Building `want` with the same "range distVariants(), keep
	// .packaged" loop could only fail if the two copies diverged, and a bug
	// common to both -- the filter inverted, say -- would pass.
	It("returns exactly the two packaged variants, by name", func() {
		var got []string
		for _, v := range packagedDistVariants() {
			Expect(v.packaged).To(BeTrue(), "returned an unpackaged variant")
			got = append(got, v.name)
		}
		Expect(got).To(Equal([]string{"linux_amd64", "linux_arm64"}))
	})
})

var _ = Describe("workflowRunScripts", func() {
	// Both error branches were unreachable from any spec before this: every
	// fixture called it with "release" (always present, always carrying run
	// steps) or "" (never empty for the same reason), so the messages could
	// have said anything.
	src := []byte(`
jobs:
  build:
    steps:
      - run: mage build:dist
  actionsOnly:
    steps:
      - uses: actions/checkout@0000000000000000000000000000000000000000
`)

	It("returns one job's run steps", func() {
		Expect(workflowRunScripts(src, "build")).To(Equal("mage build:dist\n"))
	})

	It("names the job it could not find", func() {
		_, err := workflowRunScripts(src, "nope")
		Expect(err).To(MatchError(ContainSubstring(`job "nope" not found`)))
	})

	// A step that is purely `uses:` has an empty Run, and splitting "" yields
	// one empty line -- so counting written bytes rather than run steps made
	// this branch fire only for a job with no steps at all, which workflow
	// YAML does not produce.
	It("reports a job whose steps are all uses:", func() {
		_, err := workflowRunScripts(src, "actionsOnly")
		Expect(err).To(MatchError(ContainSubstring(`job "actionsOnly" has no run: steps`)))
	})

	It("does not say `job \"\"` when asked for every job", func() {
		_, err := workflowRunScripts([]byte("jobs:\n  a:\n    steps:\n      - uses: x\n"), "")
		Expect(err).To(MatchError(ContainSubstring("no job in the workflow has no run: steps")))
	})
})

var _ = Describe("withoutCommentLines", func() {
	It("drops whole-line comments at any indentation", func() {
		src := []byte("keep *.deb\n# drop *.rpm\n      # drop *.rpm too\nkeep *.rpm\n")
		Expect(string(withoutCommentLines(src))).To(Equal("keep *.deb\nkeep *.rpm\n"))
	})

	It("returns a comment-free input unchanged", func() {
		src := []byte("keep *.deb\nkeep *.rpm\n")
		Expect(withoutCommentLines(src)).To(Equal(src))
	})

	// The stated KNOWN LIMIT, asserted rather than only described. Recording
	// it as a spec is what stops a later reader assuming the stripping is
	// thorough, and what makes closing the limit a deliberate change to this
	// expectation rather than a silent widening.
	It("keeps a trailing comment after code, which is the limit it documents", func() {
		src := []byte("sha256sum -- *.deb  # and *.rpm\n")
		Expect(string(withoutCommentLines(src))).To(ContainSubstring("# and *.rpm"))
	})
})

var _ = Describe("packageExtensions", func() {
	// Two specs, because they pin different things and only one of them can
	// tell a derivation from a literal. Asserting `[".deb", ".rpm"]` against
	// the real packageFormats is satisfied just as well by a function that
	// returns that slice outright, so on its own it would leave the property
	// its comment claims to protect completely untested.
	It("follows packageFormats rather than restating it", func() {
		original := packageFormats
		DeferCleanup(func() { packageFormats = original })

		packageFormats = []string{"deb", "rpm", "apk"}
		Expect(packageExtensions()).To(Equal([]string{".deb", ".rpm", ".apk"}))

		packageFormats = []string{"rpm"}
		Expect(packageExtensions()).To(Equal([]string{".rpm"}))
	})

	// And a plain regression anchor on today's value. Not a derivation check
	// -- that is the spec above -- but the thing that makes adding a format a
	// deliberate edit here rather than a number quietly changing in
	// release.yml's gate.
	It("is deb and rpm today", func() {
		Expect(packageFormats).To(Equal([]string{"deb", "rpm"}))
		Expect(packageExtensions()).To(Equal([]string{".deb", ".rpm"}))
	})
})

var _ = Describe("release archive contents", func() {
	// These replace a CI job that built all four variants, unpacked each
	// tarball and grepped `tar -tvz` for the entries and their modes. The
	// properties it checked are properties of the manifest and of the archive
	// writer, neither of which needs a release build to exercise.
	Describe("distArchiveFiles", func() {
		files := distArchiveFiles([]string{"vx-cadno", "vx-cadno-ctl"})

		It("ships both binaries executable and the unit not", func() {
			Expect(files).To(Equal([]archiveEntry{
				{name: "vx-cadno", mode: 0755},
				{name: "vx-cadno-ctl", mode: 0755},
				{name: "vx-cadno.service", mode: 0644},
			}))
		})

		It("names a unit that is actually in the repository", func() {
			// The manifest names a file that is copied in at build time; a
			// rename under packaging/ would otherwise break nothing until a
			// tag is pushed, at which point the tag exists and no artefacts do.
			Expect(filepath.Join("packaging", "systemd", distUnitFile)).To(BeAnExistingFile())
		})
	})

	Describe("createTarGz", func() {
		It("writes each entry with the mode the manifest asked for", func() {
			// Not the mode of the staged file: the release must extract the
			// same way whatever umask it was built under.
			srcDir := GinkgoT().TempDir()
			for _, name := range []string{"vx-cadno", "vx-cadno.service"} {
				Expect(os.WriteFile(filepath.Join(srcDir, name), []byte(name), 0600)).To(Succeed())
			}
			archive := filepath.Join(GinkgoT().TempDir(), "out.tar.gz")

			Expect(createTarGz(archive, srcDir, []archiveEntry{
				{name: "vx-cadno", mode: 0755},
				{name: "vx-cadno.service", mode: 0644},
			})).To(Succeed())

			Expect(tarEntries(archive)).To(Equal(map[string]tarEntry{
				"vx-cadno":         {mode: 0755, body: "vx-cadno"},
				"vx-cadno.service": {mode: 0644, body: "vx-cadno.service"},
			}))
		})

		It("reports a source file that is not there", func() {
			archive := filepath.Join(GinkgoT().TempDir(), "out.tar.gz")
			err := createTarGz(archive, GinkgoT().TempDir(), []archiveEntry{{name: "absent", mode: 0755}})
			Expect(err).To(MatchError(os.ErrNotExist))
		})
	})
})

// tarEntry is one unpacked archive member: the mode it would extract as and
// its contents.
type tarEntry struct {
	mode int64
	body string
}

// tarEntries reads a gzipped tarball back into a name-keyed map, so a spec can
// assert the whole archive in one comparison rather than walking it.
func tarEntries(path string) map[string]tarEntry {
	GinkgoHelper()

	f, err := os.Open(path)
	Expect(err).NotTo(HaveOccurred())
	defer f.Close()

	gz, err := gzip.NewReader(f)
	Expect(err).NotTo(HaveOccurred())
	defer gz.Close()

	entries := map[string]tarEntry{}
	tr := tar.NewReader(gz)
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		Expect(err).NotTo(HaveOccurred())

		body, err := io.ReadAll(tr)
		Expect(err).NotTo(HaveOccurred())
		entries[hdr.Name] = tarEntry{mode: hdr.Mode, body: string(body)}
	}
	return entries
}

var _ = Describe("Release.Prepare", func() {
	// The bare-semver guard is Prepare's first statement, returning before
	// any git, gh, or filesystem side effect, so the rejection path is
	// hermetic — this pins both the wiring and that validation stays ahead
	// of the side effects.
	It("rejects a non-bare-semver version before any side effect", func() {
		err := Release{}.Prepare("v0.9.0")
		Expect(err).To(MatchError(ContainSubstring("is not bare semver")))
	})

	// gh pr create refuses an unknown --label only after Prepare has pushed
	// its branch, and a fork does not inherit skip-changelog, so Prepare checks
	// for the label first. This runs it against fakes: PATH holds nothing but
	// a git that records its calls and a gh that lists no labels, so no real
	// git or gh can run, and an inherited GIT_* environment has nothing to
	// reach.
	It("refuses, naming the remedy, before it fetches, branches or pushes when the label is missing", func() {
		bin := GinkgoT().TempDir()
		gitLog := filepath.Join(bin, "git.log")
		ghLog := filepath.Join(bin, "gh.log")
		Expect(os.WriteFile(filepath.Join(bin, "git"), []byte(`#!/bin/sh
printf '%s\n' "$*" >> '`+gitLog+`'
if [ "$1 $2" = "remote get-url" ]; then
	echo git@github.com:example/openvox-ca.git
fi
`), 0o755)).To(Succeed())
		Expect(os.WriteFile(filepath.Join(bin, "gh"), []byte(`#!/bin/sh
printf '%s\n' "$*" >> '`+ghLog+`'
`), 0o755)).To(Succeed())
		GinkgoT().Setenv("PATH", bin)
		GinkgoT().Setenv("VX_CADNO_RELEASE_REMOTE", "")
		GinkgoT().Setenv(oldEnvPrefix+"RELEASE_REMOTE", "")

		err := Release{}.Prepare("0.9.0")
		Expect(err).To(MatchError(ContainSubstring(
			"gh label create skip-changelog --repo example/openvox-ca")))

		gitCalls, err := os.ReadFile(gitLog)
		Expect(err).NotTo(HaveOccurred())
		Expect(strings.Split(strings.TrimSpace(string(gitCalls)), "\n")).To(Equal(
			[]string{"remote get-url origin", "status --porcelain"}))
		ghCalls, err := os.ReadFile(ghLog)
		Expect(err).NotTo(HaveOccurred())
		Expect(string(ghCalls)).To(HavePrefix("label list --repo example/openvox-ca "))
	})

	// The same fakes, with the remote a fork rehearsal names. Every other spec
	// leaves the variable empty, so a misspelt read would pass them all and
	// send the rehearsal to origin.
	It("prepares against the remote VX_CADNO_RELEASE_REMOTE names", func() {
		bin := GinkgoT().TempDir()
		gitLog := filepath.Join(bin, "git.log")
		ghLog := filepath.Join(bin, "gh.log")
		Expect(os.WriteFile(filepath.Join(bin, "git"), []byte(`#!/bin/sh
printf '%s\n' "$*" >> '`+gitLog+`'
case "$1 $2 $3" in
"remote get-url fork") echo git@github.com:someone/openvox-ca.git ;;
"remote get-url origin") echo git@github.com:example/openvox-ca.git ;;
esac
`), 0o755)).To(Succeed())
		Expect(os.WriteFile(filepath.Join(bin, "gh"), []byte(`#!/bin/sh
printf '%s\n' "$*" >> '`+ghLog+`'
`), 0o755)).To(Succeed())
		GinkgoT().Setenv("PATH", bin)
		GinkgoT().Setenv("VX_CADNO_RELEASE_REMOTE", "fork")
		GinkgoT().Setenv(oldEnvPrefix+"RELEASE_REMOTE", "")

		err := Release{}.Prepare("0.9.0")
		Expect(err).To(MatchError(ContainSubstring(
			"gh label create skip-changelog --repo someone/openvox-ca")))

		gitCalls, err := os.ReadFile(gitLog)
		Expect(err).NotTo(HaveOccurred())
		Expect(strings.Split(strings.TrimSpace(string(gitCalls)), "\n")).To(Equal(
			[]string{"remote get-url fork", "status --porcelain"}))
		ghCalls, err := os.ReadFile(ghLog)
		Expect(err).NotTo(HaveOccurred())
		Expect(string(ghCalls)).To(HavePrefix("label list --repo someone/openvox-ca "))
	})

	// Ignored, the old name would send a fork rehearsal to origin.
	It("refuses the remote under its old name before it runs git", func() {
		bin := GinkgoT().TempDir()
		gitLog := filepath.Join(bin, "git.log")
		Expect(os.WriteFile(filepath.Join(bin, "git"), []byte("#!/bin/sh\nprintf '%s\\n' \"$*\" >> '"+gitLog+"'\n"),
			0o755)).To(Succeed())
		GinkgoT().Setenv("PATH", bin)
		GinkgoT().Setenv(oldEnvPrefix+"RELEASE_REMOTE", "fork")

		Expect(Release{}.Prepare("0.9.0")).To(MatchError(ContainSubstring("renamed it to VX_CADNO_RELEASE_REMOTE")))
		Expect(gitLog).NotTo(BeAnExistingFile())
	})
})

var _ = Describe("Build.DistVariant", func() {
	It("rejects an unknown variant before building anything", func() {
		err := Build{}.DistVariant("nonsense")
		Expect(err).To(MatchError(ContainSubstring(`unknown dist variant "nonsense"`)))
		Expect(err).To(MatchError(ContainSubstring("linux_arm64_fips")), "error should list the known variants")
	})
})

// vulncheckConfig is the config message govulncheck -format json opens a
// symbol-level scan with, as v1.10.0 writes it.
const vulncheckConfig = `{"config":{"protocol_version":"v1.0.0","scanner_name":"govulncheck",` +
	`"scanner_version":"v1.10.0","db":"https://vuln.go.dev","go_version":"go1.27.4",` +
	`"scan_level":"symbol","scan_mode":"source"}}`

// vulncheckReachable is a stream reporting id as reachable: an osv message,
// then the module-, package- and symbol-level findings govulncheck writes in
// that order, the last with a three-frame trace from this module's entry
// point to the vulnerable function.
func vulncheckReachable(id string) string {
	return vulncheckConfig + "\n" +
		`{"osv":{"id":"` + id + `","summary":"Summary of ` + id + `"}}` + "\n" +
		`{"finding":{"osv":"` + id + `","fixed_version":"v1.2.4","trace":[{"module":"example.com/vuln","version":"v1.2.3"}]}}` + "\n" +
		`{"finding":{"osv":"` + id + `","fixed_version":"v1.2.4","trace":[{"module":"example.com/vuln","version":"v1.2.3","package":"example.com/vuln/pkg"}]}}` + "\n" +
		`{"finding":{"osv":"` + id + `","fixed_version":"v1.2.4","trace":[` +
		`{"module":"example.com/vuln","version":"v1.2.3","package":"example.com/vuln/pkg","function":"Read","receiver":"*Reader","position":{"filename":"reader.go","line":10,"column":1}},` +
		`{"module":"example.com/mid","version":"v0.1.0","package":"example.com/mid/deb","function":"init","position":{"filename":"deb/deb.go","line":24,"column":2}},` +
		`{"module":"github.com/voxpupuli/vx-cadno","package":"github.com/voxpupuli/vx-cadno","function":"init","position":{"filename":"magefile.go","line":49,"column":2}}]}}` + "\n"
}

// vulncheckImported is a stream reporting id as imported but not called.
func vulncheckImported(id string) string {
	return vulncheckConfig + "\n" +
		`{"finding":{"osv":"` + id + `","trace":[{"module":"example.com/vuln","version":"v1.2.3"}]}}` + "\n" +
		`{"finding":{"osv":"` + id + `","trace":[{"module":"example.com/vuln","version":"v1.2.3","package":"example.com/vuln/pkg"}]}}` + "\n"
}

// vulncheckRequired is a stream reporting id as a required module only.
func vulncheckRequired(id string) string {
	return vulncheckConfig + "\n" +
		`{"finding":{"osv":"` + id + `","trace":[{"module":"example.com/vuln","version":"v1.2.3"}]}}` + "\n"
}

var _ = Describe("Dev.Vulncheck", func() {
	// CI's vulnerability gate is this target, so a skip here would be a gate
	// that passes having scanned nothing. The lookup is the target's first
	// statement, so an empty PATH reaches it before any scan or file write.
	It("fails, naming the pinned install, when govulncheck is not on PATH", func() {
		GinkgoT().Setenv("PATH", GinkgoT().TempDir())
		Expect(Dev{}.Vulncheck()).To(MatchError(ContainSubstring(govulncheckInstall)))
	})

	// Driven through vulncheckWith, which is Vulncheck past the PATH lookup,
	// so the target's log goes to a temporary directory rather than over the
	// repository's .test-output/govulncheck.log, and a spec can supply its
	// own accepted list.
	Context("with a stub govulncheck on PATH", func() {
		var logPath, logDir, reportDir string

		// The stub records each call's build environment and arguments and
		// writes a marker to stderr. On stdout it writes the report the spec
		// left for that scan in reportDir, line by line, keeping a last line
		// that has no newline, named by GOARCH and CGO_ENABLED
		// (amd64-0 is linux_amd64, amd64-1 linux_amd64_fips, and "-" the
		// magefile, which keeps the host's blanked environment), or a clean
		// scan's config message when there is none. It exits 1, govulncheck's
		// status for a scan that failed, for the pure-Go release scan of each
		// architecture STUB_OPFAIL lists. PATH holds the stub alone, so no real
		// govulncheck can answer instead, and the stub uses shell builtins only.
		BeforeEach(func() {
			dir := GinkgoT().TempDir()
			logPath = filepath.Join(dir, "calls.log")
			logDir = GinkgoT().TempDir()
			reportDir = GinkgoT().TempDir()
			stub := "#!/bin/sh\n" +
				`printf '%s|%s|%s|%s|%s\n' "$GOOS" "$GOARCH" "$CGO_ENABLED" "$GOEXPERIMENT" "$*" >>"$STUB_LOG"` + "\n" +
				`echo stub-err >&2` + "\n" +
				`if [ -n "$GOARCH" ] && [ "$CGO_ENABLED" = 0 ]; then case " $STUB_OPFAIL " in *" $GOARCH "*) exit 1;; esac; fi` + "\n" +
				`report="$STUB_REPORTS/$GOARCH-$CGO_ENABLED.json"` + "\n" +
				`if [ -f "$report" ]; then while IFS= read -r line || [ -n "$line" ]; do printf '%s\n' "$line"; done <"$report"; ` +
				`else printf '%s\n' "$STUB_CLEAN"; fi` + "\n"
			Expect(os.WriteFile(filepath.Join(dir, "govulncheck"), []byte(stub), 0o755)).To(Succeed())
			GinkgoT().Setenv("PATH", dir)
			GinkgoT().Setenv("STUB_LOG", logPath)
			GinkgoT().Setenv("STUB_REPORTS", reportDir)
			GinkgoT().Setenv("STUB_CLEAN", vulncheckConfig)
			GinkgoT().Setenv("STUB_OPFAIL", "")
			// GITHUB_* too: under CI's own runner they are set, and change
			// what dev:vulncheck prints and where its summary goes.
			for _, name := range []string{"GOOS", "GOARCH", "CGO_ENABLED", "GOEXPERIMENT",
				"GITHUB_ACTIONS", "GITHUB_STEP_SUMMARY"} {
				GinkgoT().Setenv(name, "")
			}
		})

		// report leaves stream as the report of the scan keyed key.
		report := func(key, stream string) {
			Expect(os.WriteFile(filepath.Join(reportDir, key+".json"), []byte(stream), 0o644)).To(Succeed())
		}

		readLog := func() string {
			src, err := os.ReadFile(filepath.Join(logDir, "govulncheck.log"))
			Expect(err).NotTo(HaveOccurred())
			return string(src)
		}

		expectedCalls := func() []string {
			scans, _ := vulncheckScans(runtime.GOOS, runtime.GOARCH)
			var lines []string
			for _, sc := range scans {
				lines = append(lines, strings.Join([]string{sc.env["GOOS"], sc.env["GOARCH"],
					sc.env["CGO_ENABLED"], sc.env["GOEXPERIMENT"], strings.Join(sc.args, " ")}, "|"))
			}
			return lines
		}

		recordedCalls := func() []string {
			src, err := os.ReadFile(logPath)
			Expect(err).NotTo(HaveOccurred())
			return strings.Split(strings.TrimSuffix(string(src), "\n"), "\n")
		}

		// mageExitStatus is the status mage's generated main exits with for
		// err: it asserts ExitStatus on the error itself and does not unwrap.
		// mg.ExitStatus unwraps, so it would read 3 off a joined error that
		// mage itself exits 1 for -- the bug these specs exist to catch.
		mageExitStatus := func(err error) int {
			if c, ok := err.(interface{ ExitStatus() int }); ok {
				return c.ExitStatus()
			}
			return 1
		}

		It("runs every scan in its own environment and passes when none finds anything", func() {
			Expect(vulncheckWith(logDir, runtime.GOOS, runtime.GOARCH, nil)).To(Succeed())
			Expect(recordedCalls()).To(Equal(expectedCalls()))
		})

		// The log is where a reader finds the advisory IDs and which variants
		// this host left unscanned, so each scan's summary and its stderr have
		// to reach it, along with each skip.
		It("logs each scan it runs, its summary and stderr, and each variant it skips", func() {
			Expect(vulncheckWith(logDir, runtime.GOOS, runtime.GOARCH, nil)).To(Succeed())
			src := readLog()
			scans, skipped := vulncheckScans(runtime.GOOS, runtime.GOARCH)
			Expect(strings.Count(src, "No vulnerabilities found.\n")).To(Equal(len(scans)))
			Expect(strings.Count(src, "stub-err\n")).To(Equal(len(scans)))
			for _, sc := range scans {
				Expect(src).To(ContainSubstring("Running govulncheck over " + sc.what + "...\n"))
			}
			for _, name := range skipped {
				Expect(src).To(ContainSubstring("SKIP: the " + name + " release build "))
			}
		})

		// That status is the job's own, and docs/development/testing.md tells
		// a reader to triage a red job by it: 3 for a finding, 1 for anything
		// else.
		It("fails with status 3 on a reachable finding, naming the scan, and still runs the scans after it", func() {
			report("amd64-0", vulncheckReachable("GO-2099-0001"))
			err := vulncheckWith(logDir, runtime.GOOS, runtime.GOARCH, nil)
			Expect(mageExitStatus(err)).To(Equal(3))
			Expect(err).To(MatchError(ContainSubstring("the linux_amd64 release build: GO-2099-0001 is reachable")))
			Expect(err.Error()).NotTo(ContainSubstring("the linux_arm64 release build:"))
			Expect(err.Error()).NotTo(ContainSubstring("the magefile:"))
			Expect(recordedCalls()).To(Equal(expectedCalls()))
		})

		It("names every scan that finds something, not only the first", func() {
			report("amd64-0", vulncheckReachable("GO-2099-0001"))
			report("arm64-0", vulncheckReachable("GO-2099-0001"))
			err := vulncheckWith(logDir, runtime.GOOS, runtime.GOARCH, nil)
			Expect(err).To(MatchError(ContainSubstring("the linux_amd64 release build: GO-2099-0001 is reachable")))
			Expect(err).To(MatchError(ContainSubstring("the linux_arm64 release build: GO-2099-0001 is reachable")))
			Expect(err.Error()).NotTo(ContainSubstring("the magefile:"))
		})

		It("logs a reachable finding with its summary, versions and call path", func() {
			report("amd64-0", vulncheckReachable("GO-2099-0001"))
			Expect(vulncheckWith(logDir, runtime.GOOS, runtime.GOARCH, nil)).NotTo(Succeed())
			Expect(readLog()).To(ContainSubstring(
				"Reachable: the code calls the vulnerable symbol:\n" +
					"  GO-2099-0001  example.com/vuln@v1.2.3  fixed in: v1.2.4\n" +
					"    Summary of GO-2099-0001\n" +
					"    https://pkg.go.dev/vuln/GO-2099-0001\n" +
					"    magefile.go:49:2: vx-cadno.init calls deb.init, which calls pkg.Reader.Read\n" +
					"    FAILS: not accepted for this scan\n"))
		})

		// govulncheck writes module, package and symbol findings in that order,
		// but the summary must not depend on it: a symbol-level finding read
		// first still places the advisory under Reachable, with its call path.
		It("logs an advisory at the deepest level it reaches, whatever order the findings arrive in", func() {
			stream := vulncheckReachable("GO-2099-0001")
			lines := strings.Split(strings.TrimSuffix(stream, "\n"), "\n")
			// config, osv, then the symbol-level finding ahead of the other two
			reordered := []string{lines[0], lines[1], lines[4], lines[2], lines[3]}
			report("amd64-0", strings.Join(reordered, "\n")+"\n")
			Expect(vulncheckWith(logDir, runtime.GOOS, runtime.GOARCH, nil)).NotTo(Succeed())
			src := readLog()
			Expect(src).To(ContainSubstring("Reachable: the code calls the vulnerable symbol:\n" +
				"  GO-2099-0001  example.com/vuln@v1.2.3  fixed in: v1.2.4\n"))
			Expect(src).To(ContainSubstring(
				"    magefile.go:49:2: vx-cadno.init calls deb.init, which calls pkg.Reader.Read\n"))
			Expect(src).NotTo(ContainSubstring("Imported, not called"))
			Expect(src).NotTo(ContainSubstring("Required module only"))
		})

		It("exits 1 when a scan fails without finding anything", func() {
			GinkgoT().Setenv("STUB_OPFAIL", "arm64")
			err := vulncheckWith(logDir, runtime.GOOS, runtime.GOARCH, nil)
			Expect(mageExitStatus(err)).To(Equal(1))
			Expect(err).To(MatchError(ContainSubstring(
				`the linux_arm64 release build: running "govulncheck -format json ./..." failed with exit code 1`)))
		})

		// The finding is in the first scan and the other failure in a later
		// one, so a status taken from the last failing scan reads 1.
		It("exits 3 when one scan finds something and another fails otherwise", func() {
			report("amd64-0", vulncheckReachable("GO-2099-0001"))
			GinkgoT().Setenv("STUB_OPFAIL", "arm64")
			err := vulncheckWith(logDir, runtime.GOOS, runtime.GOARCH, nil)
			Expect(mageExitStatus(err)).To(Equal(3))
			Expect(err).To(MatchError(ContainSubstring("the linux_amd64 release build:")))
			Expect(err).To(MatchError(ContainSubstring("the linux_arm64 release build:")))
		})

		// A scan whose output cannot be read has checked nothing anyone can
		// see, so it fails rather than reading as clean.
		It("exits 1 when a scan's output is not govulncheck's JSON", func() {
			report("-", "not json\n")
			err := vulncheckWith(logDir, runtime.GOOS, runtime.GOARCH, nil)
			Expect(mageExitStatus(err)).To(Equal(1))
			Expect(err).To(MatchError(ContainSubstring("the magefile: reading govulncheck's JSON output:")))
		})

		// The output is otherwise only parsed, so without this the log would
		// name the parse error and not what govulncheck printed to cause it.
		// It stops mid-line, as a killed scan's would.
		It("logs what a scan printed when its output cannot be read", func() {
			report("-", "Scanning your code and 7 packages...")
			Expect(vulncheckWith(logDir, runtime.GOOS, runtime.GOARCH, nil)).NotTo(Succeed())
			Expect(readLog()).To(ContainSubstring("govulncheck printed:\nScanning your code and 7 packages...\n"))
		})

		It("cuts that output short, and says so, when it is long", func() {
			report("-", strings.Repeat("x", vulncheckOutputLimit+100)+"\n")
			Expect(vulncheckWith(logDir, runtime.GOOS, runtime.GOARCH, nil)).NotTo(Succeed())
			src := readLog()
			Expect(src).To(ContainSubstring("govulncheck printed:\n" + strings.Repeat("x", vulncheckOutputLimit) +
				"\n[cut at " + strconv.Itoa(vulncheckOutputLimit) + " bytes]\n"))
			Expect(src).NotTo(ContainSubstring(strings.Repeat("x", vulncheckOutputLimit+1)))
		})

		DescribeTable("lists a finding the code does not call without failing",
			func(stream, section string) {
				report("amd64-0", stream)
				Expect(vulncheckWith(logDir, runtime.GOOS, runtime.GOARCH, nil)).To(Succeed())
				Expect(readLog()).To(ContainSubstring(section + ":\n  GO-2099-0001  example.com/vuln@v1.2.3  fixed in: none\n"))
			},
			Entry("imported only", vulncheckImported("GO-2099-0001"), "Imported, not called (does not fail)"),
			Entry("a required module only", vulncheckRequired("GO-2099-0001"), "Required module only (does not fail)"),
		)

		Context("with an accepted finding", func() {
			accepted := []vulncheckAcceptance{{osv: "GO-2099-0001", target: "magefile", reason: "the stated reason"}}

			It("passes when the finding is reachable in its own target, logging why", func() {
				report("-", vulncheckReachable("GO-2099-0001"))
				Expect(vulncheckWith(logDir, runtime.GOOS, runtime.GOARCH, accepted)).To(Succeed())
				Expect(readLog()).To(ContainSubstring(
					"    magefile.go:49:2: vx-cadno.init calls deb.init, which calls pkg.Reader.Read\n" +
						"    ACCEPTED (vulncheckAccepted): the stated reason\n"))
			})

			// Accepting a finding in the build tooling must never accept it in
			// a shipped binary.
			It("still fails with status 3 on the same advisory in another target", func() {
				report("-", vulncheckReachable("GO-2099-0001"))
				report("amd64-0", vulncheckReachable("GO-2099-0001"))
				err := vulncheckWith(logDir, runtime.GOOS, runtime.GOARCH, accepted)
				Expect(mageExitStatus(err)).To(Equal(3))
				Expect(err).To(MatchError(ContainSubstring("the linux_amd64 release build: GO-2099-0001 is reachable")))
				Expect(err.Error()).NotTo(ContainSubstring("the magefile:"))
			})

			It("still fails with status 3 on another advisory in its own target", func() {
				report("-", vulncheckReachable("GO-2099-0001")+
					strings.TrimPrefix(vulncheckReachable("GO-2099-0002"), vulncheckConfig+"\n"))
				err := vulncheckWith(logDir, runtime.GOOS, runtime.GOARCH, accepted)
				Expect(mageExitStatus(err)).To(Equal(3))
				Expect(err).To(MatchError(ContainSubstring("the magefile: GO-2099-0002 is reachable")))
				Expect(err.Error()).NotTo(ContainSubstring("GO-2099-0001"))
			})

			// The list cannot rot: an entry whose finding has gone, or is no
			// longer reachable, fails until someone removes it. Not a finding,
			// so status 1.
			DescribeTable("fails with status 1 when the accepted finding is no longer reachable in its target",
				func(stream string) {
					report("-", stream)
					err := vulncheckWith(logDir, runtime.GOOS, runtime.GOARCH, accepted)
					Expect(mageExitStatus(err)).To(Equal(1))
					Expect(err).To(MatchError(ContainSubstring(`the magefile: GO-2099-0001 is accepted for "magefile" ` +
						"in vulncheckAccepted but no longer reachable there; remove the entry")))
				},
				Entry("gone altogether", vulncheckConfig+"\n"),
				Entry("imported only", vulncheckImported("GO-2099-0001")),
			)

			It("reports a stale advisory once, however many entries name it", func() {
				report("-", vulncheckConfig+"\n")
				twice := append(slices.Clone(accepted), accepted...)
				err := vulncheckWith(logDir, runtime.GOOS, runtime.GOARCH, twice)
				Expect(err).To(HaveOccurred())
				Expect(strings.Count(err.Error(), "GO-2099-0001 is accepted")).To(Equal(1))
			})

			// linux_arm64_fips cannot be loaded on a linux/amd64 host, so its
			// entry can be neither honoured nor found stale there.
			It("does not judge an entry for a target this host skips, and says so", func() {
				fips := []vulncheckAcceptance{{osv: "GO-2099-0001", target: "linux_arm64_fips", reason: "r"}}
				Expect(vulncheckWith(logDir, "linux", "amd64", fips)).To(Succeed())
				Expect(readLog()).To(ContainSubstring(
					"SKIP: GO-2099-0001, accepted for linux_arm64_fips, is not checked on this host\n"))
			})
		})
	})

	// vulncheckInto is what binds the reviewed list, and every spec above
	// supplies its own. So this one makes each real entry reachable in its own
	// target and drives vulncheckInto: dropping or swapping the list fails it.
	It("judges the scans against vulncheckAccepted", func() {
		dir := GinkgoT().TempDir()
		reportDir := GinkgoT().TempDir()
		stub := "#!/bin/sh\n" +
			`report="$STUB_REPORTS/$GOARCH-$CGO_ENABLED.json"` + "\n" +
			`if [ -f "$report" ]; then while IFS= read -r line || [ -n "$line" ]; do printf '%s\n' "$line"; done <"$report"; ` +
			`else printf '%s\n' "$STUB_CLEAN"; fi` + "\n"
		Expect(os.WriteFile(filepath.Join(dir, "govulncheck"), []byte(stub), 0o755)).To(Succeed())
		GinkgoT().Setenv("PATH", dir)
		GinkgoT().Setenv("STUB_REPORTS", reportDir)
		GinkgoT().Setenv("STUB_CLEAN", vulncheckConfig)
		// GITHUB_* too: under CI's own runner they are set, and change
		// what dev:vulncheck prints and where its summary goes.
		for _, name := range []string{"GOOS", "GOARCH", "CGO_ENABLED", "GOEXPERIMENT",
			"GITHUB_ACTIONS", "GITHUB_STEP_SUMMARY"} {
			GinkgoT().Setenv(name, "")
		}
		if len(vulncheckAccepted) == 0 {
			// An empty list has nothing of its own to bind, so stand one entry
			// in for this spec: what it pins is that vulncheckInto reads this
			// variable, whatever the variable holds today.
			saved := vulncheckAccepted
			vulncheckAccepted = []vulncheckAcceptance{{
				osv:    "GO-2099-0001",
				target: "magefile",
				reason: "a stand-in so the binding spec has an entry to judge",
			}}
			DeferCleanup(func() { vulncheckAccepted = saved })
		}

		scans, _ := vulncheckScans(runtime.GOOS, runtime.GOARCH)
		streams := map[string]string{}
		var judged []vulncheckAcceptance
		for _, a := range vulncheckAccepted {
			for _, sc := range scans {
				if sc.target != a.target {
					continue
				}
				key := sc.env["GOARCH"] + "-" + sc.env["CGO_ENABLED"]
				if streams[key] == "" {
					streams[key] = vulncheckConfig + "\n"
				}
				streams[key] += strings.TrimPrefix(vulncheckReachable(a.osv), vulncheckConfig+"\n")
				judged = append(judged, a)
			}
		}
		Expect(judged).NotTo(BeEmpty(), "no entry's target is scanned on this host")
		for key, stream := range streams {
			Expect(os.WriteFile(filepath.Join(reportDir, key+".json"), []byte(stream), 0o644)).To(Succeed())
		}

		logDir := GinkgoT().TempDir()
		Expect(vulncheckInto(logDir, runtime.GOOS, runtime.GOARCH)).To(Succeed())
		src, err := os.ReadFile(filepath.Join(logDir, "govulncheck.log"))
		Expect(err).NotTo(HaveOccurred())
		for _, a := range judged {
			Expect(string(src)).To(ContainSubstring("ACCEPTED (vulncheckAccepted): "+a.reason+"\n"), a.osv)
		}
	})

	// The hint is only worth printing if it installs what CI runs. Renovate
	// bumps every copy in one PR only while its manager matches each of them,
	// so check the copies and the manager together.
	It("names the version ci.yml installs, in every file renovate bumps", func() {
		renovateSrc, err := os.ReadFile("renovate.json")
		Expect(err).NotTo(HaveOccurred())
		var doc struct {
			CustomManagers []struct {
				DepNameTemplate     string   `json:"depNameTemplate"`
				ManagerFilePatterns []string `json:"managerFilePatterns"`
				MatchStrings        []string `json:"matchStrings"`
			} `json:"customManagers"`
		}
		Expect(json.Unmarshal(renovateSrc, &doc)).To(Succeed())

		var filePatterns, matchStrings []string
		for _, m := range doc.CustomManagers {
			if m.DepNameTemplate == "golang.org/x/vuln" {
				filePatterns = append(filePatterns, m.ManagerFilePatterns...)
				matchStrings = append(matchStrings, m.MatchStrings...)
			}
		}
		Expect(matchStrings).NotTo(BeEmpty(), "renovate must own the govulncheck pin")

		for _, path := range []string{filepath.Join(".github", "workflows", "ci.yml"),
			filepath.Join(".github", "workflows", "vulncheck-schedule.yml"),
			filepath.Join(".github", "actions", "verify-release-tag", "action.yml"),
			"magefile.go", "CONTRIBUTING.md"} {
			src, err := os.ReadFile(path)
			Expect(err).NotTo(HaveOccurred())
			Expect(string(src)).To(ContainSubstring(govulncheckInstall), "%s installs another govulncheck", path)

			covered := false
			for _, p := range filePatterns {
				re, err := regexp.Compile(strings.Trim(p, "/"))
				Expect(err).NotTo(HaveOccurred())
				covered = covered || re.MatchString(path)
			}
			Expect(covered).To(BeTrue(), "renovate's govulncheck manager does not read %s", path)
		}

		matched := false
		for _, ms := range matchStrings {
			re, err := regexp.Compile(ms)
			Expect(err).NotTo(HaveOccurred())
			matched = matched || re.MatchString(govulncheckInstall)
		}
		Expect(matched).To(BeTrue(), "renovate's govulncheck manager does not match %q", govulncheckInstall)
	})
})

var _ = Describe("vulncheckAccepted", func() {
	// An entry naming a target nothing scans would never apply and never be
	// found stale, so it would sit in the list unread.
	It("names an advisory, a scan target and a reason in every entry, each pair once", func() {
		targets := []string{"magefile"}
		for _, v := range distVariants() {
			targets = append(targets, v.name)
		}
		seen := map[[2]string]bool{}
		for _, a := range vulncheckAccepted {
			Expect(seen[[2]string{a.osv, a.target}]).To(BeFalse(), "%s is listed twice for %s", a.osv, a.target)
			seen[[2]string{a.osv, a.target}] = true
			Expect(a.osv).To(MatchRegexp(`^GO-\d{4}-\d{4,}$`))
			Expect(targets).To(ContainElement(a.target), a.osv)
			Expect(a.reason).NotTo(BeEmpty(), a.osv)
		}
	})
})

var _ = Describe("parseVulncheckJSON", func() {
	It("reads every finding and advisory summary in the stream", func() {
		rep, err := parseVulncheckJSON(strings.NewReader(vulncheckReachable("GO-2099-0001")))
		Expect(err).NotTo(HaveOccurred())
		Expect(rep.findings).To(HaveLen(3))
		Expect(rep.findings[2].reachable()).To(BeTrue())
		Expect(rep.findings[1].reachable()).To(BeFalse())
		Expect(rep.summaries).To(HaveKeyWithValue("GO-2099-0001", "Summary of GO-2099-0001"))
	})

	// Each of these would otherwise read as a scan that found nothing.
	DescribeTable("refuses a stream that is not a symbol-level scan it can read",
		func(stream, want string) {
			_, err := parseVulncheckJSON(strings.NewReader(stream))
			Expect(err).To(MatchError(ContainSubstring(want)))
		},
		Entry("empty", "", "has no config message"),
		Entry("not JSON", "Scanning your code...\n", "reading govulncheck's JSON output"),
		Entry("truncated", vulncheckConfig[:40], "reading govulncheck's JSON output"),
		Entry("findings with no config", strings.TrimPrefix(vulncheckReachable("GO-2099-0001"), vulncheckConfig+"\n"),
			"has no config message"),
		Entry("another protocol", strings.Replace(vulncheckConfig, `"v1.0.0"`, `"v2.0.0"`, 1), `protocol "v2.0.0"`),
		Entry("a package-level scan", strings.Replace(vulncheckConfig, `"symbol"`, `"package"`, 1), `"package"-level scan`),
		Entry("a finding with no trace", vulncheckConfig+"\n"+`{"finding":{"osv":"GO-2099-0001","trace":[]}}`,
			"a finding with no advisory or trace"),
		Entry("a finding with no advisory", vulncheckConfig+"\n"+
			`{"finding":{"trace":[{"module":"m","package":"m/p","function":"F"}]}}`,
			"a finding with no advisory or trace"),
	)
})

var _ = Describe("vulncheckScans", func() {
	scanned := func(scans []vulncheckScan) []string {
		var whats []string
		for _, sc := range scans {
			whats = append(whats, sc.what)
		}
		return whats
	}

	// The CI runner is linux/amd64, so the first entry is the coverage CI
	// gets. Each pure-Go variant is scanned everywhere; a cgo variant only on
	// a Linux host of its own architecture.
	DescribeTable("scans each release variant this host can load, and names the rest",
		func(hostOS, hostArch string, wantScanned, wantSkipped []string) {
			scans, skipped := vulncheckScans(hostOS, hostArch)
			Expect(scanned(scans)).To(Equal(wantScanned))
			Expect(skipped).To(Equal(wantSkipped))
		},
		Entry("on linux/amd64, as in CI", "linux", "amd64",
			[]string{"the linux_amd64 release build", "the linux_arm64 release build",
				"the linux_amd64_fips release build", "the magefile"},
			[]string{"linux_arm64_fips"}),
		Entry("on linux/arm64", "linux", "arm64",
			[]string{"the linux_amd64 release build", "the linux_arm64 release build",
				"the linux_arm64_fips release build", "the magefile"},
			[]string{"linux_amd64_fips"}),
		Entry("on darwin/arm64", "darwin", "arm64",
			[]string{"the linux_amd64 release build", "the linux_arm64 release build", "the magefile"},
			[]string{"linux_amd64_fips", "linux_arm64_fips"}),
	)

	// A scan that inherited the host's GOARCH would load the wrong files for
	// the variant it names, which is the gap scanning per variant closes. The
	// FIPS env is checked key by key: off a linux/amd64 host, distVariants
	// also gives it the cross compiler the variant builds with, which a scan
	// on the host this one asks about never has.
	It("loads each release variant under that variant's own build environment", func() {
		scans, _ := vulncheckScans("linux", "amd64")
		Expect(scans[1].env).To(Equal(map[string]string{"CGO_ENABLED": "0", "GOOS": "linux", "GOARCH": "arm64"}))
		Expect(scans[2].env).To(HaveKeyWithValue("GOOS", "linux"))
		Expect(scans[2].env).To(HaveKeyWithValue("GOARCH", "amd64"))
		Expect(scans[2].env).To(HaveKeyWithValue("CGO_ENABLED", "1"))
		Expect(scans[2].env).To(HaveKeyWithValue("GOEXPERIMENT", "boringcrypto"))
	})

	// An accepted finding matches by target, so each scan has to answer to
	// the name vulncheckAccepted uses for it.
	It("answers each scan to its variant's name, and the magefile to \"magefile\"", func() {
		scans, _ := vulncheckScans("linux", "amd64")
		var targets []string
		for _, sc := range scans {
			targets = append(targets, sc.target)
		}
		Expect(targets).To(Equal([]string{"linux_amd64", "linux_arm64", "linux_amd64_fips", "magefile"}))
	})

	// Pinned in full, because a scan whose pattern narrowed would still pass
	// in CI, scanning less under the same name. -format json is what lets a
	// finding be matched exactly; it carries every level of finding.
	It("scans the whole module for each release build and the magefile by its tag", func() {
		scans, _ := vulncheckScans("linux", "amd64")
		for _, sc := range scans[:len(scans)-1] {
			Expect(sc.args).To(Equal([]string{"-format", "json", "./..."}), sc.what)
		}
		Expect(scans[len(scans)-1].args).To(Equal([]string{"-format", "json", "-tags", "mage", "."}))
	})
})

var _ = Describe("workflowMatrixVariants", func() {
	yamlSrc := []byte(`
jobs:
  dist:
    strategy:
      matrix:
        include:
          - variant: linux_amd64
            runner: ubuntu-latest
          - variant: linux_arm64
            runner: ubuntu-24.04-arm
  other:
    runs-on: ubuntu-latest
`)

	It("extracts the variant names from a job's matrix include list", func() {
		names, err := workflowMatrixVariants(yamlSrc, "dist")
		Expect(err).NotTo(HaveOccurred())
		Expect(names).To(Equal([]string{"linux_amd64", "linux_arm64"}))
	})

	It("errors on a missing job", func() {
		_, err := workflowMatrixVariants(yamlSrc, "absent")
		Expect(err).To(MatchError(ContainSubstring(`"absent" not found`)))
	})

	It("errors on a job without variant matrix entries", func() {
		_, err := workflowMatrixVariants(yamlSrc, "other")
		Expect(err).To(MatchError(ContainSubstring("no matrix include entries")))
	})
})

var _ = Describe("shellVariantList", func() {
	It("extracts the loop's variant names", func() {
		names, err := shellVariantList([]byte(`for variant in linux_amd64 linux_arm64_fips; do`))
		Expect(err).NotTo(HaveOccurred())
		Expect(names).To(Equal([]string{"linux_amd64", "linux_arm64_fips"}))
	})

	It("errors when no loop is present", func() {
		_, err := shellVariantList([]byte("nothing here"))
		Expect(err).To(MatchError(ContainSubstring("no 'for variant in")))
	})
})

var _ = Describe("verifyReleaseJobConfinement", func() {
	// Against the real workflow: this is the check that the release job as it
	// actually stands runs no repository code.
	It("finds the real release job confined", func() {
		Expect(verifyReleaseJobConfinement()).To(Succeed())
	})

	// A purpose-built release job rather than the variant-list fixture. This
	// guard reads only that job, so its own fixture keeps these specs
	// independent of the packaging fixtures -- and it was folded into
	// verifyDistVariants before, which is how a failure about the signing
	// identity came to be reported under "Checking release variant lists".
	good := []byte(`
jobs:
  package:
    steps:
      - run: mage build:packages
  release:
    steps:
      - uses: actions/download-artifact@0000000000000000000000000000000000000000
      - run: |
          sha256sum -- *.tar.gz *.deb *.rpm > checksums.txt
      - uses: actions/attest@0000000000000000000000000000000000000000
      - run: |
          gh release create "${args[@]}" dist/checksums.txt
`)

	It("accepts a release job that runs no repository code", func() {
		Expect(verifyReleaseJobConfinementIn(good)).To(Succeed())
	})

	// The regex is deliberately broad over targets, so the shapes it must
	// catch are more than the bare `mage build:x` the first spec covered. A
	// change to the boundary class that stopped matching a mid-line or
	// flag-bearing invocation would otherwise pass the suite.
	DescribeTable("refuses any mage invocation in the signing job",
		func(line string) {
			bad := bytes.Replace(good, []byte("          sha256sum -- "),
				[]byte("          "+line+"\n          sha256sum -- "), 1)
			Expect(bad).NotTo(Equal(good), "the fixture must actually have changed")
			Expect(verifyReleaseJobConfinementIn(bad)).To(MatchError(
				And(ContainSubstring("release job runs mage"), ContainSubstring("id-token: write"))))
		},
		Entry("bare target", "mage build:packages"),
		Entry("mid-line after &&", "cd dist && mage build:dist"),
		Entry("with a flag", "mage -v build:dist"),
		Entry("in a command substitution", `targets="$(mage -l)"`),
		Entry("absolute path", "/usr/local/bin/mage build:dist"),
	)

	// Both edges of the boundary class. "mage " is a substring of "image " and
	// "damage "; and `go run mage.go` is the documented way to invoke a target
	// without the binary, which is not what this guard is about -- it refuses
	// repository code, and `go run` in that job would be caught by the same
	// rule under a different name if anyone added it.
	DescribeTable("does not mistake English or a dotted name for an invocation",
		func(line string) {
			ok := bytes.Replace(good, []byte("          sha256sum -- "),
				[]byte("          "+line+"\n          sha256sum -- "), 1)
			Expect(ok).NotTo(Equal(good))
			Expect(verifyReleaseJobConfinementIn(ok)).To(Succeed())
		},
		Entry("image", `echo "the image digest is pinned"`),
		Entry("damage", `echo "no damage done"`),
		Entry("homage", `echo "homage to the previous release"`),
		Entry("a dotted name", "echo mage.go"),
	)

	// Shell is one of two ways repository code enters a job, and the other is
	// the one release.yml already reaches for three times. A guard reading
	// only `run:` cannot see `uses: ./...`, so moving packaging behind a local
	// composite action -- the more idiomatic refactor here than inlining mage
	// -- would walk straight past it into the job holding id-token: write.
	It("refuses a local action", func() {
		bad := bytes.Replace(good, []byte("  release:\n    steps:\n"),
			[]byte("  release:\n    steps:\n      - uses: ./.github/actions/build-packages\n"), 1)
		Expect(verifyReleaseJobConfinementIn(bad)).To(MatchError(
			And(ContainSubstring("local action"), ContainSubstring("id-token: write"))))
	})

	// Refused one step further back: a checkout is what puts the code on disk
	// for a local action to run.
	It("refuses a checkout", func() {
		bad := bytes.Replace(good, []byte("  release:\n    steps:\n"),
			[]byte("  release:\n    steps:\n      - uses: actions/checkout@0000000000000000000000000000000000000000\n"), 1)
		Expect(verifyReleaseJobConfinementIn(bad)).To(MatchError(
			ContainSubstring("checks the repository out")))
	})

	// The guard names only what it refuses -- `./` actions and checkout -- and
	// accepts everything else, because third-party actions pinned by SHA are
	// what this job is built from. `good` already carries two, both from the
	// actions/ organisation, so it cannot tell that design from an allowlist
	// of the actions the job happens to use today. One from another
	// organisation can: an allowlist would refuse it.
	It("accepts a third-party action it has not seen before, pinned by SHA", func() {
		ok := bytes.Replace(good, []byte("      - uses: actions/attest@"),
			[]byte("      - uses: sigstore/cosign-installer@0000000000000000000000000000000000000000\n"+
				"      - uses: actions/attest@"), 1)
		Expect(ok).NotTo(Equal(good), "the fixture must actually have changed")
		Expect(verifyReleaseJobConfinementIn(ok)).To(Succeed())
	})
})

var _ = Describe("verifyReleasePublishGate", func() {
	It("finds the real release job renaming, drafting, checking, then publishing", func() {
		Expect(verifyReleasePublishGate()).To(Succeed())
	})

	// The shape of the real job, cut to the lines the guard reads. Each
	// refusal below removes or moves one of them.
	good := []byte(`
jobs:
  release:
    steps:
      - uses: actions/download-artifact@0000000000000000000000000000000000000000
      - run: |
          cd dist
          for f in ./*'~'*; do
            [ -e "$f" ] || continue
            mv -v -- "$f" "${f//\~/.}"
          done
          sha256sum -- *.tar.gz *.deb *.rpm > checksums.txt
      - run: |
          gh release create "$TAG" --draft dist/checksums.txt
      - run: |
          listed="$(sed -E 's/^[0-9a-f]{64} [ *]//' dist/checksums.txt | sort)"
          assets="$(gh release view "$TAG" --json assets --jq '.assets[].name' | sort)"
      - run: gh release edit "$TAG" --draft=false
`)

	// The rename loop exactly as it sits in good, indentation included: the
	// mutations below edit the raw YAML, where releaseRenameRE (anchored on
	// the parsed, dedented shell) does not match.
	loop := []byte(`          for f in ./*'~'*; do
            [ -e "$f" ] || continue
            mv -v -- "$f" "${f//\~/.}"
          done
`)

	It("accepts the job in that order", func() {
		Expect(good).To(ContainSubstring(string(loop)), "the loop literal must be the one in the fixture")
		Expect(verifyReleasePublishGateIn(good, true)).To(Succeed())
	})

	// The rename is owed only while packageFileNameRE admits a tilde; that is
	// the coupling this half of the guard pins.
	It("does not ask for the rename when no package filename can hold a tilde", func() {
		noRename := bytes.Replace(good, loop, nil, 1)
		Expect(noRename).NotTo(Equal(good), "the fixture must actually have changed")
		Expect(verifyReleasePublishGateIn(noRename, false)).To(Succeed())
		Expect(verifyReleasePublishGateIn(noRename, true)).To(MatchError(ContainSubstring("does not rename ~ to .")))
	})

	It("reads the real packageFileNameRE as admitting a tilde", func() {
		Expect(packageFileNameRE.MatchString("~")).To(BeTrue())
	})

	DescribeTable("refuses a job that could publish before the names are checked",
		func(mutate func([]byte) []byte, want string) {
			bad := mutate(good)
			Expect(bad).NotTo(Equal(good), "the fixture must actually have changed")
			Expect(verifyReleasePublishGateIn(bad, true)).To(MatchError(ContainSubstring(want)))
		},
		Entry("the rename moved after the hashing", func(src []byte) []byte {
			out := bytes.Replace(src, loop, nil, 1)
			return bytes.Replace(out, []byte("> checksums.txt\n"), append([]byte("> checksums.txt\n"), loop...), 1)
		}, "does not rename ~ to ."),
		Entry("no step writes checksums.txt", func(src []byte) []byte {
			return bytes.Replace(src, []byte("sha256sum -- *.tar.gz *.deb *.rpm > checksums.txt"),
				[]byte("echo no checksums"), 1)
		}, "no release-job step writes checksums.txt"),
		Entry("no create step", func(src []byte) []byte {
			return bytes.Replace(src, []byte("gh release create"), []byte("gh release make"), 1)
		}, "no release-job step runs `gh release create`"),
		Entry("no --draft on create", func(src []byte) []byte {
			return bytes.Replace(src, []byte(`"$TAG" --draft dist/`), []byte(`"$TAG" dist/`), 1)
		}, "does not pass --draft"),
		Entry("no read-back", func(src []byte) []byte {
			return bytes.Replace(src, []byte("gh release view"), []byte("gh release list"), 1)
		}, "reads the draft's asset names"),
		Entry("the read-back before the create", func(src []byte) []byte {
			create := []byte("      - run: |\n          gh release create \"$TAG\" --draft dist/checksums.txt\n")
			out := bytes.Replace(src, create, nil, 1)
			return bytes.Replace(out, []byte("      - run: gh release edit"), append(create, []byte("      - run: gh release edit")...), 1)
		}, "reads the draft's asset names"),
		Entry("no publish step", func(src []byte) []byte {
			return bytes.Replace(src, []byte("      - run: gh release edit \"$TAG\" --draft=false\n"), nil, 1)
		}, "last step must publish"),
		Entry("a step after the publish", func(src []byte) []byte {
			return append(src, []byte("      - run: echo after\n")...)
		}, "last step must publish"),
		Entry("the publish ahead of the read-back", func(src []byte) []byte {
			out := bytes.Replace(src, []byte("      - run: gh release edit \"$TAG\" --draft=false\n"), nil, 1)
			return bytes.Replace(out, []byte("      - run: |\n          listed="),
				[]byte("      - run: gh release edit \"$TAG\" --draft=false\n      - run: |\n          listed="), 1)
		}, "last step must publish"),
		Entry("a second publish", func(src []byte) []byte {
			return bytes.Replace(src, []byte(`gh release create "$TAG" --draft dist/checksums.txt`),
				[]byte("gh release create \"$TAG\" --draft dist/checksums.txt\n          gh release edit \"$TAG\" --draft=false"), 1)
		}, "more than one release-job step publishes"),
	)

	// Pinned directly: in a whole job, a --draft=false on the create step
	// also trips the single-publish or last-step checks, so no workflow-level
	// spec can tell this regex from a bare substring match.
	DescribeTable("releaseDraftFlagRE recognises --draft and nothing near it",
		func(line string, want bool) {
			Expect(releaseDraftFlagRE.MatchString(line)).To(Equal(want))
		},
		Entry("a trailing flag", `gh release create "$TAG" --draft`, true),
		Entry("inside an args array", `args=("$TAG" --generate-notes --draft)`, true),
		Entry("mid-line", `gh release create --draft "$TAG"`, true),
		Entry("the publish flag", `gh release edit "$TAG" --draft=false`, false),
		Entry("a longer flag", `gh release create --drafts`, false),
	)

	// Comments are not shell: a commented-out --draft must not satisfy it.
	It("does not count a --draft in a comment", func() {
		bad := bytes.Replace(good, []byte(`"$TAG" --draft dist/`), []byte("\"$TAG\" dist/\n          # --draft"), 1)
		Expect(bad).NotTo(Equal(good), "the fixture must actually have changed")
		Expect(verifyReleasePublishGateIn(bad, true)).To(MatchError(ContainSubstring("does not pass --draft")))
	})
})

// releaseJobStep returns the shell of the one release-job step in the real
// release.yml that match selects, and fails if there is not exactly one: a spec
// that ran the first or last of several would pass while the step that ships
// went untested.
func releaseJobStep(match func(run string) bool) (string, error) {
	src, err := os.ReadFile(filepath.Join(".github", "workflows", "release.yml"))
	if err != nil {
		return "", err
	}
	steps, err := workflowJobSteps(src, "release")
	if err != nil {
		return "", err
	}
	var found []string
	for _, run := range steps {
		if match(run) {
			found = append(found, run)
		}
	}
	if len(found) != 1 {
		return "", fmt.Errorf("release.yml: expected exactly one matching release-job step, found %d", len(found))
	}
	return found[0], nil
}

// specEnv is the environment for shell a spec runs: this process's, with
// GIT_* removed so nothing it starts can reach the real repository.
func specEnv(extra ...string) []string {
	var env []string
	for _, kv := range os.Environ() {
		if !strings.HasPrefix(kv, "GIT_") {
			env = append(env, kv)
		}
	}
	return append(env, extra...)
}

// runReleaseRename runs release.yml's own ~-to-. rename loop, as the release
// job does, in dir. The loop is taken from the step that writes checksums.txt
// -- the one verifyReleasePublishGate orders -- by the regex the guard uses, so
// a spec here exercises the shell that ships rather than a copy.
func runReleaseRename(dir string) (string, error) {
	run, err := releaseJobStep(releaseChecksumsRE.MatchString)
	if err != nil {
		return "", err
	}
	loop := releaseRenameRE.FindString(run)
	if loop == "" {
		return "", errors.New("release.yml: the step that writes checksums.txt has no ~-to-. rename loop")
	}
	cmd := exec.Command("bash", "-e", "-c", loop)
	cmd.Dir = dir
	cmd.Env = specEnv()
	out, err := cmd.CombinedOutput()
	return string(out), err
}

// runReleaseReadBack runs release.yml's own asset-name check in dir, which
// holds dist/checksums.txt, with a stub gh on PATH that answers `gh release
// view` with assets, one per line. It runs under the shell the step declares,
// with the flags GitHub gives it: `shell: bash` is -e and pipefail, and no
// shell: key is -e alone. ghFails makes the stub exit non-zero instead.
func runReleaseReadBack(dir string, assets []string, ghFails bool) (string, error) {
	isReadBack := func(run string) bool {
		return strings.Contains(run, "gh release view") && strings.Contains(run, "checksums.txt")
	}
	run, err := releaseJobStep(isReadBack)
	if err != nil {
		return "", err
	}
	src, err := os.ReadFile(filepath.Join(".github", "workflows", "release.yml"))
	if err != nil {
		return "", err
	}
	var doc struct {
		Jobs map[string]struct {
			Steps []struct {
				Shell string `yaml:"shell"`
				Run   string `yaml:"run"`
			} `yaml:"steps"`
		} `yaml:"jobs"`
	}
	if err := yaml.Unmarshal(src, &doc); err != nil {
		return "", err
	}
	flags := []string{"--noprofile", "--norc", "-e"}
	for _, st := range doc.Jobs["release"].Steps {
		if isReadBack(st.Run) && st.Shell == "bash" {
			flags = []string{"--noprofile", "--norc", "-eo", "pipefail"}
		}
	}
	bin := filepath.Join(dir, "stub-bin")
	if err := os.MkdirAll(bin, 0o755); err != nil {
		return "", err
	}
	answer := filepath.Join(dir, "stub-assets")
	if err := os.WriteFile(answer, []byte(strings.Join(assets, "\n")+"\n"), 0o644); err != nil {
		return "", err
	}
	called := filepath.Join(dir, "stub-called")
	// The stub refuses any call but the one the step is meant to make, so a
	// step that asked GitHub for something else could not pass on its answer.
	stub := "#!/bin/sh\n" +
		"[ \"$1 $2 $3\" = \"release view v9.9.9-rc1\" ] || { echo \"unexpected gh call: $*\" >&2; exit 3; }\n" +
		": > \"$STUB_CALLED\"\n" +
		"[ -z \"$STUB_FAIL\" ] || exit 1\n" +
		"cat \"$STUB_ASSETS\"\n"
	if err := os.WriteFile(filepath.Join(bin, "gh"), []byte(stub), 0o755); err != nil {
		return "", err
	}
	fail := ""
	if ghFails {
		fail = "1"
	}
	cmd := exec.Command("bash", append(flags, "-c", run)...)
	cmd.Dir = dir
	// Prepended, not the whole PATH: the step needs the host's sed, sort and
	// comm, and the premise here is only that gh is the stub -- which the
	// stub-called marker asserts -- not that anything is absent.
	cmd.Env = specEnv("PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"),
		"TAG=v9.9.9-rc1", "STUB_ASSETS="+answer, "STUB_CALLED="+called, "STUB_FAIL="+fail)
	out, err := cmd.CombinedOutput()
	// The step reads both lists before judging either, so every run reaches
	// gh; one that did not ran some other gh, or none.
	if _, statErr := os.Stat(called); statErr != nil {
		return string(out), fmt.Errorf("the stub gh was never called (%v); step output: %s", statErr, out)
	}
	return string(out), err
}

var _ = Describe("release.yml's ~-to-. rename", func() {
	var dir string

	BeforeEach(func() {
		dir = GinkgoT().TempDir()
	})

	names := func() []string {
		entries, err := os.ReadDir(dir)
		Expect(err).NotTo(HaveOccurred())
		var out []string
		for _, e := range entries {
			out = append(out, e.Name())
		}
		return out
	}

	// A final release has no tilde anywhere, so the glob matches nothing; the
	// loop has to treat that as nothing to do rather than as a file named
	// `./*~*`.
	It("leaves a directory with no tilde-named file alone", func() {
		Expect(os.WriteFile(filepath.Join(dir, "vx-cadno_9.9.9-1_amd64.deb"), []byte("deb"), 0o644)).To(Succeed())
		out, err := runReleaseRename(dir)
		Expect(err).NotTo(HaveOccurred(), out)
		Expect(names()).To(ConsistOf("vx-cadno_9.9.9-1_amd64.deb"))
	})

	It("refuses to overwrite a file already under the dotted name", func() {
		Expect(os.WriteFile(filepath.Join(dir, "vx-cadno_9.9.9~rc1-1_amd64.deb"), []byte("tilde"), 0o644)).To(Succeed())
		Expect(os.WriteFile(filepath.Join(dir, "vx-cadno_9.9.9.rc1-1_amd64.deb"), []byte("dot"), 0o644)).To(Succeed())
		out, err := runReleaseRename(dir)
		Expect(err).To(HaveOccurred())
		Expect(out).To(ContainSubstring("Cannot rename"))
		Expect(os.ReadFile(filepath.Join(dir, "vx-cadno_9.9.9.rc1-1_amd64.deb"))).To(Equal([]byte("dot")))
		Expect(filepath.Join(dir, "vx-cadno_9.9.9~rc1-1_amd64.deb")).To(BeAnExistingFile())
	})
})

var _ = Describe("release.yml's asset-name check", func() {
	// The check that refuses to publish a draft whose assets checksums.txt does
	// not name -- #603's acceptance criterion -- run from the real workflow
	// against a stub gh, as the release job runs it after uploading.
	var dir string

	const (
		deb = "vx-cadno_9.9.9.rc1-1_amd64.deb"
		rpm = "vx-cadno-9.9.9.rc1-1.x86_64.rpm"
	)

	writeChecksums := func(names ...string) {
		Expect(os.MkdirAll(filepath.Join(dir, "dist"), 0o755)).To(Succeed())
		var b strings.Builder
		for _, n := range names {
			// sha256sum's text-mode line: the hash, two spaces, the name.
			fmt.Fprintf(&b, "%s  %s\n", strings.Repeat("ab", 32), n)
		}
		Expect(os.WriteFile(filepath.Join(dir, "dist", "checksums.txt"), []byte(b.String()), 0o644)).To(Succeed())
	}

	BeforeEach(func() {
		dir = GinkgoT().TempDir()
	})

	It("passes when every listed file is an asset, beside assets it does not list", func() {
		writeChecksums(deb, rpm)
		out, err := runReleaseReadBack(dir, []string{"checksums.txt", rpm, deb, "provenance.sigstore.json"}, false)
		Expect(err).NotTo(HaveOccurred(), out)
		Expect(out).To(ContainSubstring("All 2 files in checksums.txt are assets of the draft"))
	})

	// The #603 failure itself: checksums.txt names the tilde form, and GitHub
	// published the dotted one.
	It("refuses when a listed file is not an asset, and names it", func() {
		writeChecksums("vx-cadno_9.9.9~rc1-1_amd64.deb", rpm)
		out, err := runReleaseReadBack(dir, []string{"checksums.txt", rpm, deb}, false)
		Expect(err).To(HaveOccurred(), out)
		Expect(out).To(ContainSubstring("checksums.txt names files the release does not have"))
		Expect(out).To(ContainSubstring("In checksums.txt but not uploaded:\nvx-cadno_9.9.9~rc1-1_amd64.deb\n"))
	})

	It("refuses an empty checksums.txt rather than passing it vacuously", func() {
		writeChecksums()
		out, err := runReleaseReadBack(dir, []string{deb, rpm}, false)
		Expect(err).To(HaveOccurred(), out)
		Expect(out).To(ContainSubstring("checksums.txt lists no files"))
	})

	// pipefail: without it the failed gh is masked by sort, the asset list is
	// empty, and the step fails for a misleading reason -- or, were the
	// comparison ever inverted, passes.
	It("stops when gh fails, before comparing anything", func() {
		writeChecksums(deb, rpm)
		out, err := runReleaseReadBack(dir, []string{deb, rpm}, true)
		Expect(err).To(HaveOccurred(), out)
		Expect(out).NotTo(ContainSubstring("names files the release does not have"))
		Expect(out).NotTo(ContainSubstring("are assets of the draft"))
	})
})

var _ = Describe("verifyDevCheckWiring", func() {
	// A guard's doc comment saying dev:check runs it is not evidence that it
	// does. verifyReleaseJobConfinement claimed it twice and was called
	// nowhere near Dev.Check, which is what this guard now refuses.
	//
	// Against the real file first: this is the spec that would have caught
	// that miss, and the one that fails if a later guard is added with its
	// banner forgotten.
	It("finds every claiming guard in the real magefile wired into dev:check", func() {
		Expect(verifyDevCheckWiring()).To(Succeed())
	})

	// A purpose-built fixture rather than the real file, so the refusal
	// branches do not depend on magefile.go's current contents. The receiver
	// type is never declared: the parse needs the method, not the type.
	good := []byte(`package main

import "fmt"

// verifyOne is wired into dev:check as a single step.
func verifyOne() error { return nil }

// verifyTwo makes no claim about where it runs, so it is not required here.
func verifyTwo() error { return nil }

func (Dev) Check() error {
	fmt.Println("Checking one...")
	if err := verifyOne(); err != nil {
		return err
	}
	return nil
}
`)

	It("accepts a magefile whose every claiming guard is called", func() {
		Expect(verifyDevCheckWiringIn(good)).To(Succeed())
	})

	It("refuses a guard that claims the wiring but is never called", func() {
		bad := bytes.Replace(good, []byte("func (Dev) Check() error {"),
			[]byte("// verifyThree has its own banner in Dev.Check.\nfunc verifyThree() error { return nil }\n\nfunc (Dev) Check() error {"), 1)
		err := verifyDevCheckWiringIn(bad)
		Expect(err).To(MatchError(ContainSubstring("verifyThree")))
		Expect(err).To(MatchError(ContainSubstring("Dev.Check does not call it")))
	})

	It("names the other spelling of the claim too", func() {
		bad := bytes.Replace(good, []byte("// verifyTwo makes no claim about where it runs, so it is not required here."),
			[]byte("// verifyTwo is wired into dev:check."), 1)
		Expect(verifyDevCheckWiringIn(bad)).To(MatchError(ContainSubstring("verifyTwo")))
	})

	// The floor. Every comparison above is between a comment and a call, so a
	// regex that stops matching makes all of them vacuous while still
	// reporting success -- the way this guard's own subject failed.
	It("refuses a magefile in which nothing claims the wiring at all", func() {
		bare := bytes.Replace(good, []byte("// verifyOne is wired into dev:check as a single step."),
			[]byte("// verifyOne says nothing."), 1)
		Expect(verifyDevCheckWiringIn(bare)).To(MatchError(
			ContainSubstring("has stopped matching and this check is a no-op")))
	})

	It("refuses a magefile it cannot find Dev.Check in", func() {
		none := bytes.Replace(good, []byte("func (Dev) Check() error {"),
			[]byte("func (Dev) Something() error {"), 1)
		Expect(verifyDevCheckWiringIn(none)).To(MatchError(
			ContainSubstring("no Dev.Check method was found")))
	})

	// Pinned to the parser's position prefix rather than HaveOccurred: this
	// guard's own refusals are errors too, so if the parse failure were ever
	// swallowed, the "no Dev.Check method" refusal that followed would satisfy
	// HaveOccurred just as well.
	It("reports a source it cannot parse rather than passing it", func() {
		Expect(verifyDevCheckWiringIn([]byte("package main\nfunc ("))).To(MatchError(
			ContainSubstring("magefile.go:2:")))
	})
})

var _ = Describe("workflowStepUses", func() {
	// Its error branches are unreachable through its only production caller,
	// which reaches workflowRunScripts first -- so they are asserted here or
	// they are asserted nowhere.
	src := []byte(`
jobs:
  release:
    steps:
      - uses: actions/checkout@abc
      - run: echo no uses on this one
      - uses: ./.github/actions/local
`)

	It("returns the uses entries in order, skipping run-only steps", func() {
		Expect(workflowStepUses(src, "release")).To(Equal([]string{
			"actions/checkout@abc", "./.github/actions/local",
		}))
	})

	It("names the job it could not find", func() {
		_, err := workflowStepUses(src, "nope")
		Expect(err).To(MatchError(ContainSubstring(`job "nope" not found`)))
	})

	// Pinned to the YAML library's error rather than HaveOccurred: input that
	// parsed but lacked the job is an error too -- `job "release" not found` --
	// so HaveOccurred cannot tell a parse failure from a failed lookup.
	It("reports malformed YAML rather than returning an empty list", func() {
		_, err := workflowStepUses([]byte("jobs: [this is not a map\n"), "release")
		Expect(err).To(MatchError(ContainSubstring("yaml: line 1")))
	})
})

var _ = Describe("verifyDistVariants", func() {
	// Runs against the repository's real workflow files: this is the
	// cross-check that keeps ci.yml, release.yml, and distVariants() from
	// drifting apart (it also runs as part of `mage dev:check`).
	It("finds all hand-maintained variant lists in agreement", func() {
		Expect(verifyDistVariants()).To(Succeed())
	})

	// The failure branches are what make the guard a guard: feed synthetic
	// workflow contents with exactly one list out of agreement and assert
	// the error names the disagreeing location.
	Describe("drift detection", func() {
		// Synthetic workflow fragments agreeing with distVariants()
		// (linux_amd64, linux_arm64, linux_amd64_fips, linux_arm64_fips).
		goodCI := []byte(`
jobs:
  dist:
    strategy:
      matrix:
        include:
          - variant: linux_amd64
          - variant: linux_arm64
          - variant: linux_amd64_fips
          - variant: linux_arm64_fips
`)
		goodRel := []byte(`
jobs:
  build:
    strategy:
      matrix:
        include:
          - variant: linux_amd64
          - variant: linux_arm64
          - variant: linux_amd64_fips
          - variant: linux_arm64_fips
  package:
    steps:
      - run: mage build:packages
      - uses: actions/upload-artifact@0000000000000000000000000000000000000000
        with:
          path: |
            dist/*.deb
            dist/*.rpm
  release:
    steps:
      - run: |
          for variant in linux_amd64 linux_arm64 linux_amd64_fips linux_arm64_fips; do
            ls -- vx-cadno_*_"$variant".tar.gz > /dev/null
            ls -- vx-cadno_*_"$variant".spdx.json > /dev/null
            ls -- vx-cadno_*_"$variant".cdx.json > /dev/null
          done
          if [ "$tarballs" -ne 4 ]; then
            exit 1
          fi
          if [ "$sboms" -ne 8 ]; then
            exit 1
          fi
          debs="$(find . -maxdepth 1 -name '*.deb' | wc -l)"
          if [ "$debs" -ne 2 ]; then
            exit 1
          fi
          rpms="$(find . -maxdepth 1 -name '*.rpm' | wc -l)"
          if [ "$rpms" -ne 2 ]; then
            exit 1
          fi
          sha256sum -- *.tar.gz *.spdx.json *.cdx.json *.deb *.rpm > checksums.txt
      - run: |
          gh release create "${args[@]}" \
            dist/*.tar.gz \
            dist/*.spdx.json \
            dist/*.cdx.json \
            dist/*.deb \
            dist/*.rpm \
            dist/provenance.sigstore.json \
            dist/checksums.txt
`)

		// The generate-sbom action's output formats, whose count must equal
		// sbomFormatsPerVariant.
		goodSBOM := []byte(`
        "$SYFT" scan "dir:$scan" \
          -o "spdx-json=dist/${base}.spdx.json" \
          -o "cyclonedx-json=dist/${base}.cdx.json"
`)

		It("accepts synthetic workflows that agree with distVariants", func() {
			Expect(verifyDistVariantsIn(goodCI, goodRel, goodSBOM)).To(Succeed())
		})

		It("rejects a drifted ci.yml dist matrix and names it", func() {
			badCI := bytes.Replace(goodCI, []byte("- variant: linux_arm64_fips"), []byte("- variant: linux_riscv64_fips"), 1)
			Expect(verifyDistVariantsIn(badCI, goodRel, goodSBOM)).To(MatchError(ContainSubstring("ci.yml dist job matrix")))
		})

		It("rejects a drifted release.yml build matrix and names it", func() {
			badRel := bytes.Replace(goodRel, []byte("          - variant: linux_amd64_fips\n"), nil, 1)
			Expect(verifyDistVariantsIn(goodCI, badRel, goodSBOM)).To(MatchError(ContainSubstring("release.yml build job matrix")))
		})

		It("rejects a drifted checksum-step shell loop and names it", func() {
			badRel := bytes.Replace(goodRel, []byte("for variant in linux_amd64 "), []byte("for variant in "), 1)
			Expect(verifyDistVariantsIn(goodCI, badRel, goodSBOM)).To(MatchError(ContainSubstring("checksum-step shell loop")))
		})

		It("rejects a stale tarball-count literal and names the counts", func() {
			badRel := bytes.Replace(goodRel, []byte(`-ne 4`), []byte(`-ne 3`), 1)
			Expect(verifyDistVariantsIn(goodCI, badRel, goodSBOM)).To(MatchError(ContainSubstring("expects 3 tarballs")))
		})

		// The SBOM count is a multiple of the variant count rather than equal
		// to it, so it drifts independently of the tarball count: a variant
		// added everywhere else but missed in this literal lands here. (A
		// format added to generate-sbom is caught by the format-count specs
		// below, not by this one.)
		It("rejects a stale SBOM-count literal and names the counts", func() {
			badRel := bytes.Replace(goodRel, []byte(`-ne 8`), []byte(`-ne 4`), 1)
			Expect(verifyDistVariantsIn(goodCI, badRel, goodSBOM)).To(MatchError(ContainSubstring("expects 4 SBOMs")))
		})

		// -lt rather than -ne: the check is present but no longer the shape
		// the guard parses, which is the same branch a deleted line takes.
		// The message quotes the pattern it wanted, so the operator mismatch
		// is visible rather than leaving a maintainer staring at a check that
		// is plainly on screen.
		It("rejects an SBOM-count check the guard cannot parse", func() {
			badRel := bytes.Replace(goodRel, []byte(`"$sboms" -ne 8`), []byte(`"$sboms" -lt 8`), 1)
			Expect(verifyDistVariantsIn(goodCI, badRel, goodSBOM)).To(MatchError(ContainSubstring(`no SBOMs-count check matching`)))
		})

		// sbomFormatsPerVariant is the multiplier the SBOM count is derived
		// from, and it mirrors the generate-sbom action. These two specs are
		// what stop it becoming an unchecked copy: they are the reason a
		// format added to the action alone cannot leave every other count
		// self-consistent and wrong.
		It("rejects a generate-sbom action emitting more formats than the constant", func() {
			badSBOM := bytes.Replace(goodSBOM, []byte(`-o "cyclonedx-json=dist/${base}.cdx.json"`),
				[]byte("-o \"cyclonedx-json=dist/${base}.cdx.json\" \\\n          -o \"syft-json=dist/${base}.syft.json\""), 1)
			Expect(verifyDistVariantsIn(goodCI, goodRel, badSBOM)).To(MatchError(
				And(ContainSubstring("emits 3 SBOM format(s)"), ContainSubstring("syft-json"))))
		})

		It("rejects a generate-sbom action emitting fewer formats than the constant", func() {
			badSBOM := bytes.Replace(goodSBOM, []byte(`          -o "cyclonedx-json=dist/${base}.cdx.json"`), nil, 1)
			Expect(verifyDistVariantsIn(goodCI, goodRel, badSBOM)).To(MatchError(ContainSubstring("emits 1 SBOM format(s)")))
		})

		// Zero matches is not a miscount: the guard's own pattern stopped
		// matching, which is a different problem with a different fix, so it
		// gets a message naming the pattern rather than "emits 0".
		It("says which pattern stopped matching when it can see no output flags", func() {
			badSBOM := bytes.ReplaceAll(goodSBOM, []byte(`-o "`), []byte("--output "))
			Expect(verifyDistVariantsIn(goodCI, goodRel, badSBOM)).To(MatchError(
				And(ContainSubstring("no SBOM output flags matching"), ContainSubstring("[a-z0-9-]"))))
		})

		// The counts can agree while the names do not. Renaming one format's
		// output file leaves sbomFormatsPerVariant satisfied and still breaks
		// the release, because release.yml globs for the old extension — and
		// it breaks it at tag time, which is the failure this whole guard
		// family exists to move earlier.
		It("rejects a renamed SBOM output whose extension release.yml never globs for", func() {
			badSBOM := bytes.Replace(goodSBOM, []byte(`${base}.cdx.json`), []byte(`${base}.bom.json`), 1)
			Expect(verifyDistVariantsIn(goodCI, goodRel, badSBOM)).To(MatchError(
				And(ContainSubstring(".bom.json"), ContainSubstring("but release.yml names"))))
		})

		It("rejects a release.yml that globs for an extension the action never writes", func() {
			badRel := bytes.Replace(goodRel, []byte(`"$variant".cdx.json`), []byte(`"$variant".bom.json`), 1)
			Expect(verifyDistVariantsIn(goodCI, badRel, goodSBOM)).To(MatchError(
				ContainSubstring("but release.yml names")))
		})

		// release.yml names each document in five places. Dropping one of them
		// keeps every name valid and every count above satisfied, so nothing
		// else here would notice — but the document would go unlisted at that
		// site. Drop it from the sha256sum operands and it is published without
		// a checksum line, which means it is also missing from the attestation,
		// whose subjects are exactly those lines.
		It("rejects a release.yml that lists one SBOM document at a site but not the other", func() {
			badRel := bytes.Replace(goodRel, []byte(`sha256sum -- *.tar.gz *.spdx.json *.cdx.json`),
				[]byte(`sha256sum -- *.tar.gz *.spdx.json`), 1)
			Expect(verifyDistVariantsIn(goodCI, badRel, goodSBOM)).To(MatchError(
				ContainSubstring("every place that lists one SBOM document must list them all")))
		})

		// The package counts are the one place release.yml records that the
		// packaged set is smaller than the variant set. Nothing else in the
		// workflow names it, so if these literals stop agreeing with
		// packagedDistVariants() the disagreement is invisible until a tag.
		It("rejects a stale deb-count literal and names the counts", func() {
			badRel := bytes.Replace(goodRel, []byte(`"$debs" -ne 2`), []byte(`"$debs" -ne 4`), 1)
			Expect(verifyDistVariantsIn(goodCI, badRel, goodSBOM)).To(MatchError(
				And(ContainSubstring("expects 4 debs"), ContainSubstring("implies 2"))))
		})

		It("rejects a stale rpm-count literal and names the counts", func() {
			badRel := bytes.Replace(goodRel, []byte(`"$rpms" -ne 2`), []byte(`"$rpms" -ne 3`), 1)
			Expect(verifyDistVariantsIn(goodCI, badRel, goodSBOM)).To(MatchError(
				And(ContainSubstring("expects 3 rpms"), ContainSubstring("implies 2"))))
		})

		// Same distinction the SBOM-count specs draw: a check the guard cannot
		// parse is a different failure from a check that disagrees, and it
		// gets a message naming the pattern rather than a count.
		It("rejects a package-count check the guard cannot parse", func() {
			badRel := bytes.Replace(goodRel, []byte(`"$debs" -ne 2`), []byte(`"$debs" -lt 2`), 1)
			Expect(verifyDistVariantsIn(goodCI, badRel, goodSBOM)).To(MatchError(
				ContainSubstring(`no debs-count check matching`)))
		})

		// A format built by `mage build:packages` that release.yml never names
		// is built into dist/ and then left there: not counted, not
		// checksummed, not attested, not published.
		It("rejects a release.yml that names no site for one package format", func() {
			badRel := bytes.ReplaceAll(goodRel, []byte(`*.rpm`), nil)
			Expect(verifyDistVariantsIn(goodCI, badRel, goodSBOM)).To(MatchError(
				And(ContainSubstring("packageFormats implies"), ContainSubstring(".rpm"))))
		})

		// The subtraction in sbomExtensionsIn makes the SBOM set the catch-all:
		// an extension that is neither the tarball's nor a declared package
		// format lands there, and is rejected for not being something
		// generate-sbom writes. That is the intended behaviour -- nothing
		// release.yml globs for may go undeclared -- but the message it
		// produces attributes the extension to the SBOMs, so record which
		// check actually fires rather than leaving a reader to assume it is
		// the package one. Verified by mutation: removing the package set
		// check leaves this spec passing.
		It("rejects an extension no list declares, through the SBOM set check", func() {
			badRel := bytes.Replace(goodRel, []byte(`*.tar.gz *.spdx.json`), []byte(`*.tar.gz *.apk *.spdx.json`), 1)
			Expect(verifyDistVariantsIn(goodCI, badRel, goodSBOM)).To(MatchError(
				And(ContainSubstring("generate-sbom writes"), ContainSubstring(".apk"))))
		})

		// The failure that costs the most: a package published as a release
		// asset but absent from the sha256sum operands is absent from
		// checksums.txt, and the attestation's subjects are that file's lines.
		// An unattested artefact in a release whose whole point is that
		// everything in it is attested.
		It("rejects a release.yml that checksums one package format but not the other", func() {
			badRel := bytes.Replace(goodRel, []byte(`*.cdx.json *.deb *.rpm > checksums.txt`),
				[]byte(`*.cdx.json *.deb > checksums.txt`), 1)
			Expect(verifyDistVariantsIn(goodCI, badRel, goodSBOM)).To(MatchError(
				ContainSubstring("every place that lists one package must list them all")))
		})

		// The tarball extension and the package extensions are subtracted from
		// the SBOM set before it is compared. Getting that subtraction wrong
		// in either direction breaks a correct workflow, so this reads the
		// real release.yml rather than the fixture: the argument for the
		// subtraction is that all three kinds are named at overlapping sites,
		// and only the real file actually has all of them.
		It("does not confuse package extensions for SBOM documents", func() {
			relSrc, err := os.ReadFile(filepath.Join(".github", "workflows", "release.yml"))
			Expect(err).NotTo(HaveOccurred())

			sbom := sbomExtensionsIn(relSrc)
			Expect(sbom).NotTo(BeEmpty())
			Expect(sbom).NotTo(ContainElement(".deb"))
			Expect(sbom).NotTo(ContainElement(".rpm"))
			Expect(sbom).NotTo(ContainElement(".tar.gz"))
			// Counted, not compared as an ordered slice. Parity depends on
			// duplicates being preserved, so the multiset matters; the order
			// does not, because nothing downstream reads it --
			// verifyExtensionParity builds a map and the set check sorts -- and
			// pinning it would fail on a reviewer reordering two operands the
			// guard itself accepts either way. Four sites name each package: the
			// packaging job's upload list, the gate's count glob, the
			// sha256sum operands, and the release asset list.
			mentions := map[string]int{}
			for _, ext := range packageExtensionsIn(relSrc) {
				mentions[ext]++
			}
			Expect(mentions).To(Equal(map[string]int{".deb": 4, ".rpm": 4}))
		})

		// Everything above this point is relative: it compares copies of a
		// list against each other, so dropping a whole set from one site keeps
		// every comparison satisfied. These are the specs for the floor, and
		// each one is a mutation that passed the parity, set and count checks
		// before the floor existed.
		//
		// The first is the one that matters most, because it is not a
		// contrived edit. Taking main's side of the sha256sum line during a
		// rebase produces exactly this, and the result is a release whose
		// packages appear in no line of checksums.txt and therefore in no
		// subject of the attestation -- published unattested, in a release
		// whose entire claim is that everything in it is attested.
		It("rejects dropping both package formats from the checksums.txt operands together", func() {
			badRel := bytes.Replace(goodRel, []byte(`*.cdx.json *.deb *.rpm > checksums.txt`),
				[]byte(`*.cdx.json > checksums.txt`), 1)
			Expect(verifyDistVariantsIn(goodCI, badRel, goodSBOM)).To(MatchError(
				And(ContainSubstring("checksums.txt operand list"), ContainSubstring("*.deb"))))
		})

		// The SBOM pair has the same exposure, and had it on main before this
		// branch: dropping both documents from a site together moves each
		// mention count from five to four in step, so parity holds, the set
		// check still sees both at the four remaining sites, and the
		// SBOM-count literal lives elsewhere in the step. The pre-existing
		// SBOM spec covers only the asymmetric case. Without these two, the
		// SBOM third of `published` could be deleted with the suite green.
		It("rejects dropping both SBOM formats from the checksums.txt operands together", func() {
			badRel := bytes.Replace(goodRel, []byte(`*.tar.gz *.spdx.json *.cdx.json *.deb`),
				[]byte(`*.tar.gz *.deb`), 1)
			Expect(verifyDistVariantsIn(goodCI, badRel, goodSBOM)).To(MatchError(
				And(ContainSubstring("checksums.txt operand list"), ContainSubstring("*.spdx.json"))))
		})

		It("rejects dropping both SBOM formats from the release asset list together", func() {
			badRel := bytes.Replace(goodRel, []byte("            dist/*.spdx.json \\\n            dist/*.cdx.json \\\n"), nil, 1)
			Expect(verifyDistVariantsIn(goodCI, badRel, goodSBOM)).To(MatchError(
				And(ContainSubstring("gh release create asset list"), ContainSubstring("*.spdx.json"))))
		})

		// The tarball has the same exposure and had it before this change:
		// nothing else asserts that *.tar.gz reaches the operand list either.
		It("rejects dropping the tarballs from the checksums.txt operands", func() {
			badRel := bytes.Replace(goodRel, []byte(`sha256sum -- *.tar.gz `), []byte(`sha256sum -- `), 1)
			Expect(verifyDistVariantsIn(goodCI, badRel, goodSBOM)).To(MatchError(
				And(ContainSubstring("checksums.txt operand list"), ContainSubstring("*.tar.gz"))))
		})

		// The mirror image: built, checksummed, attested, never published. The
		// consumer-visible symptom is the opposite of silent -- every
		// `sha256sum -c checksums.txt` fails on files that are not there.
		It("rejects dropping both package formats from the release asset list together", func() {
			badRel := bytes.Replace(goodRel, []byte("            dist/*.deb \\\n            dist/*.rpm \\\n"), nil, 1)
			Expect(verifyDistVariantsIn(goodCI, badRel, goodSBOM)).To(MatchError(
				And(ContainSubstring("gh release create asset list"), ContainSubstring("*.deb"))))
		})

		// A guard that finds nothing to guard has abstained, not passed.
		// Delete the packaging job and every other check here still passes,
		// because they all read the release job.
		It("refuses to pass when nothing in the workflow builds packages at all", func() {
			badRel := bytes.Replace(goodRel, []byte("      - run: mage build:packages\n"), nil, 1)
			Expect(verifyDistVariantsIn(goodCI, badRel, goodSBOM)).To(MatchError(
				And(ContainSubstring("no step runs"), ContainSubstring("mage build:packages"))))
		})

		// The site checks read the release job's parsed `run:` shell, not the
		// file, and skip comment lines within it. Without that, a comment
		// quoting either command is found first -- FindAllStringSubmatch
		// returns matches in order -- and checked in the real site's place,
		// leaving the real site free to lose an operand with `mage dev:check`
		// still green. release.yml quotes both commands in prose today, and
		// the commit that added these checks quotes the operand list too.
		It("is not satisfied by a comment quoting the checksums.txt operand list", func() {
			badRel := bytes.Replace(goodRel,
				[]byte("          sha256sum -- *.tar.gz *.spdx.json *.cdx.json *.deb *.rpm > checksums.txt\n"),
				[]byte("          # sha256sum -- *.tar.gz *.spdx.json *.cdx.json *.deb *.rpm > checksums.txt\n"+
					"          sha256sum -- *.tar.gz *.spdx.json *.cdx.json > checksums.txt\n"), 1)
			Expect(verifyDistVariantsIn(goodCI, badRel, goodSBOM)).To(MatchError(
				And(ContainSubstring("checksums.txt operand list"), ContainSubstring("*.deb"))))
		})

		// The variant loop and the count literals had the same exposure as the
		// two sites, and had it before this branch: both were matched against
		// the file. A comment quoting either shadows the real one, and the
		// real one is then free to disagree with distVariants().
		It("is not satisfied by a comment quoting the variant loop", func() {
			badRel := bytes.Replace(goodRel,
				[]byte("          for variant in linux_amd64 linux_arm64 linux_amd64_fips linux_arm64_fips; do\n"),
				[]byte("          # for variant in linux_amd64 linux_arm64 linux_amd64_fips linux_arm64_fips; do\n"+
					"          for variant in linux_amd64 linux_arm64; do\n"), 1)
			Expect(verifyDistVariantsIn(goodCI, badRel, goodSBOM)).To(MatchError(
				ContainSubstring("checksum-step shell loop")))
		})

		It("is not satisfied by a comment quoting a count check", func() {
			badRel := bytes.Replace(goodRel, []byte(`          if [ "$tarballs" -ne 4 ]; then`),
				[]byte("          # if [ \"$tarballs\" -ne 4 ]; then\n          if [ \"$tarballs\" -ne 3 ]; then"), 1)
			Expect(verifyDistVariantsIn(goodCI, badRel, goodSBOM)).To(MatchError(
				ContainSubstring("expects 3 tarballs")))
		})

		It("is not satisfied by a comment mentioning the package build command", func() {
			badRel := bytes.Replace(goodRel, []byte("      - run: mage build:packages\n"),
				[]byte("      - run: |\n          # mage build:packages builds them\n          true\n"), 1)
			Expect(verifyDistVariantsIn(goodCI, badRel, goodSBOM)).To(MatchError(
				And(ContainSubstring("no step runs"), ContainSubstring("mage build:packages"))))
		})

		// Two candidate sites is not "use the first". The guard would be
		// choosing between them with no way to know which one publishes the
		// release, and choosing silently is how a shadowed site goes
		// unchecked -- the same failure the comment specs above cover, by a
		// route parsing does not close.
		It("refuses to choose between two candidate sites", func() {
			badRel := bytes.Replace(goodRel,
				[]byte("          sha256sum -- *.tar.gz *.spdx.json *.cdx.json *.deb *.rpm > checksums.txt\n"),
				[]byte("          sha256sum -- *.tar.gz *.spdx.json *.cdx.json *.deb *.rpm > checksums.txt\n"+
					"          sha256sum -- *.tar.gz > checksums.txt\n"), 1)
			Expect(verifyDistVariantsIn(goodCI, badRel, goodSBOM)).To(MatchError(
				And(ContainSubstring("found 2 candidates"), ContainSubstring("checksums.txt operand list"))))
		})

		// Emptying either list is what this guard's own remediation text tells
		// a maintainer to do when packaging goes away, and both used to end
		// badly: packageFormats reached verifyExtensionParity's want[1:] and
		// panicked, and either one left every package check passing vacuously
		// while release.yml still published packages. Both now say so, and say
		// it before sbomExtensionsIn's catch-all can report .deb and .rpm as
		// missing SBOM documents.
		It("reports an empty packageFormats rather than passing vacuously", func() {
			original := packageFormats
			DeferCleanup(func() { packageFormats = original })
			packageFormats = nil
			Expect(verifyDistVariantsIn(goodCI, goodRel, goodSBOM)).To(MatchError(
				And(ContainSubstring("package set is empty"), ContainSubstring("packageFormats lists no formats"))))
		})

		It("reports no variant being marked packaged rather than passing vacuously", func() {
			Expect(verifyPackageSetNonEmpty(packageFormats, nil)).To(MatchError(
				ContainSubstring("no variant in distVariants() is marked packaged")))
		})

		// And the panic itself, at the function that used to take it. Reached
		// through verifyDistVariantsIn only when the check above is absent, so
		// it is asserted directly rather than through a workflow.
		It("refuses an empty set in verifyExtensionParity rather than panicking on want[1:]", func() {
			Expect(verifyExtensionParity(nil, nil, "package")).To(MatchError(
				ContainSubstring("package set is empty")))
		})

		// Only *relative* indentation is a real variation to test. A block
		// scalar's common leading indentation is stripped by the YAML parse
		// before any pattern sees it, so shifting every line of a step by the
		// same amount feeds the site patterns byte-identical input and asserts
		// nothing they do not already get from the baseline spec above. What
		// does survive the parse is the offset of the continuation lines from
		// the command they belong to, so that is what this varies.
		It("accepts the asset list however its continuation lines are indented", func() {
			reindented := bytes.ReplaceAll(goodRel, []byte("\n            dist/"), []byte("\n                dist/"))
			Expect(reindented).NotTo(Equal(goodRel), "the fixture must actually have changed")
			Expect(verifyDistVariantsIn(goodCI, reindented, goodSBOM)).To(Succeed())
		})

		// Mention counting strips comment lines too, and until now nothing
		// asserted it: neither the fixture nor the real release.yml contains a
		// comment naming a glob, so the branch never ran to any effect and
		// could be deleted with the suite green.
		//
		// The path it closes is narrow but real. Two sites that name every
		// package are deliberately unpinned -- the packaging job's upload list
		// and the gate's count globs -- and both are covered by parity alone.
		// A comment naming *.rpm can therefore make up for an *.rpm dropped
		// from one of them, holding the count at four against .deb's four.
		//
		// The comment names one glob, not both: naming both moves the two
		// counts together and parity holds either way, which would leave this
		// spec passing whether the stripping happened or not.
		It("does not count a glob named in a comment", func() {
			withComment := bytes.Replace(goodRel, []byte("  release:\n"),
				[]byte("  # the package job uploads dist/*.rpm too\n  release:\n"), 1)
			Expect(withComment).NotTo(Equal(goodRel))
			Expect(verifyDistVariantsIn(goodCI, withComment, goodSBOM)).To(Succeed())
		})

		It("does not let a comment restore a mention a real site has lost", func() {
			badRel := bytes.Replace(goodRel, []byte("            dist/*.rpm\n"), nil, 1)
			badRel = bytes.Replace(badRel, []byte("  release:\n"),
				[]byte("  # the package job uploads dist/*.rpm too\n  release:\n"), 1)
			Expect(verifyDistVariantsIn(goodCI, badRel, goodSBOM)).To(MatchError(
				ContainSubstring("every place that lists one package must list them all")))
		})

		// releaseArtefactSites' doc comment names this edit as the one the
		// operand pattern cannot absorb -- the capture class excludes
		// newlines, so a backslash continuation stops it matching. Asserting
		// it makes the documented failure mode a tested one, and pins that it
		// is loud rather than silently wrong.
		It("reports a wrapped checksums operand line rather than silently missing it", func() {
			badRel := bytes.Replace(goodRel,
				[]byte("          sha256sum -- *.tar.gz *.spdx.json *.cdx.json *.deb *.rpm > checksums.txt\n"),
				[]byte("          sha256sum -- *.tar.gz *.spdx.json *.cdx.json \\\n            *.deb *.rpm > checksums.txt\n"), 1)
			Expect(badRel).NotTo(Equal(goodRel))
			Expect(verifyDistVariantsIn(goodCI, badRel, goodSBOM)).To(MatchError(
				And(ContainSubstring("could not find the checksums.txt operand list"),
					ContainSubstring("teach releaseArtefactSites"))))
		})

		// Zero matches is not an omission: the guard's own pattern stopped
		// matching, which is a different problem with a different fix, so it
		// says which site it could not find rather than which artefact is
		// missing from it.
		It("says which site it could not find when the release step is reshaped", func() {
			badRel := bytes.Replace(goodRel, []byte("gh release create"), []byte("gh release publish"), 1)
			Expect(verifyDistVariantsIn(goodCI, badRel, goodSBOM)).To(MatchError(
				And(ContainSubstring("could not find the gh release create asset list"),
					ContainSubstring("teach releaseArtefactSites"))))
		})
	})
})

var _ = Describe("verifyWorkflowBaseScoping", func() {
	// Runs against the repository's real ci.yml and codeql.yml: both triggers
	// are unfiltered by base (this also runs as part of `mage dev:check`).
	It("finds the real workflows unfiltered by base", func() {
		Expect(verifyWorkflowBaseScoping()).To(Succeed())
	})

	// Which files get checked is itself logic, and the real-tree spec above
	// passes just as happily for a dispatcher that checks nothing. These drive
	// it over synthetic sources so the dispatch is pinned.
	Describe("dispatch", func() {
		clean := []byte("on:\n  pull_request:\njobs: {}\n")

		It("checks every workflow it is given, not only the first", func() {
			// Pins codeql.yml's membership: drop it from baseScopedWorkflows
			// and it could be re-filtered with nothing to catch it.
			err := verifyWorkflowBaseScopingIn(map[string][]byte{
				"ci.yml":     clean,
				"codeql.yml": []byte("on:\n  pull_request:\n    branches: [\"main\"]\njobs: {}\n"),
			})
			Expect(err).To(MatchError(ContainSubstring("codeql.yml")))
		})

		// Asserted on the branch's own message, not just the file name: a nil
		// source parses as an empty document and reaches the missing-trigger
		// error, which also names codeql.yml, so matching the name alone
		// would pass with the !ok guard deleted.
		It("reports a workflow whose source was not supplied", func() {
			Expect(verifyWorkflowBaseScopingIn(map[string][]byte{"ci.yml": clean})).To(
				MatchError(ContainSubstring("no source supplied for codeql.yml")))
		})
	})

	// The trigger check: what stops the widening this guard accompanies from
	// being silently reverted.
	Describe("pull_request trigger", func() {
		It("accepts a trigger with no base filter", func() {
			Expect(verifyPullRequestUnfilteredIn("ci.yml", []byte("on:\n  pull_request:\njobs: {}\n"))).To(Succeed())
		})

		It("accepts a trigger that filters on event type but not base", func() {
			src := []byte("on:\n  pull_request:\n    types: [opened, synchronize]\njobs: {}\n")
			Expect(verifyPullRequestUnfilteredIn("ci.yml", src)).To(Succeed())
		})

		It("rejects a base filter and names the workflow and the branches", func() {
			src := []byte("on:\n  pull_request:\n    branches: [\"main\"]\njobs: {}\n")
			err := verifyPullRequestUnfilteredIn("codeql.yml", src)
			Expect(err).To(MatchError(ContainSubstring("codeql.yml")))
			Expect(err).To(MatchError(ContainSubstring("branches: [main]")))
		})

		// branches-ignore filters on the same field -- the PR's base -- so a
		// re-narrowing written that way skips stacked PRs exactly as silently.
		It("rejects a branches-ignore filter and names the key", func() {
			src := []byte("on:\n  pull_request:\n    branches-ignore: [\"feature/**\"]\njobs: {}\n")
			err := verifyPullRequestUnfilteredIn("ci.yml", src)
			Expect(err).To(MatchError(ContainSubstring("branches-ignore: [feature/**]")))
		})

		// Deleting the trigger skips stacked PRs just as thoroughly as
		// filtering it, so it must not read as "no filter, therefore fine".
		It("rejects a workflow with no pull_request trigger at all", func() {
			src := []byte("on:\n  push:\n    branches: [\"main\"]\njobs: {}\n")
			Expect(verifyPullRequestUnfilteredIn("ci.yml", src)).To(
				MatchError(ContainSubstring("declares no pull_request trigger")))
		})

		// Asserted on the parse failure, not just the file name: every error
		// this function returns leads with the workflow name, so matching the
		// name alone would pass with the yaml.Unmarshal check deleted — the
		// malformed input would then fall through to the missing-trigger
		// error, which names ci.yml too. Same trap as the missing-source spec.
		It("reports a malformed workflow against its file name", func() {
			Expect(verifyPullRequestUnfilteredIn("ci.yml", []byte("on: [\n"))).To(
				MatchError(ContainSubstring("ci.yml: yaml:")))
		})

		// The trigger key present but carrying a scalar rather than a mapping:
		// the one error path the specs above do not reach.
		It("reports a pull_request trigger that is not a mapping", func() {
			src := []byte("on:\n  pull_request: main\njobs: {}\n")
			Expect(verifyPullRequestUnfilteredIn("ci.yml", src)).To(
				MatchError(ContainSubstring("on.pull_request")))
		})
	})
})

var _ = Describe("verifyPackageLegsIn", func() {
	It("finds the real packages.yml in step with the packaged variants", func() {
		src, err := os.ReadFile(filepath.Join(".github", "workflows", "packages.yml"))
		Expect(err).NotTo(HaveOccurred())
		Expect(verifyPackageLegsIn(src, packagedDistVariants(), packageFormats)).To(Succeed())
	})

	packaged := []distVariantSpec{
		{name: "linux_amd64", env: map[string]string{"GOARCH": "amd64"}, packaged: true},
		{name: "linux_arm64", env: map[string]string{"GOARCH": "arm64"}, packaged: true},
	}
	good := `
jobs:
  build:
    steps:
      - run: |
          # mage build:distVariant linux_s390x is only prose
          mage build:distVariant linux_amd64
          mage build:distVariant linux_arm64
  install:
    strategy:
      matrix:
        include:
          - {format: deb, arch: amd64}
          - {format: deb, arch: arm64}
          - {format: rpm, arch: amd64}
          - {format: rpm, arch: arm64}
`
	mutate := func(src, old, replacement string) string {
		GinkgoHelper()
		Expect(strings.Count(src, old)).To(Equal(1), "mutation anchor %q must occur exactly once", old)
		return strings.Replace(src, old, replacement, 1)
	}

	It("accepts the good fixture", func() {
		Expect(verifyPackageLegsIn([]byte(good), packaged, []string{"deb", "rpm"})).To(Succeed())
	})

	// The case the check exists for: a newly packaged architecture whose build
	// step was updated, because build:packages failed until it was, and whose
	// install legs were not, because nothing failed.
	It("rejects a packaged architecture with no install leg", func() {
		three := append(append([]distVariantSpec{}, packaged...),
			distVariantSpec{name: "linux_ppc64le", env: map[string]string{"GOARCH": "ppc64le"}, packaged: true})
		src := mutate(good, "          mage build:distVariant linux_arm64\n",
			"          mage build:distVariant linux_arm64\n          mage build:distVariant linux_ppc64le\n")
		err := verifyPackageLegsIn([]byte(src), three, []string{"deb", "rpm"})
		Expect(err).To(MatchError(ContainSubstring("has no deb/ppc64le leg")))
		Expect(err).To(MatchError(ContainSubstring("has no rpm/ppc64le leg")))
	})

	It("rejects an install leg nothing packages", func() {
		src := mutate(good, "          - {format: rpm, arch: arm64}\n",
			"          - {format: rpm, arch: arm64}\n          - {format: rpm, arch: s390x}\n")
		Expect(verifyPackageLegsIn([]byte(src), packaged, []string{"deb", "rpm"})).To(MatchError(
			ContainSubstring("has a rpm/s390x leg, which no packaged variant")))
	})

	It("rejects a build step that builds a different set", func() {
		src := mutate(good, "          mage build:distVariant linux_arm64\n", "")
		Expect(verifyPackageLegsIn([]byte(src), packaged, []string{"deb", "rpm"})).To(MatchError(
			ContainSubstring("build job builds variants [linux_amd64]")))
	})

	// A renamed job is the likeliest real edit, and the guard must say so
	// rather than find nothing to compare and pass.
	It("reports an install job it cannot find", func() {
		src := mutate(good, "  install:\n", "  verify:\n")
		Expect(verifyPackageLegsIn([]byte(src), packaged, []string{"deb", "rpm"})).To(MatchError(
			ContainSubstring("packages.yml has no install job")))
	})

	It("reports a build job it cannot find", func() {
		src := mutate(good, "  build:\n", "  compile:\n")
		Expect(verifyPackageLegsIn([]byte(src), packaged, []string{"deb", "rpm"})).To(MatchError(
			ContainSubstring(`packages.yml: job "build" not found`)))
	})

	It("reports a file it cannot parse", func() {
		Expect(verifyPackageLegsIn([]byte("jobs: [\n"), packaged, []string{"deb", "rpm"})).To(MatchError(
			ContainSubstring("packages.yml: yaml:")))
	})
})

var _ = Describe("the packaged variant set", func() {
	It("packages the two pure-Go variants and neither FIPS variant", func() {
		var names []string
		for _, v := range packagedDistVariants() {
			names = append(names, v.name)
		}
		Expect(names).To(ConsistOf("linux_amd64", "linux_arm64"))
	})

	// Derived from packagedDistVariants(), not from literals. The earlier
	// version asserted two hard-coded names were keys of the distVariants()
	// set, which is a claim about those strings and not about the subset
	// relation the title names -- a third packaged variant absent from
	// distVariants() would have left it green.
	It("keeps the packaged set a subset of the variant set", func() {
		all := map[string]bool{}
		for _, v := range distVariants() {
			all[v.name] = true
		}
		packaged := packagedDistVariants()
		Expect(packaged).NotTo(BeEmpty(), "nothing is marked packaged, so this asserts nothing")
		for _, v := range packaged {
			Expect(all).To(HaveKey(v.name),
				"%s is marked packaged but is not a variant", v.name)
		}
	})

	// packageExtensions could be written as a literal that happens to agree
	// with packageFormats today, and every assertion above would still pass.
	// Substituting the list is what tells a derivation from a copy.
	It("derives the extensions from packageFormats rather than restating them", func() {
		original := packageFormats
		DeferCleanup(func() { packageFormats = original })

		packageFormats = []string{"deb", "rpm", "apk"}
		Expect(packageExtensions()).To(Equal([]string{".deb", ".rpm", ".apk"}))

		packageFormats = []string{"rpm"}
		Expect(packageExtensions()).To(Equal([]string{".rpm"}))
	})
})

var _ = Describe("renderUnit", func() {
	It("renders the repository's own template for both channels", func() {
		tarball, err := renderUnit(tarballUnitBindir)
		Expect(err).NotTo(HaveOccurred())
		Expect(string(tarball)).To(ContainSubstring("ExecStart=" + tarballUnitBindir + "/vx-cadno"))

		pkg, err := renderUnit(packageUnitBindir)
		Expect(err).NotTo(HaveOccurred())
		Expect(string(pkg)).To(ContainSubstring("ExecStart=" + packageUnitBindir + "/vx-cadno"))
	})

	It("leaves no placeholder behind in either rendering", func() {
		for _, bindir := range []string{tarballUnitBindir, packageUnitBindir} {
			out, err := renderUnit(bindir)
			Expect(err).NotTo(HaveOccurred())
			Expect(string(out)).NotTo(ContainSubstring(unitBindirPlaceholder), "rendered for %s", bindir)
		}
	})

	// The two channels differ in exactly one line. If they ever differ in
	// more, the template has stopped being one file's worth of truth.
	It("produces two renderings that differ only in ExecStart", func() {
		tarball, err := renderUnit(tarballUnitBindir)
		Expect(err).NotTo(HaveOccurred())
		pkg, err := renderUnit(packageUnitBindir)
		Expect(err).NotTo(HaveOccurred())

		normalise := func(b []byte) string {
			return strings.ReplaceAll(string(b), "ExecStart="+tarballUnitBindir, "ExecStart="+packageUnitBindir)
		}
		Expect(normalise(tarball)).To(Equal(normalise(pkg)))
	})

	// The unit the packages install must not need a writable path the unit
	// no longer asks for: StateDirectory= was removed in favour of naming the
	// CA directory outright, and a service under ProtectSystem=strict with
	// neither cannot write a signed certificate at all.
	It("gives the long-running service exactly one writable path, the CA directory", func() {
		out, err := renderUnit(packageUnitBindir)
		Expect(err).NotTo(HaveOccurred())
		Expect(string(out)).To(ContainSubstring("\nReadWritePaths=/etc/puppetlabs/puppet/ssl/ca\n"))
		Expect(string(out)).NotTo(ContainSubstring("\nStateDirectory="))
	})
})

var _ = Describe("mageTargetNames", func() {
	It("finds the namespaced targets the command line uses", func() {
		src, err := os.ReadFile("magefile.go")
		Expect(err).NotTo(HaveOccurred())
		targets, err := mageTargetNames(src)
		Expect(err).NotTo(HaveOccurred())
		Expect(targets).To(ContainElements("build:dist", "build:packages", "build:unit", "dev:check"))
	})

	It("takes methods on namespace types and leaves methods on other types alone", func() {
		src := []byte(`package main

import "github.com/magefile/mage/mg"

type Build mg.Namespace
type helper struct{}

func (Build) Packages() error { return nil }
func (Build) unexported() error { return nil }
func (helper) Packages() error { return nil }
func Standalone() error { return nil }
`)
		targets, err := mageTargetNames(src)
		Expect(err).NotTo(HaveOccurred())
		Expect(targets).To(ConsistOf("build:packages", "standalone"))
	})

	// The refusal, which every comparable guard in this file has a spec for
	// and this one did not. It matters more than it looks: the only
	// alternative to erroring is returning an empty target list, and an empty
	// list makes every membership test in verifyMageTargetsIn pass. A parse
	// failure that went unreported would not fail the guard -- it would make
	// the guard agree with anything.
	It("refuses a magefile it cannot parse rather than reporting no targets", func() {
		_, err := mageTargetNames([]byte("package main\n\nfunc (\n"))
		Expect(err).To(HaveOccurred())
	})

	// And the wrapping the caller puts on it, so the message says which file
	// failed. Asserted through verifyMageTargetsIn because that is where a
	// reader meets the error. Two workflows, because the workflow-count floor
	// rejects fewer before the magefile is ever parsed.
	It("names magefile.go when the caller reports the parse failure", func() {
		err := verifyMageTargetsIn([]byte("package main\n\nfunc (\n"), map[string][]byte{
			"a.yml": []byte("jobs:\n  x:\n    steps:\n      - run: mage dev:check\n"),
			"b.yml": []byte("jobs:\n  y:\n    steps:\n      - run: echo hello\n"),
		})
		Expect(err).To(MatchError(ContainSubstring("parsing magefile.go:")))
	})
})

var _ = Describe("workflowMageTargets", func() {
	It("reads the run: steps and not the comments quoting them", func() {
		src := []byte(`
jobs:
  gate:
    steps:
      - run: mage dev:check
      - run: |
          # This comment says mage build:invented and must not be believed.
          mage test:unit
`)
		Expect(workflowMageTargets(src)).To(ConsistOf("dev:check", "test:unit"))
	})

	// The trap that made the first version of the workflow floor fire on a
	// correct file: "image " ends in "mage ". Pinned in both directions so a
	// future widening of the leading class cannot reintroduce it.
	It("does not mistake a word ending in mage for an invocation", func() {
		src := []byte(`
jobs:
  images:
    steps:
      - run: docker build -t image .
      - run: echo "publishing the image now"
`)
		Expect(workflowMageTargets(src)).To(BeEmpty())
		Expect(mageInvocationRE.Match(src)).To(BeFalse())
	})

	It("finds an invocation by an explicit path as well as a bare one", func() {
		src := []byte(`
jobs:
  gate:
    steps:
      - run: |
          "$HOME"/go/bin/mage dev:check
`)
		Expect(workflowMageTargets(src)).To(ConsistOf("dev:check"))
	})

	It("skips invocations no static reading can resolve", func() {
		src := []byte(`
jobs:
  matrix:
    steps:
      - run: mage "$MAGE_TARGET"
      - run: mage -l
      - run: mage build:distVariant ${{ matrix.variant }}
`)
		// The target of the third is resolvable even though its argument is
		// not; the first two name no target at all.
		Expect(workflowMageTargets(src)).To(ConsistOf("build:distvariant"))
	})

	// The unmarshal refusal. Same reasoning as mageTargetNames' parse refusal,
	// and the consequence is the mirror image: here an unreported failure
	// yields no invocations for that workflow, so the cross-check silently
	// stops looking at the file rather than reporting it consistent by
	// mistake. The tripwire further down catches the subset of that where the
	// file still says "mage" somewhere -- it does not catch this, because a
	// file that will not unmarshal never reaches it.
	It("refuses a workflow whose YAML does not unmarshal", func() {
		_, err := workflowMageTargets([]byte("jobs: not-a-mapping\n"))
		Expect(err).To(HaveOccurred())
	})

	// And the caller's wrapping, which has to name the offending file: the
	// error surfaces from a loop over every workflow, so without the name an
	// operator is told the parse failed and not where.
	It("names the workflow when the caller reports the unmarshal failure", func() {
		good := []byte("package main\n\n" +
			"import \"github.com/magefile/mage/mg\"\n\n" +
			"type Build mg.Namespace\n\n" +
			"func (Build) Dist() error     { return nil }\n" +
			"func (Build) Packages() error { return nil }\n" +
			"func (Build) Unit() error     { return nil }\n")
		err := verifyMageTargetsIn(good, map[string][]byte{
			"broken.yml": []byte("jobs: not-a-mapping\n"),
			"quiet.yml":  []byte("jobs:\n  y:\n    steps:\n      - run: echo hello\n"),
		})
		Expect(err).To(MatchError(ContainSubstring("broken.yml: yaml:")))
	})
})

var _ = Describe("the release-notes skip label", func() {
	// Release.Prepare labels its PRs with releaseNotesSkipLabel so that the
	// release and -dev bump PRs stay out of the next release's notes. That only
	// works while .github/release.yml excludes the same label: v1.0.0-beta1's
	// notes listed both kinds, and a PR already carrying the label, because the
	// config excluded no label at all.
	It("is one .github/release.yml excludes from the generated notes", func() {
		src, err := os.ReadFile(filepath.Join(".github", "release.yml"))
		Expect(err).NotTo(HaveOccurred())
		var doc struct {
			Changelog struct {
				Exclude struct {
					Labels []string `yaml:"labels"`
				} `yaml:"exclude"`
			} `yaml:"changelog"`
		}
		Expect(yaml.Unmarshal(src, &doc)).To(Succeed())
		Expect(doc.Changelog.Exclude.Labels).To(ContainElement(releaseNotesSkipLabel))
	})

	// The other half: Prepare opens both kinds of PR through this one argument
	// list, so dropping the label from it would put both back in the notes.
	It("is on the PR release:prepare opens", func() {
		args := releasePRCreateArgs("voxpupuli/vx-cadno", "release/v1.0.0",
			"Release v1.0.0", "body")
		i := slices.Index(args, "--label")
		Expect(i).To(BeNumerically(">=", 0), "no --label in %q", args)
		Expect(len(args)).To(BeNumerically(">", i+1), "--label is last in %q", args)
		Expect(args[i+1]).To(Equal(releaseNotesSkipLabel))
	})

	// Prepare refuses before it pushes when the target repository lacks the
	// label, and `gh label list --search` matches loosely, so only a whole
	// line naming the label may count as present.
	DescribeTable("labelListed",
		func(out string, want bool) {
			Expect(labelListed(out, releaseNotesSkipLabel)).To(Equal(want))
		},
		Entry("the label alone", "skip-changelog\n", true),
		Entry("the label among others", "bug\nskip-changelog\nskip-changelog-old\n", true),
		Entry("without a trailing newline", "skip-changelog", true),
		Entry("with a CRLF line ending", "skip-changelog\r\n", true),
		Entry("only a longer label the search also matched", "skip-changelog-old\n", false),
		Entry("only a shorter one", "skip\n", false),
		Entry("no labels at all", "", false),
	)
})

var _ = Describe("sourceDateEpochWarning", func() {
	// The build carries on with a malformed SOURCE_DATE_EPOCH, as nfpm does;
	// what it must not do is carry on in silence, because the release job
	// exports this variable and the packages then quietly stop reproducing.
	DescribeTable("warns only about a value that is set and unparseable",
		func(epoch string, warns bool) {
			w := sourceDateEpochWarning(epoch)
			if !warns {
				Expect(w).To(BeEmpty())
				return
			}
			Expect(w).To(And(
				ContainSubstring(fmt.Sprintf("%q", epoch)),
				ContainSubstring("NOT reproducible"),
			))
		},
		Entry("unset", "", false),
		Entry("an integer", "1700000000", false),
		Entry("an ISO date", "2026-10-03", true),
		Entry("a trailing newline", "1700000000\n", true),
		Entry("a unit suffix", "1700000000s", true),
	)
})

var _ = Describe("verifyShellcheckCoverage", func() {
	// Driven over content, both files, like verifyAggregateJobs. The fixtures are
	// the smallest shapes the real files take: scriptlets at the top level and
	// under overrides.rpm, and first-boot shipped as a content src.
	ci := func(files ...string) []byte {
		return []byte("jobs:\n  shellcheck:\n    steps:\n      - run: |\n          shellcheck -s sh \\\n            " +
			strings.Join(files, " \\\n            ") + "\n")
	}
	nfpmSrc := []byte(`
contents:
  - src: packaging/scripts/first-boot
    dst: /usr/libexec/vx-cadno/first-boot
  - src: packaging/config/config.yaml
    dst: /etc/vx-cadno/config.yaml
scripts:
  postinstall: packaging/scripts/postinstall
  preremove: packaging/scripts/preremove
overrides:
  rpm:
    scripts:
      preinstall: packaging/scripts/preinstall
deb:
  scripts:
    templates: packaging/debian/templates
    config: packaging/scripts/debian-config
rpm:
  scripts:
    posttrans: packaging/scripts/posttrans
`)
	all := []string{
		"packaging/scripts/first-boot", "packaging/scripts/preinstall",
		"packaging/scripts/postinstall", "packaging/scripts/preremove",
		"packaging/scripts/debian-config", "packaging/scripts/posttrans",
	}

	It("accepts a job that lints exactly what the packages ship", func() {
		Expect(verifyShellcheckCoverageIn(ci(all...), nfpmSrc)).To(Succeed())
	})

	// The case that actually happened: a per-format scriptlet added under
	// overrides, and the job not told. A guard reading only the top-level
	// `scripts:` block would pass it.
	DescribeTable("rejects a shipped script the job does not lint, naming it",
		func(drop string) {
			var files []string
			for _, f := range all {
				if f != drop {
					files = append(files, f)
				}
			}
			Expect(verifyShellcheckCoverageIn(ci(files...), nfpmSrc)).To(MatchError(And(
				ContainSubstring(drop), ContainSubstring("does not lint it"))))
		},
		Entry("a per-format scriptlet under overrides", "packaging/scripts/preinstall"),
		Entry("a top-level scriptlet", "packaging/scripts/postinstall"),
		Entry("a script shipped as a file rather than a scriptlet", "packaging/scripts/first-boot"),
		// nfpm keeps the deb's control-archive scripts at top level under
		// deb:, not under overrides, so a guard reading only those two blocks
		// would pass the debconf config script unlinted.
		Entry("the deb's debconf config script", "packaging/scripts/debian-config"),
		// And the rpm's %posttrans under rpm:, for the same reason.
		Entry("the rpm's posttrans", "packaging/scripts/posttrans"),
	)

	It("rejects a job entry the packages no longer ship, naming it", func() {
		err := verifyShellcheckCoverageIn(ci(append(all, "packaging/scripts/postremove")...), nfpmSrc)
		Expect(err).To(MatchError(And(
			ContainSubstring("packaging/scripts/postremove"), ContainSubstring("does not ship"))))
	})

	// A comment in the run: block that names a script is not a lint of it.
	It("does not count a script named only in a comment", func() {
		src := []byte("jobs:\n  shellcheck:\n    steps:\n      - run: |\n" +
			"          # packaging/scripts/preinstall is covered elsewhere\n" +
			"          shellcheck -s sh packaging/scripts/first-boot packaging/scripts/postinstall packaging/scripts/preremove\n")
		Expect(verifyShellcheckCoverageIn(src, nfpmSrc)).To(MatchError(ContainSubstring("packaging/scripts/preinstall")))
	})

	It("rejects a workflow with no shellcheck job", func() {
		Expect(verifyShellcheckCoverageIn([]byte("jobs:\n  check:\n    steps: []\n"), nfpmSrc)).To(
			MatchError(ContainSubstring(`has no "shellcheck" job`)))
	})

	// The floors. Both comparisons are set differences, so two parses that
	// each found nothing would agree perfectly.
	It("refuses an nfpm.yaml in which it found too few scripts", func() {
		Expect(verifyShellcheckCoverageIn(ci(all...), []byte("scripts:\n  postinstall: packaging/scripts/postinstall\n"))).To(
			MatchError(ContainSubstring("the parse is wrong rather than the packaging")))
	})
	It("refuses a job in which it found too few script paths", func() {
		Expect(verifyShellcheckCoverageIn(ci("packaging/scripts/first-boot"), nfpmSrc)).To(
			MatchError(ContainSubstring("the parse is wrong rather than the job")))
	})

	DescribeTable("refuses a file it cannot parse rather than reporting agreement",
		func(ciSrc, pkgSrc []byte, want string) {
			Expect(verifyShellcheckCoverageIn(ciSrc, pkgSrc)).To(MatchError(ContainSubstring(want)))
		},
		Entry("ci.yml", []byte("jobs: not-a-mapping\n"), nfpmSrc, "parsing ci.yml:"),
		Entry("nfpm.yaml", ci(all...), []byte("scripts: not-a-mapping\n"), "parsing packaging/nfpm.yaml:"),
	)

	It("passes against the repository's own ci.yml and nfpm.yaml", func() {
		Expect(verifyShellcheckCoverage()).To(Succeed())
	})
})

var _ = Describe("verifyNodeTTL", func() {
	// The guard that keeps first-boot's NODE_TTL and internal/ca's certValidity
	// from drifting. Driven over content through verifyNodeTTLIn, because a
	// guard exercised only against today's tree cannot tell working from
	// vacuous -- delete the comparison and "it passes here" still passes.
	const goodGo = "const (\n\tcertValidity = 5 * 365 * 24 * time.Hour\n)\n"

	It("passes against the repository as it stands", func() {
		Expect(verifyNodeTTL()).To(Succeed())
	})

	It("accepts a shell TTL that equals the Go product", func() {
		Expect(verifyNodeTTLIn([]byte("NODE_TTL=43800h\n"), []byte(goodGo))).To(Succeed())
	})

	// The case the guard exists for, from each side.
	DescribeTable("refuses a disagreement, naming both numbers and both files",
		func(script, signing string, wantShell, wantGo string) {
			err := verifyNodeTTLIn([]byte(script), []byte(signing))
			Expect(err).To(MatchError(And(
				ContainSubstring(wantShell),
				ContainSubstring(wantGo),
				ContainSubstring(firstBootScriptPath),
				ContainSubstring(caSigningPath),
			)))
		},
		Entry("the shell value moved", "NODE_TTL=8760h\n", goodGo, "8760h", "43800h"),
		Entry("the Go value moved", "NODE_TTL=43800h\n",
			"const (\n\tcertValidity = 3 * 365 * 24 * time.Hour\n)\n", "43800h", "26280h"),
	)

	// A guard that cannot read its input must say so rather than pass. Both
	// halves, because a silent "no match, therefore fine" is how this class of
	// check dies.
	It("refuses when the shell constant can no longer be found", func() {
		err := verifyNodeTTLIn([]byte("NODE_TTL=$(compute_it)\n"), []byte(goodGo))
		Expect(err).To(MatchError(And(
			ContainSubstring("no longer sets NODE_TTL"),
			ContainSubstring(firstBootScriptPath),
		)))
	})

	It("refuses when the Go constant can no longer be found", func() {
		err := verifyNodeTTLIn([]byte("NODE_TTL=43800h\n"),
			[]byte("const certValidity = fiveYears\n"))
		Expect(err).To(MatchError(And(
			ContainSubstring("no longer spells certValidity"),
			ContainSubstring("update the pattern rather than deleting the check"),
		)))
	})
})

var _ = Describe("verifyBackendAliases", func() {
	// The guard that keeps first-boot's FILESYSTEM_BACKEND_ALIASES in step with
	// ParseBackendKind. Driven over content through the seam for verifyNodeTTL's
	// reason: a guard exercised only against today's tree cannot tell working
	// from vacuous.
	const goodGo = "\tcase \"\", \"filesystem\", \"file\", \"fs\", \"disk\", \"local\":\n" +
		"\t\treturn BackendFilesystem, nil\n"
	const goodShell = "FILESYSTEM_BACKEND_ALIASES=\"filesystem file fs disk local\"\n"

	It("passes against the repository as it stands", func() {
		Expect(verifyBackendAliases()).To(Succeed())
	})

	It("accepts the two lists when they name the same spellings", func() {
		Expect(verifyBackendAliasesIn([]byte(goodShell), []byte(goodGo))).To(Succeed())
	})

	// Order is not meaning: the guard compares sets, so a reordered list is
	// still the same list. Without this, a maintainer tidying either file
	// alphabetically would get a failure that says nothing is wrong.
	It("does not care what order either list is written in", func() {
		Expect(verifyBackendAliasesIn(
			[]byte("FILESYSTEM_BACKEND_ALIASES=\"local disk fs file filesystem\"\n"),
			[]byte(goodGo))).To(Succeed())
	})

	// The direction that actually happened: the shell list was narrower, so a
	// host vx-cadno considers a filesystem deployment would not start.
	It("refuses a spelling vx-cadno accepts and provisioning does not", func() {
		err := verifyBackendAliasesIn(
			[]byte("FILESYSTEM_BACKEND_ALIASES=\"filesystem file fs disk\"\n"), []byte(goodGo))
		Expect(err).To(MatchError(And(
			ContainSubstring("vx-cadno accepts [local] as the filesystem backend"),
			ContainSubstring("RequiredBy=vx-cadno.service"),
			ContainSubstring(firstBootScriptPath),
		)))
	})

	// And the other direction, which is the more dangerous one: provisioning
	// would bootstrap a filesystem CA for a backend vx-cadno reads elsewhere.
	It("refuses a spelling provisioning accepts and vx-cadno does not", func() {
		err := verifyBackendAliasesIn(
			[]byte("FILESYSTEM_BACKEND_ALIASES=\"filesystem file fs disk local etcd\"\n"),
			[]byte(goodGo))
		Expect(err).To(MatchError(And(
			ContainSubstring("etcd"),
			ContainSubstring("but vx-cadno ("),
			ContainSubstring("vx-cadno will not read it from"),
			ContainSubstring(storageSpecPath),
		)))
	})

	// A guard that cannot read its input must say so rather than pass -- both
	// halves, for the reason verifyNodeTTL states.
	It("refuses when the shell list can no longer be found", func() {
		err := verifyBackendAliasesIn([]byte("ALIASES=$(compute)\n"), []byte(goodGo))
		Expect(err).To(MatchError(And(
			ContainSubstring("no longer sets FILESYSTEM_BACKEND_ALIASES"),
			ContainSubstring("the ones vx-cadno accepts"),
			ContainSubstring(firstBootScriptPath),
		)))
	})

	It("refuses when the Go case arm can no longer be found", func() {
		err := verifyBackendAliasesIn([]byte(goodShell),
			[]byte("\tcase filesystemAliases:\n\t\treturn BackendFilesystem, nil\n"))
		Expect(err).To(MatchError(And(
			ContainSubstring("no longer spells the filesystem arm"),
			ContainSubstring("update the pattern rather than deleting the check"),
		)))
	})

	// The floor. ParseBackendKind's arm always carries the empty string for
	// "unset means filesystem", which this guard skips -- so an arm that were
	// ONLY the empty string would parse to an empty set, and an empty set
	// matches every shell list vacuously.
	It("refuses when the Go arm parses to no spellings at all", func() {
		err := verifyBackendAliasesIn([]byte(goodShell),
			[]byte("\tcase \"\":\n\t\treturn BackendFilesystem, nil\n"))
		Expect(err).To(MatchError(
			ContainSubstring("parsed to no spellings at all")))
	})

	// The postinstall's copy, which decides whether replacing openvox-ca on
	// the deb enables first-boot (#738), is held to first-boot's.
	Describe("the postinstall's copy", func() {
		It("accepts the same spellings in another order", func() {
			Expect(verifyPostinstallBackendAliasesIn([]byte(goodShell),
				[]byte("FILESYSTEM_BACKEND_ALIASES=\"local disk fs file filesystem\"\n"))).To(Succeed())
		})

		DescribeTable("refuses a list that differs from first-boot's",
			func(postinst string) {
				Expect(verifyPostinstallBackendAliasesIn([]byte(goodShell), []byte(postinst))).To(MatchError(And(
					ContainSubstring(postinstallPath),
					ContainSubstring("Make them the same"),
				)))
			},
			Entry("one spelling short", "FILESYSTEM_BACKEND_ALIASES=\"filesystem file fs disk\"\n"),
			Entry("one spelling over", "FILESYSTEM_BACKEND_ALIASES=\"filesystem file fs disk local sqlite\"\n"),
		)

		It("refuses a postinstall that no longer sets the list", func() {
			Expect(verifyPostinstallBackendAliasesIn([]byte(goodShell), []byte("ALIASES=\"filesystem\"\n"))).To(MatchError(
				ContainSubstring(postinstallPath + " no longer sets FILESYSTEM_BACKEND_ALIASES")))
		})
	})
})

var _ = Describe("verifyChartBackendAliases", func() {
	// The guard that keeps the chart's vx-cadno.backendKind table in step
	// with ParseBackendKind, driven over content through the seam for the
	// reason verifyBackendAliases states.
	const goodGo = "\tBackendFilesystem BackendKind = \"filesystem\"\n" +
		"\tBackendSQLite     BackendKind = \"sqlite\"\n" +
		"\tcase \"\", \"filesystem\", \"fs\":\n\t\treturn BackendFilesystem, nil\n" +
		"\tcase \"sqlite\", \"sqlite3\":\n\t\treturn BackendSQLite, nil\n"
	tpl := func(arms string) []byte {
		return []byte("{{- define \"vx-cadno.backendKind\" -}}\n" + arms + "{{- $kind -}}\n{{- end -}}\n\n")
	}
	goodTpl := tpl("{{- $_ := set $kinds \"filesystem\" (list \"\" \"filesystem\" \"fs\") -}}\n" +
		"{{- $_ := set $kinds \"sqlite\" (list \"sqlite\" \"sqlite3\") -}}\n")

	It("passes against the repository as it stands", func() {
		Expect(verifyChartBackendAliases()).To(Succeed())
	})

	It("accepts the two tables when they fold the same spellings onto the same kinds", func() {
		Expect(verifyChartBackendAliasesIn(goodTpl, []byte(goodGo))).To(Succeed())
	})

	// The direction that fails open: the server gains a spelling, the chart
	// does not, and a multi-replica sqlite CA spelled that way installs
	// without a refusal.
	It("refuses a spelling the server accepts and the chart does not", func() {
		err := verifyChartBackendAliasesIn(
			tpl("{{- $_ := set $kinds \"filesystem\" (list \"\" \"filesystem\" \"fs\") -}}\n"+
				"{{- $_ := set $kinds \"sqlite\" (list \"sqlite\") -}}\n"),
			[]byte(goodGo))
		Expect(err).To(MatchError(And(
			ContainSubstring(`"sqlite3" is sqlite to vx-cadno but unknown to the chart`),
			ContainSubstring("fails open"),
		)))
	})

	It("refuses a spelling the chart folds that the server does not accept", func() {
		err := verifyChartBackendAliasesIn(
			tpl("{{- $_ := set $kinds \"filesystem\" (list \"\" \"filesystem\" \"fs\" \"disk\") -}}\n"+
				"{{- $_ := set $kinds \"sqlite\" (list \"sqlite\" \"sqlite3\") -}}\n"),
			[]byte(goodGo))
		Expect(err).To(MatchError(ContainSubstring(`"disk" is filesystem to the chart but not to vx-cadno`)))
	})

	// Same spelling, wrong kind: both sets hold it, so only a per-kind
	// comparison sees the difference.
	It("refuses a spelling folded onto a different kind", func() {
		err := verifyChartBackendAliasesIn(
			tpl("{{- $_ := set $kinds \"filesystem\" (list \"\" \"filesystem\" \"fs\" \"sqlite3\") -}}\n"+
				"{{- $_ := set $kinds \"sqlite\" (list \"sqlite\") -}}\n"),
			[]byte(goodGo))
		Expect(err).To(MatchError(And(
			ContainSubstring(`"sqlite3" is sqlite to vx-cadno but unknown to the chart`),
			ContainSubstring(`"sqlite3" is filesystem to the chart but not to vx-cadno`),
		)))
	})

	// The template keeps the last `set` for a kind; a union of the two lines
	// would pass the table below although sqlite3 no longer folds.
	It("refuses a kind set more than once", func() {
		err := verifyChartBackendAliasesIn(
			tpl("{{- $_ := set $kinds \"filesystem\" (list \"\" \"filesystem\" \"fs\") -}}\n"+
				"{{- $_ := set $kinds \"sqlite\" (list \"sqlite\" \"sqlite3\") -}}\n"+
				"{{- $_ := set $kinds \"sqlite\" (list \"sqlite\") -}}\n"),
			[]byte(goodGo))
		Expect(err).To(MatchError(ContainSubstring("sets the sqlite kind more than once")))
	})

	// Floors: a side that parses to nothing must refuse, not pass.
	It("refuses when the template definition can no longer be found", func() {
		err := verifyChartBackendAliasesIn([]byte("{{- define \"vx-cadno.kind\" -}}{{- end -}}\n\n"), []byte(goodGo))
		Expect(err).To(MatchError(ContainSubstring("no longer defines vx-cadno.backendKind")))
	})

	It("refuses when the template table parses to no kinds", func() {
		err := verifyChartBackendAliasesIn(tpl("{{- if has $name (list \"fs\") -}}filesystem{{- end -}}\n"), []byte(goodGo))
		Expect(err).To(MatchError(ContainSubstring("holds no `set $kinds")))
	})

	It("refuses when ParseBackendKind's arms can no longer be found", func() {
		err := verifyChartBackendAliasesIn(goodTpl, []byte("\tswitch kindTable[s] {}\n"))
		Expect(err).To(MatchError(ContainSubstring("found no `case")))
	})

	It("refuses when an arm returns a constant whose value it cannot read", func() {
		err := verifyChartBackendAliasesIn(goodTpl,
			[]byte("\tcase \"etcd\":\n\t\treturn BackendEtcd, nil\n"))
		Expect(err).To(MatchError(ContainSubstring("returns BackendEtcd, whose value this check cannot read")))
	})
})

var _ = Describe("verifyImageUIDs", func() {
	// The guard that keeps the Alpine image, the distroless image, the chart's
	// podSecurityContext and the integration fixture on one uid, driven over
	// content through the seam so each refusal can be planted without touching
	// the real files.
	alpine := func(user string) []byte {
		return []byte("FROM alpine AS runtime\nRUN adduser -D puppet\n" + user + "\nEXPOSE 8140\n")
	}
	fixture := func(user string) []byte {
		return []byte("FROM debian\nRUN useradd puppet\n" + user + "\nEXPOSE 8140\n")
	}
	distroless := func(arg, user string) []byte {
		return []byte(arg + "\nFROM golang AS builder\nARG CA_UID\nFROM distroless\nARG CA_UID\n" + user + "\n")
	}
	values := func(uid, gid, fsGroup string) []byte {
		return []byte("image:\n  tag: \"\"\npodSecurityContext:\n  runAsNonRoot: true\n" +
			uid + gid + fsGroup)
	}
	goodAlpine := alpine("USER 65532:65532")
	goodFixture := fixture("USER 65532:65532")
	goodDistroless := distroless("ARG CA_UID=65532", "USER ${CA_UID}:${CA_UID}")
	goodValues := values("  runAsUser: 65532\n", "  runAsGroup: 65532\n", "  fsGroup: 65532\n")

	It("passes against the repository as it stands", func() {
		Expect(verifyImageUIDs()).To(Succeed())
	})

	It("accepts every site naming the same uid", func() {
		Expect(verifyImageUIDsIn(goodAlpine, goodDistroless, goodValues, goodFixture)).To(Succeed())
	})

	// The sites are compared with each other and then with publishedImageUID,
	// so moving every site together is refused: the uid is public API, and
	// moving it needs a major release and a releasing/versioning.md update.
	It("refuses the uid moving everywhere at once, which is a major-release change", func() {
		// Consistent, so the agreement check passes; the published uid is what
		// refuses it.
		Expect(verifyImageUIDsIn(alpine("USER 4242:4242"),
			distroless("ARG CA_UID=4242", "USER ${CA_UID}:${CA_UID}"),
			values("  runAsUser: 4242\n", "  runAsGroup: 4242\n", "  fsGroup: 4242\n"),
			fixture("USER 4242:4242"))).To(MatchError(SatisfyAll(
			ContainSubstring("not the published 65532"),
			ContainSubstring("needs a major release"))))
	})

	DescribeTable("refuses one site that disagrees",
		func(a, d, v, f []byte, culprit string) {
			Expect(verifyImageUIDsIn(a, d, v, f)).To(MatchError(And(
				ContainSubstring("they disagree"),
				ContainSubstring(culprit),
			)))
		},
		Entry("the Alpine uid", alpine("USER 1000:65532"), goodDistroless, goodValues, goodFixture,
			"Dockerfile.alpine USER uid=1000"),
		Entry("the Alpine gid", alpine("USER 65532:1000"), goodDistroless, goodValues, goodFixture,
			"Dockerfile.alpine USER gid=1000"),
		Entry("the distroless default", goodAlpine,
			distroless("ARG CA_UID=1000", "USER ${CA_UID}:${CA_UID}"), goodValues, goodFixture,
			"Dockerfile.distroless CA_UID=1000"),
		Entry("the chart's runAsUser", goodAlpine, goodDistroless,
			values("  runAsUser: 1000\n", "  runAsGroup: 65532\n", "  fsGroup: 65532\n"), goodFixture,
			"podSecurityContext.runAsUser=1000"),
		Entry("the chart's runAsGroup", goodAlpine, goodDistroless,
			values("  runAsUser: 65532\n", "  runAsGroup: 1000\n", "  fsGroup: 65532\n"), goodFixture,
			"podSecurityContext.runAsGroup=1000"),
		// The one that strands a key on upgrade: fsGroup is what keeps 0600
		// Secret mounts and re-grouped data readable to the new uid.
		Entry("the chart's fsGroup", goodAlpine, goodDistroless,
			values("  runAsUser: 65532\n", "  runAsGroup: 65532\n", "  fsGroup: 1000\n"), goodFixture,
			"podSecurityContext.fsGroup=1000"),
		Entry("the fixture uid", goodAlpine, goodDistroless, goodValues, fixture("USER 1000:65532"),
			"test/Dockerfile.run USER uid=1000"),
		Entry("the fixture gid", goodAlpine, goodDistroless, goodValues, fixture("USER 65532:1000"),
			"test/Dockerfile.run USER gid=1000"),
	)

	// Zero lines and two lines are both refused: with two, comparing whichever
	// came first would pass a Dockerfile that runs as the other.
	DescribeTable("refuses a USER it cannot read as one line",
		func(a, f []byte, want string) {
			Expect(verifyImageUIDsIn(a, goodDistroless, goodValues, f)).To(MatchError(ContainSubstring(want)))
		},
		Entry("an Alpine USER by name", alpine("USER puppet"), goodFixture,
			"Dockerfile.alpine: found 0 numeric `USER <uid>:<gid>` lines"),
		Entry("two Alpine USER lines", alpine("USER 65532:65532\nUSER 1000:1000"), goodFixture,
			"Dockerfile.alpine: found 2 numeric `USER <uid>:<gid>` lines"),
		Entry("a fixture USER by name", goodAlpine, fixture("USER puppet"),
			"test/Dockerfile.run: found 0 numeric `USER <uid>:<gid>` lines"),
		Entry("two fixture USER lines", goodAlpine, fixture("USER 65532:65532\nUSER 1000:1000"),
			"test/Dockerfile.run: found 2 numeric `USER <uid>:<gid>` lines"),
	)

	DescribeTable("refuses a distroless CA_UID default it cannot read as one line",
		func(arg, want string) {
			Expect(verifyImageUIDsIn(goodAlpine, distroless(arg, "USER ${CA_UID}:${CA_UID}"), goodValues, goodFixture)).To(
				MatchError(ContainSubstring(want)))
		},
		Entry("no default", "ARG CA_UID", "found 0 `ARG CA_UID=<uid>` defaults"),
		Entry("two defaults", "ARG CA_UID=65532\nARG CA_UID=1000", "found 2 `ARG CA_UID=<uid>` defaults"),
	)

	// The ARG then says nothing about who the image runs as.
	It("refuses a distroless USER not spelt from CA_UID", func() {
		Expect(verifyImageUIDsIn(goodAlpine, distroless("ARG CA_UID=65532", "USER 65532:65532"), goodValues, goodFixture)).To(
			MatchError(ContainSubstring("no longer sets `USER ${CA_UID}:${CA_UID}`")))
	})

	It("refuses a chart that leaves a podSecurityContext id unset", func() {
		Expect(verifyImageUIDsIn(goodAlpine, goodDistroless,
			values("  runAsUser: 65532\n", "  runAsGroup: 65532\n", ""), goodFixture)).To(
			MatchError(ContainSubstring("podSecurityContext.fsGroup is not set")))
	})

	It("refuses a values file it cannot parse", func() {
		Expect(verifyImageUIDsIn(goodAlpine, goodDistroless, []byte("podSecurityContext: [\n"), goodFixture)).To(
			MatchError(HavePrefix("charts/vx-cadno/values.yaml: ")))
	})
})
var _ = Describe("verifyMageTargets", func() {
	// Against the repository's real magefile and workflows, which is what
	// `mage dev:check` runs.
	It("finds every mage target named outside Go resolving", func() {
		Expect(verifyMageTargets()).To(Succeed())
	})

	Describe("drift detection", func() {
		goodMage := []byte(`package main

import "github.com/magefile/mage/mg"

type Build mg.Namespace
type Dev mg.Namespace

func (Build) Dist() error { return nil }
func (Build) Packages() error { return nil }
func (Build) Unit(bindir string) error { return nil }
func (Dev) Check() error { return nil }
`)
		goodWorkflow := []byte(`
jobs:
  release:
    steps:
      - run: mage build:packages
`)
		// The floor inside verifyMageTargetsIn refuses a set too small to be
		// the real .github/workflows, so every fixture below supplies two.
		// This one names no mage target, so it adds nothing to what these
		// specs assert beyond clearing that floor.
		quietWorkflow := []byte(`
jobs:
  lint:
    steps:
      - run: echo hello
`)
		with := func(name string, body []byte) map[string][]byte {
			return map[string][]byte{name: body, "quiet.yml": quietWorkflow}
		}

		It("accepts a magefile and a workflow in agreement", func() {
			Expect(verifyMageTargetsIn(goodMage, with("release.yml", goodWorkflow))).To(Succeed())
		})

		// The deliverable. The claim is not only that a workflow names this
		// target (release.yml's packaging job does), but that the target is
		// named as a STRING outside Go, as docs/development/releasing.md
		// already does. Either way nothing in Go would notice it going away,
		// which is why requiredMageTargets carries it rather than the workflow
		// scan below: the scan can only see callers that exist. The comment
		// above requiredMageTargets states the same thing from the other side.
		It("rejects a magefile that has lost build:packages, naming the target", func() {
			without := bytes.Replace(goodMage, []byte("func (Build) Packages() error { return nil }\n"), nil, 1)
			err := verifyMageTargetsIn(without, with("release.yml", goodWorkflow))
			Expect(err).To(MatchError(ContainSubstring(`mage target "build:packages" does not exist`)))
		})

		It("rejects a workflow calling a target the magefile does not define", func() {
			bad := []byte(`
jobs:
  release:
    steps:
      - run: mage build:packages
      - run: mage build:invented
`)
			err := verifyMageTargetsIn(goodMage, with("release.yml", bad))
			Expect(err).To(MatchError(And(
				ContainSubstring("release.yml runs `mage build:invented`"),
				ContainSubstring("not a target magefile.go defines"))))
		})

		// The floor on the magefile parse. Every check is a membership test
		// against the parsed set, so a parse that returns nothing would make
		// all of them pass.
		It("rejects a magefile it could parse but found no build:dist in", func() {
			src := []byte(`package main

func main() {}
`)
			err := verifyMageTargetsIn(src, with("release.yml", goodWorkflow))
			Expect(err).To(MatchError(ContainSubstring("build:dist was not among them")))
		})

		// The floor on the workflow parse, calibrated against the file it is
		// reading rather than against a fixed count.
		It("rejects a workflow that mentions mage where the parse finds none", func() {
			// A `mage ` outside any run: step -- which is what a workflow
			// looks like when the steps have moved somewhere the parse below
			// does not reach.
			bad := []byte(`
# mage build:packages is run somewhere else now
jobs:
  release:
    steps:
      - uses: ./.github/actions/build-packages
`)
			err := verifyMageTargetsIn(goodMage, with("release.yml", bad))
			Expect(err).To(MatchError(And(
				ContainSubstring("mentions `mage `"),
				ContainSubstring("no-op"))))
		})

		// The floor on the workflow SET, which used to sit beside the glob in
		// verifyMageTargets and so could not be reached from here at all: it
		// only ever ran against the real .github/workflows, and deleting it
		// changed nothing any spec could observe. It is the check that stops
		// the per-workflow loop below passing by having nothing to iterate.
		DescribeTable("refuses a workflow set too small to be the real directory",
			func(workflows map[string][]byte) {
				err := verifyMageTargetsIn(goodMage, workflows)
				Expect(err).To(MatchError(And(
					ContainSubstring("too few to be the real"),
					ContainSubstring(".github/workflows"),
				)))
			},
			Entry("none at all", map[string][]byte{}),
			Entry("one", map[string][]byte{"release.yml": goodWorkflow}),
		)

		It("does not fire that floor on a workflow that never mentions mage", func() {
			quiet := []byte(`
jobs:
  lint:
    steps:
      - run: echo hello
`)
			Expect(verifyMageTargetsIn(goodMage, with("release.yml", quiet))).To(Succeed())
		})
	})
})

var _ = Describe("packaging helpers", func() {
	Describe("variantGOARCH", func() {
		DescribeTable("takes the architecture from the environment that compiled the binaries",
			func(name, arch string) {
				var found bool
				for _, v := range packagedDistVariants() {
					if v.name != name {
						continue
					}
					found = true
					got, err := variantGOARCH(v)
					Expect(err).NotTo(HaveOccurred())
					Expect(got).To(Equal(arch))
				}
				Expect(found).To(BeTrue(), "%s is no longer a packaged variant", name)
			},
			Entry("linux_amd64", "linux_amd64", "amd64"),
			Entry("linux_arm64", "linux_arm64", "arm64"),
		)

		It("refuses a variant with no GOARCH rather than guessing one", func() {
			_, err := variantGOARCH(distVariantSpec{name: "linux_amd64", env: map[string]string{}})
			Expect(err).To(MatchError(ContainSubstring("sets no GOARCH")))
		})
	})

	// The rpm's versioned Provides of openvox-ca names this package's own
	// version, so it has to be spelled as nfpm spells that (formatVersion in
	// nfpm's rpm package), or a development build provides a version it is not.
	DescribeTable("rpmVersion spells a version as nfpm writes the rpm's own",
		func(ver, want string) {
			Expect(rpmVersion(ver)).To(Equal(want))
		},
		Entry("a release", "1.0.0", "1.0.0"),
		Entry("a pre-release", "1.0.0-beta2", "1.0.0~beta2"),
		Entry("a development build of one", "1.0.0-beta2-dev", "1.0.0~beta2_dev"),
		Entry("build metadata", "1.0.0-beta2+abc", "1.0.0~beta2+abc"),
		Entry("build metadata holding a hyphen", "1.0.0+a-b", "1.0.0+a-b"),
	)

	Describe("verifyPackagesWritten", func() {
		var dir string

		BeforeEach(func() {
			dir = GinkgoT().TempDir()
		})

		// The paths a packaging run reports having written. They must exist,
		// because the check now confirms that too.
		write := func(names ...string) []string {
			var paths []string
			for _, name := range names {
				full := filepath.Join(dir, name)
				Expect(os.WriteFile(full, []byte("x"), 0o644)).To(Succeed())
				paths = append(paths, full)
			}
			return paths
		}

		It("accepts one package per format per packaged variant", func() {
			written := write(
				"vx-cadno_1.2.3-1_amd64.deb", "vx-cadno_1.2.3-1_arm64.deb",
				"vx-cadno-1.2.3-1.x86_64.rpm", "vx-cadno-1.2.3-1.aarch64.rpm",
			)
			Expect(verifyPackagesWritten(written, 2)).To(Succeed())
		})

		// One entry per format, so a check that looked only at the first
		// format -- or only at .deb -- would fail the .rpm entry.
		DescribeTable("rejects a short count and names the format that came up short",
			func(short string, names ...string) {
				err := verifyPackagesWritten(write(names...), 2)
				Expect(err).To(MatchError(And(
					ContainSubstring("expected 2 ."+short+" packages"),
					ContainSubstring("wrote 1"))))
			},
			Entry("one .deb short", "deb",
				"vx-cadno_1.2.3-1_amd64.deb",
				"vx-cadno-1.2.3-1.x86_64.rpm", "vx-cadno-1.2.3-1.aarch64.rpm"),
			Entry("one .rpm short", "rpm",
				"vx-cadno_1.2.3-1_amd64.deb", "vx-cadno_1.2.3-1_arm64.deb",
				"vx-cadno-1.2.3-1.x86_64.rpm"),
		)

		// The collision the check exists for: two variants resolving to one
		// filename, so the second overwrote the first.
		It("rejects the same path written twice", func() {
			written := write("vx-cadno_1.2.3-1_amd64.deb", "vx-cadno-1.2.3-1.x86_64.rpm")
			written = append(written, written[0])
			err := verifyPackagesWritten(written, 2)
			Expect(err).To(MatchError(And(
				ContainSubstring("written twice"),
				ContainSubstring("the second overwrote the first"))))
		})

		// A leftover package from an earlier version used to fail a correct
		// build, because the check censused the directory instead of the run.
		It("ignores an unrelated package left in the directory from an earlier build", func() {
			written := write(
				"vx-cadno_2.0.0-1_amd64.deb", "vx-cadno_2.0.0-1_arm64.deb",
				"vx-cadno-2.0.0-1.x86_64.rpm", "vx-cadno-2.0.0-1.aarch64.rpm",
			)
			// Not part of this run.
			Expect(os.WriteFile(filepath.Join(dir, "vx-cadno_1.2.3-1_amd64.deb"),
				[]byte("stale"), 0o644)).To(Succeed())
			Expect(verifyPackagesWritten(written, 2)).To(Succeed())
		})

		It("rejects a path the run claimed but did not leave behind", func() {
			written := write(
				"vx-cadno_1.2.3-1_amd64.deb", "vx-cadno_1.2.3-1_arm64.deb",
				"vx-cadno-1.2.3-1.x86_64.rpm", "vx-cadno-1.2.3-1.aarch64.rpm",
			)
			Expect(os.Remove(written[0])).To(Succeed())
			Expect(verifyPackagesWritten(written, 2)).To(MatchError(
				ContainSubstring("was reported written but is not there")))
		})
	})

	Describe("extractTarGz", func() {

		// The path-traversal guard, which used to live in a second top-level
		// Describe of the same name 1150 lines away. One function described in
		// two places reads as two functions to anyone scanning the file, and
		// the distance is what made that easy to do twice.
		// The guard refuses an entry whose name is not a plain filename. The
		// archives this reads are ones the build just wrote, so reaching it needs
		// an archive built to reach it -- which is the point: a check only present
		// for trusted input is a check absent when it is needed.
		//
		// `want` holds only PLAIN names, and that is what makes this a test
		// of the ordering. The plain-filename check used to sit behind the
		// allowlist, so a hostile entry not in `want` was skipped before the
		// guard ever saw it -- and the spec that appeared to cover it passed
		// the traversing name in `want`, the one setup in which the order
		// does not matter. With only plain names wanted, a guard moved back
		// behind the allowlist lets each entry below through unrefused.
		DescribeTable("refuses an entry that is not a plain filename, even one it was not asked for",
			func(name string) {
				dir := GinkgoT().TempDir()
				archive := filepath.Join(dir, "evil.tar.gz")

				f, err := os.Create(archive)
				Expect(err).NotTo(HaveOccurred())
				gz := gzip.NewWriter(f)
				tw := tar.NewWriter(gz)
				body := []byte("owned")
				Expect(tw.WriteHeader(&tar.Header{
					Name: name, Mode: 0o755, Size: int64(len(body)), Typeflag: tar.TypeReg,
				})).To(Succeed())
				_, err = tw.Write(body)
				Expect(err).NotTo(HaveOccurred())
				Expect(tw.Close()).To(Succeed())
				Expect(gz.Close()).To(Succeed())
				Expect(f.Close()).To(Succeed())

				dest := GinkgoT().TempDir()
				err = extractTarGz(archive, dest, []string{"vx-cadno"})
				Expect(err).To(MatchError(ContainSubstring("is not a plain filename")))

				// And nothing was written outside the destination.
				Expect(filepath.Join(filepath.Dir(dest), "vx-cadno")).NotTo(BeAnExistingFile())
			},
			Entry("a traversing name", "../../vx-cadno"),
			Entry("an absolute name", "/vx-cadno"),
			Entry("a name in a subdirectory", "sub/vx-cadno"),
		)
		var archive string

		BeforeEach(func() {
			dir := GinkgoT().TempDir()
			src := filepath.Join(dir, "src")
			Expect(os.MkdirAll(src, 0o755)).To(Succeed())
			for _, name := range []string{"vx-cadno", "vx-cadno-ctl", "vx-cadno.service"} {
				Expect(os.WriteFile(filepath.Join(src, name), []byte(name), 0o644)).To(Succeed())
			}
			archive = filepath.Join(dir, "a.tar.gz")
			Expect(createTarGz(archive, src, []archiveEntry{
				{name: "vx-cadno", mode: 0o755},
				{name: "vx-cadno-ctl", mode: 0o755},
				{name: "vx-cadno.service", mode: 0o644},
			})).To(Succeed())
		})

		It("extracts only the entries asked for", func() {
			dest := GinkgoT().TempDir()
			Expect(extractTarGz(archive, dest, []string{"vx-cadno", "vx-cadno-ctl"})).To(Succeed())

			entries, err := os.ReadDir(dest)
			Expect(err).NotTo(HaveOccurred())
			var names []string
			for _, e := range entries {
				names = append(names, e.Name())
			}
			Expect(names).To(ConsistOf("vx-cadno", "vx-cadno-ctl"))
		})

		// The guard whose whole purpose is that a package cannot ship a
		// zero-byte binary while the build reports success. A symlink,
		// hardlink or directory entry carries no payload, so without the
		// Typeflag check io.Copy writes nothing, the wanted name is marked
		// found, and extraction "succeeds" -- producing exactly the artefact
		// this refuses. Driven with a real archive rather than asserted from
		// the source, because reading the guard cannot show it fires.
		DescribeTable("refuses an entry that carries no payload",
			func(flag byte, linkname string) {
				archive := filepath.Join(GinkgoT().TempDir(), "bad.tar.gz")
				f, err := os.Create(archive)
				Expect(err).NotTo(HaveOccurred())
				gz := gzip.NewWriter(f)
				tw := tar.NewWriter(gz)
				// Under one of the names the caller asks for: the guard has to
				// fire on a wanted entry, not merely on some entry.
				Expect(tw.WriteHeader(&tar.Header{
					Name:     "vx-cadno",
					Typeflag: flag,
					Linkname: linkname,
					Mode:     0o755,
				})).To(Succeed())
				Expect(tw.Close()).To(Succeed())
				Expect(gz.Close()).To(Succeed())
				Expect(f.Close()).To(Succeed())

				dest := GinkgoT().TempDir()
				err = extractTarGz(archive, dest, []string{"vx-cadno"})
				Expect(err).To(MatchError(ContainSubstring("is not a regular file")))
				// And nothing was written under the wanted name -- the failure
				// must not leave the empty file it was refusing to create.
				Expect(filepath.Join(dest, "vx-cadno")).NotTo(BeAnExistingFile())
			},
			Entry("a symlink", byte(tar.TypeSymlink), "vx-cadno-ctl"),
			Entry("a hardlink", byte(tar.TypeLink), "vx-cadno-ctl"),
			Entry("a directory", byte(tar.TypeDir), ""),
		)

		// The size bound must refuse rather than truncate. io.Copy against a
		// plain LimitReader stops at the bound and reports success, so an
		// oversized entry used to yield a SHORT binary that is present, well
		// named and broken only at run time -- the same hazard the Typeflag
		// guard refuses outright.
		Describe("the extraction bound", func() {
			BeforeEach(func() {
				// Lowered for the duration of each spec. The property under
				// test is "refuse rather than truncate", which does not depend
				// on how large the bound is -- and at the shipped 2GB the
				// fixture alone cost more wall-clock than the rest of the suite
				// put together.
				restore := maxExtractedFileBytes
				maxExtractedFileBytes = 64 << 10
				DeferCleanup(func() { maxExtractedFileBytes = restore })
			})

			// archiveOfSize writes a tarball holding one regular vx-cadno
			// entry of exactly size bytes, declared and delivered.
			archiveOfSize := func(size int64) string {
				archive := filepath.Join(GinkgoT().TempDir(), "big.tar.gz")
				f, err := os.Create(archive)
				Expect(err).NotTo(HaveOccurred())
				gz := gzip.NewWriter(f)
				tw := tar.NewWriter(gz)
				Expect(tw.WriteHeader(&tar.Header{
					Name: "vx-cadno", Typeflag: tar.TypeReg, Mode: 0o755, Size: size,
				})).To(Succeed())
				// Written in chunks so the fixture costs memory, not 2GB of it.
				chunk := make([]byte, 1<<20)
				for written := int64(0); written < size; {
					n := int64(len(chunk))
					if size-written < n {
						n = size - written
					}
					_, err := tw.Write(chunk[:n])
					Expect(err).NotTo(HaveOccurred())
					written += n
				}
				Expect(tw.Close()).To(Succeed())
				Expect(gz.Close()).To(Succeed())
				Expect(f.Close()).To(Succeed())
				return archive
			}

			It("refuses an entry one byte larger than the bound", func() {
				dest := GinkgoT().TempDir()
				err := extractTarGz(archiveOfSize(maxExtractedFileBytes+1), dest, []string{"vx-cadno"})
				Expect(err).To(MatchError(And(
					ContainSubstring("larger than"),
					ContainSubstring("truncated"),
				)))
			})

			// The spec above passes whether the comparison is > or >=, since
			// bound+1 is refused either way. This one is what separates them:
			// an entry of exactly the bound is the largest the extractor
			// promises to accept, and it must arrive whole.
			It("accepts an entry of exactly the bound, in full", func() {
				dest := GinkgoT().TempDir()
				Expect(extractTarGz(archiveOfSize(maxExtractedFileBytes), dest, []string{"vx-cadno"})).To(Succeed())
				info, err := os.Stat(filepath.Join(dest, "vx-cadno"))
				Expect(err).NotTo(HaveOccurred())
				Expect(info.Size()).To(Equal(maxExtractedFileBytes))
			})
		})

		// A tarball missing a binary would otherwise produce a package that
		// is well formed and installs a service with nothing to run.
		It("refuses an archive missing one of them, naming it", func() {
			dest := GinkgoT().TempDir()
			err := extractTarGz(archive, dest, []string{"vx-cadno", "vx-cadno-agent"})
			Expect(err).To(MatchError(ContainSubstring(`holds no "vx-cadno-agent"`)))
		})
	})
})

// arEntry is one member of a .deb's outer `ar` archive.
type arEntry struct {
	name string
	data []byte
}

// readAr parses the `ar` container a .deb is. Small enough to do here, and
// worth doing: without reading the payload back, a packaging test can only
// assert that some file appeared with the right name, which is satisfied by a
// package containing nothing.
func readAr(path string) ([]arEntry, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	const magic = "!<arch>\n"
	if !bytes.HasPrefix(raw, []byte(magic)) {
		return nil, fmt.Errorf("%s is not an ar archive", path)
	}
	var out []arEntry
	for off := len(magic); off+60 <= len(raw); {
		hdr := raw[off : off+60]
		name := strings.TrimSpace(string(hdr[0:16]))
		size, err := strconv.Atoi(strings.TrimSpace(string(hdr[48:58])))
		if err != nil {
			return nil, fmt.Errorf("bad ar member size at %d: %w", off, err)
		}
		start := off + 60
		// Negative as well as over-long. strconv.Atoi accepts a leading minus,
		// and the over-run check alone passes a negative straight through to
		// raw[start : start+size], where high < low is a panic rather than the
		// error this function is written to return. No attack path -- these
		// archives are built moments earlier by this same suite -- but a
		// panicking reader reports a corrupt fixture as a crash in the test
		// harness, which is the slowest possible way to learn it.
		if size < 0 {
			return nil, fmt.Errorf("ar member %q declares a negative size (%d)", name, size)
		}
		if start+size > len(raw) {
			return nil, fmt.Errorf("ar member %q runs past end of file", name)
		}
		out = append(out, arEntry{name: strings.TrimSuffix(name, "/"), data: raw[start : start+size]})
		off = start + size
		if size%2 == 1 {
			off++ // members are padded to an even offset
		}
	}
	return out, nil
}

// debMember returns one named member of a .deb's ar container.
func debMember(path, name string) ([]byte, error) {
	members, err := readAr(path)
	if err != nil {
		return nil, err
	}
	for _, m := range members {
		if m.name == name {
			return m.data, nil
		}
	}
	return nil, fmt.Errorf("%s has no %s", path, name)
}

// debTarGz walks a gzipped tar member of a .deb and calls fn for each entry.
// The tar records paths relative to the archive root ("./usr/bin/vx-cadno"),
// so they are rewritten to the absolute path dpkg installs, and a directory's
// trailing slash is stripped: a caller names a directory the way it names a
// file.
func debTarGz(data []byte, fn func(hdr *tar.Header, name string, r io.Reader) error) error {
	gz, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return err
	}
	defer gz.Close()

	tr := tar.NewReader(gz)
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		name := strings.TrimPrefix(hdr.Name, ".")
		if name != "/" {
			name = strings.TrimSuffix(name, "/")
		}
		if err := fn(hdr, name, tr); err != nil {
			return err
		}
	}
}

// debControl returns the .deb's control archive: name -> contents. That is
// where the maintainer scripts and the conffiles list live, neither of which
// appears in the payload dpkg unpacks.
func debControl(path string) (map[string]string, error) {
	data, err := debMember(path, "control.tar.gz")
	if err != nil {
		return nil, err
	}
	out := map[string]string{}
	err = debTarGz(data, func(hdr *tar.Header, name string, r io.Reader) error {
		if hdr.Typeflag != tar.TypeReg {
			return nil
		}
		body, err := io.ReadAll(r)
		if err != nil {
			return err
		}
		out[strings.TrimPrefix(name, "/")] = string(body)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// debOwners returns path -> "user:group" as recorded in the payload. dpkg
// writes what it is told here, so a wrong owner is not corrected at install
// time the way rpm corrects one it cannot resolve.
func debOwners(path string) (map[string]string, error) {
	data, err := debMember(path, "data.tar.gz")
	if err != nil {
		return nil, err
	}
	out := map[string]string{}
	err = debTarGz(data, func(hdr *tar.Header, name string, _ io.Reader) error {
		out[name] = hdr.Uname + ":" + hdr.Gname
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// debPayload returns a .deb's installed files: path -> mode, and path ->
// contents.
func debPayload(path string) (map[string]int64, map[string]string, error) {
	data, err := debMember(path, "data.tar.gz")
	if err != nil {
		return nil, nil, err
	}

	modes := map[string]int64{}
	contents := map[string]string{}
	err = debTarGz(data, func(hdr *tar.Header, name string, r io.Reader) error {
		modes[name] = hdr.Mode
		if hdr.Typeflag == tar.TypeReg {
			body, err := io.ReadAll(r)
			if err != nil {
				return err
			}
			contents[name] = string(body)
		}
		return nil
	})
	if err != nil {
		return nil, nil, err
	}
	return modes, contents, nil
}

var _ = Describe("readAr", func() {
	// The .deb reader this suite uses. Its guards matter because a fixture
	// this suite built moments earlier is the only thing it ever reads: a
	// reader that panics reports a corrupt fixture as a crash in the harness
	// rather than as a failed assertion with a path in it.
	arWith := func(size string) string {
		// One member header: 16-byte name, 32 bytes of metadata, 10-byte size,
		// then the two-byte terminator. Sizes are left-justified and padded.
		hdr := fmt.Sprintf("%-16s%-12s%-6s%-6s%-8s%-10s%2s",
			"debian-binary/", "0", "0", "0", "100644", size, "`\n")
		Expect(hdr).To(HaveLen(60), "the fixture header is not an ar header")
		return "!<arch>\n" + hdr
	}

	write := func(body string) string {
		path := filepath.Join(GinkgoT().TempDir(), "fixture.ar")
		Expect(os.WriteFile(path, []byte(body), 0o644)).To(Succeed())
		return path
	}

	It("refuses a negative member size rather than panicking", func() {
		// strconv.Atoi accepts a leading minus, and the over-run check alone
		// passes it straight through to raw[start : start+size], where
		// high < low panics.
		_, err := readAr(write(arWith("-1")))
		Expect(err).To(MatchError(ContainSubstring("negative size")))
	})

	It("refuses a member that runs past the end of the file", func() {
		_, err := readAr(write(arWith("9999")))
		Expect(err).To(MatchError(ContainSubstring("runs past end of file")))
	})

	It("refuses a file that is not an ar archive at all", func() {
		_, err := readAr(write("not an archive\n"))
		Expect(err).To(MatchError(ContainSubstring("is not an ar archive")))
	})
})

var _ = Describe("the tarball contract build:dist writes and build:packages reads", func() {
	// Two sides have to agree on this, and each used to carry its own copy --
	// the same []string and the same format string, four sites between them.
	// A rename on one side gives a packaging run that cannot find the archive
	// it is meant to unpack.
	It("names the archive the same way wherever it is built", func() {
		Expect(distArchiveName("1.2.3", "linux_amd64")).
			To(Equal("vx-cadno_1.2.3_linux_amd64.tar.gz"))
	})

	It("puts both binaries in every tarball", func() {
		Expect(distBinaries()).To(ConsistOf("vx-cadno", "vx-cadno-ctl"))
	})

	// The file list is derived from the binary list rather than restated, the
	// same way packageExtensions derives from packageFormats -- and it adds
	// the unit, which is the part a caller must not have to remember.
	It("derives the archive file list from the binary list, plus the unit", func() {
		var names []string
		var modes []int64
		for _, e := range distArchiveFiles([]string{"a", "b"}) {
			names = append(names, e.name)
			modes = append(modes, int64(e.mode))
		}
		Expect(names).To(Equal([]string{"a", "b", distUnitFile}))
		Expect(modes).To(Equal([]int64{0o755, 0o755, 0o644}),
			"the binaries must be executable and the unit must not be")
	})
})

var _ = Describe("gitListFiles", func() {
	// The GIT_* strip is the one guard this changeset added that nothing
	// exercised. git exports GIT_DIR, GIT_WORK_TREE, GIT_INDEX_FILE and
	// GIT_OBJECT_DIRECTORY to the hooks it runs, and they OUTRANK `-C` -- so a
	// `mage build:packages` invoked from inside a hook would enumerate the
	// documentation of whichever repository the hook belonged to, silently.
	// magefile_chart_test.go pins the same strip for its own fixture helper
	// and says why; this pins the shipped one.
	It("ignores an ambient GIT_DIR that would outrank -C", func() {
		repo := GinkgoT().TempDir()
		git := func(args ...string) { gitIn(repo, args...) }
		git("init", "--quiet")
		git("config", "user.email", "spec@example.com")
		git("config", "user.name", "Spec")
		Expect(os.WriteFile(filepath.Join(repo, "TRACKED.md"), []byte("x\n"), 0o644)).To(Succeed())
		git("add", "TRACKED.md")
		git("commit", "--quiet", "-m", "fixture")

		// A DIFFERENT repository, pointed at by the environment.
		other := GinkgoT().TempDir()
		gitIn(other, "init", "--quiet")

		GinkgoT().Setenv("GIT_DIR", filepath.Join(other, ".git"))
		GinkgoT().Setenv("GIT_WORK_TREE", other)

		out, err := gitListFiles([]string{"-C", repo, "ls-files", "--", "TRACKED.md"})
		Expect(err).NotTo(HaveOccurred(),
			"the ambient GIT_DIR reached git, so -C did not decide which repository was read")
		Expect(strings.TrimSpace(out)).To(Equal("TRACKED.md"))
	})
})

var _ = Describe("checkPackagingInputs", func() {
	// Both branches stop a release that publishes nothing while exiting 0, so
	// each error message is asserted rather than just the fact of an error: a
	// guard that fires with the other one's message sends the reader to the
	// wrong list.
	good := []distVariantSpec{{name: "linux_amd64", env: map[string]string{"GOARCH": "amd64"}, packaged: true}}

	It("accepts the real lists", func() {
		Expect(checkPackagingInputs(packagedDistVariants(), packageFormats)).To(Succeed())
	})

	It("refuses when no variant is marked packaged", func() {
		Expect(checkPackagingInputs(nil, packageFormats)).To(MatchError(And(
			ContainSubstring("no dist variant is marked packaged"),
			ContainSubstring("drop the packaged field"))))
	})

	It("refuses when no format is configured", func() {
		Expect(checkPackagingInputs(good, nil)).To(MatchError(And(
			ContainSubstring("packageFormats lists no formats"),
			ContainSubstring("drop packageFormats too"))))
	})
})

var _ = Describe("the no-partial-set promise", func() {
	// Three documents say build:packages "refuses if any of their tarballs is
	// missing rather than writing a partial set". Before the pre-flight that
	// was half true: the run exited non-zero, so it refused, and it had
	// already written the earlier variant's packages on the way out.
	//
	// The fixture is the asymmetric case, which is the only one that can tell
	// the two apart -- with both tarballs missing the loop fails on the first
	// variant and writes nothing either way, so a spec built that way passes
	// against the defect.
	// The real version, because buildPackagesInto derives it rather than
	// taking it: a fixture naming tarballs anything else would stage files the
	// target never looks for, and every spec below would "pass" on a dist/ the
	// code considers empty.
	var ver string

	BeforeEach(func() {
		var err error
		ver, err = releaseVersion()
		Expect(err).NotTo(HaveOccurred())
	})

	It("writes nothing when a later variant's tarball is missing", func() {
		distDir := GinkgoT().TempDir()
		all := packagedDistVariants()
		Expect(len(all)).To(BeNumerically(">=", 2),
			"one packaged variant cannot express a partial set, so this spec would assert nothing")

		// Everything the loop needs except the LAST variant's tarball.
		for _, v := range all[:len(all)-1] {
			stageDistTarball(distDir, ver, v)
		}
		missing := all[len(all)-1]

		err := buildPackagesInto(distDir)
		Expect(err).To(HaveOccurred(), "a missing tarball must fail the run")
		Expect(err).To(MatchError(And(
			ContainSubstring(missing.name),
			ContainSubstring("Nothing has been written"),
		)))

		// The promise itself: no package of any variant reached dist/.
		entries, readErr := os.ReadDir(distDir)
		Expect(readErr).NotTo(HaveOccurred())
		var packages []string
		for _, e := range entries {
			for _, ext := range packageExtensions() {
				if strings.HasSuffix(e.Name(), ext) {
					packages = append(packages, e.Name())
				}
			}
		}
		Expect(packages).To(BeEmpty(),
			"a partial set was written for the variants that came before the missing one")
	})

	// And the message names EVERY missing variant, not the first: with two
	// packaged variants, naming one sends the operator round twice.
	It("names every missing variant, not just the first", func() {
		distDir := GinkgoT().TempDir()
		err := buildPackagesInto(distDir)
		Expect(err).To(HaveOccurred())
		for _, v := range packagedDistVariants() {
			Expect(err).To(MatchError(ContainSubstring(v.name)),
				"the error did not mention %s", v.name)
		}
	})

	// That the pre-flight has not simply become a refusal which happens to
	// make the assertions above pass is buildPackagesInto's own spec, "builds
	// every packaged variant's formats and accepts the result": same fixture,
	// and it counts one package per format per variant. A loop here used to
	// claim the same, but its glob never depended on the variant it named, so
	// one package of each format satisfied it for every variant.
})

var _ = Describe("buildVariantPackages", func() {
	// End to end over the real nfpm configuration: stages a tarball the way
	// build:dist writes one, then builds both formats from it. No compilation
	// -- the "binaries" are fixtures, which is the point.
	//
	// This block owns what a run produces: the filenames, that both formats
	// appear, and the failure when an input is missing. What is inside a
	// package is asserted by "the deb's payload" nested below and by "the
	// rpm's payload", both of which build through this same function.
	var (
		distDir string
		variant distVariantSpec
	)
	const ver = "9.9.9"

	BeforeEach(func() {
		distDir = GinkgoT().TempDir()
		variant = distVariantSpec{
			name:     "linux_amd64",
			env:      map[string]string{"GOOS": "linux", "GOARCH": "amd64"},
			packaged: true,
		}

		stageDistTarball(distDir, ver, variant)
	})

	It("writes one package per format, under the names apt and dnf expect", func() {
		written, err := buildVariantPackages(distDir, ver, variant)
		Expect(err).NotTo(HaveOccurred())

		Expect(filepath.Join(distDir, "vx-cadno_9.9.9-1_amd64.deb")).To(BeAnExistingFile())
		Expect(filepath.Join(distDir, "vx-cadno-9.9.9-1.x86_64.rpm")).To(BeAnExistingFile())
		Expect(verifyPackagesWritten(written, 1)).To(Succeed())
	})

	// A pre-release is where the filename and the version part company with
	// the tarball's spelling (#603), and both halves matter. The version must
	// carry the tilde so that dpkg and rpm order it before the final release;
	// the filename keeps it too, because a repository that ingests these
	// packages expects nfpm's own names. Only release.yml renames it, for
	// GitHub.
	Context("for a pre-release version", func() {
		const pre = "9.9.9-rc1"

		BeforeEach(func() {
			stageDistTarball(distDir, pre, variant)
		})

		It("keeps nfpm's tilde in both filenames", func() {
			written, err := buildVariantPackages(distDir, pre, variant)
			Expect(err).NotTo(HaveOccurred())
			Expect(written).To(ConsistOf(
				filepath.Join(distDir, "vx-cadno_9.9.9~rc1-1_amd64.deb"),
				filepath.Join(distDir, "vx-cadno-9.9.9~rc1-1.x86_64.rpm"),
			))
		})

		It("writes a version that sorts before the final release", func() {
			_, err := buildVariantPackages(distDir, pre, variant)
			Expect(err).NotTo(HaveOccurred())

			control, err := debControl(filepath.Join(distDir, "vx-cadno_9.9.9~rc1-1_amd64.deb"))
			Expect(err).NotTo(HaveOccurred())
			Expect(control["control"]).To(MatchRegexp(`(?m)^Version: 9\.9\.9~rc1-1$`))

			f, err := os.Open(filepath.Join(distDir, "vx-cadno-9.9.9~rc1-1.x86_64.rpm"))
			Expect(err).NotTo(HaveOccurred())
			defer f.Close()
			rpm, err := rpmutils.ReadRpm(f)
			Expect(err).NotTo(HaveOccurred())
			Expect(rpm.Header.GetString(rpmutils.VERSION)).To(Equal("9.9.9~rc1"))
			Expect(rpm.Header.GetString(rpmutils.RELEASE)).To(Equal("1"))
		})

		// vx-cadno replaces openvox-ca (#738), and each format says so in its
		// own metadata. On the rpm the Obsoletes is bounded and the Provides is
		// versioned with rpm's spelling of this version, so that vx-cadno does
		// not obsolete itself: an unversioned Provides, or one at a version
		// nothing substituted, would satisfy the bound. A pre-release is where
		// that spelling differs from the tarball's.
		It("replaces openvox-ca, providing it at its own version outside the bound", func() {
			_, err := buildVariantPackages(distDir, pre, variant)
			Expect(err).NotTo(HaveOccurred())

			control, err := debControl(filepath.Join(distDir, "vx-cadno_9.9.9~rc1-1_amd64.deb"))
			Expect(err).NotTo(HaveOccurred())
			for _, field := range []string{"Conflicts", "Replaces", "Provides"} {
				Expect(control["control"]).To(MatchRegexp(`(?m)^` + field + `: ` + oldPackage + `$`))
			}

			f, err := os.Open(filepath.Join(distDir, "vx-cadno-9.9.9~rc1-1.x86_64.rpm"))
			Expect(err).NotTo(HaveOccurred())
			defer f.Close()
			rpm, err := rpmutils.ReadRpm(f)
			Expect(err).NotTo(HaveOccurred())
			relation := func(nameTag, versionTag, flagsTag int) map[string]string {
				names, err := rpm.Header.GetStrings(nameTag)
				Expect(err).NotTo(HaveOccurred())
				versions, err := rpm.Header.GetStrings(versionTag)
				Expect(err).NotTo(HaveOccurred())
				flags, err := rpm.Header.GetInts(flagsTag)
				Expect(err).NotTo(HaveOccurred())
				Expect(versions).To(HaveLen(len(names)))
				Expect(flags).To(HaveLen(len(names)))
				out := map[string]string{}
				for i, n := range names {
					op := ""
					switch flags[i] & (rpmutils.RPMSENSE_LESS | rpmutils.RPMSENSE_GREATER | rpmutils.RPMSENSE_EQUAL) {
					case rpmutils.RPMSENSE_LESS:
						op = "<"
					case rpmutils.RPMSENSE_EQUAL:
						op = "="
					}
					out[n] = strings.TrimSpace(op + " " + versions[i])
				}
				return out
			}
			obsoletes := relation(rpmutils.OBSOLETENAME, rpmutils.OBSOLETEVERSION, rpmutils.OBSOLETEFLAGS)
			Expect(obsoletes).To(HaveKeyWithValue(oldPackage, "< 1.0.0~beta2"))
			provides := relation(rpmutils.PROVIDENAME, rpmutils.PROVIDEVERSION, rpmutils.PROVIDEFLAGS)
			Expect(provides).To(HaveKeyWithValue(oldPackage, "= 9.9.9~rc1"))
			Expect(rpmutils.Vercmp(strings.TrimPrefix(provides[oldPackage], "= "),
				strings.TrimPrefix(obsoletes[oldPackage], "< "))).To(Equal(1),
				"the provided version is inside the Obsoletes bound")
		})

		// The join between the two halves of #603's fix: what this function
		// writes, put through the rename release.yml actually runs, comes out
		// under the names GitHub keeps, with the bytes unchanged.
		It("is published under a dotted name by release.yml's rename", func() {
			written, err := buildVariantPackages(distDir, pre, variant)
			Expect(err).NotTo(HaveOccurred())
			before := map[string][]byte{}
			for _, p := range written {
				before[strings.ReplaceAll(filepath.Base(p), "~", ".")], err = os.ReadFile(p)
				Expect(err).NotTo(HaveOccurred())
			}

			out, err := runReleaseRename(distDir)
			Expect(err).NotTo(HaveOccurred(), out)

			Expect(before).To(HaveKey("vx-cadno_9.9.9.rc1-1_amd64.deb"))
			Expect(before).To(HaveKey("vx-cadno-9.9.9.rc1-1.x86_64.rpm"))
			for name, data := range before {
				Expect(os.ReadFile(filepath.Join(distDir, name))).To(Equal(data), name)
			}
			for _, p := range written {
				Expect(p).NotTo(BeAnExistingFile())
			}
			// The tarball has no tilde and is not touched.
			Expect(filepath.Join(distDir, distArchiveName(pre, variant.name))).To(BeAnExistingFile())
		})
	})

	// The tilde is the one character the release job maps for GitHub, so any
	// other that GitHub would rename has to stop the build: published, its
	// checksums.txt line would name a file the release does not have. `+`
	// is the realistic case, from semver build metadata, which nfpm copies
	// into the filename.
	It("refuses a filename GitHub would rename, and writes nothing", func() {
		const meta = "9.9.9+build1"
		stageDistTarball(distDir, meta, variant)

		written, err := buildVariantPackages(distDir, meta, variant)
		Expect(err).To(MatchError(And(
			ContainSubstring(`"vx-cadno_9.9.9+build1-1_amd64.deb"`),
			ContainSubstring("maps only '~'"))))
		Expect(written).To(BeEmpty())
		entries, err := os.ReadDir(distDir)
		Expect(err).NotTo(HaveOccurred())
		for _, e := range entries {
			Expect(e.Name()).NotTo(Or(HaveSuffix(".deb"), HaveSuffix(".rpm")))
		}
	})

	Describe("the deb's payload", func() {
		var (
			modes    map[string]int64
			contents map[string]string
		)

		BeforeEach(func() {
			_, err := buildVariantPackages(distDir, ver, variant)
			Expect(err).NotTo(HaveOccurred())
			modes, contents, err = debPayload(filepath.Join(distDir, "vx-cadno_9.9.9-1_amd64.deb"))
			Expect(err).NotTo(HaveOccurred())
		})

		DescribeTable("installs the payload entry",
			func(path string, mode int64) {
				Expect(modes).To(HaveKey(path))
				Expect(modes[path]).To(Equal(mode), "mode of %s", path)
			},
			Entry("the server binary", "/usr/bin/vx-cadno", int64(0o755)),
			Entry("the operator CLI", "/usr/bin/vx-cadno-ctl", int64(0o755)),
			Entry("the service unit", "/usr/lib/systemd/system/vx-cadno.service", int64(0o644)),
			Entry("the provisioning oneshot", "/usr/lib/systemd/system/vx-cadno-first-boot.service", int64(0o644)),
			Entry("the provisioning script", "/usr/libexec/vx-cadno/first-boot", int64(0o755)),
			Entry("the CLI configuration writer", "/usr/libexec/vx-cadno/write-ctl-config", int64(0o755)),
			Entry("the service's Debian drop-in", "/usr/lib/systemd/system/vx-cadno.service.d/00-debian.conf", int64(0o644)),
			Entry("the oneshot's Debian drop-in", "/usr/lib/systemd/system/vx-cadno-first-boot.service.d/00-debian.conf", int64(0o644)),
			Entry("the sysusers declaration", "/usr/lib/sysusers.d/vx-cadno.conf", int64(0o644)),
		)

		// Which binary, not merely that a binary is there. The payload table
		// above asserts names and modes, and both binaries used to carry the
		// same fixture body -- so swapping the two `dst:` entries in
		// packaging/nfpm.yaml, shipping the server as the operator CLI, passed
		// every assertion in this file.
		DescribeTable("installs the right binary at each path",
			func(path, name string) {
				Expect(contents).To(HaveKey(path))
				Expect(contents[path]).To(Equal(distBinaryBody(name)),
					"%s does not hold %s", path, name)
			},
			Entry("the server binary", "/usr/bin/vx-cadno", "vx-cadno"),
			Entry("the operator CLI", "/usr/bin/vx-cadno-ctl", "vx-cadno-ctl"),
		)

		// The format split for install-time values: the deb renders them from
		// debconf and clears record-environment off the oneshot, so it must
		// not ship the script -- and its drop-ins are what point the units at
		// /etc/default instead.
		It("ships no record-environment, which only the rpm runs", func() {
			Expect(modes).NotTo(HaveKey("/usr/libexec/vx-cadno/record-environment"))
		})

		DescribeTable("ships its drop-ins byte for byte",
			func(path, src string) {
				want, err := os.ReadFile(src)
				Expect(err).NotTo(HaveOccurred())
				Expect(contents).To(HaveKeyWithValue(path, string(want)))
			},
			Entry("the service's", "/usr/lib/systemd/system/vx-cadno.service.d/00-debian.conf",
				"packaging/systemd/debian/vx-cadno.conf"),
			Entry("the oneshot's", "/usr/lib/systemd/system/vx-cadno-first-boot.service.d/00-debian.conf",
				"packaging/systemd/debian/vx-cadno-first-boot.conf"),
		)

		// The tarball in the fixture carries the unit rendered for
		// /usr/local/bin. If the package ever shipped that copy instead of
		// re-rendering, every packaged install would point at a path the
		// package does not own -- and nothing else would say so.
		It("ships the unit rendered for /usr/bin, not the tarball's copy", func() {
			unit := contents["/usr/lib/systemd/system/vx-cadno.service"]
			Expect(unit).To(ContainSubstring("ExecStart=" + packageUnitBindir + "/vx-cadno"))
			Expect(unit).NotTo(ContainSubstring("ExecStart=" + tarballUnitBindir + "/vx-cadno"))
			Expect(unit).NotTo(ContainSubstring(unitBindirPlaceholder))
		})

		It("carries the documentation tree with its repository layout", func() {
			Expect(contents).To(HaveKey("/usr/share/doc/vx-cadno/LICENSE"))
			Expect(contents).To(HaveKey("/usr/share/doc/vx-cadno/README.md"))
			Expect(contents).To(HaveKey("/usr/share/doc/vx-cadno/docs/systemd.md"))
		})

		// dpkg deletes a symlink standing where a package's file list has a
		// directory, once nothing of that package's is left beneath it, and
		// OpenVox Server makes ssl/ca a symlink (vx-cadno#823). It treats the
		// parents of a listed path the same way, so nothing at all under
		// /etc/puppetlabs may be here. ssl-dirs makes what the units need.
		It("ships nothing under /etc/puppetlabs", func() {
			owners, err := debOwners(filepath.Join(distDir, "vx-cadno_9.9.9-1_amd64.deb"))
			Expect(err).NotTo(HaveOccurred())
			Expect(owners).To(HaveKey("/usr/libexec/vx-cadno/ssl-dirs"), "the listing is not the payload's")
			for path := range owners {
				Expect(path).NotTo(HavePrefix("/etc/puppetlabs"))
			}
		})

		// The packaged default that the binary's own default gets wrong: a
		// package is what gets installed beside OpenVox Server, and Server
		// binds 8140.
		It("sets the packaged port in the configuration file, at 0640", func() {
			Expect(contents).To(HaveKey("/etc/vx-cadno/config.yaml"))
			Expect(contents["/etc/vx-cadno/config.yaml"]).To(MatchRegexp(`(?m)^port: 8141$`))
			Expect(modes["/etc/vx-cadno/config.yaml"]).To(Equal(int64(0o640)))
		})

		// Every setting the server refuses to start without. Missing any one of
		// them produces the same symptom -- a package that installs cleanly
		// and whose service then exits -- so they are asserted by name rather
		// than by the file merely being present.
		DescribeTable("sets the settings a packaged install cannot start without",
			func(pattern string) {
				Expect(contents["/etc/vx-cadno/config.yaml"]).To(MatchRegexp(pattern))
			},
			// No built-in default: "cadir is required".
			Entry("cadir", `(?m)^cadir: /etc/puppetlabs/puppet/ssl/ca$`),
			// Without these the server refuses plain HTTP on 0.0.0.0.
			Entry("tls_cert", `(?m)^tls_cert: /etc/puppetlabs/puppet/ssl/certs/vx-cadno-server\.pem$`),
			Entry("tls_key", `(?m)^tls_key: /etc/puppetlabs/puppet/ssl/private_keys/vx-cadno-server\.pem$`),
		)

		// The file says it sets four keys and only four, and there is a second
		// reason to hold it to that. Provisioning bootstraps the CA with
		// `vx-cadno-ctl setup --cadir --hostname`, which reads no
		// configuration file, so a bootstrap-only setting shipped here
		// (ca_key_algo, ca_subject_*, ca_validity_days -- "apply only when
		// bootstrapping" in internal/config/server.go) would promise a CA the
		// package does not deliver. The whole key set is pinned rather than a
		// list of forbidden keys, because the bootstrap-only set exists only in
		// those comments and a copy of it here would go stale without failing;
		// this fails when a key is added, which is when the question needs
		// asking.
		It("sets exactly the four keys it documents, none of them bootstrap-only", func() {
			var cfg map[string]any
			Expect(yaml.Unmarshal([]byte(contents["/etc/vx-cadno/config.yaml"]), &cfg)).To(Succeed())
			keys := make([]string, 0, len(cfg))
			for k := range cfg {
				keys = append(keys, k)
			}
			Expect(keys).To(ConsistOf("cadir", "port", "tls_cert", "tls_key"),
				"a key added to packaging/config/config.yaml must not be one applied only at CA bootstrap "+
					"(internal/config/server.go), because first-boot bootstraps with vx-cadno-ctl setup, "+
					"which reads no configuration file; if it is not, add it here and correct the count in "+
					"the file's header")
		})

		// The configuration names fixed paths because a shipped file cannot
		// know this host's certname; provisioning links them. If the two ever
		// disagree the service starts and exits, so they are checked against
		// each other rather than each against a literal.
		It("names serving paths that the provisioning script links", func() {
			cfg := contents["/etc/vx-cadno/config.yaml"]
			script, err := os.ReadFile(firstBootScriptPath)
			Expect(err).NotTo(HaveOccurred())

			// Compared on the part below the ssl root, because that is the
			// part both sides spell the same way: the config file needs an
			// absolute path, and the script builds one from $SSLDIR so it can
			// be run against a scratch directory.
			const sslRoot = "/etc/puppetlabs/puppet/ssl/"
			for _, key := range []string{"tls_cert", "tls_key"} {
				m := regexp.MustCompile(`(?m)^` + key + `: (\S+)$`).FindStringSubmatch(cfg)
				Expect(m).To(HaveLen(2), "%s is not set in the packaged config", key)
				Expect(m[1]).To(HavePrefix(sslRoot), "%s must live under the ssl tree", key)

				suffix := strings.TrimPrefix(m[1], sslRoot)
				Expect(string(script)).To(ContainSubstring(suffix),
					"%s names %s, which the provisioning script never links", key, m[1])
			}
		})

		// It has to be a configuration file rather than a flag in the unit or
		// a variable in the environment: the server resolves the port as file,
		// then environment, then flag, so either of those would beat the file
		// and silently ignore an operator who edited it. A default belongs at
		// the layer an operator can override.
		It("does not set the port anywhere that would outrank the file", func() {
			unit := contents["/usr/lib/systemd/system/vx-cadno.service"]
			Expect(unit).NotTo(ContainSubstring("--port"))
			Expect(unit).NotTo(ContainSubstring("VX_CADNO_PORT"))
			Expect(contents).NotTo(HaveKey("/usr/lib/systemd/system/vx-cadno.service.d/port.conf"))
		})
	})

	// dpkg reads the maintainer scripts and the conffiles list from the
	// control archive, which is a separate ar member from the payload -- so
	// every assertion above this point would hold for a package that shipped
	// neither. A package with no postinst installs cleanly and leaves no
	// `puppet` account, no enabled oneshot and an unreadable configuration
	// file; a package with no conffiles entry overwrites an operator's edits
	// on the next upgrade. Both are silent at build time.
	Describe("the deb's control archive", func() {
		var control map[string]string

		BeforeEach(func() {
			_, err := buildVariantPackages(distDir, ver, variant)
			Expect(err).NotTo(HaveOccurred())
			control, err = debControl(filepath.Join(distDir, "vx-cadno_9.9.9-1_amd64.deb"))
			Expect(err).NotTo(HaveOccurred())
		})

		// Byte-identical to the source, not merely present: nfpm copies the
		// script in verbatim, so anything else means the wrong file was
		// packaged.
		DescribeTable("ships the maintainer script dpkg will run",
			func(member, src string) {
				want, err := os.ReadFile(src)
				Expect(err).NotTo(HaveOccurred())
				Expect(control).To(HaveKey(member))
				Expect(control[member]).To(Equal(string(want)),
					"%s is not the script at %s", member, src)
			},
			Entry("preinst", "preinst", "packaging/scripts/preinstall"),
			Entry("postinst", "postinst", "packaging/scripts/postinstall"),
			Entry("prerm", "prerm", "packaging/scripts/preremove"),
			Entry("postrm", "postrm", "packaging/scripts/postremove"),
			// debconf's two control files. Without them the postinst's
			// db_get has no question to read, and every install takes the
			// fallback chain with no word.
			Entry("config", "config", "packaging/scripts/debian-config"),
			Entry("templates", "templates", "packaging/debian/templates"),
		)

		// `hostname` above all. first-boot resolves this host's certificate
		// name through `hostname -f` and `hostname -s`, and /usr/bin/hostname
		// is its own package on both formats, absent from minimal and
		// container base images. Drop it from the depends list -- an easy
		// accident in a future edit -- and both calls fail into /dev/null,
		// both resolver tiers are skipped, and provisioning mints a CA under
		// `localhost` that no agent can ever use. That is a silent wrong
		// answer rather than a failure, which is why it is asserted here
		// rather than left to the packaging CI leg (#254).
		It("declares the runtime dependencies first-boot needs", func() {
			Expect(control).To(HaveKey("control"))

			var depends string
			for _, line := range strings.Split(control["control"], "\n") {
				if strings.HasPrefix(line, "Depends:") {
					depends = strings.TrimPrefix(line, "Depends:")
				}
			}
			Expect(depends).NotTo(BeEmpty(), "the deb declares no Depends: at all")

			var listed []string
			for _, d := range strings.Split(depends, ",") {
				// Strip any version relation: "systemd (>= 250)".
				name, _, _ := strings.Cut(strings.TrimSpace(d), " ")
				if name != "" {
					listed = append(listed, name)
				}
			}
			Expect(listed).To(ContainElements("hostname", "systemd", "passwd"))
			// And what the postinst uses for #251: ucf for /etc/default,
			// debconf for the question, deb-systemd-helper and
			// deb-systemd-invoke for the enable and the policy-rc.d-aware start.
			Expect(listed).To(ContainElements("ucf", "debconf", "init-system-helpers"))
		})

		// The dpkg half of the config|noreplace declaration. The rpm half is
		// asserted in "the rpm's payload"; one line in nfpm.yaml produces
		// both, and reading only one of them would not notice the other
		// silently stopping.
		It("registers the configuration file as a conffile, and nothing else", func() {
			Expect(control).To(HaveKey("conffiles"))
			var listed []string
			for _, line := range strings.Split(control["conffiles"], "\n") {
				if line = strings.TrimSpace(line); line != "" {
					listed = append(listed, line)
				}
			}
			Expect(listed).To(ConsistOf("/etc/vx-cadno/config.yaml"))
		})
	})

	// dpkg writes the owner it is given and does not correct one it cannot
	// resolve, so a wrong owner here is a configuration file the service
	// cannot read -- and it is 0640, so root:root means vx-cadno exits at
	// startup without reading its own cadir.
	It("gives the deb's configuration file to root:puppet", func() {
		_, err := buildVariantPackages(distDir, ver, variant)
		Expect(err).NotTo(HaveOccurred())
		owners, err := debOwners(filepath.Join(distDir, "vx-cadno_9.9.9-1_amd64.deb"))
		Expect(err).NotTo(HaveOccurred())
		Expect(owners).To(HaveKeyWithValue("/etc/vx-cadno/config.yaml", "root:puppet"))
	})

	// The write side of the build, which nothing reached. Everything else in
	// this block asserts a successful run; the failure branches here decide
	// what a broken build leaves in dist/ for a release job to pick up.
	//
	// What this does NOT cover, stated rather than implied: `packager.Package`
	// itself failing, which is the branch carrying the os.Remove(out) cleanup.
	// Reaching it needs an nfpm-internal fault after the output file is
	// created, and nfpm has no input that produces one from out here -- it
	// sanitises even a version of "not a version" rather than refusing it, so
	// there is no fixture that gets there. Forcing it would mean a seam in
	// buildVariantPackages existing only for this test, which is a worse trade
	// than the gap. Left uncovered deliberately, not overlooked.
	Describe("when the output file cannot be written", func() {
		It("names the format and the variant, and writes no other package", func() {
			// Derived from packageFormats rather than assuming deb comes first:
			// occupying the FIRST format's output path stops the run before
			// any later format is attempted, whichever that is. A format with
			// no entry here fails loudly instead of testing nothing.
			fixtureOutput := map[string]string{
				"deb": "vx-cadno_9.9.9-1_amd64.deb",
				"rpm": "vx-cadno-9.9.9-1.x86_64.rpm",
			}
			first := packageFormats[0]
			Expect(fixtureOutput).To(HaveKey(first),
				"no fixture filename for the first package format %q", first)
			blocked := filepath.Join(distDir, fixtureOutput[first])
			Expect(os.Mkdir(blocked, 0o755)).To(Succeed())

			written, err := buildVariantPackages(distDir, ver, variant)
			Expect(err).To(MatchError(And(
				ContainSubstring("creating "+first),
				ContainSubstring(variant.name),
			)))
			Expect(written).To(BeEmpty(), "a failed run must report nothing as written")

			// And nothing from a later format was left behind for a release
			// job to find: a partial run that produced one of two packages is
			// how a release ships half a set.
			entries, err := os.ReadDir(distDir)
			Expect(err).NotTo(HaveOccurred())
			for _, later := range packageFormats[1:] {
				for _, e := range entries {
					Expect(e.Name()).NotTo(HaveSuffix("."+later),
						"the run continued past a failure and wrote %s", e.Name())
				}
			}
		})
	})

	// nfpm stamps every payload entry, and the rpm's BUILDTIME, with the
	// current time unless SOURCE_DATE_EPOCH says otherwise -- so a rebuild
	// differs from the build before it, and no checksum over a package means
	// anything across one. nfpm reads that variable itself; what is checked
	// here is that this code path does not defeat it, which is the property a
	// release job that publishes checksums would depend on.
	//
	// Both halves are needed. "Two builds agree" is true on its own of a
	// package built twice inside the same second, which is exactly what this
	// spec does -- it passed with the variable unset. So it is paired with a
	// build at a different epoch, which must differ. Together they say the
	// stamp reaches the bytes AND that pinning it is what makes a rebuild
	// identical.
	It("stamps packages from SOURCE_DATE_EPOCH, so a rebuild is identical", func() {
		sum := func(epoch string) map[string]string {
			GinkgoT().Setenv("SOURCE_DATE_EPOCH", epoch)
			out := map[string]string{}
			written, err := buildVariantPackages(distDir, ver, variant)
			Expect(err).NotTo(HaveOccurred())
			for _, path := range written {
				body, err := os.ReadFile(path)
				Expect(err).NotTo(HaveOccurred())
				out[filepath.Base(path)] = fmt.Sprintf("%x", sha256.Sum256(body))
			}
			return out
		}

		first := sum("1700000000")
		Expect(first).To(HaveLen(len(packageFormats)))
		Expect(sum("1700000000")).To(Equal(first),
			"a rebuild at the same epoch produced different bytes")
		Expect(sum("1600000000")).NotTo(Equal(first),
			"the epoch does not reach the packages, so the check above proves nothing")
	})

	// The tarball channel keeps the binary's 8140. Only the packages move,
	// because only a package assumes the CA may share a host with Server.
	Describe("the tarball channel", func() {
		It("is left on the binary's own default port", func() {
			unit, err := renderUnit(tarballUnitBindir)
			Expect(err).NotTo(HaveOccurred())
			Expect(string(unit)).NotTo(ContainSubstring("8141"))
			Expect(string(unit)).NotTo(ContainSubstring("--port"))
		})

		It("ships no configuration file at all", func() {
			// distArchiveFiles is the tarball's whole manifest.
			var names []string
			for _, e := range distArchiveFiles([]string{"vx-cadno", "vx-cadno-ctl"}) {
				names = append(names, e.name)
			}
			Expect(names).To(ConsistOf("vx-cadno", "vx-cadno-ctl", distUnitFile))
		})
	})

	// The target does not build binaries, so a missing tarball has to be an
	// error naming the target that produces one rather than a silent rebuild.
	It("refuses a variant whose tarball is not there, naming how to build it", func() {
		missing := distVariantSpec{name: "linux_arm64", env: map[string]string{"GOARCH": "arm64"}, packaged: true}
		_, err := buildVariantPackages(distDir, ver, missing)
		Expect(err).To(MatchError(And(
			ContainSubstring("does not build binaries"),
			ContainSubstring("mage build:distVariant linux_arm64"))))
	})
})

var _ = Describe("stageDocTree", func() {
	It("stages LICENSE, README and docs/ at their repository paths", func() {
		dest := GinkgoT().TempDir()
		Expect(stageDocTree(dest)).To(Succeed())

		for _, want := range []string{"LICENSE", "README.md", filepath.Join("docs", "systemd.md")} {
			Expect(filepath.Join(dest, want)).To(BeAnExistingFile())
		}
	})

	// The unset case. The comment here used to claim the reproducibility spec
	// covered it; it does not -- that spec's helper calls
	// GinkgoT().Setenv("SOURCE_DATE_EPOCH", epoch) on every invocation, so it
	// never reaches the `epoch == ""` early return, and the malformed table
	// below exits through ParseInt instead.
	//
	// What this pins is the CONTRACT -- an unset epoch must leave the mtime
	// alone -- and not the branch. Unset and malformed are behaviourally
	// identical in stampStagedFile: both return nil without calling Chtimes,
	// so deleting the `epoch == ""` early return changes nothing observable
	// and this spec stays green. That is a property of the function, not a
	// gap in the spec; the contract is still worth holding, because a future
	// change that made an unset epoch stamp from the clock would break
	// reproducibility silently, and this would catch it.
	It("leaves the mtime alone when SOURCE_DATE_EPOCH is not set", func() {
		// Setenv registers a cleanup that restores the previous value, so
		// unsetting through it is safe even when the developer's environment
		// or an outer spec had one set.
		GinkgoT().Setenv("SOURCE_DATE_EPOCH", "")
		Expect(os.Unsetenv("SOURCE_DATE_EPOCH")).To(Succeed())

		staged := filepath.Join(GinkgoT().TempDir(), "doc.md")
		Expect(os.WriteFile(staged, []byte("x\n"), 0o644)).To(Succeed())
		before, err := os.Stat(staged)
		Expect(err).NotTo(HaveOccurred())

		Expect(stampStagedFile(staged)).To(Succeed())

		after, err := os.Stat(staged)
		Expect(err).NotTo(HaveOccurred())
		Expect(after.ModTime()).To(Equal(before.ModTime()),
			"an unset epoch stamped the file anyway")
	})

	// The malformed branch. It must degrade to "unstamped" rather than fail
	// the build -- nfpm is lenient about the same variable, and a build that
	// died on a malformed SOURCE_DATE_EPOCH would be stricter than the tool
	// whose behaviour it is mirroring.
	DescribeTable("leaves the mtime alone when SOURCE_DATE_EPOCH cannot be parsed",
		func(epoch string) {
			GinkgoT().Setenv("SOURCE_DATE_EPOCH", epoch)

			staged := filepath.Join(GinkgoT().TempDir(), "doc.md")
			Expect(os.WriteFile(staged, []byte("x\n"), 0o644)).To(Succeed())
			before, err := os.Stat(staged)
			Expect(err).NotTo(HaveOccurred())

			Expect(stampStagedFile(staged)).To(Succeed(), "a malformed epoch must not fail the build")

			after, err := os.Stat(staged)
			Expect(err).NotTo(HaveOccurred())
			Expect(after.ModTime()).To(Equal(before.ModTime()),
				"the file was stamped from a value that does not parse")
		},
		Entry("not a number", "not-a-number"),
		Entry("a float", "1700000000.5"),
		Entry("empty after trimming", " "),
	)

	// The whole reason this enumerates through `git ls-files` rather than
	// walking docs/. A working tree routinely holds untracked drafts, notes
	// and scratch files under docs/, and a walk would package every one of
	// them into /usr/share/doc on every user's machine. Nothing else would
	// notice: the package builds, installs and works.
	//
	// Run against a scratch checkout rather than this one. The earlier version
	// wrote the untracked draft into the real docs/ and removed it with
	// DeferCleanup -- which holds for a passing run and for an assertion
	// failure, but not for a `go test` timeout, a Ctrl-C or an OOM kill. A
	// spec whose subject is "a stray untracked file under docs/ must never
	// reach a package" should not be able to leave one behind.
	Describe("against a scratch checkout", func() {
		var repo string

		BeforeEach(func() {
			repo = GinkgoT().TempDir()
			// gitIn, not a bare exec.Command: it sets cmd.Env = fixtureEnv(),
			// which strips GIT_* and redirects HOME/XDG_CONFIG_HOME/global
			// config. Without it this fixture inherits the ambient
			// environment, and git exports GIT_DIR, GIT_WORK_TREE,
			// GIT_INDEX_FILE and GIT_OBJECT_DIRECTORY to the hooks it runs --
			// where they outrank `-C`, so `commit` under a pre-push hook
			// writes into the repository being pushed. This suite has paid
			// for that once already; see the note on gitIn in
			// magefile_chart_test.go.
			git := func(args ...string) { gitIn(repo, args...) }
			git("init", "--quiet")
			// Committing needs an identity, and the ambient one may be absent
			// on a CI runner.
			git("config", "user.email", "spec@example.com")
			git("config", "user.name", "Spec")

			Expect(os.MkdirAll(filepath.Join(repo, "docs"), 0o755)).To(Succeed())
			for path, body := range map[string]string{
				"LICENSE":             "licence\n",
				"README.md":           "readme\n",
				"docs/systemd.md":     "tracked\n",
				"docs/development.md": "tracked too\n",
			} {
				Expect(os.WriteFile(filepath.Join(repo, path), []byte(body), 0o600)).To(Succeed())
			}
			git("add", "LICENSE", "README.md", "docs")
			git("commit", "--quiet", "-m", "fixture")
		})

		// A tracked symlink under docs/ must not become a copy of whatever it
		// points at. `git ls-files` lists a symlink (mode 120000) exactly like
		// any other path, and os.ReadFile follows it -- so before the Lstat
		// guard this staged the LINK TARGET, and the target can be outside the
		// checkout entirely.
		//
		// The fixture points at a file outside repoRoot on purpose: a link to a
		// sibling inside the tree would be copied into a package that was going
		// to contain that content anyway, so it cannot distinguish a guard from
		// its absence. The escape is the thing being refused.
		It("refuses a tracked symlink rather than copying what it points at", func() {
			secret := filepath.Join(GinkgoT().TempDir(), "build-host-secret")
			Expect(os.WriteFile(secret, []byte("NOT-FOR-A-PACKAGE\n"), 0o600)).To(Succeed())

			link := filepath.Join(repo, "docs", "innocent.md")
			Expect(os.Symlink(secret, link)).To(Succeed())
			gitIn(repo, "add", "--", "docs/innocent.md")
			gitIn(repo, "commit", "--quiet", "-m", "a symlink that looks like a document")

			// The premise: git must consider this tracked AND a symlink, or the
			// spec proves nothing about the path the guard is on.
			Expect(gitIn(repo, "ls-files", "-s", "--", "docs/innocent.md")).
				To(HavePrefix("120000"), "the fixture is not a tracked symlink")

			dest := GinkgoT().TempDir()
			err := stageDocTreeFrom(repo, dest)
			Expect(err).To(HaveOccurred(), "the symlink was staged")
			Expect(err).To(MatchError(And(
				ContainSubstring("symbolic link"),
				ContainSubstring("from the build host"),
			)))

			// And nothing of the target reached the staging tree.
			staged := filepath.Join(dest, "docs", "innocent.md")
			Expect(staged).NotTo(BeAnExistingFile())
		})

		// The refusal's wording for every kind of non-regular file, not only
		// the symlink above. The refusal itself is one !IsRegular() check, so
		// what is untested otherwise is only what the message calls the path
		// -- but the directory case is the plausible one: the ls-files
		// enumeration lists a submodule under docs/ as a single path, and
		// Lstat on it reports a directory. Named in octal it would explain
		// nothing.
		DescribeTable("names each kind of non-regular file in words",
			func(mode os.FileMode, want string) {
				Expect(stagedFileKind(mode)).To(Equal(want))
			},
			Entry("a symbolic link", os.ModeSymlink, "symbolic link"),
			Entry("a directory, as a tracked submodule appears", os.ModeDir|0o755, "directory"),
			Entry("a device node", os.ModeDevice, "device node"),
			Entry("a character device", os.ModeDevice|os.ModeCharDevice, "device node"),
			Entry("a named pipe", os.ModeNamedPipe, "named pipe"),
			Entry("a socket", os.ModeSocket, "socket"),
			// Anything else falls through to Go's own rendering of the type
			// bits rather than to an empty string or a mode number.
			Entry("an irregular file", os.ModeIrregular, os.ModeIrregular.String()),
		)

		// gitListFiles' error path, and the message stageDocTreeFrom wraps it
		// in. Neither was driven: every fixture here is a real checkout, so
		// `git ls-files` always succeeded and the whole branch was dead to the
		// suite.
		//
		// It matters because of WHO hits it. Packaging enumerates the
		// documentation from git, so the failure lands on anyone building from
		// an unpacked source archive rather than a clone -- a distribution
		// packager, most likely -- and the bare git error ("not a git
		// repository") explains nothing about why a packaging step wanted one.
		// The wrapper exists to say that, so it is worth pinning that it does.
		It("explains itself when the source tree is not a git checkout", func() {
			notARepo := GinkgoT().TempDir()
			err := stageDocTreeFrom(notARepo, GinkgoT().TempDir())
			Expect(err).To(HaveOccurred(), "a directory with no .git staged cleanly")
			Expect(err).To(MatchError(And(
				ContainSubstring("listing tracked documentation"),
				ContainSubstring("needs a git checkout"),
			)), "the wrapper did not explain why a packaging step wanted git")
			// git's own stderr is carried through rather than swallowed: it
			// names the actual fault, and a wrapper that replaced it would
			// leave the reader guessing between "no git" and "no repository".
			Expect(err.Error()).To(ContainSubstring("repository"))
		})

		It("stages tracked files only, not an untracked draft under docs/", func() {
			draft := filepath.Join(repo, "docs", "draft.md")
			Expect(os.WriteFile(draft, []byte("not for packaging\n"), 0o644)).To(Succeed())

			// The premise: git must actually consider this untracked. A spec
			// that silently ran against a tracked file would prove nothing.
			// Through gitIn for the same reason: a premise check that read a
			// leaked repository would confirm the premise against the wrong
			// tree.
			Expect(gitIn(repo, "ls-files", "--", "docs/draft.md")).To(BeEmpty(),
				"the fixture is tracked, so this spec proves nothing")

			dest := GinkgoT().TempDir()
			Expect(stageDocTreeFrom(repo, dest)).To(Succeed())

			Expect(filepath.Join(dest, "docs", "draft.md")).NotTo(BeAnExistingFile())
			// And its tracked neighbours did stage, so the absence above is
			// exclusion rather than a doc tree that failed to stage at all.
			Expect(filepath.Join(dest, "docs", "systemd.md")).To(BeAnExistingFile())
			Expect(filepath.Join(dest, "LICENSE")).To(BeAnExistingFile())
		})

		// What lands in the package must not depend on the mode a document
		// happens to carry in somebody's checkout, nor on the umask of the
		// build host -- otherwise one commit yields packages whose docs are
		// world-readable on one machine and not on another. The fixtures are
		// written 0600 above precisely so a copy that preserved the source
		// mode would fail here.
		// The mode promise under a umask that would otherwise break it.
		// os.WriteFile's mode is masked by the process umask, so before the
		// explicit Chmod this staged 0640 under 0027 and the packages' docs
		// differed by build host. The sibling spec below covers the source
		// mode; this one covers the umask, and they are separate axes.
		It("stages 0644 even under a umask that would mask it", func() {
			old := syscall.Umask(0o027)
			DeferCleanup(func() { syscall.Umask(old) })

			dest := GinkgoT().TempDir()
			Expect(stageDocTreeFrom(repo, dest)).To(Succeed())

			info, err := os.Stat(filepath.Join(dest, "LICENSE"))
			Expect(err).NotTo(HaveOccurred())
			Expect(info.Mode().Perm()).To(Equal(os.FileMode(0o644)),
				"the umask reached the staged file, so the package's docs depend on the build host")
		})

		// The directories, which the spec above does not reach. os.MkdirAll is
		// masked exactly as os.WriteFile is, and nfpm takes a tree entry's mode
		// from disk, so under 0077 this shipped a /usr/share/doc/vx-cadno
		// that non-root cannot open -- with every FILE inside it correctly
		// 0644. Asserting the file alone could not see it, and did not.
		//
		// Every directory, including the staging root: nfpm walks the tree from
		// there, so a masked root is a masked /usr/share/doc/vx-cadno.
		It("stages every directory 0755 even under a umask that would mask it", func() {
			old := syscall.Umask(0o077)
			DeferCleanup(func() { syscall.Umask(old) })

			dest := GinkgoT().TempDir()
			Expect(stageDocTreeFrom(repo, dest)).To(Succeed())

			var checked int
			Expect(filepath.WalkDir(dest, func(path string, d os.DirEntry, err error) error {
				if err != nil {
					return err
				}
				if !d.IsDir() {
					return nil
				}
				checked++
				info, statErr := d.Info()
				if statErr != nil {
					return statErr
				}
				Expect(info.Mode().Perm()).To(Equal(os.FileMode(0o755)),
					"%s carries the build host's umask, so the packaged documentation "+
						"directory is unreadable to non-root on this machine and not on another",
					path)
				return nil
			})).To(Succeed())
			// The fixture has docs/, so there is more than the root to check --
			// a walk that found only the root would assert almost nothing.
			Expect(checked).To(BeNumerically(">=", 2),
				"the fixture staged no subdirectory, so this spec did not test what it claims")
		})

		It("stages every file 0644 regardless of the source mode", func() {
			dest := GinkgoT().TempDir()
			Expect(stageDocTreeFrom(repo, dest)).To(Succeed())

			for _, rel := range []string{"LICENSE", "README.md", filepath.Join("docs", "systemd.md")} {
				info, err := os.Stat(filepath.Join(dest, rel))
				Expect(err).NotTo(HaveOccurred())
				Expect(info.Mode().Perm()).To(Equal(os.FileMode(0o644)), "mode of %s", rel)
			}
		})
	})

	// The floor exists because `git ls-files` says nothing and exits 0 when
	// its pathspec matches nothing, which would package an empty doc tree.
	Describe("checkDocTreeFloor", func() {
		It("accepts an enumeration carrying the files that must be there", func() {
			Expect(checkDocTreeFloor([]string{"LICENSE", "README.md", "docs/systemd.md"})).To(Succeed())
		})

		DescribeTable("rejects an enumeration that is wrong rather than empty",
			func(paths []string, missing string) {
				err := checkDocTreeFloor(paths)
				Expect(err).To(MatchError(And(
					ContainSubstring(fmt.Sprintf("git tracks no %q", missing)),
					ContainSubstring("wrong rather than empty"))))
			},
			Entry("nothing at all", []string(nil), "LICENSE"),
			Entry("docs but no LICENSE", []string{"README.md", "docs/systemd.md"}, "LICENSE"),
			Entry("LICENSE but no README", []string{"LICENSE", "docs/systemd.md"}, "README.md"),
		)

		// The case the floor previously could not fail on. docs/ is the one
		// entry whose pathspec can stop matching by itself -- a rename, a run
		// from a subdirectory -- and it was the one entry the floor did not
		// check, so LICENSE and README would have shipped beside an empty
		// tree. Its own It because it fails with its own message.
		It("rejects an enumeration carrying the two files but nothing from docs/", func() {
			err := checkDocTreeFloor([]string{"LICENSE", "README.md"})
			Expect(err).To(MatchError(And(
				ContainSubstring(`git tracks no path under "docs/"`),
				ContainSubstring("wrong rather than empty"))))
		})
	})
})

var _ = Describe("renderUnitFrom", func() {
	// The guard exists so that deleting the placeholder cannot render
	// "successfully" and ship a unit naming the wrong prefix. Reaching it
	// needs a template without one, which is why renderUnit was split.
	It("refuses a template with no placeholder, rather than rendering it unchanged", func() {
		_, err := renderUnitFrom([]byte("[Service]\nExecStart=/usr/bin/vx-cadno\n"), packageUnitBindir)
		Expect(err).To(MatchError(And(
			ContainSubstring("contains no "+unitBindirPlaceholder),
			ContainSubstring("hard-coded"))))
	})

	It("substitutes every occurrence, not just the first", func() {
		out, err := renderUnitFrom([]byte("A=@BINDIR@/x\nB=@BINDIR@/y\n"), "/usr/bin")
		Expect(err).NotTo(HaveOccurred())
		Expect(string(out)).To(Equal("A=/usr/bin/x\nB=/usr/bin/y\n"))
	})
})

var _ = Describe("Build.Unit", func() {
	It("refuses a bindir that is not absolute, naming both channels", func() {
		err := Build{}.Unit("usr/bin")
		Expect(err).To(MatchError(And(
			ContainSubstring("is not an absolute path"),
			ContainSubstring(tarballUnitBindir),
			ContainSubstring(packageUnitBindir))))
	})

	// Build.Unit's own success path, through the seam it delegates to.
	//
	// The block below pins what writeRenderedUnit RETURNS. That is the data,
	// and it is not the same thing as the message consuming it: reverting this
	// Fprintf to print the raw `bindir` -- a doubled slash in the printed
	// ExecStart, over a correctly rendered file -- once left every spec in
	// this file green, because nothing observed the print at all.
	Describe("buildUnitInto", func() {
		// THE TRAILING SLASH IS THE TEST. With "/opt/openvox/bin" the fixed and
		// the unfixed code print the identical line, so a fixture without it
		// asserts nothing and would pass against the bug. With it, the fixed
		// code prints ".../bin/vx-cadno" and the unfixed ".../bin//vx-cadno".
		It("prints the trimmed bindir, not the argument it was given", func() {
			var out bytes.Buffer
			dir := GinkgoT().TempDir()

			Expect(buildUnitInto(&out, dir, "/opt/openvox/bin/")).To(Succeed())

			Expect(out.String()).To(ContainSubstring("ExecStart=/opt/openvox/bin/vx-cadno"))
			Expect(out.String()).NotTo(ContainSubstring("//vx-cadno"),
				"the message was built from the raw argument rather than the rendered value")
			// And it names the file it wrote, which is the other half of a
			// message whose whole job is to tell the operator what happened.
			Expect(out.String()).To(ContainSubstring(filepath.Join(dir, distUnitFile)))
		})

		// The unit on disk was always correct; it is the message that was
		// wrong. Asserting both together is what stops a future fix to one
		// being mistaken for a fix to the other.
		It("writes the unit as well as reporting it", func() {
			var out bytes.Buffer
			dir := GinkgoT().TempDir()

			Expect(buildUnitInto(&out, dir, "/opt/openvox/bin/")).To(Succeed())

			body, err := os.ReadFile(filepath.Join(dir, distUnitFile))
			Expect(err).NotTo(HaveOccurred())
			Expect(string(body)).To(ContainSubstring("ExecStart=/opt/openvox/bin/vx-cadno"))
			Expect(string(body)).NotTo(ContainSubstring("//vx-cadno"))
		})

		// The refusal reaches the seam too, and prints nothing when it fires:
		// a message about a unit that was not written is worse than silence.
		It("refuses a relative bindir without writing or printing", func() {
			var out bytes.Buffer
			dir := GinkgoT().TempDir()

			Expect(buildUnitInto(&out, dir, "usr/bin")).To(MatchError(
				ContainSubstring("is not an absolute path")))
			Expect(out.String()).To(BeEmpty(), "it reported writing a unit it refused to write")
			Expect(filepath.Join(dir, distUnitFile)).NotTo(BeAnExistingFile())
		})
	})

	// The success path goes through writeRenderedUnit against a temporary
	// directory, so no spec writes into the repository's own dist/.
	Describe("writeRenderedUnit", func() {
		It("writes a unit rendered for the bindir it was given", func() {
			dir := GinkgoT().TempDir()
			out, trimmed, err := writeRenderedUnit(dir, "/opt/openvox/bin")
			Expect(err).NotTo(HaveOccurred())
			Expect(out).To(Equal(filepath.Join(dir, distUnitFile)))
			Expect(trimmed).To(Equal("/opt/openvox/bin"))

			body, err := os.ReadFile(out)
			Expect(err).NotTo(HaveOccurred())
			Expect(string(body)).To(ContainSubstring("ExecStart=/opt/openvox/bin/vx-cadno"))
			Expect(string(body)).NotTo(ContainSubstring(unitBindirPlaceholder))
		})

		It("trims a trailing slash rather than doubling it", func() {
			dir := GinkgoT().TempDir()
			out, trimmed, err := writeRenderedUnit(dir, "/opt/openvox/bin/")
			Expect(err).NotTo(HaveOccurred())

			body, err := os.ReadFile(out)
			Expect(err).NotTo(HaveOccurred())
			Expect(string(body)).To(ContainSubstring("ExecStart=/opt/openvox/bin/vx-cadno"))
			Expect(string(body)).NotTo(ContainSubstring("//vx-cadno"))

			// The rendered unit was never the half that was wrong. Build.Unit
			// trimmed the raw argument a SECOND time for the line it prints,
			// so the defect -- "ExecStart=/opt/bin//..." in the message, over a
			// correctly rendered file -- lived entirely
			// in that duplicate. This is the returned value the message now
			// uses, and the regression anchor for it.
			Expect(trimmed).To(Equal("/opt/openvox/bin"))
		})

		It("creates the destination directory when it is not there", func() {
			dir := filepath.Join(GinkgoT().TempDir(), "nested", "dist")
			_, _, err := writeRenderedUnit(dir, packageUnitBindir)
			Expect(err).NotTo(HaveOccurred())
			Expect(filepath.Join(dir, distUnitFile)).To(BeAnExistingFile())
		})
	})
})

// runFirstBootFunc sources the script far enough to define its functions, then
// evaluates one shell expression against them.
//
// The script guards its executable section behind the binaries check, so
// sourcing it outright would run provisioning. Instead everything up to the
// "-- Run --" banner is taken, which is definitions only.
func runFirstBootFunc(expr string) (bool, error) {
	// firstBootDefs owns the banner split. This function used to carry its own
	// copy of it, so the contract with the shipped script -- that everything
	// above "# -- Run ---" can be sourced without provisioning anything -- was
	// stated twice and could drift in one place only.
	defs, err := firstBootDefs()
	if err != nil {
		return false, err
	}

	script := defs + "\n" + expr + "\n"
	cmd := exec.Command("sh", "-c", script)
	cmd.Env = append(os.Environ(), "VX_CADNO_SSLDIR=/nonexistent", "VX_CADNO_BINDIR=/nonexistent")
	cmd.Env = append(cmd.Env, firstBootHostPins()...)
	if err := cmd.Run(); err != nil {
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			return false, nil
		}
		return false, err
	}
	return true, nil
}

var _ = Describe("first-boot's certname allow-list", func() {
	// The certificate name is joined to a path and passed to --cert-out and
	// --key-out, and two of its three sources are not under this host's
	// control in the way they look: `hostname -f` is whatever reverse DNS
	// answers, and puppet.conf is writable by anything with access to it.
	//
	// This runs the shipped shell function, not a restatement of it.
	DescribeTable("is_safe_certname",
		func(name string, want bool) {
			got, err := runFirstBootFunc("is_safe_certname " + shellQuote(name))
			Expect(err).NotTo(HaveOccurred())
			Expect(got).To(Equal(want), "is_safe_certname %q", name)
		},
		Entry("an ordinary FQDN", "ca.example.com", true),
		Entry("a short name", "ca", true),
		Entry("digits, dots, dashes and underscores", "ca-01_test.example.com", true),

		// The traversal this allow-list exists for: it has a dot and is not a
		// localhost form, so the reachability check accepts it.
		Entry("a relative traversal", "../../../etc/x.example.com", false),
		Entry("an absolute path", "/etc/puppetlabs/x.example.com", false),
		Entry("a bare slash", "a/b.example.com", false),
		Entry("a backslash", `a\b.example.com`, false),
		Entry("empty", "", false),
		Entry("a leading dash, which a command could read as an option", "-rf.example.com", false),
		Entry("dot", ".", false),
		Entry("dot-dot", "..", false),
		Entry("a shell metacharacter", "a;rm -rf /.example.com", false),
		Entry("a newline", "ca.example.com\nevil", false),
		Entry("a space", "ca example.com", false),
	)

	// The reachability check is a separate question from safety, and every
	// source is put through both.
	DescribeTable("is_localhost_name covers both callers' patterns",
		func(name string, want bool) {
			got, err := runFirstBootFunc("is_localhost_name " + shellQuote(name))
			Expect(err).NotTo(HaveOccurred())
			Expect(got).To(Equal(want), "is_localhost_name %q", name)
		},
		Entry("localhost", "localhost", true),
		Entry("localhost.localdomain", "localhost.localdomain", true),
		Entry("localhost6", "localhost6", true),
		// The pattern the two duplicated copies disagreed about: it was
		// rejected as an FQDN and accepted as a short hostname.
		Entry("any .localdomain name", "box.localdomain", true),
		Entry("a real name", "ca.example.com", false),
	)
})

// rpmContents expands an rpm's payload to a scratch directory and returns the
// body of every regular file in it, keyed by installed path.
//
// rpmPayload above reads the HEADER -- modes, ownership, the config and
// noreplace flags -- and discards the payload bytes entirely. So the rpm block
// asserted no file content at all, while claiming "everything asserted of the
// deb is asserted here too": the deb opens the unit and the configuration file
// and checks what is in them, and the rpm had no counterpart for either. A
// package that installed the tarball's own unit, or the wrong binary under
// each name, satisfied every rpm assertion in this file.
func rpmContents(path string) (map[string]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	r, err := rpmutils.ReadRpm(f)
	if err != nil {
		return nil, err
	}
	dest := GinkgoT().TempDir()
	if err := r.ExpandPayload(dest); err != nil {
		return nil, err
	}

	out := map[string]string{}
	err = filepath.WalkDir(dest, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !d.Type().IsRegular() {
			return nil
		}
		body, readErr := os.ReadFile(p)
		if readErr != nil {
			return readErr
		}
		rel, relErr := filepath.Rel(dest, p)
		if relErr != nil {
			return relErr
		}
		out["/"+filepath.ToSlash(rel)] = string(body)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// rpmFile is one entry of an rpm's payload, with the metadata that decides how
// it is installed.
type rpmFile struct {
	dir       bool
	mode      int
	owner     string
	group     string
	config    bool
	noreplace bool
}

// rpmPayload returns an rpm's installed files by path.
//
// The deb reader above is hand-written; this one is not, and the reason is
// not the one this comment used to give. It claimed both of the deb's formats
// were in the standard library: `archive/tar` is, `ar` is not, and an ar
// reader is in the module graph already -- github.com/anchore/ar, nfpm's
// own indirect dependency.
//
// The real reason is the cost of promoting it. Using it here would make an
// indirect dependency direct for test use only, which changes what the module
// declares it depends on; an ar header is six fixed-width text fields and a
// magic string, so hand-writing it is cheap and total. An rpm header is
// neither, so this uses the reader nfpm already depends on rather than a
// second hand-rolled parser -- the risk in parsing one by hand is getting it
// subtly wrong and asserting against the mistake.
func rpmPayload(path string) (map[string]rpmFile, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	r, err := rpmutils.ReadRpm(f)
	if err != nil {
		return nil, err
	}
	entries, err := r.Header.GetFiles()
	if err != nil {
		return nil, err
	}

	out := make(map[string]rpmFile, len(entries))
	for _, e := range entries {
		out[e.Name()] = rpmFile{
			dir:       e.Mode()&0o170000 == 0o040000,
			mode:      e.Mode() & 0o7777,
			owner:     e.UserName(),
			group:     e.GroupName(),
			config:    e.Flags()&rpmutils.RPMFILE_CONFIG != 0,
			noreplace: e.Flags()&rpmutils.RPMFILE_NOREPLACE != 0,
		}
	}
	return out, nil
}

// rpmScriptlets returns the rpm's scriptlets by tag name. They live in the
// header rather than the payload, so a package can carry every file this
// suite asserts and still run nothing at install or erase time.
func rpmScriptlets(path string) (map[string]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	r, err := rpmutils.ReadRpm(f)
	if err != nil {
		return nil, err
	}
	out := map[string]string{}
	for name, tag := range map[string]int{
		"prein":  rpmutils.PREIN,
		"postin": rpmutils.POSTIN,
		"preun":  rpmutils.PREUN,
		"postun": rpmutils.POSTUN,
		// RPMTAG_POSTTRANS, which rpmutils has no name for.
		"posttrans": 1152,
	} {
		// A missing tag is not an error here: reporting it as an absent key
		// is what lets a spec say which scriptlet is missing.
		if !r.Header.HasTag(tag) {
			continue
		}
		body, err := r.Header.GetString(tag)
		if err != nil {
			return nil, fmt.Errorf("reading the %s scriptlet: %w", name, err)
		}
		out[name] = body
	}
	return out, nil
}

// rpmRequires returns the rpm's declared runtime dependencies. Like the
// scriptlets these are header tags, so a package can carry every file and
// script this suite asserts and still declare that it needs nothing.
func rpmRequires(path string) ([]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	r, err := rpmutils.ReadRpm(f)
	if err != nil {
		return nil, err
	}
	return r.Header.GetStrings(rpmutils.REQUIRENAME)
}

var _ = Describe("the rpm's payload", func() {
	// The deb and the rpm come out of one code path, but "one code path" is an
	// argument, not a check: nfpm renders per-format metadata differently for
	// each, and only the deb's was ever opened. Everything asserted of the deb
	// is asserted here too.
	var (
		distDir  string
		files    map[string]rpmFile
		contents map[string]string
	)
	const ver = "9.9.9"

	BeforeEach(func() {
		distDir = GinkgoT().TempDir()
		variant := distVariantSpec{
			name:     "linux_amd64",
			env:      map[string]string{"GOOS": "linux", "GOARCH": "amd64"},
			packaged: true,
		}

		stageDistTarball(distDir, ver, variant)

		_, err := buildVariantPackages(distDir, ver, variant)
		Expect(err).NotTo(HaveOccurred())
		files, err = rpmPayload(filepath.Join(distDir, "vx-cadno-9.9.9-1.x86_64.rpm"))
		Expect(err).NotTo(HaveOccurred())
		contents, err = rpmContents(filepath.Join(distDir, "vx-cadno-9.9.9-1.x86_64.rpm"))
		Expect(err).NotTo(HaveOccurred())
	})

	DescribeTable("installs the payload entry",
		func(path string, mode int) {
			Expect(files).To(HaveKey(path))
			Expect(files[path].mode).To(Equal(mode), "mode of %s", path)
		},
		Entry("the server binary", "/usr/bin/vx-cadno", 0o755),
		Entry("the operator CLI", "/usr/bin/vx-cadno-ctl", 0o755),
		Entry("the service unit", "/usr/lib/systemd/system/vx-cadno.service", 0o644),
		Entry("the provisioning oneshot", "/usr/lib/systemd/system/vx-cadno-first-boot.service", 0o644),
		Entry("the provisioning script", "/usr/libexec/vx-cadno/first-boot", 0o755),
		Entry("the environment recorder", "/usr/libexec/vx-cadno/record-environment", 0o755),
		Entry("the CLI configuration writer", "/usr/libexec/vx-cadno/write-ctl-config", 0o755),
		Entry("the sysusers declaration", "/usr/lib/sysusers.d/vx-cadno.conf", 0o644),
		Entry("the configuration file", "/etc/vx-cadno/config.yaml", 0o640),
	)

	// The rpm reads /etc/sysconfig through the units' own line; a Debian
	// drop-in here would also clear ExecStartPost= and take record-environment
	// off the oneshot, silently.
	DescribeTable("ships none of the deb's drop-ins",
		func(path string) {
			Expect(files).NotTo(HaveKey(path))
		},
		Entry("the service's", "/usr/lib/systemd/system/vx-cadno.service.d/00-debian.conf"),
		Entry("the oneshot's", "/usr/lib/systemd/system/vx-cadno-first-boot.service.d/00-debian.conf"),
	)

	// The rpm's counterparts to the deb's content assertions, which is what
	// makes this block's opening claim true. See rpmContents.
	It("ships the unit rendered for /usr/bin, not the tarball's copy", func() {
		unit := contents["/usr/lib/systemd/system/vx-cadno.service"]
		Expect(unit).To(ContainSubstring("ExecStart=" + packageUnitBindir + "/vx-cadno"))
		Expect(unit).NotTo(ContainSubstring("ExecStart=" + tarballUnitBindir + "/vx-cadno"))
		Expect(unit).NotTo(ContainSubstring(unitBindirPlaceholder))
	})

	DescribeTable("installs the right binary at each path",
		func(path, name string) {
			Expect(contents).To(HaveKey(path))
			Expect(contents[path]).To(Equal(distBinaryBody(name)),
				"%s does not hold %s", path, name)
		},
		Entry("the server binary", "/usr/bin/vx-cadno", "vx-cadno"),
		Entry("the operator CLI", "/usr/bin/vx-cadno-ctl", "vx-cadno-ctl"),
	)

	// The deb's assertions, not weaker ones. `ContainSubstring("port:")` passes
	// for a file carrying `port: 8140` -- the single regression the shipped
	// configuration exists to prevent, on the format dnf installs beside
	// OpenVox Server, which binds 8140 itself. This block claims everything
	// asserted of the deb is asserted here too, so it has to be the same
	// assertion and not the same subject.
	DescribeTable("sets the settings a packaged install cannot start without",
		func(pattern string) {
			Expect(contents["/etc/vx-cadno/config.yaml"]).To(MatchRegexp(pattern))
		},
		// 8141, not the binary's built-in 8140: a package is what gets
		// installed alongside Server.
		Entry("port", `(?m)^port: 8141$`),
		// No built-in default: "cadir is required".
		Entry("cadir", `(?m)^cadir: /etc/puppetlabs/puppet/ssl/ca$`),
		// Without these the server refuses plain HTTP on 0.0.0.0.
		Entry("tls_cert", `(?m)^tls_cert: /etc/puppetlabs/puppet/ssl/certs/vx-cadno-server\.pem$`),
		Entry("tls_key", `(?m)^tls_key: /etc/puppetlabs/puppet/ssl/private_keys/vx-cadno-server\.pem$`),
	)

	It("carries the documentation tree with its repository layout", func() {
		Expect(contents).To(HaveKey("/usr/share/doc/vx-cadno/LICENSE"))
		Expect(contents).To(HaveKey("/usr/share/doc/vx-cadno/README.md"))
		Expect(contents).To(HaveKey("/usr/share/doc/vx-cadno/docs/systemd.md"))
	})

	// Asserted against a built package rather than inferred from nfpm's
	// source. An rpm that installed the config without noreplace would
	// overwrite an operator's edits on every update.
	It("marks the configuration file %config(noreplace)", func() {
		cfg := files["/etc/vx-cadno/config.yaml"]
		Expect(cfg.config).To(BeTrue(), "config.yaml is not marked %%config")
		Expect(cfg.noreplace).To(BeTrue(), "config.yaml is %%config but not noreplace")
	})

	It("marks nothing else as configuration", func() {
		for path, f := range files {
			if path == "/etc/vx-cadno/config.yaml" {
				continue
			}
			Expect(f.config).To(BeFalse(), "%s is marked %%config and should not be", path)
		}
	})

	// rpm removes a directory on erase only when a package owns it, and owns
	// one only when the header lists it. nfpm lists none implicitly, so these
	// two outlived every `dnf remove`, empty and owned by nothing
	// (openvox-ca#640). Declared 0755 root:root, the mode rpm gave them
	// implicitly, because rpm re-applies a declared mode on every upgrade.
	DescribeTable("owns the directories it creates, so that erasing it removes them",
		func(path string) {
			Expect(files).To(HaveKey(path), "the rpm does not own %s", path)
			Expect(files[path].dir).To(BeTrue(), "%s is not a directory entry", path)
			Expect(files[path].mode).To(Equal(0o755), "mode of %s", path)
			Expect(files[path].owner).To(Equal("root"), "owner of %s", path)
			Expect(files[path].group).To(Equal("root"), "group of %s", path)
		},
		Entry("the configuration directory", "/etc/vx-cadno"),
		Entry("the libexec directory", "/usr/libexec/vx-cadno"),
	)

	It("gives the configuration file to root:puppet", func() {
		Expect(files["/etc/vx-cadno/config.yaml"].owner).To(Equal("root"))
		Expect(files["/etc/vx-cadno/config.yaml"].group).To(Equal("puppet"))
	})

	It("carries the documentation tree", func() {
		Expect(files).To(HaveKey("/usr/share/doc/vx-cadno/LICENSE"))
		Expect(files).To(HaveKey("/usr/share/doc/vx-cadno/README.md"))
		Expect(files).To(HaveKey("/usr/share/doc/vx-cadno/docs/systemd.md"))
	})

	// rpm deletes a symlink standing where a package lists a directory, and on
	// every install and upgrade applies the listed owner and mode to whatever
	// the symlink points at. OpenVox Server makes ssl/ca a symlink to its own
	// CA directory, so listing it did both to OpenVox Server (vx-cadno#823,
	// #837). ssl-dirs makes what the units need.
	It("ships nothing under /etc/puppetlabs", func() {
		Expect(files).To(HaveKey("/usr/libexec/vx-cadno/ssl-dirs"), "the listing is not the payload's")
		for path := range files {
			Expect(path).NotTo(HavePrefix("/etc/puppetlabs"))
		}
	})

	// The rpm half of what "the deb's control archive" asserts. Scriptlets are
	// header tags rather than payload entries, so an rpm can carry every file
	// checked above and still create no account, enable nothing, and stop
	// nothing on erase.
	Describe("the scriptlets", func() {
		var scriptlets map[string]string

		BeforeEach(func() {
			var err error
			scriptlets, err = rpmScriptlets(filepath.Join(distDir, "vx-cadno-9.9.9-1.x86_64.rpm"))
			Expect(err).NotTo(HaveOccurred())
		})

		// The rpm names the same three tools under its own package names --
		// shadow-utils where the deb says passwd. Asserted separately from
		// the deb because the two lists live in separate `overrides:` blocks
		// in nfpm.yaml, so an edit can correct one and leave the other.
		It("declares the runtime dependencies first-boot needs", func() {
			requires, err := rpmRequires(filepath.Join(distDir, "vx-cadno-9.9.9-1.x86_64.rpm"))
			Expect(err).NotTo(HaveOccurred())
			Expect(requires).To(ContainElements("hostname", "systemd", "shadow-utils"))
		})

		DescribeTable("carries the scriptlet rpm will run",
			func(tag, src string) {
				want, err := os.ReadFile(src)
				Expect(err).NotTo(HaveOccurred())
				Expect(scriptlets).To(HaveKey(tag))
				Expect(scriptlets[tag]).To(Equal(string(want)),
					"the %s scriptlet is not the script at %s", tag, src)
			},
			Entry("%pre", "prein", "packaging/scripts/preinstall"),
			Entry("%post", "postin", "packaging/scripts/postinstall"),
			Entry("%preun", "preun", "packaging/scripts/preremove"),
			Entry("%postun", "postun", "packaging/scripts/postremove"),
			Entry("%posttrans", "posttrans", "packaging/scripts/posttrans"),
		)
	})
})

// firstBootDefs returns the provisioning script's definitions -- everything
// above the "-- Run --" banner -- so a spec can call one function without
// running provisioning.
func firstBootDefs() (string, error) {
	src, err := os.ReadFile(firstBootScriptPath)
	if err != nil {
		return "", err
	}
	const banner = "# -- Run ---"
	i := bytes.Index(src, []byte(banner))
	if i < 0 {
		return "", fmt.Errorf("%s has no %q banner, so the definitions cannot be separated from the "+
			"code that runs provisioning", firstBootScriptPath, banner)
	}
	return string(src[:i]), nil
}

// firstBootHostPins neutralises every variable first-boot reads from the
// environment that would otherwise let the developer's own machine decide what
// a spec asserts.
//
// The server's own overrides are the ones that matter and the ones that are
// easiest to miss: first-boot honours VX_CADNO_CONFIG, VX_CADNO_CADIR and
// VX_CADNO_STORAGE_BACKEND because the SERVER honours them, so a maintainer
// who happens to export VX_CADNO_STORAGE_BACKEND=redis in their shell would
// watch the backend-refusal specs fail against a script that is behaving
// exactly as designed. VX_CADNO_CADIR and VX_CADNO_STORAGE_BACKEND are
// pinned empty rather than absent, because every read site uses ${VAR:-...}
// and treats empty as unset; VX_CADNO_CONFIG is redirected instead, for the
// reason given in the list below.
func firstBootHostPins() []string {
	GinkgoHelper()
	pin := GinkgoT().TempDir()
	return []string{
		// Cleared, not redirected: these are the server's own environment
		// overrides, and a spec that wants one sets it in extraEnv.
		// VX_CADNO_CONFIG is redirected below instead: it is also the
		// script's own test seam, and its default is a real path.
		"VX_CADNO_CADIR=",
		"VX_CADNO_STORAGE_BACKEND=",

		// Redirected, not cleared. Each of these two names a path the
		// script falls back to when the variable is unset, and both
		// defaults are REAL paths on a developer's machine or a host with a
		// packaged CA:
		//
		//   VX_CADNO_CONFIG       /etc/vx-cadno/config.yaml
		//   VX_CADNO_PUPPET_CONF  /etc/puppetlabs/puppet/puppet.conf
		//
		// Clearing them would therefore hand the script the host's own files,
		// which is the opposite of isolation, so each points into an empty
		// temporary directory instead.
		//
		// They live here rather than in the runners because the runners had a
		// copy each and the copies drifted: when there were three such pins,
		// runFirstBootScript pinned two of them while its comment claimed all
		// three, runFirstBootIn pinned one, runFirstBootFunc none, and four
		// runners built inside individual specs none either.
		//
		// That was a live read of the host, not a latent one -- and it is easy
		// to argue otherwise, which is how an earlier version of this comment
		// came to say "nothing yet". Which function a spec CALLS does not
		// matter: sourcing the definitions resolves CADIR from $CONFIG at the
		// top level, and fails outright on a cadir it cannot read. So every
		// runner that sourced them read /etc/vx-cadno/config.yaml whenever
		// one existed, and on a host whose file sets cadir in a form the
		// reader refuses, every one of those specs would have failed for a
		// reason in the machine rather than the code. Ask what the source
		// does when loaded, not only what the spec invokes.
		//
		// Every runner now takes this list -- first, in the in-spec ones, so a
		// setting the spec makes itself (a puppet.conf it built) still wins.
		// One list, every caller, no drift.
		"VX_CADNO_CONFIG=" + filepath.Join(pin, "no-config.yaml"),
		"VX_CADNO_PUPPET_CONF=" + filepath.Join(pin, "no-puppet.conf"),

		// Cleared, like the first two: systemd sets it for the unit, and a
		// suite run from inside one (a CI runner's service, a developer's
		// `systemd-run`) would otherwise have every spec drop a marker into
		// a real directory. A spec about the marker sets it in extraEnv.
		"RUNTIME_DIRECTORY=",

		// Redirected, for the reason the two above are: OpenVox Server's CA
		// directory, whose contents decide whether provisioning refuses.
		"VX_CADNO_SERVER_CADIR=" + filepath.Join(pin, "puppetserver-ca"),

		// Redirected: where the script looks for puppetserver.service. A host
		// that runs OpenVox Server would otherwise have every spec warn about
		// its CRL. A spec that wants Server installed points one of these at
		// a directory holding the unit file.
		"VX_CADNO_DROPIN_ROOT=" + pin,
		"VX_CADNO_SYSTEMD_RUNTIME=" + pin,
		"VX_CADNO_VENDOR_UNIT_ROOT=" + pin,
		"VX_CADNO_LEGACY_UNIT_ROOT=" + pin,
	}
}

// firstBootResult is what a spec gets back from driving the script.
type firstBootResult struct {
	ok     bool
	output string
}

// runFirstBootIn evaluates a shell expression against the script's definitions
// with a scratch ssldir and bindir, and returns whether it succeeded plus
// everything it wrote to either stream.
func runFirstBootIn(sslDir, binDir, expr string, extraEnv ...string) (firstBootResult, error) {
	defs, err := firstBootDefs()
	if err != nil {
		return firstBootResult{}, err
	}
	cmd := exec.Command("sh", "-c", defs+"\n"+expr+"\n")
	cmd.Env = append(os.Environ(),
		"VX_CADNO_SSLDIR="+sslDir,
		"VX_CADNO_BINDIR="+binDir,
	)
	cmd.Env = append(cmd.Env, firstBootHostPins()...)
	cmd.Env = append(cmd.Env, extraEnv...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			return firstBootResult{ok: false, output: string(out)}, nil
		}
		return firstBootResult{}, err
	}
	return firstBootResult{ok: true, output: string(out)}, nil
}

// stubHelpListing is the `vx-cadno --help` command listing both stubs answer
// with, with or without a `generate` line. It is the only thing
// has_generate_subcommand reads, so it lives in one place: a change to the
// shape that function parses is then one edit, not one per stub.
func stubHelpListing(withGenerate bool) string {
	listing := "Available Commands:\n  csr            Emit a certificate signing request\n"
	if withGenerate {
		listing += "  generate       Mint a certificate offline, without a running server\n"
	}
	return listing + "  help           Help about any command\n"
}

// stubOpenvoxCA writes a fake vx-cadno whose --help output does or does not
// list a `generate` subcommand, and which does nothing else.
func stubOpenvoxCA(binDir string, withGenerate bool) {
	script := "#!/bin/sh\ncase \"${1:-}\" in\n--help) printf '%s' " +
		shellQuote(stubHelpListing(withGenerate)) + "; exit 0 ;;\nesac\nexit 0\n"
	Expect(os.WriteFile(filepath.Join(binDir, "vx-cadno"), []byte(script), 0o755)).To(Succeed())
	Expect(os.WriteFile(filepath.Join(binDir, "vx-cadno-ctl"), []byte("#!/bin/sh\nexit 0\n"), 0o755)).To(Succeed())
}

func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// firstBootUnit is the provisioning oneshot as shipped. Unlike the service
// unit it is not a template: it is packaged verbatim, so what is asserted here
// is what gets installed.
const firstBootUnit = "packaging/systemd/vx-cadno-first-boot.service"

// unitDirectives returns a unit file's directives as key -> values, with every
// occurrence of a key kept: systemd treats a repeated directive as additive
// for some settings and last-wins for others, and a spec that read only the
// first would pass for a unit that overrode it two lines later.
//
// It parses as systemd does in the two respects a spec can trip over: ';'
// starts a comment as '#' does, and whitespace around '=' is not part of the
// key or the value. Without the second, `ProcSubset = pid` -- live to systemd
// -- would be recorded under "ProcSubset ", and every NotTo(HaveKey) spec here
// would pass with the directive switched on.
func unitDirectives(path string) (map[string][]string, error) {
	body, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	out := map[string][]string{}
	for _, line := range strings.Split(string(body), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") || strings.HasPrefix(line, "[") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		k = strings.TrimSpace(k)
		out[k] = append(out[k], strings.TrimSpace(v))
	}
	return out, nil
}

var _ = Describe("the provisioning oneshot's unit", func() {
	// Everything asserted here is a property the packaging depends on and
	// nothing else checks. The payload specs prove the file is installed; they
	// say nothing about what is in it, and each of these directives has a
	// failure mode that is silent at build time and at install time.
	var directives map[string][]string

	BeforeEach(func() {
		var err error
		directives, err = unitDirectives(firstBootUnit)
		Expect(err).NotTo(HaveOccurred())
	})

	// RequiredBy=, and no WantedBy=. With a WantedBy=multi-user.target the
	// oneshot would provision on the next boot after an install, which is the
	// thing this design refuses: installing a package is not consent to create
	// a certificate authority.
	It("is required by the service and wanted by nothing", func() {
		Expect(directives).To(HaveKeyWithValue("RequiredBy", []string{"vx-cadno.service"}))
		Expect(directives).NotTo(HaveKey("WantedBy"),
			"a WantedBy= would provision on the next boot rather than on the first deliberate start")
	})

	// Before=, not After=. This writes to storage directly, so running it
	// beside a live server makes it a second writer to a backend that permits
	// exactly one.
	It("is ordered before the service", func() {
		Expect(directives).To(HaveKeyWithValue("Before", []string{"vx-cadno.service"}))
		for _, v := range directives["After"] {
			Expect(v).NotTo(ContainSubstring("vx-cadno.service"),
				"ordering this after the service makes provisioning a second writer against a live CA")
		}
	})

	// RemainAfterExit=yes is what makes "required by an already-active unit"
	// a no-op, so the oneshot does not re-run on every restart of the service.
	It("is a oneshot that stays active once it has succeeded", func() {
		Expect(directives).To(HaveKeyWithValue("Type", []string{"oneshot"}))
		Expect(directives).To(HaveKeyWithValue("RemainAfterExit", []string{"yes"}))
	})

	// The unit's ExecStart and the path the package installs the script to have
	// to agree, and this is the unit half of that.
	//
	// The other half is asserted against BUILT PACKAGES -- both payload tables
	// carry an entry for /usr/libexec/vx-cadno/first-boot -- so a rename in
	// packaging/nfpm.yaml fails there. This spec used to add a substring grep
	// of nfpm.yaml on the claim that "nothing else would notice a rename",
	// which those two tables falsify; and a grep of the configuration source
	// is the thing this file states a rule against anyway.
	It("runs the provisioning script at the path the package installs it to", func() {
		Expect(directives).To(HaveKeyWithValue("ExecStart",
			[]string{"/usr/libexec/vx-cadno/first-boot"}))
	})

	// The environment file has to reach both units or it records nothing
	// useful: the oneshot reads VX_CADNO_CERTNAME from it as its first name
	// tier, and the service reads VX_CADNO_PUPPET_SERVER. The leading "-" is
	// what lets a host without the file start -- every Debian host, every
	// tarball install, and every EL host before its first provisioning.
	DescribeTable("reads the EL environment file, and starts without it",
		func(path string) {
			d, err := unitDirectives(path)
			Expect(err).NotTo(HaveOccurred())
			Expect(d).To(HaveKeyWithValue("EnvironmentFile", []string{"-/etc/sysconfig/vx-cadno"}))
		},
		Entry("the service", filepath.Join("packaging", "systemd", distUnitFile)),
		Entry("the oneshot", firstBootUnit),
	)

	// "+" is the whole of why record-environment can write /etc/sysconfig and
	// write-ctl-config /etc/vx-cadno, and it belongs on ExecStartPost= and
	// nowhere else: on ExecStart= it would take provisioning itself out of the
	// sandbox and run it as root. The runtime directory is where first-boot
	// leaves the marker both look for, and the only place under
	// ProtectSystem=strict it can.
	It("runs its root steps after provisioning, leaving provisioning confined", func() {
		Expect(directives).To(HaveKeyWithValue("ExecStartPost", []string{
			"+/usr/libexec/vx-cadno/record-environment",
			"+/usr/libexec/vx-cadno/write-ctl-config",
		}))
		Expect(directives).To(HaveKeyWithValue("ExecStart", []string{"/usr/libexec/vx-cadno/first-boot"}))
		Expect(directives).To(HaveKeyWithValue("RuntimeDirectory", []string{"vx-cadno-first-boot"}))
	})

	// It links certs/ca.pem and crl.pem above the CA directory, so it needs
	// the parent -- and the service, which never writes there, must not have
	// it. A ReadWritePaths= that named only the CA directory would fail every
	// link step under ProtectSystem=strict.
	It("gets the parent ssl tree, where the service gets only the CA directory", func() {
		Expect(directives).To(HaveKeyWithValue("ReadWritePaths", []string{"/etc/puppetlabs/puppet/ssl"}))

		service, err := unitDirectives(filepath.Join("packaging", "systemd", distUnitFile))
		Expect(err).NotTo(HaveOccurred())
		Expect(service).To(HaveKeyWithValue("ReadWritePaths", []string{"/etc/puppetlabs/puppet/ssl/ca"}))
	})

	// On a host OpenVox Server set up, ssl/ca is a symbolic link, and once a
	// drop-in grants the parent -- as a file_export target at ssl/crl.pem
	// needs (#825) -- ReadWritePaths= no longer reaches through it: the
	// service starts and then cannot sign or revoke. The bind mount is what
	// still does, so it has to name the same directory. With the "-", a
	// missing directory is reported by vx-cadno, which names it, and not by
	// systemd as 226/NAMESPACE.
	It("keeps the service's CA directory writable through a symbolic link", func() {
		service, err := unitDirectives(filepath.Join("packaging", "systemd", distUnitFile))
		Expect(err).NotTo(HaveOccurred())
		Expect(service["ReadWritePaths"]).To(HaveLen(1))
		Expect(service).To(HaveKeyWithValue("BindPaths", []string{"-" + service["ReadWritePaths"][0]}))
	})

	// OpenVox Server makes ssl/ca a symlink to its own CA directory, which is
	// outside the ssl tree, and taking that CA over writes there. systemd drops
	// a ReadWritePaths= that lies inside another before it resolves symlinks,
	// so only a bind mount of the path reaches the target. The "-" is what
	// lets the unit start once a re-mint has deleted the directory.
	It("can write to the CA directory when ssl/ca is a symlink", func() {
		Expect(directives).To(HaveKeyWithValue("BindPaths", []string{"-/etc/puppetlabs/puppet/ssl/ca"}))
	})

	// Both units run as the account the postinstall creates. A unit naming an
	// account nothing creates fails to start with a message about an unknown
	// user, and neither the package build nor the install says anything.
	DescribeTable("runs as the account the packaging creates",
		func(path string) {
			d, err := unitDirectives(path)
			Expect(err).NotTo(HaveOccurred())
			Expect(d).To(HaveKeyWithValue("User", []string{"puppet"}))
			Expect(d).To(HaveKeyWithValue("Group", []string{"puppet"}))
		},
		Entry("the service", filepath.Join("packaging", "systemd", distUnitFile)),
		Entry("the oneshot", firstBootUnit),
	)

	// RemoveIPC= acts on the UID rather than the unit, and this account is
	// shared with openvox-agent and openvox-server -- so stopping the CA would
	// reap IPC objects belonging to a neighbouring service. It protects
	// nothing here either: vx-cadno's only IPC is an AF_UNIX socketpair,
	// which RemoveIPC= does not cover. Both units must stay without it, and a
	// hardening sweep that adds it back to either is the regression this
	// catches.
	DescribeTable("does not set RemoveIPC, which would reach a shared account",
		func(path string) {
			d, err := unitDirectives(path)
			Expect(err).NotTo(HaveOccurred())
			Expect(d).NotTo(HaveKey("RemoveIPC"),
				"%s sets RemoveIPC on an account shared with openvox-server", path)
		},
		Entry("the service", filepath.Join("packaging", "systemd", distUnitFile)),
		Entry("the oneshot", firstBootUnit),
	)

	// The values themselves, which the drift spec below cannot see: it passes
	// for two units that both loosen a directive together. UMask=0077 takes
	// the group access off the directories the CA creates and an SQLite
	// store, which the service comment accounts for -- so a change here is a
	// decision to revisit, not a tidy-up.
	DescribeTable("sets the confinement chosen for a key-holding process",
		func(path, key, want string) {
			d, err := unitDirectives(path)
			Expect(err).NotTo(HaveOccurred())
			Expect(d).To(HaveKeyWithValue(key, []string{want}), "%s: %s", path, key)
		},
		Entry("the service forbids W+X mappings", filepath.Join("packaging", "systemd", distUnitFile), "MemoryDenyWriteExecute", "yes"),
		Entry("the service masks group and world access at creation", filepath.Join("packaging", "systemd", distUnitFile), "UMask", "0077"),
		Entry("the oneshot forbids W+X mappings", firstBootUnit, "MemoryDenyWriteExecute", "yes"),
		Entry("the oneshot masks group and world access at creation", firstBootUnit, "UMask", "0077"),
	)

	// ProcSubset=pid looks like free hardening and is not. It hides
	// /proc/sys/net/core/somaxconn, so Go caps every listener's backlog at
	// 128, and /proc/stat, so the exporter's process_start_time_seconds
	// vanishes without an error. The service carries it commented out with
	// those costs beside it; a hardening sweep that switches it on in either
	// unit is the regression this catches.
	DescribeTable("leaves ProcSubset unset, which would cost the backlog and a metric",
		func(path string) {
			d, err := unitDirectives(path)
			Expect(err).NotTo(HaveOccurred())
			Expect(d).NotTo(HaveKey("ProcSubset"),
				"%s sets ProcSubset, which caps the listen backlog and drops process_start_time_seconds", path)
		},
		Entry("the service", filepath.Join("packaging", "systemd", distUnitFile)),
		Entry("the oneshot", firstBootUnit),
	)

	// The oneshot handles the CA private key for as long as it takes to sign,
	// so it is no less sensitive than the service -- and the two hardening
	// blocks are maintained by hand in two files. Drift here is silent: the
	// unit still starts, it is simply less confined than the comment in it
	// claims. ReadWritePaths= is excluded because it differs deliberately,
	// and that difference has its own spec above.
	It("keeps the same hardening as the service, bar the writable path", func() {
		hardening := []string{
			"LimitCORE", "NoNewPrivileges", "PrivateTmp", "PrivateDevices",
			"ProtectSystem", "ProtectHome", "ProtectProc", "ProtectClock",
			"ProtectHostname", "ProtectKernelLogs", "ProtectKernelModules",
			"ProtectKernelTunables", "ProtectControlGroups", "RestrictNamespaces",
			"RestrictRealtime", "RestrictSUIDSGID", "LockPersonality",
			"MemoryDenyWriteExecute", "UMask",
			"RestrictAddressFamilies", "SystemCallArchitectures", "SystemCallFilter",
			"SystemCallErrorNumber", "CapabilityBoundingSet", "AmbientCapabilities",
		}
		service, err := unitDirectives(filepath.Join("packaging", "systemd", distUnitFile))
		Expect(err).NotTo(HaveOccurred())

		for _, key := range hardening {
			Expect(service).To(HaveKey(key), "the service no longer sets %s, so this list is stale", key)
			Expect(directives).To(HaveKeyWithValue(key, service[key]),
				"%s differs between the two units", key)
		}
	})
})

var _ = Describe("record-environment", func() {
	// The one packaged script that runs as root after the sandbox has been
	// left behind, reading a tree `puppet` can write. So what matters most
	// here is what it refuses: a file it would overwrite, a link it would
	// follow, a name it would write into a file systemd parses as an
	// environment, a second write after the first. Every case also exits
	// zero, because a non-zero ExecStartPost= fails the oneshot and takes the
	// service down with it.
	var sslDir, sysconfigDir, runtimeDir, stateDir, stubBin, target, servingCert, recorded string

	// stubSystemctl answers `systemctl show -p Environment` for the service
	// as told, or fails. Always on PATH, so no spec asks the real systemd of
	// whatever machine runs the suite -- a CI runner has one.
	//
	// It answers only that exact question. Any other unit or property gets an
	// empty answer -- not a failure, which would take the fail-closed path and
	// pass for the wrong reason -- so asking about the oneshot instead of the
	// service, whose drop-ins are the ones that matter, fails every
	// "leaves out" spec.
	stubSystemctl := func(environment string, ok bool) {
		GinkgoHelper()
		body := "#!/bin/sh\nif [ \"$*\" = 'show -p Environment vx-cadno.service' ]; then\n" +
			"\tprintf 'Environment=%s\\n' " + shellQuote(environment) + "\nelse\n\tprintf 'Environment=\\n'\nfi\n"
		if !ok {
			body = "#!/bin/sh\nexit 1\n"
		}
		Expect(os.WriteFile(filepath.Join(stubBin, "systemctl"), []byte(body), 0o755)).To(Succeed())
	}

	BeforeEach(func() {
		sslDir = GinkgoT().TempDir()
		sysconfigDir = GinkgoT().TempDir()
		runtimeDir = GinkgoT().TempDir()
		stateDir = filepath.Join(GinkgoT().TempDir(), "vx-cadno")
		stubBin = GinkgoT().TempDir()
		target = filepath.Join(sysconfigDir, "vx-cadno")
		recorded = filepath.Join(stateDir, "environment-recorded")
		servingCert = filepath.Join(sslDir, "certs", "vx-cadno-server.pem")

		// What a first-boot run that linked the serving credential leaves.
		Expect(os.MkdirAll(filepath.Join(sslDir, "certs"), 0o755)).To(Succeed())
		Expect(os.Symlink("ca.example.com.pem", servingCert)).To(Succeed())
		Expect(os.WriteFile(filepath.Join(runtimeDir, "serving-credential-linked"), nil, 0o644)).To(Succeed())
		stubSystemctl("", true)
	})

	run := func(extraEnv ...string) firstBootResult {
		cmd := exec.Command("sh", "packaging/scripts/record-environment")
		cmd.Env = append(os.Environ(),
			"PATH="+stubBin+":/usr/bin:/bin",
			"VX_CADNO_SSLDIR="+sslDir,
			"VX_CADNO_SYSCONFIG_DIR="+sysconfigDir,
			"VX_CADNO_STATEDIR="+stateDir,
			"RUNTIME_DIRECTORY="+runtimeDir,
			// Cleared: the script reads it as "a drop-in set this".
			"VX_CADNO_CERTNAME=",
			// Redirected, not cleared: its default is a real path on any
			// machine with a packaged CA, and the script reads it.
			"VX_CADNO_CONFIG="+filepath.Join(GinkgoT().TempDir(), "no-config.yaml"),
		)
		cmd.Env = append(cmd.Env, extraEnv...)
		out, err := cmd.CombinedOutput()
		if err != nil {
			var exit *exec.ExitError
			if errors.As(err, &exit) {
				return firstBootResult{ok: false, output: string(out)}
			}
			Expect(err).NotTo(HaveOccurred())
		}
		return firstBootResult{ok: true, output: string(out)}
	}

	// assignments returns the file's non-comment lines, which is what systemd
	// reads from it.
	assignments := func() []string {
		GinkgoHelper()
		body, err := os.ReadFile(target)
		Expect(err).NotTo(HaveOccurred())
		var out []string
		for _, line := range strings.Split(string(body), "\n") {
			if line != "" && !strings.HasPrefix(line, "#") {
				out = append(out, line)
			}
		}
		return out
	}

	// absentAt asserts nothing at all is at a path, not even a link.
	absentAt := func(path string) {
		GinkgoHelper()
		_, err := os.Lstat(path)
		Expect(errors.Is(err, os.ErrNotExist)).To(BeTrue(), "%s exists: %v", path, err)
	}
	absent := func() { GinkgoHelper(); absentAt(target) }

	// A host openvox-ca's package provisioned keeps that package's name for
	// the link, which first-boot keeps when the configuration names it.
	It("reads the name off openvox-ca's link when that is the one there", func() {
		Expect(os.Remove(servingCert)).To(Succeed())
		Expect(os.Symlink("ca.example.com.pem", filepath.Join(sslDir, "certs", "openvox-ca-server.pem"))).To(Succeed())
		r := run()
		Expect(r.ok).To(BeTrue(), r.output)
		Expect(assignments()).To(ContainElement("VX_CADNO_CERTNAME=ca.example.com"))
	})

	It("records the linked name as the certname and the admin allow-list", func() {
		r := run()
		Expect(r.ok).To(BeTrue(), r.output)
		Expect(assignments()).To(Equal([]string{
			"VX_CADNO_CERTNAME=ca.example.com",
			"VX_CADNO_PUPPET_SERVER=ca.example.com",
		}))

		// The temporary file it hard-links from is gone, so a dot-file is not
		// left in /etc/sysconfig on every provisioning.
		entries, err := os.ReadDir(sysconfigDir)
		Expect(err).NotTo(HaveOccurred())
		Expect(entries).To(HaveLen(1), "a temporary file was left behind")
	})

	// Root-only. systemd reads it as root before dropping to `puppet`, so
	// nothing else needs it -- and on EL /etc/sysconfig/<service> is where an
	// operator puts VX_CADNO_SQL_DSN and the other credentials the server
	// reads from its environment.
	It("creates the file readable by root alone", func() {
		Expect(run().ok).To(BeTrue())
		info, err := os.Stat(target)
		Expect(err).NotTo(HaveOccurred())
		Expect(info.Mode().Perm()).To(Equal(os.FileMode(0o600)))
	})

	// Once means once per host. A re-mint removes the serving link, so the run
	// after it leaves the marker again; keyed on the file's absence alone, that
	// run would bring back a file the operator deleted -- and an
	// VX_CADNO_PUPPET_SERVER replacing the puppet_server list they had moved
	// back into config.yaml.
	Describe("deciding once per host", func() {
		It("leaves a record when it writes the file", func() {
			Expect(run().ok).To(BeTrue())
			Expect(recorded).To(BeAnExistingFile())
		})

		It("does not write it again after the operator deletes it", func() {
			Expect(run().ok).To(BeTrue())
			Expect(os.Remove(target)).To(Succeed())

			r := run()
			Expect(r.ok).To(BeTrue(), r.output)
			absent()
		})

		// A file the operator wrote before the first start is a decision too:
		// it is how one keeps a puppet_server list in config.yaml from the
		// outset, and deleting it later must not invite a write.
		It("never rewrites a file that is already there, and counts it as the decision", func() {
			Expect(os.WriteFile(target, []byte("VX_CADNO_PUPPET_SERVER=mine.example.com\n"), 0o644)).To(Succeed())
			r := run()
			Expect(r.ok).To(BeTrue(), r.output)
			Expect(os.ReadFile(target)).To(Equal([]byte("VX_CADNO_PUPPET_SERVER=mine.example.com\n")))
			Expect(recorded).To(BeAnExistingFile())
		})

		// A refusal is not a decision. Recording one would let anything that
		// can plant a bad link -- `puppet` -- withhold the admin grant for
		// good, and would leave a host whose first run failed for a mundane
		// reason without a retry.
		It("leaves no record when it refuses", func() {
			Expect(os.Remove(servingCert)).To(Succeed())
			Expect(os.Symlink("../ca/ca_crt.pem", servingCert)).To(Succeed())
			Expect(run().ok).To(BeTrue())
			absentAt(recorded)
		})
	})

	// A symlink at the target, dangling or not, is something to leave alone
	// rather than write through: as root, writing through it would create or
	// replace whatever it names. The link itself must survive too -- replacing
	// it with a file is overwriting what was there.
	DescribeTable("leaves a symlink at the target exactly as it was",
		func(referentExists bool) {
			elsewhere := filepath.Join(GinkgoT().TempDir(), "elsewhere")
			if referentExists {
				Expect(os.WriteFile(elsewhere, []byte("THEIRS\n"), 0o644)).To(Succeed())
			}
			Expect(os.Symlink(elsewhere, target)).To(Succeed())
			r := run()
			Expect(r.ok).To(BeTrue(), r.output)

			Expect(os.Readlink(target)).To(Equal(elsewhere), "the link was replaced")
			if referentExists {
				Expect(os.ReadFile(elsewhere)).To(Equal([]byte("THEIRS\n")), "it wrote through the link")
			} else {
				absentAt(elsewhere)
			}
		},
		Entry("dangling", false),
		Entry("pointing at a file", true),
	)

	DescribeTable("writes nothing",
		func(setup func() []string) {
			env := setup()
			r := run(env...)
			Expect(r.ok).To(BeTrue(), "a refusal failed the unit: %s", r.output)
			absent()
		},
		// first-boot leaves the marker only on a run that created the
		// serving link, so its absence is every later boot.
		Entry("when this run did not link the serving credential", func() []string {
			Expect(os.Remove(filepath.Join(runtimeDir, "serving-credential-linked"))).To(Succeed())
			return nil
		}),
		Entry("when it was not started by the unit", func() []string {
			return []string{"RUNTIME_DIRECTORY="}
		}),
		// The operator's own certificate, or anything that is not the link
		// first-boot makes: there is no name to read.
		Entry("when the serving credential is not a link", func() []string {
			Expect(os.Remove(servingCert)).To(Succeed())
			Expect(os.WriteFile(servingCert, []byte("CERT\n"), 0o644)).To(Succeed())
			return nil
		}),
	)

	// Debian: no /etc/sysconfig, and its package records the same values
	// through debconf instead. Silently, too: it runs on every Debian
	// provisioning, and a warning there would be noise about a platform
	// difference rather than a fault.
	It("does nothing, and says nothing, on a host with no /etc/sysconfig", func() {
		Expect(os.Remove(sysconfigDir)).To(Succeed())
		r := run()
		Expect(r.ok).To(BeTrue(), r.output)
		Expect(r.output).To(BeEmpty())
		absent()
		absentAt(recorded)
	})

	It("warns and carries on when /etc/sysconfig cannot be written", func() {
		if os.Geteuid() == 0 {
			Skip("running as root: every directory is writable, so the guard cannot fire")
		}
		Expect(os.Chmod(sysconfigDir, 0o555)).To(Succeed())
		DeferCleanup(os.Chmod, sysconfigDir, os.FileMode(0o755))
		r := run()
		Expect(r.ok).To(BeTrue(), "a write failure failed the unit: %s", r.output)
		Expect(r.output).To(ContainSubstring("could not create a temporary file"))
		absent()
		absentAt(recorded)
	})

	// EnvironmentFile= outranks Environment= wherever the latter sits, so a
	// value recorded here would silently override an operator's drop-in from
	// the next start on. What a drop-in already sets is left out.
	Describe("what a drop-in already sets", func() {
		It("leaves out the certname a drop-in gives the oneshot", func() {
			r := run("VX_CADNO_CERTNAME=chosen.example.com")
			Expect(r.ok).To(BeTrue(), r.output)
			Expect(assignments()).To(Equal([]string{"VX_CADNO_PUPPET_SERVER=ca.example.com"}))
		})

		DescribeTable("leaves out the admin list when the service's drop-ins set one",
			func(environment string) {
				stubSystemctl(environment, true)
				r := run()
				Expect(r.ok).To(BeTrue(), r.output)
				Expect(assignments()).To(Equal([]string{"VX_CADNO_CERTNAME=ca.example.com"}))
			},
			Entry("the list itself", "VX_CADNO_PUPPET_SERVER=puppet1.example.com"),
			Entry("the list among others", "VX_CADNO_PORT=8141 VX_CADNO_PUPPET_SERVER=a,b"),
			// systemd quotes an assignment whose value holds a space.
			Entry("a quoted list", `"VX_CADNO_PUPPET_SERVER=a, b"`),
			Entry("a list file", "VX_CADNO_PUPPET_SERVER_FILE=/etc/vx-cadno/admins"),
			// The service refuses each of these until it is renamed, and a
			// list recorded meanwhile would outrank the renamed one.
			Entry("the list under the old prefix", oldEnvPrefix+"PUPPET_SERVER=puppet1.example.com"),
			Entry("a quoted list under the old prefix", `"`+oldEnvPrefix+`PUPPET_SERVER=a, b"`),
			Entry("a list file under the old prefix", oldEnvPrefix+"PUPPET_SERVER_FILE=/etc/vx-cadno/admins"),
			Entry("a configuration file under the old prefix", oldEnvPrefix+"CONFIG=/etc/vx-cadno/site.yaml"),
		)

		// Another variable whose name merely starts the same way is not one.
		It("still records the admin list when the drop-ins set only unrelated variables", func() {
			stubSystemctl("VX_CADNO_PUPPET_SERVERS_NOTE=x VX_CADNO_PORT=8141", true)
			Expect(run().ok).To(BeTrue())
			Expect(assignments()).To(ContainElement("VX_CADNO_PUPPET_SERVER=ca.example.com"))
		})

		// Granting CA administration on a guess is the wrong way to fail.
		It("leaves out the admin list, and says so, when systemd cannot be asked", func() {
			stubSystemctl("", false)
			r := run()
			Expect(r.ok).To(BeTrue(), r.output)
			Expect(r.output).To(ContainSubstring("could not ask systemd"))
			Expect(assignments()).To(Equal([]string{"VX_CADNO_CERTNAME=ca.example.com"}))
		})

		It("writes no file when both are set, and counts that as the decision", func() {
			stubSystemctl("VX_CADNO_PUPPET_SERVER=a", true)
			r := run("VX_CADNO_CERTNAME=chosen.example.com")
			Expect(r.ok).To(BeTrue(), r.output)
			absent()
			Expect(recorded).To(BeAnExistingFile())
		})
	})

	// The record is written with printf, not `:`. A failed redirection on
	// `:`, a POSIX special built-in, exits the shell before any `|| warn`,
	// which would fail the unit over a file it had already written. A
	// directory at the record's own path would read as a decision already
	// made, so the create is made to fail in a read-only state directory.
	It("warns and carries on when the record cannot be written", func() {
		if os.Geteuid() == 0 {
			Skip("running as root: every directory is writable, so the guard cannot fire")
		}
		Expect(os.MkdirAll(stateDir, 0o555)).To(Succeed())
		DeferCleanup(os.Chmod, stateDir, os.FileMode(0o755))
		r := run()
		Expect(r.ok).To(BeTrue(), "a failed record failed the unit: %s", r.output)
		Expect(r.output).To(ContainSubstring("could not record at"))
		Expect(assignments()).To(ContainElement("VX_CADNO_PUPPET_SERVER=ca.example.com"))
	})

	// The last write can fail too, after the temporary file exists: that is
	// not a decision, so nothing is recorded and the next provisioning
	// retries, and the temporary file must not be left in /etc/sysconfig.
	It("cleans up and records nothing when the final link fails", func() {
		Expect(os.WriteFile(filepath.Join(stubBin, "ln"), []byte("#!/bin/sh\nexit 1\n"), 0o755)).To(Succeed())
		r := run()
		Expect(r.ok).To(BeTrue(), "a failed write failed the unit: %s", r.output)
		Expect(r.output).To(ContainSubstring("could not write"))
		absent()
		absentAt(recorded)
		entries, err := os.ReadDir(sysconfigDir)
		Expect(err).NotTo(HaveOccurred())
		Expect(entries).To(BeEmpty(), "the temporary file was left behind")
	})

	// config.yaml is where the shipped file and the install message send an
	// operator, and the environment would replace a puppet_server list there
	// and merge with a puppet_server_file one.
	DescribeTable("leaves out the admin list when config.yaml sets one",
		func(body string, recorded bool) {
			config := filepath.Join(GinkgoT().TempDir(), "config.yaml")
			Expect(os.WriteFile(config, []byte(body), 0o640)).To(Succeed())
			r := run("VX_CADNO_CONFIG=" + config)
			Expect(r.ok).To(BeTrue(), r.output)
			if recorded {
				Expect(assignments()).To(ContainElement("VX_CADNO_PUPPET_SERVER=ca.example.com"))
			} else {
				Expect(assignments()).To(Equal([]string{"VX_CADNO_CERTNAME=ca.example.com"}))
			}
		},
		Entry("puppet_server", "port: 8141\npuppet_server: admin.example.com\n", false),
		Entry("puppet_server_file", "puppet_server_file: /etc/vx-cadno/admins\n", false),
		// The shipped file carries the key commented out, and that is not
		// a choice.
		Entry("only a commented-out key", "port: 8141\n# puppet_server: ca.example.com\n", true),
		Entry("a key that merely shares the prefix", "puppet_servers_note: x\n", true),
		// The server's YAML parser accepts both, so a narrower match would
		// report the key absent -- the fail-open direction here.
		Entry("a quoted key", "\"puppet_server\": admin.example.com\n", false),
		Entry("an indented key", "  puppet_server_file: /etc/vx-cadno/admins\n", false),
		// Spellings no key-at-line-start match sees, which is why the check
		// is a mention rather than a key (openvox-ca#557).
		Entry("a flow mapping", "{port: 8141, puppet_server: admin.example.com}\n", false),
		Entry("an explicit key", "? puppet_server\n: admin.example.com\n", false),
		Entry("a key after a trailing comment", "port: 8141 # moved\npuppet_server_file: /x\n", false),
	)

	// A config.yaml that is there but cannot be read may hold a list, so the
	// admin line is left out rather than recorded over it.
	It("leaves out the admin list when config.yaml cannot be read", func() {
		if os.Geteuid() == 0 {
			Skip("root reads a mode-0 file regardless")
		}
		config := filepath.Join(GinkgoT().TempDir(), "config.yaml")
		Expect(os.WriteFile(config, []byte("port: 8141\n"), 0o000)).To(Succeed())
		r := run("VX_CADNO_CONFIG=" + config)
		Expect(r.ok).To(BeTrue(), r.output)
		Expect(assignments()).To(Equal([]string{"VX_CADNO_CERTNAME=ca.example.com"}))
		Expect(r.output).To(ContainSubstring("cannot read " + config))
	})

	// The shipped file itself, not a stand-in: on a default EL install this
	// is what decides whether the node certificate becomes an admin, and an
	// uncommented example added to it later would silently stop that.
	It("records the admin list against the shipped config.yaml", func() {
		r := run("VX_CADNO_CONFIG=packaging/config/config.yaml")
		Expect(r.ok).To(BeTrue(), r.output)
		Expect(assignments()).To(ContainElement("VX_CADNO_PUPPET_SERVER=ca.example.com"))
	})

	// A drop-in that points the SERVICE at another configuration file names
	// one this script cannot see from the oneshot, so its admin list is
	// unknown -- and unknown is not recorded over.
	It("leaves out the admin list when the service's drop-ins move its configuration file", func() {
		stubSystemctl("VX_CADNO_CONFIG=/etc/vx-cadno/site.yaml", true)
		r := run()
		Expect(r.ok).To(BeTrue(), r.output)
		Expect(assignments()).To(Equal([]string{"VX_CADNO_CERTNAME=ca.example.com"}))
	})

	// "Cannot ask" covers "nothing to ask with". The PATH holds only the
	// tools the script needs, because a Linux runner's /usr/bin has a real
	// systemctl that would otherwise answer.
	It("leaves out the admin list, and says so, when there is no systemctl", func() {
		minimal := GinkgoT().TempDir()
		for _, tool := range []string{"mktemp", "readlink", "tr", "ln", "rm", "mkdir", "grep"} {
			path, err := exec.LookPath(tool)
			Expect(err).NotTo(HaveOccurred())
			Expect(os.Symlink(path, filepath.Join(minimal, tool))).To(Succeed())
		}
		r := run("PATH=" + minimal)
		Expect(r.ok).To(BeTrue(), r.output)
		Expect(r.output).To(ContainSubstring("systemctl is not on PATH"))
		Expect(assignments()).To(Equal([]string{"VX_CADNO_CERTNAME=ca.example.com"}))
	})

	// The value lands in a file systemd parses as KEY=VALUE lines, as root,
	// for a service whose environment decides its configuration file. A name
	// with a newline in it would set a second variable of `puppet`'s choosing
	// -- VX_CADNO_CONFIG, say -- so the allow-list is first-boot's, applied
	// again here rather than trusted. Each entry carries exactly one thing the
	// allow-list refuses, so each pins one arm: an entry with two would pass
	// for a rule that caught only the other.
	DescribeTable("refuses a link first-boot would not have made",
		func(linkTarget string) {
			Expect(os.Remove(servingCert)).To(Succeed())
			Expect(os.Symlink(linkTarget, servingCert)).To(Succeed())
			r := run()
			Expect(r.ok).To(BeTrue(), "a refusal failed the unit: %s", r.output)
			Expect(r.output).To(ContainSubstring("not writing"))
			absent()
		},
		Entry("a newline", "ca.example.com\nevil.pem"),
		Entry("an assignment", "ca=x.pem"),
		Entry("a path out of certs/", "../ca/ca_crt.pem"),
		Entry("a quoted value", `ca"x.pem`),
		Entry("a space", "ca x.pem"),
		Entry("something other than a certificate", "ca.example.com"),
		Entry("the CA alias", "ca.pem"),
		Entry("the serving alias itself", "vx-cadno-server.pem"),
		Entry("openvox-ca's serving alias", "openvox-ca-server.pem"),
		Entry("an option", "-x.pem"),
		Entry("an empty name", ".pem"),
		Entry("the current directory", "..pem"),
		Entry("the parent directory", "...pem"),
	)

	// The name is the link's text, never a file's content. Everything it
	// reads is under a tree `puppet` writes, so reading content as root would
	// let `puppet` copy the first line of any root-only file into /etc.
	It("takes the name from the link's text, not from what it points at", func() {
		Expect(os.WriteFile(filepath.Join(sslDir, "certs", "ca.example.com.pem"),
			[]byte("evil.example.com\n"), 0o644)).To(Succeed())
		Expect(os.WriteFile(filepath.Join(runtimeDir, "serving-credential-linked"),
			[]byte("evil.example.com\n"), 0o644)).To(Succeed())
		r := run()
		Expect(r.ok).To(BeTrue(), r.output)
		Expect(assignments()).To(ContainElement("VX_CADNO_CERTNAME=ca.example.com"))
	})
})

var _ = Describe("write-ctl-config", func() {
	// The second packaged script that runs as root outside the sandbox,
	// reading a tree `puppet` can write (openvox-ca#639). What matters is what
	// it writes -- the four settings that let the packaged vx-cadno-ctl
	// reach this CA -- and what it refuses: a file it would overwrite, a link
	// it would follow, a name or port it cannot vouch for. Every case exits
	// zero, because a non-zero ExecStartPost= fails the oneshot and takes the
	// service down with it.
	var sslDir, etcDir, runtimeDir, stubBin, target, servingCert string

	// stubSystemctl answers `systemctl show -p Environment vx-cadno.service`
	// as told, or fails, exactly as record-environment's stub does. Always on
	// PATH, because a Linux runner has a real systemctl that would answer for
	// whatever host runs the suite; any other question gets an empty answer,
	// so asking about the wrong unit fails the drop-in specs.
	stubSystemctl := func(environment string, ok bool) {
		GinkgoHelper()
		body := "#!/bin/sh\nif [ \"$*\" = 'show -p Environment vx-cadno.service' ]; then\n" +
			"\tprintf 'Environment=%s\\n' " + shellQuote(environment) + "\nelse\n\tprintf 'Environment=\\n'\nfi\n"
		if !ok {
			body = "#!/bin/sh\nexit 1\n"
		}
		Expect(os.WriteFile(filepath.Join(stubBin, "systemctl"), []byte(body), 0o755)).To(Succeed())
	}

	BeforeEach(func() {
		sslDir = GinkgoT().TempDir()
		etcDir = GinkgoT().TempDir()
		runtimeDir = GinkgoT().TempDir()
		stubBin = GinkgoT().TempDir()
		target = filepath.Join(etcDir, "ctl.yaml")
		servingCert = filepath.Join(sslDir, "certs", "vx-cadno-server.pem")

		// What a first-boot run that linked the serving credential leaves.
		Expect(os.MkdirAll(filepath.Join(sslDir, "certs"), 0o755)).To(Succeed())
		Expect(os.Symlink("ca.example.com.pem", servingCert)).To(Succeed())
		Expect(os.WriteFile(filepath.Join(runtimeDir, "serving-credential-linked"), nil, 0o644)).To(Succeed())
		stubSystemctl("", true)
	})

	run := func(extraEnv ...string) firstBootResult {
		cmd := exec.Command("sh", "packaging/scripts/write-ctl-config")
		cmd.Env = append(os.Environ(),
			"PATH="+stubBin+":/usr/bin:/bin",
			"VX_CADNO_SSLDIR="+sslDir,
			"VX_CADNO_ETCDIR="+etcDir,
			"RUNTIME_DIRECTORY="+runtimeDir,
			// The shipped file, which is what a default install reads.
			"VX_CADNO_CONFIG=packaging/config/config.yaml",
			// Cleared: the script reads it as the oneshot's environment.
			"VX_CADNO_PORT=",
		)
		cmd.Env = append(cmd.Env, extraEnv...)
		out, err := cmd.CombinedOutput()
		if err != nil {
			var exit *exec.ExitError
			if errors.As(err, &exit) {
				return firstBootResult{ok: false, output: string(out)}
			}
			Expect(err).NotTo(HaveOccurred())
		}
		return firstBootResult{ok: true, output: string(out)}
	}

	// settings decodes the file the way the CLI reads it: as YAML, comments
	// and all.
	settings := func() map[string]string {
		GinkgoHelper()
		body, err := os.ReadFile(target)
		Expect(err).NotTo(HaveOccurred())
		var out map[string]string
		Expect(yaml.Unmarshal(body, &out)).To(Succeed())
		return out
	}

	absentAt := func(path string) {
		GinkgoHelper()
		_, err := os.Lstat(path)
		Expect(errors.Is(err, os.ErrNotExist)).To(BeTrue(), "%s exists: %v", path, err)
	}
	absent := func() { GinkgoHelper(); absentAt(target) }

	// The four settings, and only those: the CLI decodes its configuration
	// strictly, so a fifth key it does not know would make every command
	// refuse to run.
	It("points the CLI at this host's CA, through the aliases provisioning maintains", func() {
		r := run()
		Expect(r.ok).To(BeTrue(), r.output)
		Expect(settings()).To(Equal(map[string]string{
			"server_url":  "https://ca.example.com:8141",
			"ca_cert":     filepath.Join(sslDir, "certs", "ca.pem"),
			"client_cert": servingCert,
			"client_key":  filepath.Join(sslDir, "private_keys", "vx-cadno-server.pem"),
		}))

		// The temporary file it hard-links from is gone, so a dot-file is not
		// left in /etc/vx-cadno on every provisioning.
		entries, err := os.ReadDir(etcDir)
		Expect(err).NotTo(HaveOccurred())
		Expect(entries).To(HaveLen(1), "a temporary file was left behind")
	})

	// A host openvox-ca's package provisioned keeps that package's names for
	// the aliases, which first-boot keeps when the configuration names them,
	// and the CLI has to name the ones that are there.
	It("names openvox-ca's aliases when those are the ones there", func() {
		Expect(os.Remove(servingCert)).To(Succeed())
		Expect(os.Symlink("ca.example.com.pem", filepath.Join(sslDir, "certs", "openvox-ca-server.pem"))).To(Succeed())
		r := run()
		Expect(r.ok).To(BeTrue(), r.output)
		Expect(settings()).To(And(
			HaveKeyWithValue("client_cert", filepath.Join(sslDir, "certs", "openvox-ca-server.pem")),
			HaveKeyWithValue("client_key", filepath.Join(sslDir, "private_keys", "openvox-ca-server.pem")),
		))
	})

	// It holds paths and no secret; the key it names stays the CA's.
	It("creates the file 0644", func() {
		Expect(run().ok).To(BeTrue())
		info, err := os.Stat(target)
		Expect(err).NotTo(HaveOccurred())
		Expect(info.Mode().Perm()).To(Equal(os.FileMode(0o644)))
	})

	// The port the server listens on, resolved as the server resolves it:
	// environment, then file, then the binary's 8140.
	DescribeTable("uses the port the server will listen on",
		func(config string, env []string, want string) {
			if config != "" {
				path := filepath.Join(GinkgoT().TempDir(), "config.yaml")
				Expect(os.WriteFile(path, []byte(config), 0o640)).To(Succeed())
				env = append(env, "VX_CADNO_CONFIG="+path)
			}
			r := run(env...)
			Expect(r.ok).To(BeTrue(), r.output)
			Expect(settings()).To(HaveKeyWithValue("server_url", want))
		},
		Entry("the shipped configuration's", "", nil, "https://ca.example.com:8141"),
		Entry("an edited one", "cadir: /srv/ca\nport: 9140\n", nil, "https://ca.example.com:9140"),
		Entry("one with a trailing comment", "port: 9140   # moved off 8141\n", nil, "https://ca.example.com:9140"),
		Entry("the binary's default when the file sets none", "cadir: /srv/ca\n", nil, "https://ca.example.com:8140"),
		Entry("a commented-out one is not one", "# port: 9140\n", nil, "https://ca.example.com:8140"),
		// Indented, it belongs to some other block, not to the server.
		Entry("a nested one is not the server's", "metrics:\n  port: 9100\n", nil, "https://ca.example.com:8140"),
		Entry("the environment's over the file's", "port: 9140\n", []string{"VX_CADNO_PORT=9443"}, "https://ca.example.com:9443"),
		Entry("the binary's default with no file at all", "", []string{"VX_CADNO_CONFIG=/nonexistent/config.yaml"}, "https://ca.example.com:8140"),
	)

	// A port it cannot read is a port it would have to guess, and a guess
	// leaves the CLI dialling something else.
	DescribeTable("writes nothing, and says why, for a port it cannot read",
		func(config string, env []string, says string) {
			path := filepath.Join(GinkgoT().TempDir(), "config.yaml")
			Expect(os.WriteFile(path, []byte(config), 0o640)).To(Succeed())
			r := run(append(env, "VX_CADNO_CONFIG="+path)...)
			Expect(r.ok).To(BeTrue(), "a refusal failed the unit: %s", r.output)
			Expect(r.output).To(ContainSubstring(says))
			absent()
		},
		Entry("a quoted port", "port: \"9140\"\n", nil, "cannot read"),
		Entry("an empty port", "port:\n", nil, "cannot read"),
		Entry("a port spelt with a space before the colon", "port : 9140\n", nil, "cannot read"),
		Entry("an environment value that is not a number", "port: 8141\n", []string{"VX_CADNO_PORT=81 41"}, "not a number"),
	)

	// A drop-in for vx-cadno.service alone is not in this script's
	// environment, so systemd is asked for the service's Environment= lines.
	// The environment file reaches both units and outranks any Environment=
	// line, so a value from it still wins.
	DescribeTable("uses the port a drop-in gives the service",
		func(service string, env []string, want string) {
			stubSystemctl(service, true)
			r := run(env...)
			Expect(r.ok).To(BeTrue(), r.output)
			Expect(settings()).To(HaveKeyWithValue("server_url", want))
		},
		Entry("over config.yaml's", "VX_CADNO_PORT=9440", nil, "https://ca.example.com:9440"),
		Entry("among other variables", "VX_CADNO_LOG_LEVEL=debug VX_CADNO_PORT=9440", nil, "https://ca.example.com:9440"),
		Entry("but not over the environment file's", "VX_CADNO_PORT=9440", []string{"VX_CADNO_PORT=9443"}, "https://ca.example.com:9443"),
		// It names the port, so the configuration file no longer matters.
		Entry("even when the drop-in also moves the configuration file",
			"VX_CADNO_CONFIG=/etc/vx-cadno/site.yaml VX_CADNO_PORT=9440", nil, "https://ca.example.com:9440"),
		Entry("and ignores a variable that merely starts the same way",
			"VX_CADNO_PORTAL=9440", nil, "https://ca.example.com:8141"),
	)

	// A port it cannot know is a port it would have to guess.
	DescribeTable("writes nothing, and says why, when the service's port cannot be known",
		func(service string, ok bool, says string) {
			stubSystemctl(service, ok)
			r := run()
			Expect(r.ok).To(BeTrue(), "a refusal failed the unit: %s", r.output)
			Expect(r.output).To(ContainSubstring(says))
			absent()
		},
		Entry("a drop-in moves its configuration file", "VX_CADNO_CONFIG=/etc/vx-cadno/site.yaml", true, "reads its configuration from VX_CADNO_CONFIG"),
		Entry("a quoted one", `"VX_CADNO_CONFIG=/etc/openvox ca/site.yaml"`, true, "reads its configuration from VX_CADNO_CONFIG"),
		// systemd quotes a value holding a space, and a port never holds one.
		Entry("a drop-in's port is quoted", `"VX_CADNO_PORT=94 40"`, true, "not a number"),
		Entry("systemd cannot be asked", "", false, "could not ask systemd"),
		// The service refuses to start on these until they are renamed, and
		// the port it has afterwards is not one this can know.
		Entry("a drop-in's port is under the old prefix", oldEnvPrefix+"PORT=9440", true, "under the OPENVOX_CA_ prefix"),
		Entry("a drop-in's configuration file is under the old prefix",
			`"`+oldEnvPrefix+`CONFIG=/etc/openvox ca/site.yaml"`, true, "under the OPENVOX_CA_ prefix"),
		Entry("even beside a port under the new one", "VX_CADNO_PORT=9440 "+oldEnvPrefix+"PORT=9441", true, "under the OPENVOX_CA_ prefix"),
		Entry("a quoted port under the old prefix", `"`+oldEnvPrefix+`PORT=94 40"`, true, "under the OPENVOX_CA_ prefix"),
		Entry("an unquoted configuration file under the old prefix",
			oldEnvPrefix+"CONFIG=/etc/vx-cadno/site.yaml", true, "under the OPENVOX_CA_ prefix"),
	)

	// The environment file decides the port before systemd would be asked,
	// so a host where it cannot be asked still gets a file.
	It("does not need systemd when the environment file sets the port", func() {
		stubSystemctl("", false)
		r := run("VX_CADNO_PORT=9443")
		Expect(r.ok).To(BeTrue(), r.output)
		Expect(settings()).To(HaveKeyWithValue("server_url", "https://ca.example.com:9443"))
	})

	// "Cannot ask" covers "nothing to ask with". The PATH holds only the
	// tools the script needs, because a Linux runner's /usr/bin has a real
	// systemctl that would otherwise answer.
	It("writes nothing, and says why, when there is no systemctl", func() {
		minimal := GinkgoT().TempDir()
		for _, tool := range []string{"readlink", "sed", "tail", "grep", "mktemp", "chmod", "ln", "rm"} {
			path, err := exec.LookPath(tool)
			Expect(err).NotTo(HaveOccurred())
			Expect(os.Symlink(path, filepath.Join(minimal, tool))).To(Succeed())
		}
		r := run("PATH=" + minimal)
		Expect(r.ok).To(BeTrue(), r.output)
		Expect(r.output).To(ContainSubstring("systemctl is not on PATH"))
		absent()
	})

	It("writes nothing when config.yaml cannot be read", func() {
		if os.Geteuid() == 0 {
			Skip("root reads a mode-0 file regardless")
		}
		config := filepath.Join(GinkgoT().TempDir(), "config.yaml")
		Expect(os.WriteFile(config, []byte("port: 8141\n"), 0o000)).To(Succeed())
		r := run("VX_CADNO_CONFIG=" + config)
		Expect(r.ok).To(BeTrue(), r.output)
		Expect(r.output).To(ContainSubstring("cannot read " + config))
		absent()
	})

	// Never rewritten: an operator's file, or an earlier run's, is theirs.
	// The hard link would refuse it anyway, so the output is what shows the
	// file was recognised rather than merely failed over: a "could not
	// write" warning on every re-mint would send an operator looking for a
	// fault that is not there.
	It("leaves a file that is already there exactly as it was, and says so", func() {
		Expect(os.WriteFile(target, []byte("server_url: https://mine.example.com:8141\n"), 0o600)).To(Succeed())
		r := run()
		Expect(r.ok).To(BeTrue(), r.output)
		Expect(os.ReadFile(target)).To(Equal([]byte("server_url: https://mine.example.com:8141\n")))
		Expect(r.output).To(ContainSubstring("already exists"))
		Expect(r.output).NotTo(ContainSubstring("could not write"))
	})

	// The operator's own certificate at the alias: readlink would fail on it
	// too, but with a message about reading rather than about what is there.
	It("names a serving credential that is not a link as the reason", func() {
		Expect(os.Remove(servingCert)).To(Succeed())
		Expect(os.WriteFile(servingCert, []byte("CERT\n"), 0o644)).To(Succeed())
		r := run()
		Expect(r.ok).To(BeTrue(), r.output)
		Expect(r.output).To(ContainSubstring("is not a symlink"))
		absent()
	})

	// No record, unlike record-environment: a deleted file comes back on the
	// next run that relinks the serving credential, which is a re-mint.
	It("writes a fresh one on the next run that links the serving credential, once deleted", func() {
		Expect(run().ok).To(BeTrue())
		Expect(os.Remove(target)).To(Succeed())
		Expect(os.Remove(servingCert)).To(Succeed())
		Expect(os.Symlink("renamed.example.com.pem", servingCert)).To(Succeed())
		r := run()
		Expect(r.ok).To(BeTrue(), r.output)
		Expect(settings()).To(HaveKeyWithValue("server_url", "https://renamed.example.com:8141"))
	})

	// As root, writing through a link would create or replace whatever it
	// names; and replacing the link with a file is overwriting what was there.
	DescribeTable("leaves a symlink at the target exactly as it was",
		func(referentExists bool) {
			elsewhere := filepath.Join(GinkgoT().TempDir(), "elsewhere")
			if referentExists {
				Expect(os.WriteFile(elsewhere, []byte("THEIRS\n"), 0o644)).To(Succeed())
			}
			Expect(os.Symlink(elsewhere, target)).To(Succeed())
			r := run()
			Expect(r.ok).To(BeTrue(), r.output)

			Expect(os.Readlink(target)).To(Equal(elsewhere), "the link was replaced")
			if referentExists {
				Expect(os.ReadFile(elsewhere)).To(Equal([]byte("THEIRS\n")), "it wrote through the link")
			} else {
				absentAt(elsewhere)
			}
			// Recognised, not merely failed over: ln would refuse the path
			// too, but with a "could not write" warning about a fault that
			// is not there. Only the dangling entry reaches the -L test.
			Expect(r.output).To(ContainSubstring("already exists"))
			Expect(r.output).NotTo(ContainSubstring("could not write"))
		},
		Entry("dangling", false),
		Entry("pointing at a file", true),
	)

	DescribeTable("writes nothing",
		func(setup func() []string) {
			env := setup()
			r := run(env...)
			Expect(r.ok).To(BeTrue(), "a refusal failed the unit: %s", r.output)
			absent()
		},
		// first-boot leaves the marker only on a run that created the serving
		// link under a name it does not consider a fallback, so its absence
		// is every later boot and every short-hostname or localhost run.
		Entry("when this run did not link the serving credential", func() []string {
			Expect(os.Remove(filepath.Join(runtimeDir, "serving-credential-linked"))).To(Succeed())
			return nil
		}),
		Entry("when it was not started by the unit", func() []string {
			return []string{"RUNTIME_DIRECTORY="}
		}),
		Entry("when the serving credential is not a link", func() []string {
			Expect(os.Remove(servingCert)).To(Succeed())
			Expect(os.WriteFile(servingCert, []byte("CERT\n"), 0o644)).To(Succeed())
			return nil
		}),
	)

	// Asserted at the directory it was pointed at, not the BeforeEach's: it
	// must neither create the directory as root nor write into it, and the
	// message is what tells this guard from the mktemp failure behind it.
	It("writes nothing, and creates nothing, when /etc/vx-cadno is not there", func() {
		missing := filepath.Join(GinkgoT().TempDir(), "absent")
		r := run("VX_CADNO_ETCDIR=" + missing)
		Expect(r.ok).To(BeTrue(), "a refusal failed the unit: %s", r.output)
		Expect(r.output).To(ContainSubstring("is not a directory"))
		absentAt(missing)
	})

	It("warns and carries on when /etc/vx-cadno cannot be written", func() {
		if os.Geteuid() == 0 {
			Skip("running as root: every directory is writable, so the guard cannot fire")
		}
		Expect(os.Chmod(etcDir, 0o555)).To(Succeed())
		DeferCleanup(os.Chmod, etcDir, os.FileMode(0o755))
		r := run()
		Expect(r.ok).To(BeTrue(), "a write failure failed the unit: %s", r.output)
		Expect(r.output).To(ContainSubstring("could not create a temporary file"))
		absent()
	})

	// The last write can fail after the temporary file exists, and the
	// temporary file must not be left in /etc/vx-cadno.
	It("cleans up when the final link fails", func() {
		Expect(os.WriteFile(filepath.Join(stubBin, "ln"), []byte("#!/bin/sh\nexit 1\n"), 0o755)).To(Succeed())
		r := run()
		Expect(r.ok).To(BeTrue(), "a failed write failed the unit: %s", r.output)
		Expect(r.output).To(ContainSubstring("could not write"))
		entries, err := os.ReadDir(etcDir)
		Expect(err).NotTo(HaveOccurred())
		Expect(entries).To(BeEmpty(), "the temporary file was left behind")
	})

	// The name lands in a URL in a YAML file that root's CLI reads. The
	// allow-list is first-boot's, applied again here rather than trusted, and
	// each entry carries exactly one thing it refuses.
	DescribeTable("refuses a link first-boot would not have made",
		func(linkTarget string) {
			Expect(os.Remove(servingCert)).To(Succeed())
			Expect(os.Symlink(linkTarget, servingCert)).To(Succeed())
			r := run()
			Expect(r.ok).To(BeTrue(), "a refusal failed the unit: %s", r.output)
			Expect(r.output).To(ContainSubstring("not writing"))
			absent()
		},
		Entry("a newline", "ca.example.com\nclient_key: x.pem"),
		Entry("a YAML comment", "ca#x.pem"),
		Entry("a userinfo separator", "user@ca.example.com.pem"),
		Entry("a port separator", "ca.example.com:1.pem"),
		Entry("a path out of certs/", "../ca/ca_crt.pem"),
		Entry("a space", "ca x.pem"),
		Entry("something other than a certificate", "ca.example.com"),
		Entry("the CA alias", "ca.pem"),
		Entry("the serving alias itself", "vx-cadno-server.pem"),
		Entry("openvox-ca's serving alias", "openvox-ca-server.pem"),
		Entry("an option", "-x.pem"),
		Entry("an empty name", ".pem"),
		Entry("the current directory", "..pem"),
		Entry("the parent directory", "...pem"),
	)

	// The name is the link's text, never a file's content: reading content
	// as root under a tree `puppet` writes would let `puppet` choose it.
	It("takes the name from the link's text, not from what it points at", func() {
		Expect(os.WriteFile(filepath.Join(sslDir, "certs", "ca.example.com.pem"),
			[]byte("evil.example.com\n"), 0o644)).To(Succeed())
		Expect(os.WriteFile(filepath.Join(runtimeDir, "serving-credential-linked"),
			[]byte("evil.example.com\n"), 0o644)).To(Succeed())
		r := run()
		Expect(r.ok).To(BeTrue(), r.output)
		Expect(settings()).To(HaveKeyWithValue("server_url", "https://ca.example.com:8141"))
	})
})

var _ = Describe("the deb's unit drop-ins", func() {
	DescribeTable("point the unit at /etc/default/vx-cadno, and start without it",
		func(path string) {
			d, err := unitDirectives(path)
			Expect(err).NotTo(HaveOccurred())
			Expect(d).To(HaveKeyWithValue("EnvironmentFile", []string{"-/etc/default/vx-cadno"}))
		},
		Entry("the service", filepath.Join("packaging", "systemd", "debian", "vx-cadno.conf")),
		Entry("the oneshot", filepath.Join("packaging", "systemd", "debian", "vx-cadno-first-boot.conf")),
	)

	// An empty assignment clears the list, which is how the deb takes
	// record-environment off the oneshot; without it, the line after would add
	// to the unit's list instead -- running a script the deb does not ship, and
	// failing the unit. The list is then rebuilt with write-ctl-config, which
	// both formats run, so dropping that line would leave the deb's CLI with no
	// ctl.yaml and nothing to say why.
	It("clears the oneshot's ExecStartPost= down to write-ctl-config, and sets nothing else", func() {
		d, err := unitDirectives(filepath.Join("packaging", "systemd", "debian", "vx-cadno-first-boot.conf"))
		Expect(err).NotTo(HaveOccurred())
		Expect(d).To(HaveKeyWithValue("ExecStartPost", []string{"", "+/usr/libexec/vx-cadno/write-ctl-config"}))
		Expect(d).To(HaveLen(2), "the drop-in changes more than its two directives")
	})
})

var _ = Describe("the service account the packages create", func() {
	// The postinstall creates the account twice over: declaratively through
	// systemd-sysusers, and imperatively through groupadd/useradd where
	// systemd-sysusers is absent. Both paths run on real hosts, and a host
	// that took the fallback must not end up with a different account from one
	// that did not -- a different home directory or shell is the kind of
	// divergence that surfaces months later, on the host nobody tested on.
	//
	// The postinstall's own comment claimed this was asserted here. It was
	// not, until now.
	var sysusers, postinstall string

	BeforeEach(func() {
		body, err := os.ReadFile("packaging/sysusers/vx-cadno.conf")
		Expect(err).NotTo(HaveOccurred())
		sysusers = string(body)

		body, err = os.ReadFile("packaging/scripts/postinstall")
		Expect(err).NotTo(HaveOccurred())
		postinstall = string(body)
	})

	// The sysusers `u` line is: type, name, id, GECOS, home, shell.
	userLine := func() []string {
		for _, line := range strings.Split(sysusers, "\n") {
			if strings.HasPrefix(line, "u ") {
				return strings.Fields(line)
			}
		}
		Fail("packaging/sysusers/vx-cadno.conf declares no user")
		return nil
	}

	It("declares the same account in both, or the fallback host gets a different one", func() {
		// u name id GECOS home shell, and the GECOS is quoted and has spaces
		// in it -- so home and shell are taken from the end rather than by
		// index.
		fields := userLine()
		Expect(len(fields)).To(BeNumerically(">=", 6), "the u line should be: u name id GECOS home shell")
		name, home, shell := fields[1], fields[len(fields)-2], fields[len(fields)-1]

		Expect(name).To(Equal("puppet"))
		Expect(postinstall).To(ContainSubstring("--home-dir " + home))
		Expect(postinstall).To(ContainSubstring("--shell " + shell))
		Expect(postinstall).To(MatchRegexp(`(?m)^\t\t\t`+name+`\b`),
			"the useradd fallback should create %q", name)
	})

	// The units name this account, and systemd refuses to start a unit whose
	// User= does not exist.
	It("is the account both units run as", func() {
		fields := userLine()
		for _, path := range []string{filepath.Join("packaging", "systemd", distUnitFile), firstBootUnit} {
			d, err := unitDirectives(path)
			Expect(err).NotTo(HaveOccurred())
			Expect(d).To(HaveKeyWithValue("User", []string{fields[1]}), "User= in %s", path)
		}
	})
})

var _ = Describe("first-boot's node-certificate step", func() {
	var sslDir, binDir string

	BeforeEach(func() {
		sslDir = GinkgoT().TempDir()
		binDir = GinkgoT().TempDir()
		for _, d := range []string{"certs", "private_keys", "ca"} {
			Expect(os.MkdirAll(filepath.Join(sslDir, d), 0o755)).To(Succeed())
		}
	})

	writePair := func(cert, key bool) {
		if cert {
			Expect(os.WriteFile(filepath.Join(sslDir, "certs", "ca.example.com.pem"), []byte("cert"), 0o644)).To(Succeed())
		}
		if key {
			Expect(os.WriteFile(filepath.Join(sslDir, "private_keys", "ca.example.com.pem"), []byte("key"), 0o600)).To(Succeed())
		}
	}

	// The probe reads the root command's listing rather than invoking
	// `generate --help`, because that exits 0 on a build without the
	// subcommand -- cobra answers --help from the root before validating
	// arguments. A probe built the obvious way reports every build as capable,
	// so both directions are pinned here.
	Describe("has_generate_subcommand", func() {
		It("finds the subcommand when the listing has it", func() {
			stubOpenvoxCA(binDir, true)
			r, err := runFirstBootIn(sslDir, binDir, "has_generate_subcommand")
			Expect(err).NotTo(HaveOccurred())
			Expect(r.ok).To(BeTrue())
		})

		It("does not find it when the listing does not", func() {
			stubOpenvoxCA(binDir, false)
			r, err := runFirstBootIn(sslDir, binDir, "has_generate_subcommand")
			Expect(err).NotTo(HaveOccurred())
			Expect(r.ok).To(BeFalse())
		})
	})

	Describe("ensure_node_certificate", func() {
		// recordIssued puts a certificate in the CA's own store, which is what
		// issuing one does: the filesystem backend keeps it at
		// <cadir>/signed/<name>.pem. This is the state the guard reads, and it
		// is placed here by the same route the real binary places it rather
		// than by setting a variable the guard happens to consult -- the
		// previous version of these specs assigned `ca_existed` by hand, which
		// left the code that COMPUTES it undriven and is why a fail-open on the
		// second run survived them.
		recordIssued := func(body string) {
			GinkgoHelper()
			signed := filepath.Join(sslDir, "ca", "signed")
			Expect(os.MkdirAll(signed, 0o755)).To(Succeed())
			Expect(os.WriteFile(filepath.Join(signed, "ca.example.com.pem"),
				[]byte(body), 0o644)).To(Succeed())
		}

		// The takeover case: the CA in $CADIR issued this credential, so
		// re-minting would replace a working certificate for nothing.
		It("adopts an existing pair the CA in cadir issued", func() {
			stubOpenvoxCA(binDir, true)
			writePair(true, true)
			recordIssued("cert")
			r, err := runFirstBootIn(sslDir, binDir,
				`NAME=ca.example.com; CADIR=$SSLDIR/ca; ensure_node_certificate`)
			Expect(err).NotTo(HaveOccurred())
			Expect(r.ok).To(BeTrue(), "the CA's own credential was refused: %s", r.output)
			Expect(r.output).To(ContainSubstring("adopting the existing certificate"))
		})

		// And the case that is not a takeover at all. A Server compile master
		// already has an openvox-agent credential signed by the estate's
		// remote CA: adopting it would make this CA serve a certificate it did
		// not issue, and every client that verifies would reject the handshake.
		DescribeTable("refuses to adopt a credential this CA has no record of issuing",
			func(setup func()) {
				stubOpenvoxCA(binDir, true)
				writePair(true, true)
				setup()
				r, err := runFirstBootIn(sslDir, binDir,
					`NAME=ca.example.com; CADIR=$SSLDIR/ca; ensure_node_certificate`)
				Expect(err).NotTo(HaveOccurred())
				Expect(r.ok).To(BeFalse(), "provisioning should have refused: %s", r.output)
				Expect(r.output).To(And(
					ContainSubstring("has no\nrecord of issuing it"),
					ContainSubstring("issued by a different CA"),
				))
				// Both routes out have to be offered: an operator told only to
				// move the credential aside would strand a host that should be
				// joining the estate's existing CA.
				Expect(r.output).To(And(
					ContainSubstring("Use the existing CA"),
					ContainSubstring("Or use the separate CA in"),
				))
			},
			// The compile-master shape: the CA has issued nothing at all.
			Entry("the store has no signed directory", func() {}),
			// It has issued for OTHER names, but not this one.
			Entry("the store holds no certificate for this name", func() {
				signed := filepath.Join(sslDir, "ca", "signed")
				Expect(os.MkdirAll(signed, 0o755)).To(Succeed())
				Expect(os.WriteFile(filepath.Join(signed, "other.example.com.pem"),
					[]byte("cert"), 0o644)).To(Succeed())
			}),
			// The name matches and the CONTENT does not -- the case a
			// filename-only check would wave through. An agent certname is the
			// host's FQDN, so a collision here is ordinary rather than exotic.
			Entry("the recorded certificate is a different one", func() {
				recordIssued("A-DIFFERENT-CERT")
			}),
		)

		// Half a credential is the case where guessing is worse than stopping:
		// minting over a key whose certificate is missing, or vice versa,
		// silently replaces material an operator may still need.
		DescribeTable("refuses half a credential rather than guessing",
			func(cert, key bool) {
				stubOpenvoxCA(binDir, true)
				writePair(cert, key)
				r, err := runFirstBootIn(sslDir, binDir, `NAME=ca.example.com; ensure_node_certificate`)
				Expect(err).NotTo(HaveOccurred())
				Expect(r.ok).To(BeFalse())
				Expect(r.output).To(ContainSubstring("half a credential"))
			},
			Entry("a certificate with no key", true, false),
			Entry("a key with no certificate", false, true),
		)

		// A build that cannot mint leaves the service with no certificate to
		// serve, so this stops with the cause named rather than letting the
		// service fail later about TLS.
		It("stops when the build cannot mint, naming the binary", func() {
			stubOpenvoxCA(binDir, false)
			r, err := runFirstBootIn(sslDir, binDir, `NAME=ca.example.com; ensure_node_certificate`)
			Expect(err).NotTo(HaveOccurred())
			Expect(r.ok).To(BeFalse())
			Expect(r.output).To(And(
				ContainSubstring("no 'generate' subcommand"),
				ContainSubstring(filepath.Join(binDir, "vx-cadno")),
			))
		})
	})

	// First usable answer wins, and the order is the whole point: an explicit
	// answer beats the resolver, and the resolver's dotted answer beats the
	// short name.
	Describe("resolve_certname", func() {
		It("takes an explicit answer ahead of anything the resolver says", func() {
			stubOpenvoxCA(binDir, true)
			r, err := runFirstBootIn(sslDir, binDir, "resolve_certname 2>/dev/null",
				"VX_CADNO_CERTNAME=explicit.example.com")
			Expect(err).NotTo(HaveOccurred())
			Expect(r.ok).To(BeTrue())
			Expect(strings.TrimSpace(r.output)).To(Equal("explicit.example.com"))
		})

		// An unsafe explicit answer stops rather than falling through to the
		// next source: it is a mistake in a hand-written file, and quietly
		// provisioning under a different name would hide it.
		It("stops on an unsafe explicit answer rather than falling through", func() {
			stubOpenvoxCA(binDir, true)
			r, err := runFirstBootIn(sslDir, binDir, "resolve_certname",
				"VX_CADNO_CERTNAME=../../../etc/evil.example.com")
			Expect(err).NotTo(HaveOccurred())
			Expect(r.ok).To(BeFalse())
			Expect(r.output).To(ContainSubstring("not a usable certificate name"))
		})
	})
})

var _ = Describe("the packages' maintainer scripts", func() {
	// What is exercised here is the argument handling and the enable-once
	// decision: which invocations act at all, and whether an upgrade re-enables
	// a unit the operator disabled. Every external command is a stub that logs
	// its arguments, so nothing touches this machine's accounts.
	//
	// What is NOT exercised, deliberately: whether systemd-sysusers actually
	// creates the account it is handed. That needs a real /etc/passwd and a
	// real systemd, which is the packaging CI leg (#254). A test that stubbed
	// systemd-sysusers and then asserted the stub had been called would be
	// asserting its own fixture.
	var stubBin, log, systemdRuntime, stateDir string

	BeforeEach(func() {
		stubBin = GinkgoT().TempDir()
		systemdRuntime = GinkgoT().TempDir()
		stateDir = GinkgoT().TempDir()
		log = filepath.Join(GinkgoT().TempDir(), "calls.log")

		for _, name := range []string{
			"systemctl", "systemd-sysusers", "getent", "groupadd", "useradd", "chown", "chmod",
			// The deb's own tools, logged rather than reached: on a Debian
			// runner the real ones are on PATH.
			"ucf", "ucfr", "deb-systemd-helper", "deb-systemd-invoke", "dpkg-query",
			// Not called by anything, and that is the point: they are here so
			// that a maintainer script which grew a call to one would show up
			// in the log rather than silently failing to resolve.
			"userdel", "groupdel",
		} {
			body := fmt.Sprintf("#!/bin/sh\necho \"%s $*\" >> %s\nexit 0\n", name, log)
			// Nothing is running: without this every dpkg first install would
			// look like a host running OpenVox Server, a takeover (#251).
			if name == "systemctl" {
				body = fmt.Sprintf("#!/bin/sh\necho \"systemctl $*\" >> %s\n[ \"$1\" = is-active ] && exit 3\nexit 0\n", log)
			}
			// getent must report the account as absent so the creation branch
			// is the one taken; every other stub succeeds.
			if name == "getent" {
				body = fmt.Sprintf("#!/bin/sh\necho \"getent $*\" >> %s\nexit 2\n", log)
			}
			Expect(os.WriteFile(filepath.Join(stubBin, name), []byte(body), 0o755)).To(Succeed())
		}
	})

	run := func(script string, args ...string) (firstBootResult, string) {
		cmd := exec.Command("sh", append([]string{script}, args...)...)
		// A directory standing in for /run/systemd/system, so the systemd
		// branch is reachable on a host that has no systemd. Without it the
		// scripts correctly do nothing here and the "acts on a removal" half
		// of the table below could not be asserted at all.
		cmd.Env = append(append(os.Environ(), debHostPins()...),
			"PATH="+stubBin+":/usr/bin:/bin",
			"VX_CADNO_SYSTEMD_RUNTIME="+systemdRuntime,
			"VX_CADNO_STATEDIR="+stateDir,
		)
		out, err := cmd.CombinedOutput()
		res := firstBootResult{ok: true, output: string(out)}
		if err != nil {
			var exit *exec.ExitError
			if errors.As(err, &exit) {
				res.ok = false
			} else {
				Expect(err).NotTo(HaveOccurred())
			}
		}
		calls, readErr := os.ReadFile(log)
		if readErr != nil {
			calls = nil
		}
		return res, string(calls)
	}

	// dpkg's prerm never receives "purge" -- that is a postrm argument -- so
	// the accepted set is exactly dpkg's `remove` and rpm's remaining-count 0.
	// shouldAct is read. The previous version of this table declared it and
	// never used it, so all six entries asserted the same thing -- that the
	// script exited 0 -- which is true of a stubbed systemctl whatever the
	// script decides. A table named "acts only on a real removal" would have
	// passed had preremove done nothing at all, or disabled the service on
	// every upgrade. Go does not warn on an unused function parameter, so
	// nothing caught it but a reader.
	DescribeTable("preremove acts only on a real removal",
		func(arg string, shouldAct bool) {
			r, calls := run("packaging/scripts/preremove", arg)
			Expect(r.ok).To(BeTrue(), "preremove %q exited non-zero: %s", arg, r.output)
			if shouldAct && arg == "remove" {
				// The deb does not disable the service itself: its
				// enablement is deb-systemd-helper's, and a disable here
				// would read on reinstall as the operator's choice (#251).
				// The postremove masks it instead.
				Expect(strings.Split(strings.TrimSpace(calls), "\n")).To(Equal([]string{
					"systemctl --no-reload disable vx-cadno-first-boot.service",
					"systemctl --no-reload stop vx-cadno.service",
					"systemctl --no-reload stop vx-cadno-first-boot.service",
				}), "preremove remove did not disable the oneshot then stop both units, in order")
			} else if shouldAct {
				// The exact lines, not a substring of each: substrings cannot
				// tell a disable from a stop, and the split between them is
				// the whole point of this block.
				//
				// Disable first and unconditionally -- it is on-disk symlink
				// work that succeeds with no systemd running -- then stop,
				// which is the half that needs one. Keeping both behind the
				// runtime guard left the install's
				// vx-cadno.service.requires/ symlink in place on a chroot or
				// image build, outliving the unit file it pointed at.
				Expect(strings.Split(strings.TrimSpace(calls), "\n")).To(Equal([]string{
					"systemctl --no-reload disable vx-cadno.service",
					"systemctl --no-reload disable vx-cadno-first-boot.service",
					"systemctl --no-reload stop vx-cadno.service",
					"systemctl --no-reload stop vx-cadno-first-boot.service",
				}), "preremove %q did not disable then stop both units, in order", arg)
			} else {
				Expect(calls).To(BeEmpty(),
					"preremove %q must not touch the units: stopping the service on an upgrade is an "+
						"outage nobody asked for", arg)
			}
		},
		Entry("dpkg remove", "remove", true),
		Entry("rpm erase", "0", true),
		Entry("dpkg upgrade", "upgrade", false),
		Entry("rpm upgrade", "1", false),
		Entry("dpkg failed-upgrade", "failed-upgrade", false),
		Entry("no argument at all", "", false),
		// dpkg sends purge to postrm, never to prerm, so reaching it here at
		// all would mean the argument contract had changed under us.
		Entry("dpkg purge", "purge", false),
	)

	// purge used to be asserted by grepping the script for its case arm, 30
	// lines above this file's own rule that a source-text spec cannot fail for
	// the property it names. It is an Entry in the table above now: dpkg sends
	// purge to postrm and never to prerm, so the correct behaviour is to do
	// nothing, and that is observable by running it.

	DescribeTable("postinstall runs on install and upgrade, and stops on a rollback",
		func(args []string, shouldAct bool) {
			r, calls := run("packaging/scripts/postinstall", args...)
			Expect(r.ok).To(BeTrue(), "postinstall %v exited non-zero: %s", args, r.output)
			if shouldAct {
				Expect(calls).To(ContainSubstring("systemd-sysusers"),
					"postinstall %v should have provisioned the account", args)
			} else {
				Expect(calls).To(BeEmpty(),
					"postinstall %v should have done nothing at all", args)
			}
		},
		Entry("dpkg configure", []string{"configure"}, true),
		Entry("rpm install", []string{"1"}, true),
		Entry("rpm upgrade", []string{"2"}, true),
		// dpkg's rollback arguments: re-running here would fight the state
		// being rolled back to.
		Entry("dpkg abort-upgrade", []string{"abort-upgrade", "1.0.0"}, false),
		Entry("dpkg abort-remove", []string{"abort-remove"}, false),
	)

	// EL's half of "an install is not consent": a preset, which the default
	// policy turns into nothing, and a message saying what to run instead. On
	// rpm's first install only. An upgrade must not re-apply the preset over
	// an operator's enable or disable, and the deb is #251's to decide.
	DescribeTable("applies the preset and says what to run, on rpm's first install only",
		func(args []string, first bool) {
			r, calls := run("packaging/scripts/postinstall", args...)
			Expect(r.ok).To(BeTrue(), "postinstall %v exited non-zero: %s", args, r.output)
			if first {
				Expect(calls).To(ContainSubstring("systemctl preset vx-cadno.service\n"))
				Expect(r.output).To(And(
					ContainSubstring("systemctl enable --now vx-cadno"),
					ContainSubstring("/usr/share/doc/vx-cadno/docs/systemd.md"),
					ContainSubstring("journalctl -u vx-cadno-first-boot"),
				))
			} else {
				Expect(calls).NotTo(ContainSubstring("preset"), "postinstall %v applied a preset", args)
				Expect(r.output).NotTo(ContainSubstring("enable --now"))
			}
			// Under the default policy a preset DISABLES the oneshot, undoing
			// the enable above it, and the first start would then provision
			// nothing.
			Expect(calls).NotTo(ContainSubstring("preset vx-cadno-first-boot"))
		},
		Entry("rpm install", []string{"1"}, true),
		Entry("rpm upgrade", []string{"2"}, false),
		Entry("dpkg first install", []string{"configure"}, false),
		Entry("dpkg upgrade", []string{"configure", "1.0.0"}, false),
	)

	// Under `set -eu` the `|| warn` is all that stands between a failed
	// preset and a failed %post on rpm's first install.
	It("warns rather than failing when the preset cannot be applied", func() {
		Expect(os.WriteFile(filepath.Join(stubBin, "systemctl"),
			[]byte("#!/bin/sh\nexit 1\n"), 0o755)).To(Succeed())
		r, _ := run("packaging/scripts/postinstall", "1")
		Expect(r.ok).To(BeTrue(), "a failed preset must not fail the install: %s", r.output)
		Expect(r.output).To(And(
			ContainSubstring("could not apply the systemd preset"),
			ContainSubstring("systemctl enable --now vx-cadno"),
		))
	})

	// A preset is on-disk work like the enable, so a chroot or image build
	// with no running systemd still gets it.
	It("applies the preset even where systemd is not running", func() {
		absent := filepath.Join(GinkgoT().TempDir(), "no-such-runtime")
		cmd := exec.Command("/bin/sh", "packaging/scripts/postinstall", "1")
		cmd.Env = append(append(os.Environ(), debHostPins()...),
			"PATH="+stubBin,
			"VX_CADNO_SYSTEMD_RUNTIME="+absent,
			"VX_CADNO_STATEDIR="+stateDir,
		)
		out, err := cmd.CombinedOutput()
		Expect(err).NotTo(HaveOccurred(), "postinstall failed: %s", out)
		calls, readErr := os.ReadFile(log)
		Expect(readErr).NotTo(HaveOccurred())
		Expect(string(calls)).To(ContainSubstring("systemctl preset vx-cadno.service\n"))
	})

	// The finding behind this: without an argument guard, every upgrade
	// re-enabled the oneshot and silently undid a deliberate
	// `systemctl disable vx-cadno-first-boot`.
	// Executed, not grepped. An earlier version of this read the script's
	// source and asserted the guard's *shape*, justified by systemd being
	// absent here -- but the SYSTEMD_RUNTIME seam added in the same round made
	// the branch reachable, and the justification was stale from the moment it
	// was written. A test that inspects source text cannot fail for the
	// property it names: it passes for a script whose condition is spelled
	// correctly and does the wrong thing.
	// The enable decision is the marker, not the package manager's arguments.
	// dpkg passes the previously-configured version in $2 for a package that
	// was removed but not purged as well as for an upgrade, so the arguments
	// alone cannot tell a reinstall from an update -- and a reinstall must
	// re-enable, because our own preremove disabled the unit on the way out.
	markerPath := func() string { return filepath.Join(stateDir, "first-boot-enabled") }

	DescribeTable("enables the provisioning oneshot exactly once, and again after a removal",
		func(args []string, markerPresent, shouldEnable bool) {
			if markerPresent {
				Expect(os.WriteFile(markerPath(), nil, 0o644)).To(Succeed())
			}

			_, calls := run("packaging/scripts/postinstall", args...)
			if shouldEnable {
				Expect(calls).To(ContainSubstring("systemctl enable vx-cadno-first-boot.service"),
					"postinstall %v should have enabled the oneshot", args)
				Expect(markerPath()).To(BeAnExistingFile(),
					"a successful enable must record itself, or the next upgrade re-enables")
			} else {
				Expect(calls).NotTo(ContainSubstring("systemctl enable"),
					"postinstall %v re-enabled the oneshot, overriding an operator's disable", args)
			}
		},
		Entry("dpkg first install", []string{"configure"}, false, true),
		Entry("rpm first install", []string{"1"}, false, true),
		Entry("dpkg upgrade, already enabled once", []string{"configure", "1.0.0"}, true, false),
		Entry("rpm upgrade, already enabled once", []string{"2"}, true, false),
		// preremove deletes the marker, so this is what a reinstall looks
		// like: dpkg still passes a version in $2, but the unit is disabled
		// and must be enabled again.
		Entry("dpkg reinstall after remove", []string{"configure", "1.0.0"}, false, true),
	)

	// Enabling is on-disk symlink work. Gating it on a running systemd meant a
	// chroot, image build or mounted-root install never enabled the oneshot,
	// and because its only [Install] directive is RequiredBy=, never ran it.
	It("enables the oneshot even where systemd is not running", func() {
		absent := filepath.Join(GinkgoT().TempDir(), "no-such-runtime")
		cmd := exec.Command("/bin/sh", "packaging/scripts/postinstall", "configure")
		// SSLDIR and CONFIG are left at their defaults: they do not exist
		// here, so those guards skip and what remains under test is the
		// enable.
		cmd.Env = append(append(os.Environ(), debHostPins()...),
			"PATH="+stubBin,
			"VX_CADNO_SYSTEMD_RUNTIME="+absent,
			"VX_CADNO_STATEDIR="+stateDir,
		)
		out, err := cmd.CombinedOutput()
		Expect(err).NotTo(HaveOccurred(), "postinstall failed: %s", out)

		calls, readErr := os.ReadFile(log)
		Expect(readErr).NotTo(HaveOccurred())
		Expect(string(calls)).To(ContainSubstring("systemctl enable vx-cadno-first-boot.service"))
		// daemon-reload genuinely needs a running systemd, so it stays behind
		// the guard and must NOT have been attempted.
		Expect(string(calls)).NotTo(ContainSubstring("daemon-reload"))
	})

	// The outcome decides whether provisioning ever runs, so it is reported
	// rather than swallowed -- and the install still succeeds.
	It("warns rather than failing when the oneshot cannot be enabled", func() {
		Expect(os.WriteFile(filepath.Join(stubBin, "systemctl"),
			[]byte("#!/bin/sh\nexit 1\n"), 0o755)).To(Succeed())

		r, _ := run("packaging/scripts/postinstall", "configure")
		Expect(r.ok).To(BeTrue(), "a failed enable must not fail the install")
		Expect(r.output).To(And(
			ContainSubstring("could not enable vx-cadno-first-boot.service"),
			ContainSubstring("systemctl enable vx-cadno-first-boot"),
		))
		Expect(markerPath()).NotTo(BeAnExistingFile(),
			"a failed enable must not record itself, or the next upgrade will not retry")
	})

	// The branch added when the marker write stopped being swallowed: the
	// enable succeeded, so provisioning is correctly set up and the install
	// must not fail -- but nothing recorded that we enabled it, and the marker
	// is the only thing stopping the NEXT upgrade re-enabling a unit the
	// operator has since disabled. Silence here would put that back exactly
	// where it was before round seven.
	//
	// Forced by pointing $STATEDIR at a regular file, so `mkdir -p` fails for
	// a mundane, deterministic reason -- the same shape as the read-only /var
	// or occupied path the script's comment names.
	It("warns, but still succeeds, when the enable cannot be recorded", func() {
		blocked := filepath.Join(GinkgoT().TempDir(), "not-a-directory")
		Expect(os.WriteFile(blocked, []byte("in the way\n"), 0o644)).To(Succeed())

		cmd := exec.Command("/bin/sh", "packaging/scripts/postinstall", "configure")
		cmd.Env = append(append(os.Environ(), debHostPins()...),
			"PATH="+stubBin,
			"VX_CADNO_SYSTEMD_RUNTIME="+systemdRuntime,
			"VX_CADNO_STATEDIR="+blocked,
		)
		out, err := cmd.CombinedOutput()
		Expect(err).NotTo(HaveOccurred(), "a marker that cannot be written must not fail the install: %s", out)

		Expect(string(out)).To(And(
			ContainSubstring("could not record it"),
			ContainSubstring("the next package upgrade will re-enable it"),
		))

		// The enable itself must still have happened -- this is the branch
		// where it succeeded, and a spec that passed with no enable at all
		// would be asserting the wrong failure.
		calls, readErr := os.ReadFile(log)
		Expect(readErr).NotTo(HaveOccurred())
		Expect(string(calls)).To(ContainSubstring("systemctl enable vx-cadno-first-boot.service"))

		// And nothing was recorded, which is what makes the warning true. The
		// path is asserted through the blocking file itself rather than with
		// BeAnExistingFile on a path beneath it -- stat under a regular file
		// answers ENOTDIR, which Gomega reports as an error rather than as
		// absence, and the spec would fail for the wrong reason.
		info, statErr := os.Stat(blocked)
		Expect(statErr).NotTo(HaveOccurred())
		Expect(info.Mode().IsRegular()).To(BeTrue(),
			"the blocking file was replaced, so mkdir -p did not fail as this spec assumes")
	})

	// The other half of that branch, which the spec above never reached:
	// mkdir -p succeeds and the create itself fails. The create used to be
	// `: >file`, and `:` is a POSIX special built-in, so a failed redirection
	// exited the shell outright -- under `set -e` or not, on dash and on bash
	// as sh -- and the warning, and the install's success, never happened.
	It("warns, but still succeeds, when the state directory cannot be written", func() {
		if os.Geteuid() == 0 {
			Skip("running as root: every directory is writable, so the guard cannot fire")
		}
		Expect(os.Chmod(stateDir, 0o555)).To(Succeed())
		DeferCleanup(os.Chmod, stateDir, os.FileMode(0o755))

		r, calls := run("packaging/scripts/postinstall", "configure")
		Expect(r.ok).To(BeTrue(), "a marker that cannot be created must not fail the install: %s", r.output)
		Expect(r.output).To(ContainSubstring("could not record it"))
		Expect(calls).To(ContainSubstring("systemctl enable vx-cadno-first-boot.service"))
	})

	// The abstention docs/systemd.md promises for EL in as many words:
	// installing a package is not consent to create a certificate authority,
	// so on the rpm the postinstall itself never enables or starts
	// vx-cadno.service. Only the
	// oneshot is enabled, and that is a RequiredBy= symlink and nothing else.
	// rpm's preset on first install is the one route by which a site's OWN
	// policy may enable the service, and "applies the preset" pins that.
	DescribeTable("never enables or starts the service itself",
		func(args ...string) {
			_, calls := run("packaging/scripts/postinstall", args...)
			Expect(calls).NotTo(ContainSubstring("systemctl enable vx-cadno.service"),
				"an install enabled the CA, which is consent nobody gave")
			Expect(calls).NotTo(ContainSubstring("start vx-cadno.service"))
			// The oneshot IS enabled, so this is an abstention rather than a
			// spec that would pass against a script doing nothing at all.
			Expect(calls).To(ContainSubstring("systemctl enable vx-cadno-first-boot.service"))
		},
		// The rpm only. The deb enables and starts the service on purpose,
		// Debian's convention (#251); "the deb's postinstall" pins that.
		Entry("rpm first install", "1"),
	)

	// An upgrade replaces the binary under a running service. Nothing restarts
	// it unless this does, and preremove deliberately does not stop it -- so
	// before this the CA went on serving the superseded image indefinitely,
	// with nothing anywhere saying a restart was outstanding.
	DescribeTable("restarts a running CA on an upgrade, and only on an upgrade",
		func(args []string, wantRestart bool) {
			_, calls := run("packaging/scripts/postinstall", args...)
			if wantRestart {
				Expect(calls).To(ContainSubstring("systemctl try-restart vx-cadno.service"),
					"the upgrade left the old binary serving")
			} else {
				Expect(calls).NotTo(ContainSubstring("try-restart"),
					"a first install has nothing running to restart")
			}
		},
		// dpkg passes the previously-configured version in $2 on an upgrade,
		// but the deb restarts through deb-systemd-invoke, which honours
		// policy-rc.d (#251) -- see "the deb's postinstall" -- so systemctl's
		// try-restart is the rpm's alone.
		Entry("dpkg upgrade", []string{"configure", "1.0.0"}, false),
		// rpm passes the number of packages that will remain: 2 on upgrade.
		Entry("rpm upgrade", []string{"2"}, true),
		Entry("dpkg first install", []string{"configure"}, false),
		Entry("rpm first install", []string{"1"}, false),
	)

	// try-restart, not restart: a CA the operator has deliberately left
	// stopped must stay stopped across an upgrade.
	//
	// Driven, not grepped. This used to read packaging/scripts/postinstall and
	// assert substrings over its text, which this file states a rule against
	// twice -- and it had no need to: the table above already runs the upgrade
	// path and captures the systemctl arguments, so the distinction between
	// `try-restart` and `restart` is observable in the call log.
	//
	// The rpm's rule. The deb follows dh_installsystemd and restarts through
	// deb-systemd-invoke instead, as Chris ruled for #251.
	It("uses try-restart so a stopped CA is not started by an rpm upgrade", func() {
		_, calls := run("packaging/scripts/postinstall", "2")

		var restarts []string
		for _, line := range strings.Split(calls, "\n") {
			if strings.HasPrefix(line, "systemctl ") && strings.Contains(line, "restart") {
				restarts = append(restarts, line)
			}
		}
		Expect(restarts).To(ConsistOf("systemctl try-restart vx-cadno.service"),
			"a plain restart would start a CA the operator chose to leave stopped")
	})

	// A full uninstall should leave nothing of ours behind, and $STATEDIR is
	// the only directory this package creates outside the payload -- so
	// nothing but these scripts will ever remove it.
	Describe("preremove's cleanup of the state directory", func() {
		marker := func() string { return filepath.Join(stateDir, "first-boot-enabled") }

		It("removes the marker and the directory on a removal", func() {
			Expect(os.WriteFile(marker(), nil, 0o644)).To(Succeed())

			r, _ := run("packaging/scripts/preremove", "remove")
			Expect(r.ok).To(BeTrue(), "preremove failed: %s", r.output)
			Expect(marker()).NotTo(BeAnExistingFile())
			Expect(stateDir).NotTo(BeADirectory())
		})

		// rmdir refuses a non-empty directory, and that refusal is the design:
		// anything else under here belongs to somebody else. `rm -rf` would
		// take it with us.
		It("leaves the directory alone when something else is in it", func() {
			Expect(os.WriteFile(marker(), nil, 0o644)).To(Succeed())
			other := filepath.Join(stateDir, "something-elses-file")
			Expect(os.WriteFile(other, []byte("keep me\n"), 0o644)).To(Succeed())

			r, _ := run("packaging/scripts/preremove", "remove")
			Expect(r.ok).To(BeTrue(), "preremove failed: %s", r.output)
			Expect(marker()).NotTo(BeAnExistingFile(), "our own marker should still go")
			Expect(stateDir).To(BeADirectory())
			Expect(other).To(BeAnExistingFile())
		})

		// An upgrade is not a removal: taking the marker here would re-enable
		// the oneshot on the next configure and undo an operator's disable.
		It("touches neither on an upgrade", func() {
			Expect(os.WriteFile(marker(), nil, 0o644)).To(Succeed())

			r, _ := run("packaging/scripts/preremove", "upgrade")
			Expect(r.ok).To(BeTrue(), "preremove failed: %s", r.output)
			Expect(marker()).To(BeAnExistingFile())
			Expect(stateDir).To(BeADirectory())
		})
	})

	// What postremove does NOT do is the whole point of it, and asserting only
	// that it exits 0 is satisfied by a script that deletes the `puppet`
	// account and the CA tree with it. So the call log is matched exactly: the
	// one thing it may do is tell systemd the units are gone.
	DescribeTable("postremove reloads systemd and does nothing else",
		func(arg string) {
			r, calls := run("packaging/scripts/postremove", arg)
			Expect(r.ok).To(BeTrue(), "postremove %q exited non-zero: %s", arg, r.output)
			Expect(strings.Fields(calls)).To(Equal([]string{"systemctl", "daemon-reload"}),
				"postremove %q did something other than reloading systemd: %s", arg, calls)
		},
		// dpkg's remove and purge are not here: a remove masks the service and a
		// purge asks about the CA's data (#251), and "the deb's purge" pins both.
		Entry("dpkg upgrade", "upgrade"),
		Entry("rpm erase", "0"),
		Entry("rpm upgrade", "1"),
		Entry("no argument at all", ""),
	)

	// daemon-reload needs a running systemd, so on a host without one the
	// script must do nothing rather than fail the removal.
	// The asymmetry that survived because nothing drove this state: the
	// postinstall deliberately enables OUTSIDE the running-systemd guard,
	// because writing a symlink under /etc/systemd/system is ordinary on-disk
	// work that succeeds in a chroot, an image build or an install into a
	// mounted root. preremove kept both its disable and its stop behind that
	// guard, so on exactly those hosts the install's
	// vx-cadno.service.requires/ symlink outlived the unit file it pointed
	// at -- and docs/systemd.md says a removal leaves the units "stopped and
	// disabled".
	//
	// On the rpm's erase: the deb leaves the service's enablement to
	// deb-systemd-helper, so on `remove` only the oneshot is disabled -- the
	// table above pins that.
	It("still disables both units where systemd is not running", func() {
		absent := filepath.Join(GinkgoT().TempDir(), "no-such-runtime")
		cmd := exec.Command("/bin/sh", "packaging/scripts/preremove", "0")
		cmd.Env = append(os.Environ(),
			"PATH="+stubBin,
			"VX_CADNO_SYSTEMD_RUNTIME="+absent,
			"VX_CADNO_STATEDIR="+stateDir,
		)
		out, err := cmd.CombinedOutput()
		Expect(err).NotTo(HaveOccurred(), "preremove failed: %s", out)

		calls, readErr := os.ReadFile(log)
		Expect(readErr).NotTo(HaveOccurred(), "preremove called nothing at all")
		// The disables happen; the stops do not, because there is nothing
		// running to stop and `systemctl stop` against a dead system is the
		// call this guard exists to avoid.
		Expect(strings.Split(strings.TrimSpace(string(calls)), "\n")).To(Equal([]string{
			"systemctl --no-reload disable vx-cadno.service",
			"systemctl --no-reload disable vx-cadno-first-boot.service",
		}), "the removal did not undo the install's enable on a host with no systemd running")
	})

	// The rpm's erase. A deb remove masks the unit, which is on-disk work and
	// so happens here too; "the deb's purge" pins it.
	It("postremove does nothing at all where systemd is not running", func() {
		absent := filepath.Join(GinkgoT().TempDir(), "no-such-runtime")
		cmd := exec.Command("/bin/sh", "packaging/scripts/postremove", "0")
		cmd.Env = append(append(os.Environ(), debHostPins()...),
			"PATH="+stubBin,
			"VX_CADNO_SYSTEMD_RUNTIME="+absent,
		)
		out, err := cmd.CombinedOutput()
		Expect(err).NotTo(HaveOccurred(), "postremove failed: %s", out)
		Expect(log).NotTo(BeAnExistingFile(), "postremove called something")
	})
})

var _ = Describe("first-boot's certname fallback tiers", func() {
	// resolve_certname is first-usable-wins across four tiers, and only the
	// first was reachable before: a spec had no way to control what `hostname`
	// returns. A stub on PATH is the unlock -- the same technique the
	// maintainer-script specs use -- and it makes the tier that matters most
	// testable: the localhost fallback, whose whole purpose is to flag a CA
	// that looks healthy while no agent can reach it.
	var sslDir, binDir, stubBin string

	BeforeEach(func() {
		sslDir = GinkgoT().TempDir()
		binDir = GinkgoT().TempDir()
		stubBin = GinkgoT().TempDir()
		for _, d := range []string{"certs", "private_keys", "ca"} {
			Expect(os.MkdirAll(filepath.Join(sslDir, d), 0o755)).To(Succeed())
		}
		stubOpenvoxCA(binDir, true)
	})

	// stubHostname writes a `hostname` that answers -f and -s as told. An
	// empty answer stands for the command failing to produce one.
	stubHostname := func(fqdn, short string) {
		body := fmt.Sprintf(`#!/bin/sh
case "${1:-}" in
-f) [ -n %s ] && printf '%%s\n' %s || exit 1 ;;
-s) [ -n %s ] && printf '%%s\n' %s || exit 1 ;;
*)  [ -n %s ] && printf '%%s\n' %s || exit 1 ;;
esac
`, shellQuote(fqdn), shellQuote(fqdn), shellQuote(short), shellQuote(short), shellQuote(short), shellQuote(short))
		Expect(os.WriteFile(filepath.Join(stubBin, "hostname"), []byte(body), 0o755)).To(Succeed())
	}

	// stubHostnameNoShort writes a `hostname` with no -s support: the flag
	// exits non-zero and the bare invocation answers. That is the host tier 3's
	// `hostname -s || hostname` fallback exists for, and stubHostname cannot
	// express it -- there, -s and the bare form succeed or fail together, so
	// the fallback arm was never taken by any entry.
	stubHostnameNoShort := func(bare string) {
		body := fmt.Sprintf(`#!/bin/sh
case "${1:-}" in
-f) exit 1 ;;
-s) exit 1 ;;
*)  printf '%%s\n' %s ;;
esac
`, shellQuote(bare))
		Expect(os.WriteFile(filepath.Join(stubBin, "hostname"), []byte(body), 0o755)).To(Succeed())
	}

	resolve := func() firstBootResult {
		defs, err := firstBootDefs()
		Expect(err).NotTo(HaveOccurred())
		cmd := exec.Command("sh", "-c", defs+"\nresolve_certname\n")
		cmd.Env = append(append(os.Environ(), firstBootHostPins()...),
			"VX_CADNO_SSLDIR="+sslDir,
			"VX_CADNO_BINDIR="+binDir,
			// puppet.conf is the tier above the hostname tiers, and it
			// defaults to /etc/puppetlabs/puppet/puppet.conf -- a real path on
			// any machine that has run an agent, this developer's and a CI
			// runner's alike. Left unset, a host with a certname in it would
			// answer every case below from that file and none of the tiers
			// this block exists to exercise would run.
			"VX_CADNO_PUPPET_CONF="+filepath.Join(GinkgoT().TempDir(), "no-puppet.conf"),
			"VX_CADNO_CONFIG="+filepath.Join(GinkgoT().TempDir(), "no-config.yaml"),
			"PATH="+stubBin+":/usr/bin:/bin",
			"VX_CADNO_CERTNAME=",
		)
		out, err := cmd.CombinedOutput()
		if err != nil {
			var exit *exec.ExitError
			if errors.As(err, &exit) {
				return firstBootResult{ok: false, output: string(out)}
			}
			Expect(err).NotTo(HaveOccurred())
		}
		return firstBootResult{ok: true, output: string(out)}
	}

	// Tier 2: the resolver's fully qualified answer.
	It("takes a dotted hostname -f", func() {
		stubHostname("ca.example.com", "ca")
		r := resolve()
		Expect(r.ok).To(BeTrue())
		Expect(r.output).To(ContainSubstring("ca.example.com"))
		Expect(r.output).NotTo(ContainSubstring("WARNING"))
	})

	// Tier 3: the short hostname, which works only for whatever reaches this
	// host by the same short name -- so it warns rather than passing silently.
	It("falls back to the short hostname and warns about what will not work", func() {
		stubHostname("", "ca")
		r := resolve()
		Expect(r.ok).To(BeTrue())
		Expect(r.output).To(And(
			ContainSubstring("ca"),
			ContainSubstring("no fully qualified domain name"),
			ContainSubstring("re-mint"),
		))
	})

	// A localhost form from the resolver is not a usable FQDN, so it must not
	// satisfy tier 2 -- this is the pattern the two duplicated lists used to
	// disagree about.
	It("does not accept a localhost form as the resolver's answer", func() {
		stubHostname("localhost.localdomain", "localhost")
		r := resolve()
		Expect(r.ok).To(BeTrue())
		Expect(strings.TrimSpace(lastLine(r.output))).To(Equal("localhost"))
	})

	// Tier 3 on a host whose hostname(1) has no -s. The bare call typically
	// answers with the FQDN, and that is what makes this worth a spec: the
	// result is a usable dotted name delivered by the tier that warns the
	// operator they have none.
	It("uses the bare hostname when -s is unsupported", func() {
		stubHostnameNoShort("ca.example.com")
		r := resolve()
		Expect(r.ok).To(BeTrue())
		Expect(strings.TrimSpace(lastLine(r.output))).To(Equal("ca.example.com"))
	})

	// is_safe_certname is called on all four tiers, but every entry above feeds
	// it a safe name, so deleting the call from tiers 2 and 3 left the suite
	// green. Both sources are attacker-influenced in a way their shape hides:
	// `hostname -f` is whatever reverse DNS answers.
	//
	// Asserting the RESOLVED NAME, not just the warning text: a spec that
	// checked only for a warning would pass against a run that warned and then
	// used the unsafe name anyway.
	It("refuses an unsafe hostname -f rather than joining it to a path", func() {
		stubHostname("../../../etc/evil.example.com", "ca")
		r := resolve()
		Expect(r.ok).To(BeTrue())
		// It has a dot and is not a localhost form, so tier 2 accepts its
		// SHAPE; only the allow-list rejects it. Falling through to the short
		// hostname is the correct outcome.
		Expect(strings.TrimSpace(lastLine(r.output))).To(Equal("ca"))
		Expect(r.output).NotTo(ContainSubstring(".."))
	})

	It("refuses an unsafe short hostname and falls through to localhost", func() {
		stubHostname("", "../../evil")
		r := resolve()
		Expect(r.ok).To(BeTrue())
		Expect(strings.TrimSpace(lastLine(r.output))).To(Equal("localhost"))
		Expect(r.output).NotTo(ContainSubstring(".."))
	})

	// Tier 4: nothing usable at all.
	It("falls back to localhost when the resolver answers nothing", func() {
		stubHostname("", "")
		r := resolve()
		Expect(r.ok).To(BeTrue())
		Expect(r.output).To(And(
			ContainSubstring("could not determine this host's name"),
			ContainSubstring("appear healthy"),
		))
		Expect(strings.TrimSpace(lastLine(r.output))).To(Equal("localhost"))
	})

	// The marker is the part that matters: a CA under an unusable name looks
	// healthy in systemctl status, so something has to say otherwise on disk.
	Describe("write_unresolved_marker", func() {
		It("records what is wrong and how to recover", func() {
			defs, err := firstBootDefs()
			Expect(err).NotTo(HaveOccurred())
			cmd := exec.Command("sh", "-c", defs+"\nNAME=localhost\nwrite_unresolved_marker\n")
			cmd.Env = append(append(os.Environ(), firstBootHostPins()...),
				"VX_CADNO_SSLDIR="+sslDir,
				"VX_CADNO_BINDIR="+binDir,
			)
			Expect(cmd.Run()).To(Succeed())

			body, err := os.ReadFile(filepath.Join(sslDir, "vx-cadno-certname-unresolved"))
			Expect(err).NotTo(HaveOccurred())
			Expect(string(body)).To(And(
				ContainSubstring("could not determine this host's fully qualified domain name"),
				ContainSubstring("No agent will be able to use it"),
				ContainSubstring("systemctl stop vx-cadno"),
			))
			// The recovery destroys a CA, so it must say what that costs, and
			// in issuer sense: trust follows the CA certificate's signature.
			// Whitespace is collapsed first so the pin follows the wording, not
			// where the script happens to wrap it.
			Expect(strings.Join(strings.Fields(string(body)), " ")).To(ContainSubstring("every certificate already signed by the current CA certificate stops being trusted"))
		})

		// The remediation must delete only what this run created. It used to
		// say `rm -rf $SSLDIR/certs $SSLDIR/private_keys`, which on the very
		// host this marker is most likely to appear on -- one that already ran
		// an agent -- destroys a credential issued by another CA, recoverable
		// only by re-enrolment. That contradicted the script's own stated
		// invariant that nothing already on disk is overwritten or moved.
		It("names only what this run created, not the whole tree", func() {
			defs, err := firstBootDefs()
			Expect(err).NotTo(HaveOccurred())
			cmd := exec.Command("sh", "-c", defs+"\nNAME=localhost\nwrite_unresolved_marker\n")
			cmd.Env = append(append(os.Environ(), firstBootHostPins()...),
				"VX_CADNO_SSLDIR="+sslDir,
				"VX_CADNO_BINDIR="+binDir,
			)
			Expect(cmd.Run()).To(Succeed())

			body, err := os.ReadFile(filepath.Join(sslDir, "vx-cadno-certname-unresolved"))
			Expect(err).NotTo(HaveOccurred())
			text := string(body)

			// Never the directories wholesale.
			Expect(text).NotTo(ContainSubstring("rm -rf " + sslDir + "/certs"))
			Expect(text).NotTo(ContainSubstring(sslDir + "/private_keys\n"))
			Expect(text).NotTo(ContainSubstring("public_keys"))

			// Only this run's own files, named individually.
			Expect(text).To(And(
				ContainSubstring(sslDir+"/certs/localhost.pem"),
				ContainSubstring(sslDir+"/private_keys/localhost.pem"),
				ContainSubstring(sslDir+"/certs/vx-cadno-server.pem"),
			))
			// And it must say why the rest is off limits.
			Expect(text).To(ContainSubstring("belongs to something this package did not install"))
		})

		// The fallback when the marker cannot be written. A directory at the
		// marker's path makes the redirect fail deterministically, and does so
		// as root too -- a read-only parent would not, since root ignores the
		// mode. The run must not fail over it: the CA is already provisioned,
		// and what the operator needs is the warning, which is then the only
		// place the problem is recorded.
		It("warns rather than failing when the marker cannot be written", func() {
			Expect(os.MkdirAll(filepath.Join(sslDir, "vx-cadno-certname-unresolved"), 0o755)).To(Succeed())
			defs, err := firstBootDefs()
			Expect(err).NotTo(HaveOccurred())
			cmd := exec.Command("sh", "-c", defs+"\nNAME=localhost\nwrite_unresolved_marker\n")
			cmd.Env = append(append(os.Environ(), firstBootHostPins()...),
				"VX_CADNO_SSLDIR="+sslDir,
				"VX_CADNO_BINDIR="+binDir,
			)
			out, err := cmd.CombinedOutput()
			Expect(err).NotTo(HaveOccurred(), "a marker that cannot be written failed the run: %s", out)
			Expect(string(out)).To(And(
				ContainSubstring("WARNING: could not write "+filepath.Join(sslDir, "vx-cadno-certname-unresolved")),
				ContainSubstring("no agent can use"),
			))
		})
	})
})

// lastLine returns the final non-empty line of s, which is where
// resolve_certname's answer lands: its warnings go to stderr and the name to
// stdout, and CombinedOutput interleaves them.
func lastLine(s string) string {
	lines := strings.Split(strings.TrimSpace(s), "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		if strings.TrimSpace(lines[i]) != "" {
			return lines[i]
		}
	}
	return ""
}

var _ = Describe("first-boot's marker for record-environment", func() {
	// The marker is what tells record-environment, running as root after this
	// script, that this run's name is worth writing to /etc/sysconfig. Once
	// written there, VX_CADNO_CERTNAME is the first name tier for good, so
	// leaving the marker for the wrong run pins the wrong name -- and for a
	// fallback name it would outrank the puppet.conf fix the warnings
	// prescribe. Driven through the whole script, because the decision depends
	// on which tier answered, and only the whole script resolves one.
	var sslDir, binDir, stubBin, runtimeDir, marker string

	BeforeEach(func() {
		sslDir = GinkgoT().TempDir()
		binDir = GinkgoT().TempDir()
		stubBin = GinkgoT().TempDir()
		runtimeDir = GinkgoT().TempDir()
		marker = filepath.Join(runtimeDir, "serving-credential-linked")
		Expect(os.MkdirAll(filepath.Join(sslDir, "ca"), 0o755)).To(Succeed())
		stubCA(binDir)
	})

	// stubHostname answers -f and -s as told; an empty answer is a failure.
	stubHostname := func(fqdn, short string) {
		body := fmt.Sprintf(`#!/bin/sh
case "${1:-}" in
-f) [ -n %s ] && printf '%%s\n' %s || exit 1 ;;
*)  [ -n %s ] && printf '%%s\n' %s || exit 1 ;;
esac
`, shellQuote(fqdn), shellQuote(fqdn), shellQuote(short), shellQuote(short))
		Expect(os.WriteFile(filepath.Join(stubBin, "hostname"), []byte(body), 0o755)).To(Succeed())
	}

	provision := func(certname string, extraEnv ...string) {
		GinkgoHelper()
		env := append([]string{
			"RUNTIME_DIRECTORY=" + runtimeDir,
			"PATH=" + stubBin + ":/usr/bin:/bin",
		}, extraEnv...)
		r := runFirstBootScript(sslDir, binDir, certname, env...)
		Expect(r.ok).To(BeTrue(), "provisioning failed: %s", r.output)
	}

	DescribeTable("leaves it for a name worth recording, and not for a fallback",
		func(certname, fqdn, short, puppetConfCertname string, want bool) {
			stubHostname(fqdn, short)
			var env []string
			if puppetConfCertname != "" {
				conf := filepath.Join(GinkgoT().TempDir(), "puppet.conf")
				Expect(os.WriteFile(conf, []byte("[main]\ncertname = "+puppetConfCertname+"\n"), 0o644)).To(Succeed())
				env = append(env, "VX_CADNO_PUPPET_CONF="+conf)
			}
			provision(certname, env...)
			if want {
				Expect(marker).To(BeAnExistingFile())
			} else {
				Expect(marker).NotTo(BeAnExistingFile(),
					"a fallback name would be pinned above the puppet.conf fix its warning prescribes")
			}
		},
		// Tier 1 is taken as it stands, dotted or not: the operator may know
		// something the resolver does not.
		Entry("an explicit FQDN", "ca.example.com", "", "", "", true),
		Entry("an explicit short name", "node1", "", "", "", true),
		Entry("puppet.conf's certname", "", "", "", "agent.example.com", true),
		// Undotted, so only name_is_explicit's puppet.conf arm can leave the
		// marker: is_usable_fqdn would not.
		Entry("puppet.conf's undotted certname", "", "", "", "node1", true),
		Entry("the resolver's FQDN", "", "ca.example.com", "ca", "", true),
		Entry("the short hostname", "", "", "node1", "", false),
		// resolve_certname skips a puppet.conf certname that is unsafe and
		// falls through to the hostname tiers, so the marker decision must
		// see the same fall-through and not count it as explicit.
		Entry("the short hostname, past an unsafe puppet.conf certname", "", "", "node1", "bad/name", false),
		Entry("localhost", "", "", "", "", false),
	)

	// The name in VX_CADNO_CERTNAME may be one the operator never typed --
	// record-environment wrote it on an earlier run -- so provisioning says
	// where it came from, and says it only for that tier.
	DescribeTable("names VX_CADNO_CERTNAME as the source only when it is",
		func(certname, puppetConfCertname string, want bool) {
			stubHostname("", "")
			env := []string{"RUNTIME_DIRECTORY=" + runtimeDir, "PATH=" + stubBin + ":/usr/bin:/bin"}
			if puppetConfCertname != "" {
				conf := filepath.Join(GinkgoT().TempDir(), "puppet.conf")
				Expect(os.WriteFile(conf, []byte("[main]\ncertname = "+puppetConfCertname+"\n"), 0o644)).To(Succeed())
				env = append(env, "VX_CADNO_PUPPET_CONF="+conf)
			}
			r := runFirstBootScript(sslDir, binDir, certname, env...)
			Expect(r.ok).To(BeTrue(), "provisioning failed: %s", r.output)
			if want {
				Expect(r.output).To(ContainSubstring("taking the name from VX_CADNO_CERTNAME"))
			} else {
				Expect(r.output).NotTo(ContainSubstring("taking the name from VX_CADNO_CERTNAME"))
			}
		},
		Entry("the environment's", "ca.example.com", "", true),
		Entry("puppet.conf's", "", "agent.example.com", false),
	)

	// The marker describes the run that created the serving link, and only
	// that one. RuntimeDirectory= is emptied when the unit stops, so a later
	// boot starts without one and must not leave another.
	It("does not leave it on a run that found the serving link already there", func() {
		provision("ca.example.com")
		Expect(marker).To(BeAnExistingFile())
		Expect(os.Remove(marker)).To(Succeed())

		provision("ca.example.com")
		Expect(marker).NotTo(BeAnExistingFile())
	})

	// An operator who pointed tls_cert at their own certificate has a file
	// at the serving path, and nothing of this run's to record.
	It("does not leave it when the serving certificate is the operator's own", func() {
		Expect(os.MkdirAll(filepath.Join(sslDir, "certs"), 0o755)).To(Succeed())
		Expect(os.WriteFile(filepath.Join(sslDir, "certs", "vx-cadno-server.pem"),
			[]byte("MINE\n"), 0o644)).To(Succeed())
		provision("ca.example.com")
		Expect(marker).NotTo(BeAnExistingFile())
	})

	// printf, not `:`, for the same reason as record-environment's record: a
	// failed redirection on a special built-in exits the shell, and this is
	// the last step of a run that has already provisioned a working CA.
	It("warns rather than failing when the marker cannot be written", func() {
		Expect(os.MkdirAll(marker, 0o755)).To(Succeed())
		r := runFirstBootScript(sslDir, binDir, "ca.example.com",
			"RUNTIME_DIRECTORY="+runtimeDir, "PATH="+stubBin+":/usr/bin:/bin")
		Expect(r.ok).To(BeTrue(), "a failed marker failed provisioning: %s", r.output)
		Expect(r.output).To(ContainSubstring("could not leave a marker"))
	})

	// The two scripts meet at a marker name and at the shape of the link's
	// text, and every other spec plants one side by hand. This one lets
	// first-boot leave both and record-environment read them, so renaming the
	// marker or changing how the link is written fails here.
	It("leaves exactly what record-environment records from", func() {
		stubHostname("ca.example.com", "ca")
		provision("")

		sysconfigDir := GinkgoT().TempDir()
		systemctlBin := GinkgoT().TempDir()
		Expect(os.WriteFile(filepath.Join(systemctlBin, "systemctl"),
			[]byte("#!/bin/sh\nprintf 'Environment=\\n'\n"), 0o755)).To(Succeed())
		cmd := exec.Command("sh", "packaging/scripts/record-environment")
		cmd.Env = append(os.Environ(),
			"PATH="+systemctlBin+":/usr/bin:/bin",
			"VX_CADNO_SSLDIR="+sslDir,
			"VX_CADNO_SYSCONFIG_DIR="+sysconfigDir,
			"VX_CADNO_STATEDIR="+filepath.Join(GinkgoT().TempDir(), "state"),
			"VX_CADNO_CONFIG="+filepath.Join(GinkgoT().TempDir(), "no-config.yaml"),
			"RUNTIME_DIRECTORY="+runtimeDir,
			"VX_CADNO_CERTNAME=",
		)
		out, err := cmd.CombinedOutput()
		Expect(err).NotTo(HaveOccurred(), string(out))

		body, err := os.ReadFile(filepath.Join(sysconfigDir, "vx-cadno"))
		Expect(err).NotTo(HaveOccurred(), "nothing was recorded: %s", out)
		Expect(string(body)).To(And(
			ContainSubstring("\nVX_CADNO_CERTNAME=ca.example.com\n"),
			ContainSubstring("\nVX_CADNO_PUPPET_SERVER=ca.example.com\n"),
		))
		Expect(filepath.Join(sslDir, "certs", "ca.example.com.pem")).To(BeAnExistingFile(),
			"the name recorded is not the one provisioning minted under")
	})

	It("provisions as before when run outside the unit", func() {
		provision("ca.example.com", "RUNTIME_DIRECTORY=")
		Expect(marker).NotTo(BeAnExistingFile())
	})
})

// debHostPins points the deb-only seams of the maintainer scripts at scratch
// paths, for runners that are not about debconf at all. The confmodule is
// sourced by absolute path, so PATH cannot keep it out: on a Debian or Ubuntu
// host -- CI's runner is one -- a runner without this sources the real
// /usr/share/debconf/confmodule, talks to the host's debconf database and
// reaches its ucf. A path that does not exist makes every host take the
// no-debconf branch; the rest are scratch so nothing on the host -- its own
// units, a CA already in its ssl tree, its config.yaml -- can change what the
// scripts decide. Every path seam the deb's scripts read is here, and a spec
// below fails when one is added without it.
//
// Put these BEFORE a runner's own settings, never after: exec keeps the last
// of two values for one name, so pins appended last would overwrite a
// runner's deliberate SSLDIR or CONFIG.
func debHostPins() []string {
	GinkgoHelper()
	pin := GinkgoT().TempDir()
	// The checkout's scripts, not an installed package's: the postinstall runs
	// ssl-dirs from here.
	scripts, err := filepath.Abs("packaging/scripts")
	Expect(err).NotTo(HaveOccurred())
	return []string{
		"VX_CADNO_LIBEXECDIR=" + scripts,
		"VX_CADNO_CONFMODULE=" + filepath.Join(pin, "no-confmodule"),
		"VX_CADNO_DEFAULT_FILE=" + filepath.Join(pin, "default-vx-cadno"),
		"VX_CADNO_DROPIN_ROOT=" + filepath.Join(pin, "etc-systemd"),
		"VX_CADNO_VENDOR_UNIT_ROOT=" + filepath.Join(pin, "usr-lib-systemd"),
		"VX_CADNO_LEGACY_UNIT_ROOT=" + filepath.Join(pin, "lib-systemd"),
		"VX_CADNO_SERVER_CADIR=" + filepath.Join(pin, "puppetserver-ca"),
		"VX_CADNO_SSLDIR=" + filepath.Join(pin, "ssl"),
		"VX_CADNO_CONFIG=" + filepath.Join(pin, "config.yaml"),
		"VX_CADNO_STATEDIR=" + filepath.Join(pin, "state"),
		"VX_CADNO_SYSTEMD_RUNTIME=" + filepath.Join(pin, "no-systemd"),
		"VX_CADNO_PUPPET_CONF=" + filepath.Join(pin, "puppet.conf"),
		"VX_CADNO_ETCDIR=" + filepath.Join(pin, "etc-vx-cadno"),
		"VX_CADNO_OLD_ETCDIR=" + filepath.Join(pin, "etc-openvox-ca"),
		"VX_CADNO_SYSCONFIG_FILE=" + filepath.Join(pin, "sysconfig-vx-cadno"),
		"VX_CADNO_OLD_SYSCONFIG_FILE=" + filepath.Join(pin, "sysconfig-openvox-ca"),
		"VX_CADNO_OLD_DEFAULT_FILE=" + filepath.Join(pin, "default-openvox-ca"),
		"VX_CADNO_OLD_STATEDIR=" + filepath.Join(pin, "state-openvox-ca"),
		"VX_CADNO_OLD_BINARY=" + filepath.Join(pin, "openvox-ca"),
	}
}

var _ = Describe("debHostPins", func() {
	// The third time a runner reached the host would have been the third
	// finding (openvox-ca#558): a seam added to a deb script and not pinned
	// here reads the developer's or CI's real path, and a spec then passes or
	// fails by host. So the list is checked against the scripts, not trusted.
	It("pins every path seam the maintainer scripts read", func() {
		pinned := map[string]bool{}
		for _, kv := range debHostPins() {
			pinned[strings.SplitN(kv, "=", 2)[0]] = true
		}
		seam := regexp.MustCompile(`\$\{(VX_CADNO_[A-Z_]+):-/`)
		var found int
		for _, script := range []string{"preinstall", "postinstall", "posttrans", "postremove", "preremove",
			"debian-config", "ssl-dirs"} {
			body, err := os.ReadFile(filepath.Join("packaging/scripts", script))
			Expect(err).NotTo(HaveOccurred())
			for _, m := range seam.FindAllStringSubmatch(string(body), -1) {
				found++
				Expect(pinned).To(HaveKey(m[1]), "%s reads %s from a host path that debHostPins does not pin", script, m[1])
			}
		}
		// A floor, so a pattern that stopped matching cannot pass vacuously.
		Expect(found).To(BeNumerically(">=", 11))
	})
})

// debconfStub writes a stand-in for /usr/share/debconf/confmodule into dir and
// returns its path. It keeps each question's value and seen flag as files
// under db, logs every db_input, db_stop and db_purge to log, and answers
// db_input from db/answers, one line per call, for as long as it has lines:
// with none left it returns 30, which is what debconf returns for a question
// it did not show. So a spec without an answers file is a non-interactive
// install, and one with it is an operator typing. After db_stop every other
// call fails and is logged as "db_after_stop", as the real one has gone by
// then, so a script that reads an answer too late renders nothing.
func debconfStub(dir, db, log string) string {
	GinkgoHelper()
	body := `
DB=` + shellQuote(db) + `
LOG=` + shellQuote(log) + `
key() { printf '%s' "$1" | tr '/' '_'; }
live() { [ ! -e "$DB/stopped" ] && return 0; echo "db_after_stop $*" >>"$LOG"; return 1; }
# A question exists while its package's templates are registered: this
# package's always, openvox-ca's only once a spec registers them, as a host
# that had openvox-ca installed has. debconf answers 10 for any other.
known() {
	case "$1" in
	openvox-ca/*) [ -e "$DB/openvox-ca.registered" ] || { RET="$1 doesn't exist"; return 10; } ;;
	esac
}
db_get() { live db_get "$1" || return 1; known "$1" || return; RET=$(cat "$DB/$(key "$1").value" 2>/dev/null) || RET=; return 0; }
db_set() { live db_set "$1" || return 1; known "$1" || return; printf '%s' "$2" >"$DB/$(key "$1").value"; }
db_fget() { live db_fget "$1" || return 1; known "$1" || return; RET=$(cat "$DB/$(key "$1").$2" 2>/dev/null) || RET=false; return 0; }
db_fset() { live db_fset "$1" || return 1; known "$1" || return; printf '%s' "$3" >"$DB/$(key "$1").$2"; }
db_subst() { live db_subst "$1" || return 1; printf '%s=%s\n' "$2" "$3" >>"$LOG.subst"; }
db_go() { live db_go || return 1; return 0; }
db_stop() { echo "db_stop" >>"$LOG"; : >"$DB/stopped"; }
db_purge() { live db_purge || return 1; echo "db_purge" >>"$LOG"; }
db_input() {
	live db_input "$2" || return 1
	echo "db_input $1 $2" >>"$LOG"
	# A note -- the error template -- is shown and needs no answer.
	[ "$2" = vx-cadno/ca-name ] || return 0
	if [ -s "$DB/answers" ]; then
		answer=$(head -n 1 "$DB/answers")
		sed -i.bak '1d' "$DB/answers"
		db_set "$2" "$answer"
		return 0
	fi
	return 30
}
`
	path := filepath.Join(dir, "confmodule")
	Expect(os.WriteFile(path, []byte(body), 0o644)).To(Succeed())
	return path
}

var _ = Describe("the deb's debconf config script", func() {
	// What the config script decides is what the postinst writes into
	// /etc/default/vx-cadno, and through it the name this host's CA
	// certificate is minted under and the account that administers it. Driven
	// through a stand-in confmodule, because the real one execs debconf's
	// frontend.
	var dir, db, log, stubBin, systemdRuntime string

	stubIschroot := func(exit int) {
		Expect(os.WriteFile(filepath.Join(stubBin, "ischroot"),
			[]byte(fmt.Sprintf("#!/bin/sh\nexit %d\n", exit)), 0o755)).To(Succeed())
	}

	BeforeEach(func() {
		dir = GinkgoT().TempDir()
		db = GinkgoT().TempDir()
		log = filepath.Join(GinkgoT().TempDir(), "debconf.log")
		stubBin = GinkgoT().TempDir()
		// The host that will run the CA, by default: systemd running, not a
		// chroot. ischroot is stubbed either way, because a Debian runner
		// has a real one.
		systemdRuntime = GinkgoT().TempDir()
		stubIschroot(1)
	})

	stubHostnameF := func(fqdn string) {
		body := "#!/bin/sh\n[ \"${1:-}\" = -f ] && [ -n " + shellQuote(fqdn) + " ] && { printf '%s\\n' " +
			shellQuote(fqdn) + "; exit 0; }\nexit 1\n"
		Expect(os.WriteFile(filepath.Join(stubBin, "hostname"), []byte(body), 0o755)).To(Succeed())
	}

	run := func(extraEnv ...string) (firstBootResult, string, []string) {
		GinkgoHelper()
		cmd := exec.Command("sh", "packaging/scripts/debian-config")
		cmd.Env = append(os.Environ(),
			"PATH="+stubBin+":/usr/bin:/bin",
			"VX_CADNO_CONFMODULE="+debconfStub(dir, db, log),
			"VX_CADNO_PUPPET_CONF="+filepath.Join(GinkgoT().TempDir(), "no-puppet.conf"),
			"VX_CADNO_SYSTEMD_RUNTIME="+systemdRuntime,
		)
		cmd.Env = append(cmd.Env, extraEnv...)
		out, err := cmd.CombinedOutput()
		r := firstBootResult{ok: err == nil, output: string(out)}
		value, _ := os.ReadFile(filepath.Join(db, "vx-cadno_ca-name.value"))
		calls, _ := os.ReadFile(log)
		return r, string(value), strings.Split(strings.TrimSpace(string(calls)), "\n")
	}

	// A usable FQDN is a sane default, so it is asked below debconf's default
	// threshold and an ordinary install takes it without a prompt.
	It("defaults to the resolver's FQDN and asks at medium", func() {
		stubHostnameF("ca.example.com")
		r, value, calls := run()
		Expect(r.ok).To(BeTrue(), r.output)
		Expect(value).To(Equal("ca.example.com"))
		Expect(calls).To(Equal([]string{"db_input medium vx-cadno/ca-name"}))
	})

	It("prefers puppet.conf's certname, as first-boot does", func() {
		stubHostnameF("host.example.com")
		conf := filepath.Join(GinkgoT().TempDir(), "puppet.conf")
		Expect(os.WriteFile(conf, []byte("[main]\ncertname = agent.example.com\n"), 0o644)).To(Succeed())
		r, value, _ := run("VX_CADNO_PUPPET_CONF=" + conf)
		Expect(r.ok).To(BeTrue(), r.output)
		Expect(value).To(Equal("agent.example.com"))
	})

	// No usable FQDN means the alternative is a short-name or localhost
	// certificate, which only the operator can fix, so it is asked where an
	// ordinary install will show it -- and, unanswered, left empty for
	// provisioning's own fallback chain.
	DescribeTable("asks at high, defaulting to nothing, when there is no usable FQDN",
		func(fqdn string) {
			stubHostnameF(fqdn)
			r, value, calls := run()
			Expect(r.ok).To(BeTrue(), r.output)
			Expect(value).To(BeEmpty())
			Expect(calls).To(Equal([]string{"db_input high vx-cadno/ca-name"}))
		},
		Entry("an undotted name", "node1"),
		Entry("a localhost form", "localhost.localdomain"),
		Entry("no answer at all", ""),
		Entry("the reserved CA alias", "ca"),
	)

	It("never replaces an answer already given", func() {
		stubHostnameF("ca.example.com")
		Expect(os.WriteFile(filepath.Join(db, "vx-cadno_ca-name.value"), []byte("preseed.example.com"), 0o644)).To(Succeed())
		r, value, _ := run()
		Expect(r.ok).To(BeTrue(), r.output)
		Expect(value).To(Equal("preseed.example.com"))
	})

	// An operator's own explicit empty answer is a choice too: once seen, the
	// default is not put back.
	It("does not reseed an answer the operator cleared", func() {
		stubHostnameF("ca.example.com")
		Expect(os.WriteFile(filepath.Join(db, "vx-cadno_ca-name.seen"), []byte("true"), 0o644)).To(Succeed())
		_, value, _ := run()
		Expect(value).To(BeEmpty())
	})

	// The answer becomes a path and a KEY=VALUE line, so the allow-list is
	// first-boot's. Asked again when someone is there to answer...
	DescribeTable("re-asks an unusable answer, with the reason",
		func(bad string) {
			stubHostnameF("ca.example.com")
			Expect(os.WriteFile(filepath.Join(db, "answers"), []byte(bad+"\ngood.example.com\n"), 0o644)).To(Succeed())
			r, value, calls := run()
			Expect(r.ok).To(BeTrue(), r.output)
			Expect(value).To(Equal("good.example.com"))
			Expect(calls).To(ContainElement("db_input critical vx-cadno/ca-name-invalid"))
			Expect(calls[len(calls)-1]).To(Equal("db_input critical vx-cadno/ca-name"))
		},
		Entry("a path", "../etc/x.example.com"),
		Entry("a reserved alias", "vx-cadno-server"),
		Entry("an option", "-x.example.com"),
		Entry("a space", "a b.example.com"),
	)

	// ...and cleared when nobody is: a preseeded bad value on a
	// non-interactive install would otherwise loop for ever. Said, though,
	// with the value's non-printing characters shown as `?`.
	It("clears an unusable answer nobody is there to correct, and says so", func() {
		Expect(os.WriteFile(filepath.Join(db, "vx-cadno_ca-name.value"), []byte("bad/name\nX=1"), 0o644)).To(Succeed())
		r, value, _ := run()
		Expect(r.ok).To(BeTrue(), r.output)
		Expect(value).To(BeEmpty())
		Expect(r.output).To(ContainSubstring(`ignoring vx-cadno/ca-name "bad/name?X=1"`))
		// The remedy names the package that owns the question now, not the
		// one it replaced.
		Expect(r.output).To(ContainSubstring("run dpkg-reconfigure vx-cadno.\n"))
	})

	It("names the refused value in the error it shows", func() {
		stubHostnameF("ca.example.com")
		Expect(os.WriteFile(filepath.Join(db, "answers"), []byte("a b\ngood.example.com\n"), 0o644)).To(Succeed())
		r, _, _ := run()
		Expect(r.ok).To(BeTrue(), r.output)
		subst, err := os.ReadFile(log + ".subst")
		Expect(err).NotTo(HaveOccurred())
		Expect(string(subst)).To(Equal("name=a b\n"))
	})

	// An image build is not the host that will run the CA. A default seeded
	// there is the builder's name, and every machine booted from the image
	// would mint under it, so there is none: each instance resolves its own.
	DescribeTable("seeds no default in an image build",
		func(setup func()) {
			stubHostnameF("builder.example.com")
			setup()
			r, value, _ := run()
			Expect(r.ok).To(BeTrue(), r.output)
			Expect(value).To(BeEmpty())
		},
		Entry("no running systemd", func() { Expect(os.RemoveAll(systemdRuntime)).To(Succeed()) }),
		Entry("a chroot", func() { stubIschroot(0) }),
	)

	It("still honours a preseeded name in an image build", func() {
		Expect(os.RemoveAll(systemdRuntime)).To(Succeed())
		Expect(os.WriteFile(filepath.Join(db, "vx-cadno_ca-name.value"), []byte("ca.example.com"), 0o644)).To(Succeed())
		_, value, _ := run()
		Expect(value).To(Equal("ca.example.com"))
	})

	// vx-cadno replaces openvox-ca (#738). debconf keeps openvox-ca's
	// questions until it is purged, so its answers are still there to read.
	Describe("on a host openvox-ca was installed on", func() {
		old := func(question, field, value string) {
			Expect(os.WriteFile(filepath.Join(db, "openvox-ca_"+question+"."+field), []byte(value), 0o644)).To(Succeed())
		}
		BeforeEach(func() {
			Expect(os.WriteFile(filepath.Join(db, "openvox-ca.registered"), nil, 0o644)).To(Succeed())
			stubHostnameF("host.example.com")
		})

		// Not asked again: the operator answered it, for openvox-ca.
		It("carries its certificate name over, as answered", func() {
			old("ca-name", "value", "ca.example.com")
			old("ca-name", "seen", "true")
			r, value, calls := run()
			Expect(r.ok).To(BeTrue(), r.output)
			Expect(value).To(Equal("ca.example.com"))
			Expect(os.ReadFile(filepath.Join(db, "vx-cadno_ca-name.seen"))).To(BeEquivalentTo("true"))
			Expect(calls).To(Equal([]string{"db_input medium vx-cadno/ca-name"}))
		})

		// openvox-ca seeded it and nobody was asked; neither are they now.
		It("carries an unseen answer without marking it seen", func() {
			old("ca-name", "value", "ca.example.com")
			_, value, _ := run()
			Expect(value).To(Equal("ca.example.com"))
			Expect(filepath.Join(db, "vx-cadno_ca-name.seen")).NotTo(BeAnExistingFile())
		})

		DescribeTable("never replaces an answer given for vx-cadno",
			func(field, value, want string) {
				old("ca-name", "value", "old.example.com")
				old("ca-name", "seen", "true")
				Expect(os.WriteFile(filepath.Join(db, "vx-cadno_ca-name."+field), []byte(value), 0o644)).To(Succeed())
				_, got, _ := run()
				Expect(got).To(Equal(want))
			},
			Entry("preseeded", "value", "preseed.example.com", "preseed.example.com"),
			Entry("cleared by the operator", "seen", "true", ""),
		)

		// Purging openvox-ca later asks whether to delete the CA directory,
		// which by then is vx-cadno's. Answered no, and marked as shown, so
		// that purge never offers to.
		It("answers openvox-ca's purge question no, as already shown", func() {
			old("purge_ca_data", "value", "true")
			r, _, _ := run()
			Expect(r.ok).To(BeTrue(), r.output)
			Expect(os.ReadFile(filepath.Join(db, "openvox-ca_purge_ca_data.value"))).To(BeEquivalentTo("false"))
			Expect(os.ReadFile(filepath.Join(db, "openvox-ca_purge_ca_data.seen"))).To(BeEquivalentTo("true"))
		})
	})

	// The must-fail twin: debconf answers 10 for a question nobody
	// registered, and nothing of openvox-ca's is created.
	It("does nothing of openvox-ca's on a host that never had it", func() {
		stubHostnameF("ca.example.com")
		r, value, _ := run()
		Expect(r.ok).To(BeTrue(), r.output)
		Expect(value).To(Equal("ca.example.com"))
		matches, err := filepath.Glob(filepath.Join(db, "openvox-ca_*"))
		Expect(err).NotTo(HaveOccurred())
		Expect(matches).To(BeEmpty())
	})
})

var _ = Describe("the deb's postinstall", func() {
	// The deb-only half of the shared postinstall: rendering
	// /etc/default/vx-cadno from debconf through ucf, and enabling and
	// starting the service the way dh_installsystemd would. Every external
	// command is a stub that logs its arguments to one file, so the order of
	// the calls is part of what is asserted.
	var dir, db, log, stubBin, systemdRuntime, stateDir, dropinRoot, vendorRoot, legacyRoot, serverCADir, defaultFile, config, sslDir string
	// What openvox-ca, the package vx-cadno replaces, leaves behind.
	var oldDefaultFile, oldSysconfigFile, sysconfigFile, oldStateDir string

	answer := func(name string) {
		Expect(os.WriteFile(filepath.Join(db, "vx-cadno_ca-name.value"), []byte(name), 0o644)).To(Succeed())
	}

	BeforeEach(func() {
		dir = GinkgoT().TempDir()
		db = GinkgoT().TempDir()
		log = filepath.Join(GinkgoT().TempDir(), "calls.log")
		stubBin = GinkgoT().TempDir()
		systemdRuntime = GinkgoT().TempDir()
		stateDir = GinkgoT().TempDir()
		dropinRoot = GinkgoT().TempDir()
		vendorRoot = GinkgoT().TempDir()
		legacyRoot = GinkgoT().TempDir()
		serverCADir = filepath.Join(GinkgoT().TempDir(), "puppetserver-ca")
		defaultFile = filepath.Join(GinkgoT().TempDir(), "vx-cadno")
		config = filepath.Join(GinkgoT().TempDir(), "config.yaml")
		sslDir = filepath.Join(GinkgoT().TempDir(), "ssl")
		oldDefaultFile = filepath.Join(GinkgoT().TempDir(), "openvox-ca")
		oldSysconfigFile = filepath.Join(GinkgoT().TempDir(), "openvox-ca")
		sysconfigFile = filepath.Join(GinkgoT().TempDir(), "vx-cadno")
		oldStateDir = GinkgoT().TempDir()

		for _, name := range []string{
			"systemctl", "systemd-sysusers", "getent", "chown", "chmod",
			"ucfr", "deb-systemd-helper", "deb-systemd-invoke",
			// Answers for no package, so a host with openvox-ca left in
			// config-files state does not make every configure here a
			// replacement. replacedDeb answers for it.
			"dpkg-query",
		} {
			body := fmt.Sprintf("#!/bin/sh\necho \"%s $*\" >> %s\nexit 0\n", name, log)
			Expect(os.WriteFile(filepath.Join(stubBin, name), []byte(body), 0o755)).To(Succeed())
		}
		// Nothing else is running: is-active answers "inactive", or every
		// first install here would look like a host running OpenVox Server.
		Expect(os.WriteFile(filepath.Join(stubBin, "systemctl"), []byte(fmt.Sprintf(
			"#!/bin/sh\necho \"systemctl $*\" >> %s\n[ \"$1\" = is-active ] && exit 3\nexit 0\n", log)), 0o755)).To(Succeed())
		// ucf installs the rendering where it is told, keeping its mode, as
		// the real one does for a new file.
		Expect(os.WriteFile(filepath.Join(stubBin, "ucf"), []byte(fmt.Sprintf(
			"#!/bin/sh\necho \"ucf $*\" >> %s\n"+
				"while [ \"${1#--}\" != \"$1\" ]; do shift; done\ncp -p \"$1\" \"$2\"\n", log)), 0o755)).To(Succeed())
		answer("ca.example.com")
	})

	stubCommand := func(name, body string) {
		Expect(os.WriteFile(filepath.Join(stubBin, name), []byte(
			"#!/bin/sh\necho \""+name+" $*\" >> "+log+"\n"+body+"\n"), 0o755)).To(Succeed())
	}

	dropInAt := func(root, dirName, body string) {
		d := filepath.Join(root, dirName)
		Expect(os.MkdirAll(d, 0o755)).To(Succeed())
		Expect(os.WriteFile(filepath.Join(d, "10-local.conf"), []byte("[Service]\n"+body+"\n"), 0o644)).To(Succeed())
	}
	dropIn := func(unit, body string) { dropInAt(dropinRoot, unit+".d", body) }

	run := func(args ...string) (firstBootResult, []string) {
		GinkgoHelper()
		cmd := exec.Command("sh", append([]string{"packaging/scripts/postinstall"}, args...)...)
		// The pins first, so that a seam this runner does not set itself still
		// cannot reach the host; the settings below override theirs.
		cmd.Env = append(append(os.Environ(), debHostPins()...),
			"PATH="+stubBin+":/usr/bin:/bin",
			"VX_CADNO_CONFMODULE="+debconfStub(dir, db, log),
			"VX_CADNO_SYSTEMD_RUNTIME="+systemdRuntime,
			"VX_CADNO_STATEDIR="+stateDir,
			"VX_CADNO_DROPIN_ROOT="+dropinRoot,
			"VX_CADNO_VENDOR_UNIT_ROOT="+vendorRoot,
			"VX_CADNO_LEGACY_UNIT_ROOT="+legacyRoot,
			"VX_CADNO_SERVER_CADIR="+serverCADir,
			"VX_CADNO_DEFAULT_FILE="+defaultFile,
			"VX_CADNO_CONFIG="+config,
			"VX_CADNO_SSLDIR="+sslDir,
			"VX_CADNO_OLD_DEFAULT_FILE="+oldDefaultFile,
			"VX_CADNO_OLD_SYSCONFIG_FILE="+oldSysconfigFile,
			"VX_CADNO_SYSCONFIG_FILE="+sysconfigFile,
			"VX_CADNO_OLD_STATEDIR="+oldStateDir,
		)
		out, err := cmd.CombinedOutput()
		calls, _ := os.ReadFile(log)
		return firstBootResult{ok: err == nil, output: string(out)}, strings.Split(strings.TrimSpace(string(calls)), "\n")
	}

	assignments := func() []string {
		GinkgoHelper()
		body, err := os.ReadFile(defaultFile)
		Expect(err).NotTo(HaveOccurred())
		var out []string
		for _, line := range strings.Split(string(body), "\n") {
			if line != "" && !strings.HasPrefix(line, "#") {
				out = append(out, line)
			}
		}
		return out
	}

	// indexOf is the position of the first call starting with prefix, or -1.
	indexOf := func(calls []string, prefix string) int {
		for i, c := range calls {
			if strings.HasPrefix(c, prefix) {
				return i
			}
		}
		return -1
	}

	Describe("rendering /etc/default/vx-cadno", func() {
		It("renders the answer as the certname and the admin allow-list, through ucf", func() {
			r, calls := run("configure")
			Expect(r.ok).To(BeTrue(), r.output)
			Expect(assignments()).To(Equal([]string{
				"VX_CADNO_CERTNAME=ca.example.com",
				"VX_CADNO_PUPPET_SERVER=ca.example.com",
			}))
			// --three-way: without it ucf cannot merge an operator's edit with a
			// changed rendering, and keeps one or the other wholesale.
			Expect(calls).To(ContainElement(HavePrefix("ucf --three-way --debconf-ok ")))
			Expect(calls).To(ContainElement("ucfr vx-cadno " + defaultFile))
		})

		// ucf creates the file with the rendering's mode and keeps an
		// operator's from then on, so this is the only mode it ever gets from
		// the package: root-only, because it is where credentials go.
		It("hands ucf a root-only rendering", func() {
			r, _ := run("configure")
			Expect(r.ok).To(BeTrue(), r.output)
			info, err := os.Stat(defaultFile)
			Expect(err).NotTo(HaveOccurred())
			Expect(info.Mode().Perm()).To(Equal(os.FileMode(0o600)))
		})

		// Rendered even with nothing to set, so ucf owns the file from the
		// first install and a later answer arrives as an update.
		It("renders a file with no assignments when there is no answer", func() {
			answer("")
			r, _ := run("configure")
			Expect(r.ok).To(BeTrue(), r.output)
			Expect(assignments()).To(BeEmpty())
		})

		// A preseeded answer never passes through the config script, and the
		// value is written into a file systemd parses as KEY=VALUE.
		DescribeTable("writes no name the allow-list refuses",
			func(bad string) {
				answer(bad)
				r, _ := run("configure")
				Expect(r.ok).To(BeTrue(), r.output)
				Expect(assignments()).To(BeEmpty())
			},
			Entry("a second variable", "ca.example.com\nVX_CADNO_CONFIG=x"),
			Entry("a path", "../x.example.com"),
			Entry("the CA alias", "ca"),
		)

		DescribeTable("leaves out the admin list the operator has already chosen",
			func(setup func()) {
				setup()
				r, _ := run("configure")
				Expect(r.ok).To(BeTrue(), r.output)
				Expect(assignments()).To(Equal([]string{"VX_CADNO_CERTNAME=ca.example.com"}))
			},
			Entry("puppet_server in config.yaml", func() {
				Expect(os.WriteFile(config, []byte("puppet_server: admin.example.com\n"), 0o640)).To(Succeed())
			}),
			Entry("a quoted puppet_server_file in config.yaml", func() {
				Expect(os.WriteFile(config, []byte("\"puppet_server_file\": /etc/vx-cadno/admins\n"), 0o640)).To(Succeed())
			}),
			// YAML the server reads that no key-at-line-start match sees.
			Entry("puppet_server in a flow mapping in config.yaml", func() {
				Expect(os.WriteFile(config, []byte("{port: 8141, puppet_server: admin.example.com}\n"), 0o640)).To(Succeed())
			}),
			Entry("an explicit puppet_server key in config.yaml", func() {
				Expect(os.WriteFile(config, []byte("? puppet_server\n: admin.example.com\n"), 0o640)).To(Succeed())
			}),
			Entry("a config.yaml it cannot read", func() {
				if os.Geteuid() == 0 {
					Skip("root reads a mode-0 file regardless")
				}
				Expect(os.WriteFile(config, []byte("port: 8141\n"), 0o000)).To(Succeed())
			}),
			Entry("the list in a service drop-in", func() {
				dropIn("vx-cadno.service", "Environment=VX_CADNO_PUPPET_SERVER=a,b")
			}),
			Entry("a quoted list among others", func() {
				dropIn("vx-cadno.service", `Environment=VX_CADNO_PORT=8141 "VX_CADNO_PUPPET_SERVER=a, b"`)
			}),
			Entry("the service's configuration file moved", func() {
				dropIn("vx-cadno.service", "Environment=VX_CADNO_CONFIG=/etc/vx-cadno/site.yaml")
			}),
			// The forms a parser would miss, and the reason the check is a
			// mention rather than a parse: each one is something systemd
			// accepts, and a miss records an admin grant over the list.
			Entry("a single-quoted list", func() {
				dropIn("vx-cadno.service", `Environment='VX_CADNO_PUPPET_SERVER=a, b'`)
			}),
			Entry("a list on a continuation line", func() {
				dropIn("vx-cadno.service", "Environment=VX_CADNO_PORT=8141 \\\n  VX_CADNO_PUPPET_SERVER=a")
			}),
			Entry("a list after a tab", func() {
				dropIn("vx-cadno.service", "Environment=VX_CADNO_PORT=8141\tVX_CADNO_PUPPET_SERVER=a")
			}),
			Entry("the list in a prefix drop-in directory", func() {
				dropInAt(dropinRoot, "vx-.service.d", "Environment=VX_CADNO_PUPPET_SERVER=a")
			}),
			Entry("the list in service.d", func() {
				dropInAt(dropinRoot, "service.d", "Environment=VX_CADNO_PUPPET_SERVER=a")
			}),
			Entry("the list in a vendor drop-in", func() {
				dropInAt(vendorRoot, "vx-cadno.service.d", "Environment=VX_CADNO_PUPPET_SERVER=a")
			}),
			// An upgrade from beta1 finds the operator's drop-ins under the old
			// prefix. The server refuses them until they are renamed, and a
			// list recorded here then would outrank the one they rename.
			Entry("the list in a drop-in under the old prefix", func() {
				dropIn("vx-cadno.service", "Environment="+oldEnvPrefix+"PUPPET_SERVER=a,b")
			}),
			Entry("the list's file in a drop-in under the old prefix", func() {
				dropIn("vx-cadno.service", "Environment="+oldEnvPrefix+"PUPPET_SERVER_FILE=/x")
			}),
			Entry("the configuration file moved by a drop-in under the old prefix", func() {
				dropIn("vx-cadno.service", "Environment="+oldEnvPrefix+"CONFIG=/etc/vx-cadno/site.yaml")
			}),
		)

		// A comment is not a setting -- and the deb's own vendor drop-in
		// names VX_CADNO_CERTNAME in one, so a check that read comments
		// would never record the name.
		It("records both values past the deb's own drop-ins and a comment", func() {
			for unit, src := range map[string]string{
				"vx-cadno.service":            "packaging/systemd/debian/vx-cadno.conf",
				"vx-cadno-first-boot.service": "packaging/systemd/debian/vx-cadno-first-boot.conf",
			} {
				body, err := os.ReadFile(src)
				Expect(err).NotTo(HaveOccurred())
				d := filepath.Join(vendorRoot, unit+".d")
				Expect(os.MkdirAll(d, 0o755)).To(Succeed())
				Expect(os.WriteFile(filepath.Join(d, "00-debian.conf"), body, 0o644)).To(Succeed())
			}
			dropIn("vx-cadno.service", "# VX_CADNO_PUPPET_SERVER is set elsewhere")
			r, _ := run("configure")
			Expect(r.ok).To(BeTrue(), r.output)
			Expect(assignments()).To(Equal([]string{
				"VX_CADNO_CERTNAME=ca.example.com",
				"VX_CADNO_PUPPET_SERVER=ca.example.com",
			}))
		})

		It("says so, sanitised, when it discards a preseeded name", func() {
			answer("bad name\nVX_CADNO_CONFIG=x")
			r, _ := run("configure")
			Expect(r.ok).To(BeTrue(), r.output)
			Expect(r.output).To(ContainSubstring(`ignoring vx-cadno/ca-name "bad name?VX_CADNO_CONFIG=x"`))
		})

		It("still records the list against the shipped config.yaml", func() {
			shipped, err := os.ReadFile("packaging/config/config.yaml")
			Expect(err).NotTo(HaveOccurred())
			Expect(os.WriteFile(config, shipped, 0o640)).To(Succeed())
			r, _ := run("configure")
			Expect(r.ok).To(BeTrue(), r.output)
			Expect(assignments()).To(ContainElement("VX_CADNO_PUPPET_SERVER=ca.example.com"))
		})

		DescribeTable("leaves out the certname a drop-in gives the oneshot",
			func(setting string) {
				dropIn("vx-cadno-first-boot.service", "Environment="+setting)
				r, _ := run("configure")
				Expect(r.ok).To(BeTrue(), r.output)
				Expect(assignments()).To(Equal([]string{"VX_CADNO_PUPPET_SERVER=ca.example.com"}))
			},
			Entry("under the current prefix", "VX_CADNO_CERTNAME=chosen.example.com"),
			// An upgrade from beta1, as for the admin list above.
			Entry("under the old prefix", oldEnvPrefix+"CERTNAME=chosen.example.com"),
		)

		// /run drop-ins are local too, and systemd reads them.
		It("reads drop-ins under /run as well as /etc", func() {
			d := filepath.Join(systemdRuntime, "vx-cadno.service.d")
			Expect(os.MkdirAll(d, 0o755)).To(Succeed())
			Expect(os.WriteFile(filepath.Join(d, "x.conf"),
				[]byte("[Service]\nEnvironment=VX_CADNO_PUPPET_SERVER_FILE=/x\n"), 0o644)).To(Succeed())
			r, _ := run("configure")
			Expect(r.ok).To(BeTrue(), r.output)
			Expect(assignments()).To(Equal([]string{"VX_CADNO_CERTNAME=ca.example.com"}))
		})

		It("warns rather than failing when ucf cannot install it", func() {
			stubCommand("ucf", "exit 1")
			r, _ := run("configure")
			Expect(r.ok).To(BeTrue(), "a ucf failure failed the install: %s", r.output)
			Expect(r.output).To(ContainSubstring("could not update " + defaultFile + " through ucf"))
		})
	})

	Describe("enabling and starting the service", func() {
		// Debian's convention: an install starts the daemon. And debconf is
		// let go before it does, or the daemon inherits debconf's descriptors
		// and the package manager waits on it for ever.
		It("enables, releases debconf, then starts, on a first install", func() {
			r, calls := run("configure")
			Expect(r.ok).To(BeTrue(), r.output)
			enable := indexOf(calls, "deb-systemd-helper enable vx-cadno.service")
			stop := indexOf(calls, "db_stop")
			start := indexOf(calls, "deb-systemd-invoke start vx-cadno.service")
			Expect(enable).To(BeNumerically(">=", 0), "no enable: %v", calls)
			Expect(stop).To(BeNumerically(">", enable), "db_stop not after the enable: %v", calls)
			Expect(start).To(BeNumerically(">", stop), "started while debconf was held: %v", calls)
			// After the oneshot's own enable, so the start pulls it in.
			Expect(start).To(BeNumerically(">", indexOf(calls, "systemctl enable vx-cadno-first-boot.service")))
		})

		// dh_installsystemd's default, as Chris ruled for #251: restart, which
		// deb-systemd-invoke does only for an enabled or running unit. Not
		// systemctl's try-restart, which would bypass policy-rc.d.
		It("restarts through deb-systemd-invoke on an upgrade", func() {
			r, calls := run("configure", "1.0.0")
			Expect(r.ok).To(BeTrue(), r.output)
			Expect(calls).To(ContainElement("deb-systemd-invoke restart vx-cadno.service"))
			Expect(calls).NotTo(ContainElement(ContainSubstring("try-restart")))
		})

		// An operator's `systemctl disable vx-cadno` survives an upgrade:
		// deb-systemd-helper's state says it was not enabled, so only the state
		// is updated.
		It("keeps an operator's disable across an upgrade", func() {
			stubCommand("deb-systemd-helper", `[ "$2" = was-enabled ] && exit 1; exit 0`)
			r, calls := run("configure", "1.0.0")
			Expect(r.ok).To(BeTrue(), r.output)
			Expect(calls).To(ContainElement("deb-systemd-helper update-state vx-cadno.service"))
			Expect(calls).NotTo(ContainElement("deb-systemd-helper enable vx-cadno.service"))
		})

		// A first install onto a CA that was already there -- an OpenVox
		// Server host's own, or one a purge of this package kept -- could be a
		// second writer to it. The unit is neither started nor enabled (an
		// enabled unit starts at the next boot), and update-state records it as
		// disabled so an upgrade does not enable it later.
		unitFile := func(root string) func() {
			return func() {
				Expect(os.MkdirAll(root, 0o755)).To(Succeed())
				Expect(os.WriteFile(filepath.Join(root, "puppetserver.service"), []byte("[Unit]\n"), 0o644)).To(Succeed())
			}
		}
		DescribeTable("neither enables nor starts on a takeover",
			func(setup func()) {
				setup()
				r, calls := run("configure")
				Expect(r.ok).To(BeTrue(), r.output)
				Expect(calls).To(ContainElement("deb-systemd-helper update-state vx-cadno.service"))
				Expect(calls).NotTo(ContainElement("deb-systemd-helper enable vx-cadno.service"))
				Expect(calls).NotTo(ContainElement(HavePrefix("deb-systemd-invoke")))
				Expect(r.output).To(And(
					ContainSubstring("neither enabled nor started"),
					// Whole, so a break inside the path cannot slip through.
					ContainSubstring("/usr/share/doc/vx-cadno/docs/migrating-from-puppet-server.md"),
					ContainSubstring("systemctl enable --now vx-cadno"),
				))
			},
			Entry("a CA in the default directory", func() {
				Expect(os.MkdirAll(filepath.Join(sslDir, "ca"), 0o755)).To(Succeed())
				Expect(os.WriteFile(filepath.Join(sslDir, "ca", "ca_crt.pem"), []byte("CA\n"), 0o644)).To(Succeed())
			}),
			Entry("a CA in the configured directory", func() {
				other := GinkgoT().TempDir()
				Expect(os.WriteFile(filepath.Join(other, "ca_crt.pem"), []byte("CA\n"), 0o644)).To(Succeed())
				Expect(os.WriteFile(config, []byte("cadir: \""+other+"\"  # moved\n"), 0o640)).To(Succeed())
			}),
			Entry("a CA in OpenVox Server's own directory", func() {
				Expect(os.MkdirAll(serverCADir, 0o755)).To(Succeed())
				Expect(os.WriteFile(filepath.Join(serverCADir, "ca_crt.pem"), []byte("CA\n"), 0o644)).To(Succeed())
			}),
			// The unit, not anything else that answers is-active: a stub that
			// says yes to every unit would pass a check of the wrong one.
			Entry("OpenVox Server running", func() {
				stubCommand("systemctl", `[ "$1" = is-active ] && [ "$3" = puppetserver.service ] && exit 0
[ "$1" = is-active ] && exit 3; exit 0`)
			}),
			// Installed but stopped, as for step 1's backup, is still Server.
			Entry("OpenVox Server installed, in /usr/lib", func() { unitFile(vendorRoot)() }),
			Entry("OpenVox Server installed, in /lib", func() { unitFile(legacyRoot)() }),
			Entry("OpenVox Server installed, in /etc", func() { unitFile(dropinRoot)() }),
			Entry("OpenVox Server installed, in /run", func() { unitFile(systemdRuntime)() }),
		)

		// The must-fail twin: every real install ships an empty ssl/ca, and the
		// shipped config.yaml names it, so a directory with no CA in it is not
		// a takeover.
		It("starts on a first install whose CA directories are empty", func() {
			Expect(os.MkdirAll(filepath.Join(sslDir, "ca"), 0o755)).To(Succeed())
			Expect(os.MkdirAll(serverCADir, 0o755)).To(Succeed())
			Expect(os.WriteFile(config, []byte("cadir: "+filepath.Join(sslDir, "ca")+"\n"), 0o640)).To(Succeed())
			r, calls := run("configure")
			Expect(r.ok).To(BeTrue(), r.output)
			Expect(calls).To(ContainElement("deb-systemd-helper enable vx-cadno.service"))
			Expect(calls).To(ContainElement("deb-systemd-invoke start vx-cadno.service"))
			Expect(r.output).NotTo(ContainSubstring("neither enabled nor started"))
		})

		// The reinstall half of dh's mask-on-remove: the postinst unmasks
		// before it enables, as dh_installsystemd's does. Without the unmask, a
		// mask a removal left would make the enable do nothing and the start
		// fail on a unit linked to /dev/null, behind a warning.
		DescribeTable("unmasks before it enables or starts",
			func(args ...string) {
				r, calls := run(args...)
				Expect(r.ok).To(BeTrue(), r.output)
				unmask := indexOf(calls, "deb-systemd-helper unmask vx-cadno.service")
				Expect(unmask).To(BeNumerically(">=", 0), "no unmask: %v", calls)
				Expect(indexOf(calls, "deb-systemd-helper --quiet was-enabled vx-cadno.service")).To(BeNumerically(">", unmask))
				Expect(indexOf(calls, "deb-systemd-helper enable vx-cadno.service")).To(BeNumerically(">", unmask))
				Expect(indexOf(calls, "deb-systemd-invoke "+map[bool]string{true: "start", false: "restart"}[len(args) == 1]+" vx-cadno.service")).To(BeNumerically(">", unmask))
			},
			Entry("a first install", "configure"),
			Entry("a reinstall after apt remove", "configure", "1.0.0"),
		)

		// An upgrade or a reinstall finds the package's own CA, which is
		// not a takeover.
		It("restarts as usual on an upgrade with a CA present", func() {
			Expect(os.MkdirAll(filepath.Join(sslDir, "ca"), 0o755)).To(Succeed())
			Expect(os.WriteFile(filepath.Join(sslDir, "ca", "ca_crt.pem"), []byte("CA\n"), 0o644)).To(Succeed())
			r, calls := run("configure", "1.0.0")
			Expect(r.ok).To(BeTrue(), r.output)
			Expect(calls).To(ContainElement("deb-systemd-invoke restart vx-cadno.service"))
		})

		// The enable is on-disk work; the start needs a running systemd.
		It("enables but does not start where systemd is not running", func() {
			Expect(os.RemoveAll(systemdRuntime)).To(Succeed())
			r, calls := run("configure")
			Expect(r.ok).To(BeTrue(), r.output)
			Expect(calls).To(ContainElement("deb-systemd-helper enable vx-cadno.service"))
			Expect(calls).NotTo(ContainElement(HavePrefix("deb-systemd-invoke")))
		})

		It("warns rather than failing when the start fails", func() {
			stubCommand("deb-systemd-invoke", "exit 1")
			r, _ := run("configure")
			Expect(r.ok).To(BeTrue(), "a failed start failed the install: %s", r.output)
			Expect(r.output).To(ContainSubstring("journalctl -u vx-cadno-first-boot"))
		})

		// None of it on the rpm, which is preset-and-stop (#252).
		DescribeTable("does none of it on the rpm",
			func(arg string) {
				r, calls := run(arg)
				Expect(r.ok).To(BeTrue(), r.output)
				for _, c := range calls {
					Expect(c).NotTo(Or(HavePrefix("deb-systemd"), HavePrefix("ucf"), HavePrefix("db_")),
						"rpm %s ran %q", arg, c)
				}
				_, err := os.Lstat(defaultFile)
				Expect(errors.Is(err, os.ErrNotExist)).To(BeTrue())
			},
			Entry("install", "1"),
			Entry("upgrade", "2"),
		)

		It("still try-restarts on an rpm upgrade", func() {
			_, calls := run("2")
			Expect(calls).To(ContainElement("systemctl try-restart vx-cadno.service"))
		})

		// The rpm's restart failure, reported as before.
		It("warns rather than failing when the rpm upgrade's restart fails", func() {
			stubCommand("systemctl", `[ "$1" = try-restart ] && exit 1; exit 0`)
			r, _ := run("2")
			Expect(r.ok).To(BeTrue(), r.output)
			Expect(r.output).To(ContainSubstring("executing the previous binary"))
		})
	})

	// vx-cadno replaces openvox-ca in one install (#738), which neither format
	// calls an upgrade: dpkg passes no previous version and rpm passes 1. So
	// what the operator decided for openvox-ca -- its environment file, and
	// whether it was enabled and running -- is carried over here, or the
	// swap would leave a working host stopped, or started against their will.
	Describe("replacing openvox-ca", func() {
		// dpkg has removed openvox-ca by the time vx-cadno's postinst runs,
		// keeping its configuration files, and deb-systemd-helper keeps its
		// record of whether openvox-ca.service was enabled until a purge.
		replacedDeb := func(status string, wasEnabled bool) {
			stubCommand("dpkg-query", `[ "$3" = openvox-ca ] && { printf '%s' `+shellQuote(status)+`; exit 0; }; exit 1`)
			old := "1"
			if wasEnabled {
				old = "0"
			}
			stubCommand("deb-systemd-helper", `[ "$2" = was-enabled ] && [ "$3" = openvox-ca.service ] && exit `+old+`
exit 0`)
			// What provisioning made in the ssl root keeps dpkg from removing
			// it. With no ssl root the postinstall cannot rule out that it was
			// a symlink, and does not start the service: magefile_ssldirs_test.go
			// has that case.
			Expect(os.MkdirAll(filepath.Join(sslDir, "ca"), 0o755)).To(Succeed())
		}
		// A CA from before this install, which on any other first install
		// is a takeover: it is the one openvox-ca was serving.
		existingCA := func() {
			Expect(os.MkdirAll(filepath.Join(sslDir, "ca"), 0o755)).To(Succeed())
			Expect(os.WriteFile(filepath.Join(sslDir, "ca", "ca_crt.pem"), []byte("CA\n"), 0o644)).To(Succeed())
		}

		It("enables and starts in openvox-ca's place on the deb, its CA no takeover", func() {
			existingCA()
			replacedDeb("config-files", true)
			r, calls := run("configure")
			Expect(r.ok).To(BeTrue(), r.output)
			Expect(calls).To(ContainElement("deb-systemd-helper enable vx-cadno.service"))
			Expect(calls).To(ContainElement("deb-systemd-invoke start vx-cadno.service"))
			Expect(r.output).NotTo(ContainSubstring("neither enabled nor started"))
		})

		It("leaves vx-cadno disabled and stopped on the deb when openvox-ca was disabled", func() {
			existingCA()
			replacedDeb("config-files", false)
			r, calls := run("configure")
			Expect(r.ok).To(BeTrue(), r.output)
			Expect(calls).To(ContainElement("deb-systemd-helper update-state vx-cadno.service"))
			Expect(calls).NotTo(ContainElement("deb-systemd-helper enable vx-cadno.service"))
			Expect(calls).NotTo(ContainElement(HavePrefix("deb-systemd-invoke")))
			Expect(r.output).To(ContainSubstring("openvox-ca.service was not enabled"))
		})

		// The oneshot refuses every backend but the filesystem, and
		// vx-cadno.service requires it, so an operator on another backend has
		// disabled openvox-ca-first-boot.service (#738). On the deb, dpkg has
		// run openvox-ca's prerm by now, which disabled that unit and removed
		// its marker, so the backend is what is left to judge by.
		Context("first-boot, on the deb", func() {
			marker := func() string { return filepath.Join(stateDir, "first-boot-enabled") }

			BeforeEach(func() {
				existingCA()
				replacedDeb("config-files", true)
			})

			DescribeTable("is enabled for the filesystem backend",
				func(setup func()) {
					setup()
					r, calls := run("configure")
					Expect(r.ok).To(BeTrue(), r.output)
					Expect(calls).To(ContainElement("systemctl enable vx-cadno-first-boot.service"))
					Expect(marker()).To(BeAnExistingFile())
					Expect(r.output).NotTo(ContainSubstring("left disabled"))
				},
				Entry("when nothing names one", func() {}),
				Entry("named in config.yaml by another spelling", func() {
					Expect(os.WriteFile(config, []byte("storage_backend: \"Local\" # the default\n"), 0o644)).To(Succeed())
				}),
				Entry("named in the environment file", func() {
					Expect(os.WriteFile(oldDefaultFile, []byte(oldEnvPrefix+"STORAGE_BACKEND=filesystem\n"), 0o644)).To(Succeed())
				}),
				Entry("with a drop-in of openvox-ca's that does not name one", func() {
					dropInAt(dropinRoot, oldPackage+"-first-boot.service.d", "Environment="+oldEnvPrefix+"CERTNAME=x")
				}),
				// The function fails closed on any mention, so a comment
				// counting as one would leave the oneshot off for nothing.
				Entry("when config.yaml names another only in a comment", func() {
					Expect(os.WriteFile(config, []byte("# storage_backend: postgres\n"), 0o644)).To(Succeed())
				}),
				Entry("when the environment file names another only in a comment", func() {
					Expect(os.WriteFile(oldDefaultFile, []byte("# "+oldEnvPrefix+"STORAGE_BACKEND=redis\n"+
						"# "+oldEnvPrefix+"CONFIG=/etc/site.yaml\n"), 0o644)).To(Succeed())
				}),
			)

			DescribeTable("is left disabled, and recorded so, for a backend it refuses",
				func(setup func(), why string) {
					setup()
					r, calls := run("configure")
					Expect(r.ok).To(BeTrue(), r.output)
					Expect(calls).NotTo(ContainElement("systemctl enable vx-cadno-first-boot.service"))
					Expect(marker()).To(BeAnExistingFile(), "a later upgrade would enable it")
					Expect(r.output).To(MatchRegexp(`vx-cadno-first-boot\.service is left disabled, because \S*` + regexp.QuoteMeta(why) + `\.`))
				},
				Entry("named in config.yaml", func() {
					Expect(os.WriteFile(config, []byte("storage_backend: postgres\n"), 0o644)).To(Succeed())
				}, "config.yaml sets storage_backend"),
				// first-boot cannot read this form either, and refuses it.
				Entry("named in config.yaml in a form it cannot read", func() {
					Expect(os.WriteFile(config, []byte("storage_backend: >\n  etcd\n"), 0o644)).To(Succeed())
				}, "config.yaml sets storage_backend"),
				Entry("named in the environment file", func() {
					Expect(os.WriteFile(oldDefaultFile, []byte(oldEnvPrefix+"STORAGE_BACKEND=redis\n"), 0o644)).To(Succeed())
				}, "/vx-cadno sets VX_CADNO_STORAGE_BACKEND"),
				Entry("named in a drop-in for vx-cadno-first-boot", func() {
					dropInAt(dropinRoot, "vx-cadno-first-boot.service.d", "Environment=VX_CADNO_STORAGE_BACKEND=etcd")
				}, "a drop-in for vx-cadno-first-boot.service sets VX_CADNO_STORAGE_BACKEND"),
				// Still to be moved, and holding the rest of the carry-over
				// back, but the oneshot is enabled now or not at all.
				Entry("named in a drop-in of openvox-ca's", func() {
					dropInAt(dropinRoot, oldPackage+"-first-boot.service.d", "Environment="+oldEnvPrefix+"STORAGE_BACKEND=postgres")
				}, "/10-local.conf sets "+oldEnvPrefix+"STORAGE_BACKEND"),
				// A configuration file elsewhere is one first-boot reads and
				// this script does not, so it is a mention it cannot read.
				Entry("redirected to another configuration in the environment file", func() {
					Expect(os.WriteFile(oldDefaultFile, []byte(oldEnvPrefix+"CONFIG=/etc/site.yaml\n"), 0o644)).To(Succeed())
				}, "/vx-cadno sets VX_CADNO_CONFIG"),
				Entry("redirected to another configuration in a drop-in for vx-cadno-first-boot", func() {
					dropInAt(dropinRoot, "vx-cadno-first-boot.service.d", "Environment=VX_CADNO_CONFIG=/etc/site.yaml")
				}, "a drop-in for vx-cadno-first-boot.service sets VX_CADNO_CONFIG"),
				Entry("redirected to another configuration in a drop-in of openvox-ca's", func() {
					dropInAt(dropinRoot, oldPackage+"-first-boot.service.d", "Environment="+oldEnvPrefix+"CONFIG=/etc/site.yaml")
				}, "/10-local.conf sets "+oldEnvPrefix+"CONFIG"),
			)

			// Written with printf, not `:`, for the reason record-environment
			// gives: a failed redirection on a special built-in exits dash,
			// Debian's sh, and would fail the scriptlet over a marker. bash,
			// macOS's sh, carries on, so only a run under dash sees it.
			It("warns and carries on when the marker cannot be written", func() {
				if os.Geteuid() == 0 {
					Skip("running as root: every directory is writable, so the guard cannot fire")
				}
				Expect(os.WriteFile(config, []byte("storage_backend: postgres\n"), 0o644)).To(Succeed())
				Expect(os.Chmod(stateDir, 0o555)).To(Succeed())
				DeferCleanup(os.Chmod, stateDir, os.FileMode(0o755))
				r, calls := run("configure")
				Expect(r.ok).To(BeTrue(), "a failed marker failed the install: %s", r.output)
				Expect(calls).NotTo(ContainElement("systemctl enable vx-cadno-first-boot.service"))
				Expect(r.output).To(ContainSubstring("could not record at " + marker()))
				Expect(r.output).To(ContainSubstring("vx-cadno-first-boot.service is left disabled"))
			})
		})

		// The must-fail twin of the table above: replacing nothing, the
		// backend is first-boot's to judge, as on any first install.
		It("enables first-boot on a first install whatever config.yaml names", func() {
			Expect(os.WriteFile(config, []byte("storage_backend: postgres\n"), 0o644)).To(Succeed())
			r, calls := run("configure")
			Expect(r.ok).To(BeTrue(), r.output)
			Expect(calls).To(ContainElement("systemctl enable vx-cadno-first-boot.service"))
			Expect(r.output).NotTo(ContainSubstring("left disabled"))
		})

		// The must-fail twin of the first: dpkg still knows a purged package,
		// as not-installed, and a purge leaves nothing of openvox-ca's to go
		// by. A CA it kept is then a takeover like any other.
		It("treats a CA that a purge of openvox-ca kept as a takeover", func() {
			existingCA()
			replacedDeb("not-installed", true)
			r, calls := run("configure")
			Expect(r.ok).To(BeTrue(), r.output)
			Expect(calls).NotTo(ContainElement("deb-systemd-helper enable vx-cadno.service"))
			Expect(calls).NotTo(ContainElement(HavePrefix("deb-systemd-invoke")))
			Expect(r.output).To(ContainSubstring("already holds a CA from before this install"))
		})

		Describe("openvox-ca's /etc/default file", func() {
			const beta1 = "# Install-time values for openvox-ca.\n" +
				oldEnvPrefix + "CERTNAME=ca.example.com\n" +
				oldEnvPrefix + "PUPPET_SERVER=admin.example.com\n"
			BeforeEach(func() {
				replacedDeb("config-files", true)
				Expect(os.WriteFile(oldDefaultFile, []byte(beta1), 0o600)).To(Succeed())
			})
			ucfq := func(changed string) {
				stubCommand("ucfq", `[ "$1" = -w ] || exit 1; printf '%s:openvox-ca:Yes:%s\n' "$2" `+shellQuote(changed))
			}

			// The rendering already holds its answer, which the config
			// script carried over.
			It("is removed when it is as openvox-ca rendered it", func() {
				ucfq("No")
				r, _ := run("configure")
				Expect(r.ok).To(BeTrue(), r.output)
				Expect(oldDefaultFile).NotTo(BeAnExistingFile())
				Expect(assignments()).To(Equal([]string{
					"VX_CADNO_CERTNAME=ca.example.com",
					"VX_CADNO_PUPPET_SERVER=ca.example.com",
				}))
				Expect(defaultFile + ".ucf-dist").NotTo(BeAnExistingFile())
			})

			DescribeTable("replaces the rendering when edited, renamed, with the rendering beside it",
				func(stub func()) {
					stub()
					r, _ := run("configure")
					Expect(r.ok).To(BeTrue(), r.output)
					Expect(oldDefaultFile).NotTo(BeAnExistingFile())
					Expect(assignments()).To(Equal([]string{
						"VX_CADNO_CERTNAME=ca.example.com",
						"VX_CADNO_PUPPET_SERVER=admin.example.com",
					}))
					Expect(os.ReadFile(defaultFile + ".ucf-dist")).To(ContainSubstring("VX_CADNO_PUPPET_SERVER=ca.example.com\n"))
				},
				Entry("ucf says so", func() { ucfq("Yes") }),
				// Not knowing is no reason to delete what may be the operator's.
				Entry("ucf cannot say", func() { stubCommand("ucfq", "exit 1") }),
			)

			It("is left alone on a deb that replaces nothing", func() {
				replacedDeb("not-installed", true)
				ucfq("No")
				r, _ := run("configure")
				Expect(r.ok).To(BeTrue(), r.output)
				Expect(os.ReadFile(oldDefaultFile)).To(BeEquivalentTo(beta1))
			})
		})

		// rpm erases openvox-ca only after this %post, so its unit is still
		// installed, and running if it was.
		// Each of extra is a line of the systemctl stub run before its own,
		// for a spec that needs one of its calls to fail.
		replacedRPM := func(enabled, active bool, extra ...string) {
			Expect(os.WriteFile(filepath.Join(vendorRoot, "openvox-ca.service"), []byte("[Unit]\n"), 0o644)).To(Succeed())
			code := map[bool]string{true: "0", false: "3"}
			stubCommand("systemctl", strings.Join(extra, "\n")+`
[ "$1" = is-enabled ] && [ "$3" = openvox-ca.service ] && exit `+code[enabled]+`
[ "$1" = is-active ] && [ "$3" = openvox-ca.service ] && exit `+code[active]+`
case "$1" in is-enabled | is-active) exit 3 ;; esac
exit 0`)
		}

		// A drop-in written for openvox-ca's unit can move the configuration
		// file, and vx-cadno's unit does not read it: started without it,
		// vx-cadno could provision a new CA from the default configuration.
		// So the swap declines to enable or start, and names the drop-ins.
		DescribeTable("neither enables nor starts while openvox-ca's drop-ins are in place",
			func(format string, place func()) {
				place()
				var r firstBootResult
				var calls []string
				if format == "deb" {
					replacedDeb("config-files", true)
					r, calls = run("configure")
					Expect(calls).NotTo(ContainElement(HavePrefix("deb-systemd-invoke")))
					Expect(calls).NotTo(ContainElement("deb-systemd-helper enable vx-cadno.service"))
				} else {
					replacedRPM(true, true)
					r, calls = run("1")
					Expect(calls).NotTo(ContainElement("systemctl start vx-cadno.service"))
					Expect(calls).NotTo(ContainElement("systemctl enable vx-cadno.service"))
				}
				Expect(r.ok).To(BeTrue(), r.output)
				Expect(r.output).To(And(
					ContainSubstring("drop-ins for openvox-ca's units are in"),
					ContainSubstring("systemctl enable --now vx-cadno"),
				))
			},
			Entry("the deb, for the service, under /etc", "deb", func() {
				dropInAt(dropinRoot, "openvox-ca.service.d", "Environment=OPENVOX_CA_CONFIG=/etc/site.yaml")
			}),
			Entry("the deb, for the oneshot, under /run", "deb", func() {
				dropInAt(systemdRuntime, "openvox-ca-first-boot.service.d", "Environment=OPENVOX_CA_CERTNAME=x")
			}),
			Entry("the rpm, for the service, under /etc", "rpm", func() {
				dropInAt(dropinRoot, "openvox-ca.service.d", "Environment=OPENVOX_CA_CONFIG=/etc/site.yaml")
			}),
			// systemd reads a unit's prefix directories as well as its own,
			// and beta1's documentation named them.
			Entry("the deb, in the oneshot's openvox-ca- prefix directory", "deb", func() {
				dropInAt(dropinRoot, oldPackage+"-.service.d", "Environment="+oldEnvPrefix+"CERTNAME=x")
			}),
			Entry("the deb, in the oneshot's openvox-ca-first- prefix directory, under /run", "deb", func() {
				dropInAt(systemdRuntime, oldPackage+"-first-.service.d", "Environment="+oldEnvPrefix+"CERTNAME=x")
			}),
			Entry("the rpm, in openvox-.service.d, naming the old environment", "rpm", func() {
				dropInAt(dropinRoot, "openvox-.service.d", "Environment="+oldEnvPrefix+"CONFIG=/etc/site.yaml")
			}),
			Entry("the deb, in openvox-.service.d, naming the new environment", "deb", func() {
				dropInAt(dropinRoot, "openvox-.service.d", "Environment=VX_CADNO_CONFIG=/etc/site.yaml")
			}),
		)

		// The operator is told to move those drop-ins to vx-cadno's units,
		// where /etc/default/vx-cadno outranks them. So what one of them sets
		// is the operator's choice, and the rendering must not record this
		// host's name over it: an admin allow-list replaced by the CA host's
		// own certname would grant that certificate admin and take it from
		// the admins the operator named.
		DescribeTable("records no value over what openvox-ca's drop-ins set",
			func(place func(), wantCertname, wantAdmin bool) {
				place()
				replacedDeb("config-files", true)
				r, _ := run("configure")
				Expect(r.ok).To(BeTrue(), r.output)
				got := assignments()
				if wantCertname {
					Expect(got).To(ContainElement("VX_CADNO_CERTNAME=ca.example.com"))
				} else {
					Expect(got).NotTo(ContainElement(HavePrefix("VX_CADNO_CERTNAME=")))
				}
				if wantAdmin {
					Expect(got).To(ContainElement("VX_CADNO_PUPPET_SERVER=ca.example.com"))
				} else {
					Expect(got).NotTo(ContainElement(HavePrefix("VX_CADNO_PUPPET_SERVER=")))
				}
			},
			Entry("the admin allow-list, in the service's drop-in", func() {
				dropInAt(dropinRoot, "openvox-ca.service.d", "Environment="+oldEnvPrefix+"PUPPET_SERVER=admin.example.com")
			}, true, false),
			Entry("the allow-list's file, under /run", func() {
				dropInAt(systemdRuntime, "openvox-ca.service.d", "Environment="+oldEnvPrefix+"PUPPET_SERVER_FILE=/etc/admins")
			}, true, false),
			Entry("the configuration file, in openvox-.service.d", func() {
				dropInAt(dropinRoot, "openvox-.service.d", "Environment="+oldEnvPrefix+"CONFIG=/etc/site.yaml")
			}, true, false),
			Entry("the certname, in the oneshot's drop-in", func() {
				dropInAt(dropinRoot, "openvox-ca-first-boot.service.d", "Environment="+oldEnvPrefix+"CERTNAME=ca.internal")
			}, false, true),
			// The must-fail twin: a drop-in of openvox-ca's that sets neither
			// still holds the carry-over back, but leaves the rendering alone.
			Entry("neither, in a drop-in that sets something else", func() {
				dropInAt(dropinRoot, "openvox-ca.service.d", "Environment="+oldEnvPrefix+"STORAGE_BACKEND=filesystem")
			}, true, true),
		)

		// The must-fail twins: what openvox-ca's removal itself leaves in
		// /etc/systemd/system is not a drop-in, and nor is an empty directory.
		DescribeTable("still takes over when there are no drop-ins of openvox-ca's",
			func(place func()) {
				place()
				replacedDeb("config-files", true)
				r, calls := run("configure")
				Expect(r.ok).To(BeTrue(), r.output)
				Expect(calls).To(ContainElement("deb-systemd-invoke start vx-cadno.service"))
			},
			Entry("its mask", func() {
				Expect(os.Symlink("/dev/null", filepath.Join(dropinRoot, "openvox-ca.service"))).To(Succeed())
			}),
			Entry("an empty drop-in directory", func() {
				Expect(os.MkdirAll(filepath.Join(dropinRoot, "openvox-ca.service.d"), 0o755)).To(Succeed())
			}),
			// openvox-.service.d is OpenVox Server's as well, so a drop-in
			// there that sets nothing of this package's is no reason to stop.
			Entry("OpenVox Server's drop-in in openvox-.service.d", func() {
				dropInAt(dropinRoot, "openvox-.service.d", "Environment=JAVA_ARGS=-Xmx2g")
			}),
			Entry("the old environment named only in a comment there", func() {
				dropInAt(dropinRoot, "openvox-.service.d", "# was "+oldEnvPrefix+"CONFIG\nEnvironment=JAVA_ARGS=-Xmx2g")
			}),
		)

		// Stopped before the start: the two cannot serve one CA directory,
		// and vx-cadno cannot bind openvox-ca's port while it holds it.
		It("enables and starts in openvox-ca's place on the rpm, stopping it first", func() {
			replacedRPM(true, true)
			r, calls := run("1")
			Expect(r.ok).To(BeTrue(), r.output)
			Expect(calls).To(ContainElement("systemctl enable vx-cadno.service"))
			stop := indexOf(calls, "systemctl stop openvox-ca.service")
			start := indexOf(calls, "systemctl start vx-cadno.service")
			Expect(stop).To(BeNumerically(">=", 0), "openvox-ca was not stopped: %v", calls)
			Expect(start).To(BeNumerically(">", stop), "started before openvox-ca stopped: %v", calls)
			// The decision is the operator's, already made; a preset would
			// override it with the distribution's.
			Expect(calls).NotTo(ContainElement("systemctl preset vx-cadno.service"))
		})

		It("leaves vx-cadno disabled and stopped on the rpm when openvox-ca was", func() {
			replacedRPM(false, false)
			r, calls := run("1")
			Expect(r.ok).To(BeTrue(), r.output)
			Expect(calls).NotTo(ContainElement("systemctl enable vx-cadno.service"))
			Expect(calls).NotTo(ContainElement("systemctl start vx-cadno.service"))
			Expect(calls).NotTo(ContainElement("systemctl preset vx-cadno.service"))
		})

		// Enabled but stopped by the operator: enabled, and left stopped.
		It("enables without starting when openvox-ca was enabled but stopped", func() {
			replacedRPM(true, false)
			_, calls := run("1")
			Expect(calls).To(ContainElement("systemctl enable vx-cadno.service"))
			Expect(calls).NotTo(ContainElement("systemctl start vx-cadno.service"))
		})

		// On the rpm openvox-ca is still installed, so its oneshot says
		// whether the operator wanted it, whatever the backend (#738).
		Context("first-boot, on the rpm", func() {
			marker := func() string { return filepath.Join(stateDir, "first-boot-enabled") }

			It("is enabled when openvox-ca's was", func() {
				replacedRPM(true, true, `[ "$1" = is-enabled ] && [ "$3" = `+oldPackage+`-first-boot.service ] && exit 0`)
				r, calls := run("1")
				Expect(r.ok).To(BeTrue(), r.output)
				Expect(calls).To(ContainElement("systemctl enable vx-cadno-first-boot.service"))
				Expect(marker()).To(BeAnExistingFile())
			})

			It("is left disabled, and recorded so, when openvox-ca's was not", func() {
				replacedRPM(true, true)
				r, calls := run("1")
				Expect(r.ok).To(BeTrue(), r.output)
				Expect(calls).NotTo(ContainElement("systemctl enable vx-cadno-first-boot.service"))
				Expect(marker()).To(BeAnExistingFile(), "a later upgrade would enable it")
				Expect(r.output).To(ContainSubstring(
					"vx-cadno-first-boot.service is left disabled, because " + oldPackage + "-first-boot.service was not enabled"))
			})

			// The must-fail twin: a first install has no openvox-ca to ask,
			// and a host without its unit answers is-enabled with a failure,
			// so asking anyway would leave every fresh install unprovisioned.
			It("is enabled on a first install, where there is no openvox-ca to ask", func() {
				stubCommand("systemctl", `case "$1" in is-enabled | is-active) exit 1 ;; esac
exit 0`)
				r, calls := run("1")
				Expect(r.ok).To(BeTrue(), r.output)
				Expect(calls).To(ContainElement("systemctl enable vx-cadno-first-boot.service"))
				Expect(r.output).NotTo(ContainSubstring("left disabled"))
			})
		})

		// A failure in the carry-over is reported and leaves the install
		// standing, as everywhere in the script: under `set -eu` a dropped
		// `|| warn` would fail the scriptlet, and rpm would then keep both
		// packages installed.
		DescribeTable("warns rather than failing when the carry-over fails",
			func(failing, want string) {
				replacedRPM(true, true, `[ "$1" = `+failing+` ] && [ "$2" = vx-cadno.service ] && exit 1`)
				r, _ := run("1")
				Expect(r.ok).To(BeTrue(), "a failed %s failed the install: %s", failing, r.output)
				Expect(r.output).To(ContainSubstring(want))
			},
			Entry("the enable", "enable", "could not enable vx-cadno.service as openvox-ca.service was"),
			Entry("the start", "start", "could not start vx-cadno.service in place of openvox-ca.service"),
		)

		// The enable is on-disk work; the stop and start need a running
		// systemd, as in an image build or a chroot they do not have.
		It("enables but neither stops nor starts where systemd is not running", func() {
			Expect(os.RemoveAll(systemdRuntime)).To(Succeed())
			replacedRPM(true, true)
			r, calls := run("1")
			Expect(r.ok).To(BeTrue(), r.output)
			Expect(calls).To(ContainElement("systemctl enable vx-cadno.service"))
			Expect(calls).NotTo(ContainElement("systemctl stop openvox-ca.service"))
			Expect(calls).NotTo(ContainElement("systemctl start vx-cadno.service"))
		})

		// The must-fail twin: an rpm install with no openvox-ca is a first
		// install, and takes the preset.
		It("presets as on any first install when there is no openvox-ca", func() {
			_, calls := run("1")
			Expect(calls).To(ContainElement("systemctl preset vx-cadno.service"))
			Expect(calls).NotTo(ContainElement("systemctl enable vx-cadno.service"))
		})

		Describe("openvox-ca's /etc/sysconfig file", func() {
			const recorded = "# Install-time values for openvox-ca.\n" +
				oldEnvPrefix + "CERTNAME=ca.example.com\n"

			It("is moved, and its variables renamed", func() {
				replacedRPM(true, true)
				Expect(os.WriteFile(oldSysconfigFile, []byte(recorded), 0o600)).To(Succeed())
				r, _ := run("1")
				Expect(r.ok).To(BeTrue(), r.output)
				Expect(oldSysconfigFile).NotTo(BeAnExistingFile())
				Expect(os.ReadFile(sysconfigFile)).To(ContainSubstring("\nVX_CADNO_CERTNAME=ca.example.com\n"))
				Expect(r.output).To(ContainSubstring("moved " + oldSysconfigFile))
			})

			It("is left beside a file already at the new path, with a warning", func() {
				replacedRPM(true, true)
				Expect(os.WriteFile(oldSysconfigFile, []byte(recorded), 0o600)).To(Succeed())
				Expect(os.WriteFile(sysconfigFile, []byte("VX_CADNO_CERTNAME=new.example.com\n"), 0o600)).To(Succeed())
				r, _ := run("1")
				Expect(r.ok).To(BeTrue(), r.output)
				Expect(os.ReadFile(oldSysconfigFile)).To(BeEquivalentTo(recorded))
				Expect(os.ReadFile(sysconfigFile)).To(BeEquivalentTo("VX_CADNO_CERTNAME=new.example.com\n"))
				Expect(r.output).To(ContainSubstring("both " + oldSysconfigFile))
			})

			It("is left alone on an rpm install that replaces nothing", func() {
				Expect(os.WriteFile(oldSysconfigFile, []byte(recorded), 0o600)).To(Succeed())
				run("1")
				Expect(os.ReadFile(oldSysconfigFile)).To(BeEquivalentTo(recorded))
				Expect(sysconfigFile).NotTo(BeAnExistingFile())
			})

			// An operator who deleted the file after the first boot decided
			// that; without the record, record-environment would write it
			// again at the next start.
			It("carries record-environment's record of having decided it", func() {
				replacedRPM(true, true)
				Expect(os.WriteFile(filepath.Join(oldStateDir, "environment-recorded"), nil, 0o644)).To(Succeed())
				r, _ := run("1")
				Expect(r.ok).To(BeTrue(), r.output)
				Expect(filepath.Join(stateDir, "environment-recorded")).To(BeAnExistingFile())
				Expect(filepath.Join(oldStateDir, "environment-recorded")).NotTo(BeAnExistingFile())
			})
		})
	})
})

var _ = Describe("the deb's purge", func() {
	// The one place the package may delete CA data, and only on an explicit
	// yes. What it deletes is the CA directory and the links provisioning
	// made to it, each only if it is still the link provisioning would have
	// made: the rest of the ssl tree may be an agent's.
	var dir, db, log, stubBin, sslDir, defaultFile, etcDir, ctlConfig string

	BeforeEach(func() {
		dir = GinkgoT().TempDir()
		db = GinkgoT().TempDir()
		// What write-ctl-config leaves in /etc/vx-cadno once dpkg has taken
		// the conffile: the one file dpkg does not know to remove.
		etcDir = filepath.Join(GinkgoT().TempDir(), "vx-cadno")
		ctlConfig = filepath.Join(etcDir, "ctl.yaml")
		Expect(os.Mkdir(etcDir, 0o755)).To(Succeed())
		Expect(os.WriteFile(ctlConfig, []byte("server_url: https://ca.example.com:8141\n"), 0o644)).To(Succeed())
		log = filepath.Join(GinkgoT().TempDir(), "calls.log")
		stubBin = GinkgoT().TempDir()
		sslDir = GinkgoT().TempDir()
		defaultFile = filepath.Join(GinkgoT().TempDir(), "vx-cadno")
		for _, name := range []string{"systemctl", "ucf", "ucfr", "deb-systemd-helper"} {
			Expect(os.WriteFile(filepath.Join(stubBin, name), []byte(fmt.Sprintf(
				"#!/bin/sh\necho \"%s $*\" >> %s\nexit 0\n", name, log)), 0o755)).To(Succeed())
		}

		// What provisioning leaves, plus what it did not make.
		for _, d := range []string{"ca", "certs", "private_keys"} {
			Expect(os.MkdirAll(filepath.Join(sslDir, d), 0o755)).To(Succeed())
		}
		write := func(rel, body string) {
			Expect(os.WriteFile(filepath.Join(sslDir, rel), []byte(body), 0o644)).To(Succeed())
		}
		write("ca/ca_crt.pem", "CA\n")
		write("ca/ca_key.pem", "KEY\n")
		write("certs/ca.example.com.pem", "NODE\n")
		write("private_keys/ca.example.com.pem", "NODEKEY\n")
		write("certs/agent.example.com.pem", "AGENT\n")
		Expect(os.Symlink("../ca/ca_crt.pem", filepath.Join(sslDir, "certs", "ca.pem"))).To(Succeed())
		Expect(os.Symlink("ca/ca_crl.pem", filepath.Join(sslDir, "crl.pem"))).To(Succeed())
		Expect(os.Symlink("ca.example.com.pem", filepath.Join(sslDir, "certs", "vx-cadno-server.pem"))).To(Succeed())
		// The operator's own serving key: a regular file, not provisioning's link.
		write("private_keys/vx-cadno-server.pem", "MINE\n")
		// What openvox-ca's package provisioned under its own names, which
		// a host it was replaced on keeps.
		Expect(os.Symlink("ca.example.com.pem", filepath.Join(sslDir, "certs", "openvox-ca-server.pem"))).To(Succeed())
		Expect(os.Symlink("ca.example.com.pem", filepath.Join(sslDir, "private_keys", "openvox-ca-server.pem"))).To(Succeed())
		write("openvox-ca-certname-unresolved", "")
		Expect(os.WriteFile(defaultFile, []byte("VX_CADNO_CERTNAME=ca.example.com\n"), 0o600)).To(Succeed())
	})

	run := func(purge string, args ...string) (firstBootResult, string) {
		GinkgoHelper()
		if purge != "" {
			Expect(os.WriteFile(filepath.Join(db, "vx-cadno_purge_ca_data.value"), []byte(purge), 0o644)).To(Succeed())
		}
		cmd := exec.Command("sh", append([]string{"packaging/scripts/postremove"}, args...)...)
		cmd.Env = append(os.Environ(),
			"PATH="+stubBin+":/usr/bin:/bin",
			"VX_CADNO_CONFMODULE="+debconfStub(dir, db, log),
			"VX_CADNO_SYSTEMD_RUNTIME="+filepath.Join(GinkgoT().TempDir(), "no-systemd"),
			"VX_CADNO_SSLDIR="+sslDir,
			"VX_CADNO_DEFAULT_FILE="+defaultFile,
			"VX_CADNO_ETCDIR="+etcDir,
		)
		out, err := cmd.CombinedOutput()
		calls, _ := os.ReadFile(log)
		return firstBootResult{ok: err == nil, output: string(out)}, string(calls)
	}

	untouched := func() {
		GinkgoHelper()
		Expect(filepath.Join(sslDir, "ca", "ca_key.pem")).To(BeAnExistingFile())
		Expect(os.Readlink(filepath.Join(sslDir, "certs", "ca.pem"))).To(Equal("../ca/ca_crt.pem"))
		Expect(os.Readlink(filepath.Join(sslDir, "crl.pem"))).To(Equal("ca/ca_crl.pem"))
	}

	// The default, which is also what a preseeded or non-interactive purge
	// takes: false keeps the CA.
	It("asks, and keeps the CA at the default answer", func() {
		r, calls := run("false", "purge")
		Expect(r.ok).To(BeTrue(), r.output)
		Expect(calls).To(ContainSubstring("db_input high vx-cadno/purge_ca_data"))
		untouched()
	})

	It("keeps the CA when debconf has no answer at all", func() {
		r, _ := run("", "purge")
		Expect(r.ok).To(BeTrue(), r.output)
		untouched()
	})

	Describe("answered yes", func() {
		var r firstBootResult

		BeforeEach(func() {
			r, _ = run("true", "purge")
			Expect(r.ok).To(BeTrue(), r.output)
		})

		It("removes the CA directory", func() {
			_, err := os.Lstat(filepath.Join(sslDir, "ca"))
			Expect(errors.Is(err, os.ErrNotExist)).To(BeTrue())
		})

		DescribeTable("removes the links provisioning made to it",
			func(rel string) {
				_, err := os.Lstat(filepath.Join(sslDir, rel))
				Expect(errors.Is(err, os.ErrNotExist)).To(BeTrue(), "%s survived", rel)
			},
			Entry("the CA certificate alias", "certs/ca.pem"),
			Entry("the CRL alias", "crl.pem"),
			Entry("the serving certificate alias", "certs/vx-cadno-server.pem"),
			Entry("openvox-ca's serving certificate alias", "certs/openvox-ca-server.pem"),
			Entry("openvox-ca's serving key alias", "private_keys/openvox-ca-server.pem"),
			Entry("openvox-ca's unresolved-name marker", "openvox-ca-certname-unresolved"),
		)

		// Everything else in the tree may belong to an agent or to Server.
		DescribeTable("leaves everything it did not make",
			func(rel string) {
				Expect(filepath.Join(sslDir, rel)).To(BeAnExistingFile())
			},
			Entry("an agent's certificate", "certs/agent.example.com.pem"),
			Entry("this host's node certificate", "certs/ca.example.com.pem"),
			Entry("its key", "private_keys/ca.example.com.pem"),
			Entry("an operator's own file at an alias path", "private_keys/vx-cadno-server.pem"),
		)
	})

	// Both alias names go through the same check, which keeps anything that
	// is not provisioning's link; this pins it for the old one as well.
	It("keeps an operator's own file at openvox-ca's alias path, even on yes", func() {
		key := filepath.Join(sslDir, "private_keys", oldPackage+"-server.pem")
		Expect(os.Remove(key)).To(Succeed())
		Expect(os.WriteFile(key, []byte("MINE\n"), 0o600)).To(Succeed())
		r, _ := run("true", "purge")
		Expect(r.ok).To(BeTrue(), r.output)
		Expect(os.ReadFile(key)).To(BeEquivalentTo("MINE\n"))
	})

	It("keeps a CA alias that points somewhere else, even on yes", func() {
		Expect(os.Remove(filepath.Join(sslDir, "certs", "ca.pem"))).To(Succeed())
		Expect(os.Symlink("/etc/estate/ca.pem", filepath.Join(sslDir, "certs", "ca.pem"))).To(Succeed())
		r, _ := run("true", "purge")
		Expect(r.ok).To(BeTrue(), r.output)
		Expect(os.Readlink(filepath.Join(sslDir, "certs", "ca.pem"))).To(Equal("/etc/estate/ca.pem"))
	})

	// The package's own configuration goes on purge whatever the answer.
	It("purges ucf's file, deb-systemd-helper's state and debconf's answers", func() {
		r, calls := run("false", "purge")
		Expect(r.ok).To(BeTrue(), r.output)
		Expect(calls).To(And(
			ContainSubstring("ucf --purge "+defaultFile),
			ContainSubstring("ucfr --purge vx-cadno "+defaultFile),
			ContainSubstring("deb-systemd-helper purge vx-cadno.service"),
			ContainSubstring("deb-systemd-helper unmask vx-cadno.service"),
			ContainSubstring("db_purge"),
		))
		_, err := os.Lstat(defaultFile)
		Expect(errors.Is(err, os.ErrNotExist)).To(BeTrue())
	})

	// Provisioning writes ctl.yaml, the package does not ship it, so dpkg's
	// purge of the package's configuration does not reach it, and with it in
	// place dpkg would leave /etc/vx-cadno behind as well. It goes whatever
	// the answer, like ucf's file: it is configuration, not the CA's data.
	// The directory itself is dpkg's to prune once this has emptied it.
	DescribeTable("removes the CLI's configuration",
		func(answer string) {
			r, _ := run(answer, "purge")
			Expect(r.ok).To(BeTrue(), r.output)
			_, err := os.Lstat(ctlConfig)
			Expect(errors.Is(err, os.ErrNotExist)).To(BeTrue(), "ctl.yaml survived the purge: %v", err)
		},
		Entry("keeping the CA", "false"),
		Entry("removing the CA", "true"),
	)

	// Only that file: whatever else is there is not the package's to delete.
	It("leaves the directory, and anything else in it, to dpkg", func() {
		mine := filepath.Join(etcDir, "site.yaml")
		Expect(os.WriteFile(mine, []byte("mine\n"), 0o644)).To(Succeed())
		r, _ := run("false", "purge")
		Expect(r.ok).To(BeTrue(), r.output)
		Expect(mine).To(BeAnExistingFile())
	})

	// rm -f unlinks a symlink; it never deletes what the link names.
	It("removes a symlink at ctl.yaml without touching what it points at", func() {
		elsewhere := filepath.Join(GinkgoT().TempDir(), "elsewhere.yaml")
		Expect(os.WriteFile(elsewhere, []byte("THEIRS\n"), 0o644)).To(Succeed())
		Expect(os.Remove(ctlConfig)).To(Succeed())
		Expect(os.Symlink(elsewhere, ctlConfig)).To(Succeed())
		r, _ := run("false", "purge")
		Expect(r.ok).To(BeTrue(), r.output)
		Expect(os.ReadFile(elsewhere)).To(Equal([]byte("THEIRS\n")))
		_, err := os.Lstat(ctlConfig)
		Expect(errors.Is(err, os.ErrNotExist)).To(BeTrue(), "the link survived the purge: %v", err)
	})

	// Removal, rpm erasure and rpm upgrade never ask and never delete.
	DescribeTable("does nothing of the kind outside a deb purge",
		func(arg string, want []string) {
			r, calls := run("true", arg)
			Expect(r.ok).To(BeTrue(), r.output)
			var got []string
			for _, c := range strings.Split(strings.TrimSpace(calls), "\n") {
				if c != "" && !strings.HasPrefix(c, "systemctl ") {
					got = append(got, c)
				}
			}
			Expect(got).To(Equal(want))
			untouched()
			Expect(defaultFile).To(BeAnExistingFile())
			// The rpm leaves it as it leaves /etc/sysconfig/vx-cadno, and a
			// deb removal keeps configuration by definition.
			Expect(ctlConfig).To(BeAnExistingFile())
		},
		// dh_installsystemd's postrm: a removal masks the unit, and its
		// enablement links stay, so a reinstall enables it again.
		Entry("dpkg remove masks the service", "remove", []string{"deb-systemd-helper mask vx-cadno.service"}),
		Entry("rpm erase", "0", []string(nil)),
		Entry("rpm upgrade", "1", []string(nil)),
	)

	// The rest of what provisioning makes, and what it does not.
	Describe("answered yes, at the edges", func() {
		DescribeTable("keeps a serving alias provisioning would not have made",
			func(target string) {
				link := filepath.Join(sslDir, "certs", "vx-cadno-server.pem")
				Expect(os.Remove(link)).To(Succeed())
				Expect(os.Symlink(target, link)).To(Succeed())
				r, _ := run("true", "purge")
				Expect(r.ok).To(BeTrue(), r.output)
				Expect(os.Readlink(link)).To(Equal(target))
			},
			Entry("a path elsewhere", "/etc/estate/server.pem"),
			Entry("a relative path out of certs/", "../other/x.pem"),
			Entry("not a certificate", "ca.example.com"),
		)

		It("removes provisioning's private-key alias too", func() {
			key := filepath.Join(sslDir, "private_keys", "vx-cadno-server.pem")
			Expect(os.Remove(key)).To(Succeed())
			Expect(os.Symlink("ca.example.com.pem", key)).To(Succeed())
			r, _ := run("true", "purge")
			Expect(r.ok).To(BeTrue(), r.output)
			_, err := os.Lstat(key)
			Expect(errors.Is(err, os.ErrNotExist)).To(BeTrue())
		})

		It("removes the unresolved-certname marker", func() {
			marker := filepath.Join(sslDir, "vx-cadno-certname-unresolved")
			Expect(os.WriteFile(marker, []byte("x\n"), 0o644)).To(Succeed())
			r, _ := run("true", "purge")
			Expect(r.ok).To(BeTrue(), r.output)
			_, err := os.Lstat(marker)
			Expect(errors.Is(err, os.ErrNotExist)).To(BeTrue())
		})

		// A `ca` that is a symlink is OpenVox Server's, or the operator's: it is
		// not deleted, nor what it points at, nor the two aliases through it,
		// and the operator is told. The serving aliases are vx-cadno's own and
		// go whatever `ca` is.
		It("leaves a ca that is a symlink, its target and the links through it", func() {
			elsewhere := GinkgoT().TempDir()
			Expect(os.WriteFile(filepath.Join(elsewhere, "precious"), []byte("KEEP\n"), 0o600)).To(Succeed())
			Expect(os.RemoveAll(filepath.Join(sslDir, "ca"))).To(Succeed())
			Expect(os.Symlink(elsewhere, filepath.Join(sslDir, "ca"))).To(Succeed())
			r, _ := run("true", "purge")
			Expect(r.ok).To(BeTrue(), r.output)
			Expect(os.Readlink(filepath.Join(sslDir, "ca"))).To(Equal(elsewhere))
			Expect(os.ReadFile(filepath.Join(elsewhere, "precious"))).To(Equal([]byte("KEEP\n")))
			Expect(os.Readlink(filepath.Join(sslDir, "certs", "ca.pem"))).To(Equal("../ca/ca_crt.pem"))
			Expect(os.Readlink(filepath.Join(sslDir, "crl.pem"))).To(Equal("ca/ca_crl.pem"))
			Expect(r.output).To(ContainSubstring(filepath.Join(sslDir, "ca") + " is a symlink to " + elsewhere))
			_, err := os.Lstat(filepath.Join(sslDir, "certs", "vx-cadno-server.pem"))
			Expect(errors.Is(err, os.ErrNotExist)).To(BeTrue())
		})

		// The same for certs/: find opens it once and does not follow it if
		// it has become a symlink, so a same-named file elsewhere survives.
		It("does not reach through a certs/ that is a symlink", func() {
			elsewhere := GinkgoT().TempDir()
			Expect(os.Symlink("../ca/ca_crt.pem", filepath.Join(elsewhere, "ca.pem"))).To(Succeed())
			Expect(os.RemoveAll(filepath.Join(sslDir, "certs"))).To(Succeed())
			Expect(os.Symlink(elsewhere, filepath.Join(sslDir, "certs"))).To(Succeed())
			r, _ := run("true", "purge")
			Expect(r.ok).To(BeTrue(), r.output)
			Expect(os.Readlink(filepath.Join(elsewhere, "ca.pem"))).To(Equal("../ca/ca_crt.pem"))
		})
	})
})

// templateField returns the value of field in the stanza for question in
// packaging/debian/templates, and whether the stanza has the field at all.
func templateField(question, field string) (string, bool) {
	GinkgoHelper()
	body, err := os.ReadFile("packaging/debian/templates")
	Expect(err).NotTo(HaveOccurred())
	for _, stanza := range strings.Split(string(body), "\n\n") {
		lines := strings.Split(strings.TrimSpace(stanza), "\n")
		if len(lines) == 0 || lines[0] != "Template: "+question {
			continue
		}
		for _, l := range lines[1:] {
			if v, ok := strings.CutPrefix(l, field+":"); ok {
				return strings.TrimSpace(v), true
			}
		}
		return "", false
	}
	Fail("no stanza for " + question)
	return "", false
}

var _ = Describe("the deb's debconf templates", func() {
	// The stub debconf in these specs never reads the templates, so the
	// defaults debconf really applies are pinned here. purge_ca_data above
	// all: its default is what every preseeded or non-interactive purge
	// takes, and a true there deletes the estate's CA key unasked.
	It("defaults the purge question to keeping the CA", func() {
		typ, _ := templateField("vx-cadno/purge_ca_data", "Type")
		Expect(typ).To(Equal("boolean"))
		v, ok := templateField("vx-cadno/purge_ca_data", "Default")
		Expect(ok).To(BeTrue(), "purge_ca_data has no Default: debconf would answer empty")
		Expect(v).To(Equal("false"))
	})

	// The config script seeds its own default only on the host that will
	// run the CA; a template default would be seeded everywhere, image
	// builds included.
	It("gives the name question no default of its own", func() {
		typ, _ := templateField("vx-cadno/ca-name", "Type")
		Expect(typ).To(Equal("string"))
		v, _ := templateField("vx-cadno/ca-name", "Default")
		Expect(v).To(BeEmpty())
	})
})

// allowListEntries is one list of names for every copy of the certname
// allow-list: first-boot's, the debconf config script's and the postinstall's
// rendering check. Each is a maintainer script that must stand alone, so the
// copies are kept in step by hand, and this list is what holds them to it.
var allowListEntries = []TableEntry{
	Entry("an FQDN", "ca.example.com", true),
	Entry("a short name", "node1", true),
	Entry("underscores and dashes", "a_b-c.example.com", true),
	Entry("empty", "", false),
	Entry("a leading dash", "-x.example.com", false),
	Entry("the current directory", ".", false),
	Entry("the parent directory", "..", false),
	Entry("a path", "../x.example.com", false),
	Entry("a slash", "a/b", false),
	Entry("a space", "a b", false),
	Entry("a quote", `a"b`, false),
	Entry("an equals sign", "a=b", false),
	Entry("a newline", "a\nb", false),
	Entry("a shell metacharacter", "a;b", false),
	Entry("the CA alias", "ca", false),
	Entry("the serving alias", "vx-cadno-server", false),
	// openvox-ca's package's name for it, which an upgraded host keeps.
	Entry("the old serving alias", "openvox-ca-server", false),
}

var _ = Describe("the certname allow-list's copies", func() {
	DescribeTable("first-boot accepts exactly these",
		func(name string, ok bool) {
			sslDir, binDir := GinkgoT().TempDir(), GinkgoT().TempDir()
			Expect(os.MkdirAll(filepath.Join(sslDir, "ca"), 0o755)).To(Succeed())
			r, err := runFirstBootIn(sslDir, binDir,
				"is_safe_certname "+shellQuote(name)+" && ! is_reserved_certname "+shellQuote(name))
			Expect(err).NotTo(HaveOccurred())
			Expect(r.ok).To(Equal(ok), "first-boot on %q", name)
		},
		allowListEntries,
	)

	// Driven as debconf would: a stored answer nobody can correct is kept
	// if acceptable and cleared if not.
	DescribeTable("the debconf config script keeps exactly these",
		func(name string, ok bool) {
			db := GinkgoT().TempDir()
			Expect(os.WriteFile(filepath.Join(db, "vx-cadno_ca-name.value"), []byte(name), 0o644)).To(Succeed())
			cmd := exec.Command("sh", "packaging/scripts/debian-config")
			cmd.Env = append(os.Environ(),
				"VX_CADNO_CONFMODULE="+debconfStub(GinkgoT().TempDir(), db, filepath.Join(GinkgoT().TempDir(), "log")),
				"VX_CADNO_PUPPET_CONF="+filepath.Join(GinkgoT().TempDir(), "none"),
				"VX_CADNO_SYSTEMD_RUNTIME="+filepath.Join(GinkgoT().TempDir(), "none"),
			)
			out, err := cmd.CombinedOutput()
			Expect(err).NotTo(HaveOccurred(), string(out))
			got, _ := os.ReadFile(filepath.Join(db, "vx-cadno_ca-name.value"))
			if ok {
				Expect(string(got)).To(Equal(name))
			} else {
				Expect(string(got)).To(BeEmpty())
			}
		},
		allowListEntries,
	)

	DescribeTable("the postinstall renders exactly these",
		func(name string, ok bool) {
			db, stubBin := GinkgoT().TempDir(), GinkgoT().TempDir()
			Expect(os.WriteFile(filepath.Join(db, "vx-cadno_ca-name.value"), []byte(name), 0o644)).To(Succeed())
			for _, n := range []string{"systemctl", "systemd-sysusers", "getent", "chown", "chmod", "ucfr",
				"deb-systemd-helper", "deb-systemd-invoke", "dpkg-query"} {
				Expect(os.WriteFile(filepath.Join(stubBin, n), []byte("#!/bin/sh\nexit 0\n"), 0o755)).To(Succeed())
			}
			Expect(os.WriteFile(filepath.Join(stubBin, "ucf"), []byte(
				"#!/bin/sh\nwhile [ \"${1#--}\" != \"$1\" ]; do shift; done\ncp -p \"$1\" \"$2\"\n"), 0o755)).To(Succeed())
			defaultFile := filepath.Join(GinkgoT().TempDir(), "vx-cadno")
			cmd := exec.Command("sh", "packaging/scripts/postinstall", "configure")
			cmd.Env = append(os.Environ(), debHostPins()...)
			cmd.Env = append(cmd.Env,
				"PATH="+stubBin+":/usr/bin:/bin",
				"VX_CADNO_CONFMODULE="+debconfStub(GinkgoT().TempDir(), db, filepath.Join(GinkgoT().TempDir(), "log")),
				"VX_CADNO_DEFAULT_FILE="+defaultFile,
				"VX_CADNO_SYSTEMD_RUNTIME="+filepath.Join(GinkgoT().TempDir(), "none"),
				"VX_CADNO_STATEDIR="+GinkgoT().TempDir(),
				"VX_CADNO_CONFIG="+filepath.Join(GinkgoT().TempDir(), "none.yaml"),
				"VX_CADNO_SSLDIR="+filepath.Join(GinkgoT().TempDir(), "none"),
			)
			out, err := cmd.CombinedOutput()
			Expect(err).NotTo(HaveOccurred(), string(out))
			body, err := os.ReadFile(defaultFile)
			Expect(err).NotTo(HaveOccurred())
			if ok {
				Expect(string(body)).To(ContainSubstring("\nVX_CADNO_CERTNAME=" + name + "\n"))
			} else {
				Expect(string(body)).NotTo(ContainSubstring("VX_CADNO_CERTNAME="))
			}
		},
		allowListEntries,
	)
})

var _ = Describe("Build.Packages", func() {
	// The refusal when the tarballs it consumes are absent, driven through the
	// seam rather than through the target.
	//
	// It used to call Build{}.Packages() directly and Skip() whenever dist/
	// already held this version's tarballs -- which is the state of every
	// machine that has just run `mage build:dist`, i.e. precisely the machine
	// most likely to be exercising this path. The target's only coverage
	// disappeared exactly where it mattered, silently and with a green suite.
	// buildPackagesInto is what Build.Packages is, so pointing it at an empty
	// temporary directory asks the same question unconditionally and writes
	// nothing into the repository.
	It("refuses to run when the tarballs it consumes are absent", func() {
		err := buildPackagesInto(GinkgoT().TempDir())
		Expect(err).To(MatchError(And(
			ContainSubstring("does not build binaries"),
			ContainSubstring("mage build:distVariant"),
		)))
	})

	// Deliberately NOT paired with a spec asserting that Build.Packages is a
	// bare call to buildPackagesInto. That would be a source-text assertion
	// over formatting, which this file argues against elsewhere and which
	// breaks on a gofmt line wrap rather than on a behaviour change. The
	// consequence is stated instead: if Build.Packages ever grows logic of its
	// own, the seam stops standing in for it and that logic needs its own
	// coverage.
})

// runFirstBootScript runs the whole provisioning script -- not one function --
// against a scratch ssl tree with stub binaries, and returns what it did.
//
// The stubs stand in for the CA, not for the script: vx-cadno-ctl `setup`
// creates the files a bootstrapped cadir has, and `generate` writes the
// credential it is asked for. What is under test is the script's own
// behaviour, branch by branch, which the Packages legs (#254) cannot reach:
// they run it once per scenario, against the real CA under systemd.
func runFirstBootScript(sslDir, binDir, certname string, extraEnv ...string) firstBootResult {
	cmd := exec.Command("sh", firstBootScriptPath)
	// Without the developer's own old-prefix variables, which the script
	// refuses before it provisions anything.
	cmd.Env = append(withoutOldEnvPrefix(os.Environ()),
		"VX_CADNO_SSLDIR="+sslDir,
		"VX_CADNO_BINDIR="+binDir,
		"VX_CADNO_CERTNAME="+certname,
	)
	// The host-path pins -- config.yaml and puppet.conf --
	// come from firstBootHostPins, which every runner shares. A spec that
	// wants one of them pointed somewhere real passes it in extraEnv below,
	// which is appended afterwards and therefore wins.
	cmd.Env = append(cmd.Env, firstBootHostPins()...)
	cmd.Env = append(cmd.Env, extraEnv...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			return firstBootResult{ok: false, output: string(out)}
		}
		Expect(err).NotTo(HaveOccurred())
	}
	return firstBootResult{ok: true, output: string(out)}
}

// distBinaryBody is the fixture body for one staged binary. Distinct per name,
// so a payload entry can be checked for being the RIGHT binary and not merely a
// binary; see stageDistTarball.
func distBinaryBody(name string) string {
	return "#!/bin/true\n# " + name + "\n"
}

// stageDistTarball writes the tarball `mage build:dist` would have left for one
// variant: both binaries, and the unit rendered for the TARBALL prefix.
//
// One statement of that contract rather than four copies. The prefix matters
// and is why this is not parameterised: the tarball carries the unit rendered
// for /usr/local/bin, and the packaging path must RE-render it for /usr/bin
// rather than ship this one. A fixture that quietly staged the package prefix
// would make that distinction untestable, which is most of what the payload
// specs are for.
func stageDistTarball(distDir, ver string, variant distVariantSpec) {
	GinkgoHelper()
	src := GinkgoT().TempDir()
	for _, name := range distBinaries() {
		// Distinct bodies, not one shared "#!/bin/true". With both binaries
		// byte-identical, every payload assertion over them was satisfied by a
		// package that had installed either one under either name -- so
		// swapping the two `dst:` entries in packaging/nfpm.yaml, which would
		// ship a server binary as the operator CLI, was undetectable.
		Expect(os.WriteFile(filepath.Join(src, name),
			[]byte(distBinaryBody(name)), 0o755)).To(Succeed())
	}
	unit, err := renderUnit(tarballUnitBindir)
	Expect(err).NotTo(HaveOccurred())
	Expect(os.WriteFile(filepath.Join(src, distUnitFile), unit, 0o644)).To(Succeed())
	archive := filepath.Join(distDir, distArchiveName(ver, variant.name))
	Expect(createTarGz(archive, src, distArchiveFiles(distBinaries()))).To(Succeed())
}

// stubCALog is where stubCA's two stubs record their argument lists, so a spec
// can assert what provisioning actually passed them.
func stubCALog(binDir string) string { return filepath.Join(binDir, "ca-calls.log") }

// stubCA writes a vx-cadno-ctl whose `setup` bootstraps a cadir, and an
// vx-cadno whose `generate` writes the cert and key it is told to.
func stubCA(binDir string) {
	ctl := `#!/bin/sh
echo "vx-cadno-ctl $*" >> "$(dirname "$0")/ca-calls.log"
cadir=""
prev=""
for a in "$@"; do
  case "$prev" in --cadir) cadir=$a ;; esac
  prev=$a
done
[ -n "$cadir" ] || exit 1
mkdir -p "$cadir/private" "$cadir/signed"
printf 'CA-CERT\n' > "$cadir/ca_crt.pem"
printf 'CA-CRL\n'  > "$cadir/ca_crl.pem"
exit 0
`
	ca := `#!/bin/sh
echo "vx-cadno $*" >> "$(dirname "$0")/ca-calls.log"
case "${1:-}" in
--help) printf '%s' ` + shellQuote(stubHelpListing(true)) + `; exit 0 ;;
generate) ;;
*) exit 0 ;;
esac
certout=""; keyout=""; cadir=""; certname=""; prev=""
for a in "$@"; do
  case "$prev" in
    --cert-out) certout=$a ;;
    --key-out) keyout=$a ;;
    --cadir) cadir=$a ;;
    --certname) certname=$a ;;
  esac
  prev=$a
done
[ -n "$certout" ] && printf 'NODE-CERT\n' > "$certout"
[ -n "$keyout" ]  && { printf 'NODE-KEY\n' > "$keyout"; chmod 0600 "$keyout"; }
# Issuing RECORDS the certificate in the CA's own store. The filesystem
# backend keeps it at <cadir>/signed/<subject>.pem -- certPrefix in
# internal/storage/filesystem.go -- and first-boot now reads exactly that to
# decide whether this CA issued a credential it is being asked to adopt.
#
# A stub that minted without recording made the CA look as though it had
# issued nothing, ever. That is not a simplification of the real binary, it is
# a contradiction of it, and it would have made the adoption path untestable.
if [ -n "$cadir" ] && [ -n "$certname" ] && [ -n "$certout" ]; then
  mkdir -p "$cadir/signed"
  cat "$certout" > "$cadir/signed/$certname.pem"
fi
exit 0
`
	Expect(os.WriteFile(filepath.Join(binDir, "vx-cadno-ctl"), []byte(ctl), 0o755)).To(Succeed())
	Expect(os.WriteFile(filepath.Join(binDir, "vx-cadno"), []byte(ca), 0o755)).To(Succeed())
}

var _ = Describe("first-boot's provisioning steps", func() {
	var sslDir, binDir string

	BeforeEach(func() {
		sslDir = GinkgoT().TempDir()
		binDir = GinkgoT().TempDir()
		// The postinstall makes these two; the script refuses without them.
		Expect(os.MkdirAll(filepath.Join(sslDir, "ca"), 0o755)).To(Succeed())
		stubCA(binDir)
	})

	Describe("a variable under the prefix v1.0.0-beta2 retired", func() {
		// The server refuses one, but only once `vx-cadno generate` runs,
		// and by then vx-cadno-ctl setup has bootstrapped a CA wherever the
		// variables provisioning does read pointed. So the script refuses
		// first.
		It("refuses before provisioning anything, naming the variable and its new name", func() {
			res := runFirstBootScript(sslDir, binDir, "ca.example.com",
				oldEnvPrefix+"CADIR="+filepath.Join(sslDir, "elsewhere"))
			Expect(res.ok).To(BeFalse(), "it provisioned: %s", res.output)
			Expect(res.output).To(ContainSubstring(oldEnvPrefix + "CADIR to VX_CADNO_CADIR"))
			Expect(stubCALog(binDir)).NotTo(BeAnExistingFile(), "a binary ran before the refusal")
			Expect(filepath.Join(sslDir, "ca", "ca_crt.pem")).NotTo(BeAnExistingFile())
		})

		// The refusal goes to journald. A DSN or a password is exactly what
		// these variables hold, so it names them and never echoes a value.
		// Given out of order, so the list is also pinned to its sort.
		It("names every variable it refuses, in order, and none of their values", func() {
			const secret = "s3cr3t-never-logged"
			res := runFirstBootScript(sslDir, binDir, "ca.example.com",
				oldEnvPrefix+"SQL_DSN=postgres://ca:"+secret+"@db/ca",
				oldEnvPrefix+"ETCD_PASSWORD="+secret)
			Expect(res.ok).To(BeFalse(), "it provisioned: %s", res.output)
			Expect(res.output).To(ContainSubstring(
				"the environment sets " + oldEnvPrefix + "ETCD_PASSWORD " + oldEnvPrefix + "SQL_DSN, which is no longer read"))
			Expect(res.output).To(ContainSubstring(oldEnvPrefix + "ETCD_PASSWORD to VX_CADNO_ETCD_PASSWORD"))
			Expect(res.output).To(ContainSubstring(oldEnvPrefix + "SQL_DSN to VX_CADNO_SQL_DSN"))
			Expect(res.output).NotTo(ContainSubstring(secret))
		})

		DescribeTable("provisions as usual when the variable is not one it refuses",
			func(extra string) {
				res := runFirstBootScript(sslDir, binDir, "ca.example.com", extra)
				Expect(res.ok).To(BeTrue(), res.output)
				Expect(res.output).NotTo(ContainSubstring("no longer read"))
			},
			Entry("an empty one, which counts as unset", oldEnvPrefix+"CADIR="),
			Entry("vx-cadno-ctl's old prefix, which the server leaves to it", oldEnvPrefix+"CTL_SERVER_URL=https://x"),
			Entry("one only a value's second line names", "OTHER=x\n"+oldEnvPrefix+"CADIR=/elsewhere"),
		)
	})

	// The whole script, run twice against one tree. Every spec on the
	// foreign-credential guard set `ca_existed` by hand and called
	// ensure_node_certificate directly, so none of them drove the code that
	// COMPUTES it -- and that is where the guard failed.
	//
	// The retry is the ordinary operator action, not an exotic one: the oneshot
	// is RequiredBy=vx-cadno.service, so the service does not start until it
	// succeeds, and every other remedy the script prints ends with
	// `systemctl restart vx-cadno-first-boot`.
	Describe("a host that already holds a credential from another CA", func() {
		const certname = "agent.example.com"

		BeforeEach(func() {
			// What a Server compile master looks like: an openvox-agent
			// credential signed by the estate's remote CA, and no local CA.
			for dir, mode := range map[string]os.FileMode{
				"certs": 0o755, "private_keys": 0o750,
			} {
				Expect(os.MkdirAll(filepath.Join(sslDir, dir), mode)).To(Succeed())
			}
			Expect(os.WriteFile(filepath.Join(sslDir, "certs", certname+".pem"),
				[]byte("SOMEBODY-ELSES-CERT\n"), 0o644)).To(Succeed())
			Expect(os.WriteFile(filepath.Join(sslDir, "private_keys", certname+".pem"),
				[]byte("SOMEBODY-ELSES-KEY\n"), 0o600)).To(Succeed())
		})

		It("refuses on the first run, and on every run after it", func() {
			first := runFirstBootScript(sslDir, binDir, certname)
			Expect(first.ok).To(BeFalse(), "the first run should have refused: %s", first.output)
			Expect(first.output).To(ContainSubstring("issued by a different CA"))

			// Nothing has changed on disk that resolves the conflict, so the
			// answer must not change either. It did: the first run created the
			// CA, so the second run observed one already present, read that as
			// a takeover and adopted the foreign credential -- linking
			// tls_cert at a certificate this CA did not issue, with the service
			// reporting success and every verifying client rejecting it.
			second := runFirstBootScript(sslDir, binDir, certname)
			Expect(second.ok).To(BeFalse(),
				"the retry adopted what the first run refused: %s", second.output)
			Expect(second.output).To(ContainSubstring("issued by a different CA"))
			Expect(second.output).NotTo(ContainSubstring("adopting the existing certificate"))

			// The consequence, asserted directly rather than via the message:
			// nothing may point the serving credential at the foreign pair.
			Expect(filepath.Join(sslDir, "certs", "vx-cadno-server.pem")).
				NotTo(BeAnExistingFile(), "the serving credential was linked despite the refusal")
		})

		// What the refusal tells the operator to delete, which depends on the
		// ca_existed the script COMPUTES before ensure_ca. Driven through the
		// whole script rather than by setting the variable, which is the
		// shortcut these specs already paid for once.
		It("offers to delete the CA only when this run created it", func() {
			first := runFirstBootScript(sslDir, binDir, certname)
			Expect(first.ok).To(BeFalse(), "the first run should have refused: %s", first.output)
			Expect(first.output).To(ContainSubstring("delete the CA this run just created"))
			Expect(first.output).NotTo(ContainSubstring("was already there before this run"))
			// "Use the existing CA" means granting its directory, which the
			// remedy must do with drop-ins: an edited unit file does not
			// survive an upgrade.
			Expect(first.output).To(And(
				ContainSubstring("systemctl edit vx-cadno "),
				ContainSubstring("systemctl edit vx-cadno-first-boot"),
			), "the remedy does not grant the existing CA's directory through drop-ins")
		})

		// The case the finding named: a working CA whose store lacks this
		// host's certificate. Telling that operator to delete it is telling
		// them to destroy a CA this run did not create.
		It("does not tell the operator to delete a CA that predates the run", func() {
			// A real CA first, with a credential it issued...
			Expect(os.Remove(filepath.Join(sslDir, "certs", certname+".pem"))).To(Succeed())
			Expect(os.Remove(filepath.Join(sslDir, "private_keys", certname+".pem"))).To(Succeed())
			first := runFirstBootScript(sslDir, binDir, certname)
			Expect(first.ok).To(BeTrue(), "provisioning failed: %s", first.output)

			// ...then that credential replaced by one it did not issue.
			Expect(os.WriteFile(filepath.Join(sslDir, "certs", certname+".pem"),
				[]byte("SOMEBODY-ELSES-CERT\n"), 0o644)).To(Succeed())
			Expect(os.WriteFile(filepath.Join(sslDir, "private_keys", certname+".pem"),
				[]byte("SOMEBODY-ELSES-KEY\n"), 0o600)).To(Succeed())

			second := runFirstBootScript(sslDir, binDir, certname)
			Expect(second.ok).To(BeFalse(), "a foreign credential was adopted: %s", second.output)
			Expect(second.output).To(ContainSubstring("issued by a different CA"),
				"refused for some other reason, so this spec is not testing the remedy")
			Expect(second.output).NotTo(ContainSubstring("delete the CA this run just created"),
				"the remedy tells the operator to destroy a CA this run did not create")
			Expect(second.output).To(ContainSubstring("was already there before this run"))
		})

		// And the refusal must not be reached by refusing everything: a
		// credential this CA DID issue is still adopted on a later run.
		It("still adopts a credential the CA in cadir issued", func() {
			// Remove the foreign pair and let a first run mint properly.
			Expect(os.Remove(filepath.Join(sslDir, "certs", certname+".pem"))).To(Succeed())
			Expect(os.Remove(filepath.Join(sslDir, "private_keys", certname+".pem"))).To(Succeed())

			first := runFirstBootScript(sslDir, binDir, certname)
			Expect(first.ok).To(BeTrue(), "provisioning failed: %s", first.output)

			second := runFirstBootScript(sslDir, binDir, certname)
			Expect(second.ok).To(BeTrue(), "the re-run refused its own CA's credential: %s", second.output)
			Expect(second.output).To(ContainSubstring("adopting the existing certificate"))
		})
	})

	Describe("a first boot on an empty tree", func() {
		BeforeEach(func() {
			r := runFirstBootScript(sslDir, binDir, "ca.example.com")
			Expect(r.ok).To(BeTrue(), "provisioning failed: %s", r.output)
		})

		// Step 1, with the mode that matters: private_keys is created 0750
		// rather than created 0755 and narrowed afterwards.
		DescribeTable("creates the ssl tree",
			func(dir string, mode os.FileMode) {
				info, err := os.Stat(filepath.Join(sslDir, dir))
				Expect(err).NotTo(HaveOccurred())
				Expect(info.IsDir()).To(BeTrue())
				Expect(info.Mode().Perm()).To(Equal(mode), "mode of %s", dir)
			},
			Entry("certs", "certs", os.FileMode(0o755)),
			Entry("public_keys", "public_keys", os.FileMode(0o755)),
			Entry("private_keys", "private_keys", os.FileMode(0o750)),
		)

		It("bootstraps the CA", func() {
			Expect(filepath.Join(sslDir, "ca", "ca_crt.pem")).To(BeAnExistingFile())
		})

		It("mints this host's credential", func() {
			Expect(filepath.Join(sslDir, "certs", "ca.example.com.pem")).To(BeAnExistingFile())
			Expect(filepath.Join(sslDir, "private_keys", "ca.example.com.pem")).To(BeAnExistingFile())
		})

		// Step 4 and step 5. Asserted as symlinks with their targets, not
		// merely as existing paths: the defect this covers was a regular file
		// sitting where the alias belongs, which every "does it exist" check
		// passes.
		DescribeTable("links the aliases into place",
			func(path, target string) {
				full := filepath.Join(sslDir, path)
				info, err := os.Lstat(full)
				Expect(err).NotTo(HaveOccurred())
				Expect(info.Mode()&os.ModeSymlink).NotTo(BeZero(), "%s is not a symlink", path)

				got, err := os.Readlink(full)
				Expect(err).NotTo(HaveOccurred())
				Expect(got).To(Equal(target))
				Expect(full).To(BeAnExistingFile(), "%s does not resolve", path)
			},
			Entry("the CA certificate alias", "certs/ca.pem", "../ca/ca_crt.pem"),
			Entry("the CRL alias", "crl.pem", "ca/ca_crl.pem"),
			Entry("the serving certificate", "certs/vx-cadno-server.pem", "ca.example.com.pem"),
			Entry("the serving key", "private_keys/vx-cadno-server.pem", "ca.example.com.pem"),
		)

		It("writes no unresolved-name marker when the name resolved", func() {
			Expect(filepath.Join(sslDir, "vx-cadno-certname-unresolved")).NotTo(BeAnExistingFile())
		})
	})

	// OpenVox Server checks agents against $SSLDIR/crl.pem. On a takeover that
	// is a copy its own CA left behind, which provisioning must not replace.
	// From then on only an agent on the host updates it, about once a day, and
	// nothing does without one (#825). The link made on a new install is no
	// better: the agent replaces it with a copy, and until then Server does not
	// notice a change behind it without a restart.
	Describe("a host where OpenVox Server reads the CRL", func() {
		var units, crl, cfg string
		const warning = "OpenVox Server is installed here and checks agents against"

		BeforeEach(func() {
			units = GinkgoT().TempDir()
			crl = filepath.Join(sslDir, "crl.pem")
			cfg = filepath.Join(GinkgoT().TempDir(), "config.yaml")
			Expect(os.WriteFile(filepath.Join(units, "puppetserver.service"), nil, 0o644)).To(Succeed())
		})

		provision := func(config string, extraEnv ...string) string {
			GinkgoHelper()
			Expect(os.WriteFile(cfg, []byte(config), 0o644)).To(Succeed())
			r := runFirstBootScript(sslDir, binDir, "ca.example.com",
				append([]string{"VX_CADNO_CONFIG=" + cfg}, extraEnv...)...)
			Expect(r.ok).To(BeTrue(), "provisioning failed: %s", r.output)
			return r.output
		}

		It("warns about a copy already there, and leaves the copy alone", func() {
			Expect(os.WriteFile(crl, []byte("SERVERS-COPY\n"), 0o644)).To(Succeed())

			out := provision("port: 8141\n", "VX_CADNO_VENDOR_UNIT_ROOT="+units)
			Expect(out).To(And(
				ContainSubstring(warning+" "+crl),
				ContainSubstring("no file_export target in "+cfg),
				// The two hosts differ, and it cannot tell which this is.
				ContainSubstring("If an agent runs on this host"),
				ContainSubstring("If no agent runs here"),
				ContainSubstring("migrating-from-puppet-server.md"),
			))
			info, err := os.Lstat(crl)
			Expect(err).NotTo(HaveOccurred())
			Expect(info.Mode().IsRegular()).To(BeTrue(), "the copy was replaced")
			Expect(os.ReadFile(crl)).To(BeEquivalentTo("SERVERS-COPY\n"))
		})

		It("warns about the link it has just made, on this run and the next", func() {
			for range 2 {
				Expect(provision("port: 8141\n", "VX_CADNO_VENDOR_UNIT_ROOT="+units)).To(ContainSubstring(warning))
				Expect(os.Readlink(crl)).To(Equal("ca/ca_crl.pem"))
			}
		})

		DescribeTable("finds OpenVox Server's unit wherever systemd reads units from",
			func(root string) {
				Expect(provision("port: 8141\n", root+"="+units)).To(ContainSubstring(warning))
			},
			Entry("an administrator's", "VX_CADNO_DROPIN_ROOT"),
			Entry("the runtime directory", "VX_CADNO_SYSTEMD_RUNTIME"),
			Entry("a package's", "VX_CADNO_VENDOR_UNIT_ROOT"),
			Entry("a package's, before the /usr merge", "VX_CADNO_LEGACY_UNIT_ROOT"),
		)

		// The specs redirect these directories, so none of them would notice a
		// wrong default, and a wrong one means silence on a real host.
		It("looks by default in the directories postinstall looks in", func() {
			defaults := func(script string) map[string]string {
				GinkgoHelper()
				text, err := os.ReadFile(filepath.Join("packaging", "scripts", script))
				Expect(err).NotTo(HaveOccurred())
				found := map[string]string{}
				for _, m := range regexp.MustCompile(
					`\$\{(VX_CADNO_(?:DROPIN_ROOT|SYSTEMD_RUNTIME|VENDOR_UNIT_ROOT|LEGACY_UNIT_ROOT)):-([^}]*)\}`,
				).FindAllStringSubmatch(string(text), -1) {
					found[m[1]] = m[2]
				}
				return found
			}
			Expect(defaults("first-boot")).To(HaveLen(4))
			Expect(defaults("first-boot")).To(Equal(defaults("postinstall")))
		})

		It("says nothing where OpenVox Server is not installed", func() {
			Expect(os.WriteFile(crl, []byte("AN-AGENTS-COPY\n"), 0o644)).To(Succeed())
			Expect(provision("port: 8141\n")).NotTo(ContainSubstring(warning))
		})

		DescribeTable("says nothing once a file_export target names the file",
			func(target string) {
				config := "file_export:\n  targets:\n" + strings.ReplaceAll(target, "CRL", crl) + "\n"
				// The spelling has to be one the server reads as this target, or
				// the silence would be wrong.
				var parsed struct {
					FileExport struct {
						Targets []struct{ Path string }
					} `yaml:"file_export"`
				}
				Expect(yaml.Unmarshal([]byte(config), &parsed)).To(Succeed())
				Expect(parsed.FileExport.Targets).To(ContainElement(HaveField("Path", crl)))

				Expect(provision(config, "VX_CADNO_VENDOR_UNIT_ROOT="+units)).NotTo(ContainSubstring(warning))
			},
			Entry("as the documentation writes it", "    - path: CRL\n      material: crl"),
			Entry("with the material first", "    - material: crl\n      path: CRL"),
			Entry("as a flow mapping", "    - {path: CRL, material: crl}"),
			Entry("quoted", "    - path: \"CRL\"\n      material: crl"),
			Entry("single-quoted", "    - path: 'CRL'\n      material: crl"),
			Entry("with a comment after it", "    - path: CRL # for OpenVox Server\n      material: crl"),
			Entry("as the second target", "    - path: /srv/trust/crl.pem\n      material: crl\n    - path: CRL\n      material: crl"),
			Entry("as the first of two in one flow sequence",
				"    [{path: CRL, material: crl}, {path: /srv/trust/crl.pem, material: crl}]"),
		)

		DescribeTable("still warns when the configuration does not export the file",
			func(config string) {
				Expect(provision(strings.ReplaceAll(config, "CRL", crl),
					"VX_CADNO_VENDOR_UNIT_ROOT="+units)).To(ContainSubstring(warning))
			},
			Entry("a commented-out block, as shipped",
				"# file_export:\n#   targets:\n#     - path: CRL\n#       material: crl\n"),
			Entry("a target for another file",
				"file_export:\n  targets:\n    - path: /srv/trust/crl.pem\n      material: crl\n"),
			Entry("a target commented out below a live one",
				"file_export:\n  targets:\n    - path: /srv/trust/crl.pem\n      material: crl\n#    - path: CRL\n"),
			Entry("a target whose path only ends with the file's",
				"file_export:\n  targets:\n    - path: /srv/chrootCRL\n      material: crl\n"),
			Entry("a target whose path only begins with the file's",
				"file_export:\n  targets:\n    - path: CRL.new\n      material: crl\n"),
			Entry("the file named only in a comment after another target",
				"file_export:\n  targets:\n    - path: /srv/trust/crl.pem # was: path: CRL\n      material: crl\n"),
			Entry("the file named only as another setting's CRL",
				"file_export:\n  targets: []\nclient_ca:\n  - crl_file: CRL\n"),
			Entry("the file named only as a path in another block",
				"file_export:\n  targets: []\nother:\n  - path: CRL\n"),
		)
	})

	// The block the packaged configuration carries commented out has to be
	// one the server accepts as it stands. That first-boot recognises it is
	// checked by exports_crl in test/packages/install-verify.sh.
	It("ships a commented-out export the server would accept", func() {
		shipped, err := os.ReadFile("packaging/config/config.yaml")
		Expect(err).NotTo(HaveOccurred())
		_, block, found := strings.Cut(string(shipped), "\n# file_export:\n")
		Expect(found).To(BeTrue(), "packaging/config/config.yaml no longer carries a commented-out file_export block")
		live := "file_export:\n"
		for line := range strings.Lines(block) {
			live += strings.TrimPrefix(line, "# ")
		}
		var cfg config.ServerConfig
		Expect(config.DecodeStrict([]byte(live), &cfg, "vx-cadno")).To(Succeed())
		Expect(cfg.FileExport.Validate()).To(Succeed())
		Expect(cfg.FileExport.Targets).To(HaveLen(1))
		Expect(cfg.FileExport.Targets[0].Path).To(Equal("/etc/puppetlabs/puppet/ssl/crl.pem"))
		Expect(cfg.FileExport.Targets[0].Material).To(BeEquivalentTo("crl"))
	})

	// openvox-ca's package named the serving links openvox-ca-server.pem,
	// and the upgrade moves its config.yaml unchanged, so on such a host
	// tls_cert and tls_key still name those. A re-mint there has to relink
	// the names its server reads; links under the new names would serve the
	// old certificate after it.
	Describe("a host whose configuration names openvox-ca's serving links", func() {
		BeforeEach(func() {
			config := filepath.Join(GinkgoT().TempDir(), "config.yaml")
			Expect(os.WriteFile(config, []byte(
				"tls_cert: "+filepath.Join(sslDir, "certs", "openvox-ca-server.pem")+"\n"+
					"tls_key: "+filepath.Join(sslDir, "private_keys", "openvox-ca-server.pem")+"\n"), 0o640)).To(Succeed())
			r := runFirstBootScript(sslDir, binDir, "ca.example.com", "VX_CADNO_CONFIG="+config)
			Expect(r.ok).To(BeTrue(), "provisioning failed: %s", r.output)
		})

		DescribeTable("links those names",
			func(path string) {
				got, err := os.Readlink(filepath.Join(sslDir, path))
				Expect(err).NotTo(HaveOccurred())
				Expect(got).To(Equal("ca.example.com.pem"))
			},
			Entry("the serving certificate", "certs/openvox-ca-server.pem"),
			Entry("the serving key", "private_keys/openvox-ca-server.pem"),
		)

		DescribeTable("and not the new ones",
			func(path string) {
				_, err := os.Lstat(filepath.Join(sslDir, path))
				Expect(errors.Is(err, os.ErrNotExist)).To(BeTrue(), "%s was linked", path)
			},
			Entry("the serving certificate", "certs/vx-cadno-server.pem"),
			Entry("the serving key", "private_keys/vx-cadno-server.pem"),
		)
	})

	// first-boot now resolves cadir and storage_backend from the server's own
	// configuration file. Three properties, each of which decides whether
	// provisioning lands where the service will look for it.
	Describe("reading the server's configuration", func() {
		var sslDir, binDir, cfg string

		BeforeEach(func() {
			sslDir = GinkgoT().TempDir()
			binDir = GinkgoT().TempDir()
			cfg = filepath.Join(GinkgoT().TempDir(), "config.yaml")
			Expect(os.MkdirAll(filepath.Join(sslDir, "ca"), 0o755)).To(Succeed())
			stubCA(binDir)
		})

		withCfg := func() string { return "VX_CADNO_CONFIG=" + cfg }

		// A refusal about KEY names its line by number and prints the sed
		// command that shows it; it never repeats the line itself, since
		// config.yaml can hold credentials and the refusal goes to the journal.
		namesLine := func(key string, line int) OmegaMatcher {
			return And(
				ContainSubstring(fmt.Sprintf("mentions %s on line %d, but not in a form this script can read", key, line)),
				ContainSubstring(fmt.Sprintf("sed -n '%dp' %s", line, cfg)),
			)
		}
		// The refusals this change rewrote -- cadir, storage_backend and both of
		// require_readable_config's -- name both units, because each can fire
		// on a host that already serves and restarting the oneshot alone leaves
		// vx-cadno.service down: RequiredBy= does not pull it back up. Other
		// refusals in the script predate this and are not covered here.
		const restartBoth = "systemctl restart vx-cadno-first-boot vx-cadno"

		// The operator is invited to move cadir, and before this the service
		// read the new location while provisioning still wrote to the old one
		// -- bootstrapping a second CA and pointing the serving credential at
		// a leaf no agent's trust anchor verifies.
		It("bootstraps into the cadir the configuration names, not the default", func() {
			moved := filepath.Join(GinkgoT().TempDir(), "elsewhere")
			Expect(os.MkdirAll(moved, 0o755)).To(Succeed())
			Expect(os.WriteFile(cfg, []byte("cadir: "+moved+"\nport: 8141\n"), 0o644)).To(Succeed())

			r := runFirstBootScript(sslDir, binDir, "ca.example.com", withCfg())
			Expect(r.ok).To(BeTrue(), "provisioning failed: %s", r.output)

			Expect(filepath.Join(moved, "ca_crt.pem")).To(BeAnExistingFile(),
				"the CA was not created where the configuration says it lives")
			Expect(filepath.Join(sslDir, "ca", "ca_crt.pem")).NotTo(BeAnExistingFile(),
				"a second CA was bootstrapped at the shipped default")
		})

		// The CA moving is only half of it. certs/ca.pem is where every agent on
		// this host reads the CA certificate, and its target used to be the
		// literal ../ca/ca_crt.pem whatever cadir said -- so on a relocated
		// cadir the alias pointed into an empty $SSLDIR/ca (a dangling link
		// that becomes valid and WRONG as soon as anything writes a CA there)
		// or, on the takeover host these packages advertise, at the Puppet
		// Server CA already sitting there.
		It("points the trust-anchor aliases at the cadir, not at the default", func() {
			moved := filepath.Join(sslDir, "myca")
			Expect(os.WriteFile(cfg, []byte("cadir: "+moved+"\n"), 0o644)).To(Succeed())

			r := runFirstBootScript(sslDir, binDir, "ca.example.com", withCfg())
			Expect(r.ok).To(BeTrue(), "provisioning failed: %s", r.output)

			target, err := os.Readlink(filepath.Join(sslDir, "certs", "ca.pem"))
			Expect(err).NotTo(HaveOccurred())
			Expect(target).To(Equal("../myca/ca_crt.pem"))
			crl, err := os.Readlink(filepath.Join(sslDir, "crl.pem"))
			Expect(err).NotTo(HaveOccurred())
			Expect(crl).To(Equal("myca/ca_crl.pem"))

			// Resolving, not just spelled correctly: a relative target that
			// does not land on the CA is the defect this spec exists for.
			body, err := os.ReadFile(filepath.Join(sslDir, "certs", "ca.pem"))
			Expect(err).NotTo(HaveOccurred())
			Expect(body).NotTo(BeEmpty(), "certs/ca.pem does not resolve to the CA certificate")
		})

		// A cadir outside the ssl tree has no meaningful relative form, so the
		// aliases go absolute rather than silently wrong.
		It("links absolutely when the cadir is outside the ssl tree", func() {
			moved := filepath.Join(GinkgoT().TempDir(), "outside")
			Expect(os.MkdirAll(moved, 0o755)).To(Succeed())
			Expect(os.WriteFile(cfg, []byte("cadir: "+moved+"\n"), 0o644)).To(Succeed())

			r := runFirstBootScript(sslDir, binDir, "ca.example.com", withCfg())
			Expect(r.ok).To(BeTrue(), "provisioning failed: %s", r.output)

			target, err := os.Readlink(filepath.Join(sslDir, "certs", "ca.pem"))
			Expect(err).NotTo(HaveOccurred())
			Expect(target).To(Equal(filepath.Join(moved, "ca_crt.pem")))
			body, err := os.ReadFile(filepath.Join(sslDir, "certs", "ca.pem"))
			Expect(err).NotTo(HaveOccurred())
			Expect(body).NotTo(BeEmpty(), "certs/ca.pem does not resolve to the CA certificate")
		})

		// No file, or no cadir in it, must still give the shipped default --
		// the overwhelmingly common case.
		It("falls back to the shipped default when the configuration says nothing", func() {
			Expect(os.WriteFile(cfg, []byte("port: 8141\n"), 0o644)).To(Succeed())

			r := runFirstBootScript(sslDir, binDir, "ca.example.com", withCfg())
			Expect(r.ok).To(BeTrue(), "provisioning failed: %s", r.output)
			Expect(filepath.Join(sslDir, "ca", "ca_crt.pem")).To(BeAnExistingFile())
		})

		// `vx-cadno-ctl setup` is filesystem-only while `vx-cadno
		// generate` mints through the configured backend, so on any other
		// backend the two address different stores. Refuse rather than leave
		// two CA certificates and keys and nothing to say which one agents
		// should trust.
		DescribeTable("refuses to bootstrap when another storage backend is configured",
			func(backend string) {
				Expect(os.WriteFile(cfg,
					[]byte("cadir: "+filepath.Join(sslDir, "ca")+"\nstorage_backend: "+backend+"\n"),
					0o644)).To(Succeed())

				r := runFirstBootScript(sslDir, binDir, "ca.example.com", withCfg())
				Expect(r.ok).To(BeFalse(), "provisioning should have refused: %s", r.output)
				Expect(r.output).To(And(
					ContainSubstring("storage_backend: "+backend),
					ContainSubstring("only supports"),
				))
				// setup writes only to a local --cadir, so advising it here
				// would send the operator to a command that cannot reach the
				// store.
				Expect(r.output).NotTo(ContainSubstring("vx-cadno-ctl setup"))
				Expect(r.output).To(ContainSubstring("systemctl enable --now vx-cadno\n"))
				// Nothing can sign the serving certificate until the store
				// holds a CA, so the message has to say how to get one.
				Expect(r.output).To(ContainSubstring("temporary start"))
				// The section it sends the operator to must exist.
				named := regexp.MustCompile(`"([^"]+)" in\s+/usr/share/doc/vx-cadno/docs/systemd\.md`).
					FindStringSubmatch(r.output)
				Expect(named).NotTo(BeNil(), "the refusal names no section of docs/systemd.md: %s", r.output)
				page, err := os.ReadFile("docs/systemd.md")
				Expect(err).NotTo(HaveOccurred())
				Expect(string(page)).To(MatchRegexp(`(?m)^#+ ` + regexp.QuoteMeta(named[1]) + `$`))
				// And it stopped before creating a CA of its own, which is the
				// whole point of refusing.
				Expect(filepath.Join(sslDir, "ca", "ca_crt.pem")).NotTo(BeAnExistingFile())
			},
			Entry("etcd", "etcd"),
			Entry("redis", "redis"),
			Entry("postgres", "postgres"),
			Entry("sqlite", "sqlite"),
		)

		It("proceeds when the configuration names filesystem explicitly", func() {
			Expect(os.WriteFile(cfg, []byte("storage_backend: filesystem\n"), 0o644)).To(Succeed())

			r := runFirstBootScript(sslDir, binDir, "ca.example.com", withCfg())
			Expect(r.ok).To(BeTrue(), "provisioning failed: %s", r.output)
			Expect(filepath.Join(sslDir, "ca", "ca_crt.pem")).To(BeAnExistingFile())
		})

		// The presence test is deliberately WIDER than the reader, so the pair
		// fails closed. yaml.v3 accepts spellings the reader's `^key:` anchor
		// does not; for each of those the reader returns empty, and a matching
		// presence test would report the key absent -- which every caller reads
		// as "use the shipped default". That is the fail-open the whole block
		// exists to prevent, reached through a perfectly valid config file.
		DescribeTable("refuses a relocated cadir however the operator spelled the key",
			func(line string) {
				Expect(os.WriteFile(cfg, []byte(line+"\n"), 0o644)).To(Succeed())

				r := runFirstBootScript(sslDir, binDir, "ca.example.com", withCfg())
				Expect(r.ok).To(BeFalse(),
					"provisioning used the shipped default for a key the server reads: %s", r.output)
				// And it names the line it refused. The refusal used to quote it
				// with `grep -n '^cadir:'` -- the narrow spelling the presence
				// test exists to see past -- so for every entry below the
				// operator was shown a blank where the line should be.
				Expect(r.output).To(namesLine("cadir", 1),
					"the refusal does not name the line it could not read")
				// The consequence, not just the message: no CA at the default.
				Expect(filepath.Join(sslDir, "ca", "ca_crt.pem")).NotTo(BeAnExistingFile())
			},
			// Each of these is read by yaml.v3 and was invisible to the guard.
			// The VALUE is one the reader declines, so the only thing deciding
			// the outcome is whether the key registered as present at all.
			Entry("a double-quoted key", `"cadir": >`),
			Entry("a single-quoted key", `'cadir': >`),
			Entry("a space before the colon", `cadir : >`),
			Entry("leading whitespace", `  cadir: >`),
			// openvox-ca#568: yaml.v3 reads each of these as setting cadir, and
			// the start-of-line pattern this guard used to apply saw none of
			// them. The value here is an ordinary one the server would use, so
			// a run that proceeds has provisioned the shipped default while the
			// server reads /srv/ca.
			Entry("a flow mapping after a document marker", `--- {cadir: /srv/ca}`),
			Entry("an explicit key", "? cadir\n: /srv/ca"),
			Entry("a tagged key", `!!str cadir: /srv/ca`),
			Entry("an anchored key", `&k cadir: /srv/ca`),
		)

		// The same for storage_backend, which is the other caller of the wide
		// presence test and had no spec for any of these spellings. A quoted
		// key is one the narrow reader cannot see, so the backend reads as
		// unset; only the presence test stands between that and bootstrapping
		// a filesystem CA beside a server configured for etcd.
		DescribeTable("refuses a storage_backend it cannot read however the key is spelled",
			func(line string) {
				Expect(os.WriteFile(cfg, []byte(line+"\n"), 0o644)).To(Succeed())

				r := runFirstBootScript(sslDir, binDir, "ca.example.com", withCfg())
				Expect(r.ok).To(BeFalse(),
					"provisioning assumed the filesystem backend for a key the server reads: %s", r.output)
				Expect(r.output).To(namesLine("storage_backend", 1),
					"the refusal did not name the key or its line")
				Expect(filepath.Join(sslDir, "ca", "ca_crt.pem")).NotTo(BeAnExistingFile())
			},
			Entry("a double-quoted key", `"storage_backend": etcd`),
			Entry("a single-quoted key", `'storage_backend': etcd`),
			Entry("a space before the colon", `storage_backend : etcd`),
			Entry("leading whitespace", `  storage_backend: etcd`),
			// openvox-ca#568, as for cadir above.
			Entry("a flow mapping after a document marker", `--- {storage_backend: etcd}`),
			Entry("an explicit key", "? storage_backend\n: etcd"),
			Entry("a tagged key", `!!str storage_backend: etcd`),
			Entry("an anchored key", `&k storage_backend: etcd`),
		)

		// A mention, not a parsed key, and the cost of that is a false match:
		// the word in a value, or in an inline comment, stops provisioning too
		// once nothing sets the key plainly. That is the price the issue chose
		// over a fail-open, so each form is pinned for each key rather than left
		// to look like an accident -- and so is the way out each refusal names.
		DescribeTable("refuses on a mere mention, naming its line and the way out",
			func(key, line, wayOut string) {
				Expect(os.WriteFile(cfg, []byte("port: 8141\n"+line+"\n"), 0o644)).To(Succeed())

				r := runFirstBootScript(sslDir, binDir, "ca.example.com", withCfg())
				Expect(r.ok).To(BeFalse(), "a mention of %s did not stop provisioning: %s", key, r.output)
				Expect(r.output).To(And(namesLine(key, 2), ContainSubstring(wayOut), ContainSubstring(restartBoth)))
				Expect(filepath.Join(sslDir, "ca", "ca_crt.pem")).NotTo(BeAnExistingFile())
			},
			Entry("cadir in another key's value",
				"cadir", "tls_cert: /srv/cadir/cert.pem", "write it out anyway"),
			Entry("cadir in an inline comment",
				"cadir", "host: ca.example.com # see cadir", "write it out anyway"),
			Entry("storage_backend in another key's value",
				"storage_backend", "note: storage_backend lives in etcd", "storage_backend: filesystem"),
			Entry("storage_backend in an inline comment",
				"storage_backend", "host: ca.example.com # see storage_backend", "storage_backend: filesystem"),
		)

		// config_key_line reads grep's output, not its exit status, and GNU grep
		// prints nothing for input it classes as binary while still exiting 0;
		// BSD grep prints a "Binary file ... matches" line with no number. One
		// NUL byte does it. Without -a the first reads as "absent" and fails
		// open, the second names no line; either way these specs fail. Two
		// greps, so two places for the byte: on another line, which the first
		// grep reads, and on the mention line itself, which only the second
		// grep's input carries.
		DescribeTable("finds a mention in a file grep would class as binary",
			func(body string) {
				Expect(os.WriteFile(cfg, []byte(body), 0o644)).To(Succeed())

				r := runFirstBootScript(sslDir, binDir, "ca.example.com", withCfg())
				Expect(r.ok).To(BeFalse(), "provisioning used the shipped default: %s", r.output)
				Expect(r.output).To(namesLine("cadir", 2))
				Expect(filepath.Join(sslDir, "ca", "ca_crt.pem")).NotTo(BeAnExistingFile())
			},
			Entry("with the NUL on another line", "# note\x00\n\"cadir\": /srv/ca\n"),
			Entry("with the NUL on the mention line", "# note\n\"cadir\": /srv/ca # x\x00y\n"),
		)

		// The order inside config_key_line is the property: number every
		// mention, drop full-line comments, THEN take the first. Taken first,
		// a file whose first mention is a comment would answer "absent" and
		// fail open; dropped before numbering, the named line number would be
		// wrong. Every other refusing fixture has its mention on line 1 or
		// after a plain line, which passes under either reordering -- so the
		// comment comes first here, as it does in the shipped config.yaml.
		DescribeTable("finds the real mention behind a commented one",
			func(key, body string) {
				Expect(os.WriteFile(cfg, []byte(body), 0o644)).To(Succeed())

				r := runFirstBootScript(sslDir, binDir, "ca.example.com", withCfg())
				Expect(r.ok).To(BeFalse(),
					"provisioning used the shipped default for a key the server reads: %s", r.output)
				Expect(r.output).To(namesLine(key, 2),
					"the refusal did not name the real line by its own number")
				Expect(filepath.Join(sslDir, "ca", "ca_crt.pem")).NotTo(BeAnExistingFile())
			},
			Entry("cadir", "cadir", "# cadir moved below\n\"cadir\": /srv/ca\n"),
			Entry("storage_backend", "storage_backend",
				"# storage_backend: filesystem is the default\n\"storage_backend\": etcd\n"),
		)

		// The same, on the file the packages actually ship: it mentions cadir
		// in comments well before the key, so an operator who quotes the key
		// is exactly the case above.
		It("refuses the shipped config.yaml with its cadir key quoted", func() {
			shipped, err := os.ReadFile("packaging/config/config.yaml")
			Expect(err).NotTo(HaveOccurred())
			lines := strings.Split(string(shipped), "\n")
			at := -1
			for i, l := range lines {
				if strings.HasPrefix(l, "cadir: ") {
					Expect(at).To(Equal(-1), "the shipped config.yaml sets cadir twice")
					at = i
				}
			}
			Expect(at).To(BeNumerically(">", 0), "the shipped config.yaml no longer sets cadir plainly")
			Expect(strings.Join(lines[:at], "\n")).To(ContainSubstring("cadir"),
				"the shipped config.yaml no longer mentions cadir before the key, so this spec tests nothing new")
			lines[at] = `"cadir": ` + strings.TrimPrefix(lines[at], "cadir: ")
			Expect(os.WriteFile(cfg, []byte(strings.Join(lines, "\n")), 0o644)).To(Succeed())

			r := runFirstBootScript(sslDir, binDir, "ca.example.com", withCfg())
			Expect(r.ok).To(BeFalse(), "provisioning used the shipped default: %s", r.output)
			Expect(r.output).To(namesLine("cadir", at+1))
			Expect(filepath.Join(sslDir, "ca", "ca_crt.pem")).NotTo(BeAnExistingFile())
		})

		// And the file as shipped still provisions: a stray mention added to it
		// later would stop every fresh install, and the package install legs
		// are the only other thing that would notice. Only the cadir value is
		// pointed into the scratch tree; every other line is left as shipped.
		It("provisions from the shipped config.yaml as it stands", func() {
			shipped, err := os.ReadFile("packaging/config/config.yaml")
			Expect(err).NotTo(HaveOccurred())
			lines := strings.Split(string(shipped), "\n")
			at := -1
			for i, l := range lines {
				if strings.HasPrefix(l, "cadir: ") {
					at = i
				}
			}
			Expect(at).To(BeNumerically(">", 0), "the shipped config.yaml no longer sets cadir plainly")
			lines[at] = "cadir: " + filepath.Join(sslDir, "ca")
			Expect(os.WriteFile(cfg, []byte(strings.Join(lines, "\n")), 0o644)).To(Succeed())

			r := runFirstBootScript(sslDir, binDir, "ca.example.com", withCfg())
			Expect(r.ok).To(BeTrue(), "provisioning refused the shipped config.yaml: %s", r.output)
			Expect(filepath.Join(sslDir, "ca", "ca_crt.pem")).To(BeAnExistingFile())
		})

		// A mention can sit on any line, a credential's included -- the
		// second line of a DSN written as a block scalar, a continuation line
		// with no key of its own, a flow mapping -- and every refusal goes to
		// the journal. So no refusal repeats a line of config.yaml: it names
		// the line and the command that shows it, whatever the layout.
		DescribeTable("never repeats a line of config.yaml in a refusal",
			func(body, names string) {
				Expect(os.WriteFile(cfg, []byte(body+"\n"), 0o644)).To(Succeed())

				r := runFirstBootScript(sslDir, binDir, "ca.example.com", withCfg())
				Expect(r.ok).To(BeFalse(), "provisioning did not refuse: %s", r.output)
				Expect(r.output).To(ContainSubstring(names))
				Expect(r.output).NotTo(ContainSubstring("hunter2"), "the refusal printed the credential")
			},
			Entry("a DSN naming cadir",
				"sql_dsn: postgres://ca:hunter2@db/cadir", "mentions cadir on line 1"),
			Entry("a DSN continued as a block scalar",
				"sql_dsn: >-\n  postgres://ca:hunter2@db/cadir", "mentions cadir on line 2"),
			Entry("a continuation line with no key of its own",
				"sql_dsn: host=db user=ca\n  password=hunter2 dbname=cadir", "mentions cadir on line 2"),
			Entry("a credential after another key in a flow mapping",
				"--- {port: 8141, sql_dsn: postgres://ca:hunter2@db/cadir}", "mentions cadir on line 1"),
			Entry("a flow mapping at column 0, which the structural refusal names",
				"port: 8141\n{sql_dsn: postgres://ca:hunter2@db/cadir}",
				"uses a flow mapping or a merge key at the top level, on line 2"),
			Entry("a password naming storage_backend",
				"redis_password: hunter2-storage_backend", "mentions storage_backend on line 1"),
		)

		// The line named is the one the reader declined when there is one,
		// not merely the first mention: pointing at a stray mention above a
		// declined `cadir: >` would send the operator to the wrong line.
		It("names the plain key line it declined rather than an earlier mention", func() {
			Expect(os.WriteFile(cfg, []byte("tls_cert: /srv/cadir/cert.pem\ncadir: >\n"), 0o644)).To(Succeed())

			r := runFirstBootScript(sslDir, binDir, "ca.example.com", withCfg())
			Expect(r.ok).To(BeFalse(), "provisioning should have refused: %s", r.output)
			Expect(r.output).To(namesLine("cadir", 2))
		})

		// docs/systemd.md says the check runs at every start of the oneshot,
		// a host that already has a CA included. For storage_backend that holds
		// only because ensure_ca checks the backend before the CA it finds, so
		// pin it: a reorder would quietly make the documented upgrade hazard
		// untrue.
		It("refuses a mere mention on a host that already has a CA", func() {
			existing := filepath.Join(sslDir, "ca", "ca_crt.pem")
			Expect(os.WriteFile(existing, []byte("existing CA\n"), 0o644)).To(Succeed())
			Expect(os.WriteFile(cfg, []byte("port: 8141\nnote: storage_backend lives in etcd\n"),
				0o644)).To(Succeed())

			r := runFirstBootScript(sslDir, binDir, "ca.example.com", withCfg())
			Expect(r.ok).To(BeFalse(), "provisioning ran past a mention on a host with a CA: %s", r.output)
			Expect(r.output).To(And(namesLine("storage_backend", 2), ContainSubstring(restartBoth)))
			Expect(os.ReadFile(existing)).To(Equal([]byte("existing CA\n")), "the existing CA was touched")
		})

		// The way out works: the same mention beside a plain cadir line is
		// read through the plain line and never consulted.
		It("provisions when a plain cadir line accompanies the mention", func() {
			Expect(os.WriteFile(cfg, []byte("cadir: "+filepath.Join(sslDir, "ca")+
				"\ntls_cert: /srv/cadir/cert.pem # not cadir\n"), 0o644)).To(Succeed())

			r := runFirstBootScript(sslDir, binDir, "ca.example.com", withCfg())
			Expect(r.ok).To(BeTrue(), "provisioning failed: %s", r.output)
			Expect(filepath.Join(sslDir, "ca", "ca_crt.pem")).To(BeAnExistingFile())
		})

		// Full-line comments are not mentions: the shipped config.yaml is
		// mostly comments naming these keys, and an operator who comments a
		// line out has said they want the default.
		It("does not count a key that appears only in full-line comments", func() {
			Expect(os.WriteFile(cfg, []byte(
				"# cadir: /srv/ca\n  # storage_backend: etcd\nport: 8141\n"), 0o644)).To(Succeed())

			r := runFirstBootScript(sslDir, binDir, "ca.example.com", withCfg())
			Expect(r.ok).To(BeTrue(), "provisioning failed: %s", r.output)
			Expect(filepath.Join(sslDir, "ca", "ca_crt.pem")).To(BeAnExistingFile())
		})

		// Whole words: a key that only starts or ends the same way is another
		// key, and must not stop a run.
		It("does not count a longer word containing the key", func() {
			Expect(os.WriteFile(cfg, []byte(
				// One side each, so a pattern that lost either boundary
				// matches one of these and fails the run.
				"my_cadir: x\ncadir_note: x\nmy_storage_backend: x\nstorage_backend_hint: etcd\nport: 8141\n"),
				0o644)).To(Succeed())

			r := runFirstBootScript(sslDir, binDir, "ca.example.com", withCfg())
			Expect(r.ok).To(BeTrue(), "provisioning failed: %s", r.output)
			Expect(filepath.Join(sslDir, "ca", "ca_crt.pem")).To(BeAnExistingFile())
		})

		// And the structures no line-wise reader can interpret. A flow mapping
		// or a merge key can set either key provisioning depends on, and
		// nothing here can tell whether it does -- so the file is refused
		// rather than read as "neither key is present".
		DescribeTable("refuses a file whose top-level structure it cannot read",
			func(body string) {
				Expect(os.WriteFile(cfg, []byte(body+"\n"), 0o644)).To(Succeed())

				r := runFirstBootScript(sslDir, binDir, "ca.example.com", withCfg())
				Expect(r.ok).To(BeFalse(), "an unreadable structure was read as an empty file: %s", r.output)
				Expect(r.output).To(And(
					ContainSubstring("flow mapping or a merge key at the top level, on line 1"),
					ContainSubstring(fmt.Sprintf("sed -n '1p' %s", cfg)),
					ContainSubstring(restartBoth),
				))
				Expect(filepath.Join(sslDir, "ca", "ca_crt.pem")).NotTo(BeAnExistingFile())
			},
			Entry("a flow mapping at column 0", "{cadir: /srv/ca, port: 8141}"),
			Entry("a merge key", "<<: *base"),
		)

		// The ordinary file must still provision, or the two refusals above
		// would have been bought by breaking the common case.
		It("still provisions from a plain configuration file", func() {
			Expect(os.WriteFile(cfg, []byte("port: 8141\nnote: braces {like this} are fine\n"),
				0o644)).To(Succeed())

			r := runFirstBootScript(sslDir, binDir, "ca.example.com", withCfg())
			Expect(r.ok).To(BeTrue(), "provisioning failed: %s", r.output)
			Expect(filepath.Join(sslDir, "ca", "ca_crt.pem")).To(BeAnExistingFile())
		})

		// An unreadable config is not an absent one, and the two used to be
		// indistinguishable: `[ -f ]` needs only stat while grep and sed need
		// read, so a file this account cannot open answered "key absent" for
		// every key and both guards fell back on the shipped defaults.
		//
		// Skipped as root, where every file is readable and the branch cannot
		// be reached -- the same reason the unwritable-subdirectory block
		// skips.
		It("refuses when the configuration file cannot be read", func() {
			if os.Geteuid() == 0 {
				Skip("running as root: every file is readable, so the guard cannot fire")
			}
			// A config that would change both guarded decisions if it were
			// read, so a run that proceeds is provably running on defaults the
			// operator did not choose.
			Expect(os.WriteFile(cfg,
				[]byte("cadir: /srv/real-ca\nstorage_backend: etcd\n"), 0o644)).To(Succeed())
			Expect(os.Chmod(cfg, 0o000)).To(Succeed())
			DeferCleanup(func() { _ = os.Chmod(cfg, 0o644) })

			r := runFirstBootScript(sslDir, binDir, "ca.example.com", withCfg())
			Expect(r.ok).To(BeFalse(), "an unreadable config must stop the run: %s", r.output)
			Expect(r.output).To(And(
				ContainSubstring("is not readable by"),
				ContainSubstring(cfg),
				ContainSubstring(restartBoth),
			), "the refusal does not name the file it could not read, or both units to restart")
			// And it stopped before acting on the defaults it would otherwise
			// have used: no CA at the shipped location.
			Expect(filepath.Join(sslDir, "ca", "ca_crt.pem")).NotTo(BeAnExistingFile())
		})

		// An ABSENT config is ordinary and must still provision on defaults --
		// otherwise the fix above would have turned the common case into a
		// failure.
		It("provisions normally when there is no configuration file at all", func() {
			missing := filepath.Join(GinkgoT().TempDir(), "absent.yaml")
			r := runFirstBootScript(sslDir, binDir, "ca.example.com",
				"VX_CADNO_CONFIG="+missing)
			Expect(r.ok).To(BeTrue(), "provisioning failed: %s", r.output)
			Expect(filepath.Join(sslDir, "ca", "ca_crt.pem")).To(BeAnExistingFile())
		})

		// read_config_value is the decline rule on its own, driven one input at
		// a time. The block above can only observe the reader through what
		// provisioning did afterwards, which cannot distinguish "read the value
		// and it happened to be the default" from "declined, and fell back".
		//
		// The two halves of this table are not symmetric in consequence. A form
		// wrongly DECLINED falls back to the shipped default, which is visible
		// and recoverable. A form wrongly READ hands provisioning a value the
		// server does not agree with, which is the two-CA split the script
		// exists to prevent -- and `cadir: >` used to do exactly that, coming
		// back as the literal string ">".
		DescribeTable("reads a value, or declines it, one raw line at a time",
			func(raw, want string) {
				r, err := runFirstBootIn(sslDir, binDir,
					"read_config_value "+shellQuote(raw))
				Expect(err).NotTo(HaveOccurred())
				Expect(r.ok).To(BeTrue(), "the reader exited non-zero: %s", r.output)
				Expect(strings.TrimRight(r.output, "\n")).To(Equal(want))
			},
			// Read.
			Entry("a plain scalar", "/var/lib/openvox-ca", "/var/lib/openvox-ca"),
			Entry("an inline comment, which is ordinary YAML",
				"/srv/ca  # moved off the default", "/srv/ca"),
			Entry("the comment form docs/storage-backends.md prints",
				`redis                   # or "valkey"`, "redis"),
			Entry("a double-quoted value", `"/srv/ca"`, "/srv/ca"),
			Entry("a single-quoted value", "'/srv/ca'", "/srv/ca"),
			Entry("a '#' inside the value, which opens no comment",
				"/srv/ca#1", "/srv/ca#1"),
			// Declined.
			Entry("a folded block indicator", ">", ""),
			Entry("a literal block indicator", "|", ""),
			Entry("an alias", "*anchor", ""),
			Entry("an anchor", "&a /srv/ca", ""),
			Entry("a flow collection", "[/a, /b]", ""),
			Entry("a value that is only a comment", "# nothing here", ""),
			Entry("a value quoted at one end only", `"/srv/ca`, ""),
			Entry("nothing at all", "", ""),
		)

		// Declining is only safe because the callers can tell the two apart.
		// Before this, both read an empty answer as "absent" and fell back, so
		// a cadir the operator really did write -- and that this reader could
		// not parse -- silently provisioned at the shipped default instead.
		It("refuses rather than defaulting when cadir is set but unreadable", func() {
			Expect(os.WriteFile(cfg, []byte("cadir: >\n"), 0o644)).To(Succeed())

			r := runFirstBootScript(sslDir, binDir, "ca.example.com", withCfg())
			Expect(r.ok).To(BeFalse(), "provisioning should have refused: %s", r.output)
			Expect(r.output).To(namesLine("cadir", 1), "the refusal does not name the line it could not read")
			Expect(filepath.Join(sslDir, "ca", "ca_crt.pem")).NotTo(BeAnExistingFile(),
				"a CA was bootstrapped at the shipped default despite the unreadable cadir")
		})

		It("refuses rather than defaulting when storage_backend is set but unreadable", func() {
			Expect(os.WriteFile(cfg, []byte("storage_backend: |\n"), 0o644)).To(Succeed())

			r := runFirstBootScript(sslDir, binDir, "ca.example.com", withCfg())
			Expect(r.ok).To(BeFalse(), "provisioning should have refused: %s", r.output)
			Expect(r.output).To(namesLine("storage_backend", 1))
			Expect(filepath.Join(sslDir, "ca", "ca_crt.pem")).NotTo(BeAnExistingFile())
		})

		// The refusal must still fire for a backend named with a trailing
		// comment -- the form the documentation prints. This is the HIGH the
		// councils converged on: the reader declined the line, the guard read
		// the decline as "unset", and ${backend:-filesystem} let it through.
		It("still refuses another backend when the line carries a comment", func() {
			Expect(os.WriteFile(cfg,
				[]byte("storage_backend: etcd   # our cluster\n"), 0o644)).To(Succeed())

			r := runFirstBootScript(sslDir, binDir, "ca.example.com", withCfg())
			Expect(r.ok).To(BeFalse(), "provisioning should have refused: %s", r.output)
			Expect(r.output).To(ContainSubstring("only supports"))
			Expect(filepath.Join(sslDir, "ca", "ca_crt.pem")).NotTo(BeAnExistingFile())
		})

		// And the cadir half of the same defect: a relocated cadir written with
		// a trailing comment used to be provisioned at the shipped default.
		It("bootstraps into a cadir whose line carries a comment", func() {
			moved := filepath.Join(GinkgoT().TempDir(), "elsewhere")
			Expect(os.MkdirAll(moved, 0o755)).To(Succeed())
			Expect(os.WriteFile(cfg,
				[]byte("cadir: "+moved+"   # moved for our SAN storage\n"), 0o644)).To(Succeed())

			r := runFirstBootScript(sslDir, binDir, "ca.example.com", withCfg())
			Expect(r.ok).To(BeTrue(), "provisioning failed: %s", r.output)
			Expect(filepath.Join(moved, "ca_crt.pem")).To(BeAnExistingFile())
			Expect(filepath.Join(sslDir, "ca", "ca_crt.pem")).NotTo(BeAnExistingFile(),
				"a second CA was bootstrapped at the shipped default")
		})

		// vx-cadno accepts several spellings of the filesystem backend. The
		// shell used to match "filesystem" alone, so an operator who wrote a
		// supported alias got a refusal asserting the opposite -- and, because
		// the oneshot is RequiredBy=, a service that would not start.
		DescribeTable("accepts every spelling of filesystem the server accepts",
			func(spelling string) {
				Expect(os.WriteFile(cfg,
					[]byte("storage_backend: "+spelling+"\n"), 0o644)).To(Succeed())

				r := runFirstBootScript(sslDir, binDir, "ca.example.com", withCfg())
				Expect(r.ok).To(BeTrue(), "provisioning refused %q: %s", spelling, r.output)
				Expect(filepath.Join(sslDir, "ca", "ca_crt.pem")).To(BeAnExistingFile())
			},
			Entry("filesystem", "filesystem"),
			Entry("file", "file"),
			Entry("fs", "fs"),
			Entry("disk", "disk"),
			Entry("local", "local"),
			Entry("mixed case, which the server lowercases", "FileSystem"),
			Entry("surrounding whitespace", "  filesystem  "),
		)

		It("lets VX_CADNO_CADIR override the file, as it does for the server", func() {
			fromEnv := filepath.Join(GinkgoT().TempDir(), "env-cadir")
			fromFile := filepath.Join(GinkgoT().TempDir(), "file-cadir")
			Expect(os.MkdirAll(fromEnv, 0o755)).To(Succeed())
			Expect(os.MkdirAll(fromFile, 0o755)).To(Succeed())
			Expect(os.WriteFile(cfg, []byte("cadir: "+fromFile+"\n"), 0o644)).To(Succeed())

			r := runFirstBootScript(sslDir, binDir, "ca.example.com",
				withCfg(), "VX_CADNO_CADIR="+fromEnv)
			Expect(r.ok).To(BeTrue(), "provisioning failed: %s", r.output)
			Expect(filepath.Join(fromEnv, "ca_crt.pem")).To(BeAnExistingFile(),
				"the environment did not override the file, so the service and "+
					"provisioning would disagree about where the CA lives")
			Expect(filepath.Join(fromFile, "ca_crt.pem")).NotTo(BeAnExistingFile())
		})

		It("refuses when VX_CADNO_STORAGE_BACKEND names another backend", func() {
			// The file says nothing, so only the environment can make this
			// refuse -- which is the whole point: a drop-in that moves the
			// service to etcd must not leave provisioning bootstrapping a
			// filesystem CA beside it.
			Expect(os.WriteFile(cfg, []byte("port: 8141\n"), 0o644)).To(Succeed())

			r := runFirstBootScript(sslDir, binDir, "ca.example.com",
				withCfg(), "VX_CADNO_STORAGE_BACKEND=etcd")
			Expect(r.ok).To(BeFalse(), "provisioning should have refused: %s", r.output)
			Expect(r.output).To(ContainSubstring("only supports"))
			Expect(filepath.Join(sslDir, "ca", "ca_crt.pem")).NotTo(BeAnExistingFile())
		})
	})

	// The script's central promise -- "nothing already on disk is overwritten,
	// moved or re-signed" -- rests entirely on link_if_absent, and nothing
	// asserted it. Change its `ln -s` to `ln -sf` and every existing spec
	// still passes while a host that enrolled against another CA silently
	// gets repointed at this one.
	Describe("a tree that already holds its own files", func() {
		var sslDir, binDir string

		BeforeEach(func() {
			sslDir = GinkgoT().TempDir()
			binDir = GinkgoT().TempDir()
			Expect(os.MkdirAll(filepath.Join(sslDir, "ca"), 0o755)).To(Succeed())
			Expect(os.MkdirAll(filepath.Join(sslDir, "certs"), 0o755)).To(Succeed())
			Expect(os.MkdirAll(filepath.Join(sslDir, "private_keys"), 0o750)).To(Succeed())
			stubCA(binDir)
		})

		It("leaves an existing certs/ca.pem exactly as it found it", func() {
			// A regular file, not a symlink: what a host that ran an agent
			// against another CA actually has there.
			ca := filepath.Join(sslDir, "certs", "ca.pem")
			Expect(os.WriteFile(ca, []byte("SOMEBODY-ELSES-CA\n"), 0o644)).To(Succeed())

			r := runFirstBootScript(sslDir, binDir, "ca.example.com")
			Expect(r.ok).To(BeTrue(), "provisioning failed: %s", r.output)

			body, err := os.ReadFile(ca)
			Expect(err).NotTo(HaveOccurred())
			Expect(string(body)).To(Equal("SOMEBODY-ELSES-CA\n"),
				"the agent's trust anchor was repointed at this CA")
			info, err := os.Lstat(ca)
			Expect(err).NotTo(HaveOccurred())
			Expect(info.Mode()&os.ModeSymlink).To(BeZero(), "a regular file became a symlink")
		})

		It("leaves an existing serving credential pointing where it did", func() {
			link := filepath.Join(sslDir, "certs", "vx-cadno-server.pem")
			Expect(os.Symlink("elsewhere.pem", link)).To(Succeed())

			r := runFirstBootScript(sslDir, binDir, "ca.example.com")
			Expect(r.ok).To(BeTrue(), "provisioning failed: %s", r.output)

			target, err := os.Readlink(link)
			Expect(err).NotTo(HaveOccurred())
			Expect(target).To(Equal("elsewhere.pem"),
				"an operator's own tls_cert was relinked")
		})

		// ensure_ssl_tree says a directory that is already there is left
		// exactly as it is. Nothing checked the modes.
		It("leaves the modes of directories it did not create", func() {
			certs := filepath.Join(sslDir, "certs")
			keys := filepath.Join(sslDir, "private_keys")
			Expect(os.Chmod(certs, 0o750)).To(Succeed())
			Expect(os.Chmod(keys, 0o700)).To(Succeed())

			r := runFirstBootScript(sslDir, binDir, "ca.example.com")
			Expect(r.ok).To(BeTrue(), "provisioning failed: %s", r.output)

			for path, want := range map[string]os.FileMode{certs: 0o750, keys: 0o700} {
				info, err := os.Stat(path)
				Expect(err).NotTo(HaveOccurred())
				Expect(info.Mode().Perm()).To(Equal(want), "mode of %s", path)
			}
		})
	})

	// Provisioning resolves a certname through four tiers and then has to
	// actually USE it. Nothing asserted it reached either command, so a
	// resolver change could have left both running under a different name.
	It("passes the resolved certname and cadir to both the bootstrap and the mint", func() {
		sslDir := GinkgoT().TempDir()
		binDir := GinkgoT().TempDir()
		Expect(os.MkdirAll(filepath.Join(sslDir, "ca"), 0o755)).To(Succeed())
		stubCA(binDir)

		r := runFirstBootScript(sslDir, binDir, "resolved.example.com")
		Expect(r.ok).To(BeTrue(), "provisioning failed: %s", r.output)

		calls, err := os.ReadFile(stubCALog(binDir))
		Expect(err).NotTo(HaveOccurred())
		Expect(string(calls)).To(And(
			ContainSubstring("vx-cadno-ctl setup --cadir "+filepath.Join(sslDir, "ca")+
				" --hostname resolved.example.com"),
			ContainSubstring("--certname resolved.example.com"),
			ContainSubstring("--cadir "+filepath.Join(sslDir, "ca")),
		))
	})

	// The co-existence case the shared `puppet` account exists for: a host
	// where openvox-agent got here first, running as root, created certs/ and
	// private_keys/ itself. ensure_ssl_tree deliberately leaves an existing
	// directory exactly as it is, so nothing corrects the ownership -- and
	// before this check the run died three steps later on a bare
	// "ln: Permission denied" with no guidance at all.
	//
	// Skipped as root, where every directory is writable and the branch cannot
	// be reached.
	Describe("an ssl subdirectory this account cannot write", func() {
		var sslDir, binDir string

		BeforeEach(func() {
			if os.Geteuid() == 0 {
				Skip("running as root: every directory is writable, so the guard cannot fire")
			}
			sslDir = GinkgoT().TempDir()
			binDir = GinkgoT().TempDir()
			Expect(os.MkdirAll(filepath.Join(sslDir, "ca"), 0o755)).To(Succeed())
			stubCA(binDir)
		})

		DescribeTable("refuses with the chown to run",
			func(dir string) {
				// Present but not writable -- exactly what an agent-created
				// tree looks like to the `puppet` account.
				//
				// The ssl root needs its subdirectories in place first. They
				// are created before the writability gate runs, so with the
				// root read-only and the subdirectories absent the run would
				// die in `mkdir` with a bare error instead of reaching the
				// gate -- which would make this entry pass for the wrong
				// reason. MkdirAll is also a no-op on a directory that already
				// exists, so the root's mode has to be set with Chmod rather
				// than passed to MkdirAll.
				path := filepath.Join(sslDir, dir)
				if dir == "" {
					for _, sub := range []string{"certs", "private_keys", "public_keys"} {
						Expect(os.MkdirAll(filepath.Join(sslDir, sub), 0o755)).To(Succeed())
					}
				}
				Expect(os.MkdirAll(path, 0o755)).To(Succeed())
				Expect(os.Chmod(path, 0o555)).To(Succeed())
				DeferCleanup(func() { _ = os.Chmod(path, 0o755) })

				r := runFirstBootScript(sslDir, binDir, "ca.example.com")
				Expect(r.ok).To(BeFalse(), "provisioning should have refused: %s", r.output)
				Expect(r.output).To(And(
					ContainSubstring(path+" is not writable"),
					ContainSubstring("chown puppet:puppet"),
					ContainSubstring("systemctl restart vx-cadno-first-boot"),
				))
				// And what that chown grants. The package declined to take
				// this tree because owning a directory is owning the right to
				// replace what is in it, so the remedy it hands the operator
				// has to say so rather than "only the directories change".
				Expect(r.output).To(ContainSubstring(filepath.Join(sslDir, "certs", "ca.pem")),
					"the remedy does not say that the chown hands over the agent's trust anchor")
				// It must stop before minting anything, not part way through.
				Expect(filepath.Join(sslDir, "ca", "ca_crt.pem")).NotTo(BeAnExistingFile())
			},
			// The ssl root itself: link_ca_material writes crl.pem there and
			// write_unresolved_marker writes the marker there, so a
			// non-writable $SSLDIR reaches the bare "ln: Permission denied"
			// this gate exists to pre-empt. It was not checked.
			Entry("the ssl root itself", ""),
			Entry("certs", "certs"),
			Entry("private_keys", "private_keys"),
		)

		// The ssl root read-only with NOTHING created in it yet -- the state the
		// postinstall now leaves when the root holds something it does not own
		// but the agent has not made certs/ yet. The mkdirs used to run before
		// any check, so this died on a bare "mkdir: Permission denied". The
		// entry above cannot see that: it creates the subdirectories first, on
		// purpose, to reach the later gate.
		It("refuses a read-only ssl root before creating anything in it", func() {
			Expect(os.Chmod(sslDir, 0o555)).To(Succeed())
			DeferCleanup(func() { _ = os.Chmod(sslDir, 0o755) })

			r := runFirstBootScript(sslDir, binDir, "ca.example.com")
			Expect(r.ok).To(BeFalse(), "provisioning should have refused: %s", r.output)
			Expect(r.output).To(ContainSubstring(sslDir+" is not writable"),
				"it died somewhere other than the guidance")
			Expect(r.output).NotTo(ContainSubstring("Permission denied"))
		})

		// public_keys is part of puppet's layout and this script creates it,
		// but writes nothing into it. Because `fail` exits 1 and the oneshot is
		// RequiredBy=vx-cadno.service, gating on it would hard-stop the CA
		// over a directory nothing touches -- so provisioning must succeed with
		// it read-only.
		It("does not gate on public_keys, which nothing writes into", func() {
			path := filepath.Join(sslDir, "public_keys")
			Expect(os.MkdirAll(path, 0o555)).To(Succeed())
			DeferCleanup(func() { _ = os.Chmod(path, 0o755) })

			r := runFirstBootScript(sslDir, binDir, "ca.example.com")
			Expect(r.ok).To(BeTrue(),
				"a read-only public_keys stopped a run that never writes there: %s", r.output)
			Expect(filepath.Join(sslDir, "ca", "ca_crt.pem")).To(BeAnExistingFile())
		})
	})

	// Both guards below exist to turn a confusing downstream failure into a
	// named one, and neither had a spec: stubCA always writes both binaries
	// 0755, and every caller creates $SSLDIR before running. So the true
	// branch was exercised everywhere and the false branch nowhere.
	Describe("the guards that name an incomplete package", func() {
		var sslDir, binDir string

		BeforeEach(func() {
			sslDir = GinkgoT().TempDir()
			binDir = GinkgoT().TempDir()
			Expect(os.MkdirAll(filepath.Join(sslDir, "ca"), 0o755)).To(Succeed())
			stubCA(binDir)
		})

		// Without this guard a missing vx-cadno reaches
		// has_generate_subcommand as a pipeline whose status is grep's -- no
		// match, so "this build has no generate subcommand", which sends the
		// reader to #189 for a package that is merely broken.
		DescribeTable("refuses when a shipped binary cannot be run",
			func(name string, remove bool) {
				path := filepath.Join(binDir, name)
				if remove {
					Expect(os.Remove(path)).To(Succeed())
				} else {
					Expect(os.Chmod(path, 0o644)).To(Succeed())
				}

				r := runFirstBootScript(sslDir, binDir, "ca.example.com")
				Expect(r.ok).To(BeFalse(), "provisioning should have refused: %s", r.output)
				Expect(r.output).To(And(
					ContainSubstring("is missing or not executable"),
					ContainSubstring("the vx-cadno package is incomplete"),
				))
				// The diagnostic has to name which one, or an operator is left
				// checking two files.
				Expect(r.output).To(ContainSubstring(path))
				// And it must stop before provisioning does anything.
				Expect(filepath.Join(sslDir, "certs")).NotTo(BeADirectory())
			},
			Entry("the server binary is absent", "vx-cadno", true),
			Entry("the operator CLI is absent", "vx-cadno-ctl", true),
			Entry("the server binary is not executable", "vx-cadno", false),
			Entry("the operator CLI is not executable", "vx-cadno-ctl", false),
		)

		// The packages make this directory precisely so systemd can bind-mount
		// it; ReadWritePaths= fails the unit outright when its path is absent.
		// If it is missing anyway, say which invariant broke rather than
		// failing later in an unrelated mkdir.
		It("refuses when the ssl tree the package makes is not there", func() {
			missing := filepath.Join(GinkgoT().TempDir(), "no-ssl-dir")

			r := runFirstBootScript(missing, binDir, "ca.example.com")
			Expect(r.ok).To(BeFalse(), "provisioning should have refused: %s", r.output)
			Expect(r.output).To(And(
				ContainSubstring("does not exist"),
				ContainSubstring("the package should have created it"),
			))
			Expect(missing).NotTo(BeADirectory(), "the guard must refuse, not create it")
		})
	})

	// The marker's text tells the operator to `rm -rf $CADIR` and start over.
	// That is sound advice about a CA this run just minted under an unusable
	// name, and it is an instruction to destroy a working CA on a host that
	// already had one -- so it is written only when this run created the CA.
	// The guard reads the cadir before ensure_ca and nothing else does, which
	// makes it exactly the kind of ordering a later edit moves without
	// noticing.
	Describe("the unresolved-name marker", func() {
		var sslDir, binDir, marker string

		BeforeEach(func() {
			sslDir = GinkgoT().TempDir()
			binDir = GinkgoT().TempDir()
			marker = filepath.Join(sslDir, "vx-cadno-certname-unresolved")
			Expect(os.MkdirAll(filepath.Join(sslDir, "ca"), 0o755)).To(Succeed())
			stubCA(binDir)
		})

		It("is written when this run mints the CA under \"localhost\"", func() {
			r := runFirstBootScript(sslDir, binDir, "localhost")
			Expect(r.ok).To(BeTrue(), "provisioning failed: %s", r.output)
			Expect(marker).To(BeAnExistingFile())

			body, err := os.ReadFile(marker)
			Expect(err).NotTo(HaveOccurred())
			Expect(string(body)).To(ContainSubstring("rm -rf"),
				"the marker's recovery steps are what make writing it on a takeover dangerous")
		})

		// A takeover: the CA is already there, so every step is a no-op and
		// this run issued nothing. Writing the marker here would tell an
		// operator to delete a CA that is working.
		It("is not written on a takeover of an existing CA", func() {
			Expect(os.WriteFile(filepath.Join(sslDir, "ca", "ca_crt.pem"),
				[]byte("CA-CERT\n"), 0o644)).To(Succeed())
			Expect(os.WriteFile(filepath.Join(sslDir, "ca", "ca_crl.pem"),
				[]byte("CA-CRL\n"), 0o644)).To(Succeed())

			r := runFirstBootScript(sslDir, binDir, "localhost")
			Expect(r.ok).To(BeTrue(), "provisioning failed: %s", r.output)
			Expect(marker).NotTo(BeAnExistingFile(),
				"the marker tells the operator to rm -rf a CA this run did not create")
		})
	})

	It("is idempotent: a second run adopts and changes nothing", func() {
		Expect(runFirstBootScript(sslDir, binDir, "ca.example.com").ok).To(BeTrue())
		before, err := os.ReadFile(filepath.Join(sslDir, "certs", "ca.example.com.pem"))
		Expect(err).NotTo(HaveOccurred())

		r := runFirstBootScript(sslDir, binDir, "ca.example.com")
		Expect(r.ok).To(BeTrue(), "second run failed: %s", r.output)
		Expect(r.output).To(And(
			ContainSubstring("a CA certificate already exists"),
			ContainSubstring("adopting the existing certificate"),
		))

		after, err := os.ReadFile(filepath.Join(sslDir, "certs", "ca.example.com.pem"))
		Expect(err).NotTo(HaveOccurred())
		Expect(after).To(Equal(before), "the second run re-minted rather than adopting")
	})

	// The certname that collides with an alias this script maintains. Before
	// the check, provisioning succeeded and left certs/ca.pem a regular file
	// holding a NODE certificate -- where every agent on this host looks for
	// the CA certificate, and with nothing logged, because each step had done
	// exactly what it was told.
	Describe("a certname that collides with an alias", func() {
		DescribeTable("is refused rather than silently displacing the alias",
			func(certname string) {
				r := runFirstBootScript(sslDir, binDir, certname)
				Expect(r.ok).To(BeFalse(), "provisioning should have refused %q", certname)
				Expect(r.output).To(And(
					ContainSubstring("cannot be used as this host's certificate name"),
					ContainSubstring("reserves it"),
				))
				Expect(filepath.Join(sslDir, "certs", certname+".pem")).NotTo(BeAnExistingFile())
			},
			Entry("the CA alias", "ca"),
			Entry("the serving alias", "vx-cadno-server"),
			Entry("the old serving alias", "openvox-ca-server"),
		)

		// The property the collision violated, stated on its own so a
		// regression is named for what it breaks rather than for the input
		// that triggers it.
		It("keeps certs/ca.pem a symlink to the CA certificate", func() {
			Expect(runFirstBootScript(sslDir, binDir, "ca.example.com").ok).To(BeTrue())

			info, err := os.Lstat(filepath.Join(sslDir, "certs", "ca.pem"))
			Expect(err).NotTo(HaveOccurred())
			Expect(info.Mode()&os.ModeSymlink).NotTo(BeZero(),
				"certs/ca.pem is a regular file; agents fetching the CA certificate would get whatever it holds")

			body, err := os.ReadFile(filepath.Join(sslDir, "certs", "ca.pem"))
			Expect(err).NotTo(HaveOccurred())
			Expect(string(body)).To(Equal("CA-CERT\n"), "certs/ca.pem does not resolve to the CA certificate")
		})
	})
})

var _ = Describe("postinstall's ownership and permission hardening", func() {
	// The branch that hands the shipped files to `puppet` after sysusers has
	// created it. Nothing could reach it before: it operates on absolute paths,
	// so a spec had no way in without a container. The seam makes the
	// hardening itself assertable -- --no-dereference, the symlink refusal, and
	// mode 0640 on a file that will hold credentials.
	var stubBin, log, sslDir, configPath, systemdRuntime, stateDir, sslOwner string

	run := func(args ...string) (firstBootResult, string) {
		// /bin/sh by absolute path, because PATH below deliberately holds
		// nothing but the stubs.
		cmd := exec.Command("/bin/sh", append([]string{"packaging/scripts/postinstall"}, args...)...)
		// The stub directory ALONE. Leaving /usr/bin on PATH meant that
		// removing the systemd-sysusers stub did not make the command absent
		// on a host that has a real one -- `command -v` found /usr/bin's, ran
		// it, and the script died under `set -e`. That passed on a machine
		// with no systemd and failed on CI: a test passing for the wrong
		// reason, and the wrong reason was the platform.
		//
		// Every external command postinstall calls is stubbed below, so this
		// exercises the script's branching on any platform rather than the
		// host's idea of which tools exist.
		cmd.Env = append(append(os.Environ(), debHostPins()...),
			"PATH="+stubBin,
			"VX_CADNO_SYSTEMD_RUNTIME="+systemdRuntime,
			"VX_CADNO_SSLDIR="+sslDir,
			"VX_CADNO_CONFIG="+configPath,
			"VX_CADNO_STATEDIR="+stateDir,
			"VX_CADNO_SSL_OWNER="+sslOwner,
		)
		out, err := cmd.CombinedOutput()
		res := firstBootResult{ok: true, output: string(out)}
		if err != nil {
			var exit *exec.ExitError
			if errors.As(err, &exit) {
				res.ok = false
			} else {
				Expect(err).NotTo(HaveOccurred())
			}
		}
		calls, readErr := os.ReadFile(log)
		if readErr != nil {
			calls = nil
		}
		return res, string(calls)
	}

	BeforeEach(func() {
		stubBin = GinkgoT().TempDir()
		sslDir = GinkgoT().TempDir()
		systemdRuntime = GinkgoT().TempDir()
		stateDir = GinkgoT().TempDir()
		log = filepath.Join(GinkgoT().TempDir(), "calls.log")
		configPath = filepath.Join(GinkgoT().TempDir(), "config.yaml")

		// chown and chmod are stubs: this runs as an ordinary user, and the
		// question is which arguments the script passes, not whether the
		// kernel honours them.
		for _, name := range []string{
			"systemctl", "systemd-sysusers", "getent", "groupadd", "useradd", "chown", "chmod",
			"ucf", "ucfr", "deb-systemd-helper", "deb-systemd-invoke", "dpkg-query",
		} {
			body := fmt.Sprintf("#!/bin/sh\necho \"%s $*\" >> %s\nexit 0\n", name, log)
			// Nothing running, so a dpkg first install is not a takeover.
			if name == "systemctl" {
				body = fmt.Sprintf("#!/bin/sh\necho \"systemctl $*\" >> %s\n[ \"$1\" = is-active ] && exit 3\nexit 0\n", log)
			}
			if name == "getent" {
				body = fmt.Sprintf("#!/bin/sh\necho \"getent $*\" >> %s\nexit 2\n", log)
			}
			Expect(os.WriteFile(filepath.Join(stubBin, name), []byte(body), 0o755)).To(Succeed())
		}

		// mkdir logs AND does the work, unlike the stubs above.
		//
		// PATH here is stubBin alone, so an unstubbed mkdir is an ABSENT
		// mkdir, and `mkdir -p "$STATEDIR"` in the enable block then fails on
		// every run -- sending every spec in this block down the
		// marker-write-failed branch and making the "a failure is reported"
		// assertion below pass whatever the script does. It is not stubbed to
		// exit 0 either: that would make the marker appear written when it was
		// not, which the sibling block's specs then contradict.
		//
		// It delegates by absolute path because PATH is stubBin alone, so a
		// bare `mkdir` here would re-enter this stub for ever. The path is
		// resolved from the host at fixture-build time rather than hard-coded
		// to /bin/mkdir, which is not one of the paths POSIX guarantees and is
		// not where every distribution puts it.
		realMkdir, lookErr := exec.LookPath("mkdir")
		Expect(lookErr).NotTo(HaveOccurred(), "no mkdir on PATH to delegate to")
		Expect(os.WriteFile(filepath.Join(stubBin, "mkdir"),
			[]byte(fmt.Sprintf("#!/bin/sh\necho \"mkdir $*\" >> %s\nexec %s \"$@\"\n", log, realMkdir)),
			0o755)).To(Succeed())
		Expect(os.MkdirAll(filepath.Join(sslDir, "ca"), 0o755)).To(Succeed())

		// find delegates too, for the reason mkdir does: the ssl-root check
		// asks the real filesystem who owns what, and a stub answering for it
		// would test the stub. The owner it compares against defaults to the
		// account running this suite, so every fixture entry counts as
		// `puppet`'s -- the state of this CA's own host -- and a spec that
		// wants a foreign entry names some other account.
		realFind, lookErr := exec.LookPath("find")
		Expect(lookErr).NotTo(HaveOccurred(), "no find on PATH to delegate to")
		Expect(os.WriteFile(filepath.Join(stubBin, "find"),
			[]byte(fmt.Sprintf("#!/bin/sh\necho \"find $*\" >> %s\nexec %s \"$@\"\n", log, realFind)),
			0o755)).To(Succeed())
		me, userErr := user.Current()
		Expect(userErr).NotTo(HaveOccurred())
		sslOwner = me.Username
	})

	// chownedPaths returns the paths of the single chown the postinstall makes
	// over the ssl tree, as a set.
	//
	// Parsed rather than substring-matched. The assertion here used to be
	// ContainSubstring("chown --no-dereference puppet:puppet " + sslDir), which
	// is a PREFIX of the logged line: every path the script appends begins with
	// sslDir, so that assertion passed for the full list, for the list with
	// $SSLDIR/ca dropped, and for a run that handed over nothing but the root.
	// It could not fail on the thing it was written to pin.
	chownedPaths := func(calls string) []string {
		GinkgoHelper()
		const prefix = "chown --no-dereference puppet:puppet "
		for _, line := range strings.Split(calls, "\n") {
			if strings.HasPrefix(line, prefix) {
				return strings.Fields(strings.TrimPrefix(line, prefix))
			}
		}
		Fail("the postinstall logged no chown of the ssl tree:\n" + calls)
		return nil
	}

	// The sysusers declaration and the useradd fallback must create the SAME
	// account, or a host without systemd-sysusers gets a different one and the
	// units fail to start against a User= that does not exist.
	//
	// Driven, not grepped. The previous version read packaging/scripts/postinstall
	// as text and asserted `ContainSubstring("--home-dir " + home)` plus a
	// regexp over its indentation -- a source-text assertion, which this file
	// states a rule against four times, and one that would pass on a
	// commented-out useradd.
	//
	// Two scripts create it by useradd now: the postinstall's fallback, and
	// the preinstall on the rpm, which runs before the sysusers file is on disk.
	// Both are held to the declaration, so neither can drift from it alone.
	runPreinstall := func(args ...string) (firstBootResult, string) {
		cmd := exec.Command("/bin/sh", append([]string{"packaging/scripts/preinstall"}, args...)...)
		cmd.Env = append(append(os.Environ(), debHostPins()...), "PATH="+stubBin+":/usr/bin:/bin")
		out, err := cmd.CombinedOutput()
		res := firstBootResult{ok: err == nil, output: string(out)}
		if err != nil {
			var exit *exec.ExitError
			Expect(errors.As(err, &exit)).To(BeTrue(), "preinstall did not run: %v", err)
		}
		calls, readErr := os.ReadFile(log)
		if readErr != nil {
			calls = nil
		}
		return res, string(calls)
	}

	DescribeTable("creates the same account by useradd as the sysusers file declares",
		func(runScript func() string) {
			calls := runScript()

			var useradd []string
			for _, line := range strings.Split(calls, "\n") {
				if strings.HasPrefix(line, "useradd ") {
					useradd = strings.Fields(line)
				}
			}
			Expect(useradd).NotTo(BeEmpty(), "the fallback never ran useradd:\n"+calls)

			arg := func(flag string) string {
				GinkgoHelper()
				for i, f := range useradd {
					if f == flag && i+1 < len(useradd) {
						return useradd[i+1]
					}
				}
				Fail("useradd carried no " + flag + ": " + strings.Join(useradd, " "))
				return ""
			}

			body, err := os.ReadFile("packaging/sysusers/vx-cadno.conf")
			Expect(err).NotTo(HaveOccurred())
			var declared []string
			for _, line := range strings.Split(string(body), "\n") {
				if strings.HasPrefix(line, "u ") {
					declared = strings.Fields(line)
				}
			}
			Expect(len(declared)).To(BeNumerically(">=", 6),
				"the u line should be: u name id GECOS home shell")

			// home and shell are taken from the end: the GECOS is quoted and
			// contains spaces, so positional indexing from the left is wrong.
			Expect(arg("--home-dir")).To(Equal(declared[len(declared)-2]))
			Expect(arg("--shell")).To(Equal(declared[len(declared)-1]))
			Expect(useradd[len(useradd)-1]).To(Equal(declared[1]),
				"useradd created a different account name from the sysusers declaration")
		},
		// No systemd-sysusers, which is the only way the fallback is reached,
		// and a getent that reports the account missing (the stub exits 2).
		Entry("the postinstall's fallback", func() string {
			Expect(os.Remove(filepath.Join(stubBin, "systemd-sysusers"))).To(Succeed())
			_, calls := run("configure")
			return calls
		}),
		Entry("the rpm's preinstall", func() string {
			_, calls := runPreinstall("1")
			return calls
		}),
	)

	// A non-zero %pre aborts the whole rpm install, which is far worse than
	// the window the preinstall exists to close -- and nfpm cannot declare
	// Requires(pre), so groupadd and useradd may be absent or may fail. The
	// postinstall creates the account and chowns the directory as before in
	// that case, so the preinstall must say so and carry on.
	It("does not fail the install when the preinstall cannot create the account", func() {
		for _, name := range []string{"groupadd", "useradd"} {
			Expect(os.WriteFile(filepath.Join(stubBin, name),
				[]byte("#!/bin/sh\nexit 1\n"), 0o755)).To(Succeed())
		}
		r, _ := runPreinstall("1")
		Expect(r.ok).To(BeTrue(), "a failed account creation aborted the rpm install: %s", r.output)
		Expect(r.output).To(ContainSubstring("the postinstall will try again"))
	})

	// And it leaves an account that is already there alone, which is the
	// upgrade and the OpenVox-Server-got-here-first case.
	It("creates nothing when the account already exists", func() {
		Expect(os.WriteFile(filepath.Join(stubBin, "getent"),
			[]byte(fmt.Sprintf("#!/bin/sh\necho \"getent $*\" >> %s\nexit 0\n", log)), 0o755)).To(Succeed())
		r, calls := runPreinstall("2")
		Expect(r.ok).To(BeTrue(), r.output)
		Expect(calls).NotTo(ContainSubstring("groupadd"))
		Expect(calls).NotTo(ContainSubstring("useradd"))
	})

	// The ssl-tree chown's own failure, isolated from the configuration
	// file's.
	//
	// Both warnings open with "could not give", and that overlap already bit
	// once: an entry in the table below asserted `ContainSubstring("could not
	// give")` for the CONFIG chown and passed on this branch's message
	// instead, reporting coverage it did not have. The stub here fails chown
	// ONLY for the ssl tree, so the two branches cannot stand in for each
	// other, and the assertion names $SSLDIR.
	It("reports a failed ssl-tree chown without failing the install", func() {
		// Fails for the ssl root, succeeds for anything else -- so the config
		// chown further down still works and cannot supply the message.
		Expect(os.WriteFile(filepath.Join(stubBin, "chown"),
			[]byte("#!/bin/sh\nfor a in \"$@\"; do\n  case \"$a\" in "+sslDir+") exit 1 ;; esac\ndone\n"+
				"echo \"chown $*\" >> "+log+"\nexit 0\n"), 0o755)).To(Succeed())
		Expect(os.WriteFile(configPath, []byte("port: 8141\n"), 0o644)).To(Succeed())

		r, _ := run("configure")
		Expect(r.ok).To(BeTrue(), "a failed ssl-tree chown must not fail the install: %s", r.output)
		Expect(r.output).To(And(
			ContainSubstring("could not give "+sslDir+" "+filepath.Join(sslDir, "ca")+" to puppet:puppet"),
			ContainSubstring("systemctl restart vx-cadno-first-boot"),
		), "the warning did not name the ssl tree or the remedy")
		// And it is this branch, not the configuration one.
		Expect(r.output).NotTo(ContainSubstring("could not give "+configPath),
			"the configuration chown failed too, so the two branches are not isolated")
	})

	// Three of the script's eight `|| warn` branches had no spec while the
	// other five each got one. Each is a decision to report and continue rather
	// than abort, and an unexercised one is a branch that could `exit 1` under
	// `set -e` without anything noticing.
	// The config-file branches are guarded on `[ -f "$CONFIG" ]`, and the
	// fixture names a path without creating it -- so without this the branch
	// never runs. Worth stating because the first draft of the owner entry
	// PASSED that way: "could not give" also opens the ssl-tree chown warning,
	// so the assertion matched a different branch entirely and reported
	// coverage it did not have. Every expectation below now carries $CONFIG.
	writeConfig := func() {
		GinkgoHelper()
		Expect(os.WriteFile(configPath, []byte("port: 8141\n"), 0o644)).To(Succeed())
	}

	DescribeTable("reports and continues when a non-fatal step fails",
		func(stub string, extraArgs []string, needsConfig bool, want func() string) {
			if needsConfig {
				writeConfig()
			}
			Expect(os.WriteFile(filepath.Join(stubBin, stub),
				[]byte("#!/bin/sh\nexit 1\n"), 0o755)).To(Succeed())

			r, _ := run(append([]string{"configure"}, extraArgs...)...)
			Expect(r.ok).To(BeTrue(), "a failed %s must not fail the install: %s", stub, r.output)
			Expect(r.output).To(ContainSubstring(want()))
		},
		// The upgrade restart: the binary on disk is already the new one, so a
		// failure here leaves the old image serving with nothing saying so.
		Entry("the upgrade restart cannot be attempted", "deb-systemd-invoke",
			[]string{"1.0.0"}, false, func() string { return "could not restart vx-cadno.service" }),
		// The configuration file holds credentials at 0640; a failure to set
		// that is worth saying out loud.
		Entry("the configuration mode cannot be set", "chmod",
			nil, true, func() string { return "could not set mode 0640 on " + configPath }),
		// And its ownership, for the same reason.
		Entry("the configuration owner cannot be set", "chown",
			nil, true, func() string { return "could not give " + configPath + " to root:puppet" }),
	)

	It("hands the ssl tree to puppet without following symlinks", func() {
		_, calls := run("configure")
		// The two the package itself needs, and nothing else: this fixture
		// creates no certs/, private_keys/ or public_keys/, and the script
		// must not create them either.
		Expect(chownedPaths(calls)).To(ConsistOf(sslDir, filepath.Join(sslDir, "ca")))
		// --no-dereference is the point: this runs as root over a directory
		// `puppet` can write, so a planted symlink would otherwise redirect it.
		Expect(calls).NotTo(MatchRegexp(`(?m)^chown puppet:puppet`))
	})

	// The co-existence host the package advertises: openvox-agent got here
	// first, as root, and created certs/, private_keys/ and public_keys/.
	//
	// The install used to take all three, and then -- after that was narrowed
	// -- still took the ssl root above them. The second is the same grant one
	// level up: rename(2) within a directory needs write permission on the
	// directory alone, so `puppet` owning the ssl root could move the agent's
	// certs/ aside and plant its own certs/ca.pem. That was reproduced on Linux
	// as a real `puppet` user against a root-owned certs/, not inferred.
	//
	// So the root is taken only when everything in it is already `puppet`'s.
	// Here the fixture's directories belong to the account running the suite,
	// and the check is pointed at a different one, so they read as foreign.
	It("leaves the ssl root alone when something else's directories are in it", func() {
		for _, d := range []string{"certs", "private_keys", "public_keys"} {
			Expect(os.MkdirAll(filepath.Join(sslDir, d), 0o755)).To(Succeed())
		}
		sslOwner = "nobody"

		r, calls := run("configure")
		Expect(r.ok).To(BeTrue(), "leaving the root alone must not fail the install: %s", r.output)
		Expect(chownedPaths(calls)).To(ConsistOf(filepath.Join(sslDir, "ca")),
			"the install took the ssl root over another account's directories")
		Expect(r.output).To(And(
			ContainSubstring("leaving "+sslDir+" as it is"),
			ContainSubstring("certs/ca.pem"),
		), "the operator was not told why the root was left, or what owning it would grant")
	})

	// The other half of the same test, and the case that keeps this CA's own
	// host working. Everything first-boot creates belongs to `puppet`, so on
	// a host where it has already run the root is still taken.
	It("takes the ssl root when everything in it is already puppet's", func() {
		for _, d := range []string{"certs", "private_keys"} {
			Expect(os.MkdirAll(filepath.Join(sslDir, d), 0o755)).To(Succeed())
		}
		Expect(os.Symlink("ca/ca_crl.pem", filepath.Join(sslDir, "crl.pem"))).To(Succeed())

		r, calls := run("configure")
		Expect(chownedPaths(calls)).To(ConsistOf(sslDir, filepath.Join(sslDir, "ca")))
		Expect(r.output).NotTo(ContainSubstring("leaving " + sslDir))
	})

	// A question the check cannot answer is not a yes. An account the system
	// does not know -- the case where the block above failed to create it --
	// makes find fail, and the root must then be left rather than taken.
	It("leaves the ssl root alone when it cannot tell who owns what is in it", func() {
		Expect(os.MkdirAll(filepath.Join(sslDir, "certs"), 0o755)).To(Succeed())
		sslOwner = "vx-cadno-no-such-account"

		r, calls := run("configure")
		Expect(r.ok).To(BeTrue(), "an unanswerable check must not fail the install: %s", r.output)
		Expect(chownedPaths(calls)).To(ConsistOf(filepath.Join(sslDir, "ca")),
			"the root was taken on a check that failed")
		Expect(r.output).To(ContainSubstring("could not check who owns the entries in " + sslDir))
	})

	// And it does not create them either, so the modes ensure_ssl_tree chooses
	// are still ensure_ssl_tree's to choose.
	It("creates none of the agent's directories", func() {
		_, calls := run("configure")
		Expect(chownedPaths(calls)).To(ConsistOf(sslDir, filepath.Join(sslDir, "ca")))
		for _, d := range []string{"certs", "private_keys", "public_keys"} {
			Expect(filepath.Join(sslDir, d)).NotTo(BeADirectory())
		}
	})

	It("gives the configuration file to root:puppet at 0640", func() {
		Expect(os.WriteFile(configPath, []byte("port: 8141\n"), 0o644)).To(Succeed())
		_, calls := run("configure")
		Expect(calls).To(ContainSubstring("chown --no-dereference root:puppet " + configPath))
		Expect(calls).To(ContainSubstring("chmod 0640 " + configPath))
	})

	// The case chmod cannot be made safe for: GNU chmod has no portable -h, so
	// the script refuses rather than following the link.
	It("refuses to touch the configuration file when it is a symlink", func() {
		target := filepath.Join(GinkgoT().TempDir(), "elsewhere.yaml")
		Expect(os.WriteFile(target, []byte("port: 9999\n"), 0o644)).To(Succeed())
		Expect(os.Symlink(target, configPath)).To(Succeed())

		r, calls := run("configure")
		Expect(r.ok).To(BeTrue(), "postinstall exited non-zero: %s", r.output)
		Expect(r.output).To(ContainSubstring("is a symlink"))
		Expect(calls).NotTo(ContainSubstring("chmod 0640 "+configPath),
			"chmod on a symlink changes the target's mode, which is not ours to alter")
		Expect(calls).NotTo(ContainSubstring("chown --no-dereference root:puppet " + configPath))
	})

	// Both fixups are non-fatal by design: a maintainer script that exits
	// non-zero leaves the package half-configured.
	It("warns rather than failing when the ownership fixup cannot be applied", func() {
		Expect(os.WriteFile(configPath, []byte("port: 8141\n"), 0o644)).To(Succeed())
		Expect(os.WriteFile(filepath.Join(stubBin, "chown"),
			[]byte("#!/bin/sh\nexit 1\n"), 0o755)).To(Succeed())

		r, _ := run("configure")
		Expect(r.ok).To(BeTrue(), "a failed chown must not fail the install")
		Expect(r.output).To(And(
			ContainSubstring("WARNING"),
			ContainSubstring("root:puppet"),
		))
	})

	// The branch the `|| warn` was added for, and which nothing drove. Before
	// it, a non-zero systemd-sysusers aborted the postinstall under `set -e`
	// BEFORE the ownership fixes below -- so a host where the account already
	// existed but sysusers failed for an unrelated reason (a read-only /etc in
	// an image build, an account visible through NSS but absent from
	// /etc/passwd) ended up with a configuration file the service could not
	// read, and no warning either.
	It("warns and carries on when systemd-sysusers fails", func() {
		Expect(os.WriteFile(configPath, []byte("port: 8141\n"), 0o644)).To(Succeed())
		Expect(os.WriteFile(filepath.Join(stubBin, "systemd-sysusers"),
			[]byte("#!/bin/sh\nexit 1\n"), 0o755)).To(Succeed())

		r, calls := run("configure")
		Expect(r.ok).To(BeTrue(), "a failed sysusers must not fail the install")
		// The warning this branch prints, by its own words: "WARNING" and
		// "puppet" alone are satisfied by the ownership warnings further down.
		Expect(r.output).To(ContainSubstring("systemd-sysusers could not create the `puppet` account"))
		// And it must have carried on to the ownership work, which is the
		// half that was being skipped.
		Expect(calls).To(ContainSubstring("chown --no-dereference puppet:puppet"),
			"the run stopped at the account step instead of continuing")
	})

	// The same promise on the fallback path: a host with no systemd-sysusers
	// whose groupadd and useradd both fail must still warn, exit 0 and reach
	// the ownership work, for the reasons given above.
	It("warns and carries on when groupadd and useradd fail", func() {
		Expect(os.WriteFile(configPath, []byte("port: 8141\n"), 0o644)).To(Succeed())
		Expect(os.Remove(filepath.Join(stubBin, "systemd-sysusers"))).To(Succeed())
		for _, name := range []string{"groupadd", "useradd"} {
			Expect(os.WriteFile(filepath.Join(stubBin, name),
				[]byte(fmt.Sprintf("#!/bin/sh\necho \"%s $*\" >> %s\nexit 1\n", name, log)), 0o755)).To(Succeed())
		}

		r, calls := run("configure")
		Expect(r.ok).To(BeTrue(), "a failed groupadd or useradd must not fail the install")
		// Both were attempted, so the failure is the stub's and not a branch
		// that was never taken.
		Expect(calls).To(ContainSubstring("groupadd --system puppet"))
		Expect(calls).To(ContainSubstring("useradd --system --gid puppet"))
		Expect(r.output).To(And(
			ContainSubstring("could not create the `puppet` group."),
			ContainSubstring("could not create the `puppet` account."),
		))
		Expect(calls).To(ContainSubstring("chown --no-dereference puppet:puppet"),
			"the run stopped at the account step instead of continuing")
	})

	// The account-creation fallback for hosts with no systemd-sysusers. The
	// stub set deliberately omits it so `command -v` misses and the
	// groupadd/useradd path is the one taken.
	It("falls back to groupadd and useradd where systemd-sysusers is absent", func() {
		Expect(os.Remove(filepath.Join(stubBin, "systemd-sysusers"))).To(Succeed())
		// The premise, asserted rather than assumed: with PATH holding only
		// the stub directory, removing the stub is what makes the command
		// absent. If PATH ever widens again this fails here, naming the
		// reason, instead of quietly testing the host's real systemd-sysusers.
		Expect(exec.Command("/bin/sh", "-c",
			"PATH="+stubBin+" command -v systemd-sysusers").Run()).To(HaveOccurred(),
			"systemd-sysusers is still reachable, so this spec is not exercising the fallback")

		r, calls := run("configure")
		Expect(r.ok).To(BeTrue(), "postinstall exited non-zero: %s", r.output)
		Expect(calls).NotTo(ContainSubstring("systemd-sysusers"))
		Expect(calls).To(ContainSubstring("groupadd --system puppet"))
		Expect(calls).To(ContainSubstring("useradd --system --gid puppet"))
	})

	// Idempotent: an account that already exists is left exactly as it is,
	// which matters on upgrade and on a host where OpenVox Server got there
	// first -- its account is the one we want, not one to correct.
	It("creates nothing when the account already exists", func() {
		Expect(os.Remove(filepath.Join(stubBin, "systemd-sysusers"))).To(Succeed())
		Expect(os.WriteFile(filepath.Join(stubBin, "getent"),
			[]byte("#!/bin/sh\nexit 0\n"), 0o755)).To(Succeed())

		_, calls := run("configure")
		Expect(calls).NotTo(ContainSubstring("groupadd"))
		Expect(calls).NotTo(ContainSubstring("useradd"))
	})
})

var _ = Describe("first-boot's puppet.conf certname tier", func() {
	var sslDir, binDir, stubBin, puppetConf string

	BeforeEach(func() {
		sslDir = GinkgoT().TempDir()
		binDir = GinkgoT().TempDir()
		stubBin = GinkgoT().TempDir()
		puppetConf = filepath.Join(GinkgoT().TempDir(), "puppet.conf")
		stubOpenvoxCA(binDir, true)
		// hostname answers nothing, so the only name available is whichever
		// tier is under test -- and, critically, the specs below cannot fall
		// through to this developer's own hostname.
		Expect(os.WriteFile(filepath.Join(stubBin, "hostname"),
			[]byte("#!/bin/sh\nexit 1\n"), 0o755)).To(Succeed())
	})

	resolve := func() firstBootResult {
		defs, err := firstBootDefs()
		Expect(err).NotTo(HaveOccurred())
		cmd := exec.Command("sh", "-c", defs+"\nresolve_certname\n")
		cmd.Env = append(append(os.Environ(), firstBootHostPins()...),
			"VX_CADNO_SSLDIR="+sslDir,
			"VX_CADNO_BINDIR="+binDir,
			"VX_CADNO_PUPPET_CONF="+puppetConf,
			"PATH="+stubBin+":/usr/bin:/bin",
			"VX_CADNO_CERTNAME=",
		)
		out, err := cmd.CombinedOutput()
		if err != nil {
			var exit *exec.ExitError
			if errors.As(err, &exit) {
				return firstBootResult{ok: false, output: string(out)}
			}
			Expect(err).NotTo(HaveOccurred())
		}
		return firstBootResult{ok: true, output: string(out)}
	}

	// The precedence the resolve() comment in the sibling block asserts, put to
	// the test. Neither block could: this one stubs hostname to fail on every
	// call, and that one points puppet.conf at a file that does not exist, so
	// no spec ever had BOTH tiers able to answer at once. The ordering was
	// documented in a comment and nowhere else.
	//
	// It matters on exactly the host these packages advertise. An agent-enrolled
	// machine has a certname in puppet.conf AND a resolvable FQDN, and they need
	// not agree: taking the hostname would mint under a name the estate does not
	// know this host by, and the credential the agent already holds would not
	// match what the CA serves.
	It("prefers puppet.conf's certname over a usable hostname", func() {
		Expect(os.WriteFile(puppetConf,
			[]byte("[main]\ncertname = from-puppet-conf.example.com\n"), 0o644)).To(Succeed())
		// A hostname stub that answers, and answers differently. Overwrites the
		// always-fail stub this block's BeforeEach installs.
		Expect(os.WriteFile(filepath.Join(stubBin, "hostname"),
			[]byte("#!/bin/sh\nprintf '%s\\n' from-hostname.example.com\n"), 0o755)).To(Succeed())

		r := resolve()
		Expect(r.ok).To(BeTrue())
		Expect(strings.TrimSpace(lastLine(r.output))).To(Equal("from-puppet-conf.example.com"),
			"the hostname tier answered over puppet.conf, reversing the documented order")
	})

	// And the other half of the same claim: the hostname tiers are still
	// reached when puppet.conf has nothing to say. Without this, the spec above
	// is satisfied by a resolver that ignores the hostname entirely.
	It("falls through to the hostname when puppet.conf names no certname", func() {
		Expect(os.WriteFile(puppetConf, []byte("[main]\nserver = ca.example.com\n"), 0o644)).
			To(Succeed())
		Expect(os.WriteFile(filepath.Join(stubBin, "hostname"),
			[]byte("#!/bin/sh\nprintf '%s\\n' from-hostname.example.com\n"), 0o755)).To(Succeed())

		r := resolve()
		Expect(r.ok).To(BeTrue())
		Expect(strings.TrimSpace(lastLine(r.output))).To(Equal("from-hostname.example.com"))
	})

	It("takes certname from puppet.conf when there is no explicit answer", func() {
		Expect(os.WriteFile(puppetConf,
			[]byte("[main]\ncertname = agent.example.com\nserver = puppet\n"), 0o644)).To(Succeed())
		Expect(strings.TrimSpace(lastLine(resolve().output))).To(Equal("agent.example.com"))
	})

	// Not a general INI parser: the last uncommented certname wins, which is
	// what puppet itself would resolve for any section this file can set it in.
	It("takes the last uncommented certname and ignores commented ones", func() {
		Expect(os.WriteFile(puppetConf,
			[]byte("[main]\n#certname = commented.example.com\ncertname = first.example.com\n"+
				"[agent]\ncertname = last.example.com\n"), 0o644)).To(Succeed())
		Expect(strings.TrimSpace(lastLine(resolve().output))).To(Equal("last.example.com"))
	})

	// An unsafe name from a file anything with write access can edit must not
	// be used, and must not stop provisioning either -- it falls through.
	It("ignores an unsafe certname from puppet.conf and says so", func() {
		Expect(os.WriteFile(puppetConf,
			[]byte("[main]\ncertname = ../../../etc/evil.example.com\n"), 0o644)).To(Succeed())
		r := resolve()
		Expect(r.output).To(ContainSubstring("ignoring certname"))
		Expect(strings.TrimSpace(lastLine(r.output))).To(Equal("localhost"))
	})

	It("falls through when there is no puppet.conf at all", func() {
		Expect(strings.TrimSpace(lastLine(resolve().output))).To(Equal("localhost"))
	})
})

var _ = Describe("buildPackagesInto", func() {
	// Build.Packages' orchestration on its success path: resolve the version,
	// check the inputs, loop every packaged variant, count what landed. The
	// per-variant work has its own specs; what had none was the assembly.
	It("builds every packaged variant's formats and accepts the result", func() {
		distDir := GinkgoT().TempDir()
		ver, err := releaseVersion()
		Expect(err).NotTo(HaveOccurred())

		// A tarball per packaged variant, named as build:dist writes them.
		for _, v := range packagedDistVariants() {
			stageDistTarball(distDir, ver, v)
		}

		Expect(buildPackagesInto(distDir)).To(Succeed())

		// One package per format per packaged variant, and nothing else.
		for _, ext := range packageExtensions() {
			found, err := filepath.Glob(filepath.Join(distDir, "*"+ext))
			Expect(err).NotTo(HaveOccurred())
			Expect(found).To(HaveLen(len(packagedDistVariants())), "%s packages", ext)
		}
	})

	// The FIPS variants are not packaged, and the count above would not notice
	// if they suddenly were -- it is derived from the same list.
	It("packages the non-FIPS variants only", func() {
		distDir := GinkgoT().TempDir()
		ver, err := releaseVersion()
		Expect(err).NotTo(HaveOccurred())

		// Tarballs for EVERY variant, including the FIPS pair, so that
		// packaging them would succeed if the code tried.
		for _, v := range distVariants() {
			stageDistTarball(distDir, ver, v)
		}

		Expect(buildPackagesInto(distDir)).To(Succeed())

		debs, err := filepath.Glob(filepath.Join(distDir, "*.deb"))
		Expect(err).NotTo(HaveOccurred())
		Expect(debs).To(HaveLen(2), "four tarballs were available; only the two non-FIPS may be packaged")
	})
})
var _ = Describe("verifyTagWorkflowsCold", func() {
	// Runs against the repository's real workflows: every one that can run on
	// a tag keeps setup-go cold and restores no cache (this also runs as part
	// of `mage dev:check`).
	It("finds the real tag-triggered workflows restoring no cache", func() {
		Expect(verifyTagWorkflowsCold()).To(Succeed())
	})

	const (
		tagOn    = "  push:\n    tags: [\"v*\"]\n"
		branchOn = "  push:\n    branches: [\"main\"]\n"
		coldGo   = "      - uses: actions/setup-go@abc\n        with:\n          cache: false\n"
		warmGo   = "      - uses: actions/setup-go@abc\n        with:\n          cache: true\n"
	)
	workflow := func(on, steps string) []byte {
		return []byte("on:\n" + on + "jobs:\n  build:\n    steps:\n" + steps)
	}

	// The baseline the must-fail specs below perturb, so that each of them
	// fails for its own reason rather than because the fixture was never
	// acceptable to begin with.
	It("accepts a tag-triggered workflow whose setup-go is cold", func() {
		Expect(verifyTagWorkflowsColdIn(map[string][]byte{
			"release.yml": workflow(tagOn, coldGo),
		})).To(Succeed())
	})

	Describe("rules", func() {
		// Any value but the literal false is refused. setup-go reads True as
		// warm, and an expression can evaluate to true, so a check that
		// refused only "true" would pass both; these entries pin the refusal
		// of warm values. That False is refused too is strictness, not
		// safety -- setup-go reads it as cold -- so no entry pins it.
		DescribeTable("rejects setup-go with any cache value but false",
			func(value string) {
				Expect(verifyTagWorkflowsColdIn(map[string][]byte{
					"release.yml": workflow(tagOn,
						"      - uses: actions/setup-go@abc\n        with:\n          cache: "+value+"\n"),
				})).To(MatchError(ContainSubstring(
					`release.yml job "build" step 1 (actions/setup-go) sets ` + "`cache: " + value + "`")))
			},
			Entry("true", "true"),
			Entry("True, which setup-go also reads as warm", "True"),
			Entry("an expression", "${{ inputs.cache }}"),
		)

		// The case the guard exists for: setup-go defaults to warm, so the
		// step that merely says nothing is the one that looks harmless.
		It("rejects setup-go with the cache key omitted", func() {
			Expect(verifyTagWorkflowsColdIn(map[string][]byte{
				"release.yml": workflow(tagOn, "      - uses: actions/setup-go@abc\n"),
			})).To(MatchError(ContainSubstring(
				`release.yml job "build" step 1 (actions/setup-go) has no ` + "`cache:` input")))
		})

		It("matches the action name case-insensitively, as GitHub resolves it", func() {
			Expect(verifyTagWorkflowsColdIn(map[string][]byte{
				"release.yml": workflow(tagOn, "      - uses: Actions/Setup-Go@abc\n"),
			})).To(MatchError(ContainSubstring("(Actions/Setup-Go) has no `cache:` input")))
		})

		DescribeTable("rejects an actions/cache step",
			func(uses string) {
				Expect(verifyTagWorkflowsColdIn(map[string][]byte{
					"release.yml": workflow(tagOn, coldGo+"      - uses: "+uses+"@abc\n"),
				})).To(MatchError(ContainSubstring(
					`release.yml job "build" step 2 (` + uses + `) restores or saves a cache`)))
			},
			Entry("the action itself", "actions/cache"),
			Entry("its restore sub-action", "actions/cache/restore"),
			Entry("its save sub-action", "actions/cache/save"),
		)

		DescribeTable("rejects a BuildKit cache on docker/build-push-action",
			func(key, input string) {
				Expect(verifyTagWorkflowsColdIn(map[string][]byte{
					"release.yml": workflow(tagOn, coldGo+
						"      - uses: docker/build-push-action@abc\n        with:\n          "+
						key+": type=gha\n"),
				})).To(MatchError(ContainSubstring(
					`release.yml job "build" step 2 (docker/build-push-action) sets ` + input)))
			},
			Entry("cache-from", "cache-from", "cache-from"),
			Entry("cache-to", "cache-to", "cache-to"),
			// The runner upper-cases input names into INPUT_* variables, so
			// this spelling configures the cache exactly as cache-from does.
			Entry("Cache-From, which the runner reads as cache-from", "Cache-From", "cache-from"),
		)

		It("accepts setup-go's cache input spelled in another case", func() {
			Expect(verifyTagWorkflowsColdIn(map[string][]byte{
				"release.yml": workflow(tagOn,
					"      - uses: actions/setup-go@abc\n        with:\n          Cache: false\n"),
			})).To(Succeed())
		})

		// Two spellings of one input are one input to the runner, so a cold
		// spelling beside a warm one must not read as cold.
		It("rejects setup-go's cache input set twice under different cases", func() {
			Expect(verifyTagWorkflowsColdIn(map[string][]byte{
				"release.yml": workflow(tagOn,
					"      - uses: actions/setup-go@abc\n        with:\n          cache: false\n          Cache: true\n"),
			})).To(MatchError(ContainSubstring(
				"step 1 (actions/setup-go) sets `cache:` more than once under different cases")))
		})

		// The refusal is confined to the one value the guard reads: an
		// unrelated input repeated is not this check's business.
		It("ignores another setup-go input set twice under different cases", func() {
			Expect(verifyTagWorkflowsColdIn(map[string][]byte{
				"release.yml": workflow(tagOn, "      - uses: actions/setup-go@abc\n        with:\n"+
					"          cache: false\n          go-version: '1.25'\n          Go-Version: '1.26'\n"),
			})).To(Succeed())
		})

		It("accepts docker/build-push-action with no cache inputs", func() {
			Expect(verifyTagWorkflowsColdIn(map[string][]byte{
				"release.yml": workflow(tagOn, coldGo+
					"      - uses: docker/build-push-action@abc\n        with:\n          push: true\n"),
			})).To(Succeed())
		})

		It("reports every violation across workflows, not only the first", func() {
			err := verifyTagWorkflowsColdIn(map[string][]byte{
				"helm-chart.yml": workflow(tagOn, warmGo),
				"release.yml":    workflow(tagOn, "      - uses: actions/setup-go@abc\n"),
			})
			Expect(err).To(MatchError(ContainSubstring("helm-chart.yml job")))
			Expect(err).To(MatchError(ContainSubstring("release.yml job")))
		})

		// Within one workflow: the violations sit in the job that sorts last,
		// behind a clean one, so a check that stopped at the first job or the
		// first violation would miss them. Every real setup-go step on a tag
		// sits in its workflow's first-sorting job, so nothing else pins this.
		It("reports every violation in every job of one workflow", func() {
			err := verifyTagWorkflowsColdIn(map[string][]byte{
				"release.yml": []byte("on:\n" + tagOn + "jobs:\n" +
					"  aaa:\n    steps:\n" + coldGo +
					"  zzz:\n    steps:\n" +
					"      - uses: actions/setup-go@abc\n" +
					"      - uses: actions/cache@abc\n" +
					"      - uses: docker/build-push-action@abc\n        with:\n" +
					"          cache-from: type=gha\n          cache-to: type=gha\n"),
			})
			for _, want := range []string{
				`job "zzz" step 1 (actions/setup-go) has no ` + "`cache:` input",
				`job "zzz" step 2 (actions/cache) restores or saves a cache`,
				`job "zzz" step 3 (docker/build-push-action) sets cache-from`,
				`job "zzz" step 3 (docker/build-push-action) sets cache-to`,
			} {
				Expect(err).To(MatchError(ContainSubstring(want)))
			}
		})

		// Asserted on the parse failure itself: a file that failed to parse
		// would otherwise surface as the floor's "found nothing to check",
		// which says nothing about which file is broken.
		It("reports a malformed workflow against its file name", func() {
			Expect(verifyTagWorkflowsColdIn(map[string][]byte{
				"release.yml": workflow(tagOn, coldGo),
				"nightly.yml": []byte("on: [\n"),
			})).To(MatchError(ContainSubstring("nightly.yml: yaml:")))
		})

		It("reports a push trigger that is neither empty nor a mapping", func() {
			Expect(verifyTagWorkflowsColdIn(map[string][]byte{
				"release.yml": workflow(tagOn, coldGo),
				"nightly.yml": []byte("on:\n  push: main\njobs: {}\n"),
			})).To(MatchError(ContainSubstring("nightly.yml: on.push:")))
		})
	})

	Describe("selection", func() {
		// Decoy: ci.yml keeps its warm caches on purpose, and a guard keyed on
		// anything but the trigger would trip over it.
		It("ignores a branch-only workflow with a warm cache", func() {
			Expect(verifyTagWorkflowsColdIn(map[string][]byte{
				"release.yml": workflow(tagOn, coldGo),
				"ci.yml":      workflow(branchOn, warmGo),
			})).To(Succeed())
		})

		// Decoy: no list names nightly.yml, so this fails only because the
		// trigger was read.
		It("checks a workflow that gains a tag trigger without editing any list", func() {
			Expect(verifyTagWorkflowsColdIn(map[string][]byte{
				"release.yml": workflow(tagOn, coldGo),
				"nightly.yml": workflow(branchOn+"    tags: [\"nightly-*\"]\n", warmGo),
			})).To(MatchError(ContainSubstring(`nightly.yml job "build" step 1`)))
		})

		DescribeTable("pushCanFireOnTag",
			func(src string, want bool) {
				var doc tagCacheWorkflowDoc
				Expect(yaml.Unmarshal([]byte(src), &doc)).To(Succeed())
				Expect(pushCanFireOnTag(doc.On)).To(Equal(want))
			},
			Entry("no on: at all", "jobs: {}\n", false),
			Entry("on: push, which fires for every ref", "on: push\n", true),
			Entry("on: some other event", "on: workflow_dispatch\n", false),
			Entry("a list including push", "on: [pull_request, push]\n", true),
			Entry("a list without push", "on: [pull_request]\n", false),
			Entry("a mapping without push", "on:\n  pull_request:\n", false),
			// Every real workflow lists push first; this ordering is the one
			// that pins skipping past the keys that are not push.
			Entry("push after another trigger", "on:\n  workflow_dispatch:\n"+tagOn, true),
			Entry("push with no value", "on:\n  push:\n", true),
			Entry("push filtered only by paths", "on:\n  push:\n    paths: [\"charts/**\"]\n", true),
			Entry("push filtered by tags", "on:\n"+tagOn, true),
			// Paired with branches, as the real workflows are: a tag filter
			// alone would be selected by the no-branch-filter rule anyway,
			// so these are the entries that pin the tag filters themselves.
			Entry("push filtered by branches and tags", "on:\n"+branchOn+"    tags: [\"v*\"]\n", true),
			Entry("push filtered by branches and tags-ignore",
				"on:\n"+branchOn+"    tags-ignore: [\"v*\"]\n", true),
			Entry("push filtered by branches only", "on:\n"+branchOn, false),
			Entry("push filtered by branches-ignore only",
				"on:\n  push:\n    branches-ignore: [\"main\"]\n", false),
		)
	})

	// Without a floor, a selection that silently matched nothing would read
	// as a clean bill of health.
	Describe("floor", func() {
		It("rejects an empty set of workflows", func() {
			Expect(verifyTagWorkflowsColdIn(map[string][]byte{})).To(MatchError(
				ContainSubstring("no workflow has a push trigger that can fire on a tag")))
		})

		It("rejects a set in which no workflow runs on a tag", func() {
			Expect(verifyTagWorkflowsColdIn(map[string][]byte{
				"ci.yml": workflow(branchOn, coldGo),
			})).To(MatchError(ContainSubstring("no workflow has a push trigger that can fire on a tag")))
		})

		It("rejects tag-triggered workflows with no setup-go step among them", func() {
			Expect(verifyTagWorkflowsColdIn(map[string][]byte{
				"release.yml": workflow(tagOn, "      - run: make\n"),
			})).To(MatchError(ContainSubstring(
				"the tag-triggered workflows (release.yml) have no actions/setup-go step")))
		})

		// The floor counts across the set: a later workflow with no setup-go
		// step must not reset the count an earlier one contributed. The real
		// tree cannot pin this, since its last-sorting tag workflow uses
		// setup-go.
		It("counts setup-go steps across every tag-triggered workflow", func() {
			Expect(verifyTagWorkflowsColdIn(map[string][]byte{
				"a.yml": workflow(tagOn, coldGo),
				"b.yml": workflow(tagOn, "      - run: make\n"),
			})).To(Succeed())
		})
	})

	Describe("readWorkflowSources", func() {
		It("reads both workflow extensions and nothing else", func() {
			dir := GinkgoT().TempDir()
			for _, name := range []string{"a.yml", "b.yaml", "README.md"} {
				Expect(os.WriteFile(filepath.Join(dir, name), []byte("on: push\n"), 0o644)).To(Succeed())
			}
			Expect(os.Mkdir(filepath.Join(dir, "sub.yml"), 0o755)).To(Succeed())
			sources, err := readWorkflowSources(dir)
			Expect(err).NotTo(HaveOccurred())
			Expect(sources).To(HaveLen(2))
			Expect(sources).To(HaveKeyWithValue("a.yml", []byte("on: push\n")))
			Expect(sources).To(HaveKey("b.yaml"))
		})
	})
})

var _ = Describe("verifyCheckoutCredentials", func() {
	// Against the repository's real workflows (this also runs as part of
	// `mage dev:check`).
	It("finds every real checkout dropping its credentials", func() {
		Expect(verifyCheckoutCredentials()).To(Succeed())
	})

	const dropped = "      - uses: actions/checkout@abc\n        with:\n          persist-credentials: false\n"
	workflow := func(steps string) []byte {
		return []byte("on: pull_request\njobs:\n  build:\n    steps:\n" + steps)
	}

	// The baseline the must-fail specs below perturb.
	It("accepts a checkout that sets persist-credentials: false", func() {
		Expect(verifyCheckoutCredentialsIn(map[string][]byte{"ci.yml": workflow(dropped)})).To(Succeed())
	})

	// The case the guard exists for: checkout defaults to persisting, so the
	// step that says nothing is the one that looks harmless.
	It("rejects a checkout with the input omitted", func() {
		Expect(verifyCheckoutCredentialsIn(map[string][]byte{
			"ci.yml": workflow("      - uses: actions/checkout@abc\n"),
		})).To(MatchError(ContainSubstring(
			`ci.yml job "build" step 1 (actions/checkout) has no ` + "`persist-credentials:` input")))
	})

	It("rejects a checkout with other inputs but not this one", func() {
		Expect(verifyCheckoutCredentialsIn(map[string][]byte{
			"ci.yml": workflow("      - uses: actions/checkout@abc\n        with:\n          fetch-depth: 0\n"),
		})).To(MatchError(ContainSubstring("has no `persist-credentials:` input")))
	})

	// Any value but the literal false is refused: checkout reads True as
	// true, and an expression can evaluate to true.
	DescribeTable("rejects any persist-credentials value but false",
		func(value string) {
			Expect(verifyCheckoutCredentialsIn(map[string][]byte{
				"ci.yml": workflow("      - uses: actions/checkout@abc\n        with:\n" +
					"          persist-credentials: " + value + "\n"),
			})).To(MatchError(ContainSubstring(
				`ci.yml job "build" step 1 (actions/checkout) sets ` + "`persist-credentials: " + value + "`")))
		},
		Entry("true", "true"),
		Entry("True", "True"),
		Entry("an expression", "${{ inputs.persist }}"),
	)

	It("matches the action name case-insensitively, as GitHub resolves it", func() {
		Expect(verifyCheckoutCredentialsIn(map[string][]byte{
			"ci.yml": workflow("      - uses: Actions/Checkout@abc\n"),
		})).To(MatchError(ContainSubstring("(Actions/Checkout) has no `persist-credentials:` input")))
	})

	It("accepts the input spelled in another case", func() {
		Expect(verifyCheckoutCredentialsIn(map[string][]byte{
			"ci.yml": workflow("      - uses: actions/checkout@abc\n        with:\n          Persist-Credentials: false\n"),
		})).To(Succeed())
	})

	// Two spellings of one input are one input to the runner, so a false
	// spelling beside a true one must not read as false.
	It("rejects the input set twice under different cases", func() {
		Expect(verifyCheckoutCredentialsIn(map[string][]byte{
			"ci.yml": workflow("      - uses: actions/checkout@abc\n        with:\n" +
				"          persist-credentials: false\n          Persist-Credentials: true\n"),
		})).To(MatchError(ContainSubstring("sets `persist-credentials:` more than once")))
	})

	// The violation sits in the job and file that sort last, behind clean
	// ones, so a check that stopped at the first job, file or violation would
	// miss it.
	It("reports every violation in every job of every workflow", func() {
		err := verifyCheckoutCredentialsIn(map[string][]byte{
			"a.yml": workflow(dropped),
			"z.yml": []byte("on: push\njobs:\n" +
				"  aaa:\n    steps:\n" + dropped +
				"  zzz:\n    steps:\n" + dropped +
				"      - uses: actions/checkout@abc\n" +
				"      - uses: actions/checkout@abc\n" +
				"        with:\n          persist-credentials: true\n"),
		})
		Expect(err).To(MatchError(ContainSubstring(`z.yml job "zzz" step 2 (actions/checkout) has no`)))
		Expect(err).To(MatchError(ContainSubstring(`z.yml job "zzz" step 3 (actions/checkout) sets`)))
	})

	It("ignores steps that are not actions/checkout", func() {
		Expect(verifyCheckoutCredentialsIn(map[string][]byte{
			"ci.yml": workflow(dropped + "      - uses: actions/setup-go@abc\n      - run: true\n"),
		})).To(Succeed())
	})

	It("reports a malformed workflow against its file name", func() {
		Expect(verifyCheckoutCredentialsIn(map[string][]byte{
			"ci.yml":     workflow(dropped),
			"broken.yml": []byte("jobs: [\n"),
		})).To(MatchError(HavePrefix("broken.yml: ")))
	})

	// The floor: a set with no checkout at all, which a parsing regression
	// would also produce, must not pass.
	It("refuses a set with no checkout step at all", func() {
		Expect(verifyCheckoutCredentialsIn(map[string][]byte{
			"ci.yml": workflow("      - uses: actions/setup-go@abc\n"),
		})).To(MatchError(ContainSubstring("no actions/checkout step was found")))
	})
})

var _ = Describe("verifyAggregateJobs", func() {
	// Against the real ci.yml and container-images.yml (this also runs as part
	// of `mage dev:check`).
	It("finds the real aggregates intact", func() {
		Expect(verifyAggregateJobs()).To(Succeed())
	})

	// Every failure spec below mutates one of these, so they are asserted to
	// pass first: a fixture that already failed would let every spec pass for
	// the wrong reason.
	goodCI := `
on:
  push:
    branches: ["main"]
  pull_request:
jobs:
  check:
    steps:
      - run: "true"
  unit:
    steps:
      - run: "true"
  ci:
    name: CI success
    if: always()
    needs:
      - check
      - unit
    steps:
      - uses: re-actors/alls-green@b5b5b37504aa4183270bd3d855c52a67f212be35 # v1.3.0
        with:
          jobs: ${{ toJSON(needs) }}
  downstream:
    needs:
      - ci
    steps:
      - run: "true"
`
	goodImages := `
on:
  push:
    branches: [main]
    tags: ["v*"]
  pull_request:
    types: [opened, synchronize, reopened]
jobs:
  setup:
    steps:
      - run: "true"
  build:
    needs: setup
    steps:
      - uses: docker/build-push-action@0000000000000000000000000000000000000000
        with:
          push: true
  merge:
    needs:
      - setup
      - build
    steps:
      - run: "true"
  aggregate:
    name: Container images success
    if: always()
    needs: [setup, build, merge]
    steps:
      - uses: re-actors/alls-green@b5b5b37504aa4183270bd3d855c52a67f212be35 # v1.3.0
        with:
          allowed-skips: ${{ needs.setup.outputs.push != 'true' && 'merge' || '' }}
          jobs: ${{ toJSON(needs) }}
`
	sources := func(ci, images string) map[string][]byte {
		return map[string][]byte{"ci.yml": []byte(ci), "container-images.yml": []byte(images)}
	}
	// mutate replaces exactly one occurrence, so a fixture edit that stops
	// matching fails the spec instead of silently testing the good fixture.
	mutate := func(src, old, replacement string) string {
		GinkgoHelper()
		Expect(strings.Count(src, old)).To(Equal(1), "mutation anchor %q must occur exactly once", old)
		return strings.Replace(src, old, replacement, 1)
	}

	It("accepts the good fixtures", func() {
		Expect(verifyAggregateJobsIn(sources(goodCI, goodImages))).To(Succeed())
	})

	It("checks container-images.yml, not only ci.yml", func() {
		bad := mutate(goodImages, "name: Container images success", "name: Images OK")
		Expect(verifyAggregateJobsIn(sources(goodCI, bad))).To(MatchError(
			ContainSubstring(`container-images.yml job "aggregate" is named "Images OK"`)))
	})

	It("reports a workflow whose source was not supplied", func() {
		Expect(verifyAggregateJobsIn(map[string][]byte{"ci.yml": []byte(goodCI)})).To(MatchError(
			ContainSubstring("no source supplied for container-images.yml")))
	})

	It("reports a workflow it cannot parse", func() {
		Expect(verifyAggregateJobsIn(sources(goodCI, "on: [\n"))).To(MatchError(
			ContainSubstring("container-images.yml: yaml:")))
	})

	It("rejects a workflow with no aggregate job", func() {
		bad := mutate(goodImages, "  aggregate:\n", "  fan-in:\n")
		Expect(verifyAggregateJobsIn(sources(goodCI, bad))).To(MatchError(
			ContainSubstring(`container-images.yml has no job "aggregate"`)))
	})

	DescribeTable("the aggregate's condition",
		func(cond string, ok bool) {
			src := mutate(goodCI, "    if: always()\n", cond)
			err := verifyAggregateJobsIn(sources(src, goodImages))
			if ok {
				Expect(err).NotTo(HaveOccurred())
			} else {
				Expect(err).To(MatchError(ContainSubstring(`ci.yml job "ci" has condition`)))
			}
		},
		Entry("accepts always() in an expression", "    if: ${{ always() }}\n", true),
		// The likeliest "tidy-up", and the one that fails open: a cancelled
		// run then skips the aggregate, and a skipped check passes.
		Entry("rejects !cancelled()", "    if: \"!cancelled()\"\n", false),
		Entry("rejects success()", "    if: success()\n", false),
		Entry("rejects no condition", "", false),
	)

	It("rejects an aggregate that does not decide through alls-green", func() {
		bad := mutate(goodCI, "re-actors/alls-green@", "someone/else@")
		Expect(verifyAggregateJobsIn(sources(bad, goodImages))).To(MatchError(
			ContainSubstring(`ci.yml job "ci" has no re-actors/alls-green step`)))
	})

	It("rejects alls-green fed something other than the whole needs context", func() {
		bad := mutate(goodImages, "jobs: ${{ toJSON(needs) }}", "jobs: ${{ toJSON(needs.build) }}")
		Expect(verifyAggregateJobsIn(sources(goodCI, bad))).To(MatchError(
			ContainSubstring(`container-images.yml job "aggregate" step 1 (re-actors/alls-green) has jobs`)))
	})

	// Each of these leaves the alls-green step in place and the build red,
	// while the check passes: the decision is skipped, or its failure is
	// swallowed, or it is told some failures do not count.
	Describe("whether the decision can fail the job", func() {
		const step = "      - uses: re-actors/alls-green@b5b5b37504aa4183270bd3d855c52a67f212be35 # v1.3.0\n"

		DescribeTable("the step's own options",
			func(extra, want string) {
				src := mutate(goodCI, step, step+extra)
				err := verifyAggregateJobsIn(sources(src, goodImages))
				if want == "" {
					Expect(err).NotTo(HaveOccurred())
				} else {
					Expect(err).To(MatchError(ContainSubstring(want)))
				}
			},
			Entry("accepts if: always()", "        if: always()\n", ""),
			Entry("accepts continue-on-error: false", "        continue-on-error: false\n", ""),
			Entry("rejects a condition that skips it on PRs", "        if: github.event_name == 'push'\n",
				`ci.yml job "ci" step 1 (re-actors/alls-green) has condition`),
			Entry("rejects continue-on-error: true", "        continue-on-error: true\n",
				`ci.yml job "ci" step 1 (re-actors/alls-green) sets continue-on-error`),
			// An expression may evaluate true, so only a literal false is safe.
			Entry("rejects continue-on-error as an expression",
				"        continue-on-error: ${{ github.event_name == 'pull_request' }}\n",
				`ci.yml job "ci" step 1 (re-actors/alls-green) sets continue-on-error`),
		)

		It("rejects continue-on-error on the aggregate job", func() {
			src := mutate(goodCI, "    if: always()\n", "    if: always()\n    continue-on-error: true\n")
			Expect(verifyAggregateJobsIn(sources(src, goodImages))).To(MatchError(
				ContainSubstring(`ci.yml job "ci" sets continue-on-error`)))
		})

		// Which spelling the runner reads is not knowable here, so the guard
		// must not pick one and pass on it.
		It("rejects the jobs input spelt twice", func() {
			src := mutate(goodCI, "          jobs: ${{ toJSON(needs) }}\n",
				"          jobs: ${{ toJSON(needs) }}\n          Jobs: ${{ toJSON(needs.check) }}\n")
			Expect(verifyAggregateJobsIn(sources(src, goodImages))).To(MatchError(
				ContainSubstring(`spells input "jobs" more than once`)))
		})

		It("rejects allowed-failures", func() {
			src := mutate(goodCI, "          jobs: ${{ toJSON(needs) }}\n",
				"          allowed-failures: unit\n          jobs: ${{ toJSON(needs) }}\n")
			Expect(verifyAggregateJobsIn(sources(src, goodImages))).To(MatchError(
				ContainSubstring(`ci.yml job "ci" step 1 (re-actors/alls-green) allows failures ("unit")`)))
		})

		It("accepts allowed-failures written as alls-green's empty default", func() {
			src := mutate(goodCI, "          jobs: ${{ toJSON(needs) }}\n",
				"          allowed-failures: '[]'\n          jobs: ${{ toJSON(needs) }}\n")
			Expect(verifyAggregateJobsIn(sources(src, goodImages))).To(Succeed())
		})

		DescribeTable("allowed-skips",
			func(ci, images, want string) {
				err := verifyAggregateJobsIn(sources(ci, images))
				Expect(err).To(MatchError(ContainSubstring(want)))
			},
			Entry("rejects any on ci.yml",
				strings.Replace(goodCI, "          jobs:", "          allowed-skips: unit\n          jobs:", 1), goodImages,
				`ci.yml job "ci" step 1 (re-actors/alls-green) has allowed-skips "unit"`),
			Entry("rejects merge allowed to skip unconditionally", goodCI,
				strings.Replace(goodImages,
					"allowed-skips: ${{ needs.setup.outputs.push != 'true' && 'merge' || '' }}", "allowed-skips: merge", 1),
				`container-images.yml job "aggregate" step 1 (re-actors/alls-green) has allowed-skips "merge"`),
			Entry("rejects a widened list", goodCI,
				strings.Replace(goodImages, "&& 'merge' ||", "&& 'merge,build' ||", 1),
				`container-images.yml job "aggregate" step 1 (re-actors/alls-green) has allowed-skips`),
			Entry("rejects the pinned value missing", goodCI,
				strings.Replace(goodImages,
					"          allowed-skips: ${{ needs.setup.outputs.push != 'true' && 'merge' || '' }}\n", "", 1),
				`container-images.yml job "aggregate" step 1 (re-actors/alls-green) has allowed-skips ""`),
		)
	})

	// A needed job that calls a reusable workflow has no steps of its own, so
	// what decides the check is in the called file. packages.yml is the case.
	Describe("a needed job that calls a reusable workflow", func() {
		callingCI := mutate(goodCI, "      - unit\n    steps:", "      - unit\n      - packages\n    steps:")
		callingCI = mutate(callingCI, "  ci:\n", "  packages:\n    uses: ./.github/workflows/packages.yml\n  ci:\n")
		goodCalled := `
on:
  workflow_call:
jobs:
  build:
    steps:
      - run: "true"
  install:
    needs: build
    steps:
      - run: "true"
`
		withCalled := func(ci, called string) map[string][]byte {
			src := sources(ci, goodImages)
			src["packages.yml"] = []byte(called)
			return src
		}

		It("accepts the good fixture", func() {
			Expect(verifyAggregateJobsIn(withCalled(callingCI, goodCalled))).To(Succeed())
		})

		It("rejects continue-on-error on a job in the called workflow", func() {
			bad := mutate(goodCalled, "    needs: build\n", "    needs: build\n    continue-on-error: true\n")
			Expect(verifyAggregateJobsIn(withCalled(callingCI, bad))).To(MatchError(ContainSubstring(
				`packages.yml job "install" sets continue-on-error, so its failure reaches "CI success" through ci.yml job "packages"`)))
		})

		DescribeTable("a condition on a job in the called workflow",
			func(cond string, ok bool) {
				src := mutate(goodCalled, "    needs: build\n", "    needs: build\n"+cond)
				err := verifyAggregateJobsIn(withCalled(callingCI, src))
				if ok {
					Expect(err).NotTo(HaveOccurred())
				} else {
					Expect(err).To(MatchError(ContainSubstring(`packages.yml job "install" has condition`)))
				}
			},
			Entry("accepts always()", "    if: always()\n", true),
			// Skipped on pull requests, which is where it was meant to gate.
			Entry("rejects one that can skip it", "    if: github.event_name == 'push'\n", false),
		)

		It("follows a call the called workflow makes in turn", func() {
			nested := mutate(goodCalled, "  install:\n    needs: build\n    steps:\n      - run: \"true\"\n",
				"  install:\n    needs: build\n    uses: ./.github/workflows/inner.yml\n")
			src := withCalled(callingCI, nested)
			src["inner.yml"] = []byte("on:\n  workflow_call:\njobs:\n  leg:\n    continue-on-error: true\n    steps:\n      - run: \"true\"\n")
			Expect(verifyAggregateJobsIn(src)).To(MatchError(ContainSubstring(`inner.yml job "leg" sets continue-on-error`)))
		})

		// Its source is not in this repository, so there is nothing to open:
		// following it would report a workflow it could never have been given.
		It("does not follow a call to another repository's workflow", func() {
			remote := mutate(callingCI, "uses: ./.github/workflows/packages.yml",
				"uses: octo-org/shared/.github/workflows/packages.yml@v1")
			Expect(verifyAggregateJobsIn(sources(remote, goodImages))).To(Succeed())
		})

		// Without the seen set this recurses until the stack runs out, which
		// takes `mage dev:check` down with it rather than failing a check.
		It("terminates on workflows that call each other", func() {
			looped := mutate(goodCalled, "  install:\n    needs: build\n    steps:\n      - run: \"true\"\n",
				"  install:\n    needs: build\n    uses: ./.github/workflows/inner.yml\n")
			src := withCalled(callingCI, looped)
			src["inner.yml"] = []byte("on:\n  workflow_call:\njobs:\n  back:\n    uses: ./.github/workflows/packages.yml\n")
			Expect(verifyAggregateJobsIn(src)).To(Succeed())
		})

		It("reports a called workflow it cannot parse", func() {
			Expect(verifyAggregateJobsIn(withCalled(callingCI, "on: [\n"))).To(MatchError(ContainSubstring(
				`packages.yml, called by ci.yml job "packages": yaml:`)))
		})

		It("reports a called workflow it was not given", func() {
			Expect(verifyAggregateJobsIn(sources(callingCI, goodImages))).To(MatchError(ContainSubstring(
				`ci.yml job "packages" calls ./.github/workflows/packages.yml, which is not among the workflows read`)))
		})
	})

	It("names a job the aggregate does not need", func() {
		bad := mutate(goodImages, "needs: [setup, build, merge]", "needs: [setup, merge]")
		Expect(verifyAggregateJobsIn(sources(goodCI, bad))).To(MatchError(
			ContainSubstring(`container-images.yml job "aggregate" does not need job "build"`)))
	})

	// Fails closed rather than passing: a needs it cannot read is reported.
	It("reports a needs it cannot read", func() {
		bad := mutate(goodImages, "needs: [setup, build, merge]", "needs: {setup: build}")
		Expect(verifyAggregateJobsIn(sources(goodCI, bad))).To(MatchError(
			ContainSubstring(`container-images.yml job "aggregate": needs:`)))
	})

	// The pin is text to the guard; tying it to needs catches a rename that
	// would otherwise leave it naming nothing.
	It("rejects an allowed skip naming a job the aggregate does not need", func() {
		bad := mutate(goodImages, "  merge:\n", "  publish:\n")
		bad = mutate(bad, "needs: [setup, build, merge]", "needs: [setup, build, publish]")
		Expect(verifyAggregateJobsIn(sources(goodCI, bad))).To(MatchError(
			ContainSubstring(`container-images.yml job "aggregate" allows job "merge" to skip but does not need it`)))
	})

	DescribeTable("continue-on-error on a needed job",
		func(option, want string) {
			src := mutate(goodImages, "  build:\n    needs: setup\n", "  build:\n    needs: setup\n"+option)
			err := verifyAggregateJobsIn(sources(goodCI, src))
			if want == "" {
				Expect(err).NotTo(HaveOccurred())
			} else {
				Expect(err).To(MatchError(ContainSubstring(want)))
			}
		},
		Entry("rejects true", "    continue-on-error: true\n",
			`container-images.yml job "build" sets continue-on-error`),
		Entry("rejects an expression", "    continue-on-error: ${{ matrix.experimental }}\n",
			`container-images.yml job "build" sets continue-on-error`),
		Entry("accepts false", "    continue-on-error: false\n", ""),
	)

	// ci.yml's coverage summary does this, and it hides nothing.
	It("accepts continue-on-error on a needed job's step", func() {
		src := mutate(goodCI, "  unit:\n    steps:\n      - run: \"true\"\n",
			"  unit:\n    steps:\n      - run: \"true\"\n        continue-on-error: true\n")
		Expect(verifyAggregateJobsIn(sources(src, goodImages))).To(Succeed())
	})

	It("rejects a needs entry that names no job", func() {
		bad := mutate(goodImages, "needs: [setup, build, merge]", "needs: [setup, build, merge, departed]")
		Expect(verifyAggregateJobsIn(sources(goodCI, bad))).To(MatchError(
			ContainSubstring(`container-images.yml job "aggregate" needs job "departed", which container-images.yml does not define`)))
	})

	// Absorbed from verifyCIGate's specs. downstream runs once the gate has
	// decided, so the gate must never need it; the good fixtures pass because
	// downstream's own edge to the gate exempts it. Without that edge it is
	// just another job, and the remedy is to restore the edge.
	It("asks for a downstream job only once it loses its edge to the gate", func() {
		src := mutate(goodCI, "  downstream:\n    needs:\n      - ci\n", "  downstream:\n")
		Expect(verifyAggregateJobsIn(sources(src, goodImages))).To(MatchError(
			ContainSubstring(`ci.yml job "ci" does not need job "downstream"`)))
	})

	It("rejects an aggregate that needs nothing", func() {
		bad := mutate(goodImages, "    needs: [setup, build, merge]\n", "")
		Expect(verifyAggregateJobsIn(sources(goodCI, bad))).To(MatchError(
			ContainSubstring(`container-images.yml job "aggregate" needs no jobs`)))
	})

	It("accepts needs written as a bare string", func() {
		src := mutate(goodCI, "  unit:\n    steps:\n      - run: \"true\"\n", "")
		src = mutate(src, "    needs:\n      - check\n      - unit\n", "    needs: check\n")
		Expect(verifyAggregateJobsIn(sources(src, goodImages))).To(Succeed())
	})

	// downstream needs ci, so it cannot be in ci's needs; the exemption is
	// derived from the graph rather than listed, and reaches jobs downstream
	// of it as well.
	It("exempts jobs that depend on the aggregate, transitively", func() {
		src := goodCI + "  notify:\n    needs: downstream\n    steps:\n      - run: \"true\"\n"
		Expect(verifyAggregateJobsIn(sources(src, goodImages))).To(Succeed())
	})

	// GitHub refuses a cyclic graph, but the guard reads whatever the file
	// says. Without its bound the walk recurses until the stack overflows,
	// which crashes the whole test binary rather than failing this spec.
	It("terminates on a cyclic needs graph", func() {
		src := goodCI + "  x:\n    needs: y\n    steps:\n      - run: \"true\"\n" +
			"  y:\n    needs: x\n    steps:\n      - run: \"true\"\n"
		Expect(verifyAggregateJobsIn(sources(src, goodImages))).To(MatchError(
			ContainSubstring(`ci.yml job "ci" does not need job "x"`)))
	})

	// The walk's memo is per job. Shared across jobs, the first dependant
	// marks downstream seen and the second is then reported as missing.
	It("exempts every dependant, not only the first one walked", func() {
		src := goodCI + "  announce:\n    needs: downstream\n    steps:\n      - run: \"true\"\n" +
			"  notify:\n    needs: downstream\n    steps:\n      - run: \"true\"\n"
		Expect(verifyAggregateJobsIn(sources(src, goodImages))).To(Succeed())
	})

	DescribeTable("the pull_request trigger",
		func(trigger, want string) {
			src := mutate(goodImages, "  pull_request:\n    types: [opened, synchronize, reopened]\n", trigger)
			err := verifyAggregateJobsIn(sources(goodCI, src))
			if want == "" {
				Expect(err).NotTo(HaveOccurred())
			} else {
				Expect(err).To(MatchError(ContainSubstring(want)))
			}
		},
		Entry("accepts an unset types list", "  pull_request:\n", ""),
		Entry("accepts extra types", "  pull_request:\n    types: [opened, synchronize, reopened, edited]\n", ""),
		Entry("rejects a missing trigger", "", "container-images.yml declares no pull_request trigger"),
		Entry("rejects a branch filter", "  pull_request:\n    branches: [main]\n",
			"container-images.yml filters pull_request by branches"),
		Entry("rejects a branches-ignore filter", "  pull_request:\n    branches-ignore: [wip/**]\n",
			"container-images.yml filters pull_request by branches-ignore"),
		Entry("rejects a path filter", "  pull_request:\n    paths: [Dockerfile]\n",
			"container-images.yml filters pull_request by paths"),
		Entry("rejects a paths-ignore filter", "  pull_request:\n    paths-ignore: [docs/**]\n",
			"container-images.yml filters pull_request by paths-ignore"),
		Entry("rejects types without opened", "  pull_request:\n    types: [synchronize, reopened]\n",
			`container-images.yml's pull_request types omit "opened"`),
		Entry("rejects types without synchronize", "  pull_request:\n    types: [opened, reopened]\n",
			`container-images.yml's pull_request types omit "synchronize"`),
		Entry("rejects types without reopened", "  pull_request:\n    types: [opened, synchronize]\n",
			`container-images.yml's pull_request types omit "reopened"`),
		Entry("reports a trigger it cannot read", "  pull_request: [main]\n",
			"container-images.yml: on.pull_request:"),
	)

	It("reports every filter on one trigger, not only the first", func() {
		src := mutate(goodImages, "    types: [opened, synchronize, reopened]\n",
			"    branches: [main]\n    paths: [Dockerfile]\n")
		err := verifyAggregateJobsIn(sources(goodCI, src))
		Expect(err).To(MatchError(ContainSubstring("filters pull_request by branches")))
		Expect(err).To(MatchError(ContainSubstring("filters pull_request by paths")))
	})

	// Valid GitHub, but not a form this reads; reported rather than passed.
	It("reports an on: it cannot read", func() {
		src := mutate(goodImages, "on:\n  push:\n    branches: [main]\n    tags: [\"v*\"]\n  pull_request:\n"+
			"    types: [opened, synchronize, reopened]\n", "on: [push, pull_request]\n")
		Expect(verifyAggregateJobsIn(sources(goodCI, src))).To(MatchError(
			ContainSubstring("container-images.yml: yaml: unmarshal errors")))
	})

	Describe("the required names", func() {
		// The needs rule exempts a dependant of the aggregate, so a copied
		// block there is exactly where a duplicate name would go unnoticed.
		It("rejects a dependant that reuses the aggregate's name", func() {
			src := goodCI + "  notify:\n    name: CI success\n    needs: ci\n    steps:\n      - run: \"true\"\n"
			Expect(verifyAggregateJobsIn(sources(src, goodImages))).To(MatchError(
				ContainSubstring(`ci.yml job "notify" is also named "CI success"`)))
		})

		// A third workflow, unparseable by the aggregate rules (list-form
		// on:), still has its job names read.
		It("rejects the name reused in another workflow", func() {
			srcs := sources(goodCI, goodImages)
			srcs["other.yml"] = []byte("on: [push, pull_request]\njobs:\n  images:\n    name: Container images success\n")
			Expect(verifyAggregateJobsIn(srcs)).To(MatchError(
				ContainSubstring(`other.yml job "images" is also named "Container images success"`)))
		})

		It("ignores a workflow that names neither check", func() {
			srcs := sources(goodCI, goodImages)
			srcs["other.yml"] = []byte("on: push\njobs:\n  lint:\n    name: Lint\n")
			Expect(verifyAggregateJobsIn(srcs)).To(Succeed())
		})
	})

	It("reports every violation, not only the first", func() {
		badCI := mutate(goodCI, "name: CI success", "name: CI")
		badCI = mutate(badCI, "    if: always()\n", "")
		badImages := mutate(goodImages, "needs: [setup, build, merge]", "needs: [setup, merge]")
		err := verifyAggregateJobsIn(sources(badCI, badImages))
		Expect(err).To(MatchError(ContainSubstring(`ci.yml job "ci" is named "CI"`)))
		Expect(err).To(MatchError(ContainSubstring(`ci.yml job "ci" has condition`)))
		Expect(err).To(MatchError(ContainSubstring(`does not need job "build"`)))
	})
})

// The packaged service finds its configuration only because four things name
// the same file: the server's built-in default (cmd/vx-cadno's
// defaultConfigFile, used by every subcommand that resolves a config), the
// path the packages install config.yaml to, and the default first-boot and
// postinstall fall back to. The unit passes no --config, so a disagreement
// leaves the service starting on built-in defaults, or provisioning checking a
// file nothing reads -- with every other suite green, because each of the four
// is otherwise pinned only by a literal of its own.
//
// Read as text rather than run, so nothing here touches the host's real /etc.
var _ = Describe("the packaged configuration path", func() {
	var want string

	BeforeEach(func() {
		src, err := os.ReadFile(filepath.Join("cmd", "vx-cadno", "config.go"))
		Expect(err).NotTo(HaveOccurred())
		m := regexp.MustCompile(`(?m)^const defaultConfigFile = "([^"]+)"$`).FindAllStringSubmatch(string(src), -1)
		Expect(m).To(HaveLen(1), "cmd/vx-cadno/config.go must declare defaultConfigFile exactly once")
		want = m[0][1]
		Expect(want).To(HavePrefix("/"), "defaultConfigFile is not an absolute path")
	})

	// A floor as well as an equality: a new subcommand that spelt the path out
	// again would agree today and drift tomorrow, unseen by the checks below.
	It("is spelt out once in the server's source, as defaultConfigFile", func() {
		files, err := filepath.Glob(filepath.Join("cmd", "vx-cadno", "*.go"))
		Expect(err).NotTo(HaveOccurred())
		// The bare path, not the quoted literal: a help string that spelt it out
		// again inside longer text would otherwise not count.
		literal := want
		count := 0
		for _, f := range files {
			if strings.HasSuffix(f, "_test.go") {
				continue
			}
			src, err := os.ReadFile(f)
			Expect(err).NotTo(HaveOccurred())
			count += strings.Count(string(src), literal)
		}
		Expect(count).To(Equal(1), "%s appears %d times in cmd/vx-cadno; every other use should name defaultConfigFile", literal, count)
	})

	// The same floor for the variable that overrides it. Specs pin and clear
	// the variable through configEnvVar; a subcommand that spelt the name out
	// again would survive a rename of it with every such pin left guarding a
	// name the server no longer reads.
	It("names its environment variable once in the server's source, as configEnvVar", func() {
		src, err := os.ReadFile(filepath.Join("cmd", "vx-cadno", "config.go"))
		Expect(err).NotTo(HaveOccurred())
		m := regexp.MustCompile(`(?m)^const configEnvVar = ("[A-Z0-9_]+")$`).FindAllStringSubmatch(string(src), -1)
		Expect(m).To(HaveLen(1), "cmd/vx-cadno/config.go must declare configEnvVar exactly once")
		literal := m[0][1]
		files, err := filepath.Glob(filepath.Join("cmd", "vx-cadno", "*.go"))
		Expect(err).NotTo(HaveOccurred())
		count := 0
		for _, f := range files {
			if strings.HasSuffix(f, "_test.go") {
				continue
			}
			src, err := os.ReadFile(f)
			Expect(err).NotTo(HaveOccurred())
			count += strings.Count(string(src), literal)
		}
		Expect(count).To(Equal(1), "%s appears %d times in cmd/vx-cadno; every other use should name configEnvVar", literal, count)
	})

	// vx-cadno-ctl's own default is not installed by the packages, so nothing
	// has to agree with it byte for byte, but it lives beside the server's and
	// was spelt out twice in the CLI's source. Pinning the directory against
	// the server's catches the half-renamed state the two literals allowed.
	It("has the CLI's default beside it, spelt out once as defaultCtlConfigFile", func() {
		src, err := os.ReadFile(filepath.Join("cmd", "vx-cadno-ctl", "config.go"))
		Expect(err).NotTo(HaveOccurred())
		m := regexp.MustCompile(`(?m)^const defaultCtlConfigFile = "([^"]+)"$`).FindAllStringSubmatch(string(src), -1)
		Expect(m).To(HaveLen(1), "cmd/vx-cadno-ctl/config.go must declare defaultCtlConfigFile exactly once")
		ctl := m[0][1]
		Expect(filepath.Dir(ctl)).To(Equal(filepath.Dir(want)), "the CLI's default config is not beside the server's")
		files, err := filepath.Glob(filepath.Join("cmd", "vx-cadno-ctl", "*.go"))
		Expect(err).NotTo(HaveOccurred())
		literal := ctl
		count := 0
		for _, f := range files {
			if strings.HasSuffix(f, "_test.go") {
				continue
			}
			src, err := os.ReadFile(f)
			Expect(err).NotTo(HaveOccurred())
			count += strings.Count(string(src), literal)
		}
		Expect(count).To(Equal(1), "%s appears %d times in cmd/vx-cadno-ctl; every other use should name defaultCtlConfigFile", literal, count)
	})

	It("is where the packages install config.yaml", func() {
		src, err := os.ReadFile(filepath.Join("packaging", "nfpm.yaml"))
		Expect(err).NotTo(HaveOccurred())
		var pkg struct {
			Contents []struct {
				Src  string `yaml:"src"`
				Dst  string `yaml:"dst"`
				Type string `yaml:"type"`
			} `yaml:"contents"`
		}
		Expect(yaml.Unmarshal(src, &pkg)).To(Succeed())
		var dsts []string
		for _, c := range pkg.Contents {
			if c.Src == "packaging/config/config.yaml" {
				dsts = append(dsts, c.Dst)
			}
		}
		Expect(dsts).To(Equal([]string{want}), "packaging/nfpm.yaml must install packaging/config/config.yaml once, at %s", want)
	})

	DescribeTable("is the default the maintainer scripts fall back to",
		func(script string) {
			src, err := os.ReadFile(filepath.Join("packaging", "scripts", script))
			Expect(err).NotTo(HaveOccurred())
			m := regexp.MustCompile(`(?m)^CONFIG="[^"\n]*:-(/[^}"\n]+)\}+"$`).FindAllStringSubmatch(string(src), -1)
			Expect(m).To(HaveLen(1), "%s must set CONFIG from the environment with a default exactly once", script)
			Expect(m[0][1]).To(Equal(want), "%s falls back to a different configuration file from the server", script)
		},
		Entry("first-boot", "first-boot"),
		Entry("postinstall", "postinstall"),
	)
})

// The binaries refuse a file left in RetiredConfigDir, and postinstall moves
// the files out of the directory it calls OLD_ETCDIR. If the two named
// different directories, an upgrade would move files from one while the
// binaries refused to start over the other. Each is otherwise pinned only by
// a literal of its own, and a rename sweep rewrites literals. The new
// directory must differ from both, or the move would remove the files it is
// moving (move_old_config's same-file check is what stops it, not this).
var _ = Describe("the retired configuration directory", func() {
	It("is the one postinstall moves the configuration out of", func() {
		src, err := os.ReadFile(filepath.Join("internal", "config", "retiredconfig.go"))
		Expect(err).NotTo(HaveOccurred())
		m := regexp.MustCompile(`(?m)^const RetiredConfigDir = "([^"]+)"$`).FindStringSubmatch(string(src))
		Expect(m).NotTo(BeNil(), "internal/config/retiredconfig.go must declare RetiredConfigDir")
		retired := m[1]

		script, err := os.ReadFile(filepath.Join("packaging", "scripts", "postinstall"))
		Expect(err).NotTo(HaveOccurred())
		pkg := regexp.MustCompile(`(?m)^OLD_PACKAGE=([a-z0-9-]+) `).FindStringSubmatch(string(script))
		Expect(pkg).NotTo(BeNil(), "postinstall must set OLD_PACKAGE")
		oldDir := regexp.MustCompile(`(?m)^OLD_ETCDIR="\$\{VX_CADNO_OLD_ETCDIR:-([^}]+)\}"$`).FindStringSubmatch(string(script))
		Expect(oldDir).NotTo(BeNil(), "postinstall must set OLD_ETCDIR")
		newDir := regexp.MustCompile(`(?m)^ETCDIR="\$\{VX_CADNO_ETCDIR:-([^}]+)\}"$`).FindStringSubmatch(string(script))
		Expect(newDir).NotTo(BeNil(), "postinstall must set ETCDIR")

		Expect(strings.ReplaceAll(oldDir[1], "$OLD_PACKAGE", pkg[1])).To(Equal(retired))
		Expect(newDir[1]).NotTo(Equal(retired))
	})
})

var _ = Describe("mixinRefusesRetiredKeys", func() {
	// What verifyMixinRefusesRetiredKeys judges, with the jsonnet render
	// replaced by a stub that records the key it was asked to override.
	retired := map[string]string{"openvoxCASelector": "vxCadnoSelector"}
	var rendered []string
	render := func(out string, err error) func(string) ([]byte, error) {
		return func(key string) ([]byte, error) {
			rendered = append(rendered, key)
			return []byte(out), err
		}
	}

	BeforeEach(func() {
		rendered = nil
	})

	It("refuses a mixin that renders with the retired key set", func() {
		Expect(mixinRefusesRetiredKeys(retired, render("[]", nil))).To(MatchError(SatisfyAll(
			ContainSubstring("renders with the retired _config key openvoxCASelector"),
			ContainSubstring("silently ignored"),
		)))
		Expect(rendered).To(Equal([]string{"openvoxCASelector"}))
	})

	It("refuses a refusal that does not name the replacement", func() {
		Expect(mixinRefusesRetiredKeys(retired,
			render("RUNTIME ERROR: openvoxCASelector is no longer read", errors.New("exit status 1")))).To(
			MatchError(ContainSubstring("without naming vxCadnoSelector")))
	})

	It("accepts a refusal that names the replacement", func() {
		Expect(mixinRefusesRetiredKeys(retired,
			render("RUNTIME ERROR: openvoxCASelector was renamed to vxCadnoSelector", errors.New("exit status 1")))).To(
			Succeed())
		Expect(rendered).To(Equal([]string{"openvoxCASelector"}))
	})

	It("keeps the selector the rename retired among the keys it checks", func() {
		Expect(retiredMixinConfigKeys).To(HaveKeyWithValue("openvoxCASelector", "vxCadnoSelector"))
	})
})

var _ = Describe("verifyMixinPublishedNames", func() {
	// Fresh copies, so a spec that drops or adds a name cannot reach the
	// published lists themselves.
	alerts := func() []string { return append([]string(nil), publishedMixinAlerts...) }
	keys := func() []string { return append([]string(nil), publishedMixinConfigKeys...) }
	without := func(names []string, drop string) []string {
		out := names[:0]
		for _, n := range names {
			if n != drop {
				out = append(out, n)
			}
		}
		return out
	}

	It("accepts the mixin as published", func() {
		Expect(verifyMixinPublishedNames(alerts(), keys())).To(Succeed())
	})

	It("accepts an alert or a _config key the lists do not have yet", func() {
		Expect(verifyMixinPublishedNames(append(alerts(), "VxCadnoSomethingNew"),
			append(keys(), "somethingNewFor"))).To(Succeed())
	})

	It("refuses a published alert renamed", func() {
		renamed := append(without(alerts(), "VxCadnoNotReady"), "VxCadnoNotYetReady")
		Expect(verifyMixinPublishedNames(renamed, keys())).To(MatchError(SatisfyAll(
			ContainSubstring("published alert VxCadnoNotReady is gone"),
			ContainSubstring("needs a major release"))))
	})

	It("refuses a published _config key removed", func() {
		Expect(verifyMixinPublishedNames(alerts(), without(keys(), "pendingFor"))).To(MatchError(
			ContainSubstring("published _config key pendingFor is gone")))
	})

	It("has a floor: both lists are populated", func() {
		// An empty list would pass every check above vacuously.
		Expect(publishedMixinAlerts).NotTo(BeEmpty())
		Expect(publishedMixinConfigKeys).NotTo(BeEmpty())
	})
})

// signingIdentityFlag matches a verification flag in a page's examples and
// the value it is given, quoted or not.
var signingIdentityFlag = regexp.MustCompile(
	`--(repo|signer-workflow|certificate-identity|certificate-identity-regexp|certificate-oidc-issuer)[ =]'?([^'\s]+)'?`)

// signingIdentityProblems returns what is wrong with each identity a page's
// fenced examples pin, and how many it read. Every one must name this
// repository and a workflow that signs (one of workflows). A regexp must stay
// anchored with its dots escaped, and end in a release tag's ref:
// @refs/tags/v, then at most a literal version. That is what keeps it to
// that workflow's runs on a release tag, where a regexp ending at @refs/, or
// carrying an alternation or a wildcard after it, would also accept the same
// workflow dispatched on any branch.
func signingIdentityProblems(page string, data []byte, workflows map[string]bool) (problems []string, checked int) {
	const repo = "voxpupuli/vx-cadno"
	regexpIdentity := regexp.MustCompile(`^\^https://github\\\.com/` + regexp.QuoteMeta(repo) +
		`/\\\.github/workflows/([a-z-]+)\\\.yml@refs/tags/v(?:[0-9A-Za-z-]|\\\.)*\$?$`)
	fenced := false
	for i, line := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "```") {
			fenced = !fenced
			continue
		}
		if !fenced {
			continue
		}
		for _, m := range signingIdentityFlag.FindAllStringSubmatch(line, -1) {
			checked++
			flag, value := m[1], m[2]
			at := fmt.Sprintf("%s:%d: --%s %s", page, i+1, flag, value)
			workflow := ""
			switch flag {
			case "repo":
				if value != repo {
					problems = append(problems, at+": not "+repo)
				}
				continue
			case "certificate-oidc-issuer":
				if value != "https://token.actions.githubusercontent.com" {
					problems = append(problems, at+": not GitHub Actions' issuer")
				}
				continue
			case "signer-workflow":
				rest, ok := strings.CutPrefix(value, repo+"/.github/workflows/")
				if !ok {
					problems = append(problems, at+": not a workflow of "+repo)
					continue
				}
				workflow = rest
			case "certificate-identity":
				rest, ok := strings.CutPrefix(value, "https://github.com/"+repo+"/.github/workflows/")
				workflow, _, _ = strings.Cut(rest, "@refs/")
				if !ok || !strings.Contains(rest, "@refs/") {
					problems = append(problems, at+": not a workflow ref of "+repo)
					continue
				}
			case "certificate-identity-regexp":
				r := regexpIdentity.FindStringSubmatch(value)
				if r == nil {
					problems = append(problems, at+": not an anchored regexp, dots escaped, for a release tag of a workflow of "+repo)
					continue
				}
				workflow = r[1] + ".yml"
			}
			if !workflows[workflow] {
				problems = append(problems, at+": "+workflow+" is not a workflow that signs")
			}
		}
	}
	return problems, checked
}

var _ = Describe("the signing identities the pages pin", func() {
	// verifyAttestations reads docs/installing.md's gh attestation pins. The cosign
	// identities beside them, and the copies in the image and chart guides,
	// were checked by review alone, and the repository rename moved every
	// one of them. A stale one refuses every release, and a widened regexp
	// accepts more than this repository's workflows.
	signers := map[string]bool{}
	for _, id := range attestationIdentities {
		signers[id.workflow] = true
	}

	DescribeTable("refuses an identity that does not pin this repository's signers",
		func(line, want string) {
			problems, checked := signingIdentityProblems("p.md", []byte("```\n"+line+"\n```\n"), signers)
			Expect(checked).To(Equal(1))
			Expect(problems).To(ConsistOf(ContainSubstring(want)))
		},
		Entry("the old repository", "  --repo voxpupuli/openvox-ca", "not voxpupuli/vx-cadno"),
		Entry("a signer workflow of another repository",
			"  --signer-workflow voxpupuli/openvox-ca/.github/workflows/release.yml", "not a workflow of"),
		Entry("a workflow that does not sign",
			"  --signer-workflow voxpupuli/vx-cadno/.github/workflows/ci.yml", "ci.yml is not a workflow that signs"),
		Entry("an identity of the old repository",
			"  --certificate-identity https://github.com/voxpupuli/openvox-ca/.github/workflows/release.yml@refs/tags/v1",
			"not a workflow ref of"),
		Entry("an identity with no ref",
			"  --certificate-identity https://github.com/voxpupuli/vx-cadno/.github/workflows/release.yml",
			"not a workflow ref of"),
		Entry("an unanchored regexp",
			`  --certificate-identity-regexp 'https://github\.com/voxpupuli/vx-cadno/\.github/workflows/helm-chart\.yml@refs/tags/v'`,
			"not an anchored regexp"),
		Entry("a regexp with an unescaped dot",
			`  --certificate-identity-regexp '^https://github.com/voxpupuli/vx-cadno/\.github/workflows/helm-chart\.yml@refs/tags/v'`,
			"not an anchored regexp"),
		Entry("a regexp that stops at the ref",
			`  --certificate-identity-regexp '^https://github\.com/voxpupuli/vx-cadno/\.github/workflows/helm-chart\.yml@refs/'`,
			"not an anchored regexp"),
		Entry("a regexp for a branch",
			`  --certificate-identity-regexp '^https://github\.com/voxpupuli/vx-cadno/\.github/workflows/helm-chart\.yml@refs/heads/main'`,
			"not an anchored regexp"),
		Entry("a regexp with an alternation after the tag",
			`  --certificate-identity-regexp '^https://github\.com/voxpupuli/vx-cadno/\.github/workflows/helm-chart\.yml@refs/tags/v|.*'`,
			"not an anchored regexp"),
		Entry("a regexp with a wildcard after the tag",
			`  --certificate-identity-regexp '^https://github\.com/voxpupuli/vx-cadno/\.github/workflows/helm-chart\.yml@refs/tags/v.*'`,
			"not an anchored regexp"),
		Entry("another issuer", "  --certificate-oidc-issuer https://example.com", "not GitHub Actions' issuer"),
	)

	It("accepts a regexp pinned to a literal release tag", func() {
		problems, checked := signingIdentityProblems("p.md", []byte("```\n"+
			`  --certificate-identity-regexp '^https://github\.com/voxpupuli/vx-cadno/\.github/workflows/helm-chart\.yml@refs/tags/v1\.0\.0-beta2$'`+
			"\n```\n"), signers)
		Expect(checked).To(Equal(1))
		Expect(problems).To(BeEmpty())
	})

	It("reads only the examples, not prose that names a flag", func() {
		_, checked := signingIdentityProblems("p.md",
			[]byte("`--certificate-identity` where the exact URL is known\n"), signers)
		Expect(checked).To(BeZero())
	})

	It("name this repository and a workflow that signs, in every page that shows one", func() {
		for workflow := range signers {
			Expect(filepath.Join(".github", "workflows", workflow)).To(BeAnExistingFile())
		}
		total := 0
		for _, page := range []string{"docs/installing.md", "docs/container-images.md", "docs/helm-chart.md"} {
			data, err := os.ReadFile(page)
			Expect(err).NotTo(HaveOccurred())
			problems, checked := signingIdentityProblems(page, data, signers)
			Expect(problems).To(BeEmpty())
			Expect(checked).To(BeNumerically(">", 0), "%s shows no signing identity any more; drop it from this list", page)
			total += checked
		}
		// A pattern that stopped matching would pass this vacuously.
		Expect(total).To(BeNumerically(">=", 16))
	})
})

var _ = Describe("unformattedGoFiles", func() {
	const bad = "package p\nfunc  f( ) {}\n"
	var dir string

	write := func(name, body string) {
		GinkgoHelper()
		path := filepath.Join(dir, name)
		Expect(os.MkdirAll(filepath.Dir(path), 0o755)).To(Succeed())
		Expect(os.WriteFile(path, []byte(body), 0o644)).To(Succeed())
	}

	BeforeEach(func() {
		dir = GinkgoT().TempDir()
		gitIn(dir, "init", "--quiet")
		write(".gitignore", "/tooling/\n")
		write("good.go", "package p\n")
		gitIn(dir, "add", "good.go")
	})

	It("reports tracked and new files, and leaves ignored ones alone", func() {
		write("tracked.go", bad)
		gitIn(dir, "add", "tracked.go")
		write("sub/new file.go", bad)
		write("tooling/ignored.go", bad)

		out, err := unformattedGoFiles(dir)
		Expect(err).NotTo(HaveOccurred())
		Expect(strings.Split(out, "\n")).To(ConsistOf(
			filepath.Join(dir, "tracked.go"), filepath.Join(dir, "sub", "new file.go")))
	})

	It("skips a tracked file deleted from the working tree", func() {
		write("gone.go", bad)
		gitIn(dir, "add", "gone.go")
		Expect(os.Remove(filepath.Join(dir, "gone.go"))).To(Succeed())

		out, err := unformattedGoFiles(dir)
		Expect(err).NotTo(HaveOccurred())
		Expect(out).To(BeEmpty())
	})

	It("fails when there is nothing to check, rather than passing", func() {
		gitIn(dir, "rm", "--quiet", "--force", "good.go")

		_, err := unformattedGoFiles(dir)
		Expect(err).To(MatchError(ContainSubstring("git lists no Go files")))
	})

	It("reports a file gofmt cannot parse as an error", func() {
		write("broken.go", "package\n")

		_, err := unformattedGoFiles(dir)
		Expect(err).To(MatchError(ContainSubstring(`running "gofmt -l`)))
	})
})

var _ = Describe("the chart's links into the documentation", func() {
	// A fail message sends an operator to the page with the remedy, and nothing
	// in the chart changes when that page moves.
	It("name a page that exists and a section on it", func() {
		link := regexp.MustCompile(`https://github\.com/voxpupuli/vx-cadno/blob/main/([\w./-]+\.md)(?:#([\w-]+))?`)
		heading := regexp.MustCompile(`(?m)^#{1,6} +(.+?) *$`)
		notInSlug := regexp.MustCompile(`[^\p{L}\p{N}_ -]`)

		templates := 0
		Expect(filepath.WalkDir("charts/vx-cadno", func(path string, entry fs.DirEntry, err error) error {
			if err != nil || entry.IsDir() {
				return err
			}
			data, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			for _, m := range link.FindAllStringSubmatch(string(data), -1) {
				if strings.Contains(path, "/templates/") {
					templates++
				}
				page, err := os.ReadFile(m[1])
				Expect(err).NotTo(HaveOccurred(), "%s links to %s", path, m[0])
				if m[2] == "" {
					continue
				}
				anchors := []string{}
				for _, h := range heading.FindAllStringSubmatch(string(page), -1) {
					slug := notInSlug.ReplaceAllString(strings.ToLower(h[1]), "")
					anchors = append(anchors, strings.ReplaceAll(slug, " ", "-"))
				}
				if !strings.Contains(string(page), `<a id="`+m[2]+`"></a>`) {
					Expect(anchors).To(ContainElement(m[2]), "%s links to %s", path, m[0])
				}
			}
			return nil
		})).To(Succeed())
		// A pattern that stopped matching would pass this vacuously.
		Expect(templates).To(BeNumerically(">", 0))
	})
})

var _ = Describe("the tag that cuts a release", func() {
	// release:prepare's PR tells the maintainer how to tag, and so does
	// releasing.md. They were renamed separately, and nothing held the two
	// messages together.
	It("is annotated the same way in releasing.md as in release:prepare's PR", func() {
		doc, err := os.ReadFile("docs/development/releasing.md")
		Expect(err).NotTo(HaveOccurred())
		tagStep := regexp.MustCompile(`(?m)^\$ git tag -a v(\S+) <commit-sha> -m "([^"]+)"$`)
		m := tagStep.FindSubmatch(doc)
		Expect(m).NotTo(BeNil(), "releasing.md no longer shows the release tag step; update this spec")
		Expect(string(m[2])).To(Equal(releaseTagMessage(string(m[1]))))
	})

	It("is annotated with releaseTagMessage in the PR release:prepare opens", func() {
		body := releasePRBody("1.2.3", "upstream")
		Expect(body).To(ContainSubstring("\n    git fetch upstream\n"))
		Expect(body).To(ContainSubstring(
			"\n    git tag -a v1.2.3 upstream/main -m " + strconv.Quote(releaseTagMessage("1.2.3")) + "\n"))
		Expect(body).To(ContainSubstring("\n    git push upstream v1.2.3\n"))
	})
})

var _ = Describe("verifyAttestations", func() {
	const pin = "--signer-workflow voxpupuli/vx-cadno/.github/workflows/x.yml"
	readme := []byte("gh attestation verify x --repo voxpupuli/vx-cadno \\\n  " + pin + " \\\n")

	// workflow builds one attesting job from the given permissions and steps.
	workflow := func(perms, steps string) []byte {
		return []byte("on: push\njobs:\n  publish:\n    runs-on: ubuntu-latest\n" +
			"    permissions:\n" + perms + "    steps:\n" + steps)
	}
	const goodPerms = "      contents: write\n      id-token: write\n      attestations: write\n"
	const provenance = "      - name: Attest build provenance\n" +
		"        uses: actions/attest@0000000000000000000000000000000000000000 # v4\n" +
		"        with:\n          subject-checksums: dist/checksums.txt\n"
	const sbom = "      - name: Attest the SBOM\n" +
		"        uses: actions/attest@0000000000000000000000000000000000000000 # v4\n" +
		"        with:\n          subject-name: x\n          subject-digest: sha256:00\n" +
		"          sbom-path: /tmp/x.spdx.json\n"
	const other = "      - name: Download\n        uses: actions/download-artifact@0000000000000000000000000000000000000000\n"

	check := func(prov, sboms int, src []byte, rm []byte) error {
		return verifyAttestationsIn([]attestationIdentity{{"x.yml", pin, prov, sboms}},
			map[string][]byte{"x.yml": src}, rm)
	}

	It("passes against the repository as it stands", func() {
		Expect(verifyAttestations()).To(Succeed())
	})

	It("accepts the counted attestations with the default predicate", func() {
		Expect(check(1, 0, workflow(goodPerms, other+provenance), readme)).To(Succeed())
		Expect(check(1, 1, workflow(goodPerms, provenance+sbom), readme)).To(Succeed())
	})

	DescribeTable("refuses",
		func(src, rm []byte, prov, sboms int, want string) {
			Expect(check(prov, sboms, src, rm)).To(MatchError(ContainSubstring(want)))
		},
		Entry("a workflow that no longer attests",
			workflow(goodPerms, other), readme, 1, 0, "makes 0 provenance and 0 SBOM attestations, not the 1 and 0"),
		Entry("a workflow that attests twice",
			workflow(goodPerms, provenance+provenance), readme, 1, 0, "makes 2 provenance"),
		Entry("a provenance step turned into an SBOM",
			workflow(goodPerms, sbom), readme, 1, 0, "makes 0 provenance and 1 SBOM"),
		Entry("a predicate type of its own",
			workflow(goodPerms, provenance+"          predicate-type: https://example.com/custom/v1\n"), readme, 1, 0,
			"sets predicate-type,"),
		Entry("a predicate of its own",
			workflow(goodPerms, provenance+"          predicate: '{}'\n"), readme, 1, 0, "sets predicate,"),
		Entry("a predicate file of its own",
			workflow(goodPerms, provenance+"          predicate-path: custom.json\n"), readme, 1, 0, "sets predicate-path,"),
		Entry("an input the allowlist does not know",
			workflow(goodPerms, provenance+"          some-new-input: x\n"), readme, 1, 0, "sets some-new-input,"),
		Entry("no id-token permission",
			workflow("      contents: write\n      attestations: write\n", provenance), readme, 1, 0,
			"does not grant id-token: write"),
		Entry("no attestations permission",
			workflow("      contents: write\n      id-token: write\n", provenance), readme, 1, 0,
			"does not grant attestations: write"),
		Entry("an install guide that no longer pins the identity",
			workflow(goodPerms, provenance),
			[]byte("--signer-workflow voxpupuli/vx-cadno/.github/workflows/publish.yml"), 1, 0,
			"docs/installing.md no longer pins"),
	)

	It("covers every workflow docs/installing.md verifies against", func() {
		// The floor under the table. verifyAttestations checks each row is
		// still pinned in docs/installing.md, not that each pin there has a row, so a
		// row dropped from attestationIdentities would pass it. Read the pins
		// from docs/installing.md's verify commands instead of restating the table.
		readme, err := os.ReadFile("docs/installing.md")
		Expect(err).NotTo(HaveOccurred())
		pin := regexp.MustCompile(`workflows/([A-Za-z0-9_-]+)\\?\.yml`)
		var pinned []string
		for _, line := range strings.Split(string(readme), "\n") {
			if !strings.Contains(line, "--signer-workflow") && !strings.Contains(line, "--certificate-identity") {
				continue
			}
			for _, m := range pin.FindAllStringSubmatch(line, -1) {
				pinned = append(pinned, m[1]+".yml")
			}
		}
		// Its own floor: docs/installing.md verifies the release, the images and the
		// chart, so a pattern that matches nothing cannot pass.
		Expect(len(pinned)).To(BeNumerically(">=", 3), "found too few verify commands in docs/installing.md")
		var rows []string
		for _, id := range attestationIdentities {
			rows = append(rows, id.workflow)
		}
		for _, w := range pinned {
			Expect(rows).To(ContainElement(w), "docs/installing.md verifies attestations from "+w+
				", which attestationIdentities has no row for")
		}
	})
})

// oldEnvPrefix is the environment prefix v1.0.0-beta1 read, spelt once so the
// fixtures in this file that hold it are not renamed with the rest of the tree.
const oldEnvPrefix = "OPENVOX_CA_" // the old prefix

// withoutOldEnvPrefix returns environ without the variables under oldEnvPrefix,
// so a spec that runs a packaging script is not refused by whatever the
// developer's shell still sets.
func withoutOldEnvPrefix(environ []string) []string {
	return slices.DeleteFunc(slices.Clone(environ), func(kv string) bool {
		return strings.HasPrefix(kv, oldEnvPrefix)
	})
}

// oldPackage is the package, and the server binary, v1.0.0-beta1 shipped,
// spelt once for the same reason as oldEnvPrefix.
const oldPackage = "openvox-ca" // the old package

// upgradeGuide is every page of the upgrade guide, which names the old names
// on purpose, so the specs below leave it out whole.
var upgradeGuide = map[string]bool{
	"docs/upgrading.md": true, "docs/upgrading/kubernetes.md": true, "docs/upgrading/packages.md": true,
}

var _ = Describe("the retired command names", func() {
	// v1.0.0-beta2 renamed the commands with no links under the old names, so
	// a page or script that still runs one fails with "command not found".
	// The rename's own sweep missed a code span wrapped across a line, a
	// command after an environment assignment and a bare name ending a line,
	// and a branch written before the rename can bring any of them back. The
	// upgrade guide names the old commands on purpose and is the one exception.
	// Bare "openvox-ca" in prose is the project's old name, not a command, so
	// it is looked for here only where it would run: a shell script, or a
	// fenced block. "the project's old name" below counts it in prose.
	oldCtl := oldPackage + "-ctl"
	anywhere := regexp.MustCompile(regexp.QuoteMeta(oldCtl) + `\b|cmd/` + regexp.QuoteMeta(oldPackage) + `\b|` +
		// A code span that starts with the old binary and goes on to a
		// subcommand, or wraps at the line end. A subcommand is a whole word,
		// so a debconf preseed (`openvox-ca openvox-ca/purge_ca_data ...`),
		// which names the package, is not one.
		"`" + regexp.QuoteMeta(oldPackage) + "( [a-z][a-z-]*([ `]|$)|$)")
	runs := regexp.MustCompile(`^\s*(\$\s+)?(sudo\s+)?([A-Z_][A-Z0-9_]*=\S*\s+)*` + regexp.QuoteMeta(oldPackage) + `(\s|$)`)
	exempt := upgradeGuide

	isScript := func(path string) bool {
		return strings.HasSuffix(path, ".sh") || strings.HasPrefix(path, "packaging/scripts/") ||
			strings.HasPrefix(filepath.Base(path), "Dockerfile")
	}

	It("are run nowhere but the upgrade guide", func() {
		out, err := gitListFiles([]string{"ls-files"})
		Expect(err).NotTo(HaveOccurred())
		var hits []string
		scanned := 0
		for _, path := range strings.Split(out, "\n") {
			if path == "" || exempt[path] || strings.HasPrefix(path, ".claude/") {
				continue
			}
			data, err := os.ReadFile(path)
			if err != nil {
				continue // a tracked symlink to a directory, or a file deleted in the worktree
			}
			scanned++
			md, script := strings.HasSuffix(path, ".md"), isScript(path)
			fenced := false
			for i, line := range strings.Split(string(data), "\n") {
				if md && strings.HasPrefix(strings.TrimSpace(line), "```") {
					fenced = !fenced
				}
				if anywhere.MatchString(line) ||
					((script || (md && fenced)) && !strings.HasPrefix(strings.TrimSpace(line), "#") && runs.MatchString(line)) {
					hits = append(hits, fmt.Sprintf("%s:%d: %s", path, i+1, strings.TrimSpace(line)))
				}
			}
		}
		// A listing that came back short would pass this vacuously.
		Expect(scanned).To(BeNumerically(">", 300))
		Expect(hits).To(BeEmpty(), "the old commands are gone; run vx-cadno or vx-cadno-ctl instead")
	})
})

var _ = Describe("the retired image and chart references", func() {
	// v1.0.0-beta2 moved the images to ghcr.io/voxpupuli/vx-cadno and the
	// chart to vx-cadno-charts/vx-cadno, and nothing new is published under
	// the old names. A reference to one does not fail, it just never updates,
	// so nothing else would notice one a branch written before the rename
	// brings back. The upgrade guide names them on purpose, and is the one
	// file left out whole. Everything else that names one is counted, so a
	// new mention beside them fails as well: the pages that say where the
	// old releases stay, the chart cases in magefile.go that render the old
	// image, and the pre-push hook and its specs, which read the chart from
	// its old path at a tag made before the rename. This spec builds its
	// pattern in pieces, so it does not match itself.
	retired := regexp.MustCompile(`ghcr\.io/voxpupuli/` + regexp.QuoteMeta(oldPackage) + `\b|` +
		regexp.QuoteMeta(oldPackage) + `-charts\b|charts/` + regexp.QuoteMeta(oldPackage) + `\b`)
	exempt := upgradeGuide
	allowed := map[string]int{
		"docs/installing.md": 2, "docs/container-images.md": 2, "docs/helm-chart.md": 1, "docs/operator-cli.md": 1,
		"magefile.go": 2, "magefile_chart_test.go": 4, ".lefthook/pre-push/verify-tags.sh": 2,
	}

	It("are named nowhere but where the old releases are", func() {
		out, err := gitListFiles([]string{"ls-files"})
		Expect(err).NotTo(HaveOccurred())
		var hits []string
		counts := map[string]int{}
		scanned := 0
		for _, path := range strings.Split(out, "\n") {
			if path == "" || exempt[path] || strings.HasPrefix(path, ".claude/") {
				continue
			}
			data, err := os.ReadFile(path)
			if err != nil {
				continue // a tracked symlink to a directory, or a file deleted in the worktree
			}
			scanned++
			for i, line := range strings.Split(string(data), "\n") {
				if retired.MatchString(line) {
					counts[path]++
					hits = append(hits, fmt.Sprintf("%s:%d: %s", path, i+1, strings.TrimSpace(line)))
				}
			}
		}
		// A listing that came back short would pass this vacuously.
		Expect(scanned).To(BeNumerically(">", 300))
		var unexpected []string
		for _, hit := range hits {
			if path := strings.SplitN(hit, ":", 2)[0]; counts[path] != allowed[path] {
				unexpected = append(unexpected, hit)
			}
		}
		Expect(unexpected).To(BeEmpty(), "nothing new is published under the old names; use ghcr.io/voxpupuli/vx-cadno and oci://ghcr.io/voxpupuli/vx-cadno-charts/vx-cadno")
		// An allowance nothing uses any more would let a new mention in.
		for path, n := range allowed {
			Expect(counts[path]).To(Equal(n), "%s: update its allowance in this spec", path)
		}
	})
})

var _ = Describe("the project's old name", func() {
	// v1.0.0-beta2 renamed the project, and the sweep that followed left
	// openvox-ca in the documentation only where it means what beta1 had: a
	// path, a release name, an old anchor kept for incoming links. A page
	// written before the rename and merged after it would bring the old name
	// back as the program's, and nothing else would notice. So every page is
	// counted against what it is allowed, and a page that needs a new mention
	// says so here. The upgrade guide is about the old name throughout and is
	// left out whole. Counted by line, so a line naming it twice is one.
	exempt := upgradeGuide
	allowed := map[string]int{
		"README.md": 1, "docs/installing.md": 4, "charts/vx-cadno/README.md": 7, "docs/configuration.md": 4,
		"docs/container-images.md": 5, "docs/development/publishing-images.md": 1,
		"docs/development/design-notes.md": 1, "docs/development/testing.md": 4, "docs/helm-chart.md": 9, "docs/helm-chart/trust.md": 2, "docs/kubernetes-export.md": 1,
		"docs/migrating-from-puppet-server.md": 3, "docs/operator-cli.md": 5, "docs/systemd.md": 9,
	}

	It("is named in the documentation only where beta1 is meant", func() {
		out, err := gitListFiles([]string{"ls-files", "*.md"})
		Expect(err).NotTo(HaveOccurred())
		var hits []string
		counts := map[string]int{}
		scanned := 0
		for _, path := range strings.Split(out, "\n") {
			if path == "" || exempt[path] || strings.HasPrefix(path, ".claude/") {
				continue
			}
			data, err := os.ReadFile(path)
			if err != nil {
				continue // a file deleted in the worktree
			}
			scanned++
			for i, line := range strings.Split(string(data), "\n") {
				if strings.Contains(line, oldPackage) {
					counts[path]++
					hits = append(hits, fmt.Sprintf("%s:%d: %s", path, i+1, strings.TrimSpace(line)))
				}
			}
		}
		// A listing that came back short would pass this vacuously.
		Expect(scanned).To(BeNumerically(">", 20))
		var unexpected []string
		for _, hit := range hits {
			if path := strings.SplitN(hit, ":", 2)[0]; counts[path] != allowed[path] {
				unexpected = append(unexpected, hit)
			}
		}
		Expect(unexpected).To(BeEmpty(), "the project is vx-cadno; name openvox-ca only for what beta1 had, "+
			"and raise the page's allowance in this spec when you do")
		// An allowance nothing uses any more would let a new mention in.
		for path, n := range allowed {
			Expect(counts[path]).To(Equal(n), "%s: update its allowance in this spec", path)
		}
	})
})

var _ = Describe("postinstall's rename of the environment file", func() {
	// v1.0.0-beta2 renamed the environment prefix, and the server refuses to
	// start on the old one. The rpm's environment file is written once, at
	// first boot, and the deb's is kept whole by ucf once edited, so an upgrade
	// must rename what each holds or the restart right after leaves the
	// service down.
	var stubBin, envFile string

	// The seam that points postinstall at each package's file.
	const rpmFile, debFile = "VX_CADNO_SYSCONFIG_FILE", "VX_CADNO_DEFAULT_FILE"

	run := func(arg, seam string) string {
		cmd := exec.Command("/bin/sh", "packaging/scripts/postinstall", arg)
		// The stubs first, then the host's own tools: the rename needs sed,
		// grep, mktemp and cat for real, and everything that would act on the
		// host is a stub.
		cmd.Env = append(append(os.Environ(), debHostPins()...),
			"PATH="+stubBin+":/usr/bin:/bin",
			seam+"="+envFile,
		)
		out, err := cmd.CombinedOutput()
		Expect(err).NotTo(HaveOccurred(), string(out))
		return string(out)
	}

	stub := func(name, body string) {
		GinkgoHelper()
		Expect(os.WriteFile(filepath.Join(stubBin, name), []byte("#!/bin/sh\n"+body+"\n"), 0o755)).To(Succeed())
	}

	BeforeEach(func() {
		stubBin = GinkgoT().TempDir()
		for _, name := range []string{
			"systemctl", "systemd-sysusers", "getent", "groupadd", "useradd", "chown", "chmod",
			"ucf", "ucfr", "deb-systemd-helper", "deb-systemd-invoke", "dpkg-query",
		} {
			stub(name, "exit 0")
		}
		envFile = filepath.Join(GinkgoT().TempDir(), "vx-cadno")
	})

	const beta1 = "# Install-time values for openvox-ca.\n" +
		"# " + oldEnvPrefix + "CERTNAME is the name provisioning mints this host's certificate under.\n" +
		oldEnvPrefix + "CERTNAME=ca.example.com\n" +
		oldEnvPrefix + "PUPPET_SERVER=ca.example.com\n" +
		"  " + oldEnvPrefix + "SQL_DSN=postgres://ca@db/ca\n" +
		"OTHER=keeps " + oldEnvPrefix + "IN_A_VALUE\n"

	const renamed = "# Install-time values for openvox-ca.\n" +
		"# VX_CADNO_CERTNAME is the name provisioning mints this host's certificate under.\n" +
		"VX_CADNO_CERTNAME=ca.example.com\n" +
		"VX_CADNO_PUPPET_SERVER=ca.example.com\n" +
		"  VX_CADNO_SQL_DSN=postgres://ca@db/ca\n" +
		"OTHER=keeps " + oldEnvPrefix + "IN_A_VALUE\n"

	DescribeTable("renames each assignment and the comments",
		func(arg, seam string) {
			Expect(os.WriteFile(envFile, []byte(beta1), 0o640)).To(Succeed())
			Expect(run(arg, seam)).To(ContainSubstring("renamed the variables in " + envFile))
			Expect(os.ReadFile(envFile)).To(BeEquivalentTo(renamed))
		},
		Entry("the rpm's, on an upgrade", "2", rpmFile),
		// Replacing openvox-ca is an install to rpm, and moves its file here.
		Entry("the rpm's, on an install", "1", rpmFile),
		// An edited /etc/default/vx-cadno is the one ucf keeps whole, and
		// the stub ucf here leaves it exactly as an unattended upgrade would.
		Entry("the deb's, on a configure", "configure", debFile),
	)

	DescribeTable("keeps the file's inode and mode, rather than replacing it",
		func(arg, seam string) {
			Expect(os.WriteFile(envFile, []byte(beta1), 0o640)).To(Succeed())
			before, err := os.Stat(envFile)
			Expect(err).NotTo(HaveOccurred())
			run(arg, seam)
			after, err := os.Stat(envFile)
			Expect(err).NotTo(HaveOccurred())
			Expect(os.SameFile(before, after)).To(BeTrue(), "the file was replaced, not rewritten in place")
			Expect(after.Mode().Perm()).To(Equal(os.FileMode(0o640)))
		},
		Entry("the rpm's", "2", rpmFile),
		Entry("the deb's", "configure", debFile),
	)

	DescribeTable("leaves a file alone that is not the one this package renames",
		func(arg, seam string) {
			Expect(os.WriteFile(envFile, []byte(beta1), 0o640)).To(Succeed())
			run(arg, seam)
			Expect(os.ReadFile(envFile)).To(BeEquivalentTo(beta1))
		},
		Entry("the rpm's file, on a deb configure", "configure", rpmFile),
		Entry("the deb's file, on an rpm install", "1", debFile),
		Entry("the deb's file, on an rpm upgrade", "2", debFile),
	)

	// On the deb this is what keeps ucf's record of a file it replaced true.
	DescribeTable("says nothing, and changes nothing, when no assignment or comment has the old prefix",
		func(arg, seam, content string) {
			Expect(os.WriteFile(envFile, []byte(content), 0o640)).To(Succeed())
			before, err := os.Stat(envFile)
			Expect(err).NotTo(HaveOccurred())
			Expect(run(arg, seam)).NotTo(ContainSubstring("renamed the variables"))
			Expect(os.ReadFile(envFile)).To(BeEquivalentTo(content))
			after, err := os.Stat(envFile)
			Expect(err).NotTo(HaveOccurred())
			Expect(after.ModTime()).To(Equal(before.ModTime()), "the file was rewritten")
		},
		Entry("the rpm's, with nothing under it at all", "2", rpmFile, "VX_CADNO_CERTNAME=ca.example.com\n"),
		Entry("the rpm's, with the old prefix only inside a value", "2", rpmFile, "OTHER=keeps "+oldEnvPrefix+"IN_A_VALUE\n"),
		Entry("the deb's, with nothing under it at all", "configure", debFile, "VX_CADNO_CERTNAME=ca.example.com\n"),
		Entry("the deb's, with the old prefix only inside a value", "configure", debFile, "OTHER=keeps "+oldEnvPrefix+"IN_A_VALUE\n"),
	)

	// Beside it, so the copy shares its filesystem and survives a reboot, and
	// gone once the rename has succeeded.
	It("makes the renamed copy beside the file, and removes it", func() {
		mktemp, err := exec.LookPath("mktemp")
		Expect(err).NotTo(HaveOccurred())
		argsLog := filepath.Join(GinkgoT().TempDir(), "mktemp-args")
		stub("mktemp", "printf '%s\\n' \"$*\" >>"+argsLog+"\nexec "+mktemp+" \"$@\"")
		Expect(os.WriteFile(envFile, []byte(beta1), 0o640)).To(Succeed())
		run("2", rpmFile)
		Expect(os.ReadFile(argsLog)).To(BeEquivalentTo(envFile + ".XXXXXX\n"))
		entries, err := os.ReadDir(filepath.Dir(envFile))
		Expect(err).NotTo(HaveOccurred())
		Expect(entries).To(HaveLen(1), "a renamed copy was left beside the file")
	})

	It("leaves the file whole, warns, and succeeds when the renamed copy cannot be made", func() {
		stub("mktemp", "exit 1")
		Expect(os.WriteFile(envFile, []byte(beta1), 0o640)).To(Succeed())
		out := run("2", rpmFile)
		Expect(out).To(ContainSubstring("could not rename the variables in " + envFile))
		Expect(out).NotTo(ContainSubstring("renamed the variables in"))
		Expect(os.ReadFile(envFile)).To(BeEquivalentTo(beta1))
	})

	It("keeps the renamed copy, and names it, when the file cannot be rewritten", func() {
		// The shell truncates the file before cat runs, so this is the state
		// a failed write leaves: the file empty, and the copy the only whole
		// one.
		stub("cat", "exit 1")
		tmpDir := GinkgoT().TempDir()
		stub("mktemp", "f="+tmpDir+"/renamed; : >\"$f\" && echo \"$f\"")
		Expect(os.WriteFile(envFile, []byte(beta1), 0o640)).To(Succeed())
		out := run("2", rpmFile)
		Expect(out).To(ContainSubstring("The renamed contents are in " + tmpDir + "/renamed"))
		Expect(out).NotTo(ContainSubstring("renamed the variables in"))
		Expect(os.ReadFile(filepath.Join(tmpDir, "renamed"))).To(BeEquivalentTo(renamed))
	})
})

var _ = Describe("postinstall's move of the old configuration directory", func() {
	// v1.0.0-beta2 moved the configuration from /etc/openvox-ca to
	// /etc/vx-cadno, and both binaries refuse to start on the default while a
	// file is left at the old path, so an upgrade must move it before the
	// restart that follows.
	var stubBin, oldDir, newDir string

	// The new default as the package has just installed it, and an operator's
	// edit of the old one.
	const shipped = "cadir: /etc/puppetlabs/puppet/ssl/ca\n"
	const edited = "cadir: /srv/ca\nport: 8141\n"
	// The release before's default as it stands: unedited, and naming the
	// serving credential this host was provisioned with.
	const released = "cadir: /etc/puppetlabs/puppet/ssl/ca\n" +
		"tls_cert: /etc/puppetlabs/puppet/ssl/certs/" + oldPackage + "-server.pem\n"

	run := func(arg string) string {
		GinkgoHelper()
		cmd := exec.Command("/bin/sh", "packaging/scripts/postinstall", arg)
		cmd.Env = append(append(os.Environ(), debHostPins()...),
			"PATH="+stubBin+":/usr/bin:/bin",
			"VX_CADNO_OLD_ETCDIR="+oldDir,
			"VX_CADNO_ETCDIR="+newDir,
		)
		out, err := cmd.CombinedOutput()
		Expect(err).NotTo(HaveOccurred(), string(out))
		return string(out)
	}

	write := func(path, content string) {
		GinkgoHelper()
		Expect(os.WriteFile(path, []byte(content), 0o640)).To(Succeed())
	}

	BeforeEach(func() {
		stubBin = GinkgoT().TempDir()
		for _, name := range []string{
			"systemctl", "systemd-sysusers", "getent", "groupadd", "useradd", "chown", "chmod",
			"ucf", "ucfr", "deb-systemd-helper", "deb-systemd-invoke", "dpkg-query",
		} {
			Expect(os.WriteFile(filepath.Join(stubBin, name), []byte("#!/bin/sh\nexit 0\n"), 0o755)).To(Succeed())
		}
		root := GinkgoT().TempDir()
		oldDir = filepath.Join(root, "etc-openvox-ca")
		newDir = filepath.Join(root, "etc-vx-cadno")
		Expect(os.Mkdir(oldDir, 0o755)).To(Succeed())
		Expect(os.Mkdir(newDir, 0o755)).To(Succeed())
		write(filepath.Join(newDir, "config.yaml"), shipped)
	})

	// Edited or not: the paths in it are the ones this host was provisioned
	// with, and the new default need not name the same ones.
	DescribeTable("moves config.yaml over the new default, and keeps the default beside it",
		func(arg, suffix, content string) {
			write(filepath.Join(oldDir, "config.yaml"), content)
			Expect(run(arg)).To(ContainSubstring("moved " + filepath.Join(oldDir, "config.yaml")))
			Expect(os.ReadFile(filepath.Join(newDir, "config.yaml"))).To(BeEquivalentTo(content))
			Expect(os.ReadFile(filepath.Join(newDir, "config.yaml"+suffix))).To(BeEquivalentTo(shipped))
			Expect(oldDir).NotTo(BeAnExistingFile(), "the emptied old directory was left behind")
		},
		Entry("the deb's, edited", "configure", ".dpkg-dist", edited),
		Entry("the rpm's, edited", "2", ".rpmnew", edited),
		Entry("the deb's, as the release before shipped it", "configure", ".dpkg-dist", released),
		Entry("the rpm's, as the release before shipped it", "2", ".rpmnew", released),
	)

	// A link makes the two paths one file, so it compares identical to itself,
	// and the identical-file branch would delete it. Where the old path is the
	// link's target, that is the only copy.
	DescribeTable("leaves alone a file the two paths share through a link",
		func(name string, link func()) {
			link()
			Expect(run("configure")).NotTo(ContainSubstring("moved"))
			Expect(os.ReadFile(filepath.Join(newDir, name))).To(BeEquivalentTo(edited),
				"the file the new path reads is gone or replaced")
		},
		Entry("config.yaml at the new path, linked to the old one", "config.yaml", func() {
			write(filepath.Join(oldDir, "config.yaml"), edited)
			Expect(os.Remove(filepath.Join(newDir, "config.yaml"))).To(Succeed())
			Expect(os.Symlink(filepath.Join(oldDir, "config.yaml"), filepath.Join(newDir, "config.yaml"))).To(Succeed())
		}),
		Entry("ctl.yaml at the new path, linked to the old one", "ctl.yaml", func() {
			write(filepath.Join(oldDir, "ctl.yaml"), edited)
			Expect(os.Symlink(filepath.Join(oldDir, "ctl.yaml"), filepath.Join(newDir, "ctl.yaml"))).To(Succeed())
		}),
		Entry("the new directory, linked to the old one", "config.yaml", func() {
			write(filepath.Join(oldDir, "config.yaml"), edited)
			Expect(os.RemoveAll(newDir)).To(Succeed())
			Expect(os.Symlink(oldDir, newDir)).To(Succeed())
		}),
		Entry("config.yaml at the old path, linked to the new one", "config.yaml", func() {
			write(filepath.Join(newDir, "config.yaml"), edited)
			Expect(os.Symlink(filepath.Join(newDir, "config.yaml"), filepath.Join(oldDir, "config.yaml"))).To(Succeed())
		}),
		Entry("the old directory, linked to the new one", "config.yaml", func() {
			write(filepath.Join(newDir, "config.yaml"), edited)
			Expect(os.Remove(oldDir)).To(Succeed())
			Expect(os.Symlink(newDir, oldDir)).To(Succeed())
		}),
	)

	It("removes a config.yaml identical to the new one", func() {
		write(filepath.Join(oldDir, "config.yaml"), shipped)
		Expect(run("configure")).NotTo(ContainSubstring("moved"))
		Expect(os.ReadFile(filepath.Join(newDir, "config.yaml"))).To(BeEquivalentTo(shipped))
		Expect(oldDir).NotTo(BeAnExistingFile())
	})

	It("moves ctl.yaml when nothing is at the new path", func() {
		write(filepath.Join(oldDir, "ctl.yaml"), "server_url: https://ca.example.com:8140\n")
		Expect(run("configure")).To(ContainSubstring("moved " + filepath.Join(oldDir, "ctl.yaml")))
		Expect(os.ReadFile(filepath.Join(newDir, "ctl.yaml"))).To(BeEquivalentTo("server_url: https://ca.example.com:8140\n"))
		Expect(oldDir).NotTo(BeAnExistingFile())
	})

	// The package ships no ctl.yaml, so one at the new path is the operator's,
	// and so is the choice between them.
	It("leaves both ctl.yaml files when they differ, and says so", func() {
		write(filepath.Join(oldDir, "ctl.yaml"), "server_url: https://old.example.com:8140\n")
		write(filepath.Join(newDir, "ctl.yaml"), "server_url: https://new.example.com:8140\n")
		Expect(run("configure")).To(ContainSubstring("both " + filepath.Join(oldDir, "ctl.yaml")))
		Expect(os.ReadFile(filepath.Join(oldDir, "ctl.yaml"))).To(BeEquivalentTo("server_url: https://old.example.com:8140\n"))
		Expect(os.ReadFile(filepath.Join(newDir, "ctl.yaml"))).To(BeEquivalentTo("server_url: https://new.example.com:8140\n"))
	})

	It("leaves anything else in the old directory, and the directory with it", func() {
		write(filepath.Join(oldDir, "config.yaml"), edited)
		write(filepath.Join(oldDir, "autosign.conf"), "*.example.com\n")
		run("configure")
		Expect(filepath.Join(oldDir, "autosign.conf")).To(BeAnExistingFile())
		Expect(filepath.Join(oldDir, "config.yaml")).NotTo(BeAnExistingFile())
	})

	// The service refuses to start while the old file is there, so a restart
	// that came first would leave it down. Each format's restart is stubbed
	// to record whether the old file was still in place when it ran.
	DescribeTable("moves the file before it restarts the service",
		func(tool, want string, args ...string) {
			write(filepath.Join(oldDir, "config.yaml"), edited)
			runtime := GinkgoT().TempDir()
			log := filepath.Join(GinkgoT().TempDir(), "restarts")
			Expect(os.WriteFile(filepath.Join(stubBin, tool), []byte("#!/bin/sh\n"+
				"if [ -e "+filepath.Join(oldDir, "config.yaml")+" ]; then w=old-still-there; else w=moved; fi\n"+
				"printf '%s %s\\n' \"$*\" \"$w\" >>"+log+"\n"), 0o755)).To(Succeed())
			cmd := exec.Command("/bin/sh", append([]string{"packaging/scripts/postinstall"}, args...)...)
			cmd.Env = append(append(os.Environ(), debHostPins()...),
				"PATH="+stubBin+":/usr/bin:/bin",
				"VX_CADNO_OLD_ETCDIR="+oldDir,
				"VX_CADNO_ETCDIR="+newDir,
				"VX_CADNO_SYSTEMD_RUNTIME="+runtime,
			)
			out, err := cmd.CombinedOutput()
			Expect(err).NotTo(HaveOccurred(), string(out))
			Expect(os.ReadFile(log)).To(ContainSubstring(want + " moved\n"))
			Expect(os.ReadFile(log)).NotTo(ContainSubstring("old-still-there"))
		},
		Entry("the rpm's try-restart", "systemctl", "try-restart vx-cadno.service", "2"),
		Entry("the deb's restart", "deb-systemd-invoke", "restart vx-cadno.service", "configure", "1.0.0~beta1"),
	)

	It("does nothing on a host that never had the old directory", func() {
		Expect(os.Remove(oldDir)).To(Succeed())
		Expect(run("configure")).NotTo(ContainSubstring("moved"))
		Expect(os.ReadFile(filepath.Join(newDir, "config.yaml"))).To(BeEquivalentTo(shipped))
		Expect(filepath.Join(newDir, "config.yaml.dpkg-dist")).NotTo(BeAnExistingFile())
	})
})
