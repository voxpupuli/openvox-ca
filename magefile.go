//go:build mage

// Copyright (C) 2026 Trevor Vaughan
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
	"bufio"
	"bytes"
	"compress/gzip"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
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
	"sync"
	"time"
	"unicode"

	"github.com/goreleaser/nfpm/v2"
	_ "github.com/goreleaser/nfpm/v2/deb"
	_ "github.com/goreleaser/nfpm/v2/rpm"
	"github.com/magefile/mage/mg"
	"github.com/magefile/mage/sh"
	yaml "go.yaml.in/yaml/v3"

	"github.com/caarlos0/env/v11"
	openbao "github.com/openbao/openbao/api/v2"

	"github.com/google/go-containerregistry/pkg/name"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	daemon "github.com/google/go-containerregistry/pkg/v1/daemon"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/google/go-containerregistry/pkg/v1/tarball"
)

// -- Namespaces ----------------------------------------------------------------

type Build mg.Namespace   // build:all  build:fips  build:dist  build:distVariant  build:unit  build:packages
type Test mg.Namespace    // test:unit  test:magefile  test:mixin  test:integcompose  test:integcomposefips  test:loadcompose  test:bench  test:failureLogHelpers  test:fixtureCommands  test:puppet  test:puppetfips  test:migrationHelpers  test:migration  test:backendsRedis  test:backendsRedisGo  test:backendsPostgres  test:backendsMySQL  test:backendsOpenBao  test:backendsEtcd
type Dev mg.Namespace     // dev:check  dev:lint  dev:vulncheck  dev:vulncheckSince  dev:tidy  dev:clean  dev:container
type Release mg.Namespace // release:prepare
type Chart mg.Namespace   // chart:version  chart:lint  chart:validate  chart:schemaCache  chart:test  chart:package

// -- Helpers ------------------------------------------------------------------─

func ensureBinDir() (string, error) {
	dir, err := os.Getwd()
	if err != nil {
		return "", err
	}
	binDir := filepath.Join(dir, "bin")
	if err := os.MkdirAll(binDir, 0755); err != nil {
		return "", err
	}
	return binDir, nil
}

// systemInfo returns REPORT_* environment variables describing the host system
// so they can be passed to k6 containers and included in benchmark reports.
// Values are best-effort; any item that cannot be determined is omitted.
func systemInfo() map[string]string {
	info := map[string]string{}

	if h, err := os.Hostname(); err == nil {
		info["REPORT_HOST"] = h
	}
	info["REPORT_CPUS"] = strconv.Itoa(runtime.NumCPU())

	// Memory total: /proc/meminfo on Linux, sysctl on macOS/BSD.
	if data, err := os.ReadFile("/proc/meminfo"); err == nil {
		for _, line := range strings.SplitN(string(data), "\n", 50) {
			if strings.HasPrefix(line, "MemTotal:") {
				if fields := strings.Fields(line); len(fields) >= 2 {
					if kb, err := strconv.ParseInt(fields[1], 10, 64); err == nil {
						info["REPORT_MEM_GB"] = fmt.Sprintf("%.1f", float64(kb)/1048576)
					}
				}
				break
			}
		}
	} else if out, err := exec.Command("sysctl", "-n", "hw.memsize").Output(); err == nil {
		if n, err := strconv.ParseInt(strings.TrimSpace(string(out)), 10, 64); err == nil {
			info["REPORT_MEM_GB"] = fmt.Sprintf("%.1f", float64(n)/1073741824)
		}
	}

	// Kernel/OS: uname -sr works on Linux, macOS, and BSDs.
	if out, err := exec.Command("uname", "-sr").Output(); err == nil {
		info["REPORT_KERNEL"] = strings.TrimSpace(string(out))
	}

	return info
}

// -- build:* ------------------------------------------------------------------─

// All compiles both binaries (vx-cadno and vx-cadno-ctl) to bin/.
func (Build) All() error {
	env := map[string]string{"CGO_ENABLED": "0"}

	fmt.Println("Building...")
	binDir, err := ensureBinDir()
	if err != nil {
		return err
	}

	ext := ""
	if runtime.GOOS == "windows" {
		ext = ".exe"
	}

	if err := sh.RunWithV(env, "go", "build",
		"-o", filepath.Join(binDir, "vx-cadno"+ext),
		"./cmd/vx-cadno"); err != nil {
		return err
	}

	return sh.RunWithV(env, "go", "build",
		"-o", filepath.Join(binDir, "vx-cadno-ctl"+ext),
		"./cmd/vx-cadno-ctl")
}

// FIPS compiles vx-cadno with GOEXPERIMENT=boringcrypto for FIPS compliance
// (Linux/amd64 only). Output: bin/vx-cadno and bin/vx-cadno-ctl.
func (Build) FIPS() error {
	fmt.Println("Building FIPS compliant binary...")

	targetOS := os.Getenv("GOOS")
	if targetOS == "windows" {
		fmt.Println("WARNING: FIPS mode (boringcrypto) is NOT supported on Windows.")
		fmt.Println("  The build will continue, but it will create a LINUX binary (GOOS=linux).")
	} else if targetOS == "" && runtime.GOOS == "windows" {
		fmt.Println("WARNING: You are building on Windows, but FIPS mode requires Linux.")
		fmt.Println("  Cross-compiling LINUX binaries (bin/vx-cadno, bin/vx-cadno-ctl). These will not run on Windows.")
	}

	binDir, err := ensureBinDir()
	if err != nil {
		return err
	}

	env := map[string]string{
		"GOEXPERIMENT": "boringcrypto",
		"CGO_ENABLED":  "1",
		"GOOS":         "linux",
		"GOARCH":       "amd64",
	}

	if err := sh.RunWith(env, "go", "build",
		"-o", filepath.Join(binDir, "vx-cadno"),
		"./cmd/vx-cadno"); err != nil {
		return err
	}

	return sh.RunWith(env, "go", "build",
		"-o", filepath.Join(binDir, "vx-cadno-ctl"),
		"./cmd/vx-cadno-ctl")
}

// releaseVersion extracts the Version constant from internal/version, the
// single source of truth for the release version. Parsed from source rather
// than imported so that editing the constant never requires rebuilding the
// mage binary to be picked up.
func releaseVersion() (string, error) {
	src, err := os.ReadFile(filepath.Join("internal", "version", "version.go"))
	if err != nil {
		return "", err
	}
	m := regexp.MustCompile(`(?m)^const Version = "([^"]+)"$`).FindSubmatch(src)
	if m == nil {
		return "", fmt.Errorf("could not find the Version constant in internal/version/version.go")
	}
	return string(m[1]), nil
}

// fipsCrossCC returns the C compiler needed to link the boringcrypto syso for
// a FIPS build targeting goarch. Cross-linking from a different architecture
// needs the matching GNU cross toolchain (on Debian/Ubuntu: the
// gcc-aarch64-linux-gnu / gcc-x86-64-linux-gnu packages). Returns "" when the
// default compiler is fine (native Linux build) or when CC is already set in
// the environment (respected as an override).
func fipsCrossCC(goarch string) string {
	if os.Getenv("CC") != "" {
		return ""
	}
	if runtime.GOOS == "linux" && runtime.GOARCH == goarch {
		return ""
	}
	switch goarch {
	case "amd64":
		return "x86_64-linux-gnu-gcc"
	case "arm64":
		return "aarch64-linux-gnu-gcc"
	}
	return ""
}

// workflowMatrixVariants extracts the `variant:` values from the
// strategy.matrix.include list of the named job in a workflow YAML document.
func workflowMatrixVariants(src []byte, job string) ([]string, error) {
	var doc struct {
		Jobs map[string]struct {
			Strategy struct {
				Matrix struct {
					Include []map[string]any `yaml:"include"`
				} `yaml:"matrix"`
			} `yaml:"strategy"`
		} `yaml:"jobs"`
	}
	if err := yaml.Unmarshal(src, &doc); err != nil {
		return nil, err
	}
	j, ok := doc.Jobs[job]
	if !ok {
		return nil, fmt.Errorf("job %q not found", job)
	}
	var names []string
	for _, inc := range j.Strategy.Matrix.Include {
		if v, ok := inc["variant"].(string); ok {
			names = append(names, v)
		}
	}
	if len(names) == 0 {
		return nil, fmt.Errorf("job %q has no matrix include entries with a variant key", job)
	}
	return names, nil
}

// workflowRunScripts returns the shell of a workflow's `run:` steps, with
// comment lines removed. Pass a job name for one job's steps in order, or ""
// for every job's.
//
// This exists so the checks below match what a workflow *runs* rather than
// what its file *contains*. A workflow file carries long explanatory comments
// that quote the very commands the checks look for, so a raw byte search can be
// satisfied by prose describing a step instead of by the step.
// `regexp.FindSubmatch` returns the first match in the file, so a comment above
// the real site does not merely also match -- it is matched instead, and the
// real site is then free to lose an operand silently.
//
// Comment lines inside a run scalar are stripped for the same reason: parsing
// the YAML removes `#` comments between steps but not the ones inside a block
// scalar, which is shell text as far as the parser is concerned.
func workflowRunScripts(src []byte, job string) (string, error) {
	var doc struct {
		Jobs map[string]struct {
			Steps []struct {
				Run string `yaml:"run"`
			} `yaml:"steps"`
		} `yaml:"jobs"`
	}
	if err := yaml.Unmarshal(src, &doc); err != nil {
		return "", err
	}
	names := slices.Sorted(maps.Keys(doc.Jobs))
	if job != "" {
		if _, ok := doc.Jobs[job]; !ok {
			return "", fmt.Errorf("job %q not found", job)
		}
		names = []string{job}
	}
	var b strings.Builder
	scripts := 0
	for _, name := range names {
		for _, step := range doc.Jobs[name].Steps {
			if step.Run == "" {
				continue
			}
			scripts++
			for _, line := range strings.Split(step.Run, "\n") {
				if isCommentLine(line) {
					continue
				}
				b.WriteString(line)
				b.WriteByte('\n')
			}
		}
	}
	// Counted, not measured by b.Len(). Splitting an empty Run yields one
	// empty line, so a step that is purely `uses:` still wrote a newline and
	// the length test could only ever fire on a job with no steps at all --
	// which workflow YAML does not produce. The branch was dead.
	if scripts == 0 {
		return "", fmt.Errorf("%s has no run: steps", describeJobScope(job))
	}
	return b.String(), nil
}

// describeJobScope names what a workflowRunScripts call was looking at, so its
// errors read correctly for both call shapes rather than saying `job ""`.
func describeJobScope(job string) string {
	if job == "" {
		return "no job in the workflow"
	}
	return fmt.Sprintf("job %q", job)
}

// workflowStepUses returns the `uses:` reference of every step in one job, in
// order. Separate from workflowRunScripts because the two answer different
// questions: what a job *runs* as shell, and what it *pulls in* as an action.
func workflowStepUses(src []byte, job string) ([]string, error) {
	var doc struct {
		Jobs map[string]struct {
			Steps []struct {
				Uses string `yaml:"uses"`
			} `yaml:"steps"`
		} `yaml:"jobs"`
	}
	if err := yaml.Unmarshal(src, &doc); err != nil {
		return nil, err
	}
	j, ok := doc.Jobs[job]
	if !ok {
		return nil, fmt.Errorf("job %q not found", job)
	}
	out := make([]string, 0, len(j.Steps))
	for _, step := range j.Steps {
		if step.Uses != "" {
			out = append(out, step.Uses)
		}
	}
	return out, nil
}

// shellVariantList extracts the variant names iterated by the
// `for variant in ...; do` loop in the release workflow's checksum step.
func shellVariantList(src []byte) ([]string, error) {
	m := regexp.MustCompile(`for variant in ([a-z0-9_ ]+); do`).FindSubmatch(src)
	if m == nil {
		return nil, fmt.Errorf("no 'for variant in ...; do' loop found")
	}
	return strings.Fields(string(m[1])), nil
}

// sbomFormatsPerVariant is the number of SBOM documents published for each
// release variant: SPDX-JSON and CycloneDX-JSON, both emitted from a single
// Syft scan by .github/actions/generate-sbom. It is the multiplier between
// distVariants() and release.yml's SBOM-count literal.
//
// It is not taken on trust: verifyDistVariantsIn counts the -o formats the
// action actually emits and refuses a mismatch, so this constant cannot
// quietly stop describing the action it names.
const sbomFormatsPerVariant = 2

// verifyDistVariants asserts that every hand-maintained copy of the release
// variant list in the workflows agrees with distVariants(), the single source
// of truth. Wired into dev:check so a variant added or renamed in one place
// but not the others fails CI loudly instead of silently shipping an
// incomplete release. The checked copies: ci.yml's dist job matrix,
// release.yml's build job matrix, release.yml's checksum-step shell loop and
// its tarball-, SBOM- and package-count literals, and the generate-sbom
// action's output format count. packages.yml's copies of the PACKAGED subset
// -- its build step's variant list and its install matrix -- are held to
// packagedDistVariants() by verifyPackageLegsIn, called from here.
//
// It also enforces two things that are not copies of a list, and they are
// named here because a reader who stops at the paragraph above will not expect
// them. First, an absolute floor: the sites where an omission is silent -- the
// checksums.txt operand list and the gh release create asset list -- must name
// every published extension, because every check above is a comparison between
// copies and is satisfied by dropping a whole set from one site. Second, that
// some step runs distPackageBuildCommand at all, so the package counts are not
// guarding a workflow that has stopped building packages.
//
// The release job's confinement -- no mage, no local action, no checkout -- was
// once checked here too and is now verifyReleaseJobConfinement, with its own
// banner in Dev.Check. It is a security property rather than a list property,
// and reporting it under "Checking release variant lists..." pointed the reader
// at the wrong file.
func verifyDistVariants() error {
	ciSrc, err := os.ReadFile(filepath.Join(".github", "workflows", "ci.yml"))
	if err != nil {
		return err
	}
	relSrc, err := os.ReadFile(filepath.Join(".github", "workflows", "release.yml"))
	if err != nil {
		return err
	}
	sbomSrc, err := os.ReadFile(filepath.Join(".github", "actions", "generate-sbom", "action.yml"))
	if err != nil {
		return err
	}
	pkgSrc, err := os.ReadFile(filepath.Join(".github", "workflows", "packages.yml"))
	if err != nil {
		return err
	}
	return errors.Join(verifyDistVariantsIn(ciSrc, relSrc, sbomSrc),
		verifyPackageLegsIn(pkgSrc, packagedDistVariants(), packageFormats))
}

// distVariantBuildRE matches one `mage build:distVariant <name>` in a step's
// shell.
var distVariantBuildRE = regexp.MustCompile(`(?m)\bmage build:distVariant (\S+)`)

// verifyPackageLegsIn holds packages.yml (#254) to the packaged variants: its
// build job must build exactly their tarballs, which `mage build:packages`
// needs all of, and its install job must have one leg per format per packaged
// architecture. The second is the one that matters. A newly packaged
// architecture breaks the build step loudly, and fixing that alone would leave
// its packages built on every pull request and installed by none -- the gap the
// legs exist to close, reopened without a failure anywhere.
func verifyPackageLegsIn(src []byte, packaged []distVariantSpec, formats []string) error {
	var errs []error

	var wantVariants []string
	wantLegs := map[string]bool{}
	for _, v := range packaged {
		wantVariants = append(wantVariants, v.name)
		goarch, err := variantGOARCH(v)
		if err != nil {
			return err
		}
		for _, f := range formats {
			wantLegs[f+"/"+goarch] = true
		}
	}
	slices.Sort(wantVariants)

	script, err := workflowRunScripts(src, "build")
	if err != nil {
		errs = append(errs, fmt.Errorf("packages.yml: %w", err))
	} else {
		var built []string
		for _, m := range distVariantBuildRE.FindAllStringSubmatch(script, -1) {
			built = append(built, m[1])
		}
		slices.Sort(built)
		if !slices.Equal(built, wantVariants) {
			errs = append(errs, fmt.Errorf("packages.yml's build job builds variants %v, but packagedDistVariants() "+
				"in magefile.go is %v; update them together", built, wantVariants))
		}
	}

	var doc struct {
		Jobs map[string]struct {
			Strategy struct {
				Matrix struct {
					Include []map[string]any `yaml:"include"`
				} `yaml:"matrix"`
			} `yaml:"strategy"`
		} `yaml:"jobs"`
	}
	if err := yaml.Unmarshal(src, &doc); err != nil {
		return errors.Join(append(errs, fmt.Errorf("packages.yml: %w", err))...)
	}
	install, ok := doc.Jobs["install"]
	if !ok {
		return errors.Join(append(errs, errors.New("packages.yml has no install job"))...)
	}
	gotLegs := map[string]bool{}
	for _, inc := range install.Strategy.Matrix.Include {
		f, _ := inc["format"].(string)
		a, _ := inc["arch"].(string)
		gotLegs[f+"/"+a] = true
	}
	for _, leg := range slices.Sorted(maps.Keys(wantLegs)) {
		if !gotLegs[leg] {
			errs = append(errs, fmt.Errorf("packages.yml's install job has no %s leg, so that package is built on "+
				"every pull request and installed by none", leg))
		}
	}
	for _, leg := range slices.Sorted(maps.Keys(gotLegs)) {
		if !wantLegs[leg] {
			errs = append(errs, fmt.Errorf("packages.yml's install job has a %s leg, which no packaged variant and "+
				"format in magefile.go produces", leg))
		}
	}
	return errors.Join(errs...)
}

// verifyDistVariantsIn is verifyDistVariants over caller-supplied workflow
// contents, split out so the mismatch branches are testable without touching
// the real workflow files.
func verifyDistVariantsIn(ciSrc, relSrc, sbomSrc []byte) error {
	want := make([]string, 0, len(distVariants()))
	for _, v := range distVariants() {
		want = append(want, v.name)
	}
	sortedWant := slices.Sorted(slices.Values(want))

	// The release job's shell, parsed and stripped of comment lines, is what
	// every shell-shaped check below reads. Reading the file instead lets a
	// comment quoting a command be found in that command's place -- see
	// workflowRunScripts. The loop below was doing exactly that before the
	// package checks were added, so this is one fix for four checks rather
	// than three new ones beside an old one left as a trap.
	relScript, err := workflowRunScripts(relSrc, "release")
	if err != nil {
		return fmt.Errorf("release.yml: %w", err)
	}

	checks := []struct {
		where string
		got   func() ([]string, error)
	}{
		{"ci.yml dist job matrix", func() ([]string, error) { return workflowMatrixVariants(ciSrc, "dist") }},
		{"release.yml build job matrix", func() ([]string, error) { return workflowMatrixVariants(relSrc, "build") }},
		{"release.yml checksum-step shell loop", func() ([]string, error) { return shellVariantList([]byte(relScript)) }},
	}
	for _, c := range checks {
		got, err := c.got()
		if err != nil {
			return fmt.Errorf("%s: %w", c.where, err)
		}
		if !slices.Equal(slices.Sorted(slices.Values(got)), sortedWant) {
			return fmt.Errorf("%s lists variants %v, but distVariants() in magefile.go defines %v; update them together",
				c.where, got, want)
		}
	}

	// The checksum step also asserts exact artefact counts: one tarball per
	// variant, sbomFormatsPerVariant SBOM documents per variant, and one
	// package per format per packaged variant. Every literal is checked,
	// because a variant added to every list above but missed here would leave
	// the release publishing fewer artefacts than it built while every matrix
	// still agreed.
	//
	// The package counts are keyed on packagedDistVariants() rather than on
	// every variant -- see distVariantSpec.packaged for why those differ --
	// and there is one literal per format rather than a single total. A total
	// of four is satisfied by four .deb files and no .rpm at all; two counts
	// of two are not, and they name the format that went missing.
	packagedWant := packagedDistVariants()

	// Both emptiness cases are abstention, not "packaging is switched off".
	// With either list empty every package check below passes vacuously --
	// the counts loop adds no entries, packageExtensionsIn filters everything
	// away, and the set comparison holds between two empty sets -- while
	// release.yml goes on counting, checksumming and publishing packages.
	// Caught here rather than left to fall through, because further down the
	// symptom is sbomExtensionsIn's catch-all reporting .deb and .rpm as
	// documents generate-sbom does not write, which sends the reader to
	// entirely the wrong place.
	if err := verifyPackageSetNonEmpty(packageFormats, packagedWant); err != nil {
		return err
	}

	type artefactCount struct {
		what     string
		pattern  string
		expected int
	}
	counts := []artefactCount{
		{"tarballs", `"\$tarballs" -ne (\d+)`, len(want)},
		{"SBOMs", `"\$sboms" -ne (\d+)`, len(want) * sbomFormatsPerVariant},
	}
	for _, f := range packageFormats {
		counts = append(counts, artefactCount{
			what:     f + "s",
			pattern:  `"\$` + f + `s" -ne (\d+)`,
			expected: len(packagedWant),
		})
	}
	for _, c := range counts {
		m := regexp.MustCompile(c.pattern).FindSubmatch([]byte(relScript))
		if m == nil {
			return fmt.Errorf("release.yml: no %s-count check matching %q", c.what, c.pattern)
		}
		if count, _ := strconv.Atoi(string(m[1])); count != c.expected {
			return fmt.Errorf("release.yml expects %s %s, but distVariants() implies %d; update them together",
				m[1], c.what, c.expected)
		}
	}

	// And the multiplier itself. sbomFormatsPerVariant claims to be the number
	// of formats generate-sbom emits; count the action's -o flags and hold it
	// to that. Without this the constant is a hand-maintained mirror sitting
	// inside the very function that exists to check hand-maintained mirrors:
	// a format added to the action alone would leave every count above
	// self-consistent and wrong.
	const sbomOutputPattern = `-o "([a-z0-9-]+)=dist/\$\{base\}(\.[a-z0-9.]+)"`
	formats := regexp.MustCompile(sbomOutputPattern).FindAllSubmatch(sbomSrc, -1)
	if len(formats) == 0 {
		// Distinct from a miscount: the guard could not see any output flags
		// at all, which usually means the action's shell was reshaped rather
		// than that it stopped emitting SBOMs. Say which pattern stopped
		// matching, so the fix is not a hunt.
		return fmt.Errorf("generate-sbom: no SBOM output flags matching %q", sbomOutputPattern)
	}
	emitted := make([]string, 0, len(formats))
	written := make([]string, 0, len(formats))
	for _, f := range formats {
		emitted = append(emitted, string(f[1]))
		written = append(written, string(f[2]))
	}
	if len(formats) != sbomFormatsPerVariant {
		return fmt.Errorf("generate-sbom emits %d SBOM format(s) %v, but sbomFormatsPerVariant is %d; update them together",
			len(formats), emitted, sbomFormatsPerVariant)
	}

	// The count agreeing is not enough. release.yml names the documents by file
	// extension in five separate places — the build job's upload-artifact list,
	// the checksum step's per-variant globs, its SBOM-count glob, its sha256sum
	// operands, and the release step's asset list — every one a hand-maintained
	// copy of the names the action chooses.
	//
	// Two things can go wrong. A format's output file is renamed, so a glob
	// finds nothing at tag time; that is caught by comparing the per-variant
	// globs against what the action writes. Or a third format is added and one
	// of the five sites is missed, which is worse: miss the sha256sum operands
	// and the document is published but never summed, so it is absent from
	// checksums.txt and therefore absent from the attestation, whose subjects
	// are that file's lines. A silently unattested artefact.
	//
	// The second is caught without pinning five regexes to release.yml's exact
	// shape — which would make this guard fragile against anyone reformatting
	// the workflow — by requiring every extension to be named the same number
	// of times. Any site that lists one document and not another breaks the
	// equality, wherever it is and however it is written.
	globbed := sbomExtensionsIn(relSrc)
	distinct := slices.Compact(slices.Sorted(slices.Values(globbed)))
	if !slices.Equal(distinct, slices.Sorted(slices.Values(written))) {
		return fmt.Errorf("generate-sbom writes %v, but release.yml names %v; update them together",
			written, distinct)
	}
	if err := verifyExtensionParity(globbed, written, "SBOM document"); err != nil {
		return err
	}

	// The packages get the same treatment, and for the same reason. They are
	// named at four sites -- the packaging job's upload list, the checksum
	// step's two count globs, its sha256sum operands and the release step's
	// asset list -- and the site that matters is the sha256sum: a package
	// missing from checksums.txt is published unattested, because the
	// attestation's subjects are exactly that file's lines.
	//
	// The set check is the other half, and it works in one direction only:
	// a format in packageFormats that release.yml names nowhere would be built
	// by `mage build:packages` and then silently left behind in dist/. The
	// converse -- release.yml naming a format packageFormats does not define
	// -- cannot reach here, because packageExtensionsIn filters through
	// packageExtensions(), so pkgGlobbed is always a subset of pkgWant. That
	// case is caught, but by sbomExtensionsIn's catch-all above, which reports
	// it as an extension generate-sbom does not write. Said here because the
	// error a maintainer sees names the SBOMs, and a comment claiming this
	// check catches it would send them to the wrong place.
	pkgWant := packageExtensions()
	pkgGlobbed := packageExtensionsIn(relSrc)
	pkgDistinct := slices.Compact(slices.Sorted(slices.Values(pkgGlobbed)))
	if !slices.Equal(pkgDistinct, slices.Sorted(slices.Values(pkgWant))) {
		return fmt.Errorf("packageFormats implies %v, but release.yml names %v; update them together",
			pkgWant, pkgDistinct)
	}
	if err := verifyExtensionParity(pkgGlobbed, pkgWant, "package"); err != nil {
		return err
	}

	// Everything above is relative: it compares copies of a list against each
	// other, and every comparison is satisfied by dropping a whole set at
	// once. Delete `*.deb *.rpm` from the sha256sum operands together and the
	// mention counts fall from four to three in step, parity holds, the set
	// check still sees both formats at the three remaining sites, and the
	// count literals are in a different part of the step entirely -- so the
	// guard passes while the release publishes two packages that appear in no
	// line of checksums.txt, and therefore in no subject of the attestation.
	// That is not a contrived edit: it is what a rebase or merge taking main's
	// side of that one line produces.
	//
	// So the sites that cannot be allowed to lose an artefact are named
	// outright. This is the same lesson as the sibling guard below, whose
	// `merging == 0` branch exists because a guard that finds nothing to guard
	// has abstained rather than passed.
	published := make([]string, 0, 1+len(written)+len(pkgWant))
	published = append(published, distArchiveExtension)
	published = append(published, written...)
	published = append(published, pkgWant...)
	if err := verifyArtefactSites(relScript, published); err != nil {
		return err
	}

	// And the packaging itself. Delete the whole `package` job and every check
	// above still passes -- the release job's counts, globs and asset list are
	// untouched -- leaving a gate that would first fail at tag time on
	// "Expected 2 release deb packages, found 0", which is precisely the
	// failure this function exists to move earlier.
	// Every job's shell, not the file: the step this looks for is described in
	// a comment directly above itself, so a file-wide byte search would be
	// satisfied by that comment alone -- and commenting out the `run:` line
	// while leaving its comment block is exactly the shape a "disable
	// packaging while I debug this tag" edit takes.
	allScripts, err := workflowRunScripts(relSrc, "")
	if err != nil {
		return fmt.Errorf("release.yml: %w", err)
	}
	if !strings.Contains(allScripts, distPackageBuildCommand) {
		return fmt.Errorf("release.yml: no step runs %q, so the package counts and globs guard nothing; "+
			"if packaging was removed, drop packageFormats and the packaged field with them; if it moved, "+
			"teach verifyDistVariantsIn to find it in its new job -- but see below for the one job it may "+
			"not move into", distPackageBuildCommand)
	}

	return nil
}

// attestationIdentity is one signing identity docs/installing.md's verification steps
// pin: the workflow that signs, the text docs/installing.md pins it by, and the
// attestations it makes, counted exactly. Covered by the 1.0.0 public API
// (releasing/versioning.md, item 8): renaming the workflow, moving or dropping an
// attestation, or changing the predicate one carries breaks every verification
// an operator has scripted, and needs a major release.
type attestationIdentity struct {
	workflow   string // file under .github/workflows
	readme     string // what docs/installing.md pins the identity by
	provenance int    // actions/attest steps that keep the default SLSA v1 provenance predicate
	sboms      int    // actions/attest steps that attest an SBOM (sbom-path)
}

// attestationIdentities are the signing identities docs/installing.md pins. The release
// tarballs and packages carry one provenance bundle (`gh attestation verify
// --signer-workflow`, and cosign's slsaprovenance1); each image carries
// provenance per platform and for its index, and an SPDX and a CycloneDX SBOM
// (`--predicate-type`); the chart carries provenance.
var attestationIdentities = []attestationIdentity{
	{"release.yml", "--signer-workflow voxpupuli/vx-cadno/.github/workflows/release.yml", 1, 0},
	{"container-images.yml", "--signer-workflow voxpupuli/vx-cadno/.github/workflows/container-images.yml", 2, 2},
	{"helm-chart.yml", `^https://github\.com/voxpupuli/vx-cadno/\.github/workflows/helm-chart\.yml@refs/tags/v`, 1, 0},
}

// attestInputs are the actions/attest inputs that choose subjects or how the
// bundle is stored, plus sbom-path, which the attestationIdentity counts
// separately. Anything else may change the predicate, which is public API, so
// it is refused rather than guessed about: an allowlist, because the action's
// predicate inputs have grown before.
var attestInputs = map[string]bool{
	"subject-checksums": true, "subject-path": true, "subject-digest": true, "subject-name": true,
	"push-to-registry": true, "show-summary": true, "github-token": true, "sbom-path": true,
}

// verifyAttestations asserts that each workflow docs/installing.md tells operators to
// verify against still makes the attestations they verify: for each identity in
// attestationIdentities, docs/installing.md still pins it, the workflow runs exactly the
// counted actions/attest steps, every such step uses only attestInputs (so a
// provenance step keeps the action's default SLSA v1 predicate,
// https://slsa.dev/provenance/v1, which `cosign --type slsaprovenance1`
// selects), and every job that attests grants the id-token and attestations
// permissions it signs with. The release read-back checks a published bundle
// after the fact; this catches the change before a tag is cut. Wired into
// dev:check.
func verifyAttestations() error {
	readme, err := os.ReadFile("docs/installing.md")
	if err != nil {
		return err
	}
	sources := map[string][]byte{}
	for _, id := range attestationIdentities {
		src, err := os.ReadFile(filepath.Join(".github", "workflows", id.workflow))
		if err != nil {
			return err
		}
		sources[id.workflow] = src
	}
	return verifyAttestationsIn(attestationIdentities, sources, readme)
}

// verifyAttestationsIn is verifyAttestations over caller-supplied content, so
// its refusals are testable without touching the real files.
func verifyAttestationsIn(identities []attestationIdentity, sources map[string][]byte, readme []byte) error {
	for _, id := range identities {
		where := ".github/workflows/" + id.workflow
		if !bytes.Contains(readme, []byte(id.readme)) {
			return fmt.Errorf("docs/installing.md no longer pins %s by %q; the signing identity is public API "+
				"(docs/development/releasing/versioning.md), so changing it needs a major release", where, id.readme)
		}
		var doc struct {
			Jobs map[string]struct {
				Permissions map[string]string `yaml:"permissions"`
				Steps       []struct {
					Name string            `yaml:"name"`
					Uses string            `yaml:"uses"`
					With map[string]string `yaml:"with"`
				} `yaml:"steps"`
			} `yaml:"jobs"`
		}
		if err := yaml.Unmarshal(sources[id.workflow], &doc); err != nil {
			return fmt.Errorf("parsing %s: %w", where, err)
		}
		provenance, sboms := 0, 0
		for name, job := range doc.Jobs {
			attests := false
			for _, step := range job.Steps {
				if !strings.HasPrefix(step.Uses, "actions/attest@") {
					continue
				}
				attests = true
				for key := range step.With {
					if !attestInputs[key] {
						return fmt.Errorf("%s job %s step %q sets %s, which may change the predicate its "+
							"bundle carries; the predicate type docs/installing.md verifies is public API "+
							"(docs/development/releasing/versioning.md)", where, name, step.Name, key)
					}
				}
				if _, sbom := step.With["sbom-path"]; sbom {
					sboms++
				} else {
					provenance++
				}
			}
			if !attests {
				continue
			}
			for _, perm := range []string{"id-token", "attestations"} {
				if job.Permissions[perm] != "write" {
					return fmt.Errorf("%s job %s does not grant %s: write, so it cannot sign the "+
						"attestations docs/installing.md tells operators to verify", where, name, perm)
				}
			}
		}
		if provenance != id.provenance || sboms != id.sboms {
			return fmt.Errorf("%s makes %d provenance and %d SBOM attestations, not the %d and %d docs/installing.md "+
				"has operators verify; the attestations are public API (docs/development/releasing/versioning.md)",
				where, provenance, sboms, id.provenance, id.sboms)
		}
	}
	return nil
}

// verifyReleaseJobConfinement asserts that release.yml's `release` job runs no
// repository code. It is the one job granted contents: write, id-token: write
// and attestations: write, so anything executing there does so beside the
// identity that mints Sigstore certificates for this repository, and it carries
// no checkout deliberately.
//
// This is a security property and not a variant-list property, which is why it
// is its own guard with its own banner in Dev.Check rather than a branch of
// verifyDistVariants -- a failure about the signing identity reported under
// "Checking release variant lists..." sends the reader to the wrong file.
// verifyWorkflowBaseScoping is the model.
//
// Nothing else in the repository enforces it: there is no actionlint or zizmor
// here, and a reviewer reading a diff that deletes one job and adds one step to
// another has to notice what those permissions mean.
func verifyReleaseJobConfinement() error {
	relSrc, err := os.ReadFile(filepath.Join(".github", "workflows", "release.yml"))
	if err != nil {
		return err
	}
	return verifyReleaseJobConfinementIn(relSrc)
}

// verifyReleaseJobConfinementIn is verifyReleaseJobConfinement over
// caller-supplied workflow contents, split out so the refusal branches are
// testable without touching the real workflow.
func verifyReleaseJobConfinementIn(relSrc []byte) error {
	relScript, err := workflowRunScripts(relSrc, "release")
	if err != nil {
		return fmt.Errorf("release.yml: %w", err)
	}

	// Checked as "no mage at all" rather than "not this target". The release
	// job runs cp, ls, find, sha256sum and gh; any mage invocation there is
	// repository code, whichever target it names, and the narrower check would
	// pass for a differently-named target that does the same damage.
	if releaseJobMageRE.MatchString(relScript) {
		return fmt.Errorf("release.yml: the release job runs mage. It is the one job holding contents: " +
			"write, id-token: write and attestations: write, so running repository code there puts the " +
			"magefile and its whole dependency tree beside the identity that mints Sigstore certificates " +
			"for this repository. Build in a job without those permissions and hand the result over as an " +
			"artefact, the way the package job does")
	}

	// Shell is only one of the two ways repository code enters a job, and it
	// is the less idiomatic one here: release.yml already reaches for a local
	// composite action three times (verify-release-tag, verify-dist-artifact,
	// generate-sbom), so `uses: ./.github/actions/build-packages` is the more
	// natural way someone would move packaging into this job -- and a check
	// that reads only `run:` cannot see it. A checkout is refused for the same
	// reason one step further back: it is what puts the code on disk for a
	// local action to run.
	//
	// Third-party actions pinned by SHA are not repository code and are what
	// this job is built from, so only `./` references and checkout are named.
	uses, err := workflowStepUses(relSrc, "release")
	if err != nil {
		return fmt.Errorf("release.yml: %w", err)
	}
	for _, u := range uses {
		switch {
		case strings.HasPrefix(u, "./"):
			return fmt.Errorf("release.yml: the release job uses the local action %q. A local action is "+
				"repository code, and this is the one job holding contents: write, id-token: write and "+
				"attestations: write -- the same objection as running mage here, by the route that does "+
				"not go through a run: step", u)
		case strings.HasPrefix(u, "actions/checkout@"):
			return fmt.Errorf("release.yml: the release job checks the repository out (%q). It carries no "+
				"checkout deliberately: with no working tree there is nothing for a local action or an "+
				"inline script to execute beside the signing identity", u)
		}
	}
	return nil
}

// releaseJobMageRE matches a mage invocation in shell. Anchored on a
// word boundary rather than testing for the substring "mage ", which is also a
// substring of "image ", "damage " and "homage " -- a release-job line
// mentioning an image would otherwise fail dev:check with an error telling the
// maintainer to look for a mage call that is not there.
var releaseJobMageRE = regexp.MustCompile(`(^|[^\w.-])mage\s`)

// verifyReleasePublishGate asserts the order release.yml's release job
// publishes in, which is what #603's fix rests on and nothing else checks
// before a tag:
//
//   - the step that hashes the artefacts renames ~ to . first, so
//     checksums.txt names each package as GitHub will publish it, for as long
//     as packageFileNameRE lets a tilde into a package filename;
//   - `gh release create` creates a draft;
//   - a later step reads the draft's asset names back with `gh release view`
//     and compares them with checksums.txt;
//   - the job's last step, and only that one, publishes with --draft=false.
//
// The repository's releases are immutable once published, so each of these
// failing open has the same cost: lose the rename and the release is refused at
// tag time, which spends a version number; lose the draft, or move the
// publication ahead of the read-back, and the read-back can only report a
// release that is already wrong for good.
//
// Wired into dev:check with its own banner.
func verifyReleasePublishGate() error {
	relSrc, err := os.ReadFile(filepath.Join(".github", "workflows", "release.yml"))
	if err != nil {
		return err
	}
	return verifyReleasePublishGateIn(relSrc, packageFileNameRE.MatchString("~"))
}

// verifyReleasePublishGateIn is verifyReleasePublishGate over caller-supplied
// workflow contents. tildeAllowed says whether packageFileNameRE admits a
// tilde, which is the only case that needs the rename; it is a parameter so
// both cases are reachable from a spec.
func verifyReleasePublishGateIn(relSrc []byte, tildeAllowed bool) error {
	steps, err := workflowJobSteps(relSrc, "release")
	if err != nil {
		return fmt.Errorf("release.yml: %w", err)
	}

	hash, create, readBack, publish := -1, -1, -1, -1
	for i, run := range steps {
		if releaseChecksumsRE.MatchString(run) {
			hash = i
		}
		if strings.Contains(run, "gh release create") {
			create = i
		}
		if strings.Contains(run, "gh release view") && strings.Contains(run, "checksums.txt") {
			readBack = i
		}
		if strings.Contains(run, "--draft=false") {
			if publish != -1 {
				return fmt.Errorf("release.yml: more than one release-job step publishes with --draft=false; " +
					"publish once, as the last step, after the asset names are checked")
			}
			publish = i
		}
	}

	if tildeAllowed {
		if hash == -1 {
			return fmt.Errorf("release.yml: no release-job step writes checksums.txt with sha256sum; " +
				"if it was reshaped, teach verifyReleasePublishGate to find it rather than deleting the check")
		}
		rename := releaseRenameRE.FindStringIndex(steps[hash])
		if rename == nil || rename[0] > releaseChecksumsRE.FindStringIndex(steps[hash])[0] {
			return fmt.Errorf("release.yml: the step that writes checksums.txt does not rename ~ to . before " +
				"hashing, but packageFileNameRE lets a tilde into a package filename. GitHub renames ~ in an " +
				"asset name, so checksums.txt would name files the release does not have (#603)")
		}
	}
	if create == -1 {
		return fmt.Errorf("release.yml: no release-job step runs `gh release create`; if the release " +
			"step was reshaped, teach verifyReleasePublishGate to find it rather than deleting the check")
	}
	if !releaseDraftFlagRE.MatchString(steps[create]) {
		return fmt.Errorf("release.yml: `gh release create` does not pass --draft. Releases here are " +
			"immutable once published, so the asset names must be checked while the release is still a draft")
	}
	if readBack == -1 || readBack < create {
		return fmt.Errorf("release.yml: no step after `gh release create` reads the draft's asset names " +
			"back with `gh release view` and compares them with checksums.txt")
	}
	if publish != len(steps)-1 || publish < readBack {
		return fmt.Errorf("release.yml: the release job's last step must publish the draft with " +
			"`gh release edit --draft=false`, after the asset names are checked and with nothing after it")
	}
	return nil
}

// workflowJobSteps returns the shell of each of one job's steps, in order and
// with whole-line comments removed; a step with no `run:` is an empty string,
// so indexes are step positions. (Not split: splitting "" yields one empty
// line, which would come back as "\n" -- the pitfall workflowRunScripts
// records.) workflowRunScripts flattens a job's shell
// into one string, which loses the order between steps that
// verifyReleasePublishGate exists to check.
func workflowJobSteps(src []byte, job string) ([]string, error) {
	var doc struct {
		Jobs map[string]struct {
			Steps []struct {
				Run string `yaml:"run"`
			} `yaml:"steps"`
		} `yaml:"jobs"`
	}
	if err := yaml.Unmarshal(src, &doc); err != nil {
		return nil, err
	}
	j, ok := doc.Jobs[job]
	if !ok {
		return nil, fmt.Errorf("job %q not found", job)
	}
	out := make([]string, 0, len(j.Steps))
	for _, s := range j.Steps {
		if s.Run == "" {
			out = append(out, "")
			continue
		}
		var b strings.Builder
		for _, line := range strings.Split(s.Run, "\n") {
			if !isCommentLine(line) {
				b.WriteString(line)
				b.WriteByte('\n')
			}
		}
		out = append(out, b.String())
	}
	return out, nil
}

// releaseChecksumsRE finds the line that writes checksums.txt. It is compiled
// from releaseArtefactSites' own pattern for that line, so teaching that site
// a new shape teaches this guard too.
var releaseChecksumsRE = func() *regexp.Regexp {
	for _, site := range releaseArtefactSites() {
		if strings.HasPrefix(site.pattern, "sha256sum ") {
			return regexp.MustCompile(site.pattern)
		}
	}
	panic("releaseArtefactSites has no sha256sum site")
}()

// releaseRenameRE finds the release job's ~-to-. rename: the loop from its
// `for` over the tilde-named files to its `done`. Shared with the spec that
// runs it, so what is checked here is what is executed there.
var releaseRenameRE = regexp.MustCompile(`(?ms)^for f in \./\*'~'\*; do$.*?^done$`)

// releaseDraftFlagRE matches a --draft flag, and not --draft=false.
var releaseDraftFlagRE = regexp.MustCompile(`(^|\s)--draft($|[\s)])`)

// distPackageBuildCommand is the command release.yml must run to produce the
// packages. Named as a constant so the check for it cannot drift from the
// workflow by a rename that leaves a plausible-looking string behind.
const distPackageBuildCommand = "mage build:packages"

// artefactSite is one place in release.yml that must name every artefact the
// release publishes, identified by a pattern capturing the list it holds.
type artefactSite struct {
	what    string
	pattern string
}

// releaseArtefactSites are the two lists in release.yml where an omission is
// silent and expensive. The other two sites that name every package -- the
// packaging job's upload list and the gate's own count globs -- are left
// unpinned deliberately: losing a format from either does not publish anything
// wrong, it makes the count gate fire at tag time on "Expected 2 release deb
// packages, found 0". Loud and blocking, so there is nothing for a
// pull-request-time check to rescue. (Note that parity is not what saves those
// two: a symmetric removal moves both counts in step and parity holds. The
// count gate is the backstop, and it runs at tag time, which is exactly why
// the two sites below -- where there is no backstop at all -- are pinned.)
//
// Losing an extension from the checksums.txt operands publishes that artefact
// with no provenance at all, because the attestation's subjects are exactly
// that file's lines. Losing one from the asset list is the mirror image: the
// artefact is built, checksummed and attested, and then never published, so
// every consumer's `sha256sum -c checksums.txt` fails on a file that does not
// exist.
//
// Both patterns are anchored at both ends -- on the command that starts the
// list and on `checksums.txt`, which terminates each of them -- rather than on
// the workflow's current layout, so reformatting is free and removing an
// operand is not.
//
// Be precise about where that tolerance comes from: a block scalar's common
// leading indentation is stripped by the YAML parse, before any pattern here
// runs, so shifting a whole step costs these patterns nothing and is not
// evidence that they are tolerant. What they do absorb on their own is the
// offset of a continuation line from the command it belongs to, which is what
// the spec varies.
//
// `checksums.txt` doing the terminating also means it has to stay last in the
// asset list. Move it to the head and the capture shrinks to almost nothing,
// and the guard reports the first artefact as missing -- loud, but with a
// message that describes the wrong problem.
//
// They differ in how much more than indentation they tolerate, and the weaker
// one is worth naming. The asset list is `(?s)`, so it survives being
// re-wrapped across lines. The checksums operand list is not: its capture
// class excludes newlines, so splitting that line with backslash continuations
// stops it matching -- a plausible edit, since the line already runs to about
// eighty characters and grows by one operand per format. That failure is loud
// rather than silent, taking the "could not find" branch below, which names
// the pattern and says to teach it rather than delete it.
func releaseArtefactSites() []artefactSite {
	return []artefactSite{
		{"the checksums.txt operand list", `sha256sum -- ([^\n>]+) > checksums\.txt`},
		{"the gh release create asset list", `(?s)gh release create (.*?)dist/checksums\.txt`},
	}
}

// verifyArtefactSites asserts that every extension in exts is named at every
// site in releaseArtefactSites. exts holds extensions, so the check is for the
// glob `*<ext>`: matching the bare extension would be satisfied by a mention
// in a comment.
func verifyArtefactSites(script string, exts []string) error {
	for _, site := range releaseArtefactSites() {
		// Exactly one, not the first of several. A second occurrence means the
		// guard is choosing between two candidate sites with no way to know
		// which one publishes the release, and picking the earlier silently is
		// how a shadowed site goes unchecked.
		all := regexp.MustCompile(site.pattern).FindAllStringSubmatch(script, -1)
		if len(all) > 1 {
			return fmt.Errorf("release.yml: found %d candidates for %s; the guard cannot tell which one "+
				"publishes the release, so leave one", len(all), site.what)
		}
		var m []string
		if len(all) == 1 {
			m = all[0]
		}
		if m == nil {
			// Distinct from an omission, and it gets its own message for the
			// same reason the SBOM output-flag branch does: the guard could
			// not see the list at all, which usually means the step was
			// reshaped rather than that an artefact was dropped.
			return fmt.Errorf("release.yml: could not find %s (pattern %q); if the release step was "+
				"reshaped, teach releaseArtefactSites to find it rather than deleting the check",
				site.what, site.pattern)
		}
		for _, ext := range exts {
			if !strings.Contains(m[1], "*"+ext) {
				return fmt.Errorf("release.yml: %s does not name *%s; every artefact a release publishes "+
					"must be both checksummed and published, and the parity check above cannot see a "+
					"format dropped from a site alongside its siblings", site.what, ext)
			}
		}
	}
	return nil
}

// verifyPackageSetNonEmpty rejects the two ways the package half of this guard
// can end up guarding nothing. Split out from verifyDistVariantsIn so that both
// branches can be reached from a spec: distVariants() is a function rather than
// a variable, so the second one is otherwise unreachable without building a
// synthetic workflow around it -- and an untestable branch in a guard is the
// thing this file keeps finding in everyone else's work.
func verifyPackageSetNonEmpty(formats []string, packaged []distVariantSpec) error {
	if len(formats) == 0 {
		return fmt.Errorf("the package set is empty: packageFormats lists no formats, so release.yml's " +
			"package counts and globs are held to nothing; if packages are no longer published, remove " +
			"them from release.yml and drop the packaged field too")
	}
	if len(packaged) == 0 {
		return fmt.Errorf("the package set is empty: no variant in distVariants() is marked packaged, so " +
			"release.yml's package counts and globs are held to nothing; if packages are no longer " +
			"published, remove them from release.yml and drop packageFormats too")
	}
	return nil
}

// verifyExtensionParity asserts that release.yml names every extension in want
// the same number of times, given every mention of any of them in globbed.
//
// Counting mentions rather than pinning a regex to each site is what keeps
// this guard from being fragile against anyone reformatting the workflow: it
// does not care where the names appear or how they are written, only that no
// site lists one member of a set and not another. noun names one member, for
// the error message.
func verifyExtensionParity(globbed, want []string, noun string) error {
	// want[1:] would panic on an empty slice, and empty is a state a
	// maintainer can reach by following this guard's own advice to "drop
	// packageFormats" -- which would hand them a stack trace out of
	// `mage dev:check` instead of the clean result the message implies. It is
	// also the abstaining case: with nothing to compare, every check below
	// passes vacuously.
	if len(want) == 0 {
		return fmt.Errorf("the %s set is empty, so release.yml's %s lists are held to nothing; "+
			"if that artefact is no longer published, remove its checks rather than emptying its list", noun, noun)
	}
	mentions := make(map[string]int, len(want))
	for _, ext := range globbed {
		mentions[ext]++
	}
	for _, ext := range want[1:] {
		if mentions[ext] != mentions[want[0]] {
			return fmt.Errorf("release.yml names %s %d time(s) but %s %d time(s); every place that lists one %s must list them all",
				want[0], mentions[want[0]], ext, mentions[ext], noun)
		}
	}
	return nil
}

// globbedExtensionsIn returns every release-artefact file extension named in
// release.yml, in the two shapes it uses: a glob (`*.spdx.json`,
// `dist/*.cdx.json`, `dist/*.deb`) or a per-variant name
// (`vx-cadno_*_"$variant".cdx.json`). Duplicates are kept -- the callers
// count mentions, not distinct names.
//
// Only these two shapes count, which is why prose may name a file freely: a
// comment saying "vx-cadno_VER_amd64.deb" has no `*` or `"$variant"` in
// front of the extension and so cannot satisfy a check by being written down.
func globbedExtensionsIn(src []byte) []string {
	var out []string
	for _, m := range regexp.MustCompile(`(?:\*|"\$variant")(\.[a-z0-9.]+)`).FindAllSubmatch(withoutCommentLines(src), -1) {
		out = append(out, string(m[1]))
	}
	return out
}

// isCommentLine reports whether a line is a whole-line comment -- its first
// non-space character is `#`.
//
// One implementation shared by every stripper (workflowRunScripts over a
// job's shell, workflowJobSteps over each step's, withoutCommentLines over the
// whole file), because two of them had the same rule written twice and only
// one of them documented its limit. Closing
// that limit in one copy would have left the other keeping it, with nothing
// pointing at the second.
//
// KNOWN LIMIT, stated once here rather than once per copy: this catches
// whole-line comments, not a trailing `# ...` after code. That form does not
// occur in the workflows these read, and catching it means knowing where each
// line's shell ends, which is more machinery than the failure deserves.
func isCommentLine(line string) bool {
	return strings.HasPrefix(strings.TrimSpace(line), "#")
}

// withoutCommentLines drops every line whose first non-space character is `#`.
//
// Applied before counting mentions because release.yml is heavily commented and
// those comments discuss the very globs being counted. Without it, writing
// `*.deb` in a comment would tip the parity check into "release.yml names .deb
// 5 time(s) but .rpm 4 time(s)" -- an error that names counts rather than the
// comment that caused them, sending the reader to look for a missing artefact
// that is not missing.
//
// KNOWN LIMIT, stated rather than closed: this catches whole-line comments,
// not a trailing `# *.deb` after code. That form does not occur here and
// catching it means knowing where each line's shell ends, which is more
// machinery than the failure deserves.
func withoutCommentLines(src []byte) []byte {
	// Joined rather than written line-by-line with a trailing newline each:
	// splitting "a\n" yields a final empty element, so appending a newline per
	// line would add one the input did not have. Joining round-trips a
	// comment-free input to itself exactly.
	lines := bytes.Split(src, []byte("\n"))
	kept := make([][]byte, 0, len(lines))
	for _, line := range lines {
		if isCommentLine(string(line)) {
			continue
		}
		kept = append(kept, line)
	}
	return bytes.Join(kept, []byte("\n"))
}

// sbomExtensionsIn returns the SBOM extensions named in release.yml: every
// globbed extension that is neither the tarball's nor a package's. Both are
// listed alongside the SBOMs at most of these sites and both have their own
// count checks, so leaving them in would make the SBOM set check fail on a
// perfectly correct workflow.
//
// The exclusions are a subtraction rather than an allow-list on purpose. A
// third SBOM format added to generate-sbom must show up here, because that is
// how the guard notices release.yml has not been taught to publish it.
func sbomExtensionsIn(src []byte) []string {
	pkgs := packageExtensions()
	var out []string
	for _, ext := range globbedExtensionsIn(src) {
		if ext == distArchiveExtension || slices.Contains(pkgs, ext) {
			continue
		}
		out = append(out, ext)
	}
	return out
}

// packageExtensionsIn returns the package extensions named in release.yml.
func packageExtensionsIn(src []byte) []string {
	pkgs := packageExtensions()
	var out []string
	for _, ext := range globbedExtensionsIn(src) {
		if slices.Contains(pkgs, ext) {
			out = append(out, ext)
		}
	}
	return out
}

// stripSpace removes all whitespace, so an expression compares equal however
// it happens to be wrapped or indented across a YAML block scalar.
func stripSpace(s string) string {
	return strings.Join(strings.Fields(s), "")
}

// baseScopedWorkflows are the workflows whose pull_request trigger must stay
// unfiltered by base. Both were filtered to ["main"] until the change that
// added the guard below, which meant neither ran on a stacked PR.
var baseScopedWorkflows = []string{"ci.yml", "codeql.yml"}

// workflowGuardDoc, with pullRequestTrigger below, is the slice of a workflow
// document the base-scoping guard reads; of pullRequestTrigger it reads only
// the branch keys, and verifyRequiredCheckTrigger the rest. The `on:` subtree is kept as raw nodes and the
// trigger decoded separately, so the two types together are the read surface,
// not this one alone. The field lists live in the types rather than in a
// summary here: an enumeration in prose goes stale the moment a field is
// added, and this one did.
type workflowGuardDoc struct {
	On map[string]yaml.Node `yaml:"on"`
}

// pullRequestTrigger is the decoded on.pull_request node. The two branch keys
// scope a workflow by the PR's base branch; GitHub treats them as mutually
// exclusive, but either one narrows the same field, so both are read. The path
// keys and types are read only by verifyRequiredCheckTrigger, which holds the
// workflows carrying a required check to more than the base-scoping guard does.
type pullRequestTrigger struct {
	Branches       []string `yaml:"branches"`
	BranchesIgnore []string `yaml:"branches-ignore"`
	Paths          []string `yaml:"paths"`
	PathsIgnore    []string `yaml:"paths-ignore"`
	Types          []string `yaml:"types"`
}

// verifyWorkflowBaseScoping runs the base-scoping guard over the real workflow
// files. Wired into dev:check as a single step.
//
// CI and CodeQL run on pull requests whatever the base, so that a stacked PR
// is exercised rather than silently skipped. Re-filter either trigger and that
// is lost without a failure to notice, which is precisely the failure mode the
// change that widened them existed to fix.
func verifyWorkflowBaseScoping() error {
	sources := make(map[string][]byte, len(baseScopedWorkflows))
	for _, name := range baseScopedWorkflows {
		src, err := os.ReadFile(filepath.Join(".github", "workflows", name))
		if err != nil {
			return err
		}
		sources[name] = src
	}
	return verifyWorkflowBaseScopingIn(sources)
}

// verifyWorkflowBaseScopingIn is verifyWorkflowBaseScoping over
// caller-supplied workflow contents, split out so which files get checked is
// itself testable. Without it the only coverage of this layer is a Succeed()
// against the real tree, which passes just as happily for a function that
// checks nothing.
func verifyWorkflowBaseScopingIn(sources map[string][]byte) error {
	for _, name := range baseScopedWorkflows {
		src, ok := sources[name]
		if !ok {
			return fmt.Errorf("no source supplied for %s", name)
		}
		if err := verifyPullRequestUnfilteredIn(name, src); err != nil {
			return err
		}
	}
	return nil
}

// verifyPullRequestUnfilteredIn asserts that a workflow declares a
// pull_request trigger and does not filter it by base branch. A base filter
// there does not fail loudly: the workflow simply never runs for a PR whose
// base is outside it, while container-images.yml keeps supplying a full row of
// green checks, so the checks tab reads as a passing build.
//
// Both spellings are rejected. GitHub accepts branches and branches-ignore --
// mutually exclusive, but both filtering on the same field, the PR's base --
// so checking only the first would leave the guard passing on a re-narrowing
// written the other way. Only base filters are covered: a paths filter also
// skips runs, but it discriminates on what the PR changed rather than on where
// it is aimed, so it is a deliberate choice about cost rather than the silent
// base-scoping loss this guards. That choice is not open to a workflow that
// carries a required check, ci.yml included: a PR its filter skips waits for
// the check for ever, so verifyRequiredCheckTrigger refuses path filters there.
func verifyPullRequestUnfilteredIn(name string, src []byte) error {
	var doc workflowGuardDoc
	if err := yaml.Unmarshal(src, &doc); err != nil {
		return fmt.Errorf("%s: %w", name, err)
	}
	node, ok := doc.On["pull_request"]
	if !ok {
		return fmt.Errorf("%s declares no pull_request trigger, so it never runs on a pull request; "+
			"it is meant to run on every PR whatever the base", name)
	}
	// An empty trigger is the whole point, and decodes to the zero value.
	var trigger pullRequestTrigger
	if node.Kind != 0 && node.Tag != "!!null" {
		if err := node.Decode(&trigger); err != nil {
			return fmt.Errorf("%s: on.pull_request: %w", name, err)
		}
	}
	for _, filter := range []struct {
		key    string
		values []string
	}{
		{"branches", trigger.Branches},
		{"branches-ignore", trigger.BranchesIgnore},
	} {
		if len(filter.values) > 0 {
			return fmt.Errorf("%s filters its pull_request trigger with %s: %v; leave it unfiltered by base. "+
				"That filter matches the PR's base branch, so a stacked PR aimed outside it "+
				"is skipped with no failure to notice", name, filter.key, filter.values)
		}
	}
	return nil
}

// -- mage target resolution ---------------------------------------------------

// requiredMageTargets are targets something outside this repository's Go code
// depends on by name, and which nothing in Go would notice the loss of.
//
// build:packages was listed here before any workflow called it, while the
// packaging job #266 added to release.yml was held for this target to exist.
// Both workflows that run it now -- release.yml's packaging job and
// packages.yml's build job -- arrived later.
//
// What it is worth: a workflow names a target as a string, so deleting or
// renaming it compiles cleanly. Before packages.yml that also passed every test
// and failed at tag time, after the tag was pushed and while
// container-images.yml and helm-chart.yml published their images regardless.
// packages.yml now runs the target on every pull request, so a deletion, or a
// rename that missed a workflow, fails there first. What is left for this list
// is the rename whose workflow callers were all updated: CI passes, and every
// `mage build:packages` written down outside this repository is dead.
//
// This list is the machine-checked half of that dependency; the loop over the
// workflows below is the other half, and neither subsumes the other. The
// workflow scan catches a target a workflow calls and the magefile does not
// have -- but it can only see callers that exist. This catches the target
// disappearing however many callers it has, and it also catches the target
// being renamed and its callers updated to match, which the scan would call
// correct while every `mage build:packages` written down outside this
// repository had silently stopped working.
var requiredMageTargets = []string{"build:packages", "build:unit"}

// Why each entry is here, since the comment above argues the case for only one
// of them:
//
//   - build:packages is called by release.yml and packages.yml, by
//     test/packages/build-upgrade.sh, and by the recipes in CONTRIBUTING.md,
//     docs/systemd.md and docs/development/testing.md.
//   - build:unit is called by no workflow. It is named by CONTRIBUTING.md's
//     from-source recipe, AGENTS.md's command table and the from-source
//     paragraph of docs/systemd.md as the way to get an installable unit
//     for a from-source install -- three documents that would go on saying so
//     after a rename, which is the same failure mode in a slower medium.
//
// The guard treats both alike: a target named outside Go, whether by a workflow
// or by a document, is a caller this repository cannot see.
//
// What this list is NOT is "every target named in a document". Plenty are --
// release:prepare, build:all, build:fips, chart:lint, dev:lint, dev:clean --
// and they are deliberately absent. The entries here are the ones whose loss
// breaks a release or a shipped install recipe silently: build:packages
// because a release publishes no packages and exits 0, build:unit because a
// from-source install is left with no unit and a documented command that
// simply is not there.
//
// Stating that narrowly matters because the rule a reader infers from a list
// is the rule they will maintain it by. "Everything a document mentions" would
// make this guard a documentation linter, fail on every prose example, and be
// abandoned; "the ones whose loss is silent" is the rule it actually
// implements.

// distBinaries is what every release tarball contains, and distArchiveName is
// what one is called.
//
// Stated once because two sides depend on agreeing: build:dist writes the
// tarball and build:packages reads it back, and they had a copy each -- the
// same []string and the same format string, four sites between them. A rename
// on one side produces a packaging run that cannot find the archive it is
// meant to unpack, which is the failure these two functions exist to make
// impossible for the FILE LIST (distArchiveFiles) and did not for the name.
//
// The same reasoning as packageExtensions deriving from packageFormats, and as
// distVariantSpec.packaged being a field rather than a second list.
func distBinaries() []string { return []string{"vx-cadno", "vx-cadno-ctl"} }

func distArchiveName(ver, variant string) string {
	return fmt.Sprintf("vx-cadno_%s_%s.tar.gz", ver, variant)
}

// The files the cross-language guards below compare. Named rather than
// inlined so the error messages can point at them and a rename breaks the
// build here.
const (
	firstBootScriptPath = "packaging/scripts/first-boot"
	postinstallPath     = "packaging/scripts/postinstall"
	caSigningPath       = "internal/ca/signing.go"
	storageSpecPath     = "internal/storage/spec.go"
)

// nodeTTLRE and certValidityRE read the two copies of the leaf lifetime.
//
// The shell one is a literal; the Go one is an expression, so it is matched as
// its factors rather than evaluated -- reproducing Go's constant arithmetic
// here would be a third place for this to be wrong.
var (
	nodeTTLRE      = regexp.MustCompile(`(?m)^NODE_TTL=([0-9]+)h$`)
	certValidityRE = regexp.MustCompile(`(?m)certValidity\s*=\s*([0-9]+)\s*\*\s*([0-9]+)\s*\*\s*([0-9]+)\s*\*\s*time\.Hour`)

	// The two copies of "which spellings mean the filesystem backend".
	//
	// The shell one is a space-separated list; the Go one is the case arm of
	// ParseBackendKind that returns BackendFilesystem, read as the quoted
	// strings between `case` and `:`. Matched rather than evaluated for the
	// same reason certValidityRE is.
	shellBackendAliasesRE = regexp.MustCompile(`(?m)^FILESYSTEM_BACKEND_ALIASES="([^"]*)"$`)
	goBackendAliasesRE    = regexp.MustCompile(`(?m)^\tcase ((?:"[^"]*", )*"[^"]*"):\n\t\treturn BackendFilesystem, nil$`)
	goQuotedStringRE      = regexp.MustCompile(`"([^"]*)"`)

	// The chart's copy of the whole of ParseBackendKind, read for
	// verifyChartBackendAliases: every case arm with the constant it returns,
	// those constants' values, and the template's kind table.
	goBackendArmRE        = regexp.MustCompile(`(?m)^\tcase ((?:"[^"]*", )*"[^"]*"):\n\t\treturn (Backend\w+), nil$`)
	goBackendConstRE      = regexp.MustCompile(`(?m)^\t(Backend\w+)\s+BackendKind = "([^"]*)"$`)
	chartBackendKindRE    = regexp.MustCompile(`(?s)\{\{- define "vx-cadno\.backendKind" -\}\}(.*?)\{\{- end -\}\}\n\n`)
	chartBackendKindArmRE = regexp.MustCompile(`set \$kinds "([^"]*)" \(list((?: "[^"]*")*)\)`)
)

// verifyBackendAliases asserts that first-boot accepts exactly the spellings
// of the filesystem backend that vx-cadno itself accepts, and that the
// postinstall's copy, which decides whether replacing openvox-ca on the deb
// enables first-boot, matches first-boot's (verifyPostinstallBackendAliasesIn).
//
// Provisioning re-implements, in shell, a classification the product already
// owns. The copy started out narrower than the original -- it matched
// "filesystem" and nothing else -- so a config saying `storage_backend: local`
// was a perfectly ordinary filesystem deployment to the server and a hard
// refusal to the oneshot. Because that oneshot is RequiredBy=vx-cadno.service,
// the refusal stopped the service too: a correctly configured host that would
// not boot.
//
// Comparing the sets rather than pinning today's list, for verifyNodeTTL's
// reason: a spec asserting five literal spellings has to be edited whenever
// ParseBackendKind legitimately gains one, which is exactly the moment someone
// edits one side and not the other.
func verifyBackendAliases() error {
	script, err := os.ReadFile(firstBootScriptPath)
	if err != nil {
		return err
	}
	spec, err := os.ReadFile(storageSpecPath)
	if err != nil {
		return err
	}
	if err := verifyBackendAliasesIn(script, spec); err != nil {
		return err
	}
	postinst, err := os.ReadFile(postinstallPath)
	if err != nil {
		return err
	}
	return verifyPostinstallBackendAliasesIn(script, postinst)
}

// verifyPostinstallBackendAliasesIn asserts that the postinstall's copy of the
// list is first-boot's. Replacing openvox-ca on the deb, the postinstall
// enables first-boot only for a backend first-boot accepts (#738), so a
// spelling one accepts and the other does not either enables a oneshot that
// refuses, stopping vx-cadno.service with it, or leaves disabled one that
// would have run.
func verifyPostinstallBackendAliasesIn(firstBoot, postinst []byte) error {
	set := func(path string, script []byte) (map[string]bool, error) {
		m := shellBackendAliasesRE.FindSubmatch(script)
		if m == nil {
			return nil, fmt.Errorf("%s no longer sets FILESYSTEM_BACKEND_ALIASES=\"...\", so its "+
				"spellings of the filesystem backend can no longer be compared", path)
		}
		out := map[string]bool{}
		for _, a := range strings.Fields(string(m[1])) {
			out[a] = true
		}
		return out, nil
	}
	want, err := set(firstBootScriptPath, firstBoot)
	if err != nil {
		return err
	}
	got, err := set(postinstallPath, postinst)
	if err != nil {
		return err
	}
	if !maps.Equal(want, got) {
		return fmt.Errorf("%s's FILESYSTEM_BACKEND_ALIASES is %v and %s's is %v; replacing openvox-ca, "+
			"the postinstall would enable first-boot for a backend it refuses, or leave it disabled "+
			"for one it accepts. Make them the same", postinstallPath, slices.Sorted(maps.Keys(got)),
			firstBootScriptPath, slices.Sorted(maps.Keys(want)))
	}
	return nil
}

func verifyBackendAliasesIn(script, spec []byte) error {
	m := shellBackendAliasesRE.FindSubmatch(script)
	if m == nil {
		return fmt.Errorf("%s no longer sets FILESYSTEM_BACKEND_ALIASES=\"...\", so the spellings "+
			"provisioning accepts can no longer be compared with the ones vx-cadno accepts",
			firstBootScriptPath)
	}
	shell := map[string]bool{}
	for _, a := range strings.Fields(string(m[1])) {
		shell[a] = true
	}

	g := goBackendAliasesRE.FindSubmatch(spec)
	if g == nil {
		return fmt.Errorf("%s no longer spells the filesystem arm of ParseBackendKind as a single "+
			"`case \"a\", \"b\":` line returning BackendFilesystem, so this check cannot read it; "+
			"update the pattern rather than deleting the check", storageSpecPath)
	}
	goAliases := map[string]bool{}
	for _, q := range goQuotedStringRE.FindAllSubmatch(g[1], -1) {
		// The empty string is ParseBackendKind's "unset means filesystem" case,
		// not a spelling an operator can write. first-boot handles unset with
		// its own ${backend:-filesystem} default, so it is not expected here.
		if len(q[1]) == 0 {
			continue
		}
		goAliases[string(q[1])] = true
	}
	if len(goAliases) == 0 {
		return fmt.Errorf("%s: the filesystem arm of ParseBackendKind parsed to no spellings at all, "+
			"which would make this check pass for any shell list", storageSpecPath)
	}

	var missing, extra []string
	for a := range goAliases {
		if !shell[a] {
			missing = append(missing, a)
		}
	}
	for a := range shell {
		if !goAliases[a] {
			extra = append(extra, a)
		}
	}
	slices.Sort(missing)
	slices.Sort(extra)

	if len(missing) > 0 {
		return fmt.Errorf("vx-cadno accepts %v as the filesystem backend but %s does not, so a host "+
			"configured that way is a filesystem deployment to vx-cadno and a hard refusal to "+
			"provisioning -- and because the oneshot is RequiredBy=vx-cadno.service, the service "+
			"will not start either. Add them to FILESYSTEM_BACKEND_ALIASES",
			missing, firstBootScriptPath)
	}
	if len(extra) > 0 {
		return fmt.Errorf("%s accepts %v as the filesystem backend but vx-cadno (%s "+
			"ParseBackendKind) does not, so provisioning would bootstrap a filesystem CA for a "+
			"backend vx-cadno will not read it from. Remove them from "+
			"FILESYSTEM_BACKEND_ALIASES", firstBootScriptPath, extra, storageSpecPath)
	}
	return nil
}

// chartHelpersPath is the template file holding vx-cadno.backendKind.
const chartHelpersPath = chartDir + "/templates/_helpers.tpl"

// verifyChartBackendAliases asserts that the Helm chart folds storage_backend
// spellings onto kinds exactly as ParseBackendKind does, kind for kind.
//
// The chart refuses several replicas on the filesystem and sqlite backends,
// and it can only judge a spelling it knows: vx-cadno.backendKind returns an
// unrecognised name unchanged, which matches no kind, so a spelling the server
// gains and the chart lacks installs a multi-replica single-instance CA with
// no refusal and no warning. verifyBackendAliases already guards first-boot's
// copy for the same reason; this one compares every arm, not only the
// filesystem one, because the refusal keys on sqlite too and the DSN check
// keys on mysql and sqlite. Wired into dev:check.
func verifyChartBackendAliases() error {
	tpl, err := os.ReadFile(chartHelpersPath)
	if err != nil {
		return err
	}
	spec, err := os.ReadFile(storageSpecPath)
	if err != nil {
		return err
	}
	return verifyChartBackendAliasesIn(tpl, spec)
}

func verifyChartBackendAliasesIn(tpl, spec []byte) error {
	consts := map[string]string{}
	for _, m := range goBackendConstRE.FindAllSubmatch(spec, -1) {
		consts[string(m[1])] = string(m[2])
	}
	goKinds := map[string]map[string]bool{}
	for _, m := range goBackendArmRE.FindAllSubmatch(spec, -1) {
		kind, ok := consts[string(m[2])]
		if !ok {
			return fmt.Errorf("%s: ParseBackendKind returns %s, whose value this check cannot read; "+
				"update goBackendConstRE rather than deleting the check", storageSpecPath, m[2])
		}
		if goKinds[kind] == nil {
			goKinds[kind] = map[string]bool{}
		}
		for _, q := range goQuotedStringRE.FindAllSubmatch(m[1], -1) {
			goKinds[kind][string(q[1])] = true
		}
	}
	// A floor for each side: one that parsed to nothing would match the other
	// vacuously, or report every spelling missing for a reason it cannot name.
	if len(goKinds) == 0 {
		return fmt.Errorf("%s: found no `case \"a\", \"b\":` arm of ParseBackendKind returning a "+
			"Backend constant, so the chart's spellings cannot be compared with the server's; "+
			"update the pattern rather than deleting the check", storageSpecPath)
	}

	def := chartBackendKindRE.FindSubmatch(tpl)
	if def == nil {
		return fmt.Errorf("%s no longer defines vx-cadno.backendKind in the shape this check "+
			"reads, so its spellings cannot be compared with ParseBackendKind's", chartHelpersPath)
	}
	chartKinds := map[string]map[string]bool{}
	for _, m := range chartBackendKindArmRE.FindAllSubmatch(def[1], -1) {
		kind := string(m[1])
		// A second `set` for a kind replaces the first in the template, so
		// merging the two here would pass a table that has lost spellings.
		if chartKinds[kind] != nil {
			return fmt.Errorf("%s: vx-cadno.backendKind sets the %s kind more than once, and the "+
				"template keeps only the last; give each kind one `set $kinds` line", chartHelpersPath, kind)
		}
		chartKinds[kind] = map[string]bool{}
		for _, q := range goQuotedStringRE.FindAllSubmatch(m[2], -1) {
			chartKinds[kind][string(q[1])] = true
		}
	}
	if len(chartKinds) == 0 {
		return fmt.Errorf("%s: vx-cadno.backendKind holds no `set $kinds \"kind\" (list ...)` "+
			"line, so this check cannot read its spellings; update the pattern rather than "+
			"deleting the check", chartHelpersPath)
	}

	var problems []string
	for _, kind := range slices.Sorted(maps.Keys(goKinds)) {
		for _, a := range slices.Sorted(maps.Keys(goKinds[kind])) {
			if !chartKinds[kind][a] {
				problems = append(problems, fmt.Sprintf("%q is %s to vx-cadno but unknown to the chart", a, kind))
			}
		}
	}
	for _, kind := range slices.Sorted(maps.Keys(chartKinds)) {
		for _, a := range slices.Sorted(maps.Keys(chartKinds[kind])) {
			if !goKinds[kind][a] {
				problems = append(problems, fmt.Sprintf("%q is %s to the chart but not to vx-cadno", a, kind))
			}
		}
	}
	if len(problems) > 0 {
		return fmt.Errorf("vx-cadno.backendKind (%s) and ParseBackendKind (%s) disagree: %s. "+
			"A spelling the chart lacks fails open, because the multi-replica refusal and the "+
			"NOTES warnings match by kind; change both together",
			chartHelpersPath, storageSpecPath, strings.Join(problems, "; "))
	}
	return nil
}

// The places the uid the CA runs as is written down: the Alpine and
// distroless images, the chart's podSecurityContext, and the integration
// fixture, which stands in for the published images in the compose suites.
const (
	alpineDockerfilePath     = "Dockerfile.alpine"
	distrolessDockerfilePath = "Dockerfile.distroless"
	chartValuesPath          = chartDir + "/values.yaml"
	fixtureDockerfilePath    = "test/Dockerfile.run"
)

var (
	dockerfileNumericUserRE = regexp.MustCompile(`(?m)^USER (\d+):(\d+)[ \t]*$`)
	distrolessCAUIDRE       = regexp.MustCompile(`(?m)^ARG CA_UID=(\d+)[ \t]*$`)
	distrolessUserRE        = regexp.MustCompile(`(?m)^USER \$\{CA_UID\}:\$\{CA_UID\}[ \t]*$`)
)

// verifyImageUIDs asserts that the Alpine image, the distroless image, the
// Helm chart's podSecurityContext and the integration fixture all name one uid
// and gid.
//
// The CA's private keys are written 0600 and vx-cadno never changes the owner
// of an existing file, so where the kubelet does not re-group a volume through
// fsGroup, data one of them wrote is unreadable to another running as a
// different uid. Each Dockerfile's build guards pin its value against itself
// only, so an edit that moves one site and not the others passes all of them.
// The fixture shares no data with a published image, but it is what the
// compose suites run, so a fixture left on an old uid stops them exercising the
// one shipped. The values are compared with each other first, so an edit that
// moves one site names the site, and then with publishedImageUID: the uid the
// images run as is covered by the 1.0.0 public API (releasing/versioning.md, item 8),
// because operators set file ownership and security contexts by it. Moving it
// everywhere at once is therefore a major-release change, which means editing
// that constant, releasing/versioning.md and the docs that state it, not only the sites.
// Wired into dev:check.
func verifyImageUIDs() error {
	alpine, err := os.ReadFile(alpineDockerfilePath)
	if err != nil {
		return err
	}
	distroless, err := os.ReadFile(distrolessDockerfilePath)
	if err != nil {
		return err
	}
	values, err := os.ReadFile(chartValuesPath)
	if err != nil {
		return err
	}
	fixture, err := os.ReadFile(fixtureDockerfilePath)
	if err != nil {
		return err
	}
	return verifyImageUIDsIn(alpine, distroless, values, fixture)
}

// publishedImageUID is the uid and gid the published images run the CA as.
// See verifyImageUIDs: changing it needs a major release.
const publishedImageUID = 65532

// verifyImageUIDsIn is verifyImageUIDs over caller-supplied content, split out
// so the refusal branches are testable without touching the real files.
func verifyImageUIDsIn(alpine, distroless, values, fixture []byte) error {
	type site struct{ name, value string }
	var sites []site

	for _, f := range []struct {
		path string
		src  []byte
	}{{alpineDockerfilePath, alpine}, {fixtureDockerfilePath, fixture}} {
		users := dockerfileNumericUserRE.FindAllSubmatch(f.src, -1)
		if len(users) != 1 {
			return fmt.Errorf("%s: found %d numeric `USER <uid>:<gid>` lines, not one, so the uid "+
				"it runs as cannot be compared with the others; update the pattern rather than "+
				"deleting the check", f.path, len(users))
		}
		sites = append(sites,
			site{f.path + " USER uid", string(users[0][1])},
			site{f.path + " USER gid", string(users[0][2])})
	}

	args := distrolessCAUIDRE.FindAllSubmatch(distroless, -1)
	if len(args) != 1 {
		return fmt.Errorf("%s: found %d `ARG CA_UID=<uid>` defaults, not one, so the uid it runs "+
			"as cannot be compared with the others; update the pattern rather than deleting "+
			"the check", distrolessDockerfilePath, len(args))
	}
	// The ARG is only the uid the image runs as while USER is spelt from it.
	if !distrolessUserRE.Match(distroless) {
		return fmt.Errorf("%s no longer sets `USER ${CA_UID}:${CA_UID}`, so its CA_UID default "+
			"is not necessarily the uid it runs as", distrolessDockerfilePath)
	}
	sites = append(sites, site{distrolessDockerfilePath + " CA_UID", string(args[0][1])})

	var doc struct {
		PodSecurityContext struct {
			RunAsUser  *int `yaml:"runAsUser"`
			RunAsGroup *int `yaml:"runAsGroup"`
			FSGroup    *int `yaml:"fsGroup"`
		} `yaml:"podSecurityContext"`
	}
	if err := yaml.Unmarshal(values, &doc); err != nil {
		return fmt.Errorf("%s: %w", chartValuesPath, err)
	}
	for _, f := range []struct {
		key string
		v   *int
	}{
		{"runAsUser", doc.PodSecurityContext.RunAsUser},
		{"runAsGroup", doc.PodSecurityContext.RunAsGroup},
		{"fsGroup", doc.PodSecurityContext.FSGroup},
	} {
		if f.v == nil {
			return fmt.Errorf("%s: podSecurityContext.%s is not set, so the chart's default uid "+
				"cannot be compared with the images'", chartValuesPath, f.key)
		}
		sites = append(sites, site{chartValuesPath + " podSecurityContext." + f.key, strconv.Itoa(*f.v)})
	}

	for _, s := range sites[1:] {
		if s.value != sites[0].value {
			var all []string
			for _, each := range sites {
				all = append(all, fmt.Sprintf("%s=%s", each.name, each.value))
			}
			return fmt.Errorf("the images and the chart must run the CA as one uid and gid, so "+
				"each can read data another wrote, but they disagree: %s",
				strings.Join(all, ", "))
		}
	}
	if want := strconv.Itoa(publishedImageUID); sites[0].value != want {
		return fmt.Errorf("the images and the chart run the CA as uid and gid %s, not the published %s: "+
			"the uid is public API (docs/development/releasing/versioning.md), so moving it needs a major release, "+
			"and publishedImageUID, releasing/versioning.md and the docs that state it change with it",
			sites[0].value, want)
	}
	return nil
}

// verifyNodeTTL asserts that first-boot's NODE_TTL is the CA's own leaf
// default, which its comment says it deliberately matches.
//
// Two copies of one policy in two languages, and nothing but a human
// remembering kept them together. The drift is silent in the worst way: node
// certificates minted by provisioning would expire on a different schedule
// from every certificate the running CA issues, and nothing surfaces that
// until one expires unexpectedly, potentially years later.
//
// A guard rather than a spec asserting today's value, because a spec that
// hard-codes 43800h has to be edited whenever the policy legitimately changes
// -- which is exactly the moment someone would edit it to match one side and
// not notice the other. This derives both sides and compares them, so a
// deliberate policy change passes as soon as both files agree and needs no
// edit here at all.
func verifyNodeTTL() error {
	script, err := os.ReadFile(firstBootScriptPath)
	if err != nil {
		return err
	}
	signing, err := os.ReadFile(caSigningPath)
	if err != nil {
		return err
	}
	return verifyNodeTTLIn(script, signing)
}

// verifyNodeTTLIn is verifyNodeTTL over content rather than paths.
//
// The seam exists so the disagreement case can be driven. A guard whose only
// exercise is "it passes against today's tree" cannot distinguish working from
// vacuous: it would go on passing if the comparison were deleted. Same shape
// as verifyMageTargetsIn and stageDocTreeFrom.
func verifyNodeTTLIn(script, signing []byte) error {
	m := nodeTTLRE.FindSubmatch(script)
	if m == nil {
		return fmt.Errorf("%s no longer sets NODE_TTL=<hours>h, so the CA's leaf lifetime and the "+
			"lifetime provisioning mints with can no longer be compared", firstBootScriptPath)
	}
	shellHours, err := strconv.Atoi(string(m[1]))
	if err != nil {
		return err
	}

	g := certValidityRE.FindSubmatch(signing)
	if g == nil {
		return fmt.Errorf("%s no longer spells certValidity as <n> * <n> * <n> * time.Hour, so this "+
			"check cannot read it; update the pattern rather than deleting the check", caSigningPath)
	}
	goHours := 1
	for _, f := range g[1:] {
		n, err := strconv.Atoi(string(f))
		if err != nil {
			return err
		}
		goHours *= n
	}

	if shellHours != goHours {
		return fmt.Errorf("provisioning mints node certificates with a %dh TTL (%s) but the CA issues "+
			"leaf certificates for %dh (%s certValidity). They are meant to be the same lifetime: a "+
			"node certificate minted at first boot should expire when one issued by the running CA "+
			"would. Change both, or change the comment that says they match",
			shellHours, firstBootScriptPath, goHours, caSigningPath)
	}
	return nil
}

// verifyMageTargets asserts that every mage target named outside Go resolves
// to a target that exists: the ones in requiredMageTargets, and every
// statically resolvable `mage <target>` invocation in the workflows.
func verifyMageTargets() error {
	mageSrc, err := os.ReadFile("magefile.go")
	if err != nil {
		return err
	}
	// Globbed, not listed. A hand-maintained list of filenames is a list that
	// stops matching the directory: a workflow added later would invoke mage
	// and simply not be checked, and nothing would say so -- the guard would
	// keep passing while covering less than it claims.
	//
	// Both extensions, because GitHub accepts both and the extension is the
	// other half of that same list. Every workflow here is .yml today, so a
	// .yaml one added later would have been invisible -- and the floor below
	// could not have noticed, the five existing files keeping it satisfied.
	// renovate.json already matches `.ya?ml$` for the same reason.
	var paths []string
	for _, ext := range []string{"*.yml", "*.yaml"} {
		matched, err := filepath.Glob(filepath.Join(".github", "workflows", ext))
		if err != nil {
			return err
		}
		paths = append(paths, matched...)
	}
	slices.Sort(paths)
	workflows := map[string][]byte{}
	for _, path := range paths {
		src, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		workflows[filepath.Base(path)] = src
	}
	return verifyMageTargetsIn(mageSrc, workflows)
}

// verifyMageTargetsIn is verifyMageTargets over caller-supplied sources, so
// the checks can be exercised over synthetic input the way verifyDistVariantsIn
// and verifyChartPinsIn are.
func verifyMageTargetsIn(mageSrc []byte, workflows map[string][]byte) error {
	targets, err := mageTargetNames(mageSrc)
	if err != nil {
		return fmt.Errorf("parsing magefile.go: %w", err)
	}

	// The floor over the workflow set. A glob that stopped matching -- the
	// directory moved, this run started somewhere else -- hands this function
	// an empty map, and the per-workflow loop below then runs zero times and
	// reports every workflow consistent by having none to look at.
	//
	// Inside the seam rather than beside the glob, which is where it used to
	// be. There it could only ever run against the real .github/workflows, so
	// no spec could reach it and deleting it changed nothing any test could
	// see -- the one check standing between this guard and passing vacuously
	// was itself the only unguarded thing here.
	if len(workflows) < 2 {
		return fmt.Errorf("given %d workflow files, which is too few to be the real "+
			".github/workflows; the glob is wrong rather than the repository", len(workflows))
	}

	// The floor. Every check below is a membership test against this set, so
	// a parser that returned nothing -- a build tag that stopped matching, a
	// namespace declared some new way -- would make all of them pass and
	// report a magefile with no targets as fully consistent. build:dist is
	// named because it is a target, is a namespaced one, and predates this
	// check: if it is missing, the parse is wrong rather than the magefile.
	if !slices.Contains(targets, "build:dist") {
		return fmt.Errorf("parsed %d mage targets from magefile.go and build:dist was not among them, "+
			"so the parse is wrong rather than the magefile: every check below is a membership test "+
			"against that set and would pass vacuously (found: %s)",
			len(targets), strings.Join(targets, ", "))
	}

	for _, want := range requiredMageTargets {
		if !slices.Contains(targets, want) {
			return fmt.Errorf("mage target %q does not exist, but it is depended on by name outside "+
				"Go -- see requiredMageTargets for who calls it and what a rename costs", want)
		}
	}

	for _, name := range slices.Sorted(maps.Keys(workflows)) {
		invoked, err := workflowMageTargets(workflows[name])
		if err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
		// The second floor, and it calibrates itself against the file it is
		// reading. A workflow whose text invokes mage but whose parsed run:
		// steps yield no invocation has not stopped using mage -- the parse
		// has stopped finding it, and this check has quietly become a no-op
		// for that workflow.
		//
		// Matched with the invocation pattern rather than by searching for
		// "mage ", which every workflow contains: "image " ends in it, and
		// container-images.yml says "image" constantly. That version of this
		// floor fired on a correct workflow, which is the other way a floor
		// fails -- it stops being believed.
		// Matched against the RAW file, deliberately, while the scan above
		// matches comment-stripped shell. The asymmetry is the point and it
		// reads as a defect, so: this is a tripwire, not a second scan. It
		// fires when the file says "mage" anywhere and the parse found no
		// invocation -- including when the only mention is a comment, because
		// a comment naming a mage command is evidence a human believed mage
		// ran here. The case it exists for is steps moving somewhere the
		// parse cannot reach (a composite action, a reusable workflow),
		// which characteristically leaves exactly such a comment behind.
		//
		// Narrowing it to the stripped shell was proposed and declined: it
		// would trade a hypothetical false positive -- a workflow that
		// mentions mage only in a comment AND invokes it nowhere, which no
		// workflow here does, release.yml's build job invoking it -- for
		// blindness to the real case. The spec "rejects a workflow that
		// mentions mage where the parse finds none" pins this, and its
		// fixture is comment-only on purpose.
		if len(invoked) == 0 && mageInvocationRE.Match(workflows[name]) {
			return fmt.Errorf("%s mentions `mage ` but no mage invocation was found in its run: steps; "+
				"the workflow parse has gone wrong, and this check is a no-op for that file", name)
		}
		for _, target := range invoked {
			if !slices.Contains(targets, target) {
				return fmt.Errorf("%s runs `mage %s`, which is not a target magefile.go defines "+
					"(defined: %s)", name, target, strings.Join(targets, ", "))
			}
		}
	}
	return nil
}

// devCheckClaimRE matches a guard's doc comment claiming that dev:check runs
// it. Both spellings already in use are accepted: "wired into dev:check", and
// "banner in Dev.Check" for the guards that announce themselves.
//
// KNOWN LIMIT: a claim is attributed to the function whose doc comment carries
// it. A comment describing some *other* guard's wiring -- as
// verifyDistVariants' does for verifyReleaseJobConfinement -- therefore reads
// as a claim about its owner. That is harmless, because the owner is checked
// anyway, but a guard whose wiring is claimed only in a neighbour's prose is
// not covered here.
var devCheckClaimRE = regexp.MustCompile(`(?i)wired into dev:check|banner in Dev\.Check`)

// verifyDevCheckWiring asserts that every guard whose doc comment says
// dev:check runs it is actually called from Dev.Check.
//
// It exists because a comment is not a call site. verifyReleaseJobConfinement
// said in two places that it had "its own banner in Dev.Check" and was wired
// nowhere near it: the security property was still enforced, by a spec against
// the real workflow under test:magefile, but `mage dev:check` passed a release
// job that ran repository code -- and the comment is what stopped anyone
// looking for the call. Nothing else here checks Dev.Check's own wiring, so a
// guard added with its banner forgotten is silent.
//
// Wired into dev:check, which makes it self-checking: this paragraph is a claim
// about itself, and the check fails if it is ever left uncalled.
func verifyDevCheckWiring() error {
	src, err := os.ReadFile("magefile.go")
	if err != nil {
		return err
	}
	return verifyDevCheckWiringIn(src)
}

// verifyDevCheckWiringIn is verifyDevCheckWiring over caller-supplied source,
// split out so the refusal branches are testable without touching magefile.go.
func verifyDevCheckWiringIn(src []byte) error {
	f, err := parser.ParseFile(token.NewFileSet(), "magefile.go", src, parser.ParseComments)
	if err != nil {
		return err
	}

	// What Dev.Check calls directly. A guard reached only through a helper has
	// no banner of its own, which is the thing the doc comments claim.
	called := map[string]bool{}
	var sawCheck bool
	for _, decl := range f.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Name.Name != "Check" || fn.Recv == nil || len(fn.Recv.List) != 1 {
			continue
		}
		if recv, ok := fn.Recv.List[0].Type.(*ast.Ident); !ok || recv.Name != "Dev" {
			continue
		}
		sawCheck = true
		ast.Inspect(fn.Body, func(n ast.Node) bool {
			if call, ok := n.(*ast.CallExpr); ok {
				if id, ok := call.Fun.(*ast.Ident); ok {
					called[id.Name] = true
				}
			}
			return true
		})
	}
	if !sawCheck {
		return errors.New("no Dev.Check method was found in magefile.go, so this check cannot see " +
			"what dev:check runs; fix the parse rather than deleting the check")
	}

	var claimed, uncalled []string
	for _, decl := range f.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Recv != nil || fn.Doc == nil {
			continue
		}
		if !strings.HasPrefix(fn.Name.Name, "verify") || !devCheckClaimRE.MatchString(fn.Doc.Text()) {
			continue
		}
		claimed = append(claimed, fn.Name.Name)
		if !called[fn.Name.Name] {
			uncalled = append(uncalled, fn.Name.Name)
		}
	}

	// A floor, in the spirit of verifyDistVariants': everything above is a
	// comparison between a comment and a call, and a regex that stops matching
	// -- a reworded comment, an escaping slip -- makes every one of them
	// vacuous while still reporting success.
	if len(claimed) == 0 {
		return errors.New("no guard in magefile.go claims dev:check runs it, which cannot be right " +
			"while Dev.Check calls several; devCheckClaimRE has stopped matching and this check " +
			"is a no-op")
	}
	if len(uncalled) > 0 {
		return fmt.Errorf("%s claims dev:check runs it, but Dev.Check does not call it: either add "+
			"the banner and the call to Dev.Check, or stop the doc comment claiming it "+
			"(claims found: %s)", strings.Join(uncalled, ", "), strings.Join(claimed, ", "))
	}
	return nil
}

// mageTargetNames returns every target a magefile declares, lowercased, in the
// spelling mage resolves on the command line: "dev:check" for a method on a
// namespace type, "foo" for an exported package-level function.
//
// Parsed rather than obtained by shelling out to `mage -l`. Running mage from
// inside a mage target to ask it what targets exist would recompile the
// magefile mid-run, and would make this check depend on a mage binary being on
// PATH -- which it is under `mage dev:check` and is not under `go test`, where
// these checks are actually exercised.
func mageTargetNames(src []byte) ([]string, error) {
	f, err := parser.ParseFile(token.NewFileSet(), "magefile.go", src, 0)
	if err != nil {
		return nil, err
	}

	// Namespaces first: `type Build mg.Namespace`. A method is a target only
	// if its receiver is one of these, so an exported method on any other type
	// is not mistaken for one.
	namespaces := map[string]bool{}
	for _, decl := range f.Decls {
		gen, ok := decl.(*ast.GenDecl)
		if !ok || gen.Tok != token.TYPE {
			continue
		}
		for _, spec := range gen.Specs {
			ts, ok := spec.(*ast.TypeSpec)
			if !ok {
				continue
			}
			sel, ok := ts.Type.(*ast.SelectorExpr)
			if !ok || sel.Sel.Name != "Namespace" {
				continue
			}
			if pkg, ok := sel.X.(*ast.Ident); ok && pkg.Name == "mg" {
				namespaces[ts.Name.Name] = true
			}
		}
	}

	var out []string
	for _, decl := range f.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || !fn.Name.IsExported() {
			continue
		}
		if fn.Recv == nil {
			out = append(out, strings.ToLower(fn.Name.Name))
			continue
		}
		if len(fn.Recv.List) != 1 {
			continue
		}
		recv, ok := fn.Recv.List[0].Type.(*ast.Ident)
		if !ok || !namespaces[recv.Name] {
			continue
		}
		out = append(out, strings.ToLower(recv.Name)+":"+strings.ToLower(fn.Name.Name))
	}
	slices.Sort(out)
	return out, nil
}

// mageInvocationRE matches a `mage <target>` call in shell. The target is
// whatever follows, up to the first character that ends a word or a command.
//
// The leading class is #266's, from its releaseJobMageRE: anything that is not
// a word character, a dot or a dash. Both guards are answering "is this an
// invocation or a word ending in mage", and two expressions for one question
// drift. It is written non-capturing here only so the target stays group 1;
// the matching is the same.
//
// A bare `[\s]` prefix is not enough and a bare substring search is much worse:
// "image " ends in "mage ", so a search for that finds one in every workflow
// that mentions a container image.
var mageInvocationRE = regexp.MustCompile(`(?m)(?:^|[^\w.-])mage\s+([^\s;&|)]+)`)

// shellcheckJob is the ci.yml job that lints the packages' maintainer scripts,
// and packagedScriptsDir is where those scripts live.
const (
	shellcheckJob      = "shellcheck"
	packagedScriptsDir = "packaging/scripts/"
)

// packagedScriptRE finds a path under packaging/scripts/ in a run: step.
var packagedScriptRE = regexp.MustCompile(`packaging/scripts/[A-Za-z0-9_.-]+`)

// verifyShellcheckCoverage checks that the shellcheck job lints exactly the
// scripts the packages ship.
//
// The job names its files by hand, deliberately: a glob that stopped matching
// would lint nothing and pass. But a hand-written list has its own silent
// failure, and it happened on this branch within a commit: a preinstall was
// added to nfpm.yaml, and nothing would have said that the job did not lint
// it. So the list is held to nfpm.yaml -- every `scripts:` value, top-level,
// per format under `overrides:`, `deb:` and `rpm:`, and every content `src:`
// under packaging/scripts/ (first-boot ships as a file, not as a scriptlet).
// `deb: scripts:` holds the debconf templates too, which are not shell; they
// live outside packaging/scripts/ and so are not counted.
//
// Both directions. A shipped script missing from the job is unlinted; a job
// entry that ships nowhere is a stale name that will fail the job outright
// once the file goes, or lint a file the packages no longer carry.
func verifyShellcheckCoverage() error {
	ci, err := os.ReadFile(filepath.Join(".github", "workflows", "ci.yml"))
	if err != nil {
		return fmt.Errorf("reading ci.yml: %w", err)
	}
	nfpmSrc, err := os.ReadFile(filepath.Join("packaging", "nfpm.yaml"))
	if err != nil {
		return fmt.Errorf("reading packaging/nfpm.yaml: %w", err)
	}
	return verifyShellcheckCoverageIn(ci, nfpmSrc)
}

func verifyShellcheckCoverageIn(ci, nfpmSrc []byte) error {
	var wf struct {
		Jobs map[string]struct {
			Steps []struct {
				Run string `yaml:"run"`
			} `yaml:"steps"`
		} `yaml:"jobs"`
	}
	if err := yaml.Unmarshal(ci, &wf); err != nil {
		return fmt.Errorf("parsing ci.yml: %w", err)
	}
	job, ok := wf.Jobs[shellcheckJob]
	if !ok {
		return fmt.Errorf("ci.yml has no %q job, so nothing lints the packages' maintainer scripts; "+
			"if it was renamed, update shellcheckJob", shellcheckJob)
	}
	linted := map[string]bool{}
	for _, step := range job.Steps {
		for _, line := range strings.Split(step.Run, "\n") {
			// Comment lines inside a block scalar are shell text to the YAML
			// parser, and a comment naming a script is not a lint of it.
			if strings.HasPrefix(strings.TrimSpace(line), "#") {
				continue
			}
			for _, m := range packagedScriptRE.FindAllString(line, -1) {
				linted[m] = true
			}
		}
	}

	var pkg struct {
		Scripts   map[string]string `yaml:"scripts"`
		Overrides map[string]struct {
			Scripts map[string]string `yaml:"scripts"`
		} `yaml:"overrides"`
		// The deb's control-archive scripts -- the debconf config script --
		// live at top level under deb:, not under overrides.
		Deb struct {
			Scripts map[string]string `yaml:"scripts"`
		} `yaml:"deb"`
		// And the rpm's, for the same reason: its %posttrans.
		RPM struct {
			Scripts map[string]string `yaml:"scripts"`
		} `yaml:"rpm"`
		Contents []struct {
			Src string `yaml:"src"`
		} `yaml:"contents"`
	}
	if err := yaml.Unmarshal(nfpmSrc, &pkg); err != nil {
		return fmt.Errorf("parsing packaging/nfpm.yaml: %w", err)
	}
	shipped := map[string]bool{}
	add := func(path string) {
		if strings.HasPrefix(path, packagedScriptsDir) {
			shipped[path] = true
		}
	}
	for _, path := range pkg.Scripts {
		add(path)
	}
	for _, o := range pkg.Overrides {
		for _, path := range o.Scripts {
			add(path)
		}
	}
	for _, path := range pkg.Deb.Scripts {
		add(path)
	}
	for _, path := range pkg.RPM.Scripts {
		add(path)
	}
	for _, c := range pkg.Contents {
		add(c.Src)
	}

	// The floor, on both sides. Each check below is a set difference, so a
	// parse that found nothing -- a renamed key, a step moved into an action
	// -- would report the two empty sets as agreeing. The packages ship more
	// than one script today, and the job lints more than one.
	if len(shipped) < 2 {
		return fmt.Errorf("found %d maintainer script(s) under %s in packaging/nfpm.yaml, which "+
			"cannot be right; the parse is wrong rather than the packaging", len(shipped), packagedScriptsDir)
	}
	if len(linted) < 2 {
		return fmt.Errorf("found %d script path(s) in ci.yml's %q job, which cannot be right; "+
			"the parse is wrong rather than the job", len(linted), shellcheckJob)
	}

	var missing, extra []string
	for path := range shipped {
		if !linted[path] {
			missing = append(missing, path)
		}
	}
	for path := range linted {
		if !shipped[path] {
			extra = append(extra, path)
		}
	}
	slices.Sort(missing)
	slices.Sort(extra)
	if len(missing) > 0 {
		return fmt.Errorf("the packages ship %s, but ci.yml's %q job does not lint it -- add it to "+
			"the job's file list", strings.Join(missing, ", "), shellcheckJob)
	}
	if len(extra) > 0 {
		return fmt.Errorf("ci.yml's %q job lints %s, which packaging/nfpm.yaml does not ship -- "+
			"remove it from the job, or package it", shellcheckJob, strings.Join(extra, ", "))
	}
	return nil
}

// workflowMageTargets returns the mage targets a workflow's run: steps invoke,
// lowercased, skipping the ones no static reading can resolve.
//
// It reads the parsed run: steps rather than the file, and drops comment lines
// inside them. A WORKFLOW file carries explanatory comments that name the very
// targets this check looks for -- in .github/workflows/ci.yml, the hadolint
// and shellcheck jobs' headers both write `mage dev:check` inside one -- so a
// raw byte search over the source would be satisfied by prose describing a step
// instead of by the step.
//
// The citation matters: the previous version of this comment said "this file",
// meaning magefile.go, which is not what the function reads, and the one after
// it cited line numbers that the next edit above them moved. A justification
// the next reader cannot check is one they have to take on trust, so it names
// the comments by where they sit rather than by line.
func workflowMageTargets(src []byte) ([]string, error) {
	var doc struct {
		Jobs map[string]struct {
			Steps []struct {
				Run string `yaml:"run"`
			} `yaml:"steps"`
		} `yaml:"jobs"`
	}
	if err := yaml.Unmarshal(src, &doc); err != nil {
		return nil, err
	}

	var shell strings.Builder
	for _, job := range slices.Sorted(maps.Keys(doc.Jobs)) {
		for _, step := range doc.Jobs[job].Steps {
			for _, line := range strings.Split(step.Run, "\n") {
				// Parsing the YAML removes # comments between steps, but not
				// the ones inside a block scalar: to the parser those are
				// shell text.
				if strings.HasPrefix(strings.TrimSpace(line), "#") {
					continue
				}
				shell.WriteString(line)
				shell.WriteByte('\n')
			}
		}
	}

	var out []string
	for _, m := range mageInvocationRE.FindAllStringSubmatch(shell.String(), -1) {
		target := strings.Trim(m[1], `"'`)
		switch {
		case strings.HasPrefix(target, "-"):
			// A flag, so the target is elsewhere in the line or absent
			// (`mage -l`). Nothing to resolve either way.
			continue
		case strings.ContainsAny(target, "$`"):
			// Chosen at run time -- ci.yml's `mage "$MAGE_TARGET"` matrix.
			// Unresolvable here by construction, and skipping it is not a gap
			// this check could close: the value is in the matrix, not the
			// step.
			continue
		}
		out = append(out, strings.ToLower(target))
	}
	slices.Sort(out)
	return slices.Compact(out), nil
}

// verifyTagWorkflowsCold asserts that no workflow able to run on a tag push
// restores a build cache. Wired into dev:check with its own banner.
//
// The reason is provenance. actions/setup-go restores ~/.cache/go-build and
// the module cache unless a step says `cache: false`, and a restored build
// cache is not checksum-verified the way modules are -- so a tag job that
// restores one can link something a job on main wrote into a published
// artefact. release.yml's build job was made cold for that reason while the
// chart publish job in helm-chart.yml stayed warm until openvox-ca#448, and a
// new setup-go step with no `cache:` key is warm while looking harmless in
// review. The rules themselves are in verifyColdTagStepsIn.
//
// Every file in .github/workflows is read, and the tag-triggered ones are
// picked out by their trigger rather than from a list, since a list would miss
// exactly the workflow that gains a tag trigger later.
func verifyTagWorkflowsCold() error {
	sources, err := readWorkflowSources(filepath.Join(".github", "workflows"))
	if err != nil {
		return err
	}
	return verifyTagWorkflowsColdIn(sources)
}

// readWorkflowSources returns every workflow file in dir, keyed by base name.
// GitHub runs both .yml and .yaml there, so both are read; anything else is
// not a workflow and is skipped.
func readWorkflowSources(dir string) (map[string][]byte, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	sources := map[string][]byte{}
	for _, e := range entries {
		ext := filepath.Ext(e.Name())
		if e.IsDir() || (ext != ".yml" && ext != ".yaml") {
			continue
		}
		src, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			return nil, err
		}
		sources[e.Name()] = src
	}
	return sources, nil
}

// verifyTagWorkflowsColdIn is verifyTagWorkflowsCold over caller-supplied
// workflow contents, split out so which files get checked is itself testable.
// Every violation is reported, not only the first.
//
// It has a floor: at least one tag-triggered workflow, and at least one
// actions/setup-go step among them. Without one, a parsing regression that
// selected nothing would pass. The setup-go half counts across the whole
// set, so it fires only when no tag-triggered workflow uses setup-go at all:
// it is not a per-workflow check, and release.yml alone moving to another
// toolchain installer would leave it satisfied by helm-chart.yml.
func verifyTagWorkflowsColdIn(sources map[string][]byte) error {
	var errs []error
	var tagged []string
	setupGoSteps := 0
	for _, name := range slices.Sorted(maps.Keys(sources)) {
		var doc tagCacheWorkflowDoc
		if err := yaml.Unmarshal(sources[name], &doc); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", name, err))
			continue
		}
		onTag, err := pushCanFireOnTag(doc.On)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: on.push: %w", name, err))
			continue
		}
		if !onTag {
			continue
		}
		tagged = append(tagged, name)
		n, err := verifyColdTagStepsIn(name, doc)
		setupGoSteps += n
		if err != nil {
			errs = append(errs, err)
		}
	}
	if len(errs) > 0 {
		return errors.Join(errs...)
	}
	if len(tagged) == 0 {
		return errors.New("no workflow has a push trigger that can fire on a tag, so the tag-build " +
			"cache check found nothing to check; release.yml at least should be one. Fix the " +
			"trigger parsing rather than deleting the check")
	}
	if setupGoSteps == 0 {
		return fmt.Errorf("the tag-triggered workflows (%s) have no actions/setup-go step, so the "+
			"tag-build cache check checked no Go toolchain at all; if tag builds really stopped "+
			"using setup-go, revisit verifyTagWorkflowsCold rather than letting it go quiet",
			strings.Join(tagged, ", "))
	}
	return nil
}

// verifyColdTagStepsIn applies the rules to one tag-triggered workflow and
// returns how many actions/setup-go steps it found, for the floor:
//
//  1. every actions/setup-go step sets `cache: false` -- an absent key fails,
//     because setup-go defaults it to true;
//  2. no actions/cache step, including its restore and save sub-actions;
//  3. no `cache-from` or `cache-to` on docker/build-push-action.
//
// Input names are matched case-insensitively, as the runner reads them (see
// foldInputs), so `Cache-From:` is caught as surely as `cache-from:`.
//
// Scope, stated because it is narrower than "nothing a tag build runs restores
// a cache": the rules read only the steps written in the workflow file, and
// never follow a reference. A local composite action (`uses: ./...`) or a
// reusable workflow the job calls is not opened, and a workflow that reaches a
// tag ref by some trigger other than push -- release, create, or a
// workflow_dispatch run on a tag -- is not selected. None of those carries a
// cache today; closing any of them means extending this guard.
//
// The Dockerfiles' `RUN --mount=type=cache` is out of scope deliberately, and
// neither uses one. Such a mount lives in the builder, which starts empty on a
// hosted runner, and BuildKit's cache export does not carry cache mounts -- so
// the only route from main's cache into a tag build's image is the cache-from
// that rule 3 forbids.
func verifyColdTagStepsIn(name string, doc tagCacheWorkflowDoc) (int, error) {
	var errs []error
	setupGoSteps := 0
	for _, job := range slices.Sorted(maps.Keys(doc.Jobs)) {
		for i, s := range doc.Jobs[job].Steps {
			uses, _, _ := strings.Cut(s.Uses, "@")
			where := fmt.Sprintf("%s job %q step %d (%s)", name, job, i+1, uses)
			inputs, repeated := foldInputs(s.With)
			switch action := actionPath(s.Uses); {
			case action == "actions/setup-go":
				setupGoSteps++
				cache, ok := inputs["cache"]
				if repeated["cache"] {
					errs = append(errs, fmt.Errorf("%s sets `cache:` more than once under different "+
						"cases, and the runner reads them as one input, so this check cannot tell which "+
						"value setup-go sees; keep a single `cache: false`", where))
				} else if !ok {
					errs = append(errs, fmt.Errorf("%s has no `cache:` input, and setup-go defaults it "+
						"to true, so a tag build would restore a Go build cache that main can write; "+
						"set `cache: false`", where))
				} else if cache.Value != "false" {
					errs = append(errs, fmt.Errorf("%s sets `cache: %s`; a workflow that runs on a tag "+
						"must set `cache: false`, so the release links nothing a job on main wrote",
						where, cache.Value))
				}
			case action == "actions/cache" || strings.HasPrefix(action, "actions/cache/"):
				errs = append(errs, fmt.Errorf("%s restores or saves a cache in a workflow that runs "+
					"on a tag; a tag build must not link anything a job on main wrote", where))
			case action == "docker/build-push-action":
				// Presence alone is refused, so every spelling of these
				// inputs is caught by the fold without reading a value.
				for _, key := range []string{"cache-from", "cache-to"} {
					if _, ok := inputs[key]; ok {
						errs = append(errs, fmt.Errorf("%s sets %s in a workflow that runs on a tag; "+
							"a tag build's image must not share a BuildKit cache with main's", where, key))
					}
				}
			}
		}
	}
	return setupGoSteps, errors.Join(errs...)
}

// verifyCheckoutCredentials asserts that every actions/checkout step in every
// workflow sets `persist-credentials: false`. Wired into dev:check with its own
// banner.
//
// checkout defaults it to true, which leaves the job's GITHUB_TOKEN configured
// for git for every later step -- a third-party action, or anything a build or
// test shells out to -- to read. Nothing in this
// repository's workflows uses it: no job pushes, fetches or clones through git
// after its checkout, and every step that calls the API (verify-release-tag
// and the release job) is handed a token explicitly. So the default
// is exposure with no use, most of all in the jobs holding packages: write.
// And it is the default: a new checkout step that says nothing gets it, which
// is why this is a check rather than a one-off sweep (openvox-ca#451).
//
// A job that does come to need it -- one that pushes a commit or a tag with
// the checkout's token -- changes this guard deliberately, with its reason,
// rather than being quietly exempt.
//
// Scope: steps written in the workflow files. A composite action under
// .github/actions is not opened; none of them checks out today.
func verifyCheckoutCredentials() error {
	sources, err := readWorkflowSources(filepath.Join(".github", "workflows"))
	if err != nil {
		return err
	}
	return verifyCheckoutCredentialsIn(sources)
}

// verifyCheckoutCredentialsIn is verifyCheckoutCredentials over caller-supplied
// workflow contents. Every violation is reported, not only the first.
//
// It has a floor of one checkout step across the set: without it, a parsing
// regression that found no steps would pass.
func verifyCheckoutCredentialsIn(sources map[string][]byte) error {
	var errs []error
	checkouts := 0
	for _, name := range slices.Sorted(maps.Keys(sources)) {
		var doc tagCacheWorkflowDoc
		if err := yaml.Unmarshal(sources[name], &doc); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", name, err))
			continue
		}
		for _, job := range slices.Sorted(maps.Keys(doc.Jobs)) {
			for i, s := range doc.Jobs[job].Steps {
				if actionPath(s.Uses) != "actions/checkout" {
					continue
				}
				checkouts++
				uses, _, _ := strings.Cut(s.Uses, "@")
				where := fmt.Sprintf("%s job %q step %d (%s)", name, job, i+1, uses)
				inputs, repeated := foldInputs(s.With)
				persist, ok := inputs["persist-credentials"]
				switch {
				case repeated["persist-credentials"]:
					errs = append(errs, fmt.Errorf("%s sets `persist-credentials:` more than once under "+
						"different cases, and the runner reads them as one input, so this check cannot "+
						"tell which value checkout sees; keep a single `persist-credentials: false`", where))
				case !ok:
					errs = append(errs, fmt.Errorf("%s has no `persist-credentials:` input, and checkout "+
						"defaults it to true, leaving the job's token in the git config for every later "+
						"step; set `persist-credentials: false`", where))
				case persist.Value != "false":
					// Literal false only: an expression could evaluate to
					// true, and this cannot evaluate it.
					errs = append(errs, fmt.Errorf("%s sets `persist-credentials: %s`; set it to false, "+
						"or, if a later step really pushes with the checkout's token, change "+
						"verifyCheckoutCredentials to say which and why", where, persist.Value))
				}
			}
		}
	}
	if len(errs) > 0 {
		return errors.Join(errs...)
	}
	if checkouts == 0 {
		return errors.New("no actions/checkout step was found in any workflow, so the checkout " +
			"credential check checked nothing; fix the parsing rather than deleting the check")
	}
	return nil
}

// requiredCheckAggregate is a fan-in job that main's ruleset requires by name.
type requiredCheckAggregate struct {
	workflow string // file name under .github/workflows
	job      string // job ID
	name     string // job name, which is the check name the ruleset matches
	// allowedSkips is the exact alls-green allowed-skips value the aggregate
	// must carry, compared with whitespace removed; empty means none. Each
	// allowed skip is a job whose skipping cannot fail the check, so it is
	// pinned here rather than left to the workflow.
	allowedSkips string
	// allowedSkipJobs are the job IDs allowedSkips names, each of which the
	// aggregate must need. The expression is only text to this guard, so
	// without this a renamed job would leave the pin matching while naming
	// nothing, and the check would fail on every run that skips the job.
	allowedSkipJobs []string
}

// requiredCheckAggregates mirrors the required status checks in main's
// ruleset. Nothing here can read the ruleset, so a check added there needs an
// entry here by hand. Each workflow gets one, because GitHub has no `needs`
// across workflows: the image builds in container-images.yml are invisible to
// ci.yml's "CI success", which is how #454 merged with them red.
var requiredCheckAggregates = []requiredCheckAggregate{
	{workflow: "ci.yml", job: "ci", name: "CI success"},
	{
		workflow: "container-images.yml", job: "aggregate", name: "Container images success",
		// merge runs only when the run pushes, so it may skip only then.
		allowedSkips:    "${{ needs.setup.outputs.push != 'true' && 'merge' || '' }}",
		allowedSkipJobs: []string{"merge"},
	},
}

// requiredPullRequestTypes are the pull_request activity types a workflow
// carrying a required check must keep. They are GitHub's defaults, so an
// unset `types:` passes. Dropping one leaves the PRs that event would have
// re-checked without a check run on their head commit, waiting for ever.
var requiredPullRequestTypes = []string{"opened", "synchronize", "reopened"}

// aggregateWorkflowDoc is the slice of a workflow verifyAggregateJobsIn reads.
type aggregateWorkflowDoc struct {
	On   map[string]yaml.Node    `yaml:"on"`
	Jobs map[string]aggregateJob `yaml:"jobs"`
}

type aggregateJob struct {
	Name string `yaml:"name"`
	If   string `yaml:"if"`
	// Uses is set on a job that calls a reusable workflow instead of running
	// steps. See verifyCalledWorkflow.
	Uses string `yaml:"uses"`
	// Needs is a node because GitHub accepts a bare string as well as a list.
	Needs yaml.Node `yaml:"needs"`
	// ContinueOnError is a node because GitHub accepts an expression too.
	ContinueOnError yaml.Node       `yaml:"continue-on-error"`
	Steps           []aggregateStep `yaml:"steps"`
}

type aggregateStep struct {
	Uses            string               `yaml:"uses"`
	If              string               `yaml:"if"`
	ContinueOnError yaml.Node            `yaml:"continue-on-error"`
	With            map[string]yaml.Node `yaml:"with"`
}

// verifyAggregateJobs asserts that every required-check aggregate still
// reports, and still fails when it should. See verifyAggregateJobsIn for the
// rules. Every workflow is read, not only the aggregates' own, because a job
// anywhere that reuses a required name posts a check the ruleset matches.
// Wired into dev:check.
//
// It absorbed verifyCIGate, which guarded ci.yml alone and was written after
// the omission happened here: the shellcheck job went into ci.yml without its
// `needs:` entry, so it ran, reported red, and left "CI success" green -- the
// state the merge button reads. A required check that does not require
// something is worse than not having it, because the job is visibly running
// and the gap looks like coverage. Its exemptions were a hand list (the gate
// and the job that armed auto-merge, since removed); here they come from the
// job graph, so a job that needs the gate is exempt. Such a job runs only once
// the gate has decided, so gating on it would be a cycle. If one loses that
// edge, this asks for it in the gate's needs; if it was meant to follow the
// gate, the fix is to restore the edge.
func verifyAggregateJobs() error {
	sources, err := readWorkflowSources(filepath.Join(".github", "workflows"))
	if err != nil {
		return err
	}
	return verifyAggregateJobsIn(sources)
}

// verifyAggregateJobsIn is verifyAggregateJobs over caller-supplied workflow
// contents. Every violation is reported, not only the first.
//
// Each rule closes a way for a required check to go quietly wrong:
//
//   - The pull_request trigger has no branch or path filter, and keeps the
//     default activity types. A PR the workflow skips never gets the check,
//     so it waits for ever rather than failing.
//   - The job keeps its name, which is the ruleset's contract.
//   - Its condition is `always()`. Without it, a failed need skips the
//     aggregate, and a ruleset counts a skipped check as passing.
//   - It decides through re-actors/alls-green over `toJSON(needs)`, and
//     nothing stops that decision failing the job: see verifyAggregateDecision.
//   - Its `needs` lists every other job in the workflow, except jobs that
//     themselves depend on the aggregate and so run after it. A job added
//     later and left out would gate nothing. It names no job that does not
//     exist, includes every job its allowed skips name, and no needed job
//     sets continue-on-error.
//   - A needed job that calls a reusable workflow in this repository is
//     followed into it: see verifyCalledWorkflow. Without that, the rule
//     above sees only the calling stanza, which has no continue-on-error to
//     find, while the called workflow's jobs decide what the call reports.
//   - No other job in any workflow carries its name. The ruleset matches a
//     check by name alone, so a second job of that name -- a copied block
//     downstream of the aggregate, say, which the needs rule exempts -- makes
//     the gate depend on which of two check runs GitHub reads.
//
// The `on:` key must be a mapping. GitHub also accepts `on: pull_request` and
// `on: [push, pull_request]`, but neither workflow uses them, and a form this
// cannot read is reported rather than passed.
func verifyAggregateJobsIn(sources map[string][]byte) error {
	var errs []error
	for _, agg := range requiredCheckAggregates {
		src, ok := sources[agg.workflow]
		if !ok {
			errs = append(errs, fmt.Errorf("no source supplied for %s", agg.workflow))
			continue
		}
		var doc aggregateWorkflowDoc
		if err := yaml.Unmarshal(src, &doc); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", agg.workflow, err))
			continue
		}
		errs = append(errs, verifyRequiredCheckTrigger(agg.workflow, doc.On)...)

		where := fmt.Sprintf("%s job %q", agg.workflow, agg.job)
		job, ok := doc.Jobs[agg.job]
		if !ok {
			errs = append(errs, fmt.Errorf("%s has no job %q, the aggregate main's ruleset requires as %q",
				agg.workflow, agg.job, agg.name))
			continue
		}
		if job.Name != agg.name {
			errs = append(errs, fmt.Errorf("%s is named %q, but main's ruleset requires the check %q; "+
				"renaming it leaves every PR waiting for a check that never reports", where, job.Name, agg.name))
		}
		if !isAlways(job.If) {
			errs = append(errs, fmt.Errorf("%s has condition %q, not always(); a failed need would skip it, "+
				"and a ruleset counts a skipped check as passing", where, job.If))
		}
		errs = append(errs, verifyAggregateDecision(where, agg, job)...)

		needs, err := jobNeeds(job.Needs)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: needs: %w", where, err))
			continue
		}
		if len(needs) == 0 {
			errs = append(errs, fmt.Errorf("%s needs no jobs, so it gates nothing", where))
		}
		// GitHub fails the run outright for this, so it is not silent; but
		// it fails every run on the branch that introduces it, and saying so
		// here costs one command instead of a round trip.
		for _, id := range needs {
			if _, ok := doc.Jobs[id]; !ok {
				errs = append(errs, fmt.Errorf("%s needs job %q, which %s does not define", where, id, agg.workflow))
			}
		}
		for _, id := range agg.allowedSkipJobs {
			if !slices.Contains(needs, id) {
				errs = append(errs, fmt.Errorf("%s allows job %q to skip but does not need it; a pin naming a job "+
					"that is not there fails the check on every run that skips the job it meant", where, id))
			}
		}
		// A needed job's own continue-on-error reports it to the aggregate
		// as a success when it failed, which is allowed-failures by another
		// route. Step-level continue-on-error stays legitimate: a step that
		// may fail does not hide the job's other steps.
		for _, id := range needs {
			if mayContinue(doc.Jobs[id].ContinueOnError) {
				errs = append(errs, fmt.Errorf("%s job %q sets continue-on-error, so its failure reaches %q as "+
					"a success", agg.workflow, id, agg.name))
			}
			errs = append(errs, verifyCalledWorkflow(sources, agg, id, doc.Jobs[id].Uses, map[string]bool{})...)
		}
		// dependsOnAggregate reports whether a job needs the aggregate,
		// directly or through other jobs. seen bounds the walk; GitHub
		// rejects a cyclic graph, but this runs on whatever the file says.
		seen := map[string]bool{}
		var dependsOnAggregate func(id string) bool
		dependsOnAggregate = func(id string) bool {
			deps, _ := jobNeeds(doc.Jobs[id].Needs)
			for _, d := range deps {
				if d == agg.job {
					return true
				}
				if !seen[d] {
					seen[d] = true
					if dependsOnAggregate(d) {
						return true
					}
				}
			}
			return false
		}
		for _, id := range slices.Sorted(maps.Keys(doc.Jobs)) {
			clear(seen)
			if id == agg.job || dependsOnAggregate(id) {
				continue
			}
			if !slices.Contains(needs, id) {
				errs = append(errs, fmt.Errorf("%s does not need job %q, so that job's failure cannot fail %q",
					where, id, agg.name))
			}
		}
	}
	errs = append(errs, verifyRequiredNamesUnique(sources)...)
	return errors.Join(errs...)
}

// localWorkflowPrefix is how a job names a reusable workflow in this
// repository. A call to one elsewhere (owner/repo/...@ref) is not followed:
// its source is not here to read.
const localWorkflowPrefix = "./.github/workflows/"

// verifyCalledWorkflow holds the jobs of the reusable workflow that `uses`
// names -- called by job `via` of agg's workflow, which agg needs -- to the
// rules that keep a failure from reaching agg as a success, and follows any
// call they make in turn. seen bounds the walk.
//
// Two rules. No job there may set continue-on-error, as for a job the
// aggregate needs directly. And no job there may carry a condition other than
// always(): a job the aggregate needs directly and that is skipped reaches
// alls-green as skipped, which fails it, but a called workflow whose job was
// skipped still concludes success, so the skip is invisible from here.
// packages.yml, which ci.yml calls, is what this exists for.
func verifyCalledWorkflow(sources map[string][]byte, agg requiredCheckAggregate, via, uses string,
	seen map[string]bool) []error {
	if !strings.HasPrefix(uses, localWorkflowPrefix) {
		return nil
	}
	file := strings.TrimPrefix(uses, localWorkflowPrefix)
	if seen[file] {
		return nil
	}
	seen[file] = true
	src, ok := sources[file]
	if !ok {
		return []error{fmt.Errorf("%s job %q calls %s, which is not among the workflows read, so nothing checks "+
			"what it reports to %q", agg.workflow, via, uses, agg.name)}
	}
	var doc aggregateWorkflowDoc
	if err := yaml.Unmarshal(src, &doc); err != nil {
		return []error{fmt.Errorf("%s, called by %s job %q: %w", file, agg.workflow, via, err)}
	}
	var errs []error
	for _, id := range slices.Sorted(maps.Keys(doc.Jobs)) {
		job := doc.Jobs[id]
		if mayContinue(job.ContinueOnError) {
			errs = append(errs, fmt.Errorf("%s job %q sets continue-on-error, so its failure reaches %q through %s "+
				"job %q as a success", file, id, agg.name, agg.workflow, via))
		}
		if job.If != "" && !isAlways(job.If) {
			errs = append(errs, fmt.Errorf("%s job %q has condition %q; a called workflow whose job is skipped "+
				"still succeeds, so %q would pass through %s job %q with it never having run", file, id, job.If,
				agg.name, agg.workflow, via))
		}
		errs = append(errs, verifyCalledWorkflow(sources, agg, via, job.Uses, seen)...)
	}
	return errs
}

// verifyRequiredNamesUnique returns every job, in any of sources, that
// carries a required check's name without being that check's aggregate. Only
// the job names are read, so a workflow the aggregate rules cannot parse is
// still searched; one that is not YAML at all is skipped here, since GitHub
// would not run it.
func verifyRequiredNamesUnique(sources map[string][]byte) []error {
	var errs []error
	for _, file := range slices.Sorted(maps.Keys(sources)) {
		var doc struct {
			Jobs map[string]struct {
				Name string `yaml:"name"`
			} `yaml:"jobs"`
		}
		if yaml.Unmarshal(sources[file], &doc) != nil {
			continue
		}
		for _, id := range slices.Sorted(maps.Keys(doc.Jobs)) {
			for _, agg := range requiredCheckAggregates {
				if doc.Jobs[id].Name == agg.name && (file != agg.workflow || id != agg.job) {
					errs = append(errs, fmt.Errorf("%s job %q is also named %q, the check main's ruleset requires "+
						"from %s job %q; with two check runs of that name, the gate depends on which one GitHub reads",
						file, id, agg.name, agg.workflow, agg.job))
				}
			}
		}
	}
	return errs
}

// verifyAggregateDecision returns why an aggregate's re-actors/alls-green
// decision might not fail the job when a need failed. Each of these passes a
// red build while the step itself is present:
//
//   - continue-on-error on the job or the step, which turns a failed decision
//     into a success;
//   - a step `if:` other than always(), which can skip the decision;
//   - an input spelt twice in different case, so which value the runner reads
//     is not something this guard can know;
//   - `jobs` other than the whole needs context;
//   - any allowed-failures, or allowed-skips other than the aggregate's own
//     pinned value.
func verifyAggregateDecision(where string, agg requiredCheckAggregate, job aggregateJob) []error {
	var errs []error
	if mayContinue(job.ContinueOnError) {
		errs = append(errs, fmt.Errorf("%s sets continue-on-error, so a failed decision would still pass the check",
			where))
	}
	deciding := 0
	for i, step := range job.Steps {
		if actionPath(step.Uses) != "re-actors/alls-green" {
			continue
		}
		deciding++
		at := fmt.Sprintf("%s step %d (re-actors/alls-green)", where, i+1)
		inputs, repeated := foldInputs(step.With)
		for _, key := range slices.Sorted(maps.Keys(repeated)) {
			errs = append(errs, fmt.Errorf("%s spells input %q more than once in different case; "+
				"the runner reads one of them, and this guard cannot tell which", at, key))
		}
		if stripSpace(inputs["jobs"].Value) != "${{toJSON(needs)}}" {
			errs = append(errs, fmt.Errorf("%s has jobs %q, not ${{ toJSON(needs) }}, so a need it is not given "+
				"cannot fail the check", at, inputs["jobs"].Value))
		}
		if step.If != "" && !isAlways(step.If) {
			errs = append(errs, fmt.Errorf("%s has condition %q; a skipped decision passes the check", at, step.If))
		}
		if mayContinue(step.ContinueOnError) {
			errs = append(errs, fmt.Errorf("%s sets continue-on-error, so a failed decision would still pass "+
				"the check", at))
		}
		if v := inputs["allowed-failures"].Value; strings.TrimSpace(v) != "" && stripSpace(v) != "[]" {
			errs = append(errs, fmt.Errorf("%s allows failures (%q); a required aggregate must fail on any "+
				"failed need", at, v))
		}
		if got := inputs["allowed-skips"].Value; stripSpace(got) != stripSpace(agg.allowedSkips) {
			errs = append(errs, fmt.Errorf("%s has allowed-skips %q, but %s pins %q; a job allowed to skip "+
				"cannot fail the check, so widening the list is a decision for requiredCheckAggregates",
				at, got, agg.workflow, agg.allowedSkips))
		}
	}
	if deciding == 0 {
		errs = append(errs, fmt.Errorf("%s has no re-actors/alls-green step, so nothing turns a failed need "+
			"into a failed check", where))
	}
	return errs
}

// isAlways reports whether a condition is always(), bare or in an expression.
func isAlways(cond string) bool {
	c := stripSpace(cond)
	return c == "always()" || c == "${{always()}}"
}

// mayContinue reports whether a continue-on-error value could be true: any
// value but absent or a literal false, since an expression may evaluate true.
func mayContinue(node yaml.Node) bool {
	return node.Kind != 0 && !(node.Kind == yaml.ScalarNode && node.Value == "false")
}

// verifyRequiredCheckTrigger returns why a workflow carrying a required check
// might not run on some pull request: a missing pull_request trigger, any
// branch or path filter on it, or activity types narrower than
// requiredPullRequestTypes. verifyPullRequestUnfilteredIn checks the branch
// filters too, for a different set of workflows; the path filters it allows
// are refused here.
func verifyRequiredCheckTrigger(workflow string, on map[string]yaml.Node) []error {
	node, ok := on["pull_request"]
	if !ok {
		return []error{fmt.Errorf("%s declares no pull_request trigger, so its required check never reports on a PR",
			workflow)}
	}
	// An empty trigger is the usual spelling, and decodes to the zero value.
	var trigger pullRequestTrigger
	if node.Kind != 0 && node.Tag != "!!null" {
		if err := node.Decode(&trigger); err != nil {
			return []error{fmt.Errorf("%s: on.pull_request: %w", workflow, err)}
		}
	}
	var errs []error
	for _, filter := range []struct {
		key    string
		values []string
	}{
		{"branches", trigger.Branches},
		{"branches-ignore", trigger.BranchesIgnore},
		{"paths", trigger.Paths},
		{"paths-ignore", trigger.PathsIgnore},
	} {
		if len(filter.values) > 0 {
			errs = append(errs, fmt.Errorf("%s filters pull_request by %s; a PR it skips never gets its "+
				"required check and waits for ever", workflow, filter.key))
		}
	}
	if len(trigger.Types) > 0 {
		for _, t := range requiredPullRequestTypes {
			if !slices.Contains(trigger.Types, t) {
				errs = append(errs, fmt.Errorf("%s's pull_request types omit %q; a PR updated that way "+
					"gets no required check on its head commit and waits for ever", workflow, t))
			}
		}
	}
	return errs
}

// jobNeeds returns a job's `needs:`, which GitHub accepts as a string or a
// list of strings.
func jobNeeds(node yaml.Node) ([]string, error) {
	switch node.Kind {
	case 0:
		return nil, nil
	case yaml.ScalarNode:
		return []string{node.Value}, nil
	default:
		var needs []string
		if err := node.Decode(&needs); err != nil {
			return nil, err
		}
		return needs, nil
	}
}

// actionPath is a step's `uses:` without its @ref, lowercased because GitHub
// resolves owner and repository names case-insensitively -- a guard matching
// "actions/setup-go" exactly would miss "Actions/setup-go".
func actionPath(uses string) string {
	path, _, _ := strings.Cut(uses, "@")
	return strings.ToLower(path)
}

// foldInputs returns a step's `with:` keyed by lowercased input name, and the
// lowercased names that appear more than once when case is ignored. The runner
// hands an action its inputs as INPUT_<NAME> environment variables,
// upper-cased, so `Cache-From:` reaches docker/build-push-action exactly as
// `cache-from:` would; and two spellings of one name are one input, so
// `cache: false` beside `Cache: true` cannot be read as cold.
func foldInputs(with map[string]yaml.Node) (map[string]yaml.Node, map[string]bool) {
	folded := make(map[string]yaml.Node, len(with))
	repeated := map[string]bool{}
	for key, value := range with {
		lower := strings.ToLower(key)
		if _, dup := folded[lower]; dup {
			repeated[lower] = true
		}
		folded[lower] = value
	}
	return folded, repeated
}

// pushCanFireOnTag reports whether a workflow's `on:` includes a push trigger
// that a tag push fires. That is wider than "on.push.tags is set": GitHub runs
// an unfiltered push trigger -- `on: push`, `push:` with no value, or one
// filtered only by paths -- for tags as well as branches. Only a push filtered
// by branches or branches-ignore, and by neither tags nor tags-ignore, is
// confined to branches.
func pushCanFireOnTag(on yaml.Node) (bool, error) {
	switch on.Kind {
	case yaml.ScalarNode:
		return on.Value == "push", nil
	case yaml.SequenceNode:
		return slices.ContainsFunc(on.Content, func(n *yaml.Node) bool { return n.Value == "push" }), nil
	case yaml.MappingNode:
		for i := 0; i+1 < len(on.Content); i += 2 {
			if on.Content[i].Value != "push" {
				continue
			}
			// `push:` with no value decodes to an empty filter, which the
			// last line reads as unfiltered, so it needs no case of its own.
			push := on.Content[i+1]
			var filter struct {
				Branches       []string `yaml:"branches"`
				BranchesIgnore []string `yaml:"branches-ignore"`
				Tags           []string `yaml:"tags"`
				TagsIgnore     []string `yaml:"tags-ignore"`
			}
			if err := push.Decode(&filter); err != nil {
				return false, err
			}
			if len(filter.Tags) > 0 || len(filter.TagsIgnore) > 0 {
				return true, nil
			}
			return len(filter.Branches) == 0 && len(filter.BranchesIgnore) == 0, nil
		}
	}
	return false, nil
}

// tagCacheWorkflowDoc is the slice of a workflow document
// verifyTagWorkflowsCold reads; verifyCheckoutCredentials reads its steps too.
// `on:` is kept as a raw node because GitHub accepts it as a string, a list or
// a map, and workflowGuardDoc's map would refuse the first two.
type tagCacheWorkflowDoc struct {
	On   yaml.Node `yaml:"on"`
	Jobs map[string]struct {
		Steps []struct {
			Uses string               `yaml:"uses"`
			With map[string]yaml.Node `yaml:"with"`
		} `yaml:"steps"`
	} `yaml:"jobs"`
}

// distVariantSpec describes one release artefact: its short name (the
// artefact-name suffix, e.g. "linux_arm64_fips"), the build environment that
// produces it, and whether it is also published as native packages.
type distVariantSpec struct {
	name string
	env  map[string]string

	// packaged marks a variant that is additionally shipped as one package
	// per entry in packageFormats. It is a field on the variant rather than a
	// second list of names because the packaged set is a subset of this one:
	// a separate list is a list that can drift, and the whole purpose of
	// verifyDistVariants is to stop copies of this list drifting apart.
	//
	// The FIPS variants are deliberately excluded. They exist so an operator
	// under a FIPS obligation can run a boringcrypto build; that operator is
	// installing into a controlled estate, not apt-getting from a repository,
	// and packaging them would double the package matrix to serve a case
	// nobody has asked for. Packaging them would also mean hand-writing their
	// dependencies and keeping them true: those binaries are cgo and
	// dynamically linked, and nfpm runs neither dpkg-shlibdeps nor rpm's
	// automatic requires. Not an oversight -- flip this to true and every
	// count derived from this set moves with it, including the artefact counts
	// the release workflow asserts in its packaging job.
	packaged bool
}

// packagedDistVariants returns the subset of distVariants() published as
// packages. Callers that want a count want this, not len(distVariants()).
func packagedDistVariants() []distVariantSpec {
	out := make([]distVariantSpec, 0, len(distVariants()))
	for _, v := range distVariants() {
		if v.packaged {
			out = append(out, v)
		}
	}
	return out
}

// packageFormats are the nfpm packagers built for each packaged variant.
// nfpm's packager names and the file extensions it writes are the same
// strings, which is why one list serves both (see packageExtensions).
//
// This is the single source of truth for the format list, and Build.Packages
// drives nfpm from it rather than from a slice of its own or from a
// `packagers:` key in packaging/nfpm.yaml. A second list is exactly the drift
// the packaged field above was made a field to avoid, and it would be
// invisible: a format built but not declared is written into dist/ and then
// silently dropped by a publisher that globs only the declared extensions.
//
// A var rather than a const so a test can substitute a list and observe that
// the derivations below follow it -- which is how a derivation is told apart
// from a hard-coded slice that happens to agree.
var packageFormats = []string{"deb", "rpm"}

// packageExtensions are the file extensions of the packages published for each
// packaged variant, derived from packageFormats so the two cannot diverge.
func packageExtensions() []string {
	out := make([]string, 0, len(packageFormats))
	for _, f := range packageFormats {
		out = append(out, "."+f)
	}
	return out
}

// distArchiveExtension is the extension of a variant's tarball. Named because
// the extension checks below have to exclude it: it is listed alongside the
// SBOMs and the packages at most of the sites they scan, and it has its own
// count check.
const distArchiveExtension = ".tar.gz"

// distVariants returns the full set of release artefact variants. The FIPS
// variants are cgo builds, so they need a Linux host with a C toolchain for
// the target architecture (see fipsCrossCC); the pure-Go variants
// cross-compile from anywhere.
func distVariants() []distVariantSpec {
	fipsEnv := func(goarch string) map[string]string {
		env := map[string]string{"CGO_ENABLED": "1", "GOOS": "linux", "GOARCH": goarch, "GOEXPERIMENT": "boringcrypto"}
		if cc := fipsCrossCC(goarch); cc != "" {
			env["CC"] = cc
		}
		return env
	}
	return []distVariantSpec{
		{
			name:     "linux_amd64",
			env:      map[string]string{"CGO_ENABLED": "0", "GOOS": "linux", "GOARCH": "amd64"},
			packaged: true,
		},
		{
			name:     "linux_arm64",
			env:      map[string]string{"CGO_ENABLED": "0", "GOOS": "linux", "GOARCH": "arm64"},
			packaged: true,
		},
		// packaged is stated rather than left to the zero value. There is no
		// behavioural difference; the difference is to the next person adding
		// a variant, for whom an omission reads as an oversight and a false
		// reads as a decision. This one is a decision -- see the field.
		{
			name:     "linux_amd64_fips",
			env:      fipsEnv("amd64"),
			packaged: false,
		},
		{
			name:     "linux_arm64_fips",
			env:      fipsEnv("arm64"),
			packaged: false,
		},
	}
}

// distUnitFile is the systemd unit shipped in every release archive, so a VM
// install has a unit that matches this build's notification behaviour (see
// docs/systemd.md). Named once: the same string is the name under
// packaging/systemd/ and the name inside the tarball.
const distUnitFile = "vx-cadno.service"

// The unit under packaging/systemd/ is a template, not an installable file:
// its ExecStart names unitBindirPlaceholder, which is substituted per channel.
// A release tarball is extracted by hand into an unmanaged prefix, which is
// what /usr/local means; a package owns /usr and must not write outside it.
//
// One template rather than two files because the rest of the unit -- the
// notification protocol, the watchdog budget, the whole hardening block -- is
// identical for both, and two copies of that would drift.
const (
	unitBindirPlaceholder = "@BINDIR@"
	tarballUnitBindir     = "/usr/local/bin"
	packageUnitBindir     = "/usr/bin"
)

// renderUnit reads the unit template and substitutes bindir for its @BINDIR@
// placeholder.
//
// The placeholder's absence is an error rather than a no-op. Without that
// check, deleting @BINDIR@ from the template -- or hard-coding a path back
// into ExecStart -- would render "successfully" and ship a tarball whose unit
// points at /usr/bin, or a package whose unit points at /usr/local/bin, with
// nothing at all to say so. A substitution that substitutes nothing is the one
// failure this function exists to prevent.
func renderUnit(bindir string) ([]byte, error) {
	src, err := os.ReadFile(filepath.Join("packaging", "systemd", distUnitFile))
	if err != nil {
		return nil, err
	}
	return renderUnitFrom(src, bindir)
}

// renderUnitFrom is renderUnit over caller-supplied template bytes, so the
// missing-placeholder branch can be exercised without editing the real unit --
// which is the only way to reach the one failure this function exists to
// produce.
func renderUnitFrom(src []byte, bindir string) ([]byte, error) {
	if !bytes.Contains(src, []byte(unitBindirPlaceholder)) {
		return nil, fmt.Errorf(
			"packaging/systemd/%s contains no %s placeholder, so rendering it for %q would silently "+
				"produce a unit with whatever path is hard-coded in it; restore the placeholder in ExecStart",
			distUnitFile, unitBindirPlaceholder, bindir)
	}
	return bytes.ReplaceAll(src, []byte(unitBindirPlaceholder), []byte(bindir)), nil
}

// distArchiveFiles lists a release archive's contents with the mode each entry
// must extract as. Stating the modes here rather than reading them back off the
// staged files keeps the tarball identical whatever umask the release is built
// under; deriving the executables from bins keeps the archive in step with what
// is built. Separate from buildDistVariant so the manifest can be asserted
// without cross-compiling four variants -- the CI job that used to unpack every
// tarball and grep its listing cost a full release build to check a list.
func distArchiveFiles(bins []string) []archiveEntry {
	files := make([]archiveEntry, 0, len(bins)+1)
	for _, b := range bins {
		files = append(files, archiveEntry{name: b, mode: 0755})
	}
	return append(files, archiveEntry{name: distUnitFile, mode: 0644})
}

// buildDistVariant builds one variant's tarball into distDir and returns its
// SHA-256 checksum. The artefact is named vx-cadno_VER_NAME.tar.gz and
// contains both binaries plus the systemd unit.
func buildDistVariant(distDir, ver string, v distVariantSpec) (string, error) {
	bins := distBinaries()
	archive := filepath.Join(distDir, distArchiveName(ver, v.name))

	tmpDir, err := os.MkdirTemp("", "vx-cadno-dist-*")
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(tmpDir)

	for _, cmd := range bins {
		// -trimpath keeps builder paths out of the binaries so artefacts are
		// reproducible across build machines.
		if err := sh.RunWith(v.env, "go", "build", "-trimpath",
			"-o", filepath.Join(tmpDir, cmd),
			"./cmd/"+cmd); err != nil {
			return "", fmt.Errorf("build %s for %s: %w", cmd, v.name, err)
		}
	}

	// Rendered for the tarball's prefix, not copied: see renderUnit.
	unit, err := renderUnit(tarballUnitBindir)
	if err != nil {
		return "", fmt.Errorf("stage %s for %s: %w", distUnitFile, v.name, err)
	}
	if err := os.WriteFile(filepath.Join(tmpDir, distUnitFile), unit, 0644); err != nil {
		return "", fmt.Errorf("stage %s for %s: %w", distUnitFile, v.name, err)
	}

	if err := createTarGz(archive, tmpDir, distArchiveFiles(bins)); err != nil {
		return "", fmt.Errorf("archive %s: %w", v.name, err)
	}
	return sha256File(archive)
}

// Dist cross-compiles release artifacts for all supported platforms and writes
// them to dist/. Each artifact is a .tar.gz containing vx-cadno,
// vx-cadno-ctl, and the systemd unit vx-cadno.service (see
// docs/systemd.md). A SHA-256 checksums.txt is also written to dist/.
//
// Artifacts produced (VERSION is the internal/version constant):
//
//	vx-cadno_VERSION_linux_amd64.tar.gz       (standard; CGO_ENABLED=0)
//	vx-cadno_VERSION_linux_arm64.tar.gz       (standard; CGO_ENABLED=0)
//	vx-cadno_VERSION_linux_amd64_fips.tar.gz  (FIPS; GOEXPERIMENT=boringcrypto)
//	vx-cadno_VERSION_linux_arm64_fips.tar.gz  (FIPS; GOEXPERIMENT=boringcrypto)
//
// CI and the Release workflow build one variant per (native) runner via
// build:distVariant instead; this target remains the way to build everything
// locally.
func (Build) Dist() error {
	distDir := "dist"
	if err := os.RemoveAll(distDir); err != nil {
		return err
	}
	if err := os.MkdirAll(distDir, 0755); err != nil {
		return err
	}

	ver, err := releaseVersion()
	if err != nil {
		return err
	}

	// The variants are independent, so build them concurrently; the Go build
	// and module caches are safe under concurrent use. Checksums are collected
	// per-index to keep checksums.txt in deterministic variant order, and
	// every variant runs to completion so a failure report covers all broken
	// variants, not just the first.
	variants := distVariants()
	var wg sync.WaitGroup
	sums := make([]string, len(variants))
	errs := make([]error, len(variants))
	for i, v := range variants {
		fmt.Printf("Building vx-cadno_%s_%s...\n", ver, v.name)
		wg.Add(1)
		go func(i int, v distVariantSpec) {
			defer wg.Done()
			sums[i], errs[i] = buildDistVariant(distDir, ver, v)
		}(i, v)
	}
	wg.Wait()
	if err := errors.Join(errs...); err != nil {
		return err
	}

	var checksums strings.Builder
	for i, v := range variants {
		fmt.Fprintf(&checksums, "%s  %s\n", sums[i], distArchiveName(ver, v.name))
	}
	return os.WriteFile(
		filepath.Join(distDir, "checksums.txt"),
		[]byte(checksums.String()),
		0644,
	)
}

// DistVariant builds a single release artefact variant (by short name, e.g.
// "linux_arm64_fips") into dist/ without touching other artefacts, and prints
// its SHA-256 checksum. Used by CI and the Release workflow to build each
// variant on a native runner for its architecture; checksums.txt aggregation
// happens in the workflow, not here.
func (Build) DistVariant(name string) error {
	ver, err := releaseVersion()
	if err != nil {
		return err
	}

	for _, v := range distVariants() {
		if v.name != name {
			continue
		}
		if err := os.MkdirAll("dist", 0755); err != nil {
			return err
		}
		fmt.Printf("Building vx-cadno_%s_%s...\n", ver, v.name)
		sum, err := buildDistVariant("dist", ver, v)
		if err != nil {
			return err
		}
		fmt.Printf("%s  %s\n", sum, distArchiveName(ver, v.name))
		return nil
	}

	var known []string
	for _, v := range distVariants() {
		known = append(known, v.name)
	}
	return fmt.Errorf("unknown dist variant %q (known: %s)", name, strings.Join(known, ", "))
}

// Unit renders the systemd unit template to dist/vx-cadno.service for the
// given bindir, so a from-source install has an installable unit without
// building a release tarball to get one.
//
// bindir is the directory the binaries will live in: "/usr/local/bin" for the
// `install` prefix docs/systemd.md describes, "/usr/bin" for what a package
// would do. It is required rather than defaulted, because a unit whose
// ExecStart names the wrong prefix fails at start with a message about the
// binary rather than about the prefix, and the guess is not worth that.
func (Build) Unit(bindir string) error {
	return buildUnitInto(os.Stdout, "dist", bindir)
}

// buildUnitInto is Build.Unit against a caller-supplied directory and writer,
// the same shape as buildPackagesInto.
//
// Both parameters exist for the same reason and neither is decoration. The
// directory keeps a spec out of the repository's own dist/. The writer is what
// makes the MESSAGE assertable, and the message is where the defect this
// function is supposed to have fixed actually lived: Build.Unit used to trim
// the trailing slash a second time for its own Printf, so it reported
// "ExecStart=/opt/bin//vx-cadno" over a unit file that had been rendered
// correctly.
//
// Returning the trimmed value from writeRenderedUnit fixed that, and the spec
// covering it asserted the returned string -- which pins the data and not its
// consumption. Reverting this line to print the raw `bindir` would have left
// every test in the suite green. A writer the caller supplies is what closes
// that, because the only way to observe a print is to be given the thing it
// prints to.
func buildUnitInto(out io.Writer, distDir, bindir string) error {
	if !strings.HasPrefix(bindir, "/") {
		return fmt.Errorf("bindir %q is not an absolute path (try %s or %s)",
			bindir, tarballUnitBindir, packageUnitBindir)
	}
	path, trimmed, err := writeRenderedUnit(distDir, bindir)
	if err != nil {
		return err
	}
	// The trimmed value writeRenderedUnit actually rendered with, not a second
	// trim of the raw argument. Two independent trims are two things to get
	// right, and the message is the half nothing was asserting.
	fmt.Fprintf(out, "Wrote %s (ExecStart=%s/vx-cadno)\n", path, trimmed)
	return nil
}

// writeRenderedUnit renders the unit for bindir into distDir and returns the
// path written. Separate from Build.Unit so specs can exercise the rendering
// and the trailing-slash handling against a temporary directory: a test that
// wrote into the repository's own dist/ would leave a file behind and would
// differ depending on whether a build had run first.
// It returns the path written AND the bindir it rendered with, which is the
// argument with any trailing slash removed. Returning it is what makes the trim
// happen once: Build.Unit used to trim the raw argument a second time for its
// own message, so the comment below ("everything uses the trimmed value --
// including the message Build.Unit prints") was false, and the message was the
// copy nothing asserted.
func writeRenderedUnit(distDir, bindir string) (string, string, error) {
	// Trimmed once, and everything below uses the trimmed value -- including
	// the message Build.Unit prints, which receives it as the second return.
	// Printing the argument instead reported "ExecStart=/opt/bin//vx-cadno"
	// for a bindir given with a trailing slash, describing a unit that had been
	// rendered correctly.
	bindir = strings.TrimSuffix(bindir, "/")
	unit, err := renderUnit(bindir)
	if err != nil {
		return "", "", err
	}
	if err := os.MkdirAll(distDir, 0755); err != nil {
		return "", "", err
	}
	out := filepath.Join(distDir, distUnitFile)
	if err := os.WriteFile(out, unit, 0644); err != nil {
		return "", "", err
	}
	return out, bindir, nil
}

// Packages builds the .deb and .rpm for every packaged variant from the
// tarballs already in dist/, and writes them beside those tarballs.
//
// It does NOT build binaries, and that is the whole point of it. The binaries
// inside vx-cadno_VER_amd64.deb are byte-for-byte the ones inside
// vx-cadno_VER_linux_amd64.tar.gz, because they are literally taken out of
// it. A package is therefore never a second compilation of the same source
// that might differ from the artefact that was tested, checksummed and
// attested. Run `mage build:dist` (or build:distVariant per variant) first;
// a missing tarball is an error naming the target that produces it, not a
// silent rebuild.
//
// One package per format per packaged variant. The formats come from
// packageFormats and the variants from packagedDistVariants(), so neither list
// is restated here. The FIPS variants are not packaged -- see
// distVariantSpec.packaged.
//
// The filenames are nfpm's conventional ones, which is what apt and dnf
// expect: vx-cadno_VER-1_amd64.deb, vx-cadno-VER-1.x86_64.rpm. They carry no
// variant name, and nothing downstream should try to derive one from them. A
// pre-release keeps nfpm's tilde in the filename as well as the version
// (vx-cadno_1.0.0~alpha1-1_amd64.deb); the GitHub release publishes it with a
// dot instead -- see packageFileNameRE.
func (Build) Packages() error {
	return buildPackagesInto("dist")
}

// buildPackagesInto is Build.Packages against a caller-supplied directory, so
// the orchestration -- resolve the version, check the inputs, loop the packaged
// variants, count what landed -- can be exercised end to end without writing
// into the repository's own dist/. The per-variant work is
// buildVariantPackages; what this adds is the assembly, and the assembly is
// what had no test.
func buildPackagesInto(distDir string) error {
	ver, err := releaseVersion()
	if err != nil {
		return err
	}
	if w := sourceDateEpochWarning(os.Getenv("SOURCE_DATE_EPOCH")); w != "" {
		fmt.Fprintln(os.Stderr, w)
	}

	variants := packagedDistVariants()
	if err := checkPackagingInputs(variants, packageFormats); err != nil {
		return err
	}
	// Every variant's tarball, before ANY package is written. Without this the
	// loop below writes linux_amd64's .deb and .rpm, then fails on
	// linux_arm64's missing tarball -- leaving a partial set in dist/ while
	// three documents promised it would not. The command exited non-zero
	// either way, so "it refuses" was true and "it writes no partial set" was
	// not; this makes the second true as well.
	if err := checkVariantTarballs(distDir, ver, variants); err != nil {
		return err
	}

	var written []string
	for _, v := range variants {
		paths, err := buildVariantPackages(distDir, ver, v)
		if err != nil {
			return err
		}
		written = append(written, paths...)
	}

	return verifyPackagesWritten(written, len(variants))
}

// checkPackagingInputs refuses the two ways this target can do nothing and
// report success.
//
// Either list being empty makes every loop in Packages run zero times: it
// prints nothing, exits 0, and a release then publishes no packages at all
// while every count that reads these same lists agrees with it. Neither
// emptiness means "packaging is switched off" -- switching packaging off means
// taking it out of release.yml as well, so the error says that rather than
// just reporting a count.
//
// Separate from Packages so both branches can be exercised with synthetic
// input, which is the only way to reach them: the real lists are never empty,
// so a test that could not supply its own would be asserting nothing.
//
// Deliberately not named verifyPackageSetNonEmpty: #266 has a function by that
// name doing the workflow-side half of this, with a different signature. Two
// same-named functions across two branches would collide at rebase; two
// differently-named ones are two checks, which is what these are.
func checkPackagingInputs(variants []distVariantSpec, formats []string) error {
	if len(variants) == 0 {
		return errors.New("no dist variant is marked packaged, so there is nothing to package; " +
			"if packaging was meant to be removed, take it out of release.yml and drop the packaged field too")
	}
	if len(formats) == 0 {
		return errors.New("packageFormats lists no formats, so there is nothing to build; " +
			"if packaging was meant to be removed, take it out of release.yml and drop packageFormats too")
	}
	return nil
}

// checkVariantTarballs reports every packaged variant whose release tarball is
// absent from distDir, before the caller writes anything.
//
// EVERY one, not the first. Reporting a single missing variant sends the
// operator to build it and run again, only to be told about the next -- and
// with two packaged variants that is the difference between one round trip and
// two. The same reason packagedDistVariants is derived rather than listed: a
// message that makes the reader discover the set one item at a time is a
// message that will be wrong about the set.
//
// This does not make build:packages atomic in general. A write that fails
// part-way through for its own reasons -- a full disk, an nfpm error -- still
// leaves whatever earlier variants produced, and buildVariantPackages removes
// only the file it was itself writing. What it does is close the one case the
// documentation actually promises about, which is a tarball that was never
// built.
func checkVariantTarballs(distDir, ver string, variants []distVariantSpec) error {
	var missing []string
	for _, v := range variants {
		archive := filepath.Join(distDir, distArchiveName(ver, v.name))
		if _, err := os.Stat(archive); err != nil {
			missing = append(missing, v.name)
		}
	}
	if len(missing) == 0 {
		return nil
	}

	var build strings.Builder
	for _, name := range missing {
		fmt.Fprintf(&build, "\n    mage build:distVariant %s", name)
	}
	return fmt.Errorf("no tarball in %s for %s, and this target does not build binaries. "+
		"Nothing has been written. Build them and run again:%s\n\nor `mage build:dist` for all of "+
		"them at once, which also builds the two FIPS tarballs the packages do not use",
		distDir, strings.Join(missing, " and "), build.String())
}

// buildVariantPackages unpacks one variant's tarball into a staging directory,
// adds the files that are in the packages but not in the tarball, and writes
// one package per format.
func buildVariantPackages(distDir, ver string, v distVariantSpec) ([]string, error) {
	var written []string
	bins := distBinaries()
	archive := filepath.Join(distDir, distArchiveName(ver, v.name))
	// Kept although checkVariantTarballs has already checked every variant:
	// this function is a seam that specs call directly with one variant, and a
	// seam that trusts its caller to have validated is a seam that reports a
	// missing file as some later confusion. The pre-flight is what makes the
	// no-partial-set promise true; this is what makes this function safe alone.
	if _, err := os.Stat(archive); err != nil {
		return nil, fmt.Errorf("%s is not in %s, and this target does not build binaries: "+
			"run `mage build:dist` for every variant, or `mage build:distVariant %s` for this one, first",
			filepath.Base(archive), distDir, v.name)
	}

	stage, err := os.MkdirTemp("", "vx-cadno-pkg-*")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(stage)

	if err := extractTarGz(archive, stage, bins); err != nil {
		return nil, fmt.Errorf("unpacking %s: %w", filepath.Base(archive), err)
	}

	// The unit in the tarball names /usr/local/bin, so the package cannot use
	// it; the same template is rendered again for /usr/bin. Staged under a
	// name of its own so a reader of nfpm.yaml cannot mistake it for the
	// tarball's copy.
	unit, err := renderUnit(packageUnitBindir)
	if err != nil {
		return nil, err
	}
	stagedUnit := filepath.Join(stage, "vx-cadno.service.pkg")
	if err := os.WriteFile(stagedUnit, unit, 0644); err != nil {
		return nil, err
	}

	if err := stageDocTree(filepath.Join(stage, "doc")); err != nil {
		return nil, fmt.Errorf("staging documentation for %s: %w", v.name, err)
	}

	goarch, err := variantGOARCH(v)
	if err != nil {
		return nil, err
	}
	env := map[string]string{
		"PKG_VERSION": ver,
		// The version as rpm spells it, for a versioned dependency, where a
		// pre-release's hyphen would end the version and start the release.
		"PKG_RPM_VERSION": rpmVersion(ver),
		"PKG_ARCH":        goarch,
		"PKG_STAGE":       stage,
		"PKG_UNIT":        stagedUnit,
	}

	cfg, err := nfpm.ParseFileWithEnvMapping(filepath.Join("packaging", "nfpm.yaml"), func(k string) string {
		return env[k]
	})
	if err != nil {
		return nil, fmt.Errorf("reading packaging/nfpm.yaml: %w", err)
	}

	for _, format := range packageFormats {
		info, err := cfg.Get(format)
		if err != nil {
			return nil, fmt.Errorf("%s configuration for %s: %w", format, v.name, err)
		}
		info = nfpm.WithDefaults(info)
		if err := nfpm.Validate(info); err != nil {
			return nil, fmt.Errorf("%s configuration for %s: %w", format, v.name, err)
		}

		packager, err := nfpm.Get(format)
		if err != nil {
			return nil, fmt.Errorf("no packager for format %q (packageFormats names it, nfpm does not "+
				"provide it): %w", format, err)
		}

		name := packager.ConventionalFileName(info)
		if err := checkPackageFileName(name); err != nil {
			return nil, fmt.Errorf("%s for %s: %w", format, v.name, err)
		}
		out := filepath.Join(distDir, name)
		f, err := os.Create(out)
		if err != nil {
			// Wrapped like every other error here. Bare, this surfaced as an
			// open(2) message naming a path, with nothing to say which format
			// or which variant of a multi-variant run had stopped.
			return nil, fmt.Errorf("creating %s for %s: %w", format, v.name, err)
		}
		if err := packager.Package(info, f); err != nil {
			f.Close()
			// A half-written package is worse than none: it satisfies a count
			// and an `ls`, and fails at install.
			os.Remove(out)
			return nil, fmt.Errorf("building %s for %s: %w", format, v.name, err)
		}
		if err := f.Close(); err != nil {
			// The same treatment as the Package failure above, for the same
			// reason. Close is where a buffered write is actually flushed, so
			// ENOSPC, EIO and NFS write-back errors surface HERE and nowhere
			// earlier -- which makes this the branch most likely to leave the
			// "half-written package" the comment above refuses to tolerate:
			// plausibly sized, matching the *.deb/*.rpm glob a release step
			// uses, and failing at install. Wrapped like every other error on
			// this path so the operator learns which format and which variant.
			os.Remove(out)
			return nil, fmt.Errorf("writing %s for %s: %w", format, v.name, err)
		}
		fmt.Printf("Wrote %s\n", out)
		written = append(written, out)
	}
	return written, nil
}

// packageFileNameRE is every character a package filename may contain.
//
// GitHub renames a release asset whose name holds a character it considers
// special, and checksums.txt then names a file the release does not have
// (#603). nfpm writes one such character itself: a pre-release version
// 1.0.0-alpha1 becomes 1.0.0~alpha1 in both the package and its filename, and
// the tilde stays in the filename deliberately, because a repository that
// ingests these packages expects nfpm's own names. release.yml's release job
// renames ~ to . as it stages the GitHub assets, and that is the only mapping
// it makes. So this allows the tilde and refuses anything else outside the
// characters every published name already uses -- `+` from semver build
// metadata, say -- here, on the pull request that sets the version, rather
// than at tag time. The other half of the pairing, that release.yml still
// renames the tilde while this admits one, is verifyReleasePublishGate's.
var packageFileNameRE = regexp.MustCompile(`^[A-Za-z0-9._~-]+$`)

// checkPackageFileName refuses a package filename the release job could not
// publish under a name checksums.txt agrees with. See packageFileNameRE.
func checkPackageFileName(name string) error {
	if packageFileNameRE.MatchString(name) {
		return nil
	}
	return fmt.Errorf("refusing to write %q: a package filename may contain only letters, digits, "+
		"'.', '_', '-' and '~'. GitHub renames release assets with other characters, and release.yml's "+
		"release job maps only '~' (to '.'), so the published name would not match checksums.txt; "+
		"choose a version without the character, or teach that job to map it", name)
}

// rpmVersion spells a semantic version as nfpm writes an rpm's own Version
// tag: the pre-release after a tilde, so that it sorts before the release, with
// its own hyphens made underscores, since rpm reads a hyphen as the start of
// the release. 1.0.0-beta2 becomes 1.0.0~beta2, and 1.0.0-beta2-dev becomes
// 1.0.0~beta2_dev. A versioned dependency on the package needs the same
// spelling, or it names a different version.
func rpmVersion(ver string) string {
	ver, meta, hasMeta := strings.Cut(ver, "+")
	if base, pre, ok := strings.Cut(ver, "-"); ok {
		ver = base + "~" + strings.ReplaceAll(pre, "-", "_")
	}
	if hasMeta {
		ver += "+" + meta
	}
	return ver
}

// variantGOARCH recovers a variant's target architecture from its build
// environment, so the packages are described by the same value that compiled
// the binaries they contain rather than by a second mapping off the variant
// name. nfpm spells it natively per format -- x86_64/aarch64 for rpm,
// amd64/arm64 for deb -- so nothing here needs to know those spellings.
func variantGOARCH(v distVariantSpec) (string, error) {
	if arch := v.env["GOARCH"]; arch != "" {
		return arch, nil
	}
	return "", fmt.Errorf("variant %q sets no GOARCH, so its packages have no architecture to declare", v.name)
}

// verifyPackagesWritten checks that the packaging run produced one package per
// format per packaged variant, and that no two of them are the same file.
//
// It is not a restatement of what the loop just did. nfpm derives each filename
// from the configuration, so two variants whose configuration resolved to the
// same architecture would write the same path twice -- the second silently
// overwriting the first, leaving a run that reported two successes and produced
// one file. Comparing the paths the run actually wrote is what notices.
//
// Deliberately NOT a census of distDir. That version counted every matching
// file in the directory, and build:distVariant -- which is what CI, the release
// workflow and this target's own error message all tell you to run -- does not
// clear dist/ the way build:dist does. So a version bump followed by
// distVariant and packages left the previous version's packages sitting there,
// the count came to four, and a correct build failed while naming a
// filename collision that had not happened.
func verifyPackagesWritten(written []string, wantPerFormat int) error {
	seen := map[string]bool{}
	for _, p := range written {
		if seen[p] {
			return fmt.Errorf("%s was written twice: two variants resolved to one filename, so the "+
				"second overwrote the first", p)
		}
		seen[p] = true
	}

	for _, ext := range packageExtensions() {
		var got []string
		for _, p := range written {
			if filepath.Ext(p) == ext {
				got = append(got, p)
			}
		}
		if len(got) != wantPerFormat {
			return fmt.Errorf("expected %d %s packages, the run wrote %d (%s)",
				wantPerFormat, ext, len(got), strings.Join(got, ", "))
		}
		for _, p := range got {
			if _, err := os.Stat(p); err != nil {
				return fmt.Errorf("%s was reported written but is not there: %w", p, err)
			}
		}
	}
	return nil
}

// docTreeEntries are the documentation paths a package installs under
// /usr/share/doc/vx-cadno, with the repository's own layout preserved so a
// relative link between two documents still resolves once installed.
var docTreeEntries = []string{"LICENSE", "README.md", "docs"}

// stageDocTreeFloor are paths every enumeration must contain, and
// stageDocTreePrefix is the directory at least one path must come from. See
// checkDocTreeFloor.
var (
	stageDocTreeFloor  = []string{"LICENSE", "README.md"}
	stageDocTreePrefix = "docs/"
)

// stageDocTree copies the tracked files under docTreeEntries into dest,
// keeping their relative paths.
//
// Enumerated from git rather than by walking the working tree, and that is not
// a stylistic preference. docs/ legitimately holds untracked working files --
// design notes a maintainer has not committed and may never commit -- and a
// walk would package them. The result would be an artefact whose contents
// depend on the state of the tree it happened to be built in: complete in CI,
// carrying a maintainer's private drafts when built on their laptop, with
// nothing in the build output to distinguish the two. Tracked files are what
// the release is made of.
func stageDocTree(dest string) error {
	return stageDocTreeFrom(".", dest)
}

// stageDocTreeFrom is stageDocTree against a named checkout.
//
// The seam exists for one spec and is worth naming why: the property that
// matters here is that an UNTRACKED file under docs/ is not packaged, and the
// only way to exercise it is to create one. Doing that in the real working
// tree means a `go test` timeout or a Ctrl-C between the write and the cleanup
// leaves a stray untracked file under docs/ -- which is precisely the
// category of file this function exists to keep out of a package. A spec for
// that property should not be able to create one as a side effect.
//
// Same shape as renderUnitFrom and buildPackagesInto: the exported entry point
// keeps its single-argument signature, and the root is a parameter only
// underneath.
func stageDocTreeFrom(repoRoot, dest string) error {
	// Every entry, not the first three. Indexing them by hand meant a fourth
	// documentation path could be added to docTreeEntries and silently never
	// packaged -- the list would say it shipped and the package would not
	// contain it, with nothing failing.
	args := append([]string{"-C", repoRoot, "ls-files", "--"}, docTreeEntries...)
	out, err := gitListFiles(args)
	if err != nil {
		return fmt.Errorf("listing tracked documentation (packaging enumerates it from git, so it "+
			"needs a git checkout rather than an unpacked source archive): %w", err)
	}

	var paths []string
	for _, line := range strings.Split(out, "\n") {
		if line = strings.TrimSpace(line); line != "" {
			paths = append(paths, line)
		}
	}

	if err := checkDocTreeFloor(paths); err != nil {
		return err
	}

	for _, path := range paths {
		staged := filepath.Join(dest, path)
		if err := copyStagedFile(filepath.Join(repoRoot, path), staged); err != nil {
			return err
		}
		if err := stampStagedFile(staged); err != nil {
			return err
		}
	}
	// Every directory MkdirAll created above still carries the build host's
	// umask; the files do not. See chmodStagedDirs.
	return chmodStagedDirs(dest)
}

// sourceDateEpochWarning returns what to tell the operator about a
// SOURCE_DATE_EPOCH that is set but cannot be parsed, or "" when there is
// nothing to say.
//
// The build does not fail over it -- nfpm ignores a malformed value and falls
// back to the current time, and stampStagedFile follows the same rule so the
// two halves of one package agree -- but nothing said so. A release job that
// exported an ISO date, or a value with a trailing newline, got packages that
// were silently not reproducible, discovered only when a rebuild's checksums
// disagreed. Said once per run, by buildPackagesInto, rather than once per
// staged file.
func sourceDateEpochWarning(epoch string) string {
	if epoch == "" {
		return ""
	}
	if _, err := strconv.ParseInt(epoch, 10, 64); err == nil {
		return ""
	}
	return fmt.Sprintf("warning: SOURCE_DATE_EPOCH=%q is not an integer number of seconds, so nfpm "+
		"and the documentation staging both ignore it: these packages are NOT reproducible", epoch)
}

// stampStagedFile pins a staged file's modification time to SOURCE_DATE_EPOCH,
// and does nothing when that is unset.
//
// nfpm stamps everything it generates itself from that variable -- every other
// payload entry, the rpm's BUILDTIME, the deb's control archive -- but the
// documentation goes in as a `tree` of real files, and a tree entry keeps the
// mtime it finds on disk. These files are written by copyStagedFile moments
// earlier, so that mtime is "now": two builds of the same commit differ, and a
// checksum published against a package means nothing across a rebuild. Every
// other byte in the package is already reproducible, which makes this the only
// thing standing between the packages and a verifiable rebuild.
//
// Unset is left alone deliberately. SOURCE_DATE_EPOCH is the caller's
// statement that this build is meant to be reproducible; inventing a timestamp
// when nobody asked would put a wrong date on installed documentation for the
// ordinary developer build.
func stampStagedFile(path string) error {
	epoch := os.Getenv("SOURCE_DATE_EPOCH")
	if epoch == "" {
		return nil
	}
	// nfpm ignores a SOURCE_DATE_EPOCH it cannot parse rather than failing, so
	// this does the same: a malformed value must not make the two halves of
	// one package disagree about which rule they followed.
	secs, err := strconv.ParseInt(epoch, 10, 64)
	if err != nil {
		return nil
	}
	when := time.Unix(secs, 0).UTC()
	return os.Chtimes(path, when, when)
}

// gitListFiles runs `git ls-files` with the GIT_* environment removed.
//
// `-C <dir>` does not win against GIT_DIR, GIT_WORK_TREE, GIT_INDEX_FILE or
// GIT_OBJECT_DIRECTORY -- git exports those to every hook it runs, and they
// outrank the flag. So a `mage build:packages` invoked from inside a hook, or
// from any wrapper that sets them, would enumerate a different checkout than
// the one it is packaging, and the documentation tree in the package would
// come from somewhere nobody chose.
//
// Stripped rather than overridden: this is asking a fixed question about a
// named directory, so there is no ambient value it wants. The test suite does
// the same for its own git fixtures through fixtureEnv, for the same reason.
func gitListFiles(args []string) (string, error) {
	cmd := exec.Command("git", args...)
	cmd.Env = strippedGitEnv()

	out, err := cmd.Output()
	if err != nil {
		var exit *exec.ExitError
		if errors.As(err, &exit) && len(exit.Stderr) > 0 {
			return "", fmt.Errorf("%w: %s", err, strings.TrimSpace(string(exit.Stderr)))
		}
		return "", err
	}
	return strings.TrimSpace(string(out)), nil
}

// checkDocTreeFloor rejects a documentation enumeration that is wrong rather
// than merely empty.
//
// `git ls-files` exits 0 and prints nothing when it matches nothing, so a
// pathspec that stopped matching -- docs/ renamed, this target run from a
// subdirectory -- would otherwise stage an empty tree and package a
// /usr/share/doc/vx-cadno holding no documentation at all, silently.
//
// Split out from stageDocTree so it can be exercised without renaming
// directories in the working tree: the enumeration is the hard part to
// arrange, the check over it is not.
func checkDocTreeFloor(paths []string) error {
	for _, want := range stageDocTreeFloor {
		if !slices.Contains(paths, want) {
			return fmt.Errorf("git tracks no %q under %s, so the documentation enumeration is wrong "+
				"rather than empty (found %d paths)", want, strings.Join(docTreeEntries, ", "), len(paths))
		}
	}

	// And at least one path from docs/ itself. Without this the floor checked
	// only the two single-file entries, so the one entry that can silently
	// stop matching -- the directory, whose pathspec is the whole reason this
	// enumeration is not a fixed list -- was the one it did not cover. A
	// renamed docs/ would have passed the floor and packaged LICENSE and
	// README beside an empty tree.
	for _, p := range paths {
		if strings.HasPrefix(p, stageDocTreePrefix) {
			return nil
		}
	}
	return fmt.Errorf("git tracks no path under %q, so the documentation enumeration is wrong rather "+
		"than empty (found %d paths: %s)", stageDocTreePrefix, len(paths), strings.Join(paths, ", "))
}

// copyStagedFile copies one file into the staging tree, creating its parents.
// Mode 0644 unconditionally: everything staged this way is documentation, and
// reading it back off the working tree would let a developer's umask decide
// what the package installs.
func copyStagedFile(src, dst string) error {
	// Lstat before reading, and refuse anything that is not a regular file.
	//
	// os.ReadFile follows symlinks, and the path list reaching here comes from
	// `git ls-files`, which lists a tracked symlink (git mode 120000) exactly
	// like any other path. So a symlink committed under docs/ would copy
	// whatever it points AT into the staged tree -- a credentials file on the
	// build host, or /proc/self/environ, which in the release job holds that
	// job's environment -- and it would land as an ordinary 0644 file inside
	// /usr/share/doc/vx-cadno in every published .deb and .rpm.
	//
	// It is also close to invisible in review: a symlink appears in a diff as a
	// one-line path, not as the content it will pull in.
	//
	// extractTarGz already refuses a non-regular entry for this reason. This is
	// the same guard on the other path into a package, and the asymmetry
	// between them was the gap.
	info, err := os.Lstat(src)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("%s is a %s, not a regular file: refusing to stage it, because copying "+
			"through it would put a file from the build host into the package",
			src, stagedFileKind(info.Mode()))
	}

	if err := os.MkdirAll(filepath.Dir(dst), 0755); err != nil {
		return err
	}
	data, err := os.ReadFile(src)
	if err != nil {
		return err
	}
	// 0644 explicitly, and NOT the source file's mode. What ends up in the
	// package must not depend on the umask of whoever ran the build, nor on
	// the mode a document happens to carry in one contributor's checkout --
	// otherwise the same commit produces packages whose documentation is
	// world-readable on one build host and not on another.
	if err := os.WriteFile(dst, data, 0644); err != nil {
		return err
	}
	// And the chmod is what makes the sentence above true. os.WriteFile's mode
	// is a REQUEST: the kernel masks it with the process umask, so a build run
	// under 0027 writes 0640 and the promise fails silently. Chmod is not
	// masked. Same shape as stampStagedFile correcting the mtime nfpm would
	// otherwise take from the clock.
	//
	// The DIRECTORIES this file lands in need the same correction, and get it
	// from chmodStagedDirs once the tree is complete rather than here: see
	// there for why a per-file walk upwards is the wrong shape.
	return os.Chmod(dst, 0644)
}

// stagedFileKind names a non-regular file for copyStagedFile's refusal, so the
// message reads as what the path is rather than as an octal mode.
func stagedFileKind(m os.FileMode) string {
	switch {
	case m&os.ModeSymlink != 0:
		return "symbolic link"
	case m.IsDir():
		return "directory"
	case m&os.ModeDevice != 0:
		return "device node"
	case m&os.ModeNamedPipe != 0:
		return "named pipe"
	case m&os.ModeSocket != 0:
		return "socket"
	default:
		return m.Type().String()
	}
}

// chmodStagedDirs sets every directory under root, and root itself, to 0755.
//
// The other half of copyStagedFile's promise, and the half that was missed.
// os.MkdirAll's permission argument is masked by the process umask exactly as
// os.WriteFile's is, so under umask 0027 the staged tree's directories came out
// 0750 and under 0077 they came out 0700. Those modes reach the package:
// packaging/nfpm.yaml declares the documentation tree as a `type: tree` with no
// file_info block, and nfpm's tree walk takes each entry's mode from disk. The
// result is a package whose /usr/share/doc/vx-cadno is unreadable to non-root
// -- the documentation the package exists to ship -- on one build host and not
// on another, from one commit.
//
// Declaring file_info.mode on the tree entry would NOT fix it: nfpm applies a
// tree's declared mode to files and directories alike, so one value cannot
// serve both 0755 directories and 0644 files.
//
// Done as one pass over the finished tree rather than inside copyStagedFile,
// because a parent directory is created once and written into many times: a
// per-file fix would have to walk upwards and decide where to stop, and the
// staging root is the only correct answer to that. Walking down from it says
// so directly.
func chmodStagedDirs(root string) error {
	return filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !d.IsDir() {
			return nil
		}
		return os.Chmod(path, 0755)
	})
}

// maxExtractedFileBytes caps a single entry unpacked from a release tarball.
// The binaries are around 100MB; 2GB leaves room for growth by an order of
// magnitude while still bounding what a malformed or hostile archive can write
// to a build host.
//
// A var rather than a const so the spec that drives the refusal can lower it,
// the way the packageExtensions spec already substitutes packageFormats.
// Nothing outside the tests assigns to it. As a const it forced that spec to
// compress, decompress and write 2GB+1 on every `mage test:magefile` -- on
// every developer machine and every CI run -- to establish a property that has
// nothing to do with the bound's magnitude.
var maxExtractedFileBytes int64 = 2 << 30

// extractTarGz extracts the named entries of a .tar.gz into destDir, and fails
// if any of them is missing. Only the names asked for are written, and any
// entry whose name is not a plain filename is refused: this reads an archive
// this build produced moments ago, but a path-traversal check that is only
// present when the input is untrusted is a check that is absent when it is
// needed.
func extractTarGz(archive, destDir string, want []string) error {
	f, err := os.Open(archive)
	if err != nil {
		return err
	}
	defer f.Close()

	gz, err := gzip.NewReader(f)
	if err != nil {
		return err
	}
	defer gz.Close()

	found := map[string]bool{}
	tr := tar.NewReader(gz)
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return err
		}
		// Checked before the allowlist, not after. Behind it, this could
		// only ever fire for a name the *caller* asked for -- an archive
		// entry called ../../openvox-ca simply failed the allowlist and was
		// skipped, so the guard the comment above describes could not be
		// reached by a hostile archive at all, and the spec that appeared to
		// cover it was passing the traversing name in `want`.
		if hdr.Name != filepath.Base(hdr.Name) {
			return fmt.Errorf("archive entry %q is not a plain filename", hdr.Name)
		}
		if !slices.Contains(want, hdr.Name) || found[hdr.Name] {
			continue
		}
		// Regular files only. A symlink, hardlink or directory entry carries
		// no payload, so io.Copy would write nothing, found[] would mark the
		// name satisfied, and a later real entry of the same name would be
		// skipped -- yielding a package containing a zero-byte binary from a
		// build that reported success. The missing-entry check at the end
		// cannot see it, because the name was found.
		if hdr.Typeflag != tar.TypeReg {
			return fmt.Errorf("archive entry %q is not a regular file (type %q)",
				hdr.Name, string(hdr.Typeflag))
		}
		out := filepath.Join(destDir, hdr.Name)
		w, err := os.OpenFile(out, os.O_WRONLY|os.O_CREATE|os.O_EXCL, os.FileMode(hdr.Mode).Perm())
		if err != nil {
			return err
		}
		// Bounded rather than suppressed. G110 is about how far the gzip
		// stream expands, which the entry allowlist above does not constrain
		// -- the previous //nolint:gosec here gave the allowlist as its
		// reason, which answered a different question. The limit is generous
		// enough that no real binary approaches it and small enough that a
		// malformed archive cannot fill the build host's disk.
		// LimitReader + 1, and the count checked: io.Copy against a plain
		// LimitReader stops at the bound and reports SUCCESS, so an entry over
		// the limit would be silently truncated -- a binary that is well
		// formed, present, the right name, and short. That is the same
		// zero-byte-binary hazard the Typeflag check above refuses outright,
		// reached by a different route. Refuse it the same way.
		n, err := io.Copy(w, io.LimitReader(tr, maxExtractedFileBytes+1))
		if err == nil && n > maxExtractedFileBytes {
			w.Close()
			return fmt.Errorf("%s in %s is larger than %d bytes: refusing to extract a truncated "+
				"file, because a short binary installs and fails at run time rather than at build "+
				"time", hdr.Name, filepath.Base(archive), maxExtractedFileBytes)
		}
		if err != nil {
			w.Close()
			return err
		}
		if err := w.Close(); err != nil {
			return err
		}
		found[hdr.Name] = true
	}

	for _, name := range want {
		if !found[name] {
			return fmt.Errorf("%s holds no %q", filepath.Base(archive), name)
		}
	}
	return nil
}

// -- release:* -----------------------------------------------------------------

// bareSemverRe matches the versions release:prepare accepts: bare semver with
// an optional pre-release suffix (0.9.0, 0.9.0-rc1, 0.10.0-dev), never a "v"
// prefix.
var bareSemverRe = regexp.MustCompile(`^\d+\.\d+\.\d+(-[0-9A-Za-z.-]+)?$`)

// repoSlug derives the "owner/repo" slug from the named git remote.
func repoSlug(remote string) (string, error) {
	url, err := sh.Output("git", "remote", "get-url", remote)
	if err != nil {
		return "", fmt.Errorf("resolving remote %q: %w", remote, err)
	}
	return repoSlugFromURL(strings.TrimSpace(url))
}

// repoSlugFromURL extracts "owner/repo" from a git remote URL, accepting the
// SSH (git@github.com:owner/repo.git), ssh:// and HTTPS forms, with or
// without the .git suffix.
func repoSlugFromURL(url string) (string, error) {
	m := regexp.MustCompile(`[:/]([^/:]+/[^/:]+?)(\.git)?$`).FindStringSubmatch(url)
	if m == nil {
		return "", fmt.Errorf("could not derive owner/repo from remote URL %q", url)
	}
	return m[1], nil
}

// Prepare opens the version-bump pull request that must land before a release
// can be tagged: it creates a release/vVERSION branch off the remote's main,
// sets the internal/version constant and the Helm chart's version and
// appVersion to match, pushes the branch, and opens the PR
// with `gh` — including a preview of the auto-generated release notes for
// release versions (skipped for -dev bumps, which are the post-release step
// returning main to a development version).
//
// The PR it opens carries releaseNotesSkipLabel, whichever kind it is: a
// release PR or a -dev bump changes nothing an operator needs telling about,
// and without the label both appear in the next release's notes. The target
// repository must already have the label — a fork does not inherit it — and
// Prepare checks before it creates a branch or pushes anything, because
// `gh pr create` would otherwise refuse only after the push, stranding a
// branch that blocks a re-run.
//
// The remote defaults to origin; set VX_CADNO_RELEASE_REMOTE to prepare a
// release elsewhere (e.g. a fork rehearsal). Requires a clean working tree
// and an authenticated `gh`.
func (Release) Prepare(ver string) error {
	if !bareSemverRe.MatchString(ver) {
		return fmt.Errorf("version %q is not bare semver (expected e.g. 0.9.0, 0.9.0-rc1, or 0.10.0-dev, without a v prefix)", ver)
	}
	// Before any side effect: ignored, the old name would prepare a fork
	// rehearsal against origin.
	if os.Getenv("OPENVOX_CA_RELEASE_REMOTE") != "" {
		return errors.New("OPENVOX_CA_RELEASE_REMOTE is no longer read: v1.0.0-beta2 renamed it to " +
			"VX_CADNO_RELEASE_REMOTE")
	}
	remote := os.Getenv("VX_CADNO_RELEASE_REMOTE")
	if remote == "" {
		remote = "origin"
	}
	slug, err := repoSlug(remote)
	if err != nil {
		return err
	}

	if out, err := sh.Output("git", "status", "--porcelain"); err != nil {
		return err
	} else if strings.TrimSpace(out) != "" {
		return fmt.Errorf("working tree is not clean; commit or stash first")
	}

	labels, err := sh.Output("gh", "label", "list", "--repo", slug,
		"--search", releaseNotesSkipLabel, "--json", "name", "--jq", ".[].name")
	if err != nil {
		return fmt.Errorf("listing %s's labels: %w", slug, err)
	}
	if !labelListed(labels, releaseNotesSkipLabel) {
		return fmt.Errorf("%s has no %q label, which release:prepare puts on the PR it opens to keep it out of the release notes; create it first: gh label create %s --repo %s",
			slug, releaseNotesSkipLabel, releaseNotesSkipLabel, slug)
	}

	if err := sh.RunV("git", "fetch", remote); err != nil {
		return err
	}
	branch := "release/v" + ver
	if err := sh.RunV("git", "switch", "-c", branch, remote+"/main"); err != nil {
		return fmt.Errorf("creating %s from %s/main (does the branch already exist?): %w", branch, remote, err)
	}

	verFile := filepath.Join("internal", "version", "version.go")
	src, err := os.ReadFile(verFile)
	if err != nil {
		return err
	}
	re := regexp.MustCompile(`(?m)^const Version = "[^"]+"$`)
	if !re.Match(src) {
		return fmt.Errorf("could not find the Version constant in %s", verFile)
	}
	if err := os.WriteFile(verFile, re.ReplaceAll(src, fmt.Appendf(nil, "const Version = %q", ver)), 0644); err != nil {
		return err
	}

	// The Helm chart releases in lockstep, so its version and appVersion move
	// with the constant. chart:version (and the tag gates) refuse a mismatch.
	chartFile := filepath.Join(chartDir, "Chart.yaml")
	chartSrc, err := os.ReadFile(chartFile)
	if err != nil {
		return err
	}
	if !chartVersionRe.Match(chartSrc) {
		return fmt.Errorf("could not find the version field in %s", chartFile)
	}
	if !chartAppVersionRe.Match(chartSrc) {
		return fmt.Errorf("could not find the appVersion field in %s", chartFile)
	}
	chartSrc = chartVersionRe.ReplaceAll(chartSrc, fmt.Appendf(nil, "version: %s", ver))
	chartSrc = chartAppVersionRe.ReplaceAll(chartSrc, fmt.Appendf(nil, "appVersion: %q", ver))
	if err := os.WriteFile(chartFile, chartSrc, 0644); err != nil {
		return err
	}

	isDev := strings.HasSuffix(ver, "-dev")
	title := "Release v" + ver
	body := releasePRBody(ver, remote)
	if isDev {
		title = "Bump version to " + ver
		body = fmt.Sprintf("Post-release bump so builds from main identify as %s rather than as the release.\n", ver)
	}

	if err := sh.RunV("git", "add", verFile, chartFile); err != nil {
		return err
	}
	if err := sh.RunV("git", "commit", "-m", title); err != nil {
		return err
	}
	if err := sh.RunV("git", "push", "-u", remote, branch); err != nil {
		return err
	}

	if !isDev {
		// Preview what --generate-notes will produce so the release PR shows
		// reviewers the notes before the tag exists. Read-only and
		// best-effort: the release itself regenerates the real thing.
		notes, err := sh.Output("gh", "api", "repos/"+slug+"/releases/generate-notes",
			"-f", "tag_name=v"+ver, "-f", "target_commitish=main", "--jq", ".body")
		if err != nil {
			fmt.Println("WARNING: could not generate a release-notes preview:", err)
		} else if notes != "" {
			body += "\n<details><summary>Auto-generated release-notes preview</summary>\n\n" + notes + "\n\n</details>\n"
		}
	}

	return sh.RunV("gh", releasePRCreateArgs(slug, branch, title, body)...)
}

// releaseNotesSkipLabel is the PR label .github/release.yml excludes from the
// auto-generated release notes. Release.Prepare puts it on the PRs it opens,
// and any other PR with nothing to tell an operator may carry it too.
const releaseNotesSkipLabel = "skip-changelog"

// releaseTagMessage is the annotation of the tag that cuts release ver: what
// the PR release:prepare opens tells the maintainer to write (releasePRBody),
// and what docs/development/releasing.md shows. A spec holds both to this.
func releaseTagMessage(ver string) string {
	return "vx-cadno " + ver
}

// releasePRBody is the body of the PR Release.Prepare opens for release ver,
// which tells the maintainer how to tag once it merges. It is separate so that
// a spec can hold its tag step to releaseTagMessage, as releasing.md's is.
func releasePRBody(ver, remote string) string {
	return fmt.Sprintf(`Sets the release version to %s. Once this merges, cut the release by pushing the tag (see docs/development/releasing.md):

    git fetch %s
    git tag -a v%s %s/main -m %q
    git push %s v%s
`, ver, remote, ver, remote, releaseTagMessage(ver), remote, ver)
}

// releasePRCreateArgs is the `gh` argument list Release.Prepare opens its PR
// with. It is separate so that a spec can pin the label on it: Prepare itself
// pushes and talks to GitHub, so no spec runs it that far.
func releasePRCreateArgs(slug, branch, title, body string) []string {
	return []string{"pr", "create", "--repo", slug, "--base", "main",
		"--head", branch, "--title", title, "--body", body,
		"--label", releaseNotesSkipLabel}
}

// labelListed reports whether name is one of the lines of out, the output of
// `gh label list --json name --jq '.[].name'`. The listing's --search matches
// loosely, so a hit has to be the whole line.
func labelListed(out, name string) bool {
	for line := range strings.Lines(out) {
		if strings.TrimRight(line, "\r\n") == name {
			return true
		}
	}
	return false
}

// -- chart:* -------------------------------------------------------------------

// chartDir is the Helm chart's source directory. The chart ships in lockstep
// with the binaries: both its version and its appVersion track the
// internal/version constant, and chart:version is the gate that says so.
const chartDir = "charts/vx-cadno"

// kubeconformVersion is the Kubernetes API version the rendered manifests are
// validated against. Bumping it is how the chart picks up newly-GA fields.
// coreSchemaCommit has to hold the version too, or chart:validate fails.
const kubeconformVersion = "1.37.0"

// kubeconformFloorVersion is the chart's declared kubeVersion floor
// (charts/vx-cadno/Chart.yaml). Every fixture is validated against it as
// well as against kubeconformVersion, so the chart README's claim that every
// value works at the floor is checked rather than asserted. A value that needs
// more than the floor fails here until it is either dropped from the fixtures
// or the floor is raised.
const kubeconformFloorVersion = "1.34.0"

// kubeconformInstall is the command that installs the kubeconform CI uses. A
// spec holds ci.yml to it, and Renovate updates both.
const kubeconformInstall = "go install github.com/yannh/kubeconform/cmd/kubeconform@v0.8.0"

// kubeconformCacheDir is where chart:validate keeps kubeconform's downloaded
// schemas, and what dev:clean removes. Named once because sh.Rm treats a
// missing path as success: two literals would let a rename here leave dev:clean
// quietly cleaning nothing. CI takes the path from chart:schemaCache for the
// same reason.
var kubeconformCacheDir = filepath.Join(".test-output", "kubeconform-cache")

// chartFloorFixture is the fixture that stands in for the chart's defaults,
// which chart:validate refuses to run without: the defaults are the one render
// every install shares. Named here rather than inline so that renaming it
// fails loudly instead of quietly dropping it.
const chartFloorFixture = "minimal-values"

// coreSchemaCommit pins yannh/kubernetes-json-schema, which kubeconform's
// `default` location reads from its master branch. kubeconform never
// revalidates a cached schema and CI keeps the cache between runs, so what it
// holds must not be able to change upstream.
//
// Move it to a newer commit when a Kubernetes version above is not in it yet.
// Nothing has to track that: kubeconform reports every core resource as having
// no schema, and chart:validate fails, until the commit has the version.
const coreSchemaCommit = "d1c4696e4196b30341bd6831f1eaead0585ce936"

// crdSchemaCommit pins the community-maintained JSON schemas for the CRDs the
// chart can emit (ServiceMonitor, HTTPRoute, TLSRoute), which are absent from
// the core Kubernetes schema set.
//
// Pinned to a commit rather than a branch: this feeds a required check, and
// tracking someone else's main means an upstream reorganisation can turn CI
// red with no change of ours. It is a commit and not a tag because the
// catalogue's newest tag (v0.0.12) predates its Gateway API schemas, so a
// tagged pin cannot validate the routes the chart emits. Refresh it by hand
// when a CRD the chart uses gains a new version; Renovate has no datasource
// for a raw.githubusercontent path.
const crdSchemaCommit = "dcaa31aa03082906c0325a7a0ee7d5191e9cbe24"

// chartSchemaLocation is where kubeconform finds the schema for each resource
// the chart renders, as the Go template it accepts for -schema-location.
//
// It is one location that picks the repository by API group, rather than one
// location per repository. Given several, kubeconform tries them in order, and
// asking the core repository for a CRD is a 404, which it does not cache: every
// run would send that request, and fail if it got no answer, however warm the
// cache. A CRD from a group not named here is looked up as a core resource, so
// chart:validate fails on it until the group is added.
const chartSchemaLocation = "https://raw.githubusercontent.com/" +
	`{{ if or (eq .Group "gateway.networking.k8s.io") (eq .Group "monitoring.coreos.com") }}` +
	"datreeio/CRDs-catalog/" + crdSchemaCommit +
	"/{{ .Group }}/{{ .ResourceKind }}_{{ .ResourceAPIVersion }}" +
	"{{ else }}" +
	"yannh/kubernetes-json-schema/" + coreSchemaCommit +
	"/{{ .NormalizedKubernetesVersion }}-standalone{{ .StrictSuffix }}/{{ .ResourceKind }}{{ .KindSuffix }}" +
	"{{ end }}.json"

var (
	chartVersionRe    = regexp.MustCompile(`(?m)^version: (.+)$`)
	chartAppVersionRe = regexp.MustCompile(`(?m)^appVersion: "(.+)"$`)
)

// chartVersions parses the version and appVersion fields out of Chart.yaml.
// Parsed textually, like releaseVersion, so that the check does not depend on
// a YAML library or on the chart being renderable.
func chartVersions() (version, appVersion string, err error) {
	path := filepath.Join(chartDir, "Chart.yaml")
	src, err := os.ReadFile(path)
	if err != nil {
		return "", "", err
	}
	v := chartVersionRe.FindSubmatch(src)
	if v == nil {
		return "", "", fmt.Errorf("could not find the version field in %s", path)
	}
	a := chartAppVersionRe.FindSubmatch(src)
	if a == nil {
		return "", "", fmt.Errorf("could not find the appVersion field in %s", path)
	}
	return strings.TrimSpace(string(v[1])), strings.TrimSpace(string(a[1])), nil
}

// chartValuesFiles returns the fixture values files under the chart's ci/
// directory. Each is a distinct rendering of the chart that chart:lint and
// chart:validate exercise in full. Finding none is an error rather than a
// no-op: an empty fixture set would silently turn both targets into
// rubber stamps.
//
// Both YAML extensions are collected: globbing only *.yaml would skip a *.yml
// fixture in silence, which is that same rubber stamp one file at a time.
func chartValuesFiles() ([]string, error) {
	return chartValuesFilesIn(filepath.Join(chartDir, "ci"))
}

// chartValuesFilesIn is chartValuesFiles over a caller-supplied directory, so
// that the *.yml arm and the empty-set error can be exercised without writing
// into the real fixture directory. Every fixture in the repository happens to
// be .yaml, so without this seam the second glob is dead code as far as the
// suite is concerned — which is the same rubber stamp the comment above warns
// about, one branch at a time.
func chartValuesFilesIn(dir string) ([]string, error) {
	var files []string
	for _, ext := range []string{"*.yaml", "*.yml"} {
		matched, err := filepath.Glob(filepath.Join(dir, ext))
		if err != nil {
			return nil, err
		}
		files = append(files, matched...)
	}
	if len(files) == 0 {
		return nil, fmt.Errorf("no fixture values files found under %s", dir)
	}
	slices.Sort(files)
	return files, nil
}

// requireChartTool resolves a tool the chart targets need, turning a missing
// binary into an actionable error rather than an exec failure deep in a
// pipeline.
func requireChartTool(name, install string) error {
	if _, err := exec.LookPath(name); err != nil {
		return fmt.Errorf("%s not found on PATH; install it with:\n    %s", name, install)
	}
	return nil
}

// Version verifies that the chart's version and appVersion both equal the
// internal/version constant, so the chart published for a release always
// carries that release's number and defaults to that release's image.
//
// The same check runs in CI, in the shared verify-release-tag gate, and in the
// pre-push hook.
func (Chart) Version() error {
	want, err := releaseVersion()
	if err != nil {
		return err
	}
	version, appVersion, err := chartVersions()
	if err != nil {
		return err
	}
	if version != want || appVersion != want {
		return fmt.Errorf("%s/Chart.yaml is out of step with internal/version (%s): version=%s appVersion=%s\n"+
			"Run 'mage release:prepare %s', or set both fields to %s by hand",
			chartDir, want, version, appVersion, want, want)
	}
	fmt.Printf("Chart version and appVersion match internal/version (%s)\n", want)
	return nil
}

// verifyChartPins asserts the three cross-file agreements the chart depends
// on, in the same spirit as verifyDistVariants and wired into dev:check
// alongside it:
//
//   - kubeconformFloorVersion must be the floor Chart.yaml advertises, so the
//     "checked promise rather than a claim" the constant's comment makes is
//     actually true.
//   - the Helm version helm-chart.yml packages with must be one the chart was
//     validated against in ci.yml's matrix, because packaging with a Helm
//     nobody linted the chart on is how a chart ships broken.
//   - ci.yml's matrix and renovate.json must still agree on which Helm
//     versions Renovate maintains: every matrix entry annotated, and no such
//     annotation sitting anywhere but directly above one of those entries,
//     which would point Renovate at a line no job runs.
//
// The first two are hand-maintained and were previously guarded only by
// comments asking the next editor to keep them in step. The third is the
// opposite — it exists so the matrix stays current *without* anyone
// remembering to bump it — and each has its own testable seam below.
func verifyChartPins() error {
	chartSrc, err := os.ReadFile(filepath.Join(chartDir, "Chart.yaml"))
	if err != nil {
		return err
	}
	ciSrc, err := os.ReadFile(filepath.Join(".github", "workflows", "ci.yml"))
	if err != nil {
		return err
	}
	publishSrc, err := os.ReadFile(filepath.Join(".github", "workflows", "helm-chart.yml"))
	if err != nil {
		return err
	}
	renovateSrc, err := os.ReadFile("renovate.json")
	if err != nil {
		return err
	}
	if err := verifyChartPinsIn(chartSrc, ciSrc, publishSrc); err != nil {
		return err
	}
	return verifyCIHelmAnnotationsIn(ciSrc, renovateSrc)
}

// kubeVersion: ">=1.34.0-0" — capture the bare version. Chart.yaml is parsed
// textually rather than as YAML, matching chartVersions: the file's exact
// line shapes are load-bearing for four other parsers, so reading it the same
// way keeps this guard sensitive to the same reformatting they are.
var chartKubeVersionRe = regexp.MustCompile(`(?m)^kubeVersion: "[^0-9]*([0-9]+\.[0-9]+\.[0-9]+)[^"]*"`)

// ciChartHelmMatrix returns the Helm versions ci.yml's chart job validates the
// chart against.
//
// It also asserts the chart job's own setup-helm step actually consumes that
// matrix. A literal there instead would make both legs install the same Helm
// and both pass green — the leg *named* for the other version silently running
// the wrong one — so the link is checked rather than assumed. It is an equality
// against one expression string, no weaker than the publish-side check.
func ciChartHelmMatrix(src []byte) ([]string, error) {
	var doc struct {
		Jobs map[string]struct {
			Strategy struct {
				Matrix struct {
					Helm []string `yaml:"helm"`
				} `yaml:"matrix"`
			} `yaml:"strategy"`
			Steps []struct {
				Uses string            `yaml:"uses"`
				With map[string]string `yaml:"with"`
			} `yaml:"steps"`
		} `yaml:"jobs"`
	}
	if err := yaml.Unmarshal(src, &doc); err != nil {
		return nil, err
	}
	j, ok := doc.Jobs["chart"]
	if !ok {
		return nil, fmt.Errorf("ci.yml has no 'chart' job")
	}
	if len(j.Strategy.Matrix.Helm) == 0 {
		return nil, fmt.Errorf("ci.yml's chart job has no helm matrix entries")
	}

	v, err := setupHelmVersion(src, "chart", "ci.yml")
	if err != nil {
		return nil, err
	}
	// The matrix leg must reach the install step, or both legs run the same
	// Helm while one is named for the other. Accept any interior spacing:
	// ${{matrix.helm}} is what GitHub itself accepts, and rejecting it would
	// fail the gate on a workflow that installs exactly the right version.
	if !regexp.MustCompile(`^\$\{\{\s*matrix\.helm\s*\}\}$`).MatchString(v) {
		return nil, fmt.Errorf("ci.yml's chart job installs Helm %q instead of ${{ matrix.helm }}, so both "+
			"matrix legs would run the same version while one is named for the other", v)
	}
	return j.Strategy.Matrix.Helm, nil
}

// helmPackageName is the package Renovate resolves a Helm version to, and the
// name renovate.json's packageRules match on. The built-in github-actions
// manager emits it for helm-chart.yml's azure/setup-helm step, and ci.yml's
// annotations name it explicitly because a bare list of version strings gives
// no manager anything to attribute.
const helmPackageName = "helm/helm"

// helmDatasource is where Renovate looks that package up. The annotation has to
// name it too, and correctly: with no datasourceTemplate on the customManager
// there is nothing to fall back to.
const helmDatasource = "github-releases"

// ciHelmMatrixEntry is one leg of ci.yml's chart matrix, with the line it sits
// on. The line is what pairs a leg with its annotation: matching on the version
// alone would let an annotation anywhere else in the file vouch for a bare
// matrix entry, which is the same "reading a pin that belongs to something
// else" failure ciChartHelmMatrix's decoy tests guard against.
type ciHelmMatrixEntry struct {
	Version string
	Line    int
}

// ciHelmMatrixEntries returns the chart job's helm matrix legs with their line
// numbers, read through the YAML node tree so it accepts the same entries
// ciChartHelmMatrix does — a bare `- v3.21.3`, with or without a trailing
// comment. A second textual parser here would drift from that one and report a
// missing annotation for a leg whose annotation is sitting right above it,
// exactly the phantom setupHelmVersion's case-insensitivity exists to avoid.
//
// The quoted form `- "v3.21.3"` parses here too, and is then rejected by the
// caller rather than accepted: Renovate matches raw text, quotes included. See
// verifyCIHelmAnnotationsIn.
func ciHelmMatrixEntries(ciSrc []byte) ([]ciHelmMatrixEntry, error) {
	var root yaml.Node
	if err := yaml.Unmarshal(ciSrc, &root); err != nil {
		return nil, err
	}
	if len(root.Content) == 0 {
		return nil, fmt.Errorf("ci.yml is empty")
	}
	field := func(n *yaml.Node, key string) *yaml.Node {
		if n == nil {
			return nil
		}
		for i := 0; i+1 < len(n.Content); i += 2 {
			if n.Content[i].Value == key {
				return n.Content[i+1]
			}
		}
		return nil
	}
	// Distinct messages per step, rather than one shared with ciChartHelmMatrix:
	// two readers of this same path emitting the same sentence would drift into
	// disagreeing about the same fault, and "no chart job" and "chart job with
	// no matrix" send a maintainer to different lines.
	chart := field(field(root.Content[0], "jobs"), "chart")
	if chart == nil {
		return nil, fmt.Errorf("ci.yml has no 'chart' job to read a helm matrix from")
	}
	helm := field(field(field(chart, "strategy"), "matrix"), "helm")
	if helm == nil || len(helm.Content) == 0 {
		return nil, fmt.Errorf("ci.yml's chart job declares no helm matrix legs to annotate")
	}
	entries := make([]ciHelmMatrixEntry, 0, len(helm.Content))
	for _, item := range helm.Content {
		entries = append(entries, ciHelmMatrixEntry{Version: item.Value, Line: item.Line})
	}
	return entries, nil
}

// ciWorkflowPath is ci.yml as Renovate addresses it — repository-relative,
// forward slashes — which is what managerFilePatterns are matched against.
const ciWorkflowPath = ".github/workflows/ci.yml"

// renovateManagerCoversCI reports whether a customManager's managerFilePatterns
// would apply it to ci.yml.
//
// Renovate accepts two spellings. A slash-delimited entry is a regex, which is
// what this repo uses throughout and what this checks exactly. Anything else is
// a glob, whose minimatch semantics are more than this guard should reimplement
// — those are accepted rather than guessed at, because a matcher that got
// `**` subtly wrong would fail the build on a config that is perfectly correct,
// and a phantom failure costs more here than the narrow case it would catch.
func renovateManagerCoversCI(patterns []string) bool {
	for _, p := range patterns {
		body, ok := strings.CutPrefix(p, "/")
		if !ok {
			return true // glob form: not verified, not second-guessed
		}
		body, ok = strings.CutSuffix(body, "/")
		if !ok {
			return true
		}
		if re, err := regexp.Compile(body); err == nil && re.MatchString(ciWorkflowPath) {
			return true
		}
	}
	return false
}

// renovateHelmAnnotationRe returns the regex renovate.json's annotation
// customManager actually uses: the regex-type manager that ci.yml's path falls
// under and whose matchStrings capture both packageName and currentValue. The
// other customManagers set their package by template and cannot describe a
// helm/helm annotation.
//
// Reading Renovate's own expression rather than restating it is the point: a
// copy here would agree on the day it was written and silently diverge later,
// and the direction that costs is the quiet one, where the guard passes while
// Renovate sees nothing. Every way to stop that manager reaching ci.yml fails
// the build, though not all in the same place: deleting it, narrowing its
// managerFilePatterns, or dropping a capture group land on the error here,
// while a regex narrowed so it still captures both groups but no longer matches
// the annotations lands on verifyCIHelmAnnotationsIn's missing-annotation error
// instead. That second check is not redundant with this one.
func renovateHelmAnnotationRe(renovateSrc []byte) (*regexp.Regexp, error) {
	var cfg struct {
		CustomManagers []struct {
			CustomType          string   `json:"customType"`
			ManagerFilePatterns []string `json:"managerFilePatterns"`
			MatchStrings        []string `json:"matchStrings"`
		} `json:"customManagers"`
	}
	if err := json.Unmarshal(renovateSrc, &cfg); err != nil {
		return nil, fmt.Errorf("could not parse renovate.json: %w", err)
	}
	for _, cm := range cfg.CustomManagers {
		// matchStrings only means a regex to a regex-type manager; a jsonata
		// manager's are queries, and compiling one as a regex would be reading
		// a pin that belongs to something else.
		if cm.CustomType != "regex" || !renovateManagerCoversCI(cm.ManagerFilePatterns) {
			continue
		}
		for _, ms := range cm.MatchStrings {
			re, err := regexp.Compile(ms)
			if err != nil {
				// Renovate uses RE2 too, so an expression Go rejects is one
				// Renovate would reject: worth failing on rather than skipping.
				return nil, fmt.Errorf("renovate.json has a customManager matchStrings Renovate could not compile "+
					"either (%q): %w", ms, err)
			}
			if re.SubexpIndex("packageName") >= 0 && re.SubexpIndex("currentValue") >= 0 {
				return re, nil
			}
		}
	}
	return nil, fmt.Errorf("renovate.json has no regex customManager that covers %s and captures both packageName "+
		"and currentValue, so nothing can pick up ci.yml's '# renovate:' Helm annotations and both matrix legs "+
		"would silently stop being bumped", ciWorkflowPath)
}

// verifyCIHelmAnnotationsIn asserts ci.yml's chart matrix and renovate.json
// still agree: every matrix leg carries an annotation renovate.json's own
// customManager matches, and no such annotation sits anywhere but directly
// above one of those legs — an annotated entry elsewhere in the file would have
// Renovate bumping a line no job runs.
//
// Without it the failure is silent in the direction that costs the most: a leg
// added without the annotation is invisible to Renovate, so it never bumps,
// and nothing goes red — it just quietly validates the chart against a Helm
// that stopped being current months ago. A stray annotation is the same fault
// read the other way. Both halves are checked against renovate.json rather
// than against a restatement of it, so editing either file breaks the build
// loudly.
func verifyCIHelmAnnotationsIn(ciSrc, renovateSrc []byte) error {
	entries, err := ciHelmMatrixEntries(ciSrc)
	if err != nil {
		return fmt.Errorf("could not read the chart job's helm matrix: %w", err)
	}
	re, err := renovateHelmAnnotationRe(renovateSrc)
	if err != nil {
		return err
	}

	// Pair by line: an annotation vouches only for the entry it sits above.
	group := func(loc []int, idx int) (string, bool) {
		// A group that did not participate reports -1. The expression comes
		// from renovate.json, so which groups are optional is not ours to
		// assume — slicing on -1 would panic the whole gate.
		if idx < 0 || loc[2*idx] < 0 {
			return "", false
		}
		return string(ciSrc[loc[2*idx]:loc[2*idx+1]]), true
	}
	dsIdx := re.SubexpIndex("datasource")
	pkgIdx, valIdx := re.SubexpIndex("packageName"), re.SubexpIndex("currentValue")
	annotated := map[int]string{}
	for _, loc := range re.FindAllSubmatchIndex(ciSrc, -1) {
		// Every field Renovate needs to resolve the leg is checked, not just
		// the one the packageRules key on: the customManager declares no
		// datasourceTemplate fallback, so `datasource=github-release` — one
		// character off, and a plausible hand-copy when a third leg is added —
		// leaves Renovate unable to resolve it. It logs and moves on, which is
		// the same silent staleness as no annotation at all.
		if ds, ok := group(loc, dsIdx); !ok || ds != helmDatasource {
			continue
		}
		if pkg, ok := group(loc, pkgIdx); !ok || pkg != helmPackageName {
			continue
		}
		val, ok := group(loc, valIdx)
		if !ok {
			continue
		}
		annotated[1+bytes.Count(ciSrc[:loc[2*valIdx]], []byte("\n"))] = val
	}

	for _, e := range entries {
		got, ok := annotated[e.Line]
		if !ok {
			return fmt.Errorf("ci.yml's chart matrix lists Helm %s (line %d) without a '# renovate:' annotation on "+
				"the line above it that renovate.json's customManager matches, so Renovate cannot see that leg and "+
				"would never bump it; annotate it the way the other entries are", e.Version, e.Line)
		}
		// The annotation is there and the line is right, but Renovate reads the
		// raw text where the YAML parser reads a scalar. A quoted entry is the
		// case that bites: Renovate would look up `"v3.21.3"`, quotes included,
		// and find nothing — silently, since a datasource miss is not an error.
		if got != e.Version {
			return fmt.Errorf("ci.yml's chart matrix entry on line %d is Helm %s, but renovate.json's customManager "+
				"reads %q from that line — Renovate matches raw text, so it would look that up verbatim and find "+
				"nothing. Write the version as a bare scalar", e.Line, e.Version, got)
		}
		delete(annotated, e.Line)
	}
	// Lowest line first, not map order: two strays would otherwise be reported
	// in a different order each run, and a gate whose message moves under you
	// is one you stop trusting.
	if strays := slices.Sorted(maps.Keys(annotated)); len(strays) > 0 {
		line := strays[0]
		return fmt.Errorf("ci.yml carries a '# renovate:' %s annotation for %s (line %d), which is not a chart "+
			"matrix entry; it would point Renovate at a version no job runs", helmPackageName, annotated[line], line)
	}
	return nil
}

// setupHelmVersion returns the `with.version` of the named job's
// azure/setup-helm step. Both the CI gate and the publish pin need exactly
// this, and they had a copy each until the two uses diverged in spelling
// rather than in meaning.
//
// The action reference is matched case-insensitively because GitHub resolves
// `uses:` owner/repo that way: Azure/setup-helm is how the action's own README
// spells it, and a gate that reported "no setup-helm step" for a step sitting
// right there would send a maintainer chasing a phantom.
func setupHelmVersion(src []byte, job, file string) (string, error) {
	var doc struct {
		Jobs map[string]struct {
			Steps []struct {
				Uses string            `yaml:"uses"`
				With map[string]string `yaml:"with"`
			} `yaml:"steps"`
		} `yaml:"jobs"`
	}
	if err := yaml.Unmarshal(src, &doc); err != nil {
		return "", err
	}
	j, ok := doc.Jobs[job]
	if !ok {
		return "", fmt.Errorf("%s has no '%s' job", file, job)
	}
	for _, step := range j.Steps {
		if !strings.HasPrefix(strings.ToLower(step.Uses), "azure/setup-helm@") {
			continue
		}
		if v := step.With["version"]; v != "" {
			return v, nil
		}
		return "", fmt.Errorf("%s's azure/setup-helm step in the '%s' job sets no with.version", file, job)
	}
	return "", fmt.Errorf("%s's '%s' job has no azure/setup-helm step, so it installs no pinned Helm", file, job)
}

// publishHelmVersion returns the Helm version helm-chart.yml packages with,
// read from the azure/setup-helm step's own `with.version` rather than from the
// first version-shaped line in the file — the publish job runs several pinned
// actions, and a gate that matched the wrong one would pass while validating
// nothing.
func publishHelmVersion(src []byte) (string, error) {
	return setupHelmVersion(src, "publish", "helm-chart.yml")
}

// verifyChartPinsIn is the seam for verifyChartPins' first two agreements —
// the kubeVersion floor and the packaging pin — over caller-supplied file
// contents, so their mismatch branches are testable without editing the real
// files. The third agreement is ci.yml against renovate.json, a different pair
// of files, and has its own seam in verifyCIHelmAnnotationsIn; a new assertion
// belongs in whichever of the two names the files it reads.
func verifyChartPinsIn(chartSrc, ciSrc, publishSrc []byte) error {
	m := chartKubeVersionRe.FindSubmatch(chartSrc)
	if m == nil {
		return fmt.Errorf("could not parse the kubeVersion floor from %s/Chart.yaml", chartDir)
	}
	if floor := string(m[1]); floor != kubeconformFloorVersion {
		return fmt.Errorf("kubeconformFloorVersion (%s) does not match the kubeVersion floor in %s/Chart.yaml (%s); "+
			"the floor is only a checked promise while the two agree",
			kubeconformFloorVersion, chartDir, floor)
	}

	validated, err := ciChartHelmMatrix(ciSrc)
	if err != nil {
		return fmt.Errorf("could not read the chart job's helm matrix: %w", err)
	}
	packaging, err := publishHelmVersion(publishSrc)
	if err != nil {
		return fmt.Errorf("could not read the setup-helm version: %w", err)
	}
	if !slices.Contains(validated, packaging) {
		return fmt.Errorf("helm-chart.yml packages with Helm %s, which is not in ci.yml's chart matrix (%s); "+
			"the chart would ship packaged by a Helm it was never validated against",
			packaging, strings.Join(validated, ", "))
	}
	return nil
}

// chartFixtureName is the label a fixture's rendering is filed under.
func chartFixtureName(path string) string {
	base := filepath.Base(path)
	return strings.TrimSuffix(strings.TrimSuffix(base, ".yaml"), ".yml")
}

// Lint runs `helm lint` over the chart once per fixture, so a fixture that
// trips the values schema or a precondition fails here rather than at install
// time.
//
// There is deliberately no bare-defaults run: the chart's preconditions reject
// an install with no TLS configuration, because the server would refuse to
// start. ci/minimal-values.yaml is the defaults plus that one required
// setting, and stands in for it.
func (Chart) Lint() error {
	if err := requireChartTool("helm", "https://helm.sh/docs/intro/install/"); err != nil {
		return err
	}
	values, err := chartValuesFiles()
	if err != nil {
		return err
	}

	for _, f := range values {
		fmt.Printf("Linting the chart with %s...\n", f)
		if err := sh.RunV("helm", "lint", "--strict", chartDir, "-f", f); err != nil {
			return err
		}
	}
	return nil
}

// Validate renders the chart with every fixture and checks the resulting
// manifests against the published Kubernetes and CRD JSON schemas. This is
// what catches a template emitting a field that does not exist, or emitting it
// at the wrong nesting level — neither of which `helm lint` sees, because to
// Helm the output is just YAML.
//
// It then strict-decodes the config.yaml each fixture renders against the
// server's schema (go run ./test/chartconfig), so a key the server does not
// declare, or a value it cannot decode into the field's type, fails here
// rather than at startup. Values the server refuses after decoding are not
// checked; see that program's documentation.
//
// Rendered manifests are kept in .test-output/chart/ for inspection.
func (Chart) Validate() error {
	mg.Deps(Chart.Lint)

	if err := requireChartTool("kubeconform", kubeconformInstall); err != nil {
		return err
	}
	values, err := chartValuesFiles()
	if err != nil {
		return err
	}

	outDir := filepath.Join(".test-output", "chart")
	if err := os.MkdirAll(outDir, 0755); err != nil {
		return err
	}
	if err := os.MkdirAll(kubeconformCacheDir, 0755); err != nil {
		return err
	}

	floorChecked := false
	var rendered []string
	for _, f := range values {
		name := chartFixtureName(f)

		fmt.Printf("Rendering the chart with %s values...\n", name)
		manifest, err := sh.Output("helm", "template", "vx-cadno", chartDir, "-f", f)
		if err != nil {
			return err
		}
		path := filepath.Join(outDir, name+".yaml")
		if err := os.WriteFile(path, []byte(manifest+"\n"), 0644); err != nil {
			return err
		}
		rendered = append(rendered, path)

		// Every fixture is held to the kubeVersion floor as well as the newest
		// schemas: the chart README says every value works at the floor.
		targets := []string{kubeconformVersion, kubeconformFloorVersion}
		if name == chartFloorFixture {
			floorChecked = true
		}
		for _, kubeVersion := range targets {
			fmt.Printf("Validating %s against Kubernetes %s schemas...\n", path, kubeVersion)
			if err := sh.RunV("kubeconform", kubeconformArgs(kubeVersion, path)...); err != nil {
				return err
			}
		}
	}
	if !floorChecked {
		return fmt.Errorf("no %s.yaml fixture found, so the chart's defaults were not validated "+
			"against the kubeVersion floor (%s) that %s/Chart.yaml advertises; renaming that "+
			"fixture silently drops the check",
			chartFloorFixture, kubeconformFloorVersion, chartDir)
	}
	// Its own program, so that this file does not import internal/config and
	// every target compile the storage backends behind it. It carries the
	// floor too: it fails when no fixture rendered a config.yaml at all.
	fmt.Println("Strict-decoding each fixture's rendered config.yaml...")
	return sh.RunV("go", append([]string{"run", "./test/chartconfig"}, rendered...)...)
}

// kubeconformArgs is the command line that validates one rendered manifest
// against one Kubernetes version's schemas.
func kubeconformArgs(kubeVersion, manifest string) []string {
	return []string{
		"-strict",
		"-summary",
		// This runs once per fixture per Kubernetes version. Without a cache
		// each run downloads the same schemas again.
		"-cache", kubeconformCacheDir,
		"-kubernetes-version", kubeVersion,
		"-schema-location", chartSchemaLocation,
		manifest,
	}
}

// SchemaCache prints the path of chart:validate's schema cache and a key for
// it, as the name=value lines a GitHub Actions step appends to $GITHUB_OUTPUT.
// CI uses them to keep the cache between runs.
func (Chart) SchemaCache() {
	fmt.Print(schemaCacheOutputs())
}

// schemaCacheOutputs is what chart:schemaCache prints. The kubeconform version
// comes from the command that installs it, because a kubeconform built by `go
// install` reports its version as "development", whichever one it is.
func schemaCacheOutputs() string {
	return "path=" + kubeconformCacheDir + "\n" +
		"key=" + schemaCacheKey(kubeconformInstall, chartSchemaLocation,
		kubeconformVersion, kubeconformFloorVersion) + "\n"
}

// schemaCacheKey names a schema cache after everything that decides what is in
// it, so that changing any of them starts an empty one. The schema location
// carries the commits both sets of schemas are pinned to.
func schemaCacheKey(install, location string, kubeVersions ...string) string {
	sum := sha256.Sum256([]byte(strings.Join(
		append([]string{install, location}, kubeVersions...), "\n")))
	return "kubeconform-schemas-" + hex.EncodeToString(sum[:])
}

// chartConfigChecksum renders the chart and returns the checksum/config value
// it produced, so a case can assert that a *different* input yields a
// different checksum rather than that the annotation merely exists.
//
// Errors are returned rather than encoded as a sentinel string: the value feeds
// a notWants assertion, and a sentinel could never appear in real helm output,
// so a broken render here would silently satisfy the very check it exists to
// make.
func chartConfigChecksum(sets ...string) (string, error) {
	out, err := helmTemplate(sets)
	if err != nil {
		return "", fmt.Errorf("rendering the comparison config: %w\n%s", err, out)
	}
	m := regexp.MustCompile(`checksum/config: "([0-9a-f]{64})"`).FindStringSubmatch(out)
	if m == nil {
		return "", fmt.Errorf("no checksum/config annotation in the comparison render")
	}
	return m[1], nil
}

// chartRulesBlock returns the first RBAC `rules:` block in a rendered
// manifest, up to the document separator, so two scopes' grants can be
// compared as text.
func chartRulesBlock(manifest string) string {
	_, after, found := strings.Cut(manifest, "\nrules:\n")
	if !found {
		return ""
	}
	block, _, _ := strings.Cut(after, "\n---")
	return strings.TrimRight(block, "\n")
}

// chartRenderCase is one assertion over a rendering of the chart: render with
// these --set overrides, then require each `wants` string to appear in the
// output and each `notWants` string to be absent.
type chartRenderCase struct {
	name string
	sets []string
	// notes renders the post-install notes as well as the manifests. `helm
	// template` never evaluates NOTES.txt, and `helm install --dry-run`
	// reaches for a cluster on Helm 3, so this renders the vx-cadno.notes
	// template through a probe manifest instead — offline, on both majors.
	notes bool
	// valuesYAML supplies values a --set cannot express, as on chartRejectCase:
	// a key containing a dot, or one that has to keep surrounding whitespace.
	valuesYAML string
	// release is the release name to render under; empty means vx-cadno,
	// the chart's own name, which takes fullname's short branch.
	release string
	// cluster is what lookup would find, as clusterStubTemplate describes.
	cluster  string
	wants    []string
	notWants []string
}

// inlineCredentialSources are the files that declare the server's config keys,
// relative to the repository root: config.ServerConfig and the blocks it
// embeds, all in internal/config.
//
// The blocks it types from packages of their own are deliberately not
// scanned. internal/k8sexport/exportconfig declares kubernetes_export, but only
// export targets: the exporter authenticates with the pod's ServiceAccount, so
// no credential lives there. internal/fileexport/fileexportconfig declares
// file_export, which names local paths and nothing else.
// internal/certstore/certconfig declares managed_certs and serving_cert, whose
// `secret` block names a Kubernetes Secret rather than holding one; the tag
// pattern below would read it as a credential. So this scan cannot see a
// credential added to any of them: it needs an entry in vx-cadno.validate's
// refusal and a reject case written by hand. What the three packages hold is
// pinned in magefile_chart_test.go, which fails when a credential-shaped tag
// appears there, so that this is not forgotten.
//
// The scan reads tag names, not paths, so a key in a nested block such as
// openbao comes back bare. That is enough to fail the check below; the fix is
// then a dig for its path in vx-cadno.validate, not a top-level entry, and
// a reject case expecting "config.openbao.<key>: set ".
var inlineCredentialSources = []string{"internal/config/*.go"}

// inlineCredentialKeyRe matches a yaml tag whose name says it holds a secret,
// with or without tag options such as ",omitempty". The words include
// passphrase because this tree already uses it (ca_key_passphrase_file, and
// VX_CADNO_KEY_PASSPHRASE inline). A key ending _file names a path to the
// secret rather than the secret, and inlineCredentialKeys drops those.
var inlineCredentialKeyRe = regexp.MustCompile(`yaml:"([a-z0-9_]*(?:password|passphrase|secret|token|credential|dsn)[a-z0-9_]*)[",]`)

// inlineCredentialKeys returns, sorted, every config key under root that can
// hold a credential inline. chart:test requires a reject case for each, which
// is what keeps the chart's $credentials list from falling behind a new one:
// the list itself is hand-kept, and a key it misses renders into the ConfigMap
// in clear text.
func inlineCredentialKeys(root string) ([]string, error) {
	return inlineCredentialKeysIn(root, inlineCredentialSources)
}

// inlineCredentialKeysIn is inlineCredentialKeys over a caller-supplied list of
// sources, so that the packages inlineCredentialSources leaves out can be
// judged by the same scan rather than by a copy of it.
func inlineCredentialKeysIn(root string, sources []string) ([]string, error) {
	seen := map[string]bool{}
	for _, pattern := range sources {
		files, err := filepath.Glob(filepath.Join(root, pattern))
		if err != nil {
			return nil, err
		}
		// Each source needs a floor of its own: one that has been renamed or
		// split would otherwise stop being scanned while the others kept the
		// total above zero.
		if len(files) == 0 {
			return nil, fmt.Errorf("inline-credential source %s matches no file under %s; update inlineCredentialSources", pattern, root)
		}
		for _, file := range files {
			if strings.HasSuffix(file, "_test.go") {
				continue
			}
			src, err := os.ReadFile(file)
			if err != nil {
				return nil, err
			}
			for _, m := range inlineCredentialKeyRe.FindAllSubmatch(src, -1) {
				if key := string(m[1]); !strings.HasSuffix(key, "_file") {
					seen[key] = true
				}
			}
		}
	}
	// A scan that finds nothing would pass every key by default, so it fails
	// instead: the sources have moved or their tags have changed shape.
	if len(seen) == 0 {
		return nil, fmt.Errorf("found no inline-credential config keys in %v under %s; update inlineCredentialSources", sources, root)
	}
	return slices.Sorted(maps.Keys(seen)), nil
}

// uncoveredCredentialKeys returns the keys no reject case refuses, judged by
// the per-key line vx-cadno.validate prints: "config.<key>: set ", or
// "config.<block>.<key>: set " for a key in a nested block, whose real path is
// what an operator needs to see.
func uncoveredCredentialKeys(keys []string, rejects []chartRejectCase) []string {
	var uncovered []string
	for _, key := range keys {
		marker := regexp.MustCompile(`config\.(?:[a-z0-9_]+\.)*` + regexp.QuoteMeta(key) + `: set `)
		if !slices.ContainsFunc(rejects, func(c chartRejectCase) bool { return marker.MatchString(c.wantErr) }) {
			uncovered = append(uncovered, key)
		}
	}
	return uncovered
}

// chartRejectCase is one assertion that the chart refuses a configuration:
// render with these overrides and require the failure to mention `wantErr`,
// and none of `notWants`.
type chartRejectCase struct {
	name string
	sets []string
	// valuesYAML supplies values a --set cannot express; helm's --set parser
	// swallows backslash escapes, so a value containing a real newline has to
	// come from a file.
	valuesYAML string
	// skipSchema renders with --skip-schema-validation, for a refusal the
	// template has to make on its own when the schema is not consulted.
	skipSchema bool
	// release and cluster are as on chartRenderCase.
	release string
	cluster string
	wantErr string
	// notWants holds what helm's output must not repeat, such as the
	// credential a refusal is about: that output ends up in CI logs.
	notWants []string
}

// renderWithAppVersion renders a throwaway copy of the chart whose appVersion
// has been rewritten, so the -dev-to-edge rule can be asserted on both of its
// branches whichever side of a release this tree happens to be on. Helm offers
// no way to override .Chart.AppVersion from the command line, and asserting
// only the current version's branch is what left a release-time landmine here
// the first time round.
func renderWithAppVersion(appVersion string, sets []string) (string, error) {
	tmp, err := os.MkdirTemp("", "vx-cadno-chart")
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(tmp)

	dst := filepath.Join(tmp, "vx-cadno")
	if err := sh.Run("cp", "-R", chartDir, dst); err != nil {
		return "", err
	}
	chartFile := filepath.Join(dst, "Chart.yaml")
	src, err := os.ReadFile(chartFile)
	if err != nil {
		return "", err
	}
	patched := chartAppVersionRe.ReplaceAll(src, fmt.Appendf(nil, "appVersion: %q", appVersion))
	if err := os.WriteFile(chartFile, patched, 0644); err != nil {
		return "", err
	}

	args := []string{"template", "vx-cadno", dst}
	for _, s := range sets {
		args = append(args, "--set", s)
	}
	var out bytes.Buffer
	_, err = sh.Exec(nil, &out, &out, "helm", args...)
	return out.String(), err
}

// helmTemplate renders the chart with --set overrides, returning stdout and
// stderr combined. Both are needed: the rendered manifests arrive on stdout,
// but a `fail` from a precondition — the thing the reject cases assert on —
// only ever appears on stderr.
func helmTemplate(sets []string) (string, error) {
	return helmRender(false, sets, "")
}

// notesProbeTemplate renders the vx-cadno.notes template into a manifest, so
// that `helm template` — which ignores NOTES.txt — surfaces it.
const notesProbeTemplate = `apiVersion: v1
kind: ConfigMap
metadata:
  name: notes-probe
data:
  notes: |
{{ include "vx-cadno.notes" . | indent 4 }}
`

// clusterDeployment is one Deployment as lookup returns it, with only the
// fields vx-cadno.validate reads.
func clusterDeployment(name, chartName, release string) string {
	return fmt.Sprintf(`{"metadata":{"name":%q,"labels":{"app.kubernetes.io/name":%q,"app.kubernetes.io/instance":%q}}}`,
		name, chartName, release)
}

// cluster is a namespace holding the given Deployments, as a case's cluster
// field names it.
func cluster(deployments ...string) string {
	return "[" + strings.Join(deployments, ",") + "]"
}

// clusterStubTemplate stands in for vx-cadno.clusterDeployment, the one
// template that calls lookup: it finds the Deployment of the name asked for
// among those a case's cluster field holds, or {} when none has it, as lookup
// does. `helm template` never reaches a cluster, so lookup finds nothing and
// the check behind it could not otherwise be made to fire.
//
// The file name is what makes it win. Helm parses templates in reverse
// lexical order, and a later define replaces an earlier one, so a name
// sorting before _helpers.tpl is parsed after it. A name that sorted after
// would leave the real lookup in place, and every reject case using cluster
// would then fail as rendering cleanly, rather than pass for no reason.
const (
	clusterStubName     = "_0-cluster-stub.tpl"
	clusterStubTemplate = `{{- define "vx-cadno.clusterDeployment" -}}{{- $name := .name -}}{{- $found := dict -}}` +
		`{{- range (fromJsonArray %q) -}}{{- if eq (toString (dig "metadata" "name" "" .)) $name -}}{{- $found = . -}}{{- end -}}{{- end -}}` +
		`{{- toJson $found -}}{{- end -}}` + "\n"
)

// helmRender renders the chart, optionally including the post-install notes,
// and optionally with an extra values file and extra helm arguments.
func helmRender(notes bool, sets []string, valuesYAML string, extra ...string) (string, error) {
	return helmRenderIn("vx-cadno", "", notes, sets, valuesYAML, extra...)
}

// helmRenderIn is helmRender under the given release name, in a cluster
// holding the given Deployments, as clusterStubTemplate describes; empty is
// the empty cluster `helm template` always sees.
func helmRenderIn(release, cluster string, notes bool, sets []string, valuesYAML string, extra ...string) (string, error) {
	dir := chartDir
	if notes || cluster != "" {
		tmp, err := os.MkdirTemp("", "vx-cadno-render")
		if err != nil {
			return "", err
		}
		defer os.RemoveAll(tmp)
		dir = filepath.Join(tmp, "vx-cadno")
		if err := sh.Run("cp", "-R", chartDir, dir); err != nil {
			return "", err
		}
	}
	if notes {
		probe := filepath.Join(dir, "templates", "zz-notes-probe.yaml")
		if err := os.WriteFile(probe, []byte(notesProbeTemplate), 0644); err != nil {
			return "", err
		}
	}
	if cluster != "" {
		stub := filepath.Join(dir, "templates", clusterStubName)
		if err := os.WriteFile(stub, fmt.Appendf(nil, clusterStubTemplate, cluster), 0644); err != nil {
			return "", err
		}
	}

	args := []string{"template", release, dir}
	for _, s := range sets {
		args = append(args, "--set", s)
	}
	args = append(args, extra...)
	if valuesYAML != "" {
		f, err := os.CreateTemp("", "vx-cadno-values-*.yaml")
		if err != nil {
			return "", err
		}
		defer os.Remove(f.Name())
		if _, err := f.WriteString(valuesYAML); err != nil {
			f.Close()
			return "", err
		}
		if err := f.Close(); err != nil {
			return "", err
		}
		args = append(args, "-f", f.Name())
	}
	var out bytes.Buffer
	_, err := sh.Exec(nil, &out, &out, "helm", args...)
	return out.String(), err
}

// Test asserts what the chart actually renders, which neither `helm lint` nor
// kubeconform can: both are satisfied by valid YAML carrying the wrong values.
// These cases cover the logic a reader has to trust — image-tag resolution,
// config merge precedence, probe scheme selection, which kind rbac.scope
// picks — and the preconditions, which are only worth having if they really
// fire.
func (Chart) Test() error {
	if err := requireChartTool("helm", "https://helm.sh/docs/intro/install/"); err != nil {
		return err
	}

	// Every case starts from a renderable baseline: without TLS the chart
	// refuses outright, which is itself asserted in the reject cases below.
	tls := "tls.existingSecret=vx-cadno-tls"

	// Derive the expected default tag from the chart's own appVersion rather
	// than hard-coding today's. A literal here would assert the constant
	// instead of the rule, and would fail on the very commit release:prepare
	// produces — taking CI red and blocking the tag it was preparing.
	_, appVersion, err := chartVersions()
	if err != nil {
		return err
	}
	defaultTag := appVersion
	if strings.HasSuffix(appVersion, "-dev") {
		defaultTag = "edge"
	}

	// The checksum a *different* config produces, so the change-detection case
	// can assert the annotation moved rather than that it exists. Computed here
	// so a failure to render it fails the target instead of quietly weakening
	// the assertion that consumes it.
	otherChecksum, err := chartConfigChecksum(tls, "config.crl_validity_days=7")
	if err != nil {
		return err
	}

	// beta1Release is a cluster holding the Deployment the openvox-ca chart
	// made for a release of that name, which is how nearly every beta1
	// release is named, since it takes fullname's short branch.
	beta1Release := cluster(clusterDeployment("openvox-ca", "openvox-ca", "openvox-ca"))

	renders := []chartRenderCase{
		{
			// What `helm upgrade` depends on, which releasing/versioning.md covers. The
			// Deployment's selector is immutable, so a label added to
			// vx-cadno.selectorLabels fails every upgrade; it is anchored on
			// the key after it so that an addition fails here too. Renaming the
			// claim orphans the CA's volume, and renaming the Deployment or the
			// Service leaves the old ones behind. Changing any of these needs a
			// major release.
			name: "the upgrade surface: object names, the Deployment's selector and the claim",
			sets: []string{tls, "persistence.enabled=true"},
			wants: []string{
				"kind: Deployment\nmetadata:\n  name: \"vx-cadno\"\n",
				"kind: Service\nmetadata:\n  name: \"vx-cadno\"\n",
				"kind: PersistentVolumeClaim\nmetadata:\n  name: \"vx-cadno\"\n",
				"  selector:\n    matchLabels:\n      app.kubernetes.io/name: \"vx-cadno\"\n" +
					"      app.kubernetes.io/instance: \"vx-cadno\"\n  strategy:\n",
				"persistentVolumeClaim:\n            claimName: \"vx-cadno\"\n",
				// Not part of the selector, but docs/upgrading.md tells
				// operators what it changed to, and that the container is
				// named after the chart.
				"app.kubernetes.io/component: certificates\n",
				"      containers:\n        - name: \"vx-cadno\"\n",
			},
		},
		{
			// The remedy the beta1 release check names. Under it a release the
			// openvox-ca chart installed keeps every object name and its
			// selector, which is the whole of the claim the refusal makes.
			name:    "nameOverride: openvox-ca keeps a beta1 release's names and selector",
			release: "openvox-ca",
			cluster: beta1Release,
			sets:    []string{tls, "persistence.enabled=true", "nameOverride=openvox-ca"},
			wants: []string{
				"kind: Deployment\nmetadata:\n  name: \"openvox-ca\"\n",
				"kind: Service\nmetadata:\n  name: \"openvox-ca\"\n",
				"kind: PersistentVolumeClaim\nmetadata:\n  name: \"openvox-ca\"\n",
				"  selector:\n    matchLabels:\n      app.kubernetes.io/name: \"openvox-ca\"\n" +
					"      app.kubernetes.io/instance: \"openvox-ca\"\n  strategy:\n",
				// The one name nameOverride does not keep, which
				// docs/upgrading.md says.
				"      containers:\n        - name: \"vx-cadno\"\n",
			},
		},
		{
			// The check is per release: another release in the namespace that
			// the old chart installed is not this one's business, even under
			// the name this release would have had, which a fullnameOverride
			// can give it.
			name:    "a beta1 Deployment of another release does not stop this one",
			release: "ca",
			cluster: cluster(clusterDeployment("openvox-ca", "openvox-ca", "openvox-ca"),
				clusterDeployment("ca-openvox-ca", "openvox-ca", "other")),
			sets:  []string{tls},
			wants: []string{"kind: Deployment\nmetadata:\n  name: \"ca-vx-cadno\"\n"},
		},
		{
			// Upgrading a release the new chart installed: its Deployment is
			// labelled vx-cadno, which is no reason to refuse. The
			// fullnameOverride gives it the very name the check looks up, and
			// the instance label matches, so only the name label decides.
			name:    "a release the vx-cadno chart installed upgrades cleanly",
			release: "ca",
			cluster: cluster(clusterDeployment("certs", "vx-cadno", "ca")),
			sets:    []string{tls, "fullnameOverride=certs"},
			wants:   []string{"kind: Deployment\nmetadata:\n  name: \"certs\"\n"},
		},
		{
			// A release that set nameOverride had the same name and selector
			// under the old chart, so the rename does not touch it. The old
			// chart named it openvox-ca-certs, labelled certs; the check looks
			// up the name the release would have had without nameOverride,
			// openvox-ca here, since the release name already contains the
			// old chart's, and finds nothing there.
			name:    "a beta1 release with its own nameOverride upgrades cleanly",
			release: "openvox-ca",
			cluster: cluster(clusterDeployment("openvox-ca-certs", "certs", "openvox-ca")),
			sets:    []string{tls, "nameOverride=certs"},
			wants:   []string{"app.kubernetes.io/name: \"certs\"\n"},
		},
		{
			// The twins of the retired-path reject cases: each keeps the old
			// directory mounted, which is the other remedy the refusal names.
			name:  "a path under /var/lib/openvox-ca is allowed while persistence.mountPath keeps it",
			sets:  []string{tls, "persistence.mountPath=/var/lib/openvox-ca", "config.sql_dsn=file:/var/lib/openvox-ca/ca.db"},
			wants: []string{"sql_dsn: file:/var/lib/openvox-ca/ca.db", "cadir: /var/lib/openvox-ca\n"},
		},
		{
			name:  "a path under /etc/openvox-ca is allowed while configMount keeps it",
			sets:  []string{tls, "configMount=/etc/openvox-ca", "config.autosign_config=/etc/openvox-ca/autosign.conf"},
			wants: []string{"autosign_config: /etc/openvox-ca/autosign.conf"},
		},
		{
			name: "a path under /var/lib/openvox-ca is allowed while extraVolumeMounts mounts it",
			sets: []string{tls, "config.sql_dsn=file:/var/lib/openvox-ca/ca.db",
				"extraVolumes[0].name=old", "extraVolumes[0].emptyDir.medium=Memory",
				"extraVolumeMounts[0].name=old", "extraVolumeMounts[0].mountPath=/var/lib/openvox-ca"},
			wants: []string{"sql_dsn: file:/var/lib/openvox-ca/ca.db"},
		},
		{
			// A mount above the old directory covers it as well as one at it.
			name: "a path under /var/lib/openvox-ca is allowed while a mount above it covers it",
			sets: []string{tls, "config.sql_dsn=file:///var/lib/openvox-ca/ca.db",
				"extraVolumes[0].name=old", "extraVolumes[0].emptyDir.medium=Memory",
				"extraVolumeMounts[0].name=old", "extraVolumeMounts[0].mountPath=/var/lib"},
			wants: []string{"sql_dsn: file:///var/lib/openvox-ca/ca.db"},
		},
		{
			// A mount below the old directory covers the paths under it, and
			// the reject case of the same mount shows it covers nothing else.
			name: "a path under /etc/openvox-ca is allowed while a mount below the old directory covers it",
			sets: []string{tls, "config.crl_chain.file=/etc/openvox-ca/upstream/crls.pem",
				"extraVolumes[0].name=upstream", "extraVolumes[0].emptyDir.medium=Memory",
				"extraVolumeMounts[0].name=upstream", "extraVolumeMounts[0].mountPath=/etc/openvox-ca/upstream"},
			wants: []string{"file: /etc/openvox-ca/upstream/crls.pem"},
		},
		{
			// The chart's own Secret mounts count: kept under the old
			// directory, the paths the chart writes for them are covered.
			name:  "tls.mountPath kept under /etc/openvox-ca covers the paths the chart writes for it",
			sets:  []string{tls, "tls.mountPath=/etc/openvox-ca/tls"},
			wants: []string{"/etc/openvox-ca/tls/tls.crt"},
		},
		{
			name:  "ca.mountPath kept under /etc/openvox-ca covers the paths the chart writes for it",
			sets:  []string{tls, "ca.existingSecret=ca-material", "ca.mountPath=/etc/openvox-ca/ca"},
			wants: []string{"ca_cert_file: /etc/openvox-ca/ca/tls.crt", "ca_key_file: /etc/openvox-ca/ca/tls.key"},
		},
		{
			name:  "caKeyPassphrase.mountPath kept under /etc/openvox-ca covers the path the chart writes for it",
			sets:  []string{tls, "caKeyPassphrase.existingSecret=ca-passphrase", "caKeyPassphrase.mountPath=/etc/openvox-ca/passphrase"},
			wants: []string{"ca_key_passphrase_file: /etc/openvox-ca/passphrase/passphrase"},
		},
		{
			// The old Secret mount kept where it was covers the paths under it.
			name:  "tls.mountPath kept at the old Secret mount covers a path an operator names under it",
			sets:  []string{tls, "tls.mountPath=/run/secrets/openvox-ca-tls", "config.tls_cert_file=/run/secrets/openvox-ca-tls/tls.crt"},
			wants: []string{"tls_cert_file: /run/secrets/openvox-ca-tls/tls.crt"},
		},
		{
			// A neighbouring directory is not the old one, and a path that only
			// contains the old one is somewhere else entirely.
			name:  "a path that only resembles a retired one is not refused",
			sets:  []string{tls, "config.sql_dsn=file:/var/lib/openvox-ca2/ca.db", "extraEnv[0].name=X", "extraEnv[0].value=/srv/var/lib/openvox-ca/x"},
			wants: []string{"sql_dsn: file:/var/lib/openvox-ca2/ca.db"},
		},
		{
			// docs/upgrading.md says the scan does not decode a
			// percent-encoded path; change that sentence if this changes.
			name:  "a percent-encoded retired path is not decoded",
			sets:  []string{tls, "config.sql_dsn=file:/var/lib/openvox%2Dca/ca.db"},
			wants: []string{"sql_dsn: file:/var/lib/openvox%2Dca/ca.db"},
		},
		{
			// With existingConfigMap the chart renders no ConfigMap, so
			// config reaches nothing and a retired path in it is inert.
			name:  "existingConfigMap leaves config out of the retired-path scan",
			sets:  []string{tls, "existingConfigMap=mine", "config.sql_dsn=file:/var/lib/openvox-ca/ca.db"},
			wants: []string{"name: \"mine\""},
		},
		{
			name:  "existingConfigMap leaves extraConfigFiles out of the retired-path scan",
			sets:  []string{tls, "existingConfigMap=mine", "extraConfigFiles.notes\\.txt=see /etc/openvox-ca/autosign.conf"},
			wants: []string{"name: \"mine\""},
		},
		{
			// The same surface under a release name that does not contain the
			// chart's, which every other case cannot reach: fullname takes its
			// <release>-<chart> branch, and the two selector labels differ, so
			// swapping one for the other, or for fullname, shows.
			name:    "the upgrade surface under another release name",
			release: "ca",
			sets:    []string{tls, "persistence.enabled=true"},
			wants: []string{
				"kind: Deployment\nmetadata:\n  name: \"ca-vx-cadno\"\n",
				"kind: Service\nmetadata:\n  name: \"ca-vx-cadno\"\n",
				"kind: PersistentVolumeClaim\nmetadata:\n  name: \"ca-vx-cadno\"\n",
				"  selector:\n    matchLabels:\n      app.kubernetes.io/name: \"vx-cadno\"\n" +
					"      app.kubernetes.io/instance: \"ca\"\n  strategy:\n",
				"persistentVolumeClaim:\n            claimName: \"ca-vx-cadno\"\n",
			},
		},
		{
			name:  "an unset tag resolves to the unsuffixed (distroless) tag of the appVersion",
			sets:  []string{tls, "image.tag=", "image.digest="},
			wants: []string{"image: \"ghcr.io/voxpupuli/vx-cadno:" + defaultTag + "\""},
		},
		{
			name: "an explicit tag is used verbatim, selecting the Alpine variant",
			sets: []string{tls, "image.tag=0.9.0-alpine"},
			// The whole point of the rule: the tag is not rewritten, and the
			// closing quote shows nothing is appended to it.
			wants: []string{"image: \"ghcr.io/voxpupuli/vx-cadno:0.9.0-alpine\""},
		},
		{
			// How an operator pins the default image: an unsuffixed tag stays
			// unsuffixed.
			name:  "an explicit unsuffixed tag is used verbatim, pinning the default image",
			sets:  []string{tls, "image.tag=0.9.0"},
			wants: []string{"image: \"ghcr.io/voxpupuli/vx-cadno:0.9.0\""},
		},
		{
			name:     "a digest wins over a tag",
			sets:     []string{tls, "image.tag=0.9.0", "image.digest=sha256:" + strings.Repeat("a", 64)},
			wants:    []string{"image: \"ghcr.io/voxpupuli/vx-cadno@sha256:" + strings.Repeat("a", 64) + "\""},
			notWants: []string{":0.9.0"},
		},
		{
			// The must-pass twin of the retired-image refusal: a release
			// pinned to a beta1 image under the old name still pulls it.
			name:  "the old image repository with a tag of its own",
			sets:  []string{tls, "image.repository=voxpupuli/openvox-ca", "image.tag=1.0.0-beta1"},
			wants: []string{"image: \"ghcr.io/voxpupuli/openvox-ca:1.0.0-beta1\""},
		},
		{
			// Its digest twin: a digest pins an image that exists wherever
			// it was pushed, so the refusal leaves it alone too.
			name:  "the old image repository with a digest of its own",
			sets:  []string{tls, "image.repository=voxpupuli/openvox-ca", "image.digest=sha256:" + strings.Repeat("b", 64)},
			wants: []string{"image: \"ghcr.io/voxpupuli/openvox-ca@sha256:" + strings.Repeat("b", 64) + "\""},
		},
		{
			// The refusal matches the old name at a path boundary, so
			// another project whose name merely ends the same way renders.
			name:  "a repository that only ends in the old image's name",
			sets:  []string{tls, "image.repository=example/notvoxpupuli/openvox-ca"},
			wants: []string{"image: \"ghcr.io/example/notvoxpupuli/openvox-ca:"},
		},
		{
			name:  "config overrides what the tls block computes",
			sets:  []string{tls, "config.tls_cert=/custom/cert.pem", "config.tls_key=/custom/key.pem"},
			wants: []string{"tls_cert: /custom/cert.pem", "tls_key: /custom/key.pem"},
			// The secret is still mounted; only the paths move.
			notWants: []string{"tls_cert: /run/secrets/vx-cadno-tls/tls.crt"},
		},
		{
			name:     "config.verbosity beats the verbosity value, and no flag outranks either",
			sets:     []string{tls, "verbosity=1", "config.verbosity=2"},
			wants:    []string{"verbosity: 2"},
			notWants: []string{"--verbosity"},
		},
		{
			// The three Secret mount points' defaults, which v1.0.0-beta2
			// moved off the openvox-ca names: both where each Secret is
			// mounted and the path the chart writes for it, since the
			// retired-path refusal treats the old ones as covered while they
			// are the defaults.
			name: "the Secret mounts default to the vx-cadno paths",
			sets: []string{tls, "ca.existingSecret=ca-material", "caKeyPassphrase.existingSecret=ca-passphrase"},
			wants: []string{
				"tls_cert: /run/secrets/vx-cadno-tls/tls.crt",
				"ca_cert_file: /run/secrets/vx-cadno-ca/tls.crt",
				"ca_key_passphrase_file: /run/secrets/vx-cadno-passphrase/passphrase",
				"mountPath: \"/run/secrets/vx-cadno-tls\"",
				"mountPath: \"/run/secrets/vx-cadno-ca\"",
				"mountPath: \"/run/secrets/vx-cadno-passphrase\"",
			},
		},
		{
			name:  "probes follow the server: HTTPS when a certificate is configured",
			sets:  []string{tls},
			wants: []string{"scheme: HTTPS"},
		},
		{
			// The twins of the retired-prefix reject cases: what the startup
			// check itself leaves alone under OPENVOX_CA_ -- a service link, by its
			// name or by its URL value, and the CLI's prefix -- installs.
			name: "old-prefix variables the startup check leaves alone",
			sets: []string{tls,
				"env.OPENVOX_CA_SERVICE_HOST=10.0.0.1",
				"env.OPENVOX_CA_PORT=tcp://10.0.0.1:8140",
				"extraEnv[0].name=OPENVOX_CA_PORT_8140_SCTP_ADDR", "extraEnv[0].value=10.0.0.1",
				"extraEnv[1].name=OPENVOX_CA_CTL_SERVER_URL", "extraEnv[1].value=https://ca:8140",
				"envFrom[0].configMapRef.name=ctl", "envFrom[0].prefix=OPENVOX_CA_CTL_"},
			wants: []string{"OPENVOX_CA_SERVICE_HOST", "OPENVOX_CA_PORT_8140_SCTP_ADDR", "OPENVOX_CA_CTL_SERVER_URL", "prefix: OPENVOX_CA_CTL_"},
		},
		{
			// The twin of the service-links reject case. A Service named
			// openvox-ca, as a release installed by the beta1 chart keeps under
			// nameOverride, so the links are OPENVOX_CA_*, which vx-cadno
			// never reads and skips when it refuses the old prefix.
			name:  "service links when the Service would not set VX_CADNO_PORT",
			sets:  []string{tls, "enableServiceLinks=true", "fullnameOverride=openvox-ca"},
			wants: []string{"enableServiceLinks: true"},
		},
		{
			// A merge-precedence claim, which this repository requires be
			// pinned: an empty string survives the merge rather than falling
			// back to the computed path. ca.certificateOnly is the value for a
			// provider-held key; this is the general rule beneath it, and an
			// operator may still use it for that case.
			name:     "an empty config value clears a path the ca block computed",
			sets:     []string{tls, "ca.existingSecret=ca-material", "config.ca_key_provider=openbao", "config.ca_key_file="},
			wants:    []string{`ca_key_file: ""`, "ca_cert_file: /run/secrets/vx-cadno-ca/tls.crt"},
			notWants: []string{"ca_key_file: /run/secrets/vx-cadno-ca/tls.key"},
		},
		{
			// The default branch, which every ca.existingSecret user takes, and
			// the must-fail twin of the certificateOnly case below. Without it a
			// change that stopped computing the key path would pass every case
			// here: the fixtures that render this branch are only linted,
			// schema-checked and strict-decoded, and none of those needs a key.
			name:  "ca.existingSecret alone sets both the certificate and key paths",
			sets:  []string{tls, "ca.existingSecret=ca-material"},
			wants: []string{"ca_cert_file: /run/secrets/vx-cadno-ca/tls.crt", "ca_key_file: /run/secrets/vx-cadno-ca/tls.key"},
		},
		{
			// The value values.yaml documents for a provider-held key. The
			// Secret is still mounted: only the key path goes, so the notWant
			// is the key name rather than one path, and would also catch a
			// key path computed from ca.keyKey under another mountPath.
			name: "ca.certificateOnly sets the certificate path and no key path",
			sets: []string{tls, "ca.existingSecret=ca-material", "ca.certificateOnly=true", "config.ca_key_provider=openbao"},
			wants: []string{
				"ca_cert_file: /run/secrets/vx-cadno-ca/tls.crt",
				"secretName: \"ca-material\"",
				"mountPath: \"/run/secrets/vx-cadno-ca\"",
			},
			notWants: []string{"ca_key_file"},
		},
		{
			// certificateOnly stops the chart computing a key path; it does not
			// stop the operator naming one, which config still wins for.
			name:     "an explicit config.ca_key_file wins over ca.certificateOnly",
			sets:     []string{tls, "ca.existingSecret=ca-material", "ca.certificateOnly=true", "config.ca_key_file=/custom/ca_key.pem"},
			wants:    []string{"ca_key_file: /custom/ca_key.pem", "ca_cert_file: /run/secrets/vx-cadno-ca/tls.crt"},
			notWants: []string{"ca_key_file: /run/secrets/vx-cadno-ca/tls.key"},
		},
		{
			// It qualifies ca.existingSecret and does nothing on its own: no
			// Secret to mount, so no CA paths at all and the CA bootstraps
			// into cadir as usual. Positive control first: a config that
			// stopped rendering would satisfy the absences on its own.
			name:     "ca.certificateOnly without ca.existingSecret renders no CA material",
			sets:     []string{tls, "ca.certificateOnly=true"},
			wants:    []string{"cadir: /var/lib/vx-cadno\n"},
			notWants: []string{"ca_cert_file", "ca_key_file", "/run/secrets/vx-cadno-ca"},
		},
		{
			name:     "an explicit RollingUpdate is honoured while persistence is on",
			sets:     []string{tls, "strategy.type=RollingUpdate", "persistence.enabled=true"},
			wants:    []string{"type: RollingUpdate"},
			notWants: []string{"type: Recreate"},
		},
		{
			// Recreate exists to protect a ReadWriteOnce cadir. With persistence
			// off the state is external and the serialisation buys only an
			// outage per upgrade.
			name:     "an unset strategy is Recreate while the cadir is a PVC",
			sets:     []string{tls},
			wants:    []string{"type: Recreate"},
			notWants: []string{"type: RollingUpdate"},
		},
		{
			name:     "an unset strategy rolls once the state is external",
			sets:     []string{tls, "persistence.enabled=false"},
			wants:    []string{"type: RollingUpdate", "maxUnavailable: 0", "maxSurge: 1"},
			notWants: []string{"type: Recreate"},
		},
		{
			// #297: the chart's own HA shape. Two replicas spread one per node
			// with DoNotSchedule, rolling with maxSurge 1 and maxUnavailable 0,
			// wedges unless the spread counts only the incoming ReplicaSet.
			name: "a defaulted spread selector counts only the incoming ReplicaSet",
			sets: []string{tls, "persistence.enabled=false", "replicaCount=2", "config.storage_backend=postgres"},
			valuesYAML: `topologySpreadConstraints:
  - maxSkew: 1
    topologyKey: kubernetes.io/hostname
    whenUnsatisfiable: DoNotSchedule
`,
			wants: []string{
				"maxUnavailable: 0", "maxSurge: 1", "whenUnsatisfiable: DoNotSchedule",
				"app.kubernetes.io/name: vx-cadno\n          matchLabelKeys:\n          - pod-template-hash\n",
			},
		},
		{
			name: "the default constraint counts only the incoming ReplicaSet",
			sets: []string{tls},
			wants: []string{
				"matchLabelKeys:\n          - pod-template-hash\n          maxSkew: 1\n          topologyKey: kubernetes.io/hostname\n          whenUnsatisfiable: ScheduleAnyway",
			},
		},
		{
			// Other workloads' pods carry a different pod-template-hash, so the
			// key would silently stop counting every one of them.
			name: "an operator's own spread selector gets no matchLabelKeys",
			sets: []string{tls},
			valuesYAML: `topologySpreadConstraints:
  - maxSkew: 1
    topologyKey: kubernetes.io/hostname
    whenUnsatisfiable: DoNotSchedule
    labelSelector:
      matchLabels:
        app: other
`,
			// Positive control first: a constraint that stopped rendering
			// would satisfy the absence assertion on its own.
			wants:    []string{"app: other"},
			notWants: []string{"matchLabelKeys", "pod-template-hash"},
		},
		{
			name: "a constraint's own matchLabelKeys is kept, even when empty",
			sets: []string{tls},
			valuesYAML: `topologySpreadConstraints:
  - maxSkew: 1
    topologyKey: kubernetes.io/hostname
    whenUnsatisfiable: DoNotSchedule
    matchLabelKeys: []
`,
			wants:    []string{"matchLabelKeys: []"},
			notWants: []string{"pod-template-hash"},
		},
		{
			name:     "an explicit strategy is honoured either way",
			sets:     []string{tls, "strategy.type=Recreate", "persistence.enabled=false"},
			wants:    []string{"type: Recreate"},
			notWants: []string{"type: RollingUpdate"},
		},
		{
			// The Prometheus job must stay distinct per release: two releases of
			// this chart run side by side during a fleet migration, and an alert
			// that cannot tell the old CA from the new one is useless. Leaving
			// jobLabel unset gives the Operator the Service name, which is
			// release-derived. Pointing it at app.kubernetes.io/name would
			// collide them, because that label carries the *chart* name.
			name: "no jobLabel is emitted, so job stays per-release",
			sets: []string{tls, "metrics.enabled=true", "metrics.serviceMonitor.enabled=true"},
			// Positive control first: a ServiceMonitor that stopped rendering
			// altogether would satisfy the absence assertion on its own.
			wants:    []string{"kind: ServiceMonitor", "port: metrics"},
			notWants: []string{"jobLabel:"},
		},
		{
			// The extraEnv scan's unreadable-reference arm: the chart cannot see
			// what a valueFrom resolves to, so it assumes TLS rather than refusing
			// an install that is probably fine.
			name:     "a TLS certificate fed in by valueFrom counts as configured",
			sets:     []string{"extraEnv[0].name=VX_CADNO_TLS_CERT", "extraEnv[0].valueFrom.secretKeyRef.name=tls", "extraEnv[0].valueFrom.secretKeyRef.key=tls.crt", "extraEnv[1].name=VX_CADNO_TLS_KEY", "extraEnv[1].valueFrom.secretKeyRef.name=tls", "extraEnv[1].valueFrom.secretKeyRef.key=tls.key"},
			wants:    []string{"scheme: HTTPS"},
			notWants: []string{"scheme: HTTP\n"},
		},
		{
			// The server ignores an empty VX_CADNO_* variable and keeps what
			// the config file said (applyServerEnv in cmd/vx-cadno/config.go).
			// The chart used to treat one as a deletion and then refuse the
			// install for having no certificate.
			name:     "an empty TLS env var does not unset a configured certificate",
			sets:     []string{tls, "env.VX_CADNO_TLS_CERT=", "env.VX_CADNO_TLS_KEY="},
			wants:    []string{"scheme: HTTPS"},
			notWants: []string{"scheme: HTTP\n"},
		},
		{
			name:     "probes follow the server: HTTP behind a terminating proxy",
			sets:     []string{"config.no_tls_required=true"},
			wants:    []string{"scheme: HTTP\n"},
			notWants: []string{"scheme: HTTPS"},
		},
		{
			name:     "rbac.scope selects the namespaced kinds by default",
			sets:     []string{tls, "kubernetesExport.enabled=true", "kubernetesExport.targets[0].kind=Secret", "kubernetesExport.targets[0].metadata.name=t", "kubernetesExport.targets[0].cert=true"},
			wants:    []string{"kind: Role\n", "kind: RoleBinding\n", "automountServiceAccountToken: true"},
			notWants: []string{"kind: ClusterRole"},
		},
		{
			// The other half of exportRBACRendered, which nothing pinned: both
			// dropping the rbac.create conjunct and making the helper always true
			// left every assertion green. rbac.create: false is the remedy the
			// NOTES warning itself recommends, so an install that took that advice
			// would have had a Role rendered anyway, and the default-ServiceAccount
			// refusal would start firing on installs that create none.
			name: "rbac.create: false renders no export Role at all",
			sets: []string{tls, "kubernetesExport.enabled=true", "kubernetesExport.rbac.create=false",
				"kubernetesExport.targets[0].kind=Secret", "kubernetesExport.targets[0].metadata.name=t",
				"kubernetesExport.targets[0].cert=true"},
			wants:    []string{"kind: Deployment"},
			notWants: []string{"kind: Role\n", "kind: RoleBinding\n", "kind: ClusterRole"},
		},
		{
			// And the export-off baseline, so a helper hardwired to true fails
			// here rather than only in the case above.
			name:     "no export configured renders no Role",
			sets:     []string{tls},
			wants:    []string{"kind: Deployment"},
			notWants: []string{"kind: Role\n", "kind: RoleBinding\n"},
		},
		{
			// The third consumer of the predicate. With no Role rendered there is
			// nothing to bind, so the default-ServiceAccount refusal must stay
			// silent — re-splitting rbac.create off it would refuse this valid
			// install, and the two existing reject cases would not notice.
			name: "no Role means no default-ServiceAccount refusal",
			sets: []string{tls, "kubernetesExport.enabled=true",
				"kubernetesExport.rbac.create=false", "serviceAccount.create=false"},
			wants:    []string{"kind: Deployment"},
			notWants: []string{"kind: Role\n"},
		},
		{
			// A half-written store block, which is the state an operator is in
			// part way through typing it. sprig's dig walks intermediates with
			// an unchecked type assertion, so this used to abort the whole
			// render with an interface-conversion error rather than any message
			// anyone could act on. It must render and leave the refusal to the
			// server, which names the missing store.
			name:       "a serving_cert with an empty store block still renders",
			sets:       []string{"serviceAccount.create=true"},
			valuesYAML: "config:\n  serving_cert:\n    certname: ca.example.com\n    names: [ca.example.com]\n    renew_before: 720h\n    store:\n",
			wants:      []string{"kind: Deployment", "scheme: HTTPS"},
		},
		{
			// One level down from the case above, and the same hazard: `dig`
			// asserts its last argument is a map with no recovery, so a
			// `secret:` holding anything but a map aborted the render with
			// Go's interface-conversion panic. Two callers read it -- the RBAC
			// Secret list and the not-starting NOTE -- so both had to be routed
			// through one guarded helper rather than patched where it showed.
			//
			// Null is the half-typed block. The server names the real problem;
			// the chart's job is to get far enough to let it.
			name:       "a serving_cert whose store.secret is null still renders",
			sets:       []string{"serviceAccount.create=true"},
			valuesYAML: "config:\n  serving_cert:\n    certname: ca.example.com\n    names: [ca.example.com]\n    renew_before: 720h\n    store:\n      secret:\n",
			wants:      []string{"kind: Deployment", "scheme: HTTPS"},
			// The degradation itself, not merely that the render survived.
			// "Not a Secret store" is an RBAC claim: servingCertSecret feeds
			// the Role's resourceNames and the will-NOT-START NOTE, so a
			// regression reading the bare string as a Secret name again would
			// render a Role naming nothing while this case stayed green.
			notWants: []string{"kind: Role\n"},
		},
		{
			// The other shape an operator reaches for: that `secret` takes the
			// name directly. A scalar fails the same type assertion a null
			// does, and must degrade to "not a Secret store" rather than abort.
			name:       "a serving_cert whose store.secret is a bare name still renders",
			sets:       []string{"serviceAccount.create=true"},
			valuesYAML: "config:\n  serving_cert:\n    certname: ca.example.com\n    names: [ca.example.com]\n    renew_before: 720h\n    store:\n      secret: my-serving-cert\n",
			wants:      []string{"kind: Deployment", "scheme: HTTPS"},
			// The degradation itself, not merely that the render survived.
			// "Not a Secret store" is an RBAC claim: servingCertSecret feeds
			// the Role's resourceNames and the will-NOT-START NOTE, so a
			// regression reading the bare string as a Secret name again would
			// render a Role naming nothing while this case stayed green.
			notWants: []string{"kind: Role\n"},
		},
		{
			// extraArgs is the highest-precedence route to a certificate -- a
			// flag beats the config file and the environment both -- and
			// tlsConfigured did not scan it while the serving_cert conflict
			// check did. The two answered differently for one input: the probe
			// went out as HTTP against an HTTPS listener, and the install was
			// refused for having no certificate that the other helper could see.
			name:       "tls_cert supplied only through extraArgs counts as TLS",
			sets:       []string{"serviceAccount.create=true"},
			valuesYAML: "extraArgs:\n  - --tls-cert=/tls/tls.crt\n  - --tls-key=/tls/tls.key\n",
			wants:      []string{"kind: Deployment", "scheme: HTTPS"},
			notWants:   []string{"scheme: HTTP\n"},
		},
		{
			// The must-not-refuse twin for the conflict scan. Every other case
			// around it asserts that a second certificate source IS detected;
			// none asserted that a non-source is not. The server discards an
			// empty VX_CADNO_* variable, and Kubernetes renders a sourceless
			// extraEnv entry as the empty string, so neither supplies a
			// certificate -- but both are the shape the scan looks at, and a
			// scan testing presence rather than a usable value would refuse
			// this install for a second source that is not there.
			//
			// tlsSources guards both already, for the reasons its comment
			// gives. This is the case that fails if either guard is dropped.
			name: "empty and sourceless TLS variables are not a second certificate source",
			sets: []string{
				"serviceAccount.create=true",
				"env.VX_CADNO_TLS_CERT=",
				"extraEnv[0].name=VX_CADNO_TLS_KEY",
			},
			valuesYAML: `
config:
  serving_cert:
    certname: ca.example.com
    names: [ca.example.com]
    renew_before: 720h
    store: {secret: {name: vx-cadno-serving-tls}}
`,
			wants:    []string{"kind: Deployment", "scheme: HTTPS"},
			notWants: []string{"scheme: HTTP\n"},
		},
		{
			// An empty block is still TLS, deliberately: the server refuses it
			// with a message naming the missing store, and a chart that read it
			// as "off" would refuse the install first for having no certificate
			// and hide that. The counterpart to the null-value reject case,
			// which must fall through to the ordinary refusal instead.
			name:       "an empty serving_cert block still counts as TLS",
			sets:       []string{"serviceAccount.create=true"},
			valuesYAML: "config:\n  serving_cert: {}\n",
			wants:      []string{"kind: Deployment", "scheme: HTTPS"},
			notWants:   []string{"scheme: HTTP\n"},
		},
		{
			// The CA's own serving certificate is TLS, and it is the one way to
			// get TLS with neither tls_cert nor tls_key set -- the server
			// refuses that combination. A chart that did not know it would
			// `fail` this install for having no certificate, and would set the
			// probes to HTTP against an HTTPS listener.
			name: "a self-provisioned serving certificate is TLS on its own",
			sets: []string{"serviceAccount.create=true"},
			// The only file-store layout that both installs and starts, which
			// took three goes to get right, so the constraints are worth
			// stating in full:
			//
			//   * under persistence.mountPath, because readOnlyRootFilesystem
			//     defaults to true and that is the one writable path;
			//   * outside the cadir, which the server reserves against every
			//     file store -- and the chart sets cadir TO the mount, so that
			//     has to be narrowed before any file store fits;
			//   * in a directory that already exists, because the store refuses
			//     to create one and an unwritable serving store is fatal. Only
			//     the mount point itself is guaranteed to exist on a fresh
			//     volume, so the pair sits at its root. The cadir may be a
			//     subdirectory because CA.Init creates that one.
			//
			// Version one used /srv: refused at install. Version two moved it
			// under the mount and left cadir alone: rendered, then refused at
			// startup. Version three narrowed cadir but put the pair in a
			// serving/ subdirectory nothing creates: rendered, started, and
			// died on the first write. Each was caught by review rather than
			// here, because these assertions are render-only -- which is the
			// standing limitation of a chart case, not a gap to close.
			valuesYAML: `
config:
  cadir: /var/lib/vx-cadno/ca
  serving_cert:
    certname: ca.example.com
    names: [ca.example.com]
    renew_before: 720h
    store:
      files:
        cert: /var/lib/vx-cadno/tls.crt
        key: /var/lib/vx-cadno/tls.key
`,
			wants: []string{"kind: Deployment", "scheme: HTTPS"},
			// A file store needs no API access at all, which is the systemd
			// shape: no Role, and no token the CA has no use for.
			notWants: []string{
				"kind: Role\n", "scheme: HTTP\n", "automountServiceAccountToken: true",
			},
		},
		{
			// The mixed shape the first version of that NOTE got wrong: it was
			// gated on the combined managedCertSecrets list, so a component's
			// Secret satisfied it and the operator was told the CA would not
			// start when the serving material never touches the API at all.
			name:  "a serving file store with a managed Secret does not claim the CA will not start",
			sets:  []string{"serviceAccount.create=true", "managedCerts.rbac.create=false"},
			notes: true,
			valuesYAML: `
config:
  cadir: /var/lib/vx-cadno/ca
  serving_cert:
    certname: ca.example.com
    names: [ca.example.com]
    renew_before: 720h
    store:
      files: {cert: /var/lib/vx-cadno/tls.crt, key: /var/lib/vx-cadno/tls.key}
  managed_certs:
    - certname: c.example.com
      names: [c]
      renew_before: 720h
      store: {secret: {name: c-tls}}
`,
			notWants: []string{"will NOT START"},
		},
		{
			// The other route to no Role: an operator who manages it themselves.
			// For a managed certificate that is retried-and-green; for the
			// serving certificate the CA does not start, and nothing said so.
			name:  "managedCerts.rbac.create false with a serving Secret warns that the CA will not start",
			sets:  []string{"serviceAccount.create=true", "managedCerts.rbac.create=false"},
			notes: true,
			valuesYAML: `
config:
  serving_cert:
    certname: ca.example.com
    names: [ca.example.com]
    renew_before: 720h
    store:
      secret: {name: vx-cadno-serving-tls}
`,
			wants:    []string{"will NOT START"},
			notWants: []string{"kind: Role\n"},
		},
		{
			// The OTHER route to the same fatal outcome, and the one whose
			// sentence nothing asserted. The case above is rbac.create=false
			// with a readable config; this is rbac.create left true while the
			// chart cannot read the config at all, so it cannot know a
			// serving_cert exists and renders no Role for it.
			//
			// Both branches end with the pod not starting, and they are worth
			// separating because the NOTE has to say different things: there
			// the operator turned the Role off, here the chart never saw the
			// certificate. The managed-certificate half of this same NOTE is
			// retried-and-green, which is exactly the contrast the sentence
			// draws -- so asserting only "no Role was created" would pass with
			// the serving half deleted.
			name:  "an unreadable config warns that a serving Secret stops the pod starting",
			sets:  []string{tls, "existingConfigMap=my-config", "serviceAccount.create=true"},
			notes: true,
			valuesYAML: `
config:
  serving_cert:
    certname: ca.example.com
    names: [ca.example.com]
    renew_before: 720h
    store: {secret: {name: vx-cadno-serving-tls}}
`,
			wants: []string{
				"opposite and worse",
				"the pod never starts at all",
			},
		},
		{
			// The serving Secret's own namespace, which every other case omits
			// -- so `dig "namespace" "" $serving` was always empty and always
			// fell through to the release namespace. Replacing that whole
			// expression with the release namespace rendered identically under
			// the entire suite, while a deployment whose serving Secret lives
			// elsewhere would get its Role in the wrong namespace, be refused
			// by RBAC, and not start at all.
			name: "a serving certificate names its own namespace for the Role",
			sets: []string{"serviceAccount.create=true"},
			valuesYAML: `
config:
  serving_cert:
    certname: ca.example.com
    names: [ca.example.com]
    renew_before: 720h
    store:
      secret: {name: vx-cadno-serving-tls, namespace: ca-tls-ns}
`,
			// Anchored to the Role's own metadata, not to the bare namespace
			// string: the rendered ConfigMap embeds the operator's config.yaml,
			// which contains `namespace: ca-tls-ns` verbatim, so the loose form
			// passed with the namespace expression mutated away entirely.
			wants: []string{
				"  name: \"vx-cadno-managed-certs\"\n  namespace: \"ca-tls-ns\"\n",
				"- vx-cadno-serving-tls",
			},
		},
		{
			// The serving certificate is a second source of Secret targets, and
			// the Role must cover it. Without this the CA is refused by RBAC
			// when it reads or writes the Secret holding the certificate its
			// own listener presents -- which is fatal for that certificate
			// rather than retried on the next pass.
			name: "a serving certificate in a Secret renders the narrowed Role",
			sets: []string{"serviceAccount.create=true"},
			valuesYAML: `
config:
  serving_cert:
    certname: ca.example.com
    names: [ca.example.com]
    renew_before: 720h
    store:
      secret:
        name: vx-cadno-serving-tls
`,
			wants: []string{
				"name: \"vx-cadno-managed-certs\"",
				"- vx-cadno-serving-tls",
				`verbs: ["get", "patch"]`,
				"automountServiceAccountToken: true",
			},
			notWants: []string{"kind: ClusterRole"},
		},
		{
			// Both blocks at once, into one Role in one namespace. They are
			// separate configuration and the same grant, so a render that
			// emitted the Role twice, or dropped one of the two names, would
			// be wrong in a way neither single-block case can see.
			name: "serving_cert and managed_certs share one Role when they share a namespace",
			sets: []string{"serviceAccount.create=true"},
			valuesYAML: `
config:
  serving_cert:
    certname: ca.example.com
    names: [ca.example.com]
    renew_before: 720h
    store:
      secret: {name: vx-cadno-serving-tls}
  managed_certs:
    - certname: puppetserver.example.com
      names: [puppetserver]
      renew_before: 720h
      store:
        secret: {name: puppetserver-tls}
`,
			// Anchored as one contiguous resourceNames list rather than as two
			// separate substrings, which is the stronger claim and the one that
			// matters: both names resolve to the release namespace, so they
			// belong to *one* rule in one Role. Two Roles, or two rules, would
			// satisfy a pair of independent substring assertions.
			wants: []string{
				"    resourceNames:\n      - puppetserver-tls\n      - vx-cadno-serving-tls\n",
			},
		},
		{
			// A managed certificate's Role comes from the configuration, not
			// from values: the entry names its own Secret and namespace,
			// because a component's Secret lives with the component rather
			// than with the CA.
			name: "a managed certificate in a Secret renders a narrowed Role in its own namespace",
			sets: []string{tls, "serviceAccount.create=true"},
			valuesYAML: `
config:
  managed_certs:
    - certname: puppetserver.openvox.svc.cluster.local
      names: [puppetserver]
      renew_before: 720h
      store:
        secret:
          name: puppetserver-tls
          namespace: openvox
`,
			wants: []string{
				// Anchored to the Role's own name: the ConfigMap echoes the
				// valuesYAML above, so a bare namespace line matches there.
				"  name: \"vx-cadno-managed-certs\"\n  namespace: \"openvox\"\n",
				"- puppetserver-tls",
				`verbs: ["get", "patch"]`,
				// The unnarrowable half of the grant, which the export's
				// equivalent rule has pinned since it was written. Without it
				// the create rule could be dropped and the CA would fail to
				// create a Secret that does not exist yet -- the first-install
				// case, and the one nothing else here covers.
				//
				// Anchored through to the next rule, because the substring
				// alone is also satisfied by a create rule that someone has
				// narrowed with resourceNames -- which would render, look
				// right here, and refuse every first install. What must hold
				// is that nothing sits between this verb and the `get`/`patch`
				// rule that follows it.
				"    resources: [\"secrets\"]\n    verbs: [\"create\"]\n  - apiGroups:",
				"automountServiceAccountToken: true",
			},
			// get is what separates this Role from the export's, and it must
			// not have arrived cluster-wide.
			notWants: []string{"kind: ClusterRole"},
		},
		{
			// The commonAnnotations branch of the new Role and RoleBinding,
			// which nothing rendered: no case in this file sets
			// commonAnnotations at all, so both `with` blocks could be deleted
			// and every other managed-certificate case would stay green. An
			// operator who annotates a release for policy or cost attribution
			// expects those annotations on every object the release owns, and
			// RBAC is where an audit tool looks first.
			//
			// Anchored to what follows each annotations block, because the
			// bare annotation is not evidence: commonAnnotations lands on
			// every object the release owns, so asserting the line alone
			// passed with both `with` blocks deleted. That was demonstrated by
			// mutation, not guessed. `rules:` belongs to the Role and
			// `roleRef:` to the RoleBinding, so the pair pins both branches
			// separately without needing an occurrence count this harness does
			// not have.
			name: "commonAnnotations reach the managed-certificate RBAC",
			sets: []string{tls, "serviceAccount.create=true"},
			valuesYAML: `
commonAnnotations:
  example.com/owner: platform
config:
  managed_certs:
    - certname: puppetserver.openvox.svc.cluster.local
      names: [puppetserver]
      renew_before: 720h
      store:
        secret:
          name: puppetserver-tls
          namespace: openvox
`,
			wants: []string{
				"name: \"vx-cadno-managed-certs\"",
				"  annotations:\n    example.com/owner: platform\nrules:",
				"  annotations:\n    example.com/owner: platform\nroleRef:",
			},
		},
		{
			// The systemd shape. A file store talks to nothing, so it must
			// render no Role and mount no token -- a chart that inferred
			// Kubernetes from its own presence would give both.
			name: "a file-store managed certificate needs no Role and no token",
			sets: []string{tls},
			valuesYAML: `
config:
  managed_certs:
    - certname: openvoxview.example.com
      names: [openvoxview.example.com]
      renew_before: 720h
      store:
        files:
          cert: /etc/openvox/ssl/cert.pem
          key: /etc/openvox/ssl/key.pem
`,
			wants:    []string{"kind: Deployment"},
			notWants: []string{"kind: Role\n", "kind: RoleBinding\n", "automountServiceAccountToken: true"},
		},
		{
			// The other half of managedCertRBACRendered. Without this, both
			// dropping the rbac.create conjunct and hardwiring the helper to
			// true leave every assertion above green -- the mistake the
			// export's own history records.
			name: "managedCerts.rbac.create: false renders no Role at all",
			sets: []string{tls, "serviceAccount.create=true", "managedCerts.rbac.create=false"},
			valuesYAML: `
config:
  managed_certs:
    - certname: a.example.com
      names: [a]
      renew_before: 720h
      store: {secret: {name: a-tls, namespace: openvox}}
`,
			// Still needs the token: the CA will talk to the API server whether
			// or not this chart created the Role for it. Asserted rather than
			// only stated -- re-keying needsAPIAccess on managedCertRBACRendered
			// would leave every other assertion here green while the pod lost
			// the projected token and failed to reach the API server with
			// readiness green.
			wants: []string{"kind: Deployment", "automountServiceAccountToken: true"},
			notWants: []string{
				"name: \"vx-cadno-managed-certs\"",
				"kind: Role\n",
			},
		},
		{
			// The third consumer of the predicate. With no Role rendered there
			// is nothing to bind, so the default-ServiceAccount refusal must
			// stay silent -- otherwise this valid install is refused and the
			// reject case below would not notice.
			name: "no managed-certificate Role means no default-ServiceAccount refusal",
			sets: []string{tls, "managedCerts.rbac.create=false", "serviceAccount.create=false"},
			valuesYAML: `
config:
  managed_certs:
    - certname: a.example.com
      names: [a]
      renew_before: 720h
      store: {secret: {name: a-tls, namespace: openvox}}
`,
			wants:    []string{"kind: Deployment"},
			notWants: []string{"name: \"vx-cadno-managed-certs\""},
		},
		{
			// The chart cannot read a config it does not render, so it knows
			// neither that a managed certificate exists nor what its Secret is
			// called. Unlike the export there is no chart-level flag that
			// could tell it the feature is on, so granting get/patch on every
			// Secret in scope on the chance that one exists would be far wider
			// than the export's equivalent. Nothing is rendered, and the notes
			// say what to create by hand.
			name:  "an unreadable config renders no managed-certificate Role, and says so",
			sets:  []string{tls, "existingConfigMap=my-config", "serviceAccount.create=true"},
			notes: true,
			// The entry is what makes this case able to fail. Without it the
			// list is empty, managedCertRBACRendered is false through its
			// emptiness conjunct whatever configFileKnown says, and the
			// notWants holds for a reason unrelated to the guard under test --
			// delete the guard and the case still passes. `config` is merged
			// whatever existingConfigMap says, so the Role would render.
			valuesYAML: `
config:
  managed_certs:
    - certname: a.example.com
      names: [a]
      renew_before: 720h
      store: {secret: {name: a-tls, namespace: openvox}}
`,
			wants: []string{
				// Identifies this NOTE. The route parenthetical below cannot
				// do that alone on this arm: "(existingConfigMap)" also
				// appears in the kubernetes_export NOTE, so a case pinning
				// only that would pass on the wrong NOTE.
				"no Role was created for managed certificates",
				// The remedy has to be a rule split, not one rule carrying
				// create alongside resourceNames -- that combination never
				// authorises a create, so an operator following it lands back
				// in the failure this NOTE is warning about.
				"cannot be narrowed",
				"(existingConfigMap)",
				// The NOTE cannot be gated on the feature being in use --
				// that is the same thing it is reporting it cannot see -- so
				// it fires for every unreadable-config install, and has to
				// tell an operator who does not use the feature how to turn
				// it off. Pinned by the values key alone, which is the part
				// an operator acts on; the sentence around it is prose, and
				// pinning that too failed together with every other pin here
				// on any rewording, with no regression to show for it.
				"managedCerts.rbac.create: false",
			},
			notWants: []string{"name: \"vx-cadno-managed-certs\""},
		},
		{
			// The other route into configFileKnown false, so the NOTE's cause
			// parenthetical is pinned on both arms rather than one.
			name:  "a --config in extraArgs is the other way the config goes unreadable",
			sets:  []string{tls, "extraArgs[0]=--config=/other.yaml", "serviceAccount.create=true"},
			notes: true,
			valuesYAML: `
config:
  managed_certs:
    - certname: a.example.com
      names: [a]
      renew_before: 720h
      store: {secret: {name: a-tls, namespace: openvox}}
`,
			wants: []string{
				// Identifies the NOTE and the route together, where the
				// existingConfigMap arm's parenthetical would not; repeating the
				// header here only meant a rewording of it failed twice. The
				// export NOTE names the same routes, so notWants rules it out.
				"(args, or a --config in",
			},
			notWants: []string{"name: \"vx-cadno-managed-certs\"", "(existingConfigMap)", "the export targets"},
		},
		{
			// Every other render case configures exactly one entry, so the
			// per-namespace narrowing has no witness that can fail: drop the
			// filter in managedCertRules and a single-entry render is
			// byte-identical, while a Role in one namespace would carry
			// another namespace's Secret name and grant get/patch on it.
			//
			// Three entries rather than two: the third shares a namespace with
			// the first, so the openvox Role has to carry both names and the
			// notWants below can only hold because the filter kept b-tls out.
			//
			// What this case still does NOT witness is the `uniq` in
			// managedCertNamespaces: dropping it renders openvox's Role twice,
			// and the two documents are byte-identical, so no substring
			// assertion can tell them apart and applying both is harmless.
			name: "two Secrets in two namespaces render two Roles, each narrowed to its own",
			sets: []string{tls, "serviceAccount.create=true"},
			valuesYAML: `
config:
  managed_certs:
    - certname: a.example.com
      names: [a]
      renew_before: 720h
      store: {secret: {name: a-tls, namespace: openvox}}
    - certname: b.example.com
      names: [b]
      renew_before: 720h
      store: {secret: {name: b-tls}}
    - certname: c.example.com
      names: [c]
      renew_before: 720h
      store: {secret: {name: c-tls, namespace: openvox}}
`,
			wants: []string{
				// The entry that names a namespace, and the one that does not
				// and so resolves to the release namespace.
				// Anchored to the managed-certs object's own name, which took
				// three attempts to get right. Unanchored, "namespace: default"
				// matches the RoleBinding's subject at indent four; anchored
				// only to a line start it matches the ServiceAccount, the
				// ConfigMap and everything else in the release namespace. Both
				// held whether or not the default-namespace resolution ran.
				"  name: \"vx-cadno-managed-certs\"\n  namespace: \"openvox\"\n",
				"  name: \"vx-cadno-managed-certs\"\n  namespace: \"default\"\n",
				"      - a-tls",
				"      - b-tls",
				"      - c-tls",
				// The binding's subject is the CA's own namespace, not the
				// Role's -- a binding that used $ns would be a silent, total
				// RBAC failure in every namespace but one.
				"  - kind: ServiceAccount\n    name: \"vx-cadno\"\n    namespace: \"default\"",
			},
			// The assertion that actually catches a dropped filter. Both names
			// appearing somewhere is true either way -- there are two Roles --
			// so what has to be excluded is the two names appearing in ONE
			// resourceNames list, which is what a Role carrying another
			// namespace's Secret looks like.
			notWants: []string{"      - a-tls\n      - b-tls"},
		},
		{
			// SECURITY: whoever can read the Secret holding OpenVox Server's
			// key can administer this CA, because its certname is listed in
			// puppetServers. That is the intended configuration and not new
			// exposure -- it is what the operator is told, not prevented from
			// doing.
			name:  "an operator installing managed certificates is told those Secrets are admin credentials",
			sets:  []string{tls, "serviceAccount.create=true"},
			notes: true,
			valuesYAML: `
config:
  managed_certs:
    - certname: puppetserver.openvox.svc.cluster.local
      names: [puppetserver]
      renew_before: 720h
      store: {secret: {name: puppetserver-tls, namespace: openvox}}
`,
			wants: []string{"vx-cadno admin credential"},
		},
		{
			// The new apiAccessReason arm. Without a case, removing it makes an
			// install with managed certificates and restricted egress print
			// "(OpenBao Kubernetes auth)" as the reason -- an actively wrong
			// answer, and the drift the neighbouring arm cases exist to catch.
			name: "the egress NOTE names managed certificates as the reason it needs the API",
			sets: []string{tls, "serviceAccount.create=true",
				"networkPolicy.enabled=true", "networkPolicy.egress.enabled=true"},
			notes: true,
			valuesYAML: `
config:
  managed_certs:
    - certname: a.example.com
      names: [a]
      renew_before: 720h
      store: {secret: {name: a-tls, namespace: openvox}}
`,
			wants:    []string{"(managed or serving certificates stored in Secrets)"},
			notWants: []string{"(OpenBao Kubernetes auth)", "(Kubernetes export)"},
		},
		{
			// The same reason reached by the other source. serving_cert is a
			// second block that puts a certificate in a Secret, so the reason
			// the token was mounted has to cover it -- naming only
			// managed_certs would send an operator looking for a block their
			// configuration does not have.
			name: "the egress NOTE covers a serving certificate in a Secret too",
			sets: []string{"serviceAccount.create=true",
				"networkPolicy.enabled=true", "networkPolicy.egress.enabled=true"},
			notes: true,
			valuesYAML: `
config:
  serving_cert:
    certname: ca.example.com
    names: [ca.example.com]
    renew_before: 720h
    store: {secret: {name: vx-cadno-serving-tls}}
`,
			wants:    []string{"(managed or serving certificates stored in Secrets)"},
			notWants: []string{"(OpenBao Kubernetes auth)", "(Kubernetes export)"},
		},
		{
			name:     "rbac.scope: ClusterRole selects the cluster-scoped kinds once allowed",
			sets:     []string{tls, "kubernetesExport.enabled=true", "kubernetesExport.rbac.scope=ClusterRole", "kubernetesExport.rbac.allowClusterWideSecretCreate=true", "kubernetesExport.targets[0].kind=Secret", "kubernetesExport.targets[0].metadata.name=t", "kubernetesExport.targets[0].cert=true"},
			wants:    []string{"kind: ClusterRole\n", "kind: ClusterRoleBinding\n"},
			notWants: []string{"kind: Role\n", "kind: RoleBinding\n"},
		},
		{
			// The cluster-wide-create refusal must stay out of the way when no
			// export Role renders. Keyed on scope alone it would refuse an install
			// that grants nothing, and on kubernetesExport.enabled alone it would
			// refuse one that set rbac.create: false to manage RBAC by hand.
			name:     "rbac.scope: ClusterRole without export renders and grants nothing",
			sets:     []string{tls, "kubernetesExport.rbac.scope=ClusterRole"},
			wants:    []string{"kind: Deployment"},
			notWants: []string{"kind: ClusterRole"},
		},
		{
			name: "rbac.scope: ClusterRole with rbac.create: false renders and grants nothing",
			sets: []string{tls, "kubernetesExport.enabled=true", "kubernetesExport.rbac.scope=ClusterRole",
				"kubernetesExport.rbac.create=false"},
			wants:    []string{"kind: Deployment"},
			notWants: []string{"kind: ClusterRole"},
		},
		{
			// The opt-in allows a ClusterRole; it never asks for one.
			name: "allowClusterWideSecretCreate leaves rbac.scope: Role namespaced",
			sets: []string{tls, "kubernetesExport.enabled=true", "kubernetesExport.rbac.allowClusterWideSecretCreate=true",
				"kubernetesExport.targets[0].kind=Secret", "kubernetesExport.targets[0].metadata.name=t",
				"kubernetesExport.targets[0].cert=true"},
			wants:    []string{"kind: Role\n", "kind: RoleBinding\n"},
			notWants: []string{"kind: ClusterRole"},
		},
		{
			name: "the ServiceAccount token stays unmounted when nothing needs the API",
			sets: []string{tls},
			// Anchored to the pod template: serviceaccount.yaml emits the same
			// key at column 0 unconditionally, so a bare want cannot fail.
			wants:    []string{"serviceAccountName: \"vx-cadno\"\n      automountServiceAccountToken: false"},
			notWants: []string{"serviceAccountName: \"vx-cadno\"\n      automountServiceAccountToken: true"},
		},
		{
			// An unreadable config mounts the token. Asserted against
			// needsAPIAccess's OWN configFullyKnown arm, which is what decides
			// it -- not managedCertsNeedAPI's "unknown" arm, which cannot be
			// reached from here. See the note on managedCertsNeedAPI.
			name:  "an unreadable config mounts the token, because a Secret store may exist",
			sets:  []string{tls, "existingConfigMap=my-config"},
			wants: []string{"serviceAccountName: \"vx-cadno\"\n      automountServiceAccountToken: true"},
		},
		{
			name:  "OpenBao Kubernetes auth mounts the token too",
			sets:  []string{tls, "config.ca_key_provider=openbao", "config.openbao.auth_method=kubernetes"},
			wants: []string{"serviceAccountName: \"vx-cadno\"\n      automountServiceAccountToken: true"},
		},
		{
			name: "export targets set through config alone still mount the token",
			// The server enables export whenever targets are present, whatever
			// kubernetesExport.enabled says, so the token decision has to read
			// the merged config rather than the chart's own flag.
			sets:  []string{tls, "config.kubernetes_export.targets[0].kind=Secret", "config.kubernetes_export.targets[0].metadata.name=trust", "config.kubernetes_export.targets[0].cert=true"},
			wants: []string{"serviceAccountName: \"vx-cadno\"\n      automountServiceAccountToken: true"},
		},
		{
			name: "a config the chart cannot read mounts the token conservatively",
			// Same uncertainty the probes resolve towards HTTPS: a spare token
			// costs nothing, a missing one fails the export or the key provider
			// while readiness stays green.
			sets:  []string{"existingConfigMap=mine"},
			wants: []string{"serviceAccountName: \"vx-cadno\"\n      automountServiceAccountToken: true"},
		},
		{
			name: "a config change rolls the pods",
			// Asserting the annotation exists would pass on a constant, which
			// would roll nothing. Assert instead that a different config does
			// not produce the checksum this one does.
			sets:     []string{tls},
			wants:    []string{"checksum/config: "},
			notWants: []string{otherChecksum},
		},
		{
			name: "the CA's key material is mounted read-only to the container user alone",
			// 0600 plus the pod's fsGroup. A refactor that dropped defaultMode
			// would loosen permissions on the CA private key, its passphrase
			// and the server TLS key while passing lint and kubeconform, which
			// accept any mode or none.
			//
			// Each want pins secretName and defaultMode as one contiguous
			// string: anchoring on the explanatory comment instead would pass
			// with the mode deleted, which is exactly the refactor this case
			// exists to catch.
			sets: []string{tls, "ca.existingSecret=ca-material", "caKeyPassphrase.existingSecret=ca-passphrase"},
			wants: []string{
				"secretName: \"vx-cadno-tls\"\n            defaultMode: 0600",
				"secretName: \"ca-material\"\n            defaultMode: 0600",
				"secretName: \"ca-passphrase\"\n            defaultMode: 0600",
			},
		},
		{
			name: "a loopback listen address is exempt from the TLS precondition",
			// The other side of the guard: 127.0.0.0/8 and localhost are the
			// only spellings that both satisfy the server's isLoopback and
			// produce a parseable listen address, and this is the sidecar-only
			// deployment the failure message offers as a remedy.
			sets:     []string{"listen.host=127.0.0.1"},
			wants:    []string{"kind: Deployment", "scheme: HTTP\n"},
			notWants: []string{"scheme: HTTPS"},
		},
		{
			name:  "localhost is exempt too",
			sets:  []string{"listen.host=localhost"},
			wants: []string{"kind: Deployment"},
		},
		{
			name: "a certificate supplied through env satisfies the precondition",
			// Environment variables outrank the config file, so this is a
			// documented remedy; the helper has to notice it or the install is
			// refused and the probes pick the wrong scheme.
			sets:     []string{"env.VX_CADNO_TLS_CERT=/run/tls/tls.crt", "env.VX_CADNO_TLS_KEY=/run/tls/tls.key"},
			wants:    []string{"kind: Deployment", "scheme: HTTPS"},
			notWants: []string{"scheme: HTTP\n"},
		},
		{
			name:     "a certificate supplied through extraEnv satisfies it as well",
			sets:     []string{"extraEnv[0].name=VX_CADNO_TLS_CERT", "extraEnv[0].value=/run/tls/tls.crt", "extraEnv[1].name=VX_CADNO_TLS_KEY", "extraEnv[1].value=/run/tls/tls.key"},
			wants:    []string{"kind: Deployment", "scheme: HTTPS"},
			notWants: []string{"scheme: HTTP\n"},
		},
		{
			name: "an explicit probe scheme survives the computed default",
			// TLS is configured, so the chart would choose HTTPS; the liveness
			// probe overrides it and the other two must still default.
			sets:  []string{tls, "livenessProbe.httpGet.scheme=HTTP"},
			wants: []string{"scheme: HTTP\n", "scheme: HTTPS"},
		},
		{
			name: "an ingress routed to the metrics port names it",
			// The accepted half of the backendPort guard. Ingress references
			// the Service port by name...
			sets:  []string{tls, "metrics.enabled=true", "ingress.enabled=true", "ingress.backendPort=metrics"},
			wants: []string{"port:\n                  name: \"metrics\""},
		},
		{
			name: "a TLSRoute routed to the metrics port numbers it",
			// ...while a Gateway API backendRef takes the number, which is the
			// asymmetry vx-cadno.routeBackendName/routeBackendPort exist for.
			//
			// Anchored to the backendRef's own nesting: a bare "port: 9140"
			// also matches the Service's metrics port, so it would pass even if
			// the route had regressed to the https port.
			sets: []string{tls, "metrics.enabled=true", "gateway.tlsRoute.enabled=true", "gateway.tlsRoute.backendPort=metrics"},
			wants: []string{
				"- backendRefs:\n        - name: \"vx-cadno\"\n          port: 9140",
			},
		},
		{
			name: "a TLSRoute left on the default backendPort numbers the https port",
			// The other selection, so the pair prove routeBackendPort chooses
			// rather than that either number appears somewhere.
			sets: []string{tls, "metrics.enabled=true", "gateway.tlsRoute.enabled=true"},
			wants: []string{
				"- backendRefs:\n        - name: \"vx-cadno\"\n          port: 443",
			},
		},
		{
			name:  "NOTES warns when every CSR is signed unreviewed",
			notes: true,
			// The positive control that makes the suppression case below mean
			// something.
			sets:  []string{tls, "autosign.mode=true"},
			wants: []string{"signed without review"},
		},
		{
			name:  "NOTES warns that an HTTPRoute stops mTLS authenticating",
			notes: true,
			sets:  []string{tls, "gateway.httpRoute.enabled=true"},
			wants: []string{"stops authenticating"},
		},
		{
			name:  "NOTES warns when no TLS certificate is configured",
			notes: true,
			sets:  []string{"config.no_tls_required=true"},
			// Single-line fragments only: the notes probe indents the rendered
			// body, so a want spanning a line break would never match.
			wants: []string{"no server TLS certificate is configured"},
		},
		{
			name:  "NOTES warns when export RBAC cannot be narrowed",
			notes: true,
			sets:  []string{"existingConfigMap=mine", "kubernetesExport.enabled=true"},
			// The scope word carries the meaning: inverting the conditional would
			// understate a cluster-wide grant as namespace-wide, and "patch on
			// every" alone is common to both branches.
			wants: []string{"namespace-wide patch on every"},
		},
		{
			// exportTargetNames now returns "unknown" on all three routes, so the
			// disclosure had to stop naming existingConfigMap as the cause and
			// offering a remedy — moving targets into kubernetesExport.targets —
			// that cannot work while the config stays unreadable.
			name:  "NOTES names the right cause when the config is unreadable another way",
			notes: true,
			sets:  []string{tls, "kubernetesExport.enabled=true", "extraArgs[0]=--config=/other.yaml"},
			wants: []string{"the export targets (args, or a --config in extraArgs)", "will not help"},
		},
		{
			name:  "NOTES names the cluster-wide scope when that is what was created",
			notes: true,
			sets: []string{"existingConfigMap=mine", "kubernetesExport.enabled=true",
				"kubernetesExport.rbac.scope=ClusterRole", "kubernetesExport.rbac.allowClusterWideSecretCreate=true"},
			wants: []string{"cluster-wide patch on every"},
		},
		{
			// allowClusterWideSecretCreate lets the ClusterRole render; it does
			// not make the grant any narrower, so the install still says what it
			// holds. Named targets, so the unnarrowed-patch warning above is not
			// what matches.
			name:  "NOTES warns about cluster-wide Secret create once allowed",
			notes: true,
			sets: []string{tls, "kubernetesExport.enabled=true", "kubernetesExport.rbac.scope=ClusterRole",
				"kubernetesExport.rbac.allowClusterWideSecretCreate=true", "kubernetesExport.targets[0].kind=Secret",
				"kubernetesExport.targets[0].metadata.name=t", "kubernetesExport.targets[0].cert=true"},
			wants: []string{"created as a ClusterRole", "mint a token for any ServiceAccount in the cluster"},
		},
		{
			// allowClusterWideSecretCreate is set as well, because it has no effect
			// under Role: keying the warning on the opt-in instead of the scope
			// would announce a ClusterRole here that was never created.
			name:  "NOTES says nothing about cluster-wide create under rbac.scope: Role",
			notes: true,
			sets: []string{tls, "kubernetesExport.enabled=true", "kubernetesExport.rbac.allowClusterWideSecretCreate=true",
				"kubernetesExport.targets[0].kind=Secret", "kubernetesExport.targets[0].metadata.name=t",
				"kubernetesExport.targets[0].cert=true"},
			wants:    []string{"has been deployed"},
			notWants: []string{"created as a ClusterRole"},
		},
		{
			// The warning's other conjunct. Keyed on scope alone it would announce
			// a ClusterRole that rbac.create: false never rendered — and nothing
			// refuses this install, so the NOTES would be all the operator sees.
			name:  "NOTES says nothing about cluster-wide create when no Role was created",
			notes: true,
			sets: []string{tls, "kubernetesExport.enabled=true", "kubernetesExport.rbac.scope=ClusterRole",
				"kubernetesExport.rbac.create=false"},
			wants:    []string{"has been deployed"},
			notWants: []string{"created as a ClusterRole"},
		},
		{
			name:     "NOTES says nothing about cluster-wide create when export is off",
			notes:    true,
			sets:     []string{tls, "kubernetesExport.rbac.scope=ClusterRole"},
			wants:    []string{"has been deployed"},
			notWants: []string{"created as a ClusterRole"},
		},
		{
			// rbac.create off means no Role, so there is nothing to disclose. The
			// conjunct is pinned at rbac.yaml; this pins it at the disclosure,
			// where re-splitting it would announce a grant that was never created.
			name:  "NOTES discloses nothing when no Role was created",
			notes: true,
			sets: []string{"existingConfigMap=mine", "kubernetesExport.enabled=true",
				"kubernetesExport.rbac.create=false"},
			notWants: []string{"patch on every"},
		},
		{
			// The same disclosure by the config route. This warning is the
			// compensating control that makes an unnarrowable patch grant
			// acceptable — rbac.yaml emits it "visibly" — so gating it on the
			// chart's flag while the Role rendered on exportConfigured left the
			// grant in place with nothing telling the operator.
			name:  "NOTES warns about an unnarrowable grant by the config route too",
			notes: true,
			sets: []string{"existingConfigMap=mine",
				"config.kubernetes_export.targets[0].kind=Secret",
				"config.kubernetes_export.targets[0].metadata.name=ca-bundle"},
			wants: []string{"patch on every"},
		},
		{
			// And the cluster-wide warning by the same route, for the same
			// reason: keyed on the chart's flag, it would stay silent about a
			// ClusterRole the config route rendered.
			name:  "NOTES warns about cluster-wide Secret create by the config route too",
			notes: true,
			sets: []string{tls, "kubernetesExport.rbac.scope=ClusterRole",
				"kubernetesExport.rbac.allowClusterWideSecretCreate=true",
				"config.kubernetes_export.targets[0].kind=Secret",
				"config.kubernetes_export.targets[0].metadata.name=ca-bundle"},
			wants: []string{"created as a ClusterRole"},
		},
		{
			name:  "NOTES warns that an ephemeral cadir throws the CA away",
			notes: true,
			// The most consequential of the nine warnings: the filesystem
			// backend's private key living in an emptyDir.
			sets:  []string{tls, "persistence.enabled=false"},
			wants: []string{"regenerated from scratch"},
		},
		{
			name:  "NOTES warns that the metrics exporter is unrestricted",
			notes: true,
			sets:  []string{tls, "metrics.enabled=true"},
			wants: []string{"leaf-certificate series carry node hostnames"},
		},
		{
			// Every string the chart interpolates into a manifest is quoted, so
			// a value YAML 1.1 reads as another type stays a string: Kubernetes
			// decodes manifests with that schema, where on, yes and true are
			// booleans and a leading zero makes an octal integer. Unquoted,
			// each of these renders a manifest the API server refuses, or a
			// label that matches nothing.
			//
			// The values reach every template except extra-objects.yaml, which
			// renders the operator's own manifests, with rbac.yaml at its Role
			// scope. The notWants refuse an unquoted rendering of any of them
			// anywhere, which is what pins every site a sentinel reaches rather
			// than one of each: against the templates before quoting, this
			// render held 45. Sentinels cover the names and free-form strings;
			// fields held to an enum, a path or a duration are quoted as well
			// but carry none here, since nothing they accept is retyped. A new
			// interpolated free-form value owes a sentinel in this case, which
			// AGENTS.md says too.
			name: "interpolated strings are quoted so YAML cannot retype them",
			valuesYAML: `
fullnameOverride: "0123"
nameOverride: "0133"
namespaceOverride: "0124"
priorityClassName: "0128"
runtimeClassName: "0129"
schedulerName: "0130"
env:
  "on": "1"
tls:
  existingSecret: "0126"
config:
  storage_backend: postgres
  managed_certs:
    - certname: a.example.com
      names: [a]
      renew_before: 720h
      store: {secret: {name: a-tls, namespace: "0125"}}
autoscaling:
  enabled: true
podDisruptionBudget:
  enabled: true
metrics:
  enabled: true
  serviceMonitor:
    enabled: true
    namespace: "0127"
    jobLabel: "0131"
networkPolicy:
  enabled: true
  metricsNamespaces: ["yes"]
kubernetesExport:
  enabled: true
  targets:
    - kind: Secret
      metadata: {name: trust}
      cert: true
ingress:
  enabled: true
  className: "true"
  hosts:
    - host: ca.example.com
      paths:
        - path: /
gateway:
  tlsRoute:
    enabled: true
  httpRoute:
    enabled: true
`,
			wants: []string{
				"  name: \"0123\"\n",
				"  namespace: \"0124\"\n",
				"  namespace: \"0125\"\n",
				"secretName: \"0126\"\n",
				"  namespace: \"0127\"\n",
				"priorityClassName: \"0128\"\n",
				"runtimeClassName: \"0129\"\n",
				"schedulerName: \"0130\"\n",
				"jobLabel: \"0131\"\n",
				"app.kubernetes.io/name: \"0133\"\n",
				"      - \"0124\"\n",
				"- name: \"on\"\n",
				"kubernetes.io/metadata.name: \"yes\"\n",
				"ingressClassName: \"true\"\n",
				"app.kubernetes.io/instance: \"vx-cadno\"\n",
				"- path: \"/\"\n",
			},
			// Numeric sentinels only: on, yes and true each have a single
			// site, pinned above, while ": true" also matches every real
			// boolean in the render.
			notWants: []string{": 0123\n", ": 0124\n", ": 0125\n", ": 0126\n", ": 0127\n", "- 0124\n",
				": 0128\n", ": 0129\n", ": 0130\n", ": 0131\n", ": 0133\n"},
		},
		{
			// A DNS rule with no `to:` admits port 53 to every destination,
			// which made DNS a way out of the cluster. The peer is asserted
			// with the ports above it, so a `to:` landing on another rule
			// does not satisfy it.
			name:  "restricted egress sends DNS only to kube-dns by default",
			sets:  []string{tls, "networkPolicy.enabled=true", "networkPolicy.egress.enabled=true"},
			wants: []string{"protocol: TCP\n      to:\n        - namespaceSelector:\n            matchLabels:\n              kubernetes.io/metadata.name: kube-system\n          podSelector:\n            matchLabels:\n              k8s-app: kube-dns\n"},
		},
		{
			// The override replaces the default rather than merging with it:
			// a cluster whose resolver is a node-local cache must not keep a
			// kube-dns peer it does not use.
			name: "egress.dns.to replaces the kube-dns peer",
			sets: []string{tls, "networkPolicy.enabled=true", "networkPolicy.egress.enabled=true",
				"networkPolicy.egress.dns.to[0].ipBlock.cidr=169.254.20.10/32"},
			wants:    []string{"protocol: TCP\n      to:\n        - ipBlock:\n            cidr: 169.254.20.10/32\n"},
			notWants: []string{"k8s-app: kube-dns"},
		},
		{
			// Peers are templated like egress.rules, so one can name the
			// release's own namespace.
			name: "egress.dns.to is templated",
			sets: []string{tls, "networkPolicy.enabled=true", "networkPolicy.egress.enabled=true"},
			valuesYAML: `
networkPolicy:
  egress:
    dns:
      to:
        - namespaceSelector:
            matchLabels:
              kubernetes.io/metadata.name: "{{ .Release.Namespace }}-dns"
`,
			// toYaml single-quotes the string because of its braces, and tpl
			// leaves the quotes.
			wants: []string{"kubernetes.io/metadata.name: 'default-dns'"},
		},
		{
			// An empty list is the opt-out, by the maintainer's decision, and means
			// what an empty `to:` means to Kubernetes, every destination. The
			// rule must keep its ports; only the peer goes.
			name: "an empty egress.dns.to allows DNS to any destination",
			sets: []string{tls, "networkPolicy.enabled=true", "networkPolicy.egress.enabled=true"},
			valuesYAML: `
networkPolicy:
  egress:
    dns:
      to: []
`,
			wants:    []string{"- ports:\n        - port: 53\n          protocol: UDP\n        - port: 53\n          protocol: TCP\n"},
			notWants: []string{"protocol: TCP\n      to:", "k8s-app: kube-dns"},
		},
		{
			// A null deletes the default from the merged values, and reaches
			// the template as no key at all. It means the same as an empty
			// list, and must not abort the render on a nil map.
			name: "a null egress.dns allows DNS to any destination too",
			sets: []string{tls, "networkPolicy.enabled=true", "networkPolicy.egress.enabled=true"},
			valuesYAML: `
networkPolicy:
  egress:
    dns: null
`,
			wants:    []string{"- port: 53\n          protocol: TCP\n"},
			notWants: []string{"protocol: TCP\n      to:", "k8s-app: kube-dns"},
		},
		{
			name:  "NOTES warns that restricted egress may not reach the API server",
			notes: true,
			// The second consumer of needsAPIAccess, and the one no case
			// covered. With export configured through config alone the reason
			// the note gives must not claim OpenBao.
			sets: []string{tls, "networkPolicy.enabled=true", "networkPolicy.egress.enabled=true",
				"config.kubernetes_export.targets[0].kind=Secret", "config.kubernetes_export.targets[0].metadata.name=trust", "config.kubernetes_export.targets[0].cert=true"},
			// The export reason is the regression anchor: this route printed no
			// reason at all before apiAccessReason existed.
			wants:    []string{"egress is restricted", "(Kubernetes export)"},
			notWants: []string{"(OpenBao Kubernetes auth)"},
		},
		{
			name:  "the egress NOTE names Kubernetes export when that is the reason",
			notes: true,
			// The notWants above is only meaningful if the arms it excludes can
			// actually fire; these two prove each one does.
			sets: []string{tls, "networkPolicy.enabled=true", "networkPolicy.egress.enabled=true",
				"kubernetesExport.enabled=true", "kubernetesExport.targets[0].kind=Secret",
				"kubernetesExport.targets[0].metadata.name=trust", "kubernetesExport.targets[0].cert=true"},
			wants:    []string{"(Kubernetes export)"},
			notWants: []string{"(OpenBao Kubernetes auth)"},
		},
		{
			name:  "the egress NOTE names OpenBao when that is the reason",
			notes: true,
			sets: []string{tls, "networkPolicy.enabled=true", "networkPolicy.egress.enabled=true",
				"config.ca_key_provider=openbao", "config.openbao.auth_method=kubernetes"},
			wants:    []string{"(OpenBao Kubernetes auth)"},
			notWants: []string{"(Kubernetes export)"},
		},
		{
			name: "an OpenBao auth method supplied through env still mounts the token",
			// The chart can read env and extraEnv, so unlike args/envFrom this
			// is not an uncertainty case — it must be detected outright, the way
			// tlsConfigured detects VX_CADNO_TLS_CERT there.
			sets:  []string{tls, "config.ca_key_provider=openbao", "env.VX_CADNO_OPENBAO_AUTH_METHOD=kubernetes"},
			wants: []string{"serviceAccountName: \"vx-cadno\"\n      automountServiceAccountToken: true"},
		},
		{
			name:     "a non-Kubernetes auth method through env does not",
			sets:     []string{tls, "config.ca_key_provider=openbao", "env.VX_CADNO_OPENBAO_AUTH_METHOD=approle"},
			wants:    []string{"serviceAccountName: \"vx-cadno\"\n      automountServiceAccountToken: false"},
			notWants: []string{"serviceAccountName: \"vx-cadno\"\n      automountServiceAccountToken: true"},
		},
		{
			name: "an auth method supplied through extraEnv with a readable value mounts the token",
			// The readable arm of the extraEnv scan, distinct from the valueFrom
			// arm below: only that one is reached by `not .value`.
			sets: []string{tls, "config.ca_key_provider=openbao",
				"extraEnv[0].name=VX_CADNO_OPENBAO_AUTH_METHOD", "extraEnv[0].value=kubernetes"},
			wants: []string{"serviceAccountName: \"vx-cadno\"\n      automountServiceAccountToken: true"},
		},
		{
			name: "a non-Kubernetes auth method through extraEnv does not",
			sets: []string{tls, "config.ca_key_provider=openbao",
				"extraEnv[0].name=VX_CADNO_OPENBAO_AUTH_METHOD", "extraEnv[0].value=approle"},
			wants: []string{"serviceAccountName: \"vx-cadno\"\n      automountServiceAccountToken: false"},
		},
		{
			// A subcommand run by hand with `kubectl exec` gets no --config.
			// The default configMount is the binaries' own default path, but
			// any other, the retired /etc/openvox-ca a beta1 release may keep
			// included, would leave it reading the image's file or refusing.
			// The variable is what points it at the chart's file.
			name:  "everything run in the container is told the chart's config file",
			sets:  []string{tls},
			wants: []string{"env:\n            - name: \"VX_CADNO_CONFIG\"\n              value: \"/etc/vx-cadno/config.yaml\""},
		},
		{
			name:  "the config file it names follows configMount",
			sets:  []string{tls, "configMount=/srv/conf/"},
			wants: []string{"- name: \"VX_CADNO_CONFIG\"\n              value: \"/srv/conf/config.yaml\""},
		},
		{
			// Kubernetes keeps one of two same-named entries and server-side
			// apply refuses them, so the operator's must replace the chart's.
			name:     "an operator's VX_CADNO_CONFIG in env replaces the chart's",
			sets:     []string{tls, "env.VX_CADNO_CONFIG=/srv/own.yaml"},
			wants:    []string{"- name: \"VX_CADNO_CONFIG\"\n              value: \"/srv/own.yaml\""},
			notWants: []string{"value: \"/etc/vx-cadno/config.yaml\""},
		},
		{
			name:     "an operator's VX_CADNO_CONFIG in extraEnv replaces the chart's",
			sets:     []string{tls, "extraEnv[0].name=VX_CADNO_CONFIG", "extraEnv[0].value=/srv/own.yaml"},
			wants:    []string{"- name: VX_CADNO_CONFIG\n              value: /srv/own.yaml"},
			notWants: []string{"name: \"VX_CADNO_CONFIG\""},
		},
		{
			// The server reads the operator's file here, so naming the
			// chart's to a subcommand would give it another configuration.
			// Left unset, a subcommand refuses as it would anywhere else.
			name:     "a --config in extraArgs leaves VX_CADNO_CONFIG unset",
			sets:     []string{tls, "extraArgs[0]=--config=/srv/site.yaml"},
			wants:    []string{"- --config=/srv/site.yaml"},
			notWants: []string{"name: \"VX_CADNO_CONFIG\""},
		},
		{
			name:     "a bare --config in extraArgs leaves VX_CADNO_CONFIG unset",
			sets:     []string{tls, "extraArgs[0]=--config", "extraArgs[1]=/srv/site.yaml"},
			wants:    []string{"- --config\n            - /srv/site.yaml"},
			notWants: []string{"name: \"VX_CADNO_CONFIG\""},
		},
		{
			name:     "args leaves VX_CADNO_CONFIG unset",
			sets:     []string{tls, "args[0]=--config=/srv/site.yaml"},
			wants:    []string{"- --config=/srv/site.yaml"},
			notWants: []string{"name: \"VX_CADNO_CONFIG\""},
		},
		{
			// The must-fail twin: somebody else's file, at the chart's path
			// and named by the chart's --config, is still the server's.
			name:  "existingConfigMap still sets VX_CADNO_CONFIG",
			sets:  []string{tls, "existingConfigMap=site-config"},
			wants: []string{"- name: \"VX_CADNO_CONFIG\"\n              value: \"/etc/vx-cadno/config.yaml\""},
		},
		{
			name: "an auth method passed through extraArgs mounts the token",
			// extraArgs is appended to the argv the chart builds, so unlike
			// `args` the chart can read it — and the flag outranks both the
			// config file and the environment.
			sets: []string{tls, "config.ca_key_provider=openbao", "extraArgs[0]=--openbao-auth-method=kubernetes"},
			// The argv want is the premise the scan rests on: were the extraArgs
			// block dropped from the deployment, the token line alone would still
			// render, and the chart would be deciding from a flag the container
			// never receives.
			wants: []string{"serviceAccountName: \"vx-cadno\"\n      automountServiceAccountToken: true",
				"- --openbao-auth-method=kubernetes"},
		},
		{
			name:  "a non-Kubernetes auth method through extraArgs does not",
			sets:  []string{tls, "config.ca_key_provider=openbao", "extraArgs[0]=--openbao-auth-method=approle"},
			wants: []string{"serviceAccountName: \"vx-cadno\"\n      automountServiceAccountToken: false"},
		},
		{
			name: "a bare auth-method flag in extraArgs mounts the token",
			// The separated spelling leaves the value in the next element, which
			// the chart does not reassemble — so it fails open. Written as a
			// prefix match instead, this would swallow the `=approle` case above
			// and mount a token that case asserts stays unmounted.
			sets: []string{tls, "config.ca_key_provider=openbao",
				"extraArgs[0]=--openbao-auth-method", "extraArgs[1]=kubernetes"},
			wants: []string{"serviceAccountName: \"vx-cadno\"\n      automountServiceAccountToken: true"},
		},
		{
			name: "a --config in extraArgs makes the whole configuration unknown",
			// The chart renders its own --config and appends extraArgs after it,
			// and --config is a plain StringVar, so the second one wins and the
			// server reads a file the chart never saw. Judging the token from the
			// chart's own config there would withhold it from a pod whose real
			// config configures export or Kubernetes auth.
			sets:  []string{tls, "extraArgs[0]=--config=/mnt/other/config.yaml"},
			wants: []string{"serviceAccountName: \"vx-cadno\"\n      automountServiceAccountToken: true"},
		},
		{
			name:  "the separated --config spelling counts too",
			sets:  []string{tls, "extraArgs[0]=--config", "extraArgs[1]=/mnt/other/config.yaml"},
			wants: []string{"serviceAccountName: \"vx-cadno\"\n      automountServiceAccountToken: true"},
		},
		{
			name: "export configured only through config still gets a Role",
			// Gating RBAC on kubernetesExport.enabled alone left this route with a
			// mounted token, a NOTE naming export, and no Role — the exporter
			// refused by RBAC while readiness stayed green.
			sets: []string{tls, "config.kubernetes_export.targets[0].kind=Secret",
				"config.kubernetes_export.targets[0].metadata.name=ca-bundle"},
			wants: []string{"kind: Role", "verbs: [\"patch\"]\n    resourceNames:\n      - ca-bundle"},
		},
		{
			name: "an empty env value does not erase the auth method the config set",
			// The server ignores an empty variable, so the chart must too; an
			// unguarded assignment here would withhold the token from a
			// correctly configured pod.
			sets: []string{tls, "config.ca_key_provider=openbao", "config.openbao.auth_method=kubernetes",
				"env.VX_CADNO_OPENBAO_AUTH_METHOD="},
			wants: []string{"serviceAccountName: \"vx-cadno\"\n      automountServiceAccountToken: true"},
		},
		{
			name:  "the egress NOTE names export even when the wider config is unknown",
			notes: true,
			// kubernetesExport.enabled stays readable under existingConfigMap, so
			// suppressing the reason there would lose one the chart does have.
			sets: []string{"existingConfigMap=mine", "kubernetesExport.enabled=true",
				"networkPolicy.enabled=true", "networkPolicy.egress.enabled=true"},
			wants: []string{"(Kubernetes export)"},
		},
		{
			name:  "an unreadable config alone names no reason at all",
			notes: true,
			// needsAPIAccess answers true for existingConfigMap by construction,
			// so without the fully-known guard the reason would reach the OpenBao
			// arm and invent a cause the chart cannot actually see. Empty means
			// only that no reason is visible.
			sets: []string{"existingConfigMap=mine", "networkPolicy.enabled=true",
				"networkPolicy.egress.enabled=true"},
			wants:    []string{"egress is restricted"},
			notWants: []string{"(OpenBao Kubernetes auth)", "(Kubernetes export)"},
		},
		{
			name: "an auth method fed from a Secret mounts the token, since the chart cannot read it",
			sets: []string{tls, "config.ca_key_provider=openbao",
				"extraEnv[0].name=VX_CADNO_OPENBAO_AUTH_METHOD",
				"extraEnv[0].valueFrom.secretKeyRef.name=openbao", "extraEnv[0].valueFrom.secretKeyRef.key=method"},
			wants: []string{"serviceAccountName: \"vx-cadno\"\n      automountServiceAccountToken: true"},
		},
		{
			name: "a lowercase export target kind passes through as written",
			// The schema accepts either case because the server matches the
			// kind case-insensitively; the chart's job is to hand it over
			// untouched rather than normalise it.
			sets:  []string{tls, "kubernetesExport.enabled=true", "kubernetesExport.targets[0].kind=secret", "kubernetesExport.targets[0].metadata.name=trust", "kubernetesExport.targets[0].cert=true"},
			wants: []string{"kind: secret"},
		},
		{
			// The reserved names are conditional, because configMapData only
			// emits puppet-server when puppetServers is set. Supplying the allow
			// list by hand and pointing config at it is a working configuration
			// that a fixed list of names refused — and the remedy that error
			// offered, existingConfigMap, is a worse posture than what it blocked.
			name: "a puppet-server file supplied by hand renders when the chart emits none",
			valuesYAML: "tls:\n  existingSecret: s\nconfig:\n  puppet_server_file: /etc/vx-cadno/puppet-server\n" +
				"extraConfigFiles:\n  puppet-server: |\n    compiler.example.com\n",
			// Quoted, because configMapData quotes every extraConfigFiles key so a
			// hostile one cannot contribute YAML structure. Same parsed key.
			wants: []string{"\"puppet-server\": |", "compiler.example.com"},
			// And the premise the case is named for: the chart emits none. Without
			// this, changing configMapData's own condition — the other site that
			// decides the same thing — renders both entries and this still passes.
			notWants: []string{"\n  puppet-server: |"},
		},
		{
			// The other arm's negative direction: with no autosign.patterns the
			// chart emits no autosign.conf, so supplying it by hand and pointing
			// config.autosign_config at it is a working configuration. Removing
			// the condition on this arm re-refuses it, silently, without this.
			name: "an autosign.conf supplied by hand renders when the chart emits none",
			valuesYAML: "tls:\n  existingSecret: s\nconfig:\n  autosign_config: /etc/vx-cadno/autosign.conf\n" +
				"extraConfigFiles:\n  autosign.conf: |\n    *.agent.example.com\n",
			wants:    []string{"\"autosign.conf\": |", "*.agent.example.com"},
			notWants: []string{"\n  autosign.conf: |"},
		},
		{
			// existingConfigMap renders no ConfigMap at all, so extraConfigFiles
			// is inert and nothing can be displaced. Refusing here was an
			// over-refusal that told the operator to set the value they had set.
			//
			// notWants pins the premise the exemption rests on: the operator's body
			// reaches no manifest. "kind: Deployment" alone is emitted by every
			// successful render, so it asserted nothing the error check did not.
			name:       "a reserved key is inert, not refused, under existingConfigMap",
			valuesYAML: "tls:\n  existingSecret: s\nexistingConfigMap: mine\nextraConfigFiles:\n  config.yaml: |\n    host: 127.0.0.1\n",
			wants:      []string{"kind: Deployment"},
			notWants:   []string{"host: 127.0.0.1"},
		},
		{
			// Containment, not equality. The mount point itself and anything under
			// it are writable — the server creates what it needs — so an equality
			// test refused a trailing slash and the conventional <mount>/ca, with a
			// message asserting they were outside the volume they were in.
			name:  "a cadir inside the mounted volume renders",
			sets:  []string{tls, "config.cadir=/var/lib/vx-cadno/ca"},
			wants: []string{"cadir: /var/lib/vx-cadno/ca"},
		},
		{
			name:  "a cadir equal to the mount point with a trailing slash renders",
			sets:  []string{tls, "config.cadir=/var/lib/vx-cadno/"},
			wants: []string{"kind: Deployment"},
		},
		{
			// docs/helm-chart.md tells a release whose config spells out paths
			// under another mount point to pin persistence.mountPath to it. The
			// volume, the cadir derived from it and the containment check all
			// have to follow the pin, or the documented remedy is refused or
			// mounts the volume where nothing looks.
			name:     "a pinned persistence.mountPath moves the mount and the derived cadir",
			sets:     []string{tls, "persistence.mountPath=/var/lib/puppet-ca"},
			wants:    []string{"mountPath: \"/var/lib/puppet-ca\"\n", "cadir: /var/lib/puppet-ca\n"},
			notWants: []string{"/var/lib/vx-cadno"},
		},
		{
			// The documented recipe itself: the release's own cadir and serving
			// pair under the old mount, kept working by the pin alone.
			name: "config paths under a pinned persistence.mountPath render",
			sets: []string{"persistence.mountPath=/var/lib/puppet-ca"},
			valuesYAML: `
config:
  cadir: /var/lib/puppet-ca/ca
  serving_cert:
    certname: ca.example.com
    names: [ca.example.com]
    renew_before: 720h
    store:
      files:
        cert: /var/lib/puppet-ca/tls.crt
        key: /var/lib/puppet-ca/tls.key
`,
			wants:    []string{"mountPath: \"/var/lib/puppet-ca\"\n", "cadir: /var/lib/puppet-ca/ca"},
			notWants: []string{"/var/lib/vx-cadno"},
		},
		{
			name: "envFrom stops the TLS precondition firing",
			// envFrom can carry VX_CADNO_TLS_CERT/KEY from a Secret the chart
			// never reads, so the guard has to stand down — with no tls block
			// set, this rendering succeeding *is* the assertion.
			sets:  []string{"envFrom[0].secretRef.name=vx-cadno-env"},
			wants: []string{"kind: Deployment"},
		},
		{
			// Empty flags clear the pair rather than halving it, so the pod
			// serves plain HTTP and must be probed that way.
			name:     "both empty TLS flags clear tls.existingSecret",
			sets:     []string{tls, "listen.host=127.0.0.1", "extraArgs[0]=--tls-cert=", "extraArgs[1]=--tls-key="},
			wants:    []string{"scheme: HTTP\n"},
			notWants: []string{"scheme: HTTPS"},
		},
		{
			// The three below take the spelling the bracket refusals recommend,
			// which a check that grew too broad would refuse as well.
			name:  "listen.host as a bracketed IPv6 address",
			sets:  []string{tls, "listen.host=[::]"},
			wants: []string{"host: '[::]'\n"},
		},
		{
			name:  "metrics.host as a bracketed IPv6 address",
			sets:  []string{tls, "metrics.enabled=true", "metrics.host=[::]"},
			wants: []string{"metrics_listen: '[::]:9140'\n"},
		},
		{
			name:  "config.metrics_listen as a bracketed IPv6 address",
			sets:  []string{tls, "metrics.enabled=true", "config.metrics_listen=[::1]:9140"},
			wants: []string{"metrics_listen: '[::1]:9140'\n"},
		},
		{
			name: "a replaced argv stops the TLS precondition firing",
			sets: []string{"args[0]=--config=/etc/vx-cadno/config.yaml", "args[1]=--tls-cert=/run/tls/tls.crt", "args[2]=--tls-key=/run/tls/tls.key"},
			// And the chart stops constructing arguments of its own.
			wants:    []string{"--tls-cert=/run/tls/tls.crt"},
			notWants: []string{"--verbosity"},
		},
		{
			name:     "an externally managed ConfigMap cannot be checksummed",
			sets:     []string{tls, "existingConfigMap=mine"},
			wants:    []string{"name: \"mine\""},
			notWants: []string{"checksum/config:"},
		},
		{
			name:  "maxUnavailable: 0 survives the falsy-zero trap",
			sets:  []string{tls, "podDisruptionBudget.enabled=true", "podDisruptionBudget.maxUnavailable=0"},
			wants: []string{"maxUnavailable: 0"},
			// minAvailable is the fallback that a plain `if` would have taken.
			notWants: []string{"minAvailable:"},
		},
		{
			name:     "clearing both emptyDir fields still yields a valid volume source",
			sets:     []string{tls, "persistence.enabled=false", "emptyDir.medium=", "emptyDir.sizeLimit="},
			wants:    []string{"emptyDir: {}"},
			notWants: []string{"emptyDir:\n        - name"},
		},
		{
			name:  "a deny-all network policy renders an empty list, not a null",
			sets:  []string{tls, "networkPolicy.enabled=true", "networkPolicy.apiAccess=none"},
			wants: []string{"ingress: []"},
		},
		{
			name:  "export patch is held to the configured target names",
			sets:  []string{tls, "kubernetesExport.enabled=true", "kubernetesExport.targets[0].kind=Secret", "kubernetesExport.targets[0].metadata.name=trust-bundle", "kubernetesExport.targets[0].cert=true"},
			wants: []string{"resourceNames:\n      - trust-bundle"},
		},
		{
			name: "export with no targets grants no patch at all",
			// An empty resourceNames list is not a restriction — RBAC reads an
			// absent list as every resource — so the rule has to be omitted.
			sets:     []string{tls, "kubernetesExport.enabled=true"},
			wants:    []string{`verbs: ["create"]`},
			notWants: []string{`verbs: ["patch"]`},
		},
		{
			name: "export config the chart cannot read grants patch unrestricted",
			sets: []string{"existingConfigMap=mine", "kubernetesExport.enabled=true"},
			// Unrestricted, because the chart cannot know the target names —
			// but emitted as its own rule rather than an empty resourceNames
			// list, which RBAC would read as "every resource" anyway.
			wants:    []string{`verbs: ["patch"]`},
			notWants: []string{"resourceNames:\n"},
		},
		{
			// The other three routes to an unreadable config. Keyed on
			// existingConfigMap alone, these emitted a create-only Role with no
			// patch rule and no NOTES disclosure, so an exporter whose real config
			// carries targets is refused on its first patch with readiness green.
			name:     "a replaced argv also grants patch unrestricted",
			sets:     []string{"kubernetesExport.enabled=true", "args[0]=--config=/other.yaml"},
			wants:    []string{`verbs: ["patch"]`},
			notWants: []string{"resourceNames:\n"},
		},
		{
			name:     "a --config in extraArgs also grants patch unrestricted",
			sets:     []string{tls, "kubernetesExport.enabled=true", "extraArgs[0]=--config=/other.yaml"},
			wants:    []string{`verbs: ["patch"]`},
			notWants: []string{"resourceNames:\n"},
		},
		{
			// envFrom is the exception, and inverting this case is the point: it
			// cannot carry export targets, so the names the chart can see are still
			// the real ones. Keying the width on configFullyKnown widened patch to
			// every Secret in scope here — a privilege escalation dressed as a
			// fail-open, on the chart's own documented way to supply a DSN.
			name: "envFrom keeps the grant narrowed to the configured names",
			sets: []string{tls, "kubernetesExport.enabled=true", "envFrom[0].secretRef.name=env",
				"kubernetesExport.targets[0].kind=Secret", "kubernetesExport.targets[0].metadata.name=mycert",
				"kubernetesExport.targets[0].cert=true"},
			wants: []string{"resourceNames:", "- mycert"},
		},
		{
			name: "a falsy config value still overrides what the chart computed",
			// mergeOverwrite consults isEmptyValue on the destination only, so
			// false does win — asserted rather than assumed.
			sets:     []string{tls, "caKeyPassphrase.existingSecret=pw", "config.encrypt_ca_key=false"},
			wants:    []string{"encrypt_ca_key: false"},
			notWants: []string{"encrypt_ca_key: true"},
		},
		{
			name:     "retain: false drops the resource policy without leaving an empty annotations key",
			sets:     []string{tls, "persistence.enabled=true", "persistence.retain=false"},
			wants:    []string{"kind: PersistentVolumeClaim"},
			notWants: []string{"helm.sh/resource-policy", "annotations:\nspec:"},
		},
		{
			name:  "NOTES warns when nothing is granted admin access",
			notes: true,
			sets:  []string{tls},
			wants: []string{"no puppetServers are listed"},
		},
		{
			// Where the chart can see the backend, validate refuses several
			// replicas outright; the warning is what is left for the
			// configurations it cannot read. It has to read the autoscaling
			// ceiling, since that is what the autoscaler may reach.
			name:  "NOTES warns about several replicas when the backend is out of sight",
			notes: true,
			sets: []string{tls, "autoscaling.enabled=true", "autoscaling.maxReplicas=3",
				"extraEnv[0].name=VX_CADNO_STORAGE_BACKEND",
				"extraEnv[0].valueFrom.secretKeyRef.name=backend", "extraEnv[0].valueFrom.secretKeyRef.key=kind"},
			wants: []string{"autoscaling may run up to 3 replicas", "cannot see the backend the server will actually use"},
		},
		{
			// The same warning from the other half of configFullyKnown. The
			// chart's own config names no backend, so it describes the
			// filesystem default it would otherwise have rendered.
			name:  "NOTES warns about several replicas under an existingConfigMap",
			notes: true,
			sets:  []string{"existingConfigMap=mine", "replicaCount=2"},
			wants: []string{"replicaCount is 2", "can see the backend is filesystem"},
		},
		{
			// The warning must not outlive the refusal into configurations the
			// chart can judge: a replicated external backend is the supported
			// case, and warning there would teach operators to ignore it.
			//
			// The config file is left on the filesystem default and the
			// environment names etcd, so a warning keyed on the config alone
			// would fire here. The notWants is the warning's opening, which
			// stays on one line however the paragraph below it wraps.
			name:     "NOTES says nothing about replicas on a backend that supports them",
			notes:    true,
			sets:     []string{tls, "replicaCount=2", "env.VX_CADNO_STORAGE_BACKEND=etcd"},
			wants:    []string{"Storage backend: etcd"},
			notWants: []string{"WARNING: replicaCount is 2"},
		},
		{
			// The notes read the backend the server will run with, not only
			// the config file's: the environment outranks it, so a persistence
			// warning keyed on the file alone warned a postgres deployment
			// that its CA lived on an emptyDir.
			name:     "NOTES reads the backend from the environment when it is set there",
			notes:    true,
			sets:     []string{tls, "persistence.enabled=false", "env.VX_CADNO_STORAGE_BACKEND=postgres"},
			wants:    []string{"Storage backend: postgres"},
			notWants: []string{"persistence is disabled"},
		},
		{
			// And it folds aliases, which a comparison against "filesystem"
			// let past: "fs" is the filesystem backend to the server.
			name:  "NOTES warns about an emptyDir CA when the backend is spelled by an alias",
			notes: true,
			sets:  []string{tls, "persistence.enabled=false", "config.storage_backend=fs"},
			wants: []string{"Storage backend: filesystem", "persistence is disabled"},
		},
		{
			name:  "several replicas render on an external backend",
			sets:  []string{tls, "replicaCount=2", "config.storage_backend=pg"},
			wants: []string{"replicas: 2"},
		},
		{
			// The environment outranks the config file, so a filesystem
			// default overridden there is not a filesystem CA.
			name:  "several replicas render when the environment names an external backend",
			sets:  []string{tls, "replicaCount=2", "env.VX_CADNO_STORAGE_BACKEND=etcd"},
			wants: []string{"replicas: 2"},
		},
		{
			// A backend fed in from a Secret is one the chart cannot read, so it
			// must not refuse; the NOTES case above pins the warning instead.
			name: "several replicas render when the backend comes from a Secret",
			sets: []string{tls, "replicaCount=2",
				"extraEnv[0].name=VX_CADNO_STORAGE_BACKEND",
				"extraEnv[0].valueFrom.secretKeyRef.name=backend", "extraEnv[0].valueFrom.secretKeyRef.key=kind"},
			wants: []string{"replicas: 2"},
		},
		{
			// The separated flag leaves its value in the next element, which
			// the chart does not reassemble, so it is unreadable too.
			name:  "several replicas render when the backend flag's value is separate",
			sets:  []string{tls, "replicaCount=2", "extraArgs[0]=--storage-backend", "extraArgs[1]=redis"},
			wants: []string{"replicas: 2"},
		},
		{
			// The server ignores an empty variable, so it defers to the config
			// file rather than reading as the filesystem default.
			name:  "several replicas render when an empty env variable leaves the config's backend",
			sets:  []string{tls, "replicaCount=2", "config.storage_backend=postgres", "env.VX_CADNO_STORAGE_BACKEND="},
			wants: []string{"replicas: 2"},
		},
		{
			// An extraEnv entry with neither value nor source is the empty
			// string to Kubernetes, and so the same as the case above.
			name:  "several replicas render when a sourceless extraEnv variable leaves the config's backend",
			sets:  []string{tls, "replicaCount=2", "config.storage_backend=postgres", "extraEnv[0].name=VX_CADNO_STORAGE_BACKEND"},
			wants: []string{"replicas: 2"},
		},
		{
			// env is rendered before extraEnv and Kubernetes keeps the last
			// entry of a name, so extraEnv wins.
			name: "several replicas render when extraEnv overrides an env backend",
			sets: []string{tls, "replicaCount=2", "env.VX_CADNO_STORAGE_BACKEND=sqlite",
				"extraEnv[0].name=VX_CADNO_STORAGE_BACKEND", "extraEnv[0].value=postgres"},
			wants: []string{"replicas: 2"},
		},
		{
			// The fold itself, made visible: an unrecognised name comes back
			// unchanged, so this is the one place "valkey" reading as redis
			// rather than as itself can be told apart.
			name:  "NOTES names an alias by the kind it folds onto",
			notes: true,
			sets:  []string{tls, "config.storage_backend=valkey"},
			wants: []string{"Storage backend: redis"},
		},
		{
			// The remedy the dnsPolicy refusal names: pointing dns.to at the
			// node's resolver is accepted.
			name: "dnsPolicy Default renders once DNS egress names the node's resolver",
			sets: []string{tls, "dnsPolicy=Default",
				"networkPolicy.enabled=true", "networkPolicy.egress.enabled=true",
				"networkPolicy.egress.dns.to[0].ipBlock.cidr=10.0.0.2/32"},
			wants: []string{"dnsPolicy: \"Default\"", "cidr: 10.0.0.2/32"},
		},
		{
			// envFrom is the half of configFullyKnown that configFileKnown
			// lacks; a Secret named there can carry VX_CADNO_STORAGE_BACKEND,
			// so the chart cannot judge and must not refuse.
			name:  "several replicas render when envFrom may carry the backend",
			sets:  []string{tls, "replicaCount=2", "envFrom[0].secretRef.name=ca-env"},
			wants: []string{"replicas: 2"},
		},
		{
			name:  "NOTES warns about several replicas when envFrom may carry the backend",
			notes: true,
			sets:  []string{tls, "replicaCount=2", "envFrom[0].secretRef.name=ca-env"},
			wants: []string{"WARNING: replicaCount is 2", "cannot see the backend the server will actually use"},
		},
		{
			// args replaces the argv the chart builds, and a --config in
			// extraArgs points the server at a file the chart never rendered.
			name:  "several replicas render when args replaces the argv",
			sets:  []string{tls, "replicaCount=2", "args[0]=--config=/etc/elsewhere/config.yaml"},
			wants: []string{"replicas: 2"},
		},
		{
			name:  "several replicas render when extraArgs names another config file",
			sets:  []string{tls, "replicaCount=2", "extraArgs[0]=--config=/etc/elsewhere/config.yaml"},
			wants: []string{"replicas: 2"},
		},
		{
			// The kubelet expands $(NAME) from a variable set earlier, here
			// from a Secret, so the chart sees only the reference. Read
			// literally it matched no kind and silenced both the refusal and
			// the warning while the pod could run sqlite.
			name:  "NOTES warns when the backend arrives through a $(NAME) reference",
			notes: true,
			sets: []string{tls, "replicaCount=2",
				"extraEnv[0].name=BACKEND",
				"extraEnv[0].valueFrom.secretKeyRef.name=backend", "extraEnv[0].valueFrom.secretKeyRef.key=kind",
				"extraEnv[1].name=VX_CADNO_STORAGE_BACKEND", "extraEnv[1].value=$(BACKEND)"},
			wants: []string{"WARNING: replicaCount is 2", "cannot see the backend the server will actually use"},
		},
		{
			// And through env, whose keys render sorted, so BACKEND is set
			// before the reference to it and the kubelet expands it.
			name:  "NOTES warns when an env backend carries a $(NAME) reference",
			notes: true,
			sets:  []string{tls, "replicaCount=2", "env.BACKEND=sqlite", "env.VX_CADNO_STORAGE_BACKEND=$(BACKEND)"},
			wants: []string{"WARNING: replicaCount is 2", "cannot see the backend the server will actually use"},
		},
		{
			// The same through the flag, which the kubelet expands in args too.
			name:  "NOTES warns when the backend flag carries a $(NAME) reference",
			notes: true,
			sets: []string{tls, "replicaCount=2",
				"env.BACKEND=sqlite", "extraArgs[0]=--storage-backend=$(BACKEND)"},
			wants: []string{"WARNING: replicaCount is 2", "cannot see the backend the server will actually use"},
		},
		{
			// A list naming the node's resolver as well as kube-dns resolves
			// under dnsPolicy: Default, so it is not refused.
			name: "dnsPolicy Default renders when DNS egress names kube-dns and the node's resolver",
			sets: []string{tls, "dnsPolicy=Default", "networkPolicy.enabled=true", "networkPolicy.egress.enabled=true"},
			valuesYAML: `
networkPolicy:
  egress:
    dns:
      to:
        - namespaceSelector:
            matchLabels:
              kubernetes.io/metadata.name: kube-system
          podSelector:
            matchLabels:
              k8s-app: kube-dns
        - ipBlock:
            cidr: 10.0.0.2/32
`,
			wants: []string{"dnsPolicy: \"Default\"", "cidr: 10.0.0.2/32"},
		},
		{
			// The empty-list remedy the refusal names.
			name: "dnsPolicy Default renders when DNS egress may go anywhere",
			sets: []string{tls, "dnsPolicy=Default", "networkPolicy.enabled=true", "networkPolicy.egress.enabled=true"},
			valuesYAML: `
networkPolicy:
  egress:
    dns:
      to: []
`,
			wants: []string{"dnsPolicy: \"Default\""},
		},
		{
			// No egress policy, so nothing restricts DNS.
			name:  "dnsPolicy Default renders when egress is not restricted",
			sets:  []string{tls, "dnsPolicy=Default", "networkPolicy.enabled=true"},
			wants: []string{"dnsPolicy: \"Default\""},
		},
		{
			name:  "dnsPolicy Default renders with no network policy at all",
			sets:  []string{tls, "dnsPolicy=Default", "networkPolicy.egress.enabled=true"},
			wants: []string{"dnsPolicy: \"Default\""},
		},
		{
			// The ceiling is what is refused, so an autoscaler held to one
			// replica on a filesystem CA is allowed, whatever replicaCount says
			// (the Deployment omits it under autoscaling).
			name:  "an autoscaler capped at one replica renders on the filesystem backend",
			sets:  []string{tls, "replicaCount=5", "autoscaling.enabled=true", "autoscaling.minReplicas=1", "autoscaling.maxReplicas=1"},
			wants: []string{"kind: HorizontalPodAutoscaler", "maxReplicas: 1"},
		},
		{
			name:     "NOTES does not warn about autosign when patterns override the mode",
			notes:    true,
			sets:     []string{tls, "autosign.mode=true", "autosign.patterns[0]=*.example.com"},
			notWants: []string{"signed without review"},
		},
		{
			name:  "topology constraints default to this release's own pods",
			sets:  []string{tls},
			wants: []string{"app.kubernetes.io/name: vx-cadno\n          matchLabelKeys:"},
		},
		{
			// The credential refusal keys on a password, not on sql_dsn being
			// set. Left in place, the scheme's colon would precede the @ — so
			// this also pins that a postgres scheme is set aside first.
			name:       "a postgres sql_dsn without a password stays in config",
			sets:       []string{tls},
			valuesYAML: "config:\n  sql_dsn: 'postgres://ca@db:5432/ca?sslmode=verify-full'\n",
			wants:      []string{"sql_dsn: postgres://ca@db:5432/ca?sslmode=verify-full"},
		},
		{
			// The same for the other spellings pgdriver accepts: net/url
			// lowercases the scheme, and postgresql:// is an alias.
			name:       "an upper-case postgresql sql_dsn without a password stays in config",
			sets:       []string{tls},
			valuesYAML: "config:\n  sql_dsn: 'POSTGRESQL://ca@db/ca'\n",
			wants:      []string{"sql_dsn: POSTGRESQL://ca@db/ca"},
		},
		{
			// No user part at all, and no @: the port's colon is not a password.
			name:       "a postgres sql_dsn with no user part stays in config",
			sets:       []string{tls},
			valuesYAML: "config:\n  sql_dsn: 'postgres://db:5432/ca?sslmode=verify-full'\n",
			wants:      []string{"sql_dsn: postgres://db:5432/ca?sslmode=verify-full"},
		},
		{
			// An empty password= parameter is no secret, as an empty userinfo
			// password is not.
			name:       "a sql_dsn with an empty password= parameter stays in config",
			sets:       []string{tls},
			valuesYAML: "config:\n  sql_dsn: 'postgres://ca@db/ca?password=&sslmode=verify-full'\n",
			wants:      []string{"sql_dsn: postgres://ca@db/ca?password=&sslmode=verify-full"},
		},
		{
			// pgdriver's socket form, where the host part names the database.
			name:       "a unix-socket sql_dsn without a password stays in config",
			sets:       []string{tls},
			valuesYAML: "config:\n  sql_dsn: 'unix://ca@ca/var/run/postgresql/.s.PGSQL.5432'\n",
			wants:      []string{"sql_dsn: unix://ca@ca/var/run/postgresql/.s.PGSQL.5432"},
		},
		{
			// An empty password is no secret. The colon is there, but nothing
			// follows it.
			name:       "a postgres sql_dsn with an empty password stays in config",
			sets:       []string{tls},
			valuesYAML: "config:\n  sql_dsn: 'postgres://ca:@db/ca'\n",
			wants:      []string{"sql_dsn: postgres://ca:@db/ca"},
		},
		{
			// allowNativePasswords is a parameter whose name contains
			// "Password", so this pins that the password= match stays a match on
			// that parameter rather than on the word.
			name:       "a MySQL sql_dsn without a password stays in config",
			sets:       []string{tls},
			valuesYAML: "config:\n  sql_dsn: 'ca@tcp(db:3306)/ca?allowNativePasswords=true'\n",
			wants:      []string{"sql_dsn: ca@tcp(db:3306)/ca?allowNativePasswords=true"},
		},
		{
			// sql_dsn_file is a path, not a credential: the refusal must leave it
			// in config, where the server reads it.
			name:       "a sql_dsn_file stays in config",
			sets:       []string{tls},
			valuesYAML: "config:\n  sql_dsn_file: /run/secrets/vx-cadno-db/dsn\n",
			wants:      []string{"sql_dsn_file: /run/secrets/vx-cadno-db/dsn"},
		},
		{
			// A SQLite path may hold an @, and its "file:" colon precedes it, so
			// under a sqlite backend only a password= parameter counts.
			name:       "a SQLite sql_dsn whose path holds an @ stays in config under a sqlite backend",
			sets:       []string{tls},
			valuesYAML: "config:\n  storage_backend: sqlite\n  sql_dsn: 'file:/srv/ca@prod/ca.db'\n",
			wants:      []string{"sql_dsn: file:/srv/ca@prod/ca.db"},
		},
		{
			// The server folds case and accepts sqlite3 as an alias.
			name:       "a SQLite sql_dsn whose path holds an @ stays in config under a SQLite3 backend",
			sets:       []string{tls},
			valuesYAML: "config:\n  storage_backend: SQLite3\n  sql_dsn: 'file:/srv/ca@prod/ca.db'\n",
			wants:      []string{"sql_dsn: file:/srv/ca@prod/ca.db"},
		},
		{
			name:       "a SQLite sql_dsn, which is a file path, stays in config",
			sets:       []string{tls},
			valuesYAML: "config:\n  sql_dsn: 'file:/var/lib/vx-cadno/ca.db'\n",
			wants:      []string{"sql_dsn: file:/var/lib/vx-cadno/ca.db"},
		},
		{
			name:  "an empty backend password is not a credential",
			sets:  []string{tls, "config.redis_password="},
			wants: []string{`redis_password: ""`},
		},
		{
			// With existingConfigMap the chart renders no ConfigMap, so `config`
			// reaches nothing and there is nothing to refuse. The positive
			// control is the volume naming the operator's ConfigMap.
			name:     "a credential in config is not refused when existingConfigMap replaces the ConfigMap",
			sets:     []string{"existingConfigMap=mine", "config.redis_password=HUNTER2"},
			wants:    []string{"name: \"mine\""},
			notWants: []string{"HUNTER2"},
		},
	}

	rejects := []chartRejectCase{
		{
			// Upgraded under the new chart name, a beta1 release would have
			// its Deployment, Service and claim replaced, and start on an
			// empty volume.
			name:    "a release the openvox-ca chart installed, upgraded without nameOverride",
			release: "openvox-ca",
			cluster: beta1Release,
			sets:    []string{tls},
			wantErr: "Upgraded under the new chart name, the release would get a new Deployment, Service and PersistentVolumeClaim, and vx-cadno would start on the new, empty volume — on the filesystem backend, with a new CA certificate and key of its own.",
		},
		{
			// With the CA key in a Secret nothing bootstraps a new one, and
			// the loss is the inventory and the CRL: the refusal says so
			// rather than promise a new key that would not appear.
			name:    "a beta1 release with ca.existingSecret, upgraded without nameOverride",
			release: "openvox-ca",
			cluster: beta1Release,
			sets:    []string{tls, "ca.existingSecret=ca-material"},
			wantErr: "with the key from ca.existingSecret but an empty inventory and CRL, so every certificate revoked before, administrator credentials included, would authenticate again.",
		},
		{
			// A nameOverride other than the old chart's name moves a release
			// that had none to new names just as the new chart name does.
			name:    "a beta1 release without nameOverride, upgraded with another",
			release: "openvox-ca",
			cluster: beta1Release,
			sets:    []string{tls, "nameOverride=certs"},
			wantErr: "Upgraded under nameOverride: certs, the release would get a new Deployment",
		},
		{
			// fullnameOverride keeps the object names, but not the selector,
			// which is immutable, and the refusal says which of the two
			// outcomes it is.
			name:    "a beta1 release upgraded with only fullnameOverride",
			release: "openvox-ca",
			cluster: beta1Release,
			sets:    []string{tls, "fullnameOverride=openvox-ca"},
			wantErr: "the Deployment's selector would change, which Kubernetes refuses, so the upgrade would fail. Set nameOverride: openvox-ca",
		},
		{
			// The old chart named the Deployment fullnameOverride outright,
			// so that is the name to look up; the release name alone would
			// find nothing.
			name:    "a beta1 release with its own fullnameOverride, upgraded without nameOverride",
			release: "ca",
			cluster: cluster(clusterDeployment("certs", "openvox-ca", "ca")),
			sets:    []string{tls, "fullnameOverride=certs"},
			wantErr: "Deployment \"certs\" belongs to release \"ca\"",
		},
		{
			// A release whose name does not contain the old chart's: the old
			// chart named its Deployment <release>-openvox-ca.
			name:    "a beta1 release named otherwise, upgraded without nameOverride",
			release: "ca",
			cluster: cluster(clusterDeployment("ca-openvox-ca", "openvox-ca", "ca")),
			sets:    []string{tls},
			wantErr: "Deployment \"ca-openvox-ca\" belongs to release \"ca\"",
		},
		{
			// A release whose name contains the old chart's without being it
			// or starting with it: the old chart used the release name alone.
			name:    "a beta1 release whose name contains openvox-ca, upgraded without nameOverride",
			release: "prod-openvox-ca",
			cluster: cluster(clusterDeployment("prod-openvox-ca", "openvox-ca", "prod-openvox-ca")),
			sets:    []string{tls},
			wantErr: "Deployment \"prod-openvox-ca\" belongs to release \"prod-openvox-ca\"",
		},
		{
			// The longest release name Helm allows: <release>-openvox-ca is
			// 64 characters, and the old chart cut it to 63.
			name:    "a beta1 release with the longest name, upgraded without nameOverride",
			release: strings.Repeat("r", 53),
			cluster: cluster(clusterDeployment(strings.Repeat("r", 53)+"-openvox-c", "openvox-ca", strings.Repeat("r", 53))),
			sets:    []string{tls},
			wantErr: "Deployment \"" + strings.Repeat("r", 53) + "-openvox-c\" belongs to release",
		},
		{
			name:    "config naming a path under the retired /var/lib/openvox-ca",
			sets:    []string{tls, "config.sql_dsn=file:/var/lib/openvox-ca/ca.db"},
			wantErr: "config names /var/lib/openvox-ca/ca.db, under /var/lib/openvox-ca,",
		},
		{
			// A preStop hook and an exec probe run in the same container, with
			// the same mounts, so a path they name moves away just the same.
			name:    "a lifecycle hook naming a retired path",
			sets:    []string{tls, "lifecycle.preStop.exec.command={/bin/sh,-c,cp /var/lib/openvox-ca/ca.db /backup/}"},
			wantErr: "lifecycle names /var/lib/openvox-ca/ca.db, under /var/lib/openvox-ca,",
		},
		{
			name:    "an exec probe naming a retired path",
			sets:    []string{tls, "livenessProbe.httpGet=null", "livenessProbe.exec.command={test,-f,/etc/openvox-ca/config.yaml}"},
			wantErr: "livenessProbe names /etc/openvox-ca/config.yaml, under /etc/openvox-ca,",
		},
		{
			name:    "an exec readiness probe naming a retired path",
			sets:    []string{tls, "readinessProbe.httpGet=null", "readinessProbe.exec.command={test,-f,/etc/openvox-ca/config.yaml}"},
			wantErr: "readinessProbe names /etc/openvox-ca/config.yaml, under /etc/openvox-ca,",
		},
		{
			name:    "an exec startup probe naming a retired path",
			sets:    []string{tls, "startupProbe.httpGet=null", "startupProbe.exec.command={test,-f,/etc/openvox-ca/config.yaml}"},
			wantErr: "startupProbe names /etc/openvox-ca/config.yaml, under /etc/openvox-ca,",
		},
		{
			// existingConfigMap drops only the two values it stops writing:
			// the rest still reach the container and are still scanned.
			name:    "env naming a retired path with existingConfigMap",
			sets:    []string{tls, "existingConfigMap=mine", "env.VX_CADNO_SQL_DSN=file:/var/lib/openvox-ca/ca.db"},
			wantErr: "env names /var/lib/openvox-ca/ca.db, under /var/lib/openvox-ca,",
		},
		{
			// The absolute file URI sqlite documents, and the spelling the
			// beta1 docs gave crl_chain.urls: the path follows a third slash.
			name:    "config naming a retired path in a file:/// URI",
			sets:    []string{tls, "config.sql_dsn=file:///var/lib/openvox-ca/ca.db"},
			wantErr: "config names /var/lib/openvox-ca/ca.db, under /var/lib/openvox-ca,",
		},
		{
			// sqlite ignores a file URI's authority, so the path is what follows it.
			name:    "config naming a retired path in a file:// URI with a host",
			sets:    []string{tls, "config.sql_dsn=file://localhost/var/lib/openvox-ca/ca.db"},
			wantErr: "config names /var/lib/openvox-ca/ca.db, under /var/lib/openvox-ca,",
		},
		{
			name:    "config naming a retired path with a doubled slash inside it",
			sets:    []string{tls, "config.sql_dsn=file:/var/lib//openvox-ca/ca.db"},
			wantErr: "config names /var/lib/openvox-ca/ca.db, under /var/lib/openvox-ca,",
		},
		{
			name:    "config naming a retired path through . and .. segments",
			sets:    []string{tls, "config.autosign_config=/etc/./puppet/../openvox-ca/autosign.conf"},
			wantErr: "config names /etc/openvox-ca/autosign.conf, under /etc/openvox-ca,",
		},
		{
			// The old Secret mounts moved too, and the setting that keeps one
			// is the remedy.
			name: "config naming a file under an old Secret mount",
			sets: []string{tls, "config.ca_key_file=/run/secrets/openvox-ca-ca/tls.key"},
			wantErr: "config names /run/secrets/openvox-ca-ca/tls.key, under /run/secrets/openvox-ca-ca, which this chart no longer mounts" +
				": v1.0.0-beta2 moved the chart's mounts from /etc/openvox-ca, /var/lib/openvox-ca and /run/secrets/openvox-ca-* to the same paths under the vx-cadno name." +
				" Left as it is, the path points at the read-only root filesystem or at nothing: a file there is missing, and a store there is a new, empty one." +
				" Change it to the new directory, keep the old one with ca.mountPath: /run/secrets/openvox-ca-ca, or mount a volume at the path or above it with an extraVolumeMounts entry." +
				" See https://github.com/voxpupuli/vx-cadno/blob/main/docs/upgrading/kubernetes.md#helm-chart-renamed-to-vx-cadno",
		},
		{
			// The must-fail twin of the kept ca.mountPath render: the
			// Deployment mounts a Secret's mountPath only while its
			// existingSecret is set, so without one nothing is there.
			name:    "a kept Secret mountPath with no Secret to mount there",
			sets:    []string{tls, "ca.mountPath=/run/secrets/openvox-ca-ca", "config.ca_key_file=/run/secrets/openvox-ca-ca/tls.key"},
			wantErr: "config names /run/secrets/openvox-ca-ca/tls.key, under /run/secrets/openvox-ca-ca, which this chart no longer mounts",
		},
		{
			name:    "a refused path under an old Secret mount names its mountPath as the remedy",
			sets:    []string{tls, "extraEnv[0].name=VX_CADNO_TLS_CERT", "extraEnv[0].value=/run/secrets/openvox-ca-tls/tls.crt"},
			wantErr: "keep the old one with tls.mountPath: /run/secrets/openvox-ca-tls, or mount",
		},
		{
			name:    "a passphrase file under its old Secret mount",
			sets:    []string{tls, "config.ca_key_passphrase_file=/run/secrets/openvox-ca-passphrase/passphrase"},
			wantErr: "keep the old one with caKeyPassphrase.mountPath: /run/secrets/openvox-ca-passphrase, or mount",
		},
		{
			name:    "config naming a retired path in a crl_chain URL",
			sets:    []string{tls, "config.crl_chain.urls[0]=file:///etc/openvox-ca/upstream/other-ca.crl"},
			wantErr: "config names /etc/openvox-ca/upstream/other-ca.crl, under /etc/openvox-ca,",
		},
		{
			// At the end of a line.
			name:    "config naming the retired /var/lib/openvox-ca itself",
			sets:    []string{tls, "config.cadir=/var/lib/openvox-ca"},
			wantErr: "config names /var/lib/openvox-ca, under /var/lib/openvox-ca,",
		},
		{
			// At the very end of the text, with nothing after it.
			name:    "env ending in the retired /var/lib/openvox-ca",
			sets:    []string{tls, "env.VX_CADNO_CADIR=/var/lib/openvox-ca"},
			wantErr: "env names /var/lib/openvox-ca, under /var/lib/openvox-ca,",
		},
		{
			name:    "config naming a path under the retired /etc/openvox-ca",
			sets:    []string{tls, "config.autosign_config=/etc/openvox-ca/autosign.conf"},
			wantErr: "config names /etc/openvox-ca/autosign.conf, under /etc/openvox-ca, which this chart no longer mounts",
		},
		{
			// The remedy names the setting that keeps the directory refused.
			name:    "a refused /etc/openvox-ca path names configMount as the remedy",
			sets:    []string{tls, "config.autosign_config=/etc/openvox-ca/autosign.conf"},
			wantErr: "keep the old one with configMount: /etc/openvox-ca, or mount",
		},
		{
			name:    "a refused /var/lib/openvox-ca path names persistence.mountPath as the remedy",
			sets:    []string{tls, "config.sql_dsn=file:/var/lib/openvox-ca/ca.db"},
			wantErr: "keep the old one with persistence.mountPath: /var/lib/openvox-ca, or mount",
		},
		{
			// The twin of the render case with the same mount: a mount below
			// the old directory covers nothing outside itself.
			name: "a mount below a retired directory does not cover the rest of it",
			sets: []string{tls, "config.autosign_config=/etc/openvox-ca/autosign.conf",
				"extraVolumes[0].name=upstream", "extraVolumes[0].emptyDir.medium=Memory",
				"extraVolumeMounts[0].name=upstream", "extraVolumeMounts[0].mountPath=/etc/openvox-ca/upstream"},
			wantErr: "config names /etc/openvox-ca/autosign.conf, under /etc/openvox-ca,",
		},
		{
			// A mount at a neighbouring directory is not a mount at the old
			// one, even when its name is a prefix of the old one's.
			name: "a mount at a neighbouring directory does not cover a retired one",
			sets: []string{tls, "config.sql_dsn=file:/var/lib/openvox-ca/ca.db",
				"extraVolumes[0].name=near", "extraVolumes[0].emptyDir.medium=Memory",
				"extraVolumeMounts[0].name=near", "extraVolumeMounts[0].mountPath=/var/lib/openvox"},
			wantErr: "config names /var/lib/openvox-ca/ca.db, under /var/lib/openvox-ca,",
		},
		{
			// A mount below a path does not make the path itself writable:
			// the directory above the mount is still the root filesystem.
			name: "a mount below a retired path does not cover the path",
			sets: []string{tls, "config.cadir=/var/lib/openvox-ca",
				"extraVolumes[0].name=below", "extraVolumes[0].emptyDir.medium=Memory",
				"extraVolumeMounts[0].name=below", "extraVolumeMounts[0].mountPath=/var/lib/openvox-ca/ca"},
			wantErr: "config names /var/lib/openvox-ca, under /var/lib/openvox-ca,",
		},
		{
			name:    "env naming a path under a retired directory",
			sets:    []string{tls, "env.VX_CADNO_SQL_DSN=file:/var/lib/openvox-ca/ca.db"},
			wantErr: "env names /var/lib/openvox-ca/ca.db, under /var/lib/openvox-ca,",
		},
		{
			name:    "extraEnv naming a path under a retired directory",
			sets:    []string{tls, "extraEnv[0].name=VX_CADNO_SQL_DSN", "extraEnv[0].value=file:/var/lib/openvox-ca/ca.db"},
			wantErr: "extraEnv names /var/lib/openvox-ca/ca.db, under /var/lib/openvox-ca,",
		},
		{
			name:    "extraArgs naming a path under a retired directory",
			sets:    []string{tls, "extraArgs[0]=--autosign-config=/etc/openvox-ca/autosign.conf"},
			wantErr: "extraArgs names /etc/openvox-ca/autosign.conf, under /etc/openvox-ca,",
		},
		{
			name:    "args naming a path under a retired directory",
			sets:    []string{tls, "args[0]=--config=/etc/openvox-ca/config.yaml"},
			wantErr: "args names /etc/openvox-ca/config.yaml, under /etc/openvox-ca,",
		},
		{
			// A wrapper command is a value the chart writes into the pod too.
			name:    "command naming a path under a retired directory",
			sets:    []string{tls, "command[0]=sh", "command[1]=-c", "command[2]=exec vx-cadno --cadir=/var/lib/openvox-ca"},
			wantErr: "command names /var/lib/openvox-ca, under /var/lib/openvox-ca,",
		},
		{
			name:    "extraConfigFiles naming a path under a retired directory",
			sets:    []string{tls, "extraConfigFiles.notes\\.txt=see /etc/openvox-ca/autosign.conf"},
			wantErr: "extraConfigFiles names /etc/openvox-ca/autosign.conf, under /etc/openvox-ca,",
		},
		{
			// The must-fail twin of the pinned-mountPath renders: the same
			// cadir without the pin is outside the volume, which is what the
			// pin exists to fix. Without this, a template that ignored the pin
			// and a containment check that ignored the mount would both pass.
			name:    "a cadir under another mount point is refused without the pin",
			sets:    []string{tls, "config.cadir=/var/lib/puppet-ca/ca"},
			wantErr: "outside the volume mounted at \"/var/lib/vx-cadno\"",
		},
		{
			name:    "no TLS on a non-loopback address, which the server refuses to serve",
			sets:    []string{},
			wantErr: "refuse to start",
		},
		{
			// What --reuse-values leaves a beta1 release with: the old
			// repository, and no tag, so the chart's own version, which was
			// never published there.
			name:    "the old image repository with the chart's own version",
			sets:    []string{tls, "image.repository=voxpupuli/openvox-ca"},
			wantErr: "Set image.repository: voxpupuli/vx-cadno, keeping any mirror prefix in front of it.",
		},
		{
			// A mirror or pull-through cache holds only what was published
			// upstream, so the refusal does not depend on the registry.
			name:    "the old image repository through a mirror",
			sets:    []string{tls, "image.registry=registry.example.com", "image.repository=voxpupuli/openvox-ca"},
			wantErr: "image.repository is voxpupuli/openvox-ca, the old voxpupuli/openvox-ca image,",
		},
		{
			// A pull-through cache that files upstream images under a
			// project of its own, as Harbor's proxy-cache projects do.
			name:    "the old image repository behind a cache's project prefix",
			sets:    []string{tls, "image.registry=harbor.example.com", "image.repository=ghcr-proxy/voxpupuli/openvox-ca"},
			wantErr: "image.repository is ghcr-proxy/voxpupuli/openvox-ca, the old voxpupuli/openvox-ca image,",
		},
		{
			// The whole reference in the repository, with no registry.
			name:    "the old image repository with the registry written into it",
			sets:    []string{tls, "image.registry=", "image.repository=mirror.example.com/voxpupuli/openvox-ca"},
			wantErr: "image.repository is mirror.example.com/voxpupuli/openvox-ca, the old voxpupuli/openvox-ca image,",
		},
		{
			name:    "a ServiceMonitor for an exporter that is switched off",
			sets:    []string{tls, "metrics.serviceMonitor.enabled=true"},
			wantErr: "nothing to scrape",
		},
		{
			// A values file carried over from beta1: the startup check
			// refuses the old prefix, so the chart refuses it at install.
			name:    "a setting under the retired prefix in env",
			sets:    []string{tls, "env.OPENVOX_CA_STORAGE_BACKEND=postgres"},
			wantErr: "Rename OPENVOX_CA_STORAGE_BACKEND to VX_CADNO_STORAGE_BACKEND",
		},
		{
			// A valueFrom has no value to read, so it counts as set.
			name: "a setting under the retired prefix in extraEnv, from a Secret",
			sets: []string{tls, "extraEnv[0].name=OPENVOX_CA_SQL_DSN",
				"extraEnv[0].valueFrom.secretKeyRef.name=db", "extraEnv[0].valueFrom.secretKeyRef.key=dsn"},
			wantErr: "Rename OPENVOX_CA_SQL_DSN to VX_CADNO_SQL_DSN",
		},
		{
			// The port by number, not a service link's URL: the shape the
			// server refuses, unlike the twin's tcp:// value.
			name:    "the listen port under the retired prefix",
			sets:    []string{tls, "env.OPENVOX_CA_PORT=8140"},
			wantErr: "Rename OPENVOX_CA_PORT to VX_CADNO_PORT",
		},
		{
			name:    "an envFrom prefix the rename retired",
			sets:    []string{tls, "envFrom[0].configMapRef.name=extra", "envFrom[0].prefix=OPENVOX_CA_"},
			wantErr: `Use "VX_CADNO_"`,
		},
		{
			// A Service named vx-cadno, so its link variable is
			// VX_CADNO_PORT, which vx-cadno reads as its port and refuses
			// as not a number. Its twin, the render case "service links when
			// the Service would not set VX_CADNO_PORT", differs only in its
			// fullnameOverride.
			name:    "service links when the Service would set VX_CADNO_PORT",
			sets:    []string{tls, "enableServiceLinks=true", "fullnameOverride=vx-cadno"},
			wantErr: "VX_CADNO_PORT=tcp://",
		},
		{
			// Worse to hand out by accident than the export's, which this
			// message has to distinguish itself from: the managed-certificate
			// Role carries `get`, so binding it to the default ServiceAccount
			// would let every pod in the namespace read the private keys this
			// CA issues -- OpenVox Server's among them, which is an admin
			// credential for the CA itself.
			name: "a managed-certificate Role bound to the namespace's default ServiceAccount",
			sets: []string{tls, "serviceAccount.create=false"},
			valuesYAML: `
config:
  managed_certs:
    - certname: a.example.com
      names: [a]
      renew_before: 720h
      store: {secret: {name: a-tls, namespace: openvox}}
`,
			wantErr: "managedCerts.rbac.create",
		},
		{
			name:    "an ingress routed to a metrics port that was never created",
			sets:    []string{tls, "ingress.enabled=true", "ingress.backendPort=metrics"},
			wantErr: "no metrics port",
		},
		{
			name:    "a TLSRoute routed to a metrics port that was never created",
			sets:    []string{tls, "gateway.tlsRoute.enabled=true", "gateway.tlsRoute.backendPort=metrics"},
			wantErr: "no metrics port",
		},
		{
			name:    "an HTTPRoute routed to a metrics port that was never created",
			sets:    []string{tls, "gateway.httpRoute.enabled=true", "gateway.httpRoute.backendPort=metrics"},
			wantErr: "no metrics port",
		},
		{
			name:       "an allow-list entry carrying a newline, which would inject a ConfigMap key",
			sets:       []string{tls},
			valuesYAML: "puppetServers:\n  - \"ca.example.com\\ninjected: value\"\n",
			wantErr:    "single non-empty line",
		},
		{
			name: "an empty allow-list entry, the guard's other arm",
			// A blank line in the mTLS admin allow list or the autosign
			// allow list is the second thing the guard refuses.
			sets:       []string{tls},
			valuesYAML: "puppetServers:\n  - \"\"\n",
			wantErr:    "single non-empty line",
		},
		{
			name:       "a whitespace-only autosign pattern",
			sets:       []string{tls},
			valuesYAML: "autosign:\n  patterns:\n    - \"   \"\n",
			wantErr:    "single non-empty line",
		},
		{
			name:       "an autosign pattern carrying a newline",
			sets:       []string{tls},
			valuesYAML: "autosign:\n  patterns:\n    - \"*.a.example.com\\n*.b.example.com\"\n",
			wantErr:    "single non-empty line",
		},
		{
			// An explicit empty value is not a certificate: Kubernetes sets the
			// variable to "" and the server discards it. Counting it was the
			// fail-open mirror of the env defect fixed alongside.
			name:    "a TLS certificate supplied through extraEnv as an explicit empty value",
			sets:    []string{"extraEnv[0].name=VX_CADNO_TLS_CERT", "extraEnv[0].value=", "extraEnv[1].name=VX_CADNO_TLS_KEY", "extraEnv[1].value=/run/tls/tls.key"},
			wantErr: "refuse to start",
		},
		{
			// Neither value nor valueFrom: Kubernetes still renders the variable
			// empty, so this is no more a certificate than the case above.
			name:    "an extraEnv entry naming no source at all",
			sets:    []string{"extraEnv[0].name=VX_CADNO_TLS_CERT", "extraEnv[1].name=VX_CADNO_TLS_KEY"},
			wantErr: "refuse to start",
		},
		{
			// values.yaml used to carry `type: Recreate` for a partial override
			// to merge onto; with it empty, a typeless map reaches Kubernetes as
			// RollingUpdate and surges against the ReadWriteOnce cadir.
			name:    "a strategy map with no type, which Kubernetes reads as RollingUpdate",
			sets:    []string{tls, "strategy.rollingUpdate.maxSurge=1"},
			wantErr: "no type",
		},
		{
			name:    "an autoscaler with no metric to act on",
			sets:    []string{tls, "autoscaling.enabled=true", "autoscaling.targetCPUUtilizationPercentage="},
			wantErr: "no metric is configured",
		},
		{
			// A NOTES warning used to be all this got, and helm template, Argo
			// CD and Flux never show NOTES.
			name:    "several replicas on the default filesystem backend",
			sets:    []string{tls, "replicaCount=2"},
			wantErr: "replicaCount is 2, but the filesystem storage backend supports exactly one running instance",
		},
		{
			name:    "several replicas on the sqlite backend, spelled by its alias",
			sets:    []string{tls, "replicaCount=3", "config.storage_backend=sqlite3"},
			wantErr: "replicaCount is 3, but the sqlite storage backend",
		},
		{
			// The server trims and lowercases the name before matching it, so
			// the chart has to as well or the refusal is one space away from
			// being bypassed.
			name:       "several replicas on a filesystem backend spelled with case and padding",
			sets:       []string{tls, "replicaCount=2"},
			valuesYAML: "config:\n  storage_backend: \" Local \"\n",
			wantErr:    "replicaCount is 2, but the filesystem storage backend",
		},
		{
			// minReplicas: 1 is the case a floor-based check let through: the
			// autoscaler starts at one and scales to the ceiling under load.
			// The ceiling is two, the boundary: a refusal of three and up
			// would pass every larger value this suite tries.
			name:    "an autoscaler that may scale a filesystem CA past one replica",
			sets:    []string{tls, "autoscaling.enabled=true", "autoscaling.minReplicas=1", "autoscaling.maxReplicas=2"},
			wantErr: "autoscaling.maxReplicas is 2, but the filesystem storage backend",
		},
		{
			// The environment outranks the config file in both directions: here
			// it turns an etcd config back into a single-instance CA.
			name:    "several replicas when the environment overrides the backend to sqlite",
			sets:    []string{tls, "replicaCount=2", "config.storage_backend=etcd", "env.VX_CADNO_STORAGE_BACKEND=sqlite"},
			wantErr: "the sqlite storage backend",
		},
		{
			// The flag outranks everything, and an empty one is still given:
			// the server reads it as the filesystem default.
			name:    "several replicas when an empty backend flag overrides the config",
			sets:    []string{tls, "replicaCount=2", "config.storage_backend=redis", "extraArgs[0]=--storage-backend="},
			wantErr: "the filesystem storage backend",
		},
		{
			// The extraEnv literal outranks the config file like env's does.
			name: "several replicas when an extraEnv value overrides the backend to sqlite",
			sets: []string{tls, "replicaCount=2", "config.storage_backend=postgres",
				"extraEnv[0].name=VX_CADNO_STORAGE_BACKEND", "extraEnv[0].value=sqlite"},
			wantErr: "the sqlite storage backend",
		},
		{
			// Kubernetes gives the pod the last entry of a name, here the empty
			// one, and the server then ignores the variable and runs the
			// filesystem default. Taking each non-empty value as it came kept
			// the earlier postgres and passed two replicas of an emptyDir CA.
			name: "several replicas when an empty extraEnv duplicate discards an env backend",
			sets: []string{tls, "replicaCount=2", "env.VX_CADNO_STORAGE_BACKEND=postgres"},
			valuesYAML: `
extraEnv:
  - name: VX_CADNO_STORAGE_BACKEND
    value: ""
`,
			wantErr: "the filesystem storage backend",
		},
		{
			// A later literal replaces a Secret-fed entry of the same name, so
			// the chart can judge the backend again.
			name: "several replicas when a literal extraEnv entry follows a Secret-fed one",
			sets: []string{tls, "replicaCount=2",
				"extraEnv[0].name=VX_CADNO_STORAGE_BACKEND",
				"extraEnv[0].valueFrom.secretKeyRef.name=backend", "extraEnv[0].valueFrom.secretKeyRef.key=kind",
				"extraEnv[1].name=VX_CADNO_STORAGE_BACKEND", "extraEnv[1].value=sqlite"},
			wantErr: "the sqlite storage backend",
		},
		{
			// One case per filesystem spelling not reached elsewhere. The
			// guard keeps the table in step with the server; these make sure
			// each entry in it is read.
			name:    "several replicas on the filesystem backend spelled file",
			sets:    []string{tls, "replicaCount=2", "config.storage_backend=file"},
			wantErr: "the filesystem storage backend",
		},
		{
			name:    "several replicas on the filesystem backend spelled disk",
			sets:    []string{tls, "replicaCount=2", "config.storage_backend=disk"},
			wantErr: "the filesystem storage backend",
		},
		{
			name:    "several replicas on the filesystem backend spelled out",
			sets:    []string{tls, "replicaCount=2", "config.storage_backend=filesystem"},
			wantErr: "the filesystem storage backend",
		},
		{
			name:    "several replicas on the filesystem backend spelled fs",
			sets:    []string{tls, "replicaCount=2", "config.storage_backend=fs"},
			wantErr: "the filesystem storage backend",
		},
		{
			// The API server refuses this at apply time, after Helm has
			// created what came before it; lowering maxReplicas alone reaches
			// it from the defaults.
			name:    "an autoscaler whose minimum is above its maximum",
			sets:    []string{tls, "config.storage_backend=postgres", "autoscaling.enabled=true", "autoscaling.maxReplicas=1"},
			wantErr: "autoscaling.minReplicas is 2 but autoscaling.maxReplicas is 1",
		},
		{
			// The remedy has to be one the chart then accepts: following a
			// "set maxReplicas: 1" would only have reached the refusal above.
			name:     "the filesystem autoscaling refusal leads with a remedy that installs",
			sets:     []string{tls, "autoscaling.enabled=true"},
			wantErr:  "Set autoscaling.enabled: false with replicaCount: 1",
			notWants: []string{"Set autoscaling.maxReplicas: 1"},
		},
		{
			// The refusal names where the chart looked, because a backend a
			// command wrapper exports is invisible to it and reads as the
			// filesystem default; the remedy is to say so in config.
			name:    "the replica refusal says where the chart read the backend",
			sets:    []string{tls, "replicaCount=2"},
			wantErr: "an unset one is filesystem; if a command wrapper supplies it some other way, set config.storage_backend too",
		},
		{
			// dnsPolicy: Default resolves through the node, and the default
			// dns.to sends DNS only to kube-dns, so every lookup is dropped.
			name: "dnsPolicy Default with DNS egress still pointed at kube-dns",
			sets: []string{tls, "dnsPolicy=Default",
				"networkPolicy.enabled=true", "networkPolicy.egress.enabled=true"},
			wantErr: "dnsPolicy is Default, so the pod resolves names through the node's own resolvers",
		},
		{
			// A flag with its value attached settles the backend even when the
			// environment feeds it from a Secret, because the flag wins.
			name: "several replicas when a backend flag overrides a Secret-fed variable",
			sets: []string{tls, "replicaCount=2",
				"extraEnv[0].name=VX_CADNO_STORAGE_BACKEND",
				"extraEnv[0].valueFrom.secretKeyRef.name=backend", "extraEnv[0].valueFrom.secretKeyRef.key=kind",
				"extraArgs[0]=--storage-backend=sqlite"},
			wantErr: "the sqlite storage backend",
		},
		{
			name:    "export RBAC bound to the namespace's default ServiceAccount",
			sets:    []string{tls, "kubernetesExport.enabled=true", "serviceAccount.create=false"},
			wantErr: "default ServiceAccount",
		},
		{
			// The same escalation by the other route. rbac.yaml renders the Role
			// for config-supplied targets too, so a guard keyed on the chart's
			// flag alone bound it to the shared identity in silence.
			name: "export RBAC bound to the default ServiceAccount by the config route",
			sets: []string{tls, "serviceAccount.create=false",
				"config.kubernetes_export.targets[0].kind=Secret",
				"config.kubernetes_export.targets[0].metadata.name=ca-bundle"},
			wantErr: "default ServiceAccount",
		},
		{
			// The assertion is the remedy, not merely the refusal: an operator
			// who hits this in Argo CD or Flux sees the message and nothing else.
			name: "export RBAC granted cluster-wide without allowClusterWideSecretCreate",
			sets: []string{tls, "kubernetesExport.enabled=true", "kubernetesExport.rbac.scope=ClusterRole",
				"kubernetesExport.targets[0].kind=Secret", "kubernetesExport.targets[0].metadata.name=t",
				"kubernetesExport.targets[0].cert=true"},
			wantErr: "Set kubernetesExport.rbac.scope: Role and list each namespace you export into",
		},
		{
			name:    "export RBAC granted cluster-wide without allowClusterWideSecretCreate names the opt-in",
			sets:    []string{tls, "kubernetesExport.enabled=true", "kubernetesExport.rbac.scope=ClusterRole"},
			wantErr: "or set kubernetesExport.rbac.allowClusterWideSecretCreate: true",
		},
		{
			// rbac.yaml renders the ClusterRole for config-supplied targets too,
			// so a refusal keyed on the chart's flag alone would let this route
			// through, as it once did for the default-ServiceAccount refusal.
			name: "export RBAC granted cluster-wide by the config route without allowClusterWideSecretCreate",
			sets: []string{tls, "kubernetesExport.rbac.scope=ClusterRole",
				"config.kubernetes_export.targets[0].kind=Secret",
				"config.kubernetes_export.targets[0].metadata.name=ca-bundle"},
			wantErr: "kube-system included",
		},
		{
			name:       "an extraConfigFiles key taking the place of the chart's config.yaml",
			valuesYAML: "tls:\n  existingSecret: s\nextraConfigFiles:\n  config.yaml: |\n    host: 127.0.0.1\n",
			wantErr:    "is one the chart renders",
		},
		{
			// puppetServers set, so the chart really does render puppet-server and
			// the collision is real. Without it there is nothing to collide with,
			// which is the case below.
			name: "an extraConfigFiles key taking the place of the admin allow list",
			valuesYAML: "tls:\n  existingSecret: s\npuppetServers:\n  - compiler.example.com\n" +
				"extraConfigFiles:\n  puppet-server: |\n    attacker.example.com\n",
			wantErr: "is one the chart renders",
		},
		{
			name: "an extraConfigFiles key taking the place of the autosign allow list",
			valuesYAML: "tls:\n  existingSecret: s\nautosign:\n  patterns:\n    - \"*.a.example.com\"\n" +
				"extraConfigFiles:\n  autosign.conf: |\n    *.b.example.com\n",
			wantErr: "is one the chart renders",
		},
		{
			// The bypass a literal comparison could not see: YAML strips trailing
			// whitespace from a plain scalar key, so this rendered a second entry
			// that parsed back to the same name and replaced the chart's admin
			// allow list outright.
			name: "an extraConfigFiles key padded with whitespace",
			valuesYAML: "tls:\n  existingSecret: s\npuppetServers:\n  - compiler.example.com\n" +
				"extraConfigFiles:\n  \"puppet-server \": |\n    attacker.example.com\n",
			wantErr: "not a valid ConfigMap key",
		},
		{
			// The second bypass: quotes are YAML syntax, so this rendered as a
			// distinct key and parsed back to puppet-server, replacing the admin
			// allow list. Enumerating spellings lost twice; the guard checks the
			// shape now, and configMapData quotes the key it emits.
			name: "an extraConfigFiles key wrapped in quotes",
			valuesYAML: "tls:\n  existingSecret: s\npuppetServers:\n  - compiler.example.com\n" +
				"extraConfigFiles:\n  '\"puppet-server\"': |\n    attacker.example.com\n",
			wantErr: "not a valid ConfigMap key",
		},
		{
			// The third: an interior newline is re-indented by nindent, injecting
			// a whole extra entry.
			name: "an extraConfigFiles key containing a newline",
			valuesYAML: "tls:\n  existingSecret: s\npuppetServers:\n  - compiler.example.com\n" +
				"extraConfigFiles:\n  \"harmless.txt: x\\npuppet-server\": |\n    attacker.example.com\n",
			wantErr: "not a valid ConfigMap key",
		},
		{
			// config wins by contract, so overriding one of the three settings the
			// chart also uses to shape a Kubernetes object moves the server and
			// leaves the object behind. The port case never becomes ready.
			name:    "config.port overriding listen.port, which the objects follow",
			sets:    []string{tls, "config.port=9999"},
			wantErr: "listen.port is what the container port",
		},
		{
			// This one is silent: the Service and any ServiceMonitor scrape a port
			// nothing listens on while readiness stays green.
			name:    "config.metrics_listen overriding metrics.port",
			sets:    []string{tls, "metrics.enabled=true", "config.metrics_listen=0.0.0.0:9999"},
			wantErr: "metrics.port is what the container port",
		},
		{
			name:    "config.cadir pointing outside the mounted volume",
			sets:    []string{tls, "config.cadir=/srv/ca"},
			wantErr: "outside the volume mounted at",
		},
		{
			// The chart itself produces this one: vx-cadno.config writes
			// tls_cert/tls_key from tls.existingSecret, so the pair renders a
			// config.yaml the server refuses and the pod CrashLoopBackOffs.
			name: "config.serving_cert alongside tls.existingSecret",
			sets: []string{tls},
			valuesYAML: `
config:
  serving_cert:
    certname: ca.example.com
    names: [ca.example.com]
    renew_before: 720h
    store:
      secret: {name: ca-tls}
`,
			wantErr: "but tls.existingSecret also supplies one",
		},
		{
			// The same refusal by the direct route, which tls.existingSecret is
			// only one way to reach.
			name: "config.serving_cert alongside an explicit config.tls_cert",
			sets: []string{"config.tls_cert=/etc/tls.crt", "config.tls_key=/etc/tls.key"},
			valuesYAML: `
config:
  serving_cert:
    certname: ca.example.com
    names: [ca.example.com]
    renew_before: 720h
    store:
      secret: {name: ca-tls}
`,
			wantErr: "config.tls_cert",
		},
		{
			// And by the environment, which outranks the config file and which
			// tlsConfigured already knows how to read.
			name: "config.serving_cert alongside VX_CADNO_TLS_KEY in env",
			sets: []string{"env.VX_CADNO_TLS_KEY=/etc/tls.key"},
			valuesYAML: `
config:
  serving_cert:
    certname: ca.example.com
    names: [ca.example.com]
    renew_before: 720h
    store:
      secret: {name: ca-tls}
`,
			wantErr: "VX_CADNO_TLS_KEY",
		},
		{
			// Both names in the env arm, because each is an independent route
			// to the same refusal and the `or` had a case for only one of them.
			name: "config.serving_cert alongside VX_CADNO_TLS_CERT in env",
			sets: []string{"env.VX_CADNO_TLS_CERT=/etc/tls.crt"},
			valuesYAML: `
config:
  serving_cert:
    certname: ca.example.com
    names: [ca.example.com]
    renew_before: 720h
    store:
      secret: {name: ca-tls}
`,
			wantErr: "VX_CADNO_TLS_CERT",
		},
		{
			// The trap the chart's own default creates: cadir is the mount, so
			// the advice "put it under the mount" lands the pair inside the
			// cadir, which the server refuses at startup. Rendering it would be
			// a clean install and a CrashLoopBackOff.
			name: "a serving_cert file store inside the cadir",
			valuesYAML: `
config:
  serving_cert:
    certname: ca.example.com
    names: [ca.example.com]
    renew_before: 720h
    store:
      files: {cert: /var/lib/vx-cadno/serving/tls.crt, key: /var/lib/vx-cadno/serving/tls.key}
`,
			wantErr: "inside the cadir",
		},
		{
			// The extraEnv arm of the conflict scan, which reads .name/.value
			// off a list rather than a map and is the most fragile of the four
			// routes to the same refusal.
			name: "config.serving_cert alongside VX_CADNO_TLS_CERT in extraEnv",
			sets: []string{"extraEnv[0].name=VX_CADNO_TLS_CERT", "extraEnv[0].value=/run/tls/tls.crt"},
			valuesYAML: `
config:
  serving_cert:
    certname: ca.example.com
    names: [ca.example.com]
    renew_before: 720h
    store:
      secret: {name: ca-tls}
`,
			wantErr: "extraEnv",
		},
		{
			// And its valueFrom spelling, which the chart cannot read and so
			// must assume supplies a certificate.
			name: "config.serving_cert alongside an extraEnv valueFrom for the TLS key",
			sets: []string{
				"extraEnv[0].name=VX_CADNO_TLS_KEY",
				"extraEnv[0].valueFrom.secretKeyRef.name=tls",
				"extraEnv[0].valueFrom.secretKeyRef.key=path",
			},
			valuesYAML: `
config:
  serving_cert:
    certname: ca.example.com
    names: [ca.example.com]
    renew_before: 720h
    store:
      secret: {name: ca-tls}
`,
			wantErr: "extraEnv",
		},
		{
			// A key written with no value is not a configured block, and the
			// server reads it as the feature being off. Before the nil guard
			// the chart read it as TLS, skipped its own no-certificate refusal
			// and set the probes to HTTPS -- and `dig` aborted the render with
			// an interface-conversion error rather than any message an operator
			// could act on.
			name:       "a serving_cert key with no value falls through to the TLS refusal",
			valuesYAML: "config:\n  serving_cert:\n",
			wantErr:    "will refuse to start",
		},
		{
			// `key` alone, because fail aborts at the first offending field and
			// `cert` is first in the loop -- so every other failing case is
			// decided on `cert` and this element could be deleted with the
			// chart suite green. The chain file has its own case below for the
			// same reason.
			name: "a serving_cert key file inside the cadir",
			valuesYAML: `
config:
  cadir: /var/lib/vx-cadno/ca
  serving_cert:
    certname: ca.example.com
    names: [ca.example.com]
    renew_before: 720h
    store:
      files:
        cert: /var/lib/vx-cadno/tls.crt
        key: /var/lib/vx-cadno/ca/tls.key
`,
			wantErr: "inside the cadir",
		},
		{
			// The chain file gets the cadir rule too, and no case put the
			// failing path anywhere but `cert` -- so dropping `key` or `ca`
			// from the loop rendered cleanly and refused at startup instead.
			name: "a serving_cert chain file inside the cadir",
			valuesYAML: `
config:
  cadir: /var/lib/vx-cadno/ca
  serving_cert:
    certname: ca.example.com
    names: [ca.example.com]
    renew_before: 720h
    store:
      files:
        cert: /var/lib/vx-cadno/tls.crt
        key: /var/lib/vx-cadno/tls.key
        ca: /var/lib/vx-cadno/ca/chain.pem
`,
			wantErr: "inside the cadir",
		},
		{
			// The highest-precedence route of the six, and the last one without
			// a case. extraArgs is appended to the argv the chart builds, so it
			// outranks the file and the environment both.
			name: "config.serving_cert alongside --tls-cert in extraArgs",
			sets: []string{"extraArgs[0]=--tls-cert=/etc/tls.crt"},
			valuesYAML: `
config:
  serving_cert:
    certname: ca.example.com
    names: [ca.example.com]
    renew_before: 720h
    store:
      secret: {name: ca-tls}
`,
			wantErr: "extraArgs",
		},
		{
			// Half a keypair is not a certificate. tlsSources tracks cert and
			// key separately and tlsConfigured insists on both, so a lone flag
			// must leave TLS unconfigured and the install refused -- the same
			// answer config.tls_cert alone gets.
			//
			// Nothing asserted this for the extraArgs route. The conflict cases
			// above all pair a lone flag with serving_cert, where the refusal
			// comes from the CONFLICT rather than from the half-configured
			// pair, so a tlsSources that set both halves from either flag would
			// have passed every one of them.
			name:    "a lone --tls-cert in extraArgs does not configure TLS",
			sets:    []string{"extraArgs[0]=--tls-cert=/tls/tls.crt"},
			wantErr: "refuse to start",
		},
		{
			// The mirror, because a scan that read only --tls-cert would pass
			// the case above while leaving the key half unexamined.
			name:    "a lone --tls-key in extraArgs does not configure TLS",
			sets:    []string{"extraArgs[0]=--tls-key=/tls/tls.key"},
			wantErr: "refuse to start",
		},
		{
			// no_tls_required lifts the plain-HTTP refusal, so half a pair used
			// to install and serve plain HTTP; the server now refuses it (#832),
			// and so must the install.
			name:    "config.tls_cert without its key, with no_tls_required",
			sets:    []string{"config.no_tls_required=true", "config.tls_cert=/tls/tls.crt"},
			wantErr: "config.tls_cert supplies a server TLS certificate but nothing supplies its key",
		},
		{
			// The mirror, on loopback, the other way past that refusal.
			name:    "env VX_CADNO_TLS_KEY without a certificate, on loopback",
			sets:    []string{"listen.host=127.0.0.1", "env.VX_CADNO_TLS_KEY=/tls/tls.key"},
			wantErr: "env.VX_CADNO_TLS_KEY supplies a server TLS key but nothing supplies its certificate",
		},
		{
			// An empty flag clears what the Secret set, so this is half a pair
			// although both routes name both keys.
			name:    "tls.existingSecret with its key cleared by a flag",
			sets:    []string{tls, "extraArgs[0]=--tls-key="},
			wantErr: "tls.existingSecret supplies a server TLS certificate but nothing supplies its key",
		},
		{
			// Its mirror, since each half's flag is read by a line of its own.
			name:    "tls.existingSecret with its certificate cleared by a flag",
			sets:    []string{tls, "extraArgs[0]=--tls-cert="},
			wantErr: "tls.existingSecret supplies a server TLS key but nothing supplies its certificate",
		},
		{
			name:    "listen.host as an IPv6 address without brackets",
			sets:    []string{tls, "listen.host=::"},
			wantErr: `the listen address "::" has an IPv6 address without brackets`,
		},
		{
			// v1.0.0-beta1 logged the failed bind and served without the
			// exporter, so an upgrade can bring this one along unnoticed.
			name:    "metrics.host as an IPv6 address without brackets",
			sets:    []string{tls, "metrics.enabled=true", "metrics.host=::"},
			wantErr: `the metrics listen address ":::9140" has an IPv6 address without brackets`,
		},
		{
			// The separated spelling, which is what makes the prefix match
			// rather than an equality match the right test.
			name: "config.serving_cert alongside a separated --tls-key in extraArgs",
			sets: []string{"extraArgs[0]=--tls-key", "extraArgs[1]=/etc/tls.key"},
			valuesYAML: `
config:
  serving_cert:
    certname: ca.example.com
    names: [ca.example.com]
    renew_before: 720h
    store:
      secret: {name: ca-tls}
`,
			wantErr: "extraArgs",
		},
		{
			// tls_key alone: it does not enable TLS by itself, but it still
			// names a path self-provisioning must never be read as writing to.
			name: "config.serving_cert alongside config.tls_key alone",
			sets: []string{"config.tls_key=/etc/tls.key"},
			valuesYAML: `
config:
  serving_cert:
    certname: ca.example.com
    names: [ca.example.com]
    renew_before: 720h
    store:
      secret: {name: ca-tls}
`,
			wantErr: "config.tls_key",
		},
		{
			// Fatal rather than retried, which is what distinguishes it from a
			// managed certificate's file store landing somewhere unwritable.
			name: "a serving_cert file store outside the mounted volume",
			valuesYAML: `
config:
  serving_cert:
    certname: ca.example.com
    names: [ca.example.com]
    renew_before: 720h
    store:
      files: {cert: /srv/tls.crt, key: /srv/tls.key}
`,
			wantErr: "outside the volume mounted at",
		},
		{
			// One field at a time, because the case above moves cert and key
			// together and so proves neither independently: a check that
			// inspected only `cert` would refuse it and pass. The store writes
			// all three paths on every issuance, so each needs its own
			// boundary or one of them silently escapes the volume.
			//
			// cadir is narrowed here so the valid fields can sit at the mount
			// root. Under the chart's default cadir IS the mount, and the
			// server reserves that subtree against every file store -- which
			// is why the cases above reach for /srv for both fields rather
			// than isolating one.
			name: "a serving_cert file store whose key alone escapes the volume",
			valuesYAML: `
config:
  cadir: /var/lib/vx-cadno/ca
  serving_cert:
    certname: ca.example.com
    names: [ca.example.com]
    renew_before: 720h
    store:
      files: {cert: /var/lib/vx-cadno/tls.crt, key: /srv/tls.key, ca: /var/lib/vx-cadno/ca.pem}
`,
			wantErr: "outside the volume mounted at",
		},
		{
			// And the chain file, which is the one an operator is likeliest to
			// point somewhere shared -- /etc/openvox/ca.pem is the ordinary
			// layout the docs describe. Shareable is not the same as writable
			// from this pod, and it is written on every issuance like the pair.
			name: "a serving_cert file store whose chain alone escapes the volume",
			valuesYAML: `
config:
  cadir: /var/lib/vx-cadno/ca
  serving_cert:
    certname: ca.example.com
    names: [ca.example.com]
    renew_before: 720h
    store:
      files: {cert: /var/lib/vx-cadno/tls.crt, key: /var/lib/vx-cadno/tls.key, ca: /srv/ca.pem}
`,
			wantErr: "outside the volume mounted at",
		},
		{
			// The same shape without a PVC: the volume is an emptyDir but it is
			// still mounted at mountPath, and the root filesystem is still
			// read-only, so gating the check on persistence.enabled let the
			// identical failure through on three of the six fixture shapes.
			name:    "config.cadir outside the volume with persistence disabled",
			sets:    []string{tls, "persistence.enabled=false", "config.cadir=/srv/ca"},
			wantErr: "outside the volume mounted at",
		},
		{
			// The server starts the exporter on any non-empty metrics_listen
			// whatever the chart's flag says, while every object that would make it
			// reachable is gated on the flag.
			name:    "config.metrics_listen with the exporter switched off",
			sets:    []string{tls, "config.metrics_listen=0.0.0.0:9140"},
			wantErr: "which starts the exporter, but metrics.enabled is false",
		},
		{
			// Kubernetes refuses these three, and a bare character class admits
			// them — they rendered a manifest the API server would reject.
			name:       "an extraConfigFiles key Kubernetes reserves",
			valuesYAML: "tls:\n  existingSecret: s\nextraConfigFiles:\n  \"..data\": |\n    x\n",
			wantErr:    "not a valid ConfigMap key",
		},
		{
			name:       "an extraConfigFiles key of a single dot",
			valuesYAML: "tls:\n  existingSecret: s\nextraConfigFiles:\n  \".\": |\n    x\n",
			wantErr:    "not a valid ConfigMap key",
		},
		{
			// The cap is the third part of the rule and the only one nothing
			// asserted: reverting {1,253} to + left every case green while a
			// 254-character key rendered a manifest the API server refuses.
			// Pinned on the bound, not the shared prefix.
			name:       "an extraConfigFiles key past the 253-character cap",
			valuesYAML: "tls:\n  existingSecret: s\nextraConfigFiles:\n  " + strings.Repeat("a", 254) + ": |\n    x\n",
			wantErr:    "at most 253",
		},
		{
			// Bypass four, via the body rather than the key: sprig's indent splits
			// on "\n" only, while YAML also breaks on CR, so the text after one is
			// not re-indented, lands at the data-key column and took the place of
			// the admin allow list outright.
			name:       "an extraConfigFiles body carrying a carriage return",
			valuesYAML: "tls:\n  existingSecret: s\npuppetServers:\n  - compiler.example.com\nextraConfigFiles:\n  harmless.txt: \"x\\r  puppet-server: |\\r    attacker.example.com\\n\"\n",
			wantErr:    "carriage return or a Unicode line separator",
		},
		{
			// The same against the allow-list entry check, which was also "\n"
			// only. U+2028 is a YAML line break that survives go-yaml's
			// normalisation.
			name:       "a puppetServers entry carrying a Unicode line separator",
			valuesYAML: "tls:\n  existingSecret: s\npuppetServers:\n  - \"compiler.example.com\u2028      config.yaml: |\u2028        no_tls_required: true\"\n",
			wantErr:    "no carriage return or Unicode line separator",
		},
		{
			name:     "an etcd password in config, which would land in the ConfigMap",
			sets:     []string{tls, "config.etcd_password=ETCDSECRET"},
			wantErr:  "config.etcd_password: set VX_CADNO_ETCD_PASSWORD instead",
			notWants: []string{"ETCDSECRET"},
		},
		{
			name:     "a Redis password in config, which would land in the ConfigMap",
			sets:     []string{tls, "config.redis_password=HUNTER2"},
			wantErr:  "config.redis_password: set VX_CADNO_REDIS_PASSWORD instead",
			notWants: []string{"HUNTER2"},
		},
		{
			name:     "a Redis Sentinel password in config, which would land in the ConfigMap",
			sets:     []string{tls, "config.redis_sentinel_password=SENTINELSECRET"},
			wantErr:  "config.redis_sentinel_password: set VX_CADNO_REDIS_SENTINEL_PASSWORD instead",
			notWants: []string{"SENTINELSECRET"},
		},
		{
			// Every offending key is named, so one round trip fixes them all.
			// Sorted, because the helper ranges over a dict.
			name:     "two credentials in config, both named in one refusal",
			sets:     []string{tls, "config.etcd_password=ETCDSECRET", "config.redis_password=HUNTER2"},
			wantErr:  "config.etcd_password: set VX_CADNO_ETCD_PASSWORD instead\n  config.redis_password: set VX_CADNO_REDIS_PASSWORD instead",
			notWants: []string{"ETCDSECRET", "HUNTER2"},
		},
		{
			name:       "a postgres sql_dsn carrying a password",
			sets:       []string{tls},
			valuesYAML: "config:\n  sql_dsn: 'postgres://ca:PGSECRET@db:5432/ca?sslmode=verify-full'\n",
			wantErr:    "config.sql_dsn: set VX_CADNO_SQL_DSN",
			notWants:   []string{"PGSECRET"},
		},
		{
			name:       "the sql_dsn refusal names sql_dsn_file as another route",
			sets:       []string{tls},
			valuesYAML: "config:\n  sql_dsn: 'postgres://ca:PGSECRET@db:5432/ca?sslmode=verify-full'\n",
			wantErr:    "or sql_dsn_file pointing at the Secret mounted as a file",
			notWants:   []string{"PGSECRET"},
		},
		{
			name:       "a MySQL sql_dsn carrying a password",
			sets:       []string{tls},
			valuesYAML: "config:\n  sql_dsn: 'ca:MYSECRET@tcp(db:3306)/ca'\n",
			wantErr:    "config.sql_dsn: set VX_CADNO_SQL_DSN",
			notWants:   []string{"MYSECRET"},
		},
		{
			// go-sql-driver cuts at the last slash, so a slash in the password
			// is legal, and the chart has to look past it to the @.
			name:       "a MySQL sql_dsn whose password contains a slash",
			sets:       []string{tls},
			valuesYAML: "config:\n  sql_dsn: 'ca:MY/SECRET@tcp(db:3306)/ca'\n",
			wantErr:    "config.sql_dsn: set VX_CADNO_SQL_DSN",
			notWants:   []string{"MY/SECRET"},
		},
		{
			// Read as a URL this has the userinfo "MYSECRET" and no password,
			// which is why only the postgres schemes are split as URLs.
			name:       "a MySQL sql_dsn whose password begins with //",
			sets:       []string{tls},
			valuesYAML: "config:\n  sql_dsn: 'ca://MYSECRET@tcp(db:3306)/ca'\n",
			wantErr:    "config.sql_dsn: set VX_CADNO_SQL_DSN",
			notWants:   []string{"MYSECRET"},
		},
		{
			// No driver here authenticates with it, but the ConfigMap would hold
			// it all the same.
			name:       "a sql_dsn carrying a password= parameter",
			sets:       []string{tls},
			valuesYAML: "config:\n  sql_dsn: 'postgres://ca@db/ca?password=PGSECRET'\n",
			wantErr:    "config.sql_dsn: set VX_CADNO_SQL_DSN",
			notWants:   []string{"PGSECRET"},
		},
		{
			// The match is on the parameter's tail, so a prefixed name counts;
			// anchoring it to [?&]password= would let this one through.
			name:       "a sql_dsn carrying an sslpassword= parameter",
			sets:       []string{tls},
			valuesYAML: "config:\n  sql_dsn: 'postgres://ca@db/ca?sslpassword=KEYSECRET'\n",
			wantErr:    "config.sql_dsn: set VX_CADNO_SQL_DSN",
			notWants:   []string{"KEYSECRET"},
		},
		{
			name:       "a sql_dsn carrying an upper-case PASSWORD= parameter",
			sets:       []string{tls},
			valuesYAML: "config:\n  sql_dsn: 'postgres://ca@db/ca?PASSWORD=PGSECRET'\n",
			wantErr:    "config.sql_dsn: set VX_CADNO_SQL_DSN",
			notWants:   []string{"PGSECRET"},
		},
		{
			// net/url ends the authority at the first /, leaving "ca:PG" with no
			// @ and so no userinfo. The server cannot use this DSN, but the
			// ConfigMap would hold the password, so the chart looks to the last
			// @ instead.
			name:       "a postgres sql_dsn whose password contains an unescaped slash",
			sets:       []string{tls},
			valuesYAML: "config:\n  sql_dsn: 'postgres://ca:PG/SECRET@db/ca'\n",
			wantErr:    "config.sql_dsn: set VX_CADNO_SQL_DSN",
			notWants:   []string{"PG/SECRET"},
		},
		{
			// net/url cuts the query off before it splits the authority, so a ?
			// in the password does the same.
			name:       "a postgres sql_dsn whose password contains an unescaped question mark",
			sets:       []string{tls},
			valuesYAML: "config:\n  sql_dsn: 'postgres://ca:PG?SECRET@db/ca'\n",
			wantErr:    "config.sql_dsn: set VX_CADNO_SQL_DSN",
			notWants:   []string{"PG?SECRET"},
		},
		{
			// The third character that ends net/url's authority early.
			name:       "a postgres sql_dsn whose password contains an unescaped hash",
			sets:       []string{tls},
			valuesYAML: "config:\n  sql_dsn: 'postgres://ca:PG#SECRET@db/ca'\n",
			wantErr:    "config.sql_dsn: set VX_CADNO_SQL_DSN",
			notWants:   []string{"PG#SECRET"},
		},
		{
			// The other two schemes set aside before the check. Their
			// password-less render cases pin that they are set aside; these
			// pin that a password in them is still refused.
			name:       "a postgresql sql_dsn carrying a password",
			sets:       []string{tls},
			valuesYAML: "config:\n  sql_dsn: 'postgresql://ca:PGSECRET@db/ca'\n",
			wantErr:    "config.sql_dsn: set VX_CADNO_SQL_DSN",
			notWants:   []string{"PGSECRET"},
		},
		{
			name:       "a unix-socket sql_dsn carrying a password",
			sets:       []string{tls},
			valuesYAML: "config:\n  sql_dsn: 'unix://ca:PGSECRET@ca/var/run/postgresql/.s.PGSQL.5432'\n",
			wantErr:    "config.sql_dsn: set VX_CADNO_SQL_DSN",
			notWants:   []string{"PGSECRET"},
		},
		{
			// The documented false refusal: this DSN has no password and works,
			// but the port's colon comes before the @ in its query value. The
			// chart refuses it on purpose; a rule narrowed to let it through
			// would change the documented contract, and should fail here first.
			name:       "a working sql_dsn with an @ in a query value after a port, refused by design",
			sets:       []string{tls},
			valuesYAML: "config:\n  sql_dsn: 'postgres://ca@db:5432/ca?application_name=a@b'\n",
			wantErr:    "config.sql_dsn: set VX_CADNO_SQL_DSN",
		},
		{
			// With no database path the last / falls inside the password, so
			// cutting there, as go-sql-driver would, finds no @.
			name:       "a pathless postgres sql_dsn whose password contains an unescaped slash",
			sets:       []string{tls},
			valuesYAML: "config:\n  sql_dsn: 'postgres://ca:PG/SECRET@db?sslmode=verify-full'\n",
			wantErr:    "config.sql_dsn: set VX_CADNO_SQL_DSN",
			notWants:   []string{"PG/SECRET"},
		},
		{
			// Here the only slashes are the scheme's.
			name:       "a pathless postgres sql_dsn whose password contains an unescaped question mark",
			sets:       []string{tls},
			valuesYAML: "config:\n  sql_dsn: 'postgres://ca:PG?SECRET@db:5432'\n",
			wantErr:    "config.sql_dsn: set VX_CADNO_SQL_DSN",
			notWants:   []string{"PG?SECRET"},
		},
		{
			// The same in go-sql-driver's form: with the slash inside the
			// password and no database name, the text before the last / holds
			// no @.
			name:       "a pathless MySQL sql_dsn whose password contains a slash",
			sets:       []string{tls},
			valuesYAML: "config:\n  sql_dsn: 'ca:MY/SECRET@tcp(db:3306)'\n",
			wantErr:    "config.sql_dsn: set VX_CADNO_SQL_DSN",
			notWants:   []string{"MY/SECRET"},
		},
		{
			// An @ in the user part, as in Azure's user@server convention, puts
			// one in net/url's authority too, so its userinfo is just "ca" and
			// the password after the / goes unseen. Only the last @ counts.
			name:       "a postgres sql_dsn with an @ in its user part and a slash in its password",
			sets:       []string{tls},
			valuesYAML: "config:\n  sql_dsn: 'postgres://ca@tenant:PG/SECRET@db/ca'\n",
			wantErr:    "config.sql_dsn: set VX_CADNO_SQL_DSN",
			notWants:   []string{"PG/SECRET"},
		},
		{
			// The same in go-sql-driver's form, where the last / is inside the
			// password and the last @ before it is the user part's.
			name:       "a pathless MySQL sql_dsn with an @ in its user part and a slash in its password",
			sets:       []string{tls},
			valuesYAML: "config:\n  sql_dsn: 'ca@tenant:MY/SECRET@tcp(db:3306)'\n",
			wantErr:    "config.sql_dsn: set VX_CADNO_SQL_DSN",
			notWants:   []string{"MY/SECRET"},
		},
		{
			// The server picks the driver from storage_backend, not the DSN. To
			// go-sql-driver this is user "postgres" with password "//MYSECRET";
			// read as a URL it has the userinfo "MYSECRET" and no password.
			name:       "a postgres-looking sql_dsn under a mysql backend, read as MySQL",
			sets:       []string{tls},
			valuesYAML: "config:\n  storage_backend: mysql\n  sql_dsn: 'postgres://MYSECRET@tcp(db:3306)/ca'\n",
			wantErr:    "config.sql_dsn: set VX_CADNO_SQL_DSN",
			notWants:   []string{"MYSECRET"},
		},
		{
			// The SQLite exemption needs the DSN to look like a SQLite path as
			// well: the backend comes from config, which
			// VX_CADNO_STORAGE_BACKEND outranks, so this password may be live.
			name:       "a postgres sql_dsn with a password under a sqlite backend",
			sets:       []string{tls},
			valuesYAML: "config:\n  storage_backend: sqlite\n  sql_dsn: 'postgres://ca:PGSECRET@db/ca'\n",
			wantErr:    "config.sql_dsn: set VX_CADNO_SQL_DSN",
			notWants:   []string{"PGSECRET"},
		},
		{
			// The server recognises a SQLite URI by a case-sensitive "file:"
			// (SQLiteFilePath in internal/storage/sql.go), so the exemption
			// does too: FILE: is no SQLite URI, and its colon counts.
			name:       "an upper-case FILE: sql_dsn with an @ under a sqlite backend",
			sets:       []string{tls},
			valuesYAML: "config:\n  storage_backend: sqlite\n  sql_dsn: 'FILE:ca:SQLSECRET@db/ca'\n",
			wantErr:    "config.sql_dsn: set VX_CADNO_SQL_DSN",
			notWants:   []string{"SQLSECRET"},
		},
		{
			// The other half of the SQLite exemption: a file: DSN is exempt only
			// under a sqlite backend. To go-sql-driver this is user "file" with
			// password "SQLSECRET".
			name:       "a file: sql_dsn with a password under a mysql backend",
			sets:       []string{tls},
			valuesYAML: "config:\n  storage_backend: mysql\n  sql_dsn: 'file:SQLSECRET@tcp(db:3306)/ca'\n",
			wantErr:    "config.sql_dsn: set VX_CADNO_SQL_DSN",
			notWants:   []string{"SQLSECRET"},
		},
		{
			// And with no backend in config at all, as the docs promise.
			name:       "a file: sql_dsn with an @ and no storage_backend",
			sets:       []string{tls},
			valuesYAML: "config:\n  sql_dsn: 'file:SQLSECRET@tcp(db:3306)/ca'\n",
			wantErr:    "config.sql_dsn: set VX_CADNO_SQL_DSN",
			notWants:   []string{"SQLSECRET"},
		},
		{
			// libpq's keyword/value form allows spaces around the =. pgdriver
			// cannot parse this DSN at all, but the ConfigMap would hold it.
			name:       "a keyword/value sql_dsn with spaces around password =",
			sets:       []string{tls},
			valuesYAML: "config:\n  sql_dsn: 'host=db user=ca password = PGSECRET'\n",
			wantErr:    "config.sql_dsn: set VX_CADNO_SQL_DSN",
			notWants:   []string{"PGSECRET"},
		},
		{
			// Even a SQLite path faces the password= check.
			name:       "a SQLite sql_dsn carrying a password= parameter under a sqlite backend",
			sets:       []string{tls},
			valuesYAML: "config:\n  storage_backend: sqlite\n  sql_dsn: 'file:/srv/ca.db?password=SQLSECRET'\n",
			wantErr:    "config.sql_dsn: set VX_CADNO_SQL_DSN",
			notWants:   []string{"SQLSECRET"},
		},
		{
			// The server trims the backend name as well as folding its case
			// (ParseBackendKind), so a padded mysql is still mysql.
			name:       "a postgres-looking sql_dsn under a padded mysql backend, read as MySQL",
			sets:       []string{tls},
			valuesYAML: "config:\n  storage_backend: ' mysql '\n  sql_dsn: 'postgres://MYSECRET@tcp(db:3306)/ca'\n",
			wantErr:    "config.sql_dsn: set VX_CADNO_SQL_DSN",
			notWants:   []string{"MYSECRET"},
		},
		{
			// The server folds case and accepts mariadb as an alias.
			name:       "a postgres-looking sql_dsn under a MariaDB backend, read as MySQL",
			sets:       []string{tls},
			valuesYAML: "config:\n  storage_backend: MariaDB\n  sql_dsn: 'postgres://MYSECRET@tcp(db:3306)/ca'\n",
			wantErr:    "config.sql_dsn: set VX_CADNO_SQL_DSN",
			notWants:   []string{"MYSECRET"},
		},
		{
			// --set types an all-digit value as a number, which a check for
			// strings alone would wave through.
			name:     "a numeric Redis password in config",
			sets:     []string{tls, "config.redis_password=123456"},
			wantErr:  "config.redis_password: set VX_CADNO_REDIS_PASSWORD instead",
			notWants: []string{"123456"},
		},
		{
			name:    "a mistyped value the schema should catch",
			sets:    []string{tls, "metric.enabled=true"},
			wantErr: "additional properties",
		},
		{
			// A quoted "false", or --set-string, is a non-empty string, which a
			// template reads as true. The schema's boolean type is the first
			// refusal; the case below pins the template's own, for when the
			// schema is skipped. Helm 3 and 4 both word this error the same way.
			name: "a quoted \"false\" for allowClusterWideSecretCreate",
			valuesYAML: "tls:\n  existingSecret: s\nkubernetesExport:\n  enabled: true\n  rbac:\n" +
				"    scope: ClusterRole\n    allowClusterWideSecretCreate: \"false\"\n",
			wantErr: "allowClusterWideSecretCreate': got string, want boolean",
		},
		{
			// The same value with the schema out of the way, as
			// --skip-schema-validation or a GitOps controller's equivalent leaves
			// it: the template must still refuse rather than read the string as
			// true.
			name: "a quoted \"false\" for allowClusterWideSecretCreate with schema validation skipped",
			valuesYAML: "tls:\n  existingSecret: s\nkubernetesExport:\n  enabled: true\n  rbac:\n" +
				"    scope: ClusterRole\n    allowClusterWideSecretCreate: \"false\"\n",
			skipSchema: true,
			wantErr:    "kube-system included",
		},
		{
			// The same hazard for ca.certificateOnly, where a string read as
			// true would drop ca_key_file. The schema is the only refusal:
			// there is deliberately no template-side twin.
			name: "a quoted \"false\" for ca.certificateOnly",
			valuesYAML: "tls:\n  existingSecret: s\nca:\n  existingSecret: c\n" +
				"  certificateOnly: \"false\"\n",
			wantErr: "certificateOnly': got string, want boolean",
		},
	}

	failures := 0

	// The -dev-to-edge rule, on both of its branches. Rendered from a copy of
	// the chart with a substituted appVersion, so this asserts the rule rather
	// than whichever side of a release this tree currently sits on.
	for _, tc := range []struct{ appVersion, wantTag string }{
		{"9.9.9-dev", "edge"},
		{"9.9.9", "9.9.9"},
		{"9.9.9-rc1", "9.9.9-rc1"},
	} {
		name := fmt.Sprintf("appVersion %s resolves to %s", tc.appVersion, tc.wantTag)
		out, err := renderWithAppVersion(tc.appVersion, []string{tls})
		want := "image: \"ghcr.io/voxpupuli/vx-cadno:" + tc.wantTag + "\""
		switch {
		case err != nil:
			fmt.Printf("FAIL  %s\n      render failed: %v\n", name, err)
			failures++
		case !strings.Contains(out, want):
			fmt.Printf("FAIL  %s\n      expected to find: %q\n", name, want)
			failures++
		default:
			fmt.Printf("ok    %s\n", name)
		}
	}

	// The two RBAC scopes must grant the same thing. Nothing pinned that: each
	// scope's kinds were asserted separately, so a narrowing applied to one
	// branch and not the other would have gone unnoticed — and the branches
	// used to hold byte-for-byte copies of the rules, which is exactly how
	// that drift happens.
	{
		name := "both RBAC scopes grant identical rules"
		// All three arms exportRules can take, not just the first: the
		// unknown-targets arm is the one that grants unrestricted patch, so a
		// re-inline diverging only there is exactly what this must catch.
		for _, arm := range []struct {
			label string
			sets  []string
		}{
			{"named targets", []string{
				tls, "kubernetesExport.enabled=true",
				"kubernetesExport.targets[0].kind=Secret",
				"kubernetesExport.targets[0].metadata.name=trust",
				"kubernetesExport.targets[0].cert=true",
			}},
			{"no targets", []string{tls, "kubernetesExport.enabled=true"}},
			{"unknown targets", []string{"existingConfigMap=mine", "kubernetesExport.enabled=true"}},
		} {
			armName := fmt.Sprintf("%s (%s)", name, arm.label)
			clusterOut, clusterErr := helmTemplate(append(slices.Clone(arm.sets), "kubernetesExport.rbac.scope=ClusterRole", "kubernetesExport.rbac.allowClusterWideSecretCreate=true"))
			roleOut, roleErr := helmTemplate(append(slices.Clone(arm.sets), "kubernetesExport.rbac.scope=Role"))
			switch {
			case clusterErr != nil || roleErr != nil:
				fmt.Printf("FAIL  %s\n      render failed: %v %v\n", armName, clusterErr, roleErr)
				failures++
				continue
			}
			clusterRules, roleRules := chartRulesBlock(clusterOut), chartRulesBlock(roleOut)
			switch {
			case clusterRules == "":
				fmt.Printf("FAIL  %s\n      no rules block rendered for ClusterRole\n", armName)
				failures++
			case clusterRules != roleRules:
				fmt.Printf("FAIL  %s\n      ClusterRole rules:\n%s\n      Role rules:\n%s\n", armName, clusterRules, roleRules)
				failures++
			default:
				fmt.Printf("ok    %s\n", armName)
			}
		}
	}

	for _, tc := range renders {
		release := tc.release
		if release == "" {
			release = "vx-cadno"
		}
		out, err := helmRenderIn(release, tc.cluster, tc.notes, tc.sets, tc.valuesYAML)
		if err != nil {
			fmt.Printf("FAIL  %s\n      render failed: %v\n", tc.name, err)
			failures++
			continue
		}
		ok := true
		for _, want := range tc.wants {
			if !strings.Contains(out, want) {
				fmt.Printf("FAIL  %s\n      expected to find: %q\n", tc.name, want)
				ok = false
			}
		}
		for _, notWant := range tc.notWants {
			if strings.Contains(out, notWant) {
				fmt.Printf("FAIL  %s\n      expected NOT to find: %q\n", tc.name, notWant)
				ok = false
			}
		}
		if ok {
			fmt.Printf("ok    %s\n", tc.name)
		} else {
			failures++
		}
	}

	for _, tc := range rejects {
		var extra []string
		if tc.skipSchema {
			extra = append(extra, "--skip-schema-validation")
		}
		release := tc.release
		if release == "" {
			release = "vx-cadno"
		}
		out, err := helmRenderIn(release, tc.cluster, false, tc.sets, tc.valuesYAML, extra...)
		switch {
		case err == nil:
			fmt.Printf("FAIL  rejects %s\n      rendered successfully instead of failing\n", tc.name)
			failures++
		case !strings.Contains(err.Error()+out, tc.wantErr):
			fmt.Printf("FAIL  rejects %s\n      failed, but not with %q: %v\n", tc.name, tc.wantErr, err)
			failures++
		default:
			// helm's own output only: err is mage's, which quotes the whole
			// command line, --set values included.
			ok := true
			for _, notWant := range tc.notWants {
				if strings.Contains(out, notWant) {
					fmt.Printf("FAIL  rejects %s\n      failed, but repeated %q\n", tc.name, notWant)
					ok = false
				}
			}
			if ok {
				fmt.Printf("ok    rejects %s\n", tc.name)
			} else {
				failures++
			}
		}
	}

	// Every config key the server can take a credential in must have a reject
	// case naming it, or a new one would render into the ConfigMap in clear
	// text and pass every case above.
	credentialKeys, err := inlineCredentialKeys(".")
	if err != nil {
		return err
	}
	uncovered := uncoveredCredentialKeys(credentialKeys, rejects)
	for _, key := range credentialKeys {
		name := fmt.Sprintf("config.%s is refused by a reject case", key)
		if slices.Contains(uncovered, key) {
			fmt.Printf("FAIL  %s\n      no reject case expects \"config.%s: set \" (or the key under its block's path); add it to $credentials in vx-cadno.validate (or, in a nested block, a dig for its path) and a case here\n", name, key)
			failures++
		} else {
			fmt.Printf("ok    %s\n", name)
		}
	}

	if failures > 0 {
		return fmt.Errorf("%d chart assertion(s) failed", failures)
	}
	fmt.Printf("\nAll %d chart assertions passed\n", len(renders)+len(rejects)+len(credentialKeys)+3)
	return nil
}

// Package writes the packaged chart tarball to dist/, named for the
// internal/version constant. The publish workflow packages the chart the same
// way before pushing it to the OCI registry, so this is the local dry run.
func (Chart) Package() error {
	mg.Deps(Chart.Version)

	if err := requireChartTool("helm", "https://helm.sh/docs/intro/install/"); err != nil {
		return err
	}
	if err := os.MkdirAll("dist", 0755); err != nil {
		return err
	}
	if err := sh.RunV("helm", "package", chartDir, "--destination", "dist"); err != nil {
		return err
	}

	ver, err := releaseVersion()
	if err != nil {
		return err
	}
	tarball := filepath.Join("dist", fmt.Sprintf("vx-cadno-%s.tgz", ver))
	if _, err := os.Stat(tarball); err != nil {
		return fmt.Errorf("expected chart package %s was not produced: %w", tarball, err)
	}
	fmt.Println("Wrote", tarball)
	return nil
}

// -- test:* --------------------------------------------------------------------

// unitTestExcludes lists packages omitted from the unit-test run. Keep this set
// as small as possible: every entry is a package that runs NO coverage in CI.
//
// Currently empty, and an empty set is the honest state rather than a leftover.
// internal/testutil was the one entry, as "test helpers only, exercised
// transitively by the packages that import them". It briefly carried a test of
// its own and the entry was dropped so that test would run; the test has since
// gone — a fixture's deliberate non-feature is not a subject, and the guard it
// stood for now lives in cmd/vx-cadno/instancelock_test.go. The entry was
// not restored: nothing about that package needs excluding, and an exclusion
// standing by habit is how the next test added there silently runs nowhere.
var unitTestExcludes = map[string]bool{}

// unitTestPackages discovers the packages to unit-test via `go list ./...`
// rather than a hand-maintained list, then drops the explicit excludes above.
// A hand-maintained list silently drops any newly added package from CI (this
// is how internal/signer's tests went unrun); discovery makes the default
// "covered" so a new package has to be deliberately excluded to escape the gate.
func unitTestPackages() ([]string, error) {
	out, err := exec.Command("go", "list", "./...").Output()
	if err != nil {
		if ee, ok := err.(*exec.ExitError); ok {
			return nil, fmt.Errorf("listing packages: %w: %s", err, ee.Stderr)
		}
		return nil, fmt.Errorf("listing packages: %w", err)
	}

	var pkgs []string
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		pkg := strings.TrimSpace(line)
		if pkg == "" || unitTestExcludes[pkg] {
			continue
		}
		pkgs = append(pkgs, pkg)
	}
	if len(pkgs) == 0 {
		return nil, fmt.Errorf("go list ./... returned no testable packages")
	}
	return pkgs, nil
}

// Magefile runs the magefile's own Ginkgo suite. The suite is build-tagged
// like the magefile itself, so ordinary `go test ./...` and the go-list-based
// test:unit discovery cannot see it; this target is the canonical way to run
// it, used by CI's check job and the pre-push hook.
func (Test) Magefile() error {
	return sh.RunV("go", "test", "-tags", "mage", ".")
}

// Unit runs the unit test suite with coverage and the race detector, piping
// output through tparse for a colourful per-package summary table. The package
// set is discovered dynamically (see unitTestPackages); only unitTestExcludes
// is omitted.
func (Test) Unit() error {
	fmt.Println("Running unit tests...")

	pkgs, err := unitTestPackages()
	if err != nil {
		return err
	}

	// -race is not optional here: the notification path (internal/sdnotify) is
	// driven concurrently by the heartbeat, the reload watcher, and a deferred
	// Close, and its locking is only verified by specs that fail exclusively
	// under the race detector. The storage locks that serialise CA bootstrap
	// and the CRL cache are in the same position: specs exist purely to prove
	// those guarantees, and without -race they can pass by coincidence over a
	// genuine data race that only shows up as a corrupt CA under load. It
	// costs roughly 15% on the slowest package.
	testArgs := append([]string{"test", "-race", "-json", "-cover", "-coverprofile=coverage.out"}, pkgs...)
	testCmd := exec.Command("go", testArgs...)
	// -race needs cgo, which is on by default everywhere this runs -- but a
	// developer who has exported CGO_ENABLED=0 would get a build failure
	// instead of a test run, so set it rather than inherit it.
	testCmd.Env = append(os.Environ(), "CGO_ENABLED=1")
	tparseCmd := exec.Command("go", "tool", "tparse", "-all")

	pipe, err := testCmd.StdoutPipe()
	if err != nil {
		return err
	}
	testCmd.Stderr = os.Stderr
	tparseCmd.Stdin = pipe
	tparseCmd.Stdout = os.Stdout
	tparseCmd.Stderr = os.Stderr

	if err := testCmd.Start(); err != nil {
		return err
	}
	if err := tparseCmd.Start(); err != nil {
		testCmd.Wait() //nolint:errcheck
		return err
	}

	testErr := testCmd.Wait()
	tparseErr := tparseCmd.Wait()

	if testErr != nil {
		return testErr
	}
	return tparseErr
}

// publishedMixinAlerts and publishedMixinConfigKeys are the monitoring mixin's
// alert names and _config keys as published. releasing/versioning.md (item 6 of "What the
// version number promises") covers both: routing and silences are keyed on the
// alert names, and an override on a renamed _config key silently does nothing.
// So a name here that the mixin no longer renders is a rename or a removal,
// and needs a major release. A name the mixin renders and these lists lack is
// an addition, which is allowed; add it here when it ships, so that it is
// protected from then on.
var publishedMixinAlerts = []string{
	"VxCadnoExporterDown",
	"VxCadnoScrapeFailing",
	"VxCadnoNotReady",
	"VxCadnoDestructiveOperationsHigh",
	"VxCadnoCleanIncomplete",
	"VxCadnoOpenBaoUnauthenticated",
	"VxCadnoSignerUnresponsive",
	"VxCadnoCertificateExpiringSoon",
	"VxCadnoCertificateExpiringCritical",
	"VxCadnoCRLExpiringSoon",
	"VxCadnoCRLExpired",
	"VxCadnoUpstreamCRLExpiringSoon",
	"VxCadnoUpstreamCRLExpired",
	"VxCadnoUpstreamCRLDiscarded",
	"VxCadnoUpstreamCRLRegressed",
	"VxCadnoUpstreamCRLRemoved",
	"VxCadnoUpstreamCRLNeverRead",
	"VxCadnoUpstreamCRLRefreshFailing",
	"VxCadnoUpstreamCRLFetchFailing",
	"VxCadnoUpstreamCRLNeverFetched",
	"VxCadnoUpstreamCRLFetchStale",
	"VxCadnoClientCRLUnusable",
	"VxCadnoClientCRLStale",
	"VxCadnoClientCRLRefusals",
	"VxCadnoLeafCertificateExpiringSoon",
	"VxCadnoLeafCertificateExpiringCritical",
	"VxCadnoLeafCertificateExpired",
	"VxCadnoCertificateRequestPending",
	"VxCadnoCRLUpdateFailing",
	"VxCadnoSupersedeFailing",
	"VxCadnoCRLSyncFailing",
	"VxCadnoOCSPIndexSyncFailing",
	"VxCadnoInventoryTampered",
	"VxCadnoInventoryUnreadable",
	"VxCadnoCRLStale",
	"VxCadnoKubernetesExportFailing",
	"VxCadnoKubernetesExportNotRunning",
	"VxCadnoFileExportStale",
	"VxCadnoManagedCertificateNeverIssued",
	"VxCadnoManagedCertificateReissueFailing",
}

var publishedMixinConfigKeys = []string{
	"alertLabels",
	"caExpiryCriticalSeconds",
	"caExpiryWarningSeconds",
	"cleanFailureWindow",
	"clientCRLRefusalWindow",
	"clientCRLStaleSeconds",
	"clientCRLUnusableFor",
	"crlChainFetchFailureThreshold",
	"crlChainFetchStaleSeconds",
	"crlChainFetchWindow",
	"crlChainFor",
	"crlChainWindow",
	"crlExpiryWarningSeconds",
	"crlLagFor",
	"crlSyncFor",
	"crlSyncThreshold",
	"crlSyncWindow",
	"crlUpdateFor",
	"crlUpdateThreshold",
	"crlUpdateWindow",
	"destructiveOpsThreshold",
	"destructiveOpsWindow",
	"downFor",
	"expiryFor",
	"fileExportStaleAfterSeconds",
	"fileExportStaleFor",
	"inventoryTamperWindow",
	"inventoryUnreadableFor",
	"inventoryUnreadableThreshold",
	"inventoryUnreadableWindow",
	"k8sExportFailingFor",
	"k8sExportNotRunningFor",
	"leafExpiryCriticalSeconds",
	"leafExpiryWarningSeconds",
	"managedCertNeverIssuedFor",
	"managedCertReissueFailingFor",
	"ocspIndexSyncFor",
	"ocspIndexSyncThreshold",
	"ocspIndexSyncWindow",
	"openBaoUnauthenticatedFor",
	"vxCadnoSelector",
	"pendingFor",
	"readyFor",
	"scrapeFor",
	"signerUnresponsiveFor",
	"supersedeFor",
	"supersedeWindow",
	"upstreamCRLExpiryWarningFraction",
	"upstreamCRLExpiryWarningSeconds",
}

// retiredMixinConfigKeys are _config keys a release published and the rename
// to vx-cadno (#738) replaced, each mapped to its replacement. They are
// deliberately absent from publishedMixinConfigKeys. jsonnet ignores an
// override of a key nothing reads, so an operator's override of one would
// silently stop applying; mixin/config.libsonnet asserts on each instead, and
// verifyMixinRefusesRetiredKeys holds it to that.
var retiredMixinConfigKeys = map[string]string{
	"openvoxCASelector": "vxCadnoSelector",
}

// verifyMixinRefusesRetiredKeys renders the mixin once per retired _config key,
// with that key overridden, and requires the render to fail naming the key that
// replaced it. Called from Test.Mixin; it needs jsonnet.
func verifyMixinRefusesRetiredKeys() error {
	return mixinRefusesRetiredKeys(retiredMixinConfigKeys, renderMixinWithKey)
}

// renderMixinWithKey renders the mixin's alerts with the _config key key
// overridden, returning jsonnet's combined output and its error.
func renderMixinWithKey(key string) ([]byte, error) {
	expr := fmt.Sprintf("((import 'mixin/mixin.libsonnet') + { _config+:: { %s: 'job=\"x\"' } }).prometheusAlerts", key)
	return exec.Command("jsonnet", "-J", "mixin", "-e", expr).CombinedOutput()
}

// mixinRefusesRetiredKeys is verifyMixinRefusesRetiredKeys with the render
// passed in, so its judgement can be specced without jsonnet: each key in
// retired, mapped to its replacement, must make render fail, naming the
// replacement.
func mixinRefusesRetiredKeys(retired map[string]string, render func(key string) ([]byte, error)) error {
	for old, replacement := range retired {
		out, err := render(old)
		if err == nil {
			return fmt.Errorf("the mixin renders with the retired _config key %s set, so an operator's "+
				"override of it is silently ignored; mixin/config.libsonnet must refuse it", old)
		}
		if !strings.Contains(string(out), replacement) {
			return fmt.Errorf("the mixin refuses the retired _config key %s without naming %s, its "+
				"replacement: %s", old, replacement, strings.TrimSpace(string(out)))
		}
	}
	return nil
}

// verifyMixinPublishedNames refuses a published alert name or _config key the
// rendered mixin no longer has. Additions pass. Called from Test.Mixin, which
// renders the mixin; it needs jsonnet, so it is not part of dev:check.
func verifyMixinPublishedNames(alerts, configKeys []string) error {
	var problems []string
	for _, pub := range []struct {
		what      string
		published []string
		rendered  []string
	}{
		{"alert", publishedMixinAlerts, alerts},
		{"_config key", publishedMixinConfigKeys, configKeys},
	} {
		have := make(map[string]bool, len(pub.rendered))
		for _, n := range pub.rendered {
			have[n] = true
		}
		for _, n := range pub.published {
			if !have[n] {
				problems = append(problems, fmt.Sprintf("published %s %s is gone", pub.what, n))
			}
		}
	}
	if len(problems) > 0 {
		return fmt.Errorf("%s: renaming or removing a published mixin alert or _config key is a breaking "+
			"change and needs a major release (docs/development/releasing/versioning.md); if this one is deliberate, "+
			"remove it from publishedMixinAlerts or publishedMixinConfigKeys in that release",
			strings.Join(problems, "; "))
	}
	return nil
}

// mixinNames renders the mixin's alert names and _config keys with jsonnet.
func mixinNames() (alerts, configKeys []string, err error) {
	for _, q := range []struct {
		expr string
		into *[]string
	}{
		{"[r.alert for g in (import 'mixin/mixin.libsonnet').prometheusAlerts.groups for r in g.rules if std.objectHas(r, 'alert')]", &alerts},
		{"std.objectFields((import 'mixin/mixin.libsonnet')._config)", &configKeys},
	} {
		out, err := sh.Output("jsonnet", "-J", "mixin", "-e", q.expr)
		if err != nil {
			return nil, nil, fmt.Errorf("rendering the mixin's names: %w", err)
		}
		if err := json.Unmarshal([]byte(out), q.into); err != nil {
			return nil, nil, fmt.Errorf("decoding the mixin's names: %w", err)
		}
	}
	return alerts, configKeys, nil
}

// mixinRendering is one way Test.Mixin renders the mixin: the file it writes
// under .test-output, a jsonnet object merged over the mixin (empty for the
// defaults), and the mixin/ tests file that runs against it.
// mixinRendering is one configuration of the mixin Test.Mixin renders:
// the file it writes, the Jsonnet override that configures it (empty for the
// defaults), the promtool suite that runs against it, and the vxCadnoSelector
// that configuration selects, which mixinSelectorProblems holds every rule to.
type mixinRendering struct{ rendered, override, tests, selector string }

// mixinRenderings are the renderings Test.Mixin checks. Each tests file names
// its rendering in its rule_files, so the two have to agree; the path is
// relative to that file, hence the ../ there. The other renderings exist
// because some rule terms change nothing at the default configuration:
// upstreamCRLExpiryWarningSeconds is a floor that defaults to 0, so only a
// non-zero one can show the floor arm of VxCadnoUpstreamCRLExpiringSoon
// doing anything; that rendering also moves upstreamCRLExpiryWarningFraction
// off its default, so the cases there show the rule reads that key too. And at
// the default selector every job label is "vx-cadno", the program's own name,
// so only another selector shows a description reading the job from the
// series rather than printing the name.
var mixinRenderings = []mixinRendering{
	{"mixin-alerts.yaml", "", "tests.yaml", mixinDefaultSelector},
	{"mixin-alerts-floor.yaml",
		"{ _config+:: { upstreamCRLExpiryWarningSeconds: 86400, upstreamCRLExpiryWarningFraction: 0.2 } }",
		"tests-floor.yaml", mixinDefaultSelector},
	{"mixin-alerts-selector.yaml", `{ _config+:: { vxCadnoSelector: 'job="pki/vx-cadno"' } }`,
		"tests-selector.yaml", `job="pki/vx-cadno"`},
}

// mixinDefaultSelector is vxCadnoSelector's default in mixin/config.libsonnet.
const mixinDefaultSelector = `job="vx-cadno"`

// mixinSeriesRe matches the name of a series vx-cadno exports.
var mixinSeriesRe = regexp.MustCompile(`\bvx_cadno_[a-z0-9_]+`)

// mixinSelectorProblems reports each series a rendered rule's expression
// names without opening its matcher with selector. Every rule substitutes
// vxCadnoSelector into its matchers, first, so a rule that hard-coded the
// default job or dropped the selector would still render, parse and pass its
// promtool cases, which only ever reach the rules they name: under any other
// selector it would match nothing and never fire. Only exprs are read; the
// annotations name series in prose.
func mixinSelectorProblems(rendered []byte, selector string) ([]string, error) {
	var doc struct {
		Groups []struct {
			Rules []struct {
				Alert  string `yaml:"alert"`
				Record string `yaml:"record"`
				Expr   string `yaml:"expr"`
			} `yaml:"rules"`
		} `yaml:"groups"`
	}
	if err := yaml.Unmarshal(rendered, &doc); err != nil {
		return nil, err
	}
	var problems []string
	series := 0
	for _, g := range doc.Groups {
		for _, r := range g.Rules {
			for _, m := range mixinSeriesRe.FindAllStringIndex(r.Expr, -1) {
				series++
				if !strings.HasPrefix(r.Expr[m[1]:], "{"+selector) {
					problems = append(problems, fmt.Sprintf("%s%s: %s does not select %s",
						r.Alert, r.Record, r.Expr[m[0]:m[1]], selector))
				}
			}
		}
	}
	if series == 0 {
		return nil, errors.New("no rule expression names a vx_cadno_ series")
	}
	return problems, nil
}

// unwiredMixinSuites returns the suites, paths to mixin tests files, that no
// rendering runs.
func unwiredMixinSuites(suites []string, renderings []mixinRendering) []string {
	var unwired []string
	for _, suite := range suites {
		wired := false
		for _, r := range renderings {
			wired = wired || filepath.Base(suite) == r.tests
		}
		if !wired {
			unwired = append(unwired, suite)
		}
	}
	return unwired
}

// Mixin renders the Jsonnet monitoring mixin and checks the alerting rules it
// produces: `promtool check rules` for syntax, then `promtool test rules` for
// the behaviour of the ones whose expressions are not simple thresholds (see
// mixin/tests.yaml). It renders twice more: with a one-day
// upstreamCRLExpiryWarningSeconds and a fraction of a fifth, for
// mixin/tests-floor.yaml, since the floor defaults to 0, where its arm of
// VxCadnoUpstreamCRLExpiringSoon changes nothing a test could see; and with
// the selector mixin/README.md shows, for mixin/tests-selector.yaml. Every
// rendering's rules are also held to its selector by mixinSelectorProblems,
// which reaches the rules no promtool case names.
//
// The mixin ships rules but no Go code, so nothing else in the suite would
// notice a malformed selector substitution, or an expression that parses fine
// and silently never matches. Skips with a message when jsonnet or promtool is
// absent, so a contributor without them can still run everything else.
func (Test) Mixin() error {
	fmt.Println("Checking the monitoring mixin...")

	for _, tool := range []string{"jsonnet", "promtool"} {
		if _, err := exec.LookPath(tool); err != nil {
			fmt.Printf("Skipping mixin checks: %s not found in PATH\n", tool)
			return nil
		}
	}

	if err := os.MkdirAll(".test-output", 0755); err != nil {
		return err
	}
	// A tests file no rendering names would never run, and CI would stay
	// green, so every mixin/tests*.yaml must be one of mixinRenderings.
	suites, err := filepath.Glob(filepath.Join("mixin", "tests*.yaml"))
	if err != nil {
		return err
	}
	if unwired := unwiredMixinSuites(suites, mixinRenderings); len(unwired) > 0 {
		return fmt.Errorf("%s not run: add a rendering for each to mixinRenderings",
			strings.Join(unwired, ", "))
	}
	for _, r := range mixinRenderings {
		mixin := "(import 'mixin/mixin.libsonnet')"
		if r.override != "" {
			mixin += " + " + r.override
		}
		rendered := filepath.Join(".test-output", r.rendered)
		out, err := sh.Output("jsonnet", "-S", "-J", "mixin",
			"-e", "std.manifestYamlDoc(("+mixin+").prometheusAlerts)")
		if err != nil {
			return fmt.Errorf("rendering the mixin: %w", err)
		}
		if err := os.WriteFile(rendered, []byte(out), 0600); err != nil {
			return fmt.Errorf("writing %s: %w", rendered, err)
		}
		problems, err := mixinSelectorProblems([]byte(out), r.selector)
		if err != nil {
			return fmt.Errorf("reading %s: %w", rendered, err)
		}
		if len(problems) > 0 {
			return fmt.Errorf("%s: rules that ignore vxCadnoSelector:\n  %s",
				rendered, strings.Join(problems, "\n  "))
		}
		if err := sh.RunV("promtool", "check", "rules", rendered); err != nil {
			return err
		}
		if err := sh.RunV("promtool", "test", "rules", filepath.Join("mixin", r.tests)); err != nil {
			return err
		}
	}
	alerts, configKeys, err := mixinNames()
	if err != nil {
		return err
	}
	if err := verifyMixinPublishedNames(alerts, configKeys); err != nil {
		return err
	}
	return verifyMixinRefusesRetiredKeys()
}

// IntegCompose builds the binaries locally then runs the multi-host compose
// integration test suite, tearing down on exit.
func (Test) IntegCompose() error {
	mg.Deps(Build{}.All)
	fmt.Println("Building compose images...")
	if err := runCompose(nil, "-f", "test/compose.yml", "build"); err != nil {
		return err
	}

	fmt.Println("Running compose integration tests...")
	err := runCompose(nil, "-f", "test/compose.yml", "up",
		"--exit-code-from", "test-runner",
		"--abort-on-container-exit")

	fmt.Println("Tearing down compose stack...")
	_ = runCompose(nil, "-f", "test/compose.yml", "down", "--volumes")

	return err
}

// IntegComposeFIPS is like IntegCompose but compiles with
// GOEXPERIMENT=boringcrypto so the compose integration suite runs against the
// FIPS-compliant binary.
func (Test) IntegComposeFIPS() error {
	mg.Deps(Build{}.FIPS)
	fmt.Println("Building compose images (FIPS build)...")
	if err := runCompose(nil, "-f", "test/compose.yml", "build"); err != nil {
		return err
	}

	fmt.Println("Running compose integration tests (FIPS build)...")
	err := runCompose(nil, "-f", "test/compose.yml", "up",
		"--exit-code-from", "test-runner",
		"--abort-on-container-exit")

	fmt.Println("Tearing down compose stack...")
	_ = runCompose(nil, "-f", "test/compose.yml", "down", "--volumes")

	return err
}

// LoadCompose is like IntegCompose but also enables the concurrency / load
// tests (DO_LOAD=true).
func (Test) LoadCompose() error {
	mg.Deps(Build{}.All)
	extra := map[string]string{"DO_LOAD": "true"}

	fmt.Println("Building compose images...")
	if err := runCompose(extra, "-f", "test/compose.yml", "build"); err != nil {
		return err
	}

	fmt.Println("Running compose integration + load tests...")
	err := runCompose(extra, "-f", "test/compose.yml", "up",
		"--exit-code-from", "test-runner",
		"--abort-on-container-exit")

	fmt.Println("Tearing down compose stack...")
	_ = runCompose(extra, "-f", "test/compose.yml", "down", "--volumes")

	return err
}

// Bench builds the binaries locally then runs the k6 load test suite
// (correctness, throughput, saturation ramp) against a dedicated compose stack
// (test/compose-bench.yml). Requires podman-compose and network access to pull
// grafana/k6:latest on first run.
func (Test) Bench() error {
	mg.Deps(Build{}.All)
	sysEnv := systemInfo()

	fmt.Println("Building compose images for benchmark...")
	if err := runCompose(sysEnv, "-f", "test/compose-bench.yml", "build"); err != nil {
		return err
	}

	fmt.Println("Running k6 load tests...")
	err := runCompose(sysEnv, "-f", "test/compose-bench.yml", "up",
		"--exit-code-from", "k6",
		"--abort-on-container-exit")

	fmt.Println("Tearing down bench stack...")
	_ = runCompose(sysEnv, "-f", "test/compose-bench.yml", "down", "--volumes")

	return err
}

// FailureLogHelpers runs the regression suite for the compose harnesses'
// failure-log dump (test/failure-log.sh): the helper that decides what a
// container-suite failure leaves behind for whoever has to read it.
//
// It drives the helper against a stub compose command serving a fixture shaped
// like the restart loop of issue #281 -- a CA replica whose reason for dying
// appears only in its first start attempt, in a log far longer than the tail
// depth. A dump that reverted to a tail would print plenty and still not reach
// the reason, which is indistinguishable from a working one by inspection but
// fails here.
//
// Runs on the host in under a second and needs no container runtime, so it is
// a separate target rather than a step inside Puppet or BackendsRedis -- both
// of which it covers, since both harnesses share the helper, as does the
// round-trip suite Migration runs. CI runs it in the
// unit job, in parallel with those two rather than gating them; the note on
// that step in ci.yml says why gating would be the wrong trade here.
func (Test) FailureLogHelpers() error {
	fmt.Println("Running failure-log helper tests...")
	return sh.RunV("bash", "test/failure-log-test.sh")
}

// FixtureCommands runs the regression suite for test/fixture-commands.sh, the
// integration fixture image's command contract.
//
// The contract exists because a command satisfied only by whatever the base
// image happens to ship is not declared: on 2026-09-10 the rolling stream10 tag
// dropped diffutils, nothing had ever asked for the suite's one `diff` call, and
// the assertion that broke reported a certificate-content mismatch on files that
// were byte for byte identical. A missing binary was indistinguishable from a
// defect in the code under test.
//
// Every branch that makes the contract useful is a failing branch, and CI only
// ever takes the passing one, so each is exercised here instead -- including the
// two that would otherwise re-create that dishonesty: a size check loose enough
// to let `diff` go, and a dead recorder reporting "nothing was missing". The
// suite builds a stub directory that IS the whole PATH rather than a prefix,
// because prepending proves nothing about a command meant to be absent.
//
// Host-side, no container runtime, sub-second, so it rides in the unit job like
// FailureLogHelpers. The mutations that need a real image are in
// docs/development/testing/container-guards.md, "Fixture image command contract".
func (Test) FixtureCommands() error {
	fmt.Println("Running fixture command contract tests...")
	return sh.RunV("bash", "test/fixture-commands-test.sh")
}

// Puppet builds the Puppet stack images (puppet-master, puppet-client) and runs
// the full Puppet integration test suite: CA TLS, catalog application,
// PuppetDB reporting, exported resources, and CRL revocation enforcement.
//
// Requires podman-compose (or docker compose) and network access to pull, on
// first run, the Debian and UBI 10 base images the fixture Dockerfiles name and
// the OpenVoxDB and PostgreSQL images test/compose-puppet.yml pins.
func (Test) Puppet() error {
	mg.Deps(Build{}.All)
	fmt.Println("Building compose images for puppet stack...")
	if err := runCompose(nil, "-f", "test/compose-puppet.yml", "build"); err != nil {
		return err
	}

	fmt.Println("Running puppet stack integration tests...")
	return sh.RunV("bash", "test/puppet/puppet-stack.sh", "--up")
}

// MigrationHelpers runs the regression suite for the migration suite's HTTP
// helpers (test/migration/http-helpers.sh): the retry bound and the failure
// diagnostics that issue #208 was filed about. It drives them against a real
// curl talking to a deliberately unreliable local server, so the truncated
// transfer, refused connection and 5xx cases are exercised rather than
// simulated.
//
// Runs on the host in seconds and needs no container runtime, which is why it
// is a separate target from Migration below rather than a step inside it --
// nothing here should have to wait on a JVM Puppet Server booting. CI runs it
// ahead of Migration in the same job.
//
// Requires bash, curl and python3.
func (Test) MigrationHelpers() error {
	fmt.Println("Running migration HTTP helper tests...")
	return sh.RunV("bash", "test/migration/http-helpers-test.sh")
}

// Migration builds the vx-cadno image and runs the migration integration test
// suites. The first imports a genuine VoxPupuli Puppet Server CA into
// vx-cadno, then verifies that the migrated CA can serve old certs, sign new
// ones, revoke, and clean. The second hands one cadir between OpenVox Server
// and vx-cadno and back twice, with each issuing and revoking on what the
// other left (test/roundtrip/roundtrip.sh). It runs even when the first fails,
// so a red job reports both.
//
// Requires a container runtime and network access to pull the pinned
// ghcr.io/openvoxproject/openvoxserver image both compose files name, on first run.
func (Test) Migration() error {
	mg.Deps(Build{}.All)
	fmt.Println("Building compose images for migration test...")
	if err := runCompose(nil, "-f", "test/compose-migration.yml", "build"); err != nil {
		return err
	}

	fmt.Println("Running migration integration tests...")
	err := runCompose(nil, "-f", "test/compose-migration.yml", "up",
		"--exit-code-from", "test-runner",
		"--abort-on-container-exit")

	fmt.Println("Tearing down migration stack...")
	_ = runCompose(nil, "-f", "test/compose-migration.yml", "down", "--volumes")

	// The round trip builds the same vx-cadno-integ:latest image itself
	// (cached after the build above), so it does not depend on this target
	// having run; it stops and starts its two services itself and tears its
	// stack down.
	fmt.Println("Running OpenVox Server round-trip tests...")
	rtErr := sh.RunV("bash", "test/roundtrip/roundtrip.sh")

	return errors.Join(err, rtErr)
}

// BackendsRedis builds the vx-cadno image and runs the full Puppet stack
// integration suite against a Redis-backed CA topology with two replicas
// sharing a single Redis prefix. Validates: catalog application end-to-end
// over Redis-backed storage; cert blobs offloaded to Redis (not local disk);
// distributed bootstrap lock when two CAs race; cross-replica state
// visibility; concurrent CSR submissions split across replicas with atomic
// appends to the decomposed inventory.
//
// Requires podman-compose (or docker compose) and network access to pull
// docker.io/redis:7-alpine plus the same images as Test:Puppet.
func (Test) BackendsRedis() error {
	mg.Deps(Build{}.All)
	fmt.Println("Building compose images for Redis-backend stack...")
	if err := runCompose(nil, "-f", "test/compose-backends-redis.yml", "build"); err != nil {
		return err
	}

	fmt.Println("Running Redis-backend integration tests...")
	return sh.RunV("bash", "test/backends/redis-stack.sh", "--up")
}

// BackendsRedisGo brings up a throwaway Redis via test/compose-backends-redis-go.yml
// and runs the Redis-backend Go integration suite (internal/storage, build tag
// `redis_integration`) against it, then tears Redis down. This mirrors the
// postgres/mysql/etcd Go-suite targets; it is distinct from BackendsRedis,
// which runs the full-stack bash TAP suite against a Puppet topology. Both are
// wired into CI so neither the bash suite nor the Go suite is left unrun.
//
// Requires podman-compose (or docker compose) and network access to pull
// docker.io/redis:7-alpine. The suite runs under -race, so it also needs cgo
// and a C compiler, as test:unit does.
func (Test) BackendsRedisGo() error {
	const addr = "127.0.0.1:56379"

	fmt.Println("Starting Redis backend service...")
	if err := runCompose(nil, "-f", "test/compose-backends-redis-go.yml", "up", "-d", "--wait"); err != nil {
		return err
	}
	defer func() {
		fmt.Println("Tearing down Redis backend service...")
		_ = runCompose(nil, "-f", "test/compose-backends-redis-go.yml", "down", "--volumes")
	}()

	fmt.Println("Running Redis-backend Go integration tests...")
	// The suite is concurrent by design since the inventory decomposition
	// (cross-replica append storms, duplicate-serial races, a full-cap prune),
	// so it runs under the race detector like its etcd counterpart; -race
	// needs cgo, hence the explicit CGO_ENABLED override of the repository's
	// CGO_ENABLED=0 default.
	return sh.RunWithV(
		map[string]string{"VX_CADNO_TEST_REDIS_ADDR": addr, "CGO_ENABLED": "1"},
		"go", "test", "-tags", "redis_integration", "-race", "-count=1", "./internal/storage/...",
	)
}

// BackendsPostgres brings up a throwaway PostgreSQL via
// test/compose-backends-postgres.yml and runs the SQL-backend Go integration suite
// (internal/storage, build tag `postgres_integration`) against it, then tears
// the database down. Validates the PostgreSQL dialect: upsert, FOR UPDATE
// AppendLine atomicity across two backends, and pg_advisory_lock mutual
// exclusion.
//
// Runs under the race detector, like BackendsEtcd and the unit suite: the
// dialect specs it covers are the concurrent ones — two backends contending on
// AppendLine, and pg_advisory_lock mutual exclusion — and they assert coarse
// outcomes (a row count, an exclusion) that cannot observe an unsynchronised
// write behind them. -race needs cgo, which is on by default everywhere this
// runs -- CGO_ENABLED=1 is set rather than inherited because the standard build
// is CGO_ENABLED=0 (CONTRIBUTING.md, both Dockerfiles), so a developer who has
// exported it would get a build failure instead of a test run. Test.Unit sets
// it for the same reason.
//
// Cost, since Test.Unit quotes one: immaterial here. The whole job -- container
// start, schema, suite -- ran 118s under -race on CI, against 154s for the
// already-raced etcd job, and the suite itself is seconds. Unlike test:unit,
// where the 15% is worth naming, the container dominates.
//
// Requires podman-compose (or docker compose), a C compiler (for -race), and
// network access to pull docker.io/postgres:16-alpine.
func (Test) BackendsPostgres() error {
	const dsn = "postgres://puppetca:puppetca@127.0.0.1:55432/puppetca?sslmode=disable"

	fmt.Println("Starting PostgreSQL backend service...")
	if err := runCompose(nil, "-f", "test/compose-backends-postgres.yml", "up", "-d", "--wait"); err != nil {
		return err
	}
	defer func() {
		fmt.Println("Tearing down PostgreSQL backend service...")
		_ = runCompose(nil, "-f", "test/compose-backends-postgres.yml", "down", "--volumes")
	}()

	fmt.Println("Running PostgreSQL-backend integration tests...")
	return sh.RunWithV(
		map[string]string{"VX_CADNO_TEST_POSTGRES_DSN": dsn, "CGO_ENABLED": "1"},
		"go", "test", "-tags", "postgres_integration", "-race", "-count=1", "./internal/storage/...",
	)
}

// BackendsMySQL brings up a throwaway MySQL via test/compose-backends-mysql.yml and
// runs the SQL-backend Go integration suite (internal/storage, build tag
// `mysql_integration`) against it, then tears the database down. Validates the
// MySQL/MariaDB dialect: LONGBLOB widening, ON DUPLICATE KEY upsert, FOR UPDATE
// AppendLine atomicity (with InnoDB deadlock retry) across two backends, and
// GET_LOCK mutual exclusion.
//
// Runs under the race detector for the same reason BackendsPostgres does, and
// with more to catch: the InnoDB deadlock retry means an AppendLine spec can
// pass by retrying over a race rather than by excluding it. -race needs cgo,
// which is on by default everywhere this runs -- CGO_ENABLED=1 is set rather
// than inherited because the standard build is CGO_ENABLED=0, so a developer
// who has exported it would get a build failure instead of a test run.
//
// Cost: 141s for the whole CI job under -race, container start included, so the
// race detector is not the term that matters here either.
//
// Requires podman-compose (or docker compose), a C compiler (for -race), and
// network access to pull docker.io/mysql:8.
func (Test) BackendsMySQL() error {
	const dsn = "puppetca:puppetca@tcp(127.0.0.1:53306)/puppetca"

	fmt.Println("Starting MySQL backend service...")
	if err := runCompose(nil, "-f", "test/compose-backends-mysql.yml", "up", "-d", "--wait"); err != nil {
		return err
	}
	defer func() {
		fmt.Println("Tearing down MySQL backend service...")
		_ = runCompose(nil, "-f", "test/compose-backends-mysql.yml", "down", "--volumes")
	}()

	fmt.Println("Running MySQL-backend integration tests...")
	return sh.RunWithV(
		map[string]string{"VX_CADNO_TEST_MYSQL_DSN": dsn, "CGO_ENABLED": "1"},
		"go", "test", "-tags", "mysql_integration", "-race", "-count=1", "./internal/storage/...",
	)
}

// BackendsOpenBao brings up a throwaway OpenBao dev server via
// test/compose-backends-openbao.yml, configures its transit engine and an AppRole
// scoped to a "test-*" key prefix (deliberately broader than a production
// policy — it grants "create" and covers the key TestLiveGenerateThenLoad
// makes; see configureOpenBaoForTests and docs/openbao-transit.md for the
// tighter single-key policy a real deployment should use), runs the
// OpenBao-backend Go integration suite (internal/signer/openbao, build tag
// openbao_integration) against it, then tears the server down.
//
// Unlike the Postgres/MySQL/Redis-Go targets, the service needs configuring
// (transit engine, key, AppRole, policy) between "container is up" and
// "run go test" — done here via the same Go SDK internal/signer/openbao itself
// depends on, rather than shelling out to the openbao CLI inside the container.
//
// Requires podman-compose (or docker compose) and network access to pull
// docker.io/openbao/openbao:2.5.5.
func (Test) BackendsOpenBao() error {
	const (
		addr       = "http://127.0.0.1:58200"
		rootToken  = "root"
		roleName   = "test-role"
		policyName = "test-policy"
		keyName    = "test-key"
	)

	fmt.Println("Starting OpenBao backend service...")
	if err := runCompose(nil, "-f", "test/compose-backends-openbao.yml", "up", "-d", "--wait"); err != nil {
		return err
	}
	defer func() {
		fmt.Println("Tearing down OpenBao backend service...")
		_ = runCompose(nil, "-f", "test/compose-backends-openbao.yml", "down", "--volumes")
	}()

	fmt.Println("Configuring OpenBao transit engine and AppRole...")
	roleID, secretID, err := configureOpenBaoForTests(addr, rootToken, roleName, policyName, keyName)
	if err != nil {
		return fmt.Errorf("configuring OpenBao: %w", err)
	}

	// Write the secret_id into a freshly created private temp dir (0700, random
	// name) rather than a fixed, predictable path in a shared /tmp: on a shared
	// or self-hosted runner a pre-planted symlink at a known path could
	// otherwise redirect this write.
	secretIDDir, err := os.MkdirTemp("", "vx-cadno-openbao-test")
	if err != nil {
		return fmt.Errorf("creating secret_id temp dir: %w", err)
	}
	defer os.RemoveAll(secretIDDir)
	secretIDFile := filepath.Join(secretIDDir, "secret-id")
	if err := os.WriteFile(secretIDFile, []byte(secretID), 0o600); err != nil {
		return fmt.Errorf("writing secret_id file: %w", err)
	}

	fmt.Println("Running OpenBao-backend integration tests...")
	return sh.RunWithV(
		map[string]string{
			"VX_CADNO_TEST_OPENBAO_ADDR":           addr,
			"VX_CADNO_TEST_OPENBAO_ROLE_ID":        roleID,
			"VX_CADNO_TEST_OPENBAO_SECRET_ID_FILE": secretIDFile,
			"VX_CADNO_TEST_OPENBAO_KEY_NAME":       keyName,
		},
		"go", "test", "-tags", "openbao_integration", "-count=1", "./internal/signer/openbao/...",
	)
}

// configureOpenBaoForTests sets up a freshly started OpenBao dev server for the
// integration suite: mounts the transit engine, creates keyName, enables
// AppRole auth, and attaches a policy scoped to "transit/keys/test-*" and
// "transit/sign/test-*" — broad enough to cover both the pre-created key and
// the fresh one TestLiveGenerateThenLoad creates, appropriate for a
// throwaway per-run instance. A production policy should instead name its
// one key exactly; see docs/openbao-transit.md. Returns the AppRole
// role_id and a freshly generated secret_id.
func configureOpenBaoForTests(addr, rootToken, roleName, policyName, keyName string) (roleID, secretID string, err error) {
	cfg := openbao.DefaultConfig()
	if cfg.Error != nil {
		return "", "", cfg.Error
	}
	cfg.Address = addr
	client, err := openbao.NewClient(cfg)
	if err != nil {
		return "", "", err
	}
	client.SetToken(rootToken)

	if err := client.Sys().Mount("transit", &openbao.MountInput{Type: "transit"}); err != nil {
		return "", "", fmt.Errorf("mounting transit engine: %w", err)
	}

	if _, err := client.Logical().Write("transit/keys/"+keyName, map[string]interface{}{
		"type": "rsa-2048",
	}); err != nil {
		return "", "", fmt.Errorf("creating transit key %q: %w", keyName, err)
	}

	if err := client.Sys().EnableAuthWithOptions("approle", &openbao.EnableAuthOptions{Type: "approle"}); err != nil {
		return "", "", fmt.Errorf("enabling approle auth: %w", err)
	}

	const policyHCL = `
path "transit/keys/test-*" { capabilities = ["read", "create", "update"] }
path "transit/sign/test-*" { capabilities = ["update"] }
`
	if err := client.Sys().PutPolicy(policyName, policyHCL); err != nil {
		return "", "", fmt.Errorf("writing policy %q: %w", policyName, err)
	}

	if _, err := client.Logical().Write("auth/approle/role/"+roleName, map[string]interface{}{
		"token_policies": policyName,
		"token_ttl":      "5m",
		"token_max_ttl":  "15m",
	}); err != nil {
		return "", "", fmt.Errorf("creating approle role %q: %w", roleName, err)
	}

	roleIDSecret, err := client.Logical().Read("auth/approle/role/" + roleName + "/role-id")
	if err != nil {
		return "", "", fmt.Errorf("reading role_id: %w", err)
	}
	roleID, ok := roleIDSecret.Data["role_id"].(string)
	if !ok {
		return "", "", fmt.Errorf("role-id response missing role_id")
	}

	secretIDSecret, err := client.Logical().Write("auth/approle/role/"+roleName+"/secret-id", nil)
	if err != nil {
		return "", "", fmt.Errorf("generating secret_id: %w", err)
	}
	secretID, ok = secretIDSecret.Data["secret_id"].(string)
	if !ok {
		return "", "", fmt.Errorf("secret-id response missing secret_id")
	}

	return roleID, secretID, nil
}

// BackendsEtcd runs the etcd-backend Go integration suite (build tag
// etcd_integration). The suite boots an in-process embedded etcd, so unlike the
// Redis suite it needs no external service, compose stack, or network pulls.
// The suite is heavily concurrent by design (cross-replica append races,
// contended locks), so it runs under the race detector; -race needs cgo, which
// is on by default everywhere this runs -- CGO_ENABLED=1 is set rather than
// inherited because the standard build is CGO_ENABLED=0, so a developer who
// has exported it would get a build failure instead of a test run.
func (Test) BackendsEtcd() error {
	fmt.Println("Running etcd-backend integration tests...")
	return sh.RunWithV(map[string]string{"CGO_ENABLED": "1"},
		"go", "test", "-tags", "etcd_integration", "-race", "-count=1", "./internal/storage/...")
}

// PuppetFIPS is like Puppet but compiles with GOEXPERIMENT=boringcrypto so the
// full Puppet stack integration suite runs against the FIPS-compliant binary.
func (Test) PuppetFIPS() error {
	mg.Deps(Build{}.FIPS)
	fmt.Println("Building compose images for puppet stack (FIPS build)...")
	if err := runCompose(nil, "-f", "test/compose-puppet.yml", "build"); err != nil {
		return err
	}

	fmt.Println("Running puppet stack integration tests (FIPS build)...")
	return sh.RunV("bash", "test/puppet/puppet-stack.sh", "--up")
}

// -- dev:* --------------------------------------------------------------------─

// checkModuleTidy reports whether tidy leaves the named files unchanged, and
// puts back exactly what it found either way.
//
// The bytes are snapshotted rather than restored with `git checkout --`, which
// cannot tell this function's edit from the developer's own uncommitted one:
// running Check mid dependency-bump used to discard the bump silently. The
// restore also runs when tidy itself fails — a tidy that rewrote one file and
// then errored would otherwise leave that rewrite behind, which is the one path
// the snapshot did not originally cover.
//
// Takes the directory and the tidy command so the behaviour can be asserted
// over synthetic files, the way verifyChartPinsIn and verifyDistVariantsIn are.
func checkModuleTidy(dir string, files []string, tidy func() error) error {
	before := map[string][]byte{}
	for _, f := range files {
		body, err := os.ReadFile(filepath.Join(dir, f))
		if err != nil {
			return fmt.Errorf("reading %s before the tidy check: %w", f, err)
		}
		before[f] = body
	}

	tidyErr := tidy()

	var untidy []string
	var restoreErrs []error
	for _, f := range files {
		path := filepath.Join(dir, f)
		after, err := os.ReadFile(path)
		if err != nil {
			// Unreadable or gone: exactly what the snapshot is for, so put it
			// back rather than only noting the failure. Collected, not returned,
			// so the other file is still restored — but surfaced unconditionally
			// below, because a tidy that deletes go.sum while leaving go.mod
			// alone must not report success.
			// Named as module drift rather than as a bare I/O fault, because that
			// is what it is: tidy removes go.sum outright when nothing needs it.
			restoreErrs = append(restoreErrs, fmt.Errorf(
				"%s could not be read back after the tidy check (tidy may have removed it); "+
					"run 'mage dev:tidy' and commit: %w", f, err))
			if werr := os.WriteFile(path, before[f], 0o644); werr != nil {
				restoreErrs = append(restoreErrs, fmt.Errorf("restoring %s: %w", f, werr))
			}
			continue
		}
		if bytes.Equal(after, before[f]) {
			continue
		}
		untidy = append(untidy, f)
		if werr := os.WriteFile(path, before[f], 0o644); werr != nil {
			restoreErrs = append(restoreErrs, fmt.Errorf("restoring %s: %w", f, werr))
		}
	}

	// tidy's own failure outranks untidiness — it means the check never ran —
	// but the files have been put back regardless.
	if tidyErr != nil {
		if len(restoreErrs) > 0 {
			return errors.Join(tidyErr, errors.Join(restoreErrs...))
		}
		return tidyErr
	}
	if len(untidy) > 0 {
		// Named from the arguments, not hardcoded: the function is generic over
		// the file list, and a message naming files the caller never passed sent
		// its own spec looking for a substring it could not rely on.
		subject := strings.Join(files, "/")
		if len(restoreErrs) > 0 {
			return fmt.Errorf("%s are not tidy (%s); run 'mage dev:tidy' and commit. "+
				"Additionally, while putting them back: %w",
				subject, strings.Join(untidy, ", "), errors.Join(restoreErrs...))
		}
		return fmt.Errorf("%s are not tidy (%s); run 'mage dev:tidy' and commit",
			subject, strings.Join(untidy, ", "))
	}
	if len(restoreErrs) > 0 {
		return errors.Join(restoreErrs...)
	}
	return nil
}

// unformattedGoFiles returns what `gofmt -l` prints for the Go files in the git
// checkout at dir: tracked ones, and new ones git does not ignore. Tooling kept
// in an ignored directory is not this project's to format, and `mage dev:tidy`
// does not reach it either.
func unformattedGoFiles(dir string) (string, error) {
	out, err := gitListFiles([]string{"-C", dir, "ls-files", "-z",
		"--cached", "--others", "--exclude-standard", "--deduplicate", "--", "*.go"})
	if err != nil {
		return "", fmt.Errorf("listing the Go files to check: %w", err)
	}
	args := []string{"-l"}
	for _, name := range strings.Split(strings.TrimSuffix(out, "\x00"), "\x00") {
		path := filepath.Join(dir, name)
		// The index still lists a file deleted from the working tree.
		if info, err := os.Lstat(path); err == nil && info.Mode().IsRegular() {
			args = append(args, path)
		} else if err != nil && !errors.Is(err, os.ErrNotExist) {
			return "", err
		}
	}
	// With no file named, gofmt formats its standard input and reports success.
	if len(args) == 1 {
		return "", fmt.Errorf("git lists no Go files under %s", dir)
	}
	return sh.Output("gofmt", args...)
}

// Check is the static half of the CI gate: the non-test checks, gathered behind
// one target. The suites run as separate ci.yml jobs, so a green dev:check is
// necessary and not sufficient -- deliberately not listed here, for the reason
// the next paragraph gives. Unlike `mage dev:tidy`, it is a non-mutating
// verifier -- it reports drift as a failure instead of silently fixing it, so
// CI catches untidy code and modules. gofmt -l prints unformatted files
// without rewriting them, and the tidiness step runs `go mod tidy` then
// restores go.mod/go.sum, treating any change as a failure.
//
// What it runs is the body below, which announces each phase as it goes; this
// comment deliberately does not list them. The list here was wrong twice --
// silently omitting the release-variant check, then the workflow guards -- and
// is one addition away from being wrong again, because a phase can be added
// without anyone thinking to look up here. A reader wanting the coverage runs
// the target or reads the banners.
func (Dev) Check() error {
	fmt.Println("Running verify...")
	out, err := unformattedGoFiles(".")
	if err != nil {
		return err
	}
	if out != "" {
		return fmt.Errorf("these files need formatting (run 'mage dev:tidy'):\n%s", out)
	}
	fmt.Println("Checking go mod tidy...")
	if err := checkModuleTidy(".", []string{"go.mod", "go.sum"}, func() error {
		return sh.Run("go", "mod", "tidy")
	}); err != nil {
		return err
	}
	fmt.Println("Running go vet...")
	if err := sh.Run("go", "vet", "./..."); err != nil {
		return err
	}
	fmt.Println("Checking release variant lists...")
	if err := verifyDistVariants(); err != nil {
		return err
	}
	fmt.Println("Checking the release job's confinement...")
	if err := verifyReleaseJobConfinement(); err != nil {
		return err
	}
	fmt.Println("Checking the workflows make the attestations docs/installing.md verifies...")
	if err := verifyAttestations(); err != nil {
		return err
	}
	fmt.Println("Checking the release is published only after its asset names are checked...")
	if err := verifyReleasePublishGate(); err != nil {
		return err
	}
	fmt.Println("Checking chart version pins...")
	if err := verifyChartPins(); err != nil {
		return err
	}
	fmt.Println("Checking mage targets named outside Go...")
	if err := verifyMageTargets(); err != nil {
		return err
	}
	fmt.Println("Checking shellcheck lints every maintainer script the packages ship...")
	if err := verifyShellcheckCoverage(); err != nil {
		return err
	}
	fmt.Println("Checking workflow base scoping...")
	if err := verifyWorkflowBaseScoping(); err != nil {
		return err
	}
	fmt.Println("Checking tag-triggered workflows restore no cache...")
	if err := verifyTagWorkflowsCold(); err != nil {
		return err
	}
	fmt.Println("Checking every checkout drops its credentials...")
	if err := verifyCheckoutCredentials(); err != nil {
		return err
	}
	fmt.Println("Checking the provisioning TTL against the CA's own default...")
	if err := verifyNodeTTL(); err != nil {
		return err
	}
	fmt.Println("Checking the provisioning backend aliases against the CA's own...")
	if err := verifyBackendAliases(); err != nil {
		return err
	}
	fmt.Println("Checking the required-check aggregates...")
	if err := verifyAggregateJobs(); err != nil {
		return err
	}
	fmt.Println("Checking the chart's backend spellings against the CA's own...")
	if err := verifyChartBackendAliases(); err != nil {
		return err
	}
	fmt.Println("Checking the images and the chart run the CA as one uid...")
	if err := verifyImageUIDs(); err != nil {
		return err
	}
	fmt.Println("Checking that every guard claiming dev:check is wired into it...")
	if err := verifyDevCheckWiring(); err != nil {
		return err
	}
	// Vet the three packages with non-Linux build-tagged files. Every CI check
	// runs on Linux, so internal/sdnotify/monotonic_other.go,
	// internal/storage/filelock_other.go and internal/ca's autosignpath_nolinux.go
	// and autosignpath_nounix.go are otherwise never compiled and can rot
	// unnoticed — while the comment in each of the first two names developer
	// workstations as the audience it serves. Each is scoped to its own package rather than
	// ./...: a module-wide cross-vet would make "every dependency must
	// type-check on this GOOS" a standing constraint on future dependency
	// choices, which is a much bigger commitment than these files need.
	//
	// The GOOS has to be one the file's own constraint actually selects, which
	// is why these are two steps and not one. filelock_other.go excludes darwin
	// (darwin has flock(2), so it takes filelock_unix.go), so the darwin vet
	// cannot cover it; windows is the natural choice for the platform that has
	// no flock(2) at all. That does hold internal/storage's dependencies —
	// bun, the SQLite driver, etcd and redis — to type-checking on windows;
	// they all do today, and the alternative is a guard that guards nothing.
	//
	// internal/ca rides on both: darwin selects autosignpath_nolinux.go, and
	// windows autosignpath_nounix.go as well. go vet compiles a package's tests
	// too, so its unix-only test files carry a build constraint saying so.
	fmt.Println("Vetting the non-Linux build of internal/sdnotify and internal/ca...")
	if err := sh.RunWith(map[string]string{"GOOS": "darwin", "GOARCH": "arm64"},
		"go", "vet", "./internal/sdnotify/...", "./internal/ca/..."); err != nil {
		return fmt.Errorf("go vet failed for GOOS=darwin: %w", err)
	}
	fmt.Println("Vetting the no-flock(2) build of internal/storage, and the non-unix build of internal/ca...")
	if err := sh.RunWith(map[string]string{"GOOS": "windows", "GOARCH": "amd64"},
		"go", "vet", "./internal/storage/...", "./internal/ca/..."); err != nil {
		return fmt.Errorf("go vet failed for GOOS=windows: %w", err)
	}
	return Dev{}.Lint()
}

// Lint runs golangci-lint over the whole module, teeing its output to
// .test-output/golangci-lint.log. A missing golangci-lint binary is a
// graceful skip (clear message, non-fatal) so dev:check still works in
// minimal environments; only an actual lint failure returns an error.
func (Dev) Lint() error {
	if _, err := exec.LookPath("golangci-lint"); err != nil {
		fmt.Println("SKIP: golangci-lint not found on PATH; skipping lint " +
			"(install: https://golangci-lint.run/welcome/install/)")
		return nil
	}

	fmt.Println("Running golangci-lint...")
	if err := os.MkdirAll(".test-output", 0755); err != nil {
		return err
	}
	logFile, err := os.Create(filepath.Join(".test-output", "golangci-lint.log"))
	if err != nil {
		return err
	}
	defer logFile.Close()

	out := io.MultiWriter(os.Stdout, logFile)
	errOut := io.MultiWriter(os.Stderr, logFile)
	if _, err := sh.Exec(nil, out, errOut, "golangci-lint", "run", "./..."); err != nil {
		return err
	}
	return nil
}

// govulncheckInstall installs the govulncheck version ci.yml pins. Renovate's
// custom manager for it reads this file, the workflows (ci.yml and
// vulncheck-schedule.yml), the verify-release-tag action and CONTRIBUTING.md,
// so one bump moves every copy, and a magefile spec fails if they disagree.
const govulncheckInstall = "go install golang.org/x/vuln/cmd/govulncheck@v1.11.0"

// vulncheckAcceptance is one reachable finding that Vulncheck reports without
// failing: the advisory, the one scan target it is accepted in, and why.
type vulncheckAcceptance struct {
	osv    string // the advisory's GO- ID, as govulncheck reports it
	target string // a release variant's name, or "magefile"
	reason string // why the finding does not affect what that target builds
}

// vulncheckAccepted lists the reachable findings Vulncheck tolerates. Each
// entry is a reviewed decision, and is narrow on purpose:
//
//   - It covers its own scan target only. The same advisory reached from any
//     other target still fails, so accepting a finding in the build tooling
//     never accepts it in a shipped binary.
//   - It must keep matching. An entry whose advisory is no longer reachable in
//     its target fails the scan, so a fixed or removed dependency takes its
//     acceptance with it rather than leaving an exemption nobody re-reads.
//     A target this host does not scan (a FIPS variant off its own
//     architecture) is not judged.
//
// Imported-only and module-only findings never fail, so they are never listed.
var vulncheckAccepted = []vulncheckAcceptance{}

// Vulncheck runs govulncheck over every release variant this host can load
// and over the magefile, teeing a summary of each scan to
// .test-output/govulncheck.log. It fails on a vulnerability the code can
// reach, unless vulncheckAccepted accepts that advisory for that scan, and
// lists, without failing on, one that is only in an imported package or a
// required module.
//
// It exits 3 when a scan finds a reachable vulnerability it does not accept,
// and 1 for every other failure: a scan that could not run, output it cannot
// read, or an accepted finding that is no longer there.
//
// It also writes .test-output/govulncheck-findings.md, a Markdown account of
// what fails, when and only when something does other than a scan that could
// not run: the scheduled scan of main turns that file into its tracking issue.
// Under GitHub Actions the same account goes to the job summary, and each
// finding that fails is annotated.
//
// VulncheckSince is the same scan for a pull request: it fails only on what
// the change adds.
//
// It is not part of dev:check, which needs no network: govulncheck reads
// vuln.go.dev, so its verdict on unchanged code changes whenever an advisory
// is published.
//
// A missing govulncheck is an error rather than the skip Lint makes. This
// target exists only to run it, so a skip would pass having checked nothing,
// and CI would read that as a clean scan.
//
// vulncheckScans says what is scanned. Test files are not: none of them ship.
func (Dev) Vulncheck() error {
	if _, err := exec.LookPath("govulncheck"); err != nil {
		return fmt.Errorf("govulncheck not found on PATH; install it with:\n    %s", govulncheckInstall)
	}
	return vulncheckInto(".test-output", runtime.GOOS, runtime.GOARCH)
}

// vulncheckInto is Vulncheck for a hostOS/hostArch host, writing its log to
// govulncheck.log in logDir and judging the scans against the reviewed
// vulncheckAccepted list. It is separate so a spec can pin that binding with a
// stub govulncheck and a temporary logDir, leaving the repository's log alone.
func vulncheckInto(logDir, hostOS, hostArch string) error {
	return vulncheckWith(logDir, hostOS, hostArch, vulncheckAccepted)
}

// vulncheckWith is vulncheckInto judging the scans against accepted, so a
// spec can supply its own list.
func vulncheckWith(logDir, hostOS, hostArch string, accepted []vulncheckAcceptance) error {
	return vulncheckDrive(logDir, hostOS, hostArch, accepted, nil)
}

// vulncheckBase is the tree VulncheckSince compares with: where it was
// exported, what it was asked for and what that resolved to, and the
// toolchains each side is scanned under.
type vulncheckBase struct {
	dir           string
	name          string // the revision as given, e.g. HEAD^1
	commit        string
	toolchain     string
	headDir       string
	headToolchain string
}

// vulncheckDrive runs every scan and judges it, against base when it is set
// and on its own otherwise, logging to govulncheck.log in logDir.
func vulncheckDrive(logDir, hostOS, hostArch string, accepted []vulncheckAcceptance,
	prepare func(out io.Writer) (*vulncheckBase, func(), error)) error {
	if err := os.MkdirAll(logDir, 0755); err != nil {
		return err
	}
	logFile, err := os.Create(filepath.Join(logDir, "govulncheck.log"))
	if err != nil {
		return err
	}
	defer logFile.Close()
	out := io.MultiWriter(os.Stdout, logFile)
	errOut := io.MultiWriter(os.Stderr, logFile)
	findingsPath := filepath.Join(logDir, vulncheckFindingsFile)
	if err := os.Remove(findingsPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}

	var base *vulncheckBase
	if prepare != nil {
		b, cleanup, err := prepare(out)
		if cleanup != nil {
			defer cleanup()
		}
		if err != nil {
			return mg.Fatal(1, err)
		}
		base = b
		fmt.Fprintf(out, "Comparing with %s (%s): this tree under %s, the base under %s\n",
			base.name, base.commit, base.headToolchain, base.toolchain)
	}

	scans, skipped := vulncheckScans(hostOS, hostArch)
	for _, name := range skipped {
		fmt.Fprintf(out, "SKIP: the %s release build is a cgo build for another platform, "+
			"which this host cannot load\n", name)
		for _, a := range accepted {
			if a.target == name {
				fmt.Fprintf(out, "SKIP: %s, accepted for %s, is not checked on this host\n", a.osv, name)
			}
		}
	}

	// Every scan runs, so one failure does not hide another's findings.
	var errs []error
	var outcomes []vulncheckOutcome
	found := false
	for _, sc := range scans {
		fmt.Fprintf(out, "Running govulncheck over %s...\n", sc.what)
		headDir, headTC := "", ""
		if base != nil {
			headDir, headTC = base.headDir, base.headToolchain
		}
		rep, err := runVulncheckScan(out, errOut, sc, headDir, headTC)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", sc.what, err))
			outcomes = append(outcomes, vulncheckOutcome{what: sc.what, err: err})
			continue
		}
		var v vulncheckVerdict
		if base == nil {
			v = judgeVulncheck(sc.target, rep, accepted)
		} else {
			// A comparison with nothing on one side would read every finding
			// as new, or every one as old, so a base that cannot be scanned
			// fails the scan rather than being treated as clean or as equal.
			fmt.Fprintf(out, "Running govulncheck over %s on the base...\n", sc.what)
			baseRep, err := runVulncheckScan(out, errOut, sc, base.dir, base.toolchain)
			if err != nil {
				err = fmt.Errorf("on the base: %w", err)
				errs = append(errs, fmt.Errorf("%s %w", sc.what, err))
				outcomes = append(outcomes, vulncheckOutcome{what: sc.what, err: err})
				continue
			}
			v = judgeVulncheckSince(sc.target, rep, baseRep, accepted)
		}
		writeVulncheckSummary(out, rep, v)
		outcomes = append(outcomes, vulncheckOutcome{what: sc.what, target: sc.target, rep: rep, v: v})
		for _, id := range v.failing {
			found = true
			if base == nil {
				errs = append(errs, fmt.Errorf("%s: %s is reachable", sc.what, vulncheckText(id)))
			} else {
				errs = append(errs, fmt.Errorf("%s: %s is reachable, and not on the base", sc.what, vulncheckText(id)))
			}
		}
		for _, id := range v.stale {
			errs = append(errs, fmt.Errorf("%s: %s is accepted for %q in vulncheckAccepted "+
				"but no longer reachable there; remove the entry", sc.what, id, sc.target))
		}
	}

	if err := reportVulncheck(out, findingsPath, base, outcomes); err != nil {
		errs = append(errs, err)
	}
	if len(errs) == 0 {
		return nil
	}
	// mage exits with the status of the error a target returns, but only one
	// that carries ExitStatus itself: it does not unwrap. So the status is
	// set here: 3, govulncheck's own status for a reachable finding, if any
	// scan found one it does not accept, and 1 when every failure was
	// something else, such as vuln.go.dev being unreachable.
	status := 1
	if found {
		status = 3
	}
	return mg.Fatal(status, errors.Join(errs...))
}

// runVulncheckScan runs sc's govulncheck and reads its report. dir, when set,
// is the tree it scans in place of the working directory, and toolchain, when
// set, the Go toolchain it loads the code with. A scan that fails, or whose
// output cannot be read, has what it printed copied to out.
func runVulncheckScan(out, errOut io.Writer, sc vulncheckScan, dir, toolchain string) (vulncheckReport, error) {
	env := sc.env
	if toolchain != "" {
		env = map[string]string{"GOTOOLCHAIN": toolchain}
		maps.Copy(env, sc.env)
	}
	args := sc.args
	if dir != "" {
		args = append([]string{"-C", dir}, sc.args...)
	}
	var report bytes.Buffer
	if _, err := sh.Exec(env, &report, errOut, "govulncheck", args...); err != nil {
		writeVulncheckOutput(out, report.Bytes())
		return vulncheckReport{}, err
	}
	rep, err := parseVulncheckJSON(bytes.NewReader(report.Bytes()))
	if err != nil {
		writeVulncheckOutput(out, report.Bytes())
		return vulncheckReport{}, err
	}
	return rep, nil
}

// vulncheckOutputLimit bounds how much of a failed scan's output
// writeVulncheckOutput copies into the log.
const vulncheckOutputLimit = 4096

// vulncheckText is s as the log prints it: unchanged, unless it holds a
// control character or "::", when it is quoted. Advisory IDs, module paths,
// summaries and call paths come from the vulnerability database and the code
// govulncheck read, and the log is not slog: a newline in one would otherwise
// start a line of its own, and under GitHub Actions a line that begins with
// "::", after any indentation, is a workflow command such as ::error:: or
// ::stop-commands::. Quoting puts a '"' first. AGENTS.md's rule of thumb,
// applied where the value is printed.
func vulncheckText(s string) string {
	if strings.IndexFunc(s, unicode.IsControl) < 0 && !strings.Contains(s, "::") {
		return s
	}
	return strconv.Quote(s)
}

// writeVulncheckOutput writes what a scan printed on stdout to w, for a scan
// that failed or whose output could not be read: that output is otherwise
// only parsed, so without it the log would hold the error and not what caused
// it. It is bounded, since a stream that parses badly may be long, and says
// when it was cut.
func writeVulncheckOutput(w io.Writer, printed []byte) {
	if len(printed) == 0 {
		return
	}
	fmt.Fprintln(w, "govulncheck printed:")
	// Copied as it came, so under GitHub Actions command processing is
	// stopped around it: a line of it cannot act as a workflow command.
	if os.Getenv("GITHUB_ACTIONS") == "true" {
		token := make([]byte, 16)
		if _, err := rand.Read(token); err == nil {
			stop := hex.EncodeToString(token)
			fmt.Fprintf(w, "::stop-commands::%s\n", stop)
			defer fmt.Fprintf(w, "::%s::\n", stop)
		}
	}
	cut := len(printed) > vulncheckOutputLimit
	if cut {
		printed = printed[:vulncheckOutputLimit]
	}
	fmt.Fprintf(w, "%s", printed)
	if printed[len(printed)-1] != '\n' {
		fmt.Fprintln(w)
	}
	if cut {
		fmt.Fprintf(w, "[cut at %d bytes]\n", vulncheckOutputLimit)
	}
}

// vulncheckScan is one govulncheck invocation: what it covers, the
// vulncheckAccepted target it answers to, the build environment it loads the
// code under, and its arguments.
type vulncheckScan struct {
	what   string
	target string
	env    map[string]string
	args   []string
}

// vulncheckScans returns the scans Vulncheck runs on a hostOS/hostArch host,
// and the release variants it cannot scan there.
//
// The release builds come from distVariants(), one scan per variant, so a
// variant added there is scanned without anyone remembering to add it here.
// Each scan loads the code under its variant's own GOOS and GOARCH: govulncheck
// sees only the files those select, so a vulnerable symbol reached through
// arm64-only files is invisible to an amd64 scan, and the reverse.
//
// The pure-Go variants load on any host. The cgo (FIPS) variants load only on
// a Linux host of their own architecture, because loading runs cgo and that
// needs a C compiler for the target. CI's runner is linux/amd64, so it scans
// linux_amd64_fips and not linux_arm64_fips. The two build the same Go source
// with GOEXPERIMENT=boringcrypto, and the linux_arm64 scan loads the arm64-only
// files without it, so what CI leaves unscanned is the combination of the two:
// a file selected only by arm64 and boringcrypto together.
//
// The magefile builds and packages every release artefact. Its build tag
// hides it from ./..., and it runs on the host, so it keeps the host's
// environment.
//
// Every scan asks for JSON, which is what lets a finding be matched exactly
// against vulncheckAccepted; with it govulncheck exits 0 whatever it finds,
// so a non-zero status means the scan itself failed.
func vulncheckScans(hostOS, hostArch string) (scans []vulncheckScan, skipped []string) {
	for _, v := range distVariants() {
		if v.env["CGO_ENABLED"] == "1" && (hostOS != "linux" || hostArch != v.env["GOARCH"]) {
			skipped = append(skipped, v.name)
			continue
		}
		scans = append(scans, vulncheckScan{
			what:   "the " + v.name + " release build",
			target: v.name,
			env:    v.env,
			args:   []string{"-format", "json", "./..."},
		})
	}
	scans = append(scans, vulncheckScan{
		what:   "the magefile",
		target: "magefile",
		args:   []string{"-format", "json", "-tags", "mage", "."},
	})
	return scans, skipped
}

// vulncheckFrame is one frame of a govulncheck finding's trace, in its JSON
// protocol: the first frame is the vulnerable code, the last is the entry
// point in this module.
type vulncheckFrame struct {
	Module   string `json:"module"`
	Version  string `json:"version"`
	Package  string `json:"package"`
	Function string `json:"function"`
	Receiver string `json:"receiver"`
	Position *struct {
		Filename string `json:"filename"`
		Line     int    `json:"line"`
		Column   int    `json:"column"`
	} `json:"position"`
}

// vulncheckFinding is one govulncheck finding. Its first frame says how far
// the code reaches the advisory: a function means the code calls a vulnerable
// symbol, a package without one that it only imports the vulnerable package,
// and a module alone that it only requires the module.
type vulncheckFinding struct {
	OSV          string           `json:"osv"`
	FixedVersion string           `json:"fixed_version"`
	Trace        []vulncheckFrame `json:"trace"`
}

// reachable reports whether f is a symbol-level finding: one that fails the
// scan unless accepted.
func (f vulncheckFinding) reachable() bool {
	return len(f.Trace) > 0 && f.Trace[0].Function != ""
}

// vulncheckReport is what one govulncheck -format json run found.
type vulncheckReport struct {
	findings  []vulncheckFinding
	summaries map[string]string // advisory ID to its one-line summary
}

// parseVulncheckJSON reads govulncheck's -format json stream: a sequence of
// JSON objects, each holding one of config, progress, SBOM, osv or finding.
//
// It refuses a stream that does not describe a symbol-level scan under
// protocol v1, because such a stream reports no reachable findings at all,
// and reading it as clean would pass a scan that checked nothing. An empty
// stream is refused for the same reason.
func parseVulncheckJSON(r io.Reader) (vulncheckReport, error) {
	rep := vulncheckReport{summaries: map[string]string{}}
	dec := json.NewDecoder(r)
	configured := false
	for {
		var msg struct {
			Config *struct {
				ProtocolVersion string `json:"protocol_version"`
				ScanLevel       string `json:"scan_level"`
			} `json:"config"`
			OSV *struct {
				ID      string `json:"id"`
				Summary string `json:"summary"`
			} `json:"osv"`
			Finding *vulncheckFinding `json:"finding"`
		}
		if err := dec.Decode(&msg); err == io.EOF {
			break
		} else if err != nil {
			return rep, fmt.Errorf("reading govulncheck's JSON output: %w", err)
		}
		switch {
		case msg.Config != nil:
			if !strings.HasPrefix(msg.Config.ProtocolVersion, "v1.") {
				return rep, fmt.Errorf("govulncheck speaks JSON protocol %q; this reads v1 only",
					msg.Config.ProtocolVersion)
			}
			if msg.Config.ScanLevel != "symbol" {
				return rep, fmt.Errorf("govulncheck ran a %q-level scan, which cannot tell "+
					"whether anything is reachable", msg.Config.ScanLevel)
			}
			configured = true
		case msg.OSV != nil:
			rep.summaries[msg.OSV.ID] = msg.OSV.Summary
		case msg.Finding != nil:
			if msg.Finding.OSV == "" || len(msg.Finding.Trace) == 0 {
				return rep, fmt.Errorf("govulncheck reported a finding with no advisory or trace")
			}
			rep.findings = append(rep.findings, *msg.Finding)
		}
	}
	if !configured {
		return rep, errors.New("govulncheck's JSON output has no config message, so it is not a scan")
	}
	return rep, nil
}

// vulncheckVerdict is one scan's report judged against vulncheckAccepted:
// the reachable advisories that fail it, the ones accepted, and the accepted
// ones that are no longer reachable. Judged against a base as well, it also
// holds the reachable advisories that do not fail because the base reaches
// them too, the ones the base reaches that this tree no longer does, and the
// stale entries that are stale on the base as well. Each list is sorted and
// holds an advisory once.
type vulncheckVerdict struct {
	failing     []string
	accepted    map[string]string // advisory ID to the reason it is accepted
	stale       []string
	preexisting []string
	fixed       []string
	staleOnBase []string
}

// judgeVulncheck judges the report of the scan answering to target.
func judgeVulncheck(target string, rep vulncheckReport, accepted []vulncheckAcceptance) vulncheckVerdict {
	reachable := map[string]bool{}
	for _, f := range rep.findings {
		if f.reachable() {
			reachable[f.OSV] = true
		}
	}
	v := vulncheckVerdict{accepted: map[string]string{}}
	for _, a := range accepted {
		if a.target != target {
			continue
		}
		if reachable[a.osv] {
			v.accepted[a.osv] = a.reason
		} else if !slices.Contains(v.stale, a.osv) {
			v.stale = append(v.stale, a.osv)
		}
	}
	for id := range reachable {
		if _, ok := v.accepted[id]; !ok {
			v.failing = append(v.failing, id)
		}
	}
	slices.Sort(v.failing)
	slices.Sort(v.stale)
	return v
}

// writeVulncheckSummary writes a readable account of rep to w: each advisory
// once, at the deepest level the code reaches it, with its summary, the
// module version found and the fixed one, and for a reachable advisory the
// call path to it. govulncheck's own text output is not available alongside
// JSON, so this is what the log holds.
func writeVulncheckSummary(w io.Writer, rep vulncheckReport, v vulncheckVerdict) {
	const (
		required = iota
		imported
		called
	)
	level := map[string]int{}
	first := map[string]vulncheckFinding{}
	for _, f := range rep.findings {
		l := required
		switch {
		case f.reachable():
			l = called
		case f.Trace[0].Package != "":
			l = imported
		}
		if prev, seen := level[f.OSV]; !seen || l > prev {
			level[f.OSV] = l
			first[f.OSV] = f
		}
	}
	defer func() {
		if len(v.fixed) > 0 {
			fmt.Fprintln(w, "Reachable on the base, and no longer here:")
			for _, id := range v.fixed {
				fmt.Fprintf(w, "  %s\n", vulncheckText(id))
			}
		}
		if len(v.staleOnBase) > 0 {
			fmt.Fprintln(w, "Accepted, but reachable neither here nor on the base "+
				"(does not fail this comparison; the full scan of main does):")
			for _, id := range v.staleOnBase {
				fmt.Fprintf(w, "  %s\n", vulncheckText(id))
			}
		}
	}()
	if len(level) == 0 {
		fmt.Fprintln(w, "No vulnerabilities found.")
		return
	}
	for _, section := range []struct {
		level int
		title string
	}{
		{called, "Reachable: the code calls the vulnerable symbol"},
		{imported, "Imported, not called (does not fail)"},
		{required, "Required module only (does not fail)"},
	} {
		var ids []string
		for id, l := range level {
			if l == section.level {
				ids = append(ids, id)
			}
		}
		if len(ids) == 0 {
			continue
		}
		slices.Sort(ids)
		fmt.Fprintf(w, "%s:\n", section.title)
		for _, id := range ids {
			f := first[id]
			fixed := f.FixedVersion
			if fixed == "" {
				fixed = "none"
			}
			fmt.Fprintf(w, "  %s  %s@%s  fixed in: %s\n", vulncheckText(id), vulncheckText(f.Trace[0].Module),
				vulncheckText(f.Trace[0].Version), vulncheckText(fixed))
			if s := rep.summaries[id]; s != "" {
				fmt.Fprintf(w, "    %s\n", vulncheckText(s))
			}
			fmt.Fprintf(w, "    https://pkg.go.dev/vuln/%s\n", vulncheckText(id))
			if section.level != called {
				continue
			}
			fmt.Fprintf(w, "    %s\n", vulncheckText(vulncheckCallPath(f.Trace)))
			switch reason, ok := v.accepted[id]; {
			case ok:
				fmt.Fprintf(w, "    ACCEPTED (vulncheckAccepted): %s\n", reason)
			case slices.Contains(v.preexisting, id):
				fmt.Fprintln(w, "    ALSO ON THE BASE: reported, but does not fail this comparison")
			default:
				fmt.Fprintln(w, "    FAILS: not accepted for this scan")
			}
		}
	}
}

// vulncheckCallPath renders a reachable finding's trace as govulncheck's own
// text output does: the entry point's position, then each call from the
// entry point down to the vulnerable symbol.
func vulncheckCallPath(trace []vulncheckFrame) string {
	name := func(f vulncheckFrame) string {
		pkg := f.Package[strings.LastIndex(f.Package, "/")+1:]
		if f.Receiver != "" {
			return pkg + "." + strings.TrimPrefix(f.Receiver, "*") + "." + f.Function
		}
		return pkg + "." + f.Function
	}
	var b strings.Builder
	entry := trace[len(trace)-1]
	if p := entry.Position; p != nil {
		fmt.Fprintf(&b, "%s:%d:%d: ", p.Filename, p.Line, p.Column)
	}
	b.WriteString(name(entry))
	for i := len(trace) - 2; i >= 0; i-- {
		if i == len(trace)-2 {
			b.WriteString(" calls ")
		} else {
			b.WriteString(", which calls ")
		}
		b.WriteString(name(trace[i]))
	}
	return b.String()
}

// VulncheckSince is Vulncheck for a pull request: it scans this tree and the
// one at base alike, and fails only on a reachable vulnerability this tree
// has and base does not. A finding both reach is reported as a warning, and
// one only base reaches as fixed. So a PR fails on a vulnerability it brings
// in, and not on one published against code it did not touch.
//
// CI passes the first parent of the merge commit a pull_request run checks
// out: that merge is the PR applied to its base as it stands, so its first
// parent is exactly what the PR changes. Locally, compare a branch with the
// merge-base instead (mage dev:vulncheckSince $(git merge-base origin/main
// HEAD)): against the tip of a main that has moved on, whatever main gained
// would read as the branch's.
//
// Both trees are scanned by the same govulncheck, the one on PATH, so a newer
// scanner cannot make old findings look new. Each is loaded under its own
// go.mod's Go toolchain, though, because govulncheck judges standard-library
// advisories by the toolchain's version: a toolchain bump then shows those
// advisories as fixed, and a downgrade that brings one back fails. A toolchain
// this host lacks is downloaded, as GOTOOLCHAIN does.
//
// The base is exported with git archive into a temporary directory, so the
// working tree and the repository's worktrees are left alone. A base that
// cannot be resolved, exported or scanned fails the target (status 1): a
// comparison with nothing on one side proves nothing.
//
// Accepted findings, stale entries and exit statuses are as for Vulncheck.
func (Dev) VulncheckSince(base string) error {
	if _, err := exec.LookPath("govulncheck"); err != nil {
		return fmt.Errorf("govulncheck not found on PATH; install it with:\n    %s", govulncheckInstall)
	}
	return vulncheckSince(".", ".test-output", base, runtime.GOOS, runtime.GOARCH, vulncheckAccepted)
}

// vulncheckSince is VulncheckSince for the repository at headDir on a
// hostOS/hostArch host, logging to govulncheck.log in logDir and judging
// against accepted.
func vulncheckSince(headDir, logDir, base, hostOS, hostArch string, accepted []vulncheckAcceptance) error {
	return vulncheckDrive(logDir, hostOS, hostArch, accepted, func(out io.Writer) (*vulncheckBase, func(), error) {
		dir, err := os.MkdirTemp("", "vx-cadno-vulncheck-base-")
		if err != nil {
			return nil, nil, err
		}
		cleanup := func() { os.RemoveAll(dir) }
		commit, err := exportGitTree(headDir, base, dir)
		if err != nil {
			return nil, cleanup, fmt.Errorf("exporting the base %q: %w", base, err)
		}
		headTC, err := goModToolchain(filepath.Join(headDir, "go.mod"))
		if err != nil {
			return nil, cleanup, err
		}
		baseTC, err := goModToolchain(filepath.Join(dir, "go.mod"))
		if err != nil {
			return nil, cleanup, fmt.Errorf("the base: %w", err)
		}
		return &vulncheckBase{dir: dir, name: base, commit: commit, toolchain: baseTC,
			headDir: headDir, headToolchain: headTC}, cleanup, nil
	})
}

// strippedGitEnv is this process's environment without GIT_*: GIT_DIR and its
// kin, which git exports to every hook it runs, outrank -C, so a run from
// inside a hook would read another repository than the one it names. Every
// git the magefile runs takes its environment from here (gitListFiles says
// more), so the rule has one place to change.
func strippedGitEnv() []string {
	var env []string
	for _, kv := range os.Environ() {
		if !strings.HasPrefix(kv, "GIT_") {
			env = append(env, kv)
		}
	}
	return env
}

// exportGitTree writes the tree of rev, in the repository at repoDir, into
// dest, and returns the commit rev resolved to. Only directories, regular
// files and symlinks are written, each at a path inside dest.
func exportGitTree(repoDir, rev, dest string) (string, error) {
	resolve := exec.Command("git", "-C", repoDir, "rev-parse", "--verify", "--quiet",
		"--end-of-options", rev+"^{commit}")
	resolve.Env = strippedGitEnv()
	commit, err := resolve.Output()
	if err != nil {
		return "", fmt.Errorf("%q does not name a commit in %s", rev, repoDir)
	}
	sha := strings.TrimSpace(string(commit))

	archive := exec.Command("git", "-C", repoDir, "archive", "--format=tar", sha)
	archive.Env = strippedGitEnv()
	var stderr bytes.Buffer
	archive.Stderr = &stderr
	stream, err := archive.StdoutPipe()
	if err != nil {
		return "", err
	}
	if err := archive.Start(); err != nil {
		return "", err
	}
	extractErr := extractGitArchive(stream, dest)
	// Drained either way, so git is never left blocked on a full pipe.
	_, _ = io.Copy(io.Discard, stream)
	if err := archive.Wait(); err != nil {
		return "", fmt.Errorf("git archive %s: %w: %s", sha, err, strings.TrimSpace(stderr.String()))
	}
	if extractErr != nil {
		return "", extractErr
	}
	return sha, nil
}

// extractGitArchive unpacks the tar stream git archive writes into dest.
func extractGitArchive(r io.Reader, dest string) error {
	tr := tar.NewReader(r)
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		name := filepath.FromSlash(hdr.Name)
		if !filepath.IsLocal(name) {
			return fmt.Errorf("archive entry %q is outside the tree", hdr.Name)
		}
		// IsLocal judges the name, not where writing it would land: an entry
		// beneath a symlink written earlier would follow it out of dest. git
		// archive never writes one (a path is a link or a directory, not
		// both), so one is refused rather than resolved.
		if link, err := symlinkAbove(dest, name); err != nil {
			return err
		} else if link != "" {
			return fmt.Errorf("archive entry %q is beneath the symlink %q", hdr.Name, link)
		}
		path := filepath.Join(dest, name)
		switch hdr.Typeflag {
		case tar.TypeDir:
			if err := os.MkdirAll(path, 0o755); err != nil {
				return err
			}
		case tar.TypeReg:
			if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
				return err
			}
			// Source, never key material: git records 0644 or 0755.
			w, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, os.FileMode(hdr.Mode).Perm())
			if err != nil {
				return err
			}
			if _, err := io.Copy(w, tr); err != nil {
				w.Close()
				return err
			}
			if err := w.Close(); err != nil {
				return err
			}
		case tar.TypeSymlink:
			if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
				return err
			}
			if err := os.Symlink(hdr.Linkname, path); err != nil {
				return err
			}
		case tar.TypeXGlobalHeader:
			// git archive's pax header, naming the commit.
		default:
			return fmt.Errorf("archive entry %q has unexpected type %q", hdr.Name, string(hdr.Typeflag))
		}
	}
}

// symlinkAbove returns the first directory above name, inside dest, that is a
// symlink, or "" when there is none.
func symlinkAbove(dest, name string) (string, error) {
	parts := strings.Split(filepath.Dir(name), string(filepath.Separator))
	for i := range parts {
		if parts[i] == "." {
			break
		}
		above := filepath.Join(parts[:i+1]...)
		info, err := os.Lstat(filepath.Join(dest, above))
		if errors.Is(err, os.ErrNotExist) {
			return "", nil
		}
		if err != nil {
			return "", err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return filepath.ToSlash(above), nil
		}
	}
	return "", nil
}

// goModToolchainRE matches the two go.mod lines that name a toolchain.
var goModToolchainRE = regexp.MustCompile(`(?m)^(go|toolchain)[ \t]+(\S+)[ \t]*(?://.*)?$`)

// goModToolchain returns the Go toolchain the go.mod at path asks for, as a
// GOTOOLCHAIN value: its toolchain line if it has one, and otherwise go plus
// its go line. A go line without a patch release names no single toolchain,
// so it is refused rather than guessed at.
func goModToolchain(path string) (string, error) {
	src, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	var goLine, toolchain string
	for _, m := range goModToolchainRE.FindAllStringSubmatch(string(src), -1) {
		if m[1] == "toolchain" {
			toolchain = m[2]
		} else {
			goLine = m[2]
		}
	}
	switch {
	case toolchain != "":
		if !regexp.MustCompile(`^go\d+\.\d+\.\d+$`).MatchString(toolchain) {
			return "", fmt.Errorf("%s: toolchain %q is not a goX.Y.Z release", path, toolchain)
		}
		return toolchain, nil
	case regexp.MustCompile(`^\d+\.\d+\.\d+$`).MatchString(goLine):
		return "go" + goLine, nil
	default:
		return "", fmt.Errorf("%s: go %q names no single Go release, and there is no toolchain line", path, goLine)
	}
}

// judgeVulncheckSince judges head, the report of the scan answering to
// target, against base, that scan's report on the base tree. A reachable
// advisory fails only if head reaches it from a module and package base does
// not, so an advisory both reach is pre-existing however it is reached, and
// an advisory reached from a new place fails. Acceptances are judged on head
// alone, as without a base.
//
// A stale entry fails only if base still reaches what it accepts: then this
// change removed the reach, and owes the entry's removal. One stale on both
// sides got that way without this change, most likely because the
// vulnerability database did, and it would be stale on every open pull
// request at once, so here it is a warning (staleOnBase). The full scan of
// main, the scheduled scan's tracking issue and the release gate still fail
// on it.
func judgeVulncheckSince(target string, head, base vulncheckReport, accepted []vulncheckAcceptance) vulncheckVerdict {
	v := judgeVulncheck(target, head, accepted)
	headKeys, baseKeys := vulncheckReachableKeys(head), vulncheckReachableKeys(base)
	var stale []string
	for _, id := range v.stale {
		if len(baseKeys[id]) > 0 {
			stale = append(stale, id)
		} else {
			v.staleOnBase = append(v.staleOnBase, id)
		}
	}
	v.stale = stale
	var failing []string
	for _, id := range v.failing {
		onBase := true
		for k := range headKeys[id] {
			if !baseKeys[id][k] {
				onBase = false
			}
		}
		if onBase {
			v.preexisting = append(v.preexisting, id)
		} else {
			failing = append(failing, id)
		}
	}
	v.failing = failing
	for id := range baseKeys {
		if _, ok := headKeys[id]; !ok {
			v.fixed = append(v.fixed, id)
		}
	}
	slices.Sort(v.fixed)
	return v
}

// vulncheckReachableKeys maps each reachable advisory in rep to the module
// and package pairs it is reached in.
func vulncheckReachableKeys(rep vulncheckReport) map[string]map[[2]string]bool {
	keys := map[string]map[[2]string]bool{}
	for _, f := range rep.findings {
		if !f.reachable() {
			continue
		}
		if keys[f.OSV] == nil {
			keys[f.OSV] = map[[2]string]bool{}
		}
		keys[f.OSV][[2]string{f.Trace[0].Module, f.Trace[0].Package}] = true
	}
	return keys
}

// vulncheckOutcome is one scan as reportVulncheck sees it: judged, or failed.
type vulncheckOutcome struct {
	what   string
	target string
	rep    vulncheckReport
	v      vulncheckVerdict
	err    error
}

// vulncheckFindingsFile is the Markdown account Vulncheck leaves in its log
// directory when something fails other than a scan that could not run.
const vulncheckFindingsFile = "govulncheck-findings.md"

// reportVulncheck writes the account of outcomes that outlives the log. For a
// full scan with a finding that fails or a stale entry, that is the findings
// file. Under GitHub Actions it is also the job summary, an error annotation
// for each finding that fails and each stale entry, and a warning annotation
// for each pre-existing finding.
func reportVulncheck(out io.Writer, findingsPath string, base *vulncheckBase, outcomes []vulncheckOutcome) error {
	actionable := false
	for _, o := range outcomes {
		actionable = actionable || len(o.v.failing) > 0 || len(o.v.stale) > 0
	}
	if base == nil && actionable {
		var md bytes.Buffer
		writeVulncheckMarkdown(&md, base, outcomes)
		if err := os.WriteFile(findingsPath, md.Bytes(), 0o644); err != nil {
			return err
		}
	}
	if os.Getenv("GITHUB_ACTIONS") != "true" {
		return nil
	}
	for _, o := range outcomes {
		for _, id := range o.v.failing {
			fmt.Fprintf(out, "::error title=govulncheck::%s\n", vulncheckEscape(o.what+": "+id+" is reachable"))
		}
		for _, id := range o.v.stale {
			fmt.Fprintf(out, "::error title=govulncheck::%s\n", vulncheckEscape(o.what+": "+id+
				" is accepted in vulncheckAccepted but no longer reachable; remove the entry"))
		}
		for _, id := range o.v.preexisting {
			fmt.Fprintf(out, "::warning title=govulncheck::%s\n", vulncheckEscape(o.what+": "+id+
				" is reachable here and on the base, so it does not fail this pull request"))
		}
		for _, id := range o.v.staleOnBase {
			fmt.Fprintf(out, "::warning title=govulncheck::%s\n", vulncheckEscape(o.what+": "+id+
				" is accepted in vulncheckAccepted but reachable neither here nor on the base; "+
				"remove the entry on main"))
		}
	}
	if p := os.Getenv("GITHUB_STEP_SUMMARY"); p != "" {
		f, err := os.OpenFile(p, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o644)
		if err != nil {
			return err
		}
		writeVulncheckMarkdown(f, base, outcomes)
		return f.Close()
	}
	return nil
}

// vulncheckEscape escapes s for a GitHub Actions workflow command, so a
// newline in it cannot end the command and start another.
func vulncheckEscape(s string) string {
	return strings.NewReplacer("%", "%25", "\r", "%0D", "\n", "%0A").Replace(s)
}

// vulncheckIDRE matches an advisory ID safe to link to.
var vulncheckIDRE = regexp.MustCompile(`^GO-\d{4}-\d+$`)

// writeVulncheckMarkdown writes outcomes to w as Markdown: a table of counts,
// then each advisory that fails, each stale entry, each scan that failed and,
// against a base, each pre-existing and each fixed advisory.
//
// Everything govulncheck reported (module paths, versions, call paths) is put
// in code spans with backticks and line breaks removed, and an advisory ID is
// linked only when it has the GO- form. The text lands in a job summary or an
// issue, and must not be able to add Markdown of its own, a mention included.
// Advisory summaries are left out for the same reason; the link has them.
func writeVulncheckMarkdown(w io.Writer, base *vulncheckBase, outcomes []vulncheckOutcome) {
	code := func(s string) string {
		return "`" + strings.NewReplacer("`", "'", "\r", " ", "\n", " ").Replace(s) + "`"
	}
	id := func(s string) string {
		if vulncheckIDRE.MatchString(s) {
			return "[" + s + "](https://pkg.go.dev/vuln/" + s + ")"
		}
		return code(s)
	}
	advisory := func(o vulncheckOutcome, osv string) string {
		line := "- " + o.what + ": " + id(osv)
		for _, f := range o.rep.findings {
			if f.OSV == osv && f.reachable() {
				line += " in " + code(f.Trace[0].Module+"@"+f.Trace[0].Version)
				if f.FixedVersion != "" {
					line += ", fixed in " + code(f.FixedVersion)
				}
				line += ": " + code(vulncheckCallPath(f.Trace))
				break
			}
		}
		return line
	}

	if base == nil {
		fmt.Fprintf(w, "## govulncheck\n\n")
		fmt.Fprintf(w, "| Scan | Fails | Accepted | Stale entries |\n|---|---|---|---|\n")
	} else {
		fmt.Fprintf(w, "## govulncheck, compared with %s\n\n", code(base.name+" ("+base.commit+")"))
		fmt.Fprintf(w, "| Scan | Fails | Accepted | Also on the base | Fixed | Stale entries |\n|---|---|---|---|---|---|\n")
	}
	for _, o := range outcomes {
		switch {
		case o.err != nil && base == nil:
			fmt.Fprintf(w, "| %s | scan failed | | |\n", o.what)
		case o.err != nil:
			fmt.Fprintf(w, "| %s | scan failed | | | | |\n", o.what)
		case base == nil:
			fmt.Fprintf(w, "| %s | %d | %d | %d |\n", o.what, len(o.v.failing), len(o.v.accepted), len(o.v.stale))
		default:
			fmt.Fprintf(w, "| %s | %d | %d | %d | %d | %d |\n", o.what, len(o.v.failing), len(o.v.accepted),
				len(o.v.preexisting), len(o.v.fixed), len(o.v.stale))
		}
	}

	section := func(title string, lines []string) {
		if len(lines) == 0 {
			return
		}
		fmt.Fprintf(w, "\n### %s\n\n%s\n", title, strings.Join(lines, "\n"))
	}
	var failing, stale, failed, preexisting, fixed, staleOnBase []string
	for _, o := range outcomes {
		if o.err != nil {
			failed = append(failed, "- "+o.what+": "+code(o.err.Error()))
			continue
		}
		for _, osv := range o.v.failing {
			failing = append(failing, advisory(o, osv))
		}
		for _, osv := range o.v.stale {
			stale = append(stale, "- "+o.what+": "+id(osv)+" is accepted for "+code(o.target)+
				" in `vulncheckAccepted` (`magefile.go`) but no longer reachable there; remove the entry")
		}
		for _, osv := range o.v.preexisting {
			preexisting = append(preexisting, advisory(o, osv))
		}
		for _, osv := range o.v.fixed {
			fixed = append(fixed, "- "+o.what+": "+id(osv))
		}
		for _, osv := range o.v.staleOnBase {
			staleOnBase = append(staleOnBase, "- "+o.what+": "+id(osv)+" is accepted for "+code(o.target)+
				" but reachable neither here nor on the base; remove the entry on `main`")
		}
	}
	section("Fails: reachable and not accepted", failing)
	section("Stale accepted entries", stale)
	section("Scans that failed", failed)
	section("Also reachable on the base (warning; does not fail)", preexisting)
	section("Reachable on the base, and no longer here", fixed)
	section("Stale on the base too (warning; does not fail)", staleOnBase)
	fmt.Fprintln(w)
}

// Tidy runs go mod tidy and go fmt on any files that need it.
func (Dev) Tidy() error {
	fmt.Println("Tidying modules...")
	if err := sh.Run("go", "mod", "tidy"); err != nil {
		return err
	}
	fmt.Println("Formatting code...")
	return sh.Run("go", "fmt", "./...")
}

// Clean removes the bin/ directory and the schema cache chart:validate keeps.
//
// kubeconform never revalidates the cache, so removing it is how to recover
// from a damaged entry.
func (Dev) Clean() error {
	fmt.Println("Cleaning...")
	if err := sh.Rm(kubeconformCacheDir); err != nil {
		return err
	}
	return sh.Rm("bin")
}

// Container creates a minimal scratch OCI image from the vx-cadno binary and
// loads it into the local Docker / Podman daemon.
//
// Configuration (via environment variables):
//
//	IMAGE_NAME   Target tag       (default: vx-cadno-go:latest)
//	BINARY_PATH  Source binary    (default: ./bin/vx-cadno)
func (Dev) Container() error {
	cfg := ContainerConfig{}
	if err := env.Parse(&cfg); err != nil {
		return fmt.Errorf("config parse failed: %w", err)
	}
	fmt.Printf("Building '%s' (binary: %s)...\n", cfg.Image, cfg.Binary)

	binLayer, err := tarLayer(map[string]string{"/app": cfg.Binary}, nil)
	if err != nil {
		return fmt.Errorf("failed to package binary: %w", err)
	}

	dirLayer, err := tarLayer(nil, []string{"/data"})
	if err != nil {
		return fmt.Errorf("failed to create directories: %w", err)
	}

	img, err := mutate.AppendLayers(empty.Image, binLayer, dirLayer)
	if err != nil {
		return fmt.Errorf("image mutation failed: %w", err)
	}

	img, err = mutate.Config(img, v1.Config{
		Entrypoint: []string{"/app"},
		Cmd:        []string{"-cadir", "/data", "-v", "2"},
	})
	if err != nil {
		return fmt.Errorf("failed to set image config: %w", err)
	}

	tag, err := name.NewTag(cfg.Image)
	if err != nil {
		return err
	}

	if _, err := daemon.Write(tag, img); err != nil {
		return fmt.Errorf("failed to load to daemon: %w", err)
	}

	fmt.Println("Success! Image loaded.")
	return nil
}

// -- types and helpers --------------------------------------------------------─

type ContainerConfig struct {
	Image  string `env:"IMAGE_NAME" envDefault:"vx-cadno-go:latest"`
	Binary string `env:"BINARY_PATH" envDefault:"./bin/vx-cadno"`
}

// composeCmd returns the compose command prefix, probing in order:
//
//  1. podman-compose  (standalone binary)
//  2. docker compose  (Docker v2 plugin, two-word invocation)
//  3. docker-compose  (Docker v1 standalone binary)
func composeCmd() ([]string, error) {
	if _, err := exec.LookPath("podman-compose"); err == nil {
		return []string{"podman-compose"}, nil
	}
	if _, err := exec.LookPath("docker"); err == nil {
		if exec.Command("docker", "compose", "version").Run() == nil {
			return []string{"docker", "compose"}, nil
		}
	}
	if _, err := exec.LookPath("docker-compose"); err == nil {
		return []string{"docker-compose"}, nil
	}
	return nil, fmt.Errorf("no compose tool found; install podman-compose or docker compose")
}

// runCompose runs a compose command with whichever tool composeCmd selects.
// PYTHONUNBUFFERED=1 is always set so podman-compose (Python) flushes each
// log line immediately rather than block-buffering; it is harmless for
// docker compose (Go).  Extra env vars can be supplied via extraEnv.
func runCompose(extraEnv map[string]string, args ...string) error {
	compose, err := composeCmd()
	if err != nil {
		return err
	}
	env := map[string]string{"PYTHONUNBUFFERED": "1"}
	for k, v := range extraEnv {
		env[k] = v
	}
	return sh.RunWithV(env, compose[0], append(compose[1:], args...)...)
}

// runComposeWithSpinner is like runCompose but displays an animated spinner
// between output lines so the terminal does not appear to hang during quiet
// periods (e.g. the 15-second gaps between k6 progress checkpoints).
//
// The spinner runs in its own goroutine at 100 ms intervals.  Each output
// line from the subprocess clears the spinner, prints the line, then redraws
// the spinner below it.  Falls back to plain runCompose when stdout is not a
// TTY (CI, pipes) so ANSI codes never leak into captured output.
func runComposeWithSpinner(extraEnv map[string]string, spinMsg string, args ...string) error {
	// TTY detection: character-device check works on Linux/macOS.
	fi, err := os.Stdout.Stat()
	if err != nil || fi.Mode()&os.ModeCharDevice == 0 {
		return runCompose(extraEnv, args...)
	}

	compose, err := composeCmd()
	if err != nil {
		return err
	}

	cmd := exec.Command(compose[0], append(compose[1:], args...)...)
	cmd.Env = append(os.Environ(), "PYTHONUNBUFFERED=1")
	for k, v := range extraEnv {
		cmd.Env = append(cmd.Env, k+"="+v)
	}

	// Pipe both stdout and stderr through a single in-process pipe so the
	// spinner goroutine can interleave cleanly with the subprocess output.
	pr, pw := io.Pipe()
	cmd.Stdout = pw
	cmd.Stderr = pw

	const erase = "\r\033[K" // carriage-return + CSI erase-to-end-of-line
	frames := []string{"⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"}
	var (
		mu    sync.Mutex
		frame int
	)

	draw := func() { fmt.Printf("\r%s %s", frames[frame], spinMsg) }

	printLine := func(line string) {
		mu.Lock()
		defer mu.Unlock()
		fmt.Printf("%s%s\n", erase, line)
		draw()
	}

	tick := func() {
		mu.Lock()
		defer mu.Unlock()
		frame = (frame + 1) % len(frames)
		draw()
	}

	// Draw the initial spinner frame.
	mu.Lock()
	draw()
	mu.Unlock()

	// Goroutine: read lines from the subprocess and print each one.
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		scanner := bufio.NewScanner(pr)
		for scanner.Scan() {
			printLine(scanner.Text())
		}
	}()

	// Goroutine: advance the spinner frame every 100 ms.
	stopSpinner := make(chan struct{})
	go func() {
		t := time.NewTicker(100 * time.Millisecond)
		defer t.Stop()
		for {
			select {
			case <-t.C:
				tick()
			case <-stopSpinner:
				return
			}
		}
	}()

	cmdErr := cmd.Run()
	pw.Close() // signal EOF so the scanner goroutine exits
	wg.Wait()
	close(stopSpinner)

	// Erase the spinner line so the next fmt.Println starts cleanly.
	mu.Lock()
	fmt.Print(erase)
	mu.Unlock()

	return cmdErr
}

// archiveEntry is one file in a release tarball, with the permissions it must
// extract as. The archive mixes executables with plain data (the systemd unit),
// and neither the build host's umask nor a single hard-coded mode gets both
// right.
type archiveEntry struct {
	name string
	mode int64
}

func createTarGz(dst, srcDir string, files []archiveEntry) (retErr error) {
	f, err := os.Create(dst)
	if err != nil {
		return err
	}
	// Closed with the same care as the writers below: a failure surfacing here
	// (ENOSPC on a deferred allocation, say) would otherwise be dropped, and
	// the caller would checksum and publish a truncated release artefact.
	defer func() {
		if err := f.Close(); err != nil && retErr == nil {
			retErr = err
		}
	}()

	gz := gzip.NewWriter(f)
	defer func() {
		if err := gz.Close(); err != nil && retErr == nil {
			retErr = err
		}
	}()
	tw := tar.NewWriter(gz)
	defer func() {
		if err := tw.Close(); err != nil && retErr == nil {
			retErr = err
		}
	}()

	for _, entry := range files {
		src := filepath.Join(srcDir, entry.name)
		fi, err := os.Stat(src)
		if err != nil {
			return err
		}
		if err := tw.WriteHeader(&tar.Header{
			Name: entry.name,
			Mode: entry.mode,
			Size: fi.Size(),
		}); err != nil {
			return err
		}
		rf, err := os.Open(src)
		if err != nil {
			return err
		}
		_, err = io.Copy(tw, rf)
		rf.Close()
		if err != nil {
			return err
		}
	}
	return nil
}

func sha256File(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()

	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return fmt.Sprintf("%x", h.Sum(nil)), nil
}

func tarLayer(files map[string]string, dirs []string) (v1.Layer, error) {
	b := new(bytes.Buffer)
	tw := tar.NewWriter(b)

	for _, dir := range dirs {
		if err := tw.WriteHeader(&tar.Header{Name: dir, Mode: 0755, Typeflag: tar.TypeDir}); err != nil {
			return nil, err
		}
	}

	for dest, src := range files {
		data, err := os.ReadFile(src)
		if err != nil {
			return nil, fmt.Errorf("read %s: %w", src, err)
		}
		if err := tw.WriteHeader(&tar.Header{Name: dest, Mode: 0755, Size: int64(len(data))}); err != nil {
			return nil, err
		}
		if _, err := tw.Write(data); err != nil {
			return nil, err
		}
	}
	tw.Close()

	return tarball.LayerFromOpener(func() (io.ReadCloser, error) {
		return io.NopCloser(bytes.NewReader(b.Bytes())), nil
	})
}
