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
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	"go.yaml.in/yaml/v3"
)

// -- chart version parsing ------------------------------------------------------

var _ = Describe("chartVersions", func() {
	// go test runs from the repository root, so this parses the real
	// Chart.yaml, pinning its textual shape against the Go regexes: reformat
	// either line, or unquote appVersion, and this fails.
	//
	// One direction only. Three other parsers read the same two lines with sed —
	// the pre-push hook (covered by its own specs below), the verify-release-tag
	// action and the publish workflow (whose paths the next spec pins, but not
	// their expressions) — and this spec reads none of their expressions, so a
	// divergence in one of those is not caught here. All three fail closed on
	// an empty parse, so a defect there surfaces loudly at release time rather
	// than passing silently.
	It("parses the real Chart.yaml and agrees with internal/version", func() {
		version, appVersion, err := chartVersions()
		Expect(err).NotTo(HaveOccurred())

		want, err := releaseVersion()
		Expect(err).NotTo(HaveOccurred())
		Expect(version).To(Equal(want))
		Expect(appVersion).To(Equal(want))
	})

	// The two release-time parsers name the chart's path themselves. Moved
	// without them, each reads no file, which fails closed but only at release
	// time, after the tag is pushed. Each entry matches the line that reads the
	// file, not just any mention of it: the publish workflow also names the
	// path in its error message, which would otherwise satisfy this alone.
	DescribeTable("the release-time parsers read the chart chartDir names",
		func(file, read string) {
			src, err := os.ReadFile(file)
			Expect(err).NotTo(HaveOccurred())
			Expect(string(src)).To(ContainSubstring(read))
		},
		Entry("the verify-release-tag action", filepath.Join(".github", "actions", "verify-release-tag", "action.yml"),
			"chart="+chartDir+"/Chart.yaml\n"),
		Entry("the publish workflow", filepath.Join(".github", "workflows", "helm-chart.yml"),
			"p' "+chartDir+"/Chart.yaml)\""),
	)
})

// -- the chart's one cluster read -----------------------------------------------

var _ = Describe("the chart's lookup", func() {
	// chart:test replaces vx-cadno.clusterDeployment with a fixture, so no
	// render case reaches the real lookup. This pins its shape instead: one
	// lookup in the chart, in that template, fetching one Deployment by the
	// name it is given. With an empty name lookup lists the namespace, which
	// needs list as well as the get `helm upgrade` already holds, and returns
	// a list whose labels the beta1 check would never find.
	It("is a get of one Deployment by name, in vx-cadno.clusterDeployment alone", func() {
		templates, err := filepath.Glob(filepath.Join(chartDir, "templates", "*"))
		Expect(err).NotTo(HaveOccurred())
		Expect(templates).NotTo(BeEmpty())

		var sites []string
		for _, t := range templates {
			src, err := os.ReadFile(t)
			Expect(err).NotTo(HaveOccurred())
			text, starts := chartLookupCalls(string(src))
			for _, start := range starts {
				define := strings.LastIndex(text[:start], `{{- define "`)
				Expect(define).NotTo(Equal(-1), "a lookup outside any define in %s", t)
				name := strings.SplitN(text[define+len(`{{- define "`):], `"`, 2)[0]
				rest := text[start:]
				end := strings.IndexAny(rest, "|}")
				Expect(end).NotTo(Equal(-1))
				sites = append(sites, name+": "+strings.TrimSpace(rest[:end]))
			}
		}
		Expect(sites).To(Equal([]string{
			`vx-cadno.clusterDeployment: lookup "apps/v1" "Deployment" (include "vx-cadno.namespace" .root) .name`,
		}))
	})
})

// chartLookupCalls strips a template's comments and returns what is left with
// the offset of every call to lookup in it. Every call counts, whatever its
// arguments, so one built from a variable is not missed. A call is lookup
// where a function can stand: opening an action, alone or after if, with,
// range, else if or else with; opening a parenthesis; after an assignment; or
// in a pipe. Comments go first, since they mention lookup in prose, and a word
// in a fail message is in none of those places.
func chartLookupCalls(src string) (string, []int) {
	comment := regexp.MustCompile(`(?s)\{\{-?\s*/\*.*?\*/\s*-?\}\}`)
	call := regexp.MustCompile(`(?:\{\{-?\s*(?:(?:else\s+)?(?:if|with)\s+|range\s+)?|\(|:?=|\|)\s*(lookup\b)`)
	text := comment.ReplaceAllString(src, "")
	var starts []int
	for _, m := range call.FindAllStringSubmatchIndex(text, -1) {
		starts = append(starts, m[2])
	}
	return text, starts
}

var _ = Describe("chartLookupCalls", func() {
	// The spec above trusts this to find every lookup, so each place one can
	// stand is pinned here, and so is the prose it must not count.
	DescribeTable("counts a lookup wherever a function can stand",
		func(src string, want int) {
			_, starts := chartLookupCalls(src)
			Expect(starts).To(HaveLen(want))
		},
		Entry("opening an action", `{{ lookup "v1" "Secret" "ns" "" }}`, 1),
		Entry("opening a trimmed action", `{{- lookup "v1" "Secret" "ns" "" }}`, 1),
		Entry("after if", `{{- if lookup "v1" "Secret" "ns" "x" }}{{ end }}`, 1),
		Entry("after with", `{{- with lookup "v1" "Secret" "ns" "x" }}{{ end }}`, 1),
		Entry("after range", `{{ range lookup "v1" "Secret" "ns" "" }}{{ end }}`, 1),
		Entry("after else if", `{{ if .a }}{{- else if lookup "v1" "Secret" "ns" "x" }}{{ end }}`, 1),
		Entry("after else with", `{{ with .a }}{{ else with lookup "v1" "Secret" "ns" "x" }}{{ end }}`, 1),
		Entry("in a parenthesis", `{{ toJson (lookup "v1" "Secret" "ns" "x") }}`, 1),
		Entry("after an assignment", `{{ $s := lookup "v1" "Secret" "ns" "x" }}{{ $s = lookup "v1" "Secret" "ns" "y" }}`, 2),
		Entry("in a pipe", `{{ "x" | lookup "v1" "Secret" "ns" }}`, 1),
		Entry("with arguments from variables", `{{ lookup $v $k $ns $name }}`, 1),
		Entry("not in a comment", `{{- /* a lookup "v1" "Secret" here */ -}}`, 0),
		Entry("not in a fail message", `{{ fail "the lookup found nothing" }}`, 0),
	)
})

var _ = Describe("chartValuesFiles", func() {
	It("finds the fixtures, including the defaults fixture chart:validate requires", func() {
		files, err := chartValuesFiles()
		Expect(err).NotTo(HaveOccurred())
		Expect(files).NotTo(BeEmpty())

		names := make([]string, 0, len(files))
		for _, f := range files {
			names = append(names, chartFixtureName(f))
		}
		// Chart.Validate refuses to run without this fixture; assert the pair
		// agree so a rename fails here with an obvious message too.
		Expect(names).To(ContainElement(chartFloorFixture))
	})

	// The repository's own fixtures are all .yaml, so without these two the
	// second glob pattern and the empty-set guard are never executed by the
	// suite: a later edit could drop either and every test would still pass,
	// leaving a .yml fixture silently unvalidated by chart:lint and
	// chart:validate.
	Context("over a directory of its own", func() {
		var dir string

		BeforeEach(func() {
			dir = GinkgoT().TempDir()
		})

		It("collects .yml fixtures as well as .yaml", func() {
			Expect(os.WriteFile(filepath.Join(dir, "only-values.yml"), []byte("{}\n"), 0o644)).To(Succeed())

			files, err := chartValuesFilesIn(dir)
			Expect(err).NotTo(HaveOccurred())
			Expect(files).To(ConsistOf(filepath.Join(dir, "only-values.yml")))
		})

		It("sorts the two extensions into one stable order", func() {
			for _, name := range []string{"b-values.yml", "a-values.yaml"} {
				Expect(os.WriteFile(filepath.Join(dir, name), []byte("{}\n"), 0o644)).To(Succeed())
			}

			files, err := chartValuesFilesIn(dir)
			Expect(err).NotTo(HaveOccurred())
			Expect(files).To(Equal([]string{
				filepath.Join(dir, "a-values.yaml"),
				filepath.Join(dir, "b-values.yml"),
			}))
		})

		It("refuses an empty fixture set rather than validating nothing", func() {
			_, err := chartValuesFilesIn(dir)
			Expect(err).To(MatchError(ContainSubstring("no fixture values files found under")))
			Expect(err).To(MatchError(ContainSubstring(dir)))
		})
	})
})

var _ = Describe("inlineCredentialKeys", func() {
	It("finds the server's inline credentials and no *_file path keys", func() {
		keys, err := inlineCredentialKeys(".")
		Expect(err).NotTo(HaveOccurred())
		// Exact, not a subset: a new key, or a tag pattern that starts matching
		// something it should not, has to be seen here first, where the cause
		// is plain, rather than as a chart:test demand for a reject case.
		Expect(keys).To(Equal([]string{"etcd_password", "redis_password", "redis_sentinel_password", "sql_dsn"}))
	})

	// The packages inlineCredentialSources leaves out on purpose. Their
	// credential-shaped tags are pinned to the one known false positive, so a
	// real credential added there fails here, where the reason is plain,
	// instead of rendering into the ConfigMap in clear text unnoticed.
	It("finds nothing credential-shaped in the blocks it does not scan, but the known one", func() {
		found, err := inlineCredentialKeysIn(".", []string{
			"internal/certstore/certconfig/*.go",
			"internal/fileexport/fileexportconfig/*.go",
			"internal/k8sexport/exportconfig/*.go",
		})
		Expect(err).NotTo(HaveOccurred())
		// store.secret names a Kubernetes Secret; it holds no credential.
		Expect(found).To(Equal([]string{"secret"}), "a credential-shaped key outside "+
			"inlineCredentialSources needs a refusal in vx-cadno.validate and a reject case "+
			"by hand, since chart:test cannot see it; then add it here")
	})

	Context("in a tree of its own", func() {
		var root string

		write := func(rel, body string) {
			path := filepath.Join(root, rel)
			Expect(os.MkdirAll(filepath.Dir(path), 0o755)).To(Succeed())
			Expect(os.WriteFile(path, []byte(body), 0o644)).To(Succeed())
		}

		BeforeEach(func() {
			root = GinkgoT().TempDir()
		})

		It("reads its source, sorted, skipping path keys and test files", func() {
			write("internal/config/a.go", "type A struct {\n\tP string `yaml:\"zed_password\"`\n\tF string `yaml:\"approle_secret_id_file\"`\n\tN int `yaml:\"port\"`\n}\n")
			write("internal/config/a_test.go", "type T struct {\n\tS string `yaml:\"fixture_secret\"`\n}\n")
			write("internal/config/b.go", "type B struct {\n\tD string `yaml:\"sql_dsn\"`\n\tT string `yaml:\"api_token,omitempty\"`\n\tK string `yaml:\"ca_key_passphrase\"`\n\tR string `yaml:\"registry_credential\"`\n\tS string `yaml:\"client_secret\"`\n}\n")

			Expect(inlineCredentialKeys(root)).To(Equal([]string{"api_token", "ca_key_passphrase", "client_secret", "registry_credential", "sql_dsn", "zed_password"}))
		})

		It("refuses a tree where it finds no credential key", func() {
			write("internal/config/a.go", "type A struct {\n\tN int `yaml:\"port\"`\n}\n")

			_, err := inlineCredentialKeys(root)
			Expect(err).To(MatchError(ContainSubstring("found no inline-credential config keys")))
		})

		It("refuses a tree where its source has gone", func() {
			write("cmd/vx-cadno/config.go", "type C struct {\n\tP string `yaml:\"zed_password\"`\n}\n")

			_, err := inlineCredentialKeys(root)
			Expect(err).To(MatchError(ContainSubstring("internal/config/*.go matches no file")))
		})

		It("refuses a source it cannot read rather than skipping it", func() {
			write("internal/config/a.go", "type A struct {\n\tP string `yaml:\"zed_password\"`\n}\n")
			Expect(os.MkdirAll(filepath.Join(root, "internal/config/unreadable.go"), 0o755)).To(Succeed())

			_, err := inlineCredentialKeys(root)
			Expect(err).To(HaveOccurred())
			Expect(err.Error()).To(ContainSubstring("unreadable.go"))
		})

	})
})

var _ = Describe("uncoveredCredentialKeys", func() {
	rejects := []chartRejectCase{
		{wantErr: "config.etcd_password: set VX_CADNO_ETCD_PASSWORD instead"},
		{wantErr: "config.redis_sentinel_password: set VX_CADNO_REDIS_SENTINEL_PASSWORD instead"},
	}

	It("returns exactly the keys no reject case refuses", func() {
		Expect(uncoveredCredentialKeys([]string{"etcd_password", "sql_dsn"}, rejects)).To(Equal([]string{"sql_dsn"}))
	})

	It("does not count a case for a longer key that ends in this one", func() {
		Expect(uncoveredCredentialKeys([]string{"sentinel_password"}, rejects)).To(Equal([]string{"sentinel_password"}))
	})

	It("does not count a case for a longer key that begins with this one", func() {
		Expect(uncoveredCredentialKeys([]string{"redis_sentinel"}, rejects)).To(Equal([]string{"redis_sentinel"}))
	})

	It("counts a case naming the key under a nested block's path", func() {
		nested := []chartRejectCase{{wantErr: "config.openbao.client_secret: set VX_CADNO_OPENBAO_CLIENT_SECRET instead"}}
		Expect(uncoveredCredentialKeys([]string{"client_secret"}, nested)).To(BeEmpty())
	})

	It("returns nothing when every key is covered", func() {
		Expect(uncoveredCredentialKeys([]string{"etcd_password", "redis_sentinel_password"}, rejects)).To(BeEmpty())
	})
})

var _ = Describe("chartRulesBlock", func() {
	// The RBAC parity check compares this helper's output for two renders. A
	// parse that silently returned the whole tail would return the *same* tail
	// for both and compare equal, so the parity assertion would pass while
	// checking nothing. Pin the three shapes it has to get right.
	It("cuts a rules block at the document separator", func() {
		manifest := "kind: Role\nrules:\n  - verbs: [\"create\"]\n---\nkind: RoleBinding\n"
		Expect(chartRulesBlock(manifest)).To(Equal("  - verbs: [\"create\"]"))
	})

	It("returns empty when there is no rules block", func() {
		Expect(chartRulesBlock("kind: Service\nspec:\n  ports: []\n")).To(BeEmpty())
	})

	It("takes the whole tail when the rules block is the last document", func() {
		Expect(chartRulesBlock("kind: Role\nrules:\n  - verbs: [\"patch\"]\n")).To(Equal(`  - verbs: ["patch"]`))
	})

	It("ignores an indented rules key, which the route templates emit", func() {
		// ingress.yaml and the Gateway routes carry "  rules:" at indent two;
		// cutting on those would compare the wrong block entirely.
		Expect(chartRulesBlock("kind: HTTPRoute\nspec:\n  rules:\n    - backendRefs: []\n")).To(BeEmpty())
	})
})

var _ = Describe("verifyChartPins", func() {
	// Runs against the repository's real files: this is the cross-check that
	// keeps Chart.yaml's advertised kubeVersion floor, the constant CI
	// validates against, and the Helm version the publish workflow packages
	// with from drifting apart. Also runs as part of `mage dev:check`.
	It("finds the real pins in agreement", func() {
		Expect(verifyChartPins()).To(Succeed())
	})

	// The failure branches are what make the guard a guard: feed synthetic
	// contents with exactly one pin out of agreement and assert the error
	// names it.
	Describe("drift detection", func() {
		goodChart := []byte("apiVersion: v2\nversion: 0.9.0-dev\nappVersion: \"0.9.0-dev\"\nkubeVersion: \">=" + kubeconformFloorVersion + "-0\"\n")
		goodCI := []byte("jobs:\n  chart:\n    strategy:\n      matrix:\n        helm: [v3.21.3, v4.2.3]\n" +
			"    steps:\n      - uses: azure/setup-helm@abc\n        with:\n          version: ${{ matrix.helm }}\n")
		goodPublish := []byte("jobs:\n  publish:\n    steps:\n      - uses: azure/setup-helm@abc\n        with:\n          version: v3.21.3\n")

		It("accepts synthetic files that agree", func() {
			Expect(verifyChartPinsIn(goodChart, goodCI, goodPublish)).To(Succeed())
		})

		It("rejects a kubeVersion floor the constant does not match", func() {
			bad := bytes.Replace(goodChart, []byte(kubeconformFloorVersion), []byte("1.99.0"), 1)
			Expect(verifyChartPinsIn(bad, goodCI, goodPublish)).To(
				MatchError(ContainSubstring("does not match the kubeVersion floor")))
		})

		It("rejects a packaging Helm outside the validated matrix", func() {
			bad := bytes.Replace(goodPublish, []byte("v3.21.3"), []byte("v3.20.0"), 1)
			Expect(verifyChartPinsIn(goodChart, goodCI, bad)).To(
				MatchError(ContainSubstring("not in ci.yml's chart matrix")))
		})

		It("accepts the other validated matrix entry as the packaging version", func() {
			ok := bytes.Replace(goodPublish, []byte("v3.21.3"), []byte("v4.2.3"), 1)
			Expect(verifyChartPinsIn(goodChart, goodCI, ok)).To(Succeed())
		})

		It("refuses to pass when a pin cannot be parsed at all", func() {
			Expect(verifyChartPinsIn([]byte("apiVersion: v2\n"), goodCI, goodPublish)).To(
				MatchError(ContainSubstring("could not parse the kubeVersion floor")))
			Expect(verifyChartPinsIn(goodChart, []byte("jobs: {}\n"), goodPublish)).To(
				MatchError(ContainSubstring("ci.yml has no 'chart' job")))
			Expect(verifyChartPinsIn(goodChart, goodCI, []byte("jobs: {}\n"))).To(
				MatchError(ContainSubstring("helm-chart.yml has no 'publish' job")))
		})

		// The failure mode a positional parse admits: reading a pin that
		// belongs to something else and passing anyway. Both parsers key on the
		// job (and the publish one on the action) rather than on file order, so
		// a decoy ahead of the real value must not be picked up.
		It("ignores a decoy helm matrix in another job", func() {
			decoy := []byte("jobs:\n  other:\n    strategy:\n      matrix:\n        helm: [v9.9.9]\n" +
				"  chart:\n    strategy:\n      matrix:\n        helm: [v3.21.3]\n" +
				"    steps:\n      - uses: azure/setup-helm@abc\n        with:\n          version: ${{ matrix.helm }}\n")
			Expect(verifyChartPinsIn(goodChart, decoy, goodPublish)).To(Succeed())
		})

		It("ignores a decoy version on an earlier action step", func() {
			decoy := []byte("jobs:\n  publish:\n    steps:\n" +
				"      - uses: actions/setup-go@abc\n        with:\n          version: v9.9.9\n" +
				"      - uses: azure/setup-helm@abc\n        with:\n          version: v3.21.3\n")
			Expect(verifyChartPinsIn(goodChart, goodCI, decoy)).To(Succeed())
		})

		It("still catches the real mismatch past a decoy", func() {
			decoy := []byte("jobs:\n  publish:\n    steps:\n" +
				"      - uses: actions/setup-go@abc\n        with:\n          version: v3.21.3\n" +
				"      - uses: azure/setup-helm@abc\n        with:\n          version: v9.9.9\n")
			Expect(verifyChartPinsIn(goodChart, goodCI, decoy)).To(
				MatchError(ContainSubstring("not in ci.yml's chart matrix")))
		})

		It("refuses a publish job with no setup-helm step at all", func() {
			Expect(verifyChartPinsIn(goodChart, goodCI,
				[]byte("jobs:\n  publish:\n    steps:\n      - uses: actions/checkout@abc\n"))).To(
				MatchError(ContainSubstring("no azure/setup-helm step")))
		})

		// setup-helm with no version installs whatever is latest, so an absent
		// pin is the realistic drift — not a malformed file.
		It("refuses a setup-helm step that pins no version", func() {
			Expect(verifyChartPinsIn(goodChart, goodCI,
				[]byte("jobs:\n  publish:\n    steps:\n      - uses: azure/setup-helm@abc\n        with:\n          token: xyz\n"))).To(
				MatchError(ContainSubstring("sets no with.version")))
		})

		It("refuses a chart job that declares no helm matrix", func() {
			Expect(verifyChartPinsIn(goodChart,
				[]byte("jobs:\n  chart:\n    strategy:\n      matrix:\n        other: [a]\n"), goodPublish)).To(
				MatchError(ContainSubstring("no helm matrix entries")))
		})

		// The link the matrix depends on: a literal here would make both legs
		// install the same Helm and both pass, with one leg named for a version
		// it never ran.
		It("refuses a chart job that installs a literal instead of the matrix", func() {
			bad := []byte("jobs:\n  chart:\n    strategy:\n      matrix:\n        helm: [v3.21.3, v4.2.3]\n" +
				"    steps:\n      - uses: azure/setup-helm@abc\n        with:\n          version: v3.21.3\n")
			Expect(verifyChartPinsIn(goodChart, bad, goodPublish)).To(
				MatchError(ContainSubstring("instead of ${{ matrix.helm }}")))
		})

		It("refuses a chart job whose matrix installs nothing", func() {
			bad := []byte("jobs:\n  chart:\n    strategy:\n      matrix:\n        helm: [v3.21.3]\n" +
				"    steps:\n      - uses: actions/checkout@abc\n")
			Expect(verifyChartPinsIn(goodChart, bad, goodPublish)).To(
				MatchError(ContainSubstring("no azure/setup-helm step")))
		})

		// A gate whose diagnosis contradicts the file it rejected is worse than
		// no gate: it sends a maintainer looking for a step that is plainly
		// there. GitHub resolves `uses:` owner/repo case-insensitively, and
		// Azure/setup-helm is the casing the action's own README uses.
		It("accepts the action reference in the casing its own README uses", func() {
			ok := []byte("jobs:\n  chart:\n    strategy:\n      matrix:\n        helm: [v3.21.3, v4.2.3]\n" +
				"    steps:\n      - uses: Azure/setup-helm@abc\n        with:\n          version: ${{ matrix.helm }}\n")
			Expect(verifyChartPinsIn(goodChart, ok, goodPublish)).To(Succeed())
		})

		// GitHub accepts an expression with no interior spaces, so rejecting it
		// would fail the gate on a workflow that installs exactly the right Helm.
		It("accepts the matrix expression without interior spaces", func() {
			ok := []byte("jobs:\n  chart:\n    strategy:\n      matrix:\n        helm: [v3.21.3, v4.2.3]\n" +
				"    steps:\n      - uses: azure/setup-helm@abc\n        with:\n          version: ${{matrix.helm}}\n")
			Expect(verifyChartPinsIn(goodChart, ok, goodPublish)).To(Succeed())
		})

		// The expression must still name the helm matrix and nothing else — a
		// neighbouring key would install one version under both leg names.
		It("refuses an expression naming a different matrix key", func() {
			bad := []byte("jobs:\n  chart:\n    strategy:\n      matrix:\n        helm: [v3.21.3, v4.2.3]\n" +
				"    steps:\n      - uses: azure/setup-helm@abc\n        with:\n          version: ${{ matrix.kubernetes }}\n")
			Expect(verifyChartPinsIn(goodChart, bad, goodPublish)).To(
				MatchError(ContainSubstring("instead of ${{ matrix.helm }}")))
		})

		It("reads the publish pin through the same casing tolerance", func() {
			pub := []byte("jobs:\n  publish:\n    steps:\n      - uses: Azure/setup-helm@abc\n" +
				"        with:\n          version: v3.21.3\n")
			Expect(verifyChartPinsIn(goodChart, goodCI, pub)).To(Succeed())
		})
	})

	// The matrix is a bare list of strings, so Renovate only maintains a leg
	// that carries an annotation its customManager matches. An unannotated leg
	// is the quiet failure: nothing goes red, the version just stops moving.
	// The guard reads renovate.json's own expression rather than a copy of it,
	// so these exercise both files — drift on either side has to fail.
	Describe("Renovate annotations on the helm matrix", func() {
		const annotation = "          # renovate: datasource=github-releases depName=helm packageName=helm/helm\n"
		annotated := []byte("jobs:\n  chart:\n    strategy:\n      matrix:\n        helm:\n" +
			annotation + "          - v3.21.3\n" +
			annotation + "          - v4.2.3\n")

		// The real renovate.json, so the fixtures are matched by the expression
		// Renovate will actually use rather than one written to suit them.
		realRenovate, readErr := os.ReadFile("renovate.json")

		BeforeEach(func() {
			Expect(readErr).NotTo(HaveOccurred())
		})

		It("accepts a matrix whose every entry is annotated", func() {
			Expect(verifyCIHelmAnnotationsIn(annotated, realRenovate)).To(Succeed())
		})

		It("rejects an entry added without an annotation", func() {
			bare := append(append([]byte{}, annotated...), []byte("          - v5.0.0\n")...)
			Expect(verifyCIHelmAnnotationsIn(bare, realRenovate)).To(
				MatchError(ContainSubstring("lists Helm v5.0.0")))
			Expect(verifyCIHelmAnnotationsIn(bare, realRenovate)).To(
				MatchError(ContainSubstring("without a '# renovate:' annotation")))
		})

		// The same fault read the other way. Note what does NOT need guarding:
		// a comment left dangling above nothing matches no annotation and is
		// inert. What bites is an annotation that still has a value under it
		// but sits outside the matrix — Renovate keeps bumping a version no job
		// runs, churning PRs against a line nobody reads.
		It("rejects an annotated list item outside the chart matrix", func() {
			stray := []byte("jobs:\n  chart:\n    strategy:\n      matrix:\n        helm:\n" +
				annotation + "          - v3.21.3\n" +
				annotation + "          - v4.2.3\n" +
				"  other:\n    steps:\n" +
				annotation + "          - v2.17.0\n")
			Expect(verifyCIHelmAnnotationsIn(stray, realRenovate)).To(
				MatchError(ContainSubstring("annotation for v2.17.0 (line 13)")))
			Expect(verifyCIHelmAnnotationsIn(stray, realRenovate)).To(
				MatchError(ContainSubstring("not a chart matrix entry")))
		})

		// Two strays, so the report has something to choose between: the lowest
		// line is the one a reader scrolls to first.
		//
		// The repetitions sample Go's random map-iteration start offset, and
		// they are not a coin flip. Matches are collected in ascending line
		// order, so an unsorted range still happens to yield the lower line for
		// most start offsets — one in eight reverses them. Sixty-four rounds
		// put an unsorted implementation's survival near 2e-4; eight would let
		// it through about a third of the time. Correct code is deterministic,
		// so this never flakes in the other direction.
		It("reports the lowest stray line when there is more than one", func() {
			strays := []byte("jobs:\n  chart:\n    strategy:\n      matrix:\n        helm:\n" +
				annotation + "          - v3.21.3\n" +
				annotation + "          - v4.2.3\n" +
				"  other:\n    steps:\n" +
				annotation + "          - v2.17.0\n" +
				annotation + "          - v2.16.0\n")
			for range 64 {
				Expect(verifyCIHelmAnnotationsIn(strays, realRenovate)).To(
					MatchError(ContainSubstring("annotation for v2.17.0 (line 13)")))
			}
		})

		// A comment naming some other package is not this annotation: it would
		// leave the leg unmanaged while looking managed to a reader. Derived
		// from the accepting fixture so the package name is the only thing that
		// can differ — a hand-written near-copy could pass on a stray typo and
		// stop testing the discrimination it is named for.
		It("does not accept an annotation for a different package", func() {
			wrong := bytes.Replace(annotated, []byte("packageName=helm/helm"), []byte("packageName=helm/chart-testing"), 1)
			Expect(verifyCIHelmAnnotationsIn(wrong, realRenovate)).To(
				MatchError(ContainSubstring("lists Helm v3.21.3")))
			Expect(verifyCIHelmAnnotationsIn(wrong, realRenovate)).To(
				MatchError(ContainSubstring("without a '# renovate:' annotation")))
		})

		// The annotation vouches only for the entry it sits above. Matching on
		// the version alone would let this decoy — the right annotation in the
		// wrong job — cover a bare matrix entry, and the leg would be exactly
		// as invisible to Renovate as if nothing had been annotated at all.
		It("does not let an annotation elsewhere in the file cover a bare entry", func() {
			decoy := []byte("jobs:\n  other:\n    steps:\n" +
				annotation + "          - v4.2.3\n" +
				"  chart:\n    strategy:\n      matrix:\n        helm:\n" +
				annotation + "          - v3.21.3\n" +
				"          - v4.2.3\n")
			// The line is the assertion here: the decoy's own v4.2.3 sits on
			// line 5, so naming line 12 is what proves the pairing is by
			// position and not by version.
			Expect(verifyCIHelmAnnotationsIn(decoy, realRenovate)).To(
				MatchError(ContainSubstring("lists Helm v4.2.3 (line 12) without a '# renovate:' annotation")))
		})

		// A quoted entry is legal YAML and identical to ciChartHelmMatrix, so
		// it looks harmless — but Renovate matches raw text and would carry the
		// quotes into the lookup, which then finds nothing and says nothing.
		// The guard has to name that, and name it as its own fault rather than
		// as a missing annotation, or the message sends a maintainer looking at
		// the comment sitting correctly right above the entry.
		It("rejects an entry written as a quoted scalar, naming the real fault", func() {
			quoted := bytes.Replace(annotated, []byte("- v4.2.3"), []byte(`- "v4.2.3"`), 1)
			Expect(verifyCIHelmAnnotationsIn(quoted, realRenovate)).To(
				MatchError(ContainSubstring(`reads "\"v4.2.3\"" from that line`)))
			Expect(verifyCIHelmAnnotationsIn(quoted, realRenovate)).To(
				MatchError(ContainSubstring("Write the version as a bare scalar")))
		})

		// The other half of the contract: renovate.json is where the annotation
		// stops being inert prose. Deleting or narrowing the customManager has
		// to fail here, or the config could be gutted with every check green.
		It("rejects a renovate.json with no annotation customManager", func() {
			Expect(verifyCIHelmAnnotationsIn(annotated, []byte(`{"customManagers": []}`))).To(
				MatchError(ContainSubstring("no regex customManager that covers .github/workflows/ci.yml")))
		})

		It("rejects a customManager narrowed so it no longer matches the annotations", func() {
			narrowed := bytes.Replace(realRenovate,
				[]byte(`# renovate: datasource=(?<datasource>`), []byte(`# renovate-disabled: datasource=(?<datasource>`), 1)
			Expect(narrowed).NotTo(Equal(realRenovate), "the customManager regex should be present to narrow")
			Expect(verifyCIHelmAnnotationsIn(annotated, narrowed)).To(
				MatchError(ContainSubstring("without a '# renovate:' annotation")))
		})

		// The other way to stop the manager reaching ci.yml, and the one the
		// regex check alone cannot see: leave the expression intact and point
		// the manager at a different file.
		//
		// Edited structurally rather than by bytes.Replace: all four managers
		// share the same managerFilePatterns string, so a textual replace
		// silently narrows whichever comes first — which is not this one, and
		// leaves the spec passing for a reason it does not name.
		It("rejects a customManager whose managerFilePatterns no longer cover ci.yml", func() {
			var cfg map[string]any
			Expect(json.Unmarshal(realRenovate, &cfg)).To(Succeed())
			managers, ok := cfg["customManagers"].([]any)
			Expect(ok).To(BeTrue(), "renovate.json should declare customManagers")

			narrowed := 0
			for _, m := range managers {
				mm, ok := m.(map[string]any)
				Expect(ok).To(BeTrue())
				ms, _ := mm["matchStrings"].([]any)
				if len(ms) > 0 && strings.Contains(ms[0].(string), "# renovate:") {
					mm["managerFilePatterns"] = []any{`/^\.github/workflows/helm-chart\.yml$/`}
					narrowed++
				}
			}
			Expect(narrowed).To(Equal(1), "exactly one annotation customManager should have been narrowed")

			elsewhere, err := json.Marshal(cfg)
			Expect(err).NotTo(HaveOccurred())
			Expect(verifyCIHelmAnnotationsIn(annotated, elsewhere)).To(
				MatchError(ContainSubstring("no regex customManager that covers .github/workflows/ci.yml")))
		})

		// Anchored to the annotation manager specifically: a future manager
		// added ahead of it could otherwise absorb the mutation and leave this
		// passing while testing something else entirely.
		It("rejects a customManager whose regex Renovate could not compile", func() {
			broken := bytes.Replace(realRenovate,
				[]byte(`(?<currentValue>\\S+)`), []byte(`(?<currentValue>\\S+`), 1)
			Expect(broken).NotTo(Equal(realRenovate), "the currentValue group should be present to break")
			Expect(verifyCIHelmAnnotationsIn(annotated, broken)).To(
				MatchError(ContainSubstring("Renovate could not compile")))
			Expect(verifyCIHelmAnnotationsIn(annotated, broken)).To(
				MatchError(ContainSubstring(`# renovate: datasource=`)))
		})

		// An annotation Renovate cannot resolve is as good as no annotation:
		// with no datasourceTemplate to fall back on, it logs and skips, and
		// the leg stops being bumped with nothing going red.
		It("rejects an annotation whose datasource is misspelt", func() {
			typo := bytes.Replace(annotated,
				[]byte("datasource=github-releases"), []byte("datasource=github-release"), 1)
			Expect(typo).NotTo(Equal(annotated), "the datasource should be present to misspell")
			Expect(verifyCIHelmAnnotationsIn(typo, realRenovate)).To(
				MatchError(ContainSubstring("lists Helm v3.21.3")))
		})

		// The reader's own failure branches. Without these, mutating either to
		// a nil error leaves the suite green while the guard degrades to a
		// no-op on any ci.yml whose matrix has moved. They are asserted
		// separately because the whole point of the two messages is that they
		// send a maintainer to different lines.
		It("rejects a chart job with no helm matrix at all", func() {
			noMatrix := []byte("jobs:\n  chart:\n    strategy:\n      matrix:\n        other: [a]\n")
			Expect(verifyCIHelmAnnotationsIn(noMatrix, realRenovate)).To(
				MatchError(ContainSubstring("could not read the chart job's helm matrix")))
			Expect(verifyCIHelmAnnotationsIn(noMatrix, realRenovate)).To(
				MatchError(ContainSubstring("declares no helm matrix legs")))
		})

		It("rejects a ci.yml with no chart job, naming that instead", func() {
			noChart := []byte("jobs:\n  other:\n    steps: []\n")
			Expect(verifyCIHelmAnnotationsIn(noChart, realRenovate)).To(
				MatchError(ContainSubstring("has no 'chart' job to read a helm matrix from")))
		})

		// The permissive branch of renovateManagerCoversCI. Renovate also
		// accepts glob patterns, which this guard declines to reimplement
		// rather than risk failing the build on a correct config — a decision
		// that silently reverts if nothing holds it.
		It("accepts a customManager whose file patterns use the glob spelling", func() {
			var cfg map[string]any
			Expect(json.Unmarshal(realRenovate, &cfg)).To(Succeed())
			managers, ok := cfg["customManagers"].([]any)
			Expect(ok).To(BeTrue(), "renovate.json should declare customManagers")

			globbed := 0
			for _, m := range managers {
				mm, ok := m.(map[string]any)
				Expect(ok).To(BeTrue())
				ms, _ := mm["matchStrings"].([]any)
				if len(ms) > 0 && strings.Contains(ms[0].(string), "# renovate:") {
					mm["managerFilePatterns"] = []any{".github/workflows/*.yml"}
					globbed++
				}
			}
			Expect(globbed).To(Equal(1), "exactly one annotation customManager should have been reglobbed")

			glob, err := json.Marshal(cfg)
			Expect(err).NotTo(HaveOccurred())
			Expect(verifyCIHelmAnnotationsIn(annotated, glob)).To(Succeed())
		})

		// The synthetic shapes above prove the branches; this proves the pair
		// of files actually in the repo agree, which is the thing that has to
		// hold. It names the annotation check specifically, so a failure points
		// at ci.yml or renovate.json rather than at any of the other pins.
		It("finds the real ci.yml and renovate.json in agreement", func() {
			ciSrc, err := os.ReadFile(filepath.Join(".github", "workflows", "ci.yml"))
			Expect(err).NotTo(HaveOccurred())
			Expect(verifyCIHelmAnnotationsIn(ciSrc, realRenovate)).To(Succeed())
		})
	})
})

// -- the pre-push tag gate ------------------------------------------------------

// tagGateRepo is a throwaway git repository holding one commit, whose
// internal/version and Chart.yaml contents the caller chooses. The pre-push
// hook reads both out of the *tagged commit* via `git show`, so exercising it
// means committing them rather than just writing them to disk.
type tagGateRepo struct {
	dir string
	sha string
}

// fixtureEnv is the environment every fixture git command runs with: the
// ambient one stripped of *every* GIT_* variable, then given back only what the
// fixture chooses.
//
// Stripping is the whole point, and it is not theoretical. git exports GIT_DIR,
// GIT_WORK_TREE, GIT_INDEX_FILE and GIT_OBJECT_DIRECTORY to the hooks it runs
// (see `git rev-parse --local-env-vars`), and those outrank cmd.Dir — so a
// fixture built from os.Environ() inside a pre-push hook commits into the
// *real* repository and moves its branch. The pre-push hook runs this suite via
// its `go test -tags mage .` invocation, and that is exactly what happened: six
// fixture commits landed on the branch being pushed.
//
// A hook is the only thing that leaks that environment naturally, which is why
// nothing reproduced it and it survived five green rounds of review. A spec has
// to plant it deliberately — the decoy repository below does, so the class is
// visible to `mage test:magefile` and CI now.
// HOME and XDG_CONFIG_HOME are redirected too, and they are the subtle half:
// neither carries the GIT_ prefix, and git finds its default ignore and
// attributes files under them ($XDG_CONFIG_HOME/git/ignore, else
// $HOME/.config/git/ignore) regardless of GIT_CONFIG_GLOBAL. A maintainer whose
// user-level ignore file covers *.txt would otherwise turn the decoy's
// `status --porcelain` assertion empty — failing a clean tree, and worse,
// blinding that assertion to a real index write. Redirecting them also makes the
// isolation independent of git's version, since GIT_CONFIG_GLOBAL/SYSTEM are
// silently ignored before git 2.32.
// fixtureHome is suite-scoped rather than per-spec because fixtureEnv is called
// from DeferCleanup too, and GinkgoT().TempDir() registers a cleanup of its own —
// which Ginkgo refuses from inside one. It stays empty: nothing writes to it, it
// exists only so git finds no user-level config, ignore or attributes file.
var fixtureHome string

var _ = BeforeSuite(func() {
	dir, err := os.MkdirTemp("", "vx-cadno-fixture-home-")
	Expect(err).NotTo(HaveOccurred())
	fixtureHome = dir
	DeferCleanup(func() {
		Expect(os.RemoveAll(dir)).To(Succeed())
	})
})

func fixtureEnv() []string {
	GinkgoHelper()
	Expect(fixtureHome).NotTo(BeEmpty(), "fixtureHome is unset; BeforeSuite did not run")
	env := make([]string, 0, len(os.Environ())+8)
	for _, kv := range os.Environ() {
		if strings.HasPrefix(kv, "GIT_") ||
			strings.HasPrefix(kv, "HOME=") || strings.HasPrefix(kv, "XDG_CONFIG_HOME=") {
			continue
		}
		env = append(env, kv)
	}
	// No signing, no hooks, no ambient identity, no user-level ignore or
	// attributes: the fixture must build identically on a maintainer's machine
	// and on a CI runner.
	return append(env,
		"HOME="+fixtureHome,
		"XDG_CONFIG_HOME="+filepath.Join(fixtureHome, ".config"),
		"GIT_CONFIG_GLOBAL=/dev/null",
		"GIT_CONFIG_SYSTEM=/dev/null",
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_ATTR_NOSYSTEM=1",
		"GIT_AUTHOR_NAME=test", "GIT_AUTHOR_EMAIL=test@example.com",
		"GIT_COMMITTER_NAME=test", "GIT_COMMITTER_EMAIL=test@example.com",
	)
}

// gitIn runs one git command in dir with the fixture environment, and is the
// only site that execs git directly — the decoy repository's setup and
// inspection included. The single choke point for the environment itself is
// fixtureEnv, not this function: execGateScriptWith execs the gate scripts
// rather than git, so it cannot route through here and has to set cmd.Env for
// itself, which leaves it the one other place where forgetting is still
// possible. That is how these fixtures came to operate on the real repository,
// twice. Output is folded into the failure message so a fixture that cannot
// build says why.
func gitIn(dir string, args ...string) string {
	GinkgoHelper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	cmd.Env = fixtureEnv()
	out, err := cmd.CombinedOutput()
	Expect(err).NotTo(HaveOccurred(), "git %s in %s: %s", strings.Join(args, " "), dir, out)
	return strings.TrimSpace(string(out))
}

func newTagGateRepo(constVersion, chartVersion, chartAppVersion string) *tagGateRepo {
	GinkgoHelper()
	dir := GinkgoT().TempDir()

	git := func(args ...string) string {
		GinkgoHelper()
		return gitIn(dir, args...)
	}

	git("init", "--quiet")

	write := func(path, body string) {
		full := filepath.Join(dir, path)
		Expect(os.MkdirAll(filepath.Dir(full), 0o755)).To(Succeed())
		Expect(os.WriteFile(full, []byte(body), 0o644)).To(Succeed())
	}

	// Only the two lines the hook parses need to be realistic; the surrounding
	// text is there so the parse has something to skip past.
	write("internal/version/version.go", fmt.Sprintf(
		"package version\n\n// preamble\nconst Version = %q\n", constVersion))
	// apiVersion deliberately precedes version, because a careless ^version:
	// parse would match it.
	write("charts/vx-cadno/Chart.yaml", fmt.Sprintf(
		"apiVersion: v2\nname: vx-cadno\nversion: %s\nappVersion: %q\n",
		chartVersion, chartAppVersion))

	git("add", "-A")
	git("commit", "--quiet", "--no-gpg-sign", "-m", "fixture")

	// Validated, because gitIn returns CombinedOutput: one stray byte on stderr
	// makes this not a sha, the gate cannot resolve it, and the gate skips —
	// which every allow-path spec would read as success.
	sha := git("rev-parse", "HEAD")
	Expect(sha).To(MatchRegexp("^[0-9a-f]{40}$"), "the fixture did not yield a commit sha")

	return &tagGateRepo{dir: dir, sha: sha}
}

// git runs a git command inside the fixture. A read is as dangerous as a write
// here: a `rev-parse HEAD` that answers from the ambient GIT_DIR hands the gate
// a commit the fixture does not contain, which the gate then skips, passing a
// spec that exists to watch it fail.
func (r *tagGateRepo) git(args ...string) string {
	GinkgoHelper()
	return gitIn(r.dir, args...)
}

// push runs the script with the pushed refs on stdin, as git delivers them:
// "<local-ref> <local-sha> <remote-ref> <remote-sha>". The script finds its
// repository by cwd here.
func (r *tagGateRepo) push(remoteRef, localSHA string) (string, error) {
	GinkgoHelper()
	return r.pushWithEnv(remoteRef, localSHA, fixtureEnv())
}

// pushAsHook runs it the way git actually does under a real pre-push hook, with
// GIT_DIR and GIT_WORK_TREE naming the repository being pushed — which is the
// fixture itself, since that is the repository whose tag is under test.
//
// Production always has those set and cwd discovery never happens there, so
// without this the script's only coverage is a configuration that never occurs.
// The two are different paths inside git, and the difference is not academic:
// stripping GIT_* is now the house rule for anything shelling out to git, and
// applying it inside the script would change its behaviour under a real push
// while leaving every cwd-discovered spec green.
func (r *tagGateRepo) pushAsHook(remoteRef, localSHA string) (string, error) {
	GinkgoHelper()
	return r.pushWithEnv(remoteRef, localSHA, append(fixtureEnv(),
		"GIT_DIR="+filepath.Join(r.dir, ".git"),
		"GIT_WORK_TREE="+r.dir,
	))
}

func (r *tagGateRepo) pushWithEnv(remoteRef, localSHA string, env []string) (string, error) {
	GinkgoHelper()
	return r.pushLineWithEnv(fmt.Sprintf("%s %s %s %s", remoteRef, localSHA, remoteRef, noSHA), env)
}

// pushLine runs the script with a raw stdin line, for lines a refspec's left
// side can shift by holding a space (#528).
func (r *tagGateRepo) pushLine(line string) (string, error) {
	GinkgoHelper()
	return r.pushLineWithEnv(line, fixtureEnv())
}

func (r *tagGateRepo) pushLineWithEnv(line string, env []string) (string, error) {
	GinkgoHelper()
	return runGateScript("verify-tags.sh", r.dir, env, line+"\n")
}

// runGateScript runs one of the repository's pre-push gate scripts in dir, with
// stdin as git would feed it.
func runGateScript(name, dir string, env []string, stdin string) (string, error) {
	GinkgoHelper()
	script, err := filepath.Abs(filepath.Join(".lefthook", "pre-push", name))
	Expect(err).NotTo(HaveOccurred())
	return execGateScript(script, dir, env, stdin)
}

// execGateScript runs a pre-push gate script under sh, as git runs the hook.
func execGateScript(script, dir string, env []string, stdin string) (string, error) {
	GinkgoHelper()
	return execGateScriptWith([]string{"sh"}, script, dir, env, stdin)
}

// execGateScriptWith is the one site that execs a gate script, wherever it
// lives and whichever shell runs it: the pre-push scripts under sh, and the
// verify-release-tag step under `bash -eo pipefail`, as GitHub runs it. The
// caller chooses the environment, but every caller passes one built from
// fixtureEnv: the script's own git commands must read the fixture, not whatever
// repository an inherited GIT_DIR names, which is what made the tag gate's
// specs assert against the wrong commit.
func execGateScriptWith(shell []string, script, dir string, env []string, stdin string) (string, error) {
	GinkgoHelper()
	cmd := exec.Command(shell[0], append(shell[1:], script)...)
	cmd.Dir = dir
	cmd.Env = env
	cmd.Stdin = strings.NewReader(stdin)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

// -- module tidiness ------------------------------------------------------------

var _ = Describe("checkModuleTidy", func() {
	// The behaviour under test is a data-loss fix: dev:check mutates go.mod to
	// see whether tidy changes it, and used to restore with `git checkout --`,
	// which discarded a developer's uncommitted dependency bump. Nothing caught
	// that, and nothing would have caught a revert to it.
	var (
		dir   string
		files []string
	)

	BeforeEach(func() {
		dir = GinkgoT().TempDir()
		files = []string{"go.mod", "go.sum"}
		Expect(os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module x\n"), 0o644)).To(Succeed())
		Expect(os.WriteFile(filepath.Join(dir, "go.sum"), []byte("sum\n"), 0o644)).To(Succeed())
	})

	read := func(name string) string {
		GinkgoHelper()
		body, err := os.ReadFile(filepath.Join(dir, name))
		Expect(err).NotTo(HaveOccurred())
		return string(body)
	}

	It("passes and leaves the files alone when tidy changes nothing", func() {
		Expect(checkModuleTidy(dir, files, func() error { return nil })).To(Succeed())
		Expect(read("go.mod")).To(Equal("module x\n"))
		Expect(read("go.sum")).To(Equal("sum\n"))
	})

	// The regression that shipped once: the contents restored must be the ones
	// the caller had, not whatever is committed. Nothing here is a git
	// repository, so a `git checkout --` implementation cannot even run.
	It("restores the caller's own contents, not a committed state", func() {
		Expect(os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module x\n\nrequire y v1.2.3\n"), 0o644)).To(Succeed())

		err := checkModuleTidy(dir, files, func() error {
			return os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module x\n"), 0o644)
		})
		Expect(err).To(MatchError(ContainSubstring("not tidy (go.mod)")))
		Expect(read("go.mod")).To(Equal("module x\n\nrequire y v1.2.3\n"),
			"the uncommitted require line was discarded")
	})

	It("names only the file that actually changed", func() {
		err := checkModuleTidy(dir, files, func() error {
			return os.WriteFile(filepath.Join(dir, "go.sum"), []byte("different\n"), 0o644)
		})
		// The message's fixed prefix names both files, so the parenthesised list
		// is what carries the finding — assert on that, not on the whole string.
		Expect(err).To(MatchError(ContainSubstring("not tidy (go.sum)")))
		Expect(err).NotTo(MatchError(ContainSubstring("(go.mod")))
	})

	// The path the original fix missed: tidy rewrites a file and then fails, so
	// the comparison never ran and the rewrite stayed in the developer's tree.
	It("restores even when tidy itself fails", func() {
		err := checkModuleTidy(dir, files, func() error {
			Expect(os.WriteFile(filepath.Join(dir, "go.mod"), []byte("mangled\n"), 0o644)).To(Succeed())
			return errors.New("tidy exploded")
		})
		Expect(err).To(MatchError(ContainSubstring("tidy exploded")))
		Expect(read("go.mod")).To(Equal("module x\n"), "tidy's write was left behind")
	})

	// A failed restore must not replace the finding: the developer needs to know
	// both that the module is untidy and that their file was left rewritten.
	It("reports a restore failure alongside the untidiness, not instead of it", func() {
		target := filepath.Join(dir, "go.mod")
		err := checkModuleTidy(dir, files, func() error {
			Expect(os.WriteFile(target, []byte("rewritten\n"), 0o644)).To(Succeed())
			// Read-only, so putting the snapshot back fails.
			Expect(os.Chmod(target, 0o400)).To(Succeed())
			DeferCleanup(func() { Expect(os.Chmod(target, 0o600)).To(Succeed()) })
			return nil
		})
		Expect(err).To(MatchError(ContainSubstring("not tidy (go.mod)")))
		Expect(err).To(MatchError(ContainSubstring("while putting them back")))
		Expect(err).To(MatchError(ContainSubstring("restoring go.mod")))
	})

	// The path the round-eight extraction regressed: the pre-extraction code
	// returned a hard error when a file could not be read back, and collecting it
	// instead let a successful tidy that removed go.sum report success with the
	// snapshot dropped.
	It("fails, and restores, when tidy removes one of the files", func() {
		err := checkModuleTidy(dir, files, func() error {
			return os.Remove(filepath.Join(dir, "go.sum"))
		})
		Expect(err).To(MatchError(ContainSubstring("could not be read back after the tidy check")))
		Expect(err).To(MatchError(ContainSubstring("go.sum")))
		// Reported as module drift with a remedy, not as a bare I/O fault.
		Expect(err).To(MatchError(ContainSubstring("mage dev:tidy")))
		Expect(read("go.sum")).To(Equal("sum\n"), "the removed file was not put back")
		Expect(read("go.mod")).To(Equal("module x\n"))
	})

	// The errors.Join branch: tidy fails *and* the restore fails. The
	// untidiness-plus-restore-failure spec above cannot reach it, because its
	// callback succeeds — so without this, collapsing that branch to a bare
	// `return tidyErr` passed everything.
	It("reports a failed tidy and a failed restore together", func() {
		target := filepath.Join(dir, "go.mod")
		err := checkModuleTidy(dir, files, func() error {
			Expect(os.WriteFile(target, []byte("rewritten\n"), 0o644)).To(Succeed())
			Expect(os.Chmod(target, 0o400)).To(Succeed())
			DeferCleanup(func() { Expect(os.Chmod(target, 0o600)).To(Succeed()) })
			return errors.New("tidy exploded")
		})
		Expect(err).To(MatchError(ContainSubstring("tidy exploded")))
		Expect(err).To(MatchError(ContainSubstring("restoring go.mod")))
		// And the consequence, not just the strings: the rewrite is still there,
		// which is what the joined error is warning about.
		Expect(read("go.mod")).To(Equal("rewritten\n"))
	})

	// The message names the files from the argument list; with only go.mod/go.sum
	// callers, reverting that to a hardcoded prefix went unnoticed.
	It("names the files it was given, not go.mod/go.sum", func() {
		Expect(os.WriteFile(filepath.Join(dir, "a.mod"), []byte("one\n"), 0o644)).To(Succeed())

		err := checkModuleTidy(dir, []string{"a.mod"}, func() error {
			return os.WriteFile(filepath.Join(dir, "a.mod"), []byte("two\n"), 0o644)
		})
		Expect(err).To(MatchError(ContainSubstring("a.mod are not tidy")))
		Expect(err).NotTo(MatchError(ContainSubstring("go.mod")))
	})

	It("fails when a named file does not exist", func() {
		Expect(checkModuleTidy(dir, []string{"absent.mod"}, func() error { return nil })).To(
			MatchError(ContainSubstring("before the tidy check")))
	})
})

var _ = Describe("fixtureEnv", func() {
	// Pins the strip directly, rather than only through its consequences. The
	// decoy spec proves the fixtures survive a leak; this proves the mechanism
	// they survive it by, so a named-variable allow-list replacing the prefix
	// loop fails here rather than destructively somewhere else.
	It("removes every ambient GIT_ variable", func() {
		for _, k := range []string{
			"GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE", "GIT_OBJECT_DIRECTORY",
			"GIT_ALTERNATE_OBJECT_DIRECTORIES", "GIT_COMMON_DIR", "GIT_CONFIG",
			"GIT_CONFIG_PARAMETERS", "GIT_QUARANTINE_PATH", "GIT_PREFIX",
		} {
			GinkgoT().Setenv(k, "/should/not/survive")
		}

		// Asserted as a set, in both directions at once. A one-sided check for
		// survivors passes when fixtureEnv stops appending at all — which would
		// quietly let a maintainer's global config and identity back in — and
		// reports a legitimate value change as "a leak survived", sending the
		// reader after a fault that is not there.
		var gitVars []string
		for _, kv := range fixtureEnv() {
			if strings.HasPrefix(kv, "GIT_") {
				gitVars = append(gitVars, kv)
			}
		}
		Expect(gitVars).To(ConsistOf(
			"GIT_CONFIG_GLOBAL=/dev/null",
			"GIT_CONFIG_SYSTEM=/dev/null",
			"GIT_CONFIG_NOSYSTEM=1",
			"GIT_ATTR_NOSYSTEM=1",
			"GIT_AUTHOR_NAME=test", "GIT_AUTHOR_EMAIL=test@example.com",
			"GIT_COMMITTER_NAME=test", "GIT_COMMITTER_EMAIL=test@example.com",
		))
	})

	// HOME and XDG_CONFIG_HOME are where git looks for its default ignore and
	// attributes files, so leaving the ambient ones in place would let a
	// maintainer's own config reach the fixtures.
	It("redirects HOME and XDG_CONFIG_HOME away from the ambient ones", func() {
		GinkgoT().Setenv("HOME", "/should/not/survive")
		GinkgoT().Setenv("XDG_CONFIG_HOME", "/should/not/survive/config")

		env := fixtureEnv()
		Expect(env).NotTo(ContainElement("HOME=/should/not/survive"))
		Expect(env).NotTo(ContainElement("XDG_CONFIG_HOME=/should/not/survive/config"))

		var homes int
		for _, kv := range env {
			if strings.HasPrefix(kv, "HOME=") {
				homes++
			}
		}
		Expect(homes).To(Equal(1), "HOME must be replaced, not duplicated")
	})
})

// The regression that made this suite dangerous rather than merely wrong.
// Run from a pre-push hook, os.Environ() carries the repository being pushed
// in GIT_DIR and friends; they outrank cmd.Dir, so the fixture committed onto
// the real branch and the specs then asserted against the real repo. A decoy
// stands in for the hook's repository.
//
// All four variables the fixtureEnv comment names are planted, not just the
// two that happened to cause the incident. A partial strip is destructive in
// its own right: with GIT_INDEX_FILE alone leaking, `git add -A` still finds
// the fixture's own .git, so the fixture builds and the decoy stays empty,
// but the staged entries are written into the other repository's index —
// destroying whatever the developer had staged when they ran git push.
func decoyLeak() {
	GinkgoHelper()
	decoy := GinkgoT().TempDir()
	gitIn(decoy, "init", "--quiet")
	// A file to stage, so a leak lands a real commit here — the harm as it
	// actually occurred — rather than failing on an empty index.
	Expect(os.WriteFile(filepath.Join(decoy, "tracked.txt"), []byte("x\n"), 0o644)).To(Succeed())

	GinkgoT().Setenv("GIT_DIR", filepath.Join(decoy, ".git"))
	GinkgoT().Setenv("GIT_WORK_TREE", decoy)
	GinkgoT().Setenv("GIT_INDEX_FILE", filepath.Join(decoy, ".git", "index"))
	GinkgoT().Setenv("GIT_OBJECT_DIRECTORY", filepath.Join(decoy, ".git", "objects"))

	// Deferred, so the decoy is proven untouched even when an assertion in
	// the spec body fails first — otherwise the one check that looks at the
	// actual harm is the one that never runs.
	DeferCleanup(func() {
		Expect(gitIn(decoy, "rev-list", "--all", "--count")).To(Equal("0"),
			"a commit landed in the decoy repository")
		Expect(gitIn(decoy, "status", "--porcelain")).To(Equal("?? tracked.txt"),
			"the decoy's index or work tree was written to")
	})
}

var _ = Describe("the pre-push tag gate", func() {
	// Untested shell driving `git show` through sed pipelines is exactly the
	// kind of thing that fails open. These specs run the real script.
	const version = "0.9.0"

	It("allows a tag whose version and chart both match", func() {
		repo := newTagGateRepo(version, version, version)
		out, err := repo.push("refs/tags/v"+version, repo.sha)
		Expect(err).NotTo(HaveOccurred(), out)
		Expect(out).To(BeEmpty())

		// Silence is also what a gate that skipped everything prints, so prove it
		// read this fixture: the same commit under a tag it does not match must be
		// refused, and the refusal has to name the version the fixture holds.
		out, err = repo.push("refs/tags/v0.7.0", repo.sha)
		Expect(err).To(HaveOccurred(), "the gate skipped the tag instead of reading it")
		Expect(out).To(ContainSubstring(`says "` + version + `", not "0.7.0"`))
	})

	// The environment git actually supplies to a pre-push hook: GIT_DIR naming the
	// repository being pushed, which is this fixture. Every other spec here lets
	// the script discover its repository from cwd, a configuration production
	// never presents.
	It("reads the tagged commit when git names the repository, as a real hook does", func() {
		repo := newTagGateRepo(version, version, version)
		out, err := repo.pushAsHook("refs/tags/v"+version, repo.sha)
		Expect(err).NotTo(HaveOccurred(), out)
		Expect(out).To(BeEmpty())
	})

	It("refuses a mismatching tag when git names the repository too", func() {
		repo := newTagGateRepo("0.8.0", version, version)
		out, err := repo.pushAsHook("refs/tags/v"+version, repo.sha)
		Expect(err).To(HaveOccurred())
		Expect(out).To(ContainSubstring(`internal/version at the tagged commit says "0.8.0"`))
	})

	// git writes a refspec's left side into the first field verbatim, so
	// 'HEAD^{/Release 1.2.3}:refs/tags/v0.9.0' shifts every field to the right
	// of it. Reading fields left-to-right let such a push through without a
	// word; reading from the right restores the refusal (#528).
	It("refuses a mismatching tag pushed with a refspec whose left side holds a space", func() {
		repo := newTagGateRepo("0.8.0", version, version)
		line := "HEAD^{/Release 1.2.3} " + repo.sha + " refs/tags/v" + version + " " + noSHA
		out, err := repo.pushLine(line)
		Expect(err).To(HaveOccurred(), "the gate skipped the tag instead of refusing it")
		Expect(out).To(ContainSubstring(`internal/version at the tagged commit says "0.8.0"`))
	})

	// A line whose local sha (the third field from the right) is not 40 or 64
	// hex digits cannot be read at all; the gate refuses it rather than
	// skipping the push without a word. "not-a-sha" fails on its length, so
	// the second entry is the right length and not hex: without the hex check
	// it would resolve to no commit, and the tag would be skipped.
	DescribeTable("refuses a line it cannot read instead of skipping it",
		func(localSHA string) {
			repo := newTagGateRepo(version, version, version)
			line := "HEAD^{/Release 1.2.3} " + localSHA + " refs/tags/v" + version + " " + noSHA
			out, err := repo.pushLine(line)
			Expect(err).To(HaveOccurred(), "the gate skipped an unreadable line")
			Expect(out).To(ContainSubstring("could not read the pushed ref"))
		},
		Entry("a local sha that is not a sha", "not-a-sha"),
		Entry("a local sha of the right length that is not hex", strings.Repeat("g", 40)),
	)

	It("builds and verifies its fixture in its own repository under a leaked environment", func() {
		decoyLeak()

		repo := newTagGateRepo(version, version, version)
		// The fixture must really hold its own commit: without this, a gate that
		// skipped everything would satisfy the assertions below.
		Expect(repo.git("log", "--oneline")).To(ContainSubstring("fixture"))

		out, err := repo.push("refs/tags/v"+version, repo.sha)
		Expect(err).NotTo(HaveOccurred(), out)
		Expect(out).To(BeEmpty())
	})

	// The allow path above cannot detect a leak at the push site on its own: the
	// gate skips any commit it cannot resolve (`git rev-parse ... || continue`),
	// so a leaked environment makes it exit zero and silent, which is precisely
	// what the allow path asserts. Only a refusal proves the script read the
	// fixture.
	It("still fails closed under a leaked environment", func() {
		decoyLeak()

		repo := newTagGateRepo("0.8.0", version, version)
		out, err := repo.push("refs/tags/v"+version, repo.sha)
		Expect(err).To(HaveOccurred(), "the gate skipped the tag instead of refusing it")
		Expect(out).To(ContainSubstring(`internal/version at the tagged commit says "0.8.0"`))
	})

	It("refuses a tag the internal/version constant disagrees with", func() {
		repo := newTagGateRepo("0.8.0", version, version)
		out, err := repo.push("refs/tags/v"+version, repo.sha)
		Expect(err).To(HaveOccurred())
		Expect(out).To(ContainSubstring("internal/version at the tagged commit says \"0.8.0\""))
	})

	It("refuses a tag the chart version disagrees with", func() {
		repo := newTagGateRepo(version, "0.8.0", version)
		out, err := repo.push("refs/tags/v"+version, repo.sha)
		Expect(err).To(HaveOccurred())
		Expect(out).To(ContainSubstring("Helm chart at the tagged commit"))
		Expect(out).To(ContainSubstring(`version="0.8.0"`))
	})

	It("refuses a tag the chart appVersion disagrees with", func() {
		repo := newTagGateRepo(version, version, "0.8.0")
		out, err := repo.push("refs/tags/v"+version, repo.sha)
		Expect(err).To(HaveOccurred())
		Expect(out).To(ContainSubstring(`appVersion="0.8.0"`))
	})

	It("refuses rather than passes when Chart.yaml cannot be parsed", func() {
		// An unquoted appVersion, the most likely way to break the parse. Both
		// halves must fail closed: an empty parse is a mismatch, not a pass.
		repo := newTagGateRepo(version, version, version)
		Expect(os.WriteFile(
			filepath.Join(repo.dir, "charts", "vx-cadno", "Chart.yaml"),
			[]byte("apiVersion: v2\nversion: "+version+"\nappVersion: "+version+"\n"), 0o644,
		)).To(Succeed())
		repo.git("commit", "--quiet", "--no-gpg-sign", "-a", "-m", "unquoted")

		hookOut, err := repo.push("refs/tags/v"+version, repo.git("rev-parse", "HEAD"))
		Expect(err).To(HaveOccurred())
		Expect(hookOut).To(ContainSubstring(`appVersion=""`))
	})

	It("reads the chart from charts/openvox-ca at a commit made before the rename", func() {
		// Every tag before v1.0.0-beta2 holds the chart there, and git push
		// --tags sends them all again. Read only from the new directory, such a
		// commit has no chart, which the gate reads as a mismatch.
		repo := newTagGateRepo(version, version, version)
		repo.git("mv", "charts/vx-cadno", "charts/openvox-ca")
		repo.git("commit", "--quiet", "--no-gpg-sign", "-m", "before the rename")

		out, err := repo.push("refs/tags/v"+version, repo.git("rev-parse", "HEAD"))
		Expect(err).NotTo(HaveOccurred(), out)
		Expect(out).To(BeEmpty())
	})

	It("still refuses a mismatch in a chart read from charts/openvox-ca", func() {
		// The twin of the spec above: the fallback reads the old directory,
		// and does not pass whatever it finds there.
		repo := newTagGateRepo(version, version, "0.8.0")
		repo.git("mv", "charts/vx-cadno", "charts/openvox-ca")
		repo.git("commit", "--quiet", "--no-gpg-sign", "-m", "before the rename")

		out, err := repo.push("refs/tags/v"+version, repo.git("rev-parse", "HEAD"))
		Expect(err).To(HaveOccurred())
		Expect(out).To(ContainSubstring(`appVersion="0.8.0"`))
	})

	It("ignores a branch push", func() {
		repo := newTagGateRepo("0.8.0", "0.7.0", "0.6.0")
		out, err := repo.push("refs/heads/main", repo.sha)
		Expect(err).NotTo(HaveOccurred(), out)
		Expect(out).To(BeEmpty())
	})

	It("ignores a tag deletion", func() {
		// git signals a deletion with an all-zero local sha; there is no commit
		// to inspect, and refusing one would make a bad tag unremovable.
		repo := newTagGateRepo("0.8.0", "0.7.0", "0.6.0")
		out, err := repo.push("refs/tags/v"+version, noSHA)
		Expect(err).NotTo(HaveOccurred(), out)
		Expect(out).To(BeEmpty())
	})

	It("ignores a non-version tag", func() {
		repo := newTagGateRepo("0.8.0", "0.7.0", "0.6.0")
		out, err := repo.push("refs/tags/nightly", repo.sha)
		Expect(err).NotTo(HaveOccurred(), out)
		Expect(out).To(BeEmpty())
	})
})

// -- the pre-push signature gate ------------------------------------------------

// sigGateRepo is a throwaway repository whose commits a spec writes one at a
// time, signed or not. The gate asks only whether a commit carries a gpgsig
// header, never whether the signature verifies, so a "signed" commit here is a
// commit object written with a placeholder signature block: no key, no gpg and
// no ssh-keygen, and the same result on every machine. hash-object writes the
// object exactly as given, which `git commit` with signing turned off would not.
type sigGateRepo struct {
	dir  string
	tree string
	n    int
}

const noSHA = "0000000000000000000000000000000000000000"

func newSigGateRepo() *sigGateRepo {
	GinkgoHelper()
	dir := GinkgoT().TempDir()
	gitIn(dir, "init", "--quiet")

	empty := filepath.Join(GinkgoT().TempDir(), "empty")
	Expect(os.WriteFile(empty, nil, 0o644)).To(Succeed())
	tree := gitIn(dir, "hash-object", "-t", "tree", "-w", empty)
	Expect(tree).To(MatchRegexp("^[0-9a-f]{40}$"), "the fixture did not yield a tree sha")

	return &sigGateRepo{dir: dir, tree: tree}
}

// commit writes a commit with the given message and parents, signed or not, and
// returns its sha. Each gets its own timestamp, so two commits with the same
// message and parents are still two commits.
func (r *sigGateRepo) commit(message string, signed bool, parents ...string) string {
	GinkgoHelper()
	header := ""
	if signed {
		header = "gpgsig"
	}
	return r.commitWithHeader(message, header, parents...)
}

// commitWithHeader is commit with the signature header's name chosen by the
// caller, or no signature at all when header is empty.
func (r *sigGateRepo) commitWithHeader(message, header string, parents ...string) string {
	GinkgoHelper()
	r.n++
	var b strings.Builder
	fmt.Fprintf(&b, "tree %s\n", r.tree)
	for _, p := range parents {
		fmt.Fprintf(&b, "parent %s\n", p)
	}
	fmt.Fprintf(&b, "author test <test@example.com> %d +0000\n", 1700000000+r.n)
	fmt.Fprintf(&b, "committer test <test@example.com> %d +0000\n", 1700000000+r.n)
	if header != "" {
		b.WriteString(header + " -----BEGIN SSH SIGNATURE-----\n U1NIU0lHAAAAAQ==\n -----END SSH SIGNATURE-----\n")
	}
	fmt.Fprintf(&b, "\n%s\n", message)

	obj := filepath.Join(GinkgoT().TempDir(), "commit")
	Expect(os.WriteFile(obj, []byte(b.String()), 0o644)).To(Succeed())
	// Validated for the same reason as newTagGateRepo's: a stray byte makes this
	// not a sha, and the gate skipping what it cannot resolve reads as a pass.
	sha := gitIn(r.dir, "hash-object", "-t", "commit", "-w", obj)
	Expect(sha).To(MatchRegexp("^[0-9a-f]{40}$"), "the fixture did not yield a commit sha")
	return sha
}

// track records sha as a remote-tracking branch, standing in for a commit the
// remote is already known to have.
func (r *sigGateRepo) track(sha string) {
	GinkgoHelper()
	gitIn(r.dir, "update-ref", "refs/remotes/origin/main", sha)
}

func (r *sigGateRepo) short(sha string) string {
	GinkgoHelper()
	return gitIn(r.dir, "rev-parse", "--short", sha)
}

// ref is one line of the hook's stdin, as git writes it.
func ref(remoteRef, localSHA, remoteSHA string) string {
	return fmt.Sprintf("%s %s %s %s", remoteRef, localSHA, remoteRef, remoteSHA)
}

// push runs the script with refs on stdin, finding its repository by cwd.
func (r *sigGateRepo) push(refs ...string) (string, error) {
	GinkgoHelper()
	return r.pushWithEnv(fixtureEnv(), refs...)
}

// pushAsHook runs it as git does, with GIT_DIR and GIT_WORK_TREE naming the
// repository being pushed; see tagGateRepo.pushAsHook for why both are needed.
func (r *sigGateRepo) pushAsHook(refs ...string) (string, error) {
	GinkgoHelper()
	return r.pushWithEnv(append(fixtureEnv(),
		"GIT_DIR="+filepath.Join(r.dir, ".git"),
		"GIT_WORK_TREE="+r.dir,
	), refs...)
}

func (r *sigGateRepo) pushWithEnv(env []string, refs ...string) (string, error) {
	GinkgoHelper()
	return runGateScript("verify-signatures.sh", r.dir, env, strings.Join(refs, "\n")+"\n")
}

var _ = Describe("the pre-push signature gate", func() {
	var repo *sigGateRepo

	BeforeEach(func() {
		repo = newSigGateRepo()
	})

	It("allows a new branch whose commits are all signed", func() {
		base := repo.commit("signed base", true)
		tip := repo.commit("signed tip", true, base)
		out, err := repo.push(ref("refs/heads/topic", tip, noSHA))
		Expect(err).NotTo(HaveOccurred(), out)
		Expect(out).To(BeEmpty())

		// Silence is also what a gate that read nothing prints, so prove it read
		// this fixture: one unsigned commit on top must be refused.
		bad := repo.commit("unsigned tip", false, tip)
		out, err = repo.push(ref("refs/heads/topic", bad, noSHA))
		Expect(err).To(HaveOccurred(), "the gate passed an unsigned commit")
		Expect(out).To(ContainSubstring(repo.short(bad) + " unsigned tip"))
	})

	It("refuses an unsigned commit, naming it, the reason and the fix", func() {
		base := repo.commit("signed base", true)
		bad := repo.commit("unsigned work\n\nWith a body the report leaves out.", false, base)
		out, err := repo.push(ref("refs/heads/topic", bad, base))
		Expect(err).To(HaveOccurred())
		Expect(out).To(ContainSubstring("  " + repo.short(bad) + " unsigned work\n"))
		Expect(out).NotTo(ContainSubstring("With a body"))
		Expect(out).To(ContainSubstring("ruleset requires a signature GitHub verifies on every commit"))
		Expect(out).To(ContainSubstring("git rebase --force-rebase --gpg-sign <base>"))
		Expect(out).To(ContainSubstring("CONTRIBUTING.md"))
		Expect(out).NotTo(ContainSubstring("tag the re-signed commit"))
	})

	// The remedy the refusal prescribes: a rebase that re-signs replaces the
	// pushed commits, so the force-push is not a fast-forward of what the remote
	// has. The old, unsigned tip is the remote's, and must not count against it.
	It("lets a re-signed branch replace an unsigned one", func() {
		base := repo.commit("signed base", true)
		repo.track(base)
		old := repo.commit("work", false, base)
		resigned := repo.commit("work", true, base)
		out, err := repo.push(ref("refs/heads/topic", resigned, old))
		Expect(err).NotTo(HaveOccurred(), out)
		Expect(out).To(BeEmpty())

		// Proof the fixture was read: the same replacement left unsigned is
		// refused, naming the new commit and not the remote's.
		still := repo.commit("work again", false, base)
		out, err = repo.push(ref("refs/heads/topic", still, old))
		Expect(err).To(HaveOccurred())
		Expect(out).To(ContainSubstring(repo.short(still) + " work again"))
		Expect(out).NotTo(ContainSubstring(repo.short(old)))
	})

	// A ref the gate passes over must not end its reading of stdin: a deletion
	// or an already-published tag can come ahead of the branch that matters.
	DescribeTable("still checks the refs after one it passes over",
		func(skipped func(r *sigGateRepo, base string) string) {
			base := repo.commit("signed base", true)
			repo.track(base)
			bad := repo.commit("unsigned work", false, base)
			out, err := repo.push(skipped(repo, base), ref("refs/heads/topic", bad, noSHA))
			Expect(err).To(HaveOccurred(), "the gate stopped reading after the first ref")
			Expect(out).To(ContainSubstring(repo.short(bad) + " unsigned work"))
		},
		Entry("a deletion", func(r *sigGateRepo, base string) string {
			return ref("refs/heads/old", noSHA, base)
		}),
		Entry("a ref that is neither a branch nor a tag", func(r *sigGateRepo, base string) string {
			return ref("refs/notes/commits", r.commit("unsigned notes", false), noSHA)
		}),
		Entry("a tag a remote-tracking ref already reaches", func(r *sigGateRepo, base string) string {
			return ref("refs/tags/v0.1.0", base, noSHA)
		}),
		Entry("a tag on something other than a commit", func(r *sigGateRepo, base string) string {
			return ref("refs/tags/tree", r.tree, noSHA)
		}),
		Entry("a branch with nothing unsigned", func(r *sigGateRepo, base string) string {
			return ref("refs/heads/clean", r.commit("signed clean", true, base), noSHA)
		}),
	)

	It("refuses an unsigned merge commit", func() {
		base := repo.commit("signed base", true)
		repo.track(base)
		left := repo.commit("signed left", true, base)
		right := repo.commit("signed right", true, base)
		merge := repo.commit("unsigned merge", false, left, right)
		out, err := repo.push(ref("refs/heads/topic", merge, noSHA))
		Expect(err).To(HaveOccurred())
		Expect(out).To(ContainSubstring(repo.short(merge) + " unsigned merge"))
		Expect(out).NotTo(ContainSubstring("signed left"))
		Expect(out).NotTo(ContainSubstring("signed right"))
	})

	// The other half of "merges included": a signed merge whose second parent
	// brings in an unsigned commit, which a first-parent walk would never see.
	It("refuses an unsigned commit that a merge brings in", func() {
		base := repo.commit("signed base", true)
		repo.track(base)
		left := repo.commit("signed left", true, base)
		right := repo.commit("unsigned right", false, base)
		merge := repo.commit("signed merge", true, left, right)
		out, err := repo.push(ref("refs/heads/topic", merge, noSHA))
		Expect(err).To(HaveOccurred())
		Expect(out).To(ContainSubstring(repo.short(right) + " unsigned right"))
	})

	// git push sends the original object, so a signed refs/replace stand-in
	// must not hide an unsigned commit.
	It("reads a commit as it will be pushed, not its replacement", func() {
		bad := repo.commit("unsigned work", false)
		stand := repo.commit("signed stand-in", true)
		gitIn(repo.dir, "replace", bad, stand)
		out, err := repo.push(ref("refs/heads/topic", bad, noSHA))
		Expect(err).To(HaveOccurred(), "the gate read the replacement")
		Expect(out).To(ContainSubstring(repo.short(bad) + " unsigned work"))
	})

	// The parse failing must refuse, as the listing failing does: empty output
	// from a failed awk would otherwise read as "nothing unsigned".
	It("refuses rather than passes when it cannot parse the commits", func() {
		bad := repo.commit("unsigned work", false)

		// PATH is the stub directory alone, so awk is truly absent; git is
		// linked in by its absolute path, and sh is found before PATH changes.
		gitPath, err := exec.LookPath("git")
		Expect(err).NotTo(HaveOccurred())
		bin := GinkgoT().TempDir()
		Expect(os.Symlink(gitPath, filepath.Join(bin, "git"))).To(Succeed())
		env := []string{"PATH=" + bin}
		for _, kv := range fixtureEnv() {
			if !strings.HasPrefix(kv, "PATH=") {
				env = append(env, kv)
			}
		}
		premise := exec.Command("/bin/sh", "-c", "command -v awk")
		premise.Env = env
		Expect(premise.Run()).NotTo(Succeed(), "awk is reachable, so this spec tests nothing")

		out, err := repo.pushWithEnv(env, ref("refs/heads/topic", bad, noSHA))
		Expect(err).To(HaveOccurred())
		Expect(out).To(ContainSubstring("Refusing to push refs/heads/topic: could not read the commits it adds."))
	})

	// A repository using SHA-256 object names signs with gpgsig-sha256.
	It("accepts a gpgsig-sha256 signature", func() {
		ok := repo.commitWithHeader("signed sha256", "gpgsig-sha256")
		out, err := repo.push(ref("refs/heads/topic", ok, noSHA))
		Expect(err).NotTo(HaveOccurred(), out)
		Expect(out).To(BeEmpty())
	})

	It("does not take a header that merely starts with gpgsig for a signature", func() {
		bad := repo.commitWithHeader("unsigned work", "gpgsigx")
		out, err := repo.push(ref("refs/heads/topic", bad, noSHA))
		Expect(err).To(HaveOccurred())
		Expect(out).To(ContainSubstring(repo.short(bad) + " unsigned work"))
	})

	// git log, unlike rev-list, honours color.ui=always even into a pipe, and a
	// "commit <sha>" line wrapped in escape codes is one the parse does not see
	// as a commit, so the commit would pass. fixtureEnv hides the user's own
	// config, so the hazard has to be planted in the repository's.
	It("is not misled by colour configuration", func() {
		gitIn(repo.dir, "config", "color.ui", "always")
		bad := repo.commit("unsigned work", false)
		out, err := repo.push(ref("refs/heads/topic", bad, noSHA))
		Expect(err).To(HaveOccurred(), "the gate passed an unsigned commit it could not parse")
		Expect(out).To(ContainSubstring(repo.short(bad) + " unsigned work"))
	})

	// The branch that keeps a rev-list failure from reading as an empty list,
	// which would pass.
	It("refuses rather than passes when it cannot list a branch's commits", func() {
		out, err := repo.push(ref("refs/heads/topic", strings.Repeat("2", 40), noSHA))
		Expect(err).To(HaveOccurred())
		Expect(out).To(ContainSubstring("Refusing to push refs/heads/topic: could not list the commits it adds."))
	})

	// git writes the refspec's left side into the first field verbatim, so
	// `git push origin 'HEAD^{/unsigned work}:refs/heads/topic'` hands the hook
	// a local ref with a space in it. Read from the left, the fields shift and
	// the branch goes unchecked.
	It("reads a pushed ref whose local name has spaces", func() {
		bad := repo.commit("unsigned work", false)
		out, err := repo.push("HEAD^{/unsigned work} " + bad + " refs/heads/topic " + noSHA)
		Expect(err).To(HaveOccurred(), "the gate misread the line and passed it")
		Expect(out).To(ContainSubstring(repo.short(bad) + " unsigned work"))
	})

	// A sha the gate cannot use would otherwise pass: on a tag line, a
	// 40-character non-hex sha resolves to no commit and the tag is skipped.
	DescribeTable("refuses a line it cannot read rather than skipping it",
		func(line string) {
			out, err := repo.push(line)
			Expect(err).To(HaveOccurred())
			Expect(out).To(ContainSubstring(`Refusing to push: could not read the pushed ref from "` + line + `".`))
		},
		Entry("too few fields", "garbage"),
		Entry("a sha of the right length that is not hex",
			ref("refs/tags/v1.0.0", strings.Repeat("g", 40), noSHA)),
	)

	// A SHA-256 repository names objects with 64 hex digits; the line must get
	// as far as listing the commits, here failing only because the object is
	// not in this fixture.
	It("reads a 64-digit sha as a sha", func() {
		out, err := repo.push(ref("refs/heads/topic", strings.Repeat("2", 64), noSHA))
		Expect(err).To(HaveOccurred())
		Expect(out).To(ContainSubstring("Refusing to push refs/heads/topic: could not list the commits it adds."))
		Expect(out).NotTo(ContainSubstring("could not read the pushed ref"))
	})

	// The subject is someone's commit message. echo in dash and macOS sh would
	// read \c in it as "stop output here" and cut the line short.
	It("prints a subject's backslashes as they are", func() {
		bad := repo.commit(`unsigned \c work`, false)
		out, err := repo.push(ref("refs/heads/topic", bad, noSHA))
		Expect(err).To(HaveOccurred())
		Expect(out).To(ContainSubstring(repo.short(bad) + ` unsigned \c work` + "\n"))
		Expect(out).To(ContainSubstring("CONTRIBUTING.md"))
	})

	// The raw format indents the message by four spaces, which is all that
	// separates a header from a message line that looks like one.
	It("is not fooled by a message line that looks like a signature header", func() {
		bad := repo.commit("unsigned work\n\ngpgsig -----BEGIN SSH SIGNATURE-----", false)
		out, err := repo.push(ref("refs/heads/topic", bad, noSHA))
		Expect(err).To(HaveOccurred(), "the gate read the message as a header")
		Expect(out).To(ContainSubstring(repo.short(bad) + " unsigned work"))
	})

	It("does not re-check commits the remote branch already has", func() {
		old := repo.commit("unsigned and already pushed", false)
		tip := repo.commit("signed tip", true, old)
		out, err := repo.push(ref("refs/heads/topic", tip, old))
		Expect(err).NotTo(HaveOccurred(), out)
		Expect(out).To(BeEmpty())
	})

	Context("on a new branch", func() {
		It("checks only the commits no remote-tracking ref reaches", func() {
			old := repo.commit("unsigned and already on the remote", false)
			repo.track(old)
			tip := repo.commit("signed tip", true, old)
			out, err := repo.push(ref("refs/heads/topic", tip, noSHA))
			Expect(err).NotTo(HaveOccurred(), out)
			Expect(out).To(BeEmpty())

			bad := repo.commit("unsigned tip", false, tip)
			out, err = repo.push(ref("refs/heads/topic", bad, noSHA))
			Expect(err).To(HaveOccurred())
			Expect(out).To(ContainSubstring(repo.short(bad) + " unsigned tip"))
			Expect(out).NotTo(ContainSubstring("already on the remote"))
		})

		// Any remote's tracking refs count, not only origin's: a commit fetched
		// from a fork or a pull request is exempt, by design.
		It("exempts commits another remote's tracking refs reach", func() {
			old := repo.commit("unsigned and fetched from a fork", false)
			gitIn(repo.dir, "update-ref", "refs/remotes/fork/topic", old)
			tip := repo.commit("signed tip", true, old)
			out, err := repo.push(ref("refs/heads/topic", tip, noSHA))
			Expect(err).NotTo(HaveOccurred(), out)
			Expect(out).To(BeEmpty())

			out, err = repo.push(ref("refs/tags/v1.0.0", old, noSHA))
			Expect(err).NotTo(HaveOccurred(), out)
			Expect(out).To(BeEmpty())
		})

		It("checks every commit when there is no remote-tracking ref at all", func() {
			old := repo.commit("unsigned root", false)
			tip := repo.commit("signed tip", true, old)
			out, err := repo.push(ref("refs/heads/topic", tip, noSHA))
			Expect(err).To(HaveOccurred())
			Expect(out).To(ContainSubstring(repo.short(old) + " unsigned root"))
		})
	})

	// git names the remote's old tip whether or not this clone has fetched it.
	// Without the commit there is no range to take, and the gate falls back to
	// the new-branch rule rather than skipping the ref.
	It("falls back to the remote-tracking refs when the old tip is not here", func() {
		old := repo.commit("unsigned and already on the remote", false)
		repo.track(old)
		bad := repo.commit("unsigned tip", false, old)
		out, err := repo.push(ref("refs/heads/topic", bad, strings.Repeat("1", 40)))
		Expect(err).To(HaveOccurred(), "the gate skipped a ref whose old tip it could not find")
		Expect(out).To(ContainSubstring(repo.short(bad) + " unsigned tip"))
		Expect(out).NotTo(ContainSubstring("already on the remote"))
	})

	// two is first because its findings are a superset of one's: a gate that
	// kept only the last ref's findings would lose "unsigned two".
	It("checks every ref on stdin, and names a commit two of them share once", func() {
		base := repo.commit("signed base", true)
		repo.track(base)
		shared := repo.commit("unsigned shared", false, base)
		one := repo.commit("signed one", true, shared)
		two := repo.commit("unsigned two", false, shared)
		out, err := repo.push(
			ref("refs/heads/two", two, noSHA),
			ref("refs/heads/one", one, noSHA),
		)
		Expect(err).To(HaveOccurred())
		Expect(out).To(ContainSubstring(repo.short(two) + " unsigned two"))
		Expect(strings.Count(out, "unsigned shared")).To(Equal(1), out)
	})

	It("ignores a deletion", func() {
		bad := repo.commit("unsigned", false)
		out, err := repo.push(ref("refs/heads/topic", noSHA, bad))
		Expect(err).NotTo(HaveOccurred(), out)
		Expect(out).To(BeEmpty())
	})

	It("ignores refs that are neither branches nor tags", func() {
		bad := repo.commit("unsigned notes", false)
		out, err := repo.push(ref("refs/notes/commits", bad, noSHA))
		Expect(err).NotTo(HaveOccurred(), out)
		Expect(out).To(BeEmpty())
	})

	Context("pushing a tag", func() {
		It("refuses a lightweight tag on a new unsigned commit", func() {
			bad := repo.commit("unsigned release", false)
			out, err := repo.push(ref("refs/tags/v1.0.0", bad, noSHA))
			Expect(err).To(HaveOccurred())
			Expect(out).To(ContainSubstring(repo.short(bad) + " unsigned release"))
			// A rebase leaves the tag where it was, so the fix has to say so.
			Expect(out).To(ContainSubstring("tag the re-signed commit again ('git tag -f <name> <commit>', with -a or -s if it was annotated) for: v1.0.0\n"))
		})

		It("refuses an annotated tag on a new unsigned commit", func() {
			bad := repo.commit("unsigned release", false)
			gitIn(repo.dir, "tag", "--no-sign", "-a", "-m", "release", "v1.0.0", bad)
			tag := gitIn(repo.dir, "rev-parse", "refs/tags/v1.0.0")
			Expect(tag).NotTo(Equal(bad), "the fixture made a lightweight tag")
			out, err := repo.push(ref("refs/tags/v1.0.0", tag, noSHA))
			Expect(err).To(HaveOccurred())
			Expect(out).To(ContainSubstring(repo.short(bad) + " unsigned release"))
		})

		It("allows a tag on a commit a remote-tracking ref already reaches", func() {
			old := repo.commit("unsigned and already on the remote", false)
			repo.track(old)
			out, err := repo.push(ref("refs/tags/v1.0.0", old, noSHA))
			Expect(err).NotTo(HaveOccurred(), out)
			Expect(out).To(BeEmpty())
		})

		// A remote-tracking ref naming an object this clone lacks makes every
		// --remotes walk fail. update-ref refuses to write one, so the loose ref
		// file is written directly.
		It("refuses rather than passes when it cannot tell whether the tagged commit is new", func() {
			bad := repo.commit("unsigned release", false)
			broken := filepath.Join(repo.dir, ".git", "refs", "remotes", "origin", "broken")
			Expect(os.MkdirAll(filepath.Dir(broken), 0o755)).To(Succeed())
			Expect(os.WriteFile(broken, []byte(strings.Repeat("3", 40)+"\n"), 0o644)).To(Succeed())
			out, err := repo.push(ref("refs/tags/v1.0.0", bad, noSHA))
			Expect(err).To(HaveOccurred(), "the gate skipped the tag instead of refusing it")
			Expect(out).To(ContainSubstring("Refusing to push refs/tags/v1.0.0: could not tell whether the commit it tags is new."))
		})

		It("checks the tagged commit only, not its new ancestors", func() {
			parent := repo.commit("unsigned parent", false)
			tagged := repo.commit("signed release", true, parent)
			out, err := repo.push(ref("refs/tags/v1.0.0", tagged, noSHA))
			Expect(err).NotTo(HaveOccurred(), out)
			Expect(out).To(BeEmpty())
		})
	})

	It("refuses an unsigned commit when git names the repository, as a real hook does", func() {
		bad := repo.commit("unsigned work", false)
		out, err := repo.pushAsHook(ref("refs/heads/topic", bad, noSHA))
		Expect(err).To(HaveOccurred())
		Expect(out).To(ContainSubstring(repo.short(bad) + " unsigned work"))
	})

	// A refusal alone cannot detect a leak at the push site: a script reading the
	// decoy cannot find the pushed commit and refuses for that reason instead.
	// Only the refusal naming the fixture's commit proves it read the fixture.
	It("still fails closed under a leaked environment", func() {
		decoyLeak()
		bad := repo.commit("unsigned work", false)
		out, err := repo.push(ref("refs/heads/topic", bad, noSHA))
		Expect(err).To(HaveOccurred(), "the gate read another repository instead of refusing")
		Expect(out).To(ContainSubstring(repo.short(bad) + " unsigned work"))
	})
})

// lefthookConfig is the part of .lefthook.yml the pre-push gates depend on.
type lefthookConfig struct {
	MinVersion string `yaml:"min_version"`
	PrePush    struct {
		Piped    bool `yaml:"piped"`
		Parallel bool `yaml:"parallel"`
		Jobs     []struct {
			Name     string `yaml:"name"`
			Script   string `yaml:"script"`
			Runner   string `yaml:"runner"`
			UseStdin bool   `yaml:"use_stdin"`
			Group    struct {
				Parallel bool `yaml:"parallel"`
				Jobs     []struct {
					Name string `yaml:"name"`
					Run  string `yaml:"run"`
				} `yaml:"jobs"`
			} `yaml:"group"`
		} `yaml:"jobs"`
	} `yaml:"pre-push"`
}

// The gate specs run the scripts directly and supply stdin themselves, so they
// cannot see the hook stop feeding them. Without use_stdin a gate reads no
// refs and passes everything; out of order or unpiped, it runs only after the
// race suite.
var _ = Describe("the pre-push hook wiring", func() {
	var cfg lefthookConfig

	BeforeEach(func() {
		src, err := os.ReadFile(".lefthook.yml")
		Expect(err).NotTo(HaveOccurred())
		Expect(yaml.Unmarshal(src, &cfg)).To(Succeed())
	})

	It("stops at the first failing job, one job at a time", func() {
		Expect(cfg.PrePush.Piped).To(BeTrue())
		Expect(cfg.PrePush.Parallel).To(BeFalse())
	})

	It("feeds both gates the pushed refs, and runs them before the tests", func() {
		goTest := -1
		gates := map[string]int{}
		for i, job := range cfg.PrePush.Jobs {
			switch {
			case job.Name == "go-test":
				goTest = i
			case job.Script != "":
				gates[job.Script] = i
				Expect(job.Runner).To(Equal("sh"), job.Script)
				Expect(job.UseStdin).To(BeTrue(), job.Script)
			}
		}
		Expect(goTest).NotTo(Equal(-1), "no go-test job")
		Expect(gates).To(HaveKey("verify-tags.sh"))
		Expect(gates).To(HaveKey("verify-signatures.sh"))
		for script, i := range gates {
			Expect(i).To(BeNumerically("<", goTest), script+" runs after go-test")
		}
	})

	// Each test command is matched as the end of its job, straight after the
	// strip: that keeps its exit status the job's, and git's environment out of
	// the tests.
	It("runs the race suite and the magefile suite, side by side", func() {
		runs := map[string]string{}
		for _, job := range cfg.PrePush.Jobs {
			if job.Name != "go-test" {
				continue
			}
			Expect(job.Group.Parallel).To(BeTrue())
			for _, suite := range job.Group.Jobs {
				runs[suite.Name] = strings.TrimSpace(suite.Run)
			}
		}
		const strip = "\n. .lefthook/lib/strip-git-env.sh\n"
		Expect(runs).To(HaveLen(2))
		Expect(runs).To(HaveKeyWithValue("race suite", HaveSuffix(strip+"go test -race ./...")))
		Expect(runs).To(HaveKeyWithValue("magefile suite", HaveSuffix(strip+"go test -tags mage .")))
	})

	// A floor, not the literal: raising min_version is fine, but anything
	// below 1.10.0 lets a lefthook without ordered jobs run, and that one
	// ignores the jobs list, so neither gate would run at all.
	It("requires a lefthook that has ordered jobs", func() {
		parts := strings.Split(cfg.MinVersion, ".")
		Expect(parts).To(HaveLen(3), "min_version %q is not major.minor.patch", cfg.MinVersion)
		var v [3]int
		for i, p := range parts {
			n, err := strconv.Atoi(p)
			Expect(err).NotTo(HaveOccurred(), "min_version %q", cfg.MinVersion)
			v[i] = n
		}
		Expect(v[0] > 1 || (v[0] == 1 && v[1] >= 10)).To(BeTrue(),
			"min_version %q is below 1.10.0, the first lefthook with ordered jobs", cfg.MinVersion)
	})
})

// Both test jobs source .lefthook/lib/strip-git-env.sh. Only a hook leaks these
// variables naturally, so the spec plants them.
var _ = Describe("the pre-push tests' environment strip", func() {
	It("removes the variables that point git at the repository being pushed", func() {
		planted := []string{"GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE", "GIT_OBJECT_DIRECTORY"}
		cmd := exec.Command("sh", "-c", ". .lefthook/lib/strip-git-env.sh && env")
		cmd.Env = fixtureEnv()
		for _, k := range planted {
			cmd.Env = append(cmd.Env, k+"=/should/not/survive")
		}
		out, err := cmd.CombinedOutput()
		Expect(err).NotTo(HaveOccurred(), string(out))
		// Git does not count the author's name as local to a repository, so it
		// stays: this shows the environment was printed at all.
		Expect(string(out)).To(ContainSubstring("GIT_AUTHOR_NAME=test"))
		for _, k := range planted {
			Expect(string(out)).NotTo(ContainSubstring(k + "="))
		}
	})
})

// Both gates source their stdin parser from .lefthook/lib/pushed-ref.sh. If it
// goes missing, "." stops the script, which refuses the push; a gate that went
// on without it would read every line as empty, take it for a deletion, and
// pass. Each gate runs here from a copy with no lib/ beside it.
var _ = Describe("the pre-push gates' shared line parser", func() {
	DescribeTable("refuses rather than passes when it is missing",
		func(name string) {
			src, err := os.ReadFile(filepath.Join(".lefthook", "pre-push", name))
			Expect(err).NotTo(HaveOccurred())
			root := GinkgoT().TempDir()
			script := filepath.Join(root, ".lefthook", "pre-push", name)
			Expect(os.MkdirAll(filepath.Dir(script), 0o755)).To(Succeed())
			Expect(os.WriteFile(script, src, 0o644)).To(Succeed())

			line := "refs/heads/topic " + strings.Repeat("1", 40) + " refs/heads/topic " + noSHA + "\n"
			out, err := execGateScript(script, root, fixtureEnv(), line)
			Expect(err).To(HaveOccurred(), "the gate ran on without its parser")
			Expect(out).To(ContainSubstring("pushed-ref.sh"))
		},
		Entry("the tag gate", "verify-tags.sh"),
		Entry("the signature gate", "verify-signatures.sh"),
	)
})
