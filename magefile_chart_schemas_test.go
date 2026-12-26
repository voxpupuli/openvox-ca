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
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"text/template"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
)

// -- where chart:validate gets its schemas ---------------------------------------

var _ = Describe("the chart's schema location", func() {
	// The variables kubeconform documents for a -schema-location template, with
	// the values it gives them for a strict run against Kubernetes 1.37.0.
	type resource struct {
		Group, ResourceAPIVersion, ResourceKind, KindSuffix string
		NormalizedKubernetesVersion, StrictSuffix           string
	}
	const (
		core = "https://raw.githubusercontent.com/yannh/kubernetes-json-schema/" + coreSchemaCommit +
			"/v1.37.0-standalone-strict/"
		crds = "https://raw.githubusercontent.com/datreeio/CRDs-catalog/" + crdSchemaCommit + "/"
	)

	DescribeTable("names the one repository that has the resource",
		func(group, version, kind, suffix, want string) {
			tmpl, err := template.New("location").Parse(chartSchemaLocation)
			Expect(err).NotTo(HaveOccurred())
			var got strings.Builder
			Expect(tmpl.Execute(&got, resource{
				Group: group, ResourceAPIVersion: version, ResourceKind: kind, KindSuffix: suffix,
				NormalizedKubernetesVersion: "v1.37.0", StrictSuffix: "-strict",
			})).To(Succeed())
			Expect(got.String()).To(Equal(want))
		},
		Entry("the core group", "v1", "v1", "configmap", "-v1", core+"configmap-v1.json"),
		Entry("a built-in group", "apps", "v1", "deployment", "-apps-v1", core+"deployment-apps-v1.json"),
		Entry("a built-in group under k8s.io", "networking.k8s.io", "v1", "ingress", "-networking-v1",
			core+"ingress-networking-v1.json"),
		Entry("ServiceMonitor", "monitoring.coreos.com", "v1", "servicemonitor", "-monitoring-v1",
			crds+"monitoring.coreos.com/servicemonitor_v1.json"),
		Entry("HTTPRoute", "gateway.networking.k8s.io", "v1", "httproute", "-gateway-v1",
			crds+"gateway.networking.k8s.io/httproute_v1.json"),
	)

	// With a second location, kubeconform asks the first for every resource, and
	// does not cache the 404 it gets for those only the second has.
	It("is the only one kubeconform is given", func() {
		args := kubeconformArgs("1.37.0", "manifest.yaml")
		Expect(args).To(ContainElement("-schema-location"))
		Expect(strings.Count(strings.Join(args, "\n"), "-schema-location")).To(Equal(1))
		Expect(args).To(ContainElement(chartSchemaLocation))
	})

	// Without the flag chart:validate still passes, and downloads everything.
	It("is cached in the directory chart:schemaCache names", func() {
		Expect(strings.Join(kubeconformArgs("1.37.0", "manifest.yaml"), "\n")).
			To(ContainSubstring("\n-cache\n" + kubeconformCacheDir + "\n"))
		Expect(schemaCacheOutputs()).To(ContainSubstring("path=" + kubeconformCacheDir + "\n"))
	})

	// kubeconform never revalidates a cached schema, so a branch here would let
	// the cache CI keeps disagree with upstream.
	It("pins both repositories to a commit", func() {
		Expect(coreSchemaCommit).To(MatchRegexp(`^[0-9a-f]{40}$`))
		Expect(crdSchemaCommit).To(MatchRegexp(`^[0-9a-f]{40}$`))
	})
})

var _ = Describe("the schema cache's key", func() {
	It("is made of the pins in this file", func() {
		Expect(schemaCacheOutputs()).To(HaveSuffix("\nkey=" +
			schemaCacheKey(kubeconformInstall, chartSchemaLocation, kubeconformVersion, kubeconformFloorVersion) + "\n"))
	})

	// The key names the kubeconform kubeconformInstall installs, so it is only
	// right while CI installs that one.
	It("names the kubeconform CI installs", func() {
		ci, err := os.ReadFile(filepath.Join(".github", "workflows", "ci.yml"))
		Expect(err).NotTo(HaveOccurred())
		installs := regexp.MustCompile(`go install github\.com/yannh/kubeconform\S*`).FindAllString(string(ci), -1)
		Expect(installs).To(HaveExactElements(kubeconformInstall))
	})

	DescribeTable("changes with everything that decides what the cache holds",
		func(install, location, version, floor string) {
			Expect(schemaCacheKey(install, location, version, floor)).
				NotTo(Equal(schemaCacheKey(kubeconformInstall, chartSchemaLocation, "1.37.0", "1.34.0")))
		},
		Entry("the kubeconform version", kubeconformInstall+"-next", chartSchemaLocation, "1.37.0", "1.34.0"),
		Entry("the Kubernetes version", kubeconformInstall, chartSchemaLocation, "1.38.0", "1.34.0"),
		Entry("the floor version", kubeconformInstall, chartSchemaLocation, "1.37.0", "1.35.0"),
		Entry("the core schema commit", kubeconformInstall,
			strings.Replace(chartSchemaLocation, coreSchemaCommit, strings.Repeat("0", 40), 1), "1.37.0", "1.34.0"),
		Entry("the CRD schema commit", kubeconformInstall,
			strings.Replace(chartSchemaLocation, crdSchemaCommit, strings.Repeat("0", 40), 1), "1.37.0", "1.34.0"),
	)
})
