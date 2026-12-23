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
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
)

// packagingEnvNamesUsed returns every VX_CADNO_* name the packages' scripts
// and units mention, comments included, less the CLI's.
func packagingEnvNamesUsed() []string {
	GinkgoHelper()
	var names []string
	for _, dir := range []string{"scripts", "systemd"} {
		Expect(filepath.WalkDir(filepath.Join("..", "..", "packaging", dir),
			func(path string, d fs.DirEntry, err error) error {
				if err != nil || d.IsDir() {
					return err
				}
				data, err := os.ReadFile(path)
				if err != nil {
					return err
				}
				for _, name := range envName.FindAllString(string(data), -1) {
					// A trailing underscore is a prefix in prose.
					if !strings.HasSuffix(name, "_") && !strings.HasPrefix(name, "VX_CADNO_CTL_") {
						names = append(names, name)
					}
				}
				return nil
			})).To(Succeed())
	}
	slices.Sort(names)
	return slices.Compact(names)
}

// programEnvNames returns every VX_CADNO_* name that is a whole string
// literal in this package's own source, which is what a read of one is.
func programEnvNames() []string {
	GinkgoHelper()
	files, err := filepath.Glob("*.go")
	Expect(err).NotTo(HaveOccurred())
	var names []string
	for _, file := range files {
		if strings.HasSuffix(file, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(token.NewFileSet(), file, nil, 0)
		Expect(err).NotTo(HaveOccurred())
		if file == "knownenv.go" { // the lists themselves
			continue
		}
		ast.Inspect(f, func(n ast.Node) bool {
			if lit, ok := n.(*ast.BasicLit); ok && lit.Kind == token.STRING {
				if s, err := strconv.Unquote(lit.Value); err == nil && envName.FindString(s) == s &&
					s != "" && !strings.HasSuffix(s, "_") {
					names = append(names, s)
				}
			}
			return true
		})
	}
	slices.Sort(names)
	return slices.Compact(names)
}

// A name missing from the lists would have the server call a real setting
// unrecognised; a name left in one after its reader has gone would hide a
// variable that does nothing.
var _ = Describe("the variables the server recognises", func() {
	It("include exactly what applyServerEnv reads", func() {
		Expect(serverEnvNames).To(Equal(serverEnvNamesRead()))
	})

	It("include every name the program reads anywhere", func() {
		read := programEnvNames()
		Expect(len(read)).To(BeNumerically(">=", minServerEnvVars), "has this spec stopped finding the names?")
		Expect(namesMissing(read, slices.Concat(serverEnvNames, serverEnvReadElsewhere, internalEnvKeys))).To(BeEmpty())
	})

	It("include exactly what the packages use beside those", func() {
		used := packagingEnvNamesUsed()
		Expect(used).To(ContainElement("VX_CADNO_CERTNAME"), "the packages write this one to the units' environment file")
		Expect(packagingEnvNames).To(ConsistOf(namesMissing(used, slices.Concat(serverEnvNames, serverEnvReadElsewhere))))
	})
})

var _ = Describe("a variable the server does not recognise", func() {
	const warning = "variables that vx-cadno does not recognise"
	var configPath, logPath string

	BeforeEach(func() {
		clearServerEnv()
		logPath = filepath.Join(GinkgoT().TempDir(), "server.log")
		configPath = writeTempConfig("cadir: " + GinkgoT().TempDir() + "\nport: 0\nlogfile: " + logPath + "\n")
		// The command points the default logger at logfile and leaves it there.
		DeferCleanup(slog.SetDefault, slog.Default())
	})

	logged := func() string {
		GinkgoHelper()
		data, err := os.ReadFile(logPath)
		Expect(err).NotTo(HaveOccurred())
		return string(data)
	}

	// The plain-HTTP refusal comes straight after a server role configures its
	// logger, so these read the log a role wrote without any server starting.
	refused := func(args ...string) {
		GinkgoHelper()
		Expect(runServeBounded(configPath, append([]string{"--host=0.0.0.0"}, args...)...)).To(
			MatchError(ContainSubstring("plain HTTP on a non-loopback address")))
		Expect(logged()).To(ContainSubstring("Starting vx-cadno"),
			"the command must have been logging for its silence to mean anything")
	}

	It("is named in the log once, without its value, and does not stop the server", func() {
		setEnv("VX_CADNO_ENCRYPT_CAKEY", "hunter2")
		setEnv("VX_CADNO_PROT", "8140")
		refused()
		Expect(strings.Count(logged(), warning)).To(Equal(1))
		Expect(logged()).To(ContainSubstring(`"variables":["VX_CADNO_ENCRYPT_CAKEY","VX_CADNO_PROT"]`))
		Expect(logged()).NotTo(ContainSubstring("hunter2"))
	})

	It("is not repeated by the frontend, which has the same environment", func() {
		setEnv("VX_CADNO_ENCRYPT_CAKEY", "true")
		setEnv("VX_CADNO_ROLE", roleFrontend)
		refused()
		Expect(logged()).NotTo(ContainSubstring(warning))
	})

	It("is named by a --daemon parent, without its value, since the child's stderr is discarded", func() {
		var buf bytes.Buffer
		slog.SetDefault(slog.New(slog.NewTextHandler(&buf, nil)))
		_, err := startToFork("", map[string]string{"VX_CADNO_ENCRYPT_CAKEY": "hunter2"})
		Expect(err).To(MatchError(errStubbedFork))
		Expect(buf.String()).To(ContainSubstring("VX_CADNO_ENCRYPT_CAKEY"))
		Expect(buf.String()).NotTo(ContainSubstring("hunter2"))
	})

	// What a stock install, a pod and the CLI put in the environment without
	// anybody having misspelt anything.
	DescribeTable("is not",
		func(name, value string) {
			setEnv(name, value)
			refused()
			Expect(logged()).NotTo(ContainSubstring(warning))
		},
		Entry("a setting", "VX_CADNO_CRL_VALIDITY_DAYS", "30"),
		Entry("the config file's path, which --config outranks", configEnvVar, "/nonexistent.yaml"),
		Entry("the key passphrase", "VX_CADNO_KEY_PASSPHRASE", "hunter2"),
		Entry("the certname the packages record", "VX_CADNO_CERTNAME", "puppet.example.com"),
		Entry("a path the packages' scripts read", "VX_CADNO_SSLDIR", "/etc/puppetlabs/puppet/ssl"),
		Entry("the CLI's", "VX_CADNO_CTL_SERVER_URL", "https://puppet.example.com:8140"),
		Entry("a Kubernetes service link", "VX_CADNO_SERVICE_HOST", "10.0.0.1"),
	)
})
