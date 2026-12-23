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
	"log/slog"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	"github.com/spf13/pflag"
)

// startToFork runs the serve command as an operator would, with the given
// config file, environment and flags, as far as the --daemon fork, which is
// stubbed: a configuration the command accepts returns errStubbedFork, and one
// it refuses returns the refusal. It returns what the command left in the cadir
// as well.
//
// Driven through the command rather than the check behind it, because where a
// check runs is half of what these specs hold: after the flags are applied,
// since a flag may complete or clear what the file set, and before the fork,
// where a refusal still reaches the operator and no CA has been written.
func startToFork(yaml string, env map[string]string, args ...string) ([]string, error) {
	GinkgoHelper()
	clearServerEnv()
	for k, v := range env {
		setEnv(k, v)
	}
	orig := startDaemonChild
	startDaemonChild = func(*exec.Cmd) error { return errStubbedFork }
	DeferCleanup(func() { startDaemonChild = orig })

	cadir := filepath.Join(GinkgoT().TempDir(), "ca")
	Expect(os.Mkdir(cadir, 0o700)).To(Succeed())
	cmd := newRootCmd()
	cmd.SetOut(GinkgoWriter)
	cmd.SetErr(GinkgoWriter)
	cmd.SetArgs(append([]string{"--config", writeTempConfig(yaml), "--cadir", cadir,
		"--host", "127.0.0.1", "--daemon"}, args...))
	err := cmd.Execute()

	entries, readErr := os.ReadDir(cadir)
	Expect(readErr).NotTo(HaveOccurred())
	var left []string
	for _, e := range entries {
		left = append(left, e.Name())
	}
	return left, err
}

// Half a pair used to start the server in plain HTTP with nothing said about
// the half that was set (#832), and with it an unauthenticated admin API.
var _ = Describe("tls_cert and tls_key", func() {
	DescribeTable("are refused one without the other, naming the one missing",
		func(yaml string, env map[string]string, args []string, want string) {
			left, err := startToFork(yaml, env, args...)
			Expect(err).To(MatchError(ContainSubstring(want)))
			Expect(left).To(BeEmpty(), "a refused start must write nothing to the cadir")
		},
		Entry("the certificate alone, in the file",
			"tls_cert: /tls.crt\n", nil, nil, "tls_cert is set but tls_key is not"),
		Entry("the key alone, in the file",
			"tls_key: /tls.key\n", nil, nil, "tls_key is set but tls_cert is not"),
		Entry("the certificate alone, in the environment",
			"", map[string]string{"VX_CADNO_TLS_CERT": "/tls.crt"}, nil, "tls_cert is set but tls_key is not"),
		Entry("the key alone, as a flag",
			"", nil, []string{"--tls-key=/tls.key"}, "tls_key is set but tls_cert is not"),
		// The two ways past the plain-HTTP refusal are loopback, which every
		// entry here uses, and this.
		Entry("with no_tls_required",
			"tls_cert: /tls.crt\nno_tls_required: true\n", nil, []string{"--host=0.0.0.0"},
			"tls_cert is set but tls_key is not"),
		Entry("a whole pair in the file with one half cleared by a flag",
			"tls_cert: /tls.crt\ntls_key: /tls.key\n", nil, []string{"--tls-key="},
			"tls_cert is set but tls_key is not"),
	)

	DescribeTable("are accepted when the merged configuration has both or neither",
		func(yaml string, env map[string]string, args ...string) {
			_, err := startToFork(yaml, env, args...)
			Expect(err).To(MatchError(errStubbedFork))
		},
		Entry("neither", "", nil),
		Entry("both in the file", "tls_cert: /tls.crt\ntls_key: /tls.key\n", nil),
		Entry("one in the file and one in the environment",
			"tls_cert: /tls.crt\n", map[string]string{"VX_CADNO_TLS_KEY": "/tls.key"}),
		Entry("one in the file and one as a flag", "tls_key: /tls.key\n", nil, "--tls-cert=/tls.crt"),
		// What the README and the guides tell an operator to run for the
		// loopback bootstrap.
		Entry("both cleared by flags", "tls_cert: /tls.crt\ntls_key: /tls.key\n", nil, "--tls-cert=", "--tls-key="),
	)

	// buildServingCert refuses either half beside serving_cert. Told here to
	// supply the other half, the operator would be sent the wrong way.
	It("leave half a pair beside serving_cert to that setting's own refusal", func() {
		cfg := cfgWithServingFiles(GinkgoT().TempDir())
		cfg.TLSCert = "/tls.crt"
		Expect(cfg.checkTLSPair()).To(Succeed())
		_, err := buildServingCert(cfg, GinkgoT().TempDir(), "", stubCACerts{})
		Expect(err).To(MatchError(ContainSubstring("mutually exclusive")))
	})
})

// Both addresses are bound last, after the CA has been created, so a mistake
// left to the bind cost a first start a CA it should not have written (#834).
var _ = Describe("the listen addresses", func() {
	DescribeTable("are refused when nothing could ever bind them, before anything is written",
		func(yaml string, env map[string]string, args []string, want string) {
			left, err := startToFork(yaml, env, args...)
			Expect(err).To(MatchError(ContainSubstring(want)))
			Expect(left).To(BeEmpty(), "a refused start must write nothing to the cadir")
		},
		Entry("a port over 65535, as a flag", "", nil, []string{"--port=65536"},
			"port must be between 0 and 65535 (got 65536)"),
		Entry("a port over 65535, in the file", "port: 99999\n", nil, nil,
			"port must be between 0 and 65535 (got 99999)"),
		Entry("a port over 65535, in the environment", "", map[string]string{"VX_CADNO_PORT": "99999"}, nil,
			"port must be between 0 and 65535 (got 99999)"),
		Entry("a negative port", "port: -1\n", nil, nil,
			"port must be between 0 and 65535 (got -1)"),
		Entry("an IPv6 host without brackets", "", nil, []string{"--host=::1"},
			`host "::1" is not an address to listen on`),
		Entry("a metrics port over 65535, in the file", "metrics_listen: 127.0.0.1:99999\n", nil, nil,
			`metrics_listen "127.0.0.1:99999" is not an address to listen on`),
		Entry("a metrics port over 65535, as a flag", "", nil, []string{"--metrics-listen=:65536"},
			`metrics_listen ":65536" is not an address to listen on`),
		Entry("a metrics port over 65535, in the environment", "",
			map[string]string{"VX_CADNO_METRICS_LISTEN": "127.0.0.1:99999"}, nil,
			`metrics_listen "127.0.0.1:99999" is not an address to listen on`),
		Entry("a metrics address with no port", "metrics_listen: 127.0.0.1\n", nil, nil,
			`metrics_listen "127.0.0.1" is not an address to listen on`),
	)

	DescribeTable("are accepted when a listener could bind them",
		func(yaml string, args ...string) {
			_, err := startToFork(yaml, nil, args...)
			Expect(err).To(MatchError(errStubbedFork))
		},
		Entry("the highest port", "port: 65535\n"),
		Entry("port 0, for one the kernel chooses", "port: 0\n"),
		Entry("a port out of range in the file that a flag puts right", "port: 99999\n", "--port=8140"),
		Entry("a bracketed IPv6 host", "", "--host=[::1]"),
		Entry("a metrics port on every address", "metrics_listen: :9140\n"),
		Entry("a bracketed IPv6 metrics address", "metrics_listen: '[::1]:9140'\n"),
		Entry("a metrics port by service name", "metrics_listen: localhost:http\n"),
	)

	Describe("in the log", func() {
		var caDir, logPath string

		BeforeEach(func() {
			clearServerEnv()
			caDir = GinkgoT().TempDir()
			bootstrapCAInDir(caDir, "ca.example.com")
			logPath = filepath.Join(GinkgoT().TempDir(), "server.log")
			// The command points the default logger at logfile and leaves it
			// there.
			DeferCleanup(slog.SetDefault, slog.Default())
		})

		logged := func() string {
			GinkgoHelper()
			data, err := os.ReadFile(logPath)
			Expect(err).NotTo(HaveOccurred())
			return string(data)
		}

		// busyAddr is a loopback address something else is listening on.
		busyAddr := func() *net.TCPAddr {
			GinkgoHelper()
			l, err := net.Listen("tcp", "127.0.0.1:0")
			Expect(err).NotTo(HaveOccurred())
			DeferCleanup(l.Close)
			return l.Addr().(*net.TCPAddr)
		}

		It("are announced once they are bound", func() {
			configPath := withMetricsListen(serveConfig(caDir, "", "127.0.0.1", freeLoopbackPort(), false))
			appendConfig(configPath, "logfile: "+logPath+"\n")
			addr := startServe(configPath)

			Expect(logged()).To(ContainSubstring(`"msg":"Listening","role":"single-process","address":"` + addr + `"`))
			// Unordered against READY=1: the exporter binds in its own goroutine.
			Eventually(logged).Should(ContainSubstring("Prometheus metrics exporter enabled"))
		})

		// With port 0 the log is the only place the chosen port appears.
		It("are announced by the port the kernel chose", func() {
			configPath := serveConfig(caDir, "", "127.0.0.1", 0, false)
			appendConfig(configPath, "metrics_listen: 127.0.0.1:0\nlogfile: "+logPath+"\n")
			startServe(configPath)

			Expect(logged()).To(MatchRegexp(`"msg":"Listening",.*"address":"127\.0\.0\.1:[1-9]`))
			Eventually(logged).Should(MatchRegexp(
				`"msg":"Prometheus metrics exporter enabled",.*"address":"127\.0\.0\.1:[1-9]`))
		})

		It("leave no Listening line when the port is taken", func() {
			configPath := serveConfig(caDir, "", "127.0.0.1", busyAddr().Port, false)
			appendConfig(configPath, "logfile: "+logPath+"\n")

			Expect(runServeBounded(configPath)).To(MatchError(ContainSubstring("failed to listen on")))
			Expect(logged()).To(ContainSubstring("Starting vx-cadno"),
				"the command must have been logging for its silence to mean anything")
			Expect(logged()).NotTo(ContainSubstring(`"msg":"Listening"`))
		})

		// A taken metrics port still does not stop the server, only the claim
		// that the exporter is up.
		It("do not claim an exporter when the metrics port is taken", func() {
			configPath := serveConfig(caDir, "", "127.0.0.1", freeLoopbackPort(), false)
			appendConfig(configPath, "metrics_listen: "+busyAddr().String()+"\nlogfile: "+logPath+"\n")
			startServe(configPath)

			Eventually(logged).Should(ContainSubstring("Metrics exporter failed"))
			Expect(logged()).NotTo(ContainSubstring("Prometheus metrics exporter enabled"))
		})
	})
})

// A negative number used to read as "use the default", with nothing said, from
// every source: crl_validity_days: -5 published a 30-day CRL (#833).
var _ = Describe("a negative number", func() {
	DescribeTable("is refused from any source, naming the setting",
		func(yaml string, env map[string]string, args []string, want string) {
			left, err := startToFork(yaml, env, args...)
			Expect(err).To(MatchError(ContainSubstring(want)))
			Expect(left).To(BeEmpty(), "a refused start must write nothing to the cadir")
		},
		Entry("in the file", "crl_validity_days: -5\n", nil, nil, "crl_validity_days must not be negative (got -5)"),
		Entry("in the environment", "", map[string]string{"VX_CADNO_CRL_VALIDITY_DAYS": "-5"}, nil,
			"crl_validity_days must not be negative (got -5)"),
		Entry("as a flag", "", nil, []string{"--csr-rate-limit=-5"}, "csr_rate_limit must not be less than -1 (got -5)"),
		Entry("in the file, for a setting that has a flag", "ocsp_rate_limit: -5\n", nil, nil,
			"ocsp_rate_limit must not be less than -1 (got -5)"),
	)

	// Bound by bound, because each binding chooses its own gate, and one that
	// dropped a negative would hide it from the check.
	It("is refused from every integer variable", func() {
		tried := 0
		for _, b := range serverEnvBindings() {
			if _, ok := b.field(&serverConfig{}).(*int); !ok {
				continue
			}
			tried++
			_, err := startToFork("", map[string]string{b.name: "-5"})
			Expect(err).To(MatchError(ContainSubstring("got -5")), b.name)
		}
		Expect(tried).To(BeNumerically(">=", 35), "has this spec stopped finding the integer variables?")
	})

	DescribeTable("is accepted where it is how a setting spells unset, or a flag replaces it",
		func(yaml string, args ...string) {
			_, err := startToFork(yaml, nil, args...)
			Expect(err).To(MatchError(errStubbedFork))
		},
		Entry("every setting documented to take -1", "ca_path_length: -1\ncsr_rate_limit: -1\nocsp_rate_limit: -1\n"+
			"ca_signing_concurrency: -1\nsuperseded_cert_revoke_after_sec: -1\n"),
		Entry("a flag over the file", "csr_rate_limit: -5\n", "--csr-rate-limit=30"),
	)

	// The offline subcommands read the same settings, and take none of the
	// server's flags, so for them nothing is left to replace a negative value.
	DescribeTable("is refused by the offline subcommands",
		func(yaml, want string, args ...string) {
			clearServerEnv()
			cmd := newRootCmd()
			cmd.SetOut(GinkgoWriter)
			cmd.SetErr(GinkgoWriter)
			cmd.SetArgs(append(args, "--config", writeTempConfig(yaml), "--cadir", GinkgoT().TempDir()))
			Expect(cmd.Execute()).To(MatchError(ContainSubstring(want)))
		},
		Entry("generate, a setting without a flag", "leaf_validity_days: -5\n",
			"leaf_validity_days must not be negative (got -5)",
			"generate", "--certname", "node.example.com", "--ttl", "24h"),
		Entry("generate, a setting the server has a flag for", "verbosity: -1\n",
			"verbosity must not be negative (got -1)",
			"generate", "--certname", "node.example.com", "--ttl", "24h"),
		Entry("csr", "ca_signing_concurrency: -5\n",
			"ca_signing_concurrency must not be less than -1 (got -5)", "csr"),
		Entry("import-ca-cert", "ca_signing_concurrency: -5\n",
			"ca_signing_concurrency must not be less than -1 (got -5)",
			"import-ca-cert", "--cert-bundle", os.DevNull),
		Entry("rebuild-inventory-hmac", "verbosity: -1\n",
			"verbosity must not be negative (got -1)", "rebuild-inventory-hmac"),
	)

	// The listener's settings are the server's, whose command line may be
	// replacing them; the offline subcommands never read them.
	It("is left alone in the listener's settings by the offline subcommands", func() {
		clearServerEnv()
		_, err := loadOfflineConfig(writeTempConfig("port: -1\ncsr_rate_limit: -5\nocsp_rate_limit: -5\n"))
		Expect(err).NotTo(HaveOccurred())
	})

	// loadServerConfig leaves these to the serve command, which checks them
	// once the flags are in. One missing here would refuse a value a flag had
	// replaced; one too many would leave it unchecked by healthcheck, and by
	// the offline subcommands if loadOfflineConfig skipped it too.
	It("waits for the flags in exactly the settings that have an integer one", func() {
		var flagged []string
		newRootCmd().Flags().VisitAll(func(f *pflag.Flag) {
			if f.Value.Type() == "int" {
				flagged = append(flagged, strings.ReplaceAll(f.Name, "-", "_"))
			}
		})
		Expect(integerFlagSettings).To(ConsistOf(flagged))
	})
})
