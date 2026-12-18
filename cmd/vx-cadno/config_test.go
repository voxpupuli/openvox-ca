// Copyright (C) 2026 Trevor Vaughan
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
	"crypto/x509"
	"log/slog"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	"go.yaml.in/yaml/v3"

	"github.com/voxpupuli/openvox-ca/internal/api"
	"github.com/voxpupuli/openvox-ca/internal/ca"
	"github.com/voxpupuli/openvox-ca/internal/config"
	"github.com/voxpupuli/openvox-ca/internal/storage"
)

// setEnv sets an environment variable for the duration of the current spec,
// saving the prior value and restoring it via DeferCleanup. Equivalent to
// GinkgoT().Setenv, which is the other sanctioned form (see AGENTS.md); a bare
// t.Setenv needs a *testing.T, which Ginkgo nodes do not have.
func setEnv(key, value string) {
	GinkgoHelper()
	prior, had := os.LookupEnv(key)
	DeferCleanup(func() {
		if had {
			Expect(os.Setenv(key, prior)).To(Succeed())
		} else {
			Expect(os.Unsetenv(key)).To(Succeed())
		}
	})
	Expect(os.Setenv(key, value)).To(Succeed())
}

// clearServerEnv unsets every VX_CADNO_* var and restores them after the spec.
// It clears PUPPET_CA_* and the old prefix, OPENVOX_CA_*, as well. The server
// reads none of those names (and refuses a non-empty one under the old prefix),
// but a developer's shell may still export them, and a spec must not be decided
// by what the host happened to leave behind.
//
// Enumerated from the live environment rather than from a list of the names
// the server reads. A hand-written list once did this job and had fallen well
// short of them. serverEnvBindings is complete, but it covers applyServerEnv
// alone, not VX_CADNO_KEY_PASSPHRASE or the old names. The gap mattered once
// specs began driving whole commands through resolveRuntime:
// VX_CADNO_STORAGE_BACKEND or VX_CADNO_SQL_DSN exported on a developer box
// would silently point them at a real database instead of the --cadir
// filesystem backend, and VX_CADNO_ENCRYPT_CA_KEY would make the "encrypts
// the created key at rest when configured" spec pass without its config file
// doing anything — a test that can no longer fail. Reading the environment
// cannot drift from what the server reads.
func clearServerEnv() {
	GinkgoHelper()
	for _, entry := range os.Environ() {
		key, _, found := strings.Cut(entry, "=")
		if !found || (!strings.HasPrefix(key, "VX_CADNO_") && !strings.HasPrefix(key, "PUPPET_CA_") &&
			!strings.HasPrefix(key, config.RetiredServerEnvPrefix)) {
			continue
		}
		// VX_CADNO_CONFIG is the pin, not ambient state: callers set it to a
		// fixture config immediately before calling this, and clearing it would
		// send them to the host's /etc/vx-cadno/config.yaml instead.
		if key == configEnvVar {
			continue
		}
		setEnv(key, "") // empty string is treated as unset by applyServerEnv
	}
}

// withoutRetiredEnv returns env without the variables under the old prefix, which
// a child of this test binary would refuse to start on. For the specs that
// hand a process the developer's environment rather than clearing it.
func withoutRetiredEnv(env []string) []string {
	var kept []string
	for _, e := range env {
		if !strings.HasPrefix(e, config.RetiredServerEnvPrefix) {
			kept = append(kept, e)
		}
	}
	return kept
}

// writeTempConfig writes content to a config.yaml in a fresh temp dir and
// returns the path.
func writeTempConfig(content string) string {
	GinkgoHelper()
	dir := GinkgoT().TempDir()
	path := filepath.Join(dir, "config.yaml")
	Expect(os.WriteFile(path, []byte(content), 0644)).To(Succeed())
	return path
}

// --- resolveConfigFile ---

var _ = Describe("resolveConfigFile", func() {
	const envKey = "VX_CADNO_CONFIG_TEST_RESOLVE"

	var (
		existing string
		missing  string
	)

	BeforeEach(func() {
		dir := GinkgoT().TempDir()
		existing = filepath.Join(dir, "exists.yaml")
		Expect(os.WriteFile(existing, []byte(""), 0644)).To(Succeed())
		missing = filepath.Join(dir, "missing.yaml")
	})

	DescribeTable("resolution precedence",
		func(cliFlag string, envVal func() string, defaultPath func() string, want func() string) {
			setEnv(envKey, envVal())
			got := resolveConfigFile(cliFlag, envKey, defaultPath())
			Expect(got).To(Equal(want()),
				"resolveConfigFile(%q, %q, %q) = %q; want %q",
				cliFlag, envKey, defaultPath(), got, want())
		},
		Entry("cli flag wins over env and default",
			"/cli/path.yaml",
			func() string { return "/env/path.yaml" },
			func() string { return existing },
			func() string { return "/cli/path.yaml" }),
		Entry("env var used when no cli flag",
			"",
			func() string { return "/env/path.yaml" },
			func() string { return existing },
			func() string { return "/env/path.yaml" }),
		Entry("default path used when it exists",
			"",
			func() string { return "" },
			func() string { return existing },
			func() string { return existing }),
		Entry("empty when default does not exist",
			"",
			func() string { return "" },
			func() string { return missing },
			func() string { return "" }),
		Entry("empty when nothing provided",
			"",
			func() string { return "" },
			func() string { return "" },
			func() string { return "" }),
	)
})

// openvox-ca#656: the resolver and the loader together. A default path that
// exists but cannot be reached must stop the server with that path in the
// error, not run it on built-in defaults. A path under a regular file fails
// stat with ENOTDIR, which no uid can see past, so this runs under root too.
var _ = Describe("a default config path that cannot be reached", func() {
	It("is refused by the loader, naming the path", func() {
		clearServerEnv()
		// clearServerEnv keeps VX_CADNO_CONFIG, which would outrank the
		// default under test.
		GinkgoT().Setenv(configEnvVar, "")
		notADir := filepath.Join(GinkgoT().TempDir(), "openvox-ca")
		Expect(os.WriteFile(notADir, []byte("not a directory\n"), 0o600)).To(Succeed())
		defaultPath := filepath.Join(notADir, "config.yaml")

		resolved := resolveConfigFile("", configEnvVar, defaultPath)
		cfg, err := loadServerConfig(resolved)
		Expect(err).To(MatchError(ContainSubstring("reading config file " + defaultPath)))
		Expect(cfg).To(BeNil())
	})
})

// --- loadServerConfig: built-in defaults ---

var _ = Describe("loadServerConfig built-in defaults", func() {
	It("applies the documented defaults", func() {
		clearServerEnv()

		cfg, err := loadServerConfig("")
		Expect(err).NotTo(HaveOccurred(), "unexpected error")
		Expect(cfg.Host).To(Equal("0.0.0.0"), "Host = %q; want 0.0.0.0", cfg.Host)
		Expect(cfg.Port).To(Equal(8140), "Port = %d; want 8140", cfg.Port)
		Expect(cfg.CADir).To(Equal(""), "CADir = %q; want empty", cfg.CADir)
		Expect(cfg.NoTLSRequired).To(BeFalse(), "NoTLSRequired = true; want false")
		Expect(cfg.Verbosity).To(Equal(0), "Verbosity = %d; want 0", cfg.Verbosity)
		Expect(cfg.CAPathLength).To(Equal(-1), "CAPathLength = %d; want -1 (unconstrained)", cfg.CAPathLength)
		// Security-relevant default: a CSR may not name anything beyond its own
		// certname unless an operator opts in. Guard the literal — flipping it
		// would reopen the impersonation path #293 closed, and nothing else
		// here would fail.
		Expect(cfg.AllowSubjectAltNames).To(BeFalse(),
			"AllowSubjectAltNames = true; want false (CSRs may not request SANs by default)")
		// OpenVox Server's default: a CSR for a subject that already holds a CSR
		// or certificate is refused unless an operator opts in.
		Expect(cfg.AllowDuplicateCerts).To(BeFalse(),
			"AllowDuplicateCerts = true; want false (matches OpenVox Server)")
		// Security-relevant default: superseded certificates are revoked on
		// auto-renewal unless explicitly disabled. Guard the literal so a
		// regression flipping it to false cannot pass silently.
		Expect(cfg.RevokeOnAutoRenew).To(BeTrue(), "RevokeOnAutoRenew = false; want true (secure default)")
		// Compatibility default: status responses carry serial_number as the
		// JSON number OpenVox Server sends, unless an operator opts out.
		serialFmt, err := api.ParseSerialNumberFormat(cfg.SerialNumberFormat)
		Expect(err).NotTo(HaveOccurred())
		Expect(serialFmt).To(Equal(api.SerialNumberAsNumber))
	})
})

// --- shutdownDrain ---

var _ = Describe("shutdownDrain", func() {
	It("returns the default when unset", func() {
		clearServerEnv()

		cfg, err := loadServerConfig("")
		Expect(err).NotTo(HaveOccurred(), "unexpected error")
		Expect(cfg.shutdownDrain()).To(Equal(defaultShutdownDrain),
			"shutdownDrain() = %v; want default %v", cfg.shutdownDrain(), defaultShutdownDrain)
	})

	It("honours the env override", func() {
		clearServerEnv()
		setEnv("VX_CADNO_SHUTDOWN_TIMEOUT_SEC", "45")

		cfg, err := loadServerConfig("")
		Expect(err).NotTo(HaveOccurred(), "unexpected error")
		Expect(cfg.shutdownDrain()).To(Equal(45*time.Second),
			"shutdownDrain() = %v; want %v", cfg.shutdownDrain(), 45*time.Second)
	})

	// A non-positive value falls back to the default rather than disabling the
	// drain budget entirely (a 0s Shutdown context would abort in-flight requests
	// immediately).
	It("falls back to the default for a non-positive value", func() {
		clearServerEnv()
		setEnv("VX_CADNO_SHUTDOWN_TIMEOUT_SEC", "0")

		cfg, err := loadServerConfig("")
		Expect(err).NotTo(HaveOccurred(), "unexpected error")
		Expect(cfg.shutdownDrain()).To(Equal(defaultShutdownDrain),
			"shutdownDrain() with 0 = %v; want default %v", cfg.shutdownDrain(), defaultShutdownDrain)
	})
})

// --- crlRefreshInterval ---

var _ = Describe("crlRefreshInterval", func() {
	It("returns the default when unset", func() {
		clearServerEnv()
		cfg, err := loadServerConfig("")
		Expect(err).NotTo(HaveOccurred(), "unexpected error")
		Expect(cfg.crlRefreshInterval()).To(Equal(defaultCRLRefreshInterval),
			"crlRefreshInterval() = %v; want default %v", cfg.crlRefreshInterval(), defaultCRLRefreshInterval)
	})

	It("honours the env override", func() {
		clearServerEnv()
		setEnv("VX_CADNO_CRL_REFRESH_INTERVAL_SEC", "900")

		cfg, err := loadServerConfig("")
		Expect(err).NotTo(HaveOccurred(), "unexpected error")
		Expect(cfg.crlRefreshInterval()).To(Equal(900*time.Second),
			"crlRefreshInterval() = %v; want %v", cfg.crlRefreshInterval(), 900*time.Second)
	})

	It("falls back to the default for a non-positive value", func() {
		clearServerEnv()
		setEnv("VX_CADNO_CRL_REFRESH_INTERVAL_SEC", "0")

		cfg, err := loadServerConfig("")
		Expect(err).NotTo(HaveOccurred(), "unexpected error")
		Expect(cfg.crlRefreshInterval()).To(Equal(defaultCRLRefreshInterval),
			"crlRefreshInterval() with 0 = %v; want default %v", cfg.crlRefreshInterval(), defaultCRLRefreshInterval)
	})
})

// The OCSP index sync interval bounds how long a certificate signed on another
// replica is reported `unknown` here, so its resolution is worth pinning end to
// end for the same reason crlSyncInterval's is: a typo in the env key, or a
// guard that let a non-positive value reach time.NewTicker, would both be
// invisible to a test that sets the field directly.
var _ = Describe("ocspIndexSyncInterval", func() {
	It("returns the default when unset", func() {
		clearServerEnv()
		cfg, err := loadServerConfig("")
		Expect(err).NotTo(HaveOccurred(), "unexpected error")
		Expect(cfg.ocspIndexSyncInterval()).To(Equal(defaultOCSPIndexSyncInterval),
			"ocspIndexSyncInterval() = %v; want default %v",
			cfg.ocspIndexSyncInterval(), defaultOCSPIndexSyncInterval)
	})

	It("honours the env override", func() {
		clearServerEnv()
		setEnv("VX_CADNO_OCSP_INDEX_SYNC_INTERVAL_SEC", "30")

		cfg, err := loadServerConfig("")
		Expect(err).NotTo(HaveOccurred(), "unexpected error")
		Expect(cfg.ocspIndexSyncInterval()).To(Equal(30*time.Second),
			"ocspIndexSyncInterval() = %v; want %v", cfg.ocspIndexSyncInterval(), 30*time.Second)
	})

	It("falls back to the default for a non-positive value", func() {
		clearServerEnv()
		setEnv("VX_CADNO_OCSP_INDEX_SYNC_INTERVAL_SEC", "0")

		cfg, err := loadServerConfig("")
		Expect(err).NotTo(HaveOccurred(), "unexpected error")
		Expect(cfg.ocspIndexSyncInterval()).To(Equal(defaultOCSPIndexSyncInterval),
			"ocspIndexSyncInterval() with 0 = %v; want default %v",
			cfg.ocspIndexSyncInterval(), defaultOCSPIndexSyncInterval)
	})

	// It is a separate knob from the CRL sync's on purpose: the two jobs read
	// different things at different costs, and an operator lengthening one has
	// no reason to lengthen the other. Setting one must not move the other.
	It("is independent of crl_sync_interval_sec", func() {
		clearServerEnv()
		setEnv("VX_CADNO_CRL_SYNC_INTERVAL_SEC", "15")

		cfg, err := loadServerConfig("")
		Expect(err).NotTo(HaveOccurred(), "unexpected error")
		Expect(cfg.crlSyncInterval()).To(Equal(15 * time.Second))
		Expect(cfg.ocspIndexSyncInterval()).To(Equal(defaultOCSPIndexSyncInterval))
	})
})

var _ = Describe("rate_limit_ipv6_prefix_length", func() {
	BeforeEach(func() { clearServerEnv() })

	It("defaults to 128, the whole address", func() {
		cfg, err := loadServerConfig("")
		Expect(err).NotTo(HaveOccurred())
		Expect(cfg.RateLimitIPv6PrefixLength).To(Equal(128))
	})

	It("is read from the config file", func() {
		cfg, err := loadServerConfig(writeTempConfig("rate_limit_ipv6_prefix_length: 64\n"))
		Expect(err).NotTo(HaveOccurred())
		Expect(cfg.RateLimitIPv6PrefixLength).To(Equal(64))
	})

	It("accepts 1, the shortest prefix, which is the lower bound and not past it", func() {
		cfg, err := loadServerConfig(writeTempConfig("rate_limit_ipv6_prefix_length: 1\n"))
		Expect(err).NotTo(HaveOccurred())
		Expect(cfg.RateLimitIPv6PrefixLength).To(Equal(1))
	})

	DescribeTable("refuses a value that is not a prefix length, naming the key",
		func(value string) {
			_, err := loadServerConfig(writeTempConfig("rate_limit_ipv6_prefix_length: " + value + "\n"))
			Expect(err).To(MatchError(ContainSubstring("rate_limit_ipv6_prefix_length must be between 1 and 128")))
		},
		Entry("zero, which would put every IPv6 client in one budget", "0"),
		Entry("a negative value", "-64"),
		Entry("more bits than an address has", "129"),
	)

	It("refuses the same values from the environment", func() {
		setEnv("VX_CADNO_RATE_LIMIT_IPV6_PREFIX_LENGTH", "0")
		_, err := loadServerConfig("")
		Expect(err).To(MatchError(ContainSubstring("rate_limit_ipv6_prefix_length must be between 1 and 128")))
	})
})

var _ = Describe("applyRateLimits", func() {
	It("hands the server both resolved limits and the prefix length", func() {
		srv := api.New(nil)
		applyRateLimits(srv, &serverConfig{CSRRateLimit: -1, OCSPRateLimit: 7, RateLimitIPv6PrefixLength: 56})
		Expect(srv.CSRRateLimit).To(Equal(defaultCSRRateLimit))
		Expect(srv.OCSPRateLimit).To(Equal(7))
		Expect(srv.RateLimitIPv6PrefixLength).To(Equal(56))
	})

	DescribeTable("logs the CSR limit, and a limit of 0 as off rather than as a rate",
		func(limit int, want, notWant string) {
			var buf bytes.Buffer
			orig := slog.Default()
			slog.SetDefault(slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelInfo})))
			defer slog.SetDefault(orig)

			applyRateLimits(api.New(nil), &serverConfig{CSRRateLimit: limit, RateLimitIPv6PrefixLength: 128})
			Expect(buf.String()).To(ContainSubstring(want))
			Expect(buf.String()).NotTo(ContainSubstring(notWant))
		},
		Entry("a positive limit as a rate", 7, "csr_rate_limit_per_minute=7", "csr_rate_limit=off"),
		Entry("zero as off", 0, "csr_rate_limit=off", "csr_rate_limit_per_minute"),
	)
})

var _ = Describe("inventoryVerifyInterval", func() {
	BeforeEach(func() { clearServerEnv() })

	It("returns the default when unset", func() {
		cfg, err := loadServerConfig("")
		Expect(err).NotTo(HaveOccurred())
		Expect(cfg.inventoryVerifyInterval()).To(Equal(defaultInventoryVerifyInterval))
	})

	It("is read from the config file", func() {
		cfg, err := loadServerConfig(writeTempConfig("inventory_verify_interval_sec: 45\n"))
		Expect(err).NotTo(HaveOccurred())
		Expect(cfg.inventoryVerifyInterval()).To(Equal(45 * time.Second))
	})

	// A value that wraps the seconds-to-nanoseconds multiply would reach
	// time.NewTicker in a goroutine nothing recovers, and one that does not
	// wrap but is huge turns the tamper check off. Either is refused.
	DescribeTable("refuses a value over 30 days, naming the key",
		func(value string) {
			_, err := loadServerConfig(writeTempConfig("inventory_verify_interval_sec: " + value + "\n"))
			Expect(err).To(MatchError(ContainSubstring("inventory_verify_interval_sec must not exceed")))
		},
		Entry("one second over", "2592001"),
		Entry("one that wraps a time.Duration", "9300000000"),
	)

	It("accepts exactly 30 days", func() {
		cfg, err := loadServerConfig(writeTempConfig("inventory_verify_interval_sec: 2592000\n"))
		Expect(err).NotTo(HaveOccurred())
		Expect(cfg.inventoryVerifyInterval()).To(Equal(30 * 24 * time.Hour))
	})

	// The guard in front of time.NewTicker, which panics on a non-positive
	// duration. The environment drops one (config.Positive leaves the field
	// alone) before it gets here; the file does not.
	It("falls back to the default for a negative value in the config file", func() {
		cfg, err := loadServerConfig(writeTempConfig("inventory_verify_interval_sec: -5\n"))
		Expect(err).NotTo(HaveOccurred())
		Expect(cfg.inventoryVerifyInterval()).To(Equal(defaultInventoryVerifyInterval))
	})
})

// crl_sync_interval_sec bounds how long a certificate revoked on another
// replica keeps working here, so its resolution is worth pinning end to end
// rather than only from a struct literal: a typo in the env key, or a guard
// that let a non-positive value through to time.NewTicker, would both be
// invisible to a test that sets the field directly.
var _ = Describe("crlSyncInterval", func() {
	It("returns the default when unset", func() {
		clearServerEnv()
		cfg, err := loadServerConfig("")
		Expect(err).NotTo(HaveOccurred(), "unexpected error")
		Expect(cfg.crlSyncInterval()).To(Equal(defaultCRLSyncInterval),
			"crlSyncInterval() = %v; want default %v", cfg.crlSyncInterval(), defaultCRLSyncInterval)
	})

	It("honours the env override", func() {
		clearServerEnv()
		setEnv("VX_CADNO_CRL_SYNC_INTERVAL_SEC", "15")

		cfg, err := loadServerConfig("")
		Expect(err).NotTo(HaveOccurred(), "unexpected error")
		Expect(cfg.crlSyncInterval()).To(Equal(15*time.Second),
			"crlSyncInterval() = %v; want %v", cfg.crlSyncInterval(), 15*time.Second)
	})

	It("falls back to the default for a non-positive value", func() {
		clearServerEnv()
		setEnv("VX_CADNO_CRL_SYNC_INTERVAL_SEC", "0")

		cfg, err := loadServerConfig("")
		Expect(err).NotTo(HaveOccurred(), "unexpected error")
		Expect(cfg.crlSyncInterval()).To(Equal(defaultCRLSyncInterval),
			"crlSyncInterval() with 0 = %v; want default %v", cfg.crlSyncInterval(), defaultCRLSyncInterval)
	})

	// The sync is not one of the things disable_crl_refresh turns off. This
	// pins the resolver half — the interval an operator gets is the same
	// whether or not refreshing is disabled. That the job is started at all in
	// that configuration is pinned separately, against backgroundJobs.
	It("is unaffected by disable_crl_refresh", func() {
		clearServerEnv()
		setEnv("VX_CADNO_DISABLE_CRL_REFRESH", "true")

		cfg, err := loadServerConfig("")
		Expect(err).NotTo(HaveOccurred(), "unexpected error")
		Expect(cfg.DisableCRLRefresh).To(BeTrue(), "precondition: refresh is disabled")
		Expect(cfg.crlSyncInterval()).To(Equal(defaultCRLSyncInterval),
			"disabling CRL refresh must not change how often revocations propagate")
	})
})

// --- expired-cert cleanup resolvers ---

var _ = Describe("expired-cert cleanup resolvers", func() {
	It("uses the documented defaults", func() {
		clearServerEnv()

		cfg, err := loadServerConfig("")
		Expect(err).NotTo(HaveOccurred(), "unexpected error")
		Expect(cfg.EnableExpiredCertCleanup).To(BeFalse(), "EnableExpiredCertCleanup should default to false (opt-in)")
		Expect(cfg.expiredCertRetention()).To(Equal(defaultExpiredCertRetention),
			"expiredCertRetention() = %v; want default %v", cfg.expiredCertRetention(), defaultExpiredCertRetention)
		Expect(cfg.expiredCertCleanupInterval()).To(Equal(defaultExpiredCertCleanupInterval),
			"expiredCertCleanupInterval() = %v; want default %v", cfg.expiredCertCleanupInterval(), defaultExpiredCertCleanupInterval)
	})

	It("honours the env overrides", func() {
		clearServerEnv()
		setEnv("VX_CADNO_ENABLE_EXPIRED_CERT_CLEANUP", "true")
		setEnv("VX_CADNO_EXPIRED_CERT_RETENTION_SEC", "3600")
		setEnv("VX_CADNO_EXPIRED_CERT_CLEANUP_INTERVAL_SEC", "900")

		cfg, err := loadServerConfig("")
		Expect(err).NotTo(HaveOccurred(), "unexpected error")
		Expect(cfg.EnableExpiredCertCleanup).To(BeTrue(), "EnableExpiredCertCleanup = false; want true")
		Expect(cfg.expiredCertRetention()).To(Equal(time.Hour),
			"expiredCertRetention() = %v; want %v", cfg.expiredCertRetention(), time.Hour)
		Expect(cfg.expiredCertCleanupInterval()).To(Equal(900*time.Second),
			"expiredCertCleanupInterval() = %v; want %v", cfg.expiredCertCleanupInterval(), 900*time.Second)
	})

	// The warning exists because an operator who follows the docs' advice — set
	// the window no longer than the pickup takes — can land below the 15-minute
	// default sweep interval and silently get an effective window several times
	// what they asked for. Inside the serve command it was a branch nothing
	// could reach.
	DescribeTable("warns when the sweep interval swamps the overlap window",
		func(revokeAfterSec, sweepSec int, wantWarn bool) {
			cfg := &serverConfig{
				SupersededCertRevokeAfterSec:   revokeAfterSec,
				SupersededCertSweepIntervalSec: sweepSec,
			}
			msg, args, warn := supersededWindowWarning(cfg)
			Expect(warn).To(Equal(wantWarn))
			if !wantWarn {
				Expect(msg).To(BeEmpty())
				return
			}
			Expect(msg).To(ContainSubstring("superseded_cert_sweep_interval_sec"))
			// The worst case is what the operator actually gets, so it has to be
			// in the line rather than left for them to work out.
			Expect(args).To(ContainElement("worst_case_window"))
			Expect(args).To(ContainElement(
				time.Duration(revokeAfterSec)*time.Second + time.Duration(sweepSec)*time.Second))
		},
		Entry("interval longer than the window", 60, 900, true),
		Entry("interval equal to the window", 900, 900, true),
		Entry("interval shorter than the window", 86400, 900, false),
		// 0 is an explicit "revoke inside the renewal": there is no window for
		// an interval to swamp, so warning would be noise on the one setting
		// that turns the feature off.
		Entry("window closed", 0, 900, false),
		// Unset resolves to the 24h default, comfortably above the 15m default
		// interval — the shipped configuration must not warn.
		Entry("both unset (the shipped default)", -1, 0, false),
	)

	It("resolves the delayed-supersession settings", func() {
		clearServerEnv()
		cfg, err := loadServerConfig("")
		Expect(err).NotTo(HaveOccurred(), "unexpected error")
		Expect(cfg.supersededCertRevokeAfter()).To(Equal(defaultSupersededCertRevokeAfter),
			"an unset window must resolve to the built-in default, not to zero")
		Expect(cfg.supersededCertRevokeAfter()).To(Equal(24*time.Hour),
			"and that default is 24h, matching tls_self_provision_revoke_after_sec")
		Expect(cfg.supersededCertSweepInterval()).To(Equal(defaultSupersededCertSweepInterval),
			"supersededCertSweepInterval() = %v; want default %v",
			cfg.supersededCertSweepInterval(), defaultSupersededCertSweepInterval)
		// time.NewTicker panics on a non-positive duration and the sweep runs on
		// every deployment, so the default has to be positive on its own terms
		// and not merely equal to a constant that could itself become zero.
		Expect(cfg.supersededCertSweepInterval()).To(BeNumerically(">", 0))

		clearServerEnv()
		setEnv("VX_CADNO_SUPERSEDED_CERT_REVOKE_AFTER_SEC", "3600")
		setEnv("VX_CADNO_SUPERSEDED_CERT_SWEEP_INTERVAL_SEC", "60")
		cfg, err = loadServerConfig("")
		Expect(err).NotTo(HaveOccurred(), "unexpected error")
		Expect(cfg.supersededCertRevokeAfter()).To(Equal(time.Hour))
		Expect(cfg.supersededCertSweepInterval()).To(Equal(time.Minute))

		// Zero is an operator's explicit "revoke immediately", not an absent
		// value. This is the one setting here where the `> 0` shape its
		// neighbours use would be wrong: it would swallow the off switch and
		// hand back a 24-hour window to someone who asked for none.
		clearServerEnv()
		cfg, err = loadServerConfig("")
		Expect(err).NotTo(HaveOccurred(), "unexpected error")
		cfg.SupersededCertRevokeAfterSec = 0
		Expect(cfg.supersededCertRevokeAfter()).To(BeZero(),
			"an explicit 0 must mean revoke-inside-the-renewal, not fall back to the default")

		// Any other negative reads as unset, like an absent key.
		cfg.SupersededCertRevokeAfterSec = -5
		Expect(cfg.supersededCertRevokeAfter()).To(Equal(defaultSupersededCertRevokeAfter))
		cfg.SupersededCertSweepIntervalSec = -1
		Expect(cfg.supersededCertSweepInterval()).To(Equal(defaultSupersededCertSweepInterval))
	})

	// The env channel is how a container or Helm deployment overrides a baked-in
	// config.yaml, and this is the one setting where 0 is a meaningful value
	// rather than "unset". The `n > 0` guard its neighbours use would silently
	// drop this override and leave the overlap window open — so the env route
	// could widen the weakening but never close it.
	It("lets the environment turn the overlap window off, not just on", func() {
		clearServerEnv()
		dir := GinkgoT().TempDir()
		path := filepath.Join(dir, "config.yaml")
		Expect(os.WriteFile(path, []byte("superseded_cert_revoke_after_sec: 3600\n"), 0o600)).To(Succeed())

		cfg, err := loadServerConfig(path)
		Expect(err).NotTo(HaveOccurred(), "unexpected error")
		Expect(cfg.supersededCertRevokeAfter()).To(Equal(time.Hour), "precondition: the file sets a window")

		setEnv("VX_CADNO_SUPERSEDED_CERT_REVOKE_AFTER_SEC", "0")
		cfg, err = loadServerConfig(path)
		Expect(err).NotTo(HaveOccurred(), "unexpected error")
		Expect(cfg.supersededCertRevokeAfter()).To(BeZero(),
			"an env value of 0 must override a positive file value and close the window")

		// And it must close it against the *default* too, not only against a
		// file value: an operator who wants immediate revocation and sets
		// nothing else hits exactly this case.
		clearServerEnv()
		setEnv("VX_CADNO_SUPERSEDED_CERT_REVOKE_AFTER_SEC", "0")
		cfg, err = loadServerConfig("")
		Expect(err).NotTo(HaveOccurred(), "unexpected error")
		Expect(cfg.supersededCertRevokeAfter()).To(BeZero(),
			"an env value of 0 must also override the built-in 24h default")

		// -1 is the documented way to say "unset". A bound of n >= 0 in
		// applyServerEnv would silently drop it, so an operator whose config
		// file sets a window could not use the env channel to go back to the
		// default — only to some other explicit number.
		clearServerEnv()
		Expect(os.WriteFile(path, []byte("superseded_cert_revoke_after_sec: 3600\n"), 0o600)).To(Succeed())
		setEnv("VX_CADNO_SUPERSEDED_CERT_REVOKE_AFTER_SEC", "-1")
		cfg, err = loadServerConfig(path)
		Expect(err).NotTo(HaveOccurred(), "unexpected error")
		Expect(cfg.supersededCertRevokeAfter()).To(Equal(defaultSupersededCertRevokeAfter),
			"an env value of -1 must reach the resolver and mean the built-in default")
	})

	It("falls back to defaults for non-positive values", func() {
		clearServerEnv()
		setEnv("VX_CADNO_EXPIRED_CERT_RETENTION_SEC", "0")
		setEnv("VX_CADNO_EXPIRED_CERT_CLEANUP_INTERVAL_SEC", "-5")

		cfg, err := loadServerConfig("")
		Expect(err).NotTo(HaveOccurred(), "unexpected error")
		Expect(cfg.expiredCertRetention()).To(Equal(defaultExpiredCertRetention),
			"expiredCertRetention() with 0 = %v; want default %v", cfg.expiredCertRetention(), defaultExpiredCertRetention)
		Expect(cfg.expiredCertCleanupInterval()).To(Equal(defaultExpiredCertCleanupInterval),
			"expiredCertCleanupInterval() with -5 = %v; want default %v", cfg.expiredCertCleanupInterval(), defaultExpiredCertCleanupInterval)
	})
})

// --- loadServerConfig: YAML file ---

var _ = Describe("loadServerConfig YAML file", func() {
	It("applies every field from the YAML document", func() {
		clearServerEnv()

		content := `
cadir: /tmp/myca
host: 127.0.0.1
port: 9090
hostname: myhost
no_tls_required: true
tls_cert: /etc/ssl/cert.pem
tls_key: /etc/ssl/key.pem
puppet_server: puppet-master
puppet_server_file: /etc/vx-cadno/servers.txt
no_pp_cli_auth: true
autosign_config: "true"
logfile: /var/log/openvox-ca.log
verbosity: 1
ocsp_url: http://ocsp.example.com/ocsp
ca_key_algo: ecdsa
ca_key_size: 384
leaf_key_algo: rsa
leaf_key_size: 3072
ca_subject_org: Example Org
ca_subject_ou: IT
ca_subject_country: US
ca_subject_locality: Springfield
ca_subject_province: IL
ca_path_length: 1
ca_validity_days: 3650
leaf_validity_days: 1825
memory_reserve_launcher: 16Mi
memory_reserve_signer: 64Mi
memory_budget_percent: 75
serial_number_format: hex
`
		cfgFile := writeTempConfig(content)

		cfg, err := loadServerConfig(cfgFile)
		Expect(err).NotTo(HaveOccurred(), "unexpected error")

		// The three memory keys are asserted through their resolvers rather than
		// as raw strings, and with distinct values, so a yaml-tag typo or a
		// transposition between the two adjacent same-typed reserve fields fails
		// here. memory_reserve_signer is the one documented remedy for a fleet
		// whose signer outgrows its share, and a tag that silently stopped
		// binding would leave that remedy with no effect and no error.
		launcherShare, launcherNote := cfg.memoryReserveLauncher()
		Expect(launcherNote).To(BeEmpty())
		Expect(launcherShare).To(Equal(int64(16<<20)), "memory_reserve_launcher")
		signerShare, signerNote := cfg.memoryReserveSigner()
		Expect(signerNote).To(BeEmpty())
		Expect(signerShare).To(Equal(int64(64<<20)), "memory_reserve_signer")
		percent, percentNote := cfg.memoryBudgetPercent()
		Expect(percentNote).To(BeEmpty())
		Expect(percent).To(Equal(75), "memory_budget_percent")

		checks := []struct {
			field string
			got   interface{}
			want  interface{}
		}{
			{"CADir", cfg.CADir, "/tmp/myca"},
			{"Host", cfg.Host, "127.0.0.1"},
			{"Port", cfg.Port, 9090},
			{"Hostname", cfg.Hostname, "myhost"},
			{"NoTLSRequired", cfg.NoTLSRequired, true},
			{"TLSCert", cfg.TLSCert, "/etc/ssl/cert.pem"},
			{"TLSKey", cfg.TLSKey, "/etc/ssl/key.pem"},
			{"PuppetServer", cfg.PuppetServer, "puppet-master"},
			{"PuppetServerFile", cfg.PuppetServerFile, "/etc/vx-cadno/servers.txt"},
			{"NoPpCliAuth", cfg.NoPpCliAuth, true},
			{"AutosignConfig", cfg.AutosignConfig, "true"},
			{"LogFile", cfg.LogFile, "/var/log/openvox-ca.log"},
			{"Verbosity", cfg.Verbosity, 1},
			{"OCSPUrl", cfg.OCSPUrl, "http://ocsp.example.com/ocsp"},
			{"CAKeyAlgo", cfg.CAKeyAlgo, "ecdsa"},
			{"CAKeySize", cfg.CAKeySize, 384},
			{"LeafKeyAlgo", cfg.LeafKeyAlgo, "rsa"},
			{"LeafKeySize", cfg.LeafKeySize, 3072},
			{"CASubjectOrg", cfg.CASubjectOrg, "Example Org"},
			{"CASubjectOU", cfg.CASubjectOU, "IT"},
			{"CASubjectCountry", cfg.CASubjectCountry, "US"},
			{"CASubjectLocality", cfg.CASubjectLocality, "Springfield"},
			{"CASubjectProvince", cfg.CASubjectProvince, "IL"},
			{"CAPathLength", cfg.CAPathLength, 1},
			{"CAValidityDays", cfg.CAValidityDays, 3650},
			{"LeafValidityDays", cfg.LeafValidityDays, 1825},
			{"SerialNumberFormat", cfg.SerialNumberFormat, "hex"},
		}
		for _, c := range checks {
			Expect(c.got).To(Equal(c.want), "%s = %v; want %v", c.field, c.got, c.want)
		}
	})

	It("parses the ca_key_provider and nested openbao block", func() {
		clearServerEnv()

		content := `
ca_key_provider: openbao
openbao:
  addr: https://bao.example.com:8200
  transit_mount: transit-x
  key_name: my-ca-key
  tls_ca_file: /tls/ca.pem
  tls_cert_file: /tls/cert.pem
  tls_key_file: /tls/key.pem
  auth_method: approle
  approle_mount: approle-x
  approle_role_id: role-id-val
  approle_role_id_file: /creds/role-id
  approle_secret_id_file: /creds/secret-id
  token_file: /creds/token
  kubernetes_mount: k8s-x
  kubernetes_role: k8s-role
  kubernetes_jwt_file: /creds/sa.jwt
`
		cfgFile := writeTempConfig(content)

		cfg, err := loadServerConfig(cfgFile)
		Expect(err).NotTo(HaveOccurred(), "unexpected error")
		checks := []struct {
			field string
			got   interface{}
			want  interface{}
		}{
			{"CAKeyProvider", cfg.CAKeyProvider, "openbao"},
			{"OpenBao.Addr", cfg.OpenBao.Addr, "https://bao.example.com:8200"},
			{"OpenBao.TransitMount", cfg.OpenBao.TransitMount, "transit-x"},
			{"OpenBao.KeyName", cfg.OpenBao.KeyName, "my-ca-key"},
			{"OpenBao.TLSCAFile", cfg.OpenBao.TLSCAFile, "/tls/ca.pem"},
			{"OpenBao.TLSCertFile", cfg.OpenBao.TLSCertFile, "/tls/cert.pem"},
			{"OpenBao.TLSKeyFile", cfg.OpenBao.TLSKeyFile, "/tls/key.pem"},
			{"OpenBao.AuthMethod", cfg.OpenBao.AuthMethod, "approle"},
			{"OpenBao.AppRoleMount", cfg.OpenBao.AppRoleMount, "approle-x"},
			{"OpenBao.AppRoleRoleID", cfg.OpenBao.AppRoleRoleID, "role-id-val"},
			{"OpenBao.AppRoleRoleIDFile", cfg.OpenBao.AppRoleRoleIDFile, "/creds/role-id"},
			{"OpenBao.AppRoleSecretIDFile", cfg.OpenBao.AppRoleSecretIDFile, "/creds/secret-id"},
			{"OpenBao.TokenFile", cfg.OpenBao.TokenFile, "/creds/token"},
			{"OpenBao.KubernetesMount", cfg.OpenBao.KubernetesMount, "k8s-x"},
			{"OpenBao.KubernetesRole", cfg.OpenBao.KubernetesRole, "k8s-role"},
			{"OpenBao.KubernetesJWTFile", cfg.OpenBao.KubernetesJWTFile, "/creds/sa.jwt"},
		}
		for _, c := range checks {
			Expect(c.got).To(Equal(c.want), "%s = %v; want %v", c.field, c.got, c.want)
		}
	})

	// A config with no ca_key_provider key parses to the empty default, which
	// UsesOpenBao()/Validate() treat as local-file custody. This pins that an
	// omitted key does not accidentally select openbao (or fail to parse).
	It("defaults ca_key_provider to empty (file custody) when the key is absent", func() {
		clearServerEnv()

		cfgFile := writeTempConfig("cadir: /tmp/partial\n")
		cfg, err := loadServerConfig(cfgFile)
		Expect(err).NotTo(HaveOccurred(), "unexpected error")
		Expect(cfg.CAKeyProvider).To(BeEmpty(), "CAKeyProvider = %q; want empty", cfg.CAKeyProvider)
		Expect(cfg.UsesOpenBao()).To(BeFalse(), "UsesOpenBao() = true; want false for an absent key")
	})

	// Unset YAML keys keep built-in defaults.
	It("keeps built-in defaults for unset keys", func() {
		clearServerEnv()

		cfgFile := writeTempConfig("cadir: /tmp/partial\n")
		cfg, err := loadServerConfig(cfgFile)
		Expect(err).NotTo(HaveOccurred(), "unexpected error")
		Expect(cfg.Host).To(Equal("0.0.0.0"), "Host = %q; want default 0.0.0.0", cfg.Host)
		Expect(cfg.Port).To(Equal(8140), "Port = %d; want default 8140", cfg.Port)
		Expect(cfg.CADir).To(Equal("/tmp/partial"), "CADir = %q; want /tmp/partial", cfg.CADir)
	})

	It("parses a kubernetes_export block", func() {
		clearServerEnv()

		content := `
cadir: /tmp/myca
kubernetes_export:
  field_manager: my-ca
  targets:
    - kind: Secret
      metadata:
        name: openvox-ca-trust
        namespace: puppet
        labels:
          app: openvox-ca
        annotations:
          owner: platform
      type: Opaque
      cert: true
      crl: true
      cert_key: ca.crt
      crl_key: ca.crl
      cert_scope: chain
      crl_scope: chain
    - kind: configmap
      metadata:
        name: openvox-ca-crl
      crl: true
`
		cfgFile := writeTempConfig(content)
		cfg, err := loadServerConfig(cfgFile)
		Expect(err).NotTo(HaveOccurred(), "unexpected error")

		Expect(cfg.KubernetesExport.Enabled()).To(BeTrue())
		Expect(cfg.KubernetesExport.FieldManager).To(Equal("my-ca"))
		Expect(cfg.KubernetesExport.Targets).To(HaveLen(2))

		first := cfg.KubernetesExport.Targets[0]
		Expect(first.Kind).To(Equal("Secret"))
		Expect(first.Metadata.Name).To(Equal("openvox-ca-trust"))
		Expect(first.Metadata.Namespace).To(Equal("puppet"))
		Expect(first.Cert).To(BeTrue())
		Expect(first.CRL).To(BeTrue())
		Expect(first.Metadata.Labels).To(HaveKeyWithValue("app", "openvox-ca"))
		Expect(first.Metadata.Annotations).To(HaveKeyWithValue("owner", "platform"))

		Expect(cfg.KubernetesExport.Validate()).To(Succeed())
		// The lowercase kind is accepted and normalised to the canonical form.
		Expect(cfg.KubernetesExport.Targets[1].Kind).To(Equal("ConfigMap"))
		// Validate preserves explicitly-set values and applies defaults.
		Expect(cfg.KubernetesExport.Targets[0].Type).To(Equal("Opaque"))
		Expect(cfg.KubernetesExport.Targets[0].CertKey).To(Equal("ca.crt"))
		// The scope tags themselves: every other scope spec builds the struct in
		// Go, so renaming either yaml tag silently disabled the one documented
		// remedy for the behaviour break these fields introduce.
		Expect(cfg.KubernetesExport.Targets[0].CertScope).To(Equal("chain"))
		Expect(cfg.KubernetesExport.Targets[0].CRLScope).To(Equal("chain"))
		Expect(cfg.KubernetesExport.Targets[1].CRLKey).To(Equal("ca.crl")) // defaulted
	})

	// Every file_export spec but the serve one builds the block in Go, and that
	// one sets only path and material. So these tags are pinned here: a renamed
	// interval_sec or scope tag would be refused by DecodeStrict, but only at
	// an operator's next restart.
	It("parses a file_export block", func() {
		clearServerEnv()

		content := `
cadir: /tmp/myca
file_export:
  interval_sec: 30
  targets:
    - path: /srv/trust/root.pem
      material: cert
      scope: root
    - path: /srv/trust/crl.pem
      material: crl
`
		cfgFile := writeTempConfig(content)
		cfg, err := loadServerConfig(cfgFile)
		Expect(err).NotTo(HaveOccurred(), "unexpected error")

		Expect(cfg.FileExport.Enabled()).To(BeTrue())
		Expect(cfg.FileExport.IntervalSec).To(Equal(30))
		Expect(cfg.FileExport.Targets).To(HaveLen(2))
		Expect(cfg.FileExport.Targets[0].Path).To(Equal("/srv/trust/root.pem"))
		Expect(cfg.FileExport.Targets[0].Material).To(Equal("cert"))
		Expect(cfg.FileExport.Targets[0].Scope).To(Equal("root"))

		Expect(cfg.FileExport.Validate()).To(Succeed())
		Expect(cfg.FileExport.Interval()).To(Equal(30 * time.Second))
		Expect(cfg.FileExport.Targets[1].Scope).To(Equal("chain")) // defaulted
	})

	It("rejects an invalid kubernetes_export block", func() {
		clearServerEnv()

		// A target with neither cert nor crl is invalid.
		content := `
cadir: /tmp/myca
kubernetes_export:
  targets:
    - kind: Secret
      metadata:
        name: openvox-ca-trust
        namespace: puppet
`
		cfgFile := writeTempConfig(content)
		cfg, err := loadServerConfig(cfgFile)
		Expect(err).NotTo(HaveOccurred(), "unexpected error")

		Expect(cfg.KubernetesExport.Enabled()).To(BeTrue())
		Expect(cfg.KubernetesExport.Validate()).To(MatchError(ContainSubstring("at least one of cert or crl")))
	})
})

// --- loadServerConfig: unknown keys ---

var _ = Describe("loadServerConfig unknown keys", func() {
	BeforeEach(func() { clearServerEnv() })

	// The file the .deb and .rpm install. It is a conffile that operators
	// edit in place, so it has to load under the parser that judges their
	// edits; it replaces a magefile spec that compared its keys against the
	// struct's yaml tags by regexp, which this parser now does exactly.
	It("loads the packaged config.yaml", func() {
		cfg, err := loadServerConfig(filepath.Join("..", "..", "packaging", "config", "config.yaml"))
		Expect(err).NotTo(HaveOccurred())
		Expect(cfg.CADir).NotTo(BeEmpty(), "the packaged file sets cadir; empty means it was not read")
	})

	It("loads the container images' config.yaml, which sets serving_cert and nothing else", func() {
		// Baked into both images as defaultConfigFile, where a misspelt key
		// would refuse every bare `docker run`. The image check in CI starts
		// one; this is the same verdict without an image build.
		path := filepath.Join("..", "..", "packaging", "container", "config.yaml")
		cfg, err := loadServerConfig(path)
		Expect(err).NotTo(HaveOccurred())
		Expect(cfg.ServingCert).NotTo(BeNil(), "the baked file sets serving_cert; nil means it was not read")
		// Not `puppet`: that is a name on the certificate, but as the certname
		// it would take the inventory slot a migrated Puppet server holds.
		Expect(cfg.ServingCert.Certname).To(Equal("vx-cadno"))
		Expect(cfg.ServingCert.Names).To(ContainElement("puppet"))

		// And past decoding: the validation the server runs at startup, against
		// the cadir the images' CMD names, so a store path moved under it, or a
		// CMD moved over it, fails here too. Server authentication only, as the
		// file says and nothing else would notice losing: verifying the listener
		// needs serverAuth to be present, not clientAuth to be absent.
		sc, err := buildServingCert(cfg, imagesCADir(), defaultConfigFile, stubCACerts{})
		Expect(err).NotTo(HaveOccurred())
		Expect(sc.entry.Spec.ExtKeyUsage).To(Equal([]x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}))
		// "Nothing else", as the file and the docs say: the cadir comes from the
		// image's CMD, and everything else stays at the built-in defaults.
		src, err := os.ReadFile(path)
		Expect(err).NotTo(HaveOccurred())
		var top map[string]any
		Expect(yaml.Unmarshal(src, &top)).To(Succeed())
		Expect(top).To(HaveLen(1))
		Expect(top).To(HaveKey("serving_cert"))
	})

	It("keeps the images' cadir and the baked serving pair on compose.yml's volume", func() {
		// The one volume compose.yml mounts has to hold both, or recreating the
		// container loses the CA (a fresh one bootstraps, which no enrolled
		// agent trusts) or reissues the serving certificate. The three paths
		// live in three files; this is what ties them.
		cfg, err := loadServerConfig(filepath.Join("..", "..", "packaging", "container", "config.yaml"))
		Expect(err).NotTo(HaveOccurred())
		Expect(cfg.ServingCert).NotTo(BeNil())
		Expect(cfg.ServingCert.Store.Files).NotTo(BeNil())

		src, err := os.ReadFile(filepath.Join("..", "..", "compose.yml"))
		Expect(err).NotTo(HaveOccurred())
		var doc struct {
			Name     string `yaml:"name"`
			Services map[string]struct {
				Volumes []string `yaml:"volumes"`
			} `yaml:"services"`
			Volumes map[string]any `yaml:"volumes"`
		}
		Expect(yaml.Unmarshal(src, &doc)).To(Succeed())
		// The project name prefixes the volume's name, so renaming it would
		// start a new, empty CA beside the old one's state.
		Expect(doc.Name).To(Equal("openvox-ca"), "renaming the compose project moves the CA to a new, empty volume")
		Expect(doc.Services).To(HaveKey("openvox-ca"))
		var target string
		for _, v := range doc.Services["openvox-ca"].Volumes {
			name, mount, ok := strings.Cut(v, ":")
			if ok && doc.Volumes != nil {
				if _, named := doc.Volumes[name]; named {
					Expect(target).To(BeEmpty(), "compose.yml mounts more than one named volume")
					target, _, _ = strings.Cut(mount, ":")
				}
			}
		}
		Expect(target).NotTo(BeEmpty(), "compose.yml mounts no named volume")

		for what, path := range map[string]string{
			"the CMD's --cadir":       imagesCADir(),
			"the serving certificate": cfg.ServingCert.Store.Files.Cert,
			"the serving key":         cfg.ServingCert.Store.Files.Key,
		} {
			rel, err := filepath.Rel(target, path)
			Expect(err).NotTo(HaveOccurred())
			Expect(rel == ".." || strings.HasPrefix(rel, "../")).To(BeFalse(),
				"%s (%s) is not under compose.yml's volume at %s", what, path, target)
		}
	})

	// The issue's own example (#436): one transposed letter, and a CA meant to
	// encrypt its key bootstraps with a plaintext one, with nothing logged.
	It("refuses a misspelt key, naming the key, its line and the file", func() {
		cfgFile := writeTempConfig("cadir: /tmp/ca\nencrypt_ca_kye: true\n")

		cfg, err := loadServerConfig(cfgFile)
		Expect(err).To(MatchError(And(
			ContainSubstring(cfgFile),
			ContainSubstring(`line 2: unknown key "encrypt_ca_kye"`),
			ContainSubstring("correct the spelling, or remove the key"))))
		Expect(cfg).To(BeNil(), "a refused configuration must not be returned for use")
	})

	It("does not name a Go type an operator has never heard of", func() {
		cfgFile := writeTempConfig("encrypt_ca_kye: true\n")
		_, err := loadServerConfig(cfgFile)
		Expect(err).To(HaveOccurred())
		Expect(err.Error()).NotTo(ContainSubstring("serverConfig"))
		Expect(err.Error()).NotTo(ContainSubstring("not found in type"))
	})

	// The nested blocks decode into structs of their own, so strictness has to
	// reach them too, and the bare key alone would not say which block.
	DescribeTable("refuses a misspelt key inside a nested block, naming its path",
		func(content, path string) {
			_, err := loadServerConfig(writeTempConfig(content))
			Expect(err).To(MatchError(ContainSubstring("unknown key %q", path)))
		},
		Entry("openbao", "ca_key_provider: openbao\nopenbao:\n  adddr: https://bao:8200\n",
			"openbao.adddr"),
		Entry("a client_ca entry", "client_ca:\n  - name: x\n    fiel: /x.pem\n",
			"client_ca[0].fiel"),
		Entry("a managed_certs store",
			"managed_certs:\n  - certname: db\n    store:\n      secret:\n        naem: db-tls\n",
			"managed_certs[0].store.secret.naem"),
		Entry("a kubernetes_export target",
			"kubernetes_export:\n  targets:\n    - kind: Secret\n      certs: true\n",
			"kubernetes_export.targets[0].certs"),
		Entry("serving_cert", "serving_cert:\n  certname: ca\n  ttll: 720h\n",
			"serving_cert.ttll"),
	)

	It("reports every unknown key, not only the first", func() {
		_, err := loadServerConfig(writeTempConfig("hots: x\nprot: 1\n"))
		Expect(err).To(MatchError(And(
			ContainSubstring(`line 1: unknown key "hots"`),
			ContainSubstring(`line 2: unknown key "prot"`))))
	})

	// Labels and annotations are maps, whose keys are data rather than
	// settings, so they must still take anything.
	It("accepts arbitrary keys in labels and annotations", func() {
		content := `
kubernetes_export:
  targets:
    - kind: Secret
      cert: true
      metadata:
        name: trust
        labels:
          app.kubernetes.io/part-of: anything-at-all
        annotations:
          example.com/whatever: "1"
`
		cfg, err := loadServerConfig(writeTempConfig(content))
		Expect(err).NotTo(HaveOccurred())
		Expect(cfg.KubernetesExport.Targets[0].Metadata.Labels).To(
			HaveKeyWithValue("app.kubernetes.io/part-of", "anything-at-all"))
	})

	DescribeTable("accepts a file with nothing in it",
		func(content string) {
			cfg, err := loadServerConfig(writeTempConfig(content))
			Expect(err).NotTo(HaveOccurred())
			Expect(cfg.Port).To(Equal(8140), "defaults must survive an empty file")
		},
		Entry("empty", ""),
		Entry("only comments", "# nothing set yet\n"),
	)

	// A value other than the default, so that a decoder which skipped the
	// first document when a trailing marker followed it would be caught.
	It("reads the document before a trailing document marker", func() {
		cfg, err := loadServerConfig(writeTempConfig("port: 9090\n---\n"))
		Expect(err).NotTo(HaveOccurred())
		Expect(cfg.Port).To(Equal(9090))
	})

	// yaml.Unmarshal reads only the first document, so a stray `---` used to
	// drop every setting after it just as silently as a misspelt key.
	It("refuses a second document rather than ignoring it", func() {
		_, err := loadServerConfig(writeTempConfig("port: 9090\n---\nencrypt_ca_key: true\n"))
		Expect(err).To(MatchError(And(
			ContainSubstring("line 2: a second YAML document starts here"),
			ContainSubstring("remove the `---`"))))
	})
})

// --- loadServerConfig: env vars override YAML ---

var _ = Describe("loadServerConfig env overrides YAML", func() {
	It("prefers env values over YAML values", func() {
		clearServerEnv()

		cfgFile := writeTempConfig("host: 10.0.0.1\nport: 9090\n")
		setEnv("VX_CADNO_HOST", "192.168.1.1")
		setEnv("VX_CADNO_PORT", "7777")

		cfg, err := loadServerConfig(cfgFile)
		Expect(err).NotTo(HaveOccurred(), "unexpected error")
		Expect(cfg.Host).To(Equal("192.168.1.1"), "Host = %q; want env value 192.168.1.1", cfg.Host)
		Expect(cfg.Port).To(Equal(7777), "Port = %d; want env value 7777", cfg.Port)
	})

	It("prefers the ca_key_provider env value over YAML", func() {
		clearServerEnv()

		cfgFile := writeTempConfig("ca_key_provider: file\n")
		setEnv("VX_CADNO_CA_KEY_PROVIDER", "openbao")

		cfg, err := loadServerConfig(cfgFile)
		Expect(err).NotTo(HaveOccurred(), "unexpected error")
		Expect(cfg.CAKeyProvider).To(Equal("openbao"),
			"CAKeyProvider = %q; want env value openbao", cfg.CAKeyProvider)
	})
})

// --- loadServerConfig: error cases ---

var _ = Describe("loadServerConfig error cases", func() {
	It("errors on a missing config file", func() {
		_, err := loadServerConfig("/nonexistent/path/config.yaml")
		Expect(err).To(HaveOccurred(), "expected error for missing config file, got nil")
	})

	It("errors on invalid YAML", func() {
		cfgFile := writeTempConfig("host: [unclosed\n")
		_, err := loadServerConfig(cfgFile)
		Expect(err).To(HaveOccurred(), "expected error for invalid YAML, got nil")
	})
})

// --- applyServerEnv: each variable ---

// #349 renamed every variable from PUPPET_CA_* to OPENVOX_CA_* as a hard break,
// and v1.0.0-beta2 renamed them again, to VX_CADNO_*. A PUPPET_CA_* name is
// ignored, not read as a fallback and not warned about; the OPENVOX_CA_* names
// are refused instead, which the specs for that refusal cover. The
// entries are the settings whose silent loss would weaken the CA most. Each
// sets the old name and requires the config to stay untouched, then sets the
// same value under the new name and requires it to change. That second half is
// what makes the first meaningful: it proves the value is one applyServerEnv
// would act on.
var _ = Describe("applyServerEnv ignores the pre-rename variable names", func() {
	DescribeTable("leaves the config alone for the old name, and not for the new one",
		func(suffix, value string) {
			clearServerEnv()
			setEnv("PUPPET_CA_"+suffix, value)
			cfg := &serverConfig{}
			Expect(applyServerEnv(cfg)).To(Succeed())
			Expect(*cfg).To(Equal(serverConfig{}), "PUPPET_CA_%s=%s changed the config; old names must be ignored", suffix, value)

			setEnv("VX_CADNO_"+suffix, value)
			Expect(applyServerEnv(cfg)).To(Succeed())
			Expect(*cfg).NotTo(Equal(serverConfig{}), "VX_CADNO_%s=%s did not change the config, so the first half asserted nothing", suffix, value)
		},
		Entry("ENCRYPT_CA_KEY, which would otherwise leave the CA key unencrypted", "ENCRYPT_CA_KEY", "true"),
		Entry("CADIR", "CADIR", "/some/dir"),
		Entry("STORAGE_BACKEND", "STORAGE_BACKEND", "postgres"),
		Entry("SQL_DSN", "SQL_DSN", "postgres://ca@db/ca"),
		Entry("CLIENT_REVOCATION_POLICY", "CLIENT_REVOCATION_POLICY", "skip"),
	)
})

// serverEnvBinding is one variable applyServerEnv reads: a sample value to set
// it to, the field it must land in, and what that field must hold afterwards.
type serverEnvBinding struct {
	name  string
	value string
	// field returns a pointer to the field the variable binds.
	field func(*serverConfig) any
	want  any
}

// serverEnvBindings is every variable applyServerEnv reads, one entry each, in
// the order it reads them. The names are literals, but they cannot drift on
// their own: "the server's environment variables" in envbinding_test.go
// requires them to be exactly the names applyServerEnv reads and the docs
// tables list, so a rename on either side without the other fails there.
//
// Each sample value differs from the field's default, and the spec checks
// that, because an entry whose value is the default passes with the variable
// unread. Neighbours that a transposition could swap get distinct values, so
// the swap fails on both of them. Credential samples say they are fake; the
// spec's failure output prints the config, so a realistic one would read like
// a leak in a CI log.
func serverEnvBindings() []serverEnvBinding {
	return []serverEnvBinding{
		{"VX_CADNO_CADIR", "/some/dir", func(c *serverConfig) any { return &c.CADir }, "/some/dir"},
		{"VX_CADNO_AUTOSIGN_CONFIG", "true", func(c *serverConfig) any { return &c.AutosignConfig }, "true"},
		{"VX_CADNO_HOST", "1.2.3.4", func(c *serverConfig) any { return &c.Host }, "1.2.3.4"},
		{"VX_CADNO_PORT", "9999", func(c *serverConfig) any { return &c.Port }, 9999},
		{"VX_CADNO_HOSTNAME", "puppet.test", func(c *serverConfig) any { return &c.Hostname }, "puppet.test"},
		{"VX_CADNO_VERBOSITY", "2", func(c *serverConfig) any { return &c.Verbosity }, 2},
		{"VX_CADNO_LOGFILE", "/var/log/puppet.log", func(c *serverConfig) any { return &c.LogFile }, "/var/log/puppet.log"},
		{"VX_CADNO_TLS_CERT", "/etc/tls/cert.pem", func(c *serverConfig) any { return &c.TLSCert }, "/etc/tls/cert.pem"},
		{"VX_CADNO_TLS_KEY", "/etc/tls/key.pem", func(c *serverConfig) any { return &c.TLSKey }, "/etc/tls/key.pem"},
		{"VX_CADNO_CRL_CHAIN_FILE", "/etc/tls/chain.crl", func(c *serverConfig) any { return &c.CRLChain.File }, "/etc/tls/chain.crl"},
		{"VX_CADNO_CRL_CHAIN_REFRESH_INTERVAL_SEC", "600", func(c *serverConfig) any { return &c.CRLChain.RefreshIntervalSec }, 600},
		{"VX_CADNO_CRL_CHAIN_URLS", "https://a.test/r.crl, file:///b.crl", func(c *serverConfig) any { return &c.CRLChain.URLs }, []string{"https://a.test/r.crl", "file:///b.crl"}},
		{"VX_CADNO_CRL_CHAIN_FETCH_TIMEOUT_SEC", "45", func(c *serverConfig) any { return &c.CRLChain.FetchTimeoutSec }, 45},
		{"VX_CADNO_PUPPET_SERVER", "puppet-master", func(c *serverConfig) any { return &c.PuppetServer }, "puppet-master"},
		{"VX_CADNO_PUPPET_SERVER_FILE", "/etc/vx-cadno/servers.txt", func(c *serverConfig) any { return &c.PuppetServerFile }, "/etc/vx-cadno/servers.txt"},
		{"VX_CADNO_NO_PP_CLI_AUTH", "true", func(c *serverConfig) any { return &c.NoPpCliAuth }, true},
		{"VX_CADNO_NO_TLS_REQUIRED", "true", func(c *serverConfig) any { return &c.NoTLSRequired }, true},
		{"VX_CADNO_CLIENT_REVOCATION_POLICY", "check", func(c *serverConfig) any { return &c.ClientRevocationPolicy }, "check"},
		{"VX_CADNO_CLIENT_CRL_REFRESH_INTERVAL_SEC", "300", func(c *serverConfig) any { return &c.ClientCRLRefreshIntervalSec }, 300},
		{"VX_CADNO_ALLOW_PUBLIC_STATUS", "true", func(c *serverConfig) any { return &c.AllowPublicStatus }, true},
		{"VX_CADNO_OCSP_URL", "http://ocsp.example.com", func(c *serverConfig) any { return &c.OCSPUrl }, "http://ocsp.example.com"},
		{"VX_CADNO_CRL_URL", "http://crl.example.com", func(c *serverConfig) any { return &c.CRLUrl }, "http://crl.example.com"},
		{"VX_CADNO_METRICS_LISTEN", "127.0.0.1:9090", func(c *serverConfig) any { return &c.MetricsListen }, "127.0.0.1:9090"},
		{"VX_CADNO_SHUTDOWN_TIMEOUT_SEC", "45", func(c *serverConfig) any { return &c.ShutdownTimeoutSec }, 45},
		// Distinct values for the two reservations: they are adjacent
		// same-typed fields with near-identical names, so a transposition would
		// leave both "working" and silently make the documented remedy for a
		// large fleet raise the launcher's share instead of the signer's.
		{"VX_CADNO_MEMORY_RESERVE_LAUNCHER", "16MiB", func(c *serverConfig) any { return &c.MemoryReserveLauncher }, "16MiB"},
		{"VX_CADNO_MEMORY_RESERVE_SIGNER", "64MiB", func(c *serverConfig) any { return &c.MemoryReserveSigner }, "64MiB"},
		{"VX_CADNO_MEMORY_BUDGET_PERCENT", "75", func(c *serverConfig) any { return &c.MemoryBudgetPercent }, 75},
		{"VX_CADNO_CA_KEY_ALGO", "ecdsa", func(c *serverConfig) any { return &c.CAKeyAlgo }, "ecdsa"},
		{"VX_CADNO_CA_KEY_SIZE", "384", func(c *serverConfig) any { return &c.CAKeySize }, 384},
		{"VX_CADNO_LEAF_KEY_ALGO", "rsa", func(c *serverConfig) any { return &c.LeafKeyAlgo }, "rsa"},
		{"VX_CADNO_LEAF_KEY_SIZE", "3072", func(c *serverConfig) any { return &c.LeafKeySize }, 3072},
		{"VX_CADNO_CA_SUBJECT_ORG", "Example Org", func(c *serverConfig) any { return &c.CASubjectOrg }, "Example Org"},
		{"VX_CADNO_CA_SUBJECT_OU", "IT", func(c *serverConfig) any { return &c.CASubjectOU }, "IT"},
		{"VX_CADNO_CA_SUBJECT_COUNTRY", "US", func(c *serverConfig) any { return &c.CASubjectCountry }, "US"},
		{"VX_CADNO_CA_SUBJECT_LOCALITY", "Springfield", func(c *serverConfig) any { return &c.CASubjectLocality }, "Springfield"},
		{"VX_CADNO_CA_SUBJECT_PROVINCE", "IL", func(c *serverConfig) any { return &c.CASubjectProvince }, "IL"},
		{"VX_CADNO_CA_PATH_LENGTH", "1", func(c *serverConfig) any { return &c.CAPathLength }, 1},
		{"VX_CADNO_CA_VALIDITY_DAYS", "3650", func(c *serverConfig) any { return &c.CAValidityDays }, 3650},
		{"VX_CADNO_LEAF_VALIDITY_DAYS", "1825", func(c *serverConfig) any { return &c.LeafValidityDays }, 1825},
		{"VX_CADNO_CRL_VALIDITY_DAYS", "7", func(c *serverConfig) any { return &c.CRLValidityDays }, 7},
		{"VX_CADNO_DISABLE_CRL_REFRESH", "true", func(c *serverConfig) any { return &c.DisableCRLRefresh }, true},
		{"VX_CADNO_CRL_REFRESH_INTERVAL_SEC", "900", func(c *serverConfig) any { return &c.CRLRefreshIntervalSec }, 900},
		{"VX_CADNO_CRL_REFRESH_BEFORE_SEC", "86400", func(c *serverConfig) any { return &c.CRLRefreshBeforeSec }, 86400},
		{"VX_CADNO_CRL_SYNC_INTERVAL_SEC", "15", func(c *serverConfig) any { return &c.CRLSyncIntervalSec }, 15},
		{"VX_CADNO_OCSP_INDEX_SYNC_INTERVAL_SEC", "300", func(c *serverConfig) any { return &c.OCSPIndexSyncIntervalSec }, 300},
		{"VX_CADNO_ENABLE_OCSP", "true", func(c *serverConfig) any { return &c.EnableOCSP }, true},
		{"VX_CADNO_INVENTORY_VERIFY_INTERVAL_SEC", "45", func(c *serverConfig) any { return &c.InventoryVerifyIntervalSec }, 45},
		{"VX_CADNO_OCSP_RATE_LIMIT", "17", func(c *serverConfig) any { return &c.OCSPRateLimit }, 17},
		{"VX_CADNO_RATE_LIMIT_IPV6_PREFIX_LENGTH", "56", func(c *serverConfig) any { return &c.RateLimitIPv6PrefixLength }, 56},
		{"VX_CADNO_ENABLE_EXPIRED_CERT_CLEANUP", "true", func(c *serverConfig) any { return &c.EnableExpiredCertCleanup }, true},
		{"VX_CADNO_EXPIRED_CERT_RETENTION_SEC", "2592000", func(c *serverConfig) any { return &c.ExpiredCertRetentionSec }, 2592000},
		{"VX_CADNO_EXPIRED_CERT_CLEANUP_INTERVAL_SEC", "3600", func(c *serverConfig) any { return &c.ExpiredCertCleanupIntervalSec }, 3600},
		{"VX_CADNO_CSR_RATE_LIMIT", "20", func(c *serverConfig) any { return &c.CSRRateLimit }, 20},
		{"VX_CADNO_SIGNING_CONCURRENCY", "4", func(c *serverConfig) any { return &c.CASigningConcurrency }, 4},
		{"VX_CADNO_ENCRYPT_CA_KEY", "true", func(c *serverConfig) any { return &c.EncryptCAKey }, true},
		// true is the distinguishing value for these: false is the default, so
		// an entry asserting false would pass with the variable unread.
		{"VX_CADNO_INSECURE_ALLOW_WORLD_READABLE_KEYS", "true", func(c *serverConfig) any { return &c.InsecureAllowWorldReadableKeys }, true},
		{"VX_CADNO_INSECURE_ALLOW_UNSAFE_AUTOSIGN_PATH", "true", func(c *serverConfig) any { return &c.InsecureAllowUnsafeAutosignPath }, true},
		{"VX_CADNO_INSECURE_ALLOW_PLAIN_HTTP_GENERATE", "true", func(c *serverConfig) any { return &c.InsecureAllowPlainHTTPGenerate }, true},
		// And false for this one, which defaults to true.
		{"VX_CADNO_PROMOTE_CN_TO_SAN", "false", func(c *serverConfig) any { return &c.PromoteCNToSAN }, false},
		{"VX_CADNO_ALLOW_SUBJECT_ALT_NAMES", "true", func(c *serverConfig) any { return &c.AllowSubjectAltNames }, true},
		{"VX_CADNO_ALLOW_DUPLICATE_CERTS", "true", func(c *serverConfig) any { return &c.AllowDuplicateCerts }, true},
		{"VX_CADNO_PUPPET_DATETIME_FORMAT", "true", func(c *serverConfig) any { return &c.PuppetDateTimeFormat }, true},
		{"VX_CADNO_SERIAL_NUMBER_FORMAT", "hex", func(c *serverConfig) any { return &c.SerialNumberFormat }, "hex"},
		{"VX_CADNO_STATUS_FINGERPRINT_ALGORITHMS", "SHA1, sha512,", func(c *serverConfig) any { return &c.StatusFingerprintAlgorithms }, []string{"SHA1", "sha512"}},
		// Defaults to true, so false is the value that tells.
		{"VX_CADNO_REVOKE_ON_AUTO_RENEW", "false", func(c *serverConfig) any { return &c.RevokeOnAutoRenew }, false},
		// Distinct values, because these two are adjacent ints with adjacent
		// names: swapping the destinations would turn a 12-hour overlap window
		// into a 12-hour sweep interval on a 90-second delay, and both would
		// still "work".
		{"VX_CADNO_SUPERSEDED_CERT_REVOKE_AFTER_SEC", "43200", func(c *serverConfig) any { return &c.SupersededCertRevokeAfterSec }, 43200},
		{"VX_CADNO_SUPERSEDED_CERT_SWEEP_INTERVAL_SEC", "90", func(c *serverConfig) any { return &c.SupersededCertSweepIntervalSec }, 90},
		{"VX_CADNO_LEAF_BACKDATE_SEC", "120", func(c *serverConfig) any { return &c.LeafBackdateSec }, 120},
		{"VX_CADNO_MANAGED_CERT_INTERVAL_SEC", "1800", func(c *serverConfig) any { return &c.ManagedCertIntervalSec }, 1800},
		{"VX_CADNO_KEY_PASSPHRASE_FILE", "/creds/passphrase", func(c *serverConfig) any { return &c.CAKeyPassphraseFile }, "/creds/passphrase"},
		{"VX_CADNO_STORAGE_BACKEND", "postgres", func(c *serverConfig) any { return &c.StorageBackend }, "postgres"},
		// The list variables also pin splitAndTrim: spaces after the commas
		// are trimmed and the empty element is dropped.
		{"VX_CADNO_ETCD_ENDPOINTS", "https://etcd-1:2379, https://etcd-2:2379,", func(c *serverConfig) any { return &c.EtcdEndpoints }, []string{"https://etcd-1:2379", "https://etcd-2:2379"}},
		{"VX_CADNO_ETCD_KEY_PREFIX", "/ca-etcd/", func(c *serverConfig) any { return &c.EtcdKeyPrefix }, "/ca-etcd/"},
		{"VX_CADNO_ETCD_USERNAME", "etcd-user", func(c *serverConfig) any { return &c.EtcdUsername }, "etcd-user"},
		{"VX_CADNO_ETCD_PASSWORD", "fake-etcd-password", func(c *serverConfig) any { return &c.EtcdPassword }, "fake-etcd-password"},
		{"VX_CADNO_ETCD_DIAL_TIMEOUT_SEC", "11", func(c *serverConfig) any { return &c.EtcdDialTimeoutSec }, 11},
		{"VX_CADNO_ETCD_REQUEST_TIMEOUT_SEC", "12", func(c *serverConfig) any { return &c.EtcdRequestTimeoutSec }, 12},
		// The three TLS files of each client get distinct values, so a CA
		// bundle and a client key swapped between fields fails.
		{"VX_CADNO_ETCD_TLS_CA_FILE", "/tls/etcd-ca.pem", func(c *serverConfig) any { return &c.EtcdTLSCAFile }, "/tls/etcd-ca.pem"},
		{"VX_CADNO_ETCD_TLS_CERT_FILE", "/tls/etcd-cert.pem", func(c *serverConfig) any { return &c.EtcdTLSCertFile }, "/tls/etcd-cert.pem"},
		{"VX_CADNO_ETCD_TLS_KEY_FILE", "/tls/etcd-key.pem", func(c *serverConfig) any { return &c.EtcdTLSKeyFile }, "/tls/etcd-key.pem"},
		{"VX_CADNO_REDIS_ADDRS", "redis-1:6379, redis-2:6379", func(c *serverConfig) any { return &c.RedisAddrs }, []string{"redis-1:6379", "redis-2:6379"}},
		{"VX_CADNO_REDIS_SENTINEL_MASTER_NAME", "ca-primary", func(c *serverConfig) any { return &c.RedisSentinelMasterName }, "ca-primary"},
		{"VX_CADNO_REDIS_SENTINEL_ADDRS", "sentinel-1:26379, sentinel-2:26379", func(c *serverConfig) any { return &c.RedisSentinelAddrs }, []string{"sentinel-1:26379", "sentinel-2:26379"}},
		{"VX_CADNO_REDIS_SENTINEL_USERNAME", "sentinel-user", func(c *serverConfig) any { return &c.RedisSentinelUsername }, "sentinel-user"},
		{"VX_CADNO_REDIS_SENTINEL_PASSWORD", "fake-sentinel-password", func(c *serverConfig) any { return &c.RedisSentinelPassword }, "fake-sentinel-password"},
		{"VX_CADNO_REDIS_DB", "3", func(c *serverConfig) any { return &c.RedisDB }, 3},
		{"VX_CADNO_REDIS_USERNAME", "redis-user", func(c *serverConfig) any { return &c.RedisUsername }, "redis-user"},
		{"VX_CADNO_REDIS_PASSWORD", "fake-redis-password", func(c *serverConfig) any { return &c.RedisPassword }, "fake-redis-password"},
		{"VX_CADNO_REDIS_KEY_PREFIX", "ca-redis:", func(c *serverConfig) any { return &c.RedisKeyPrefix }, "ca-redis:"},
		{"VX_CADNO_REDIS_DIAL_TIMEOUT_SEC", "13", func(c *serverConfig) any { return &c.RedisDialTimeoutSec }, 13},
		{"VX_CADNO_REDIS_REQUEST_TIMEOUT_SEC", "14", func(c *serverConfig) any { return &c.RedisRequestTimeoutSec }, 14},
		{"VX_CADNO_REDIS_LOCK_TTL_SEC", "15", func(c *serverConfig) any { return &c.RedisLockTTLSec }, 15},
		{"VX_CADNO_REDIS_TLS_CA_FILE", "/tls/redis-ca.pem", func(c *serverConfig) any { return &c.RedisTLSCAFile }, "/tls/redis-ca.pem"},
		{"VX_CADNO_REDIS_TLS_CERT_FILE", "/tls/redis-cert.pem", func(c *serverConfig) any { return &c.RedisTLSCertFile }, "/tls/redis-cert.pem"},
		{"VX_CADNO_REDIS_TLS_KEY_FILE", "/tls/redis-key.pem", func(c *serverConfig) any { return &c.RedisTLSKeyFile }, "/tls/redis-key.pem"},
		{"VX_CADNO_SQL_DSN", "postgres://ca:fake-sql-password@db.invalid/ca", func(c *serverConfig) any { return &c.SQLDSN }, "postgres://ca:fake-sql-password@db.invalid/ca"},
		{"VX_CADNO_SQL_DSN_FILE", "/creds/sql-dsn", func(c *serverConfig) any { return &c.SQLDSNFile }, "/creds/sql-dsn"},
		{"VX_CADNO_SQL_REQUEST_TIMEOUT_SEC", "16", func(c *serverConfig) any { return &c.SQLRequestTimeoutSec }, 16},
		{"VX_CADNO_SQL_MIGRATION_TIMEOUT_SEC", "17", func(c *serverConfig) any { return &c.SQLMigrationTimeoutSec }, 17},
		// Distinct for the transposition reason above: idle above open is a
		// pool that never keeps what it opens.
		{"VX_CADNO_SQL_MAX_OPEN_CONNS", "18", func(c *serverConfig) any { return &c.SQLMaxOpenConns }, 18},
		{"VX_CADNO_SQL_MAX_IDLE_CONNS", "9", func(c *serverConfig) any { return &c.SQLMaxIdleConns }, 9},
		{"VX_CADNO_SQL_TLS_CA_FILE", "/tls/sql-ca.pem", func(c *serverConfig) any { return &c.SQLTLSCAFile }, "/tls/sql-ca.pem"},
		{"VX_CADNO_SQL_TLS_CERT_FILE", "/tls/sql-cert.pem", func(c *serverConfig) any { return &c.SQLTLSCertFile }, "/tls/sql-cert.pem"},
		{"VX_CADNO_SQL_TLS_KEY_FILE", "/tls/sql-key.pem", func(c *serverConfig) any { return &c.SQLTLSKeyFile }, "/tls/sql-key.pem"},
		{"VX_CADNO_CA_CERT_FILE", "/ca/ca_crt.pem", func(c *serverConfig) any { return &c.CACertFile }, "/ca/ca_crt.pem"},
		{"VX_CADNO_CA_KEY_FILE", "/ca/ca_key.pem", func(c *serverConfig) any { return &c.CAKeyFile }, "/ca/ca_key.pem"},
		// CA key provider selection and OpenBao settings. Distinct values
		// throughout, so a wrong target (role-id <-> secret-id, or tls_cert <->
		// tls_key, both security-relevant) fails rather than passing silently.
		{"VX_CADNO_CA_KEY_PROVIDER", "openbao", func(c *serverConfig) any { return &c.CAKeyProvider }, "openbao"},
		{"VX_CADNO_OPENBAO_ADDR", "https://bao:8200", func(c *serverConfig) any { return &c.OpenBao.Addr }, "https://bao:8200"},
		{"VX_CADNO_OPENBAO_TRANSIT_MOUNT", "transit-x", func(c *serverConfig) any { return &c.OpenBao.TransitMount }, "transit-x"},
		{"VX_CADNO_OPENBAO_KEY_NAME", "ca-key", func(c *serverConfig) any { return &c.OpenBao.KeyName }, "ca-key"},
		{"VX_CADNO_OPENBAO_TLS_CA_FILE", "/tls/ca.pem", func(c *serverConfig) any { return &c.OpenBao.TLSCAFile }, "/tls/ca.pem"},
		{"VX_CADNO_OPENBAO_TLS_CERT_FILE", "/tls/cert.pem", func(c *serverConfig) any { return &c.OpenBao.TLSCertFile }, "/tls/cert.pem"},
		{"VX_CADNO_OPENBAO_TLS_KEY_FILE", "/tls/key.pem", func(c *serverConfig) any { return &c.OpenBao.TLSKeyFile }, "/tls/key.pem"},
		{"VX_CADNO_OPENBAO_AUTH_METHOD", "kubernetes", func(c *serverConfig) any { return &c.OpenBao.AuthMethod }, "kubernetes"},
		{"VX_CADNO_OPENBAO_APPROLE_MOUNT", "approle-x", func(c *serverConfig) any { return &c.OpenBao.AppRoleMount }, "approle-x"},
		{"VX_CADNO_OPENBAO_APPROLE_ROLE_ID", "role-id-val", func(c *serverConfig) any { return &c.OpenBao.AppRoleRoleID }, "role-id-val"},
		{"VX_CADNO_OPENBAO_APPROLE_ROLE_ID_FILE", "/creds/role-id", func(c *serverConfig) any { return &c.OpenBao.AppRoleRoleIDFile }, "/creds/role-id"},
		{"VX_CADNO_OPENBAO_APPROLE_SECRET_ID_FILE", "/creds/secret-id", func(c *serverConfig) any { return &c.OpenBao.AppRoleSecretIDFile }, "/creds/secret-id"},
		{"VX_CADNO_OPENBAO_TOKEN_FILE", "/creds/token", func(c *serverConfig) any { return &c.OpenBao.TokenFile }, "/creds/token"},
		{"VX_CADNO_OPENBAO_KUBERNETES_MOUNT", "k8s-x", func(c *serverConfig) any { return &c.OpenBao.KubernetesMount }, "k8s-x"},
		{"VX_CADNO_OPENBAO_KUBERNETES_ROLE", "k8s-role", func(c *serverConfig) any { return &c.OpenBao.KubernetesRole }, "k8s-role"},
		{"VX_CADNO_OPENBAO_KUBERNETES_JWT_FILE", "/creds/sa.jwt", func(c *serverConfig) any { return &c.OpenBao.KubernetesJWTFile }, "/creds/sa.jwt"},
	}
}

// serverEnvBindingEntries is one table entry per binding, named for its
// variable.
func serverEnvBindingEntries() []TableEntry {
	var entries []TableEntry
	for _, b := range serverEnvBindings() {
		entries = append(entries, Entry(b.name, b))
	}
	return entries
}

var _ = Describe("applyServerEnv each variable", func() {
	// Through loadServerConfig, the path the server takes, and against its
	// defaults rather than a zero config, so a sample value that happens to
	// be a default is caught. The assertion is on the whole config: the
	// variable must land in its own field and change nothing else.
	DescribeTable("binds the variable to its field, and only that field",
		func(b serverEnvBinding) {
			clearServerEnv()
			want, err := loadServerConfig("")
			Expect(err).NotTo(HaveOccurred())
			field := reflect.ValueOf(b.field(want)).Elem()
			Expect(reflect.TypeOf(b.want)).To(Equal(field.Type()), "%s: want is not of the field's type", b.name)
			Expect(field.Interface()).NotTo(Equal(b.want),
				"%s's sample value is the field's default, so this entry would pass with the variable unread", b.name)
			field.Set(reflect.ValueOf(b.want))

			GinkgoT().Setenv(b.name, b.value)
			got, err := loadServerConfig("")
			Expect(err).NotTo(HaveOccurred())
			Expect(*got).To(Equal(*want), "%s did not set exactly its own field", b.name)
		},
		serverEnvBindingEntries(),
	)

	// A spelling of true the entries above do not use.
	DescribeTable("applies the variable to the config",
		func(envKey, envVal string, check func(*serverConfig) bool, desc string) {
			clearServerEnv()
			setEnv(envKey, envVal)
			cfg := &serverConfig{}
			Expect(applyServerEnv(cfg)).To(Succeed())
			Expect(check(cfg)).To(BeTrue(), "%s not applied from %s=%s", desc, envKey, envVal)
		},
		Entry("NO_TLS_REQUIRED_1", "VX_CADNO_NO_TLS_REQUIRED", "1",
			func(c *serverConfig) bool { return c.NoTLSRequired }, "NoTLSRequired=1"),
	)

	// A value that does not parse refuses startup, naming the variable. It
	// used to be dropped without a word, which for VX_CADNO_ENCRYPT_CA_KEY
	// meant a CA meant to encrypt its key bootstrapping with a plaintext one
	// (#436). ParseBool does not accept "on", "yes" or "enabled", though YAML
	// does, so each is exactly the mistake an operator makes.
	DescribeTable("refuses an encrypt_ca_key value that is not a boolean",
		func(value string) {
			clearServerEnv()
			setEnv("VX_CADNO_ENCRYPT_CA_KEY", value)

			cfg, err := loadServerConfig("")
			Expect(err).To(MatchError(And(
				ContainSubstring("VX_CADNO_ENCRYPT_CA_KEY"),
				ContainSubstring("%q", value),
				ContainSubstring("not a boolean"),
				ContainSubstring("set it to true or false"))))
			Expect(cfg).To(BeNil(), "a refused configuration must not be returned for use")
		},
		Entry("enabled", "enabled"),
		Entry("on", "on"),
		Entry("yes", "yes"),
	)

	It("refuses an integer value that is not a number, naming the variable", func() {
		clearServerEnv()
		// 0s reads as "revoke immediately" to a person and as nothing to
		// Atoi; dropped, it would leave the default 24h overlap window open.
		setEnv("VX_CADNO_SUPERSEDED_CERT_REVOKE_AFTER_SEC", "0s")

		_, err := loadServerConfig("")
		Expect(err).To(MatchError(And(
			ContainSubstring("VX_CADNO_SUPERSEDED_CERT_REVOKE_AFTER_SEC"),
			ContainSubstring(`"0s"`),
			ContainSubstring("not an integer"))))
	})

	// The range gates were carried over unchanged when every binding moved
	// onto config.EnvInt, and each binding names its own. One entry per gate
	// at the value that tells it from the others: 0, which Positive drops and
	// NonNegative applies, and a negative, which only a nil gate applies.
	DescribeTable("keeps each binding's range gate",
		func(envKey, envVal string, field func(*serverConfig) *int, want int) {
			clearServerEnv()
			setEnv(envKey, envVal)
			cfg := &serverConfig{}
			*field(cfg) = 5
			Expect(applyServerEnv(cfg)).To(Succeed())
			Expect(*field(cfg)).To(Equal(want))
		},
		Entry("REDIS_DB applies 0 (NonNegative)", "VX_CADNO_REDIS_DB", "0",
			func(c *serverConfig) *int { return &c.RedisDB }, 0),
		Entry("REDIS_DB ignores -1 (NonNegative)", "VX_CADNO_REDIS_DB", "-1",
			func(c *serverConfig) *int { return &c.RedisDB }, 5),
		Entry("SQL_MAX_OPEN_CONNS ignores 0 (Positive)", "VX_CADNO_SQL_MAX_OPEN_CONNS", "0",
			func(c *serverConfig) *int { return &c.SQLMaxOpenConns }, 5),
		Entry("SUPERSEDED_CERT_REVOKE_AFTER_SEC applies 0 (no gate)", "VX_CADNO_SUPERSEDED_CERT_REVOKE_AFTER_SEC", "0",
			func(c *serverConfig) *int { return &c.SupersededCertRevokeAfterSec }, 0),
		Entry("LEAF_BACKDATE_SEC applies -1 (no gate)", "VX_CADNO_LEAF_BACKDATE_SEC", "-1",
			func(c *serverConfig) *int { return &c.LeafBackdateSec }, -1),
		// 0 is a leaf-only CA and -1 an unconstrained one, so a gate that
		// dropped either would quietly change what the CA may sign.
		Entry("CA_PATH_LENGTH applies 0 (no gate)", "VX_CADNO_CA_PATH_LENGTH", "0",
			func(c *serverConfig) *int { return &c.CAPathLength }, 0),
		Entry("CA_PATH_LENGTH applies -1 (no gate)", "VX_CADNO_CA_PATH_LENGTH", "-1",
			func(c *serverConfig) *int { return &c.CAPathLength }, -1),
	)

	It("reports every malformed variable, not only the first", func() {
		clearServerEnv()
		setEnv("VX_CADNO_PORT", "not-a-number")
		setEnv("VX_CADNO_NO_TLS_REQUIRED", "maybe")
		setEnv("VX_CADNO_CA_VALIDITY_DAYS", "bad")

		err := applyServerEnv(&serverConfig{})
		Expect(err).To(MatchError(And(
			ContainSubstring("VX_CADNO_PORT"),
			ContainSubstring("VX_CADNO_NO_TLS_REQUIRED"),
			ContainSubstring("VX_CADNO_CA_VALIDITY_DAYS"))))
	})

	DescribeTable("still accepts the spellings strconv.ParseBool does",
		func(value string) {
			clearServerEnv()
			setEnv("VX_CADNO_ENCRYPT_CA_KEY", value)
			cfg := &serverConfig{}
			Expect(applyServerEnv(cfg)).To(Succeed())
			Expect(cfg.EncryptCAKey).To(BeTrue())
		},
		Entry("1", "1"), Entry("t", "t"), Entry("T", "T"),
		Entry("TRUE", "TRUE"), Entry("true", "true"), Entry("True", "True"),
	)

	// A zero or negative value for VX_CADNO_CA_VALIDITY_DAYS and
	// VX_CADNO_LEAF_VALIDITY_DAYS is silently ignored (only positive values are
	// applied).
	It("ignores zero or negative validity-day values", func() {
		clearServerEnv()
		setEnv("VX_CADNO_CA_VALIDITY_DAYS", "0")
		setEnv("VX_CADNO_LEAF_VALIDITY_DAYS", "-5")

		cfg := &serverConfig{}
		Expect(applyServerEnv(cfg)).To(Succeed())

		Expect(cfg.CAValidityDays).To(Equal(0), "CAValidityDays should stay 0 when env is 0, got %d", cfg.CAValidityDays)
		Expect(cfg.LeafValidityDays).To(Equal(0), "LeafValidityDays should stay 0 when env is negative, got %d", cfg.LeafValidityDays)
	})
})

// --- loadPuppetServerFile ---

var _ = Describe("loadPuppetServerFile", func() {
	It("returns a nil slice for an empty path", func() {
		cns, err := loadPuppetServerFile("")
		Expect(err).NotTo(HaveOccurred(), "unexpected error")
		Expect(cns).To(BeNil(), "expected nil slice for empty path, got %v", cns)
	})

	It("errors on a missing file", func() {
		_, err := loadPuppetServerFile("/nonexistent/path/servers.txt")
		Expect(err).To(HaveOccurred(), "expected error for missing file, got nil")
	})

	It("parses server CNs, skipping blanks and comments", func() {
		content := `
# primary puppet server
puppet.example.com

# compile masters
compile-01.example.com
compile-02.example.com

`
		dir := GinkgoT().TempDir()
		path := filepath.Join(dir, "servers.txt")
		Expect(os.WriteFile(path, []byte(content), 0644)).To(Succeed())

		cns, err := loadPuppetServerFile(path)
		Expect(err).NotTo(HaveOccurred(), "unexpected error")

		want := []string{"puppet.example.com", "compile-01.example.com", "compile-02.example.com"}
		Expect(cns).To(HaveLen(len(want)), "got %d CNs, want %d: %v", len(cns), len(want), cns)
		for i, cn := range cns {
			Expect(cn).To(Equal(want[i]), "cns[%d] = %q; want %q", i, cn, want[i])
		}
	})

	It("ignores comment-only and blank lines", func() {
		content := "# comment\n\n  \n# another comment\npuppet.example.com\n"
		dir := GinkgoT().TempDir()
		path := filepath.Join(dir, "servers.txt")
		Expect(os.WriteFile(path, []byte(content), 0644)).To(Succeed())

		cns, err := loadPuppetServerFile(path)
		Expect(err).NotTo(HaveOccurred(), "unexpected error")
		Expect(cns).To(Equal([]string{"puppet.example.com"}), "got %v; want [puppet.example.com]", cns)
	})

	It("strips inline comments", func() {
		content := "puppet.example.com # primary\ncompile-01.example.com # compile master\n"
		dir := GinkgoT().TempDir()
		path := filepath.Join(dir, "servers.txt")
		Expect(os.WriteFile(path, []byte(content), 0644)).To(Succeed())

		cns, err := loadPuppetServerFile(path)
		Expect(err).NotTo(HaveOccurred(), "unexpected error")
		want := []string{"puppet.example.com", "compile-01.example.com"}
		Expect(cns).To(HaveLen(len(want)), "got %v; want %v", cns, want)
		for i, cn := range cns {
			Expect(cn).To(Equal(want[i]), "cns[%d] = %q; want %q", i, cn, want[i])
		}
	})

	It("returns an empty slice for a comment-only file", func() {
		dir := GinkgoT().TempDir()
		path := filepath.Join(dir, "empty.txt")
		Expect(os.WriteFile(path, []byte("# just a comment\n\n"), 0644)).To(Succeed())

		cns, err := loadPuppetServerFile(path)
		Expect(err).NotTo(HaveOccurred(), "unexpected error")
		Expect(cns).To(BeEmpty(), "expected empty slice for comment-only file, got %v", cns)
	})
})

var _ = Describe("crlChainRefreshInterval", func() {
	// The interval the crl-chain-refresh job actually runs on. Setting the
	// field directly would prove nothing about the two names an operator uses:
	// a typo in the yaml tag or the env key leaves the job silently on the 1h
	// default, and a guard that let a non-positive value through would reach
	// time.NewTicker, which panics.
	It("returns the default when unset", func() {
		clearServerEnv()
		cfg, err := loadServerConfig("")
		Expect(err).NotTo(HaveOccurred(), "unexpected error")
		Expect(cfg.crlChainRefreshInterval()).To(Equal(defaultCRLChainRefreshInterval),
			"crlChainRefreshInterval() = %v; want default %v",
			cfg.crlChainRefreshInterval(), defaultCRLChainRefreshInterval)
	})

	It("is read from the config file", func() {
		clearServerEnv()
		cfg, err := loadServerConfig(writeTempConfig("crl_chain:\n  refresh_interval_sec: 300\n"))
		Expect(err).NotTo(HaveOccurred(), "unexpected error")
		Expect(cfg.crlChainRefreshInterval()).To(Equal(5*time.Minute),
			"crlChainRefreshInterval() = %v; want %v", cfg.crlChainRefreshInterval(), 5*time.Minute)
	})

	It("treats 0 from the environment as the default", func() {
		clearServerEnv()
		setEnv("VX_CADNO_CRL_CHAIN_REFRESH_INTERVAL_SEC", "0")
		cfg, err := loadServerConfig("")
		Expect(err).NotTo(HaveOccurred(), "unexpected error")
		Expect(cfg.crlChainRefreshInterval()).To(Equal(defaultCRLChainRefreshInterval))
	})

	// Refused rather than defaulted. The guard is load-bearing: a negative
	// interval, or one large enough to wrap when multiplied into a Duration,
	// reaches the job's timer as a non-positive wait -- a panic in the file
	// job's ticker, a tight loop of fetches in the URL job.
	DescribeTable("refuses an interval out of range, from the file and from the environment",
		func(fromEnv bool, v string) {
			clearServerEnv()
			path := ""
			if fromEnv {
				setEnv("VX_CADNO_CRL_CHAIN_REFRESH_INTERVAL_SEC", v)
			} else {
				path = writeTempConfig("crl_chain:\n  refresh_interval_sec: " + v + "\n")
			}
			_, err := loadServerConfig(path)
			Expect(err).To(MatchError(ContainSubstring("crl_chain.refresh_interval_sec must be between 0")))
		},
		Entry("negative, from the environment", true, "-30"),
		Entry("negative, from the file", false, "-30"),
		Entry("past the ceiling, from the environment", true, "9223372037"),
		Entry("past the ceiling, from the file", false, "2592001"),
	)

	It("honours the env override", func() {
		clearServerEnv()
		setEnv("VX_CADNO_CRL_CHAIN_REFRESH_INTERVAL_SEC", "15")

		cfg, err := loadServerConfig("")
		Expect(err).NotTo(HaveOccurred(), "unexpected error")
		Expect(cfg.crlChainRefreshInterval()).To(Equal(15*time.Second),
			"crlChainRefreshInterval() = %v; want %v", cfg.crlChainRefreshInterval(), 15*time.Second)
	})

	// The two knobs are independent: sharing a resolver by mistake would leave
	// the chain refreshed every minute, or revocations propagating hourly, with
	// nothing else to notice.
	It("is independent of crl_sync_interval_sec", func() {
		clearServerEnv()
		setEnv("VX_CADNO_CRL_SYNC_INTERVAL_SEC", "15")

		cfg, err := loadServerConfig("")
		Expect(err).NotTo(HaveOccurred(), "unexpected error")
		Expect(cfg.crlSyncInterval()).To(Equal(15 * time.Second))
		Expect(cfg.crlChainRefreshInterval()).To(Equal(defaultCRLChainRefreshInterval),
			"crl_sync_interval_sec must not decide how often the chain file is re-read")
	})
})

// --- allow_subject_alt_names wiring ---

// --- insecure_allow_world_readable_keys wiring ---

var _ = Describe("insecure_allow_world_readable_keys wiring", func() {
	// Published on three routes -- flag, YAML key, environment variable -- and
	// only the environment one was exercised. Its failure mode is silent and
	// falls on exactly one person: the operator whose store is world-readable,
	// who reaches for the documented escape hatch precisely because they cannot
	// start the CA without it. A yaml tag typo or a lost Changed() branch leaves
	// them refused again with nothing to say why. The chart offers only the YAML
	// route, since it writes `config:` verbatim.
	BeforeEach(func() { clearServerEnv() })

	It("is false by default", func() {
		cfg, err := loadServerConfig("")
		Expect(err).NotTo(HaveOccurred())
		Expect(cfg.InsecureAllowWorldReadableKeys).To(BeFalse())
	})

	It("is read from the config file", func() {
		path := writeTempConfig("insecure_allow_world_readable_keys: true\n")
		cfg, err := loadServerConfig(path)
		Expect(err).NotTo(HaveOccurred())
		Expect(cfg.InsecureAllowWorldReadableKeys).To(BeTrue())
	})

	It("is read from the environment, which outranks the file", func() {
		path := writeTempConfig("insecure_allow_world_readable_keys: false\n")
		setEnv("VX_CADNO_INSECURE_ALLOW_WORLD_READABLE_KEYS", "true")
		cfg, err := loadServerConfig(path)
		Expect(err).NotTo(HaveOccurred())
		Expect(cfg.InsecureAllowWorldReadableKeys).To(BeTrue())
	})

	// The flag route, as far as it can honestly be driven. Execute is not an
	// option -- the success path of this option is a running server -- and the
	// variable the RunE overlay copies into cfg is local to newRootCmd, so
	// nothing outside can read it.
	//
	// What this pins: the flag exists under its documented name, it is a
	// boolean, and setting it registers as Changed, which is the condition the
	// overlay branch tests.
	//
	// The branch itself is pinned elsewhere now, and this comment used to say it
	// was not. keyperms_test.go's "shouts to the terminal before forking under
	// --daemon" drives the whole command with --insecure-allow-world-readable-keys
	// and asserts the INSECURE notice, which is only reached if the overlay
	// copied the flag into cfg -- so deleting the Changed branch fails there.
	It("registers the flag under its documented name and type", func() {
		path := writeTempConfig("insecure_allow_world_readable_keys: false\n")

		cmd := newRootCmd()
		Expect(cmd.ParseFlags([]string{
			"--config", path,
			"--insecure-allow-world-readable-keys",
		})).To(Succeed(), "parse the flag")

		f := cmd.Flags().Lookup("insecure-allow-world-readable-keys")
		Expect(f).NotTo(BeNil(), "the flag must exist under the documented name")
		Expect(f.Changed).To(BeTrue(), "and register as set, which is what the overlay tests")
		Expect(f.Value.String()).To(Equal("true"))
	})

	// There was a "stays false when the file says false" spec here, removed as
	// a duplicate: "is false by default" already asserts the same field is
	// false after loading a config, and the only difference was whether the key
	// was absent or present-and-false. Neither distinguishes a loader that
	// ignores the file, which is what it claimed to catch -- the environment and
	// flag specs above are what pin precedence.
})

var _ = Describe("insecure_allow_unsafe_autosign_path wiring", func() {
	// The same three routes as insecure_allow_world_readable_keys above, and
	// the same silent failure for the one operator who needs it. The
	// environment route is in the table above; the flag route is driven end to
	// end by autosign_validation_test.go's --daemon spec, which reaches the
	// fork only if the overlay copied the flag into cfg.
	BeforeEach(func() { clearServerEnv() })

	It("is false by default", func() {
		cfg, err := loadServerConfig("")
		Expect(err).NotTo(HaveOccurred())
		Expect(cfg.InsecureAllowUnsafeAutosignPath).To(BeFalse())
	})

	It("is read from the config file", func() {
		cfg, err := loadServerConfig(writeTempConfig("insecure_allow_unsafe_autosign_path: true\n"))
		Expect(err).NotTo(HaveOccurred())
		Expect(cfg.InsecureAllowUnsafeAutosignPath).To(BeTrue())
	})
})

var _ = Describe("insecure_allow_plain_http_generate wiring", func() {
	// The environment route is in the table above, and the flag route is
	// driven end to end by generate_plainhttp_test.go.
	BeforeEach(func() { clearServerEnv() })

	It("is false by default", func() {
		cfg, err := loadServerConfig("")
		Expect(err).NotTo(HaveOccurred())
		Expect(cfg.InsecureAllowPlainHTTPGenerate).To(BeFalse())
	})

	It("is read from the config file", func() {
		cfg, err := loadServerConfig(writeTempConfig("insecure_allow_plain_http_generate: true\n"))
		Expect(err).NotTo(HaveOccurred())
		Expect(cfg.InsecureAllowPlainHTTPGenerate).To(BeTrue())
	})
})

var _ = Describe("enable_ocsp wiring", func() {
	// The environment route is in the table above, and the flag route is
	// driven end to end by ocsp_serve_test.go.
	BeforeEach(func() { clearServerEnv() })

	It("is false by default", func() {
		cfg, err := loadServerConfig("")
		Expect(err).NotTo(HaveOccurred())
		Expect(cfg.EnableOCSP).To(BeFalse())
	})

	It("is read from the config file", func() {
		cfg, err := loadServerConfig(writeTempConfig("enable_ocsp: true\n"))
		Expect(err).NotTo(HaveOccurred())
		Expect(cfg.EnableOCSP).To(BeTrue())
	})
})

var _ = Describe("ocsp_rate_limit wiring", func() {
	BeforeEach(func() { clearServerEnv() })

	It("is the unset sentinel by default", func() {
		cfg, err := loadServerConfig("")
		Expect(err).NotTo(HaveOccurred())
		Expect(cfg.OCSPRateLimit).To(Equal(-1))
	})

	// An explicit 0 must survive loading: it is the off switch, and the
	// sentinel is what takes the default.
	It("reads an explicit zero from the config file", func() {
		cfg, err := loadServerConfig(writeTempConfig("ocsp_rate_limit: 0\n"))
		Expect(err).NotTo(HaveOccurred())
		Expect(cfg.OCSPRateLimit).To(Equal(0))
	})

	// The interval variables beside it drop a non-positive value; this one
	// must not, or the documented way to hand limiting to a proxy would
	// silently leave the default in force.
	It("reads an explicit zero from the environment, and resolves it to off", func() {
		setEnv("VX_CADNO_OCSP_RATE_LIMIT", "0")
		cfg, err := loadServerConfig("")
		Expect(err).NotTo(HaveOccurred())
		Expect(cfg.OCSPRateLimit).To(Equal(0))
		Expect(resolveOCSPRateLimit(cfg.OCSPRateLimit)).To(Equal(0))
	})
})

var _ = Describe("allow_subject_alt_names wiring", func() {
	// File-and-environment only, no CLI flag, and its failure mode is silent in
	// both directions: a value that never reaches ca.AllowSubjectAltNames
	// either strands the operator who turned it on (their agents keep being
	// refused) or leaves the gate off while they believe they configured
	// something, which is the impersonation path #293 exists to close. Nothing
	// in internal/ca can catch that — those specs set the field in Go and never
	// go through config loading at all.
	BeforeEach(func() { clearServerEnv() })

	It("is false by default", func() {
		cfg, err := loadServerConfig("")
		Expect(err).NotTo(HaveOccurred())
		Expect(cfg.AllowSubjectAltNames).To(BeFalse())
	})

	It("is read from the config file", func() {
		path := writeTempConfig("allow_subject_alt_names: true\n")
		cfg, err := loadServerConfig(path)
		Expect(err).NotTo(HaveOccurred())
		Expect(cfg.AllowSubjectAltNames).To(BeTrue())
	})

	It("is read from the environment, which outranks the file", func() {
		path := writeTempConfig("allow_subject_alt_names: false\n")
		setEnv("VX_CADNO_ALLOW_SUBJECT_ALT_NAMES", "true")
		cfg, err := loadServerConfig(path)
		Expect(err).NotTo(HaveOccurred())
		Expect(cfg.AllowSubjectAltNames).To(BeTrue())
	})

	It("reaches the CA, which is the step whose absence is silent", func() {
		cfg, err := loadServerConfig(writeTempConfig("allow_subject_alt_names: true\n"))
		Expect(err).NotTo(HaveOccurred())

		myCA := ca.New(storage.New(GinkgoT().TempDir()), ca.AutosignConfig{Mode: "off"}, "puppet.test")
		Expect(applyCAConfig(myCA, cfg)).To(Succeed())
		Expect(myCA.AllowSubjectAltNames).To(BeTrue())
	})

	It("leaves the CA refusing when the file says false", func() {
		// The direction that matters for the vulnerability: a wiring defect
		// that ignored the file would be invisible above, since true is what
		// every other spec here asserts.
		cfg, err := loadServerConfig(writeTempConfig("allow_subject_alt_names: false\n"))
		Expect(err).NotTo(HaveOccurred())

		myCA := ca.New(storage.New(GinkgoT().TempDir()), ca.AutosignConfig{Mode: "off"}, "puppet.test")
		Expect(applyCAConfig(myCA, cfg)).To(Succeed())
		Expect(myCA.AllowSubjectAltNames).To(BeFalse())
	})
})

// --- allow_duplicate_certs wiring ---

var _ = Describe("allow_duplicate_certs wiring", func() {
	// File-and-environment only, like allow_subject_alt_names, and silent in
	// both directions if it never reaches ca.AllowDuplicateCerts: the specs in
	// internal/ca set the field in Go and never load a config.
	BeforeEach(func() { clearServerEnv() })

	It("is read from the config file", func() {
		cfg, err := loadServerConfig(writeTempConfig("allow_duplicate_certs: true\n"))
		Expect(err).NotTo(HaveOccurred())
		Expect(cfg.AllowDuplicateCerts).To(BeTrue())
	})

	It("is read from the environment, which outranks the file", func() {
		path := writeTempConfig("allow_duplicate_certs: false\n")
		setEnv("VX_CADNO_ALLOW_DUPLICATE_CERTS", "true")
		cfg, err := loadServerConfig(path)
		Expect(err).NotTo(HaveOccurred())
		Expect(cfg.AllowDuplicateCerts).To(BeTrue())
	})

	DescribeTable("reaches the CA",
		func(yaml string, want bool) {
			cfg, err := loadServerConfig(writeTempConfig(yaml))
			Expect(err).NotTo(HaveOccurred())

			myCA := ca.New(storage.New(GinkgoT().TempDir()), ca.AutosignConfig{Mode: "off"}, "puppet.test")
			Expect(applyCAConfig(myCA, cfg)).To(Succeed())
			Expect(myCA.AllowDuplicateCerts).To(Equal(want))
		},
		Entry("when the file says true", "allow_duplicate_certs: true\n", true),
		Entry("when the file says false", "allow_duplicate_certs: false\n", false),
	)

	// Together the two settings sign a CSR for an already-enrolled subject as
	// soon as the policy admits it, which neither setting's own docs make
	// obvious; startup says so.
	DescribeTable("warns at startup only when combined with autosigning",
		func(mode string, allow, wantWarn bool) {
			yaml := "allow_duplicate_certs: false\n"
			if allow {
				yaml = "allow_duplicate_certs: true\n"
			}
			cfg, err := loadServerConfig(writeTempConfig(yaml))
			Expect(err).NotTo(HaveOccurred())

			var buf bytes.Buffer
			orig := slog.Default()
			slog.SetDefault(slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelWarn})))
			DeferCleanup(slog.SetDefault, orig)

			// Through applyCAConfig, which every startup path calls, so the
			// spec covers the call as well as what it logs.
			myCA := ca.New(storage.New(GinkgoT().TempDir()), ca.AutosignConfig{Mode: mode}, "puppet.test")
			Expect(applyCAConfig(myCA, cfg)).To(Succeed())
			if wantWarn {
				Expect(buf.String()).To(ContainSubstring("allow_duplicate_certs is on with autosigning enabled"))
				Expect(buf.String()).To(ContainSubstring("autosign_mode=" + mode))
			} else {
				Expect(buf.String()).To(BeEmpty())
			}
		},
		Entry("autosign true", "true", true, true),
		Entry("an autosign allowlist", "file", true, true),
		Entry("an autosign plugin", "executable", true, true),
		Entry("autosign off", "off", true, false),
		Entry("no autosign configured, as the signer process builds its CA", "", true, false),
		Entry("allow_duplicate_certs off", "true", false, false),
	)
})

// --- crl_chain wiring ---

var _ = Describe("crlChainFetchTimeout", func() {
	BeforeEach(func() { clearServerEnv() })

	It("defaults to 30s", func() {
		cfg, err := loadServerConfig("")
		Expect(err).NotTo(HaveOccurred())
		Expect(cfg.crlChainFetchTimeout()).To(Equal(defaultCRLChainFetchTimeout))
		Expect(defaultCRLChainFetchTimeout).To(Equal(30 * time.Second))
	})

	It("is read from the config file", func() {
		cfg, err := loadServerConfig(writeTempConfig("crl_chain:\n  fetch_timeout_sec: 7\n"))
		Expect(err).NotTo(HaveOccurred())
		Expect(cfg.crlChainFetchTimeout()).To(Equal(7 * time.Second))
	})

	It("is read from the environment", func() {
		setEnv("VX_CADNO_CRL_CHAIN_FETCH_TIMEOUT_SEC", "9")
		cfg, err := loadServerConfig("")
		Expect(err).NotTo(HaveOccurred())
		Expect(cfg.crlChainFetchTimeout()).To(Equal(9 * time.Second))
	})
})

var _ = Describe("crl_chain wiring", func() {
	// Both sources are file-and-environment only, and their failure mode is
	// total silence: a crl_chain.file that never reaches ca.CRLChainFile, or
	// crl_chain.urls that never reach SetCRLChainURLs, leaves the feature off
	// with no error, no warning and no metric — the published chain simply
	// never gains the ancestor CRLs the operator configured.
	BeforeEach(func() { clearServerEnv() })

	It("is empty by default", func() {
		cfg, err := loadServerConfig("")
		Expect(err).NotTo(HaveOccurred())
		Expect(cfg.CRLChain.File).To(BeEmpty())
	})

	It("is read from the config file", func() {
		path := writeTempConfig("crl_chain:\n  file: /etc/vx-cadno/upstream-crls.pem\n")
		cfg, err := loadServerConfig(path)
		Expect(err).NotTo(HaveOccurred())
		Expect(cfg.CRLChain.File).To(Equal("/etc/vx-cadno/upstream-crls.pem"))
	})

	It("is read from the environment, which outranks the file", func() {
		path := writeTempConfig("crl_chain:\n  file: /from/file.pem\n")
		setEnv("VX_CADNO_CRL_CHAIN_FILE", "/from/env.pem")
		cfg, err := loadServerConfig(path)
		Expect(err).NotTo(HaveOccurred())
		Expect(cfg.CRLChain.File).To(Equal("/from/env.pem"))
	})

	It("reaches the CA, which is the step whose absence is silent", func() {
		cfg, err := loadServerConfig(writeTempConfig("crl_chain:\n  file: /etc/vx-cadno/upstream-crls.pem\n"))
		Expect(err).NotTo(HaveOccurred())

		myCA := ca.New(storage.New(GinkgoT().TempDir()), ca.AutosignConfig{Mode: "off"}, "puppet.test")
		Expect(applyCAConfig(myCA, cfg)).To(Succeed())
		Expect(myCA.CRLChainFile).To(Equal("/etc/vx-cadno/upstream-crls.pem"))
	})

	// Refused while the configuration loads, which is before the --daemon
	// fork, so the operator sees it rather than a CA that "started".
	It("refuses crl_chain.file and crl_chain.urls together", func() {
		_, err := loadServerConfig(writeTempConfig(
			"crl_chain:\n  file: /f.pem\n  urls: [https://pki.test/root.crl]\n"))
		Expect(err).To(MatchError(ContainSubstring("mutually exclusive")))
	})

	It("refuses a negative fetch timeout from the environment as from the file", func() {
		setEnv("VX_CADNO_CRL_CHAIN_FETCH_TIMEOUT_SEC", "-5")
		_, err := loadServerConfig("")
		Expect(err).To(MatchError(ContainSubstring("fetch_timeout_sec must be between 0")))
	})

	// SetCRLChainURLs is what creates the per-URL metric state: skipped, the
	// job would still fetch and merge, but every fetch series would vanish and
	// the alerts on them could never fire -- the same silent step as above.
	It("brings crl_chain.urls to the CA, with each entry's metrics in place", func() {
		cfg, err := loadServerConfig(writeTempConfig("crl_chain:\n  urls: [https://pki.test/a.crl]\n"))
		Expect(err).NotTo(HaveOccurred())

		myCA := ca.New(storage.New(GinkgoT().TempDir()), ca.AutosignConfig{Mode: "off"}, "puppet.test")
		Expect(applyCAConfig(myCA, cfg)).To(Succeed())
		Expect(myCA.UpstreamFetchStatuses()).To(Equal([]ca.UpstreamFetchStatus{{URL: "https://pki.test/a.crl"}}))
	})

	// The keys moved into the crl_chain block before 1.0.0 (#663). The old
	// top-level spellings must be refused rather than ignored: an ignored
	// crl_chain_file is the total silence described above.
	DescribeTable("refuses the keys it replaced",
		func(key string) {
			_, err := loadServerConfig(writeTempConfig(key + ": /x\n"))
			Expect(err).To(MatchError(ContainSubstring(key)))
		},
		Entry("crl_chain_file", "crl_chain_file"),
		Entry("crl_chain_refresh_interval_sec", "crl_chain_refresh_interval_sec"),
	)
})

// --- serial_number_format: from configuration to the server ---

var _ = Describe("serial_number_format at startup", func() {
	var caDir string

	BeforeEach(func() {
		// Pinned to an empty file so a host config cannot influence the run.
		setEnv(configEnvVar, writeTempConfig(""))
		clearServerEnv()
		setEnv("VX_CADNO_SERIAL_NUMBER_FORMAT", "hexx")
		caDir = GinkgoT().TempDir()
	})

	// The empty cadir is the evidence for "before anything starts": the
	// instance lock, the store and the CA would all leave files in it. Role
	// dispatch comes after all three, so this also pins the check ahead of
	// the launcher. --single-process is not a shortcut: without it a
	// regression starts the launcher, which forks this test binary, whose
	// copies run this spec again without bound. The --daemon fork is pinned
	// separately, in instancelock_test.go, where a held store makes that
	// spec safe to run against a regression.
	It("refuses an unknown value through the command an operator runs, before anything starts", func() {
		cmd := newRootCmd()
		cmd.SetOut(GinkgoWriter)
		cmd.SetErr(GinkgoWriter)
		cmd.SetArgs([]string{"--cadir", caDir, "--host", "127.0.0.1", "--port", "0", "--single-process"})

		// Bounded, because a regression here starts a server, which runs
		// until stopped: a hang would report nothing.
		done := make(chan error, 1)
		go func() { done <- cmd.Execute() }()

		var err error
		Eventually(done, "30s").Should(Receive(&err), "the refusal must come before the server starts")
		Expect(err).To(MatchError(ContainSubstring(`invalid serial_number_format: unknown serial number format "hexx"`)))
		Expect(os.ReadDir(caDir)).To(BeEmpty(), "nothing may be initialised before the refusal")
	})
})

var _ = Describe("applyResponseFormats", func() {
	DescribeTable("hands the server the response settings in its config",
		func(cfg serverConfig, want api.SerialNumberFormat) {
			srv := &api.Server{}
			Expect(applyResponseFormats(srv, &cfg)).To(Succeed())
			Expect(srv.PuppetDateTimeFormat).To(Equal(cfg.PuppetDateTimeFormat))
			Expect(srv.SerialNumberFormat).To(Equal(want))
		},
		Entry("the defaults", serverConfig{}, api.SerialNumberAsNumber),
		Entry("both opted in", serverConfig{PuppetDateTimeFormat: true, SerialNumberFormat: "hex"}, api.SerialNumberAsHex),
		Entry("hex, written loosely", serverConfig{SerialNumberFormat: " HEX "}, api.SerialNumberAsHex),
	)

	It("refuses an unknown serial_number_format rather than defaulting", func() {
		srv := &api.Server{}
		Expect(applyResponseFormats(srv, &serverConfig{SerialNumberFormat: "hexx"})).To(
			MatchError(ContainSubstring("invalid serial_number_format")))
	})

	It("hands the server the fingerprint digests besides SHA-256", func() {
		srv := &api.Server{}
		cfg := serverConfig{StatusFingerprintAlgorithms: []string{"sha512", "SHA256", "SHA1"}}
		Expect(applyResponseFormats(srv, &cfg)).To(Succeed())
		Expect(srv.StatusFingerprintAlgorithms).To(Equal([]ca.FingerprintAlgorithm{ca.FingerprintSHA1, ca.FingerprintSHA512}))
	})

	It("refuses an unknown status_fingerprint_algorithms entry rather than dropping it", func() {
		srv := &api.Server{}
		Expect(applyResponseFormats(srv, &serverConfig{StatusFingerprintAlgorithms: []string{"MD5"}})).To(
			MatchError(ContainSubstring(`invalid status_fingerprint_algorithms: unknown fingerprint algorithm "MD5"`)))
	})
})

var _ = Describe("status_fingerprint_algorithms", func() {
	It("reaches the CA, which projects the fingerprints into the index wherever it signs", func() {
		cfg, err := loadServerConfig(writeTempConfig("status_fingerprint_algorithms: [SHA512]\n"))
		Expect(err).NotTo(HaveOccurred())

		myCA := ca.New(storage.New(GinkgoT().TempDir()), ca.AutosignConfig{Mode: "off"}, "puppet.test")
		Expect(applyCAConfig(myCA, cfg)).To(Succeed())
		Expect(myCA.StatusFingerprintAlgorithms).To(Equal([]ca.FingerprintAlgorithm{ca.FingerprintSHA512}))
	})

	It("refuses an unknown name in applyCAConfig too, the only check generate, csr and import-ca-cert reach", func() {
		cfg, err := loadServerConfig(writeTempConfig("status_fingerprint_algorithms: [MD5]\n"))
		Expect(err).NotTo(HaveOccurred())

		myCA := ca.New(storage.New(GinkgoT().TempDir()), ca.AutosignConfig{Mode: "off"}, "puppet.test")
		Expect(applyCAConfig(myCA, cfg)).To(
			MatchError(ContainSubstring(`invalid status_fingerprint_algorithms: unknown fingerprint algorithm "MD5"`)))
	})

	It("leaves both at SHA-256 only by default", func() {
		cfg, err := loadServerConfig(writeTempConfig(""))
		Expect(err).NotTo(HaveOccurred())

		myCA := ca.New(storage.New(GinkgoT().TempDir()), ca.AutosignConfig{Mode: "off"}, "puppet.test")
		Expect(applyCAConfig(myCA, cfg)).To(Succeed())
		Expect(myCA.StatusFingerprintAlgorithms).To(BeEmpty())
		srv := &api.Server{}
		Expect(applyResponseFormats(srv, cfg)).To(Succeed())
		Expect(srv.StatusFingerprintAlgorithms).To(BeEmpty())
	})

	Context("at startup", func() {
		var caDir string

		BeforeEach(func() {
			setEnv(configEnvVar, writeTempConfig(""))
			clearServerEnv()
			setEnv("VX_CADNO_STATUS_FINGERPRINT_ALGORITHMS", "SHA1,MD5")
			caDir = GinkgoT().TempDir()
		})

		// As for serial_number_format above, and for the same reasons: the
		// empty cadir shows nothing started, and --single-process keeps a
		// regression from forking this binary.
		It("refuses an unknown name through the command an operator runs, before anything starts", func() {
			cmd := newRootCmd()
			cmd.SetOut(GinkgoWriter)
			cmd.SetErr(GinkgoWriter)
			cmd.SetArgs([]string{"--cadir", caDir, "--host", "127.0.0.1", "--port", "0", "--single-process"})

			done := make(chan error, 1)
			go func() { done <- cmd.Execute() }()

			var err error
			Eventually(done, "30s").Should(Receive(&err), "the refusal must come before the server starts")
			Expect(err).To(MatchError(ContainSubstring(`invalid status_fingerprint_algorithms: unknown fingerprint algorithm "MD5"`)))
			Expect(os.ReadDir(caDir)).To(BeEmpty(), "nothing may be initialised before the refusal")
		})
	})
})

// imagesCADir reads the default --cadir every Dockerfile at the top of the tree
// names in its CMD, and requires them to agree.
func imagesCADir() string {
	GinkgoHelper()
	cmd := regexp.MustCompile(`(?m)^CMD \["--cadir=([^"]+)"`)
	paths, err := filepath.Glob(filepath.Join("..", "..", "Dockerfile*"))
	Expect(err).NotTo(HaveOccurred())
	Expect(len(paths)).To(BeNumerically(">=", 2))
	cadir := ""
	for _, path := range paths {
		src, err := os.ReadFile(path)
		Expect(err).NotTo(HaveOccurred())
		m := cmd.FindSubmatch(src)
		Expect(m).NotTo(BeNil(), "%s has no CMD naming --cadir first", path)
		if cadir != "" {
			Expect(string(m[1])).To(Equal(cadir), "%s's CMD names another cadir", path)
		}
		cadir = string(m[1])
	}
	return cadir
}
