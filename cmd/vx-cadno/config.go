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
	"bufio"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/voxpupuli/vx-cadno/internal/ca"
	"github.com/voxpupuli/vx-cadno/internal/config"
)

// serverConfig holds all configuration for vx-cadno.
// Fields are populated from (lowest → highest priority):
//
//	built-in defaults → config file → env vars → CLI flags
//
// The fields are config.ServerConfig's, which is where a new key goes; this
// type exists to carry the server's own methods.
type serverConfig config.ServerConfig

// loadServerConfig applies built-in defaults, optionally loads a YAML config
// file, then overlays environment variables. configFile may be "" to skip file
// loading.
func loadServerConfig(configFile string) (*serverConfig, error) {
	// Before the file, so that a retired OPENVOX_CA_CONFIG is reported for
	// what it is rather than as whatever the default path then does.
	if err := retiredServerEnv(); err != nil {
		return nil, err
	}

	cfg := &serverConfig{
		Host:         "0.0.0.0",
		Port:         8140,
		CAPathLength: -1, // unconstrained; 0 = leaf-only, N = N levels of intermediates
		CSRRateLimit: -1, // unset sentinel; 0 disables, -1 falls back to defaultCSRRateLimit
		// Same sentinel convention; see resolveOCSPRateLimit.
		OCSPRateLimit: -1,
		// Each IPv6 address its own client, as before the setting existed.
		RateLimitIPv6PrefixLength: 128,
		// Same sentinel convention; see resolveSigningConcurrency.
		CASigningConcurrency: -1,
		PromoteCNToSAN:       true, // RFC 2818: add CN as SAN when CSR has no DNS SAN
		// AllowSubjectAltNames defaults to false — see the field comment. Left
		// implicit here would make the safe default look like an oversight.
		AllowSubjectAltNames: false,
		AllowDuplicateCerts:  false,
		RevokeOnAutoRenew:    true, // only the newest serial per subject should be valid
		// unset sentinel; 0 revokes inside the renewal, -1 falls back to
		// defaultSupersededCertRevokeAfter
		SupersededCertRevokeAfterSec: -1,
	}

	if configFile != "" {
		data, err := os.ReadFile(configFile)
		if err != nil {
			return nil, fmt.Errorf("reading config file %s: %w", configFile, err)
		}
		// Strict: an unknown key refuses startup rather than being dropped,
		// so a misspelt setting cannot silently leave the real one at its
		// default. See config.DecodeStrict.
		if err := config.DecodeStrict(data, cfg, "vx-cadno"); err != nil {
			return nil, fmt.Errorf("parsing config file %s: %w", configFile, err)
		}
	}

	if err := applyServerEnv(cfg); err != nil {
		return nil, err
	}

	// A negative backdate would issue certificates that are not valid until the
	// future -- every one of them refused by every verifier until the clock
	// catches up, across the whole fleet, with nothing in the CA's own logs
	// saying why. Refused here rather than clamped, so the operator learns
	// about the typo at startup instead of from their agents.
	if cfg.LeafBackdateSec < 0 {
		return nil, fmt.Errorf("leaf_backdate_sec must not be negative (got %d): "+
			"a negative backdate issues certificates that are not yet valid",
			cfg.LeafBackdateSec)
	}
	// Bounded above as well as below. The setting is a clock-skew tolerance, so
	// no real fleet needs days of it, and the check that matters is not the
	// absurd value an operator would notice: `time.Duration(n) * time.Second`
	// multiplies by a billion in int64 nanoseconds, so a mistyped extra few
	// zeroes wraps, and a wrapped product that lands positive passes every
	// `> 0` guard downstream and reaches issuance as a nonsense backdate.
	// A ceiling refuses both the absurd value and the wrap.
	if cfg.LeafBackdateSec > maxLeafBackdateSec {
		return nil, fmt.Errorf("leaf_backdate_sec must not exceed %d seconds (30 days, got %d): "+
			"it is a clock-skew tolerance, and a certificate valid that far before it was "+
			"issued is not one", maxLeafBackdateSec, cfg.LeafBackdateSec)
	}
	// Ungated in applyServerEnv so the environment reaches this check as the
	// file does; the flag is checked where the serve command applies it.
	if err := checkRateLimitIPv6PrefixLength(cfg.RateLimitIPv6PrefixLength); err != nil {
		return nil, err
	}
	if err := cfg.CRLChain.Validate(); err != nil {
		return nil, err
	}
	// Refused rather than ignored, for the reason the backdate's own check
	// gives: a negative value is a typo, and falling back to the default
	// silently is how the operator never hears about it. The asymmetry with
	// leaf_backdate_sec, which refuses, had no reason behind it.
	//
	// Reachable from both the config file and the environment, which is why
	// applyServerEnv does not gate this variable on n > 0: a setting refused
	// from YAML and silently defaulted from the environment would be its own
	// trap.
	if cfg.ManagedCertIntervalSec < 0 {
		return nil, fmt.Errorf("managed_cert_interval_sec must not be negative (got %d): "+
			"a reconcile interval is a period, and a negative one would silently become "+
			"the default", cfg.ManagedCertIntervalSec)
	}
	// Bounded for the same overflow reason as the backdate, and one further
	// one: a wrapped product that lands non-positive reaches time.NewTicker,
	// which panics -- inside a background goroutine, where nothing recovers, so
	// a mistyped interval takes the server down rather than being refused.
	if cfg.ManagedCertIntervalSec > maxManagedCertIntervalSec {
		return nil, fmt.Errorf("managed_cert_interval_sec must not exceed %d seconds "+
			"(30 days, got %d): a reconcile loop that wakes less often than that is not "+
			"keeping anything alive", maxManagedCertIntervalSec, cfg.ManagedCertIntervalSec)
	}
	// The same ceiling, for the same two reasons, and one more: this job runs
	// on every configuration, so a mistyped value would otherwise either panic
	// the server or quietly turn off the tamper check.
	if cfg.InventoryVerifyIntervalSec > maxInventoryVerifyIntervalSec {
		return nil, fmt.Errorf("inventory_verify_interval_sec must not exceed %d seconds "+
			"(30 days, got %d): a tamper check that runs less often than that is not "+
			"checking", maxInventoryVerifyIntervalSec, cfg.InventoryVerifyIntervalSec)
	}
	// After the checks above, which say more about the settings they cover.
	if err := config.CheckNotNegative(cfg, integerFlagSettings...); err != nil {
		return nil, err
	}

	return cfg, nil
}

// loadOfflineConfig is loadServerConfig for the subcommands that work on the
// store themselves. They have no flag for verbosity or ca_signing_concurrency
// and use both, so nothing later can replace a negative one, and it is refused
// here. The settings still skipped are the listener's: these commands never
// read them, and a flag may be replacing them on the server's command line.
//
// healthcheck keeps to loadServerConfig. It runs beside a server that may have
// such a flag, and must not call that server unhealthy over the file.
func loadOfflineConfig(configFile string) (*serverConfig, error) {
	cfg, err := loadServerConfig(configFile)
	if err != nil {
		return nil, err
	}
	if err := config.CheckNotNegative(cfg, "port", "csr_rate_limit", "ocsp_rate_limit"); err != nil {
		return nil, err
	}
	return cfg, nil
}

// integerFlagSettings names, by YAML key, the settings an integer flag of the
// serve command can also set. loadServerConfig leaves a negative value in one
// of them for the serve command to refuse once its flags are applied, since a
// flag may have replaced it. loadOfflineConfig checks the ones the offline
// subcommands use.
var integerFlagSettings = []string{
	"port",
	"verbosity",
	"csr_rate_limit",
	"ocsp_rate_limit",
	"rate_limit_ipv6_prefix_length",
	"ca_signing_concurrency",
}

// shutdownDrain resolves the frontend's graceful HTTP-drain budget, falling
// back to defaultShutdownDrain when the operator has not configured a positive
// value. See serverConfig.ShutdownTimeoutSec.
func (c *serverConfig) shutdownDrain() time.Duration {
	if c.ShutdownTimeoutSec > 0 {
		return time.Duration(c.ShutdownTimeoutSec) * time.Second
	}
	return defaultShutdownDrain
}

// memoryReserveLauncher and memoryReserveSigner resolve the two fixed shares of
// the tree memory budget, returning the built-in default and a non-empty note
// when the configured value could not be used. A malformed reservation is
// deliberately not fatal -- it moves one share, and refusing to start the CA
// over a tuning knob would be worse than running with a sensible number -- but
// it is never silent. The note exists because the alternative is what this used
// to do: substitute the default in silence. memory_reserve_signer is the one
// documented remedy for a fleet whose signer outgrows its share, so a value that
// was quietly ignored left the operator with the problem they had just tried to
// fix and nothing to see.
func (c *serverConfig) memoryReserveLauncher() (int64, string) {
	return byteCountOrDefault("memory_reserve_launcher", c.MemoryReserveLauncher, defaultLauncherReservation)
}

func (c *serverConfig) memoryReserveSigner() (int64, string) {
	return byteCountOrDefault("memory_reserve_signer", c.MemoryReserveSigner, defaultSignerReservation)
}

// memoryBudgetPercent resolves the share of a derived cgroup ceiling the tree
// may claim, and a note when the configured value was out of range. See
// serverConfig.MemoryBudgetPercent.
func (c *serverConfig) memoryBudgetPercent() (int, string) {
	if c.MemoryBudgetPercent == 0 {
		return defaultMemoryBudgetPercent, ""
	}
	if c.MemoryBudgetPercent >= 1 && c.MemoryBudgetPercent <= 100 {
		return c.MemoryBudgetPercent, ""
	}
	return defaultMemoryBudgetPercent, fmt.Sprintf(
		"memory_budget_percent is %d, which is outside 1-100; using %d",
		c.MemoryBudgetPercent, defaultMemoryBudgetPercent)
}

// byteCountOrDefault parses a configured byte count, returning fallback for
// anything empty, malformed, or below minProcessReservation. The floor matters
// as much as the parse: a reservation below the Go runtime's own footprint is
// arithmetically valid and operationally a process that collects continuously,
// and one of these two keys names the share of the process holding the CA key.
func byteCountOrDefault(key, raw string, fallback int64) (int64, string) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return fallback, ""
	}
	n, ok := parseConfiguredByteCount(trimmed)
	if !ok {
		return fallback, fmt.Sprintf(
			"%s is %s, which is not a byte count (want an integer with an optional "+
				"IEC suffix such as 24MiB or 24Mi); using %d bytes",
			key, strconv.Quote(trimmed), fallback)
	}
	if n < minProcessReservation {
		return fallback, fmt.Sprintf(
			"%s is %d bytes, below the %d-byte minimum a Go runtime needs; using %d bytes",
			key, n, int64(minProcessReservation), fallback)
	}
	return n, ""
}

// defaultCRLRefreshInterval is how often the background job checks whether the
// CRL needs re-signing when the operator has not configured an interval. One
// hour is frequent enough to act well within the default refresh window (a
// third of the 30-day CRL validity) while imposing negligible load.
const defaultCRLRefreshInterval = time.Hour

// crlRefreshInterval resolves how often the background job checks the CRL,
// falling back to defaultCRLRefreshInterval when unset. The refresh window
// itself (how close to expiry triggers a re-sign) is resolved by the CA from
// CRLRefreshBeforeSec, defaulting to a third of the CRL validity.
func (c *serverConfig) crlRefreshInterval() time.Duration {
	if c.CRLRefreshIntervalSec > 0 {
		return time.Duration(c.CRLRefreshIntervalSec) * time.Second
	}
	return defaultCRLRefreshInterval
}

// defaultCRLSyncInterval is how often each replica reloads the stored CRL into
// the copy its revocation checks read, when the operator has not configured an
// interval.
//
// It is the window in which a revoked certificate still works against a replica
// that did not perform the revocation, so it is set by how long that is
// tolerable rather than by cost: a minute is short enough that an operator
// locking out a compromised agent does not need to restart the fleet, and the
// read it costs is one small blob per replica per minute against a backend
// already serving every certificate operation.
const defaultCRLSyncInterval = time.Minute

// crlSyncInterval resolves how often the background job reloads the CRL,
// falling back to defaultCRLSyncInterval when unset.
func (c *serverConfig) crlSyncInterval() time.Duration {
	if c.CRLSyncIntervalSec > 0 {
		return time.Duration(c.CRLSyncIntervalSec) * time.Second
	}
	return defaultCRLSyncInterval
}

// defaultOCSPIndexSyncInterval is how often each replica reloads the inventory
// into the serial index its OCSP responder answers from, when the operator has
// not configured an interval.
//
// Five minutes rather than the CRL sync's one, because the two are not the same
// trade. That job reads one small blob and shortens how long a revoked
// certificate keeps authenticating, which is a security window worth paying a
// per-minute read for. This one reads the entire inventory — a line per
// certificate ever issued, so megabytes on a large fleet — and shortens how
// long the responder calls a *valid* certificate unrecognised. An `unknown` is
// not fail-open, verifiers commonly soft-fail on it, and a newly signed
// certificate is not usually OCSP-checked by a peer in its first minutes; five
// minutes bounds it well inside the four-hour life of any response and costs a
// fifth of what the CRL cadence would — twelve passes an hour rather than
// sixty.
const defaultOCSPIndexSyncInterval = 5 * time.Minute

// ocspIndexSyncInterval resolves how often the background job reloads the OCSP
// serial index, falling back to defaultOCSPIndexSyncInterval when unset.
func (c *serverConfig) ocspIndexSyncInterval() time.Duration {
	if c.OCSPIndexSyncIntervalSec > 0 {
		return time.Duration(c.OCSPIndexSyncIntervalSec) * time.Second
	}
	return defaultOCSPIndexSyncInterval
}

// checkRateLimitIPv6PrefixLength refuses a rate_limit_ipv6_prefix_length
// outside 1-128, rather than clamping it: 0 would put every IPv6 client
// anywhere in one budget, and a value over 128 is not a prefix at all.
func checkRateLimitIPv6PrefixLength(n int) error {
	if n < 1 || n > 128 {
		return fmt.Errorf("rate_limit_ipv6_prefix_length must be between 1 and 128 (got %d): "+
			"it is how many leading bits of an IPv6 client address count as one client", n)
	}
	return nil
}

// defaultInventoryVerifyInterval is how often each replica re-checks the
// inventory's integrity value when the operator has not said. The same five
// minutes as the OCSP index sync, for the same cost reason: the pass reads the
// whole inventory, so it grows with every certificate ever issued.
const defaultInventoryVerifyInterval = 5 * time.Minute

// inventoryVerifyInterval resolves how often the inventory-verify job runs,
// falling back to defaultInventoryVerifyInterval when unset.
func (c *serverConfig) inventoryVerifyInterval() time.Duration {
	if c.InventoryVerifyIntervalSec > 0 {
		return time.Duration(c.InventoryVerifyIntervalSec) * time.Second
	}
	return defaultInventoryVerifyInterval
}

// defaultCRLChainRefreshInterval is how often crl_chain.file is re-read, or
// crl_chain.urls fetched, when the operator has not configured an interval.
//
// An hour. For the file, the operator refreshes it by whatever mechanism
// already delivers it and this job only notices: the cost of noticing late is
// that agents keep verifying against an ancestor CRL the operator has already
// replaced, and the cost of noticing often is a file read. For URLs the
// interval is what bounds how long an upstream revocation takes to reach
// agents -- an upstream publishes a new CRL as soon as it revokes -- and the
// cost of fetching often is one small GET per entry per replica.
const defaultCRLChainRefreshInterval = time.Hour

// defaultCRLChainFetchTimeout bounds each crl_chain.urls fetch when the
// operator has not configured a timeout. Long enough for a slow upstream to
// answer with a few megabytes, short enough that a round of entries which
// never answer still finishes well inside the default refresh interval.
const defaultCRLChainFetchTimeout = 30 * time.Second

// crlChainFetchTimeout resolves crl_chain.fetch_timeout_sec, falling back to
// defaultCRLChainFetchTimeout when unset. Validate has already refused a value
// outside 0..MaxCRLChainFetchTimeoutSec.
func (c *serverConfig) crlChainFetchTimeout() time.Duration {
	if c.CRLChain.FetchTimeoutSec > 0 {
		return time.Duration(c.CRLChain.FetchTimeoutSec) * time.Second
	}
	return defaultCRLChainFetchTimeout
}

// crlChainRefreshInterval resolves how often crl_chain.file is re-read or
// crl_chain.urls fetched, falling back to defaultCRLChainRefreshInterval when
// unset. Validate has already refused a value outside
// 0..MaxCRLChainRefreshIntervalSec.
func (c *serverConfig) crlChainRefreshInterval() time.Duration {
	if c.CRLChain.RefreshIntervalSec > 0 {
		return time.Duration(c.CRLChain.RefreshIntervalSec) * time.Second
	}
	return defaultCRLChainRefreshInterval
}

const (
	// defaultExpiredCertRetention is how long past a certificate's NotAfter the
	// expired-cert cleanup job waits before removing it when the operator has not
	// configured a retention. 30 days gives operators a comfortable window to
	// notice a node before its record disappears from the inventory and CRL.
	defaultExpiredCertRetention = 30 * 24 * time.Hour
	// defaultExpiredCertCleanupInterval is how often the cleanup job runs when no
	// interval is configured. Daily is ample: expiry is a slow, day-scale event.
	defaultExpiredCertCleanupInterval = 24 * time.Hour
	// defaultSupersededCertRevokeAfter is how long a certificate a renewal has
	// replaced stays valid before revocation when the operator has not chosen
	// otherwise. 24 hours comfortably exceeds the interval on which a fleet picks
	// up a replacement, while staying short enough that a replaced credential is
	// not a standing one — the same reasoning, and the same answer, the
	// serving-certificate work reached for its own subject.
	defaultSupersededCertRevokeAfter = 24 * time.Hour
	// defaultSupersededCertSweepInterval is how often the delayed-supersession
	// sweep runs when no interval is configured. The interval is the sweep's
	// own overshoot past a recorded revoke_at, so it wants to be small relative
	// to the delays operators will configure — those are pickup windows, which
	// are hour-scale at the shortest. Fifteen minutes keeps the overshoot
	// immaterial at that scale while keeping the idle cost — one absent-key read
	// per replica per quarter hour, taking no cluster lock, because
	// ReconcileSuperseded rules the work out before acquiring one — negligible
	// on a CA that has recorded nothing.
	defaultSupersededCertSweepInterval = 15 * time.Minute
)

// expiredCertRetention resolves the grace period the cleanup job applies after a
// certificate's NotAfter before removing it, falling back to
// defaultExpiredCertRetention when unset. A zero value selects the default and
// a negative one is refused at startup, so operators wanting "remove as soon as
// expired" should set a small positive value.
func (c *serverConfig) expiredCertRetention() time.Duration {
	if c.ExpiredCertRetentionSec > 0 {
		return time.Duration(c.ExpiredCertRetentionSec) * time.Second
	}
	return defaultExpiredCertRetention
}

// expiredCertCleanupInterval resolves how often the cleanup job runs, falling
// back to defaultExpiredCertCleanupInterval when unset.
func (c *serverConfig) expiredCertCleanupInterval() time.Duration {
	if c.ExpiredCertCleanupIntervalSec > 0 {
		return time.Duration(c.ExpiredCertCleanupIntervalSec) * time.Second
	}
	return defaultExpiredCertCleanupInterval
}

// supersededCertRevokeAfter resolves how long a certificate a renewal has
// replaced stays valid before it is revoked.
//
// Zero is an operator's explicit "revoke immediately", not an absent value, so
// it is honoured rather than replaced by the default — which is the whole point
// of the -1 unset sentinel and the reason this cannot use the `> 0` shape its
// interval neighbours use. Any other negative value is refused at startup.
func (c *serverConfig) supersededCertRevokeAfter() time.Duration {
	if c.SupersededCertRevokeAfterSec >= 0 {
		return time.Duration(c.SupersededCertRevokeAfterSec) * time.Second
	}
	return defaultSupersededCertRevokeAfter
}

// maxLeafBackdateSec is the ceiling loadServerConfig enforces on
// leaf_backdate_sec. Thirty days is far beyond any real clock-skew tolerance
// and comfortably below the point at which the seconds-to-nanoseconds multiply
// overflows int64.
const maxLeafBackdateSec = 30 * 24 * 60 * 60

// tlsEnabled reports whether the API listener serves HTTPS.
//
// Two ways to get there and they are mutually exclusive: an operator-supplied
// keypair at tls_cert/tls_key, or a serving certificate the CA issues and
// renews for itself. buildServingCert refuses the combination.
//
// One predicate rather than the condition written out at each site, and the
// property rather than a count of them: every site that decides whether the
// listener speaks TLS reads this, including the plain-HTTP refusal, the mTLS
// auth config, the listener's TLS config, ServeTLS and the status line. A
// self-provisioned CA that satisfied some of them and not others would come up
// serving HTTPS with no client authentication, or bind plain HTTP having
// refused to. cmd/vx-cadno/servingcert_serve_test.go holds the first four to
// their behaviour, by starting the serve command and judging it from a client,
// so no count of sites is kept anywhere to drift.
func (c *serverConfig) tlsEnabled() bool {
	return (c.TLSCert != "" && c.TLSKey != "") || c.ServingCert != nil
}

// checkTLSPair refuses exactly one of tls_cert and tls_key, naming the one that
// is missing. tlsEnabled needs both, so half a pair would otherwise start the
// server in plain HTTP as if neither had been set: on a loopback address, or
// with no_tls_required, that is an admin API with no client authentication and
// no word of the certificate that was dropped (#832).
//
// Called once flags have been applied, because the halves may come from
// different places: a certificate in the config file with its key in the
// environment is a whole pair, and --tls-cert= --tls-key= clears one. The
// offline subcommands do not call it, since they serve nothing and cannot see
// the flags that may complete the pair.
//
// Silent when serving_cert is set: either half beside it is refused by
// buildServingCert, and asking for the other half would be the wrong advice.
func (c *serverConfig) checkTLSPair() error {
	if c.ServingCert != nil || (c.TLSCert == "") == (c.TLSKey == "") {
		return nil
	}
	refusal := func(set, setFlag, missing, missingFlag, missingEnv string) error {
		return fmt.Errorf("%s is set but %s is not, and vx-cadno needs both to serve TLS: "+
			"set %s too (%s or %s also work), or clear %s (%s=) to run without TLS",
			set, missing, missing, missingFlag, missingEnv, set, setFlag)
	}
	if c.TLSKey == "" {
		return refusal("tls_cert", "--tls-cert", "tls_key", "--tls-key", "VX_CADNO_TLS_KEY")
	}
	return refusal("tls_key", "--tls-key", "tls_cert", "--tls-cert", "VX_CADNO_TLS_CERT")
}

// checkListenAddresses refuses a host, port or metrics_listen that no listener
// could ever bind. The addresses are bound last, after the CA has been created, so
// left to the bind a mistyped port on a first start wrote a CA and then exited
// (#834); on metrics_listen it was only logged, and left the server running
// with no exporter.
//
// Only what can be told without binding: a port another process holds is the
// bind's to report. Port 0 is accepted, for a port the kernel chooses. Called,
// like checkTLSPair, on the merged configuration.
func (c *serverConfig) checkListenAddresses() error {
	var errs []error
	if c.Port < 0 || c.Port > maxPort {
		errs = append(errs, fmt.Errorf("port must be between 0 and %d (got %d)", maxPort, c.Port))
	}
	// An IPv6 address without its brackets, which the bind reads as a port.
	if _, _, err := net.SplitHostPort(c.listenAddress()); err != nil {
		errs = append(errs, fmt.Errorf("host %q is not an address to listen on (%w): "+
			"write an IPv6 address in brackets, such as [::1]", c.Host, err))
	}
	if c.MetricsListen != "" {
		// Split and looked up as net.Listen does, so that every spelling it
		// takes (":9140", "localhost:http") passes here too.
		_, port, err := net.SplitHostPort(c.MetricsListen)
		if err == nil {
			_, err = net.LookupPort("tcp", port)
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("metrics_listen %q is not an address to listen on (%w): "+
				"set it to a host and a port between 0 and %d, such as 127.0.0.1:9140", c.MetricsListen, err, maxPort))
		}
	}
	return errors.Join(errs...)
}

// listenAddress is the address the API listens on.
func (c *serverConfig) listenAddress() string {
	return fmt.Sprintf("%s:%d", c.Host, c.Port)
}

// maxPort is the highest TCP port number.
const maxPort = 65535

// maxManagedCertIntervalSec is the ceiling on managed_cert_interval_sec, for
// the reason maxLeafBackdateSec exists and one more: a value that wraps the
// seconds-to-nanoseconds multiply into a non-positive duration reaches
// time.NewTicker, which panics rather than erroring.
const maxManagedCertIntervalSec = 30 * 24 * 60 * 60

// maxInventoryVerifyIntervalSec is the ceiling on
// inventory_verify_interval_sec, for maxManagedCertIntervalSec's reasons.
const maxInventoryVerifyIntervalSec = 30 * 24 * 60 * 60

// leafBackdate resolves how far leaf certificates are backdated, falling back
// to the CA's own ca.DefaultLeafBackdate when unset.
//
// Deliberately the CA's constant rather than a copy of the literal. This
// package resolves the setting before the CA exists, so an absent setting must
// reach it as the value the CA would have chosen anyway, and two literals with
// a comment asking them to agree is not a mechanism.
//
// The value reaches every CA this package builds: applyCAConfig sets
// LeafBackdate from here unconditionally, and generate, csr, import-ca-cert and
// both serve paths all call it. The CAs that do NOT come through here are the
// ones built in code -- ca.New callers in internal/ca's own tests -- which is
// what CA.leafBackdate()'s own zero-value fallback is for.
//
// Negative is refused at validation rather than clamped here: a negative
// backdate means "not valid until the future", which is never what an operator
// means, and silently substituting the default would hide the typo.
func (c *serverConfig) leafBackdate() time.Duration {
	if c.LeafBackdateSec > 0 {
		return time.Duration(c.LeafBackdateSec) * time.Second
	}
	return ca.DefaultLeafBackdate
}

// defaultManagedCertInterval is how often the managed-certificate reconcile
// loop wakes when no interval is configured. Fifteen minutes matches the
// superseded sweep, the neighbouring job with the same shape and the same
// tolerance for being a little late.
const defaultManagedCertInterval = 15 * time.Minute

// managedCertInterval resolves how often the managed-certificate reconcile
// loop runs, falling back to defaultManagedCertInterval when unset.
func (c *serverConfig) managedCertInterval() time.Duration {
	if c.ManagedCertIntervalSec > 0 {
		return time.Duration(c.ManagedCertIntervalSec) * time.Second
	}
	return defaultManagedCertInterval
}

// supersededCertSweepInterval resolves how often the delayed-supersession sweep
// runs, falling back to defaultSupersededCertSweepInterval when unset.
func (c *serverConfig) supersededCertSweepInterval() time.Duration {
	if c.SupersededCertSweepIntervalSec > 0 {
		return time.Duration(c.SupersededCertSweepIntervalSec) * time.Second
	}
	return defaultSupersededCertSweepInterval
}

// applyServerEnv overlays VX_CADNO_* environment variables onto cfg. A
// boolean or integer variable whose value does not parse is an error naming it,
// and every such variable is reported, not just the first, so a deployment
// with several mistakes learns of them in one restart.
func applyServerEnv(cfg *serverConfig) error {
	var errs []error
	if v := os.Getenv("VX_CADNO_CADIR"); v != "" {
		cfg.CADir = v
	}
	if v := os.Getenv("VX_CADNO_AUTOSIGN_CONFIG"); v != "" {
		cfg.AutosignConfig = v
	}
	if v := os.Getenv("VX_CADNO_HOST"); v != "" {
		cfg.Host = v
	}
	errs = append(errs, config.EnvInt("VX_CADNO_PORT", &cfg.Port, nil))
	if v := os.Getenv("VX_CADNO_HOSTNAME"); v != "" {
		cfg.Hostname = v
	}
	errs = append(errs, config.EnvInt("VX_CADNO_VERBOSITY", &cfg.Verbosity, nil))
	if v := os.Getenv("VX_CADNO_LOGFILE"); v != "" {
		cfg.LogFile = v
	}
	if v := os.Getenv("VX_CADNO_TLS_CERT"); v != "" {
		cfg.TLSCert = v
	}
	if v := os.Getenv("VX_CADNO_TLS_KEY"); v != "" {
		cfg.TLSKey = v
	}
	if v := os.Getenv("VX_CADNO_CRL_CHAIN_FILE"); v != "" {
		cfg.CRLChain.File = v
	}
	// Ungated, so a negative or out-of-range value reaches
	// CRLChainConfig.Validate from the environment as it does from the file.
	errs = append(errs, config.EnvInt("VX_CADNO_CRL_CHAIN_REFRESH_INTERVAL_SEC", &cfg.CRLChain.RefreshIntervalSec, nil))
	if v := os.Getenv("VX_CADNO_CRL_CHAIN_URLS"); v != "" {
		cfg.CRLChain.URLs = splitAndTrim(v, ",")
	}
	// Ungated, so a negative value reaches CRLChainConfig.Validate from the
	// environment just as it does from the file.
	errs = append(errs, config.EnvInt("VX_CADNO_CRL_CHAIN_FETCH_TIMEOUT_SEC", &cfg.CRLChain.FetchTimeoutSec, nil))
	if v := os.Getenv("VX_CADNO_PUPPET_SERVER"); v != "" {
		cfg.PuppetServer = v
	}
	if v := os.Getenv("VX_CADNO_PUPPET_SERVER_FILE"); v != "" {
		cfg.PuppetServerFile = v
	}
	errs = append(errs, config.EnvBool("VX_CADNO_NO_PP_CLI_AUTH", &cfg.NoPpCliAuth))
	errs = append(errs, config.EnvBool("VX_CADNO_NO_TLS_REQUIRED", &cfg.NoTLSRequired))
	if v := os.Getenv("VX_CADNO_CLIENT_REVOCATION_POLICY"); v != "" {
		cfg.ClientRevocationPolicy = v
	}
	errs = append(errs, config.EnvInt("VX_CADNO_CLIENT_CRL_REFRESH_INTERVAL_SEC", &cfg.ClientCRLRefreshIntervalSec, config.NonZero))
	errs = append(errs, config.EnvBool("VX_CADNO_ALLOW_PUBLIC_STATUS", &cfg.AllowPublicStatus))
	if v := os.Getenv("VX_CADNO_OCSP_URL"); v != "" {
		cfg.OCSPUrl = v
	}
	if v := os.Getenv("VX_CADNO_CRL_URL"); v != "" {
		cfg.CRLUrl = v
	}
	if v := os.Getenv("VX_CADNO_METRICS_LISTEN"); v != "" {
		cfg.MetricsListen = v
	}
	errs = append(errs, config.EnvInt("VX_CADNO_SHUTDOWN_TIMEOUT_SEC", &cfg.ShutdownTimeoutSec, config.NonZero))
	if v := os.Getenv("VX_CADNO_MEMORY_RESERVE_LAUNCHER"); v != "" {
		cfg.MemoryReserveLauncher = v
	}
	if v := os.Getenv("VX_CADNO_MEMORY_RESERVE_SIGNER"); v != "" {
		cfg.MemoryReserveSigner = v
	}
	errs = append(errs, config.EnvInt("VX_CADNO_MEMORY_BUDGET_PERCENT", &cfg.MemoryBudgetPercent, nil))
	if v := os.Getenv("VX_CADNO_CA_KEY_ALGO"); v != "" {
		cfg.CAKeyAlgo = v
	}
	errs = append(errs, config.EnvInt("VX_CADNO_CA_KEY_SIZE", &cfg.CAKeySize, nil))
	if v := os.Getenv("VX_CADNO_LEAF_KEY_ALGO"); v != "" {
		cfg.LeafKeyAlgo = v
	}
	errs = append(errs, config.EnvInt("VX_CADNO_LEAF_KEY_SIZE", &cfg.LeafKeySize, nil))
	if v := os.Getenv("VX_CADNO_CA_SUBJECT_ORG"); v != "" {
		cfg.CASubjectOrg = v
	}
	if v := os.Getenv("VX_CADNO_CA_SUBJECT_OU"); v != "" {
		cfg.CASubjectOU = v
	}
	if v := os.Getenv("VX_CADNO_CA_SUBJECT_COUNTRY"); v != "" {
		cfg.CASubjectCountry = v
	}
	if v := os.Getenv("VX_CADNO_CA_SUBJECT_LOCALITY"); v != "" {
		cfg.CASubjectLocality = v
	}
	if v := os.Getenv("VX_CADNO_CA_SUBJECT_PROVINCE"); v != "" {
		cfg.CASubjectProvince = v
	}
	errs = append(errs, config.EnvInt("VX_CADNO_CA_PATH_LENGTH", &cfg.CAPathLength, nil))
	errs = append(errs, config.EnvInt("VX_CADNO_CA_VALIDITY_DAYS", &cfg.CAValidityDays, config.NonZero))
	errs = append(errs, config.EnvInt("VX_CADNO_LEAF_VALIDITY_DAYS", &cfg.LeafValidityDays, config.NonZero))
	errs = append(errs, config.EnvInt("VX_CADNO_CRL_VALIDITY_DAYS", &cfg.CRLValidityDays, config.NonZero))
	errs = append(errs, config.EnvBool("VX_CADNO_DISABLE_CRL_REFRESH", &cfg.DisableCRLRefresh))
	errs = append(errs, config.EnvInt("VX_CADNO_CRL_REFRESH_INTERVAL_SEC", &cfg.CRLRefreshIntervalSec, config.NonZero))
	errs = append(errs, config.EnvInt("VX_CADNO_CRL_REFRESH_BEFORE_SEC", &cfg.CRLRefreshBeforeSec, config.NonZero))
	errs = append(errs, config.EnvInt("VX_CADNO_CRL_SYNC_INTERVAL_SEC", &cfg.CRLSyncIntervalSec, config.NonZero))
	errs = append(errs, config.EnvInt("VX_CADNO_OCSP_INDEX_SYNC_INTERVAL_SEC", &cfg.OCSPIndexSyncIntervalSec, config.NonZero))
	errs = append(errs, config.EnvBool("VX_CADNO_ENABLE_OCSP", &cfg.EnableOCSP))
	errs = append(errs, config.EnvInt("VX_CADNO_INVENTORY_VERIFY_INTERVAL_SEC", &cfg.InventoryVerifyIntervalSec, config.NonZero))
	errs = append(errs, config.EnvInt("VX_CADNO_OCSP_RATE_LIMIT", &cfg.OCSPRateLimit, nil))
	errs = append(errs, config.EnvInt("VX_CADNO_RATE_LIMIT_IPV6_PREFIX_LENGTH", &cfg.RateLimitIPv6PrefixLength, nil))
	errs = append(errs, config.EnvBool("VX_CADNO_ENABLE_EXPIRED_CERT_CLEANUP", &cfg.EnableExpiredCertCleanup))
	errs = append(errs, config.EnvInt("VX_CADNO_EXPIRED_CERT_RETENTION_SEC", &cfg.ExpiredCertRetentionSec, config.NonZero))
	errs = append(errs, config.EnvInt("VX_CADNO_EXPIRED_CERT_CLEANUP_INTERVAL_SEC", &cfg.ExpiredCertCleanupIntervalSec, config.NonZero))
	errs = append(errs, config.EnvInt("VX_CADNO_CSR_RATE_LIMIT", &cfg.CSRRateLimit, nil))
	errs = append(errs, config.EnvInt("VX_CADNO_SIGNING_CONCURRENCY", &cfg.CASigningConcurrency, nil))
	errs = append(errs, config.EnvBool("VX_CADNO_ENCRYPT_CA_KEY", &cfg.EncryptCAKey))
	errs = append(errs, config.EnvBool("VX_CADNO_INSECURE_ALLOW_WORLD_READABLE_KEYS", &cfg.InsecureAllowWorldReadableKeys))
	errs = append(errs, config.EnvBool("VX_CADNO_INSECURE_ALLOW_UNSAFE_AUTOSIGN_PATH", &cfg.InsecureAllowUnsafeAutosignPath))
	errs = append(errs, config.EnvBool("VX_CADNO_INSECURE_ALLOW_PLAIN_HTTP_GENERATE", &cfg.InsecureAllowPlainHTTPGenerate))
	errs = append(errs, config.EnvBool("VX_CADNO_PROMOTE_CN_TO_SAN", &cfg.PromoteCNToSAN))
	errs = append(errs, config.EnvBool("VX_CADNO_ALLOW_SUBJECT_ALT_NAMES", &cfg.AllowSubjectAltNames))
	errs = append(errs, config.EnvBool("VX_CADNO_ALLOW_DUPLICATE_CERTS", &cfg.AllowDuplicateCerts))
	errs = append(errs, config.EnvBool("VX_CADNO_PUPPET_DATETIME_FORMAT", &cfg.PuppetDateTimeFormat))
	if v := os.Getenv("VX_CADNO_SERIAL_NUMBER_FORMAT"); v != "" {
		cfg.SerialNumberFormat = v
	}
	if v := os.Getenv("VX_CADNO_STATUS_FINGERPRINT_ALGORITHMS"); v != "" {
		cfg.StatusFingerprintAlgorithms = splitAndTrim(v, ",")
	}
	errs = append(errs, config.EnvBool("VX_CADNO_REVOKE_ON_AUTO_RENEW", &cfg.RevokeOnAutoRenew))
	// n >= 0, unlike every interval setting around it. Those treat 0 as "unset,
	// use the built-in default", so refusing it costs nothing. Here 0 is the
	// feature's off switch and a distinct, meaningful value: with a positive
	// superseded_cert_revoke_after_sec in the config file, a `n > 0` guard would
	// silently drop an env override of 0 and leave the window open. That is the
	// one direction this must not fail in — the env channel is how a container
	// or Helm deployment overrides a baked-in config.yaml, and it would be able
	// to widen the weakening but never close it.
	// Any integer, including negatives. supersededCertRevokeAfter already
	// reads a negative as unset, so -1 — the value this setting documents
	// as "unset" — has to reach it rather than being filtered out here. A
	// bound of n >= 0 would silently drop exactly the documented way to say
	// "go back to the default" when a config file has set a window.
	errs = append(errs, config.EnvInt("VX_CADNO_SUPERSEDED_CERT_REVOKE_AFTER_SEC", &cfg.SupersededCertRevokeAfterSec, nil))
	errs = append(errs, config.EnvInt("VX_CADNO_SUPERSEDED_CERT_SWEEP_INTERVAL_SEC", &cfg.SupersededCertSweepIntervalSec, config.NonZero))
	// Not gated on n > 0: a negative value has to reach validation to be
	// refused, and discarding it here would leave the operator with the
	// default and no error. A non-numeric one is refused by EnvInt itself.
	errs = append(errs, config.EnvInt("VX_CADNO_LEAF_BACKDATE_SEC", &cfg.LeafBackdateSec, nil))
	// Ungated for the same reason as the backdate above, and it used not to
	// be: with `n > 0` here a negative value was discarded and the server
	// started on the default, which is exactly the YAML-versus-environment
	// asymmetry the refusal in loadServerConfig was added to end.
	errs = append(errs, config.EnvInt("VX_CADNO_MANAGED_CERT_INTERVAL_SEC", &cfg.ManagedCertIntervalSec, nil))
	if v := os.Getenv("VX_CADNO_KEY_PASSPHRASE_FILE"); v != "" {
		cfg.CAKeyPassphraseFile = v
	}
	if v := os.Getenv("VX_CADNO_STORAGE_BACKEND"); v != "" {
		cfg.StorageBackend = v
	}
	if v := os.Getenv("VX_CADNO_ETCD_ENDPOINTS"); v != "" {
		cfg.EtcdEndpoints = splitAndTrim(v, ",")
	}
	if v := os.Getenv("VX_CADNO_ETCD_KEY_PREFIX"); v != "" {
		cfg.EtcdKeyPrefix = v
	}
	if v := os.Getenv("VX_CADNO_ETCD_USERNAME"); v != "" {
		cfg.EtcdUsername = v
	}
	if v := os.Getenv("VX_CADNO_ETCD_PASSWORD"); v != "" {
		cfg.EtcdPassword = v
	}
	errs = append(errs, config.EnvInt("VX_CADNO_ETCD_DIAL_TIMEOUT_SEC", &cfg.EtcdDialTimeoutSec, config.NonZero))
	errs = append(errs, config.EnvInt("VX_CADNO_ETCD_REQUEST_TIMEOUT_SEC", &cfg.EtcdRequestTimeoutSec, config.NonZero))
	if v := os.Getenv("VX_CADNO_ETCD_TLS_CA_FILE"); v != "" {
		cfg.EtcdTLSCAFile = v
	}
	if v := os.Getenv("VX_CADNO_ETCD_TLS_CERT_FILE"); v != "" {
		cfg.EtcdTLSCertFile = v
	}
	if v := os.Getenv("VX_CADNO_ETCD_TLS_KEY_FILE"); v != "" {
		cfg.EtcdTLSKeyFile = v
	}
	if v := os.Getenv("VX_CADNO_REDIS_ADDRS"); v != "" {
		cfg.RedisAddrs = splitAndTrim(v, ",")
	}
	if v := os.Getenv("VX_CADNO_REDIS_SENTINEL_MASTER_NAME"); v != "" {
		cfg.RedisSentinelMasterName = v
	}
	if v := os.Getenv("VX_CADNO_REDIS_SENTINEL_ADDRS"); v != "" {
		cfg.RedisSentinelAddrs = splitAndTrim(v, ",")
	}
	if v := os.Getenv("VX_CADNO_REDIS_SENTINEL_USERNAME"); v != "" {
		cfg.RedisSentinelUsername = v
	}
	if v := os.Getenv("VX_CADNO_REDIS_SENTINEL_PASSWORD"); v != "" {
		cfg.RedisSentinelPassword = v
	}
	errs = append(errs, config.EnvInt("VX_CADNO_REDIS_DB", &cfg.RedisDB, nil))
	if v := os.Getenv("VX_CADNO_REDIS_USERNAME"); v != "" {
		cfg.RedisUsername = v
	}
	if v := os.Getenv("VX_CADNO_REDIS_PASSWORD"); v != "" {
		cfg.RedisPassword = v
	}
	if v := os.Getenv("VX_CADNO_REDIS_KEY_PREFIX"); v != "" {
		cfg.RedisKeyPrefix = v
	}
	errs = append(errs, config.EnvInt("VX_CADNO_REDIS_DIAL_TIMEOUT_SEC", &cfg.RedisDialTimeoutSec, config.NonZero))
	errs = append(errs, config.EnvInt("VX_CADNO_REDIS_REQUEST_TIMEOUT_SEC", &cfg.RedisRequestTimeoutSec, config.NonZero))
	errs = append(errs, config.EnvInt("VX_CADNO_REDIS_LOCK_TTL_SEC", &cfg.RedisLockTTLSec, config.NonZero))
	if v := os.Getenv("VX_CADNO_REDIS_TLS_CA_FILE"); v != "" {
		cfg.RedisTLSCAFile = v
	}
	if v := os.Getenv("VX_CADNO_REDIS_TLS_CERT_FILE"); v != "" {
		cfg.RedisTLSCertFile = v
	}
	if v := os.Getenv("VX_CADNO_REDIS_TLS_KEY_FILE"); v != "" {
		cfg.RedisTLSKeyFile = v
	}
	if v := os.Getenv("VX_CADNO_SQL_DSN"); v != "" {
		cfg.SQLDSN = v
	}
	if v := os.Getenv("VX_CADNO_SQL_DSN_FILE"); v != "" {
		cfg.SQLDSNFile = v
	}
	errs = append(errs, config.EnvInt("VX_CADNO_SQL_REQUEST_TIMEOUT_SEC", &cfg.SQLRequestTimeoutSec, config.NonZero))
	errs = append(errs, config.EnvInt("VX_CADNO_SQL_MIGRATION_TIMEOUT_SEC", &cfg.SQLMigrationTimeoutSec, config.NonZero))
	errs = append(errs, config.EnvInt("VX_CADNO_SQL_MAX_OPEN_CONNS", &cfg.SQLMaxOpenConns, config.NonZero))
	errs = append(errs, config.EnvInt("VX_CADNO_SQL_MAX_IDLE_CONNS", &cfg.SQLMaxIdleConns, config.NonZero))
	if v := os.Getenv("VX_CADNO_SQL_TLS_CA_FILE"); v != "" {
		cfg.SQLTLSCAFile = v
	}
	if v := os.Getenv("VX_CADNO_SQL_TLS_CERT_FILE"); v != "" {
		cfg.SQLTLSCertFile = v
	}
	if v := os.Getenv("VX_CADNO_SQL_TLS_KEY_FILE"); v != "" {
		cfg.SQLTLSKeyFile = v
	}
	if v := os.Getenv("VX_CADNO_CA_CERT_FILE"); v != "" {
		cfg.CACertFile = v
	}
	if v := os.Getenv("VX_CADNO_CA_KEY_FILE"); v != "" {
		cfg.CAKeyFile = v
	}
	if v := os.Getenv("VX_CADNO_CA_KEY_PROVIDER"); v != "" {
		cfg.CAKeyProvider = v
	}
	if v := os.Getenv("VX_CADNO_OPENBAO_ADDR"); v != "" {
		cfg.OpenBao.Addr = v
	}
	if v := os.Getenv("VX_CADNO_OPENBAO_TRANSIT_MOUNT"); v != "" {
		cfg.OpenBao.TransitMount = v
	}
	if v := os.Getenv("VX_CADNO_OPENBAO_KEY_NAME"); v != "" {
		cfg.OpenBao.KeyName = v
	}
	if v := os.Getenv("VX_CADNO_OPENBAO_TLS_CA_FILE"); v != "" {
		cfg.OpenBao.TLSCAFile = v
	}
	if v := os.Getenv("VX_CADNO_OPENBAO_TLS_CERT_FILE"); v != "" {
		cfg.OpenBao.TLSCertFile = v
	}
	if v := os.Getenv("VX_CADNO_OPENBAO_TLS_KEY_FILE"); v != "" {
		cfg.OpenBao.TLSKeyFile = v
	}
	if v := os.Getenv("VX_CADNO_OPENBAO_AUTH_METHOD"); v != "" {
		cfg.OpenBao.AuthMethod = v
	}
	if v := os.Getenv("VX_CADNO_OPENBAO_APPROLE_MOUNT"); v != "" {
		cfg.OpenBao.AppRoleMount = v
	}
	if v := os.Getenv("VX_CADNO_OPENBAO_APPROLE_ROLE_ID"); v != "" {
		cfg.OpenBao.AppRoleRoleID = v
	}
	if v := os.Getenv("VX_CADNO_OPENBAO_APPROLE_ROLE_ID_FILE"); v != "" {
		cfg.OpenBao.AppRoleRoleIDFile = v
	}
	if v := os.Getenv("VX_CADNO_OPENBAO_APPROLE_SECRET_ID_FILE"); v != "" {
		cfg.OpenBao.AppRoleSecretIDFile = v
	}
	if v := os.Getenv("VX_CADNO_OPENBAO_TOKEN_FILE"); v != "" {
		cfg.OpenBao.TokenFile = v
	}
	if v := os.Getenv("VX_CADNO_OPENBAO_KUBERNETES_MOUNT"); v != "" {
		cfg.OpenBao.KubernetesMount = v
	}
	if v := os.Getenv("VX_CADNO_OPENBAO_KUBERNETES_ROLE"); v != "" {
		cfg.OpenBao.KubernetesRole = v
	}
	if v := os.Getenv("VX_CADNO_OPENBAO_KUBERNETES_JWT_FILE"); v != "" {
		cfg.OpenBao.KubernetesJWTFile = v
	}
	return errors.Join(errs...)
}

// splitAndTrim splits s on sep, trims whitespace around each element, and
// drops empty entries. Used for comma-separated list env vars.
func splitAndTrim(s, sep string) []string {
	parts := strings.Split(s, sep)
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if trimmed := strings.TrimSpace(p); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

// loadPuppetServerFile reads a file containing puppet-server CNs, one per
// line. '#' characters and everything after them are stripped (covering both
// full-line and inline comments). Blank lines are skipped. Returns nil, nil
// when path is empty.
func loadPuppetServerFile(path string) ([]string, error) {
	if path == "" {
		return nil, nil
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("reading puppet-server file %s: %w", path, err)
	}
	defer f.Close()
	var cns []string
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := sc.Text()
		// Strip inline comments (anything from '#' onward).
		if i := strings.IndexByte(line, '#'); i >= 0 {
			line = line[:i]
		}
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		cns = append(cns, line)
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("reading puppet-server file %s: %w", path, err)
	}
	return cns, nil
}

// resolveConfigFile delegates to the shared config.ResolveConfigFile.
var resolveConfigFile = config.ResolveConfigFile

// retiredServerEnv refuses a variable under the prefix v1.0.0-beta2 retired.
// The CLI's retired variables are its own to refuse.
func retiredServerEnv() error {
	return config.RetiredEnv(os.Environ(), config.RetiredServerEnvPrefix, "VX_CADNO_",
		config.RetiredCtlEnvPrefix)
}

// retiredConfigFile is where v1.0.0-beta1 read its configuration by default.
// A variable rather than a constant so that specs can point it at a file of
// their own.
var retiredConfigFile = filepath.Join(config.RetiredConfigDir, "config.yaml")

// resolveServerConfigFile resolves the configuration file a command reads,
// from its --config flag, VX_CADNO_CONFIG or defaultConfigFile, and refuses
// while a file is left where v1.0.0-beta1 read it by default. The retired
// environment is refused first, so that a retired OPENVOX_CA_CONFIG is
// reported as itself rather than as the file it was meant to name.
func resolveServerConfigFile(flag string) (string, error) {
	if err := retiredServerEnv(); err != nil {
		return "", err
	}
	if err := config.RetiredDefaultConfig(flag, configEnvVar, retiredConfigFile, configFileDefault); err != nil {
		return "", err
	}
	return resolveConfigFile(flag, configEnvVar, configFileDefault), nil
}

// configFileDefault is the default resolveServerConfigFile falls back to:
// defaultConfigFile, held in a variable so that a spec can point it at a path
// of its own rather than read whatever the host has there.
var configFileDefault = defaultConfigFile

// defaultConfigFile is the configuration file every subcommand reads when
// neither --config nor VX_CADNO_CONFIG names one. The packages install
// their config.yaml here and the unit passes no --config, so it is also the
// path packaging/nfpm.yaml, first-boot and postinstall have to agree with.
// mage test:magefile checks all three against this constant.
const defaultConfigFile = "/etc/vx-cadno/config.yaml"

// configEnvVar names the environment variable that overrides defaultConfigFile
// (and is outranked by --config). Specs that pin or clear it go through this
// constant rather than the literal, so a rename of the variable cannot leave
// such a pin quietly guarding a name nothing reads any more.
const configEnvVar = "VX_CADNO_CONFIG"

// supersededWindowWarning reports whether the configured sweep interval makes
// the overlap window meaningfully longer than the operator asked for, and the
// log line to emit when it does.
//
// The interval is added to every window in the worst case: a certificate
// becomes due between two passes and is revoked on the later one. An operator
// following the docs' advice to set the window no longer than a fleet's pickup
// takes can easily land below the 15-minute default interval and get an
// effective window several times what they asked for — on a setting the docs
// call a deliberate weakening.
//
// It warns rather than refuses, because the configuration is coherent, just not
// what it looks like. Split out of the serve command so it can be asserted:
// inside a cobra RunE it was a branch nothing could reach.
func supersededWindowWarning(c *serverConfig) (string, []any, bool) {
	revokeAfter := c.supersededCertRevokeAfter()
	if revokeAfter <= 0 {
		return "", nil, false
	}
	sweep := c.supersededCertSweepInterval()
	if sweep < revokeAfter {
		return "", nil, false
	}
	return "superseded_cert_sweep_interval_sec is not shorter than " +
			"superseded_cert_revoke_after_sec, so the sweep interval sets the effective " +
			"overlap window rather than the delay does",
		[]any{
			"revoke_after", revokeAfter,
			"sweep_interval", sweep,
			"worst_case_window", revokeAfter + sweep,
		}, true
}
