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
	"context"
	"crypto"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
	"github.com/voxpupuli/vx-cadno/internal/api"
	"github.com/voxpupuli/vx-cadno/internal/ca"
	"github.com/voxpupuli/vx-cadno/internal/cliusage"
	"github.com/voxpupuli/vx-cadno/internal/config"
	"github.com/voxpupuli/vx-cadno/internal/constants"
	"github.com/voxpupuli/vx-cadno/internal/fileexport"
	"github.com/voxpupuli/vx-cadno/internal/k8sexport"
	"github.com/voxpupuli/vx-cadno/internal/metrics"
	"github.com/voxpupuli/vx-cadno/internal/sdnotify"
	"github.com/voxpupuli/vx-cadno/internal/signer"
	"github.com/voxpupuli/vx-cadno/internal/storage"
	"github.com/voxpupuli/vx-cadno/internal/version"
)

// openRoleLog installs the configured logger for a role that owns its own
// process and returns the function that releases it. The returned closer is
// always non-nil, so callers defer it unconditionally.
//
// Extracted because the launcher, the frontend and the signer each open this
// and each deferred the same Close-and-report block, and the launcher's copy
// arrived with this change untested: it is the wiring that makes every
// operator-facing line the memory budget emits reach the configured
// destination, so a mis-wiring here would silently take the diagnostics with
// it. openSignerLog is its variant, deliberately -- it degrades to stderr
// where these two return the error, because a signer that cannot open its log
// should still come up holding the CA key.
func openRoleLog(cfg *serverConfig, role string) (func(), error) {
	logFile, err := setupLogger(cfg, role)
	if err != nil {
		return func() {}, err
	}
	if logFile == nil {
		return func() {}, nil
	}
	return closeRoleLog(logFile), nil
}

// closeRoleLog returns the deferred closer for a role's log file. Shared by
// openRoleLog and openSignerLog: the setup differs between them deliberately
// (the signer degrades to stderr where the other two return the error), but
// this half is the same work in all three, and leaving it duplicated meant only
// openRoleLog's copy was covered while the signer's could drift unguarded.
func closeRoleLog(logFile *os.File) func() {
	return func() {
		// Report on stderr, not slog: the default logger writes to this very
		// file, which is being closed here.
		if cerr := logFile.Close(); cerr != nil {
			// The write itself is best-effort: this is already the fallback path
			// for a failed close, and there is nowhere left to report a failure to.
			_, _ = fmt.Fprintf(logCloseErrOut, "failed to close log file: %v\n", cerr)
		}
	}
}

// logCloseErrOut is where openRoleLog reports a failed close. A variable so a
// spec can read that branch back; it is os.Stderr everywhere else.
var logCloseErrOut io.Writer = os.Stderr

// levelTrace is the level -v -v selects: below slog.LevelDebug, for the
// call-by-call detail that would drown a Debug run. Named here so the flag
// help, the switch below and the spec that pins the mapping all mean the same
// number.
const levelTrace = slog.Level(-8)

// The roles a process reports itself as, on every log record and on its
// go_* and process_* series (metrics.RoleLabel). The first three are the
// default process tree; roleSingleProcess is --single-process, where one process
// both holds the key and serves the API, so neither child's name describes it.
// The offline generate and rebuild-inventory-hmac report their own command
// name instead; csr and import-ca-cert install no logger, so what they log goes
// to stderr through Go's default logger with no role.
const (
	roleLauncher      = "launcher"
	roleSigner        = "signer"
	roleFrontend      = "frontend"
	roleSingleProcess = "single-process"
)

// processRole names the role this server process is running as, from the
// VX_CADNO_ROLE the launcher handed it and --single-process. envRole has
// already been checked against the three values the dispatch accepts; an
// unset one is the process the operator started, which is the launcher unless
// it was told to do everything itself.
func processRole(envRole string, singleProcess bool) string {
	switch {
	case envRole != "":
		return envRole
	case singleProcess:
		return roleSingleProcess
	default:
		return roleLauncher
	}
}

// setupLogger creates and sets the default slog logger based on config.
// Returns the log file (if any) so the caller can close it on shutdown,
// ensuring final log entries are flushed. Returns nil when logging to stderr.
//
// Every record carries role, naming the process that wrote it. The launcher and
// both children share one stderr, and usually one logfile, so without it a
// signer line and a frontend line are indistinguishable. The key is
// metrics.RoleLabel, the label the same process's go_* and process_* series
// carry, so a log line and a series about one process are filtered alike. It is
// "role" rather than "process" because the launcher already uses process= for
// the child a message is about, which on the launcher's own lines is a
// different process from the one writing them.
func setupLogger(cfg *serverConfig, role string) (*os.File, error) {
	var logLevel slog.Level
	switch cfg.Verbosity {
	case 0:
		logLevel = slog.LevelInfo
	case 1:
		logLevel = slog.LevelDebug
	default:
		logLevel = levelTrace
	}

	opts := &slog.HandlerOptions{Level: logLevel}

	if cfg.LogFile != "" {
		f, err := os.OpenFile(cfg.LogFile, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0600)
		if err != nil {
			return nil, fmt.Errorf("failed to open log file %s: %w", cfg.LogFile, err)
		}
		slog.SetDefault(slog.New(slog.NewJSONHandler(f, opts)).With(metrics.RoleLabel, role))
		return f, nil
	}

	slog.SetDefault(slog.New(slog.NewTextHandler(os.Stderr, opts)).With(metrics.RoleLabel, role))
	return nil, nil
}

// startDaemonChild forks the background process. It is a variable so that the
// pre-fork sequence -- the instance-lock pre-flight, the permission refusal and
// the opt-out's terminal notice -- can be driven by a spec without a fork
// actually happening.
//
// Nothing else makes that reachable. The child is this same binary re-executed
// with os.Args, and under `go test` os.Args are the *test* binary's arguments,
// so a real fork re-runs the whole suite inside itself -- with VX_CADNO_DAEMON
// set, which is the one thing that would stop it forking again. The pre-fork
// sequence is where every refusal an operator can actually see is decided, so
// leaving it uncoverable was the worse trade.
var startDaemonChild = func(c *exec.Cmd) error { return c.Start() }

// openRoleLogAndReport installs this role's logger and then says what the
// key-permission preflight found, in that order.
//
// The order is the whole point: the records have to reach a configured logfile,
// and there is no logfile until openRoleLog has run. The refusal has already
// happened by now, on the terminal, before anything forked.
//
// One function because the launcher and the single-process role need the same
// two steps and each had its own copy, neither driven by a spec -- so deleting
// the report from either left the suite green. runSignerMode deliberately does
// not use this: its logger setup degrades to stderr when the logfile cannot be
// opened, which is a difference AGENTS.md records on purpose, so it keeps its
// own sequence and its own copy of the call.
func openRoleLogAndReport(cfg *serverConfig, role string, warnings []storage.KeyPermWarning) (func(), error) {
	closeLog, err := openRoleLog(cfg, role)
	if err != nil {
		return nil, err
	}
	logKeyPermissions(warnings, cfg.InsecureAllowWorldReadableKeys)
	return closeLog, nil
}

// refuseOnKeyPermissions decides whether the CA may start, given what
// StorageService.CheckKeyPermissions found. It logs nothing: it runs in the
// parent before the role dispatch and before the fork, which is before any
// logger is installed, so anything it emitted would bypass a configured
// logfile. The returned error reaches the operator through cobra, on the
// terminal, which is where a refusal belongs.
//
// World access is refused. A CA private key that every local account can read
// is one to treat as exposed, and starting anyway would serve from it. A path
// whose permissions could not be read at all is refused too, and separately: it
// is not the same condition and does not have the same remedy.
//
// Group access never refuses, but not because every store creates it. On the
// filesystem backend nothing under private/ has it: those writes pass 0600
// explicitly. It is the SQLite database and its sidecars that are created
// group-accessible, and a Kubernetes fsGroup that ORs it into a mounted volume
// whatever the file was created as. So group access is tolerated rather than
// expected, and vx-cadno cannot tell from the inside whether that group has
// members other than itself. logKeyPermissions reports it once a logger exists.
//
// insecureAllow turns the world-access refusal into a warning, the way the
// no-TLS opt-out does for plain HTTP on a non-loopback address. It does not
// cover an unreadable path: that is not a risk the operator can have weighed,
// because nobody knows what the mode is.
func refuseOnKeyPermissions(warnings []storage.KeyPermWarning, insecureAllow bool) error {
	var worldAccessible, unreadable []storage.KeyPermWarning
	for _, w := range warnings {
		switch {
		case w.Unreadable:
			unreadable = append(unreadable, w)
		case w.WorldAccessible():
			worldAccessible = append(worldAccessible, w)
		}
	}

	// Every unjudgeable path, for the reason the world-accessible branch below
	// gives for its own list: the causes here are independent -- a private/
	// directory the CA cannot read on one mount, a database directory it cannot
	// search on another -- so naming one would have the operator fix it, restart,
	// and be refused again by the next.
	if len(unreadable) > 0 {
		return fmt.Errorf("the permissions of CA key material could not be read (%s); "+
			"refusing to start -- check that each path exists and that the user running "+
			"vx-cadno can reach it through every parent directory",
			keyPermErrors(unreadable))
	}

	if len(worldAccessible) == 0 || insecureAllow {
		return nil
	}

	// Every world-accessible path, not just the first. SQLite keeps the key in
	// four files whose modes move together, so naming one would have the operator
	// fix it, restart, and be refused again by the next.
	return fmt.Errorf("CA key material is world-accessible and readable by every local account (%s); "+
		"refusing to start -- fix with: chmod o-rwx -- %s, or set "+
		"insecure_allow_world_readable_keys to start anyway. A key that has been "+
		"world-readable should be treated as exposed and rotated",
		keyPermPaths(worldAccessible), strings.Join(keyPermPathList(worldAccessible), " "))
}

// logKeyPermissions reports what the check found, once a logger is installed so
// the records reach a configured logfile in its format. Called on the path that
// has one; the refusal above is what runs earlier, where printing is the point
// rather than logging.
func logKeyPermissions(warnings []storage.KeyPermWarning, insecureAllow bool) {
	var worldAccessible, groupAccessible, ownerOnly []storage.KeyPermWarning
	for _, w := range warnings {
		switch {
		case w.Unreadable:
			slog.Warn("Could not check the permissions of a file holding key material",
				"path", w.Path, "error", w.Err)
		case w.WorldAccessible():
			worldAccessible = append(worldAccessible, w)
		case w.Mode&0o070 != 0:
			groupAccessible = append(groupAccessible, w)
		default:
			// Everything else is a finding only because CheckKeyPermissions
			// reports anything wider than 0600, and 0700 is wider than 0600
			// without granting anybody anything. Reached by a key restored from
			// an archive or a filesystem that does not carry Unix modes.
			ownerOnly = append(ownerOnly, w)
		}
	}

	// Group access is reported at Info, listing the files rather than one record
	// each, and once per *process* rather than once per start: the default
	// topology is a launcher that forks a signer and a frontend, each of which
	// checks for itself and so reports for itself. Three records on one start is
	// the expected shape, and deliberate -- a child cannot inherit the parent's
	// verdict across an execve, and a hand-started signer is a supported
	// topology that must still say what it found.
	//
	// Not a warning: it is the expected state on a store that creates it that
	// way, and a warning on every start of a correct deployment is one nobody
	// reads.
	//
	// What the record must not do is name a cause. Group access is created by
	// vx-cadno only on the SQLite backend, whose database is created 0660 and
	// whose sidecars inherit that; on the default filesystem backend everything
	// under private/ is written 0600, so group access there came from the
	// deployment -- a Kubernetes fsGroup ORing it into the volume, or somebody's
	// chmod. An earlier version of this record said "which is the default", which
	// told an operator that a 0640 CA key in a filesystem cadir was the CA's own
	// doing when the CA would never have created it.
	if len(groupAccessible) > 0 {
		slog.Info("Key material is accessible to its group",
			"paths", keyPermPathsCapped(groupAccessible),
			"count", len(groupAccessible),
			"note", "created that way on the SQLite backend and under a Kubernetes fsGroup; "+
				"on the filesystem backend vx-cadno writes 0600, so group access there came "+
				"from the deployment. A real exposure only if that group has members other than vx-cadno's own user")
	}

	if len(ownerOnly) > 0 {
		slog.Info("Key material has permission bits beyond 0600 but grants no group or world access",
			"paths", keyPermPathsCapped(ownerOnly),
			"count", len(ownerOnly))
	}

	// Only reachable with the opt-out set; without it the refusal already stopped
	// startup.
	if len(worldAccessible) > 0 && insecureAllow {
		slog.Warn(insecureKeyPermHeadline,
			"paths", keyPermPaths(worldAccessible),
			"remedy", "chmod o-rwx -- "+strings.Join(keyPermPathList(worldAccessible), " "))
	}
}

// keyPermInsecureNotice renders the opt-out's warning as a line of text, or ""
// when there is nothing to say.
//
// What it shares with the slog record in logKeyPermissions is everything that
// carries meaning: the headline constant, the selection of findings, and the
// renderers for the paths and the remedy. An earlier version of this comment
// claimed the two "cannot drift apart", which was not true -- the record
// filtered the findings for itself, so the two could have disagreed about which
// files they were talking about. The shapes still differ, deliberately: one is
// a line for a terminal, the other is structured attributes for a log.
func keyPermInsecureNotice(warnings []storage.KeyPermWarning, insecureAllow bool) string {
	if !insecureAllow {
		return ""
	}
	worldAccessible := worldAccessibleFindings(warnings)
	if len(worldAccessible) == 0 {
		return ""
	}
	return fmt.Sprintf("%s Paths: %s. Remedy: chmod o-rwx -- %s",
		insecureKeyPermHeadline,
		keyPermPaths(worldAccessible),
		strings.Join(keyPermPathList(worldAccessible), " "))
}

// worldAccessibleFindings selects the findings the opt-out's warning is about:
// world access that was actually established. An unjudgeable path is excluded
// -- it is refused earlier and separately, and has no mode to report or chmod
// to suggest.
//
// One caller, keyPermInsecureNotice, which renders the terminal notice before a
// --daemon fork and the slog record from the same string. An earlier version of
// this comment claimed two callers sharing one selection, and offered that as a
// drift already repaired; it was not. logKeyPermissions partitions the findings
// itself, in a four-way switch that also separates group access and owner-only
// modes, and folding just its world arm through here would cost a second pass
// over the warnings to make one line shorter.
//
// What keeps the two in agreement is that both ask KeyPermWarning for the
// answer -- w.WorldAccessible(), with Unreadable excluded first in each -- so a
// change to what world access means moves both. A predicate written out by hand
// in either place is what would start the drift this comment used to claim had
// been fixed.
func worldAccessibleFindings(warnings []storage.KeyPermWarning) []storage.KeyPermWarning {
	var out []storage.KeyPermWarning
	for _, w := range warnings {
		if !w.Unreadable && w.WorldAccessible() {
			out = append(out, w)
		}
	}
	return out
}

// insecureKeyPermHeadline is the shouting itself, in one place because it is
// emitted twice: to the terminal before a --daemon fork, and to the log.
const insecureKeyPermHeadline = "INSECURE: KEY MATERIAL IS WORLD-ACCESSIBLE AND VX-CADNO WAS TOLD TO START ANYWAY. " +
	"EVERY LOCAL ACCOUNT CAN READ THESE FILES. TREAT THE CA PRIVATE KEY AS COMPROMISED " +
	"AND ROTATE IT."

// keyPermPaths renders findings for an operator: each path with the mode that
// made it a finding, so the message says what is wrong as well as where.
func keyPermPaths(warnings []storage.KeyPermWarning) string {
	parts := make([]string, 0, len(warnings))
	for _, w := range warnings {
		parts = append(parts, fmt.Sprintf("%s (mode %s)", w.Path, w.Mode))
	}
	return strings.Join(parts, ", ")
}

// keyPermPathsCapped is keyPermPaths for a record that repeats on every start.
// The finding set is not bounded by the backend: every per-subject key under
// private/ is judged, and a CA that retains keys for a few thousand subjects has
// a few thousand findings on every start under a Kubernetes fsGroup. Unbounded,
// that is a several-hundred-kilobyte log line each time, which a pipeline with a
// field cap truncates -- discarding the tail of the very enumeration the record
// exists to carry.
//
// The refusal is deliberately not capped: it happens once, it is what the
// operator acts on, and a remedy missing half its paths is one that leaves the
// CA refusing after the restart.
func keyPermPathsCapped(warnings []storage.KeyPermWarning) string {
	const limit = 10
	if len(warnings) <= limit {
		return keyPermPaths(warnings)
	}
	return fmt.Sprintf("%s, and %d more", keyPermPaths(warnings[:limit]), len(warnings)-limit)
}

// keyPermErrors renders the unjudgeable findings: each path with the error that
// stopped us reading its mode, since the error is the whole diagnosis.
func keyPermErrors(warnings []storage.KeyPermWarning) string {
	parts := make([]string, 0, len(warnings))
	for _, w := range warnings {
		parts = append(parts, fmt.Sprintf("%s: %v", w.Path, w.Err))
	}
	return strings.Join(parts, "; ")
}

// keyPermPathList renders the paths shell-quoted, for pasting into the suggested
// chmod.
//
// Quoted because this change is itself what makes a space-containing path
// reachable: the SQLite DSN parser decodes percent-escapes, so "file:ca%20b.db"
// is a database called "ca b.db", and an unquoted remedy for it would be a
// command that chmods two files that do not exist.
func keyPermPathList(warnings []storage.KeyPermWarning) []string {
	paths := make([]string, 0, len(warnings))
	for _, w := range warnings {
		paths = append(paths, shellQuote(w.Path))
	}
	return paths
}

// shellQuote wraps s so a POSIX shell sees exactly one word. Single quotes take
// everything literally; an embedded single quote is closed, escaped and
// reopened, which is the only sequence that works inside them.
//
// The test is an allowlist of characters that are ordinary in every shell,
// rather than a list of metacharacters to escape from. A denylist fails open:
// the one metacharacter nobody thought of reaches the operator's shell
// unquoted, and this string is written to be pasted into one.
func shellQuote(s string) string {
	const shellSafe = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._/:@%+=-"
	if s != "" && strings.Trim(s, shellSafe) == "" {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// buildBackendSpec derives a storage.BackendSpec from the server config. The
// spec is used to construct the StorageService in every mode (frontend,
// signer, single-process), ensuring backend selection happens in one place.
// The backend-selection logic is shared with the operator CLI's migrate
// command via config.StorageConfig.ToBackendSpec.
//
// A refusal of another backend's settings on the filesystem backend names
// each setting's environment variable as well as its key, since the server,
// unlike migrate, reads them from the environment too.
func buildBackendSpec(cfg *serverConfig, absCADir string) (storage.BackendSpec, error) {
	spec, err := cfg.StorageConfig.ToBackendSpec(absCADir)
	var bse *config.BackendSettingsError
	if errors.As(err, &bse) {
		named := *bse
		named.EnvPrefix = "VX_CADNO_" // applyServerEnv's prefix for every one of them
		return spec, &named
	}
	return spec, err
}

// buildAuthConfig assembles the API's authorisation configuration: the admin CN
// allow list drawn from puppet_server and puppet_server_file, and the flags
// governing pp_cli_auth and public status.
//
// Extracted from the startup path so that what the middleware is configured
// with is separable from when it is installed. Those are different decisions —
// the caller decides whether to authorise at all, this decides how — and having
// them in one inline block is what made it easy to add a TLS mode that silently
// skipped the first.
func buildAuthConfig(cfg *serverConfig, myCA *ca.CA) (*api.AuthConfig, error) {
	// Through buildAdminAllowList, not an inline merge: that function is the
	// single construction point for this list, and reload calls it too. Two
	// implementations of the same merge is how startup and SIGHUP come to
	// disagree about who is an administrator.
	allowList, err := buildAdminAllowList(cfg.PuppetServer, cfg.PuppetServerFile)
	if err != nil {
		return nil, err
	}

	if !cfg.NoPpCliAuth {
		// SECURITY: Inform the operator that pp_cli_auth OID grants admin access.
		// Any certificate carrying this extension with value "true" will be treated
		// as an admin. Use --no-pp-cli-auth to restrict admin access to the CN allow list only.
		// NIST 800-53: AC-6 (Least Privilege)
		slog.Info("pp_cli_auth extension is enabled as an admin credential (default). " +
			"Any certificate carrying pp_cli_auth=true will have admin access. " +
			"Use --no-pp-cli-auth to disable this and require explicit CN allow list.")
	}

	// Domain zero is this CA, always, and is not configurable: an operator
	// cannot remove it, rename it, or drop their own CA out of the trust set.
	// With no client_ca configured the list has length one and authorisation
	// is exactly what it was.
	if err := cfg.ClientCAConfig.Validate(); err != nil {
		return nil, fmt.Errorf("invalid client_ca config: %w", err)
	}
	domains, err := buildTrustDomains(cfg, myCA.CACert, allowList)
	if err != nil {
		return nil, err
	}

	return &api.AuthConfig{
		Domains:                domains,
		AllowPublicStatus:      cfg.AllowPublicStatus,
		ClientRevocationPolicy: cfg.ResolvedPolicy(),
	}, nil
}

// applyCAConfig applies the common CA configuration fields from serverConfig
// to a CA instance. Used by both frontend and signer modes.
func applyCAConfig(myCA *ca.CA, cfg *serverConfig) error {
	if cfg.OCSPUrl != "" {
		myCA.OCSPURLs = []string{cfg.OCSPUrl}
	}
	if cfg.CRLUrl != "" {
		myCA.CRLURLs = []string{cfg.CRLUrl}
	}
	myCA.CRLValidityDays = cfg.CRLValidityDays
	myCA.CRLChainFile = cfg.CRLChain.File
	myCA.SetCRLChainURLs(cfg.CRLChain.URLs)

	if cfg.CAKeyAlgo != "" || cfg.CAKeySize != 0 {
		myCA.CAKeyConfig = ca.KeyConfig{
			Algo: ca.KeyAlgo(cfg.CAKeyAlgo),
			Size: cfg.CAKeySize,
		}
		if err := ca.ValidateKeyConfig(myCA.CAKeyConfig); err != nil {
			return fmt.Errorf("invalid ca_key_algo / ca_key_size: %w", err)
		}
	}
	if cfg.LeafKeyAlgo != "" || cfg.LeafKeySize != 0 {
		myCA.LeafKeyConfig = ca.KeyConfig{
			Algo: ca.KeyAlgo(cfg.LeafKeyAlgo),
			Size: cfg.LeafKeySize,
		}
		if err := ca.ValidateKeyConfig(myCA.LeafKeyConfig); err != nil {
			return fmt.Errorf("invalid leaf_key_algo / leaf_key_size: %w", err)
		}
	}
	myCA.CASubject = ca.CASubjectConfig{
		Org:      cfg.CASubjectOrg,
		OrgUnit:  cfg.CASubjectOU,
		Country:  cfg.CASubjectCountry,
		Locality: cfg.CASubjectLocality,
		Province: cfg.CASubjectProvince,
	}
	myCA.CAPathLength = cfg.CAPathLength
	myCA.CAValidityDays = cfg.CAValidityDays
	myCA.LeafValidityDays = cfg.LeafValidityDays
	myCA.EncryptCAKey = cfg.EncryptCAKey
	myCA.PromoteCNToSAN = cfg.PromoteCNToSAN
	myCA.AllowSubjectAltNames = cfg.AllowSubjectAltNames
	myCA.AllowDuplicateCerts = cfg.AllowDuplicateCerts
	warnDuplicateCertsWithAutosign(myCA.AutosignConfig, cfg.AllowDuplicateCerts)
	// The status API reports these; the CA projects them into the certificate
	// index, wherever it signs, so the frontend can answer from the index.
	algs, err := statusFingerprintAlgorithms(cfg)
	if err != nil {
		return err
	}
	myCA.StatusFingerprintAlgorithms = algs
	myCA.RevokeOnAutoRenew = cfg.RevokeOnAutoRenew
	myCA.SupersedeAfter = cfg.supersededCertRevokeAfter()
	myCA.LeafBackdate = cfg.leafBackdate()
	myCA.SigningConcurrency = resolveSigningConcurrency(cfg.CASigningConcurrency)
	myCA.KeyPassphrase = keyPassphraseConfig(cfg)
	return nil
}

// keyPassphraseConfig is where the CA key passphrase is read from under cfg.
//
// One function for three readers, and each of the latter two is a reason it is
// one function rather than three copies:
//
//   - applyCAConfig, which hands it to the CA.
//   - The launcher, which withholds its variable from the frontend child. Two
//     copies could disagree on the variable name, and the frontend would then
//     be handed the passphrase the signer reads.
//   - The pre-fork preflight, which has to ask whether the passphrase resolves
//     with exactly the sources Init will use. Built separately, the guard could
//     pass on sources the CA then does not consult, or refuse on ones it would
//     have found -- a guard that mirrors the thing it guards instead of sharing
//     with it is a guard that can disagree with it.
func keyPassphraseConfig(cfg *serverConfig) ca.KeyPassphraseConfig {
	return ca.KeyPassphraseConfig{
		PassphraseFile: cfg.CAKeyPassphraseFile,
	}
}

// isLoopback reports whether host is a loopback address (127.x.x.x, ::1, or
// "localhost"). Plain HTTP is only safe when the server cannot be reached from
// outside the local process.
func isLoopback(host string) bool {
	if ip := net.ParseIP(host); ip != nil {
		return ip.IsLoopback()
	}
	return host == "localhost"
}

// generateRefusesPlainHTTP reports whether POST /generate must refuse to return
// private keys: whenever the server itself has no TLS, unless the operator has
// set insecure_allow_plain_http_generate. Neither the bind address nor
// no_tls_required enters into it. Both once did, and the server had already
// refused to start in the only case they left, so the refusal never fired.
func generateRefusesPlainHTTP(cfg *serverConfig, tlsConfigured bool) bool {
	return !tlsConfigured && !cfg.InsecureAllowPlainHTTPGenerate
}

// plainHTTPGenerateNotice is the startup warning for
// insecure_allow_plain_http_generate. It warns when the setting is live, and
// also when TLS makes it inert, so that a forgotten opt-in is visible before
// TLS is ever turned off. Empty when the setting is off.
func plainHTTPGenerateNotice(cfg *serverConfig, tlsConfigured bool) string {
	if !cfg.InsecureAllowPlainHTTPGenerate {
		return ""
	}
	if tlsConfigured {
		return "insecure_allow_plain_http_generate is set but has no effect while TLS is configured; " +
			"remove it, or POST /generate will hand private keys to any caller if TLS is ever turned off"
	}
	return "INSECURE: insecure_allow_plain_http_generate is set and TLS is not configured, so POST /generate " +
		"returns private keys in cleartext, without client authentication, to any caller that can reach the listener"
}

// plainHTTPAdminNotice is the startup warning that the admin API is open to
// anyone while TLS is off: the authorisation middleware is only installed with
// TLS, so sign, revoke and clean answer any caller that reaches the listener.
// The same on loopback, because there it is any local process instead. It
// also says so when the admin allow list is set, which has nothing to check
// without client certificates. Empty when TLS is configured.
func plainHTTPAdminNotice(cfg *serverConfig, tlsConfigured bool) string {
	if tlsConfigured {
		return ""
	}
	msg := "TLS is not configured, so the admin API is unauthenticated: any process that can reach " +
		"the listener can sign, revoke and clean certificates. Configure tls_cert/tls_key or " +
		"serving_cert to require client certificates."
	if cfg.PuppetServer != "" || cfg.PuppetServerFile != "" {
		msg += " --puppet-server / --puppet-server-file have no effect without TLS."
	}
	return msg
}

// noTLSRequiredNotice is the startup warning for no_tls_required set while TLS
// is configured. The opt-out then does nothing: the listener serves HTTPS, so a
// TLS-terminating proxy that forwards plain HTTP to it gets an error on every
// request while the CA reports itself healthy. Said aloud because the container
// images ship a serving_cert that turns TLS on, so an operator who passes
// --no-tls-required to one, as for a proxy, would otherwise hear nothing.
// Empty when the setting is off or TLS is not configured.
func noTLSRequiredNotice(cfg *serverConfig, tlsConfigured bool) string {
	if !cfg.NoTLSRequired || !tlsConfigured {
		return ""
	}
	return "no_tls_required is set but has no effect while TLS is configured (tls_cert/tls_key, or " +
		"serving_cert, which the container images' default configuration sets): the listener serves " +
		"HTTPS, so a proxy forwarding plain HTTP to it gets an error on every request. Remove it, or " +
		"configure no TLS; see docs/container-images.md for running behind a TLS-terminating proxy"
}

// ocspURLWithoutResponderNotice is the startup warning for an ocsp_url set
// while enable_ocsp is not. Issued certificates then advertise a responder this
// server does not serve, which is right when the URL names one elsewhere and a
// mistake when it names this one. Only a warning, because the server cannot
// tell which. Empty otherwise.
func ocspURLWithoutResponderNotice(cfg *serverConfig) string {
	if cfg.EnableOCSP || cfg.OCSPUrl == "" {
		return ""
	}
	return "ocsp_url is set but enable_ocsp is not, so issued certificates advertise an OCSP responder " +
		"this server does not serve; set enable_ocsp to serve /ocsp, or ignore this if ocsp_url names a " +
		"responder elsewhere"
}

// addSiblingTelemetry has the frontend's exporter describe the launcher and the
// signer too, so that go_* and process_* cover the whole process tree rather
// than the one process that serves /metrics (#305). The siblings' process_*
// series come from /proc, at the PIDs the launcher handed over; the signer's
// go_* series come over its RPC, from rs.
//
// A PID the launcher did not set is the frontend started by hand, which has no
// siblings' /proc entries to read and says so only at debug; it still reports
// the signer's go_* series, which do not depend on the PIDs. One that is set
// but unusable can only be a launcher bug or an operator's own environment, and
// is reported.
func addSiblingTelemetry(e *metrics.Exporter, getenv func(string) string, rs *signer.RemoteSigner) {
	for _, sib := range []struct{ role, env string }{
		{roleLauncher, launcherPIDEnv},
		{roleSigner, signerPIDEnv},
	} {
		raw := getenv(sib.env)
		if raw == "" {
			slog.Debug("No PID for a sibling process; its process metrics are not exported", "sibling", sib.role)
			continue
		}
		pid, err := strconv.Atoi(raw)
		if err != nil || pid <= 0 {
			slog.Warn("Ignoring a sibling process's PID that is not a positive integer; its process metrics are not exported",
				"sibling", sib.role, "variable", sib.env, "value", raw)
			continue
		}
		e.AddProcess(sib.role, pid)
	}
	if rs != nil {
		e.AddRuntime(roleSigner, rs)
	}
}

// metricsOptions maps cfg to the CA collector's options. It is a function of
// its own so that the mapping from enable_ocsp to the series it removes can be
// stated as a table; the serve command's metrics-listener specs in
// ocsp_serve_test.go pin its call site.
func metricsOptions(cfg *serverConfig) []metrics.Option {
	if !cfg.EnableOCSP {
		return []metrics.Option{metrics.WithoutOCSPResponder()}
	}
	return nil
}

// defaultCSRRateLimit is the built-in CSR submission cap (per IP per minute)
// applied when no rate limit is configured on any layer.
const defaultCSRRateLimit = 60

// resolveCSRRateLimit maps a configured CSR rate limit to the value handed to
// the server. The config field is sentinelled to -1 ("unset") so an explicit 0
// (disable) is never confused with "not configured": only the sentinel falls
// back to defaultCSRRateLimit, while 0 and positive values pass through. This
// keeps the "0 disables, unset uses the default" contract consistent across the
// flag, environment, and file layers.
func resolveCSRRateLimit(configured int) int {
	if configured < 0 {
		return defaultCSRRateLimit
	}
	return configured
}

// defaultOCSPRateLimit is the built-in OCSP request cap (per IP per minute).
// Five a second: a stapling server or an occasional `openssl ocsp` asks far
// less often than that, while it holds one anonymous address to at most five
// CA-key signatures a second. Higher than the CSR limit because a proxy that
// does not preserve client addresses folds every verifier behind it into one
// budget.
const defaultOCSPRateLimit = 300

// resolveOCSPRateLimit maps a configured OCSP rate limit to the value handed to
// the server, by resolveCSRRateLimit's convention: the -1 sentinel takes
// defaultOCSPRateLimit, and 0 and positive values pass through.
func resolveOCSPRateLimit(configured int) int {
	if configured < 0 {
		return defaultOCSPRateLimit
	}
	return configured
}

// applyRateLimits hands srv the per-IP rate limits in cfg. For both limits an
// explicit 0 from any layer (flag, environment or file) disables it, and the
// unset sentinel (-1) falls back to the default. A function of its own so that
// a spec can pin the join from configuration to server, which would otherwise
// sit inline in the server start-up where nothing can reach it. It logs the
// effective CSR limit and keying, since the prefix length is otherwise visible
// nowhere; the OCSP limit has its own line with the responder.
func applyRateLimits(srv *api.Server, cfg *serverConfig) {
	srv.CSRRateLimit = resolveCSRRateLimit(cfg.CSRRateLimit)
	srv.OCSPRateLimit = resolveOCSPRateLimit(cfg.OCSPRateLimit)
	srv.RateLimitIPv6PrefixLength = cfg.RateLimitIPv6PrefixLength
	// A limit of 0 is off, not "nothing allowed", so it is not logged as a
	// rate: the OCSP line makes the same distinction.
	csr := []any{"csr_rate_limit_per_minute", srv.CSRRateLimit}
	if srv.CSRRateLimit == 0 {
		csr = []any{"csr_rate_limit", "off"}
	}
	slog.Info("Per-IP rate limits",
		append(csr, "rate_limit_ipv6_prefix_length", srv.RateLimitIPv6PrefixLength)...)
}

// newOCSPRateLimitedCounter registers vx_cadno_ocsp_rate_limited_total on reg.
// Only while the responder is served, like the vx_cadno_ocsp_index_* series.
func newOCSPRateLimitedCounter(reg prometheus.Registerer) prometheus.Counter {
	c := prometheus.NewCounter(prometheus.CounterOpts{
		Namespace: constants.MetricsNamespace,
		Subsystem: "ocsp",
		Name:      "rate_limited_total",
		Help: "Total OCSP requests refused with RFC 6960 tryLater over HTTP 429 because their " +
			"client address was over ocsp_rate_limit, or was new while the limiter was already " +
			"tracking its maximum of addresses and no sweep freed room. Unlike " +
			"vx_cadno_ca_signing_shed_total, which counts the responder at capacity, this " +
			"counts clients over their own budget.",
	})
	reg.MustRegister(c)
	return c
}

// newDestructiveOperationsCounter registers vx_cadno_destructive_operations_total
// on reg and returns the hook api.Server.OnDestructiveOperation reports to.
// Every operation is published at zero from the start, because an increase()
// over a series that does not exist yet never fires.
func newDestructiveOperationsCounter(reg prometheus.Registerer) func(operation string, subjects int) {
	c := prometheus.NewCounterVec(prometheus.CounterOpts{
		Namespace: constants.MetricsNamespace,
		Name:      "destructive_operations_total",
		Help: "Total subjects revoked or cleaned through the API, by operation: revoke (by " +
			"subject or by serial), clean, or bulk-clean, which counts each subject. " +
			"Counted once the certificate is out of service, so a clean that revoked it and " +
			"could not delete it counts too. A burst means many credentials taken out of service at " +
			"once, which can be a compromised administrator credential, an operational mistake " +
			"or a routine bulk clean. The 'High rate of destructive operations detected' warning names a " +
			"client that sent one replica many separate requests in a short time; a single bulk clean does not log it. " +
			"See docs/ca-key-security.md.",
	}, []string{"operation"})
	for _, op := range api.DestructiveOperations {
		c.WithLabelValues(op)
	}
	reg.MustRegister(c)
	return func(operation string, subjects int) {
		c.WithLabelValues(operation).Add(float64(subjects))
	}
}

// serialNumberFormat parses cfg's serial_number_format, naming the key in the
// error an operator sees.
func serialNumberFormat(cfg *serverConfig) (api.SerialNumberFormat, error) {
	f, err := api.ParseSerialNumberFormat(cfg.SerialNumberFormat)
	if err != nil {
		return "", fmt.Errorf("invalid serial_number_format: %w", err)
	}
	return f, nil
}

// statusFingerprintAlgorithms parses cfg's status_fingerprint_algorithms,
// naming the key in the error an operator sees.
func statusFingerprintAlgorithms(cfg *serverConfig) ([]ca.FingerprintAlgorithm, error) {
	algs, err := ca.ParseFingerprintAlgorithms(cfg.StatusFingerprintAlgorithms)
	if err != nil {
		return nil, fmt.Errorf("invalid status_fingerprint_algorithms: %w", err)
	}
	return algs, nil
}

// newCSRRateLimitedCounter registers vx_cadno_csr_rate_limited_total on reg.
// Registered whatever csr_rate_limit says, since PUT /certificate_request is
// always served: with the limit off it stays at 0.
func newCSRRateLimitedCounter(reg prometheus.Registerer) prometheus.Counter {
	c := prometheus.NewCounter(prometheus.CounterOpts{
		Namespace: constants.MetricsNamespace,
		Subsystem: "csr",
		Name:      "rate_limited_total",
		Help: "Total CSR submissions (PUT /certificate_request) refused with HTTP 429 because " +
			"their client address was over csr_rate_limit, or was new while the limiter was " +
			"already tracking its maximum of addresses and no sweep freed room. Behind a " +
			"proxy that does not preserve client addresses every agent shares one budget, so " +
			"a rise there can be a fleet enrolling at once rather than a flood.",
	})
	reg.MustRegister(c)
	return c
}

// applyResponseFormats hands srv the settings in cfg that shape response
// bodies. It is a function of its own so that a spec can pin the whole join
// from configuration to server, which would otherwise sit inline in the
// server start-up where nothing can reach it. The start-up validation has
// already refused a bad serial_number_format or
// status_fingerprint_algorithms, so its error here is a backstop.
func applyResponseFormats(srv *api.Server, cfg *serverConfig) error {
	serialFmt, err := serialNumberFormat(cfg)
	if err != nil {
		return err
	}
	algs, err := statusFingerprintAlgorithms(cfg)
	if err != nil {
		return err
	}
	srv.PuppetDateTimeFormat = cfg.PuppetDateTimeFormat
	srv.SerialNumberFormat = serialFmt
	srv.StatusFingerprintAlgorithms = algs
	return nil
}

// minSigningConcurrency is the floor under the built-in CA signing bound.
// GOMAXPROCS alone would give a single-CPU container a bound of 1, serialising
// issuance behind the OCSP responder and making a certificate request wait on
// verifier traffic. Four keeps a small deployment working while staying far
// below anything that could saturate a signer.
const minSigningConcurrency = 4

// resolveSigningConcurrency maps a configured CA signing concurrency to the
// value handed to the CA, following the CSRRateLimit convention exactly: -1
// ("unset") takes the built-in default, an explicit 0 disables the bound, and
// positive values pass through.
//
// The default is max(4, GOMAXPROCS). Scaling with the CPU count is right for
// the two backends where a signature is CPU-bound — a software key in process,
// and the default isolated signer, where it is CPU-bound in the signer child —
// because past that point extra concurrency buys latency and memory rather
// than throughput. It is deliberately a safe ceiling and not a tuned value: the
// right number is a property of the deployment's signer, and for a remote one
// (ca_key_provider: openbao) an operator should set the limit to that signer's
// capacity. What the default guarantees is only that the number is finite,
// which is the property #274 is about.
func resolveSigningConcurrency(configured int) int {
	if configured >= 0 {
		return configured
	}
	return max(minSigningConcurrency, runtime.GOMAXPROCS(0))
}

// warnIfSigningBoundIsCPUDerived says so when the CA signing bound was left
// unset on a deployment whose signer is reached over the network.
//
// The default is CPU-shaped and the work is not. Under `ca_key_provider:
// openbao` every signature is a round trip to a Transit key, so GOMAXPROCS
// measures this host's cores and says nothing about what that key — possibly
// shared with other consumers — can sustain. On a well-provisioned node the
// derived number is likely far above what the provider wants, and the
// deployment has no way to notice.
//
// Deriving a *different* default instead would be worse: it would invent a
// number for a capacity vx-cadno cannot discover, which is exactly what #265
// declined to do and what resolveSigningConcurrency's own doc disclaims. So say
// it once, plainly, and leave the number to the operator who can measure it.
//
// Not warned for the isolated signer, which is the default topology: signing
// there is CPU-bound in the signer child, so a CPU-derived ceiling is the right
// shape and lowering it is a tuning rather than a correction.
//
// Serve only. The offline commands share applyCAConfig but sign one certificate
// at a time, so the bound never binds and the warning would be noise.
func warnIfSigningBoundIsCPUDerived(cfg *serverConfig, resolved int) {
	if !cfg.UsesOpenBao() || cfg.CASigningConcurrency >= 0 {
		return
	}
	slog.Warn("ca_signing_concurrency is unset, so the CA-key signing bound was derived from this "+
		"host's CPU count — which says nothing about what an OpenBao Transit key can sustain. "+
		"Set it to that signer's capacity; the bound is per process, so N replicas permit N times "+
		"this value against one shared key.",
		"ca_signing_concurrency", resolved,
		"derived_from", "GOMAXPROCS",
		"ca_key_provider", cfg.CAKeyProvider)
}

func main() {
	cmd := newRootCmd()
	if err := cmd.Execute(); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

// newRootCmd builds and returns the fully-configured root command, including
// all flag wiring. Extracted from main() so the command can be exercised in
// unit tests (e.g. argument validation) without invoking os.Exit.
func newRootCmd() *cobra.Command {
	var (
		caDir                   string
		autosignVal             string
		host                    string
		port                    int
		hostname                string
		daemon                  bool
		verbosity               int
		logFile                 string
		tlsCert                 string
		tlsKey                  string
		puppetServers           string
		puppetServerFile        string
		noPpCliAuth             bool
		clientRevocationPolicy  string
		noTLSRequired           bool
		allowPublicStatus       bool
		ocspURL                 string
		enableOCSP              bool
		crlURL                  string
		metricsListen           string
		csrRateLimit            int
		ocspRateLimit           int
		rateLimitIPv6Prefix     int
		caSigningConcurrency    int
		configFile              string
		encryptCAKey            bool
		insecureAllowWorldKeys  bool
		insecureAutosignPath    bool
		insecurePlainGenerate   bool
		caKeyPassphraseFile     string
		singleProcess           bool
		storageBackend          string
		etcdEndpoints           []string
		etcdKeyPrefix           string
		redisAddrs              []string
		redisSentinelMasterName string
		redisSentinelAddrs      []string
		redisKeyPrefix          string
		sqlDSN                  string
		sqlDSNFile              string
		caCertFile              string
		caKeyFile               string

		// CA key provider (--ca-key-provider) and --openbao-* flags. Grouped
		// into a struct with register/apply helpers so the flag→config mapping
		// is unit-testable (see flags_openbao_test.go); the mapping includes
		// security-relevant fields (TLS cert/key, role_id/secret_id) where a
		// silent transposition would be a credential/trust bug.
		obFlags openBaoFlagValues
	)

	cmd := &cobra.Command{
		Use:           "vx-cadno",
		Short:         "Certificate service for OpenVox and Puppet authentication",
		Version:       version.Full(),
		Args:          cobra.NoArgs,
		SilenceUsage:  true,
		SilenceErrors: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx, stop := signal.NotifyContext(cmd.Context(), syscall.SIGTERM, syscall.SIGINT)
			defer stop()

			// SIGHUP means "reload" for this service, but its default
			// disposition is to terminate. Claim it here, before any of the
			// slow startup work below — opening storage, waiting for the
			// signer to bootstrap a CA key, binding the listener — so a reload
			// that arrives while the CA is still coming up cannot kill it. The
			// channel is handed to whichever role can act on it; a signal that
			// arrives before then waits in the buffer rather than being fatal.
			// (The signer overrides this with signal.Ignore; see runSignerMode.)
			hupCh := make(chan os.Signal, 1)
			signal.Notify(hupCh, syscall.SIGHUP)
			defer signal.Stop(hupCh)

			// Service-manager notifications (sd_notify). Inert unless started
			// by a service manager that asked to be notified, so no
			// configuration or branching is needed anywhere below.
			notifier := sdnotify.New()
			defer func() { _ = notifier.Close() }()
			notifier.Status("Loading configuration")

			// --- Config loading (file → env → CLI flags) ---
			resolved, err := resolveServerConfigFile(configFile)
			if err != nil {
				return err
			}
			cfg, err := loadServerConfig(resolved)
			if err != nil {
				return err
			}

			// Apply explicitly-set CLI flags (highest precedence).
			if cmd.Flags().Changed("cadir") {
				cfg.CADir = caDir
			}
			if cmd.Flags().Changed("autosign-config") {
				cfg.AutosignConfig = autosignVal
			}
			if cmd.Flags().Changed("host") {
				cfg.Host = host
			}
			if cmd.Flags().Changed("port") {
				cfg.Port = port
			}
			if cmd.Flags().Changed("hostname") {
				cfg.Hostname = hostname
			}
			if cmd.Flags().Changed("verbosity") {
				cfg.Verbosity = verbosity
			}
			if cmd.Flags().Changed("logfile") {
				cfg.LogFile = logFile
			}
			if cmd.Flags().Changed("tls-cert") {
				cfg.TLSCert = tlsCert
			}
			if cmd.Flags().Changed("tls-key") {
				cfg.TLSKey = tlsKey
			}
			if cmd.Flags().Changed("puppet-server") {
				cfg.PuppetServer = puppetServers
			}
			if cmd.Flags().Changed("puppet-server-file") {
				cfg.PuppetServerFile = puppetServerFile
			}
			if cmd.Flags().Changed("no-pp-cli-auth") {
				cfg.NoPpCliAuth = noPpCliAuth
			}
			if cmd.Flags().Changed("client-revocation-policy") {
				cfg.ClientRevocationPolicy = clientRevocationPolicy
			}
			if cmd.Flags().Changed("no-tls-required") {
				cfg.NoTLSRequired = noTLSRequired
			}
			if cmd.Flags().Changed("allow-public-status") {
				cfg.AllowPublicStatus = allowPublicStatus
			}
			if cmd.Flags().Changed("ocsp-url") {
				cfg.OCSPUrl = ocspURL
			}
			if cmd.Flags().Changed("enable-ocsp") {
				cfg.EnableOCSP = enableOCSP
			}
			if cmd.Flags().Changed("crl-url") {
				cfg.CRLUrl = crlURL
			}
			if cmd.Flags().Changed("metrics-listen") {
				cfg.MetricsListen = metricsListen
			}
			if cmd.Flags().Changed("csr-rate-limit") {
				cfg.CSRRateLimit = csrRateLimit
			}
			if cmd.Flags().Changed("ocsp-rate-limit") {
				cfg.OCSPRateLimit = ocspRateLimit
			}
			if cmd.Flags().Changed("rate-limit-ipv6-prefix-length") {
				if err := checkRateLimitIPv6PrefixLength(rateLimitIPv6Prefix); err != nil {
					return err
				}
				cfg.RateLimitIPv6PrefixLength = rateLimitIPv6Prefix
			}
			if cmd.Flags().Changed("ca-signing-concurrency") {
				cfg.CASigningConcurrency = caSigningConcurrency
			}
			if cmd.Flags().Changed("encrypt-ca-key") {
				cfg.EncryptCAKey = encryptCAKey
			}
			if cmd.Flags().Changed("insecure-allow-world-readable-keys") {
				cfg.InsecureAllowWorldReadableKeys = insecureAllowWorldKeys
			}
			if cmd.Flags().Changed("insecure-allow-unsafe-autosign-path") {
				cfg.InsecureAllowUnsafeAutosignPath = insecureAutosignPath
			}
			if cmd.Flags().Changed("insecure-allow-plain-http-generate") {
				cfg.InsecureAllowPlainHTTPGenerate = insecurePlainGenerate
			}
			if cmd.Flags().Changed("ca-key-passphrase-file") {
				cfg.CAKeyPassphraseFile = caKeyPassphraseFile
			}
			if cmd.Flags().Changed("storage-backend") {
				cfg.StorageBackend = storageBackend
			}
			if cmd.Flags().Changed("etcd-endpoints") {
				cfg.EtcdEndpoints = etcdEndpoints
			}
			if cmd.Flags().Changed("etcd-key-prefix") {
				cfg.EtcdKeyPrefix = etcdKeyPrefix
			}
			if cmd.Flags().Changed("redis-addrs") {
				cfg.RedisAddrs = redisAddrs
			}
			if cmd.Flags().Changed("redis-sentinel-master-name") {
				cfg.RedisSentinelMasterName = redisSentinelMasterName
			}
			if cmd.Flags().Changed("redis-sentinel-addrs") {
				cfg.RedisSentinelAddrs = redisSentinelAddrs
			}
			if cmd.Flags().Changed("redis-key-prefix") {
				cfg.RedisKeyPrefix = redisKeyPrefix
			}
			if cmd.Flags().Changed("sql-dsn") {
				cfg.SQLDSN = sqlDSN
			}
			if cmd.Flags().Changed("sql-dsn-file") {
				cfg.SQLDSNFile = sqlDSNFile
			}
			if cmd.Flags().Changed("ca-cert-file") {
				cfg.CACertFile = caCertFile
			}
			if cmd.Flags().Changed("ca-key-file") {
				cfg.CAKeyFile = caKeyFile
			}
			applyOpenBaoFlagOverrides(cmd, cfg, &obFlags)
			// --- Validation ---
			if cfg.CADir == "" {
				return fmt.Errorf("--cadir is required (or set VX_CADNO_CADIR / cadir in config file)")
			}
			if err := cfg.CAKeyProviderConfig.Validate(); err != nil {
				return err
			}
			// Here, on the merged configuration and before the --daemon fork
			// and the role dispatch, so that a refusal reaches the operator
			// and comes before the signer writes a CA.
			if err := cfg.checkTLSPair(); err != nil {
				return err
			}
			if err := cfg.checkListenAddresses(); err != nil {
				return err
			}
			// loadServerConfig has refused a negative value everywhere but in
			// the settings a flag may have replaced since.
			if err := config.CheckNotNegative(cfg); err != nil {
				return err
			}
			// Only the frontend uses it, but it is checked here, before role
			// dispatch and the --daemon fork, so that a typo refuses where the
			// operator sees it and before the signer initialises the CA.
			if _, err := serialNumberFormat(cfg); err != nil {
				return err
			}
			// Checked here for the same reason, and because the CA uses it
			// too: the signer projects these fingerprints into the index.
			if _, err := statusFingerprintAlgorithms(cfg); err != nil {
				return err
			}

			absCADir, err := filepath.Abs(cfg.CADir)
			if err != nil {
				return fmt.Errorf("resolving --cadir: %w", err)
			}
			// Pure configuration, so checked by every process before the role
			// dispatch and the --daemon fork; see checkFileExport.
			if err := checkFileExport(cfg, absCADir, resolved); err != nil {
				return err
			}

			// Daemonise only when explicitly requested AND we aren't already the daemon child.
			// Note: --daemon is intentionally excluded from config file / env var support
			// because VX_CADNO_DAEMON is used internally as the fork signal.
			if daemon && os.Getenv("VX_CADNO_DAEMON") != "1" {
				// The child's stderr is discarded below, so this is the only
				// place the operator's terminal can see these warnings. The
				// child repeats them into the log it configures.
				warnSQLDSNPasswordOnCommandLine(cmd.Flags())
				warnUnknownEnv()
				// A service manager tracks the process it started; forking and
				// exiting makes the service look like it died the moment it
				// started. Under systemd, drop --daemon and use Type=notify.
				if notifier.Enabled() {
					slog.Warn("--daemon is incompatible with a service manager that expects notifications; " +
						"run in the foreground (Type=notify) instead")
				}
				// Check the single-instance rule here, in the process that still
				// has somewhere to print. The child's stdout and stderr are
				// discarded four lines below, so a refusal there is invisible:
				// the operator would be told "started in background", get exit 0,
				// and watch the child die silently. That is the deployment shape
				// most likely to hit a second-instance conflict getting the least
				// useful diagnostic, from the feature whose entire purpose is
				// naming the holder.
				//
				// A pre-flight rather than a handover. This takes the lock and
				// gives it straight back; the child takes the real one. Another
				// process could still win the gap between the two, and then the
				// child dies as silently as it always would have -- but the
				// ordinary case, a service already running against this store, is
				// now refused here, by name, before anything is forked.
				if err := preflightInstanceLock(ctx, cfg); err != nil {
					return err
				}
				// Same reasoning for key-material permissions: a refusal raised
				// past the fork is discarded with the child's stderr.
				// The launcher's own role, by construction: this block returns
				// before the role dispatch below, and a role child is never
				// started with --daemon.
				daemonWarnings, err := preflightKeyMaterial(ctx, cfg, "")
				if err != nil {
					return err
				}
				// And the same reasoning again for the opt-out's warning, which
				// is not a refusal and so does not return through cobra. The
				// child's stderr is /dev/null, so with no log_file configured
				// the one notice telling an operator their CA key is readable
				// by every local account would reach nobody at all. Say it here,
				// where there is still a terminal.
				if notice := keyPermInsecureNotice(daemonWarnings,
					cfg.InsecureAllowWorldReadableKeys); notice != "" {
					_, _ = fmt.Fprintln(cmd.ErrOrStderr(), notice)
				}
				// The autosign executable's path, for the same two reasons: a
				// refusal past the fork reaches nobody, and so would the
				// opt-out's warning without a log_file.
				autosignFindings, err := preflightAutosign(cfg)
				if err != nil {
					return err
				}
				if notice := autosignInsecureNotice(autosignFindings); notice != "" {
					_, _ = fmt.Fprintln(cmd.ErrOrStderr(), notice)
				}

				exe, err := os.Executable()
				if err != nil {
					return fmt.Errorf("failed to determine executable: %w", err)
				}
				c := exec.Command(exe, os.Args[1:]...) //nolint:gosec // G204: re-execs this same binary (os.Executable) with the operator's own os.Args to daemonize
				c.Env = append(daemonEnv(os.Environ()), "VX_CADNO_DAEMON=1")
				c.Stdin = nil
				c.Stdout = nil
				c.Stderr = nil
				if err := startDaemonChild(c); err != nil {
					return fmt.Errorf("failed to start daemon: %w", err)
				}
				_, _ = fmt.Fprintf(cmd.OutOrStdout(), "vx-cadno started in background (PID: %d)\n", c.Process.Pid)
				return nil
			}

			// --- Role dispatch (key isolation) ---
			role := os.Getenv("VX_CADNO_ROLE")

			// SECURITY: an unrecognised role must not fall through. Without this,
			// a typo -- a stale Environment= line, "fronted", "Frontend" -- skips
			// the launcher (role is non-empty) *and* skips the frontend's dial
			// (role is not "frontend"), so no signer is spawned, no remote signer
			// is wired, and the process serves the HTTP API with the CA private
			// key in its own address space. Exit code 0, no warning: the exact
			// inverse of the property this topology exists for, and of what
			// docs/ca-key-security.md promises. The whole fd contract is spent on
			// making a wrong *descriptor* refuse to start; a wrong role string
			// disabled the isolation those descriptors protect.
			switch role {
			case "", "signer", "frontend":
			default:
				return fmt.Errorf("unrecognised VX_CADNO_ROLE %q: expected \"signer\", \"frontend\", or unset", role)
			}

			// --- One running instance, unless the backend can coordinate more ---
			// A backend with distributed locking may run multiple instances, on
			// one host or on many; every other backend permits exactly one,
			// because nothing reconciles the serial index, OCSP cache and cached
			// CRL each process holds. AcquireInstanceLock decides which of those
			// this backend is by capability rather than by name, and is a no-op
			// for the former, so HA deployments are untouched.
			//
			// Taken here, before the role dispatch below, because the unit of
			// exclusion is the *instance* and not the process. With
			// VX_CADNO_ROLE unset this is either the launcher, which forks a
			// signer and a frontend that each open the store for themselves, or
			// the single-process server. Both are one instance. Taking it any
			// deeper -- in resolveRuntime, the obvious shared place -- would put
			// the launcher's two children in a race to lock their own parent
			// out, and the default topology on the default backend would
			// deadlock against itself at startup.
			//
			// Held until this process exits: the kernel drops the flock when the
			// descriptor closes, however the process ends.
			if role == "" {
				instanceLock, err := lockStoreInstance(ctx, cfg)
				if err != nil {
					return err
				}
				defer func() {
					if err := instanceLock.Unlock(); err != nil {
						slog.Warn("Failed to release the store's instance lock", "error", err)
					}
				}()
			}

			// --- Key material must not be readable by every local account ---
			// Before CA.Init, because on the default topology it is the signer
			// child that bootstraps the CA: a later check would write a fresh
			// private key into an already world-accessible store and refuse
			// afterwards.
			//
			// For every role, not only the launcher. A role process started by
			// hand is a topology the documentation describes, and it is the one
			// that holds the key; inheriting the parent's verdict across an
			// execve is not something a child can do, so each checks for itself.
			// NIST 800-53: SC-12 (Cryptographic Key Establishment and Management)
			keyPermWarnings, err := preflightKeyMaterial(ctx, cfg, role)
			if err != nil {
				return err
			}

			// Signer mode: load key, serve signing requests on socketpair, exit.
			if role == "signer" {
				return runSignerMode(ctx, cfg, absCADir, keyPermWarnings)
			}

			// The launcher (the default) and the single-process server are both
			// the process the operator started, so both configure logging here,
			// once, like the signer does. Without this the launcher ran on Go's
			// built-in default handler: its verbosity was fixed at info whatever
			// the operator set, so the debug line explaining why no memory
			// budget was divided could never appear, and its warnings bypassed
			// logfile entirely.
			if role == "" {
				closeLog, err := openRoleLogAndReport(cfg, processRole(role, singleProcess), keyPermWarnings)
				if err != nil {
					return err
				}
				defer closeLog()
				// Here rather than earlier, so that they reach logfile; and
				// only here, so the signer and frontend, which carry the same
				// argv and environment, do not repeat them.
				warnSQLDSNPasswordOnCommandLine(cmd.Flags())
				warnUnknownEnv()

				// Launcher mode: spawn isolated signer + frontend children.
				if !singleProcess {
					return runLauncher(cfg, notifier, hupCh)
				}
			}

			// Frontend mode (role=frontend) or single-process mode: run HTTP server.
			// In frontend mode, connect to the signer process via socketpair
			// (deferred to after storage setup so the CA cert can be read via
			// the overlay-aware storage service).
			var remoteSigner *signer.RemoteSigner

			// --- Logging setup, and the report that has to follow it --- (the
			// frontend's; single-process mode configured its own above)
			if role == "frontend" {
				closeLog, err := openRoleLogAndReport(cfg, roleFrontend, keyPermWarnings)
				if err != nil {
					return err
				}
				defer closeLog()
			}

			slog.Info("Starting vx-cadno",
				"cadir", absCADir,
				"host", cfg.Host,
				"port", cfg.Port,
				"verbosity", cfg.Verbosity,
			)

			// SECURITY: TLS enforcement: plain HTTP over a non-loopback
			// interface lets any on-path host inject forged certificates.
			// Refuse to start unless:
			//   (a) TLS is configured — either --tls-cert with --tls-key, or a
			//       self-provisioned config.serving_cert, which is TLS with
			//       neither of those set — or
			//   (b) the bind address is loopback-only, or
			//   (c) the operator explicitly opts out with --no-tls-required.
			// NIST 800-53: SC-8 (Transmission Confidentiality and Integrity), SC-23 (Session Authenticity)
			tlsConfigured := cfg.tlsEnabled()
			if !tlsConfigured {
				if !isLoopback(cfg.Host) && !cfg.NoTLSRequired {
					return errors.New("refusing to start: plain HTTP on a non-loopback address is vulnerable to certificate injection; enable TLS (--tls-cert/--tls-key, or a self-provisioned serving_cert), restrict to loopback (--host 127.0.0.1), or set --no-tls-required")
				}
				if cfg.NoTLSRequired && !isLoopback(cfg.Host) {
					slog.Warn("TLS is not configured on a non-loopback address; " +
						"certificate injection is possible. " +
						"Only use --no-tls-required behind a trusted TLS proxy or in test environments.")
				}
			}
			if msg := plainHTTPGenerateNotice(cfg, tlsConfigured); msg != "" {
				slog.Warn(msg)
			}
			if msg := noTLSRequiredNotice(cfg, tlsConfigured); msg != "" {
				slog.Warn(msg)
			}
			if msg := ocspURLWithoutResponderNotice(cfg); msg != "" {
				slog.Warn(msg, "ocsp_url", cfg.OCSPUrl)
			}
			if msg := plainHTTPAdminNotice(cfg, tlsConfigured); msg != "" {
				slog.Warn(msg)
			}
			// The sweep's interval is added to every overlap window in the worst
			// case, because a certificate becomes due between two passes and is
			// revoked on the later one. See supersededWindowWarning.
			if msg, args, warn := supersededWindowWarning(cfg); warn {
				slog.Warn(msg, args...)
			}

			// --- Storage, and the key provider when this role may reach the key ---
			// The frontend role proxies every signature to the isolated signer
			// process and must never construct a provider of its own: doing so
			// would open a second authenticated session to the key backend for a
			// key this process is specifically not allowed to use.
			//
			// The status is set before the open rather than after it: opening
			// is the part that can block for a long time on a database or
			// cluster backend, and naming the backend is what tells a systemd
			// operator watching a hung start which one is not answering. The
			// name is parsed authoritatively inside resolveRuntime, which
			// reports an unusable one as an error; here it only decides
			// whether the status can name the backend at all.
			if kind, kindErr := storage.ParseBackendKind(cfg.StorageBackend); kindErr == nil {
				notifier.Status(fmt.Sprintf("Opening the %s storage backend", kind))
			} else {
				notifier.Status("Opening the storage backend")
			}
			rt, err := resolveRuntimeForRole(ctx, cfg, role)
			if err != nil {
				return err
			}
			defer func() { _ = rt.Close() }()
			store := rt.Store
			// No EnsureDirs here: CA.Init's first storage step is EnsureDirs,
			// and nothing before it needs the store prepared. In the frontend
			// role the signer has done it by the time the handshake returns,
			// which is what makes the GetCACert below safe. A call here as well
			// ran the schema check twice on every start, each under its own
			// migration budget, and had the frontend contend with the signer
			// for the migration lock before it even began waiting for it.

			// Frontend-mode signer handshake: connect to the signer, then read
			// the CA cert through the storage service so an overlay-mounted
			// cert (e.g. a Kubernetes secret volume) is honoured. The PSK
			// handshake blocks until the signer finishes Init/bootstrap, so
			// store.GetCACert is guaranteed to succeed after it returns.
			if role == "frontend" {
				// This handshake blocks until the signer has finished
				// bootstrapping, which on a first run means waiting for a CA
				// key pair to be generated — worth saying out loud, since it
				// is the longest a cold start ever takes.
				notifier.Status("Waiting for the signer process to initialise")
				conn, err := dialSigner(ctx, cfg)
				if err != nil {
					return fmt.Errorf("connecting to signer process: %w", err)
				}
				certPEM, err := store.GetCACert(ctx)
				if err != nil {
					conn.Close()
					return fmt.Errorf("reading CA cert for remote signer: %w", err)
				}
				block, _ := pem.Decode(certPEM)
				if block == nil {
					conn.Close()
					return fmt.Errorf("failed to decode CA cert PEM")
				}
				caCert, err := x509.ParseCertificate(block.Bytes)
				if err != nil {
					conn.Close()
					return fmt.Errorf("parsing CA cert: %w", err)
				}
				rs := signer.NewRemoteSigner(conn, caCert.PublicKey)
				defer rs.Close()
				remoteSigner = rs
				slog.Info("Connected to isolated signer process")
			}

			// --- Autosign ---
			asCfg, err := autosignConfigFrom(cfg)
			if err != nil {
				return err
			}
			if asCfg.Mode == "true" {
				// SECURITY: Warn that autosign=true bypasses all CSR validation.
				// Any node that submits a CSR will receive a signed certificate
				// without any verification. This should only be used in isolated
				// test environments.
				// NIST 800-53: IA-5 (Authenticator Management)
				slog.Warn("SECURITY: autosign is set to 'true' -- ALL certificate signing requests will be automatically signed without validation. " +
					"This is dangerous in production. Use an autosign script or file-based allowlist instead.")
			}
			// SECURITY: Judge the autosign executable's path at startup, by
			// the rules ca.ResolveAutosignExecutable documents. CheckAutosign
			// repeats the check before every run; this is the startup half,
			// which refuses to serve unless insecure_allow_unsafe_autosign_path
			// turns its findings into warnings.
			// NIST 800-53: CM-5 (Access Restrictions for Change), SI-7 (Software, Firmware, and Information Integrity)
			if asCfg.Mode == "executable" {
				resolved, findings, err := checkAutosignExecutable(asCfg)
				if err != nil {
					return err
				}
				logAutosignExecutable(asCfg.FileOrPath, resolved, findings)
			}

			slog.Debug("Autosign config", "mode", asCfg.Mode, "path", asCfg.FileOrPath)

			// --- CA Initialisation ---
			myCA := ca.New(store, asCfg, cfg.Hostname)
			if err := applyCAConfig(myCA, cfg); err != nil {
				return err
			}
			warnIfSigningBoundIsCPUDerived(cfg, myCA.SigningConcurrency)

			// The certificates this CA keeps alive on behalf of OpenVox
			// components. Assembled before backgroundJobs, which is what
			// decides whether the reconcile loop runs at all, and fail-fast for
			// the reasons buildManagedCerts gives. Serve only: the offline
			// commands sign one certificate and exit, so a renewal loop has
			// nothing to do there.
			if err := attachManagedCerts(myCA, cfg, absCADir, resolved, store); err != nil {
				return err
			}

			// The CA's own serving certificate, when it issues its own. Built
			// here so that a configuration error is refused before anything
			// binds, and put into the same reconcile set so it renews on the
			// same loop a component certificate does -- the renewal is
			// identical, and only the startup and listener halves are not.
			serving, err := buildServingCert(cfg, absCADir, resolved, store)
			if err != nil {
				return err
			}
			if serving != nil {
				// First in the set. This is a preference now, not a guarantee,
				// and the distinction is worth keeping straight because it used
				// to be the other way round.
				//
				// It was load-bearing while provisionServingCert reconciled the
				// whole set under one budget: an entry placed after the
				// component certificates could have that budget spent before it
				// got a turn, and the startup died over someone else's routine
				// failure. It reconciles this entry alone now, so startup no
				// longer depends on where the entry sits.
				//
				// What ordering still buys is the background loop, which walks
				// the slice in order and runs its first pass immediately. Going
				// first means a renewal due for the certificate the listener is
				// presenting is not queued behind a slow component store. That
				// is a latency preference and costs nothing -- a delayed
				// renewal is not an outage, because the certificate being
				// renewed is still valid.
				myCA.ManagedCerts = append([]ca.ManagedCert{serving.entry}, myCA.ManagedCerts...)
			}

			// SECURITY: In frontend mode, use the remote signer: the CA private
			// key is never loaded into this process's address space.
			// NIST 800-53: SC-3 (Security Function Isolation)
			if remoteSigner != nil {
				myCA.ExternalSigner = remoteSigner
			} else if rt.KeyProvider != nil {
				// Single-process mode (--single-process) with an OpenBao key
				// provider: this is the one role, other than the isolated
				// signer child, that ever reaches the CA key -- and here that
				// "key" is a Transit key that never leaves OpenBao.
				myCA.KeyProvider = rt.KeyProvider
			}

			notifier.Status("Loading the inventory, CA certificate and CRL")
			if err := myCA.Init(ctx); err != nil {
				return fmt.Errorf("initialisation failed: %w", err)
			}
			// Here rather than in Init, so the serving process says it once
			// and the signer and offline subcommands, which also call Init, do
			// not repeat it.
			myCA.WarnUnissuableSubjects(ctx)
			// The same reasoning places this here: once per start, from the
			// process that serves.
			myCA.LogCAKeyAdvice()

			// Before anything binds, and fatal. A serving store that is absent
			// or unreadable leaves the listener with nothing to present, which
			// is the one way a managed certificate's routine self-healing
			// failure is not routine here.
			if serving != nil {
				notifier.Status("Issuing vx-cadno's own serving certificate")
				if err := provisionServingCert(ctx, myCA, serving); err != nil {
					return err
				}
			}

			// --- HTTP(S) Server ---
			srv := api.New(myCA)

			applyRateLimits(srv, cfg)
			srv.SignBatchLimit = 50 // Default max batch size for sign operations
			srv.PlainHTTP = generateRefusesPlainHTTP(cfg, tlsConfigured)
			srv.OCSPEnabled = cfg.EnableOCSP
			switch {
			case cfg.EnableOCSP && srv.OCSPRateLimit > 0:
				slog.Info("OCSP responder enabled at /ocsp", "rate_limit_per_minute", srv.OCSPRateLimit)
			case cfg.EnableOCSP:
				slog.Info("OCSP responder enabled at /ocsp without a rate limit (ocsp_rate_limit is 0)")
			default:
				slog.Info("OCSP responder disabled; /ocsp is not served (set enable_ocsp to serve it)")
			}
			if err := applyResponseFormats(srv, cfg); err != nil {
				return err
			}

			// Wire mTLS auth middleware when TLS is configured -- through the
			// same predicate the listener uses, so a self-provisioned CA
			// cannot come up serving HTTPS with no client authentication.
			if tlsConfigured {
				// Every trust domain this CA will accept a client from: its own
				// first, then each client_ca entry. buildAuthConfig owns the
				// assembly so that what the middleware trusts is decided in one
				// place a spec can call, rather than inline here where nothing
				// can reach it.
				authCfg, err := buildAuthConfig(cfg, myCA)
				if err != nil {
					return err
				}
				srv.AuthConfig = authCfg
			}

			addr := cfg.listenAddress()

			// --- Prometheus exporter ---
			// The exporter owns a private registry holding the Go/process
			// collectors, the CA/CRL/leaf certificate collector, and the HTTP
			// request metrics; vx_cadno_csr_rate_limited_total and
			// vx_cadno_destructive_operations_total are added to it below,
			// vx_cadno_ocsp_rate_limited_total while the responder is served,
			// and vx_cadno_openbao_authenticated where this process holds an
			// OpenBao key provider (single-process; the signer reports it
			// otherwise). When enabled, the API handler is instrumented so
			// vx_cadno_http_* counts requests to the Puppet API, while /metrics is
			// served on a separate listener (see metricsServer below).
			var exporter *metrics.Exporter
			if cfg.MetricsListen != "" {
				exporter = metrics.NewExporter(myCA, processRole(role, singleProcess), metricsOptions(cfg)...)
				if role == roleFrontend {
					addSiblingTelemetry(exporter, os.Getenv, remoteSigner)
				}
				// Nil, so nothing, on the frontend: the signer holds the
				// provider there and reports it over its RPC.
				exporter.Registry().MustRegister(keyProviderCollectors(myCA.KeyProvider)...)
				srv.OnDestructiveOperation = newDestructiveOperationsCounter(exporter.Registry())
				srv.OnCSRRateLimited = newCSRRateLimitedCounter(exporter.Registry()).Inc
				if cfg.EnableOCSP {
					srv.OnOCSPRateLimited = newOCSPRateLimitedCounter(exporter.Registry()).Inc
				}
			}
			handler := srv.Routes()
			if exporter != nil {
				handler = exporter.InstrumentHandler(handler)
			}

			server := newAPIServer(addr, handler)

			// Every goroutine this command starts from here on runs in
			// serveGoroutines, and returning by any path stops it: cancels its
			// context and waits for each goroutine to finish. Deferred here, after
			// the instance lock, the runtime and the remote signer have deferred
			// their own teardown, so it runs before any of them. None of these
			// goroutines can still be writing to the store once the lock that
			// makes this process the only writer has been released (#546).
			// HTTP handlers are not among them: one still running when
			// server.Shutdown's drain budget runs out is not waited for.
			serveGoroutines := newGoroutineGroup(ctx)
			defer serveGoroutines.Stop()

			// The metrics exporter, on its own listener. It runs over plain
			// HTTP regardless of the API's TLS configuration; operators should
			// bind it to loopback or a trusted management network. A bind failure
			// is logged but does not stop the CA from serving its primary API.
			// Started below, once the shutdown goroutine that stops it exists.
			var metricsServer *http.Server
			if exporter != nil {
				metricsServer = exporter.NewServer(cfg.MetricsListen)
			}

			// certs holds the operator-supplied TLS keypair, and stays nil in
			// two cases that are no longer the same: no TLS at all, and TLS
			// from a self-provisioned serving certificate, which the reconcile
			// loop owns. It is reachable by the reload handler below so a
			// renewed server certificate can be picked up without a restart --
			// which is also why the second case leaves it nil, since there is
			// no configured path for SIGHUP to re-read.
			var certs *certReloader
			if tlsConfigured {
				// Exactly one source, because the two are mutually exclusive:
				// the operator-supplied pair, re-read on SIGHUP, or the
				// self-provisioned holder the reconcile loop updates. certs
				// stays nil for the second, which is what leaves SIGHUP with
				// nothing to re-read -- correct, since there is no configured
				// path to re-read it from.
				getCertificate := serving.getCertificate()
				if getCertificate == nil {
					certs, err = newCertReloader(cfg.TLSCert, cfg.TLSKey)
					if err != nil {
						return err
					}
					getCertificate = certs.GetCertificate
				}

				caCertPEM, err := myCA.Storage.GetCACert(ctx)
				if err != nil {
					return fmt.Errorf("failed to read CA cert for TLS: %w", err)
				}
				caPool, err := buildClientCAPool(caCertPEM, srv.AuthConfig)
				if err != nil {
					return err
				}

				// SECURITY: TLS server configuration with mTLS support.
				// RequestClientCert allows public endpoints to work without a
				// client cert while the auth middleware enforces cert requirements
				// per-tier. MinVersion TLS 1.2 blocks legacy protocol downgrades.
				// The certificate comes from a callback rather than a fixed
				// list so it can be replaced on reload when it is renewed.
				// NIST 800-53: SC-8 (Transmission Confidentiality and Integrity),
				//              SC-23 (Session Authenticity), IA-3 (Device Identification)
				server.TLSConfig = &tls.Config{
					GetCertificate: getCertificate,
					ClientCAs:      caPool,
					ClientAuth:     tls.RequestClientCert,
					MinVersion:     tls.VersionTLS12,
				}

				k, v := servingCertLogAttr(serving, cfg)
				slog.Info("TLS enabled", k, v)
			}

			// Foreign client CRLs reload on their own timer, gated on client_ca
			// alone: an operator trusting a foreign issuer need not be running
			// anything else. Anchors deliberately do not reload — see
			// refreshClientCRLs. Started here rather than in backgroundJobs
			// because it needs the trust domains the auth config holds, the
			// same reason the Kubernetes exporter is started here.
			if cfg.ClientCAConfig.Enabled() && srv.AuthConfig != nil {
				var crlMetrics *clientCRLMetrics
				if exporter != nil {
					crlMetrics = newClientCRLMetrics(exporter.Registry())
				}
				// Publish vx_cadno_client_crl_usable before serving. The sets
				// themselves are already installed by buildTrustDomains, so this
				// is not about the first request -- it is that `== 0` cannot fire
				// on a series that does not exist, so a domain whose CRLs are
				// unusable from the very first load would otherwise go unalerted
				// until the first refresh tick.
				refreshClientCRLs(cfg, srv.AuthConfig.Domains, crlMetrics)
				// A refusal is the one unambiguous statement that clients are
				// being turned away for want of a CRL; load-time coverage can
				// only estimate it. Wired here because the api package holds no
				// metrics dependency.
				srv.AuthConfig.OnRevocationRefusal = crlMetrics.recordRefusal
				serveGoroutines.Go(func(ctx context.Context) {
					runClientCRLReloader(ctx, cfg, srv.AuthConfig.Domains, crlMetrics,
						cfg.ClientCRLRefreshInterval())
				})
			}

			// Before the jobs and the listener: the crl_chain.urls fetch job
			// releases this hold, and the readiness probe must never see a
			// moment where the CA is initialised but the hold not yet taken.
			if len(cfg.CRLChain.URLs) > 0 && myCA.HoldReadinessForUpstreamChain(ctx) {
				// Worded for every reason the hold is taken: an empty store, or
				// one whose chain could not be read, which the CA has already
				// logged on its own.
				slog.Warn("Readiness is held until a crl_chain.urls fetch round " +
					"stores an upstream CRL")
			}

			// Periodic upkeep. Which jobs a configuration runs is decided by
			// backgroundJobs, so that it can be asserted rather than inferred
			// from the shape of this block; each runs in serveGoroutines and
			// stops on shutdown.
			for _, job := range backgroundJobs(cfg, myCA) {
				serveGoroutines.Go(job.run)
			}

			// Optional Kubernetes export: publish the CA cert/CRL into the
			// configured Secrets/ConfigMaps. An invalid config block is rejected at
			// startup (fail-fast, as for StorageConfig); once past validation the
			// export is auxiliary — a client-init failure or a per-cycle export
			// error is logged but never stops the CA from serving. Runs in
			// serveGoroutines, so it stops on shutdown. Each replica runs its own
			// exporter; server-side apply makes concurrent writes from multiple
			// replicas idempotent.
			if cfg.KubernetesExport.Enabled() {
				if err := cfg.KubernetesExport.Validate(); err != nil {
					return fmt.Errorf("invalid kubernetes_export config: %w", err)
				}
				// Instrument the export only when the Prometheus exporter is
				// enabled; a nil Metrics disables recording.
				var k8sMetrics *k8sexport.Metrics
				if exporter != nil {
					k8sMetrics = k8sexport.NewMetrics(exporter.Registry())
				}
				startK8sExport(serveGoroutines, myCA, cfg.KubernetesExport, k8sMetrics,
					func() (*k8sexport.Exporter, error) {
						return k8sexport.NewInCluster(cfg.KubernetesExport, store, k8sMetrics)
					})
			}

			// Optional filesystem export: keep local copies of the CA cert/CRL
			// current. Validated before the fork (checkFileExport); from here on
			// it is auxiliary like the Kubernetes export -- a failed sync is
			// logged, counted and retried, never fatal. Each replica writes its
			// own host's files, so every instance runs one and none takes a lock.
			if cfg.FileExport.Enabled() {
				var fileMetrics *fileexport.Metrics
				if exporter != nil {
					fileMetrics = fileexport.NewMetrics(exporter.Registry())
				}
				startFileExport(serveGoroutines, cfg.FileExport, store, fileMetrics)
			}

			// Waits on the group's context rather than the command's, so that
			// returning early -- a failed bind, say -- stops both servers as
			// well as a signal does, and serveGoroutines.Stop does not wait for
			// ever on the metrics exporter.
			shutdownDone := make(chan struct{})
			serveGoroutines.Go(func(groupCtx context.Context) {
				<-groupCtx.Done()
				drain := cfg.shutdownDrain()
				// Tell the service manager this is a deliberate teardown, not
				// a crash, and how long it may take — so it waits for the
				// drain instead of killing connections mid-flight. Only when
				// it is one: the command's own context is cancelled by a
				// signal, and is still live when an error return stops the
				// group. Announcing a drain there would make "Shutting down"
				// the last status systemd shows, in place of the failure.
				if ctx.Err() != nil {
					slog.Info("Shutting down")
					notifier.Stopping(fmt.Sprintf("Shutting down: draining connections (up to %s)", drain))
				}
				shutdownCtx, cancel := context.WithTimeout(context.Background(), drain)
				defer cancel()
				if metricsServer != nil {
					if err := metricsServer.Shutdown(shutdownCtx); err != nil {
						slog.Warn("Metrics exporter shutdown error", "error", err)
					}
				}
				if err := server.Shutdown(shutdownCtx); err != nil {
					slog.Warn("HTTP server shutdown error", "error", err)
				}
				close(shutdownDone)
			})

			if metricsServer != nil {
				serveGoroutines.Go(func(context.Context) {
					// Bound explicitly, as the API's listener is below, so that
					// the exporter is announced only once it can be scraped.
					metricsLn, err := net.Listen("tcp", cfg.MetricsListen)
					if err != nil {
						slog.Error("Metrics exporter failed", "error", err)
						return
					}
					slog.Info("Prometheus metrics exporter enabled", "address", metricsLn.Addr().String(), "path", "/metrics")
					// Returns once the shutdown goroutine above has shut the server
					// down; a Shutdown that comes first makes this return at once.
					if err := metricsServer.Serve(metricsLn); err != nil && !errors.Is(err, http.ErrServerClosed) {
						slog.Error("Metrics exporter failed", "error", err)
					}
				})
			}

			// Bind the listener explicitly rather than letting ListenAndServe
			// do it, so readiness can be announced at the point the socket is
			// actually accepting connections. Anything ordered after this
			// service can then connect on its first attempt.
			notifier.Status("Starting the HTTP server")
			ln, err := net.Listen("tcp", addr)
			if err != nil {
				return fmt.Errorf("failed to listen on %s: %w", addr, err)
			}
			// What was bound, not what was asked for: port 0 has the kernel
			// choose one, and this and the status line are what report it.
			addr = ln.Addr().String()
			slog.Info("Listening", "address", addr)

			// SIGHUP re-reads the file-backed configuration: the TLS keypair
			// (so a renewed server certificate does not need a restart) and
			// the admin allow list.
			reloader := &configReloader{
				certs:     certs,
				auth:      srv.AuthConfig,
				staticCNs: cfg.PuppetServer,
				cnFile:    cfg.PuppetServerFile,
			}

			status := func() string {
				return newStatusReport(myCA, addr, tlsConfigured).line(time.Now()) + reloader.statusSuffix()
			}
			notifier.Ready(status())

			// Both run in serveGoroutines, so they stop on shutdown.
			serveGoroutines.Go(func(ctx context.Context) {
				runNotifyHeartbeat(ctx, notifier, heartbeatInterval(notifier), status)
			})
			serveGoroutines.Go(func(ctx context.Context) {
				runReloadWatcher(ctx, hupCh, notifier, reloader, status)
			})

			var serveErr error
			if tlsConfigured {
				serveErr = server.ServeTLS(ln, "", "")
			} else {
				serveErr = server.Serve(ln)
			}
			if serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
				return fmt.Errorf("server failed: %w", serveErr)
			}
			<-shutdownDone
			return nil
		},
	}

	f := cmd.Flags()
	f.StringVar(&configFile, "config", "", "Path to YAML config file (default: "+defaultConfigFile+" if it exists)")
	f.StringVar(&caDir, "cadir", "", "Directory for CA storage (or set VX_CADNO_CADIR)")
	f.StringVar(&autosignVal, "autosign-config", "", "Autosign configuration: 'true', 'false', or path to file/executable")
	f.StringVar(&host, "host", "0.0.0.0", "Address to listen on")
	f.IntVar(&port, "port", 8140, "Port to listen on")
	f.StringVar(&hostname, "hostname", "", "Hostname for the CA certificate CN (e.g. puppet.example.com)")
	f.BoolVar(&daemon, "daemon", false, "Run in background as a daemon (not recommended in containers)")
	f.IntVarP(&verbosity, "verbosity", "v", 0, "Verbosity: 0=Info 1=Debug 2=Trace")
	f.StringVar(&logFile, "logfile", "", "Log to file instead of stderr (implies daemon log destination)")
	f.StringVar(&tlsCert, "tls-cert", "", "Path to TLS server certificate PEM (enables HTTPS)")
	f.StringVar(&tlsKey, "tls-key", "", "Path to TLS server private key PEM (enables HTTPS)")
	f.StringVar(&puppetServers, "puppet-server", "", "Comma-separated list of puppet-server CNs allowed admin access")
	f.StringVar(&puppetServerFile, "puppet-server-file", "", "Path to a file of puppet-server CNs allowed admin access (one per line; # comments and blank lines ignored)")
	f.BoolVar(&noPpCliAuth, "no-pp-cli-auth", false, "Disable pp_cli_auth extension as an admin credential; require CN allow list only")
	f.StringVar(&clientRevocationPolicy, "client-revocation-policy", "", "Revocation checking for client_ca domains: require (default), check, or skip. Certificates signed by the CA certificate are always checked against its own CRL")
	f.BoolVar(&noTLSRequired, "no-tls-required", false, "Allow plain HTTP on non-loopback addresses (use only behind a trusted TLS proxy or in test environments)")
	f.BoolVar(&allowPublicStatus, "allow-public-status", false, "Allow unauthenticated GET /certificate_status (by default this route is admin-only)")
	f.StringVar(&ocspURL, "ocsp-url", "", "OCSP responder URL to embed in issued certificates (e.g. http://vx-cadno.example.com:8140/ocsp); does not enable the responder")
	f.BoolVar(&enableOCSP, "enable-ocsp", false, "Serve the unauthenticated OCSP responder at /ocsp (off by default; each nonced request costs a CA-key signature)")
	f.StringVar(&crlURL, "crl-url", "", "CRL distribution point URL to embed in issued certificates (e.g. http://vx-cadno.example.com:8140/puppet-ca/v1/certificate_revocation_list/ca)")
	f.StringVar(&metricsListen, "metrics-listen", "", "Address for the Prometheus metrics exporter (e.g. 127.0.0.1:9140 or :9140); empty disables it. Serves /metrics over plain HTTP on a separate listener; restrict to a trusted network as it reveals node hostnames")
	f.IntVar(&csrRateLimit, "csr-rate-limit", -1, "Max CSR submissions per IP per minute on the public PUT /certificate_request endpoint (0 disables; unset uses the default of 60)")
	f.IntVar(&rateLimitIPv6Prefix, "rate-limit-ipv6-prefix-length", 128, "Leading bits of an IPv6 client address that csr_rate_limit and ocsp_rate_limit count as one client (1-128; 128, the default, is per address; 64 shares one budget across a /64)")
	f.IntVar(&ocspRateLimit, "ocsp-rate-limit", -1, "Max OCSP requests per IP per minute while --enable-ocsp serves /ocsp; the excess gets RFC 6960 tryLater over HTTP 429 (0 disables; unset uses the default of 300)")
	f.IntVar(&caSigningConcurrency, "ca-signing-concurrency", -1, "Max concurrent CA-key signatures across issuance, CRL re-signing and the OCSP responder (0 disables the bound; unset uses max(4, GOMAXPROCS)). Lower it to a remote signer's capacity")
	f.BoolVar(&encryptCAKey, "encrypt-ca-key", false, "Encrypt the CA private key at rest (AES-256-GCM + Argon2id). Requires a passphrase source: --ca-key-passphrase-file or VX_CADNO_KEY_PASSPHRASE")
	f.BoolVar(&insecureAllowWorldKeys, "insecure-allow-world-readable-keys", false,
		"Start even when CA key material is readable by every local account, warning loudly instead of refusing. Treat the key as compromised if you need this")
	f.BoolVar(&insecureAutosignPath, "insecure-allow-unsafe-autosign-path", false,
		"Run the autosign executable even when someone other than root or vx-cadno's own user could replace it (an entry on its path they own, or a file or directory on it that is group- or world-writable), warning instead of refusing")
	f.BoolVar(&insecurePlainGenerate, "insecure-allow-plain-http-generate", false,
		"Let POST /generate return private keys when the server has no TLS (loopback bootstrap, or behind a TLS-terminating proxy). Without TLS there is no client authentication, so any caller gets the key")
	f.StringVar(&caKeyPassphraseFile, "ca-key-passphrase-file", "", "Path to file containing the CA key passphrase (first line used)")
	f.BoolVar(&singleProcess, "single-process", false, "Disable CA key isolation (run signer and frontend in a single process)")
	f.StringVar(&storageBackend, "storage-backend", "", "Storage backend: 'filesystem' (default), 'etcd', 'redis' (alias 'valkey'), 'sqlite', 'postgres', or 'mysql' (alias 'mariadb')")
	f.StringSliceVar(&etcdEndpoints, "etcd-endpoints", nil, "Comma-separated etcd cluster endpoints (e.g. https://etcd1:2379,https://etcd2:2379)")
	f.StringVar(&etcdKeyPrefix, "etcd-key-prefix", "", "etcd key namespace for vx-cadno (default: /puppet-ca)")
	f.StringSliceVar(&redisAddrs, "redis-addrs", nil, "Comma-separated Redis/Valkey addresses for direct connections (e.g. redis-0:6379)")
	f.StringVar(&redisSentinelMasterName, "redis-sentinel-master-name", "", "Redis Sentinel primary name; set to enable Sentinel-managed failover")
	f.StringSliceVar(&redisSentinelAddrs, "redis-sentinel-addrs", nil, "Comma-separated Redis Sentinel addresses (e.g. sentinel-0:26379,sentinel-1:26379)")
	f.StringVar(&redisKeyPrefix, "redis-key-prefix", "", "Redis key namespace for vx-cadno (default: puppet-ca)")
	f.StringVar(&sqlDSN, "sql-dsn", "", "SQL data source name: a SQLite path ('file:/srv/vx-cadno/ca.db') or a PostgreSQL or MySQL connection string (for PostgreSQL over TLS, sslmode=verify-full with sslrootcert). Every local user can read the command line, so give a DSN with a password via --sql-dsn-file, VX_CADNO_SQL_DSN or sql_dsn in the config file instead")
	f.StringVar(&sqlDSNFile, "sql-dsn-file", "", "Path to a file containing the SQL data source name (first line used), keeping a database password off the command line. Mutually exclusive with --sql-dsn")
	f.StringVar(&caCertFile, "ca-cert-file", "", "Keep the CA certificate at this local path regardless of storage backend")
	f.StringVar(&caKeyFile, "ca-key-file", "", "Keep the CA private key at this local path regardless of storage backend")
	registerOpenBaoFlags(f, &obFlags)

	// Offline subcommands. Cobra dispatches a known subcommand before applying
	// the root command's Args validator, so bare "vx-cadno" still means "run
	// the server" and cobra.NoArgs above still rejects stray arguments.
	cmd.AddCommand(newCSRCmd())
	cmd.AddCommand(newImportCACertCmd())
	cmd.AddCommand(newGenerateCmd())
	cmd.AddCommand(newRebuildInventoryHMACCmd())

	// Not an offline one: it checks a running server.
	cmd.AddCommand(newHealthcheckCmd())

	cliusage.MarkRequired(cmd)
	return cmd
}

// openBaoFlagValues holds the string targets for the --ca-key-provider and
// --openbao-* flags. Grouped so registerOpenBaoFlags and
// applyOpenBaoFlagOverrides can be exercised by a unit test independently of
// the full server startup in newRootCmd's RunE.
type openBaoFlagValues struct {
	caKeyProvider       string
	addr                string
	transitMount        string
	keyName             string
	tlsCAFile           string
	tlsCertFile         string
	tlsKeyFile          string
	authMethod          string
	appRoleMount        string
	appRoleRoleID       string
	appRoleRoleIDFile   string
	appRoleSecretIDFile string
	tokenFile           string
	k8sMount            string
	k8sRole             string
	k8sJWTFile          string
}

// warnSQLDSNPasswordOnCommandLine logs a warning when --sql-dsn carries a
// database password. The command line is world-readable through
// /proc/<pid>/cmdline and ps, and the launcher re-execs the signer and the
// frontend with the same arguments, so in the default topology the password is
// on show in three processes for as long as they run -- whichever backend is
// selected, since a DSN the backend ignores is still in argv. The warning names
// the routes that keep it private and never the DSN itself.
//
// Its callers decide where it is said: once by the launcher or single-process
// server, after its logger is configured so that logfile receives it, and once
// more by a --daemon parent before it forks, since that child's stderr is
// discarded. The signer and frontend never call it.
func warnSQLDSNPasswordOnCommandLine(flags *pflag.FlagSet) {
	dsn, err := flags.GetString("sql-dsn")
	if err != nil || !storage.DSNHasPassword(dsn) {
		return
	}
	slog.Warn("--sql-dsn contains a database password, which any local user can read from the process list; " +
		"use --sql-dsn-file, VX_CADNO_SQL_DSN or sql_dsn in the config file instead")
}

// registerOpenBaoFlags registers the --ca-key-provider and --openbao-* flags
// on f, binding them to v.
func registerOpenBaoFlags(f *pflag.FlagSet, v *openBaoFlagValues) {
	f.StringVar(&v.caKeyProvider, "ca-key-provider", "", "CA private key custody: 'file' (default) or 'openbao' (delegate key custody and signing to an OpenBao Transit key)")
	f.StringVar(&v.addr, "openbao-addr", "", "OpenBao server address as a full URI including scheme and port, e.g. https://openbao.example.com:8200 (http:// also accepted); used when --ca-key-provider openbao")
	f.StringVar(&v.transitMount, "openbao-transit-mount", "", "OpenBao Transit secrets engine mount path (default 'transit')")
	f.StringVar(&v.keyName, "openbao-key-name", "", "Name of the OpenBao Transit key that holds the CA private key")
	f.StringVar(&v.tlsCAFile, "openbao-tls-ca-file", "", "PEM CA bundle to verify the OpenBao server's certificate")
	f.StringVar(&v.tlsCertFile, "openbao-tls-cert-file", "", "Client certificate PEM for mTLS to OpenBao")
	f.StringVar(&v.tlsKeyFile, "openbao-tls-key-file", "", "Client private key PEM for mTLS to OpenBao")
	f.StringVar(&v.authMethod, "openbao-auth-method", "", "OpenBao auth method: 'approle', 'token', or 'kubernetes' (required when --ca-key-provider openbao; no default)")
	f.StringVar(&v.appRoleMount, "openbao-approle-mount", "", "AppRole auth method mount path (default 'approle')")
	f.StringVar(&v.appRoleRoleID, "openbao-approle-role-id", "", "AppRole role_id (or use --openbao-approle-role-id-file)")
	f.StringVar(&v.appRoleRoleIDFile, "openbao-approle-role-id-file", "", "Path to a file containing the AppRole role_id, read fresh on every login")
	f.StringVar(&v.appRoleSecretIDFile, "openbao-approle-secret-id-file", "", "Path to a file containing the AppRole secret_id, read fresh on every login")
	f.StringVar(&v.tokenFile, "openbao-token-file", "", "Path to a file containing a pre-issued OpenBao token (auth method 'token')")
	f.StringVar(&v.k8sMount, "openbao-kubernetes-mount", "", "Kubernetes auth method mount path (default 'kubernetes')")
	f.StringVar(&v.k8sRole, "openbao-kubernetes-role", "", "OpenBao Kubernetes auth role name")
	f.StringVar(&v.k8sJWTFile, "openbao-kubernetes-jwt-file", "", "Path to the projected ServiceAccount token (default: the standard in-cluster path), read fresh on every login")
}

// applyOpenBaoFlagOverrides overlays each explicitly-set (Changed) flag in v
// onto the matching cfg field. Only flags the operator actually passed take
// effect, preserving any value already resolved from the config file or the
// environment.
func applyOpenBaoFlagOverrides(cmd *cobra.Command, cfg *serverConfig, v *openBaoFlagValues) {
	set := func(flag string, apply func()) {
		if cmd.Flags().Changed(flag) {
			apply()
		}
	}
	set("ca-key-provider", func() { cfg.CAKeyProvider = v.caKeyProvider })
	set("openbao-addr", func() { cfg.OpenBao.Addr = v.addr })
	set("openbao-transit-mount", func() { cfg.OpenBao.TransitMount = v.transitMount })
	set("openbao-key-name", func() { cfg.OpenBao.KeyName = v.keyName })
	set("openbao-tls-ca-file", func() { cfg.OpenBao.TLSCAFile = v.tlsCAFile })
	set("openbao-tls-cert-file", func() { cfg.OpenBao.TLSCertFile = v.tlsCertFile })
	set("openbao-tls-key-file", func() { cfg.OpenBao.TLSKeyFile = v.tlsKeyFile })
	set("openbao-auth-method", func() { cfg.OpenBao.AuthMethod = v.authMethod })
	set("openbao-approle-mount", func() { cfg.OpenBao.AppRoleMount = v.appRoleMount })
	set("openbao-approle-role-id", func() { cfg.OpenBao.AppRoleRoleID = v.appRoleRoleID })
	set("openbao-approle-role-id-file", func() { cfg.OpenBao.AppRoleRoleIDFile = v.appRoleRoleIDFile })
	set("openbao-approle-secret-id-file", func() { cfg.OpenBao.AppRoleSecretIDFile = v.appRoleSecretIDFile })
	set("openbao-token-file", func() { cfg.OpenBao.TokenFile = v.tokenFile })
	set("openbao-kubernetes-mount", func() { cfg.OpenBao.KubernetesMount = v.k8sMount })
	set("openbao-kubernetes-role", func() { cfg.OpenBao.KubernetesRole = v.k8sRole })
	set("openbao-kubernetes-jwt-file", func() { cfg.OpenBao.KubernetesJWTFile = v.k8sJWTFile })
}

// ignoreReloadSignal makes this process immune to SIGHUP.
//
// The signer holds no reloadable configuration, but SIGHUP's default action is
// to terminate. Ignoring it means a reload signal delivered to the process
// group (rather than to the launcher alone) cannot take the CA key holder down
// and force a full restart.
//
// A function rather than a bare call inside runSignerMode so a spec can drive
// it: runSignerMode needs storage, a CA directory and a socketpair peer before
// it reaches this line, which is why the disposition went unasserted.
func ignoreReloadSignal() {
	signal.Ignore(syscall.SIGHUP)
}

// openSignerLog installs the signer's logger and returns the function that
// releases it, which is always non-nil. Unlike openRoleLog it never fails: a
// signer that cannot open its logfile falls back to stderr, because it should
// still come up holding the CA key. The fallback is labelled with the role too,
// and is a function of its own so a spec can reach it.
func openSignerLog(cfg *serverConfig) func() {
	logFile, err := setupLogger(cfg, roleSigner)
	if err != nil {
		slog.SetDefault(slog.New(slog.NewTextHandler(os.Stderr,
			&slog.HandlerOptions{Level: slog.LevelInfo})).With(metrics.RoleLabel, roleSigner))
		slog.Warn("Failed to open log file, using stderr", "error", err)
		return func() {}
	}
	if logFile == nil {
		return func() {}
	}
	return closeRoleLog(logFile)
}

// signerHandshakeTimeout is how long the frontend waits for the signer to
// finish initialising the CA and answer the handshake.
//
// Derived rather than fixed, because it sits between two sets of budgets and
// has to be ordered against both. Below it: the ceilings inside the signer's
// Init, each of which must fire first, since the signer's own error names the
// step that stuck and this one can only say that the signer has not answered.
// The largest of them is the migration run's, sql_migration_timeout_sec, which
// an operator may raise -- so a fixed figure would put the inversion #345 was
// about straight back, one level down. LockTimeout on top leaves room for one
// of the steps that follow the migration in Init, none of which has a larger
// ceiling. On a backend with no migration the bound is longer than it needs to
// be, which costs nothing: it only binds on a signer that has stopped.
// Above it: whatever supervises the start, which must outlast it, or the
// supervisor's kill arrives first and says nothing about the signer at all.
//
// A ceiling on a wedged signer, not an expected wait. A healthy signer answers
// in milliseconds on a warm start, and as soon as the CA key is generated on a
// first one.
//
// The migration budget comes from storage.SQLMigrationTimeout, the function the
// backend itself applies, so the two cannot disagree about what a setting means.
//
// It has a floor of two LockTimeouts, so the bound never drops below three
// minutes. A healthy signer on a contended cold start waits out a peer's
// hmac-key lock and then its bootstrap lock, one LockTimeout each, before it
// generates the CA key; an operator who lowers sql_migration_timeout_sec to fail
// fast on a stuck migration must not also cut that start off.
func signerHandshakeTimeout(cfg *serverConfig) time.Duration {
	return max(storage.SQLMigrationTimeout(cfg.SQLMigrationTimeoutSec), 2*ca.LockTimeout) + ca.LockTimeout
}

// dialSignerConn is signer.DialConn, as a variable so a spec can stand in for
// the signer: the real one needs the launcher's descriptors on fds 3 and 4.
var dialSignerConn = signer.DialConn

// dialSigner is the frontend's wait for the signer, under the bound
// signerHandshakeTimeout derives and the caller's context, logging why it
// failed when it does.
//
// Logged as well as returned, because the returned error reaches stderr only:
// under --daemon that is /dev/null, and with a log_file the frontend's log would
// otherwise end on the line announcing the wait. A refused signer proof is in
// that set too, and it is the one an operator most needs a record of. A
// cancelled context is not logged, since the shutdown already says why.
func dialSigner(ctx context.Context, cfg *serverConfig) (net.Conn, error) {
	timeout := signerHandshakeTimeout(cfg)
	slog.Info("Waiting for the signer process to finish initialising", "timeout", timeout)
	conn, err := dialSignerConn(ctx, timeout)
	switch {
	case err == nil:
		return conn, nil
	case errors.Is(err, signer.ErrHandshakeTimeout):
		slog.Error("Gave up waiting for the signer process", "error", err)
	case ctx.Err() != nil:
	default:
		slog.Error("Could not connect to the signer process", "error", err)
	}
	return nil, err
}

// runSignerMode runs the isolated CA key signer process. It initializes the CA
// (bootstrapping on first run), then serves signing requests over the inherited
// socketpair fd. The signer has no network exposure; it only communicates with
// the frontend via the pre-connected Unix socketpair.
//
// IMPORTANT: The signer calls Init() which handles bootstrapping. The PSK
// handshake in signer.Serve() happens AFTER Init completes, so the frontend
// can safely read the CA cert from disk once the handshake succeeds.
func runSignerMode(ctx context.Context, cfg *serverConfig, absCADir string,
	keyPermWarnings []storage.KeyPermWarning) error {
	defer openSignerLog(cfg)()

	// Say what the preflight found, now that a logger exists. The signer is the
	// process that loads the CA private key, and it is startable on its own --
	// a topology the preflight's own comment names as supported. Reporting only
	// from the launcher and the frontend left a hand-started signer silent about
	// a store it had just judged, including the shouting one under the opt-out.
	logKeyPermissions(keyPermWarnings, cfg.InsecureAllowWorldReadableKeys)

	ignoreReloadSignal()

	slog.Info("Starting the signer process",
		"cadir", absCADir,
		"pid", os.Getpid(),
	)

	key, rt, err := initSignerKey(ctx, cfg)
	if err != nil {
		return err
	}
	defer func() { _ = rt.Close() }()

	slog.Info("Signer initialised, serving signing requests")
	return signer.Serve(key, keyProviderCollectors(rt.KeyProvider)...)
}

// initSignerKey runs CA initialisation and returns the key the signer serves,
// having already released everything only initialisation needed.
//
// Bootstrapping is why the signer opens a storage backend at all: it is the
// process holding the CA key, so it is the process that has to write a new CA
// out on first run. On every subsequent start the work is a load — the serial
// index, the CRL cache and the certificate index are built and then never read
// again, because the only RPCs this process answers are Sign(digest), which
// needs a crypto.Signer and nothing else, and Metrics, which reads only the Go
// runtime's own statistics. Left to the deferred Close in the caller,
// the backend handle and its connection pool stayed open for the process
// lifetime for no reader.
//
// What that costs is modest and worth stating honestly: the indexes are
// single-digit MiB at a ten-thousand-certificate fleet. The connection pool is
// the part that is not ours to spend — a configured sql_max_open_conns is
// doubled per replica against the database's own max_connections (#304 is the
// other half of that multiplication) — and the released heap only becomes RSS
// the container gets back because FreeOSMemory asks for it.
//
// The caller still owns the returned runtime and must Close it: under an
// OpenBao Transit provider the returned Signer is backed by the token manager,
// which is in the key-lifetime group and is deliberately still running. The
// runtime rather than a bare closer so the split is assertable — see
// caRuntime.CloseStore.
func initSignerKey(ctx context.Context, cfg *serverConfig) (crypto.Signer, *caRuntime, error) {
	// The signer role always holds the CA key, so it resolves its runtime with
	// the key provider enabled.
	//
	// SECURITY: when an OpenBao provider is configured the CA's own private key
	// is never loaded here at all -- it lives in the Transit engine, and only a
	// digest ever crosses the wire to sign it. That is the same security
	// posture class as the local-key case (key confined to this isolated
	// process), extended one step further: the key doesn't exist in this
	// process either.
	return initSignerKeyWith(ctx, cfg, func(ctx context.Context, cfg *serverConfig) (*caRuntime, error) {
		return resolveRuntime(ctx, cfg, true)
	})
}

// initSignerKeyWith is initSignerKey with runtime resolution injected.
//
// The seam exists for the one thing that decides whether this change is correct
// and that no ordinary test can see: a key-lifetime closer. With a local PEM key
// there is nothing in the key group, so closing the whole runtime here and
// closing only its store half are indistinguishable — every spec passes either
// way, and the deployment that breaks is the Transit one, on its first
// signature, in production. A resolver that hangs a closer it can watch on the
// key group makes the distinction observable without an OpenBao server.
func initSignerKeyWith(ctx context.Context, cfg *serverConfig, resolve runtimeResolver) (crypto.Signer, *caRuntime, error) {
	rt, err := resolve(ctx, cfg)
	if err != nil {
		return nil, nil, err
	}

	key, err := initCAForSigner(ctx, rt, cfg)
	if err != nil {
		_ = rt.Close()
		return nil, nil, err
	}

	// Store-lifetime only. Init is the last reader of the backend in this
	// process; the key provider's session, when there is one, has to keep
	// running for every signature from here on.
	closeErr := rt.CloseStore()
	if closeErr != nil {
		// Not fatal. The CA exists, the key is in hand, and refusing to serve
		// because a handle nobody will use again closed untidily would turn a
		// leak into an outage.
		slog.Warn("Failed to close the signer's storage backend after initialisation", "error", closeErr)
	}

	// Ask for the heap back rather than waiting for the background scavenger.
	// One call, at the one moment this process's live set collapses and stops
	// growing: from here it allocates a signature at a time and nothing else,
	// so there is no later allocation to reuse the pages the indexes occupied.
	// It is the difference between a transient peak and a persistent RSS
	// against the tree's divided GOMEMLIMIT.
	//
	// Debug rather than Info: it says nothing an operator needs on a healthy
	// start, and the question it does answer — whether this build reached the
	// release path at all — is the one profiling cannot. store_closed carries
	// CloseStore's actual result rather than a constant: the branch above means
	// there is a result to carry, and a field hardcoded true would report
	// success on the very path that has just logged a failure.
	//
	// Its neighbour is named for a request, not an outcome, and the two are not
	// inconsistent for that. FreeOSMemory returns nothing and promises only an
	// attempt, so there is no result to carry and no honest way to say whether
	// the pages actually went back. An operator whose RSS did not fall wants to
	// know this line ran, and must not read it as proof the reclaim succeeded.
	debug.FreeOSMemory()
	slog.Debug("Released the signer's initialisation state",
		"store_closed", closeErr == nil, "os_memory_release_requested", true)

	return key, rt, nil
}

// initCAForSigner builds the CA, initialises it, and returns only the key.
//
// A function rather than statements in its caller's frame, and deliberately not
// for the reason it looks like: Go's collector works from liveness rather than
// scope, so a *ca.CA whose last use has passed is collectable either way, and
// this is not a claim that writing it inline would leak. What the boundary buys
// is that the CA cannot be reached again by a later edit. It owns the serial
// index, the OCSP cache and the CRL cache built during Init, and in a function
// that goes on to serve for the process lifetime a single added line mentioning
// it would keep all of that resident with nothing to report it.
func initCAForSigner(ctx context.Context, rt *caRuntime, cfg *serverConfig) (crypto.Signer, error) {
	// Full CA initialization: handles bootstrap on first run, loads existing
	// CA on subsequent runs. This writes ca_crt.pem, CRL, inventory, etc.
	myCA := ca.New(rt.Store, ca.AutosignConfig{}, cfg.Hostname)
	if err := applyCAConfig(myCA, cfg); err != nil {
		return nil, err
	}
	myCA.KeyProvider = rt.KeyProvider

	if err := myCA.Init(ctx); err != nil {
		return nil, fmt.Errorf("signer initialisation failed: %w", err)
	}
	return myCA.CAKey, nil
}

// warnDuplicateCertsWithAutosign logs the consequence of combining
// allow_duplicate_certs with any autosign mode: a CSR for a subject that
// already holds a certificate is signed as soon as the autosign policy admits
// it, from whoever submitted it, and the certificate it replaces stays valid.
// Each setting is documented on its own; the combination is what an operator
// may not have weighed.
func warnDuplicateCertsWithAutosign(asCfg ca.AutosignConfig, allowDuplicateCerts bool) {
	if !allowDuplicateCerts || asCfg.Mode == "off" || asCfg.Mode == "" {
		return
	}
	slog.Warn("allow_duplicate_certs is on with autosigning enabled: a CSR the autosign policy admits is signed "+
		"even for a subject that already holds a certificate, and the certificate it replaces is not revoked",
		"autosign_mode", asCfg.Mode)
}
