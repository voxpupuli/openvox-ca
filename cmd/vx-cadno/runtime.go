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
	"fmt"
	"io"
	"path/filepath"

	"github.com/voxpupuli/vx-cadno/internal/ca"
	"github.com/voxpupuli/vx-cadno/internal/storage"
)

// caRuntime is the storage and key-provider pair described by a resolved
// server configuration: everything an operation needs to reach this CA's
// material, short of running an HTTP listener.
//
// It exists so that offline subcommands reach the configured backend and key
// provider through exactly the same code the server uses. The alternative —
// each subcommand assembling its own storage and provider — is how a CLI ends
// up quietly supporting a different subset of backends from the daemon, which
// is the failure mode vx-cadno-ctl already has (it can only ever address a
// local filesystem directory).
type caRuntime struct {
	// Store is the storage service for the configured backend.
	Store *storage.StorageService
	// KeyProvider is non-nil only when ca_key_provider names one. A nil
	// provider means the CA key is a local PEM blob reached through Store.
	KeyProvider ca.KeyProvider

	// Closers are held in two groups rather than one list because the two
	// things a runtime owns do not always stop being needed at the same moment.
	// storeClosers releases the backend handle and anything hung on it;
	// keyClosers releases the session a key provider holds open. Every caller
	// but one wants both at once and calls Close; the isolated signer parts
	// them, and CloseStore says why.
	storeClosers []func() error
	keyClosers   []func() error
}

// Close releases everything resolveRuntime opened: the key-lifetime group
// first, then the store-lifetime group, each in reverse. Safe to call on a
// partially-constructed runtime, and safe after CloseStore — running a group
// empties it, so nothing closes twice.
func (r *caRuntime) Close() error {
	firstErr := runClosers(&r.keyClosers)
	if err := r.CloseStore(); err != nil && firstErr == nil {
		firstErr = err
	}
	return firstErr
}

// CloseStore releases the store-lifetime group — the backend handle, and any
// instance lock hung on it — and leaves a key provider's session running.
//
// For the one caller whose two halves genuinely part company. The isolated
// signer opens a backend solely so ca.Init can bootstrap or load, and then
// answers Sign(digest) from a crypto.Signer for the rest of the process
// lifetime. Under a local PEM key that Signer owes the store nothing once Init
// has read it; under an OpenBao Transit provider it is backed by the token
// manager, whose session has to outlive the store by exactly this much.
//
// That asymmetry is why this is a split and not a reordering. Moving Close
// earlier would take Transit's token manager with it, and the resulting signer
// would pass every test that does not configure Transit while failing on the
// first signature in a deployment that does.
//
// Store is deliberately left set and closed rather than nilled. The backends
// that own anything report their own error on use after Close, so the state is
// observable — which is what lets a spec assert the store really was released
// instead of only that a reference was dropped. A nil would turn the same
// mistake into a panic in the process holding the CA key.
//
// Idempotent; a later Close runs only what is left.
func (r *caRuntime) CloseStore() error {
	return runClosers(&r.storeClosers)
}

// runClosers runs a closer group in reverse and empties it, returning the first
// error. Emptying is not tidiness: it is what makes CloseStore idempotent and
// keeps the Close that follows it from closing a backend handle twice.
func runClosers(group *[]func() error) error {
	closers := *group
	*group = nil
	var firstErr error
	for i := len(closers) - 1; i >= 0; i-- {
		if err := closers[i](); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

// runtimeResolver resolves the storage and key provider a subcommand operates
// on. Subcommands take one rather than calling resolveRuntime directly so a
// test can substitute a provider that fails as only a real backend would.
type runtimeResolver func(ctx context.Context, cfg *serverConfig) (*caRuntime, error)

// keyProviderResolver builds the CA key provider and returns the closer that
// releases the session behind it.
//
// The closer rather than the *openbao.TokenManager that owns it, because
// releasing the session is the only thing resolveRuntime does with it. Naming
// the narrower thing is what lets a spec supply one.
type keyProviderResolver func(ctx context.Context, cfg *serverConfig) (closeSession func() error, provider ca.KeyProvider, err error)

// newKeyProvider is the seam resolveRuntime reaches the key backend through. A
// variable so a spec can drive its success path; it is the real thing
// everywhere else.
//
// The assignment it feeds decides whether the store/key split is correct at
// all — the session's closer must join the key-lifetime group, or CloseStore
// tears down the token manager the signer signs every certificate with. Nothing
// could reach it: every test that configures OpenBao points at a deliberately
// unreachable address so newOpenBaoKeyProvider fails, which is right for what
// those specs assert and leaves this branch unexecuted with err == nil. The
// assignment was therefore invisible — a mutation filing it under storeClosers
// compiled, passed the whole suite, and broke Transit in production. Same
// reason as logCloseErrOut: a branch nothing can drive is a branch nothing can
// defend.
var newKeyProvider keyProviderResolver = func(ctx context.Context, cfg *serverConfig) (func() error, ca.KeyProvider, error) {
	tm, provider, err := newOpenBaoKeyProvider(ctx, cfg)
	if err != nil {
		return nil, nil, err
	}
	return tm.Close, provider, nil
}

// resolveRuntime builds the storage service and, when one is configured, the CA
// key provider, from an already-resolved server configuration.
//
// Configuration *loading* is deliberately not part of this: the server and each
// subcommand expose different flag sets, so they resolve cfg themselves and
// hand the result here. What this owns is the part that must not vary —
// backend-spec construction and provider wiring.
//
// withKeyProvider is explicit at every call site rather than inferred, because
// the distinction is security-relevant: the frontend role must not reach the CA
// key, and a caller that silently got a provider it should not have would open
// an authenticated session to the key backend without anything failing.
//
// The caller must Close the returned runtime.
func resolveRuntime(ctx context.Context, cfg *serverConfig, withKeyProvider bool) (*caRuntime, error) {
	if cfg.CADir == "" {
		return nil, fmt.Errorf("cadir is required (set --cadir, VX_CADNO_CADIR, or cadir in the config file)")
	}
	absCADir, err := filepath.Abs(cfg.CADir)
	if err != nil {
		return nil, fmt.Errorf("resolving cadir: %w", err)
	}

	if err := cfg.CAKeyProviderConfig.Validate(); err != nil {
		return nil, err
	}

	rt := &caRuntime{}

	backendSpec, err := buildBackendSpec(cfg, absCADir)
	if err != nil {
		return nil, fmt.Errorf("invalid storage backend config: %w", err)
	}
	store, err := storage.NewServiceFromSpec(backendSpec)
	if err != nil {
		return nil, fmt.Errorf("failed to initialise storage backend: %w", err)
	}
	rt.Store = store
	rt.storeClosers = append(rt.storeClosers, store.Backend().Close)

	if withKeyProvider && keyLivesAtProvider(cfg) {
		closeSession, provider, err := newKeyProvider(ctx, cfg)
		if err != nil {
			_ = rt.Close()
			return nil, fmt.Errorf("initialising OpenBao key provider: %w", err)
		}
		rt.KeyProvider = provider
		// The key-lifetime group, not the store's: the signer goes on signing
		// through this session long after CloseStore has released the backend.
		rt.keyClosers = append(rt.keyClosers, closeSession)
	}

	return rt, nil
}

// lockStoreInstance takes the store-wide lock permitting one running instance,
// opening the configured store for no other purpose and closing it again at
// once.
//
// Used by the two entry points that have no runtime of their own to hang the
// lock on: the launcher, which forks children that open the store themselves,
// and the single-process server, which opens it moments later. Closing the
// store here is deliberate and safe — the lock is an flock(2) on a descriptor
// the Unlocker owns outright, so it outlives the backend handle that led us to
// it. That is what keeps a cluster backend from carrying a connection it has no
// use for: the probe dials, answers "distributed", and everything opened for it
// is released before the server proper starts.
//
// The caller must Unlock for as long as it intends to be the running instance.
func lockStoreInstance(ctx context.Context, cfg *serverConfig) (storage.Unlocker, error) {
	rt, err := resolveRuntime(ctx, cfg, false)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rt.Close() }()
	return rt.Store.AcquireInstanceLock(ctx)
}

// preflightInstanceLock reports whether another instance already holds the
// store, without keeping the lock.
//
// For the one caller that is about to hand startup to a process whose
// diagnostics nobody will read: `--daemon` discards the child's stderr, so a
// refusal raised there reaches no one. Taking the lock and immediately
// releasing it answers the question while there is still somewhere to print the
// answer. It is a check, not a guarantee -- the child takes the real lock, and
// the gap between the two belongs to whoever wants it.
func preflightInstanceLock(ctx context.Context, cfg *serverConfig) error {
	ul, err := lockStoreInstance(ctx, cfg)
	if err != nil {
		return err
	}
	return ul.Unlock()
}

// preflightKeyMaterial opens the store and raises, in the parent, every refusal
// about the CA's key material that would otherwise be raised too late to be
// seen. Two of them today: the permissions of everything holding key material,
// and whether the passphrase this CA will need can be resolved at all.
//
// They are one function because they share one store open and, more to the
// point, the same two reasons for being here rather than in CA.Init -- the
// passphrase refusal was added to Init without them, and the result was an
// operator being told the CA had started when it could never start.
//
// It runs in the parent, before the role dispatch, for two reasons that both
// have to hold:
//
//   - **Before anything writes a key.** On the default topology the signer
//     child is what bootstraps the CA, so a check placed after CA.Init would
//     mint a fresh private key into an already world-accessible store and only
//     then decline to serve it. The exposure would have happened on disk before
//     the refusal was printed.
//   - **Where there is still somewhere to print.** `--daemon` discards the
//     child's stderr, so a refusal raised past the fork reaches nobody: the
//     operator is told "started in background", gets exit 0, and watches the
//     CA never come up. Same reasoning as preflightInstanceLock above, and the
//     same remedy.
//
// The store is opened and closed again; the children open it for themselves.
//
// ca_key_passphrase_file is handed in because nothing in the store knows it
// exists: it is a secret the operator names in the server's configuration, and
// it unlocks the encrypted CA key, so world access to it is the same finding as
// world access to the key.
//
// CodeQL reports this argument, and the reports are dismissed rather than fixed.
// go/clear-text-logging traces cfg.CAKeyPassphraseFile to the slog calls in
// logKeyPermissions and calls it a secret reaching a log. What it has is the
// field *name*: the value is a path. CheckKeyPermissions reaches it with
// Lstat/Stat and never opens it, and KeyPermWarning carries only Path, Mode,
// Unreadable and Err -- so no file contents exist anywhere in the flow to leak.
// Naming the file is the whole point of the message, since the operator has to
// chmod it.
//
// Dismissed per alert (#62, #64-#67, all "false positive") rather than excluded
// by rule in .github/codeql/codeql-config.yml. That file excludes
// go/log-injection and states the standard an exclusion has to meet: it is only
// as good as the invariant beneath it, and it is silent where a dismissal is at
// least visible. go/log-injection has that invariant, enforced by a depguard
// rule and a spec. This has none to offer -- the argument here is about four
// call sites, not about a whole rule being mismodelled -- and excluding
// go/clear-text-logging would silence a real passphrase-content leak for ever.
//
// If this function or logKeyPermissions is reshuffled enough for CodeQL to file
// the alerts afresh, they come back: dismissals attach to alerts, not to code.
// Re-dismiss with the reasoning above rather than reaching for the exclusion.
//
// The findings come back with the error so the caller can log them once a logger
// exists. Nothing is logged here: at this point in startup the default handler is
// still Go's own, so a record emitted now would miss a configured logfile.
// The role is taken as an argument rather than read from the environment here,
// and it decides only the passphrase half. The permission check runs for every
// role: each process judges the store it is about to use, because a verdict
// cannot be inherited across an execve.
//
// The passphrase half asks roleMayReachCAKey, which is the same predicate that
// decides whether a process is handed a key provider at all. A process that may
// not reach the CA key never decrypts it, so demanding a passphrase from it
// refuses a configuration that is not only valid but better: the frontend
// proxies every signature to the signer over IPC and has no use for the secret.
// Requiring one there would be a credential demanded of a process specifically
// forbidden from using it.
//
// That matters beyond tidiness. #477 removes the passphrase variable from the
// frontend child's environment, which is the right thing for it to do, and with
// an unconditional check here the frontend would refuse to start and take the
// whole CA down with it on a passphrase supplied only through the environment.
// Neither change is wrong alone and the two do not touch the same lines, so
// nothing would have surfaced it at merge time; integration found it by running
// the server. Asking the predicate rather than naming the frontend is what keeps
// the two gates from drifting: a later role that does not hold the key inherits
// the right behaviour without anybody remembering this.
func preflightKeyMaterial(ctx context.Context, cfg *serverConfig, role string) ([]storage.KeyPermWarning, error) {
	rt, err := resolveRuntime(ctx, cfg, false)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rt.Close() }()

	warnings := rt.Store.CheckKeyPermissions(cfg.CAKeyPassphraseFile)
	if err := refuseOnKeyPermissions(warnings, cfg.InsecureAllowWorldReadableKeys); err != nil {
		return warnings, err
	}
	if !roleMayReachCAKey(role) {
		return warnings, nil
	}
	return warnings, refuseOnMissingPassphrase(ctx, rt, cfg)
}

// refuseOnMissingPassphrase refuses when the CA will need a key passphrase and
// no source for one is configured.
//
// Whether it will need one is a question about the stored key, not about
// encrypt_ca_key: loadCAKeyFromDisk resolves a passphrase whenever the stored
// PEM is an encrypted block, so an operator who turns encrypt_ca_key off while
// the key on disk stays encrypted still needs one, and an operator whose stored
// key is plaintext does not need one even with the setting on. Reading the key
// is therefore the only way to ask the question the server will actually ask;
// a check written as "if cfg.EncryptCAKey" would pass here and then die past
// the fork for the one case it did not cover.
//
// A store that cannot say whether it has a key, or cannot hand it over, falls
// back to the setting. That is deliberately not fail-closed: the store opened
// cleanly a moment ago, so a read error here is a transient fault rather than a
// missing passphrase, and refusing startup over it would invent an outage.
// CA.Init reaches the same blob immediately afterwards and reports the real
// error precisely, which is the better diagnostic for that case.
func refuseOnMissingPassphrase(ctx context.Context, rt *caRuntime, cfg *serverConfig) error {
	// A CA whose key lives at a provider never resolves a passphrase: CA.Init
	// loads it through KeyProvider.Load, bootstraps it through
	// KeyProvider.Generate, and skips the local save altogether, so there is no
	// PEM to encrypt or decrypt and encrypt_ca_key has nothing to act on. A
	// stored local PEM is ignored too, for the same reason.
	//
	// Without this the preflight refused a configuration that starts today --
	// `ca_key_provider: openbao` with `encrypt_ca_key: true` left over and no
	// passphrase source -- and told the operator to supply a passphrase that
	// would never be used. Nothing rejects that pair at configuration time, and
	// the chart cannot produce it, so it is a hand-configured store that has
	// moved to a provider and kept the flag.
	//
	// keyLivesAtProvider is the predicate resolveRuntime uses to decide whether
	// to construct a provider at all, so the two cannot disagree: this runs with
	// resolveRuntime(ctx, cfg, false), where rt.KeyProvider is always nil and
	// therefore cannot be the test.
	if keyLivesAtProvider(cfg) {
		return nil
	}

	var keyPEM []byte
	if has, err := rt.Store.HasCAKey(ctx); err == nil && has {
		if pem, err := rt.Store.GetCAKey(ctx); err == nil {
			keyPEM = pem
		}
	}
	return ca.CheckKeyPassphrase(keyPassphraseConfig(cfg), rt.Store.CADir(), cfg.EncryptCAKey, keyPEM)
}

// holdInstanceLock takes the store's instance lock and ties its release to rt,
// for callers that already hold a runtime.
//
// The release is inserted at the front of the store-lifetime group rather than
// appended, because each group runs in reverse and the lock must outlive the
// backend handle it protects. Why that ordering matters, and why vx-cadno-ctl
// reaches it by a different route, is stated once on
// StorageService.AcquireInstanceLock.
//
// The store group rather than the key group: this lock says "I am the process
// holding this store", so whatever releases the store releases it too. No
// caller both takes this lock and calls CloseStore today; a caller that did
// would be announcing it had stopped being that process, which is what
// releasing the lock means.
//
// enforced reports whether the lock actually excludes a second instance.
// AcquireInstanceLock returns a working no-op — nil error, usable Unlocker —
// on every backend it has nothing to enforce for: one that coordinates across
// hosts (many replicas are expected), one offering no store-wide lock at all,
// and one whose lock set is unavailable.
//
// Two of the four callers discard it today, and the reason differs per caller
// rather than following a rule: csr and import-ca-cert displace a writer rather
// than compute over a snapshot, so a lost race is a conflict they would notice.
// generate has the same snapshot exposure the rebuild does — its own pre-flight
// says a concurrent append can leave an HMAC covering a blob that never existed
// — but warns rather than refusing, and changing that is out of scope for #188;
// it reads the answer only to decide whether --force prints a note naming
// vx-cadno-ctl renew (#247). Only rebuild-inventory-hmac refuses on it. A
// fifth caller should decide deliberately rather than copy whichever neighbour
// it read first.
func holdInstanceLock(ctx context.Context, rt *caRuntime, opts ...storage.InstanceLockOption) (enforced bool, err error) {
	ul, err := rt.Store.AcquireInstanceLock(ctx, opts...)
	if err != nil {
		return false, err
	}
	rt.storeClosers = append([]func() error{ul.Unlock}, rt.storeClosers...)
	return storage.LockIsEnforced(ul), nil
}

// resolveRuntimeForRole resolves the runtime a process running as role should
// operate on, deciding key-provider access from the role itself.
//
// The composition lives here rather than inline at the server's single call
// site so it can be driven directly by a test. The security property is not
// resolveRuntime honouring its boolean, nor roleMayReachCAKey's mapping — both
// are covered on their own — but that the two are wired together the right way
// round. An inverted or hardcoded argument would pass every test of the parts
// while handing the frontend an authenticated session to the key backend.
func resolveRuntimeForRole(ctx context.Context, cfg *serverConfig, role string) (*caRuntime, error) {
	return resolveRuntime(ctx, cfg, roleMayReachCAKey(role))
}

// keyLivesAtProvider reports whether this configuration keeps the CA key at a
// key provider rather than as a local PEM blob reached through the store.
//
// One predicate with two callers, and the second is why it is named:
// resolveRuntime uses it to decide whether to construct a provider, and the
// pre-fork passphrase preflight uses it to decide whether a passphrase can be
// needed at all. Written out separately in each, a provider added to one and
// not the other would have the preflight demand a passphrase that CA.Init never
// asks for -- the shape of defect it was extracted to prevent.
func keyLivesAtProvider(cfg *serverConfig) bool {
	return cfg.UsesOpenBao()
}

// roleMayReachCAKey reports whether a process running as role is permitted to
// construct a CA key provider of its own.
//
// Only the frontend is not. It proxies every signature to the isolated signer
// process, so opening its own authenticated session to the key backend would
// give it reach over a key it is specifically not allowed to use. Every other
// role — the signer, and the empty single-process role — needs the key.
//
// A named function rather than an inline `role != "frontend"` so the predicate
// can be tested directly. The half that can regress is the mapping, not
// resolveRuntime's handling of the boolean, and an inverted or mistyped
// comparison at the call site would silently hand the frontend the key.
func roleMayReachCAKey(role string) bool {
	return role != "frontend"
}

// reportResolvedConfig prints the configuration the offline subcommands actually
// resolved, before they act on it.
//
// These subcommands read the config file and VX_CADNO_* environment, and
// nothing else: the server's storage and key-provider flags are local to the
// root command, so a server configured entirely by flags — as the shipped
// container image's own CMD is, and as the systemd examples are — is invisible
// here. The failure is silent and expensive rather than loud: `csr --create-key`
// would resolve ca_key_provider: file, mint a *local* CA key, and emit a request
// bound to a key the Transit-backed server will never use, so the parent signs
// the wrong key. Naming what was resolved is what makes that visible while it is
// still cheap to fix.
func reportResolvedConfig(w io.Writer, resolvedFile string, cfg *serverConfig) {
	from := resolvedFile
	if from == "" {
		from = "none found (defaults, plus any VX_CADNO_* environment)"
	}
	provider := cfg.CAKeyProvider
	if provider == "" {
		provider = "file"
	}
	backend := cfg.StorageBackend
	if backend == "" {
		backend = "filesystem"
	}
	_, _ = fmt.Fprintf(w, "Using config file: %s\n", from)
	_, _ = fmt.Fprintf(w, "Storage backend: %s; CA key provider: %s; cadir: %s\n",
		backend, provider, cfg.CADir)
	// The serve command's warnUnknownEnv, for commands that have no log.
	for _, name := range unknownServerEnv() {
		_, _ = fmt.Fprintf(w, "Warning: ignoring environment variable %s, which vx-cadno does not recognise: "+
			"check its spelling against docs/configuration.md\n", name)
	}
}
