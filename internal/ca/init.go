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

package ca

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"math/big"
	"time"

	"github.com/voxpupuli/openvox-ca/internal/storage"
)

// Named lock identifiers used with StorageService.WithLock. These names
// are stable across releases since every replica must agree on them for
// the cross-node coordination to work.
//
// Adding a *singleton* name here means adding it to reservedLockOrdinals in
// internal/storage/sql.go as well. That table is what keeps the singleton locks
// out of the hashed half of the SQL advisory-lock key space, so an unreserved
// singleton silently forfeits the guarantee that no other lock name can alias
// it. See rule 7 and rule 11 of docs/development/locking.md.
//
// A subject lock needs no registration: lockSubjectPrefix is precisely what
// keeps it in the hashed half, where it belongs.
const (
	lockNameBootstrap = "bootstrap"
	lockNameCRL       = "crl"
	lockSubjectPrefix = "subject:"
)

// LockTimeout bounds how long Init/Sign/Revoke will wait to acquire a
// distributed lock before giving up. Long enough to ride out a brief
// leader election, short enough that a stuck lease on a crashed replica
// does not hang startup past the lease TTL on the etcd backend.
//
// At Init it covers more than an acquisition: it is the budget for the whole
// inventory-HMAC step — the `hmac-key` lock EnsureHMACKey may wait on, plus the
// verification scan that follows it. Other budgets are derived from this
// constant (the shipped unit's WatchdogSec below, the chart's startupProbe,
// sweepStepBudget in crlyield.go, the frontend's signer handshake bound in
// signerHandshakeTimeout in cmd/openvox-ca), so that second job is named here
// and not only at the call site.
//
// Read "distributed" strictly: it bounds the cross-node half of an acquisition
// and not a wait on another goroutine in this process, which no deadline ends.
// See StorageService.WithLock's godoc, and Revoke's for what that means for a
// wait that outlives this budget.
//
// Exported because the shipped systemd unit's WatchdogSec has to exceed it:
// the status line the heartbeat sends takes the CA's read lock, so a storage
// operation holding the write lock blocks the heartbeat for up to this long.
// A watchdog shorter than this budget would have systemd kill a healthy CA
// that is merely waiting on a slow backend. cmd/openvox-ca asserts that.
const LockTimeout = 60 * time.Second

// subjectLockName returns the distributed-lock name used to serialise
// operations on a single subject: duplicate check or evict, save CSR, sign,
// delete CSR, renew, import, clean, revoke, generate (offline and through
// POST /generate) and managed-certificate reconcile. Anything that issues or
// mutates that subject's certificate takes it. Keep this list and the
// Serialises cell of the Tier 1 table in docs/development/locking.md in step
// — they are the same claim written twice, so they should read the same.
func subjectLockName(subject string) string { return lockSubjectPrefix + subject }

func (c *CA) Init(ctx context.Context) error {
	c.mu.Lock()
	defer c.mu.Unlock()

	// ExternalSigner (frontend proxying to an isolated signer) and KeyProvider
	// (this process reaching the key itself) are mutually exclusive by design:
	// a frontend never loads or generates a key, and loadCA would silently
	// prefer ExternalSigner and ignore the KeyProvider if both were set.
	// Reject the misconfiguration explicitly rather than let it pass quietly.
	if c.ExternalSigner != nil && c.KeyProvider != nil {
		return fmt.Errorf("CA misconfigured: ExternalSigner and KeyProvider are mutually exclusive")
	}

	// Size the CA-key signing bound first, because Init has several exits and
	// only the first statement is on all of them. The fast path below returns
	// as soon as an existing CA loads — which is what almost every start does —
	// so a sizing placed after it would leave the commonest deployment
	// unbounded, and nothing would say so.
	//
	// Not because Init signs through it: it does not. The bootstrap's
	// self-signature calls x509.CreateCertificate directly and its CRL goes
	// straight to storage, so neither takes a slot. That is correct rather than
	// an omission — startup is single-threaded and has nothing to contend with —
	// but it does mean this ordering is about Init's control flow, not about
	// beating a signature to it.
	c.initSigningBound()

	if err := c.Storage.EnsureDirs(ctx); err != nil {
		return err
	}

	// Initialise inventory HMAC integrity checking. On a cold start against a
	// fresh shared backend, EnsureHMACKey generates the key under its own
	// cluster lock so two replicas cannot fork it, which means this call can
	// now wait on a peer. Bound that wait exactly as the bootstrap lock below
	// is bounded, so a stuck lease cannot hang startup indefinitely. The
	// timeout lives here and not inside EnsureHMACKey because the other caller
	// of that path, storage.MigrateService, deliberately applies none — a
	// migration waits for its store rather than abandoning it. Startup is the
	// caller that must not wait forever.
	//
	// The budget covers all of InitHMAC, verification included, not only the
	// lock: VerifyInventoryHMAC reads the whole inventory and folds a MAC over
	// it, and that scan had no deadline before. It is a generous ceiling rather
	// than a tight one — every backend already caps a single call far below it
	// (etcd and SQL at ~10s) and the fold is in memory — so what the budget
	// newly catches is a backend that has stopped answering, which used to hang
	// startup with no bound at all.
	//
	// This stays *outside* the bootstrap lock taken below, and that is the
	// point rather than an oversight: InitHMAC runs on every start, and the
	// fast path a few lines down deliberately loads an already-bootstrapped CA
	// without taking a distributed lock. Moving it inside would make every
	// replica's every start contend for `bootstrap`, and would enlarge the
	// bootstrap critical section that #201's re-entrancy was found inside. That
	// gap is fixed below; the contention argument stands on its own. Once the
	// key exists EnsureHMACKey takes no lock either, so a warm start still costs
	// no lock at all.
	hmacCtx, cancelHMAC := context.WithTimeout(ctx, LockTimeout)
	errHMAC := c.Storage.InitHMAC(hmacCtx)
	cancelHMAC()
	if errHMAC != nil {
		// "integrity check failed" is this project's tampering wording, and it
		// is what an operator escalates on. Reserve it for an actual failed
		// verification: InitHMAC can now also fail on lock contention or a
		// backend outage, and reporting a stuck lease on a peer as a suspected
		// compromise sends the on-call after the wrong thing. sql_inventory.go
		// names its columns explicitly for this same reason.
		if errors.Is(errHMAC, storage.ErrInventoryTampered) {
			return fmt.Errorf("inventory integrity check failed: %w", errHMAC)
		}
		return fmt.Errorf("initialising inventory integrity: %w", errHMAC)
	}

	// Fast path: load an already-bootstrapped CA without taking a
	// distributed lock. Once a CA exists, all replicas can read it.
	loadErr := c.loadCA(ctx)
	if loadErr == nil {
		return c.finishLoadExisting(ctx, c.seedSupportingState)
	}

	// When using an external signer (key isolation mode), the frontend must
	// never bootstrap a new CA (that's the signer's responsibility). If the
	// cert/CRL aren't on disk yet, the signer hasn't finished bootstrapping.
	if c.ExternalSigner != nil {
		return fmt.Errorf("failed to load the CA certificate and key in frontend mode (signer should have bootstrapped them): %w", loadErr)
	}

	// Slow path: another replica may be bootstrapping right now. Acquire the
	// bootstrap lock before deciding whether to generate a fresh CA, and
	// re-check the keyspace after winning the lock so we don't race two
	// replicas into writing different CAs.
	ctx, cancel := context.WithTimeout(ctx, LockTimeout)
	defer cancel()
	return c.Storage.WithLock(ctx, lockNameBootstrap, func() error {
		if err := c.loadCA(ctx); err == nil {
			slog.Info("Loaded the CA certificate and key another replica bootstrapped", "cert", c.Storage.CACertPath())
			// ...Locked: we are inside the bootstrap critical section, and
			// WithLock is not reentrant. See finishLoadExisting's comment.
			return c.finishLoadExisting(ctx, c.seedSupportingStateLocked)
		}
		hasCert, errCert := c.Storage.HasCACert(ctx)
		if errCert != nil {
			return fmt.Errorf("checking CA cert: %w", errCert)
		}
		hasKey, errKey := c.HasCAKey(ctx)
		if errKey != nil {
			return fmt.Errorf("checking CA key: %w", errKey)
		}
		// Fail closed when a CA key already exists but the certificate does
		// not. Two situations produce that state and bootstrapping ruins both:
		//
		//   - Disaster recovery: storage or the certificate was wiped while the
		//     key persists. bootstrapCA would call KeyProvider.Generate on a
		//     populated slot, and a provider implementing that as
		//     create-or-rotate would silently rotate the live CA key, destroying
		//     the ability to verify every previously issued certificate.
		//   - An outstanding external signing request from
		//     "openvox-ca csr --create-key": regenerating destroys the key the
		//     parent CA is in the middle of certifying, and the signed chain
		//     that comes back can then never be imported.
		//
		// The local-key path is included deliberately. It used to bootstrap over
		// an orphaned key, which is harmless after a half-finished bootstrap and
		// unrecoverable mid-request — and the two are indistinguishable from
		// here. The harmless case costs the operator one deletion.
		if !hasCert && hasKey {
			where := "in storage"
			if c.KeyProvider != nil {
				where = "at the configured key provider"
			}
			return fmt.Errorf("a CA key already exists %s but the CA certificate is missing: refusing to "+
				"bootstrap, as that would replace the key and invalidate every certificate issued under it. "+
				"If a certificate signing request is outstanding, install the signed chain with "+
				"'openvox-ca import-ca-cert'; otherwise restore the CA certificate, or remove the orphaned "+
				"key (see the storage backends guide for how, per backend) to bootstrap afresh: %w",
				where, loadErr)
		}
		// The mirror case, and the argument for refusing is the same one. A
		// certificate with no key cannot sign anything, so bootstrapping does
		// not recover the CA — it discards the certificate every already-issued
		// certificate is verified against, and replaces it with one for a key
		// nobody has seen. Losing the key is the disaster; overwriting the only
		// record of what the CA was is not the remedy for it.
		if hasCert && !hasKey {
			where := "in storage"
			if c.KeyProvider != nil {
				where = "at the configured key provider"
			}
			return fmt.Errorf("a CA certificate exists but its key is missing %s: refusing to bootstrap, "+
				"as that would discard the certificate every certificate issued so far is verified against. "+
				"Restore the key, or remove the CA certificate to bootstrap afresh — which retires the current "+
				"CA certificate and requires every agent to be re-enrolled: %w", where, loadErr)
		}
		if !hasCert || !hasKey {
			if c.NoBootstrap {
				return fmt.Errorf("no CA certificate or key exists in the configured storage, and this caller "+
					"will not create them: %w", loadErr)
			}
			slog.Info("No existing CA certificate found, bootstrapping a new CA certificate and key")
			return c.bootstrapCA(ctx)
		}
		return fmt.Errorf("failed to load the existing CA certificate and key: %w", loadErr)
	})
}

// finishLoadExisting runs the post-load bookkeeping (serial index, CRL
// cache). c.mu must be held by the caller. When the CRL is absent from the
// backend but the cert+key loaded successfully — the common case when an
// existing CA cert/key is mounted via an overlay against a fresh remote
// backend — the CRL, inventory and serial file are seeded so startup can
// complete.
//
// That seeding is the only part of this function that takes a distributed
// lock, and only the caller knows whether the bootstrap lock is already held,
// so the caller passes the variant to use. Init's fast path holds nothing and
// passes seedSupportingState, which acquires bootstrap; Init's slow path is
// already inside the bootstrap critical section and passes
// seedSupportingStateLocked, which does the same work without acquiring it
// again. finishLoadExisting itself acquires nothing either way.
//
// Making that the caller's choice is not a stylistic preference. WithLock is
// not reentrant at any tier — every implementation takes a plain per-name
// sync.Mutex before it touches the network or the filesystem, and a plain
// sync.Mutex ignores the context — so a second acquisition on this goroutine
// does not fail at LockTimeout, it hangs startup outright. The slow path used
// to call the acquiring variant from inside the lock, which is #201.
func (c *CA) finishLoadExisting(ctx context.Context, seed func(context.Context) error) error {
	slog.Info("Loaded the existing CA certificate and key", "cert", c.Storage.CACertPath())
	if err := c.buildSerialIndex(ctx); err != nil {
		slog.Warn("Failed to build OCSP serial index", "error", err)
	}
	err := c.loadCRLCache(ctx)
	if err == nil {
		c.rebuildCertIndex(ctx)
		return nil
	}
	if !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("failed to load CRL into memory: %w", err)
	}
	// In frontend-only mode the signer process owns bootstrapping; a missing
	// CRL here means the signer hasn't finished yet and retrying is its job.
	if c.ExternalSigner != nil {
		return fmt.Errorf("failed to load CRL into memory: %w", err)
	}
	if err := seed(ctx); err != nil {
		return fmt.Errorf("seeding CA supporting state: %w", err)
	}
	if err := c.loadCRLCache(ctx); err != nil {
		return err
	}
	// A freshly seeded CA has an empty index; running the repair pass anyway
	// keeps this path identical to the loaded-CRL one (it is a no-op then).
	c.rebuildCertIndex(ctx)
	return nil
}

// seedSupportingState writes the public key, CRL and inventory that
// bootstrapCA would normally create, and the serial file kept for OpenVox
// Server's layout (which bootstrapCA does not write), for the case where the
// cert+key already exist (e.g. mounted via an overlay against an empty
// backend). It takes the bootstrap lock so concurrent replicas don't race to
// seed, so the caller must NOT already hold that lock — one that does wants
// seedSupportingStateLocked below, because WithLock is not reentrant.
func (c *CA) seedSupportingState(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, LockTimeout)
	defer cancel()
	return c.Storage.WithLock(ctx, lockNameBootstrap, func() error {
		return c.seedSupportingStateLocked(ctx)
	})
}

// seedSupportingStateLocked does the seeding itself. The caller must hold the
// bootstrap lock, and c.mu along with it — Init is the only caller of either
// variant, and it holds c.mu across the whole of itself.
//
// The public key is also a backfill: a bootstrap that failed on that blob
// leaves a cert and key that load cleanly forever after, so this is the only
// path that would ever write it again.
func (c *CA) seedSupportingStateLocked(ctx context.Context) error {
	// The public key first, and before the CRL short-circuit below, because
	// this is the one blob nothing else ever rewrites: bootstrapCA writes it
	// before the CRL, so a bootstrap that failed on it leaves a CA whose key
	// and certificate load cleanly forever after while ca_pub.pem stays
	// missing. Taken from the certificate rather than the key because it is
	// the public component every consumer already trusts, and because it is
	// available whether the key is local or at a provider. Idempotent, so a
	// replica that lost the race simply rewrites identical bytes.
	if err := savePubKeyPEM(ctx, c.Storage, c.CACert.PublicKey); err != nil {
		return fmt.Errorf("writing CA public key: %w", err)
	}

	// Another replica may have seeded between our initial check and the
	// lock acquisition.
	if _, err := c.Storage.GetCRL(ctx); err == nil {
		return nil
	} else if !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("re-checking CRL: %w", err)
	}
	crl, err := newEmptyCRL(c.CACert, c.CAKey, c.CRLValidityDuration())
	if err != nil {
		return fmt.Errorf("creating initial CRL: %w", err)
	}
	crlPEM := pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: crl.Raw})
	// Bootstrap-only write: runs before any CRL consumer exists, so it
	// deliberately skips the crlNotify signal (see signCRLLocked).
	if err := c.Storage.UpdateCRL(ctx, crlPEM); err != nil {
		return fmt.Errorf("writing initial CRL: %w", err)
	}
	if err := c.Storage.TouchInventory(ctx); err != nil {
		return fmt.Errorf("creating inventory: %w", err)
	}
	hasSerial, err := c.Storage.HasSerial(ctx)
	if err != nil {
		return fmt.Errorf("checking serial: %w", err)
	}
	if !hasSerial {
		if err := c.Storage.WriteSerial(ctx, "0001"); err != nil {
			return fmt.Errorf("writing serial: %w", err)
		}
	}
	slog.Info("Seeded CA supporting state for existing cert+key",
		"cert", c.Storage.CACertPath())
	return nil
}

// loadCA reads and validates the CA key and certificate from disk.
// It accepts RSA keys (PKCS1 and PKCS8) and ECDSA keys (SEC1 and PKCS8),
// and verifies that the private key matches the certificate's public key.
//
// When ExternalSigner is set, key loading from disk is skipped entirely:
// the private key lives in a separate signer process and is never loaded
// into the frontend's address space. When KeyProvider is set instead, the
// key is loaded through it (e.g. an OpenBao Transit key) rather than from a
// local PEM file.
func (c *CA) loadCA(ctx context.Context) error {
	switch {
	case c.ExternalSigner != nil:
		// Key isolation mode: use the remote signer instead of loading the
		// private key from disk. The signer process verified key/cert match
		// when it loaded the key.
		c.CAKey = c.ExternalSigner
	case c.KeyProvider != nil:
		key, err := c.KeyProvider.Load(ctx)
		if err != nil {
			return err
		}
		c.CAKey = key
	default:
		if err := c.loadCAKeyFromDisk(ctx); err != nil {
			return err
		}
	}

	// Always load the certificate (it's public).
	certPEM, err := c.Storage.GetCACert(ctx)
	if err != nil {
		return err
	}
	block, _ := pem.Decode(certPEM)
	if block == nil {
		return fmt.Errorf("failed to decode CA cert PEM")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return err
	}

	// The certificate's key rather than c.CAKey's, so the frontend checks it
	// too: its ExternalSigner reports the certificate's key as its own.
	if err := checkCAKeyType(cert.PublicKey); err != nil {
		return err
	}

	// Verify that the loaded key matches the certificate's public key.
	// Skip when using an external signer; the signer process verifies this,
	// and the RemoteSigner's Public() is derived from the cert anyway.
	if c.ExternalSigner == nil {
		certPubDER, err := x509.MarshalPKIXPublicKey(cert.PublicKey)
		if err != nil {
			return fmt.Errorf("failed to marshal cert public key for validation: %w", err)
		}
		keyPubDER, err := x509.MarshalPKIXPublicKey(c.CAKey.Public())
		if err != nil {
			return fmt.Errorf("failed to marshal loaded key's public key for validation: %w", err)
		}
		if !bytes.Equal(certPubDER, keyPubDER) {
			return fmt.Errorf("CA private key does not match CA certificate's public key")
		}
	}

	c.CACert = cert
	c.markReadyLocked()
	return nil
}

// loadCAKeyFromDisk reads and parses the CA private key from disk.
// Supports RSA (PKCS1, PKCS8), ECDSA (SEC1, PKCS8), and encrypted PEM.
func (c *CA) loadCAKeyFromDisk(ctx context.Context) error {
	keyPEM, err := c.Storage.GetCAKey(ctx)
	if err != nil {
		return err
	}
	block, _ := pem.Decode(keyPEM)
	if block == nil {
		return fmt.Errorf("failed to decode CA key PEM")
	}

	// Handle encrypted keys: decrypt first, then parse the PKCS#8 DER.
	if isEncryptedPEM(block) {
		signer, err := decryptCAKey(block, c.KeyPassphrase, c.Storage.CADir(), needStoredKeyEncrypted)
		if err != nil {
			return err
		}
		c.CAKey = signer
		return nil
	}

	key, err := parsePrivateKeyDER(block.Type, block.Bytes)
	if err != nil {
		return err
	}
	if c.EncryptCAKey {
		c.plaintextKeyWarning.Do(c.warnPlaintextKey)
	}
	c.CAKey = key
	return nil
}

// warnPlaintextKey reports a stored CA key held in plaintext while
// EncryptCAKey is set (#432).
//
// That is a key created before the setting was, and the server does not
// re-encrypt it: EncryptCAKey acts only when a key is written. An operator
// who set it expects the protection docs/ca-key-security.md describes, against
// a copied backup, disk image or snapshot, and does not have it; without this
// the only sign is reading the key file.
//
// Here, on the branch that has just parsed a plaintext key from the store,
// because that is the one place the condition is known rather than inferred.
// Nothing else reaches it: a key at a KeyProvider, or behind the frontend's
// ExternalSigner, never comes through loadCAKeyFromDisk, so there is no stored
// key to judge and no warning. The launcher's preflight reads the same PEM,
// but runs again in the signer child it forks, which would say it twice.
//
// The message points at the documentation rather than naming a remedy,
// because the remedy depends on the backend: openvox-ca-ctl import encrypts
// the key in a local cadir, and the other options are written up there too.
// The key's path is named only where the backend has one: on a database
// backend without a ca_key_file override it is a blob, and key="" would read
// as a misconfigured path.
func (c *CA) warnPlaintextKey() {
	var args []any
	if path := c.Storage.CAKeyPath(); path != "" {
		args = append(args, "key", path)
	}
	slog.Warn("encrypt_ca_key is set, but the stored CA key is not encrypted: "+
		"the setting applies only when a CA key is created and does not re-encrypt an existing one; "+
		"see \"Encrypting a key that already exists\" in docs/ca-key-security.md", args...)
}

func (c *CA) bootstrapCA(ctx context.Context) error {
	hostname := c.Hostname
	if hostname == "" {
		hostname = "puppet"
	}

	keyCfg := c.caKeyConfig()

	slog.Debug("Generating CA key", "algo", string(keyCfg.Algo), "size", keyCfg.Size)
	var key crypto.Signer
	var err error
	if c.KeyProvider != nil {
		key, err = c.KeyProvider.Generate(ctx, keyCfg)
	} else {
		key, err = generateKey(keyCfg)
	}
	if err != nil {
		return fmt.Errorf("failed to generate CA key: %w", err)
	}

	serialNumberLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serialNumber, err := rand.Int(rand.Reader, serialNumberLimit)
	if err != nil {
		return fmt.Errorf("failed to generate serial number: %w", err)
	}

	// SubjectKeyIdentifier: SHA-1 of SubjectPublicKeyInfo DER (RFC 5280 §4.2.1.2).
	subjectKeyID, err := subjectKeyIDFromPublicKey(key.Public())
	if err != nil {
		return fmt.Errorf("failed to compute SubjectKeyIdentifier: %w", err)
	}

	// Build subject DN. Shared with the CSR path (see CASubjectName) so a
	// self-signed bootstrap and a request sent to an external parent can never
	// disagree about this CA's own name.
	subject := CASubjectName(hostname, c.CASubject)

	now := time.Now().UTC()

	caValidity := certValidity
	if c.CAValidityDays > 0 {
		caValidity = time.Duration(c.CAValidityDays) * 24 * time.Hour
	}

	template := &x509.Certificate{
		SerialNumber:          serialNumber,
		Subject:               subject,
		NotBefore:             now.Add(-24 * time.Hour),
		NotAfter:              now.Add(caValidity),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		SubjectKeyId:          subjectKeyID,
	}

	// Apply pathLenConstraint when CAPathLength >= 0.
	// -1 (the default) means unconstrained: leave MaxPathLen/MaxPathLenZero at
	// their zero values, which Go's x509 package interprets as "no constraint".
	if c.CAPathLength >= 0 {
		template.MaxPathLen = c.CAPathLength
		template.MaxPathLenZero = (c.CAPathLength == 0)
	}

	certBytes, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		return fmt.Errorf("failed to create CA cert: %w", err)
	}

	parsedCert, err := x509.ParseCertificate(certBytes)
	if err != nil {
		return fmt.Errorf("failed to parse generated CA cert: %w", err)
	}
	c.CAKey = key
	c.CACert = parsedCert
	c.markReadyLocked()

	// Save private key. Skipped entirely when KeyProvider is set: the key
	// lives at its provider (e.g. an OpenBao Transit key) and there is no
	// local blob to write or encrypt.
	if c.KeyProvider == nil {
		keyPEM, err := c.marshalCAKeyForStorage(key)
		if err != nil {
			return err
		}
		if err := c.Storage.SaveCAKey(ctx, keyPEM); err != nil {
			return fmt.Errorf("failed to write CA key: %w", err)
		}
		if c.EncryptCAKey {
			logCAKeyStoredEncrypted()
		}
	}

	// Save CA cert.
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certBytes})
	if err := c.Storage.SaveCACert(ctx, certPEM); err != nil {
		return fmt.Errorf("failed to write CA cert: %w", err)
	}

	// Write a public key file alongside the cert. Reported rather than
	// discarded, like every other write here and like the import path: nothing
	// recreates this blob later, because a second start finds a key and a
	// certificate and goes to loadCA. A failure swallowed here is therefore
	// permanent, and leaves the storage layout documented in
	// docs/storage-backends.md incomplete with no operator-visible signal.
	// Named as a write failure because that is the only half reachable here:
	// x509.CreateCertificate above has already marshalled this same public key
	// into the certificate, so a key savePubKeyPEM could not encode would have
	// failed the bootstrap long before this line.
	if err := savePubKeyPEM(ctx, c.Storage, key.Public()); err != nil {
		return fmt.Errorf("failed to write CA public key (the CA key and certificate are "+
			"already written; the next start will complete the remaining state): %w", err)
	}

	// Generate empty CRL.
	crl, err := newEmptyCRL(c.CACert, c.CAKey, c.CRLValidityDuration())
	if err != nil {
		return err
	}
	crlPEM := pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: crl.Raw})
	// Bootstrap-only write: runs before any CRL consumer exists, so it
	// deliberately skips the crlNotify signal (see signCRLLocked).
	if err := c.Storage.UpdateCRL(ctx, crlPEM); err != nil {
		return fmt.Errorf("failed to write initial CRL: %w", err)
	}

	// Cache the CRL we just created. newEmptyCRL returns it parsed, so there is
	// nothing to re-parse and no second failure mode to report.
	c.installCachedCRLLocked(crl)

	// Touch inventory.
	if err := c.Storage.TouchInventory(ctx); err != nil {
		return fmt.Errorf("failed to create inventory: %w", err)
	}

	slog.Info("CA certificate and key bootstrapped",
		"cn", template.Subject.CommonName,
		"algo", string(keyCfg.Algo),
		"size", keyCfg.Size,
		"cadir", c.Storage.CADir(),
	)
	return nil
}

// loadCRLCache reads the CRL from disk and caches it in memory.
// Must be called with c.mu held.
func (c *CA) loadCRLCache(ctx context.Context) error {
	crlPEM, err := c.Storage.GetCRL(ctx)
	if err != nil {
		return fmt.Errorf("reading CRL: %w", err)
	}
	// Block 0 is parsed on its own, and is the only part whose failure is fatal.
	// Decoding the whole blob here would make a single corrupt trailing block
	// abort startup — which is both harsher than this function's own policy for
	// a strictly worse condition (a foreign block 0, warned about below) and
	// unnecessary: the cache answers from block 0, and handleGetCRL streams the
	// blob without parsing it, so a malformed ancestor block affects neither.
	block, _ := pem.Decode(crlPEM)
	if block == nil {
		return fmt.Errorf("CRL is empty or not PEM-encoded")
	}
	crl, err := x509.ParseRevocationList(block.Bytes)
	if err != nil {
		return fmt.Errorf("parsing CRL: %w", err)
	}

	// The cache answers "did we revoke this serial", so it must hold our own
	// CRL. Block 0 is ours by construction — signCRLLocked writes it first and
	// import reorders to match — but a hand-assembled blob could put an
	// ancestor's CRL there, and checking revocation against an ancestor's list
	// would let a certificate this CA revoked go on authenticating.
	//
	// A warning rather than a hard failure: refusing to start leaves the CA
	// entirely unavailable, where continuing gives a running CA with a loud,
	// actionable message. The write path (readStoredCRL) does fail closed,
	// because re-signing over an ancestor's CRL destroys it.
	//
	// The remedy offered is a re-import. 'openvox-ca-ctl reissue-crl' is
	// deliberately not suggested: it reaches readStoredCRL and fails closed on
	// this very condition, so it would send the operator to a command that
	// returns 500 without surfacing why.
	// The search runs unconditionally, not only when block 0 is foreign. Block 0
	// being ours is not the same as block 0 being our *newest*: a blob holding a
	// stale export ahead of the current one passes the ownership check, and the
	// cache then answers "did we revoke this serial" from a list missing every
	// serial revoked since the export -- so a certificate this CA revoked
	// authenticates, silently, which is the exact failure the foreign-block-0
	// search exists to prevent. Gating the search on the foreign case left the
	// stale case uncovered, and the stale case is one a store can hold: builds
	// of main before v1.0.0-alpha1 imported the operator's bundle verbatim.
	// Captured before the selection replaces crl. The remedy warning below has to
	// describe the blob as *stored*, not as repaired: on [foreign, ours] the
	// selection makes crl ours, so testing it afterwards suppressed the one line
	// that names the fix -- and every write path still fails closed on that blob,
	// so the operator was left with an informational "found later in the chain"
	// line and no remedy, indistinguishable from the benign stale-duplicate case
	// that self-heals at the next re-sign.
	leadIsOurs := c.ownsCRL(crl)

	newest, position, decodeErr := c.selectOwnCRL(crlPEM)
	switch {
	case decodeErr != nil:
		// A chain that will not decode keeps block 0, warned about below if it is
		// also foreign. The blob is served without parsing and the cache answers
		// from block 0, so neither is affected by a malformed ancestor.
		slog.Warn("Could not decode the stored CRL chain to look for the CA certificate's own block; "+
			"continuing with block 0", "error", decodeErr)
	case newest == nil:
		// Nothing in the blob is ours. There is nothing better to cache, so the
		// foreign block stays: the same outcome as an empty CRL, and the
		// deliberate availability trade-off described above.
	case position > 0:
		slog.Warn("Using the CA certificate's own CRL found later in the stored chain",
			"position", position, "crl_number", newest.Number)
		crl = newest
	case newerCRL(newest, crl):
		// position == 0 and still newer than what block 0 parsed to cannot
		// happen; kept as a belt-and-braces arm so the selection, not this
		// switch, decides which block wins.
		crl = newest
	}

	if !leadIsOurs {
		slog.Warn("Stored CRL does not lead with the CA certificate's own CRL; revocation checks may be using the wrong list. "+
			"Re-import the CRL chain with the CA certificate's own CRL first",
			"crl_authority_key_id", fmt.Sprintf("%x", crl.AuthorityKeyId),
			"ca_subject_key_id", fmt.Sprintf("%x", c.CACert.SubjectKeyId))
	}

	c.installCachedCRLLocked(crl)
	return nil
}

// indexOfCRL returns the position of crl in chain, for diagnostics.
func indexOfCRL(chain []*x509.RevocationList, crl *x509.RevocationList) int {
	for i, candidate := range chain {
		if candidate == crl {
			return i
		}
	}
	return -1
}
